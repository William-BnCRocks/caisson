const std = @import("std");
const Io = std.Io;
const caisson = @import("caisson");
const store = @import("vault_store.zig");
const cmd_capsule = @import("cmd_capsule.zig");

const MAX_PROXY_IPS: usize = 16;
const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub fn parseIpAddr(s: []const u8) !caisson.broker.IpAddr {
    if (std.mem.indexOfScalar(u8, s, ':') != null) {
        var wrapped_buf: [64]u8 = undefined;
        const wrapped = std.fmt.bufPrint(&wrapped_buf, "https://[{s}]/", .{s}) catch return error.InvalidIp;
        const parsed = caisson.broker.parseUrl(wrapped, true) catch return error.InvalidIp;
        return parsed.literal_ip orelse error.InvalidIp;
    }
    var url_buf: [64]u8 = undefined;
    const url = std.fmt.bufPrint(&url_buf, "https://{s}/", .{s}) catch return error.InvalidIp;
    const parsed = caisson.broker.parseUrl(url, true) catch return error.InvalidIp;
    return parsed.literal_ip orelse error.InvalidIp;
}

pub fn parseHeaderFlag(raw: []const u8) !caisson.broker.Header {
    const colon = std.mem.indexOfScalar(u8, raw, ':') orelse return error.InvalidHeader;
    const name = std.mem.trim(u8, raw[0..colon], " \t");
    const val = std.mem.trim(u8, raw[colon + 1 ..], " \t");
    if (name.len == 0) return error.InvalidHeader;
    return .{ .name = name, .value = val };
}

fn toIoIpAddress(ip: caisson.broker.IpAddr, port: u16) Io.net.IpAddress {
    return switch (ip) {
        .v4 => |b| .{ .ip4 = .{ .bytes = b, .port = port } },
        .v6 => |b| .{ .ip6 = .{ .bytes = b, .port = port } },
    };
}

/// Inserts `Connection: close\r\n` immediately before the terminating `\r\n\r\n`
/// of a broker-serialized HTTP/1.1 request head so upstream servers close the
/// socket after sending the response instead of holding keep-alive open.
fn appendConnectionClose(wire_buf: []u8, wire_len: usize) ![]const u8 {
    const conn_hdr = "Connection: close\r\n";
    if (wire_len < 4 or !std.mem.eql(u8, wire_buf[wire_len - 4 .. wire_len], "\r\n\r\n")) {
        return error.InvalidWireRequest;
    }
    if (wire_len + conn_hdr.len > wire_buf.len) return error.OutputTooSmall;
    const insert_at = wire_len - 2;
    @memcpy(wire_buf[insert_at..][0..conn_hdr.len], conn_hdr);
    @memcpy(wire_buf[insert_at + conn_hdr.len ..][0..2], "\r\n");
    return wire_buf[0 .. wire_len + conn_hdr.len];
}

fn parseHttpStatusCode(prefix: []const u8) u16 {
    // Expect "HTTP/1.x NNN"
    if (!std.mem.startsWith(u8, prefix, "HTTP/")) return 0;
    const sp1 = std.mem.indexOfScalar(u8, prefix, ' ') orelse return 0;
    if (sp1 + 4 > prefix.len) return 0;
    return std.fmt.parseInt(u16, prefix[sp1 + 1 .. sp1 + 4], 10) catch 0;
}

fn forwardAuthorizedRequest(
    gpa: std.mem.Allocator,
    io: Io,
    plan: *const caisson.broker.RequestPlan,
    resolved_ips: []const caisson.broker.IpAddr,
    wire_req: []const u8,
    response_out: *Io.Writer,
) !u16 {
    const target_ip = if (resolved_ips.len > 0)
        resolved_ips[0]
    else
        try parseIpAddr(plan.dialHostSlice());
    const addr = toIoIpAddress(target_ip, plan.port);

    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var status_prefix: [32]u8 = @splat(0);
    var prefix_len: usize = 0;
    var total_resp: usize = 0;

    if (plan.is_https) {
        var ca_bundle: std.crypto.Certificate.Bundle = .empty;
        defer ca_bundle.deinit(gpa);
        const now_ts = Io.Clock.real.now(io);
        try ca_bundle.rescan(gpa, io, now_ts);

        const net_read_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer gpa.free(net_read_buf);
        const net_write_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(net_write_buf);
            gpa.free(net_write_buf);
        }
        const tls_read_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer gpa.free(tls_read_buf);
        const tls_write_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(tls_write_buf);
            gpa.free(tls_write_buf);
        }

        var stream_reader = stream.reader(io, net_read_buf);
        var stream_writer = stream.writer(io, net_write_buf);

        var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
        defer caisson.wipe.array(entropy.len, &entropy);
        try io.randomSecure(&entropy);

        var rw_lock: Io.RwLock = .init;
        const host_slice = if (plan.sniHostSlice().len > 0) plan.sniHostSlice() else plan.dialHostSlice();
        var tls_client = try std.crypto.tls.Client.init(
            &stream_reader.interface,
            &stream_writer.interface,
            .{
                .host = .{ .explicit = host_slice },
                .ca = .{ .bundle = .{
                    .gpa = gpa,
                    .io = io,
                    .lock = &rw_lock,
                    .bundle = &ca_bundle,
                } },
                .read_buffer = tls_read_buf,
                .write_buffer = tls_write_buf,
                .entropy = &entropy,
                .realtime_now = now_ts,
                .allow_truncation_attacks = false,
            },
        );

        try tls_client.writer.writeAll(wire_req);
        try tls_client.writer.flush();
        try stream_writer.interface.flush();

        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = try tls_client.reader.readSliceShort(&chunk);
            if (n == 0) break;
            if (prefix_len < status_prefix.len) {
                const take = @min(n, status_prefix.len - prefix_len);
                @memcpy(status_prefix[prefix_len..][0..take], chunk[0..take]);
                prefix_len += take;
            }
            total_resp += n;
            if (total_resp > MAX_PROXY_RESPONSE_BYTES) return error.ResponseTooLarge;
            try response_out.writeAll(chunk[0..n]);
        }
        try response_out.flush();
        tls_client.end() catch {};
        stream_writer.interface.flush() catch {};
    } else {
        var net_read_buf: [4096]u8 = undefined;
        var net_write_buf: [4096]u8 = undefined;
        defer caisson.wipe.array(net_write_buf.len, &net_write_buf);
        var stream_reader = stream.reader(io, &net_read_buf);
        var stream_writer = stream.writer(io, &net_write_buf);

        try stream_writer.interface.writeAll(wire_req);
        try stream_writer.interface.flush();

        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = try stream_reader.interface.readSliceShort(&chunk);
            if (n == 0) break;
            if (prefix_len < status_prefix.len) {
                const take = @min(n, status_prefix.len - prefix_len);
                @memcpy(status_prefix[prefix_len..][0..take], chunk[0..take]);
                prefix_len += take;
            }
            total_resp += n;
            if (total_resp > MAX_PROXY_RESPONSE_BYTES) return error.ResponseTooLarge;
            try response_out.writeAll(chunk[0..n]);
        }
        try response_out.flush();
    }

    return parseHttpStatusCode(status_prefix[0..prefix_len]);
}

pub fn runProxy(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var capsule_path: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var rev_path: ?[]const u8 = null;
    var audit_path: ?[]const u8 = null;
    var target_url: ?[]const u8 = null;
    var method: []const u8 = "GET";
    var policy: caisson.broker.BrokerPolicy = .{};
    var dry_run = false;
    var ips: [MAX_PROXY_IPS]caisson.broker.IpAddr = undefined;
    var ip_count: usize = 0;
    var headers: [caisson.broker.MAX_CLIENT_HEADERS]caisson.broker.Header = undefined;
    var hdr_count: usize = 0;

    var pop_sig_hex: ?[]const u8 = null;
    var pop_nonce_hex: ?[]const u8 = null;
    var pop_ts: ?u64 = null;
    var pop_replay_path_flag: ?[]const u8 = null;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--capsule")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            capsule_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--revocations")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            rev_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--audit-log")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            audit_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--url")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            target_url = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--method") or std.mem.eql(u8, args[i], "-X")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            method = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--resolved-ip")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (ip_count >= ips.len) return error.TooManyIps;
            ips[ip_count] = try parseIpAddr(args[i + 1]);
            ip_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-H") or std.mem.eql(u8, args[i], "--header")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (hdr_count >= headers.len) return error.TooManyHeaders;
            headers[hdr_count] = try parseHeaderFlag(args[i + 1]);
            hdr_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-sig")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_sig_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-nonce")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_nonce_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-ts")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_ts = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-replay")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_replay_path_flag = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--allow-loopback")) {
            policy.ssrf.allow_loopback = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-private")) {
            policy.ssrf.allow_private_rfc1918 = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-non-default-ports")) {
            policy.allow_non_default_ports = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-http")) {
            policy.require_https = false;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--dry-run")) {
            dry_run = true;
            i += 1;
        } else return error.UnknownFlag;
    }

    const cap_file = capsule_path orelse return error.MissingCapsulePath;
    const url = target_url orelse return error.MissingTargetUrl;

    var pop_proof: ?caisson.broker.PopProof = null;
    if (pop_sig_hex != null or pop_nonce_hex != null or pop_ts != null) {
        const sig_hex = pop_sig_hex orelse return error.IncompletePopProof;
        const nonce_hex = pop_nonce_hex orelse return error.IncompletePopProof;
        const ts_val = pop_ts orelse return error.IncompletePopProof;
        pop_proof = .{
            .timestamp_unix = ts_val,
            .nonce = try store.parseHexFixed(caisson.capsule.POP_NONCE_LEN, nonce_hex),
            .signature = try store.parseHexFixed(caisson.capsule.POP_SIG_LEN, sig_hex),
        };
    }

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try store.loadIdentity(gpa, io, env_map, id_path, &sk);

    const cap_bytes = try Io.Dir.cwd().readFileAlloc(io, cap_file, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
    defer gpa.free(cap_bytes);

    const rev_store = try gpa.create(caisson.revocation.RevocationStore);
    rev_store.* = .{};
    defer gpa.destroy(rev_store);
    if (rev_path) |rp| {
        const rev_bytes = try Io.Dir.cwd().readFileAlloc(io, rp, gpa, .limited(store.MAX_REVOCATION_FILE_BYTES));
        defer gpa.free(rev_bytes);
        try caisson.revocation.RevocationStore.decode(rev_bytes, rev_store);
    }

    const access_cache = try gpa.create(caisson.oauth.AccessTokenCache);
    access_cache.* = .{};
    defer {
        access_cache.deinit();
        gpa.destroy(access_cache);
    }
    const lease_store = try gpa.create(caisson.oauth.RefreshLeaseStore);
    lease_store.* = .{};
    defer {
        lease_store.deinit();
        gpa.destroy(lease_store);
    }
    const pop_replay = try gpa.create(caisson.broker.PopReplayCache);
    pop_replay.* = .{};
    defer gpa.destroy(pop_replay);

    const out_wire = try gpa.alloc(u8, 16 * 1024);
    defer {
        caisson.wipe.slice(out_wire);
        gpa.free(out_wire);
    }

    const owned_replay_path: ?[]u8 = if (pop_proof != null and pop_replay_path_flag == null) blk: {
        if (std.fs.path.dirname(cap_file)) |d| {
            break :blk try std.fs.path.join(gpa, &.{ d, ".caisson-pop-replay.bin" });
        }
        break :blk try gpa.dupe(u8, ".caisson-pop-replay.bin");
    } else null;
    defer if (owned_replay_path) |p| gpa.free(p);
    const active_replay_path: ?[]const u8 = if (pop_proof != null) (pop_replay_path_flag orelse owned_replay_path.?) else null;

    var audit_ev: caisson.audit_log.AuditEvent = .{};
    var plan: caisson.broker.RequestPlan = .{};
    var final_err: ?anyerror = null;

    {
        var replay_lock: ?store.FileLock = null;
        defer if (replay_lock) |*lk| lk.release();

        if (active_replay_path) |rp| {
            const lock_path = try std.fmt.allocPrint(gpa, "{s}.lock", .{rp});
            defer gpa.free(lock_path);
            replay_lock = try store.FileLock.acquire(io, lock_path);

            if (Io.Dir.cwd().readFileAlloc(io, rp, gpa, .limited(caisson.broker.PopReplayCache.MAX_WIRE_LEN + 64))) |raw_replay| {
                defer gpa.free(raw_replay);
                try caisson.broker.PopReplayCache.decode(raw_replay, pop_replay);
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }
        }

        const now = store.nowUnix(io);
        _ = rev_store.pruneExpired(now);

        final_err = if (caisson.broker.prepareAuthorizedRequest(
            cap_bytes,
            rev_store,
            access_cache,
            lease_store,
            pop_replay,
            &sk,
            policy,
            now,
            method,
            url,
            ips[0..ip_count],
            headers[0..hdr_count],
            pop_proof,
            out_wire,
            &audit_ev,
            &plan,
        )) |_| null else |err| err;

        if (final_err == null and plan.action == .needs_oauth_refresh) {
            // Fail closed: single-shot CLI proxy does not execute OAuth refresh flows.
            audit_ev.decision = .deny_invalid;
            final_err = error.OAuthRefreshUnsupported;
        }

        if (final_err == null and !dry_run) {
            if (active_replay_path) |rp| {
                const replay_wire = try gpa.alloc(u8, caisson.broker.PopReplayCache.MAX_WIRE_LEN);
                defer gpa.free(replay_wire);
                const encoded = try pop_replay.encode(replay_wire);
                try store.writeAtomicFile(gpa, io, rp, encoded, true);
            }
        }
    }

    if (final_err == null and !dry_run) {
        const outbound_wire = try appendConnectionClose(out_wire, plan.wire_len);
        const status_code = forwardAuthorizedRequest(
            gpa,
            io,
            &plan,
            ips[0..ip_count],
            outbound_wire,
            stdout,
        ) catch |err| {
            audit_ev.decision = .deny_invalid;
            var err_line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
            if (audit_ev.formatNdjsonLine(&err_line_buf)) |err_ndjson| {
                if (audit_path) |ap| {
                    store.appendAuditLine(io, ap, err_ndjson) catch {};
                }
            } else |_| {}
            return err;
        };
        audit_ev.status_code = status_code;
        var line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
        const ndjson = try audit_ev.formatNdjsonLine(&line_buf);
        if (audit_path) |ap| {
            try store.appendAuditLine(io, ap, ndjson);
        }
        return;
    }

    var line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
    const ndjson = try audit_ev.formatNdjsonLine(&line_buf);
    if (audit_path) |ap| {
        try store.appendAuditLine(io, ap, ndjson);
    }

    // Secret-blind dry-run / denial output: never print out_wire credential bytes.
    try stdout.writeAll(ndjson);
    try stdout.flush();

    if (final_err) |err| return err;
}

test "proxy forwards authorized HTTP request over loopback and honors --dry-run" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x33);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "broker_id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    var rec_buf: [2048]u8 = undefined;
    const rec_str = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);

    const sec_path = try std.fs.path.join(gpa, &.{ tmp_path, "token.txt" });
    defer gpa.free(sec_path);
    try store.writeAtomicFile(gpa, io, sec_path, "tok_live_42\n", true);

    const cap_path = try std.fs.path.join(gpa, &.{ tmp_path, "cap.csn1" });
    defer gpa.free(cap_path);
    const audit_path = try std.fs.path.join(gpa, &.{ tmp_path, "audit.ndjson" });
    defer gpa.free(audit_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    var err_buf: [1024]u8 = undefined;
    var err_writer = Io.Writer.fixed(&err_buf);

    // Grant requires --path.
    try std.testing.expectError(
        error.MissingAllowedPath,
        cmd_capsule.runGrant(gpa, io, &env_map, &.{ "caisson", "grant", "-r", rec_str, "--runner", "r1", "--host", "127.0.0.1", "-i", sec_path, "-o", cap_path }, &err_writer),
    );

    try cmd_capsule.runGrant(gpa, io, &env_map, &.{ "caisson", "grant", "-r", rec_str, "--runner", "r1", "--host", "127.0.0.1", "--path", "/v1/", "-i", sec_path, "-o", cap_path }, &err_writer);

    // Bind a loopback TCP server on an ephemeral port.
    const listen_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{});
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/v1/ping", .{port});
    defer gpa.free(url);

    // 1. --dry-run emits NDJSON audit line without connecting.
    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--dry-run",
        "--audit-log",               audit_path,
    }, &out_writer);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "\"decision\":\"allow\"") != null);

    // 2. Live proxy connects, injects Authorization: Bearer tok_live_42, and returns upstream response.
    const ServerCtx = struct {
        srv: *Io.net.Server,
        io: Io,
        saw_bearer: bool = false,
        saw_conn_close: bool = false,

        fn run(ctx: *@This()) void {
            const conn = ctx.srv.accept(ctx.io) catch return;
            defer conn.close(ctx.io);
            var rbuf: [2048]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = conn.reader(ctx.io, &rbuf);
            var w = conn.writer(ctx.io, &wbuf);
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch break;
                if (std.mem.eql(u8, line, "Authorization: Bearer tok_live_42\r\n")) {
                    ctx.saw_bearer = true;
                }
                if (std.mem.eql(u8, line, "Connection: close\r\n")) {
                    ctx.saw_conn_close = true;
                }
                if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
            }
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong") catch {};
            w.interface.flush() catch {};
        }
    };
    var sctx: ServerCtx = .{ .srv = &server, .io = io };
    var srv_thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

    out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--audit-log",
        audit_path,
    }, &out_writer);
    srv_thread.join();

    try std.testing.expect(sctx.saw_bearer);
    try std.testing.expect(sctx.saw_conn_close);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "HTTP/1.1 200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "pong"));

    // Both dry-run and live proxy appended to audit_path.
    const audit_bytes = try Io.Dir.cwd().readFileAlloc(io, audit_path, gpa, .limited(64 * 1024));
    defer gpa.free(audit_bytes);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"status\":200") != null);
}

test "proxy relays a 302 or 307 to another host without following it or sending the credential on" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x35);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);
    var id_buf: [256]u8 = undefined;
    const id_path = try std.fs.path.join(arena, &.{ tmp_path, "id.txt" });
    try store.writeAtomicFile(gpa, io, id_path, try caisson.bech32.encodePqIdentity(&sk, &id_buf), true);
    var rec_buf: [2048]u8 = undefined;
    const recipient = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);
    const token_path = try std.fs.path.join(arena, &.{ tmp_path, "token.txt" });
    try store.writeAtomicFile(gpa, io, token_path, "hf_gated_token", true);
    const cap_path = try std.fs.path.join(arena, &.{ tmp_path, "cap.csn1" });

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    var err_buf: [256]u8 = undefined;
    var err_writer = Io.Writer.fixed(&err_buf);
    try cmd_capsule.runGrant(gpa, io, &env_map, &.{
        "caisson", "grant",     "-r",     recipient, "--runner", "r1",
        "--host",  "127.0.0.1", "--path", "/org/",   "-i",       token_path,
        "-o",      cap_path,
    }, &err_writer);

    const any_port: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var hub = try any_port.listen(io, .{});
    defer hub.deinit(io);
    var cdn = try any_port.listen(io, .{});
    defer cdn.deinit(io);
    const cdn_port = cdn.socket.address.getPort();

    // Answers every request, repeating the last reply, until `stop` connects. It never waits for
    // an exact number of requests, so a proxy that sends too many or too few cannot hang the test.
    const Server = struct {
        srv: *Io.net.Server,
        io: Io,
        replies: []const []const u8,
        requests: usize = 0,
        with_token: usize = 0,

        const STOP_LINE = "STOP\r\n";

        fn run(ctx: *@This()) void {
            while (true) {
                const conn = ctx.srv.accept(ctx.io) catch return;
                defer conn.close(ctx.io);
                var rbuf: [2048]u8 = undefined;
                var r = conn.reader(ctx.io, &rbuf);
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch break;
                    if (std.mem.eql(u8, line, STOP_LINE)) return;
                    if (std.mem.indexOf(u8, line, "hf_gated_token") != null) ctx.with_token += 1;
                    if (std.mem.eql(u8, line, "\r\n")) break;
                }
                var wbuf: [512]u8 = undefined;
                var w = conn.writer(ctx.io, &wbuf);
                w.interface.writeAll(ctx.replies[@min(ctx.requests, ctx.replies.len - 1)]) catch {};
                w.interface.flush() catch {};
                ctx.requests += 1;
            }
        }

        /// Connections are accepted in order, so every earlier request is counted first.
        fn stop(ctx: *@This(), thread: std.Thread) !void {
            const addr: Io.net.IpAddress = .{ .ip4 = .loopback(ctx.srv.socket.address.getPort()) };
            const conn = try addr.connect(ctx.io, .{ .mode = .stream });
            defer conn.close(ctx.io);
            var w = conn.writer(ctx.io, &.{});
            try w.interface.writeAll(STOP_LINE);
            try w.interface.flush();
            thread.join();
        }
    };

    var replies: [2][]const u8 = undefined;
    for (&replies, [_][]const u8{ "302 Found", "307 Temporary Redirect" }) |*reply, status| {
        reply.* = try std.fmt.allocPrint(
            arena,
            "HTTP/1.1 {s}\r\nLocation: http://127.0.0.1:{d}/blob?sig=presigned\r\nContent-Length: 0\r\n\r\n",
            .{ status, cdn_port },
        );
    }
    const url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/org/model/weights", .{hub.socket.address.getPort()});
    var hub_ctx: Server = .{ .srv = &hub, .io = io, .replies = &replies };
    const hub_thread = try std.Thread.spawn(.{}, Server.run, .{&hub_ctx});
    var cdn_ctx: Server = .{ .srv = &cdn, .io = io, .replies = &.{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"} };
    const cdn_thread = try std.Thread.spawn(.{}, Server.run, .{&cdn_ctx});

    var results: [2]anyerror!void = undefined;
    var outputs: [2][1024]u8 = undefined;
    var writers: [2]Io.Writer = undefined;
    for (&results, &outputs, &writers) |*result, *buf, *w| {
        w.* = .fixed(buf);
        result.* = runProxy(gpa, io, &env_map, &.{
            "caisson",          "proxy",        "--capsule",                 cap_path, "-k", id_path, "--url", url,
            "--allow-loopback", "--allow-http", "--allow-non-default-ports",
        }, w);
    }
    try hub_ctx.stop(hub_thread);
    try cdn_ctx.stop(cdn_thread);

    try std.testing.expectEqual(@as(usize, 0), cdn_ctx.requests);
    for (results, replies, &writers) |result, reply, *w| {
        try result;
        try std.testing.expectEqualStrings(reply, w.buffered());
    }
    try std.testing.expectEqual(@as(usize, 2), hub_ctx.requests);
    try std.testing.expectEqual(@as(usize, 2), hub_ctx.with_token);
}

test "proxy CLI parsers validate IPs and headers" {
    const v4 = try parseIpAddr("142.250.190.78");
    try std.testing.expectEqual(caisson.broker.IpAddr{ .v4 = .{ 142, 250, 190, 78 } }, v4);
    const v6 = try parseIpAddr("2606:4700::1111");
    try std.testing.expect(v6 == .v6);
    try std.testing.expectError(error.InvalidIp, parseIpAddr("not-an-ip"));

    const hdr = try parseHeaderFlag("Accept: application/json");
    try std.testing.expectEqualStrings("Accept", hdr.name);
    try std.testing.expectEqualStrings("application/json", hdr.value);
    try std.testing.expectError(error.InvalidHeader, parseHeaderFlag("MalformedHeader"));
}

test "proxy persists PoP replay cache across invocations and enforces single-use under concurrency" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x44);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "broker_id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    var rec_buf: [2048]u8 = undefined;
    const rec_str = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);

    const sec_path = try std.fs.path.join(gpa, &.{ tmp_path, "token.txt" });
    defer gpa.free(sec_path);
    try store.writeAtomicFile(gpa, io, sec_path, "tok_pop_secret\n", true);

    const pop_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x55)) catch unreachable;
    const pop_pk_hex = std.fmt.bytesToHex(pop_kp.public_key.bytes, .lower);

    const cap_path = try std.fs.path.join(gpa, &.{ tmp_path, "pop_cap.csn1" });
    defer gpa.free(cap_path);
    const replay_path = try std.fs.path.join(gpa, &.{ tmp_path, "pop_replay.bin" });
    defer gpa.free(replay_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    var err_buf: [1024]u8 = undefined;
    var err_writer = Io.Writer.fixed(&err_buf);
    try cmd_capsule.runGrant(gpa, io, &env_map, &.{
        "caisson",  "grant",
        "-r",       rec_str,
        "--runner", "r-pop",
        "--host",   "127.0.0.1",
        "--path",   "/v1/",
        "--pop-pk", &pop_pk_hex,
        "-i",       sec_path,
        "-o",       cap_path,
    }, &err_writer);

    // Bind a loopback TCP server accepting exactly 2 live forwarded requests.
    const listen_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{});
    defer server.deinit(io);
    const port = server.socket.address.getPort();
    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/v1/items", .{port});
    defer gpa.free(url);

    const ServerCtx = struct {
        srv: *Io.net.Server,
        io: Io,
        expected: usize,
        handled: usize = 0,

        fn run(ctx: *@This()) void {
            while (ctx.handled < ctx.expected) {
                const conn = ctx.srv.accept(ctx.io) catch return;
                defer conn.close(ctx.io);
                var rbuf: [2048]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = conn.reader(ctx.io, &rbuf);
                var w = conn.writer(ctx.io, &wbuf);
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch break;
                    if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
                }
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
                w.interface.flush() catch {};
                ctx.handled += 1;
            }
        }
    };
    var sctx: ServerCtx = .{ .srv = &server, .io = io, .expected = 2 };
    var srv_thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer srv_thread.join();

    // Read capsule header to get capsule_id for signing broker PoP digests.
    const cap_bytes = try Io.Dir.cwd().readFileAlloc(io, cap_path, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
    defer gpa.free(cap_bytes);
    var hdr: caisson.capsule.CapsuleHeader = .{};
    _ = try caisson.capsule.peekHeader(cap_bytes, &hdr);

    const now = store.nowUnix(io);
    var ts_buf: [32]u8 = undefined;
    const ts_str = try std.fmt.bufPrint(&ts_buf, "{d}", .{now});

    // Helper to sign a PoP proof for GET http://127.0.0.1:<port>/v1/items.
    const signProof = struct {
        fn call(
            kp: std.crypto.sign.Ed25519.KeyPair,
            capsule_id: *const caisson.revocation.CapsuleId,
            p: u16,
            ts: u64,
            nonce: [caisson.capsule.POP_NONCE_LEN]u8,
        ) [caisson.capsule.POP_SIG_LEN * 2]u8 {
            var digest: [32]u8 = undefined;
            caisson.broker.computeBrokerPopDigest(
                capsule_id,
                "GET",
                false,
                "127.0.0.1",
                p,
                "/v1/items",
                "",
                ts,
                &nonce,
                &digest,
            );
            const sig = kp.sign(&digest, null) catch unreachable;
            return std.fmt.bytesToHex(sig.toBytes(), .lower);
        }
    }.call;

    // 1. --dry-run does not consume proof #1; the subsequent live request succeeds,
    //    and replaying proof #1 on a second live request fails closed with PopReplay.
    const n1: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x11);
    const n1_hex = std.fmt.bytesToHex(n1, .lower);
    const s1_hex = signProof(pop_kp, &hdr.capsule_id, port, now, n1);

    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--pop-ts",
        ts_str,                      "--pop-nonce",
        &n1_hex,                     "--pop-sig",
        &s1_hex,                     "--pop-replay",
        replay_path,                 "--dry-run",
    }, &out_writer);

    out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--pop-ts",
        ts_str,                      "--pop-nonce",
        &n1_hex,                     "--pop-sig",
        &s1_hex,                     "--pop-replay",
        replay_path,
    }, &out_writer);
    try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "ok"));

    out_writer = Io.Writer.fixed(&out_buf);
    try std.testing.expectError(
        error.PopReplay,
        runProxy(gpa, io, &env_map, &.{
            "caisson",                   "proxy",
            "--capsule",                 cap_path,
            "-k",                        id_path,
            "--url",                     url,
            "--allow-loopback",          "--allow-http",
            "--allow-non-default-ports", "--pop-ts",
            ts_str,                      "--pop-nonce",
            &n1_hex,                     "--pop-sig",
            &s1_hex,                     "--pop-replay",
            replay_path,
        }, &out_writer),
    );

    // 2. Stale timestamp outside skew window fails closed with InvalidPop.
    const stale_ts = if (now > 300) now - 300 else 0;
    var stale_ts_buf: [32]u8 = undefined;
    const stale_ts_str = try std.fmt.bufPrint(&stale_ts_buf, "{d}", .{stale_ts});
    const n_stale: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x12);
    const n_stale_hex = std.fmt.bytesToHex(n_stale, .lower);
    const s_stale_hex = signProof(pop_kp, &hdr.capsule_id, port, stale_ts, n_stale);
    out_writer = Io.Writer.fixed(&out_buf);
    try std.testing.expectError(
        error.InvalidPop,
        runProxy(gpa, io, &env_map, &.{
            "caisson",                   "proxy",
            "--capsule",                 cap_path,
            "-k",                        id_path,
            "--url",                     url,
            "--allow-loopback",          "--allow-http",
            "--allow-non-default-ports", "--pop-ts",
            stale_ts_str,                "--pop-nonce",
            &n_stale_hex,                "--pop-sig",
            &s_stale_hex,                "--pop-replay",
            replay_path,
        }, &out_writer),
    );

    // 3. Concurrent live requests presenting the same fresh proof #2: exactly 1 succeeds, 1 fails with PopReplay.
    const n2: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x22);
    const n2_hex = std.fmt.bytesToHex(n2, .lower);
    const s2_hex = signProof(pop_kp, &hdr.capsule_id, port, now, n2);

    const WorkerCtx = struct {
        gpa: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        args: []const []const u8,
        result: ?anyerror = null,
        succeeded: bool = false,

        fn run(ctx: *@This()) void {
            var wbuf: [4096]u8 = undefined;
            var w = Io.Writer.fixed(&wbuf);
            if (runProxy(ctx.gpa, ctx.io, ctx.env_map, ctx.args, &w)) |_| {
                ctx.succeeded = true;
            } else |err| {
                ctx.result = err;
            }
        }
    };
    const race_args = [_][]const u8{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--pop-ts",
        ts_str,                      "--pop-nonce",
        &n2_hex,                     "--pop-sig",
        &s2_hex,                     "--pop-replay",
        replay_path,
    };
    var w1: WorkerCtx = .{ .gpa = gpa, .io = io, .env_map = &env_map, .args = &race_args };
    var w2: WorkerCtx = .{ .gpa = gpa, .io = io, .env_map = &env_map, .args = &race_args };
    var t1 = try std.Thread.spawn(.{}, WorkerCtx.run, .{&w1});
    var t2 = try std.Thread.spawn(.{}, WorkerCtx.run, .{&w2});
    t1.join();
    t2.join();

    const ok_count: usize = @as(usize, @intFromBool(w1.succeeded)) + @as(usize, @intFromBool(w2.succeeded));
    try std.testing.expectEqual(@as(usize, 1), ok_count);
    const loser_err = if (!w1.succeeded) w1.result else w2.result;
    try std.testing.expectEqual(@as(?anyerror, error.PopReplay), loser_err);

    // 4. Corrupted replay store fails closed with InvalidFormat.
    try store.writeAtomicFile(gpa, io, replay_path, "corrupt-bytes", true);
    const n3: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x33);
    const n3_hex = std.fmt.bytesToHex(n3, .lower);
    const s3_hex = signProof(pop_kp, &hdr.capsule_id, port, now, n3);
    out_writer = Io.Writer.fixed(&out_buf);
    try std.testing.expectError(
        error.InvalidFormat,
        runProxy(gpa, io, &env_map, &.{
            "caisson",                   "proxy",
            "--capsule",                 cap_path,
            "-k",                        id_path,
            "--url",                     url,
            "--allow-loopback",          "--allow-http",
            "--allow-non-default-ports", "--pop-ts",
            ts_str,                      "--pop-nonce",
            &n3_hex,                     "--pop-sig",
            &s3_hex,                     "--pop-replay",
            replay_path,
        }, &out_writer),
    );
}
