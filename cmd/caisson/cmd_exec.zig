const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const store = @import("vault_store.zig");
const win_platform = @import("win_platform.zig");

pub const MAX_BROKER_REQ_BYTES: usize = 64 * 1024;
pub const MAX_BROKER_RESP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_GIT_CRED_INPUT_BYTES: usize = 8 * 1024;
pub const MAX_GIT_CRED_FIELD_LEN: usize = 256;
pub const MAX_EXEC_MANIFEST_BYTES: usize = caisson.lease.MAX_MANIFEST_BYTES;

pub const ExecArgs = struct {
    manifest_path: []const u8,
    vault_dir: []const u8,
    identity_path: ?[]const u8 = null,
    passphrase_env: ?[]const u8 = null,
    revocations_path: ?[]const u8 = null,
    broker_upstream: ?[]const u8 = null,
    child_argv: []const []const u8,
};

/// Parses:
/// `caisson exec --manifest <file> --dir <vault-dir> [-k <id>] [--passphrase-env <ENV>] [--revocations <rev.bin>] [--broker-upstream <127.0.0.1:port>] -- <cmd> [args...]`
pub fn parseExecArgs(args: []const []const u8) !ExecArgs {
    var manifest_path: ?[]const u8 = null;
    var vault_dir: ?[]const u8 = null;
    var identity_path: ?[]const u8 = null;
    var passphrase_env: ?[]const u8 = null;
    var revocations_path: ?[]const u8 = null;
    var broker_upstream: ?[]const u8 = null;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--manifest") or std.mem.eql(u8, arg, "-m")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            manifest_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--passphrase-env")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            passphrase_env = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--revocations")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            revocations_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--broker-upstream")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            broker_upstream = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--")) {
            i += 1;
            break;
        } else {
            return error.UnknownFlag;
        }
    }

    if (i >= args.len) return error.MissingCommand;
    if (args[i].len == 0 or std.mem.indexOfScalar(u8, args[i], 0) != null) return error.InvalidCommand;

    return .{
        .manifest_path = manifest_path orelse return error.MissingManifest,
        .vault_dir = vault_dir orelse return error.MissingVaultDir,
        .identity_path = identity_path,
        .passphrase_env = passphrase_env,
        .revocations_path = revocations_path,
        .broker_upstream = broker_upstream,
        .child_argv = args[i..],
    };
}

pub const GitCredentialRequest = struct {
    host: [caisson.lease.MAX_ORIGIN_LEN]u8 = @splat(0),
    host_len: u8 = 0,
    username: [MAX_GIT_CRED_FIELD_LEN]u8 = @splat(0),
    username_len: u16 = 0,

    pub fn hostSlice(self: *const GitCredentialRequest) []const u8 {
        return self.host[0..@min(self.host_len, caisson.lease.MAX_ORIGIN_LEN)];
    }

    pub fn usernameSlice(self: *const GitCredentialRequest) []const u8 {
        return self.username[0..@min(self.username_len, MAX_GIT_CRED_FIELD_LEN)];
    }
};

fn containsCtlOrLineBreak(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

/// Parses Git's `git-credential` line-oriented stdin request.
/// Enforces `protocol=https` and strictly normalizes `host` via `caisson.lease.normalizeOrigin`.
pub fn parseGitCredentialRequest(input: []const u8) !GitCredentialRequest {
    var req: GitCredentialRequest = .{};
    var saw_https = false;
    var saw_host = false;

    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |raw_line| {
        const line = if (std.mem.endsWith(u8, raw_line, "\r")) raw_line[0 .. raw_line.len - 1] else raw_line;
        if (line.len == 0) break;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidCredentialRequest;
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (containsCtlOrLineBreak(key) or containsCtlOrLineBreak(val)) {
            return error.InvalidCredentialRequest;
        }
        if (std.mem.eql(u8, key, "protocol")) {
            if (!std.mem.eql(u8, val, "https")) return error.UnsupportedProtocol;
            saw_https = true;
        } else if (std.mem.eql(u8, key, "host")) {
            const nlen = caisson.lease.normalizeOrigin(val, &req.host) catch return error.InvalidOrigin;
            req.host_len = @intCast(nlen);
            saw_host = true;
        } else if (std.mem.eql(u8, key, "username")) {
            if (val.len > MAX_GIT_CRED_FIELD_LEN) return error.FieldTooLong;
            @memcpy(req.username[0..val.len], val);
            req.username_len = @intCast(val.len);
        }
    }

    if (!saw_https) return error.UnsupportedProtocol;
    if (!saw_host or req.host_len == 0) return error.MissingHost;
    return req;
}

/// Formats Git's `git-credential` stdout response while rejecting control characters
/// or line breaks in username/password to prevent credential protocol injection.
pub fn formatGitCredentialResponse(
    req: *const GitCredentialRequest,
    username: []const u8,
    password: []const u8,
    out: []u8,
) ![]const u8 {
    if (req.host_len == 0) return error.MissingHost;
    if (username.len == 0 or password.len == 0) return error.InvalidCredentialResponse;
    if (containsCtlOrLineBreak(username) or containsCtlOrLineBreak(password)) {
        return error.InvalidCredentialResponse;
    }
    return std.fmt.bufPrint(
        out,
        "protocol=https\nhost={s}\nusername={s}\npassword={s}\n\n",
        .{ req.hostSlice(), username, password },
    ) catch return error.OutputTooSmall;
}

/// Parses an Ed25519 32-byte signing seed stored in a vault `ssh_key` record as
/// either 64 ASCII hex chars or raw 32 bytes.
pub fn parseSigningSeed(raw: []const u8, seed_out: *caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN)) !void {
    seed_out.deinit();
    errdefer seed_out.deinit();
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == caisson.ssh_agent.ED25519_SEED_LEN * 2) {
        _ = std.fmt.hexToBytes(seed_out.asMutSlice(), trimmed) catch return error.InvalidSigningKey;
        return;
    }
    if (raw.len == caisson.ssh_agent.ED25519_SEED_LEN) {
        seed_out.copyFrom(raw[0..caisson.ssh_agent.ED25519_SEED_LEN]);
        return;
    }
    return error.InvalidSigningKey;
}

/// Loads either a plain `AGE-SECRET-KEY-PQ-1...` identity or a `CSK1` Argon2id-wrapped
/// identity file (using `--passphrase-env <ENV>`).
pub fn loadMasterIdentity(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    flag_path: ?[]const u8,
    passphrase_env: ?[]const u8,
    sk_out: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
) !void {
    sk_out.deinit();
    errdefer sk_out.deinit();

    const owned_path: ?[]u8 = if (flag_path == null) blk: {
        const cred_dir = env_map.get("CREDENTIALS_DIRECTORY") orelse return error.MissingIdentity;
        if (cred_dir.len == 0) return error.MissingIdentity;
        break :blk try std.fs.path.join(gpa, &.{ cred_dir, "identity" });
    } else null;
    defer if (owned_path) |p| gpa.free(p);

    const path = flag_path orelse owned_path.?;
    const raw = try store.readFileBoundedWiping(gpa, io, path, 64 * 1024);
    defer {
        caisson.wipe.slice(raw);
        gpa.free(raw);
    }

    if (raw.len >= caisson.session.IDENTITY_WIRE_MAGIC.len and
        std.mem.eql(u8, raw[0..caisson.session.IDENTITY_WIRE_MAGIC.len], caisson.session.IDENTITY_WIRE_MAGIC))
    {
        const env_key = passphrase_env orelse return error.MissingPassphraseEnv;
        const pass = env_map.get(env_key) orelse return error.MissingPassphraseEnv;
        if (pass.len == 0) return error.EmptyPassphrase;
        try caisson.session.unwrapIdentity(gpa, io, raw, pass, sk_out);
        return;
    }

    try store.parseIdentityText(raw, sk_out);
}

pub const BrokerSecretEntry = struct {
    active: bool = false,
    lease_id: [caisson.lease.LEASE_ID_LEN]u8 = @splat(0),
    secret: caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN) = .{},

    pub fn deinit(self: *BrokerSecretEntry) void {
        self.active = false;
        caisson.wipe.array(caisson.lease.LEASE_ID_LEN, &self.lease_id);
        self.secret.deinit();
    }
};

pub const BrokerSecretMap = struct {
    entries: [caisson.lease.MAX_LEASES]BrokerSecretEntry = @splat(.{}),

    pub fn deinit(self: *BrokerSecretMap) void {
        for (&self.entries) |*e| e.deinit();
    }

    pub fn put(self: *BrokerSecretMap, lease_id: *const [caisson.lease.LEASE_ID_LEN]u8, secret: []const u8) !void {
        for (&self.entries) |*e| {
            if (!e.active) {
                e.lease_id = lease_id.*;
                try e.secret.set(secret);
                e.active = true;
                return;
            }
        }
        return error.StoreFull;
    }

    pub fn get(self: *const BrokerSecretMap, lease_id: *const [caisson.lease.LEASE_ID_LEN]u8) ?[]const u8 {
        var found: ?[]const u8 = null;
        for (&self.entries) |*e| {
            const eq = std.crypto.timing_safe.eql([caisson.lease.LEASE_ID_LEN]u8, e.lease_id, lease_id.*);
            if (e.active and eq) {
                found = e.secret.slice();
            }
        }
        return found;
    }
};

pub const RewrittenRequest = struct {
    target_origin: [caisson.lease.MAX_ORIGIN_LEN]u8 = @splat(0),
    target_origin_len: u8 = 0,
    wire_len: usize = 0,
    substituted_count: usize = 0,

    pub fn targetOriginSlice(self: *const RewrittenRequest) []const u8 {
        return self.target_origin[0..@min(self.target_origin_len, caisson.lease.MAX_ORIGIN_LEN)];
    }
};

fn isLowerHex(s: []const u8) bool {
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

/// Validates and rewrites an incoming loopback HTTP/1.1 request:
/// - Resolves target origin from `X-Caisson-Origin` (falling back to `Host`).
/// - Substitutes any `caisson_ph_<32 hex>` placeholder tokens in headers ONLY when
///   bound to `target_origin` and unexpired in `leases`.
/// - Fails closed (`error.OriginMismatch` / `error.LeaseNotFound` / `error.LeaseExpired`)
///   on any unknown, expired, or origin-mismatched placeholder.
/// - Rewrites `Host: <target_origin>`, strips `X-Caisson-Origin` / `Connection`, and
///   appends `Connection: close`.
pub fn rewriteBrokeredHttpRequest(
    raw_req: []const u8,
    leases: *const caisson.lease.LeaseTable,
    secrets: *const BrokerSecretMap,
    now_unix: u64,
    out_buf: []u8,
) !RewrittenRequest {
    const head_end = std.mem.indexOf(u8, raw_req, "\r\n\r\n") orelse return error.InvalidHttpRequest;
    const head = raw_req[0..head_end];
    const body = raw_req[head_end + 4 ..];

    const first_crlf = std.mem.indexOf(u8, head, "\r\n") orelse return error.InvalidHttpRequest;
    const req_line = head[0..first_crlf];
    if (req_line.len == 0 or std.mem.indexOf(u8, req_line, " HTTP/1.") == null) {
        return error.InvalidHttpRequest;
    }

    // First pass: extract X-Caisson-Origin (preferred) or Host.
    var x_origin: ?[]const u8 = null;
    var host_hdr: ?[]const u8 = null;
    {
        var it = std.mem.splitSequence(u8, head[first_crlf + 2 ..], "\r\n");
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHttpRequest;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "x-caisson-origin")) {
                if (x_origin != null) return error.InvalidHttpRequest;
                x_origin = val;
            } else if (std.ascii.eqlIgnoreCase(name, "host")) {
                if (host_hdr != null) return error.InvalidHttpRequest;
                host_hdr = val;
            }
        }
    }

    const raw_origin = x_origin orelse host_hdr orelse return error.MissingOrigin;
    var result: RewrittenRequest = .{};
    const norm_len = try caisson.lease.normalizeOrigin(raw_origin, &result.target_origin);
    result.target_origin_len = @intCast(norm_len);
    const target_origin = result.targetOriginSlice();

    var pos: usize = 0;
    const appendSlice = struct {
        fn run(dst: []u8, p: *usize, src: []const u8) !void {
            if (p.* + src.len > dst.len) return error.OutputTooSmall;
            @memcpy(dst[p.*..][0..src.len], src);
            p.* += src.len;
        }
    }.run;

    // Request line + rewritten Host header
    try appendSlice(out_buf, &pos, req_line);
    try appendSlice(out_buf, &pos, "\r\nHost: ");
    try appendSlice(out_buf, &pos, target_origin);
    try appendSlice(out_buf, &pos, "\r\n");

    // Second pass: copy headers, stripping hop-by-hop/origin headers and substituting placeholders.
    var it = std.mem.splitSequence(u8, head[first_crlf + 2 ..], "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHttpRequest;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(name, "host") or
            std.ascii.eqlIgnoreCase(name, "x-caisson-origin") or
            std.ascii.eqlIgnoreCase(name, "connection") or
            std.ascii.eqlIgnoreCase(name, "proxy-connection"))
        {
            continue;
        }

        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        try appendSlice(out_buf, &pos, name);
        try appendSlice(out_buf, &pos, ": ");

        var cursor: usize = 0;
        while (cursor < val.len) {
            const next_ph = std.mem.indexOfPos(u8, val, cursor, caisson.lease.PLACEHOLDER_PREFIX);
            if (next_ph) |ph_idx| {
                try appendSlice(out_buf, &pos, val[cursor..ph_idx]);
                if (ph_idx + caisson.lease.PLACEHOLDER_LEN > val.len) {
                    return error.LeaseNotFound;
                }
                const ph = val[ph_idx..][0..caisson.lease.PLACEHOLDER_LEN];
                if (!isLowerHex(ph[caisson.lease.PLACEHOLDER_PREFIX.len..])) {
                    return error.LeaseNotFound;
                }
                var info = try leases.resolveBrokeredPlaceholder(ph, target_origin, now_unix);
                defer info.deinit();
                const secret = secrets.get(&info.lease_id) orelse return error.LeaseNotFound;
                if (containsCtlOrLineBreak(secret)) return error.InvalidHttpRequest;
                try appendSlice(out_buf, &pos, secret);
                result.substituted_count += 1;
                cursor = ph_idx + caisson.lease.PLACEHOLDER_LEN;
            } else {
                try appendSlice(out_buf, &pos, val[cursor..]);
                break;
            }
        }
        try appendSlice(out_buf, &pos, "\r\n");
    }

    try appendSlice(out_buf, &pos, "Connection: close\r\n\r\n");
    try appendSlice(out_buf, &pos, body);
    result.wire_len = pos;
    return result;
}

fn parseHostPort(raw: []const u8, default_port: u16) !struct { host: []const u8, port: u16 } {
    if (std.mem.indexOfScalar(u8, raw, ':')) |colon| {
        const port = std.fmt.parseInt(u16, raw[colon + 1 ..], 10) catch return error.InvalidOrigin;
        if (port == 0) return error.InvalidOrigin;
        return .{ .host = raw[0..colon], .port = port };
    }
    return .{ .host = raw, .port = default_port };
}

fn parseIpv4Literal(host: []const u8) ?[4]u8 {
    var parts: [4]u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (count >= 4 or seg.len == 0 or seg.len > 3) return null;
        parts[count] = std.fmt.parseInt(u8, seg, 10) catch return null;
        count += 1;
    }
    return if (count == 4) parts else null;
}

const LoopbackBroker = struct {
    gpa: std.mem.Allocator,
    io: Io,
    server: Io.net.Server,
    port: u16,
    leases: *const caisson.lease.LeaseTable,
    secrets: *const BrokerSecretMap,
    upstream_override: ?[]const u8,
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn start(
        gpa: std.mem.Allocator,
        io: Io,
        leases: *const caisson.lease.LeaseTable,
        secrets: *const BrokerSecretMap,
        upstream_override: ?[]const u8,
    ) !*LoopbackBroker {
        const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var server = try addr.listen(io, .{ .reuse_address = true });
        errdefer server.deinit(io);

        const bound_port = server.socket.address.getPort();
        const self = try gpa.create(LoopbackBroker);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .server = server,
            .port = bound_port,
            .leases = leases,
            .secrets = secrets,
            .upstream_override = upstream_override,
        };
        errdefer gpa.destroy(self);
        self.thread = try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    fn stopAndDestroy(self: *LoopbackBroker) void {
        self.stop.store(true, .release);
        // Wake blocking accept() via a self-connect on loopback.
        const wake_addr: Io.net.IpAddress = .{ .ip4 = .loopback(self.port) };
        if (wake_addr.connect(self.io, .{ .mode = .stream })) |s| {
            s.close(self.io);
        } else |_| {}
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.server.deinit(self.io);
        self.gpa.destroy(self);
    }

    fn serveLoop(self: *LoopbackBroker) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.server.accept(self.io) catch break;
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) break;
            self.handleConnection(stream);
        }
    }

    fn writeHttpError(self: *LoopbackBroker, stream: Io.net.Stream, status_line: []const u8) void {
        var wbuf: [256]u8 = undefined;
        var w = stream.writer(self.io, &wbuf);
        w.interface.print("HTTP/1.1 {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{status_line}) catch {};
        w.interface.flush() catch {};
    }

    fn handleConnection(self: *LoopbackBroker, stream: Io.net.Stream) void {
        const req_buf = self.gpa.alloc(u8, MAX_BROKER_REQ_BYTES) catch return;
        defer {
            caisson.wipe.slice(req_buf);
            self.gpa.free(req_buf);
        }

        var read_scratch: [4096]u8 = undefined;
        defer caisson.wipe.array(read_scratch.len, &read_scratch);
        var r = stream.reader(self.io, &read_scratch);

        var total: usize = 0;
        var head_end: ?usize = null;
        var content_len: usize = 0;
        while (total < req_buf.len) {
            const line = r.interface.takeDelimiterInclusive('\n') catch break;
            if (total + line.len > req_buf.len) {
                self.writeHttpError(stream, "413 Payload Too Large");
                return;
            }
            @memcpy(req_buf[total..][0..line.len], line);
            total += line.len;
            if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) {
                head_end = total;
                break;
            }
            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const name = std.mem.trim(u8, line[0..colon], " \t");
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t\r\n");
                    content_len = std.fmt.parseInt(usize, val, 10) catch {
                        self.writeHttpError(stream, "400 Bad Request");
                        return;
                    };
                }
            }
        }
        if (head_end == null) {
            self.writeHttpError(stream, "400 Bad Request");
            return;
        }
        if (content_len > 0) {
            if (total + content_len > req_buf.len) {
                self.writeHttpError(stream, "413 Payload Too Large");
                return;
            }
            var body_read: usize = 0;
            while (body_read < content_len) {
                const n = r.interface.readSliceShort(req_buf[total + body_read .. total + content_len]) catch break;
                if (n == 0) break;
                body_read += n;
            }
            if (body_read < content_len) {
                self.writeHttpError(stream, "400 Bad Request");
                return;
            }
            total += content_len;
        }

        const wire_buf = self.gpa.alloc(u8, MAX_BROKER_REQ_BYTES + 4096) catch {
            self.writeHttpError(stream, "500 Internal Server Error");
            return;
        };
        defer {
            caisson.wipe.slice(wire_buf);
            self.gpa.free(wire_buf);
        }

        const rewritten = rewriteBrokeredHttpRequest(
            req_buf[0..total],
            self.leases,
            self.secrets,
            store.nowUnix(self.io),
            wire_buf,
        ) catch {
            self.writeHttpError(stream, "403 Forbidden");
            return;
        };

        self.forwardUpstream(
            rewritten.targetOriginSlice(),
            wire_buf[0..rewritten.wire_len],
            stream,
        ) catch {
            self.writeHttpError(stream, "502 Bad Gateway");
        };
    }

    fn forwardUpstream(
        self: *LoopbackBroker,
        target_origin: []const u8,
        wire_req: []const u8,
        client_stream: Io.net.Stream,
    ) !void {
        var client_wbuf: [4096]u8 = undefined;
        var client_w = client_stream.writer(self.io, &client_wbuf);

        if (self.upstream_override) |override| {
            const hp = try parseHostPort(override, 80);
            const ipv4 = parseIpv4Literal(hp.host) orelse return error.InvalidOrigin;
            const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = ipv4, .port = hp.port } };
            const upstream = try addr.connect(self.io, .{ .mode = .stream });
            defer upstream.close(self.io);

            var up_wbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(up_wbuf.len, &up_wbuf);
            var up_w = upstream.writer(self.io, &up_wbuf);
            try up_w.interface.writeAll(wire_req);
            try up_w.interface.flush();

            var up_rbuf: [4096]u8 = undefined;
            var up_r = upstream.reader(self.io, &up_rbuf);
            var relay_buf: [4096]u8 = undefined;
            var total_resp: usize = 0;
            while (true) {
                const n = up_r.interface.readSliceShort(&relay_buf) catch break;
                if (n == 0) break;
                total_resp += n;
                if (total_resp > MAX_BROKER_RESP_BYTES) return error.ResponseTooLarge;
                try client_w.interface.writeAll(relay_buf[0..n]);
            }
            try client_w.interface.flush();
            return;
        }

        // Default: dial real HTTPS upstream using system CA bundle (zero fake CA / zero MITM).
        const hp = try parseHostPort(target_origin, 443);
        const host_name = try Io.net.HostName.init(hp.host);
        const upstream = try host_name.connect(self.io, hp.port, .{ .mode = .stream });
        defer upstream.close(self.io);

        var ca_bundle: std.crypto.Certificate.Bundle = .empty;
        defer ca_bundle.deinit(self.gpa);
        try ca_bundle.rescan(self.gpa, self.io, Io.Clock.real.now(self.io));

        const net_rbuf = try self.gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer self.gpa.free(net_rbuf);
        const net_wbuf = try self.gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(net_wbuf);
            self.gpa.free(net_wbuf);
        }
        const tls_rbuf = try self.gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer self.gpa.free(tls_rbuf);
        const tls_wbuf = try self.gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(tls_wbuf);
            self.gpa.free(tls_wbuf);
        }

        var stream_r = upstream.reader(self.io, net_rbuf);
        var stream_w = upstream.writer(self.io, net_wbuf);

        var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
        defer caisson.wipe.array(entropy.len, &entropy);
        try self.io.randomSecure(&entropy);

        var rw_lock: Io.RwLock = .init;
        var tls_client = try std.crypto.tls.Client.init(
            &stream_r.interface,
            &stream_w.interface,
            .{
                .host = .{ .explicit = hp.host },
                .ca = .{ .bundle = .{
                    .gpa = self.gpa,
                    .io = self.io,
                    .lock = &rw_lock,
                    .bundle = &ca_bundle,
                } },
                .read_buffer = tls_rbuf,
                .write_buffer = tls_wbuf,
                .entropy = &entropy,
                .realtime_now = Io.Clock.real.now(self.io),
                .allow_truncation_attacks = false,
            },
        );
        try tls_client.writer.writeAll(wire_req);
        try tls_client.writer.flush();
        try stream_w.interface.flush();

        var relay_buf: [4096]u8 = undefined;
        var total_resp: usize = 0;
        while (true) {
            const n = try tls_client.reader.readSliceShort(&relay_buf);
            if (n == 0) break;
            total_resp += n;
            if (total_resp > MAX_BROKER_RESP_BYTES) return error.ResponseTooLarge;
            try client_w.interface.writeAll(relay_buf[0..n]);
        }
        try client_w.interface.flush();
    }
};

const SshAgentListener = struct {
    gpa: std.mem.Allocator,
    io: Io,
    agent: *caisson.ssh_agent.AgentStore,
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    // POSIX fields
    posix_server: ?Io.net.Server = null,
    sock_dir: ?[]u8 = null,
    sock_path: ?[]u8 = null,
    // Windows fields
    win_pipe: ?win_platform.WindowsSshPipeServer = null,
    win_pipe_name: [win_platform.PIPE_NAME_LEN]u8 = @splat(0),

    fn authSockValue(self: *const SshAgentListener) []const u8 {
        if (builtin.os.tag == .windows) {
            return &self.win_pipe_name;
        }
        return self.sock_path.?;
    }

    fn start(
        gpa: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        agent: *caisson.ssh_agent.AgentStore,
    ) !*SshAgentListener {
        const self = try gpa.create(SshAgentListener);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .agent = agent,
        };
        errdefer gpa.destroy(self);

        if (builtin.os.tag == .windows) {
            var rand: [win_platform.PIPE_RAND_LEN]u8 = undefined;
            try io.randomSecure(&rand);
            _ = try win_platform.formatWindowsSshPipeName(&rand, &self.win_pipe_name);
            self.win_pipe = try win_platform.WindowsSshPipeServer.create(&self.win_pipe_name);
            errdefer if (self.win_pipe) |*p| p.close();
            self.thread = try std.Thread.spawn(.{}, serveWindowsLoop, .{self});
            return self;
        }

        const env_tmp = std.mem.trimEnd(u8, env_map.get("TMPDIR") orelse "/tmp", "/");
        var rand: [8]u8 = undefined;
        try io.randomSecure(&rand);
        const hex = std.fmt.bytesToHex(rand, .lower);
        // POSIX sun_path is capped at 108 bytes; fall back to /tmp if TMPDIR is too deep.
        const suffix_len = "/caisson-ssh-".len + hex.len + "/agent.sock".len;
        const tmp_root = if (env_tmp.len > 0 and env_tmp.len + suffix_len < Io.net.UnixAddress.max_len)
            env_tmp
        else
            "/tmp";
        const dir_path = try std.fmt.allocPrint(gpa, "{s}/caisson-ssh-{s}", .{
            tmp_root,
            hex,
        });
        errdefer gpa.free(dir_path);

        try Io.Dir.cwd().createDir(io, dir_path, .fromMode(0o700));
        errdefer Io.Dir.cwd().deleteDir(io, dir_path) catch {};

        const sock_path = try std.fmt.allocPrint(gpa, "{s}/agent.sock", .{dir_path});
        errdefer gpa.free(sock_path);

        const ua = try Io.net.UnixAddress.init(sock_path);
        var srv = try ua.listen(io, .{});
        errdefer {
            srv.deinit(io);
            Io.Dir.cwd().deleteFile(io, sock_path) catch {};
        }

        self.sock_dir = dir_path;
        self.sock_path = sock_path;
        self.posix_server = srv;
        self.thread = try std.Thread.spawn(.{}, servePosixLoop, .{self});
        return self;
    }

    fn stopAndDestroy(self: *SshAgentListener) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            if (self.win_pipe) |*p| p.close();
            if (self.thread) |t| {
                t.join();
                self.thread = null;
            }
        } else {
            if (self.sock_path) |sp| {
                if (Io.net.UnixAddress.init(sp)) |ua| {
                    if (ua.connect(self.io)) |s| {
                        s.close(self.io);
                    } else |_| {}
                } else |_| {}
            }
            if (self.thread) |t| {
                t.join();
                self.thread = null;
            }
            if (self.posix_server) |*srv| {
                srv.deinit(self.io);
                self.posix_server = null;
            }
            if (self.sock_path) |sp| {
                Io.Dir.cwd().deleteFile(self.io, sp) catch {};
                self.gpa.free(sp);
            }
            if (self.sock_dir) |sd| {
                Io.Dir.cwd().deleteDir(self.io, sd) catch {};
                self.gpa.free(sd);
            }
        }
        self.gpa.destroy(self);
    }

    fn serveWindowsLoop(self: *SshAgentListener) void {
        if (builtin.os.tag != .windows) return;
        const pipe = &(self.win_pipe orelse return);
        while (!self.stop.load(.acquire)) {
            if (!pipe.serveNextConnection(self.agent, store.nowUnix(self.io))) break;
        }
    }

    fn servePosixLoop(self: *SshAgentListener) void {
        if (builtin.os.tag == .windows) return;
        const srv = &(self.posix_server orelse return);
        while (!self.stop.load(.acquire)) {
            const stream = srv.accept(self.io) catch break;
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) break;
            self.handlePosixConn(stream);
        }
    }

    fn readExact(r: *Io.Reader, dst: []u8) bool {
        var off: usize = 0;
        while (off < dst.len) {
            const n = r.readSliceShort(dst[off..]) catch return false;
            if (n == 0) return false;
            off += n;
        }
        return true;
    }

    fn handlePosixConn(self: *SshAgentListener, stream: Io.net.Stream) void {
        var rbuf: [4096]u8 = undefined;
        defer caisson.wipe.array(rbuf.len, &rbuf);
        var wbuf: [4096]u8 = undefined;
        defer caisson.wipe.array(wbuf.len, &wbuf);

        var r = stream.reader(self.io, &rbuf);
        var w = stream.writer(self.io, &wbuf);

        const req_frame = self.gpa.alloc(u8, 4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN) catch return;
        defer {
            caisson.wipe.slice(req_frame);
            self.gpa.free(req_frame);
        }
        const resp_frame = self.gpa.alloc(u8, 4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN) catch return;
        defer {
            caisson.wipe.slice(resp_frame);
            self.gpa.free(resp_frame);
        }

        while (!self.stop.load(.acquire)) {
            if (!readExact(&r.interface, req_frame[0..4])) break;
            const body_len = std.mem.readInt(u32, req_frame[0..4], .big);
            if (body_len == 0 or body_len > caisson.ssh_agent.MAX_AGENT_MSG_LEN) break;
            if (!readExact(&r.interface, req_frame[4..][0..body_len])) break;

            const resp = self.agent.handleFrame(
                req_frame[0 .. 4 + body_len],
                store.nowUnix(self.io),
                resp_frame,
            ) catch break;
            w.interface.writeAll(resp) catch break;
            w.interface.flush() catch break;
        }
    }
};

/// Executes `caisson exec` with declarative `LeaseTable` hydration, loopback HTTP
/// origin brokering, in-process OpenSSH agent serving, and zero master-key residency
/// during child execution.
pub fn runExecCommand(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
) !u8 {
    const parsed = try parseExecArgs(args);

    const manifest_raw = try Io.Dir.cwd().readFileAlloc(
        io,
        parsed.manifest_path,
        gpa,
        .limited(MAX_EXEC_MANIFEST_BYTES),
    );
    defer gpa.free(manifest_raw);

    const manifest = try gpa.create(caisson.lease.Manifest);
    manifest.* = .{};
    defer gpa.destroy(manifest);
    try caisson.lease.Manifest.parse(manifest_raw, manifest);

    // Check runner revocation before unlocking master identity or reading vault.
    if (parsed.revocations_path) |rev_path| {
        const rev_raw = try Io.Dir.cwd().readFileAlloc(io, rev_path, gpa, .limited(store.MAX_REVOCATION_FILE_BYTES));
        defer gpa.free(rev_raw);
        var rev_store: caisson.revocation.RevocationStore = .{};
        try caisson.revocation.RevocationStore.decode(rev_raw, &rev_store);
        for (rev_store.runnersSlice()) |*rev_entry| {
            if (std.mem.eql(u8, rev_entry.slice(), manifest.runnerIdSlice())) {
                return error.RunnerRevoked;
            }
        }
    }

    const leases = try gpa.create(caisson.lease.LeaseTable);
    leases.* = .{};
    defer {
        leases.deinit();
        gpa.destroy(leases);
    }

    const broker_secrets = try gpa.create(BrokerSecretMap);
    broker_secrets.* = .{};
    defer {
        broker_secrets.deinit();
        gpa.destroy(broker_secrets);
    }

    const agent = try gpa.create(caisson.ssh_agent.AgentStore);
    agent.* = .{};
    defer {
        agent.deinit();
        gpa.destroy(agent);
    }

    var child_env = try env_map.clone(gpa);
    defer {
        for (child_env.array_hash_map.values()) |val| {
            caisson.wipe.slice(@constCast(val));
        }
        child_env.deinit();
    }

    var need_broker = false;
    var need_ssh_agent = false;
    const now_unix = store.nowUnix(io);

    // Hydrate leases and SSH agent keys, then wipe master key immediately BEFORE child spawn.
    {
        var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer master_sk.deinit();
        var unlocked = false;

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }

        for (manifest.entrySlice()) |*entry| {
            if (entry.kind == .external_local_only) {
                // Structural guardrail: never sync or fetch external_local_only items from the vault.
                continue;
            }
            if (!unlocked) {
                try loadMasterIdentity(gpa, io, env_map, parsed.identity_path, parsed.passphrase_env, &master_sk);
                unlocked = true;
            }

            rec.deinit();
            try store.findRecordInVault(gpa, io, parsed.vault_dir, &master_sk, entry.itemNameSlice(), rec);

            var lease_id: [caisson.lease.LEASE_ID_LEN]u8 = undefined;
            try io.randomSecure(&lease_id);

            switch (entry.kind) {
                .ephemeral_token => {
                    const env_name = entry.envNameSlice();
                    if (isBlockedEnvKeyFn(env_name)) return error.BlockedEnvKey;
                    var info = try leases.issueLease(
                        manifest.runnerIdSlice(),
                        entry,
                        &lease_id,
                        null,
                        now_unix,
                    );
                    defer info.deinit();
                    if (child_env.get(env_name)) |old_val| {
                        caisson.wipe.slice(@constCast(old_val));
                    }
                    try child_env.put(env_name, rec.secret.slice());
                },
                .brokered_origin => {
                    const env_name = entry.envNameSlice();
                    if (isBlockedEnvKeyFn(env_name)) return error.BlockedEnvKey;
                    var ph_entropy: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = undefined;
                    defer caisson.wipe.array(ph_entropy.len, &ph_entropy);
                    try io.randomSecure(&ph_entropy);
                    var info = try leases.issueLease(
                        manifest.runnerIdSlice(),
                        entry,
                        &lease_id,
                        &ph_entropy,
                        now_unix,
                    );
                    defer info.deinit();
                    try broker_secrets.put(&lease_id, rec.secret.slice());
                    if (child_env.get(env_name)) |old_val| {
                        caisson.wipe.slice(@constCast(old_val));
                    }
                    try child_env.put(env_name, info.placeholderSlice().?);
                    need_broker = true;
                },
                .signing_handle => {
                    var info = try leases.issueLease(
                        manifest.runnerIdSlice(),
                        entry,
                        &lease_id,
                        null,
                        now_unix,
                    );
                    defer info.deinit();
                    var seed: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
                    defer seed.deinit();
                    try parseSigningSeed(rec.secret.slice(), &seed);
                    _ = try agent.addEd25519Key(&seed, entry.handleNameSlice(), now_unix, entry.ttl_secs);
                    need_ssh_agent = true;
                },
                .external_local_only => unreachable,
            }
        }
    }

    // Start loopback HTTP broker and/or SSH agent listener only when needed.
    var broker: ?*LoopbackBroker = null;
    defer if (broker) |b| b.stopAndDestroy();
    if (need_broker) {
        const b = try LoopbackBroker.start(gpa, io, leases, broker_secrets, parsed.broker_upstream);
        broker = b;
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{b.port});
        try child_env.put("CAISSON_BROKER_URL", url);
    }

    var ssh_listener: ?*SshAgentListener = null;
    defer if (ssh_listener) |s| s.stopAndDestroy();
    if (need_ssh_agent) {
        const s = try SshAgentListener.start(gpa, io, env_map, agent);
        ssh_listener = s;
        const sock_val = s.authSockValue();
        try child_env.put("SSH_AUTH_SOCK", sock_val);
        if (builtin.os.tag == .windows) {
            var git_cmd_buf: [win_platform.MAX_GIT_SSH_CMD_LEN]u8 = undefined;
            const git_cmd = try win_platform.formatWindowsGitSshCommand(sock_val, &git_cmd_buf);
            try child_env.put("GIT_SSH_COMMAND", git_cmd);
        }
    }

    var job_guard = try win_platform.ChildJobGuard.init();
    defer job_guard.deinit();

    var child = try std.process.spawn(io, .{
        .argv = parsed.child_argv,
        .environ_map = &child_env,
    });
    if (builtin.os.tag == .windows) {
        if (child.id) |h| {
            job_guard.assignProcess(h) catch {};
        }
    }
    const term = try child.wait(io);
    return switch (term) {
        .exited => |code| code,
        .signal => |sig| @truncate(128 +% @backingInt(sig)),
        else => 1,
    };
}

/// Implements `caisson git-credential <get|store|erase> --dir <vault-dir> [-k <id>] [--passphrase-env <ENV>] [--item-prefix <prefix>]`.
pub fn runGitCredential(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdin_override: ?[]const u8,
    stdout: *Io.Writer,
) !void {
    if (args.len < 3) return error.MissingSubcommand;
    const action = args[2];
    if (std.mem.eql(u8, action, "store") or std.mem.eql(u8, action, "erase")) {
        // Safe no-op: never persist plaintext credentials to disk.
        return;
    }
    if (!std.mem.eql(u8, action, "get")) return error.UnknownSubcommand;

    var vault_dir: ?[]const u8 = null;
    var identity_path: ?[]const u8 = null;
    var passphrase_env: ?[]const u8 = null;
    var item_prefix: []const u8 = "git:";

    var i: usize = 3;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--passphrase-env")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            passphrase_env = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--item-prefix")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            item_prefix = args[i + 1];
            i += 2;
        } else {
            return error.UnknownFlag;
        }
    }

    const dir = vault_dir orelse return error.MissingVaultDir;
    const owned_input: ?[]u8 = if (stdin_override == null)
        try store.readStreamBoundedWiping(gpa, io, Io.File.stdin(), MAX_GIT_CRED_INPUT_BYTES)
    else
        null;
    defer if (owned_input) |buf| {
        caisson.wipe.slice(buf);
        gpa.free(buf);
    };

    const req = try parseGitCredentialRequest(stdin_override orelse owned_input.?);

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadMasterIdentity(gpa, io, env_map, identity_path, passphrase_env, &sk);

    var item_buf: [256]u8 = undefined;
    const item_name = std.fmt.bufPrint(&item_buf, "{s}{s}", .{ item_prefix, req.hostSlice() }) catch return error.ItemNameTooLong;

    const rec = try gpa.create(caisson.vault.Record);
    rec.* = .{};
    defer {
        rec.deinit();
        gpa.destroy(rec);
    }
    try store.findRecordInVault(gpa, io, dir, &sk, item_name, rec);

    const username = if (rec.usernameSlice().len > 0)
        rec.usernameSlice()
    else if (req.usernameSlice().len > 0)
        req.usernameSlice()
    else
        "x-access-token";

    var out_buf: [caisson.vault.MAX_SECRET_LEN + 512]u8 = undefined;
    defer caisson.wipe.array(out_buf.len, &out_buf);
    const resp = try formatGitCredentialResponse(&req, username, rec.secret.slice(), &out_buf);
    try stdout.writeAll(resp);
    try stdout.flush();
}

test "parseGitCredentialRequest and formatGitCredentialResponse enforce https and reject injection" {
    const req = try parseGitCredentialRequest("protocol=https\nhost=Git.Example.COM\nusername=bot\n\n");
    try std.testing.expectEqualStrings("git.example.com", req.hostSlice());
    try std.testing.expectEqualStrings("bot", req.usernameSlice());

    var out: [512]u8 = undefined;
    const resp = try formatGitCredentialResponse(&req, "bot", "ghp_ephemeral_token", &out);
    try std.testing.expectEqualStrings(
        "protocol=https\nhost=git.example.com\nusername=bot\npassword=ghp_ephemeral_token\n\n",
        resp,
    );

    // Reject plaintext HTTP and newline injection
    try std.testing.expectError(error.UnsupportedProtocol, parseGitCredentialRequest("protocol=http\nhost=git.example.com\n"));
    try std.testing.expectError(error.InvalidCredentialResponse, formatGitCredentialResponse(&req, "bot\npassword=evil", "tok", &out));
    try std.testing.expectError(error.InvalidCredentialResponse, formatGitCredentialResponse(&req, "bot", "tok\r\n", &out));
}

test "rewriteBrokeredHttpRequest substitutes bound origin placeholder and fails closed on mismatch" {
    var table: caisson.lease.LeaseTable = .{};
    defer table.deinit();

    var secrets: BrokerSecretMap = .{};
    defer secrets.deinit();
    var m: caisson.lease.Manifest = .{};
    try caisson.lease.Manifest.parse(
        "runner=runner-exec-1\nlease brokered_origin api_service env=API_SECRET_KEY origin=api.example.com ttl=60\n",
        &m,
    );
    const lid: [caisson.lease.LEASE_ID_LEN]u8 = @splat(0x21);
    const ent: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = @splat(0xab);
    var info = try table.issueLease(m.runnerIdSlice(), &m.entries[0], &lid, &ent, 100);
    defer info.deinit();
    try secrets.put(&lid, "sk-real-secret-999");
    const ph = info.placeholderSlice().?;

    var req_buf: [512]u8 = undefined;
    const good_req = try std.fmt.bufPrint(
        &req_buf,
        "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nX-Caisson-Origin: API.EXAMPLE.COM\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{ph},
    );

    var out: [1024]u8 = undefined;
    defer caisson.wipe.array(out.len, &out);
    const rw = try rewriteBrokeredHttpRequest(good_req, &table, &secrets, 120, &out);
    try std.testing.expectEqualStrings("api.example.com", rw.targetOriginSlice());
    try std.testing.expectEqual(@as(usize, 1), rw.substituted_count);
    try std.testing.expect(std.mem.indexOf(u8, out[0..rw.wire_len], "Authorization: Bearer sk-real-secret-999\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out[0..rw.wire_len], "Host: api.example.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out[0..rw.wire_len], "X-Caisson-Origin") == null);

    // Wrong origin must fail closed without substituting secret
    const evil_req = try std.fmt.bufPrint(
        &req_buf,
        "GET /steal HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nX-Caisson-Origin: evil.example.net\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{ph},
    );
    try std.testing.expectError(error.OriginMismatch, rewriteBrokeredHttpRequest(evil_req, &table, &secrets, 120, &out));

    // Expired lease must fail closed
    try std.testing.expectError(error.LeaseExpired, rewriteBrokeredHttpRequest(good_req, &table, &secrets, 160, &out));
}

test "caisson exec and git-credential end-to-end with wrapped CSK1 identity, loopback broker, and SSH agent" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    // Create master X-Wing identity and wrap it with pure-Zig Argon2id (CSK1)
    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x51);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = pk }};

    const salt: [caisson.session.SALT_LEN]u8 = @splat(0x11);
    const nonce: [caisson.session.NONCE_LEN]u8 = @splat(0x22);
    const fast_kdf: caisson.session.KdfParams = .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 };
    var wrapped_id: [caisson.session.WRAPPED_IDENTITY_LEN]u8 = undefined;
    _ = try caisson.session.wrapIdentityDeterministic(gpa, io, &sk, "test-passphrase-123", &salt, &nonce, fast_kdf, &wrapped_id);

    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "wrapped.csk1" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, &wrapped_id, true);

    // Initialize a temp vault with 4 records: ephemeral token, brokered secret, ssh signing key, git credential
    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDirPath(io, blobs_dir);

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }

    const addRecord = struct {
        fn run(
            alloc: std.mem.Allocator,
            io_ctx: Io,
            vdir: []const u8,
            idx: *caisson.vault_index.VaultIndex,
            recs: []const caisson.bundle.Recipient,
            title: []const u8,
            kind: caisson.vault.RecordKind,
            user: []const u8,
            secret: []const u8,
        ) !void {
            const r = try alloc.create(caisson.vault.Record);
            r.* = .{};
            defer {
                r.deinit();
                alloc.destroy(r);
            }
            r.kind = kind;
            try r.setTitle(title);
            if (user.len > 0) try r.setUsername(user);
            try r.secret.set(secret);
            try store.prepareRecordIdentity(idx, title, io_ctx, r);
            _ = try store.sealAndStoreRecord(alloc, io_ctx, vdir, r, recs, idx);
        }
    }.run;

    const ssh_seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    try addRecord(gpa, io, vault_dir, index, &recipients, "ephem_tok", .api_token, "", "tok-ephemeral-1");
    try addRecord(gpa, io, vault_dir, index, &recipients, "api_key", .api_token, "", "sk-brokered-secret-42");
    try addRecord(gpa, io, vault_dir, index, &recipients, "deploy_ssh", .ssh_key, "", ssh_seed_hex);
    try addRecord(gpa, io, vault_dir, index, &recipients, "git:git.example.com", .api_token, "ci-bot", "ghp-git-secret-99");
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, false);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("PATH", "/usr/bin:/bin");
    try env_map.put("TMPDIR", tmp_path);
    try env_map.put("TEST_CAISSON_PASS", "test-passphrase-123");

    // 1. Test `caisson git-credential get`
    var git_out_buf: [512]u8 = undefined;
    var git_out: Io.Writer = .fixed(&git_out_buf);
    try runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "get", "--dir", vault_dir, "-k", id_path, "--passphrase-env", "TEST_CAISSON_PASS" },
        "protocol=https\nhost=git.example.com\n\n",
        &git_out,
    );
    try std.testing.expectEqualStrings(
        "protocol=https\nhost=git.example.com\nusername=ci-bot\npassword=ghp-git-secret-99\n\n",
        git_out.buffered(),
    );

    // 2. Test `caisson exec` with all 4 lease kinds + live loopback broker + live AF_UNIX SSH agent
    const manifest_text =
        "runner=runner-e2e\n" ++
        "lease ephemeral_token ephem_tok env=EPHEM_TOKEN ttl=60\n" ++
        "lease brokered_origin api_key env=API_TOKEN origin=api.example.com ttl=60\n" ++
        "lease signing_handle deploy_ssh handle=deploy-key ttl=60\n" ++
        "lease external_local_only local_cli ttl=60\n";
    const manifest_path = try std.fs.path.join(gpa, &.{ tmp_path, "manifest.txt" });
    defer gpa.free(manifest_path);
    try store.writeAtomicFile(gpa, io, manifest_path, manifest_text, false);

    // Spin up a local echo upstream to verify placeholder substitution on the loopback broker.
    const up_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var up_srv = try up_addr.listen(io, .{ .reuse_address = true });
    defer up_srv.deinit(io);
    const up_port = up_srv.socket.address.getPort();

    const UpstreamCtx = struct {
        srv: *Io.net.Server,
        io_ctx: Io,
        saw_secret: bool = false,
        fn run(ctx: *@This()) void {
            const s = ctx.srv.accept(ctx.io_ctx) catch return;
            defer s.close(ctx.io_ctx);
            var rb: [2048]u8 = undefined;
            var r = s.reader(ctx.io_ctx, &rb);
            var buf: [2048]u8 = undefined;
            var total: usize = 0;
            while (total < buf.len) {
                const line = r.interface.takeDelimiterInclusive('\n') catch break;
                if (total + line.len > buf.len) break;
                @memcpy(buf[total..][0..line.len], line);
                total += line.len;
                if (std.mem.eql(u8, line, "\r\n")) break;
            }
            if (std.mem.indexOf(u8, buf[0..total], "Authorization: Bearer sk-brokered-secret-42") != null) {
                ctx.saw_secret = true;
            }
            var wb: [256]u8 = undefined;
            var w = s.writer(ctx.io_ctx, &wb);
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK") catch {};
            w.interface.flush() catch {};
        }
    };
    var uctx: UpstreamCtx = .{ .srv = &up_srv, .io_ctx = io };
    var up_thread = try std.Thread.spawn(.{}, UpstreamCtx.run, .{&uctx});

    var up_arg_buf: [64]u8 = undefined;
    const up_arg = try std.fmt.bufPrint(&up_arg_buf, "127.0.0.1:{d}", .{up_port});

    const stubBlock = struct {
        fn f(_: []const u8) bool {
            return false;
        }
    }.f;

    // Child script verifies:
    // - EPHEM_TOKEN is the real ephemeral secret
    // - API_TOKEN starts with caisson_ph_ (never the real secret)
    // - SSH_AUTH_SOCK exists as a Unix socket
    // - CAISSON_BROKER_URL substitutes API_TOKEN for api.example.com and returns 403 for evil.example.net
    const py_check =
        "import os, socket, sys\n" ++
        "assert os.environ['EPHEM_TOKEN'] == 'tok-ephemeral-1'\n" ++
        "ph = os.environ['API_TOKEN']\n" ++
        "assert ph.startswith('caisson_ph_') and 'sk-brokered-secret-42' not in ph\n" ++
        "url = os.environ['CAISSON_BROKER_URL']\n" ++
        "port = int(url.rsplit(':', 1)[1])\n" ++
        "s = socket.create_connection(('127.0.0.1', port))\n" ++
        "s.sendall(f'GET /v1 HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\nX-Caisson-Origin: api.example.com\\r\\nAuthorization: Bearer {ph}\\r\\n\\r\\n'.encode())\n" ++
        "resp = s.recv(4096)\n" ++
        "s.close()\n" ++
        "assert b'200 OK' in resp, resp\n" ++
        "s2 = socket.create_connection(('127.0.0.1', port))\n" ++
        "s2.sendall(f'GET /steal HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\nX-Caisson-Origin: evil.example.net\\r\\nAuthorization: Bearer {ph}\\r\\n\\r\\n'.encode())\n" ++
        "resp2 = s2.recv(4096)\n" ++
        "s2.close()\n" ++
        "assert b'403 Forbidden' in resp2, resp2\n" ++
        "sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n" ++
        "sock.connect(os.environ['SSH_AUTH_SOCK'])\n" ++
        "sock.sendall(b'\\x00\\x00\\x00\\x01\\x0b')\n" ++
        "hdr = sock.recv(5)\n" ++
        "assert len(hdr) == 5 and hdr[4] == 12, hdr\n" ++
        "sock.close()\n";

    const code = try runExecCommand(
        gpa,
        io,
        &env_map,
        &.{
            "caisson",
            "exec",
            "--manifest",
            manifest_path,
            "--dir",
            vault_dir,
            "-k",
            id_path,
            "--passphrase-env",
            "TEST_CAISSON_PASS",
            "--broker-upstream",
            up_arg,
            "--",
            "python3",
            "-c",
            py_check,
        },
        &stubBlock,
    );
    up_thread.join();
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expect(uctx.saw_secret);
}
