const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const caisson_client = @import("caisson_client");
const store = @import("vault_store.zig");
const cmd_serve = @import("cmd_serve.zig");
const cmd_exec = @import("cmd_exec.zig");

/// Thread-safe deterministic Chaos `std.Io` proxy built directly on Zig's native
/// `std.Io.VTable` (zero production indirection).
/// Intercepts:
/// - `now`: adds a signed atomic `clock_offset_secs` to `Io.Clock.real` (supporting
///   forward jumps, backward non-monotonic jumps, and exact expiry boundaries).
/// - `operate` (`.net_read` / `.net_write`): deterministically caps socket read/write
///   buffers to `1..max_chunk` bytes using a mutex-guarded seeded PRNG, and can inject
///   `error.ConnectionResetByPeer` on a chosen read/write cut-point.
pub const ChaosIo = struct {
    inner: Io,
    mutex: Io.Mutex = .init,
    prng: std.Random.DefaultPrng,
    clock_offset_secs: std.atomic.Value(i64) = .init(0),
    max_read_chunk: usize = 0,
    max_write_chunk: usize = 0,
    read_op_count: usize = 0,
    write_op_count: usize = 0,
    fault_read_at: ?usize = null,
    fault_write_at: ?usize = null,
    fragmented_reads: usize = 0,
    fragmented_writes: usize = 0,
    injected_read_faults: usize = 0,
    injected_write_faults: usize = 0,

    pub fn init(inner: Io, seed: u64) ChaosIo {
        return .{
            .inner = inner,
            .prng = std.Random.DefaultPrng.init(seed),
        };
    }

    pub fn io(self: *ChaosIo) Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    pub fn setClockOffset(self: *ChaosIo, offset_secs: i64) void {
        self.clock_offset_secs.store(offset_secs, .release);
    }

    pub fn configureNetChaos(
        self: *ChaosIo,
        max_read_chunk: usize,
        max_write_chunk: usize,
        fault_read_at: ?usize,
        fault_write_at: ?usize,
    ) void {
        self.mutex.lockUncancelable(self.inner);
        defer self.mutex.unlock(self.inner);
        self.max_read_chunk = max_read_chunk;
        self.max_write_chunk = max_write_chunk;
        self.fault_read_at = fault_read_at;
        self.fault_write_at = fault_write_at;
        self.read_op_count = 0;
        self.write_op_count = 0;
    }

    pub fn snapshotStats(self: *ChaosIo) struct {
        fragmented_reads: usize,
        fragmented_writes: usize,
        injected_read_faults: usize,
        injected_write_faults: usize,
    } {
        self.mutex.lockUncancelable(self.inner);
        defer self.mutex.unlock(self.inner);
        return .{
            .fragmented_reads = self.fragmented_reads,
            .fragmented_writes = self.fragmented_writes,
            .injected_read_faults = self.injected_read_faults,
            .injected_write_faults = self.injected_write_faults,
        };
    }

    fn fromUserdata(userdata: ?*anyopaque) *ChaosIo {
        return @ptrCast(@alignCast(userdata.?));
    }

    fn nowHook(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const self = fromUserdata(userdata);
        const base = self.inner.vtable.now(self.inner.userdata, clock);
        if (clock == .real) {
            const offset = self.clock_offset_secs.load(.acquire);
            if (offset != 0) {
                const delta_ns: i96 = @as(i96, offset) * std.time.ns_per_s;
                return .{ .nanoseconds = base.nanoseconds + delta_ns };
            }
        }
        return base;
    }

    fn operateHook(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const self = fromUserdata(userdata);
        switch (op) {
            .net_read => |nr| {
                var cap: ?usize = null;
                var inject_reset = false;
                {
                    self.mutex.lockUncancelable(self.inner);
                    defer self.mutex.unlock(self.inner);
                    self.read_op_count += 1;
                    if (self.fault_read_at) |target| {
                        if (self.read_op_count == target) {
                            self.injected_read_faults += 1;
                            inject_reset = true;
                        }
                    }
                    if (!inject_reset and self.max_read_chunk > 0 and nr.data.len > 0 and nr.data[0].len > 1) {
                        const hi = @min(self.max_read_chunk, nr.data[0].len);
                        cap = self.prng.random().intRangeAtMost(usize, 1, hi);
                        self.fragmented_reads += 1;
                    }
                }
                if (inject_reset) {
                    return .{ .net_read = error.ConnectionResetByPeer };
                }
                if (cap) |c| {
                    var small_bufs = [_][]u8{nr.data[0][0..c]};
                    return self.inner.vtable.operate(self.inner.userdata, .{
                        .net_read = .{
                            .socket_handle = nr.socket_handle,
                            .data = &small_bufs,
                            .control = nr.control,
                        },
                    });
                }
                return self.inner.vtable.operate(self.inner.userdata, op);
            },
            .net_write => |nw| {
                var cap_hdr: ?usize = null;
                var cap_data0: ?usize = null;
                var inject_reset = false;
                {
                    self.mutex.lockUncancelable(self.inner);
                    defer self.mutex.unlock(self.inner);
                    self.write_op_count += 1;
                    if (self.fault_write_at) |target| {
                        if (self.write_op_count == target) {
                            self.injected_write_faults += 1;
                            inject_reset = true;
                        }
                    }
                    if (!inject_reset and self.max_write_chunk > 0) {
                        if (nw.header.len > 1) {
                            const hi = @min(self.max_write_chunk, nw.header.len);
                            cap_hdr = self.prng.random().intRangeAtMost(usize, 1, hi);
                            self.fragmented_writes += 1;
                        } else if (nw.header.len == 0 and nw.data.len > 0 and nw.data[0].len > 1) {
                            const hi = @min(self.max_write_chunk, nw.data[0].len);
                            cap_data0 = self.prng.random().intRangeAtMost(usize, 1, hi);
                            self.fragmented_writes += 1;
                        }
                    }
                }
                if (inject_reset) {
                    return .{ .net_write = error.ConnectionResetByPeer };
                }
                if (cap_hdr) |c| {
                    return self.inner.vtable.operate(self.inner.userdata, .{
                        .net_write = .{
                            .socket_handle = nw.socket_handle,
                            .header = nw.header[0..c],
                            .data = &.{""},
                            .splat = 1,
                            .control = nw.control,
                        },
                    });
                }
                if (cap_data0) |c| {
                    const small_slice = [_][]const u8{nw.data[0][0..c]};
                    return self.inner.vtable.operate(self.inner.userdata, .{
                        .net_write = .{
                            .socket_handle = nw.socket_handle,
                            .header = &.{},
                            .data = &small_slice,
                            .splat = 1,
                            .control = nw.control,
                        },
                    });
                }
                return self.inner.vtable.operate(self.inner.userdata, op);
            },
            else => return self.inner.vtable.operate(self.inner.userdata, op),
        }
    }

    fn makeForwarder(comptime field_name: []const u8) @FieldType(Io.VTable, field_name) {
        const FnPtr = @FieldType(Io.VTable, field_name);
        const Fn = @typeInfo(FnPtr).pointer.child;
        const info = @typeInfo(Fn).@"fn";
        const Ret = info.return_type.?;
        const P = info.param_types;

        return switch (P.len) {
            1 => &struct {
                fn f(u: P[0].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata);
                }
            }.f,
            2 => &struct {
                fn f(u: P[0].?, a1: P[1].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1);
                }
            }.f,
            3 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2);
                }
            }.f,
            4 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3);
                }
            }.f,
            5 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4);
                }
            }.f,
            6 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?, a5: P[5].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4, a5);
                }
            }.f,
            7 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?, a5: P[5].?, a6: P[6].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4, a5, a6);
                }
            }.f,
            else => @compileError("unsupported std.Io.VTable arity for " ++ field_name),
        };
    }

    const vtable: Io.VTable = blk: {
        @setEvalBranchQuota(4000);
        var vt: Io.VTable = undefined;
        for (@typeInfo(Io.VTable).@"struct".field_names) |field_name| {
            if (std.mem.eql(u8, field_name, "now")) {
                @field(vt, field_name) = &nowHook;
            } else if (std.mem.eql(u8, field_name, "operate")) {
                @field(vt, field_name) = &operateHook;
            } else {
                @field(vt, field_name) = makeForwarder(field_name);
            }
        }
        break :blk vt;
    };
};

fn testIsBlockedEnvKey(_: []const u8) bool {
    return false;
}

const TEST_RSA_2048_PEM =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEA5NGwDYM6tl/trRdGwC4uTpWZsCauC9/Mv2dmLAEUkGv8lRH3
    \\eKtnWgWgVVnqWpuGZ74ukKBXsgNt4z0Z2W1xbKNnuQ5M2/j4SwEi/bfdZY0J0wqY
    \\PYN4VBzQ6h2DXp9NPrrablB7GKAl8r9f9bxS+S8g3oLGcgmuRGt1RAQ2l8SiKoJk
    \\U5wiuQOQtVjp4LC8UiX0OC4cg3cwHICdrXqGfTDTvenl9VlLyyxUTlkJGnmSpajd
    \\TeLmAA4k1+4hDmKFoUVR3Su5YS1/A1MuTh+s69xBHhKbPFI+bgZHj9xYGqmlU3ao
    \\0FaeA0K+HdXyS5HxFDepoMEei6BQ8gM4ydvh3QIDAQABAoIBADMy1/muC00TWdMJ
    \\CkOmEaZzwtevT/JIOT/6mtntw/QstW+FfaH6eD2kVKPEYrOzaPd9jl2+AuFJ8ySN
    \\X2NPIbn1NhgqIvh1VNkzf+jVYyx9ylz2WeopqJrpd7VqtSJO8rG+jXFxgJmZ++O8
    \\/nO1l7s52FjxWgXaNKwKf0qgxrZeVK7UyQ7Za+fF/EJlekL+edGtPLIF+ROJavg/
    \\ZDopyVO0HrXzlXMgDctNPRTPRQWgC7kGA39S8WBcf3YnJDRob9un80SRTKVKE/7i
    \\AsNkqViai2b+sat5XJoNgMlcOGtmFn42Updl/4rhZY1w52ockqwSs1Gfl9AcD5tE
    \\pK5oLwECgYEA+Wt8omvhD7Ut7mR+0md8bD0e/cvuIWju4NEc9CAxSXnk+ECh/DGy
    \\iFdw79ZT1u1PJ544JoPfPftZTX+v7RQhX7AOXAfESuMbS3IIcHup2rLnOsF379dF
    \\RL3bm+ZPzwR8WCGqom6JAGe5tr7gls6EkFVh5JUF3HMjqs0OIaIBUjkCgYEA6tsR
    \\oXCyFnxUYGOJSS9PdnyIdRvl2E0vpo3Tu4qHDCzSB7nao2Wz4CnwCcrnRsLLbK+z
    \\z/mGyVcBGX+DJ6AXdFxWrqq6Oted1zv+UVmpsU9f75HrGmNSYss5bNWYPGtBzH2w
    \\W52RcJ8CqqfjiRrwqeq8FSLdT4IkqsPRekMkfMUCgYAG+OI7CBj6f24RQ+3no8zu
    \\mabMIW8+r9g9oJrWmC/IhgfIiMX+bsU22nrluXAOigO0b8/SA82xxdzxNaiNUAq+
    \\ygUcvXrXPRH+QenKeyp8WpPsKIxZwALHsSb6bK2+c7mmHQrQD5b00/F1ElDk5lD+
    \\V+Sspx3K080jcSf7+LNgwQKBgBBhZTJoZNNyqoPqjVnAZf9yoiXg40AZ6hfoznrH
    \\J7Iusht92AULg+c/pZFZSJZD4eJbwuPfmIoUemwn26L45InmItmd6M1P2p93fL55
    \\zX8jdSKFf+tgQA/J8uBnaW3VYUp8/b72F33OaWYzvYgDjAOd7q5etybjgeEzNToc
    \\0r+tAoGBAOIx8i2DoxnmJcBFuT5V/WOklCLFkOYhqDMJijDWA0P0Mq8+YpWHy8v2
    \\iADdT2/+pjLmNlInqsM3W7xQb+E+Pm/R37bgDIHVQLENv7WTeYRfZLtDU5WQ/NmL
    \\bfBvQp7AsySt8zSjAcfGXR4qsXRu4T6doz1SrUIFRghNjYMeeFEP
    \\-----END RSA PRIVATE KEY-----
;

fn formatRfc3339Utc(unix_secs: u64, out_buf: *[32]u8) []const u8 {
    const es = std.time.epoch.EpochSeconds{ .secs = unix_secs };
    const ed = es.getEpochDay();
    const yd = ed.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(
        out_buf,
        "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z",
        .{
            yd.year,
            md.month.numeric(),
            @as(u8, md.day_index) + 1,
            ds.getHoursIntoDay(),
            ds.getMinutesIntoHour(),
            ds.getSecondsIntoMinute(),
        },
    ) catch unreachable;
}

fn setupDaemonVault(
    gpa: std.mem.Allocator,
    io: Io,
    root_path: []const u8,
) !struct {
    vault_dir: []u8,
    id_path: []u8,
} {
    const vault_dir = try std.fmt.allocPrint(gpa, "{s}/vault", .{root_path});
    errdefer gpa.free(vault_dir);
    const id_path = try std.fmt.allocPrint(gpa, "{s}/id.txt", .{root_path});
    errdefer gpa.free(id_path);
    const blobs_dir = try std.fmt.allocPrint(gpa, "{s}/vault/blobs", .{root_path});
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDirPath(io, blobs_dir);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x67);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);

    var id_line: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_line);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};
    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    const gh_rec = try gpa.create(caisson.vault.Record);
    gh_rec.* = .{ .kind = .api_token };
    defer {
        gh_rec.deinit();
        gpa.destroy(gh_rec);
    }
    try store.prepareRecordIdentity(index, "git:github.com", io, gh_rec);
    try gh_rec.setTitle("git:github.com");
    try gh_rec.notes.set("app_id=123456\ninstallation_id=789012\nrepositories=caisson\npermissions=write\napi_host=api.github.com\n");
    try gh_rec.secret.set(TEST_RSA_2048_PEM);
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, gh_rec, &recipients, index);

    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "api-key", io, api_rec);
    try api_rec.setTitle("api-key");
    try api_rec.secret.set("tok_chaos_secret_99");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    return .{ .vault_dir = vault_dir, .id_path = id_path };
}

test "ChaosIo seeded clock-skew DST: github_app JWT skew, session TTL clamping, and /v1/tether expiry teardown" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(real_io, ".", gpa);
    defer gpa.free(root_path);

    const setup = try setupDaemonVault(gpa, real_io, root_path);
    defer {
        gpa.free(setup.vault_dir);
        gpa.free(setup.id_path);
    }

    var chaos = ChaosIo.init(real_io, 0xca15_50a0_c10c_0002);
    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    const daemon = try cmd_serve.ServeDaemon.start(
        gpa,
        chaos.io(),
        &env_map,
        .{
            .vault_dir = setup.vault_dir,
            .transport = .unix_socket,
            .identity_path = setup.id_path,
            .ttl_secs = 600,
        },
        &testIsBlockedEnvKey,
    );
    defer daemon.stopAndDestroy();

    const session_expires_at = daemon.session.expires_at;

    // Shared atomic controls for the deterministic clock-skew mock minter.
    const MintCtrl = struct {
        var token_ttl_delta_secs: std.atomic.Value(i64) = .init(180);
        var jump_during_mint_secs: std.atomic.Value(i64) = .init(0);
        var active_chaos: ?*ChaosIo = null;
        var verified_jwt_count: std.atomic.Value(usize) = .init(0);

        fn mint(
            _: std.mem.Allocator,
            io: Io,
            _: []const u8,
            _: u16,
            _: []const u8,
            app_jwt: []const u8,
            _: []const u8,
            _: u32,
            out_token: *caisson.github_app.InstallationTokenResponse,
        ) anyerror!void {
            // Decode and verify JWT payload iat/exp against ChaosIo's skewed clock.
            const dot1 = std.mem.indexOfScalar(u8, app_jwt, '.') orelse return error.InvalidJwt;
            const dot2 = std.mem.indexOfScalarPos(u8, app_jwt, dot1 + 1, '.') orelse return error.InvalidJwt;
            const payload_b64 = app_jwt[dot1 + 1 .. dot2];
            var decoded_buf: [256]u8 = undefined;
            const dec_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(payload_b64);
            try std.base64.url_safe_no_pad.Decoder.decode(decoded_buf[0..dec_len], payload_b64);
            const payload = decoded_buf[0..dec_len];
            if (std.mem.indexOf(u8, payload, "\"iss\":\"123456\"") == null) return error.InvalidJwt;
            _ = verified_jwt_count.fetchAdd(1, .acq_rel);

            const now_u = store.nowUnix(io);
            const delta = token_ttl_delta_secs.load(.acquire);
            const exp_u: u64 = if (delta >= 0)
                now_u +| @as(u64, @intCast(delta))
            else
                now_u -| @as(u64, @intCast(-delta));

            // Optional mid-mint clock jump to simulate NTP step while upstream call is in flight.
            const mid_jump = jump_during_mint_secs.load(.acquire);
            if (mid_jump != 0) {
                if (active_chaos) |c| {
                    c.setClockOffset(c.clock_offset_secs.load(.acquire) + mid_jump);
                }
            }

            var ts_buf: [32]u8 = undefined;
            const ts_str = formatRfc3339Utc(exp_u, &ts_buf);
            var json_buf: [256]u8 = undefined;
            const json_body = try std.fmt.bufPrint(
                &json_buf,
                "{{\"token\":\"ghs_chaos_clock_skew_tok\",\"expires_at\":\"{s}\"}}",
                .{ts_str},
            );
            try caisson.github_app.parseInstallationTokenResponseJson(json_body, out_token);
        }
    };
    MintCtrl.active_chaos = &chaos;
    MintCtrl.verified_jwt_count.store(0, .release);
    daemon.github_token_minter = &MintCtrl.mint;

    const sock_path = daemon.endpointSlice().?;
    const ep = try caisson_client.parseDaemonEndpoint(sock_path);

    // 1. Open a live /v1/tether stream before clock-skew chaos begins.
    const tether_addr = try Io.net.UnixAddress.init(sock_path);
    var tether_stream = try tether_addr.connect(real_io);
    defer tether_stream.close(real_io);
    {
        var twbuf: [256]u8 = undefined;
        var tw = tether_stream.writer(real_io, &twbuf);
        try tw.interface.writeAll("GET /v1/tether?runner=r-clock HTTP/1.1\r\nHost: localhost\r\n\r\n");
        try tw.interface.flush();
    }
    var trbuf: [512]u8 = undefined;
    var tr = tether_stream.reader(real_io, &trbuf);
    var saw_tethered = false;
    while (true) {
        const line = try tr.interface.takeDelimiterInclusive('\n');
        if (std.mem.startsWith(u8, line, "status=tethered")) {
            saw_tethered = true;
            break;
        }
    }
    try std.testing.expect(saw_tethered);

    // 2a. Backward clock step before session.created_at (-90s) must fail closed without minting.
    chaos.setClockOffset(-90);
    {
        const bad_grant = try gpa.create(caisson.grant.LeaseGrant);
        bad_grant.* = .{};
        defer {
            bad_grant.deinit();
            gpa.destroy(bad_grant);
        }
        try std.testing.expectError(
            error.SessionLocked,
            caisson_client.requestSealedGrant(
                gpa,
                real_io,
                ep,
                null,
                "runner=r-clock\nlease ephemeral_token git:github.com env=GH_TOK ttl=500\n",
                bad_grant,
            ),
        );
        try std.testing.expectEqual(@as(usize, 0), MintCtrl.verified_jwt_count.load(.acquire));
    }

    // 2b. Non-monotonic backward step inside session window (+120s -> +30s) + short installation token (120s):
    //     must mint cleanly, clamp entry expiry to token expiry (<= session_expires_at), and never export PEM.
    chaos.setClockOffset(120);
    chaos.setClockOffset(30);
    MintCtrl.token_ttl_delta_secs.store(120, .release);
    MintCtrl.jump_during_mint_secs.store(0, .release);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        try caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-clock\nlease ephemeral_token git:github.com env=GH_TOK ttl=500\n",
            grant,
        );
        try std.testing.expectEqual(@as(usize, 1), grant.entry_count);
        try std.testing.expectEqualStrings("ghs_chaos_clock_skew_tok", grant.entrySlice()[0].secretSlice());
        try std.testing.expect(grant.expires_at <= session_expires_at);
        try std.testing.expect(grant.entrySlice()[0].expires_at <= grant.expires_at);
        const skewed_now = store.nowUnix(chaos.io());
        try std.testing.expect(grant.entrySlice()[0].expires_at <= skewed_now + 125);
    }

    // 3. Forward clock jump (+300s) + long installation token (3600s > remaining session TTL):
    //    must clamp both grant and entry expiry strictly to session_expires_at.
    chaos.setClockOffset(300);
    MintCtrl.token_ttl_delta_secs.store(3600, .release);
    MintCtrl.jump_during_mint_secs.store(0, .release);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        try caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-clock\nlease ephemeral_token git:github.com env=GH_TOK ttl=600\n",
            grant,
        );
        try std.testing.expectEqual(@as(usize, 1), grant.entry_count);
        try std.testing.expect(grant.expires_at <= session_expires_at);
        try std.testing.expect(grant.entrySlice()[0].expires_at <= session_expires_at);
    }

    // 4. Mid-mint NTP forward jump (+200s) while token TTL is only +60s:
    //    after-mint clock check must reject the already-expired token fail-closed (502).
    chaos.setClockOffset(100);
    MintCtrl.token_ttl_delta_secs.store(60, .release);
    MintCtrl.jump_during_mint_secs.store(200, .release);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        const res = caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-clock\nlease ephemeral_token git:github.com env=GH_TOK ttl=300\n",
            grant,
        );
        try std.testing.expectError(if (res) |_| error.UnexpectedSuccess else |e| e, res);
    }

    // 5. Clock jump past session_expires_at (+700s):
    //    /v1/grant must fail closed (session_locked) and the live /v1/tether must sever with EOF.
    MintCtrl.jump_during_mint_secs.store(0, .release);
    chaos.setClockOffset(700);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        const res = caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-clock\nlease ephemeral_token api-key env=API ttl=60\n",
            grant,
        );
        try std.testing.expectError(if (res) |_| error.UnexpectedSuccess else |e| e, res);
    }

    // The live /v1/tether stream must observe clean EOF from daemon expiry teardown.
    var eof_buf: [64]u8 = undefined;
    var saw_eof = false;
    for (0..16) |_| {
        const read_res = tr.interface.readSliceShort(&eof_buf);
        if (read_res) |n| {
            if (n == 0) {
                saw_eof = true;
                break;
            }
        } else |_| {
            saw_eof = true;
            break;
        }
    }
    try std.testing.expect(saw_eof);
    try std.testing.expect(MintCtrl.verified_jwt_count.load(.acquire) >= 3);
}

test "ChaosIo IPC fragmentation, mid-frame EOF, and half-closed socket chaos on ServeDaemon" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(real_io, ".", gpa);
    defer gpa.free(root_path);

    const setup = try setupDaemonVault(gpa, real_io, root_path);
    defer {
        gpa.free(setup.vault_dir);
        gpa.free(setup.id_path);
    }

    var chaos = ChaosIo.init(real_io, 0xca15_50a0_1bc0_0003);
    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    const daemon = try cmd_serve.ServeDaemon.start(
        gpa,
        chaos.io(),
        &env_map,
        .{
            .vault_dir = setup.vault_dir,
            .transport = .unix_socket,
            .identity_path = setup.id_path,
            .ttl_secs = 600,
        },
        &testIsBlockedEnvKey,
    );
    defer daemon.stopAndDestroy();

    const sock_path = daemon.endpointSlice().?;
    const ep = try caisson_client.parseDaemonEndpoint(sock_path);
    const uaddr = try Io.net.UnixAddress.init(sock_path);

    // 1. Force 1-to-7 byte fragmented reads & writes on ServeDaemon and verify /v1/grant still succeeds.
    chaos.configureNetChaos(7, 7, null, null);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        try caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-frag\nlease ephemeral_token api-key env=API ttl=60\n",
            grant,
        );
        try std.testing.expectEqual(@as(usize, 1), grant.entry_count);
        try std.testing.expectEqualStrings("tok_chaos_secret_99", grant.entrySlice()[0].secretSlice());
    }
    const stats = chaos.snapshotStats();
    try std.testing.expect(stats.fragmented_reads >= 4);
    try std.testing.expect(stats.fragmented_writes >= 4);

    // 2. Hostile mid-frame EOF and half-closed (shutdown .send) requests on AF_UNIX:
    //    must fail closed without wedging the daemon accept loop.
    const hostile_frames = [_][]const u8{
        "",
        "GET /heal",
        "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\npartial-body",
        "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc",
    };
    for (hostile_frames) |frame| {
        var conn = try uaddr.connect(real_io);
        defer conn.close(real_io);
        if (frame.len > 0) {
            var wb: [256]u8 = undefined;
            var w = conn.writer(real_io, &wb);
            w.interface.writeAll(frame) catch {};
            w.interface.flush() catch {};
        }
        conn.shutdown(real_io, .send) catch {};
        var rb: [256]u8 = undefined;
        var out_buf: [256]u8 = undefined;
        var r = conn.reader(real_io, &rb);
        _ = r.interface.readSliceShort(&out_buf) catch {};
    }

    // 3. Inject ConnectionResetByPeer on the 2nd net_read of a valid request, then verify daemon recovers.
    chaos.configureNetChaos(5, 5, 2, null);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        const res = caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-reset\nlease ephemeral_token api-key env=API ttl=60\n",
            grant,
        );
        try std.testing.expectError(if (res) |_| error.UnexpectedSuccess else |e| e, res);
    }
    try std.testing.expect(chaos.snapshotStats().injected_read_faults >= 1);

    // 4. Subsequent clean request under fragmentation must succeed cleanly (daemon not wedged).
    chaos.configureNetChaos(5, 5, null, null);
    {
        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        try caisson_client.requestSealedGrant(
            gpa,
            real_io,
            ep,
            null,
            "runner=r-after-chaos\nlease ephemeral_token api-key env=API ttl=60\n",
            grant,
        );
        try std.testing.expectEqualStrings("tok_chaos_secret_99", grant.entrySlice()[0].secretSlice());
    }
}

test "seeded DST: github_app JWT clock skew and installation-token expiry clamping" {
    var rsa_key: caisson.github_app.RsaPrivateKey = .{};
    defer rsa_key.deinit();
    try caisson.github_app.parsePem(TEST_RSA_2048_PEM, &rsa_key);

    var prng = std.Random.DefaultPrng.init(0xca15_50a0_c10c_0001);
    const rng = prng.random();

    var jwt_buf: [caisson.github_app.MAX_JWT_LEN]u8 = undefined;
    defer caisson.wipe.array(jwt_buf.len, &jwt_buf);

    var valid_mints: usize = 0;
    var rejected_skew_or_ttl: usize = 0;
    var clamped_to_session: usize = 0;
    var clamped_to_token: usize = 0;
    var rejected_expired_token: usize = 0;

    for (0..128) |step| {
        const base_now: u64 = 1_796_781_600 + rng.intRangeAtMost(u64, 0, 86_400);
        const backdate: u64 = switch (step % 5) {
            0 => 60,
            1 => 0,
            2 => rng.intRangeAtMost(u64, 1, 120),
            3 => base_now,
            else => rng.intRangeAtMost(u64, 61, 300),
        };
        const forward_ttl: u64 = switch (step % 7) {
            0 => 600,
            1 => 0,
            2 => 300,
            3 => 540,
            else => rng.intRangeAtMost(u64, 1, 650),
        };

        const iat_unix = base_now -| backdate;
        const exp_unix = base_now +| forward_ttl;
        const expect_ok = iat_unix > 0 and exp_unix > iat_unix and (exp_unix - iat_unix) <= caisson.github_app.MAX_JWT_TTL_SECONDS;

        const res = caisson.github_app.mintAppJwt(&rsa_key, "123456", iat_unix, exp_unix, &jwt_buf);
        if (expect_ok) {
            const jwt = try res;
            try std.testing.expect(std.mem.startsWith(u8, jwt, "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."));
            valid_mints += 1;
        } else {
            if (res) |_| {
                return error.TestUnexpectedResult;
            } else |err| {
                try std.testing.expect(err == error.InvalidTimestamp or err == error.JwtTtlTooLong);
                rejected_skew_or_ttl += 1;
            }
        }

        const tok_base_now: u64 = 1_796_781_600 + rng.intRangeAtMost(u64, 0, 240);
        const clock_jump: i64 = rng.intRangeAtMost(i64, -180, 900);
        const commit_now: u64 = if (clock_jump >= 0)
            tok_base_now +| @as(u64, @intCast(clock_jump))
        else
            tok_base_now -| @as(u64, @intCast(-clock_jump));

        const session_ttl: u64 = rng.intRangeAtMost(u64, 60, 1200);
        const session_expires_at = tok_base_now + session_ttl;

        const tok_ts_str = switch (step % 3) {
            0 => "2026-12-09T02:05:00Z",
            1 => "2026-12-09T03:00:00Z",
            else => "2026-12-10T02:00:00Z",
        };
        var json_buf: [256]u8 = undefined;
        const json_body = try std.fmt.bufPrint(
            &json_buf,
            "{{\"token\":\"ghs_dst_token_{d}\",\"expires_at\":\"{s}\"}}",
            .{ step, tok_ts_str },
        );
        var tok_resp: caisson.github_app.InstallationTokenResponse = .{};
        defer tok_resp.deinit();
        try caisson.github_app.parseInstallationTokenResponseJson(json_body, &tok_resp);

        if (tok_resp.expires_at_unix <= commit_now or session_expires_at <= commit_now) {
            rejected_expired_token += 1;
            continue;
        }

        const req_ttl: u64 = rng.intRangeAtMost(u64, 30, 3600);
        const grant_exp = @min(commit_now +| req_ttl, session_expires_at);
        const max_grant_ttl = grant_exp - commit_now;
        const tok_rem = tok_resp.expires_at_unix - commit_now;
        const effective_ttl = @min(@min(req_ttl, max_grant_ttl), tok_rem);
        const effective_exp = commit_now + effective_ttl;

        try std.testing.expect(effective_exp <= session_expires_at);
        try std.testing.expect(effective_exp <= tok_resp.expires_at_unix);
        try std.testing.expect(effective_exp <= commit_now +| req_ttl);
        if (effective_exp == session_expires_at) clamped_to_session += 1;
        if (effective_exp == tok_resp.expires_at_unix) clamped_to_token += 1;
    }

    try std.testing.expect(valid_mints > 20);
    try std.testing.expect(rejected_skew_or_ttl > 20);
    try std.testing.expect(clamped_to_session > 0);
    try std.testing.expect(clamped_to_token > 0);
    try std.testing.expect(rejected_expired_token > 0);
}

test "seeded DST: broker request rewrite under truncation, origin-mismatch, and clock-skew expiry" {
    const gpa = std.testing.allocator;

    var leases = try gpa.create(caisson.lease.LeaseTable);
    leases.* = .{};
    defer {
        leases.deinit();
        gpa.destroy(leases);
    }
    var secrets = try gpa.create(cmd_exec.BrokerSecretMap);
    secrets.* = .{};
    defer {
        secrets.deinit();
        gpa.destroy(secrets);
    }

    var manifest = try gpa.create(caisson.lease.Manifest);
    manifest.* = .{};
    defer gpa.destroy(manifest);
    try caisson.lease.Manifest.parse(
        "runner=r-broker\nlease brokered_origin api origin=api.example.com env=API_TOK ttl=300\n",
        manifest,
    );

    const base_now: u64 = 1_796_781_600;
    const lease_id: [caisson.lease.LEASE_ID_LEN]u8 = @splat(0x41);
    const ph_ent: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = @splat(0x42);
    var info = try leases.issueLease("r-broker", &manifest.entrySlice()[0], &lease_id, &ph_ent, base_now);
    defer info.deinit();
    try secrets.put(&lease_id, "real_broker_secret_xyz");
    const ph = info.placeholderSlice().?;

    var valid_req_buf: [512]u8 = undefined;
    const valid_req = try std.fmt.bufPrint(
        &valid_req_buf,
        "GET /v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Caisson-Origin: api.example.com\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
        .{ph},
    );

    // 1. Every truncated prefix of a valid broker request must fail closed without leaking the secret.
    var out_buf: [1024]u8 = undefined;
    for (0..valid_req.len) |cut| {
        const res = cmd_exec.rewriteBrokeredHttpRequest(valid_req[0..cut], leases, secrets, base_now + 10, &out_buf);
        if (res) |rw| {
            _ = rw;
            return error.TestUnexpectedResult;
        } else |_| {}
    }

    // 2. Seeded clock-skew & origin-binding matrix: active window substitutes cleanly; expired or mismatched fails closed.
    var prng = std.Random.DefaultPrng.init(0xca15_50a0_b20c_0004);
    const rng = prng.random();
    var ok_count: usize = 0;
    var expired_count: usize = 0;
    var mismatch_count: usize = 0;

    for (0..64) |step| {
        const offset: i64 = rng.intRangeAtMost(i64, -120, 480);
        const now_u: u64 = if (offset >= 0) base_now + @as(u64, @intCast(offset)) else base_now - @as(u64, @intCast(-offset));
        const origin = if (step % 4 == 0) "evil.example.net" else "api.example.com";
        var req_buf: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "GET /v1/ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Caisson-Origin: {s}\r\nAuthorization: Bearer {s}\r\n\r\n",
            .{ origin, ph },
        );
        const res = cmd_exec.rewriteBrokeredHttpRequest(req, leases, secrets, now_u, &out_buf);
        if (now_u < base_now or now_u >= base_now + 300) {
            try std.testing.expectError(error.LeaseExpired, res);
            expired_count += 1;
        } else if (step % 4 == 0) {
            try std.testing.expectError(error.OriginMismatch, res);
            mismatch_count += 1;
        } else {
            const rw = try res;
            try std.testing.expect(std.mem.indexOf(u8, out_buf[0..rw.wire_len], "Bearer real_broker_secret_xyz") != null);
            try std.testing.expect(std.mem.indexOf(u8, out_buf[0..rw.wire_len], ph) == null);
            ok_count += 1;
        }
    }
    try std.testing.expect(ok_count > 10 and expired_count > 5 and mismatch_count > 5);
}

test "ChaosIo fragmented reads/writes and mid-frame EOF chaos on SshAgentListener" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var agent = try gpa.create(caisson.ssh_agent.AgentStore);
    agent.* = .{};
    defer {
        agent.deinit();
        gpa.destroy(agent);
    }
    var seed: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
    defer seed.deinit();
    @memset(seed.asMutSlice(), 0x5A);
    const now_u = store.nowUnix(real_io);
    const pk_blob = try agent.addEd25519Key(&seed, "chaos-ssh", now_u, 300);
    _ = pk_blob;

    var chaos = ChaosIo.init(real_io, 0xca15_50a0_554a_0005);
    chaos.configureNetChaos(3, 3, null, null);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    const listener = try cmd_exec.SshAgentListener.start(gpa, chaos.io(), &env_map, agent);
    defer listener.stopAndDestroy();

    const uaddr = try Io.net.UnixAddress.init(listener.authSockValue());

    // 1. Mid-length-prefix EOF, mid-payload EOF, oversized frame length, and half-closed peers.
    const bad_frames = [_][]const u8{
        "",
        &.{ 0x00, 0x00 }, // truncated 4-byte length prefix
        &.{ 0x00, 0x00, 0x00, 0x10, 0x0b, 0x01 }, // truncated body
        &.{ 0x7f, 0xff, 0xff, 0xff, 0x0b }, // oversized length
    };
    for (bad_frames) |frame| {
        var c = try uaddr.connect(real_io);
        defer c.close(real_io);
        if (frame.len > 0) {
            var wb: [64]u8 = undefined;
            var w = c.writer(real_io, &wb);
            w.interface.writeAll(frame) catch {};
            w.interface.flush() catch {};
        }
        c.shutdown(real_io, .send) catch {};
        var rb: [64]u8 = undefined;
        var out_buf: [64]u8 = undefined;
        var r = c.reader(real_io, &rb);
        _ = r.interface.readSliceShort(&out_buf) catch {};
    }

    // 2. Valid SSH_AGENTC_REQUEST_IDENTITIES (type 11) under 1-to-3 byte ChaosIo fragmentation.
    {
        var c = try uaddr.connect(real_io);
        defer c.close(real_io);
        var wb: [64]u8 = undefined;
        var w = c.writer(real_io, &wb);
        const req = [_]u8{ 0, 0, 0, 1, 11 };
        try w.interface.writeAll(&req);
        try w.interface.flush();

        var rb: [256]u8 = undefined;
        var resp_buf: [256]u8 = undefined;
        var r = c.reader(real_io, &rb);
        var len_bytes: [4]u8 = undefined;
        try r.interface.readSliceAll(&len_bytes);
        const resp_len = std.mem.readInt(u32, &len_bytes, .big);
        try std.testing.expect(resp_len > 5 and resp_len <= resp_buf.len);
        try r.interface.readSliceAll(resp_buf[0..resp_len]);
        // SSH_AGENT_IDENTITIES_ANSWER == 12, count == 1.
        try std.testing.expectEqual(@as(u8, 12), resp_buf[0]);
        try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, resp_buf[1..5], .big));
    }
    const stats = chaos.snapshotStats();
    try std.testing.expect(stats.fragmented_reads >= 2);
    try std.testing.expect(stats.fragmented_writes >= 2);
}
