const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const store = @import("vault_store.zig");
const cmd_exec = @import("cmd_exec.zig");

pub const MAX_SERVE_REQ_BYTES: usize = 64 * 1024;
pub const MAX_SERVE_RESP_BYTES: usize = 256 * 1024;
pub const BEARER_TOKEN_BYTES: usize = 32;
pub const BEARER_TOKEN_HEX_LEN: usize = BEARER_TOKEN_BYTES * 2;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
const SOCKET_IO_TIMEOUT_SECS: i64 = 5;

pub const ServeArgs = struct {
    vault_dir: []const u8,
    token_file: []const u8,
    identity_path: ?[]const u8 = null,
    passphrase_env: ?[]const u8 = null,
    revocations_path: ?[]const u8 = null,
    bind: cmd_exec.LoopbackTarget = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 },
    ttl_secs: u64 = DEFAULT_SESSION_TTL_SECS,
};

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

/// Parses and validates a loopback-only IPv4 `127.x.y.z:port` bind address.
/// Port `0` is allowed to request an ephemeral OS-assigned loopback port.
/// Fails closed with `error.NonLoopbackBind` for any address outside `127.0.0.0/8`.
pub fn parseLoopbackBind(raw: []const u8) !cmd_exec.LoopbackTarget {
    const colon = std.mem.indexOfScalar(u8, raw, ':') orelse return error.NonLoopbackBind;
    if (std.mem.indexOfScalarPos(u8, raw, colon + 1, ':') != null) return error.NonLoopbackBind;
    const host = raw[0..colon];
    const port_str = raw[colon + 1 ..];
    if (port_str.len == 0) return error.NonLoopbackBind;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.NonLoopbackBind;
    const ipv4 = parseIpv4Literal(host) orelse return error.NonLoopbackBind;
    if (ipv4[0] != 127) return error.NonLoopbackBind;
    return .{ .ipv4 = ipv4, .port = port };
}

/// Parses:
/// `caisson serve --dir <vault-dir> --token-file <path> [-k <id>] [--passphrase-env <ENV>] [--revocations <rev.bin>] [--bind <127.x.y.z:port>] [--ttl <secs>]`
pub fn parseServeArgs(args: []const []const u8) !ServeArgs {
    var vault_dir: ?[]const u8 = null;
    var token_file: ?[]const u8 = null;
    var identity_path: ?[]const u8 = null;
    var passphrase_env: ?[]const u8 = null;
    var revocations_path: ?[]const u8 = null;
    var bind: cmd_exec.LoopbackTarget = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 };
    var ttl_secs: u64 = DEFAULT_SESSION_TTL_SECS;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--token-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            token_file = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--passphrase-env")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const env_name = args[i + 1];
            if (env_name.len == 0 or env_name[0] == '-' or !caisson.bundle.isValidEnvKey(env_name)) {
                return error.MissingFlagValue;
            }
            passphrase_env = env_name;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--revocations")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            revocations_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--bind")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            bind = try parseLoopbackBind(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, arg, "--ttl")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const parsed_ttl = std.fmt.parseInt(u64, args[i + 1], 10) catch return error.InvalidSessionTtl;
            if (parsed_ttl == 0 or parsed_ttl > caisson.session.MAX_SESSION_TTL_SECS) {
                return error.InvalidSessionTtl;
            }
            ttl_secs = parsed_ttl;
            i += 2;
        } else {
            return error.UnknownFlag;
        }
    }

    return .{
        .vault_dir = vault_dir orelse return error.MissingVaultDir,
        .token_file = token_file orelse return error.MissingTokenFile,
        .identity_path = identity_path,
        .passphrase_env = passphrase_env,
        .revocations_path = revocations_path,
        .bind = bind,
        .ttl_secs = ttl_secs,
    };
}

fn containsCtlOrLineBreak(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

const SessionRecord = struct {
    title: [caisson.vault.MAX_TITLE_LEN]u8 = @splat(0),
    title_len: u8 = 0,
    kind: caisson.vault.RecordKind = .api_token,
    blob_id: caisson.vault.BlobId = @splat(0),
    sealed_bytes: []u8 = &.{},

    fn titleSlice(self: *const SessionRecord) []const u8 {
        return self.title[0..@min(self.title_len, caisson.vault.MAX_TITLE_LEN)];
    }

    fn deinit(self: *SessionRecord, gpa: std.mem.Allocator) void {
        if (self.sealed_bytes.len > 0) {
            caisson.wipe.slice(self.sealed_bytes);
            gpa.free(self.sealed_bytes);
            self.sealed_bytes = &.{};
        }
        caisson.wipe.array(self.title.len, &self.title);
        caisson.wipe.array(self.blob_id.len, &self.blob_id);
        self.title_len = 0;
    }
};

/// In-memory vault cache where every record is re-sealed under the daemon's
/// ephemeral `EphemeralSession` X-Wing public key. The master identity key is
/// wiped immediately after startup, and expiring or destroying the session
/// renders every cached record cryptographically unreadable.
pub const SessionVault = struct {
    entries: std.ArrayList(SessionRecord) = .empty,

    pub fn deinit(self: *SessionVault, gpa: std.mem.Allocator) void {
        for (self.entries.items) |*e| e.deinit(gpa);
        self.entries.deinit(gpa);
    }

    pub fn count(self: *const SessionVault) usize {
        return self.entries.items.len;
    }

    pub fn loadAndWipeMaster(
        self: *SessionVault,
        gpa: std.mem.Allocator,
        io: Io,
        vault_dir: []const u8,
        master_sk: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
        session: *caisson.session.EphemeralSession,
        now_unix: u64,
        ttl_secs: u64,
    ) !void {
        defer master_sk.deinit();
        errdefer self.deinit(gpa);

        var session_id: [caisson.session.SESSION_ID_LEN]u8 = undefined;
        defer caisson.wipe.array(session_id.len, &session_id);
        try io.randomSecure(&session_id);

        var session_seed: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
        defer session_seed.deinit();
        try io.randomSecure(session_seed.asMutSlice());

        var session_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
        defer caisson.wipe.array(session_pk.len, &session_pk);
        try caisson.hpke.XWing.derivePublicKey(&session_seed, &session_pk);
        const session_recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = session_pk }};

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try store.loadVaultIndex(gpa, io, vault_dir, master_sk, index);

        const wire_buf = try gpa.alloc(u8, store.MAX_BLOB_FILE_BYTES);
        defer {
            caisson.wipe.slice(wire_buf);
            gpa.free(wire_buf);
        }

        for (index.slice()) |*idx_entry| {
            if (idx_entry.kind == .tombstone) continue;

            var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
            const rel_path = try caisson.vault.formatBlobPath(&idx_entry.blob_id, &rel_buf);
            const full_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
            defer gpa.free(full_path);

            const blob_bytes = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
            defer gpa.free(blob_bytes);

            const rec = try gpa.create(caisson.vault.Record);
            rec.* = .{};
            defer {
                rec.deinit();
                gpa.destroy(rec);
            }
            try caisson.vault.unsealRecordXWing(blob_bytes, &idx_entry.blob_id, master_sk, rec);

            var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
            defer file_key.deinit();
            var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
            defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
            var seeds = [_]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN){.empty};
            defer seeds[0].deinit();
            try store.fillSealRandom(io, &file_key, &payload_nonce, &seeds);

            const sealed = try caisson.vault.sealRecordDeterministic(
                rec,
                &session_recipients,
                &file_key,
                &payload_nonce,
                &seeds,
                wire_buf,
            );

            const owned_blob = try gpa.alloc(u8, sealed.bytes.len);
            errdefer {
                caisson.wipe.slice(owned_blob);
                gpa.free(owned_blob);
            }
            @memcpy(owned_blob, sealed.bytes);

            var sr: SessionRecord = .{
                .kind = rec.kind,
                .blob_id = sealed.id,
                .sealed_bytes = owned_blob,
            };
            const title = idx_entry.titleSlice();
            @memcpy(sr.title[0..title.len], title);
            sr.title_len = @intCast(title.len);
            try self.entries.append(gpa, sr);
        }

        // Initialize the ephemeral session and unconditionally wipe `master_sk`.
        try session.initFromMasterKey(master_sk, &session_id, &session_seed, now_unix, ttl_secs);
    }

    pub fn unsealByTitle(
        self: *const SessionVault,
        title: []const u8,
        session: *const caisson.session.EphemeralSession,
        now_unix: u64,
        out_record: *caisson.vault.Record,
    ) !void {
        const sk = try session.secretKey(now_unix);
        for (self.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.titleSlice(), title)) {
                try caisson.vault.unsealRecordXWing(entry.sealed_bytes, &entry.blob_id, sk, out_record);
                return;
            }
        }
        return error.RecordNotFound;
    }
};

/// Constant-time verification of an `Authorization: Bearer <64-hex>` header value.
pub fn verifyBearerHeader(header_value: []const u8, expected_hex: *const [BEARER_TOKEN_HEX_LEN]u8) bool {
    const prefix = "Bearer ";
    if (header_value.len != prefix.len + BEARER_TOKEN_HEX_LEN) return false;
    if (!std.ascii.eqlIgnoreCase(header_value[0..prefix.len], prefix)) return false;
    var candidate: [BEARER_TOKEN_HEX_LEN]u8 = undefined;
    defer caisson.wipe.array(candidate.len, &candidate);
    @memcpy(&candidate, header_value[prefix.len..]);
    return std.crypto.timing_safe.eql([BEARER_TOKEN_HEX_LEN]u8, candidate, expected_hex.*);
}

fn setSocketTimeouts(stream: Io.net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = SOCKET_IO_TIMEOUT_SECS, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, tv_bytes) catch {};
}

const WinWatchdogApi = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = ?[*:0]const u16;
    const INFINITE: DWORD = 0xFFFFFFFF;

    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;

    fn abortAfdSocket(handle: HANDLE) void {
        const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return;
        defer win.CloseHandle(ev);
        var info: win.AFD.PARTIAL_DISCONNECT_INFO = .{
            .DisconnectMode = .{ .SEND = true, .RECEIVE = true, .ABORTIVE = true },
            .Timeout = -1,
        };
        var iosb: win.IO_STATUS_BLOCK = undefined;
        const status = win.ntdll.NtDeviceIoControlFile(
            handle,
            ev,
            null,
            null,
            &iosb,
            win.IOCTL.AFD.PARTIAL_DISCONNECT,
            @ptrCast(&info),
            @sizeOf(win.AFD.PARTIAL_DISCONNECT_INFO),
            null,
            0,
        );
        if (status == .PENDING) {
            _ = WaitForSingleObject(ev, INFINITE);
        }
    }
} else struct {};

const ActiveSocketSlot = struct {
    const Handle = Io.net.Socket.Handle;
    const EMPTY: usize = std.math.maxInt(usize);

    mutex: Io.Mutex = .init,
    raw: usize = EMPTY,

    fn set(self: *ActiveSocketSlot, io: Io, h: Handle) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = if (builtin.os.tag == .windows) @intFromPtr(h) else @intCast(h);
    }

    fn clear(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = EMPTY;
    }

    fn shutdown(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.raw == EMPTY) return;
        const handle: Handle = if (builtin.os.tag == .windows) @ptrFromInt(self.raw) else @intCast(self.raw);
        if (builtin.os.tag == .windows) {
            WinWatchdogApi.abortAfdSocket(handle);
            return;
        }
        const st: Io.net.Stream = .{
            .socket = .{
                .handle = handle,
                .address = .{ .ip4 = .loopback(0) },
            },
        };
        st.shutdown(io, .both) catch {};
    }
};

pub const ServeDaemon = struct {
    gpa: std.mem.Allocator,
    io: Io,
    server: Io.net.Server,
    bind_ipv4: [4]u8,
    port: u16,
    token_hex: [BEARER_TOKEN_HEX_LEN]u8 = @splat(0),
    token_file_path: []u8,
    revocations_path: ?[]u8 = null,
    session: caisson.session.EphemeralSession = .{},
    vault: SessionVault = .{},
    leases: caisson.lease.LeaseTable = .{},
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    stop: std.atomic.Value(bool) = .init(false),
    active_client_fd: ActiveSocketSlot = .{},
    win_deadline_ms: std.atomic.Value(u64) = .init(0),
    win_wake_event: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void = if (builtin.os.tag == .windows) null else {},
    watchdog_thread: ?std.Thread = null,
    thread: ?std.Thread = null,
    test_clock_offset_secs: std.atomic.Value(u64) = .init(0),

    fn nowUnix(self: *const ServeDaemon) u64 {
        return store.nowUnix(self.io) +| self.test_clock_offset_secs.load(.acquire);
    }

    fn armWindowsDeadline(self: *ServeDaemon) void {
        if (builtin.os.tag != .windows) return;
        const timeout_ms: u64 = @intCast(SOCKET_IO_TIMEOUT_SECS * 1000);
        self.win_deadline_ms.store(WinWatchdogApi.GetTickCount64() +| timeout_ms, .release);
    }

    fn clearWindowsDeadline(self: *ServeDaemon) void {
        if (builtin.os.tag != .windows) return;
        self.win_deadline_ms.store(0, .release);
    }

    fn watchdogLoop(self: *ServeDaemon) void {
        if (builtin.os.tag != .windows) return;
        const wake_ev = self.win_wake_event orelse return;
        while (!self.stop.load(.acquire)) {
            _ = WinWatchdogApi.WaitForSingleObject(wake_ev, 250);
            if (self.stop.load(.acquire)) break;
            const deadline = self.win_deadline_ms.load(.acquire);
            if (deadline != 0 and WinWatchdogApi.GetTickCount64() >= deadline) {
                self.active_client_fd.shutdown(self.io);
                self.win_deadline_ms.store(0, .release);
            }
        }
    }

    pub fn start(
        gpa: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        parsed: ServeArgs,
        isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    ) !*ServeDaemon {
        if (parsed.ttl_secs == 0 or parsed.ttl_secs > caisson.session.MAX_SESSION_TTL_SECS) {
            return error.InvalidSessionTtl;
        }

        // Load master identity, re-seal vault records under ephemeral session key, and wipe master_sk.
        var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer master_sk.deinit();
        try cmd_exec.loadMasterIdentity(gpa, io, env_map, parsed.identity_path, parsed.passphrase_env, &master_sk);

        var session: caisson.session.EphemeralSession = .{};
        errdefer session.deinit();
        var vault: SessionVault = .{};
        errdefer vault.deinit(gpa);

        const now_unix = store.nowUnix(io);
        try vault.loadAndWipeMaster(gpa, io, parsed.vault_dir, &master_sk, &session, now_unix, parsed.ttl_secs);

        // Mint 256-bit CSPRNG bearer token and persist atomically with owner-only permissions.
        var raw_token: [BEARER_TOKEN_BYTES]u8 = undefined;
        defer caisson.wipe.array(raw_token.len, &raw_token);
        try io.randomSecure(&raw_token);
        var token_hex = std.fmt.bytesToHex(raw_token, .lower);
        defer caisson.wipe.array(token_hex.len, &token_hex);

        var token_line: [BEARER_TOKEN_HEX_LEN + 1]u8 = undefined;
        defer caisson.wipe.array(token_line.len, &token_line);
        @memcpy(token_line[0..BEARER_TOKEN_HEX_LEN], &token_hex);
        token_line[BEARER_TOKEN_HEX_LEN] = '\n';

        const token_file_owned = try gpa.dupe(u8, parsed.token_file);
        errdefer gpa.free(token_file_owned);
        try store.writeAtomicFile(gpa, io, token_file_owned, &token_line, true);
        errdefer Io.Dir.cwd().deleteFile(io, token_file_owned) catch {};

        const rev_owned: ?[]u8 = if (parsed.revocations_path) |rp|
            try gpa.dupe(u8, rp)
        else
            null;
        errdefer if (rev_owned) |rp| gpa.free(rp);

        const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = parsed.bind.ipv4, .port = parsed.bind.port } };
        var server = try addr.listen(io, .{ .reuse_address = true });
        errdefer server.deinit(io);
        const bound_port = server.socket.address.getPort();

        const self = try gpa.create(ServeDaemon);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .server = server,
            .bind_ipv4 = parsed.bind.ipv4,
            .port = bound_port,
            .token_hex = token_hex,
            .token_file_path = token_file_owned,
            .revocations_path = rev_owned,
            .session = session,
            .vault = vault,
            .isBlockedEnvKeyFn = isBlockedEnvKeyFn,
        };
        errdefer {
            caisson.wipe.array(self.token_hex.len, &self.token_hex);
            self.session.deinit();
            self.vault.deinit(gpa);
            self.leases.deinit();
            gpa.destroy(self);
        }

        if (builtin.os.tag == .windows) {
            self.win_wake_event = WinWatchdogApi.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.WatchdogInitFailed;
            errdefer if (self.win_wake_event) |ev| {
                std.os.windows.CloseHandle(ev);
                self.win_wake_event = null;
            };
            self.watchdog_thread = try std.Thread.spawn(.{}, watchdogLoop, .{self});
            errdefer {
                self.stop.store(true, .release);
                if (self.win_wake_event) |ev| _ = WinWatchdogApi.SetEvent(ev);
                if (self.watchdog_thread) |wt| {
                    wt.join();
                    self.watchdog_thread = null;
                }
            }
        }

        self.thread = try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    pub fn wait(self: *ServeDaemon) void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn stopAndDestroy(self: *ServeDaemon) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| _ = WinWatchdogApi.SetEvent(ev);
        }
        self.active_client_fd.shutdown(self.io);
        const wake_addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = self.bind_ipv4, .port = self.port } };
        if (wake_addr.connect(self.io, .{ .mode = .stream })) |s| {
            s.close(self.io);
        } else |_| {}
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.watchdog_thread) |wt| {
            wt.join();
            self.watchdog_thread = null;
        }
        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| {
                std.os.windows.CloseHandle(ev);
                self.win_wake_event = null;
            }
        }
        self.server.deinit(self.io);
        Io.Dir.cwd().deleteFile(self.io, self.token_file_path) catch {};
        self.gpa.free(self.token_file_path);
        if (self.revocations_path) |rp| self.gpa.free(rp);
        caisson.wipe.array(self.token_hex.len, &self.token_hex);
        self.session.deinit();
        self.vault.deinit(self.gpa);
        self.leases.deinit();
        self.gpa.destroy(self);
    }

    fn serveLoop(self: *ServeDaemon) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.server.accept(self.io) catch break;
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) break;
            setSocketTimeouts(stream);
            self.active_client_fd.set(self.io, stream.socket.handle);
            defer self.active_client_fd.clear(self.io);
            self.armWindowsDeadline();
            defer self.clearWindowsDeadline();
            if (self.stop.load(.acquire)) break;
            self.handleConnection(stream);
        }
    }

    fn writeHttpResponse(
        self: *ServeDaemon,
        stream: Io.net.Stream,
        status_line: []const u8,
        extra_header: ?[]const u8,
        body: []const u8,
    ) void {
        var wbuf: [4096]u8 = undefined;
        defer caisson.wipe.array(wbuf.len, &wbuf);
        var w = stream.writer(self.io, &wbuf);
        w.interface.print("HTTP/1.1 {s}\r\nContent-Type: text/plain; charset=utf-8\r\n", .{status_line}) catch return;
        if (extra_header) |hdr| {
            w.interface.print("{s}\r\n", .{hdr}) catch return;
        }
        w.interface.print("Content-Length: {d}\r\nConnection: close\r\n\r\n", .{body.len}) catch return;
        if (body.len > 0) {
            w.interface.writeAll(body) catch return;
        }
        w.interface.flush() catch {};
    }

    fn handleConnection(self: *ServeDaemon, stream: Io.net.Stream) void {
        const req_buf = self.gpa.alloc(u8, MAX_SERVE_REQ_BYTES) catch return;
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
        var saw_content_len = false;
        var saw_auth = false;
        var auth_ok = false;

        while (total < req_buf.len) {
            const line = r.interface.takeDelimiterInclusive('\n') catch break;
            if (line.len > req_buf.len - total) {
                self.writeHttpResponse(stream, "413 Payload Too Large", null, "payload_too_large\n");
                return;
            }
            @memcpy(req_buf[total..][0..line.len], line);
            total += line.len;
            if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) {
                head_end = total;
                break;
            }
            if (total > line.len) {
                if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                    const name = std.mem.trim(u8, line[0..colon], " \t");
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t\r\n");
                    if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                        self.writeHttpResponse(stream, "400 Bad Request", null, "unsupported_transfer_encoding\n");
                        return;
                    }
                    if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                        if (saw_content_len) {
                            self.writeHttpResponse(stream, "400 Bad Request", null, "duplicate_content_length\n");
                            return;
                        }
                        content_len = std.fmt.parseInt(usize, val, 10) catch {
                            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_content_length\n");
                            return;
                        };
                        saw_content_len = true;
                    }
                    if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                        if (saw_auth) {
                            self.writeHttpResponse(stream, "400 Bad Request", null, "duplicate_authorization\n");
                            return;
                        }
                        saw_auth = true;
                        auth_ok = verifyBearerHeader(val, &self.token_hex);
                    }
                }
            }
        }

        const header_bytes = head_end orelse {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_http_request\n");
            return;
        };

        if (!saw_auth or !auth_ok) {
            self.writeHttpResponse(stream, "401 Unauthorized", "WWW-Authenticate: Bearer", "unauthorized\n");
            return;
        }

        if (content_len > 0) {
            if (content_len > req_buf.len - total) {
                self.writeHttpResponse(stream, "413 Payload Too Large", null, "payload_too_large\n");
                return;
            }
            const body_dst = req_buf[total..][0..content_len];
            var body_read: usize = 0;
            while (body_read < content_len) {
                const n = r.interface.readSliceShort(body_dst[body_read..]) catch break;
                if (n == 0) break;
                body_read += n;
            }
            if (body_read < content_len) {
                self.writeHttpResponse(stream, "400 Bad Request", null, "truncated_body\n");
                return;
            }
            total += content_len;
        }

        const head = req_buf[0..header_bytes];
        const first_nl = std.mem.indexOfScalar(u8, head, '\n') orelse {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_request_line\n");
            return;
        };
        const req_line = std.mem.trimEnd(u8, head[0..first_nl], "\r");
        var tok = std.mem.tokenizeScalar(u8, req_line, ' ');
        const method = tok.next() orelse {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_request_line\n");
            return;
        };
        const target = tok.next() orelse {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_request_line\n");
            return;
        };
        const version = tok.next() orelse {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_request_line\n");
            return;
        };
        if (tok.next() != null or !std.mem.startsWith(u8, version, "HTTP/1.")) {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_request_line\n");
            return;
        }

        const body = req_buf[header_bytes..total];

        if (std.mem.eql(u8, target, "/healthz")) {
            if (!std.mem.eql(u8, method, "GET")) {
                self.writeHttpResponse(stream, "405 Method Not Allowed", null, "method_not_allowed\n");
                return;
            }
            self.handleHealthz(stream);
        } else if (std.mem.eql(u8, target, "/v1/lease")) {
            if (!std.mem.eql(u8, method, "POST")) {
                self.writeHttpResponse(stream, "405 Method Not Allowed", null, "method_not_allowed\n");
                return;
            }
            self.handleLease(stream, body);
        } else if (std.mem.eql(u8, target, "/v1/revoke")) {
            if (!std.mem.eql(u8, method, "POST")) {
                self.writeHttpResponse(stream, "405 Method Not Allowed", null, "method_not_allowed\n");
                return;
            }
            self.handleRevoke(stream, body);
        } else if (std.mem.eql(u8, target, "/v1/shutdown")) {
            if (!std.mem.eql(u8, method, "POST")) {
                self.writeHttpResponse(stream, "405 Method Not Allowed", null, "method_not_allowed\n");
                return;
            }
            self.stop.store(true, .release);
            self.writeHttpResponse(stream, "200 OK", null, "status=shutting_down\n");
        } else {
            self.writeHttpResponse(stream, "404 Not Found", null, "not_found\n");
        }
    }

    fn handleHealthz(self: *ServeDaemon, stream: Io.net.Stream) void {
        const now = self.nowUnix();
        _ = self.session.expireIfNeeded(now);
        _ = self.leases.pruneExpired(now);
        if (!self.session.isValid(now)) {
            self.writeHttpResponse(stream, "503 Service Unavailable", null, "status=locked\n");
            return;
        }
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &buf,
            "status=ok\nsession_expires_at={d}\nactive_leases={d}\ncached_records={d}\n",
            .{ self.session.expires_at, self.leases.active_count, self.vault.count() },
        ) catch return;
        self.writeHttpResponse(stream, "200 OK", null, msg);
    }

    fn isRunnerExternallyRevoked(self: *ServeDaemon, runner_id: []const u8, now_unix: u64) !bool {
        const rev_path = self.revocations_path orelse return false;
        const rev_raw = try Io.Dir.cwd().readFileAlloc(self.io, rev_path, self.gpa, .limited(store.MAX_REVOCATION_FILE_BYTES));
        defer self.gpa.free(rev_raw);
        var rev_store: caisson.revocation.RevocationStore = .{};
        try caisson.revocation.RevocationStore.decode(rev_raw, &rev_store);
        _ = rev_store.pruneExpired(now_unix);
        for (rev_store.runnersSlice()) |*rev_entry| {
            if (std.mem.eql(u8, rev_entry.slice(), runner_id)) {
                return true;
            }
        }
        return false;
    }

    fn handleLease(self: *ServeDaemon, stream: Io.net.Stream, body: []const u8) void {
        const now = self.nowUnix();
        _ = self.session.expireIfNeeded(now);
        _ = self.leases.pruneExpired(now);
        if (!self.session.isValid(now)) {
            self.writeHttpResponse(stream, "503 Service Unavailable", null, "session_locked\n");
            return;
        }

        const manifest = self.gpa.create(caisson.lease.Manifest) catch {
            self.writeHttpResponse(stream, "500 Internal Server Error", null, "out_of_memory\n");
            return;
        };
        manifest.* = .{};
        defer self.gpa.destroy(manifest);

        caisson.lease.Manifest.parse(body, manifest) catch {
            self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_manifest\n");
            return;
        };

        manifest.assertVaultSyncAllowed() catch {
            self.writeHttpResponse(stream, "403 Forbidden", null, "external_local_only_disallowed\n");
            return;
        };

        for (manifest.entrySlice()) |*entry| {
            switch (entry.kind) {
                .ephemeral_token, .brokered_origin => {
                    if (self.isBlockedEnvKeyFn(entry.envNameSlice())) {
                        self.writeHttpResponse(stream, "403 Forbidden", null, "blocked_env_key\n");
                        return;
                    }
                },
                .signing_handle, .external_local_only => {},
            }
        }

        const runner_id = manifest.runnerIdSlice();
        if (self.leases.isRunnerRevoked(runner_id)) {
            self.writeHttpResponse(stream, "403 Forbidden", null, "runner_revoked\n");
            return;
        }
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            self.writeHttpResponse(stream, "500 Internal Server Error", null, "revocation_store_error\n");
            return;
        };
        if (ext_revoked) {
            self.writeHttpResponse(stream, "403 Forbidden", null, "runner_revoked\n");
            return;
        }

        // Pre-validate every requested record before issuing any leases so failures stay atomic.
        for (manifest.entrySlice()) |*entry| {
            const rec = self.gpa.create(caisson.vault.Record) catch {
                self.writeHttpResponse(stream, "500 Internal Server Error", null, "out_of_memory\n");
                return;
            };
            rec.* = .{};
            defer {
                rec.deinit();
                self.gpa.destroy(rec);
            }
            self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch |err| switch (err) {
                error.RecordNotFound => {
                    self.writeHttpResponse(stream, "404 Not Found", null, "record_not_found\n");
                    return;
                },
                error.SessionExpired, error.SessionLocked => {
                    self.writeHttpResponse(stream, "503 Service Unavailable", null, "session_locked\n");
                    return;
                },
                else => {
                    self.writeHttpResponse(stream, "500 Internal Server Error", null, "unseal_failed\n");
                    return;
                },
            };
            switch (entry.kind) {
                .ephemeral_token => {
                    const sec = rec.secret.slice();
                    if (sec.len == 0 or containsCtlOrLineBreak(sec)) {
                        self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_secret_value\n");
                        return;
                    }
                },
                .brokered_origin => {
                    if (rec.secret.slice().len == 0) {
                        self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_secret_value\n");
                        return;
                    }
                },
                .signing_handle => {
                    if (rec.kind != .ssh_key) {
                        self.writeHttpResponse(stream, "400 Bad Request", null, "signing_handle_requires_ssh_key\n");
                        return;
                    }
                    var seed: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
                    defer seed.deinit();
                    cmd_exec.parseSigningSeed(rec.secret.slice(), &seed) catch {
                        self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_signing_key\n");
                        return;
                    };
                },
                .external_local_only => unreachable,
            }
        }

        const resp_buf = self.gpa.alloc(u8, MAX_SERVE_RESP_BYTES) catch {
            self.writeHttpResponse(stream, "500 Internal Server Error", null, "out_of_memory\n");
            return;
        };
        defer {
            caisson.wipe.slice(resp_buf);
            self.gpa.free(resp_buf);
        }

        var fbs = Io.Writer.fixed(resp_buf);
        var issued_ids: [caisson.lease.MAX_MANIFEST_ENTRIES][caisson.lease.LEASE_ID_LEN]u8 = @splat(@splat(0));
        var issued_count: usize = 0;
        var committed = false;
        defer {
            if (!committed) {
                for (issued_ids[0..issued_count]) |*id| {
                    _ = self.leases.revokeLease(id);
                }
            }
            for (&issued_ids) |*id| caisson.wipe.array(id.len, id);
        }

        for (manifest.entrySlice()) |*entry| {
            var lease_id: [caisson.lease.LEASE_ID_LEN]u8 = undefined;
            defer caisson.wipe.array(lease_id.len, &lease_id);
            self.io.randomSecure(&lease_id) catch {
                self.writeHttpResponse(stream, "500 Internal Server Error", null, "entropy_failed\n");
                return;
            };

            var ph_entropy: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = undefined;
            defer caisson.wipe.array(ph_entropy.len, &ph_entropy);
            const ph_ptr: ?*const [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = if (entry.kind == .brokered_origin) blk: {
                self.io.randomSecure(&ph_entropy) catch {
                    self.writeHttpResponse(stream, "500 Internal Server Error", null, "entropy_failed\n");
                    return;
                };
                break :blk &ph_entropy;
            } else null;

            var info = self.leases.issueLease(runner_id, entry, &lease_id, ph_ptr, now) catch |err| {
                const status = switch (err) {
                    error.StoreFull => "503 Service Unavailable",
                    error.RunnerRevoked, error.RevocationStoreFull => "403 Forbidden",
                    else => "400 Bad Request",
                };
                self.writeHttpResponse(stream, status, null, "lease_issue_failed\n");
                return;
            };
            defer info.deinit();

            issued_ids[issued_count] = lease_id;
            issued_count += 1;

            const id_hex = std.fmt.bytesToHex(lease_id, .lower);
            switch (entry.kind) {
                .ephemeral_token => {
                    const rec = self.gpa.create(caisson.vault.Record) catch {
                        self.writeHttpResponse(stream, "500 Internal Server Error", null, "out_of_memory\n");
                        return;
                    };
                    rec.* = .{};
                    defer {
                        rec.deinit();
                        self.gpa.destroy(rec);
                    }
                    self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch {
                        self.writeHttpResponse(stream, "503 Service Unavailable", null, "session_locked\n");
                        return;
                    };
                    fbs.print(
                        "lease kind=ephemeral_token id={s} item={s} env={s} expires_at={d} value={s}\n",
                        .{ id_hex, info.itemNameSlice(), info.envNameSlice(), info.expires_at, rec.secret.slice() },
                    ) catch {
                        self.writeHttpResponse(stream, "500 Internal Server Error", null, "response_too_large\n");
                        return;
                    };
                },
                .brokered_origin => {
                    fbs.print(
                        "lease kind=brokered_origin id={s} item={s} env={s} origin={s} expires_at={d} placeholder={s}\n",
                        .{
                            id_hex,
                            info.itemNameSlice(),
                            info.envNameSlice(),
                            info.originSlice(),
                            info.expires_at,
                            info.placeholderSlice().?,
                        },
                    ) catch {
                        self.writeHttpResponse(stream, "500 Internal Server Error", null, "response_too_large\n");
                        return;
                    };
                },
                .signing_handle => {
                    fbs.print(
                        "lease kind=signing_handle id={s} item={s} handle={s} expires_at={d}\n",
                        .{ id_hex, info.itemNameSlice(), info.handleNameSlice(), info.expires_at },
                    ) catch {
                        self.writeHttpResponse(stream, "500 Internal Server Error", null, "response_too_large\n");
                        return;
                    };
                },
                .external_local_only => unreachable,
            }
        }

        committed = true;
        self.writeHttpResponse(stream, "200 OK", null, resp_buf[0..fbs.end]);
    }

    fn handleRevoke(self: *ServeDaemon, stream: Io.net.Stream, body: []const u8) void {
        const now = self.nowUnix();
        _ = self.session.expireIfNeeded(now);
        if (!self.session.isValid(now)) {
            self.writeHttpResponse(stream, "503 Service Unavailable", null, "session_locked\n");
            return;
        }

        const trimmed = std.mem.trim(u8, body, " \t\r\n");
        var resp_buf: [64]u8 = undefined;
        if (std.mem.startsWith(u8, trimmed, "runner=")) {
            const runner_id = trimmed["runner=".len..];
            const count = self.leases.revokeRunner(runner_id) catch |err| switch (err) {
                error.RevocationStoreFull => {
                    self.writeHttpResponse(stream, "503 Service Unavailable", null, "revocation_store_full\n");
                    return;
                },
                else => {
                    self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_runner\n");
                    return;
                },
            };
            const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{count}) catch return;
            self.writeHttpResponse(stream, "200 OK", null, msg);
            return;
        }
        if (std.mem.startsWith(u8, trimmed, "lease=")) {
            const hex = trimmed["lease=".len..];
            const lease_id = store.parseHexFixed(caisson.lease.LEASE_ID_LEN, hex) catch {
                self.writeHttpResponse(stream, "400 Bad Request", null, "invalid_lease_id\n");
                return;
            };
            const removed: usize = if (self.leases.revokeLease(&lease_id)) 1 else 0;
            const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{removed}) catch return;
            self.writeHttpResponse(stream, "200 OK", null, msg);
            return;
        }

        self.writeHttpResponse(stream, "400 Bad Request", null, "expected_runner_or_lease\n");
    }
};

/// CLI entry point for `caisson serve`.
pub fn runServeCommand(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    stdout: *Io.Writer,
) !void {
    const parsed = try parseServeArgs(args);
    const daemon = try ServeDaemon.start(gpa, io, env_map, parsed, isBlockedEnvKeyFn);
    defer daemon.stopAndDestroy();

    try stdout.print(
        "caisson serve listening on {d}.{d}.{d}.{d}:{d} (session_expires_at={d}, token_file={s})\n",
        .{
            daemon.bind_ipv4[0],
            daemon.bind_ipv4[1],
            daemon.bind_ipv4[2],
            daemon.bind_ipv4[3],
            daemon.port,
            daemon.session.expires_at,
            parsed.token_file,
        },
    );
    try stdout.flush();
    daemon.wait();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn testIsBlockedEnvKey(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "LD_PRELOAD") or std.ascii.eqlIgnoreCase(key, "PATH");
}

fn sendRawLoopbackHttp(
    gpa: std.mem.Allocator,
    io: Io,
    port: u16,
    raw_req: []const u8,
) ![]u8 {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(raw_req);
    try w.interface.flush();

    var rbuf: [4096]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var chunk: [2048]u8 = undefined;
    while (true) {
        const n = r.interface.readSliceShort(&chunk) catch break;
        if (n == 0) break;
        try out.appendSlice(gpa, chunk[0..n]);
        if (out.items.len > 256 * 1024) return error.ResponseTooLarge;
    }
    return try out.toOwnedSlice(gpa);
}

test "parseLoopbackBind accepts 127.0.0.0/8 with ephemeral port 0 and rejects non-loopback" {
    const ok0 = try parseLoopbackBind("127.0.0.1:0");
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &ok0.ipv4);
    try std.testing.expectEqual(@as(u16, 0), ok0.port);

    const ok1 = try parseLoopbackBind("127.1.2.3:8443");
    try std.testing.expectEqualSlices(u8, &.{ 127, 1, 2, 3 }, &ok1.ipv4);
    try std.testing.expectEqual(@as(u16, 8443), ok1.port);

    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("0.0.0.0:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("10.0.0.1:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("localhost:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("127.0.0.1"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("[::1]:8080"));
}

test "parseServeArgs validates required flags, loopback bind, and TTL bounds" {
    const parsed = try parseServeArgs(&.{
        "caisson",
        "serve",
        "--dir",
        "/tmp/v",
        "--token-file",
        "/tmp/v/token",
        "-k",
        "/tmp/id.csk1",
        "--passphrase-env",
        "CAISSON_PASS",
        "--bind",
        "127.0.0.1:9000",
        "--ttl",
        "600",
    });
    try std.testing.expectEqualStrings("/tmp/v", parsed.vault_dir);
    try std.testing.expectEqualStrings("/tmp/v/token", parsed.token_file);
    try std.testing.expectEqualStrings("/tmp/id.csk1", parsed.identity_path.?);
    try std.testing.expectEqualStrings("CAISSON_PASS", parsed.passphrase_env.?);
    try std.testing.expectEqual(@as(u16, 9000), parsed.bind.port);
    try std.testing.expectEqual(@as(u64, 600), parsed.ttl_secs);

    try std.testing.expectError(
        error.MissingTokenFile,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v" }),
    );
    try std.testing.expectError(
        error.InvalidSessionTtl,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--token-file", "/tmp/tok", "--ttl", "0" }),
    );
    try std.testing.expectError(
        error.InvalidSessionTtl,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--token-file", "/tmp/tok", "--ttl", "999999" }),
    );
    try std.testing.expectError(
        error.NonLoopbackBind,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--token-file", "/tmp/tok", "--bind", "0.0.0.0:9000" }),
    );
}

test "ServeDaemon end-to-end: Argon2id unlock, bearer auth, leasing, revocations, expiry, and shutdown" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    try Io.Dir.cwd().createDir(io, vault_dir, .default_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDir(io, blobs_dir, .default_dir);

    // 1. Create master identity, wrap it with CSK1 Argon2id, and populate vault records.
    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x51);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    const salt: [caisson.session.SALT_LEN]u8 = @splat(0x52);
    const nonce: [caisson.session.NONCE_LEN]u8 = @splat(0x53);
    var wrapped_buf: [caisson.session.WRAPPED_IDENTITY_LEN]u8 = undefined;
    const wrapped = try caisson.session.wrapIdentityDeterministic(
        gpa,
        io,
        &master_sk,
        "serve-passphrase-123",
        &salt,
        &nonce,
        .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 },
        &wrapped_buf,
    );
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "master.csk1" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, wrapped, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    // Store an api_token record and an ssh_key record.
    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "github_pat", io, api_rec);
    try api_rec.setTitle("github_pat");
    try api_rec.secret.set("ghp_serve_secret_987");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    const broker_rec = try gpa.create(caisson.vault.Record);
    broker_rec.* = .{ .kind = .api_token };
    defer {
        broker_rec.deinit();
        gpa.destroy(broker_rec);
    }
    try store.prepareRecordIdentity(index, "github_broker_pat", io, broker_rec);
    try broker_rec.setTitle("github_broker_pat");
    try broker_rec.secret.set("ghp_broker_secret_456");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, broker_rec, &recipients, index);

    const ssh_rec = try gpa.create(caisson.vault.Record);
    ssh_rec.* = .{ .kind = .ssh_key };
    defer {
        ssh_rec.deinit();
        gpa.destroy(ssh_rec);
    }
    try store.prepareRecordIdentity(index, "git_sign", io, ssh_rec);
    try ssh_rec.setTitle("git_sign");
    try ssh_rec.secret.set("1111111111111111111111111111111111111111111111111111111111111111");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, ssh_rec, &recipients, index);

    // Create revocation store with one active revoked runner and one expired runner revocation.
    const now_unix = store.nowUnix(io);
    var rev_store: caisson.revocation.RevocationStore = .{};
    try rev_store.revokeRunner("revoked-agent", now_unix + 3600);
    try rev_store.revokeRunner("expired-revoked-agent", now_unix -| 60);
    var rev_wire: [4096]u8 = undefined;
    const rev_bytes = try rev_store.encode(&rev_wire);
    const rev_path = try std.fs.path.join(gpa, &.{ tmp_path, "revocations.bin" });
    defer gpa.free(rev_path);
    try store.writeAtomicFile(gpa, io, rev_path, rev_bytes, true);

    const token_path = try std.fs.path.join(gpa, &.{ tmp_path, "serve.token" });
    defer gpa.free(token_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("TEST_SERVE_PASS", "serve-passphrase-123");

    const daemon = try ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .token_file = token_path,
            .identity_path = id_path,
            .passphrase_env = "TEST_SERVE_PASS",
            .revocations_path = rev_path,
            .bind = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 },
            .ttl_secs = 300,
        },
        &testIsBlockedEnvKey,
    );
    var cleaned = false;
    defer if (!cleaned) daemon.stopAndDestroy();

    // 2. Verify token file exists and matches daemon bearer token.
    const token_raw = try store.readFileBoundedWiping(gpa, io, token_path, 256);
    defer {
        caisson.wipe.slice(token_raw);
        gpa.free(token_raw);
    }
    const token = std.mem.trim(u8, token_raw, " \t\r\n");
    try std.testing.expectEqual(@as(usize, BEARER_TOKEN_HEX_LEN), token.len);

    // 3. Unauthenticated & wrong-token requests must fail closed with 401.
    const unauth_resp = try sendRawLoopbackHttp(
        gpa,
        io,
        daemon.port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    defer gpa.free(unauth_resp);
    try std.testing.expect(std.mem.startsWith(u8, unauth_resp, "HTTP/1.1 401 Unauthorized"));

    const wrong_tok_resp = try sendRawLoopbackHttp(
        gpa,
        io,
        daemon.port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n",
    );
    defer gpa.free(wrong_tok_resp);
    try std.testing.expect(std.mem.startsWith(u8, wrong_tok_resp, "HTTP/1.1 401 Unauthorized"));

    // 4. Chunked Transfer-Encoding must be rejected with 400.
    const chunked_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        .{token},
    );
    defer gpa.free(chunked_req);
    const chunked_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, chunked_req);
    defer gpa.free(chunked_resp);
    try std.testing.expect(std.mem.startsWith(u8, chunked_resp, "HTTP/1.1 400 Bad Request"));

    // 5. Authenticated GET /healthz reports active session and cached records.
    const health_req = try std.fmt.allocPrint(
        gpa,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{token},
    );
    defer gpa.free(health_req);
    const health_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, health_req);
    defer gpa.free(health_resp);
    try std.testing.expect(std.mem.startsWith(u8, health_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, health_resp, "status=ok\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, health_resp, "cached_records=3\n") != null);

    // 6. POST /v1/lease rejects external_local_only vault sync guardrail with 403.
    const ext_body = "runner = agent-1\nlease external_local_only claude_auth ttl=60\n";
    const ext_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, ext_body.len, ext_body },
    );
    defer gpa.free(ext_req);
    const ext_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, ext_req);
    defer gpa.free(ext_resp);
    try std.testing.expect(std.mem.startsWith(u8, ext_resp, "HTTP/1.1 403 Forbidden"));

    // 7. POST /v1/lease rejects active revoked runner with 403, but permits expired runner revocation.
    const rev_body = "runner = revoked-agent\nlease ephemeral_token github_pat env=GH_TOKEN ttl=60\n";
    const rev_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, rev_body.len, rev_body },
    );
    defer gpa.free(rev_req);
    const rev_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, rev_req);
    defer gpa.free(rev_resp);
    try std.testing.expect(std.mem.startsWith(u8, rev_resp, "HTTP/1.1 403 Forbidden"));

    const ok_body =
        "runner = expired-revoked-agent\n" ++
        "lease ephemeral_token github_pat env=GH_TOKEN ttl=120\n" ++
        "lease brokered_origin github_broker_pat env=API_PH origin=api.github.com ttl=120\n" ++
        "lease signing_handle git_sign handle=git_commit ttl=120\n";
    const ok_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, ok_body.len, ok_body },
    );
    defer gpa.free(ok_req);
    const ok_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, ok_req);
    defer gpa.free(ok_resp);
    try std.testing.expect(std.mem.startsWith(u8, ok_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "kind=ephemeral_token") != null);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "value=ghp_serve_secret_987") != null);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "kind=brokered_origin") != null);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "placeholder=caisson_ph_") != null);
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "kind=signing_handle") != null);
    // Signing key private seed must NEVER appear in the response.
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "1111111111111111") == null);

    // 8. POST /v1/revoke immediately revokes all 3 leases for that runner.
    const revoke_body = "runner=expired-revoked-agent\n";
    const revoke_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, revoke_body.len, revoke_body },
    );
    defer gpa.free(revoke_req);
    const revoke_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, revoke_req);
    defer gpa.free(revoke_resp);
    try std.testing.expect(std.mem.startsWith(u8, revoke_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, revoke_resp, "revoked=3\n") != null);

    // 9. Advance daemon clock past session TTL: daemon auto-locks and returns 503.
    daemon.test_clock_offset_secs.store(301, .release);
    const expired_health = try sendRawLoopbackHttp(gpa, io, daemon.port, health_req);
    defer gpa.free(expired_health);
    try std.testing.expect(std.mem.startsWith(u8, expired_health, "HTTP/1.1 503 Service Unavailable"));
    try std.testing.expect(std.mem.indexOf(u8, expired_health, "status=locked\n") != null);

    // 10. POST /v1/shutdown cleanly stops the daemon and stopAndDestroy deletes the token file.
    const shut_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{token},
    );
    defer gpa.free(shut_req);
    const shut_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, shut_req);
    defer gpa.free(shut_resp);
    try std.testing.expect(std.mem.startsWith(u8, shut_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, shut_resp, "status=shutting_down\n") != null);

    daemon.stopAndDestroy();
    cleaned = true;
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, token_path, .{}));
}
