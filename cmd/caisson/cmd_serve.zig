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
pub const DEFAULT_CONN_TIMEOUT_MS: u64 = 5000;
const SOCKET_IO_TIMEOUT_SECS: i64 = 5;
const WATCHDOG_TICK_MS: u64 = 100;

pub const ServeArgs = struct {
    vault_dir: []const u8,
    token_file: []const u8,
    identity_path: ?[]const u8 = null,
    passphrase_env: ?[]const u8 = null,
    revocations_path: ?[]const u8 = null,
    bind: cmd_exec.LoopbackTarget = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 },
    ttl_secs: u64 = DEFAULT_SESSION_TTL_SECS,
    conn_timeout_ms: u64 = DEFAULT_CONN_TIMEOUT_MS,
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

    /// Idempotent cleanup: wipes all sealed record buffers and resets `entries` to `.empty`.
    pub fn deinit(self: *SessionVault, gpa: std.mem.Allocator) void {
        for (self.entries.items) |*e| e.deinit(gpa);
        self.entries.deinit(gpa);
        self.entries = .empty;
    }

    pub fn count(self: *const SessionVault) usize {
        return self.entries.items.len;
    }

    /// Populates `self` and initializes `session` in place, unconditionally wiping `master_sk`.
    /// Caller owns `self.deinit(gpa)` and `session.deinit()` on error.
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

        // Initialize the ephemeral session in place and unconditionally wipe `master_sk`.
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

/// Returns true for transient `accept()` errors that should be retried while the daemon runs.
pub fn isTransientAcceptError(err: Io.net.Server.AcceptError) bool {
    return switch (err) {
        error.ConnectionAborted,
        error.WouldBlock,
        error.ProcessFdQuotaExceeded,
        error.SystemFdQuotaExceeded,
        error.SystemResources,
        error.BlockedByFirewall,
        error.ProtocolFailure,
        => true,
        error.SocketNotListening,
        error.NetworkDown,
        error.Unexpected,
        error.Canceled,
        => false,
    };
}

fn monotonicMs(io: Io) u64 {
    if (builtin.os.tag == .windows) {
        return WinWatchdogApi.GetTickCount64();
    }
    const ms = Io.Clock.awake.now(io).toMilliseconds();
    return if (ms > 0) @intCast(ms) else 0;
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
    server: ?Io.net.Server = null,
    bind_ipv4: [4]u8 = .{ 127, 0, 0, 1 },
    port: u16 = 0,
    conn_timeout_ms: u64 = DEFAULT_CONN_TIMEOUT_MS,
    token_hex: [BEARER_TOKEN_HEX_LEN]u8 = @splat(0),
    token_file_path: ?[]u8 = null,
    token_file_written: bool = false,
    revocations_path: ?[]u8 = null,
    state_mutex: Io.Mutex = .init,
    session: caisson.session.EphemeralSession = .{},
    vault: SessionVault = .{},
    leases: caisson.lease.LeaseTable = .{},
    fatal_err: ?Io.net.Server.AcceptError = null,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    stop: std.atomic.Value(bool) = .init(false),
    active_client_fd: ActiveSocketSlot = .{},
    conn_deadline_ms: std.atomic.Value(u64) = .init(0),
    win_wake_event: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void = if (builtin.os.tag == .windows) null else {},
    watchdog_thread: ?std.Thread = null,
    thread: ?std.Thread = null,
    test_clock_offset_secs: std.atomic.Value(u64) = .init(0),

    fn nowUnix(self: *const ServeDaemon) u64 {
        return store.nowUnix(self.io) +| self.test_clock_offset_secs.load(.acquire);
    }

    fn armConnectionDeadline(self: *ServeDaemon) void {
        self.conn_deadline_ms.store(monotonicMs(self.io) +| self.conn_timeout_ms, .release);
    }

    fn clearConnectionDeadline(self: *ServeDaemon) void {
        self.conn_deadline_ms.store(0, .release);
    }

    /// Background watchdog running on both POSIX and Windows:
    /// 1. Enforces a fixed total connection deadline (immune to slow-trickle byte-by-byte stalls).
    /// 2. Proactively expires and wipes `session_sk` past TTL even while `accept()` is idle.
    fn watchdogLoop(self: *ServeDaemon) void {
        while (!self.stop.load(.acquire)) {
            if (builtin.os.tag == .windows) {
                const wake_ev = self.win_wake_event orelse break;
                _ = WinWatchdogApi.WaitForSingleObject(wake_ev, @intCast(WATCHDOG_TICK_MS));
            } else {
                self.io.sleep(.fromMilliseconds(@intCast(WATCHDOG_TICK_MS)), .awake) catch {};
            }
            if (self.stop.load(.acquire)) break;

            const deadline = self.conn_deadline_ms.load(.acquire);
            if (deadline != 0 and monotonicMs(self.io) >= deadline) {
                self.active_client_fd.shutdown(self.io);
                self.conn_deadline_ms.store(0, .release);
            }

            const now = self.nowUnix();
            self.state_mutex.lockUncancelable(self.io);
            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            self.state_mutex.unlock(self.io);
        }
    }

    fn cleanupOwned(self: *ServeDaemon) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| _ = WinWatchdogApi.SetEvent(ev);
        }
        self.active_client_fd.shutdown(self.io);
        if (self.thread != null and self.port != 0) {
            const wake_addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = self.bind_ipv4, .port = self.port } };
            if (wake_addr.connect(self.io, .{ .mode = .stream })) |s| {
                s.close(self.io);
            } else |_| {}
        }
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
        if (self.server) |*srv| {
            srv.deinit(self.io);
            self.server = null;
        }
        if (self.token_file_path) |tfp| {
            if (self.token_file_written) {
                Io.Dir.cwd().deleteFile(self.io, tfp) catch {};
                self.token_file_written = false;
            }
            self.gpa.free(tfp);
            self.token_file_path = null;
        }
        if (self.revocations_path) |rp| {
            self.gpa.free(rp);
            self.revocations_path = null;
        }
        caisson.wipe.array(self.token_hex.len, &self.token_hex);
        self.session.deinit();
        self.vault.deinit(self.gpa);
        self.leases.deinit();
        self.gpa.destroy(self);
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
        if (parsed.conn_timeout_ms == 0) return error.InvalidTimeout;

        // Allocate daemon up front so `session` and `vault` are initialized in place
        // under a single `errdefer self.cleanupOwned()` owner with zero stack copies
        // of `session_sk` and zero double-free paths.
        const self = try gpa.create(ServeDaemon);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .bind_ipv4 = parsed.bind.ipv4,
            .conn_timeout_ms = parsed.conn_timeout_ms,
            .isBlockedEnvKeyFn = isBlockedEnvKeyFn,
        };
        errdefer self.cleanupOwned();

        var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer master_sk.deinit();
        try cmd_exec.loadMasterIdentity(gpa, io, env_map, parsed.identity_path, parsed.passphrase_env, &master_sk);

        const now_unix = store.nowUnix(io);
        try self.vault.loadAndWipeMaster(gpa, io, parsed.vault_dir, &master_sk, &self.session, now_unix, parsed.ttl_secs);

        // Mint 256-bit CSPRNG bearer token directly into `self.token_hex` and persist with 0600 perms.
        var raw_token: [BEARER_TOKEN_BYTES]u8 = undefined;
        defer caisson.wipe.array(raw_token.len, &raw_token);
        try io.randomSecure(&raw_token);
        self.token_hex = std.fmt.bytesToHex(raw_token, .lower);

        var token_line: [BEARER_TOKEN_HEX_LEN + 1]u8 = undefined;
        defer caisson.wipe.array(token_line.len, &token_line);
        @memcpy(token_line[0..BEARER_TOKEN_HEX_LEN], &self.token_hex);
        token_line[BEARER_TOKEN_HEX_LEN] = '\n';

        self.token_file_path = try gpa.dupe(u8, parsed.token_file);
        try store.writeAtomicFile(gpa, io, self.token_file_path.?, &token_line, true);
        self.token_file_written = true;

        if (parsed.revocations_path) |rp| {
            self.revocations_path = try gpa.dupe(u8, rp);
        }

        const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = parsed.bind.ipv4, .port = parsed.bind.port } };
        const server = try addr.listen(io, .{ .reuse_address = true });
        self.server = server;
        self.port = server.socket.address.getPort();

        if (builtin.os.tag == .windows) {
            self.win_wake_event = WinWatchdogApi.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.WatchdogInitFailed;
        }
        self.watchdog_thread = try std.Thread.spawn(.{}, watchdogLoop, .{self});
        self.thread = try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    pub fn wait(self: *ServeDaemon) !void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.state_mutex.lockUncancelable(self.io);
        const err = self.fatal_err;
        self.state_mutex.unlock(self.io);
        if (err) |e| return e;
    }

    pub fn stopAndDestroy(self: *ServeDaemon) void {
        self.cleanupOwned();
    }

    fn serveLoop(self: *ServeDaemon) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.server.?.accept(self.io) catch |err| {
                if (self.stop.load(.acquire)) break;
                if (isTransientAcceptError(err)) {
                    self.io.sleep(.fromMilliseconds(20), .awake) catch {};
                    continue;
                }
                self.state_mutex.lockUncancelable(self.io);
                self.fatal_err = err;
                self.state_mutex.unlock(self.io);
                self.stop.store(true, .release);
                break;
            };
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) break;
            setSocketTimeouts(stream);
            self.active_client_fd.set(self.io, stream.socket.handle);
            defer self.active_client_fd.clear(self.io);
            self.armConnectionDeadline();
            defer self.clearConnectionDeadline();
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
        var buf: [256]u8 = undefined;
        var is_valid = false;
        var expires_at: u64 = 0;
        var active_leases: usize = 0;
        var cached_records: usize = 0;
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            is_valid = self.session.isValid(now);
            expires_at = self.session.expires_at;
            active_leases = self.leases.active_count;
            cached_records = self.vault.count();
        }
        if (!is_valid) {
            self.writeHttpResponse(stream, "503 Service Unavailable", null, "status=locked\n");
            return;
        }
        const msg = std.fmt.bufPrint(
            &buf,
            "status=ok\nsession_expires_at={d}\nactive_leases={d}\ncached_records={d}\n",
            .{ expires_at, active_leases, cached_records },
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

        // Fail closed on lease kinds that require dedicated broker/signing redemption
        // endpoints (`caisson exec` serves `brokered_origin` and `signing_handle`).
        for (manifest.entrySlice()) |*entry| {
            switch (entry.kind) {
                .ephemeral_token => {
                    if (self.isBlockedEnvKeyFn(entry.envNameSlice())) {
                        self.writeHttpResponse(stream, "403 Forbidden", null, "blocked_env_key\n");
                        return;
                    }
                },
                .brokered_origin, .signing_handle => {
                    self.writeHttpResponse(stream, "501 Not Implemented", null, "unsupported_lease_kind\n");
                    return;
                },
                .external_local_only => unreachable,
            }
        }

        const runner_id = manifest.runnerIdSlice();
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            self.writeHttpResponse(stream, "500 Internal Server Error", null, "revocation_store_error\n");
            return;
        };
        if (ext_revoked) {
            self.writeHttpResponse(stream, "403 Forbidden", null, "runner_revoked\n");
            return;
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
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id)) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                // Pre-validate every requested record before issuing any leases so failures stay atomic.
                for (manifest.entrySlice()) |*entry| {
                    const rec = self.gpa.create(caisson.vault.Record) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "out_of_memory\n";
                        break;
                    };
                    rec.* = .{};
                    defer {
                        rec.deinit();
                        self.gpa.destroy(rec);
                    }
                    self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch |err| {
                        switch (err) {
                            error.RecordNotFound => {
                                err_status = "404 Not Found";
                                err_body = "record_not_found\n";
                            },
                            error.SessionExpired, error.SessionLocked => {
                                err_status = "503 Service Unavailable";
                                err_body = "session_locked\n";
                            },
                            else => {
                                err_status = "500 Internal Server Error";
                                err_body = "unseal_failed\n";
                            },
                        }
                        break;
                    };
                    const sec = rec.secret.slice();
                    if (sec.len == 0 or containsCtlOrLineBreak(sec)) {
                        err_status = "400 Bad Request";
                        err_body = "invalid_secret_value\n";
                        break;
                    }
                }

                if (err_status == null) {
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
                            err_status = "500 Internal Server Error";
                            err_body = "entropy_failed\n";
                            break;
                        };

                        var info = self.leases.issueLease(runner_id, entry, &lease_id, null, now) catch |err| {
                            err_status = switch (err) {
                                error.StoreFull => "503 Service Unavailable",
                                error.RunnerRevoked, error.RevocationStoreFull => "403 Forbidden",
                                else => "400 Bad Request",
                            };
                            err_body = "lease_issue_failed\n";
                            break;
                        };
                        defer info.deinit();

                        issued_ids[issued_count] = lease_id;
                        issued_count += 1;

                        const rec = self.gpa.create(caisson.vault.Record) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "out_of_memory\n";
                            break;
                        };
                        rec.* = .{};
                        defer {
                            rec.deinit();
                            self.gpa.destroy(rec);
                        }
                        self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch {
                            err_status = "503 Service Unavailable";
                            err_body = "session_locked\n";
                            break;
                        };

                        const id_hex = std.fmt.bytesToHex(lease_id, .lower);
                        fbs.print(
                            "lease kind=ephemeral_token id={s} item={s} env={s} expires_at={d} value={s}\n",
                            .{ id_hex, info.itemNameSlice(), info.envNameSlice(), info.expires_at, rec.secret.slice() },
                        ) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "response_too_large\n";
                            break;
                        };
                    }

                    if (err_status == null) {
                        committed = true;
                    }
                }
            }
        }

        if (err_status) |st| {
            self.writeHttpResponse(stream, st, null, err_body);
            return;
        }
        self.writeHttpResponse(stream, "200 OK", null, resp_buf[0..fbs.end]);
    }

    fn handleRevoke(self: *ServeDaemon, stream: Io.net.Stream, body: []const u8) void {
        const now = self.nowUnix();
        const trimmed = std.mem.trim(u8, body, " \t\r\n");
        var resp_buf: [64]u8 = undefined;
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";
        var ok_len: usize = 0;

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            _ = self.session.expireIfNeeded(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (std.mem.startsWith(u8, trimmed, "runner=")) {
                const runner_id = trimmed["runner=".len..];
                if (self.leases.revokeRunner(runner_id)) |count| {
                    const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{count}) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "format_error\n";
                        return;
                    };
                    ok_len = msg.len;
                } else |err| switch (err) {
                    error.RevocationStoreFull => {
                        err_status = "503 Service Unavailable";
                        err_body = "revocation_store_full\n";
                    },
                    else => {
                        err_status = "400 Bad Request";
                        err_body = "invalid_runner\n";
                    },
                }
            } else if (std.mem.startsWith(u8, trimmed, "lease=")) {
                const hex = trimmed["lease=".len..];
                if (store.parseHexFixed(caisson.lease.LEASE_ID_LEN, hex)) |lease_id| {
                    const removed: usize = if (self.leases.revokeLease(&lease_id)) 1 else 0;
                    const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{removed}) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "format_error\n";
                        return;
                    };
                    ok_len = msg.len;
                } else |_| {
                    err_status = "400 Bad Request";
                    err_body = "invalid_lease_id\n";
                }
            } else {
                err_status = "400 Bad Request";
                err_body = "expected_runner_or_lease\n";
            }
        }

        if (err_status) |st| {
            self.writeHttpResponse(stream, st, null, err_body);
            return;
        }
        self.writeHttpResponse(stream, "200 OK", null, resp_buf[0..ok_len]);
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
    try daemon.wait();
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

test "isTransientAcceptError distinguishes retryable vs fatal accept failures" {
    try std.testing.expect(isTransientAcceptError(error.ConnectionAborted));
    try std.testing.expect(isTransientAcceptError(error.ProcessFdQuotaExceeded));
    try std.testing.expect(isTransientAcceptError(error.SystemResources));
    try std.testing.expect(!isTransientAcceptError(error.SocketNotListening));
    try std.testing.expect(!isTransientAcceptError(error.NetworkDown));
}

test "ServeDaemon.start cleans up cleanly without double-free when a later vault blob is missing" {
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

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x71);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    const rec1 = try gpa.create(caisson.vault.Record);
    rec1.* = .{ .kind = .api_token };
    defer {
        rec1.deinit();
        gpa.destroy(rec1);
    }
    try store.prepareRecordIdentity(index, "first_item", io, rec1);
    try rec1.setTitle("first_item");
    try rec1.secret.set("first-secret");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, rec1, &recipients, index);

    const rec2 = try gpa.create(caisson.vault.Record);
    rec2.* = .{ .kind = .api_token };
    defer {
        rec2.deinit();
        gpa.destroy(rec2);
    }
    try store.prepareRecordIdentity(index, "missing_item", io, rec2);
    try rec2.setTitle("missing_item");
    try rec2.secret.set("second-secret");
    const blob2_id = try store.sealAndStoreRecord(gpa, io, vault_dir, rec2, &recipients, index);

    // Delete the second blob so startup fails after loading the first record into SessionVault.
    var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
    const rel_path = try caisson.vault.formatBlobPath(&blob2_id, &rel_buf);
    const blob2_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
    defer gpa.free(blob2_path);
    try Io.Dir.cwd().deleteFile(io, blob2_path);

    const token_path = try std.fs.path.join(gpa, &.{ tmp_path, "missing.token" });
    defer gpa.free(token_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    try std.testing.expectError(
        error.FileNotFound,
        ServeDaemon.start(
            gpa,
            io,
            &env_map,
            .{
                .vault_dir = vault_dir,
                .token_file = token_path,
                .identity_path = id_path,
            },
            &testIsBlockedEnvKey,
        ),
    );
}

test "ServeDaemon end-to-end: Argon2id unlock, bearer auth, leasing, revocations, idle TTL wipe, trickle deadline, and shutdown" {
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
            .conn_timeout_ms = 400,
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

    // 4. Unauthenticated slow-trickle client is cut off by the fixed total connection deadline.
    {
        const trickle_addr: Io.net.IpAddress = .{ .ip4 = .loopback(daemon.port) };
        const trickle = try trickle_addr.connect(io, .{ .mode = .stream });
        defer trickle.close(io);
        var twbuf: [64]u8 = undefined;
        var tw = trickle.writer(io, &twbuf);
        const partial = "GET /healthz HTTP/1.1\r\nX-Slow: ";
        try tw.interface.writeAll(partial);
        try tw.interface.flush();
        // Trickle 1 byte every 50ms past the 400ms fixed deadline; server must sever it.
        var disconnected = false;
        var step: usize = 0;
        while (step < 30) : (step += 1) {
            io.sleep(.fromMilliseconds(50), .awake) catch {};
            tw.interface.writeAll("a") catch {
                disconnected = true;
                break;
            };
            tw.interface.flush() catch {
                disconnected = true;
                break;
            };
        }
        if (!disconnected) {
            // Confirm server closed our read side even if kernel write buffer absorbed bytes.
            var trbuf: [64]u8 = undefined;
            var tr = trickle.reader(io, &trbuf);
            var probe: [16]u8 = undefined;
            const n = tr.interface.readSliceShort(&probe) catch 0;
            try std.testing.expectEqual(@as(usize, 0), n);
        }
    }

    // 5. Authenticated GET /healthz succeeds immediately after the trickle client was cut off.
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
    try std.testing.expect(std.mem.indexOf(u8, health_resp, "cached_records=2\n") != null);

    // 6. Chunked Transfer-Encoding must be rejected with 400.
    const chunked_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        .{token},
    );
    defer gpa.free(chunked_req);
    const chunked_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, chunked_req);
    defer gpa.free(chunked_resp);
    try std.testing.expect(std.mem.startsWith(u8, chunked_resp, "HTTP/1.1 400 Bad Request"));

    // 7. POST /v1/lease rejects external_local_only (403) and unredeemable brokered/signing kinds (501).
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

    const broker_body = "runner = agent-1\nlease brokered_origin github_pat env=API_PH origin=api.github.com ttl=60\n";
    const broker_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, broker_body.len, broker_body },
    );
    defer gpa.free(broker_req);
    const broker_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, broker_req);
    defer gpa.free(broker_resp);
    try std.testing.expect(std.mem.startsWith(u8, broker_resp, "HTTP/1.1 501 Not Implemented"));

    const sign_body = "runner = agent-1\nlease signing_handle git_sign handle=git_commit ttl=60\n";
    const sign_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, sign_body.len, sign_body },
    );
    defer gpa.free(sign_req);
    const sign_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, sign_req);
    defer gpa.free(sign_resp);
    try std.testing.expect(std.mem.startsWith(u8, sign_resp, "HTTP/1.1 501 Not Implemented"));
    try std.testing.expectEqual(@as(usize, 0), daemon.leases.active_count);

    // 8. POST /v1/lease rejects active revoked runner (403) and permits expired runner revocation.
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

    const ok_body = "runner = expired-revoked-agent\nlease ephemeral_token github_pat env=GH_TOKEN ttl=120\n";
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

    // 9. POST /v1/revoke immediately revokes active lease for that runner.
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
    try std.testing.expect(std.mem.indexOf(u8, revoke_resp, "revoked=1\n") != null);

    // 10. Idle session TTL expiry: advance clock WITHOUT sending any request and verify watchdog wipes session_sk.
    daemon.test_clock_offset_secs.store(301, .release);
    io.sleep(.fromMilliseconds(300), .awake) catch {};
    {
        daemon.state_mutex.lockUncancelable(io);
        defer daemon.state_mutex.unlock(io);
        try std.testing.expect(!daemon.session.active);
        for (daemon.session.session_sk.asSlice()) |b| {
            try std.testing.expectEqual(@as(u8, 0), b);
        }
    }
    const expired_health = try sendRawLoopbackHttp(gpa, io, daemon.port, health_req);
    defer gpa.free(expired_health);
    try std.testing.expect(std.mem.startsWith(u8, expired_health, "HTTP/1.1 503 Service Unavailable"));
    try std.testing.expect(std.mem.indexOf(u8, expired_health, "status=locked\n") != null);

    // 11. POST /v1/shutdown cleanly stops the daemon, wait() succeeds, and token file is deleted.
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

    try daemon.wait();
    daemon.stopAndDestroy();
    cleaned = true;
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, token_path, .{}));
}
