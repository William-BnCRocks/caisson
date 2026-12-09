const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const caisson_client = @import("caisson_client");
const store = @import("vault_store.zig");
const win_platform = @import("win_platform.zig");

pub const MAX_BROKER_REQ_BYTES: usize = 64 * 1024;
pub const MAX_BROKER_RESP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_GIT_CRED_INPUT_BYTES: usize = 8 * 1024;
pub const MAX_GIT_CRED_FIELD_LEN: usize = 256;
pub const MAX_EXEC_MANIFEST_BYTES: usize = caisson.lease.MAX_MANIFEST_BYTES;
const SOCKET_IO_TIMEOUT_SECS: i64 = 5;

pub const ExecArgs = struct {
    manifest_path: []const u8,
    vault_dir: ?[]const u8 = null,
    daemon_mode: bool = false,
    daemon_endpoint: ?[]const u8 = null,
    token_file: ?[]const u8 = null,
    identity_path: ?[]const u8 = null,
    passphrase_env: ?[]const u8 = null,
    revocations_path: ?[]const u8 = null,
    broker_upstream: ?[]const u8 = null,
    child_argv: []const []const u8,
};

pub const LoopbackTarget = struct {
    ipv4: [4]u8,
    port: u16,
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

fn parseHostPort(raw: []const u8, default_port: u16) !struct { host: []const u8, port: u16 } {
    if (std.mem.indexOfScalar(u8, raw, ':')) |colon| {
        const port = std.fmt.parseInt(u16, raw[colon + 1 ..], 10) catch return error.InvalidOrigin;
        if (port == 0) return error.InvalidOrigin;
        return .{ .host = raw[0..colon], .port = port };
    }
    return .{ .host = raw, .port = default_port };
}

/// Parses and validates a loopback-only IPv4 `127.x.y.z:port` upstream override.
/// Fails closed with `error.NonLoopbackUpstream` for any address outside `127.0.0.0/8`.
pub fn parseLoopbackUpstream(raw: []const u8) !LoopbackTarget {
    const hp = try parseHostPort(raw, 80);
    const ipv4 = parseIpv4Literal(hp.host) orelse return error.NonLoopbackUpstream;
    if (ipv4[0] != 127) return error.NonLoopbackUpstream;
    return .{ .ipv4 = ipv4, .port = hp.port };
}

/// Parses:
/// `caisson exec --manifest <file> --dir <vault-dir> [-k <id>] [--passphrase-env <ENV>] [--revocations <rev.bin>] [--broker-upstream <127.0.0.1:port>] -- <cmd> [args...]`
pub fn parseExecArgs(args: []const []const u8) !ExecArgs {
    var manifest_path: ?[]const u8 = null;
    var vault_dir: ?[]const u8 = null;
    var daemon_mode = false;
    var daemon_endpoint: ?[]const u8 = null;
    var token_file: ?[]const u8 = null;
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
        } else if (std.mem.eql(u8, arg, "--daemon")) {
            daemon_mode = true;
            if (i + 1 < args.len and !std.mem.startsWith(u8, args[i + 1], "-")) {
                _ = try caisson_client.parseDaemonEndpoint(args[i + 1]);
                daemon_endpoint = args[i + 1];
                i += 2;
            } else {
                i += 1;
            }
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
        } else if (std.mem.eql(u8, arg, "--broker-upstream")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            _ = try parseLoopbackUpstream(args[i + 1]);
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
    if (daemon_mode and vault_dir != null) return error.ConflictingVaultAndDaemon;
    if (!daemon_mode and vault_dir == null) return error.MissingVaultDir;
    if (!daemon_mode and token_file != null) return error.UnexpectedTokenFile;

    return .{
        .manifest_path = manifest_path orelse return error.MissingManifest,
        .vault_dir = vault_dir,
        .daemon_mode = daemon_mode,
        .daemon_endpoint = daemon_endpoint,
        .token_file = token_file,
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

fn isHopByHopHeader(name: []const u8) bool {
    const hop_headers = [_][]const u8{
        "host",
        "x-caisson-origin",
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    };
    for (hop_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

/// Validates and rewrites an incoming loopback HTTP/1.1 request:
/// - Rejects `Transfer-Encoding` and duplicate or invalid `Content-Length` headers.
/// - Resolves target origin from `X-Caisson-Origin` (falling back to `Host`).
/// - Substitutes any `caisson_ph_<32 hex>` placeholder tokens in headers ONLY when
///   bound to `target_origin` and unexpired in `leases`.
/// - Fails closed (`error.OriginMismatch` / `error.LeaseNotFound` / `error.LeaseExpired`)
///   on any unknown, expired, or origin-mismatched placeholder.
/// - Rewrites `Host: <target_origin>`, strips all hop-by-hop headers, and appends `Connection: close`.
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

    // First pass: validate framing headers and extract X-Caisson-Origin (preferred) or Host.
    var x_origin: ?[]const u8 = null;
    var host_hdr: ?[]const u8 = null;
    var saw_content_len = false;
    {
        var it = std.mem.splitSequence(u8, head[first_crlf + 2 ..], "\r\n");
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHttpRequest;
            const name = std.mem.trim(u8, line[0..colon], " \t");
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (name.len == 0) return error.InvalidHttpRequest;
            if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                return error.UnsupportedTransferEncoding;
            } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                if (saw_content_len) return error.DuplicateContentLength;
                const cl = std.fmt.parseInt(usize, val, 10) catch return error.InvalidHttpRequest;
                if (cl != body.len) return error.InvalidHttpRequest;
                saw_content_len = true;
            } else if (std.ascii.eqlIgnoreCase(name, "x-caisson-origin")) {
                if (x_origin != null) return error.InvalidHttpRequest;
                x_origin = val;
            } else if (std.ascii.eqlIgnoreCase(name, "host")) {
                if (host_hdr != null) return error.InvalidHttpRequest;
                host_hdr = val;
            }
        }
    }
    if (!saw_content_len and body.len > 0) return error.InvalidHttpRequest;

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
        if (isHopByHopHeader(name)) continue;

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

pub fn setSocketTimeouts(stream: Io.net.Stream) void {
    // On Windows, Zig's Io.Threaded opens raw AFD handles (not Winsock sockets),
    // so Windows socket I/O deadlines are enforced by LoopbackBroker's watchdog timer.
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = SOCKET_IO_TIMEOUT_SECS, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, tv_bytes) catch {};
}

pub const WinWatchdogApi = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = ?[*:0]const u16;
    const INFINITE: DWORD = 0xFFFFFFFF;

    pub extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    pub extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    pub extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    pub extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;

    /// Performs an abortive AFD disconnect (`IOCTL.AFD.PARTIAL_DISCONNECT` with `.ABORTIVE = true`)
    /// so stalled Windows reads and writes unblock with a normal disconnect status instead of
    /// `STATUS_CANCELLED` (which Zig's `std.Io.Threaded` treats as `unreachable`).
    pub fn abortAfdSocket(handle: HANDLE) void {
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

pub const ActiveSocketSlot = struct {
    const Handle = Io.net.Socket.Handle;
    const EMPTY: usize = std.math.maxInt(usize);

    mutex: Io.Mutex = .init,
    raw: usize = EMPTY,

    pub fn set(self: *ActiveSocketSlot, io: Io, h: Handle) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = if (builtin.os.tag == .windows)
            @intFromPtr(h)
        else
            @intCast(h);
    }

    pub fn clear(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = EMPTY;
    }

    pub fn shutdown(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.raw == EMPTY) return;
        const handle: Handle = if (builtin.os.tag == .windows)
            @ptrFromInt(self.raw)
        else
            @intCast(self.raw);
        if (builtin.os.tag == .windows) {
            WinWatchdogApi.abortAfdSocket(handle);
            return;
        }
        const s: Io.net.Stream = .{
            .socket = .{
                .handle = handle,
                .address = .{ .ip4 = .loopback(0) },
            },
        };
        s.shutdown(io, .both) catch {};
    }
};

const LoopbackBroker = struct {
    gpa: std.mem.Allocator,
    io: Io,
    server: Io.net.Server,
    port: u16,
    state_mutex: Io.Mutex = .init,
    leases: *caisson.lease.LeaseTable,
    secrets: *BrokerSecretMap,
    upstream_override: ?LoopbackTarget,
    stop: std.atomic.Value(bool) = .init(false),
    active_client_fd: ActiveSocketSlot = .{},
    active_upstream_fd: ActiveSocketSlot = .{},
    win_deadline_ms: std.atomic.Value(u64) = .init(0),
    win_wake_event: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void = if (builtin.os.tag == .windows) null else {},
    watchdog_thread: ?std.Thread = null,
    thread: ?std.Thread = null,

    fn armWindowsDeadline(self: *LoopbackBroker) void {
        if (builtin.os.tag != .windows) return;
        const timeout_ms: u64 = @intCast(SOCKET_IO_TIMEOUT_SECS * 1000);
        self.win_deadline_ms.store(WinWatchdogApi.GetTickCount64() +| timeout_ms, .release);
    }

    fn clearWindowsDeadline(self: *LoopbackBroker) void {
        if (builtin.os.tag != .windows) return;
        self.win_deadline_ms.store(0, .release);
    }

    fn watchdogLoop(self: *LoopbackBroker) void {
        if (builtin.os.tag != .windows) return;
        const wake_ev = self.win_wake_event orelse return;
        while (!self.stop.load(.acquire)) {
            _ = WinWatchdogApi.WaitForSingleObject(wake_ev, 250);
            if (self.stop.load(.acquire)) break;
            const deadline = self.win_deadline_ms.load(.acquire);
            if (deadline != 0 and WinWatchdogApi.GetTickCount64() >= deadline) {
                self.active_upstream_fd.shutdown(self.io);
                self.active_client_fd.shutdown(self.io);
                self.win_deadline_ms.store(0, .release);
            }
        }
    }

    fn start(
        gpa: std.mem.Allocator,
        io: Io,
        leases: *caisson.lease.LeaseTable,
        secrets: *BrokerSecretMap,
        upstream_override_raw: ?[]const u8,
    ) !*LoopbackBroker {
        const parsed_override: ?LoopbackTarget = if (upstream_override_raw) |raw|
            try parseLoopbackUpstream(raw)
        else
            null;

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
            .upstream_override = parsed_override,
        };
        errdefer gpa.destroy(self);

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

    pub fn revokeAll(self: *LoopbackBroker) void {
        self.state_mutex.lockUncancelable(self.io);
        self.secrets.deinit();
        self.leases.deinit();
        self.state_mutex.unlock(self.io);
        self.stop.store(true, .release);
        self.active_upstream_fd.shutdown(self.io);
        self.active_client_fd.shutdown(self.io);
    }

    fn stopAndDestroy(self: *LoopbackBroker) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| _ = WinWatchdogApi.SetEvent(ev);
        }
        // Interrupt any active client or upstream I/O before waking accept() and joining.
        self.active_upstream_fd.shutdown(self.io);
        self.active_client_fd.shutdown(self.io);
        const wake_addr: Io.net.IpAddress = .{ .ip4 = .loopback(self.port) };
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
        self.gpa.destroy(self);
    }

    fn serveLoop(self: *LoopbackBroker) void {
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
        var saw_content_len = false;
        while (total < req_buf.len) {
            const line = r.interface.takeDelimiterInclusive('\n') catch break;
            if (line.len > req_buf.len - total) {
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
                if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                    self.writeHttpError(stream, "400 Bad Request");
                    return;
                }
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    if (saw_content_len) {
                        self.writeHttpError(stream, "400 Bad Request");
                        return;
                    }
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t\r\n");
                    content_len = std.fmt.parseInt(usize, val, 10) catch {
                        self.writeHttpError(stream, "400 Bad Request");
                        return;
                    };
                    saw_content_len = true;
                }
            }
        }
        if (head_end == null) {
            self.writeHttpError(stream, "400 Bad Request");
            return;
        }
        if (content_len > 0) {
            // Overflow-safe bounds check before adding total + content_len.
            if (content_len > req_buf.len - total) {
                self.writeHttpError(stream, "413 Payload Too Large");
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

        const rewritten = blk: {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            break :blk rewriteBrokeredHttpRequest(
                req_buf[0..total],
                self.leases,
                self.secrets,
                store.nowUnix(self.io),
                wire_buf,
            ) catch null;
        } orelse {
            self.writeHttpError(stream, "403 Forbidden");
            return;
        };

        var response_committed = false;
        self.forwardUpstream(
            rewritten.targetOriginSlice(),
            wire_buf[0..rewritten.wire_len],
            stream,
            &response_committed,
        ) catch {
            if (!response_committed) {
                self.writeHttpError(stream, "502 Bad Gateway");
            }
        };
    }

    fn forwardUpstream(
        self: *LoopbackBroker,
        target_origin: []const u8,
        wire_req: []const u8,
        client_stream: Io.net.Stream,
        response_committed: *bool,
    ) !void {
        var client_wbuf: [4096]u8 = undefined;
        var client_w = client_stream.writer(self.io, &client_wbuf);

        if (self.upstream_override) |override| {
            // Defense in depth: strictly enforce 127.0.0.0/8 loopback for plaintext override.
            if (override.ipv4[0] != 127) return error.NonLoopbackUpstream;
            const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = override.ipv4, .port = override.port } };
            const upstream = try addr.connect(self.io, .{ .mode = .stream });
            defer upstream.close(self.io);
            setSocketTimeouts(upstream);
            self.active_upstream_fd.set(self.io, upstream.socket.handle);
            defer self.active_upstream_fd.clear(self.io);
            self.armWindowsDeadline();
            if (self.stop.load(.acquire)) return error.BrokerStopped;

            var up_wbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(up_wbuf.len, &up_wbuf);
            var up_w = upstream.writer(self.io, &up_wbuf);
            try up_w.interface.writeAll(wire_req);
            try up_w.interface.flush();

            var up_rbuf: [4096]u8 = undefined;
            var up_r = upstream.reader(self.io, &up_rbuf);
            var relay_buf: [4096]u8 = undefined;
            var total_resp: usize = 0;
            while (!self.stop.load(.acquire)) {
                const n = up_r.interface.readSliceShort(&relay_buf) catch break;
                if (n == 0) break;
                if (n > MAX_BROKER_RESP_BYTES - total_resp) return error.ResponseTooLarge;
                total_resp += n;
                self.armWindowsDeadline();
                response_committed.* = true;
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
        setSocketTimeouts(upstream);
        self.active_upstream_fd.set(self.io, upstream.socket.handle);
        defer self.active_upstream_fd.clear(self.io);
        self.armWindowsDeadline();
        if (self.stop.load(.acquire)) return error.BrokerStopped;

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
        while (!self.stop.load(.acquire)) {
            const n = try tls_client.reader.readSliceShort(&relay_buf);
            if (n == 0) break;
            if (n > MAX_BROKER_RESP_BYTES - total_resp) return error.ResponseTooLarge;
            total_resp += n;
            self.armWindowsDeadline();
            response_committed.* = true;
            try client_w.interface.writeAll(relay_buf[0..n]);
        }
        try client_w.interface.flush();
    }
};

pub const SshAgentListener = struct {
    gpa: std.mem.Allocator,
    io: Io,
    agent: *caisson.ssh_agent.AgentStore,
    agent_mutex: Io.Mutex = .init,
    stop: std.atomic.Value(bool) = .init(false),
    active_client_fd: ActiveSocketSlot = .{},
    thread: ?std.Thread = null,
    // POSIX fields
    posix_server: ?Io.net.Server = null,
    sock_dir: ?[]u8 = null,
    sock_path: ?[]u8 = null,
    // Windows fields
    win_pipe: ?win_platform.WindowsSshPipeServer = null,
    win_pipe_name: [win_platform.PIPE_NAME_LEN]u8 = @splat(0),

    pub fn authSockValue(self: *const SshAgentListener) []const u8 {
        if (builtin.os.tag == .windows) {
            return &self.win_pipe_name;
        }
        return self.sock_path.?;
    }

    /// Synchronized single-identity revocation for per-lease-ID revoke requests.
    /// Leaves other identities on the same listener active.
    pub fn revokeKey(self: *SshAgentListener, key_blob: []const u8) bool {
        self.agent_mutex.lockUncancelable(self.io);
        defer self.agent_mutex.unlock(self.io);
        return self.agent.revokeKey(key_blob);
    }

    pub fn start(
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

    pub fn stopAndDestroy(self: *SshAgentListener) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            // Cancel pending synchronous ConnectNamedPipe/ReadFile before joining, then close handle.
            if (self.win_pipe) |*p| p.cancelIo();
            if (self.thread) |t| {
                t.join();
                self.thread = null;
            }
            if (self.win_pipe) |*p| p.close();
        } else {
            // Shut down any active client connection first, then self-connect to wake accept().
            self.active_client_fd.shutdown(self.io);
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
            if (!pipe.serveNextConnection(self.agent, &self.agent_mutex, self.io, &store.nowUnix, &self.stop)) break;
        }
    }

    fn servePosixLoop(self: *SshAgentListener) void {
        if (builtin.os.tag == .windows) return;
        const srv = &(self.posix_server orelse return);
        while (!self.stop.load(.acquire)) {
            const stream = srv.accept(self.io) catch break;
            defer stream.close(self.io);
            if (self.stop.load(.acquire)) break;
            setSocketTimeouts(stream);
            self.active_client_fd.set(self.io, stream.socket.handle);
            defer self.active_client_fd.clear(self.io);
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

            self.agent_mutex.lockUncancelable(self.io);
            const resp = self.agent.handleFrame(
                req_frame[0 .. 4 + body_len],
                store.nowUnix(self.io),
                resp_frame,
            ) catch {
                self.agent_mutex.unlock(self.io);
                break;
            };
            self.agent_mutex.unlock(self.io);
            w.interface.writeAll(resp) catch break;
            w.interface.flush() catch break;
        }
    }
};

/// Validates manifest constraints (blocked env keys, reserved `SSH_AUTH_SOCK`
/// collision, and `AgentStore.MAX_KEYS` signing-handle capacity) before unlocking
/// the master identity or reading the vault.
pub fn validateExecManifest(
    manifest: *const caisson.lease.Manifest,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
) !void {
    var signing_count: usize = 0;
    for (manifest.entrySlice()) |*entry| {
        if (entry.kind == .signing_handle) signing_count += 1;
    }
    if (signing_count > caisson.ssh_agent.MAX_IDENTITIES) return error.TooManySigningHandles;

    for (manifest.entrySlice()) |*entry| {
        switch (entry.kind) {
            .ephemeral_token, .brokered_origin => {
                const env_name = entry.envNameSlice();
                if (isBlockedEnvKeyFn(env_name)) return error.BlockedEnvKey;
                if (signing_count > 0 and std.ascii.eqlIgnoreCase(env_name, "SSH_AUTH_SOCK")) {
                    return error.ReservedEnvKey;
                }
            },
            .signing_handle, .external_local_only => {},
        }
    }
}

/// Executes `caisson exec` with declarative `LeaseTable` hydration, loopback HTTP
/// origin brokering, in-process OpenSSH agent serving, and zero master-key residency
/// during child execution.
fn validateDaemonGrant(
    grant: *const caisson.grant.LeaseGrant,
    manifest: *const caisson.lease.Manifest,
    now_unix: u64,
) !void {
    if (!grant.isActive(now_unix)) return error.GrantExpired;
    if (!std.mem.eql(u8, grant.runnerIdSlice(), manifest.runnerIdSlice())) {
        return error.GrantMismatch;
    }
    const m_entries = manifest.entrySlice();
    const g_entries = grant.entrySlice();
    if (g_entries.len != m_entries.len) return error.GrantMismatch;

    var matched: [caisson.lease.MAX_MANIFEST_ENTRIES]bool = @splat(false);
    for (g_entries) |*ge| {
        if (ge.expires_at <= now_unix) return error.GrantExpired;
        var found = false;
        for (m_entries, 0..) |*me, idx| {
            if (matched[idx]) continue;
            if (me.kind != ge.kind) continue;
            if (!std.mem.eql(u8, me.itemNameSlice(), ge.itemNameSlice())) continue;
            const kind_match = switch (me.kind) {
                .ephemeral_token => std.mem.eql(u8, me.envNameSlice(), ge.envNameSlice()),
                .brokered_origin => std.mem.eql(u8, me.envNameSlice(), ge.envNameSlice()) and
                    std.mem.eql(u8, me.originSlice(), ge.originSlice()),
                .signing_handle => std.mem.eql(u8, me.handleNameSlice(), ge.handleNameSlice()),
                .external_local_only => false,
            };
            if (kind_match) {
                matched[idx] = true;
                found = true;
                break;
            }
        }
        if (!found) return error.GrantMismatch;
    }
}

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
    try validateExecManifest(manifest, isBlockedEnvKeyFn);

    const now_unix = store.nowUnix(io);

    // Check active runner revocations (after pruning expired entries) before unlocking.
    if (parsed.revocations_path) |rev_path| {
        const rev_raw = try Io.Dir.cwd().readFileAlloc(io, rev_path, gpa, .limited(store.MAX_REVOCATION_FILE_BYTES));
        defer gpa.free(rev_raw);
        var rev_store: caisson.revocation.RevocationStore = .{};
        try caisson.revocation.RevocationStore.decode(rev_raw, &rev_store);
        _ = rev_store.pruneExpired(now_unix);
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

    // Never leak the master identity passphrase variable into the child process environment.
    if (parsed.passphrase_env) |pass_key| {
        if (child_env.get(pass_key)) |old_pass| {
            caisson.wipe.slice(@constCast(old_pass));
        }
        _ = child_env.swapRemove(pass_key);
    }

    var need_broker = false;
    var need_ssh_agent = false;

    const DaemonExecRevokeCtx = struct {
        io: Io,
        mu: Io.Mutex = .init,
        leases: *caisson.lease.LeaseTable,
        broker_secrets: *BrokerSecretMap,
        broker: ?*LoopbackBroker = null,
        ready: bool = false,
        revoked: bool = false,
        child_exited: bool = false,
        posix_pid: if (builtin.os.tag != .windows) ?std.posix.pid_t else void = if (builtin.os.tag != .windows) null else {},
        win_job: if (builtin.os.tag == .windows) ?*const win_platform.ChildJobGuard else void = if (builtin.os.tag == .windows) null else {},

        fn onRevoked(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw orelse return));
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.revoked = true;
            if (!self.ready) return;
            if (self.broker) |b| {
                b.revokeAll();
            } else {
                self.broker_secrets.deinit();
                self.leases.deinit();
            }
            if (!self.child_exited) {
                if (builtin.os.tag == .windows) {
                    if (self.win_job) |job| job.terminate(1);
                } else {
                    if (self.posix_pid) |pid| {
                        std.posix.kill(-pid, std.posix.SIG.TERM) catch {};
                    }
                }
            }
        }
    };

    var broker: ?*LoopbackBroker = null;
    defer if (broker) |b| b.stopAndDestroy();

    var ssh_listener: ?*SshAgentListener = null;
    defer if (ssh_listener) |s| s.stopAndDestroy();

    var revoke_ctx: DaemonExecRevokeCtx = .{
        .io = io,
        .leases = leases,
        .broker_secrets = broker_secrets,
    };

    var discovered_ep: ?[]u8 = null;
    defer if (discovered_ep) |p| gpa.free(p);

    var bearer_owned: ?[]u8 = null;
    defer if (bearer_owned) |b| {
        caisson.wipe.slice(b);
        gpa.free(b);
    };
    var bearer_slice: ?[]const u8 = null;

    var tether: ?*caisson_client.RevocationTether = null;
    defer if (tether) |t| t.closeAndDestroy();

    var daemon_endpoint_saved: ?caisson_client.DaemonEndpoint = null;
    var daemon_lease_ids: [caisson.lease.MAX_MANIFEST_ENTRIES][caisson.lease.LEASE_ID_LEN]u8 = undefined;
    var daemon_lease_count: usize = 0;
    defer if (daemon_endpoint_saved) |ep| {
        for (daemon_lease_ids[0..daemon_lease_count]) |*lid| {
            caisson_client.revokeLease(gpa, io, ep, bearer_slice, lid) catch {};
        }
    };

    if (parsed.daemon_mode) {
        try manifest.assertVaultSyncAllowed();

        // Strip manifest-declared env keys and inherited SSH agent env before grant hydration
        // so omitted or failed entries can never leave inherited values in child_env.
        for (manifest.entrySlice()) |*me| {
            switch (me.kind) {
                .ephemeral_token, .brokered_origin => {
                    const key = me.envNameSlice();
                    if (child_env.get(key)) |old_val| {
                        caisson.wipe.slice(@constCast(old_val));
                    }
                    _ = child_env.swapRemove(key);
                },
                .signing_handle => {
                    _ = child_env.swapRemove("SSH_AUTH_SOCK");
                    _ = child_env.swapRemove("GIT_SSH_COMMAND");
                },
                .external_local_only => {},
            }
        }

        if (parsed.daemon_endpoint == null) {
            discovered_ep = try caisson_client.discoverDefaultEndpoint(gpa, io, env_map);
        }

        const ep_raw = parsed.daemon_endpoint orelse discovered_ep.?;
        const endpoint = try caisson_client.parseDaemonEndpoint(ep_raw);
        daemon_endpoint_saved = endpoint;

        if (parsed.token_file) |tfp| {
            bearer_owned = try store.readFileBoundedWiping(gpa, io, tfp, 256);
            bearer_slice = std.mem.trim(u8, bearer_owned.?, " \t\r\n");
        }

        // Open live revocation tether before requesting the sealed grant.
        tether = try caisson_client.RevocationTether.connect(
            gpa,
            io,
            endpoint,
            bearer_slice,
            manifest.runnerIdSlice(),
            &DaemonExecRevokeCtx.onRevoked,
            &revoke_ctx,
        );

        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        try caisson_client.requestSealedGrant(gpa, io, endpoint, bearer_slice, manifest_raw, grant);
        grant.assertInvariants();

        // Record issued lease IDs immediately so every post-grant exit path releases its daemon slots.
        for (grant.entrySlice()) |*ge| {
            if (daemon_lease_count < daemon_lease_ids.len) {
                daemon_lease_ids[daemon_lease_count] = ge.lease_id;
                daemon_lease_count += 1;
            }
        }

        const grant_now = store.nowUnix(io);
        try validateDaemonGrant(grant, manifest, grant_now);

        if (tether.?.isRevoked()) return error.RunnerRevoked;

        var daemon_ssh_endpoint: ?[]const u8 = null;
        for (grant.entrySlice()) |*ge| {
            const ttl_secs: u64 = ge.expires_at - grant_now;
            switch (ge.kind) {
                .ephemeral_token => {
                    const env_name = ge.envNameSlice();
                    if (isBlockedEnvKeyFn(env_name)) return error.BlockedEnvKey;
                    const sec_val = ge.secretSlice();
                    if (std.mem.indexOfScalar(u8, sec_val, 0) != null) return error.InvalidSecretValue;
                    if (child_env.get(env_name)) |old_val| {
                        caisson.wipe.slice(@constCast(old_val));
                    }
                    try child_env.put(env_name, sec_val);
                },
                .brokered_origin => {
                    const env_name = ge.envNameSlice();
                    if (isBlockedEnvKeyFn(env_name)) return error.BlockedEnvKey;
                    const ph = ge.placeholderSlice() orelse return error.InvalidSecretValue;
                    if (!std.mem.startsWith(u8, ph, caisson.lease.PLACEHOLDER_PREFIX)) return error.InvalidSecretValue;
                    var ph_entropy: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = undefined;
                    defer caisson.wipe.array(ph_entropy.len, &ph_entropy);
                    _ = std.fmt.hexToBytes(&ph_entropy, ph[caisson.lease.PLACEHOLDER_PREFIX.len..]) catch return error.InvalidSecretValue;

                    var me: caisson.lease.ManifestEntry = .{ .kind = .brokered_origin, .ttl_secs = ttl_secs };
                    @memcpy(me.item_name[0..ge.item_name_len], ge.itemNameSlice());
                    me.item_name_len = ge.item_name_len;
                    @memcpy(me.env_name[0..ge.env_name_len], env_name);
                    me.env_name_len = ge.env_name_len;
                    @memcpy(me.origin[0..ge.origin_len], ge.originSlice());
                    me.origin_len = ge.origin_len;

                    var info = try leases.issueLease(
                        manifest.runnerIdSlice(),
                        &me,
                        &ge.lease_id,
                        &ph_entropy,
                        grant_now,
                    );
                    defer info.deinit();
                    try broker_secrets.put(&ge.lease_id, ge.secretSlice());
                    if (child_env.get(env_name)) |old_val| {
                        caisson.wipe.slice(@constCast(old_val));
                    }
                    try child_env.put(env_name, ph);
                    need_broker = true;
                },
                .signing_handle => {
                    const ep_val = ge.endpointSlice();
                    if (ep_val.len == 0) return error.InvalidSecretValue;
                    if (daemon_ssh_endpoint == null) {
                        daemon_ssh_endpoint = ep_val;
                    }
                },
                .external_local_only => return error.InvalidSecretValue,
            }
        }

        if (daemon_ssh_endpoint) |sock_val| {
            try child_env.put("SSH_AUTH_SOCK", sock_val);
            if (builtin.os.tag == .windows) {
                var git_cmd_buf: [win_platform.MAX_GIT_SSH_CMD_LEN]u8 = undefined;
                const git_cmd = try win_platform.formatWindowsGitSshCommand(sock_val, &git_cmd_buf);
                try child_env.put("GIT_SSH_COMMAND", git_cmd);
            }
        }
    } else {
        // Hydrate leases and SSH agent keys locally, then wipe master key immediately BEFORE child spawn.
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
            try store.findRecordInVault(gpa, io, parsed.vault_dir.?, &master_sk, entry.itemNameSlice(), rec);

            var lease_id: [caisson.lease.LEASE_ID_LEN]u8 = undefined;
            try io.randomSecure(&lease_id);

            switch (entry.kind) {
                .ephemeral_token => {
                    const env_name = entry.envNameSlice();
                    const secret_val = rec.secret.slice();
                    if (std.mem.indexOfScalar(u8, secret_val, 0) != null) {
                        return error.InvalidSecretValue;
                    }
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
                    try child_env.put(env_name, secret_val);
                },
                .brokered_origin => {
                    const env_name = entry.envNameSlice();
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

    // Start loopback HTTP broker and/or local SSH agent listener only when needed.
    if (need_broker) {
        const b = try LoopbackBroker.start(gpa, io, leases, broker_secrets, parsed.broker_upstream);
        broker = b;
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{b.port});
        try child_env.put("CAISSON_BROKER_URL", url);
    }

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

    // Publish broker and arm revocation callback only after all hydration and startup finish.
    {
        revoke_ctx.mu.lockUncancelable(io);
        defer revoke_ctx.mu.unlock(io);
        if (revoke_ctx.revoked or (if (tether) |t| t.isRevoked() else false)) {
            if (broker) |b| b.revokeAll();
            return error.RunnerRevoked;
        }
        revoke_ctx.broker = broker;
        revoke_ctx.ready = true;
    }

    if (builtin.os.tag == .windows) {
        var job_guard = try win_platform.ChildJobGuard.init();
        defer job_guard.deinit();
        {
            revoke_ctx.mu.lockUncancelable(io);
            defer revoke_ctx.mu.unlock(io);
            if (revoke_ctx.revoked or (if (tether) |t| t.isRevoked() else false)) {
                return error.RunnerRevoked;
            }
            revoke_ctx.win_job = &job_guard;
        }
        defer {
            revoke_ctx.mu.lockUncancelable(io);
            revoke_ctx.child_exited = true;
            revoke_ctx.win_job = null;
            revoke_ctx.mu.unlock(io);
        }
        return try job_guard.spawnSuspendedAndWait(gpa, parsed.child_argv, &child_env);
    }

    var child = try std.process.spawn(io, .{
        .argv = parsed.child_argv,
        .environ_map = &child_env,
        .pgid = 0,
    });
    const pid = child.id orelse return 1;
    var term_sent_ms: ?u32 = null;
    var kill_sent = false;
    {
        revoke_ctx.mu.lockUncancelable(io);
        defer revoke_ctx.mu.unlock(io);
        revoke_ctx.posix_pid = pid;
        if (revoke_ctx.revoked or (if (tether) |t| t.isRevoked() else false)) {
            std.posix.kill(-pid, std.posix.SIG.TERM) catch {};
            term_sent_ms = 0;
        }
    }

    // Coordinate waitpid(WNOHANG) and process-group termination under revoke_ctx.mu so
    // onRevoked can never signal a reaped/recycled PID, and escalate SIGTERM -> SIGKILL
    // on the entire child process group if revocation is ignored.
    while (true) {
        var status: i32 = 0;
        {
            revoke_ctx.mu.lockUncancelable(io);
            defer revoke_ctx.mu.unlock(io);
            const res = std.posix.system.waitpid(pid, &status, std.posix.W.NOHANG);
            const err = std.posix.errno(res);
            if (err == .SUCCESS) {
                const res_signed: isize = if (@typeInfo(@TypeOf(res)) == .int and @typeInfo(@TypeOf(res)).int.signedness == .unsigned)
                    @bitCast(res)
                else
                    @intCast(res);
                if (res_signed > 0) {
                    revoke_ctx.child_exited = true;
                    revoke_ctx.posix_pid = null;
                    child.id = null;
                    const ustatus: u32 = @bitCast(status);
                    if (std.posix.W.IFEXITED(ustatus)) {
                        return std.posix.W.EXITSTATUS(ustatus);
                    }
                    if (std.posix.W.IFSIGNALED(ustatus)) {
                        return @truncate(128 +% @backingInt(std.posix.W.TERMSIG(ustatus)));
                    }
                    return 1;
                }
            } else if (err == .CHILD) {
                revoke_ctx.child_exited = true;
                revoke_ctx.posix_pid = null;
                child.id = null;
                return 1;
            }
            if (revoke_ctx.revoked or (if (tether) |t| t.isRevoked() else false)) {
                if (term_sent_ms == null) {
                    std.posix.kill(-pid, std.posix.SIG.TERM) catch {};
                    term_sent_ms = 0;
                } else if (term_sent_ms.? >= 250 and !kill_sent) {
                    std.posix.kill(-pid, std.posix.SIG.KILL) catch {};
                    kill_sent = true;
                }
            }
        }
        io.sleep(.fromMilliseconds(10), .awake) catch {};
        if (term_sent_ms) |*ms| {
            ms.* = ms.* +| 10;
        }
    }
}

/// Implements `caisson git-credential` accepting both action-first
/// (`caisson git-credential get --dir ...` / `caisson git-credential get --daemon ...`)
/// and Git's native operation-last (`caisson git-credential --daemon ... get`) forms.
pub fn runGitCredential(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdin_override: ?[]const u8,
    stdout: *Io.Writer,
) !void {
    if (args.len < 3) return error.MissingSubcommand;

    var action: ?[]const u8 = null;
    var vault_dir: ?[]const u8 = null;
    var daemon_mode = false;
    var daemon_endpoint: ?[]const u8 = null;
    var token_file: ?[]const u8 = null;
    var runner_id: []const u8 = "git-credential";
    var identity_path: ?[]const u8 = null;
    var passphrase_env: ?[]const u8 = null;
    var item_prefix: []const u8 = "git:";

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--daemon")) {
            daemon_mode = true;
            if (i + 1 < args.len and
                !std.mem.startsWith(u8, args[i + 1], "-") and
                !std.mem.eql(u8, args[i + 1], "get") and
                !std.mem.eql(u8, args[i + 1], "store") and
                !std.mem.eql(u8, args[i + 1], "erase"))
            {
                _ = try caisson_client.parseDaemonEndpoint(args[i + 1]);
                daemon_endpoint = args[i + 1];
                i += 2;
            } else {
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "--token-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            token_file = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--runner")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (!caisson.lease.isValidIdent(args[i + 1], caisson.lease.MAX_RUNNER_ID_LEN)) {
                return error.InvalidRunnerId;
            }
            runner_id = args[i + 1];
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
        } else if (std.mem.eql(u8, arg, "--item-prefix")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            item_prefix = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "get") or std.mem.eql(u8, arg, "store") or std.mem.eql(u8, arg, "erase")) {
            if (action != null) return error.UnknownFlag;
            action = arg;
            i += 1;
        } else {
            return error.UnknownFlag;
        }
    }

    if (daemon_mode and vault_dir != null) return error.ConflictingVaultAndDaemon;
    if (!daemon_mode and token_file != null) return error.UnexpectedTokenFile;

    const op = action orelse return error.MissingSubcommand;
    if (std.mem.eql(u8, op, "store") or std.mem.eql(u8, op, "erase")) {
        // Safe no-op: never persist plaintext credentials to disk.
        return;
    }
    if (!daemon_mode and vault_dir == null) {
        return error.MissingVaultDir;
    }

    const owned_input: ?[]u8 = if (stdin_override == null)
        try store.readStreamBoundedWiping(gpa, io, Io.File.stdin(), MAX_GIT_CRED_INPUT_BYTES)
    else
        null;
    defer if (owned_input) |buf| {
        caisson.wipe.slice(buf);
        gpa.free(buf);
    };

    const req = try parseGitCredentialRequest(stdin_override orelse owned_input.?);

    var item_buf: [256]u8 = undefined;
    const item_name = std.fmt.bufPrint(&item_buf, "{s}{s}", .{ item_prefix, req.hostSlice() }) catch return error.ItemNameTooLong;

    if (daemon_mode) {
        if (!caisson.lease.isValidIdent(item_name, caisson.lease.MAX_ITEM_NAME_LEN)) {
            return error.ItemNameTooLong;
        }

        var discovered_ep: ?[]u8 = null;
        defer if (discovered_ep) |p| gpa.free(p);
        if (daemon_endpoint == null) {
            discovered_ep = try caisson_client.discoverDefaultEndpoint(gpa, io, env_map);
        }
        const endpoint = try caisson_client.parseDaemonEndpoint(daemon_endpoint orelse discovered_ep.?);

        var bearer_owned: ?[]u8 = null;
        defer if (bearer_owned) |b| {
            caisson.wipe.slice(b);
            gpa.free(b);
        };
        var bearer_slice: ?[]const u8 = null;
        if (token_file) |tfp| {
            bearer_owned = try store.readFileBoundedWiping(gpa, io, tfp, 256);
            bearer_slice = std.mem.trim(u8, bearer_owned.?, " \t\r\n");
        }

        var manifest_buf: [512]u8 = undefined;
        const manifest_text = std.fmt.bufPrint(
            &manifest_buf,
            "runner={s}\nlease ephemeral_token {s} env=GIT_TOKEN ttl=60\n",
            .{ runner_id, item_name },
        ) catch return error.ItemNameTooLong;

        const grant = try gpa.create(caisson.grant.LeaseGrant);
        grant.* = .{};
        defer {
            grant.deinit();
            gpa.destroy(grant);
        }
        var grant_user: caisson_client.GrantUsernameOut = .{};
        defer grant_user.deinit();
        const req_user = req.usernameSlice();
        caisson_client.requestSealedGrantForUser(
            gpa,
            io,
            endpoint,
            bearer_slice,
            manifest_text,
            req_user,
            grant,
            &grant_user,
            .{},
        ) catch |err| {
            if (err == error.UsernameMismatch) {
                // Do not return another account's credential; let Git try other helpers.
                return;
            }
            return err;
        };
        defer {
            for (grant.entrySlice()) |*ge| {
                caisson_client.revokeLease(gpa, io, endpoint, bearer_slice, &ge.lease_id) catch {};
            }
        }
        if (grant.entry_count != 1) return error.InvalidCredentialResponse;
        const ge = &grant.entries[0];
        if (ge.kind != .ephemeral_token) return error.InvalidCredentialResponse;
        if (!std.mem.eql(u8, ge.itemNameSlice(), item_name)) return error.InvalidCredentialResponse;

        const rec_user = grant_user.slice();
        const username = if (rec_user.len > 0)
            rec_user
        else if (req_user.len > 0)
            req_user
        else
            "x-access-token";

        var out_buf: [caisson.grant.MAX_SECRET_LEN + 512]u8 = undefined;
        defer caisson.wipe.array(out_buf.len, &out_buf);
        const resp = try formatGitCredentialResponse(&req, username, ge.secretSlice(), &out_buf);
        try stdout.writeAll(resp);
        try stdout.flush();
        return;
    }

    const dir = vault_dir orelse return error.MissingVaultDir;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadMasterIdentity(gpa, io, env_map, identity_path, passphrase_env, &sk);

    const rec = try gpa.create(caisson.vault.Record);
    rec.* = .{};
    defer {
        rec.deinit();
        gpa.destroy(rec);
    }
    try store.findRecordInVault(gpa, io, dir, &sk, item_name, rec);

    const rec_user = rec.usernameSlice();
    const req_user = req.usernameSlice();
    if (rec_user.len > 0 and req_user.len > 0 and !std.mem.eql(u8, rec_user, req_user)) {
        // Do not return another account's credential; let Git try other helpers.
        return;
    }

    const username = if (rec_user.len > 0)
        rec_user
    else if (req_user.len > 0)
        req_user
    else
        "x-access-token";

    var out_buf: [caisson.vault.MAX_SECRET_LEN + 512]u8 = undefined;
    defer caisson.wipe.array(out_buf.len, &out_buf);
    const resp = try formatGitCredentialResponse(&req, username, rec.secret.slice(), &out_buf);
    try stdout.writeAll(resp);
    try stdout.flush();
}

test "parseExecArgs rejects non-loopback upstream and option-shaped passphrase env" {
    try std.testing.expectError(
        error.NonLoopbackUpstream,
        parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--dir", "v", "--broker-upstream", "203.0.113.10:8080", "--", "true" }),
    );
    try std.testing.expectError(
        error.MissingFlagValue,
        parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--dir", "v", "--passphrase-env", "--", "--", "true" }),
    );
    const ok = try parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--dir", "v", "--broker-upstream", "127.0.0.1:8080", "--passphrase-env", "MY_PASS", "--", "true" });
    try std.testing.expectEqualStrings("127.0.0.1:8080", ok.broker_upstream.?);
    try std.testing.expectEqualStrings("MY_PASS", ok.passphrase_env.?);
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

    try std.testing.expectError(error.UnsupportedProtocol, parseGitCredentialRequest("protocol=http\nhost=git.example.com\n"));
    try std.testing.expectError(error.InvalidCredentialResponse, formatGitCredentialResponse(&req, "bot\npassword=evil", "tok", &out));
    try std.testing.expectError(error.InvalidCredentialResponse, formatGitCredentialResponse(&req, "bot", "tok\r\n", &out));
}

test "rewriteBrokeredHttpRequest substitutes bound origin, strips hop-by-hop, and rejects ambiguous framing" {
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
        "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nX-Caisson-Origin: API.EXAMPLE.COM\r\nTE: trailers\r\nUpgrade: h2c\r\nAuthorization: Bearer {s}\r\n\r\n",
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
    try std.testing.expect(std.mem.indexOf(u8, out[0..rw.wire_len], "TE:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out[0..rw.wire_len], "Upgrade:") == null);

    // Reject Transfer-Encoding: chunked and duplicate Content-Length
    var bad_buf: [512]u8 = undefined;
    const chunked_req = try std.fmt.bufPrint(
        &bad_buf,
        "POST /v1 HTTP/1.1\r\nX-Caisson-Origin: api.example.com\r\nTransfer-Encoding: chunked\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{ph},
    );
    try std.testing.expectError(error.UnsupportedTransferEncoding, rewriteBrokeredHttpRequest(chunked_req, &table, &secrets, 120, &out));

    const dup_cl_req = try std.fmt.bufPrint(
        &bad_buf,
        "POST /v1 HTTP/1.1\r\nX-Caisson-Origin: api.example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{ph},
    );
    try std.testing.expectError(error.DuplicateContentLength, rewriteBrokeredHttpRequest(dup_cl_req, &table, &secrets, 120, &out));

    // Wrong origin and expired lease must fail closed
    const evil_req = try std.fmt.bufPrint(
        &bad_buf,
        "GET /steal HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nX-Caisson-Origin: evil.example.net\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{ph},
    );
    try std.testing.expectError(error.OriginMismatch, rewriteBrokeredHttpRequest(evil_req, &table, &secrets, 120, &out));
    try std.testing.expectError(error.LeaseExpired, rewriteBrokeredHttpRequest(good_req, &table, &secrets, 160, &out));
}

test "LoopbackBroker and SshAgentListener handle framing attacks and non-blocking teardown in pure Zig" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var leases: caisson.lease.LeaseTable = .{};
    defer leases.deinit();
    var secrets: BrokerSecretMap = .{};
    defer secrets.deinit();

    var m: caisson.lease.Manifest = .{};
    try caisson.lease.Manifest.parse(
        "runner=runner-live\nlease brokered_origin api_key env=API_TOKEN origin=api.example.com ttl=60\n",
        &m,
    );
    const lid: [caisson.lease.LEASE_ID_LEN]u8 = @splat(0x31);
    const ent: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = @splat(0xcd);
    var info = try leases.issueLease(m.runnerIdSlice(), &m.entries[0], &lid, &ent, store.nowUnix(io));
    defer info.deinit();
    try secrets.put(&lid, "sk-brokered-secret-42");
    const ph = info.placeholderSlice().?;

    // Local echo upstream with guaranteed defer shutdown/join on every exit path.
    const up_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var up_srv = try up_addr.listen(io, .{ .reuse_address = true });
    defer up_srv.deinit(io);
    const up_port = up_srv.socket.address.getPort();

    const UpstreamCtx = struct {
        srv: *Io.net.Server,
        io_ctx: Io,
        stop: std.atomic.Value(bool) = .init(false),
        saw_secret: bool = false,
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                const s = ctx.srv.accept(ctx.io_ctx) catch break;
                defer s.close(ctx.io_ctx);
                if (ctx.stop.load(.acquire)) break;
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
                break;
            }
        }
    };
    var uctx: UpstreamCtx = .{ .srv = &up_srv, .io_ctx = io };
    var up_thread = try std.Thread.spawn(.{}, UpstreamCtx.run, .{&uctx});
    defer {
        uctx.stop.store(true, .release);
        const wake: Io.net.IpAddress = .{ .ip4 = .loopback(up_port) };
        if (wake.connect(io, .{ .mode = .stream })) |ws| ws.close(io) else |_| {}
        up_thread.join();
    }

    var up_arg_buf: [64]u8 = undefined;
    const up_arg = try std.fmt.bufPrint(&up_arg_buf, "127.0.0.1:{d}", .{up_port});
    const broker = try LoopbackBroker.start(gpa, io, &leases, &secrets, up_arg);
    defer broker.stopAndDestroy();

    const broker_addr: Io.net.IpAddress = .{ .ip4 = .loopback(broker.port) };

    // 1. Valid bound-origin request substitutes secret and returns 200 OK.
    {
        const s = try broker_addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wb: [512]u8 = undefined;
        var w = s.writer(io, &wb);
        try w.interface.print(
            "GET /v1 HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nX-Caisson-Origin: api.example.com\r\nAuthorization: Bearer {s}\r\n\r\n",
            .{ broker.port, ph },
        );
        try w.interface.flush();
        var rb: [512]u8 = undefined;
        var r = s.reader(io, &rb);
        const status_line = try r.interface.takeDelimiterInclusive('\n');
        try std.testing.expect(std.mem.indexOf(u8, status_line, "200 OK") != null);
    }
    try std.testing.expect(uctx.saw_secret);

    // 2. Mismatched origin returns 403 Forbidden.
    {
        const s = try broker_addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wb: [512]u8 = undefined;
        var w = s.writer(io, &wb);
        try w.interface.print(
            "GET /steal HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nX-Caisson-Origin: evil.example.net\r\nAuthorization: Bearer {s}\r\n\r\n",
            .{ broker.port, ph },
        );
        try w.interface.flush();
        var rb: [512]u8 = undefined;
        var r = s.reader(io, &rb);
        const status_line = try r.interface.takeDelimiterInclusive('\n');
        try std.testing.expect(std.mem.indexOf(u8, status_line, "403 Forbidden") != null);
    }

    // 3. Oversized Content-Length (u64 max) returns 413 without integer overflow panic.
    {
        const s = try broker_addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wb: [512]u8 = undefined;
        var w = s.writer(io, &wb);
        try w.interface.writeAll(
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 18446744073709551615\r\n\r\n",
        );
        try w.interface.flush();
        var rb: [512]u8 = undefined;
        var r = s.reader(io, &rb);
        const status_line = try r.interface.takeDelimiterInclusive('\n');
        try std.testing.expect(std.mem.indexOf(u8, status_line, "413 Payload Too Large") != null);
    }

    // 4. Transfer-Encoding: chunked returns 400 Bad Request.
    {
        const s = try broker_addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wb: [512]u8 = undefined;
        var w = s.writer(io, &wb);
        try w.interface.writeAll(
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        try w.interface.flush();
        var rb: [512]u8 = undefined;
        var r = s.reader(io, &rb);
        const status_line = try r.interface.takeDelimiterInclusive('\n');
        try std.testing.expect(std.mem.indexOf(u8, status_line, "400 Bad Request") != null);
    }

    // 5. Live AF_UNIX SSH agent serves REQUEST_IDENTITIES and shuts down cleanly even with an idle client open.
    var agent: caisson.ssh_agent.AgentStore = .{};
    defer agent.deinit();
    var seed: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
    defer seed.deinit();
    @memset(seed.asMutSlice(), 0x42);
    _ = try agent.addEd25519Key(&seed, "deploy-key", store.nowUnix(io), 60);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    const ssh_listener = try SshAgentListener.start(gpa, io, &env_map, &agent);
    defer ssh_listener.stopAndDestroy();

    const ua = try Io.net.UnixAddress.init(ssh_listener.authSockValue());
    const idle_client = try ua.connect(io);
    defer idle_client.close(io);
    var swb: [64]u8 = undefined;
    var sw = idle_client.writer(io, &swb);
    try sw.interface.writeAll("\x00\x00\x00\x01\x0b");
    try sw.interface.flush();
    var srb: [256]u8 = undefined;
    var sr = idle_client.reader(io, &srb);
    var hdr: [5]u8 = undefined;
    const got = try sr.interface.readSliceShort(&hdr);
    try std.testing.expectEqual(@as(usize, 5), got);
    try std.testing.expectEqual(@as(u8, 12), hdr[4]);
    // Leave idle_client open across ssh_listener.stopAndDestroy() to verify non-blocking teardown!
}

test "caisson exec and git-credential end-to-end with CSK1 unlock, passphrase stripping, and revocations" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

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

    // 1. Test `caisson git-credential` in Git's native operation-last form AND username-mismatch refusal.
    var git_out_buf: [512]u8 = undefined;
    var git_out: Io.Writer = .fixed(&git_out_buf);
    try runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "--dir", vault_dir, "-k", id_path, "--passphrase-env", "TEST_CAISSON_PASS", "get" },
        "protocol=https\nhost=git.example.com\n\n",
        &git_out,
    );
    try std.testing.expectEqualStrings(
        "protocol=https\nhost=git.example.com\nusername=ci-bot\npassword=ghp-git-secret-99\n\n",
        git_out.buffered(),
    );

    git_out = .fixed(&git_out_buf);
    try runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "get", "--dir", vault_dir, "-k", id_path, "--passphrase-env", "TEST_CAISSON_PASS" },
        "protocol=https\nhost=git.example.com\nusername=other-user\n\n",
        &git_out,
    );
    try std.testing.expectEqual(@as(usize, 0), git_out.buffered().len);

    // 2. Test `caisson exec` with /bin/sh (zero Python dependency): verifies passphrase stripping,
    // ephemeral token, placeholder masking, broker URL, SSH_AUTH_SOCK, and expired revocation pruning.
    const manifest_text =
        "runner=runner-e2e\n" ++
        "lease ephemeral_token ephem_tok env=EPHEM_TOKEN ttl=60\n" ++
        "lease brokered_origin api_key env=API_TOKEN origin=api.example.com ttl=60\n" ++
        "lease signing_handle deploy_ssh handle=deploy-key ttl=60\n" ++
        "lease external_local_only local_cli ttl=60\n";
    const manifest_path = try std.fs.path.join(gpa, &.{ tmp_path, "manifest.txt" });
    defer gpa.free(manifest_path);
    try store.writeAtomicFile(gpa, io, manifest_path, manifest_text, false);

    // Write a revocation store with an EXPIRED entry for runner-e2e: must NOT block exec.
    var rev_store: caisson.revocation.RevocationStore = .{};
    try rev_store.revokeRunner("runner-e2e", 1);
    var rev_buf: [4096]u8 = undefined;
    const rev_bytes = try rev_store.encode(&rev_buf);
    const rev_path = try std.fs.path.join(gpa, &.{ tmp_path, "revocations.bin" });
    defer gpa.free(rev_path);
    try store.writeAtomicFile(gpa, io, rev_path, rev_bytes, false);

    const stubBlock = struct {
        fn f(_: []const u8) bool {
            return false;
        }
    }.f;

    const sh_check =
        "test \"$EPHEM_TOKEN\" = \"tok-ephemeral-1\" && " ++
        "test -z \"${TEST_CAISSON_PASS:-}\" && " ++
        "case \"$API_TOKEN\" in caisson_ph_*) ;; *) exit 2 ;; esac && " ++
        "test -n \"$CAISSON_BROKER_URL\" && " ++
        "test -S \"$SSH_AUTH_SOCK\"";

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
            "--revocations",
            rev_path,
            "--",
            "/bin/sh",
            "-c",
            sh_check,
        },
        &stubBlock,
    );
    try std.testing.expectEqual(@as(u8, 0), code);
}

test "parseExecArgs supports --daemon auto-discovery, explicit endpoint, and rejects conflicting --dir" {
    const auto_d = try parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--daemon", "--", "/bin/true" });
    try std.testing.expect(auto_d.daemon_mode);
    try std.testing.expect(auto_d.daemon_endpoint == null);
    try std.testing.expect(auto_d.vault_dir == null);

    const explicit_d = try parseExecArgs(&.{
        "caisson",
        "exec",
        "--manifest",
        "m.txt",
        "--daemon",
        "unix:///tmp/serve.sock",
        "--",
        "/bin/true",
    });
    try std.testing.expect(explicit_d.daemon_mode);
    try std.testing.expectEqualStrings("unix:///tmp/serve.sock", explicit_d.daemon_endpoint.?);

    try std.testing.expectError(
        error.ConflictingVaultAndDaemon,
        parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--dir", "/tmp/v", "--daemon", "--", "/bin/true" }),
    );
    try std.testing.expectError(
        error.UnexpectedTokenFile,
        parseExecArgs(&.{ "caisson", "exec", "--manifest", "m.txt", "--dir", "/tmp/v", "--token-file", "/tmp/t", "--", "/bin/true" }),
    );
}

test "caisson_client + caisson exec --daemon end-to-end: auto-discovery, sealed grant, and live tether revocation" {
    if (builtin.os.tag == .windows) return;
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

    const runtime_dir = try std.fs.path.join(gpa, &.{ tmp_path, "run" });
    defer gpa.free(runtime_dir);
    try Io.Dir.cwd().createDir(io, runtime_dir, .fromMode(0o700));

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x45);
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

    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "svc_token", io, api_rec);
    try api_rec.setTitle("svc_token");
    try api_rec.secret.set("tok_daemon_exec_77");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("XDG_RUNTIME_DIR", runtime_dir);

    const daemon = try @import("cmd_serve.zig").ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .transport = .unix_socket,
            .identity_path = id_path,
            .ttl_secs = 200,
        },
        &struct {
            fn f(k: []const u8) bool {
                return std.ascii.eqlIgnoreCase(k, "LD_PRELOAD");
            }
        }.f,
    );
    defer daemon.stopAndDestroy();

    // 1. Auto-discover default runtime socket via caisson_client.
    const discovered = try caisson_client.discoverDefaultEndpoint(gpa, io, &env_map);
    defer gpa.free(discovered);
    try std.testing.expectEqualStrings(daemon.endpointSlice().?, discovered);
    const ep = try caisson_client.parseDaemonEndpoint(discovered);
    try std.testing.expect(try caisson_client.healthz(gpa, io, ep, null));

    // 2. Request a sealed LeaseGrant and verify live RevocationTether callback on revokeRunner.
    const CallbackState = struct {
        fired: std.atomic.Value(bool) = .init(false),
        fn onRevoked(raw: ?*anyopaque) void {
            const st: *@This() = @ptrCast(@alignCast(raw orelse return));
            st.fired.store(true, .release);
        }
    };
    var cb_state: CallbackState = .{};
    const tether = try caisson_client.RevocationTether.connect(
        gpa,
        io,
        ep,
        null,
        "client-runner-1",
        &CallbackState.onRevoked,
        &cb_state,
    );
    defer tether.closeAndDestroy();

    const manifest_text =
        "runner = client-runner-1\n" ++
        "lease ephemeral_token svc_token env=SVC_TOKEN ttl=120\n";
    const grant = try gpa.create(caisson.grant.LeaseGrant);
    grant.* = .{};
    defer {
        grant.deinit();
        gpa.destroy(grant);
    }
    try caisson_client.requestSealedGrant(gpa, io, ep, null, manifest_text, grant);
    try std.testing.expectEqual(@as(usize, 1), grant.entry_count);
    try std.testing.expectEqualStrings("tok_daemon_exec_77", grant.entries[0].secretSlice());

    try caisson_client.revokeRunner(gpa, io, ep, null, "client-runner-1");
    var wait_i: usize = 0;
    while (!cb_state.fired.load(.acquire) and wait_i < 50) : (wait_i += 1) {
        io.sleep(.fromMilliseconds(20), .awake) catch {};
    }
    try std.testing.expect(cb_state.fired.load(.acquire));
    try std.testing.expect(tether.isRevoked());

    // 3. Run `caisson exec --daemon` end-to-end with auto-discovery against the live daemon.
    const manifest_path = try std.fs.path.join(gpa, &.{ tmp_path, "exec-daemon.manifest" });
    defer gpa.free(manifest_path);
    try store.writeAtomicFile(
        gpa,
        io,
        manifest_path,
        "runner = exec-daemon-runner\nlease ephemeral_token svc_token env=SVC_TOKEN ttl=120\n",
        true,
    );
    const exit_code = try runExecCommand(
        gpa,
        io,
        &env_map,
        &.{
            "caisson",
            "exec",
            "--manifest",
            manifest_path,
            "--daemon",
            "--",
            "/bin/sh",
            "-c",
            "test \"$SVC_TOKEN\" = \"tok_daemon_exec_77\"",
        },
        &struct {
            fn f(k: []const u8) bool {
                return std.ascii.eqlIgnoreCase(k, "LD_PRELOAD");
            }
        }.f,
    );
    try std.testing.expectEqual(@as(u8, 0), exit_code);

    // 4. Run 34 sequential short-lived `caisson exec --daemon` invocations to verify
    //    that issued leases are revoked on exit and never exhaust the 32-slot daemon table.
    var seq_i: usize = 0;
    while (seq_i < 34) : (seq_i += 1) {
        const seq_code = try runExecCommand(
            gpa,
            io,
            &env_map,
            &.{
                "caisson",
                "exec",
                "--manifest",
                manifest_path,
                "--daemon",
                "--",
                "/bin/sh",
                "-c",
                "test \"$SVC_TOKEN\" = \"tok_daemon_exec_77\"",
            },
            &struct {
                fn f(k: []const u8) bool {
                    return std.ascii.eqlIgnoreCase(k, "LD_PRELOAD");
                }
            }.f,
        );
        try std.testing.expectEqual(@as(u8, 0), seq_code);
    }

    // 5. Verify POSIX process-group SIGTERM -> SIGKILL escalation when a runner ignores SIGTERM.
    const kill_manifest_path = try std.fs.path.join(gpa, &.{ tmp_path, "exec-kill.manifest" });
    defer gpa.free(kill_manifest_path);
    try store.writeAtomicFile(
        gpa,
        io,
        kill_manifest_path,
        "runner = exec-kill-runner\nlease ephemeral_token svc_token env=SVC_TOKEN ttl=120\n",
        true,
    );
    const RevokerCtx = struct {
        gpa: std.mem.Allocator,
        io: Io,
        ep: caisson_client.DaemonEndpoint,
        fn run(ctx: @This()) void {
            ctx.io.sleep(.fromMilliseconds(150), .awake) catch {};
            caisson_client.revokeRunner(ctx.gpa, ctx.io, ctx.ep, null, "exec-kill-runner") catch {};
        }
    };
    const rev_th = try std.Thread.spawn(.{}, RevokerCtx.run, .{RevokerCtx{ .gpa = gpa, .io = io, .ep = ep }});
    defer rev_th.join();
    const kill_code = try runExecCommand(
        gpa,
        io,
        &env_map,
        &.{
            "caisson",
            "exec",
            "--manifest",
            kill_manifest_path,
            "--daemon",
            "--",
            "/bin/sh",
            "-c",
            "trap '' TERM; sleep 10",
        },
        &struct {
            fn f(k: []const u8) bool {
                return std.ascii.eqlIgnoreCase(k, "LD_PRELOAD");
            }
        }.f,
    );
    // Terminated by SIGKILL (128 + 9 = 137) or SIGTERM if before trap installed (128 + 15 = 143).
    try std.testing.expect(kill_code == 137 or kill_code == 143);
}

test "validateDaemonGrant rejects expired, mismatched, and partial grants" {
    const gpa = std.testing.allocator;
    const manifest = try gpa.create(caisson.lease.Manifest);
    manifest.* = .{};
    defer gpa.destroy(manifest);
    try caisson.lease.Manifest.parse(
        "runner = worker-a\nlease ephemeral_token tok1 env=TOK1 ttl=60\n",
        manifest,
    );

    const grant = try gpa.create(caisson.grant.LeaseGrant);
    grant.* = .{};
    defer {
        grant.deinit();
        gpa.destroy(grant);
    }
    @memcpy(grant.runner_id[0..8], "worker-a");
    grant.runner_id_len = 8;
    grant.issued_at = 1000;
    grant.expires_at = 1060;
    var ge: caisson.grant.GrantEntry = .{ .kind = .ephemeral_token, .expires_at = 1060 };
    @memcpy(ge.item_name[0..4], "tok1");
    ge.item_name_len = 4;
    @memcpy(ge.env_name[0..4], "TOK1");
    ge.env_name_len = 4;
    try ge.secret.set("val");
    try grant.addEntry(&ge);

    try validateDaemonGrant(grant, manifest, 1010);
    try std.testing.expectError(error.GrantExpired, validateDaemonGrant(grant, manifest, 1060));

    // Mismatched runner ID fails closed.
    @memcpy(grant.runner_id[0..8], "worker-b");
    grant.runner_id_len = 8;
    try std.testing.expectError(error.GrantMismatch, validateDaemonGrant(grant, manifest, 1010));

    // Partial grant (missing manifest entry) fails closed.
    @memcpy(grant.runner_id[0..8], "worker-a");
    grant.runner_id_len = 8;
    grant.entry_count = 0;
    try std.testing.expectError(error.GrantMismatch, validateDaemonGrant(grant, manifest, 1010));
}
