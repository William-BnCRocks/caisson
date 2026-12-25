const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const build_options = @import("build_options");
const sluice_client = if (build_options.enable_https) @import("sluice_client") else struct {};
const sluice_http_wire = if (build_options.enable_https) @import("sluice_http_wire") else struct {};
const sluice_core_io = if (build_options.enable_https) @import("sluice_core_io") else struct {};

pub fn httpsEnabled() bool {
    if (!build_options.enable_https) return false;
    return @typeInfo(sluice_client.TlsClientConnection).@"struct".field_names.len > 0;
}

pub const MAX_GRANT_RESPONSE_BYTES: usize = caisson.grant.MAX_SEALED_GRANT_BYTES + 4096;
pub const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;
const SOCKET_IO_TIMEOUT_SECS: i64 = 15;

pub const Error = error{
    InvalidEndpoint,
    NonLoopbackEndpoint,
    UnsupportedTransport,
    HttpsDisabled,
    DaemonNotFound,
    ConnectFailed,
    ProtocolError,
    Unauthorized,
    Forbidden,
    UsernameMismatch,
    SessionLocked,
    ServerError,
    ResponseTooLarge,
    InvalidRunnerId,
    InvalidBearerToken,
    GrantUnsealFailed,
    OutOfMemory,
};

pub const LoopbackEndpoint = struct {
    ipv4: [4]u8,
    port: u16,
};

pub const HttpsEndpoint = struct {
    host: []const u8,
    port: u16 = 443,
    base_path: []const u8 = "",
};

pub const HttpsClientOptions = struct {
    cacert_pem_path: ?[]const u8 = null,
    allow_loopback: bool = false,
    allow_rfc1918: bool = false,
    expected_spki_sha256: ?[32]u8 = null,
    total_timeout_ms: u32 = 15_000,
};

pub const HttpHeader = struct {
    name: []const u8,
    value: []const u8,
};

pub const HttpMethod = enum {
    GET,
    POST,
};

pub const DaemonEndpoint = union(enum) {
    unix_socket: []const u8,
    named_pipe: []const u8,
    tcp_loopback: LoopbackEndpoint,
    https: HttpsEndpoint,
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

/// Validates a Windows named pipe path (`\\.\pipe\<name>`).
pub fn isValidWindowsPipePath(raw: []const u8) bool {
    const prefix = "\\\\.\\pipe\\";
    if (!std.mem.startsWith(u8, raw, prefix)) return false;
    const name = raw[prefix.len..];
    if (name.len == 0 or name.len > 128) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '-' or c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

fn isValidHttpsBasePath(path: []const u8) bool {
    if (path.len == 0) return true;
    if (path.len > 256 or path[0] != '/') return false;
    var seg_start: usize = 1;
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            const seg = path[seg_start..i];
            if (seg.len == 0) return false; // rejects `//` or trailing `/`
            if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
            seg_start = i + 1;
        } else {
            const c = path[i];
            const ok = (c >= 'a' and c <= 'z') or
                (c >= 'A' and c <= 'Z') or
                (c >= '0' and c <= '9') or
                c == '-' or c == '_' or c == '.' or c == '~';
            if (!ok) return false;
        }
    }
    return true;
}

fn parseHttpsEndpoint(rest: []const u8) Error!HttpsEndpoint {
    if (rest.len == 0) return error.InvalidEndpoint;
    for (rest) |c| {
        if (c <= 0x20 or c >= 0x7f or c == '@' or c == '?' or c == '#') {
            return error.InvalidEndpoint;
        }
    }
    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash) |s| rest[0..s] else rest;
    const raw_path = if (slash) |s| rest[s..] else "";
    const base_path = std.mem.trimEnd(u8, raw_path, "/");
    if (!isValidHttpsBasePath(base_path)) return error.InvalidEndpoint;

    var host = authority;
    var port: u16 = 443;
    if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        if (std.mem.indexOfScalarPos(u8, authority, colon + 1, ':') != null) return error.InvalidEndpoint;
        host = authority[0..colon];
        const port_str = authority[colon + 1 ..];
        if (port_str.len == 0) return error.InvalidEndpoint;
        port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidEndpoint;
        if (port == 0) return error.InvalidEndpoint;
    }

    var norm_buf: [caisson.lease.MAX_ORIGIN_LEN]u8 = undefined;
    _ = caisson.lease.normalizeOrigin(host, &norm_buf) catch return error.InvalidEndpoint;
    return .{
        .host = host,
        .port = port,
        .base_path = base_path,
    };
}

/// Parses a `caisson serve` control endpoint:
/// - `unix:///path/to/serve.sock` or `/path/to/serve.sock` or `./serve.sock` -> `.unix_socket`
/// - `\\.\pipe\caisson-serve-...` -> `.named_pipe`
/// - `http://127.x.y.z:port` or `127.x.y.z:port` -> `.tcp_loopback` (loopback-only; fails closed otherwise)
/// - `https://host[:port][/base_path]` -> `.https` (outbound TLS 1.3 via Sluice when built with `-Dhttps=true`)
pub fn parseDaemonEndpoint(raw: []const u8) Error!DaemonEndpoint {
    if (raw.len == 0) return error.InvalidEndpoint;
    if (std.mem.startsWith(u8, raw, "https://")) {
        return .{ .https = try parseHttpsEndpoint(raw["https://".len..]) };
    }
    if (std.mem.startsWith(u8, raw, "unix://")) {
        const p = raw["unix://".len..];
        if (p.len == 0) return error.InvalidEndpoint;
        return .{ .unix_socket = p };
    }
    if (std.mem.startsWith(u8, raw, "\\\\.\\pipe\\")) {
        if (!isValidWindowsPipePath(raw)) return error.InvalidEndpoint;
        return .{ .named_pipe = raw };
    }
    if (raw[0] == '/' or std.mem.startsWith(u8, raw, "./") or std.mem.startsWith(u8, raw, "../")) {
        return .{ .unix_socket = raw };
    }

    const host_port = if (std.mem.startsWith(u8, raw, "http://"))
        raw["http://".len..]
    else
        raw;

    const colon = std.mem.indexOfScalar(u8, host_port, ':') orelse return error.InvalidEndpoint;
    if (std.mem.indexOfScalarPos(u8, host_port, colon + 1, ':') != null) return error.NonLoopbackEndpoint;
    const host = host_port[0..colon];
    const port_str = host_port[colon + 1 ..];
    if (port_str.len == 0) return error.InvalidEndpoint;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidEndpoint;
    if (port == 0) return error.InvalidEndpoint;
    const ipv4 = parseIpv4Literal(host) orelse return error.NonLoopbackEndpoint;
    if (ipv4[0] != 127) return error.NonLoopbackEndpoint;
    return .{ .tcp_loopback = .{ .ipv4 = ipv4, .port = port } };
}

fn validateBearerToken(token: ?[]const u8) Error!void {
    const tok = token orelse return;
    if (tok.len == 0) return error.InvalidBearerToken;
    for (tok) |c| {
        if (c < 0x21 or c >= 0x7f) return error.InvalidBearerToken;
    }
}

const PosixLstatInfo = struct {
    uid: std.posix.uid_t,
    mode: u32,
};

fn posixLstat(path: []const u8) ?PosixLstatInfo {
    if (builtin.os.tag == .windows) return null;
    if (path.len == 0 or path.len >= std.posix.PATH_MAX) return null;
    var buf: [std.posix.PATH_MAX]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const path_z: [*:0]const u8 = @ptrCast(buf[0..path.len :0]);
    if (builtin.os.tag == .linux) {
        var stx: std.os.linux.Statx = std.mem.zeroes(std.os.linux.Statx);
        const mask: std.os.linux.STATX = .{ .TYPE = true, .MODE = true, .UID = true };
        const rc = std.os.linux.statx(std.os.linux.AT.FDCWD, path_z, std.os.linux.AT.SYMLINK_NOFOLLOW, mask, &stx);
        if (std.os.linux.errno(rc) != .SUCCESS) return null;
        return .{ .uid = stx.uid, .mode = stx.mode };
    } else {
        const fstatat_sym = if (std.posix.lfs64_abi) std.posix.system.fstatat64 else std.posix.system.fstatat;
        var st: std.posix.Stat = std.mem.zeroes(std.posix.Stat);
        if (std.posix.errno(fstatat_sym(std.posix.AT.FDCWD, path_z, &st, std.posix.AT.SYMLINK_NOFOLLOW)) != .SUCCESS) {
            return null;
        }
        return .{ .uid = st.uid, .mode = @intCast(st.mode) };
    }
}

/// Auto-discovers the active `caisson serve` control endpoint by scanning owner-private (`0700`),
/// UID-matched, non-symlink `caisson-serve-*/serve.sock` directories in `$XDG_RUNTIME_DIR`,
/// `$TMPDIR`, or `/tmp` on POSIX. Explicit endpoints must be passed via CLI flags or config.
pub fn discoverDefaultEndpoint(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
) ![]u8 {
    if (builtin.os.tag == .windows) {
        return error.DaemonNotFound;
    }

    const my_uid = std.posix.system.geteuid();
    const roots = [_]?[]const u8{
        env_map.get("XDG_RUNTIME_DIR"),
        env_map.get("TMPDIR"),
        "/tmp",
    };

    var best_path: ?[]u8 = null;
    errdefer if (best_path) |p| gpa.free(p);
    var best_mtime: i96 = std.math.minInt(i96);

    for (roots) |root_opt| {
        const root_raw = root_opt orelse continue;
        const root = std.mem.trimEnd(u8, root_raw, "/");
        if (root.len == 0) continue;

        var dir = Io.Dir.cwd().openDir(io, root, .{ .iterate = true }) catch continue;
        defer dir.close(io);

        var it = dir.iterate();
        while (it.next(io) catch null) |entry| {
            if (entry.kind != .directory) continue;
            if (!std.mem.startsWith(u8, entry.name, "caisson-serve-")) continue;

            const dir_full = std.fmt.allocPrint(gpa, "{s}/{s}", .{ root, entry.name }) catch return error.OutOfMemory;
            defer gpa.free(dir_full);

            const dir_st = posixLstat(dir_full) orelse continue;
            if ((dir_st.mode & std.posix.S.IFMT) != std.posix.S.IFDIR) continue;
            if (dir_st.uid != my_uid) continue;
            if ((dir_st.mode & 0o077) != 0) continue;

            const sock_full = std.fmt.allocPrint(gpa, "{s}/serve.sock", .{dir_full}) catch return error.OutOfMemory;
            const sock_posix_st = posixLstat(sock_full) orelse {
                gpa.free(sock_full);
                continue;
            };
            if ((sock_posix_st.mode & std.posix.S.IFMT) != std.posix.S.IFSOCK or sock_posix_st.uid != my_uid) {
                gpa.free(sock_full);
                continue;
            }
            const sock_st = Io.Dir.cwd().statFile(io, sock_full, .{ .follow_symlinks = false }) catch {
                gpa.free(sock_full);
                continue;
            };
            if (sock_st.kind != .unix_domain_socket) {
                gpa.free(sock_full);
                continue;
            }
            const mtime = sock_st.mtime.nanoseconds;
            if (best_path == null or mtime > best_mtime) {
                if (best_path) |old| gpa.free(old);
                best_path = sock_full;
                best_mtime = mtime;
            } else {
                gpa.free(sock_full);
            }
        }
        if (best_path != null) break;
    }

    return best_path orelse error.DaemonNotFound;
}

fn setSocketTimeouts(stream: Io.net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = SOCKET_IO_TIMEOUT_SECS, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, tv_bytes) catch {};
}

fn clearSocketReadTimeout(stream: Io.net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = 0, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
}

const WinPipeClient = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = [*:0]const u16;
    const GENERIC_READ: DWORD = 0x80000000;
    const GENERIC_WRITE: DWORD = 0x40000000;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x40000000;
    const ERROR_IO_PENDING: DWORD = 997;
    const INFINITE: DWORD = 0xFFFFFFFF;
    const OVERLAPPED = extern struct {
        Internal: usize = 0,
        InternalHigh: usize = 0,
        Offset: DWORD = 0,
        OffsetHigh: DWORD = 0,
        hEvent: ?HANDLE = null,
    };

    extern "kernel32" fn CreateFileW(
        lpFileName: LPCWSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: ?*anyopaque,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: ?HANDLE,
    ) callconv(.winapi) HANDLE;
    extern "kernel32" fn ReadFile(
        hFile: HANDLE,
        lpBuffer: [*]u8,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: ?*DWORD,
        lpOverlapped: ?*OVERLAPPED,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(
        hFile: HANDLE,
        lpBuffer: [*]const u8,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: ?*DWORD,
        lpOverlapped: ?*OVERLAPPED,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: ?LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ResetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    extern "kernel32" fn WaitForMultipleObjects(
        nCount: DWORD,
        lpHandles: [*]const HANDLE,
        bWaitAll: BOOL,
        dwMilliseconds: DWORD,
    ) callconv(.winapi) DWORD;
    extern "kernel32" fn GetOverlappedResult(
        hFile: HANDLE,
        lpOverlapped: *OVERLAPPED,
        lpNumberOfBytesTransferred: *DWORD,
        bWait: BOOL,
    ) callconv(.winapi) BOOL;

    handle: HANDLE,
    stop_event: ?HANDLE = null,

    fn open(gpa: std.mem.Allocator, pipe_name: []const u8) Error!WinPipeClient {
        const wide = std.unicode.utf8ToUtf16LeAllocZ(gpa, pipe_name) catch return error.InvalidEndpoint;
        defer gpa.free(wide);
        const h = CreateFileW(
            wide.ptr,
            GENERIC_READ | GENERIC_WRITE,
            0,
            null,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null,
        );
        if (h == win.INVALID_HANDLE_VALUE) return error.ConnectFailed;
        const stop_ev = CreateEventW(null, .TRUE, .FALSE, null) orelse {
            win.CloseHandle(h);
            return error.ProtocolError;
        };
        return .{ .handle = h, .stop_event = stop_ev };
    }

    fn close(self: *WinPipeClient) void {
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            win.CloseHandle(self.handle);
            self.handle = win.INVALID_HANDLE_VALUE;
        }
        if (self.stop_event) |ev| {
            win.CloseHandle(ev);
            self.stop_event = null;
        }
    }

    fn cancelIo(self: *const WinPipeClient) void {
        if (self.stop_event) |ev| {
            _ = SetEvent(ev);
        }
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            _ = CancelIoEx(self.handle, null);
        }
    }

    fn writeAll(self: *const WinPipeClient, data: []const u8) Error!void {
        const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.ProtocolError;
        defer win.CloseHandle(ev);
        var off: usize = 0;
        while (off < data.len) {
            _ = ResetEvent(ev);
            var ov: OVERLAPPED = std.mem.zeroes(OVERLAPPED);
            ov.hEvent = ev;
            var written: DWORD = 0;
            const chunk: DWORD = @intCast(@min(data.len - off, 64 * 1024));
            if (WriteFile(self.handle, data.ptr + off, chunk, &written, &ov) == .FALSE) {
                if (@backingInt(win.GetLastError()) != ERROR_IO_PENDING) return error.ProtocolError;
                if (WaitForSingleObject(ev, 5000) != 0) {
                    _ = CancelIoEx(self.handle, &ov);
                    _ = GetOverlappedResult(self.handle, &ov, &written, .TRUE);
                    return error.ProtocolError;
                }
                if (GetOverlappedResult(self.handle, &ov, &written, .TRUE) == .FALSE) return error.ProtocolError;
            }
            if (written == 0) return error.ProtocolError;
            off += written;
        }
    }

    fn readSome(self: *const WinPipeClient, buf: []u8, timeout_ms: DWORD) usize {
        if (buf.len == 0) return 0;
        const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return 0;
        defer win.CloseHandle(ev);
        var ov: OVERLAPPED = std.mem.zeroes(OVERLAPPED);
        ov.hEvent = ev;
        var n: DWORD = 0;
        const want: DWORD = @intCast(@min(buf.len, 64 * 1024));
        if (ReadFile(self.handle, buf.ptr, want, &n, &ov) == .FALSE) {
            if (@backingInt(win.GetLastError()) != ERROR_IO_PENDING) return 0;
            if (WaitForSingleObject(ev, timeout_ms) != 0) {
                _ = CancelIoEx(self.handle, &ov);
                _ = GetOverlappedResult(self.handle, &ov, &n, .TRUE);
                return 0;
            }
            if (GetOverlappedResult(self.handle, &ov, &n, .TRUE) == .FALSE) return 0;
        }
        return @intCast(n);
    }

    fn waitForClose(self: *const WinPipeClient, closing: *const std.atomic.Value(bool)) void {
        const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return;
        defer win.CloseHandle(ev);
        const stop_ev = self.stop_event orelse return;
        var buf: [32]u8 = undefined;
        while (!closing.load(.acquire)) {
            _ = ResetEvent(ev);
            var ov: OVERLAPPED = std.mem.zeroes(OVERLAPPED);
            ov.hEvent = ev;
            var n: DWORD = 0;
            if (ReadFile(self.handle, &buf, buf.len, &n, &ov) == .FALSE) {
                if (@backingInt(win.GetLastError()) != ERROR_IO_PENDING) break;
                const handles = [2]HANDLE{ ev, stop_ev };
                const rc = WaitForMultipleObjects(2, &handles, .FALSE, INFINITE);
                if (rc != 0) {
                    _ = CancelIoEx(self.handle, &ov);
                    _ = GetOverlappedResult(self.handle, &ov, &n, .TRUE);
                    break;
                }
                if (GetOverlappedResult(self.handle, &ov, &n, .TRUE) == .FALSE) break;
            }
            if (n == 0) break;
        }
    }
} else struct {};

pub const HttpResponse = struct {
    status_code: u16,
    raw: []u8,
    body_offset: usize,
    username: [caisson.vault.MAX_USERNAME_LEN]u8 = @splat(0),
    username_len: u8 = 0,

    pub fn body(self: *const HttpResponse) []const u8 {
        return self.raw[self.body_offset..];
    }

    pub fn usernameSlice(self: *const HttpResponse) []const u8 {
        return self.username[0..@min(self.username_len, caisson.vault.MAX_USERNAME_LEN)];
    }

    pub fn deinit(self: *HttpResponse, gpa: std.mem.Allocator) void {
        caisson.wipe.slice(self.raw);
        gpa.free(self.raw);
        self.raw = &.{};
        caisson.wipe.array(self.username.len, &self.username);
        self.username_len = 0;
    }
};

fn resolveIpv4(io: Io, host: []const u8, port: u16) Error![4]u8 {
    if (parseIpv4Literal(host)) |ip| return ip;
    const hn = Io.net.HostName.init(host) catch return error.InvalidEndpoint;
    var results_buf: [16]Io.net.HostName.LookupResult = undefined;
    var q: Io.Queue(Io.net.HostName.LookupResult) = .init(&results_buf);
    hn.lookup(io, &q, .{ .port = port, .family = .ip4 }) catch return error.ConnectFailed;
    while (q.getOne(io)) |res| {
        switch (res) {
            .address => |addr| switch (addr) {
                .ip4 => |ip4| return ip4.bytes,
                .ip6 => {},
            },
            .canonical_name => {},
        }
    } else |_| {}
    return error.ConnectFailed;
}

/// Sends an outbound HTTPS TLS 1.3 request via Sluice's `client` module (`requestTls13`).
/// Returns `error.HttpsDisabled` when Caisson was built without `-Dhttps=true`.
/// All scratch and response buffers are wiped before freeing.
pub fn sendHttpsRequest(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: HttpsEndpoint,
    method: HttpMethod,
    path: []const u8,
    headers: []const HttpHeader,
    body: []const u8,
    max_resp_bytes: usize,
    opts: HttpsClientOptions,
) Error!HttpResponse {
    if (!build_options.enable_https) return error.HttpsDisabled;
    if (!httpsEnabled()) return error.HttpsDisabled;

    if (endpoint.host.len == 0 or endpoint.host.len > caisson.lease.MAX_ORIGIN_LEN) {
        return error.InvalidEndpoint;
    }
    const ip4 = try resolveIpv4(io, endpoint.host, endpoint.port);

    var host_z_buf: [caisson.lease.MAX_ORIGIN_LEN + 1]u8 = @splat(0);
    @memcpy(host_z_buf[0..endpoint.host.len], endpoint.host);
    host_z_buf[endpoint.host.len] = 0;
    const host_z: [:0]const u8 = host_z_buf[0..endpoint.host.len :0];

    const full_path = if (endpoint.base_path.len > 0)
        std.fmt.allocPrint(gpa, "{s}{s}", .{ endpoint.base_path, path }) catch return error.OutOfMemory
    else
        gpa.dupe(u8, path) catch return error.OutOfMemory;
    defer gpa.free(full_path);

    if (headers.len > 16) return error.ProtocolError;
    var wire_headers: [16]sluice_http_wire.Header = undefined;
    for (headers, 0..) |h, idx| {
        wire_headers[idx] = .{ .name = h.name, .value = h.value };
    }

    const wire_scratch_len = @max(@as(usize, 16 * 1024), body.len + 8192);
    const wire_scratch = gpa.alloc(u8, wire_scratch_len) catch return error.OutOfMemory;
    defer {
        caisson.wipe.slice(wire_scratch);
        gpa.free(wire_scratch);
    }

    const resp_buf_len = @max(@as(usize, 8192), max_resp_bytes + 8192);
    const resp_buf = gpa.alloc(u8, resp_buf_len) catch return error.OutOfMemory;
    defer {
        caisson.wipe.slice(resp_buf);
        gpa.free(resp_buf);
    }

    const sluice_method: sluice_http_wire.Method = switch (method) {
        .GET => .GET,
        .POST => .POST,
    };

    var authority_buf: [caisson.lease.MAX_ORIGIN_LEN + 8]u8 = undefined;
    const host_header = if (endpoint.port == 443)
        endpoint.host
    else
        std.fmt.bufPrint(&authority_buf, "{s}:{d}", .{ endpoint.host, endpoint.port }) catch return error.InvalidEndpoint;

    const resp = sluice_client.requestTls13(
        io,
        sluice_core_io.Address{ .ip_v4 = ip4, .port = endpoint.port },
        .{
            .server_name = host_z,
            .verify_peer = true,
            .cacert_pem_path = opts.cacert_pem_path,
            .expected_spki_sha256 = opts.expected_spki_sha256,
            .disable_session_resumption = true,
            .request = .{
                .method = sluice_method,
                .path = full_path,
                .host = host_header,
                .headers = wire_headers[0..headers.len],
                .body = body,
                .ssrf_policy = .{
                    .allow_loopback = opts.allow_loopback,
                    .allow_rfc1918 = opts.allow_rfc1918,
                },
                .enforce_ssrf = true,
                .total_timeout_ms = opts.total_timeout_ms,
                .max_body_bytes = max_resp_bytes,
            },
        },
        wire_scratch,
        resp_buf,
    ) catch |err| switch (err) {
        error.ResponseTooLarge, error.BodyTooLarge => return error.ResponseTooLarge,
        error.TlsCoresDisabled => return error.HttpsDisabled,
        error.SsrfBlocked => return error.Forbidden,
        else => return error.ConnectFailed,
    };

    if (resp.body.len > max_resp_bytes) return error.ResponseTooLarge;
    const owned_body = gpa.dupe(u8, resp.body) catch return error.OutOfMemory;
    var out_resp: HttpResponse = .{
        .status_code = resp.status,
        .raw = owned_body,
        .body_offset = 0,
    };
    if (resp.getHeader("x-caisson-username")) |raw_val| {
        const trimmed = std.mem.trim(u8, raw_val, " \t");
        if (trimmed.len > 0 and trimmed.len <= caisson.vault.MAX_USERNAME_LEN) {
            @memcpy(out_resp.username[0..trimmed.len], trimmed);
            out_resp.username_len = @intCast(trimmed.len);
        }
    }
    return out_resp;
}

fn parseHttpResponse(raw: []u8) Error!HttpResponse {
    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.ProtocolError;
    const head = raw[0..sep];
    const first_nl = std.mem.indexOfScalar(u8, head, '\n') orelse head.len;
    const status_line = std.mem.trimEnd(u8, head[0..first_nl], "\r");
    var tok = std.mem.tokenizeScalar(u8, status_line, ' ');
    const ver = tok.next() orelse return error.ProtocolError;
    if (!std.mem.startsWith(u8, ver, "HTTP/1.")) return error.ProtocolError;
    const code_str = tok.next() orelse return error.ProtocolError;
    const code = std.fmt.parseInt(u16, code_str, 10) catch return error.ProtocolError;
    var out_resp: HttpResponse = .{
        .status_code = code,
        .raw = raw,
        .body_offset = sep + 4,
    };
    if (first_nl < head.len) {
        var lines = std.mem.splitScalar(u8, head[first_nl + 1 ..], '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (line.len == 0) break;
            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const name = std.mem.trim(u8, line[0..colon], " \t");
                if (std.ascii.eqlIgnoreCase(name, "x-caisson-username")) {
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                    if (val.len > 0 and val.len <= caisson.vault.MAX_USERNAME_LEN) {
                        @memcpy(out_resp.username[0..val.len], val);
                        out_resp.username_len = @intCast(val.len);
                    }
                    break;
                }
            }
        }
    }
    return out_resp;
}

fn mapHttpError(status_code: u16) Error {
    return switch (status_code) {
        401 => error.Unauthorized,
        403 => error.Forbidden,
        409 => error.UsernameMismatch,
        503 => error.SessionLocked,
        else => error.ServerError,
    };
}

fn sendControlHttp(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    raw_req: []const u8,
    max_resp_bytes: usize,
) Error!HttpResponse {
    var out: std.ArrayList(u8) = .empty;
    errdefer {
        caisson.wipe.slice(out.items);
        out.deinit(gpa);
    }

    switch (endpoint) {
        .unix_socket => |sock_path| {
            if (builtin.os.tag == .windows) return error.UnsupportedTransport;
            const ua = Io.net.UnixAddress.init(sock_path) catch return error.InvalidEndpoint;
            const stream = ua.connect(io) catch return error.ConnectFailed;
            defer stream.close(io);
            setSocketTimeouts(stream);

            var wbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(wbuf.len, &wbuf);
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll(raw_req) catch return error.ProtocolError;
            w.interface.flush() catch return error.ProtocolError;

            var rbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(rbuf.len, &rbuf);
            var r = stream.reader(io, &rbuf);
            var chunk: [2048]u8 = undefined;
            defer caisson.wipe.array(chunk.len, &chunk);
            while (true) {
                const n = r.interface.readSliceShort(&chunk) catch break;
                if (n == 0) break;
                if (out.items.len + n > max_resp_bytes) return error.ResponseTooLarge;
                out.appendSlice(gpa, chunk[0..n]) catch return error.OutOfMemory;
            }
        },
        .tcp_loopback => |ep| {
            const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = ep.ipv4, .port = ep.port } };
            const stream = addr.connect(io, .{ .mode = .stream }) catch return error.ConnectFailed;
            defer stream.close(io);
            setSocketTimeouts(stream);

            var wbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(wbuf.len, &wbuf);
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll(raw_req) catch return error.ProtocolError;
            w.interface.flush() catch return error.ProtocolError;

            var rbuf: [4096]u8 = undefined;
            defer caisson.wipe.array(rbuf.len, &rbuf);
            var r = stream.reader(io, &rbuf);
            var chunk: [2048]u8 = undefined;
            defer caisson.wipe.array(chunk.len, &chunk);
            while (true) {
                const n = r.interface.readSliceShort(&chunk) catch break;
                if (n == 0) break;
                if (out.items.len + n > max_resp_bytes) return error.ResponseTooLarge;
                out.appendSlice(gpa, chunk[0..n]) catch return error.OutOfMemory;
            }
        },
        .named_pipe => |pipe_name| {
            if (builtin.os.tag != .windows) return error.UnsupportedTransport;
            var pipe = try WinPipeClient.open(gpa, pipe_name);
            defer pipe.close();
            try pipe.writeAll(raw_req);
            var chunk: [2048]u8 = undefined;
            defer caisson.wipe.array(chunk.len, &chunk);
            while (true) {
                const n = pipe.readSome(&chunk, 15_000);
                if (n == 0) break;
                if (out.items.len + n > max_resp_bytes) return error.ResponseTooLarge;
                out.appendSlice(gpa, chunk[0..n]) catch return error.OutOfMemory;
            }
        },
        .https => return error.UnsupportedTransport,
    }

    const owned = out.toOwnedSlice(gpa) catch return error.OutOfMemory;
    errdefer {
        caisson.wipe.slice(owned);
        gpa.free(owned);
    }
    return parseHttpResponse(owned);
}

fn sendControlRequest(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    method: HttpMethod,
    path: []const u8,
    bearer_token: ?[]const u8,
    extra_headers: []const HttpHeader,
    body: []const u8,
    max_resp_bytes: usize,
    https_opts: HttpsClientOptions,
) Error!HttpResponse {
    try validateBearerToken(bearer_token);

    switch (endpoint) {
        .https => |ep| {
            var all_headers: [16]HttpHeader = undefined;
            var hcount: usize = 0;
            var auth_buf: [512]u8 = undefined;
            defer caisson.wipe.array(auth_buf.len, &auth_buf);
            if (bearer_token) |tok| {
                const auth_val = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{tok}) catch return error.InvalidBearerToken;
                all_headers[hcount] = .{ .name = "Authorization", .value = auth_val };
                hcount += 1;
            }
            for (extra_headers) |eh| {
                if (hcount >= all_headers.len) return error.ProtocolError;
                all_headers[hcount] = eh;
                hcount += 1;
            }
            return sendHttpsRequest(
                gpa,
                io,
                ep,
                method,
                path,
                all_headers[0..hcount],
                body,
                max_resp_bytes,
                https_opts,
            );
        },
        else => {
            var req_list: std.ArrayList(u8) = .empty;
            defer {
                caisson.wipe.slice(req_list.items);
                req_list.deinit(gpa);
            }
            const method_str = switch (method) {
                .GET => "GET",
                .POST => "POST",
            };
            req_list.appendSlice(gpa, method_str) catch return error.OutOfMemory;
            req_list.appendSlice(gpa, " ") catch return error.OutOfMemory;
            req_list.appendSlice(gpa, path) catch return error.OutOfMemory;
            req_list.appendSlice(gpa, " HTTP/1.1\r\nHost: localhost\r\n") catch return error.OutOfMemory;
            if (bearer_token) |tok| {
                req_list.appendSlice(gpa, "Authorization: Bearer ") catch return error.OutOfMemory;
                req_list.appendSlice(gpa, tok) catch return error.OutOfMemory;
                req_list.appendSlice(gpa, "\r\n") catch return error.OutOfMemory;
            }
            for (extra_headers) |eh| {
                req_list.appendSlice(gpa, eh.name) catch return error.OutOfMemory;
                req_list.appendSlice(gpa, ": ") catch return error.OutOfMemory;
                req_list.appendSlice(gpa, eh.value) catch return error.OutOfMemory;
                req_list.appendSlice(gpa, "\r\n") catch return error.OutOfMemory;
            }
            if (body.len > 0 or method == .POST) {
                var cl_buf: [64]u8 = undefined;
                const cl = std.fmt.bufPrint(&cl_buf, "Content-Length: {d}\r\n", .{body.len}) catch return error.ProtocolError;
                req_list.appendSlice(gpa, cl) catch return error.OutOfMemory;
            }
            req_list.appendSlice(gpa, "\r\n") catch return error.OutOfMemory;
            if (body.len > 0) {
                req_list.appendSlice(gpa, body) catch return error.OutOfMemory;
            }
            return sendControlHttp(gpa, io, endpoint, req_list.items, max_resp_bytes);
        },
    }
}

/// Checks `GET /healthz` on a running `caisson serve` daemon.
pub fn healthz(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
) Error!bool {
    return healthzWithOptions(gpa, io, endpoint, bearer_token, .{});
}

pub fn healthzWithOptions(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    https_opts: HttpsClientOptions,
) Error!bool {
    var resp = try sendControlRequest(gpa, io, endpoint, .GET, "/healthz", bearer_token, &.{}, "", MAX_CONTROL_RESPONSE_BYTES, https_opts);
    defer resp.deinit(gpa);
    if (resp.status_code == 200) return true;
    if (resp.status_code == 503) return false;
    return mapHttpError(resp.status_code);
}

/// Requests a sealed `LeaseGrant` from `caisson serve` (`POST /v1/grant`), generating a fresh
/// ephemeral X-Wing keypair per request, unsealing directly into `out_grant`, and wiping all
/// ephemeral key material and scratch buffers before returning.
pub fn requestSealedGrant(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    manifest_text: []const u8,
    out_grant: *caisson.grant.LeaseGrant,
) Error!void {
    return requestSealedGrantWithOptions(gpa, io, endpoint, bearer_token, manifest_text, out_grant, .{});
}

pub const GrantUsernameOut = struct {
    buf: [caisson.vault.MAX_USERNAME_LEN]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const GrantUsernameOut) []const u8 {
        return self.buf[0..@min(self.len, caisson.vault.MAX_USERNAME_LEN)];
    }

    pub fn deinit(self: *GrantUsernameOut) void {
        caisson.wipe.array(self.buf.len, &self.buf);
        self.len = 0;
    }
};

pub fn requestSealedGrantWithOptions(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    manifest_text: []const u8,
    out_grant: *caisson.grant.LeaseGrant,
    https_opts: HttpsClientOptions,
) Error!void {
    return requestSealedGrantForUser(gpa, io, endpoint, bearer_token, manifest_text, "", out_grant, null, https_opts);
}

/// Requests a sealed `LeaseGrant` with optional `X-Caisson-Username` account validation and
/// returns any daemon-reported account username in `out_username` (used by `git-credential --daemon`).
pub fn requestSealedGrantForUser(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    manifest_text: []const u8,
    requested_username: []const u8,
    out_grant: *caisson.grant.LeaseGrant,
    out_username: ?*GrantUsernameOut,
    https_opts: HttpsClientOptions,
) Error!void {
    out_grant.deinit();
    errdefer out_grant.deinit();
    if (out_username) |ou| ou.deinit();
    errdefer if (out_username) |ou| ou.deinit();
    try validateBearerToken(bearer_token);

    if (requested_username.len > caisson.vault.MAX_USERNAME_LEN) return error.ProtocolError;
    for (requested_username) |c| {
        if (c < 0x20 or c == 0x7f) return error.ProtocolError;
    }

    var eph_sk: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer eph_sk.deinit();
    io.randomSecure(eph_sk.asMutSlice()) catch return error.ProtocolError;

    var eph_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    defer caisson.wipe.array(eph_pk.len, &eph_pk);
    caisson.hpke.XWing.derivePublicKey(&eph_sk, &eph_pk) catch return error.ProtocolError;

    var recip_buf: [2048]u8 = undefined;
    const recip_str = caisson.bech32.encodePqRecipient(&eph_pk, &recip_buf) catch return error.ProtocolError;

    var extra_hdrs: [2]HttpHeader = undefined;
    var hdr_count: usize = 1;
    extra_hdrs[0] = .{ .name = "X-Caisson-Recipient", .value = recip_str };
    if (requested_username.len > 0) {
        extra_hdrs[1] = .{ .name = "X-Caisson-Username", .value = requested_username };
        hdr_count = 2;
    }
    var resp = try sendControlRequest(
        gpa,
        io,
        endpoint,
        .POST,
        "/v1/grant",
        bearer_token,
        extra_hdrs[0..hdr_count],
        manifest_text,
        MAX_GRANT_RESPONSE_BYTES,
        https_opts,
    );
    defer resp.deinit(gpa);
    if (resp.status_code != 200) return mapHttpError(resp.status_code);

    const plain_scratch = gpa.alloc(u8, caisson.grant.MAX_PLAIN_GRANT_BYTES) catch return error.OutOfMemory;
    defer {
        caisson.wipe.slice(plain_scratch);
        gpa.free(plain_scratch);
    }

    caisson.grant.LeaseGrant.unsealXWing(resp.body(), &eph_sk, plain_scratch, out_grant) catch {
        return error.GrantUnsealFailed;
    };
    if (out_username) |ou| {
        const u = resp.usernameSlice();
        if (u.len > 0) {
            @memcpy(ou.buf[0..u.len], u);
            ou.len = @intCast(u.len);
        }
    }
}

/// Immediately revokes all active leases, tethers, and per-runner SSH signers for `runner_id`.
pub fn revokeRunner(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    runner_id: []const u8,
) Error!void {
    return revokeRunnerWithOptions(gpa, io, endpoint, bearer_token, runner_id, .{});
}

pub fn revokeRunnerWithOptions(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    runner_id: []const u8,
    https_opts: HttpsClientOptions,
) Error!void {
    try validateBearerToken(bearer_token);
    if (!caisson.lease.isValidIdent(runner_id, caisson.lease.MAX_RUNNER_ID_LEN)) {
        return error.InvalidRunnerId;
    }
    const body = std.fmt.allocPrint(gpa, "runner={s}\n", .{runner_id}) catch return error.OutOfMemory;
    defer gpa.free(body);

    var resp = try sendControlRequest(gpa, io, endpoint, .POST, "/v1/revoke", bearer_token, &.{}, body, MAX_CONTROL_RESPONSE_BYTES, https_opts);
    defer resp.deinit(gpa);
    if (resp.status_code != 200) return mapHttpError(resp.status_code);
}

/// Revokes a single issued lease ID (`POST /v1/revoke` with `lease=<hex>`), freeing its
/// slot in the daemon `LeaseTable` and tearing down any per-lease SSH signer.
pub fn revokeLease(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    lease_id: *const [caisson.lease.LEASE_ID_LEN]u8,
) Error!void {
    return revokeLeaseWithOptions(gpa, io, endpoint, bearer_token, lease_id, .{});
}

pub fn revokeLeaseWithOptions(
    gpa: std.mem.Allocator,
    io: Io,
    endpoint: DaemonEndpoint,
    bearer_token: ?[]const u8,
    lease_id: *const [caisson.lease.LEASE_ID_LEN]u8,
    https_opts: HttpsClientOptions,
) Error!void {
    try validateBearerToken(bearer_token);
    var hex_buf: [caisson.lease.LEASE_ID_LEN * 2]u8 = undefined;
    const hex_chars = "0123456789abcdef";
    for (lease_id, 0..) |b, idx| {
        hex_buf[idx * 2] = hex_chars[b >> 4];
        hex_buf[idx * 2 + 1] = hex_chars[b & 0x0f];
    }
    const body = std.fmt.allocPrint(gpa, "lease={s}\n", .{&hex_buf}) catch return error.OutOfMemory;
    defer gpa.free(body);

    var resp = try sendControlRequest(gpa, io, endpoint, .POST, "/v1/revoke", bearer_token, &.{}, body, MAX_CONTROL_RESPONSE_BYTES, https_opts);
    defer resp.deinit(gpa);
    if (resp.status_code != 200) return mapHttpError(resp.status_code);
}

pub const RevokeCallback = *const fn (ctx: ?*anyopaque) void;

/// Live revocation tether (`GET /v1/tether?runner=<id>`).
/// Holds an open stream or Windows Named Pipe to `caisson serve`; if the daemon revokes the
/// runner, expires the session, or shuts down, the background monitor thread immediately sets
/// `revoked` and invokes `on_revoked(callback_ctx)`.
pub const RevocationTether = struct {
    gpa: std.mem.Allocator,
    io: Io,
    stream: ?Io.net.Stream = null,
    win_pipe: if (builtin.os.tag == .windows) ?WinPipeClient else void = if (builtin.os.tag == .windows) null else {},
    closing: std.atomic.Value(bool) = .init(false),
    revoked: std.atomic.Value(bool) = .init(false),
    on_revoked: ?RevokeCallback = null,
    callback_ctx: ?*anyopaque = null,
    thread: ?std.Thread = null,

    pub fn isRevoked(self: *const RevocationTether) bool {
        return self.revoked.load(.acquire);
    }

    pub fn connect(
        gpa: std.mem.Allocator,
        io: Io,
        endpoint: DaemonEndpoint,
        bearer_token: ?[]const u8,
        runner_id: []const u8,
        on_revoked: ?RevokeCallback,
        callback_ctx: ?*anyopaque,
    ) Error!*RevocationTether {
        try validateBearerToken(bearer_token);
        if (!caisson.lease.isValidIdent(runner_id, caisson.lease.MAX_RUNNER_ID_LEN)) {
            return error.InvalidRunnerId;
        }

        const req = if (bearer_token) |tok|
            std.fmt.allocPrint(
                gpa,
                "GET /v1/tether?runner={s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n",
                .{ runner_id, tok },
            ) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(
                gpa,
                "GET /v1/tether?runner={s} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                .{runner_id},
            ) catch return error.OutOfMemory;
        defer {
            caisson.wipe.slice(req);
            gpa.free(req);
        }

        const self = gpa.create(RevocationTether) catch return error.OutOfMemory;
        self.* = .{
            .gpa = gpa,
            .io = io,
            .on_revoked = on_revoked,
            .callback_ctx = callback_ctx,
        };
        errdefer gpa.destroy(self);

        switch (endpoint) {
            .unix_socket => |sock_path| {
                if (builtin.os.tag == .windows) return error.UnsupportedTransport;
                const ua = Io.net.UnixAddress.init(sock_path) catch return error.InvalidEndpoint;
                const st = ua.connect(io) catch return error.ConnectFailed;
                errdefer st.close(io);
                try handshakeStream(io, st, req);
                self.stream = st;
            },
            .tcp_loopback => |ep| {
                const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = ep.ipv4, .port = ep.port } };
                const st = addr.connect(io, .{ .mode = .stream }) catch return error.ConnectFailed;
                errdefer st.close(io);
                try handshakeStream(io, st, req);
                self.stream = st;
            },
            .named_pipe => |pipe_name| {
                if (builtin.os.tag != .windows) return error.UnsupportedTransport;
                var pipe = try WinPipeClient.open(gpa, pipe_name);
                errdefer pipe.close();
                try handshakePipe(&pipe, req);
                self.win_pipe = pipe;
            },
            .https => return error.UnsupportedTransport,
        }

        self.thread = std.Thread.spawn(.{}, monitorLoop, .{self}) catch {
            if (self.stream) |st| st.close(io);
            if (builtin.os.tag == .windows) {
                if (self.win_pipe) |*p| p.close();
            }
            return error.ProtocolError;
        };
        return self;
    }

    pub fn closeAndDestroy(self: *RevocationTether) void {
        self.closing.store(true, .release);
        if (self.stream) |st| {
            st.shutdown(self.io, .both) catch {};
        }
        if (builtin.os.tag == .windows) {
            if (self.win_pipe) |*p| p.cancelIo();
        }
        if (self.thread) |th| {
            th.join();
            self.thread = null;
        }
        if (self.stream) |st| {
            st.close(self.io);
            self.stream = null;
        }
        if (builtin.os.tag == .windows) {
            if (self.win_pipe) |*p| {
                p.close();
                self.win_pipe = null;
            }
        }
        self.gpa.destroy(self);
    }

    fn handshakeStream(io: Io, stream: Io.net.Stream, req: []const u8) Error!void {
        setSocketTimeouts(stream);
        var wbuf: [512]u8 = undefined;
        defer caisson.wipe.array(wbuf.len, &wbuf);
        var w = stream.writer(io, &wbuf);
        w.interface.writeAll(req) catch return error.ProtocolError;
        w.interface.flush() catch return error.ProtocolError;

        var rbuf: [512]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        var head: [512]u8 = undefined;
        var len: usize = 0;
        var saw_tethered = false;
        while (len < head.len) {
            const line = r.interface.takeDelimiterInclusive('\n') catch break;
            if (line.len > head.len - len) return error.ProtocolError;
            @memcpy(head[len..][0..line.len], line);
            len += line.len;
            if (std.mem.eql(u8, line, "status=tethered\n")) {
                saw_tethered = true;
                break;
            }
        }
        try verifyTetherHandshake(head[0..len], saw_tethered);
        clearSocketReadTimeout(stream);
    }

    fn handshakePipe(pipe: *const WinPipeClient, req: []const u8) Error!void {
        if (builtin.os.tag != .windows) return error.UnsupportedTransport;
        try pipe.writeAll(req);
        var head: [512]u8 = undefined;
        var len: usize = 0;
        var saw_tethered = false;
        while (len < head.len) {
            const n = pipe.readSome(head[len..], 5000);
            if (n == 0) break;
            len += n;
            if (std.mem.indexOf(u8, head[0..len], "status=tethered\n") != null) {
                saw_tethered = true;
                break;
            }
        }
        try verifyTetherHandshake(head[0..len], saw_tethered);
    }

    fn verifyTetherHandshake(head: []const u8, saw_tethered: bool) Error!void {
        if (std.mem.startsWith(u8, head, "HTTP/1.1 200 ") and saw_tethered) {
            return;
        }
        if (std.mem.startsWith(u8, head, "HTTP/1.1 401 ")) return error.Unauthorized;
        if (std.mem.startsWith(u8, head, "HTTP/1.1 403 ")) return error.Forbidden;
        if (std.mem.startsWith(u8, head, "HTTP/1.1 503 ")) return error.SessionLocked;
        return error.ProtocolError;
    }

    fn monitorLoop(self: *RevocationTether) void {
        if (self.stream) |st| {
            var rbuf: [64]u8 = undefined;
            var r = st.reader(self.io, &rbuf);
            var scratch: [32]u8 = undefined;
            while (!self.closing.load(.acquire)) {
                const n = r.interface.readSliceShort(&scratch) catch break;
                if (n == 0) break;
            }
        } else if (builtin.os.tag == .windows) {
            if (self.win_pipe) |*p| {
                p.waitForClose(&self.closing);
            }
        }
        if (!self.closing.load(.acquire)) {
            self.revoked.store(true, .release);
            if (self.on_revoked) |cb| {
                cb(self.callback_ctx);
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

test "parseDaemonEndpoint parses unix, Windows named pipe, and loopback TCP and rejects non-loopback" {
    const ep_u1 = try parseDaemonEndpoint("unix:///run/user/1000/caisson-serve-ab/serve.sock");
    try std.testing.expectEqualStrings("/run/user/1000/caisson-serve-ab/serve.sock", ep_u1.unix_socket);

    const ep_u2 = try parseDaemonEndpoint("/tmp/caisson-serve-12/serve.sock");
    try std.testing.expectEqualStrings("/tmp/caisson-serve-12/serve.sock", ep_u2.unix_socket);

    const p1 = try parseDaemonEndpoint("\\\\.\\pipe\\caisson-serve-0123456789abcdef");
    try std.testing.expectEqualStrings("\\\\.\\pipe\\caisson-serve-0123456789abcdef", p1.named_pipe);

    const t1 = try parseDaemonEndpoint("http://127.0.0.1:9443");
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &t1.tcp_loopback.ipv4);
    try std.testing.expectEqual(@as(u16, 9443), t1.tcp_loopback.port);

    const t2 = try parseDaemonEndpoint("127.1.2.3:8080");
    try std.testing.expectEqualSlices(u8, &.{ 127, 1, 2, 3 }, &t2.tcp_loopback.ipv4);
    try std.testing.expectEqual(@as(u16, 8080), t2.tcp_loopback.port);

    try std.testing.expectError(error.NonLoopbackEndpoint, parseDaemonEndpoint("http://10.0.0.1:9443"));
    try std.testing.expectError(error.NonLoopbackEndpoint, parseDaemonEndpoint("0.0.0.0:9443"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint(""));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("127.0.0.1:0"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("\\\\.\\pipe\\bad\\name"));
}

test "validateBearerToken rejects empty tokens, CR/LF, and control characters" {
    try validateBearerToken(null);
    try validateBearerToken("valid-token_123.+/=");
    try std.testing.expectError(error.InvalidBearerToken, validateBearerToken(""));
    try std.testing.expectError(error.InvalidBearerToken, validateBearerToken("tok\r\nX-Injected: 1"));
    try std.testing.expectError(error.InvalidBearerToken, validateBearerToken("tok\nbar"));
    try std.testing.expectError(error.InvalidBearerToken, validateBearerToken("tok with space"));
    try std.testing.expectError(error.InvalidBearerToken, validateBearerToken("tok\x00null"));
}

test "discoverDefaultEndpoint rejects symlinked or world-accessible directories on POSIX" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_path);

    // Create a world-readable caisson-serve-bad directory (0755) that must be skipped.
    const bad_dir = try std.fmt.allocPrint(gpa, "{s}/caisson-serve-bad", .{root_path});
    defer gpa.free(bad_dir);
    try Io.Dir.cwd().createDir(io, bad_dir, .fromMode(0o755));

    // Create an empty env_map pointing XDG_RUNTIME_DIR to our isolated tmp root.
    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("XDG_RUNTIME_DIR", root_path);
    try env_map.put("TMPDIR", root_path);

    // Even if CAISSON_SERVE_ENDPOINT is set in env, it must be ignored (no env var config).
    try env_map.put("CAISSON_SERVE_ENDPOINT", "unix:///tmp/should-be-ignored.sock");
    if (discoverDefaultEndpoint(gpa, io, &env_map)) |found| {
        defer gpa.free(found);
        // Only possible if a real user-owned daemon is running in /tmp; never the ignored env value.
        try std.testing.expect(!std.mem.eql(u8, found, "unix:///tmp/should-be-ignored.sock"));
        try std.testing.expect(!std.mem.startsWith(u8, found, bad_dir));
    } else |err| {
        try std.testing.expectEqual(error.DaemonNotFound, err);
    }
}

test "parseDaemonEndpoint parses https:// endpoints and rejects userinfo, query, fragment, and traversal" {
    const h1 = try parseDaemonEndpoint("https://vault.example.com");
    try std.testing.expectEqualStrings("vault.example.com", h1.https.host);
    try std.testing.expectEqual(@as(u16, 443), h1.https.port);
    try std.testing.expectEqualStrings("", h1.https.base_path);

    const h2 = try parseDaemonEndpoint("https://vault.example.com:8443/caisson/");
    try std.testing.expectEqualStrings("vault.example.com", h2.https.host);
    try std.testing.expectEqual(@as(u16, 8443), h2.https.port);
    try std.testing.expectEqualStrings("/caisson", h2.https.base_path);

    const h3 = try parseDaemonEndpoint("https://127.0.0.1:9443/api/v1");
    try std.testing.expectEqualStrings("127.0.0.1", h3.https.host);
    try std.testing.expectEqual(@as(u16, 9443), h3.https.port);
    try std.testing.expectEqualStrings("/api/v1", h3.https.base_path);

    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://user@vault.example.com"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com?foo=1"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com#frag"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com/a/../b"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com//double"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com:0"));
    try std.testing.expectError(error.InvalidEndpoint, parseDaemonEndpoint("https://vault.example.com:abc"));
    try std.testing.expectError(error.NonLoopbackEndpoint, parseDaemonEndpoint("http://vault.example.com:443"));
}

test "https endpoint fails closed with HttpsDisabled when built without -Dhttps=true" {
    if (build_options.enable_https) return;
    const ep = try parseDaemonEndpoint("https://vault.example.com");
    try std.testing.expectError(
        error.HttpsDisabled,
        healthz(std.testing.allocator, std.testing.io, ep, "tok-123"),
    );
}

test "healthz returns ConnectFailed without double-free on unavailable unix socket" {
    if (builtin.os.tag == .windows) return;
    const ep = try parseDaemonEndpoint("/tmp/caisson-nonexistent-test-socket.sock");
    try std.testing.expectError(
        error.ConnectFailed,
        healthz(std.testing.allocator, std.testing.io, ep, "test-token"),
    );
}

test "httpsEnabled reflects build_options and Sluice TLS capability" {
    const expected = if (build_options.enable_https)
        @typeInfo(sluice_client.TlsClientConnection).@"struct".field_names.len > 0
    else
        false;
    try std.testing.expectEqual(expected, httpsEnabled());
    if (!httpsEnabled()) {
        const ep = HttpsEndpoint{
            .host = "nonexistent.invalid",
            .port = 443,
            .base_path = "",
        };
        try std.testing.expectError(
            error.HttpsDisabled,
            sendHttpsRequest(std.testing.allocator, std.testing.io, ep, .GET, "/healthz", &.{}, "", 1024, .{}),
        );
    }
}
