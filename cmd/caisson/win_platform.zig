const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");

pub const PIPE_PREFIX = "\\\\.\\pipe\\caisson-ssh-";
pub const SERVE_PIPE_PREFIX = "\\\\.\\pipe\\caisson-serve-";
pub const PIPE_RAND_LEN: usize = 16;
pub const PIPE_NAME_LEN: usize = PIPE_PREFIX.len + PIPE_RAND_LEN * 2;
pub const SERVE_PIPE_NAME_LEN: usize = SERVE_PIPE_PREFIX.len + PIPE_RAND_LEN * 2;
pub const MAX_GIT_SSH_CMD_LEN: usize = 256;

pub const Error = error{
    OutputTooSmall,
    InvalidPipeName,
    UnsupportedPlatform,
    JobObjectFailed,
    NamedPipeFailed,
    SpawnFailed,
    OutOfMemory,
};

/// Formats a per-session Windows Named Pipe path:
/// `\\.\pipe\caisson-ssh-<32 lowercase hex>`.
pub fn formatWindowsSshPipeName(rand_bytes: *const [PIPE_RAND_LEN]u8, out: []u8) Error![]const u8 {
    if (out.len < PIPE_NAME_LEN) return error.OutputTooSmall;
    const hex_chars = "0123456789abcdef";
    @memcpy(out[0..PIPE_PREFIX.len], PIPE_PREFIX);
    for (rand_bytes.*, 0..) |b, i| {
        out[PIPE_PREFIX.len + i * 2] = hex_chars[b >> 4];
        out[PIPE_PREFIX.len + i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0..PIPE_NAME_LEN];
}

/// Validates that `pipe_name` strictly matches `\\.\pipe\caisson-ssh-<32 lowercase hex>`.
pub fn isValidWindowsSshPipeName(pipe_name: []const u8) bool {
    if (pipe_name.len != PIPE_NAME_LEN) return false;
    if (!std.mem.startsWith(u8, pipe_name, PIPE_PREFIX)) return false;
    for (pipe_name[PIPE_PREFIX.len..]) |c| {
        const is_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_hex) return false;
    }
    return true;
}

/// Formats a per-daemon Windows Named Pipe path:
/// `\\.\pipe\caisson-serve-<32 lowercase hex>`.
pub fn formatWindowsServePipeName(rand_bytes: *const [PIPE_RAND_LEN]u8, out: []u8) Error![]const u8 {
    if (out.len < SERVE_PIPE_NAME_LEN) return error.OutputTooSmall;
    const hex_chars = "0123456789abcdef";
    @memcpy(out[0..SERVE_PIPE_PREFIX.len], SERVE_PIPE_PREFIX);
    for (rand_bytes.*, 0..) |b, i| {
        out[SERVE_PIPE_PREFIX.len + i * 2] = hex_chars[b >> 4];
        out[SERVE_PIPE_PREFIX.len + i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0..SERVE_PIPE_NAME_LEN];
}

/// Validates that `pipe_name` strictly matches `\\.\pipe\caisson-serve-<1..64 safe ident chars>`.
pub fn isValidWindowsServePipeName(pipe_name: []const u8) bool {
    if (!std.mem.startsWith(u8, pipe_name, SERVE_PIPE_PREFIX)) return false;
    const suffix = pipe_name[SERVE_PIPE_PREFIX.len..];
    if (suffix.len == 0 or suffix.len > 64) return false;
    for (suffix) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

/// Formats `GIT_SSH_COMMAND` for native Windows OpenSSH (`ssh.exe`) using
/// `IdentityAgent=SSH_AUTH_SOCK` so Git's `sh` shell parsing never mangles
/// Windows Named Pipe backslashes and OpenSSH offers the in-memory agent keys.
pub fn formatWindowsGitSshCommand(pipe_name: []const u8, out: []u8) Error![]const u8 {
    if (!isValidWindowsSshPipeName(pipe_name)) return error.InvalidPipeName;
    const cmd = "ssh.exe -o IdentityAgent=SSH_AUTH_SOCK";
    if (out.len < cmd.len) return error.OutputTooSmall;
    @memcpy(out[0..cmd.len], cmd);
    return out[0..cmd.len];
}

/// Cross-platform child process teardown handle.
/// On Windows, owns a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// and spawns children suspended (`create_suspended = true`) so assignment happens
/// strictly before any user code executes.
/// On POSIX, acts as a zero-overhead no-op.
pub const ChildJobGuard = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPVOID = win.LPVOID;
    const LPCWSTR = ?[*:0]const u16;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x00002000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: c_int = 9;
    const INFINITE: DWORD = 0xFFFFFFFF;

    const IO_COUNTERS = extern struct {
        ReadOperationCount: u64 = 0,
        WriteOperationCount: u64 = 0,
        OtherOperationCount: u64 = 0,
        ReadTransferCount: u64 = 0,
        WriteTransferCount: u64 = 0,
        OtherTransferCount: u64 = 0,
    };

    const JOBOBJECT_BASIC_LIMIT_INFORMATION = extern struct {
        PerProcessUserTimeLimit: i64 = 0,
        PerJobUserTimeLimit: i64 = 0,
        LimitFlags: DWORD = 0,
        MinimumWorkingSetSize: usize = 0,
        MaximumWorkingSetSize: usize = 0,
        ActiveProcessLimit: DWORD = 0,
        Affinity: usize = 0,
        PriorityClass: DWORD = 0,
        SchedulingClass: DWORD = 0,
    };

    const JOBOBJECT_EXTENDED_LIMIT_INFORMATION = extern struct {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION = .{},
        IoInfo: IO_COUNTERS = .{},
        ProcessMemoryLimit: usize = 0,
        JobMemoryLimit: usize = 0,
        PeakProcessMemoryUsed: usize = 0,
        PeakJobMemoryUsed: usize = 0,
    };

    extern "kernel32" fn CreateJobObjectW(lpJobAttributes: ?*anyopaque, lpName: LPCWSTR) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn TerminateJobObject(hJob: HANDLE, uExitCode: win.UINT) callconv(.winapi) BOOL;
    extern "kernel32" fn SetInformationJobObject(
        hJob: HANDLE,
        JobObjectInformationClass: c_int,
        lpJobObjectInformation: LPVOID,
        cbJobObjectInformationLength: DWORD,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ResumeThread(hThread: HANDLE) callconv(.winapi) DWORD;
    extern "kernel32" fn TerminateProcess(hProcess: HANDLE, uExitCode: win.UINT) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    extern "kernel32" fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *DWORD) callconv(.winapi) BOOL;

    handle: ?HANDLE = null,

    pub fn init() Error!ChildJobGuard {
        const h = CreateJobObjectW(null, null) orelse return error.JobObjectFailed;
        var info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = .{};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (SetInformationJobObject(
            h,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &info,
            @sizeOf(JOBOBJECT_EXTENDED_LIMIT_INFORMATION),
        ) == .FALSE) {
            win.CloseHandle(h);
            return error.JobObjectFailed;
        }
        return .{ .handle = h };
    }

    pub fn assignProcess(self: *const ChildJobGuard, child_handle: HANDLE) Error!void {
        const h = self.handle orelse return error.JobObjectFailed;
        if (AssignProcessToJobObject(h, child_handle) == .FALSE) {
            return error.JobObjectFailed;
        }
    }

    fn appendQuotedArgUtf8(gpa: std.mem.Allocator, out: *std.ArrayList(u8), arg: []const u8) !void {
        const needs_quotes = arg.len == 0 or std.mem.indexOfAny(u8, arg, " \t\"") != null;
        if (!needs_quotes) {
            try out.appendSlice(gpa, arg);
            return;
        }
        try out.append(gpa, '"');
        var backslashes: usize = 0;
        for (arg) |c| {
            if (c == '\\') {
                backslashes += 1;
            } else if (c == '"') {
                for (0..backslashes * 2 + 1) |_| try out.append(gpa, '\\');
                try out.append(gpa, '"');
                backslashes = 0;
            } else {
                for (0..backslashes) |_| try out.append(gpa, '\\');
                backslashes = 0;
                try out.append(gpa, c);
            }
        }
        for (0..backslashes * 2) |_| try out.append(gpa, '\\');
        try out.append(gpa, '"');
    }

    /// Creates the child process suspended, assigns it to this Job Object before
    /// any code executes (failing closed and terminating the process if assignment
    /// fails), resumes its main thread, and waits for its exit code.
    pub fn spawnSuspendedAndWait(
        self: *const ChildJobGuard,
        gpa: std.mem.Allocator,
        argv: []const []const u8,
        env_map: *const std.process.Environ.Map,
    ) Error!u8 {
        if (argv.len == 0) return error.SpawnFailed;

        var cmd_utf8: std.ArrayList(u8) = .empty;
        defer {
            caisson.wipe.slice(cmd_utf8.items);
            cmd_utf8.deinit(gpa);
        }
        for (argv, 0..) |arg, idx| {
            if (idx > 0) cmd_utf8.append(gpa, ' ') catch return error.OutOfMemory;
            appendQuotedArgUtf8(gpa, &cmd_utf8, arg) catch return error.OutOfMemory;
        }
        const cmd_wide = std.unicode.utf8ToUtf16LeAllocZ(gpa, cmd_utf8.items) catch return error.SpawnFailed;
        defer {
            caisson.wipe.slice(std.mem.sliceAsBytes(cmd_wide));
            gpa.free(cmd_wide);
        }

        // Build double-NUL-terminated UTF-16LE environment block.
        var env_wide: std.ArrayList(u16) = .empty;
        defer {
            caisson.wipe.slice(std.mem.sliceAsBytes(env_wide.items));
            env_wide.deinit(gpa);
        }
        var it = env_map.iterator();
        while (it.next()) |entry| {
            const k_w = std.unicode.utf8ToUtf16LeAlloc(gpa, entry.key_ptr.*) catch return error.SpawnFailed;
            defer gpa.free(k_w);
            const v_w = std.unicode.utf8ToUtf16LeAlloc(gpa, entry.value_ptr.*) catch return error.SpawnFailed;
            defer {
                caisson.wipe.slice(std.mem.sliceAsBytes(v_w));
                gpa.free(v_w);
            }
            env_wide.appendSlice(gpa, k_w) catch return error.OutOfMemory;
            env_wide.append(gpa, '=') catch return error.OutOfMemory;
            env_wide.appendSlice(gpa, v_w) catch return error.OutOfMemory;
            env_wide.append(gpa, 0) catch return error.OutOfMemory;
        }
        if (env_wide.items.len == 0) {
            env_wide.append(gpa, 0) catch return error.OutOfMemory;
        }
        env_wide.append(gpa, 0) catch return error.OutOfMemory;
        const env_block_z: [*:0]const u16 = @ptrCast(env_wide.items.ptr);

        var si: win.STARTUPINFOW = std.mem.zeroes(win.STARTUPINFOW);
        si.cb = @sizeOf(win.STARTUPINFOW);
        var pi: win.PROCESS.INFORMATION = std.mem.zeroes(win.PROCESS.INFORMATION);

        if (win.kernel32.CreateProcessW(
            null,
            cmd_wide.ptr,
            null,
            null,
            .TRUE,
            .{ .create_suspended = true, .create_unicode_environment = true },
            env_block_z,
            null,
            &si,
            &pi,
        ) == .FALSE) {
            return error.SpawnFailed;
        }
        defer win.CloseHandle(pi.hThread);
        defer win.CloseHandle(pi.hProcess);

        self.assignProcess(pi.hProcess) catch {
            _ = TerminateProcess(pi.hProcess, 1);
            _ = WaitForSingleObject(pi.hProcess, INFINITE);
            return error.JobObjectFailed;
        };

        if (ResumeThread(pi.hThread) == 0xFFFFFFFF) {
            _ = TerminateProcess(pi.hProcess, 1);
            _ = WaitForSingleObject(pi.hProcess, INFINITE);
            return error.JobObjectFailed;
        }

        _ = WaitForSingleObject(pi.hProcess, INFINITE);
        var exit_code: DWORD = 1;
        _ = GetExitCodeProcess(pi.hProcess, &exit_code);
        return @truncate(exit_code);
    }

    pub fn terminate(self: *const ChildJobGuard, exit_code: u32) void {
        if (self.handle) |h| {
            _ = TerminateJobObject(h, exit_code);
        }
    }

    pub fn deinit(self: *ChildJobGuard) void {
        if (self.handle) |h| {
            win.CloseHandle(h);
            self.handle = null;
        }
    }
} else struct {
    pub fn init() Error!ChildJobGuard {
        return .{};
    }

    pub fn assignProcess(self: *const ChildJobGuard, child_handle: anytype) Error!void {
        _ = self;
        _ = child_handle;
    }

    pub fn spawnSuspendedAndWait(
        self: *const ChildJobGuard,
        gpa: std.mem.Allocator,
        argv: []const []const u8,
        env_map: *const std.process.Environ.Map,
    ) Error!u8 {
        _ = self;
        _ = gpa;
        _ = argv;
        _ = env_map;
        return error.UnsupportedPlatform;
    }

    pub fn terminate(self: *const ChildJobGuard, exit_code: u32) void {
        _ = self;
        _ = exit_code;
    }

    pub fn deinit(self: *ChildJobGuard) void {
        _ = self;
    }
};

/// Windows Named Pipe server for the sans-IO OpenSSH `ssh-agent` engine.
/// Rejects remote SMB clients (`PIPE_REJECT_REMOTE_CLIENTS`) and requires exclusive
/// first-instance creation (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
pub const WindowsSshPipeServer = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = [*:0]const u16;

    const PIPE_ACCESS_DUPLEX: DWORD = 0x00000003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: DWORD = 0x00080000;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x40000000;
    const PIPE_TYPE_BYTE: DWORD = 0x00000000;
    const PIPE_READMODE_BYTE: DWORD = 0x00000000;
    const PIPE_WAIT: DWORD = 0x00000000;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x00000008;
    const PIPE_BUF_SIZE: DWORD = 65536;
    const WAIT_OBJECT_0: DWORD = 0x00000000;
    const INFINITE: DWORD = 0xFFFFFFFF;

    const OVERLAPPED = extern struct {
        Internal: usize = 0,
        InternalHigh: usize = 0,
        Offset: DWORD = 0,
        OffsetHigh: DWORD = 0,
        hEvent: ?HANDLE = null,
    };

    extern "kernel32" fn CreateNamedPipeW(
        lpName: LPCWSTR,
        dwOpenMode: DWORD,
        dwPipeMode: DWORD,
        nMaxInstances: DWORD,
        nOutBufferSize: DWORD,
        nInBufferSize: DWORD,
        nDefaultTimeOut: DWORD,
        lpSecurityAttributes: ?*anyopaque,
    ) callconv(.winapi) HANDLE;
    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: ?LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ResetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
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
    extern "kernel32" fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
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

    handle: HANDLE,
    stop_event: ?HANDLE,
    io_event: ?HANDLE,

    pub fn create(pipe_name: []const u8) Error!WindowsSshPipeServer {
        if (!isValidWindowsSshPipeName(pipe_name)) return error.InvalidPipeName;
        var wide_buf: [PIPE_NAME_LEN + 1]u16 = undefined;
        for (pipe_name, 0..) |c, i| {
            wide_buf[i] = c;
        }
        wide_buf[pipe_name.len] = 0;

        const stop_event = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.NamedPipeFailed;
        errdefer win.CloseHandle(stop_event);

        const io_event = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.NamedPipeFailed;
        errdefer win.CloseHandle(io_event);

        const h = CreateNamedPipeW(
            @ptrCast(&wide_buf),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            null,
        );
        if (h == win.INVALID_HANDLE_VALUE) return error.NamedPipeFailed;
        return .{
            .handle = h,
            .stop_event = stop_event,
            .io_event = io_event,
        };
    }

    fn waitOverlapped(self: *const WindowsSshPipeServer, ov: *OVERLAPPED, bytes_out: ?*DWORD) bool {
        const io_ev = self.io_event orelse return false;
        const stop_ev = self.stop_event orelse return false;
        const handles = [2]HANDLE{ io_ev, stop_ev };
        const wait_rc = WaitForMultipleObjects(2, &handles, .FALSE, INFINITE);
        if (wait_rc != WAIT_OBJECT_0) {
            // Cancel the pending operation and drain kernel completion before `ov` leaves stack.
            _ = CancelIoEx(self.handle, ov);
            var drained: DWORD = 0;
            _ = GetOverlappedResult(self.handle, ov, &drained, .TRUE);
            return false;
        }
        var transferred: DWORD = 0;
        if (GetOverlappedResult(self.handle, ov, &transferred, .TRUE) == .FALSE) {
            return false;
        }
        if (bytes_out) |out| out.* = transferred;
        return true;
    }

    pub fn readExact(self: *const WindowsSshPipeServer, buf: []u8) bool {
        const io_ev = self.io_event orelse return false;
        var offset: usize = 0;
        while (offset < buf.len) {
            _ = ResetEvent(io_ev);
            var ov: OVERLAPPED = .{ .hEvent = io_ev };
            var got: DWORD = 0;
            const want: DWORD = @intCast(buf.len - offset);
            if (ReadFile(self.handle, buf[offset..].ptr, want, &got, &ov) == .FALSE) {
                if (win.GetLastError() != .IO_PENDING) return false;
                if (!self.waitOverlapped(&ov, &got)) return false;
            }
            if (got == 0) return false;
            offset += got;
        }
        return true;
    }

    pub fn writeAll(self: *const WindowsSshPipeServer, buf: []const u8) bool {
        const io_ev = self.io_event orelse return false;
        var offset: usize = 0;
        while (offset < buf.len) {
            _ = ResetEvent(io_ev);
            var ov: OVERLAPPED = .{ .hEvent = io_ev };
            var put: DWORD = 0;
            const want: DWORD = @intCast(buf.len - offset);
            if (WriteFile(self.handle, buf[offset..].ptr, want, &put, &ov) == .FALSE) {
                if (win.GetLastError() != .IO_PENDING) return false;
                if (!self.waitOverlapped(&ov, &put)) return false;
            }
            if (put == 0) return false;
            offset += put;
        }
        return true;
    }

    /// Permanently signals the manual-reset stop event and cancels any pending overlapped I/O
    /// (`ConnectNamedPipe`, `ReadFile`, `WriteFile`) so teardown is race-free even if called
    /// before `serveNextConnection` enters `ConnectNamedPipe`.
    pub fn cancelIo(self: *const WindowsSshPipeServer) void {
        if (self.stop_event) |ev| {
            _ = SetEvent(ev);
        }
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            _ = CancelIoEx(self.handle, null);
        }
    }

    pub fn serveNextConnection(
        self: *const WindowsSshPipeServer,
        agent: *caisson.ssh_agent.AgentStore,
        agent_mutex: *Io.Mutex,
        io: Io,
        nowUnixFn: *const fn (Io) u64,
        stop: *const std.atomic.Value(bool),
    ) bool {
        if (stop.load(.acquire)) return false;
        const io_ev = self.io_event orelse return false;
        _ = ResetEvent(io_ev);
        var ov: OVERLAPPED = .{ .hEvent = io_ev };
        if (ConnectNamedPipe(self.handle, &ov) == .FALSE) {
            const err = win.GetLastError();
            if (err == .IO_PENDING) {
                if (!self.waitOverlapped(&ov, null)) return false;
            } else if (err != .PIPE_CONNECTED) {
                return false;
            }
        }
        defer _ = DisconnectNamedPipe(self.handle);
        if (stop.load(.acquire)) return false;

        var req_buf: [4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN]u8 = undefined;
        defer caisson.wipe.slice(&req_buf);
        var resp_buf: [4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN]u8 = undefined;
        defer caisson.wipe.slice(&resp_buf);

        while (!stop.load(.acquire)) {
            if (!self.readExact(req_buf[0..4])) break;
            const body_len = std.mem.readInt(u32, req_buf[0..4], .big);
            if (body_len == 0 or body_len > caisson.ssh_agent.MAX_AGENT_MSG_LEN) break;
            if (!self.readExact(req_buf[4..][0..body_len])) break;

            // Sample fresh wall clock per request so expired leases stop signing immediately.
            agent_mutex.lockUncancelable(io);
            const resp = agent.handleFrame(req_buf[0 .. 4 + body_len], nowUnixFn(io), &resp_buf) catch {
                agent_mutex.unlock(io);
                break;
            };
            agent_mutex.unlock(io);
            if (!self.writeAll(resp)) break;
        }
        return !stop.load(.acquire);
    }

    pub fn close(self: *WindowsSshPipeServer) void {
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            win.CloseHandle(self.handle);
            self.handle = win.INVALID_HANDLE_VALUE;
        }
        if (self.io_event) |ev| {
            win.CloseHandle(ev);
            self.io_event = null;
        }
        if (self.stop_event) |ev| {
            win.CloseHandle(ev);
            self.stop_event = null;
        }
    }
} else struct {
    pub fn create(pipe_name: []const u8) Error!WindowsSshPipeServer {
        _ = pipe_name;
        return error.UnsupportedPlatform;
    }
    pub fn cancelIo(self: *const WindowsSshPipeServer) void {
        _ = self;
    }
    pub fn close(self: *WindowsSshPipeServer) void {
        _ = self;
    }
};

/// Owned per-connection Windows Named Pipe instance for `caisson serve`.
/// Supports bounded response draining before disconnect, independent per-tether
/// cancellation, and multi-instance concurrency so live tethers never block
/// grant or revoke requests.
pub const WindowsControlPipeConn = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = [*:0]const u16;
    const WAIT_OBJECT_0: DWORD = 0x00000000;
    const INFINITE: DWORD = 0xFFFFFFFF;

    const OVERLAPPED = extern struct {
        Internal: usize = 0,
        InternalHigh: usize = 0,
        Offset: DWORD = 0,
        OffsetHigh: DWORD = 0,
        hEvent: ?HANDLE = null,
    };

    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: ?LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ResetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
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
    extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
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

    handle: HANDLE,
    io_event: ?HANDLE,
    conn_stop_event: ?HANDLE,
    server_stop_event: ?HANDLE,

    fn waitOverlapped(self: *const WindowsControlPipeConn, ov: *OVERLAPPED, bytes_out: ?*DWORD, timeout_ms: DWORD) bool {
        const io_ev = self.io_event orelse return false;
        const conn_stop = self.conn_stop_event orelse return false;
        var handles: [3]HANDLE = .{ io_ev, conn_stop, undefined };
        var count: DWORD = 2;
        if (self.server_stop_event) |srv_stop| {
            handles[2] = srv_stop;
            count = 3;
        }
        const wait_rc = WaitForMultipleObjects(count, &handles, .FALSE, timeout_ms);
        if (wait_rc != WAIT_OBJECT_0) {
            _ = CancelIoEx(self.handle, ov);
            var drained: DWORD = 0;
            _ = GetOverlappedResult(self.handle, ov, &drained, .TRUE);
            return false;
        }
        var transferred: DWORD = 0;
        if (GetOverlappedResult(self.handle, ov, &transferred, .TRUE) == .FALSE) {
            return false;
        }
        if (bytes_out) |out| out.* = transferred;
        return true;
    }

    pub fn readSome(self: *const WindowsControlPipeConn, buf: []u8, timeout_ms: u64) usize {
        const io_ev = self.io_event orelse return 0;
        _ = ResetEvent(io_ev);
        var ov: OVERLAPPED = .{ .hEvent = io_ev };
        var got: DWORD = 0;
        const want: DWORD = @intCast(@min(buf.len, 65536));
        const wait_ms: DWORD = @intCast(@min(timeout_ms, INFINITE - 1));
        if (ReadFile(self.handle, buf.ptr, want, &got, &ov) == .FALSE) {
            if (win.GetLastError() != .IO_PENDING) return 0;
            if (!self.waitOverlapped(&ov, &got, wait_ms)) return 0;
        }
        return got;
    }

    pub fn writeAll(self: *const WindowsControlPipeConn, buf: []const u8) bool {
        const io_ev = self.io_event orelse return false;
        var offset: usize = 0;
        while (offset < buf.len) {
            _ = ResetEvent(io_ev);
            var ov: OVERLAPPED = .{ .hEvent = io_ev };
            var put: DWORD = 0;
            const want: DWORD = @intCast(@min(buf.len - offset, 65536));
            if (WriteFile(self.handle, buf[offset..].ptr, want, &put, &ov) == .FALSE) {
                if (win.GetLastError() != .IO_PENDING) return false;
                if (!self.waitOverlapped(&ov, &put, 5000)) return false;
            }
            if (put == 0) return false;
            offset += put;
        }
        return true;
    }

    /// Blocks until the client closes the pipe, this tether connection is cancelled,
    /// or the daemon stops.
    pub fn waitForClose(self: *const WindowsControlPipeConn, stop: *const std.atomic.Value(bool)) void {
        var scratch: [32]u8 = undefined;
        while (!stop.load(.acquire)) {
            const io_ev = self.io_event orelse break;
            _ = ResetEvent(io_ev);
            var ov: OVERLAPPED = .{ .hEvent = io_ev };
            var got: DWORD = 0;
            if (ReadFile(self.handle, &scratch, scratch.len, &got, &ov) == .FALSE) {
                if (win.GetLastError() != .IO_PENDING) break;
                if (!self.waitOverlapped(&ov, &got, INFINITE)) break;
            }
            if (got == 0) break;
        }
    }

    /// Gives the client a bounded, cancellation-aware window to read buffered
    /// response bytes and close its handle before `DisconnectNamedPipe` tears
    /// down the pipe instance (avoiding unread-buffer truncation on short responses
    /// without ever blocking shutdown indefinitely).
    pub fn drainAndClose(self: *WindowsControlPipeConn, max_wait_ms: u64) void {
        if (self.handle != win.INVALID_HANDLE_VALUE and max_wait_ms > 0) {
            var scratch: [16]u8 = undefined;
            _ = self.readSome(&scratch, max_wait_ms);
        }
        self.close();
    }

    pub fn cancelIo(self: *const WindowsControlPipeConn) void {
        if (self.conn_stop_event) |ev| _ = SetEvent(ev);
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            _ = CancelIoEx(self.handle, null);
        }
    }

    pub fn close(self: *WindowsControlPipeConn) void {
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            _ = DisconnectNamedPipe(self.handle);
            win.CloseHandle(self.handle);
            self.handle = win.INVALID_HANDLE_VALUE;
        }
        if (self.io_event) |ev| {
            win.CloseHandle(ev);
            self.io_event = null;
        }
        if (self.conn_stop_event) |ev| {
            win.CloseHandle(ev);
            self.conn_stop_event = null;
        }
    }
} else struct {
    pub fn readSome(self: *const WindowsControlPipeConn, buf: []u8, timeout_ms: u64) usize {
        _ = self;
        _ = buf;
        _ = timeout_ms;
        return 0;
    }
    pub fn writeAll(self: *const WindowsControlPipeConn, buf: []const u8) bool {
        _ = self;
        _ = buf;
        return false;
    }
    pub fn waitForClose(self: *const WindowsControlPipeConn, stop: *const std.atomic.Value(bool)) void {
        _ = self;
        _ = stop;
    }
    pub fn drainAndClose(self: *WindowsControlPipeConn, max_wait_ms: u64) void {
        _ = self;
        _ = max_wait_ms;
    }
    pub fn cancelIo(self: *const WindowsControlPipeConn) void {
        _ = self;
    }
    pub fn close(self: *WindowsControlPipeConn) void {
        _ = self;
    }
};

/// Multi-instance Windows Named Pipe server for the custody-only `caisson serve`
/// control plane. Enforces `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`
/// on initial creation, and an explicit owner-only protected DACL (`D:P(A;;GA;;;OW)`)
/// so only the owning user can connect locally.
pub const WindowsControlPipeServer = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = [*:0]const u16;

    const PIPE_ACCESS_DUPLEX: DWORD = 0x00000003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: DWORD = 0x00080000;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x40000000;
    const PIPE_TYPE_BYTE: DWORD = 0x00000000;
    const PIPE_READMODE_BYTE: DWORD = 0x00000000;
    const PIPE_WAIT: DWORD = 0x00000000;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x00000008;
    const PIPE_UNLIMITED_INSTANCES: DWORD = 255;
    const PIPE_BUF_SIZE: DWORD = 65536;
    const SDDL_REVISION_1: DWORD = 1;
    const WAIT_OBJECT_0: DWORD = 0x00000000;
    const INFINITE: DWORD = 0xFFFFFFFF;

    const SECURITY_ATTRIBUTES = extern struct {
        nLength: DWORD = @sizeOf(SECURITY_ATTRIBUTES),
        lpSecurityDescriptor: ?*anyopaque = null,
        bInheritHandle: BOOL = .FALSE,
    };

    const OVERLAPPED = extern struct {
        Internal: usize = 0,
        InternalHigh: usize = 0,
        Offset: DWORD = 0,
        OffsetHigh: DWORD = 0,
        hEvent: ?HANDLE = null,
    };

    extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *?*anyopaque,
        SecurityDescriptorSize: ?*DWORD,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn CreateNamedPipeW(
        lpName: LPCWSTR,
        dwOpenMode: DWORD,
        dwPipeMode: DWORD,
        nMaxInstances: DWORD,
        nOutBufferSize: DWORD,
        nInBufferSize: DWORD,
        nDefaultTimeOut: DWORD,
        lpSecurityAttributes: ?*anyopaque,
    ) callconv(.winapi) HANDLE;
    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: ?LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ResetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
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
    extern "kernel32" fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;

    wide_name: [SERVE_PIPE_PREFIX.len + 65]u16,
    handle: HANDLE,
    stop_event: ?HANDLE,
    io_event: ?HANDLE,

    fn createInstance(wide_name: *const [SERVE_PIPE_PREFIX.len + 65]u16, first_instance: bool) Error!HANDLE {
        // Owner-only protected DACL: D:P(A;;GA;;;OW)
        const sddl = [_:0]u16{ 'D', ':', 'P', '(', 'A', ';', ';', 'G', 'A', ';', ';', ';', 'O', 'W', ')' };
        var sd: ?*anyopaque = null;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &sd, null) == .FALSE) {
            return error.NamedPipeFailed;
        }
        defer _ = LocalFree(sd);

        var sa: SECURITY_ATTRIBUTES = .{
            .lpSecurityDescriptor = sd,
            .bInheritHandle = .FALSE,
        };

        const open_mode: DWORD = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            (if (first_instance) FILE_FLAG_FIRST_PIPE_INSTANCE else 0);
        const h = CreateNamedPipeW(
            @ptrCast(wide_name),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            @ptrCast(&sa),
        );
        if (h == win.INVALID_HANDLE_VALUE) return error.NamedPipeFailed;
        return h;
    }

    pub fn create(pipe_name: []const u8) Error!WindowsControlPipeServer {
        if (!isValidWindowsServePipeName(pipe_name)) return error.InvalidPipeName;
        var wide_buf: [SERVE_PIPE_PREFIX.len + 65]u16 = @splat(0);
        for (pipe_name, 0..) |c, i| {
            wide_buf[i] = c;
        }
        wide_buf[pipe_name.len] = 0;

        const stop_event = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.NamedPipeFailed;
        errdefer win.CloseHandle(stop_event);

        const io_event = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.NamedPipeFailed;
        errdefer win.CloseHandle(io_event);

        const h = try createInstance(&wide_buf, true);
        return .{
            .wide_name = wide_buf,
            .handle = h,
            .stop_event = stop_event,
            .io_event = io_event,
        };
    }

    fn waitOverlapped(self: *const WindowsControlPipeServer, ov: *OVERLAPPED, timeout_ms: DWORD) bool {
        const io_ev = self.io_event orelse return false;
        const stop_ev = self.stop_event orelse return false;
        const handles = [2]HANDLE{ io_ev, stop_ev };
        const wait_rc = WaitForMultipleObjects(2, &handles, .FALSE, timeout_ms);
        if (wait_rc != WAIT_OBJECT_0) {
            _ = CancelIoEx(self.handle, ov);
            var drained: DWORD = 0;
            _ = GetOverlappedResult(self.handle, ov, &drained, .TRUE);
            return false;
        }
        var transferred: DWORD = 0;
        return GetOverlappedResult(self.handle, ov, &transferred, .TRUE) != .FALSE;
    }

    /// Accepts one client connection, immediately rotates a fresh listening pipe
    /// instance onto `self.handle`, and returns an independently owned
    /// `WindowsControlPipeConn`. Treats `ERROR_NO_DATA` (client connected and
    /// closed before `ConnectNamedPipe`) as recoverable.
    pub fn acceptOne(self: *WindowsControlPipeServer, stop: *const std.atomic.Value(bool)) ?WindowsControlPipeConn {
        while (!stop.load(.acquire)) {
            if (self.handle == win.INVALID_HANDLE_VALUE) {
                self.handle = createInstance(&self.wide_name, false) catch return null;
            }
            const io_ev = self.io_event orelse return null;
            _ = ResetEvent(io_ev);
            var ov: OVERLAPPED = .{ .hEvent = io_ev };
            if (ConnectNamedPipe(self.handle, &ov) == .FALSE) {
                const err = win.GetLastError();
                if (err == .IO_PENDING) {
                    if (!self.waitOverlapped(&ov, INFINITE)) return null;
                } else if (err == .NO_DATA) {
                    _ = DisconnectNamedPipe(self.handle);
                    continue;
                } else if (err != .PIPE_CONNECTED) {
                    return null;
                }
            }
            if (stop.load(.acquire)) return null;

            const conn_io_ev = CreateEventW(null, .TRUE, .FALSE, null) orelse {
                _ = DisconnectNamedPipe(self.handle);
                return null;
            };
            const conn_stop_ev = CreateEventW(null, .TRUE, .FALSE, null) orelse {
                win.CloseHandle(conn_io_ev);
                _ = DisconnectNamedPipe(self.handle);
                return null;
            };

            const connected_handle = self.handle;
            // Immediately allocate the next listening instance so concurrent requests
            // and long-lived tethers never starve the pipe endpoint.
            self.handle = createInstance(&self.wide_name, false) catch win.INVALID_HANDLE_VALUE;
            return .{
                .handle = connected_handle,
                .io_event = conn_io_ev,
                .conn_stop_event = conn_stop_ev,
                .server_stop_event = self.stop_event,
            };
        }
        return null;
    }

    pub fn cancelIo(self: *const WindowsControlPipeServer) void {
        if (self.stop_event) |ev| _ = SetEvent(ev);
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            _ = CancelIoEx(self.handle, null);
        }
    }

    pub fn close(self: *WindowsControlPipeServer) void {
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            win.CloseHandle(self.handle);
            self.handle = win.INVALID_HANDLE_VALUE;
        }
        if (self.io_event) |ev| {
            win.CloseHandle(ev);
            self.io_event = null;
        }
        if (self.stop_event) |ev| {
            win.CloseHandle(ev);
            self.stop_event = null;
        }
    }
} else struct {
    pub fn create(pipe_name: []const u8) Error!WindowsControlPipeServer {
        _ = pipe_name;
        return error.UnsupportedPlatform;
    }
    pub fn acceptOne(self: *WindowsControlPipeServer, stop: *const std.atomic.Value(bool)) ?WindowsControlPipeConn {
        _ = self;
        _ = stop;
        return null;
    }
    pub fn cancelIo(self: *const WindowsControlPipeServer) void {
        _ = self;
    }
    pub fn close(self: *WindowsControlPipeServer) void {
        _ = self;
    }
};

test "formatWindowsSshPipeName and formatWindowsGitSshCommand enforce strict pipe format" {
    const rand: [PIPE_RAND_LEN]u8 = .{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    };
    var pipe_buf: [PIPE_NAME_LEN]u8 = undefined;
    const pipe = try formatWindowsSshPipeName(&rand, &pipe_buf);
    try std.testing.expectEqualStrings("\\\\.\\pipe\\caisson-ssh-0123456789abcdeffedcba9876543210", pipe);
    try std.testing.expect(isValidWindowsSshPipeName(pipe));

    var cmd_buf: [MAX_GIT_SSH_CMD_LEN]u8 = undefined;
    const cmd = try formatWindowsGitSshCommand(pipe, &cmd_buf);
    try std.testing.expectEqualStrings("ssh.exe -o IdentityAgent=SSH_AUTH_SOCK", cmd);

    // Reject shell injection or malformed pipe names
    try std.testing.expectError(error.InvalidPipeName, formatWindowsGitSshCommand("\\\\.\\pipe\\caisson-ssh-0123;calc", &cmd_buf));
    try std.testing.expectError(error.InvalidPipeName, formatWindowsGitSshCommand("/tmp/agent.sock", &cmd_buf));
    try std.testing.expectError(error.OutputTooSmall, formatWindowsSshPipeName(&rand, pipe_buf[0 .. PIPE_NAME_LEN - 1]));

    var serve_pipe_buf: [SERVE_PIPE_NAME_LEN]u8 = undefined;
    const serve_pipe = try formatWindowsServePipeName(&rand, &serve_pipe_buf);
    try std.testing.expectEqualStrings("\\\\.\\pipe\\caisson-serve-0123456789abcdeffedcba9876543210", serve_pipe);
    try std.testing.expect(isValidWindowsServePipeName(serve_pipe));
    try std.testing.expect(isValidWindowsServePipeName("\\\\.\\pipe\\caisson-serve-default"));
    try std.testing.expect(!isValidWindowsServePipeName("\\\\.\\pipe\\caisson-serve-../evil"));
    try std.testing.expect(!isValidWindowsServePipeName("\\\\.\\pipe\\other-pipe"));

    var guard = try ChildJobGuard.init();
    defer guard.deinit();
}
