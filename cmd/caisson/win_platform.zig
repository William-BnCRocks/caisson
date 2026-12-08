const std = @import("std");
const builtin = @import("builtin");
const caisson = @import("caisson");

pub const PIPE_PREFIX = "\\\\.\\pipe\\caisson-ssh-";
pub const PIPE_RAND_LEN: usize = 16;
pub const PIPE_NAME_LEN: usize = PIPE_PREFIX.len + PIPE_RAND_LEN * 2;
pub const MAX_GIT_SSH_CMD_LEN: usize = 256;

pub const Error = error{
    OutputTooSmall,
    InvalidPipeName,
    UnsupportedPlatform,
    JobObjectFailed,
    NamedPipeFailed,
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

/// Formats `GIT_SSH_COMMAND` for native Windows OpenSSH (`ssh.exe`) bound strictly
/// to the per-session Caisson Named Pipe (`IdentitiesOnly=yes`).
pub fn formatWindowsGitSshCommand(pipe_name: []const u8, out: []u8) Error![]const u8 {
    if (!isValidWindowsSshPipeName(pipe_name)) return error.InvalidPipeName;
    return std.fmt.bufPrint(
        out,
        "ssh.exe -o IdentityAgent=\"{s}\" -o IdentitiesOnly=yes",
        .{pipe_name},
    ) catch return error.OutputTooSmall;
}

/// Cross-platform child process teardown handle.
/// On Windows, owns a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// so all descendant processes terminate automatically if `caisson exec` exits.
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
    extern "kernel32" fn SetInformationJobObject(
        hJob: HANDLE,
        JobObjectInformationClass: c_int,
        lpJobObjectInformation: LPVOID,
        cbJobObjectInformationLength: DWORD,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) callconv(.winapi) BOOL;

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
    const PIPE_TYPE_BYTE: DWORD = 0x00000000;
    const PIPE_READMODE_BYTE: DWORD = 0x00000000;
    const PIPE_WAIT: DWORD = 0x00000000;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x00000008;
    const PIPE_BUF_SIZE: DWORD = 65536;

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
    extern "kernel32" fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn ReadFile(
        hFile: HANDLE,
        lpBuffer: [*]u8,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *DWORD,
        lpOverlapped: ?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(
        hFile: HANDLE,
        lpBuffer: [*]const u8,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: *DWORD,
        lpOverlapped: ?*anyopaque,
    ) callconv(.winapi) BOOL;

    handle: HANDLE,

    pub fn create(pipe_name: []const u8) Error!WindowsSshPipeServer {
        if (!isValidWindowsSshPipeName(pipe_name)) return error.InvalidPipeName;
        var wide_buf: [PIPE_NAME_LEN + 1]u16 = undefined;
        for (pipe_name, 0..) |c, i| {
            wide_buf[i] = c;
        }
        wide_buf[pipe_name.len] = 0;

        const h = CreateNamedPipeW(
            @ptrCast(&wide_buf),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            null,
        );
        if (h == win.INVALID_HANDLE_VALUE) return error.NamedPipeFailed;
        return .{ .handle = h };
    }

    pub fn readExact(self: *const WindowsSshPipeServer, buf: []u8) bool {
        var offset: usize = 0;
        while (offset < buf.len) {
            var got: DWORD = 0;
            const want: DWORD = @intCast(buf.len - offset);
            if (ReadFile(self.handle, buf[offset..].ptr, want, &got, null) == .FALSE or got == 0) {
                return false;
            }
            offset += got;
        }
        return true;
    }

    pub fn writeAll(self: *const WindowsSshPipeServer, buf: []const u8) bool {
        var offset: usize = 0;
        while (offset < buf.len) {
            var put: DWORD = 0;
            const want: DWORD = @intCast(buf.len - offset);
            if (WriteFile(self.handle, buf[offset..].ptr, want, &put, null) == .FALSE or put == 0) {
                return false;
            }
            offset += put;
        }
        return true;
    }

    pub fn serveNextConnection(
        self: *const WindowsSshPipeServer,
        agent: *caisson.ssh_agent.AgentStore,
        now_unix: u64,
    ) bool {
        if (ConnectNamedPipe(self.handle, null) == .FALSE) {
            if (win.GetLastError() != .PIPE_CONNECTED) return false;
        }
        defer _ = DisconnectNamedPipe(self.handle);

        var req_buf: [4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN]u8 = undefined;
        defer caisson.wipe.slice(&req_buf);
        var resp_buf: [4 + caisson.ssh_agent.MAX_AGENT_MSG_LEN]u8 = undefined;
        defer caisson.wipe.slice(&resp_buf);

        while (true) {
            if (!self.readExact(req_buf[0..4])) break;
            const body_len = std.mem.readInt(u32, req_buf[0..4], .big);
            if (body_len == 0 or body_len > caisson.ssh_agent.MAX_AGENT_MSG_LEN) break;
            if (!self.readExact(req_buf[4..][0..body_len])) break;

            const resp = agent.handleFrame(req_buf[0 .. 4 + body_len], now_unix, &resp_buf) catch break;
            if (!self.writeAll(resp)) break;
        }
        return true;
    }

    pub fn close(self: *WindowsSshPipeServer) void {
        if (self.handle != win.INVALID_HANDLE_VALUE) {
            win.CloseHandle(self.handle);
            self.handle = win.INVALID_HANDLE_VALUE;
        }
    }
} else struct {
    pub fn create(pipe_name: []const u8) Error!WindowsSshPipeServer {
        _ = pipe_name;
        return error.UnsupportedPlatform;
    }
    pub fn close(self: *WindowsSshPipeServer) void {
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
    try std.testing.expectEqualStrings(
        "ssh.exe -o IdentityAgent=\"\\\\.\\pipe\\caisson-ssh-0123456789abcdeffedcba9876543210\" -o IdentitiesOnly=yes",
        cmd,
    );

    // Reject shell injection or malformed pipe names
    try std.testing.expectError(error.InvalidPipeName, formatWindowsGitSshCommand("\\\\.\\pipe\\caisson-ssh-0123;calc", &cmd_buf));
    try std.testing.expectError(error.InvalidPipeName, formatWindowsGitSshCommand("/tmp/agent.sock", &cmd_buf));
    try std.testing.expectError(error.OutputTooSmall, formatWindowsSshPipeName(&rand, pipe_buf[0 .. PIPE_NAME_LEN - 1]));

    var guard = try ChildJobGuard.init();
    defer guard.deinit();
}
