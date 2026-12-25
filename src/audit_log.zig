const std = @import("std");
const wipe = @import("wipe.zig");
const revocation = @import("revocation.zig");
const capsule = @import("capsule.zig");

pub const MAX_METHOD_LEN: usize = 16;
pub const MAX_RING_EVENTS: usize = 64;
pub const MAX_NDJSON_LINE_LEN: usize = 1024;

pub const Decision = enum(u8) {
    allow = 1,
    deny_revoked = 2,
    deny_expired = 3,
    deny_pop = 4,
    deny_method = 5,
    deny_host = 6,
    deny_path = 7,
    deny_ssrf = 8,
    deny_redirect = 9,
    deny_invalid = 10,

    pub fn asStr(self: Decision) []const u8 {
        return switch (self) {
            .allow => "allow",
            .deny_revoked => "deny_revoked",
            .deny_expired => "deny_expired",
            .deny_pop => "deny_pop",
            .deny_method => "deny_method",
            .deny_host => "deny_host",
            .deny_path => "deny_path",
            .deny_ssrf => "deny_ssrf",
            .deny_redirect => "deny_redirect",
            .deny_invalid => "deny_invalid",
        };
    }
};

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    InvalidField,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

/// Secret-blind audit event. By construction, this struct cannot store HTTP
/// headers, bearer/refresh tokens, cookies, request/response bodies, or URL
/// query/fragment parameters (which `setPath` strips automatically).
pub const AuditEvent = struct {
    timestamp_unix: u64 = 0,
    decision: Decision = .deny_invalid,
    capsule_id: revocation.CapsuleId = @splat(0),
    epoch: u64 = 0,
    status_code: u16 = 0,

    runner_id: [revocation.MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    method: [MAX_METHOD_LEN]u8 = @splat(0),
    method_len: u8 = 0,
    host: [capsule.MAX_HOST_LEN]u8 = @splat(0),
    host_len: u8 = 0,
    path_only: [capsule.MAX_PATH_LEN]u8 = @splat(0),
    path_only_len: u8 = 0,

    pub fn setRunnerId(self: *AuditEvent, src: []const u8) Error!void {
        if (slicesOverlap(src, &self.runner_id)) return error.OverlappingBuffers;
        if (!revocation.isValidIdentifier(src, revocation.MAX_RUNNER_ID_LEN)) return error.InvalidField;
        wipe.array(revocation.MAX_RUNNER_ID_LEN, &self.runner_id);
        @memcpy(self.runner_id[0..src.len], src);
        self.runner_id_len = @intCast(src.len);
    }

    pub fn runnerIdSlice(self: *const AuditEvent) []const u8 {
        return self.runner_id[0..@min(@as(usize, self.runner_id_len), revocation.MAX_RUNNER_ID_LEN)];
    }

    pub fn setMethod(self: *AuditEvent, src: []const u8) Error!void {
        if (slicesOverlap(src, &self.method)) return error.OverlappingBuffers;
        if (src.len == 0 or src.len > MAX_METHOD_LEN) return error.InvalidField;
        for (src) |ch| {
            if (!(ch >= 'A' and ch <= 'Z')) return error.InvalidField;
        }
        wipe.array(MAX_METHOD_LEN, &self.method);
        @memcpy(self.method[0..src.len], src);
        self.method_len = @intCast(src.len);
    }

    pub fn methodSlice(self: *const AuditEvent) []const u8 {
        return self.method[0..@min(@as(usize, self.method_len), MAX_METHOD_LEN)];
    }

    pub fn setHost(self: *AuditEvent, src: []const u8) Error!void {
        if (slicesOverlap(src, &self.host)) return error.OverlappingBuffers;
        if (src.len == 0 or src.len > capsule.MAX_HOST_LEN) return error.InvalidField;
        for (src) |ch| {
            // Reject non-ASCII, control chars, whitespace, userinfo ('@'), slashes, query ('?'), and fragment ('#').
            if (ch <= 0x20 or ch >= 0x7f or ch == '@' or ch == '/' or ch == '\\' or ch == '?' or ch == '#') {
                return error.InvalidField;
            }
        }
        wipe.array(capsule.MAX_HOST_LEN, &self.host);
        @memcpy(self.host[0..src.len], src);
        self.host_len = @intCast(src.len);
    }

    pub fn hostSlice(self: *const AuditEvent) []const u8 {
        return self.host[0..@min(@as(usize, self.host_len), capsule.MAX_HOST_LEN)];
    }

    /// Records the request path while stripping any `?query` or `#fragment`
    /// so query-borne credentials (e.g. `?api_key=...`, `?code=...`) are never logged.
    pub fn setPath(self: *AuditEvent, raw_path: []const u8) Error!void {
        if (slicesOverlap(raw_path, &self.path_only)) return error.OverlappingBuffers;
        if (raw_path.len == 0 or raw_path[0] != '/') return error.InvalidField;
        const stripped = raw_path[0 .. std.mem.indexOfAny(u8, raw_path, "?#") orelse raw_path.len];
        const copy_len = @min(stripped.len, capsule.MAX_PATH_LEN);
        for (stripped[0..copy_len]) |ch| {
            if (ch < 0x20 or ch >= 0x7f) return error.InvalidField;
        }
        wipe.array(capsule.MAX_PATH_LEN, &self.path_only);
        @memcpy(self.path_only[0..copy_len], stripped[0..copy_len]);
        self.path_only_len = @intCast(copy_len);
    }

    pub fn pathSlice(self: *const AuditEvent) []const u8 {
        return self.path_only[0..@min(@as(usize, self.path_only_len), capsule.MAX_PATH_LEN)];
    }

    pub fn assertInvariants(self: *const AuditEvent) void {
        std.debug.assert(self.runner_id_len <= revocation.MAX_RUNNER_ID_LEN);
        std.debug.assert(self.method_len <= MAX_METHOD_LEN);
        std.debug.assert(self.host_len <= capsule.MAX_HOST_LEN);
        std.debug.assert(self.path_only_len <= capsule.MAX_PATH_LEN);
        for (self.pathSlice()) |ch| {
            std.debug.assert(ch != '?' and ch != '#');
        }
    }

    pub fn stateHash64(self: *const AuditEvent) u64 {
        var h = std.hash.Wyhash.init(0xca15_5005_0001_0001);
        var buf8: [8]u8 = undefined;
        var buf2: [2]u8 = undefined;
        std.mem.writeInt(u64, &buf8, self.timestamp_unix, .little);
        h.update(&buf8);
        h.update(&.{@backingInt(self.decision)});
        h.update(&self.capsule_id);
        std.mem.writeInt(u64, &buf8, self.epoch, .little);
        h.update(&buf8);
        std.mem.writeInt(u16, &buf2, self.status_code, .little);
        h.update(&buf2);
        h.update(&.{self.runner_id_len});
        h.update(self.runnerIdSlice());
        h.update(&.{self.method_len});
        h.update(self.methodSlice());
        h.update(&.{self.host_len});
        h.update(self.hostSlice());
        h.update(&.{self.path_only_len});
        h.update(self.pathSlice());
        return h.final();
    }

    /// Formats a single canonical NDJSON audit line ending with `\n`.
    pub fn formatNdjsonLine(self: *const AuditEvent, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;

        var pos: usize = 0;
        errdefer wipe.slice(out[0..pos]);

        try appendRaw(out, &pos, "{\"ts\":");
        try appendUint(out, &pos, self.timestamp_unix);
        try appendRaw(out, &pos, ",\"decision\":\"");
        try appendRaw(out, &pos, self.decision.asStr());
        try appendRaw(out, &pos, "\",\"capsule_id\":\"");
        try appendHex(out, &pos, &self.capsule_id);
        try appendRaw(out, &pos, "\",\"epoch\":");
        try appendUint(out, &pos, self.epoch);
        try appendRaw(out, &pos, ",\"runner_id\":\"");
        try appendJsonEscaped(out, &pos, self.runnerIdSlice());
        try appendRaw(out, &pos, "\",\"method\":\"");
        try appendJsonEscaped(out, &pos, self.methodSlice());
        try appendRaw(out, &pos, "\",\"host\":\"");
        try appendJsonEscaped(out, &pos, self.hostSlice());
        try appendRaw(out, &pos, "\",\"path\":\"");
        try appendJsonEscaped(out, &pos, self.pathSlice());
        try appendRaw(out, &pos, "\",\"status\":");
        try appendUint(out, &pos, self.status_code);
        try appendRaw(out, &pos, "}\n");

        return out[0..pos];
    }
};

/// Fixed-capacity in-memory ring buffer for recent secret-blind audit events.
pub const AuditRingBuffer = struct {
    events: [MAX_RING_EVENTS]AuditEvent = @splat(.{}),
    head: usize = 0,
    count: usize = 0,
    total_recorded: u64 = 0,

    pub fn assertInvariants(self: *const AuditRingBuffer) void {
        std.debug.assert(self.head < MAX_RING_EVENTS);
        std.debug.assert(self.count <= MAX_RING_EVENTS);
        std.debug.assert(self.count <= self.total_recorded);
        const cur = @min(self.count, MAX_RING_EVENTS);
        for (0..cur) |i| {
            if (self.getOldest(i)) |ev| {
                ev.assertInvariants();
            }
        }
    }

    pub fn stateHash64(self: *const AuditRingBuffer) u64 {
        var h = std.hash.Wyhash.init(0xca15_5005_0002_0002);
        var buf8: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf8, self.head, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, self.count, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, self.total_recorded, .little);
        h.update(&buf8);
        const cur = @min(self.count, MAX_RING_EVENTS);
        for (0..cur) |i| {
            if (self.getOldest(i)) |ev| {
                std.mem.writeInt(u64, &buf8, ev.stateHash64(), .little);
                h.update(&buf8);
            }
        }
        return h.final();
    }

    pub fn push(self: *AuditRingBuffer, event: AuditEvent) void {
        self.events[self.head] = event;
        self.head = (self.head + 1) % MAX_RING_EVENTS;
        if (self.count < MAX_RING_EVENTS) {
            self.count += 1;
        }
        self.total_recorded += 1;
    }

    /// Returns the `idx`-th oldest retained event (`0 <= idx < self.count`).
    pub fn getOldest(self: *const AuditRingBuffer, idx: usize) ?*const AuditEvent {
        const cur = @min(self.count, MAX_RING_EVENTS);
        if (idx >= cur) return null;
        const start = if (cur == MAX_RING_EVENTS) self.head else 0;
        return &self.events[(start + idx) % MAX_RING_EVENTS];
    }
};

fn appendRaw(out: []u8, pos: *usize, s: []const u8) Error!void {
    if (pos.* + s.len > out.len) return error.OutputTooSmall;
    @memcpy(out[pos.*..][0..s.len], s);
    pos.* += s.len;
}

fn appendUint(out: []u8, pos: *usize, value: u64) Error!void {
    var digits: [20]u8 = undefined;
    var n = value;
    var i: usize = digits.len;
    if (n == 0) {
        i -= 1;
        digits[i] = '0';
    } else {
        while (n > 0) {
            i -= 1;
            digits[i] = @intCast('0' + (n % 10));
            n /= 10;
        }
    }
    try appendRaw(out, pos, digits[i..]);
}

fn appendHex(out: []u8, pos: *usize, bytes: []const u8) Error!void {
    const hex = "0123456789abcdef";
    if (pos.* + bytes.len * 2 > out.len) return error.OutputTooSmall;
    for (bytes) |b| {
        out[pos.*] = hex[b >> 4];
        out[pos.* + 1] = hex[b & 0x0f];
        pos.* += 2;
    }
}

fn appendJsonEscaped(out: []u8, pos: *usize, s: []const u8) Error!void {
    const hex = "0123456789abcdef";
    for (s) |ch| {
        switch (ch) {
            '"' => try appendRaw(out, pos, "\\\""),
            '\\' => try appendRaw(out, pos, "\\\\"),
            '\n' => try appendRaw(out, pos, "\\n"),
            '\r' => try appendRaw(out, pos, "\\r"),
            '\t' => try appendRaw(out, pos, "\\t"),
            else => {
                if (ch < 0x20 or ch >= 0x7f) {
                    const esc = [_]u8{ '\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 0x0f] };
                    try appendRaw(out, pos, &esc);
                } else {
                    if (pos.* + 1 > out.len) return error.OutputTooSmall;
                    out[pos.*] = ch;
                    pos.* += 1;
                }
            },
        }
    }
}

test "AuditEvent strips query/fragment credentials and formats canonical NDJSON" {
    var ev: AuditEvent = .{
        .timestamp_unix = 1_700_001_234,
        .decision = .allow,
        .capsule_id = @splat(0xab),
        .epoch = 3,
        .status_code = 200,
    };
    try ev.setRunnerId("runner-gmail-01");
    try ev.setMethod("GET");
    try ev.setHost("gmail.googleapis.com");
    try ev.setPath("/gmail/v1/users/me/messages?api_key=SECRET_DO_NOT_LOG#frag");

    try std.testing.expectEqualStrings("/gmail/v1/users/me/messages", ev.pathSlice());
    try std.testing.expectError(error.InvalidField, ev.setHost("user:pass@evil.example.com"));
    try std.testing.expectError(error.InvalidField, ev.setHost("api.example.com?api_key=SECRET#frag"));
    try std.testing.expectError(error.InvalidField, ev.setHost("api.example.com.\xff"));
    try std.testing.expectError(error.InvalidField, ev.setPath("/v1/\xff"));

    var line_buf: [MAX_NDJSON_LINE_LEN]u8 = undefined;
    const line = try ev.formatNdjsonLine(&line_buf);
    try std.testing.expect(std.mem.indexOf(u8, line, "SECRET_DO_NOT_LOG") == null);
    try std.testing.expectEqualStrings(
        "{\"ts\":1700001234,\"decision\":\"allow\",\"capsule_id\":\"abababababababababababababababab\",\"epoch\":3,\"runner_id\":\"runner-gmail-01\",\"method\":\"GET\",\"host\":\"gmail.googleapis.com\",\"path\":\"/gmail/v1/users/me/messages\",\"status\":200}\n",
        line,
    );

    var ring: AuditRingBuffer = .{};
    ring.push(ev);
    try std.testing.expectEqual(@as(usize, 1), ring.count);
    try std.testing.expectEqual(@as(u16, 200), ring.getOldest(0).?.status_code);
}

test "AuditEvent and AuditRingBuffer seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5005_beef_cafe);
    const rng = prng.random();

    var ring: AuditRingBuffer = .{};
    ring.assertInvariants();
    var line_buf: [MAX_NDJSON_LINE_LEN]u8 = undefined;

    for (0..250) |step| {
        var ev: AuditEvent = .{
            .timestamp_unix = 1_700_000_000 + step,
            .decision = if (rng.boolean()) .allow else .deny_pop,
            .epoch = 1,
        };
        try ev.setRunnerId("runner-dst");
        try ev.setMethod("GET");
        try ev.setHost("api.example.com");
        try ev.setPath("/v1/items?secret=LEAKME#frag");
        ev.assertInvariants();

        // Hostile field mutations must fail closed and leave event hash untouched.
        const before = ev.stateHash64();
        try std.testing.expectError(error.InvalidField, ev.setMethod("get"));
        try std.testing.expectEqual(before, ev.stateHash64());
        try std.testing.expectError(error.InvalidField, ev.setHost("user@evil.com"));
        try std.testing.expectEqual(before, ev.stateHash64());
        try std.testing.expectError(error.InvalidField, ev.setPath("no-leading-slash"));
        try std.testing.expectEqual(before, ev.stateHash64());
        ev.assertInvariants();

        const ndjson = try ev.formatNdjsonLine(&line_buf);
        try std.testing.expect(std.mem.indexOf(u8, ndjson, "LEAKME") == null);

        ring.push(ev);
        ring.assertInvariants();
    }
    try std.testing.expectEqual(@as(usize, MAX_RING_EVENTS), ring.count);
    try std.testing.expectEqual(@as(u64, 250), ring.total_recorded);
}
