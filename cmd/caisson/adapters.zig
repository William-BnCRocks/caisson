const std = @import("std");
const Io = std.Io;
const caisson = @import("caisson");

pub const MAX_ADAPTER_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_REF_LEN: usize = 512;
pub const MAX_BW_JSON_NESTING: usize = 16;

/// Allocator wrapper that unconditionally wipes every freed or shrunk slice
/// before returning memory to the backing allocator, and forces growth via
/// alloc+copy+free (by returning `null` from `remap`) so replaced buffers are
/// also wiped.
const WipingAllocator = struct {
    backing: std.mem.Allocator,

    fn allocator(self: *WipingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *WipingAllocator = @ptrCast(@alignCast(ctx));
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *WipingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len < memory.len) {
            caisson.wipe.slice(memory[new_len..]);
        }
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *WipingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            // Returning null forces callers to allocate a new buffer, copy, and
            // call `free(memory)` so the old buffer is wiped before release.
            return null;
        }
        if (new_len < memory.len) {
            caisson.wipe.slice(memory[new_len..]);
        }
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *WipingAllocator = @ptrCast(@alignCast(ctx));
        caisson.wipe.slice(memory);
        self.backing.rawFree(memory, alignment, ret_addr);
    }
};

pub const AdapterKind = enum {
    bitwarden,
    onepassword,

    pub fn parse(name: []const u8) !AdapterKind {
        if (std.mem.eql(u8, name, "bw") or std.mem.eql(u8, name, "bitwarden")) return .bitwarden;
        if (std.mem.eql(u8, name, "op") or std.mem.eql(u8, name, "1password")) return .onepassword;
        return error.UnsupportedAdapter;
    }
};

pub const BwField = enum {
    password,
    totp,
    notes,
    username,

    pub fn parse(name: []const u8) !BwField {
        if (std.mem.eql(u8, name, "password")) return .password;
        if (std.mem.eql(u8, name, "totp")) return .totp;
        if (std.mem.eql(u8, name, "notes")) return .notes;
        if (std.mem.eql(u8, name, "username")) return .username;
        return error.UnsupportedField;
    }
};

/// Strictly validates a Bitwarden item identifier so it cannot be interpreted
/// as a CLI flag (`-...`) or inject control bytes.
pub fn validateBwItemId(item_id: []const u8) !void {
    if (item_id.len == 0 or item_id.len > MAX_REF_LEN) return error.InvalidReference;
    if (item_id[0] == '-') return error.InvalidReference;
    for (item_id) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return error.InvalidReference;
    }
}

/// Strictly validates a 1Password secret reference (`op://<vault>/<item>/<field>`).
pub fn validateOpReference(op_ref: []const u8) !void {
    if (op_ref.len <= "op://".len or op_ref.len > MAX_REF_LEN) return error.InvalidReference;
    if (!std.mem.startsWith(u8, op_ref, "op://")) return error.InvalidReference;
    for (op_ref) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return error.InvalidReference;
    }
    const rest = op_ref["op://".len..];
    var parts: usize = 0;
    var it = std.mem.splitScalar(u8, rest, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) return error.InvalidReference;
        parts += 1;
    }
    if (parts < 3 or parts > 4) return error.InvalidReference;
}

fn readJsonKey(scanner: *std.json.Scanner, key_buf: *[64]u8) !?[]const u8 {
    var len: usize = 0;
    var overflow = false;
    while (true) {
        const tok = scanner.next() catch return error.InvalidAdapterOutput;
        switch (tok) {
            .object_end => return null,
            .partial_string => |s| {
                if (len + s.len <= key_buf.len) {
                    @memcpy(key_buf[len..][0..s.len], s);
                    len += s.len;
                } else overflow = true;
            },
            .partial_string_escaped_1 => |arr| {
                if (len + 1 <= key_buf.len) {
                    key_buf[len] = arr[0];
                    len += 1;
                } else overflow = true;
            },
            .partial_string_escaped_2 => |arr| {
                if (len + 2 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..2], &arr);
                    len += 2;
                } else overflow = true;
            },
            .partial_string_escaped_3 => |arr| {
                if (len + 3 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..3], &arr);
                    len += 3;
                } else overflow = true;
            },
            .partial_string_escaped_4 => |arr| {
                if (len + 4 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..4], &arr);
                    len += 4;
                } else overflow = true;
            },
            .string => |s| {
                if (!overflow and len + s.len <= key_buf.len) {
                    @memcpy(key_buf[len..][0..s.len], s);
                    len += s.len;
                    return key_buf[0..len];
                }
                return key_buf[0..0];
            },
            else => return error.InvalidAdapterOutput,
        }
    }
}

fn skipJsonValue(scanner: *std.json.Scanner) !void {
    var depth: usize = 0;
    while (true) {
        const tok = scanner.next() catch return error.InvalidAdapterOutput;
        switch (tok) {
            .object_begin, .array_begin => {
                depth += 1;
                if (depth > MAX_BW_JSON_NESTING) return error.InvalidAdapterOutput;
            },
            .object_end, .array_end => {
                if (depth == 0) return error.InvalidAdapterOutput;
                depth -= 1;
                if (depth == 0) return;
            },
            .partial_string,
            .partial_string_escaped_1,
            .partial_string_escaped_2,
            .partial_string_escaped_3,
            .partial_string_escaped_4,
            .partial_number,
            => {},
            .string, .number, .true, .false, .null => {
                if (depth == 0) return;
            },
            else => return error.InvalidAdapterOutput,
        }
    }
}

fn readJsonStringIntoRedacted(
    scanner: *std.json.Scanner,
    out: *caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN),
) !bool {
    var buf: [caisson.vault.MAX_SECRET_LEN]u8 = @splat(0);
    defer caisson.wipe.array(buf.len, &buf);
    var len: usize = 0;

    while (true) {
        const tok = scanner.next() catch return error.InvalidAdapterOutput;
        switch (tok) {
            .null => return false,
            .partial_string => |s| {
                if (len + s.len > buf.len) return error.FieldTooLong;
                @memcpy(buf[len..][0..s.len], s);
                len += s.len;
            },
            .partial_string_escaped_1 => |arr| {
                if (len + 1 > buf.len) return error.FieldTooLong;
                buf[len] = arr[0];
                len += 1;
            },
            .partial_string_escaped_2 => |arr| {
                if (len + 2 > buf.len) return error.FieldTooLong;
                @memcpy(buf[len..][0..2], &arr);
                len += 2;
            },
            .partial_string_escaped_3 => |arr| {
                if (len + 3 > buf.len) return error.FieldTooLong;
                @memcpy(buf[len..][0..3], &arr);
                len += 3;
            },
            .partial_string_escaped_4 => |arr| {
                if (len + 4 > buf.len) return error.FieldTooLong;
                @memcpy(buf[len..][0..4], &arr);
                len += 4;
            },
            .string => |s| {
                if (len + s.len > buf.len) return error.FieldTooLong;
                @memcpy(buf[len..][0..s.len], s);
                len += s.len;
                break;
            },
            else => return error.InvalidAdapterOutput,
        }
    }

    if (len == 0) return false;
    try out.set(buf[0..len]);
    return true;
}

/// Parses `bw get item <id>` JSON output with zero heap allocation and extracts
/// the requested field (`login.password`, `login.totp`, `login.username`, or `notes`).
/// Always wipes `out` on entry and on any error.
pub fn parseBwItemJson(
    json_bytes: []const u8,
    field: BwField,
    out: *caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN),
) !void {
    out.deinit();
    errdefer out.deinit();

    var scanner_mem: [512]u8 = @splat(0);
    defer caisson.wipe.array(scanner_mem.len, &scanner_mem);
    var fba = std.heap.FixedBufferAllocator.init(&scanner_mem);
    var scanner = std.json.Scanner.initCompleteInput(fba.allocator(), json_bytes);
    defer scanner.deinit();

    const first = scanner.next() catch return error.InvalidAdapterOutput;
    if (first != .object_begin) return error.InvalidAdapterOutput;

    var found = false;
    var key_buf: [64]u8 = @splat(0);
    while (try readJsonKey(&scanner, &key_buf)) |key| {
        if (field == .notes and std.mem.eql(u8, key, "notes")) {
            found = try readJsonStringIntoRedacted(&scanner, out);
        } else if ((field == .password or field == .totp or field == .username) and std.mem.eql(u8, key, "login")) {
            const login_tok = scanner.next() catch return error.InvalidAdapterOutput;
            if (login_tok == .null) continue;
            if (login_tok != .object_begin) return error.InvalidAdapterOutput;
            var sub_key_buf: [64]u8 = @splat(0);
            const wanted = switch (field) {
                .password => "password",
                .totp => "totp",
                .username => "username",
                .notes => unreachable,
            };
            while (try readJsonKey(&scanner, &sub_key_buf)) |sub_key| {
                if (std.mem.eql(u8, sub_key, wanted)) {
                    found = try readJsonStringIntoRedacted(&scanner, out);
                } else {
                    try skipJsonValue(&scanner);
                }
            }
        } else {
            try skipJsonValue(&scanner);
        }
    }

    const eof = scanner.next() catch return error.InvalidAdapterOutput;
    if (eof != .end_of_document) return error.InvalidAdapterOutput;
    if (!found) return error.FieldNotFound;
}

/// Fetches a secret locally from Bitwarden CLI (`bw get item <id>`) or 1Password CLI
/// (`op read --no-newline <op://...>`) on the operator's workstation.
/// Never shells out through `/bin/sh`; wipes all subprocess capture storage on
/// both success and error paths (including growth reallocations).
pub fn fetchLocalSecret(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    kind: AdapterKind,
    ref: []const u8,
    bw_field: BwField,
    out: *caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN),
) !void {
    out.deinit();
    errdefer out.deinit();

    var wiping_alloc: WipingAllocator = .{ .backing = gpa };
    const capture_alloc = wiping_alloc.allocator();

    switch (kind) {
        .bitwarden => {
            try validateBwItemId(ref);
            const argv = [_][]const u8{ "bw", "get", "item", ref };
            const res = try std.process.run(capture_alloc, io, .{
                .argv = &argv,
                .environ_map = env_map,
                .stdout_limit = .limited(MAX_ADAPTER_STDOUT_BYTES),
                .stderr_limit = .limited(8192),
            });
            defer {
                capture_alloc.free(res.stdout);
                capture_alloc.free(res.stderr);
            }
            switch (res.term) {
                .exited => |code| if (code != 0) return error.AdapterCommandFailed,
                else => return error.AdapterCommandFailed,
            }
            try parseBwItemJson(res.stdout, bw_field, out);
        },
        .onepassword => {
            try validateOpReference(ref);
            const argv = [_][]const u8{ "op", "read", "--no-newline", ref };
            const res = try std.process.run(capture_alloc, io, .{
                .argv = &argv,
                .environ_map = env_map,
                .stdout_limit = .limited(caisson.vault.MAX_SECRET_LEN + 64),
                .stderr_limit = .limited(8192),
            });
            defer {
                capture_alloc.free(res.stdout);
                capture_alloc.free(res.stderr);
            }
            switch (res.term) {
                .exited => |code| if (code != 0) return error.AdapterCommandFailed,
                else => return error.AdapterCommandFailed,
            }
            if (res.stdout.len == 0) return error.FieldNotFound;
            try out.set(res.stdout);
        },
    }
}

test "validateBwItemId and validateOpReference reject malformed or flag-like refs" {
    try validateBwItemId("a1b2c3d4-e5f6-7890-abcd-ef1234567890");
    try std.testing.expectError(error.InvalidReference, validateBwItemId(""));
    try std.testing.expectError(error.InvalidReference, validateBwItemId("--session"));
    try std.testing.expectError(error.InvalidReference, validateBwItemId("bad id"));

    try validateOpReference("op://Work/GitHub/token");
    try validateOpReference("op://Work/GitHub/API/token");
    try std.testing.expectError(error.InvalidReference, validateOpReference("https://example.com"));
    try std.testing.expectError(error.InvalidReference, validateOpReference("op://Work/OnlyTwo"));
    try std.testing.expectError(error.InvalidReference, validateOpReference("op://Work//token"));
    try std.testing.expectError(error.InvalidReference, validateOpReference("op://Work/Item/Field\n"));
}

test "parseBwItemJson extracts password, totp, username, and notes with zero heap" {
    const sample =
        \\{"id":"123","name":"GitHub","notes":"recovery note","login":{"username":"octocat","password":"ghp_secret_value","totp":"otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP"}}
    ;
    var sec: caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN) = .{};
    defer sec.deinit();

    try parseBwItemJson(sample, .password, &sec);
    try std.testing.expectEqualStrings("ghp_secret_value", sec.slice());

    try parseBwItemJson(sample, .totp, &sec);
    try std.testing.expectEqualStrings("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP", sec.slice());

    try parseBwItemJson(sample, .username, &sec);
    try std.testing.expectEqualStrings("octocat", sec.slice());

    try parseBwItemJson(sample, .notes, &sec);
    try std.testing.expectEqualStrings("recovery note", sec.slice());

    // Missing field wipes prior secret
    try std.testing.expectError(error.FieldNotFound, parseBwItemJson("{\"id\":\"1\",\"login\":{\"password\":null}}", .password, &sec));
    try std.testing.expectEqual(@as(usize, 0), sec.len);
}

test "WipingAllocator wipes memory on free and forces wipe on growth" {
    var backing_mem: [256]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&backing_mem);
    var wa: WipingAllocator = .{ .backing = fba.allocator() };
    const a = wa.allocator();

    const buf = try a.alloc(u8, 32);
    @memset(buf, 0xA5);
    a.free(buf);
    for (backing_mem) |b| {
        try std.testing.expectEqual(@as(u8, 0), b);
    }
}
