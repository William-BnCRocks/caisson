const std = @import("std");

/// Explicitly zeroes every byte in `buf` using a compiler-barriered wipe.
pub fn slice(buf: []u8) void {
    if (buf.len == 0) return;
    std.crypto.secureZero(u8, buf);
}

/// Explicitly zeroes a fixed-size byte array.
pub fn array(comptime N: usize, buf: *[N]u8) void {
    if (N == 0) return;
    std.crypto.secureZero(u8, buf);
}

/// Returns true at comptime if `T` is or contains any pointer or slice,
/// recursively traversing optionals, arrays, vectors, structs, unions, and error unions.
pub fn containsPointer(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => true,
        .optional => |o| containsPointer(o.child),
        .array => |a| containsPointer(a.child),
        .vector => |v| containsPointer(v.child),
        .error_union => |eu| containsPointer(eu.payload),
        .@"struct" => |s| blk: {
            inline for (s.field_types) |field_type| {
                if (containsPointer(field_type)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |u| blk: {
            inline for (u.field_types) |field_type| {
                if (containsPointer(field_type)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

/// Explicitly zeroes the underlying byte representation of a fixed-size value.
/// Recursively rejects pointer- and slice-bearing types at comptime so callers
/// cannot zero a slice header while leaving its backing secret buffer intact.
pub fn value(comptime T: type, ptr: *T) void {
    comptime {
        if (containsPointer(T)) {
            @compileError("wipe.value rejects pointer- or slice-bearing types; wipe backing buffers with wipe.slice first");
        }
    }
    if (@sizeOf(T) == 0) return;
    std.crypto.secureZero(u8, std.mem.asBytes(ptr));
}

/// Constant-time check that every byte in `buf` is zero.
pub fn isAllZero(buf: []const u8) bool {
    var acc: u8 = 0;
    for (buf) |b| {
        acc |= b;
    }
    return @as(bool, @bitCast(@as(u1, @truncate((@as(u9, acc) -% 1) >> 8))));
}

/// Fixed-size secret buffer with in-place pointer-based initialization (no
/// by-value stack copies), explicit `deinit` zeroization, constant-time
/// equality, and redacted formatting for both `{f}` and generic `{}`/`{any}`.
pub fn Secret(comptime N: usize) type {
    return struct {
        const Self = @This();

        // Untagged auto-layout union prevents Zig's generic `{}` / `{any}`
        // formatter from printing raw secret bytes.
        const Storage = union {
            bytes: [N]u8,
        };

        pub const len = N;
        pub const empty: Self = .{ .storage = .{ .bytes = @splat(0) } };

        storage: Storage,

        pub fn initZero(self: *Self) void {
            array(N, &self.storage.bytes);
        }

        pub fn copyFrom(self: *Self, src: *const [N]u8) void {
            @memcpy(&self.storage.bytes, src);
        }

        pub fn copyFromSlice(self: *Self, src: []const u8) error{InvalidLength}!void {
            if (src.len != N) return error.InvalidLength;
            @memcpy(&self.storage.bytes, src);
        }

        pub fn asSlice(self: *const Self) []const u8 {
            return &self.storage.bytes;
        }

        pub fn asMutSlice(self: *Self) []u8 {
            return &self.storage.bytes;
        }

        pub fn deinit(self: *Self) void {
            array(N, &self.storage.bytes);
        }

        pub fn eql(self: *const Self, other: *const Self) bool {
            var acc: u8 = 0;
            for (self.asSlice(), other.asSlice()) |x, y| {
                acc |= x ^ y;
            }
            return @as(bool, @bitCast(@as(u1, @truncate((@as(u9, acc) -% 1) >> 8))));
        }

        pub fn format(self: *const Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            _ = self;
            try writer.writeAll("<redacted>");
        }
    };
}

test "slice and array zero all bytes including empty buffers" {
    var empty_buf: [0]u8 = .{};
    slice(&empty_buf);
    array(0, &empty_buf);
    try std.testing.expect(isAllZero(&empty_buf));

    var buf = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x42 };
    try std.testing.expect(!isAllZero(&buf));
    slice(&buf);
    try std.testing.expect(isAllZero(&buf));

    var fixed: [32]u8 = @splat(0xaa);
    array(32, &fixed);
    try std.testing.expect(isAllZero(&fixed));
}

test "value zeroes struct storage and containsPointer rejects nested pointers" {
    const KeyMaterial = struct {
        key: [16]u8,
        nonce: [12]u8,
        counter: u64,
    };
    comptime {
        std.debug.assert(!containsPointer(KeyMaterial));
        std.debug.assert(containsPointer([]u8));
        std.debug.assert(containsPointer(?[]u8));
        std.debug.assert(containsPointer(struct { buf: []u8, len: usize }));
        std.debug.assert(containsPointer(union { ptr: *u8, tag: u8 }));
        std.debug.assert(containsPointer([2][]const u8));
        std.debug.assert(containsPointer(anyerror![]u8));
    }

    var km: KeyMaterial = .{
        .key = @splat(0x11),
        .nonce = @splat(0x22),
        .counter = 0x0102_0304_0506_0708,
    };
    value(KeyMaterial, &km);
    try std.testing.expect(isAllZero(std.mem.asBytes(&km)));
}

test "Secret in-place lifecycle, constant-time equality, and redacted formatting" {
    const Key32 = Secret(32);

    const raw: [32]u8 = @splat(0x5a);
    var a: Key32 = .empty;
    defer a.deinit();
    try a.copyFromSlice(&raw);

    var b: Key32 = .empty;
    defer b.deinit();
    b.copyFrom(&raw);

    var c: Key32 = .empty;
    defer c.deinit();

    try std.testing.expect(a.eql(&b));
    try std.testing.expect(!a.eql(&c));
    try std.testing.expectError(error.InvalidLength, c.copyFromSlice("short"));

    var fmt_buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("<redacted>", try std.fmt.bufPrint(&fmt_buf, "{f}", .{&a}));

    // Generic `{any}` formatting must never expose plaintext bytes.
    const small_raw = [_]u8{ 65, 66, 67, 68 };
    var small: Secret(4) = .empty;
    defer small.deinit();
    small.copyFrom(&small_raw);

    const any_rendered = try std.fmt.bufPrint(&fmt_buf, "{any}", .{small});
    try std.testing.expect(std.mem.indexOf(u8, any_rendered, "65") == null);
    try std.testing.expect(std.mem.indexOf(u8, any_rendered, "66") == null);
    try std.testing.expect(std.mem.indexOf(u8, any_rendered, "67") == null);
    try std.testing.expect(std.mem.indexOf(u8, any_rendered, "68") == null);

    a.deinit();
    b.deinit();
    c.deinit();
    small.deinit();
    try std.testing.expect(isAllZero(a.asSlice()));
    try std.testing.expect(isAllZero(b.asSlice()));
    try std.testing.expect(isAllZero(c.asSlice()));
    try std.testing.expect(isAllZero(small.asSlice()));
}
