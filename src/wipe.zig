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

/// Explicitly zeroes the underlying byte representation of a fixed-size value.
/// Rejects pointer and slice types at comptime so callers cannot accidentally
/// zero a slice header instead of its backing secret buffer.
pub fn value(comptime T: type, ptr: *T) void {
    if (@typeInfo(T) == .pointer) {
        @compileError("wipe.value expects a non-pointer value *T; use wipe.slice or wipe.array for buffers");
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
    return acc == 0;
}

/// Fixed-size secret buffer with explicit `deinit` zeroization, constant-time
/// equality, and redacted formatting.
pub fn Secret(comptime N: usize) type {
    return struct {
        const Self = @This();

        pub const len = N;

        bytes: [N]u8,

        pub fn zero() Self {
            return .{ .bytes = @splat(0) };
        }

        pub fn init(src: [N]u8) Self {
            return .{ .bytes = src };
        }

        pub fn fromSlice(src: []const u8) error{InvalidLength}!Self {
            if (src.len != N) return error.InvalidLength;
            var out: Self = undefined;
            @memcpy(&out.bytes, src);
            return out;
        }

        pub fn asSlice(self: *const Self) []const u8 {
            return &self.bytes;
        }

        pub fn asMutSlice(self: *Self) []u8 {
            return &self.bytes;
        }

        pub fn deinit(self: *Self) void {
            array(N, &self.bytes);
        }

        pub fn eql(self: *const Self, other: *const Self) bool {
            if (N == 0) return true;
            return std.crypto.timing_safe.eql([N]u8, self.bytes, other.bytes);
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            _ = self;
            try writer.writeAll("<redacted>");
        }
    };
}

test "slice and array zero all bytes including empty buffers" {
    var empty: [0]u8 = .{};
    slice(&empty);
    array(0, &empty);
    try std.testing.expect(isAllZero(&empty));

    var buf = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x42 };
    try std.testing.expect(!isAllZero(&buf));
    slice(&buf);
    try std.testing.expect(isAllZero(&buf));

    var fixed: [32]u8 = @splat(0xaa);
    array(32, &fixed);
    try std.testing.expect(isAllZero(&fixed));
}

test "value zeroes struct storage" {
    const KeyMaterial = struct {
        key: [16]u8,
        nonce: [12]u8,
        counter: u64,
    };
    var km: KeyMaterial = .{
        .key = @splat(0x11),
        .nonce = @splat(0x22),
        .counter = 0x0102_0304_0506_0708,
    };
    value(KeyMaterial, &km);
    try std.testing.expect(isAllZero(std.mem.asBytes(&km)));
}

test "Secret lifecycle, constant-time equality, and redacted format" {
    const Key32 = Secret(32);

    const raw: [32]u8 = @splat(0x5a);
    var a = try Key32.fromSlice(&raw);
    var b = Key32.init(@splat(0x5a));
    var c = Key32.zero();

    try std.testing.expect(a.eql(&b));
    try std.testing.expect(!a.eql(&c));
    try std.testing.expectError(error.InvalidLength, Key32.fromSlice("short"));

    var fmt_buf: [64]u8 = undefined;
    const rendered = try std.fmt.bufPrint(&fmt_buf, "{f}", .{a});
    try std.testing.expectEqualStrings("<redacted>", rendered);

    a.deinit();
    b.deinit();
    c.deinit();
    try std.testing.expect(isAllZero(a.asSlice()));
    try std.testing.expect(isAllZero(b.asSlice()));
    try std.testing.expect(isAllZero(c.asSlice()));
}
