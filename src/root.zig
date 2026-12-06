const std = @import("std");

pub const bech32 = @import("bech32.zig");
pub const wipe = @import("wipe.zig");

pub const version = "0.1.0-dev";

pub fn versionSlice() []const u8 {
    return version;
}

test "version string is non-empty" {
    try std.testing.expect(versionSlice().len > 0);
}

test {
    _ = bech32;
    _ = wipe;
}
