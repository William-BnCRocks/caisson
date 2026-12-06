const std = @import("std");
const caisson = @import("caisson");

export fn caisson_freestanding_anchor() usize {
    comptime {
        std.testing.refAllDecls(caisson);
    }
    return caisson.versionSlice().len;
}
