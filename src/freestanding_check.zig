const std = @import("std");
const caisson = @import("caisson");

/// Recursively forces semantic analysis of every public declaration in `T`,
/// independent of `builtin.is_test`, so freestanding compilation fails if any
/// reachable kernel declaration pulls in OS-only APIs.
fn forceRefAllDecls(comptime T: type) void {
    switch (@typeInfo(T)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => {},
        else => return,
    }
    inline for (std.meta.declarations(T)) |decl_name| {
        const val = @field(T, decl_name);
        if (@TypeOf(val) == type) {
            forceRefAllDecls(val);
        } else {
            _ = &val;
        }
    }
}

export fn caisson_freestanding_anchor() usize {
    comptime {
        @setEvalBranchQuota(10_000);
        forceRefAllDecls(caisson);
    }
    return caisson.versionSlice().len;
}
