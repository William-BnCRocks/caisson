const std = @import("std");
const caisson_build = @import("caisson");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const caisson_dep = b.dependency("caisson", .{
        .target = target,
        .optimize = optimize,
    });
    const caisson_client_mod = caisson_build.createClientModule(b, caisson_dep, .{});
    const caisson_client_mod_again = caisson_build.createClientModule(b, caisson_dep, .{});
    std.debug.assert(caisson_client_mod == caisson_client_mod_again);
    std.debug.assert(caisson_client_mod == caisson_dep.module("caisson_client"));

    const exe = b.addExecutable(.{
        .name = "consumer_smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "caisson", .module = caisson_dep.module("caisson") },
                .{ .name = "caisson_client", .module = caisson_client_mod },
            },
        }),
    });

    const run_cmd = b.addRunArtifact(exe);
    const run_step = b.step("run", "Run consumer smoke test");
    run_step.dependOn(&run_cmd.step);
}
