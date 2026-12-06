const std = @import("std");
const caisson = @import("caisson");

const CONSUMER_STACK_BYTES = 1024 * 1024;

fn runUnderConsumerStack() void {
    const v = caisson.versionSlice();
    if (v.len == 0) @panic("empty caisson version");

    var secret = caisson.wipe.Secret(32).init(@splat(0xa5));
    if (caisson.wipe.isAllZero(secret.asSlice())) @panic("expected non-zero secret");
    secret.deinit();
    if (!caisson.wipe.isAllZero(secret.asSlice())) @panic("secret not wiped");
}

pub fn main() !void {
    const thread = try std.Thread.spawn(.{
        .stack_size = CONSUMER_STACK_BYTES,
    }, runUnderConsumerStack, .{});
    thread.join();
}
