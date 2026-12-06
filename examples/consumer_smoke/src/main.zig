const std = @import("std");
const caisson = @import("caisson");

const CONSUMER_STACK_BYTES = 1024 * 1024;

fn runUnderConsumerStack() void {
    const v = caisson.versionSlice();
    if (v.len == 0) @panic("empty caisson version");
}

pub fn main() !void {
    const thread = try std.Thread.spawn(.{
        .stack_size = CONSUMER_STACK_BYTES,
    }, runUnderConsumerStack, .{});
    thread.join();
}
