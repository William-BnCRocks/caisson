const std = @import("std");
const caisson = @import("caisson");

const CONSUMER_STACK_BYTES = 1024 * 1024;

fn runUnderConsumerStack() void {
    const v = caisson.versionSlice();
    if (v.len == 0) @panic("empty caisson version");

    const raw: [32]u8 = @splat(0xa5);
    var secret: caisson.wipe.Secret(32) = .empty;
    defer secret.deinit();
    secret.copyFrom(&raw);
    if (caisson.wipe.isAllZero(secret.asSlice())) @panic("expected non-zero secret");

    var encoded_buf: [128]u8 = undefined;
    defer caisson.wipe.slice(&encoded_buf);
    const id_str = caisson.bech32.encodePqIdentity(&secret, &encoded_buf) catch @panic("encodePqIdentity failed");

    var decoded: caisson.wipe.Secret(32) = .empty;
    defer decoded.deinit();
    caisson.bech32.decodePqIdentity(id_str, &decoded) catch @panic("decodePqIdentity failed");
    if (!secret.eql(&decoded)) @panic("bech32 identity round-trip mismatch");

    secret.deinit();
    if (!caisson.wipe.isAllZero(secret.asSlice())) @panic("secret not wiped");
}

pub fn main() !void {
    const thread = try std.Thread.spawn(.{
        .stack_size = CONSUMER_STACK_BYTES,
    }, runUnderConsumerStack, .{});
    thread.join();
}
