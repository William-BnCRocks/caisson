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

    // Exercise X-Wing HPKE Base-mode seal/open under the 1 MiB stack ceiling.
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    caisson.hpke.XWing.derivePublicKey(&secret, &pk) catch @panic("XWing derivePublicKey failed");

    const enc_seed_raw: [caisson.hpke.XWing.ENCAPS_SEED_LEN]u8 = @splat(0x5a);
    var enc_seed: caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    enc_seed.copyFrom(&enc_seed_raw);

    const file_key: [16]u8 = @splat(0x42);
    var enc: [caisson.hpke.XWing.ENC_LEN]u8 = undefined;
    var ct_buf: [file_key.len + caisson.hpke.TAG_LEN]u8 = undefined;
    const ct = caisson.hpke.XWing.sealBaseDeterministic(
        &pk,
        "age-encryption.org/mlkem768x25519",
        "",
        &file_key,
        &enc_seed,
        &enc,
        &ct_buf,
    ) catch @panic("XWing sealBaseDeterministic failed");

    var pt_out: [file_key.len]u8 = undefined;
    defer caisson.wipe.slice(&pt_out);
    const opened = caisson.hpke.XWing.openBase(
        &enc,
        &secret,
        "age-encryption.org/mlkem768x25519",
        "",
        ct,
        &pt_out,
    ) catch @panic("XWing openBase failed");
    if (!std.mem.eql(u8, &file_key, opened)) @panic("XWing round-trip mismatch");

    secret.deinit();
    if (!caisson.wipe.isAllZero(secret.asSlice())) @panic("secret not wiped");
}

pub fn main() !void {
    const thread = try std.Thread.spawn(.{
        .stack_size = CONSUMER_STACK_BYTES,
    }, runUnderConsumerStack, .{});
    thread.join();
}
