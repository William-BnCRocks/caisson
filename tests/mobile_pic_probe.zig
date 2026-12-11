const std = @import("std");
const caisson = @import("caisson");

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

export fn caisson_mobile_pic_anchor() usize {
    comptime {
        @setEvalBranchQuota(10_000);
        forceRefAllDecls(caisson);
    }
    return caisson.versionSlice().len;
}

export fn caisson_mobile_pic_bundle_digest(
    sealed_ptr: [*]const u8,
    sealed_len: usize,
    out: *[caisson.limits.ENVELOPE_DIGEST_LEN]u8,
) void {
    out.* = caisson.bundleDigest(sealed_ptr[0..sealed_len]);
}

export fn caisson_mobile_pic_recipient_fp(
    pk: *const [caisson.limits.XWING_PUBLIC_KEY_LEN]u8,
    out: *[caisson.limits.ENVELOPE_DIGEST_LEN]u8,
) i32 {
    out.* = caisson.recipientFingerprint(.{ .mlkem768_x25519 = pk.* }) catch return -1;
    return 0;
}

export fn caisson_mobile_pic_max_cipher_len(plain_len: usize, chunk_size: usize) usize {
    return caisson.stream.maxCipherLen(plain_len, chunk_size) catch 0;
}

export fn caisson_mobile_pic_seal_unseal(
    seed: *const [caisson.limits.XWING_SECRET_KEY_LEN]u8,
    file_key_raw: *const [caisson.limits.FILE_KEY_LEN]u8,
    payload_nonce: *const [caisson.limits.STREAM_NONCE_LEN]u8,
    encaps_seed_raw: *const [caisson.limits.ENCAPS_SEED_LEN]u8,
    plain_ptr: [*]const u8,
    plain_len: usize,
    out_ptr: [*]u8,
    out_cap: usize,
) i32 {
    if (plain_len > 64 or out_cap < plain_len) return -1;

    var redacted: caisson.vault.RedactedBuffer(64) = .{};
    defer redacted.deinit();
    redacted.set(plain_ptr[0..plain_len]) catch return -2;

    var sk: caisson.wipe.Secret(caisson.limits.XWING_SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    sk.copyFrom(seed);

    var pk: [caisson.limits.XWING_PUBLIC_KEY_LEN]u8 = undefined;
    caisson.hpke.XWing.derivePublicKey(&sk, &pk) catch return -3;

    var file_key: caisson.wipe.Secret(caisson.limits.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(file_key_raw);

    var encaps_seeds = [_]caisson.wipe.Secret(caisson.limits.ENCAPS_SEED_LEN){.empty};
    defer encaps_seeds[0].deinit();
    encaps_seeds[0].copyFrom(encaps_seed_raw);

    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    const aad: caisson.BundleAad = .{ .app_id = "caisson-mobile-pic", .bundle_version = 1 };

    var seal_scratch: [256]u8 = undefined;
    var sealed_buf: [4096]u8 = undefined;
    const sealed = caisson.sealForRecipients(
        &recipients,
        aad,
        redacted.slice(),
        &file_key,
        payload_nonce,
        &encaps_seeds,
        &seal_scratch,
        &sealed_buf,
    ) catch return -4;

    var unseal_scratch: [256]u8 = undefined;
    const opened = caisson.unsealForRecipient(
        sealed,
        aad,
        &sk,
        .{},
        &unseal_scratch,
        out_ptr[0..out_cap],
    ) catch return -5;

    return if (opened.len == plain_len) @intCast(opened.len) else -6;
}
