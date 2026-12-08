const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");

pub const ENVELOPE_MAGIC = "CSB1";
pub const ENVELOPE_VERSION: u8 = 1;
pub const DIGEST_LEN: usize = 32;
pub const MAX_APP_ID_LEN: usize = 128;
pub const ENVELOPE_HEADER_LEN: usize = 4 + 1 + 3 + DIGEST_LEN; // 40 bytes

pub const Error = error{
    InvalidAppId,
    InvalidFormat,
    UnsupportedVersion,
    AadMismatch,
    BundleRevoked,
    RecipientRetired,
    BundleVersionRolledBack,
    ReusedFileKey,
    NoRecipients,
    TooManyRecipients,
    DuplicateRecipient,
    InvalidRecipient,
    UnsupportedRecipient,
    SeedCountMismatch,
    OutputTooSmall,
    OverlappingBuffers,
    AuthenticationFailed,
    SealFailed,
    UnsealFailed,
    EntropyFailed,
};

/// Explicit authenticated associated data bound into every sealed blind blob.
pub const BundleAad = struct {
    app_id: []const u8,
    bundle_version: u64,
};

/// Fail-closed revocation and rotation policy checked *before* ML-KEM-768 decapsulation.
pub const RevocationPolicy = struct {
    revoked_bundle_digests: []const [DIGEST_LEN]u8 = &.{},
    retired_recipient_fingerprints: []const [DIGEST_LEN]u8 = &.{},
    min_bundle_version: u64 = 0,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn hasSealCallerOverlap(
    plain_scratch: []const u8,
    out_buf: []const u8,
    plaintext: []const u8,
    app_id: []const u8,
    rec_bytes: []const u8,
) bool {
    return slicesOverlap(plain_scratch, plaintext) or
        slicesOverlap(plain_scratch, app_id) or
        slicesOverlap(plain_scratch, rec_bytes) or
        slicesOverlap(plain_scratch, out_buf) or
        slicesOverlap(out_buf, plaintext) or
        slicesOverlap(out_buf, app_id) or
        slicesOverlap(out_buf, rec_bytes);
}

fn hasRekeyCallerOverlap(
    plain_scratch: []const u8,
    out_buf: []const u8,
    existing_blob: []const u8,
    existing_app_id: []const u8,
    new_app_id: []const u8,
    sk_bytes: []const u8,
    rec_bytes: []const u8,
    rev_bytes: []const u8,
    ret_bytes: []const u8,
) bool {
    return slicesOverlap(plain_scratch, existing_blob) or
        slicesOverlap(plain_scratch, existing_app_id) or
        slicesOverlap(plain_scratch, new_app_id) or
        slicesOverlap(plain_scratch, sk_bytes) or
        slicesOverlap(plain_scratch, rec_bytes) or
        slicesOverlap(plain_scratch, rev_bytes) or
        slicesOverlap(plain_scratch, ret_bytes) or
        slicesOverlap(plain_scratch, out_buf) or
        slicesOverlap(out_buf, existing_blob) or
        slicesOverlap(out_buf, existing_app_id) or
        slicesOverlap(out_buf, new_app_id) or
        slicesOverlap(out_buf, sk_bytes) or
        slicesOverlap(out_buf, rec_bytes) or
        slicesOverlap(out_buf, rev_bytes) or
        slicesOverlap(out_buf, ret_bytes);
}

pub fn isValidAppId(app_id: []const u8) bool {
    if (app_id.len == 0 or app_id.len > MAX_APP_ID_LEN) return false;
    for (app_id) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '-' or c == '_' or c == '.' or c == ':' or c == '/';
        if (!ok) return false;
    }
    return true;
}

/// Validates that an X-Wing (`MLKEM768-X25519`) public key has a canonical ML-KEM-768
/// encapsulation key and a canonical, non-low-order Curve25519 public key encoding
/// (`bit 255 == 0` and integer value `< 2^255 - 19`).
fn validateXWingPublicKey(pk: *const [hpke.XWing.PUBLIC_KEY_LEN]u8) Error!void {
    const mlkem_len = std.crypto.kem.ml_kem.MLKem768.PublicKey.encoded_length;
    comptime std.debug.assert(mlkem_len + std.crypto.dh.X25519.public_length == hpke.XWing.PUBLIC_KEY_LEN);

    _ = std.crypto.kem.ml_kem.MLKem768.PublicKey.fromBytes(pk[0..mlkem_len]) catch {
        return error.InvalidRecipient;
    };

    const x25519_pk = pk[mlkem_len..][0..std.crypto.dh.X25519.public_length];
    if ((x25519_pk[31] & 0x80) != 0) return error.InvalidRecipient;

    // Reject non-canonical field elements in [2^255 - 19, 2^255 - 1].
    if (x25519_pk[31] == 0x7f) {
        var all_ff = true;
        for (x25519_pk[1..31]) |b| {
            if (b != 0xff) {
                all_ff = false;
                break;
            }
        }
        if (all_ff and x25519_pk[0] >= 0xed) return error.InvalidRecipient;
    }

    // Reject all-zero and small-order X25519 points.
    const probe_scalar: [std.crypto.dh.X25519.secret_length]u8 = .{
        0x08, 0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0x40,
    };
    _ = std.crypto.dh.X25519.scalarmult(probe_scalar, x25519_pk.*) catch {
        return error.InvalidRecipient;
    };
}

/// Computes the canonical 32-byte SHA-256 digest of a sealed bundle blob.
pub fn bundleDigest(sealed_blob: []const u8) [DIGEST_LEN]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("caisson-bundle-digest-v1\x00");
    h.update(sealed_blob);
    var out: [DIGEST_LEN]u8 = undefined;
    h.final(&out);
    return out;
}

/// Computes the canonical 32-byte SHA-256 fingerprint of a validated X-Wing recipient public key.
pub fn recipientFingerprint(recipient: bundle.Recipient) Error![DIGEST_LEN]u8 {
    switch (recipient) {
        .mlkem768_x25519 => |pk| {
            try validateXWingPublicKey(&pk);
            var h = std.crypto.hash.sha2.Sha256.init(.{});
            h.update("caisson-recipient-fp-v1\x00xwing\x00");
            h.update(&pk);
            var out: [DIGEST_LEN]u8 = undefined;
            h.final(&out);
            return out;
        },
        .mlkem768_p256_tag => return error.UnsupportedRecipient,
    }
}

fn computeAadDigest(aad: BundleAad) Error![DIGEST_LEN]u8 {
    if (!isValidAppId(aad.app_id)) return error.InvalidAppId;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("caisson-bundle-aad-v1\x00");
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, @intCast(aad.app_id.len), .little);
    h.update(&len_buf);
    h.update(aad.app_id);
    var ver_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &ver_buf, aad.bundle_version, .little);
    h.update(&ver_buf);
    var out: [DIGEST_LEN]u8 = undefined;
    h.final(&out);
    return out;
}

fn validateRecipients(recipients: []const bundle.Recipient, retired_fps: []const [DIGEST_LEN]u8) Error!void {
    if (recipients.len == 0) return error.NoRecipients;
    if (recipients.len > bundle.MAX_RECIPIENTS) return error.TooManyRecipients;

    var fps: [bundle.MAX_RECIPIENTS][DIGEST_LEN]u8 = undefined;
    for (recipients, 0..) |r, i| {
        const fp = try recipientFingerprint(r);
        for (fps[0..i]) |prev| {
            if (std.crypto.timing_safe.eql([DIGEST_LEN]u8, prev, fp)) {
                return error.DuplicateRecipient;
            }
        }
        for (retired_fps) |retired| {
            if (std.crypto.timing_safe.eql([DIGEST_LEN]u8, retired, fp)) {
                return error.RecipientRetired;
            }
        }
        fps[i] = fp;
    }
}

fn checkRevocationBeforeUnseal(
    sealed_blob: []const u8,
    aad: BundleAad,
    recipient_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: RevocationPolicy,
) Error!void {
    if (aad.bundle_version < policy.min_bundle_version) {
        return error.BundleVersionRolledBack;
    }

    if (policy.revoked_bundle_digests.len > 0) {
        const digest = bundleDigest(sealed_blob);
        for (policy.revoked_bundle_digests) |rev| {
            if (std.crypto.timing_safe.eql([DIGEST_LEN]u8, rev, digest)) {
                return error.BundleRevoked;
            }
        }
    }

    if (policy.retired_recipient_fingerprints.len > 0) {
        var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
        defer wipe.array(pk.len, &pk);
        hpke.XWing.derivePublicKey(recipient_sk, &pk) catch return error.UnsealFailed;
        const fp = try recipientFingerprint(.{ .mlkem768_x25519 = pk });
        for (policy.retired_recipient_fingerprints) |retired| {
            if (std.crypto.timing_safe.eql([DIGEST_LEN]u8, retired, fp)) {
                return error.RecipientRetired;
            }
        }
    }
}

/// Pure-Zig sans-IO multi-recipient blind-blob sealing with explicit AAD (`app_id`,
/// `bundle_version`) and bounded `secureZero` wiping.
///
/// Always wipes `plain_scratch` before returning (unless buffers overlap, in which
/// case `error.OverlappingBuffers` is returned without mutating any argument).
pub fn sealForRecipients(
    recipients: []const bundle.Recipient,
    aad: BundleAad,
    plaintext: []const u8,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    plain_scratch: []u8,
    out_buf: []u8,
) Error![]u8 {
    const rec_bytes = std.mem.sliceAsBytes(recipients);
    const seed_bytes = std.mem.sliceAsBytes(encaps_seeds);
    const fk_bytes = file_key.asSlice();
    if (hasSealCallerOverlap(plain_scratch, out_buf, plaintext, aad.app_id, rec_bytes) or
        slicesOverlap(plain_scratch, fk_bytes) or
        slicesOverlap(plain_scratch, payload_nonce) or
        slicesOverlap(plain_scratch, seed_bytes) or
        slicesOverlap(out_buf, fk_bytes) or
        slicesOverlap(out_buf, payload_nonce) or
        slicesOverlap(out_buf, seed_bytes))
    {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plain_scratch);

    try validateRecipients(recipients, &.{});
    if (encaps_seeds.len != recipients.len) return error.SeedCountMismatch;
    const aad_digest = try computeAadDigest(aad);

    const inner_len = std.math.add(usize, ENVELOPE_HEADER_LEN, plaintext.len) catch return error.OutputTooSmall;
    if (plain_scratch.len < inner_len) return error.OutputTooSmall;

    @memcpy(plain_scratch[0..4], ENVELOPE_MAGIC);
    plain_scratch[4] = ENVELOPE_VERSION;
    plain_scratch[5] = 0;
    plain_scratch[6] = 0;
    plain_scratch[7] = 0;
    @memcpy(plain_scratch[8..][0..DIGEST_LEN], &aad_digest);
    if (plaintext.len > 0) {
        @memcpy(plain_scratch[ENVELOPE_HEADER_LEN..][0..plaintext.len], plaintext);
    }

    return bundle.sealDeterministic(
        recipients,
        file_key,
        payload_nonce,
        encaps_seeds,
        plain_scratch[0..inner_len],
        out_buf,
    ) catch |err| switch (err) {
        error.OutputTooSmall => return error.OutputTooSmall,
        error.OverlappingBuffers => return error.OverlappingBuffers,
        else => return error.SealFailed,
    };
}

/// `std.Io` convenience wrapper for `sealForRecipients` that generates fresh CSPRNG
/// `file_key`, `payload_nonce`, and per-recipient encapsulation seeds and wipes them
/// (along with `plain_scratch` on every non-overlap path) before returning.
pub fn sealForRecipientsIo(
    io: std.Io,
    recipients: []const bundle.Recipient,
    aad: BundleAad,
    plaintext: []const u8,
    plain_scratch: []u8,
    out_buf: []u8,
) Error![]u8 {
    const rec_bytes = std.mem.sliceAsBytes(recipients);
    if (hasSealCallerOverlap(plain_scratch, out_buf, plaintext, aad.app_id, rec_bytes)) {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plain_scratch);

    if (recipients.len == 0) return error.NoRecipients;
    if (recipients.len > bundle.MAX_RECIPIENTS) return error.TooManyRecipients;

    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    var nonce: [stream.NONCE_LEN]u8 = undefined;
    defer wipe.array(nonce.len, &nonce);
    var seeds: [bundle.MAX_RECIPIENTS]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();

    io.randomSecure(fk.asMutSlice()) catch return error.EntropyFailed;
    io.randomSecure(&nonce) catch return error.EntropyFailed;
    for (seeds[0..recipients.len]) |*s| {
        io.randomSecure(s.asMutSlice()) catch return error.EntropyFailed;
    }

    return sealForRecipients(
        recipients,
        aad,
        plaintext,
        &fk,
        &nonce,
        seeds[0..recipients.len],
        plain_scratch,
        out_buf,
    );
}

/// Pure-Zig sans-IO blind-blob unsealing with pre-decapsulation `RevocationPolicy`
/// enforcement, explicit AAD (`app_id`, `bundle_version`) verification, and bounded
/// `secureZero` wiping.
///
/// Leaves `out_plaintext` untouched on any error and always wipes `plain_scratch`
/// (unless buffers overlap, in which case `error.OverlappingBuffers` is returned
/// without mutating any argument).
pub fn unsealForRecipient(
    sealed_blob: []const u8,
    aad: BundleAad,
    recipient_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: RevocationPolicy,
    plain_scratch: []u8,
    out_plaintext: []u8,
) Error![]u8 {
    const sk_bytes = recipient_sk.asSlice();
    const rev_bytes = std.mem.sliceAsBytes(policy.revoked_bundle_digests);
    const ret_bytes = std.mem.sliceAsBytes(policy.retired_recipient_fingerprints);
    if (slicesOverlap(plain_scratch, sealed_blob) or
        slicesOverlap(plain_scratch, aad.app_id) or
        slicesOverlap(plain_scratch, sk_bytes) or
        slicesOverlap(plain_scratch, rev_bytes) or
        slicesOverlap(plain_scratch, ret_bytes) or
        slicesOverlap(plain_scratch, out_plaintext) or
        slicesOverlap(out_plaintext, sealed_blob) or
        slicesOverlap(out_plaintext, aad.app_id) or
        slicesOverlap(out_plaintext, sk_bytes) or
        slicesOverlap(out_plaintext, rev_bytes) or
        slicesOverlap(out_plaintext, ret_bytes))
    {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plain_scratch);

    const expected_aad = try computeAadDigest(aad);
    try checkRevocationBeforeUnseal(sealed_blob, aad, recipient_sk, policy);

    const plain = bundle.unsealXWing(sealed_blob, recipient_sk, plain_scratch) catch |err| switch (err) {
        error.AuthenticationFailed, error.NoMatchingIdentity, error.InvalidMac => return error.AuthenticationFailed,
        error.OutputTooSmall => return error.OutputTooSmall,
        error.OverlappingBuffers => return error.OverlappingBuffers,
        else => return error.UnsealFailed,
    };

    if (plain.len < ENVELOPE_HEADER_LEN) return error.InvalidFormat;
    if (!std.mem.eql(u8, plain[0..4], ENVELOPE_MAGIC)) return error.InvalidFormat;
    if (plain[4] != ENVELOPE_VERSION) return error.UnsupportedVersion;
    if (plain[5] != 0 or plain[6] != 0 or plain[7] != 0) return error.InvalidFormat;

    const stored_aad: *const [DIGEST_LEN]u8 = plain[8..][0..DIGEST_LEN];
    if (!std.crypto.timing_safe.eql([DIGEST_LEN]u8, stored_aad.*, expected_aad)) {
        return error.AadMismatch;
    }

    const payload = plain[ENVELOPE_HEADER_LEN..];
    if (out_plaintext.len < payload.len) return error.OutputTooSmall;
    if (payload.len > 0) {
        @memcpy(out_plaintext[0..payload.len], payload);
    }
    return out_plaintext[0..payload.len];
}

/// Pure-Zig multi-recipient re-keying without re-entering plaintext secrets.
///
/// Unseals `existing_blob` with an authorized `existing_recipient_sk` (enforcing
/// `existing_aad` and `policy` fail-closed), refuses any retired host in `new_recipients`,
/// rejects same-app bundle version rollbacks and source `file_key` reuse, and re-seals
/// under `new_recipients` and `new_aad` using a fresh `file_key` and `payload_nonce` so
/// removed/retired hosts cannot decrypt the re-keyed bundle.
/// Always wipes `plain_scratch` before returning.
pub fn rekeyForRecipients(
    existing_blob: []const u8,
    existing_aad: BundleAad,
    existing_recipient_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: RevocationPolicy,
    new_recipients: []const bundle.Recipient,
    new_aad: BundleAad,
    new_file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    new_payload_nonce: *const [stream.NONCE_LEN]u8,
    new_encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    plain_scratch: []u8,
    out_buf: []u8,
) Error![]u8 {
    const sk_bytes = existing_recipient_sk.asSlice();
    const rec_bytes = std.mem.sliceAsBytes(new_recipients);
    const fk_bytes = new_file_key.asSlice();
    const seed_bytes = std.mem.sliceAsBytes(new_encaps_seeds);
    const rev_bytes = std.mem.sliceAsBytes(policy.revoked_bundle_digests);
    const ret_bytes = std.mem.sliceAsBytes(policy.retired_recipient_fingerprints);
    if (hasRekeyCallerOverlap(
        plain_scratch,
        out_buf,
        existing_blob,
        existing_aad.app_id,
        new_aad.app_id,
        sk_bytes,
        rec_bytes,
        rev_bytes,
        ret_bytes,
    ) or
        slicesOverlap(plain_scratch, fk_bytes) or
        slicesOverlap(plain_scratch, new_payload_nonce) or
        slicesOverlap(plain_scratch, seed_bytes) or
        slicesOverlap(out_buf, fk_bytes) or
        slicesOverlap(out_buf, new_payload_nonce) or
        slicesOverlap(out_buf, seed_bytes))
    {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plain_scratch);

    try validateRecipients(new_recipients, policy.retired_recipient_fingerprints);
    if (new_encaps_seeds.len != new_recipients.len) return error.SeedCountMismatch;
    if (new_aad.bundle_version < policy.min_bundle_version) return error.BundleVersionRolledBack;
    if (std.mem.eql(u8, existing_aad.app_id, new_aad.app_id) and new_aad.bundle_version < existing_aad.bundle_version) {
        return error.BundleVersionRolledBack;
    }
    const expected_old_aad = try computeAadDigest(existing_aad);
    const new_aad_digest = try computeAadDigest(new_aad);

    try checkRevocationBeforeUnseal(existing_blob, existing_aad, existing_recipient_sk, policy);

    var old_file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer old_file_key.deinit();
    const hdr = stanza.unwrapHeaderXWing(existing_blob, existing_recipient_sk, &old_file_key) catch |err| switch (err) {
        error.NoMatchingIdentity, error.InvalidMac => return error.AuthenticationFailed,
        else => return error.UnsealFailed,
    };
    if (old_file_key.eql(new_file_key)) return error.ReusedFileKey;

    const inner = stream.decryptPayload(&old_file_key, existing_blob[hdr.payload_offset..], plain_scratch) catch |err| switch (err) {
        error.AuthenticationFailed => return error.AuthenticationFailed,
        error.OutputTooSmall => return error.OutputTooSmall,
        error.OverlappingBuffers => return error.OverlappingBuffers,
        else => return error.UnsealFailed,
    };

    if (inner.len < ENVELOPE_HEADER_LEN) return error.InvalidFormat;
    if (!std.mem.eql(u8, inner[0..4], ENVELOPE_MAGIC)) return error.InvalidFormat;
    if (inner[4] != ENVELOPE_VERSION) return error.UnsupportedVersion;
    if (inner[5] != 0 or inner[6] != 0 or inner[7] != 0) return error.InvalidFormat;

    const stored_aad: *const [DIGEST_LEN]u8 = inner[8..][0..DIGEST_LEN];
    if (!std.crypto.timing_safe.eql([DIGEST_LEN]u8, stored_aad.*, expected_old_aad)) {
        return error.AadMismatch;
    }

    // Rewrite the 32-byte AAD digest in place in `plain_scratch` and re-seal with fresh file_key + nonce.
    @memcpy(plain_scratch[8..][0..DIGEST_LEN], &new_aad_digest);
    return bundle.sealDeterministic(
        new_recipients,
        new_file_key,
        new_payload_nonce,
        new_encaps_seeds,
        plain_scratch[0..inner.len],
        out_buf,
    ) catch |err| switch (err) {
        error.OutputTooSmall => return error.OutputTooSmall,
        error.OverlappingBuffers => return error.OverlappingBuffers,
        else => return error.SealFailed,
    };
}

/// `std.Io` convenience wrapper for `rekeyForRecipients` that generates fresh CSPRNG
/// `file_key`, `payload_nonce`, and per-recipient encapsulation seeds and wipes them
/// (along with `plain_scratch` on every non-overlap path) before returning.
pub fn rekeyForRecipientsIo(
    io: std.Io,
    existing_blob: []const u8,
    existing_aad: BundleAad,
    existing_recipient_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: RevocationPolicy,
    new_recipients: []const bundle.Recipient,
    new_aad: BundleAad,
    plain_scratch: []u8,
    out_buf: []u8,
) Error![]u8 {
    const sk_bytes = existing_recipient_sk.asSlice();
    const rec_bytes = std.mem.sliceAsBytes(new_recipients);
    const rev_bytes = std.mem.sliceAsBytes(policy.revoked_bundle_digests);
    const ret_bytes = std.mem.sliceAsBytes(policy.retired_recipient_fingerprints);
    if (hasRekeyCallerOverlap(
        plain_scratch,
        out_buf,
        existing_blob,
        existing_aad.app_id,
        new_aad.app_id,
        sk_bytes,
        rec_bytes,
        rev_bytes,
        ret_bytes,
    )) {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plain_scratch);

    if (new_recipients.len == 0) return error.NoRecipients;
    if (new_recipients.len > bundle.MAX_RECIPIENTS) return error.TooManyRecipients;

    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    var nonce: [stream.NONCE_LEN]u8 = undefined;
    defer wipe.array(nonce.len, &nonce);
    var seeds: [bundle.MAX_RECIPIENTS]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();

    io.randomSecure(fk.asMutSlice()) catch return error.EntropyFailed;
    io.randomSecure(&nonce) catch return error.EntropyFailed;
    for (seeds[0..new_recipients.len]) |*s| {
        io.randomSecure(s.asMutSlice()) catch return error.EntropyFailed;
    }

    return rekeyForRecipients(
        existing_blob,
        existing_aad,
        existing_recipient_sk,
        policy,
        new_recipients,
        new_aad,
        &fk,
        &nonce,
        seeds[0..new_recipients.len],
        plain_scratch,
        out_buf,
    );
}

// ---------------------------------------------------------------------------
// Tests & Seeded Adversarial DST
// ---------------------------------------------------------------------------

test "sealForRecipients / unsealForRecipient binds explicit AAD and wipes scratch" {
    var host1_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer host1_sk.deinit();
    @memset(host1_sk.asMutSlice(), 0x11);
    var host1_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&host1_sk, &host1_pk);

    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x22);
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x33);
    var seeds: [1]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();
    @memset(seeds[0].asMutSlice(), 0x44);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = host1_pk }};
    const aad: BundleAad = .{ .app_id = "app/billing-api", .bundle_version = 7 };

    var plain_scratch: [512]u8 = @splat(0xaa);
    var sealed_buf: [4096]u8 = undefined;
    const sealed = try sealForRecipients(
        &recipients,
        aad,
        "DATABASE_URL=postgres://secret\n",
        &fk,
        &nonce,
        &seeds,
        &plain_scratch,
        &sealed_buf,
    );
    try std.testing.expect(wipe.isAllZero(&plain_scratch));

    // Exact AAD unseals cleanly.
    var out_plain: [256]u8 = @splat(0xee);
    const opened = try unsealForRecipient(sealed, aad, &host1_sk, .{}, &plain_scratch, &out_plain);
    try std.testing.expect(wipe.isAllZero(&plain_scratch));
    try std.testing.expectEqualStrings("DATABASE_URL=postgres://secret\n", opened);

    // Wrong app_id or bundle_version fails closed with AadMismatch and leaves out_plain untouched.
    @memset(&out_plain, 0xcc);
    try std.testing.expectError(
        error.AadMismatch,
        unsealForRecipient(sealed, .{ .app_id = "app/other", .bundle_version = 7 }, &host1_sk, .{}, &plain_scratch, &out_plain),
    );
    try std.testing.expectEqual(@as(u8, 0xcc), out_plain[0]);
    try std.testing.expect(wipe.isAllZero(&plain_scratch));

    try std.testing.expectError(
        error.AadMismatch,
        unsealForRecipient(sealed, .{ .app_id = "app/billing-api", .bundle_version = 8 }, &host1_sk, .{}, &plain_scratch, &out_plain),
    );
    try std.testing.expectEqual(@as(u8, 0xcc), out_plain[0]);

    // Overlapping scratch with recipient_sk fails without wiping recipient_sk.
    try std.testing.expectError(
        error.OverlappingBuffers,
        unsealForRecipient(sealed, aad, &host1_sk, .{}, host1_sk.asMutSlice(), &out_plain),
    );
    try std.testing.expectEqual(@as(u8, 0x11), host1_sk.asSlice()[0]);
}

test "rekeyForRecipients adds new host and removes retired host without re-entering plaintext, with fail-closed revocation" {
    var host1_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer host1_sk.deinit();
    @memset(host1_sk.asMutSlice(), 0x11);
    var host1_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&host1_sk, &host1_pk);

    var host2_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer host2_sk.deinit();
    @memset(host2_sk.asMutSlice(), 0x22);
    var host2_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&host2_sk, &host2_pk);

    var fk1: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk1.deinit();
    @memset(fk1.asMutSlice(), 0x31);
    const nonce1: [stream.NONCE_LEN]u8 = @splat(0x32);
    var seeds_v1: [1]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds_v1) |*s| s.deinit();
    @memset(seeds_v1[0].asMutSlice(), 0x33);

    const aad_v1: BundleAad = .{ .app_id = "prod-web", .bundle_version = 1 };
    const rec_v1 = [_]bundle.Recipient{.{ .mlkem768_x25519 = host1_pk }};

    var scratch: [512]u8 = undefined;
    var blob_v1_buf: [4096]u8 = undefined;
    const blob_v1 = try sealForRecipients(&rec_v1, aad_v1, "API_KEY=sk_live_ha", &fk1, &nonce1, &seeds_v1, &scratch, &blob_v1_buf);

    // Stage 3 HA: add host2 to the existing bundle without re-entering plaintext.
    var fk2: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk2.deinit();
    @memset(fk2.asMutSlice(), 0x41);
    const nonce2: [stream.NONCE_LEN]u8 = @splat(0x42);
    var seeds_v2: [2]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds_v2) |*s| s.deinit();
    @memset(seeds_v2[0].asMutSlice(), 0x43);
    @memset(seeds_v2[1].asMutSlice(), 0x44);

    const aad_v2: BundleAad = .{ .app_id = "prod-web", .bundle_version = 2 };
    const rec_v2 = [_]bundle.Recipient{
        .{ .mlkem768_x25519 = host1_pk },
        .{ .mlkem768_x25519 = host2_pk },
    };

    var blob_v2_buf: [8192]u8 = undefined;

    // Reusing the source file_key during re-keying must fail closed.
    try std.testing.expectError(
        error.ReusedFileKey,
        rekeyForRecipients(
            blob_v1,
            aad_v1,
            &host1_sk,
            .{},
            &rec_v2,
            aad_v2,
            &fk1,
            &nonce2,
            &seeds_v2,
            &scratch,
            &blob_v2_buf,
        ),
    );
    try std.testing.expect(wipe.isAllZero(&scratch));

    const blob_v2 = try rekeyForRecipients(
        blob_v1,
        aad_v1,
        &host1_sk,
        .{},
        &rec_v2,
        aad_v2,
        &fk2,
        &nonce2,
        &seeds_v2,
        &scratch,
        &blob_v2_buf,
    );
    try std.testing.expect(wipe.isAllZero(&scratch));

    // Same-app bundle version downgrade must fail closed even under default policy.
    var fk3: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk3.deinit();
    @memset(fk3.asMutSlice(), 0x51);
    const nonce3: [stream.NONCE_LEN]u8 = @splat(0x52);
    try std.testing.expectError(
        error.BundleVersionRolledBack,
        rekeyForRecipients(
            blob_v2,
            aad_v2,
            &host2_sk,
            .{},
            &rec_v2,
            .{ .app_id = "prod-web", .bundle_version = 1 },
            &fk3,
            &nonce3,
            &seeds_v2,
            &scratch,
            &blob_v1_buf,
        ),
    );

    var out: [256]u8 = undefined;
    try std.testing.expectEqualStrings("API_KEY=sk_live_ha", try unsealForRecipient(blob_v2, aad_v2, &host1_sk, .{}, &scratch, &out));
    try std.testing.expectEqualStrings("API_KEY=sk_live_ha", try unsealForRecipient(blob_v2, aad_v2, &host2_sk, .{}, &scratch, &out));

    // Retire host1 and revoke blob_v1 digest; re-key to host2-only (v3).
    const host1_fp = try recipientFingerprint(.{ .mlkem768_x25519 = host1_pk });
    const v1_digest = bundleDigest(blob_v1);
    const policy: RevocationPolicy = .{
        .revoked_bundle_digests = &.{v1_digest},
        .retired_recipient_fingerprints = &.{host1_fp},
        .min_bundle_version = 2,
    };

    // Retired host1 is refused fail-closed BEFORE decapsulation.
    try std.testing.expectError(
        error.RecipientRetired,
        unsealForRecipient(blob_v2, aad_v2, &host1_sk, policy, &scratch, &out),
    );
    // Revoked blob_v1 digest / rolled-back version is refused fail-closed.
    try std.testing.expectError(
        error.BundleVersionRolledBack,
        unsealForRecipient(blob_v1, aad_v1, &host2_sk, policy, &scratch, &out),
    );
    try std.testing.expectError(
        error.BundleRevoked,
        unsealForRecipient(blob_v1, aad_v1, &host2_sk, .{ .revoked_bundle_digests = &.{v1_digest} }, &scratch, &out),
    );

    // Rekeying to an already-retired recipient fails closed.
    try std.testing.expectError(
        error.RecipientRetired,
        rekeyForRecipients(blob_v2, aad_v2, &host2_sk, policy, &rec_v2, .{ .app_id = "prod-web", .bundle_version = 3 }, &fk3, &nonce3, &seeds_v2, &scratch, &blob_v1_buf),
    );

    // Rekeying to host2-only succeeds via std.Io wrapper, and host1 cannot decrypt v3 even without policy.
    const aad_v3: BundleAad = .{ .app_id = "prod-web", .bundle_version = 3 };
    const rec_v3 = [_]bundle.Recipient{.{ .mlkem768_x25519 = host2_pk }};
    var blob_v3_buf: [4096]u8 = undefined;
    const blob_v3 = try rekeyForRecipientsIo(
        std.testing.io,
        blob_v2,
        aad_v2,
        &host2_sk,
        policy,
        &rec_v3,
        aad_v3,
        &scratch,
        &blob_v3_buf,
    );
    try std.testing.expectError(
        error.AuthenticationFailed,
        unsealForRecipient(blob_v3, aad_v3, &host1_sk, .{}, &scratch, &out),
    );
    try std.testing.expectEqualStrings("API_KEY=sk_live_ha", try unsealForRecipient(blob_v3, aad_v3, &host2_sk, policy, &scratch, &out));
}

test "non-canonical X-Wing recipient keys fail closed before fingerprinting or sealing" {
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x19);
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);

    // High bit set in the X25519 byte 31 must be rejected.
    var high_bit_pk = pk;
    high_bit_pk[hpke.XWing.PUBLIC_KEY_LEN - 1] |= 0x80;
    try std.testing.expectError(error.InvalidRecipient, recipientFingerprint(.{ .mlkem768_x25519 = high_bit_pk }));

    // Field element >= 2^255 - 19 (0xed, 0xff..0xff, 0x7f) must be rejected.
    var overflow_pk = pk;
    const mlkem_len = std.crypto.kem.ml_kem.MLKem768.PublicKey.encoded_length;
    overflow_pk[mlkem_len] = 0xed;
    @memset(overflow_pk[mlkem_len + 1 .. mlkem_len + 31], 0xff);
    overflow_pk[mlkem_len + 31] = 0x7f;
    try std.testing.expectError(error.InvalidRecipient, recipientFingerprint(.{ .mlkem768_x25519 = overflow_pk }));

    // All-zero low-order X25519 point must be rejected.
    var zero_x_pk = pk;
    @memset(zero_x_pk[mlkem_len..], 0);
    try std.testing.expectError(error.InvalidRecipient, recipientFingerprint(.{ .mlkem768_x25519 = zero_x_pk }));

    // Sealing with a non-canonical recipient key fails closed and wipes scratch.
    var scratch: [256]u8 = @splat(0x55);
    var out_buf: [4096]u8 = undefined;
    const bad_recs = [_]bundle.Recipient{.{ .mlkem768_x25519 = high_bit_pk }};
    try std.testing.expectError(
        error.InvalidRecipient,
        sealForRecipientsIo(std.testing.io, &bad_recs, .{ .app_id = "canon-app", .bundle_version = 1 }, "secret", &scratch, &out_buf),
    );
    try std.testing.expect(wipe.isAllZero(&scratch));
}

test "I/O wrappers wipe plain_scratch on early errors and preserve buffers on overlap" {
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x2a);

    var scratch: [256]u8 = @splat(0xab);
    var out_buf: [4096]u8 = undefined;

    // Early NoRecipients error in sealForRecipientsIo must still wipe plain_scratch.
    try std.testing.expectError(
        error.NoRecipients,
        sealForRecipientsIo(std.testing.io, &.{}, .{ .app_id = "early-err", .bundle_version = 1 }, "secret", &scratch, &out_buf),
    );
    try std.testing.expect(wipe.isAllZero(&scratch));

    // Early NoRecipients error in rekeyForRecipientsIo must still wipe plain_scratch.
    @memset(&scratch, 0xcd);
    try std.testing.expectError(
        error.NoRecipients,
        rekeyForRecipientsIo(
            std.testing.io,
            "not-a-blob",
            .{ .app_id = "early-err", .bundle_version = 1 },
            &sk,
            .{},
            &.{},
            .{ .app_id = "early-err", .bundle_version = 2 },
            &scratch,
            &out_buf,
        ),
    );
    try std.testing.expect(wipe.isAllZero(&scratch));

    // Overlap with plain_scratch returns OverlappingBuffers WITHOUT wiping caller secret.
    try std.testing.expectError(
        error.OverlappingBuffers,
        rekeyForRecipientsIo(
            std.testing.io,
            "not-a-blob",
            .{ .app_id = "early-err", .bundle_version = 1 },
            &sk,
            .{},
            &.{},
            .{ .app_id = "early-err", .bundle_version = 2 },
            sk.asMutSlice(),
            &out_buf,
        ),
    );
    try std.testing.expectEqual(@as(u8, 0x2a), sk.asSlice()[0]);
}

test "envelope seeded adversarial DST: AAD swap, revocation, and ciphertext tampering fail closed" {
    var prng = std.Random.DefaultPrng.init(0xca15_5022_0001_beef);
    const rng = prng.random();

    var sk_a: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_a.deinit();
    rng.bytes(sk_a.asMutSlice());
    var pk_a: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_a, &pk_a);

    var sk_b: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_b.deinit();
    rng.bytes(sk_b.asMutSlice());
    var pk_b: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_b, &pk_b);

    var scratch: [512]u8 = undefined;
    var sealed_buf: [8192]u8 = undefined;
    var out_plain: [256]u8 = undefined;

    for (0..16) |round| {
        const ver: u64 = @intCast(round + 1);
        const aad: BundleAad = .{ .app_id = "dst-app", .bundle_version = ver };
        var payload: [32]u8 = undefined;
        rng.bytes(&payload);

        const recs = [_]bundle.Recipient{ .{ .mlkem768_x25519 = pk_a }, .{ .mlkem768_x25519 = pk_b } };
        const sealed = try sealForRecipientsIo(std.testing.io, &recs, aad, &payload, &scratch, &sealed_buf);
        try std.testing.expect(wipe.isAllZero(&scratch));

        const opened = try unsealForRecipient(sealed, aad, &sk_b, .{ .min_bundle_version = ver }, &scratch, &out_plain);
        try std.testing.expectEqualSlices(u8, &payload, opened);

        // Wrong version fails closed.
        try std.testing.expectError(
            error.AadMismatch,
            unsealForRecipient(sealed, .{ .app_id = "dst-app", .bundle_version = ver + 1 }, &sk_a, .{}, &scratch, &out_plain),
        );

        // Bit-flip in ciphertext fails closed.
        sealed_buf[sealed.len - 1] ^= 0x01;
        try std.testing.expectError(
            error.AuthenticationFailed,
            unsealForRecipient(sealed_buf[0..sealed.len], aad, &sk_a, .{}, &scratch, &out_plain),
        );
    }
}
