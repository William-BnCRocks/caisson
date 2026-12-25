pub const wipe = @import("wipe.zig");
pub const bech32 = @import("bech32.zig");
pub const hpke = @import("hpke.zig");
pub const stanza = @import("stanza.zig");
pub const stream = @import("stream.zig");
pub const bundle = @import("bundle.zig");
pub const otp = @import("otp.zig");
pub const vault = @import("vault.zig");
pub const vault_index = @import("vault_index.zig");
pub const revocation = @import("revocation.zig");
pub const capsule = @import("capsule.zig");
pub const oauth = @import("oauth.zig");
pub const audit_log = @import("audit_log.zig");
pub const broker = @import("broker.zig");
pub const capability_handle = @import("capability_handle.zig");
pub const session = @import("session.zig");
pub const lease = @import("lease.zig");
pub const ssh_agent = @import("ssh_agent.zig");
pub const grant = @import("grant.zig");
pub const envelope = @import("envelope.zig");
pub const github_app = @import("github_app.zig");

comptime {
    // Reference every file with tests here. Inside a test block, a test filter would hide them.
    if (@import("builtin").is_test) {
        _ = wipe;
        _ = bech32;
        _ = hpke;
        _ = stanza;
        _ = stream;
        _ = bundle;
        _ = otp;
        _ = vault;
        _ = vault_index;
        _ = revocation;
        _ = capsule;
        _ = oauth;
        _ = audit_log;
        _ = broker;
        _ = capability_handle;
        _ = session;
        _ = lease;
        _ = ssh_agent;
        _ = grant;
        _ = envelope;
        _ = github_app;
    }
}

pub const BundleAad = envelope.BundleAad;
pub const RevocationPolicy = envelope.RevocationPolicy;
pub const sealForRecipients = envelope.sealForRecipients;
pub const sealForRecipientsIo = envelope.sealForRecipientsIo;
pub const unsealForRecipient = envelope.unsealForRecipient;
pub const rekeyForRecipients = envelope.rekeyForRecipients;
pub const rekeyForRecipientsIo = envelope.rekeyForRecipientsIo;
pub const bundleDigest = envelope.bundleDigest;
pub const recipientFingerprint = envelope.recipientFingerprint;

/// Unified length and overhead constants for downstream embedders and FFI wrappers.
pub const limits = struct {
    pub const XWING_PUBLIC_KEY_LEN: usize = hpke.XWing.PUBLIC_KEY_LEN;
    pub const XWING_SECRET_KEY_LEN: usize = hpke.XWing.SECRET_KEY_LEN;
    pub const XWING_ENC_LEN: usize = hpke.XWing.ENC_LEN;
    pub const XWING_ENCAPS_SEED_LEN: usize = hpke.XWing.ENCAPS_SEED_LEN;
    pub const ENCAPS_SEED_LEN: usize = bundle.ENCAPS_SEED_LEN;
    pub const FILE_KEY_LEN: usize = stanza.FILE_KEY_LEN;
    pub const WRAPPED_FILE_KEY_LEN: usize = stanza.WRAPPED_FILE_KEY_LEN;
    pub const HEADER_MAC_LEN: usize = stanza.MAC_LEN;
    pub const MAX_HEADER_LEN: usize = stanza.MAX_HEADER_LEN;
    pub const STREAM_NONCE_LEN: usize = stream.NONCE_LEN;
    pub const STREAM_PAYLOAD_KEY_LEN: usize = stream.PAYLOAD_KEY_LEN;
    pub const STREAM_AEAD_NONCE_LEN: usize = stream.AEAD_NONCE_LEN;
    pub const STREAM_TAG_LEN: usize = stream.TAG_LEN;
    pub const STREAM_CHUNK_SIZE: usize = stream.CHUNK_SIZE;
    pub const STREAM_ENCRYPTED_CHUNK_SIZE: usize = stream.ENCRYPTED_CHUNK_SIZE;
    pub const PQ_IDENTITY_SEED_LEN: usize = bech32.PQ_IDENTITY_SEED_LEN;
    pub const PQ_RECIPIENT_KEY_LEN: usize = bech32.PQ_RECIPIENT_KEY_LEN;
    pub const TAGPQ_RECIPIENT_KEY_LEN: usize = bech32.TAGPQ_RECIPIENT_KEY_LEN;
    pub const BECH32_MAX_ENCODED_LEN: usize = bech32.MAX_ENCODED_LEN;
    pub const ENVELOPE_DIGEST_LEN: usize = envelope.DIGEST_LEN;
    pub const ENVELOPE_HEADER_LEN: usize = envelope.ENVELOPE_HEADER_LEN;
    pub const ENVELOPE_MAX_APP_ID_LEN: usize = envelope.MAX_APP_ID_LEN;
    pub const CAP_HANDLE_KEY_LEN: usize = capability_handle.KEY_LEN;
    pub const CAP_HANDLE_MAX_LEN: usize = capability_handle.MAX_HANDLE_LEN;
    pub const CAP_HANDLE_SCOPE_HASH_LEN: usize = capability_handle.SCOPE_HASH_LEN;
    pub const CAP_HANDLE_MAC_LEN: usize = capability_handle.MAC_LEN;
};

pub const version = "0.6.0";

/// Returns the semantic version string of the Caisson kernel.
pub fn versionSlice() []const u8 {
    return version;
}

test "caisson root compiles and exposes version" {
    const std = @import("std");
    try std.testing.expectEqualStrings("0.6.0", versionSlice());
}

test "caisson.limits re-exports match submodule constants" {
    const std = @import("std");
    try std.testing.expectEqual(hpke.XWing.PUBLIC_KEY_LEN, limits.XWING_PUBLIC_KEY_LEN);
    try std.testing.expectEqual(hpke.XWing.SECRET_KEY_LEN, limits.XWING_SECRET_KEY_LEN);
    try std.testing.expectEqual(hpke.XWing.ENC_LEN, limits.XWING_ENC_LEN);
    try std.testing.expectEqual(hpke.XWing.ENCAPS_SEED_LEN, limits.XWING_ENCAPS_SEED_LEN);
    try std.testing.expectEqual(bundle.ENCAPS_SEED_LEN, limits.ENCAPS_SEED_LEN);
    try std.testing.expectEqual(stanza.FILE_KEY_LEN, limits.FILE_KEY_LEN);
    try std.testing.expectEqual(stanza.WRAPPED_FILE_KEY_LEN, limits.WRAPPED_FILE_KEY_LEN);
    try std.testing.expectEqual(stanza.MAC_LEN, limits.HEADER_MAC_LEN);
    try std.testing.expectEqual(stanza.MAX_HEADER_LEN, limits.MAX_HEADER_LEN);
    try std.testing.expectEqual(stream.NONCE_LEN, limits.STREAM_NONCE_LEN);
    try std.testing.expectEqual(stream.PAYLOAD_KEY_LEN, limits.STREAM_PAYLOAD_KEY_LEN);
    try std.testing.expectEqual(stream.AEAD_NONCE_LEN, limits.STREAM_AEAD_NONCE_LEN);
    try std.testing.expectEqual(stream.TAG_LEN, limits.STREAM_TAG_LEN);
    try std.testing.expectEqual(stream.CHUNK_SIZE, limits.STREAM_CHUNK_SIZE);
    try std.testing.expectEqual(stream.ENCRYPTED_CHUNK_SIZE, limits.STREAM_ENCRYPTED_CHUNK_SIZE);
    try std.testing.expectEqual(bech32.PQ_IDENTITY_SEED_LEN, limits.PQ_IDENTITY_SEED_LEN);
    try std.testing.expectEqual(bech32.PQ_RECIPIENT_KEY_LEN, limits.PQ_RECIPIENT_KEY_LEN);
    try std.testing.expectEqual(bech32.TAGPQ_RECIPIENT_KEY_LEN, limits.TAGPQ_RECIPIENT_KEY_LEN);
    try std.testing.expectEqual(bech32.MAX_ENCODED_LEN, limits.BECH32_MAX_ENCODED_LEN);
    try std.testing.expectEqual(envelope.DIGEST_LEN, limits.ENVELOPE_DIGEST_LEN);
    try std.testing.expectEqual(envelope.ENVELOPE_HEADER_LEN, limits.ENVELOPE_HEADER_LEN);
    try std.testing.expectEqual(envelope.MAX_APP_ID_LEN, limits.ENVELOPE_MAX_APP_ID_LEN);
    try std.testing.expectEqual(capability_handle.KEY_LEN, limits.CAP_HANDLE_KEY_LEN);
    try std.testing.expectEqual(capability_handle.MAX_HANDLE_LEN, limits.CAP_HANDLE_MAX_LEN);
    try std.testing.expectEqual(capability_handle.SCOPE_HASH_LEN, limits.CAP_HANDLE_SCOPE_HASH_LEN);
    try std.testing.expectEqual(capability_handle.MAC_LEN, limits.CAP_HANDLE_MAC_LEN);
}
