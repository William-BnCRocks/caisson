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
pub const session = @import("session.zig");
pub const lease = @import("lease.zig");
pub const ssh_agent = @import("ssh_agent.zig");
pub const grant = @import("grant.zig");
pub const envelope = @import("envelope.zig");
pub const github_app = @import("github_app.zig");

pub const BundleAad = envelope.BundleAad;
pub const RevocationPolicy = envelope.RevocationPolicy;
pub const sealForRecipients = envelope.sealForRecipients;
pub const sealForRecipientsIo = envelope.sealForRecipientsIo;
pub const unsealForRecipient = envelope.unsealForRecipient;
pub const rekeyForRecipients = envelope.rekeyForRecipients;
pub const rekeyForRecipientsIo = envelope.rekeyForRecipientsIo;
pub const bundleDigest = envelope.bundleDigest;
pub const recipientFingerprint = envelope.recipientFingerprint;

pub const version = "0.4.0";

/// Returns the semantic version string of the Caisson kernel.
pub fn versionSlice() []const u8 {
    return version;
}

test "caisson root compiles and exposes version" {
    const std = @import("std");
    try std.testing.expectEqualStrings("0.4.0", versionSlice());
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
    _ = session;
    _ = lease;
    _ = ssh_agent;
    _ = grant;
    _ = envelope;
    _ = github_app;
}
