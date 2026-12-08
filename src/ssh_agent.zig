const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;
const wipe = @import("wipe.zig");

pub const ED25519_KEY_TYPE = "ssh-ed25519";
pub const ED25519_CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com";

pub const ED25519_SEED_LEN: usize = Ed25519.KeyPair.seed_length; // 32
pub const ED25519_PK_LEN: usize = Ed25519.PublicKey.encoded_length; // 32
pub const ED25519_SIG_LEN: usize = Ed25519.Signature.encoded_length; // 64
pub const CERT_NONCE_LEN: usize = 32;

pub const ED25519_PUBKEY_BLOB_LEN: usize = 4 + ED25519_KEY_TYPE.len + 4 + ED25519_PK_LEN; // 51
pub const ED25519_SIG_BLOB_LEN: usize = 4 + ED25519_KEY_TYPE.len + 4 + ED25519_SIG_LEN; // 79

pub const MAX_IDENTITIES: usize = 16;
pub const MAX_COMMENT_LEN: usize = 64;
pub const MAX_KEY_BLOB_LEN: usize = 2048;
pub const MAX_SIGN_DATA_LEN: usize = 8192;
pub const MAX_AGENT_MSG_LEN: usize = 16 * 1024;

pub const MAX_PRINCIPALS: usize = 8;
pub const MAX_PRINCIPAL_LEN: usize = 64;
pub const MAX_KEY_ID_LEN: usize = 64;
pub const MAX_CERT_TTL_SECS: u64 = 24 * 60 * 60;

// OpenSSH ssh-agent protocol message numbers (draft-miller-ssh-agent)
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

pub const SSH_CERT_TYPE_USER: u32 = 1;

pub const Error = error{
    InvalidFormat,
    InvalidIdentifier,
    InvalidKey,
    InvalidTtl,
    TooManyPrincipals,
    EmptyPrincipals,
    OutputTooSmall,
    OverlappingBuffers,
    StoreFull,
    DuplicateKey,
    KeyNotFound,
    CertExpired,
    CertNotYetValid,
    PrincipalMismatch,
    CaKeyMismatch,
    SignatureInvalid,
    MessageTooLarge,
    UnsupportedFlags,
    DataTooLarge,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn isPrintableAscii(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        if (c < 0x20 or c > 0x7e) return false;
    }
    return true;
}

const WireWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn writeU8(self: *WireWriter, v: u8) Error!void {
        if (self.pos + 1 > self.buf.len) return error.OutputTooSmall;
        self.buf[self.pos] = v;
        self.pos += 1;
    }

    fn writeU32(self: *WireWriter, v: u32) Error!void {
        if (self.pos + 4 > self.buf.len) return error.OutputTooSmall;
        std.mem.writeInt(u32, self.buf[self.pos..][0..4], v, .big);
        self.pos += 4;
    }

    fn writeU64(self: *WireWriter, v: u64) Error!void {
        if (self.pos + 8 > self.buf.len) return error.OutputTooSmall;
        std.mem.writeInt(u64, self.buf[self.pos..][0..8], v, .big);
        self.pos += 8;
    }

    fn writeBytes(self: *WireWriter, data: []const u8) Error!void {
        if (self.pos + data.len > self.buf.len) return error.OutputTooSmall;
        @memcpy(self.buf[self.pos..][0..data.len], data);
        self.pos += data.len;
    }

    fn writeString(self: *WireWriter, data: []const u8) Error!void {
        if (data.len > std.math.maxInt(u32)) return error.InvalidFormat;
        try self.writeU32(@intCast(data.len));
        try self.writeBytes(data);
    }
};

const WireReader = struct {
    buf: []const u8,
    pos: usize = 0,

    fn remaining(self: *const WireReader) usize {
        return self.buf.len - self.pos;
    }

    fn readU8(self: *WireReader) Error!u8 {
        if (self.remaining() < 1) return error.InvalidFormat;
        const v = self.buf[self.pos];
        self.pos += 1;
        return v;
    }

    fn readU32(self: *WireReader) Error!u32 {
        if (self.remaining() < 4) return error.InvalidFormat;
        const v = std.mem.readInt(u32, self.buf[self.pos..][0..4], .big);
        self.pos += 4;
        return v;
    }

    fn readU64(self: *WireReader) Error!u64 {
        if (self.remaining() < 8) return error.InvalidFormat;
        const v = std.mem.readInt(u64, self.buf[self.pos..][0..8], .big);
        self.pos += 8;
        return v;
    }

    fn readString(self: *WireReader) Error![]const u8 {
        const len = try self.readU32();
        if (len > self.remaining()) return error.InvalidFormat;
        const s = self.buf[self.pos..][0..len];
        self.pos += len;
        return s;
    }
};

/// Encodes a 32-byte Ed25519 public key into the 51-byte OpenSSH wire blob:
/// `string "ssh-ed25519" || string pk[32]`.
pub fn encodeEd25519PublicKeyBlob(pk: *const [ED25519_PK_LEN]u8, out: *[ED25519_PUBKEY_BLOB_LEN]u8) void {
    var w: WireWriter = .{ .buf = out };
    w.writeString(ED25519_KEY_TYPE) catch unreachable;
    w.writeString(pk) catch unreachable;
    std.debug.assert(w.pos == ED25519_PUBKEY_BLOB_LEN);
}

/// Decodes a 51-byte OpenSSH `ssh-ed25519` public key wire blob.
pub fn decodeEd25519PublicKeyBlob(blob: []const u8) Error![ED25519_PK_LEN]u8 {
    var r: WireReader = .{ .buf = blob };
    const ktype = try r.readString();
    if (!std.mem.eql(u8, ktype, ED25519_KEY_TYPE)) return error.InvalidFormat;
    const pk = try r.readString();
    if (pk.len != ED25519_PK_LEN or r.remaining() != 0) return error.InvalidFormat;
    return pk[0..ED25519_PK_LEN].*;
}

/// Encodes a 64-byte Ed25519 signature into the 79-byte OpenSSH signature wire blob:
/// `string "ssh-ed25519" || string sig[64]`.
pub fn encodeEd25519SignatureBlob(sig: *const [ED25519_SIG_LEN]u8, out: *[ED25519_SIG_BLOB_LEN]u8) void {
    var w: WireWriter = .{ .buf = out };
    w.writeString(ED25519_KEY_TYPE) catch unreachable;
    w.writeString(sig) catch unreachable;
    std.debug.assert(w.pos == ED25519_SIG_BLOB_LEN);
}

/// Decodes a 79-byte OpenSSH `ssh-ed25519` signature wire blob.
pub fn decodeEd25519SignatureBlob(blob: []const u8) Error![ED25519_SIG_LEN]u8 {
    var r: WireReader = .{ .buf = blob };
    const stype = try r.readString();
    if (!std.mem.eql(u8, stype, ED25519_KEY_TYPE)) return error.InvalidFormat;
    const sig = try r.readString();
    if (sig.len != ED25519_SIG_LEN or r.remaining() != 0) return error.InvalidFormat;
    return sig[0..ED25519_SIG_LEN].*;
}

pub const CertParams = struct {
    serial: u64,
    key_id: []const u8,
    principals: []const []const u8,
    valid_after: u64,
    valid_before: u64,
};

pub const VerifiedCert = struct {
    serial: u64 = 0,
    user_pk: [ED25519_PK_LEN]u8 = @splat(0),
    valid_after: u64 = 0,
    valid_before: u64 = 0,
    key_id: [MAX_KEY_ID_LEN]u8 = @splat(0),
    key_id_len: u8 = 0,

    pub fn keyIdSlice(self: *const VerifiedCert) []const u8 {
        return self.key_id[0..@min(self.key_id_len, MAX_KEY_ID_LEN)];
    }
};

/// Signs a short-lived OpenSSH `ssh-ed25519-cert-v01@openssh.com` user certificate
/// using `ca_seed` (pure-Zig Ed25519). Enforces bounded TTL (`<= MAX_CERT_TTL_SECS`)
/// and wipes all ephemeral CA keypair material before returning.
pub fn signUserCertDeterministic(
    ca_seed: *const wipe.Secret(ED25519_SEED_LEN),
    user_pk: *const [ED25519_PK_LEN]u8,
    nonce: *const [CERT_NONCE_LEN]u8,
    params: CertParams,
    out: []u8,
) Error![]u8 {
    if (slicesOverlap(ca_seed.asSlice(), out) or
        slicesOverlap(user_pk, out) or
        slicesOverlap(nonce, out) or
        slicesOverlap(params.key_id, out))
    {
        return error.OverlappingBuffers;
    }
    if (!isPrintableAscii(params.key_id, MAX_KEY_ID_LEN)) return error.InvalidIdentifier;
    if (params.principals.len == 0) return error.EmptyPrincipals;
    if (params.principals.len > MAX_PRINCIPALS) return error.TooManyPrincipals;
    for (params.principals) |p| {
        if (slicesOverlap(p, out)) return error.OverlappingBuffers;
        if (!isPrintableAscii(p, MAX_PRINCIPAL_LEN)) return error.InvalidIdentifier;
    }
    if (params.valid_before <= params.valid_after) return error.InvalidTtl;
    if (params.valid_before - params.valid_after > MAX_CERT_TTL_SECS) return error.InvalidTtl;

    var ca_kp = Ed25519.KeyPair.generateDeterministic(ca_seed.asSlice()[0..ED25519_SEED_LEN].*) catch {
        return error.InvalidKey;
    };
    defer wipe.slice(std.mem.asBytes(&ca_kp));

    var principals_buf: [MAX_PRINCIPALS * (4 + MAX_PRINCIPAL_LEN)]u8 = undefined;
    var pw: WireWriter = .{ .buf = &principals_buf };
    for (params.principals) |p| {
        try pw.writeString(p);
    }

    var ca_pk_blob: [ED25519_PUBKEY_BLOB_LEN]u8 = undefined;
    encodeEd25519PublicKeyBlob(&ca_kp.public_key.bytes, &ca_pk_blob);

    var w: WireWriter = .{ .buf = out };
    try w.writeString(ED25519_CERT_TYPE);
    try w.writeString(nonce);
    try w.writeString(user_pk);
    try w.writeU64(params.serial);
    try w.writeU32(SSH_CERT_TYPE_USER);
    try w.writeString(params.key_id);
    try w.writeString(principals_buf[0..pw.pos]);
    try w.writeU64(params.valid_after);
    try w.writeU64(params.valid_before);
    try w.writeString(""); // critical options (empty)
    try w.writeString(""); // extensions (empty; non-interactive agent cert)
    try w.writeString(""); // reserved
    try w.writeString(&ca_pk_blob);

    const signed_prefix = out[0..w.pos];
    const sig = ca_kp.sign(signed_prefix, null) catch return error.InvalidKey;
    const sig_bytes = sig.toBytes();
    var sig_blob: [ED25519_SIG_BLOB_LEN]u8 = undefined;
    encodeEd25519SignatureBlob(&sig_bytes, &sig_blob);
    try w.writeString(&sig_blob);

    return out[0..w.pos];
}

/// Strictly verifies an OpenSSH `ssh-ed25519-cert-v01@openssh.com` user certificate
/// against `ca_pk`, `expected_principal`, and `now_unix` (strict Ed25519 verification).
pub fn verifyUserCert(
    cert_blob: []const u8,
    ca_pk: *const [ED25519_PK_LEN]u8,
    expected_principal: []const u8,
    now_unix: u64,
) Error!VerifiedCert {
    if (!isPrintableAscii(expected_principal, MAX_PRINCIPAL_LEN)) return error.InvalidIdentifier;

    var r: WireReader = .{ .buf = cert_blob };
    const ctype = try r.readString();
    if (!std.mem.eql(u8, ctype, ED25519_CERT_TYPE)) return error.InvalidFormat;

    const nonce = try r.readString();
    if (nonce.len == 0) return error.InvalidFormat;

    const user_pk = try r.readString();
    if (user_pk.len != ED25519_PK_LEN) return error.InvalidFormat;

    const serial = try r.readU64();
    const cert_type = try r.readU32();
    if (cert_type != SSH_CERT_TYPE_USER) return error.InvalidFormat;

    const key_id = try r.readString();
    if (!isPrintableAscii(key_id, MAX_KEY_ID_LEN)) return error.InvalidIdentifier;

    const principals_raw = try r.readString();
    var pr: WireReader = .{ .buf = principals_raw };
    var principal_count: usize = 0;
    var principal_matched = false;
    while (pr.remaining() > 0) {
        principal_count += 1;
        if (principal_count > MAX_PRINCIPALS) return error.TooManyPrincipals;
        const p = try pr.readString();
        if (!isPrintableAscii(p, MAX_PRINCIPAL_LEN)) return error.InvalidIdentifier;
        if (std.mem.eql(u8, p, expected_principal)) {
            principal_matched = true;
        }
    }
    if (principal_count == 0) return error.EmptyPrincipals;

    const valid_after = try r.readU64();
    const valid_before = try r.readU64();
    if (valid_before <= valid_after) return error.InvalidTtl;

    _ = try r.readString(); // critical options
    _ = try r.readString(); // extensions
    _ = try r.readString(); // reserved

    const sig_key_blob = try r.readString();
    const parsed_ca_pk = try decodeEd25519PublicKeyBlob(sig_key_blob);
    const signed_prefix_end = r.pos;

    const sig_blob = try r.readString();
    if (r.remaining() != 0) return error.InvalidFormat;
    const sig_bytes = try decodeEd25519SignatureBlob(sig_blob);

    if (!std.crypto.timing_safe.eql([ED25519_PK_LEN]u8, parsed_ca_pk, ca_pk.*)) {
        return error.CaKeyMismatch;
    }

    const pk_obj = Ed25519.PublicKey.fromBytes(ca_pk.*) catch return error.InvalidKey;
    const sig_obj = Ed25519.Signature.fromBytes(sig_bytes);
    sig_obj.verifyStrict(cert_blob[0..signed_prefix_end], pk_obj) catch return error.SignatureInvalid;

    if (now_unix < valid_after) return error.CertNotYetValid;
    if (now_unix >= valid_before) return error.CertExpired;
    if (!principal_matched) return error.PrincipalMismatch;

    var out: VerifiedCert = .{
        .serial = serial,
        .user_pk = user_pk[0..ED25519_PK_LEN].*,
        .valid_after = valid_after,
        .valid_before = valid_before,
        .key_id_len = @intCast(key_id.len),
    };
    @memcpy(out.key_id[0..key_id.len], key_id);
    return out;
}

const IdentitySlot = struct {
    active: bool = false,
    seed: wipe.Secret(ED25519_SEED_LEN) = .empty,
    key_blob: [MAX_KEY_BLOB_LEN]u8 = @splat(0),
    key_blob_len: u16 = 0,
    comment: [MAX_COMMENT_LEN]u8 = @splat(0),
    comment_len: u8 = 0,
    issued_at: u64 = 0,
    expires_at: u64 = 0,

    fn keyBlobSlice(self: *const IdentitySlot) []const u8 {
        return self.key_blob[0..@min(self.key_blob_len, MAX_KEY_BLOB_LEN)];
    }

    fn commentSlice(self: *const IdentitySlot) []const u8 {
        return self.comment[0..@min(self.comment_len, MAX_COMMENT_LEN)];
    }

    fn clear(self: *IdentitySlot) void {
        self.seed.deinit();
        wipe.array(MAX_KEY_BLOB_LEN, &self.key_blob);
        wipe.array(MAX_COMMENT_LEN, &self.comment);
        self.key_blob_len = 0;
        self.comment_len = 0;
        self.issued_at = 0;
        self.expires_at = 0;
        self.active = false;
    }
};

/// Zero-heap, sans-IO OpenSSH `ssh-agent` protocol engine.
/// Holds bounded-TTL Ed25519 signing seeds (raw `ssh-ed25519` or cert-backed
/// `ssh-ed25519-cert-v01@openssh.com`), answers `REQUEST_IDENTITIES` and
/// `SIGN_REQUEST` frames, and refuses mutating or unknown agent requests.
pub const AgentStore = struct {
    slots: [MAX_IDENTITIES]IdentitySlot = @splat(.{}),
    active_count: usize = 0,

    pub fn deinit(self: *AgentStore) void {
        for (&self.slots) |*s| s.clear();
        self.active_count = 0;
    }

    pub fn assertInvariants(self: *const AgentStore) void {
        var counted: usize = 0;
        for (&self.slots, 0..) |*s, i| {
            if (!s.active) {
                for (s.seed.asSlice()) |b| std.debug.assert(b == 0);
                std.debug.assert(s.key_blob_len == 0 and s.comment_len == 0);
                continue;
            }
            counted += 1;
            std.debug.assert(s.key_blob_len > 0 and s.key_blob_len <= MAX_KEY_BLOB_LEN);
            std.debug.assert(s.comment_len <= MAX_COMMENT_LEN);
            std.debug.assert(s.expires_at > s.issued_at);
            std.debug.assert(s.expires_at - s.issued_at <= MAX_CERT_TTL_SECS);
            for (self.slots[i + 1 ..]) |*other| {
                if (!other.active) continue;
                std.debug.assert(!std.mem.eql(u8, s.keyBlobSlice(), other.keyBlobSlice()));
            }
        }
        std.debug.assert(counted == self.active_count);
    }

    fn stateHash64(self: *const AgentStore) u64 {
        var h = std.hash.Wyhash.init(0xca15_5017_0001_0001);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf8, @intCast(self.active_count), .little);
        h.update(&buf8);
        for (&self.slots) |*s| {
            h.update(&.{@intFromBool(s.active)});
            if (!s.active) continue;
            h.update(s.seed.asSlice());
            h.update(s.keyBlobSlice());
            h.update(s.commentSlice());
            std.mem.writeInt(u64, &buf8, s.issued_at, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, s.expires_at, .little);
            h.update(&buf8);
        }
        return h.final();
    }

    /// Registers a bounded-TTL raw `ssh-ed25519` signing identity in the agent.
    /// Leaves `self` untouched on any error.
    pub fn addEd25519Key(
        self: *AgentStore,
        seed: *const wipe.Secret(ED25519_SEED_LEN),
        comment: []const u8,
        now_unix: u64,
        ttl_secs: u64,
    ) Error![ED25519_PUBKEY_BLOB_LEN]u8 {
        var kp = Ed25519.KeyPair.generateDeterministic(seed.asSlice()[0..ED25519_SEED_LEN].*) catch {
            return error.InvalidKey;
        };
        defer wipe.slice(std.mem.asBytes(&kp));

        var pub_blob: [ED25519_PUBKEY_BLOB_LEN]u8 = undefined;
        encodeEd25519PublicKeyBlob(&kp.public_key.bytes, &pub_blob);
        try self.addKeyWithBlob(seed, &pub_blob, comment, now_unix, ttl_secs);
        return pub_blob;
    }

    /// Registers a bounded-TTL Ed25519 identity backed by an OpenSSH certificate blob
    /// (`ssh-ed25519-cert-v01@openssh.com`). Verifies the cert's embedded public key matches `seed`.
    pub fn addCertifiedKey(
        self: *AgentStore,
        seed: *const wipe.Secret(ED25519_SEED_LEN),
        cert_blob: []const u8,
        comment: []const u8,
        now_unix: u64,
        ttl_secs: u64,
    ) Error!void {
        var kp = Ed25519.KeyPair.generateDeterministic(seed.asSlice()[0..ED25519_SEED_LEN].*) catch {
            return error.InvalidKey;
        };
        defer wipe.slice(std.mem.asBytes(&kp));

        // Verify cert_blob is an ssh-ed25519-cert-v01@openssh.com whose embedded user_pk matches seed
        var r: WireReader = .{ .buf = cert_blob };
        const ctype = try r.readString();
        if (!std.mem.eql(u8, ctype, ED25519_CERT_TYPE)) return error.InvalidFormat;
        _ = try r.readString(); // nonce
        const cert_pk = try r.readString();
        if (cert_pk.len != ED25519_PK_LEN) return error.InvalidFormat;
        if (!std.crypto.timing_safe.eql([ED25519_PK_LEN]u8, cert_pk[0..ED25519_PK_LEN].*, kp.public_key.bytes)) {
            return error.InvalidKey;
        }

        try self.addKeyWithBlob(seed, cert_blob, comment, now_unix, ttl_secs);
    }

    fn addKeyWithBlob(
        self: *AgentStore,
        seed: *const wipe.Secret(ED25519_SEED_LEN),
        key_blob: []const u8,
        comment: []const u8,
        now_unix: u64,
        ttl_secs: u64,
    ) Error!void {
        if (slicesOverlap(std.mem.asBytes(self), seed.asSlice()) or
            slicesOverlap(std.mem.asBytes(self), key_blob) or
            slicesOverlap(std.mem.asBytes(self), comment))
        {
            return error.OverlappingBuffers;
        }
        if (key_blob.len == 0 or key_blob.len > MAX_KEY_BLOB_LEN) return error.InvalidFormat;
        if (comment.len > 0 and !isPrintableAscii(comment, MAX_COMMENT_LEN)) return error.InvalidIdentifier;
        if (ttl_secs == 0 or ttl_secs > MAX_CERT_TTL_SECS) return error.InvalidTtl;
        const exp = std.math.add(u64, now_unix, ttl_secs) catch return error.InvalidTtl;

        var free_idx: ?usize = null;
        for (&self.slots, 0..) |*s, i| {
            if (!s.active) {
                if (free_idx == null) free_idx = i;
                continue;
            }
            if (std.mem.eql(u8, s.keyBlobSlice(), key_blob)) return error.DuplicateKey;
        }
        const idx = free_idx orelse return error.StoreFull;

        var slot: IdentitySlot = .{
            .active = true,
            .key_blob_len = @intCast(key_blob.len),
            .comment_len = @intCast(comment.len),
            .issued_at = now_unix,
            .expires_at = exp,
        };
        defer slot.clear();

        slot.seed.copyFrom(seed.asSlice()[0..ED25519_SEED_LEN]);
        @memcpy(slot.key_blob[0..key_blob.len], key_blob);
        if (comment.len > 0) @memcpy(slot.comment[0..comment.len], comment);

        self.slots[idx] = slot;
        self.active_count += 1;
    }

    /// Revokes and securely wipes a single identity by its public key or cert wire blob.
    pub fn revokeKey(self: *AgentStore, key_blob: []const u8) bool {
        for (&self.slots) |*s| {
            if (s.active and std.mem.eql(u8, s.keyBlobSlice(), key_blob)) {
                s.clear();
                self.active_count -= 1;
                return true;
            }
        }
        return false;
    }

    /// Wipes and removes all identities whose `expires_at <= now_unix`.
    pub fn pruneExpired(self: *AgentStore, now_unix: u64) usize {
        var pruned: usize = 0;
        for (&self.slots) |*s| {
            if (s.active and now_unix >= s.expires_at) {
                s.clear();
                self.active_count -= 1;
                pruned += 1;
            }
        }
        return pruned;
    }

    /// Handles one length-prefixed OpenSSH `ssh-agent` request frame (`uint32 len || byte type || payload`)
    /// and writes the length-prefixed response frame into `out`.
    /// Unknown, mutating, expired, or malformed requests fail closed with `SSH_AGENT_FAILURE`.
    pub fn handleFrame(
        self: *const AgentStore,
        request_frame: []const u8,
        now_unix: u64,
        out: []u8,
    ) Error![]u8 {
        if (slicesOverlap(request_frame, out) or slicesOverlap(std.mem.asBytes(self), out)) {
            return error.OverlappingBuffers;
        }
        if (request_frame.len < 4) return error.InvalidFormat;
        const body_len = std.mem.readInt(u32, request_frame[0..4], .big);
        if (body_len == 0 or body_len > MAX_AGENT_MSG_LEN) return error.MessageTooLarge;
        if (request_frame.len != 4 + body_len) return error.InvalidFormat;

        const body = request_frame[4..];
        var r: WireReader = .{ .buf = body };
        const msg_type = try r.readU8();

        switch (msg_type) {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if (r.remaining() != 0) return writeFailureFrame(out);
                return self.writeIdentitiesAnswer(now_unix, out);
            },
            SSH_AGENTC_SIGN_REQUEST => {
                const key_blob = r.readString() catch return writeFailureFrame(out);
                const data = r.readString() catch return writeFailureFrame(out);
                const flags = r.readU32() catch return writeFailureFrame(out);
                if (r.remaining() != 0) return writeFailureFrame(out);
                if (flags != 0) return writeFailureFrame(out);
                if (data.len > MAX_SIGN_DATA_LEN) return writeFailureFrame(out);

                var matched_idx: ?usize = null;
                for (&self.slots, 0..) |*s, i| {
                    if (s.active and std.mem.eql(u8, s.keyBlobSlice(), key_blob)) {
                        matched_idx = i;
                        break;
                    }
                }
                const idx = matched_idx orelse return writeFailureFrame(out);
                const slot = &self.slots[idx];
                if (now_unix < slot.issued_at or now_unix >= slot.expires_at) {
                    return writeFailureFrame(out);
                }

                var kp = Ed25519.KeyPair.generateDeterministic(slot.seed.asSlice()[0..ED25519_SEED_LEN].*) catch {
                    return writeFailureFrame(out);
                };
                defer wipe.slice(std.mem.asBytes(&kp));

                const sig = kp.sign(data, null) catch return writeFailureFrame(out);
                const sig_bytes = sig.toBytes();
                var sig_blob: [ED25519_SIG_BLOB_LEN]u8 = undefined;
                encodeEd25519SignatureBlob(&sig_bytes, &sig_blob);

                return writeSignResponseFrame(&sig_blob, out);
            },
            else => return writeFailureFrame(out),
        }
    }

    fn writeIdentitiesAnswer(self: *const AgentStore, now_unix: u64, out: []u8) Error![]u8 {
        if (out.len < 9) return error.OutputTooSmall;
        var w: WireWriter = .{ .buf = out };
        try w.writeU32(0); // length placeholder
        try w.writeU8(SSH_AGENT_IDENTITIES_ANSWER);

        var nkeys: u32 = 0;
        for (&self.slots) |*s| {
            if (s.active and now_unix >= s.issued_at and now_unix < s.expires_at) {
                nkeys += 1;
            }
        }
        try w.writeU32(nkeys);

        for (&self.slots) |*s| {
            if (s.active and now_unix >= s.issued_at and now_unix < s.expires_at) {
                try w.writeString(s.keyBlobSlice());
                try w.writeString(s.commentSlice());
            }
        }

        std.mem.writeInt(u32, out[0..4], @intCast(w.pos - 4), .big);
        return out[0..w.pos];
    }
};

fn writeFailureFrame(out: []u8) Error![]u8 {
    if (out.len < 5) return error.OutputTooSmall;
    std.mem.writeInt(u32, out[0..4], 1, .big);
    out[4] = SSH_AGENT_FAILURE;
    return out[0..5];
}

fn writeSignResponseFrame(sig_blob: *const [ED25519_SIG_BLOB_LEN]u8, out: []u8) Error![]u8 {
    const body_len: u32 = 1 + 4 + ED25519_SIG_BLOB_LEN;
    if (out.len < 4 + body_len) return error.OutputTooSmall;
    var w: WireWriter = .{ .buf = out };
    try w.writeU32(body_len);
    try w.writeU8(SSH_AGENT_SIGN_RESPONSE);
    try w.writeString(sig_blob);
    return out[0..w.pos];
}

/// Helper to build a length-prefixed `SSH_AGENTC_REQUEST_IDENTITIES` request frame.
pub fn encodeRequestIdentitiesFrame(out: *[5]u8) void {
    std.mem.writeInt(u32, out[0..4], 1, .big);
    out[4] = SSH_AGENTC_REQUEST_IDENTITIES;
}

/// Helper to build a length-prefixed `SSH_AGENTC_SIGN_REQUEST` frame.
pub fn encodeSignRequestFrame(
    key_blob: []const u8,
    data: []const u8,
    flags: u32,
    out: []u8,
) Error![]u8 {
    if (slicesOverlap(key_blob, out) or slicesOverlap(data, out)) return error.OverlappingBuffers;
    var w: WireWriter = .{ .buf = out };
    try w.writeU32(0); // length placeholder
    try w.writeU8(SSH_AGENTC_SIGN_REQUEST);
    try w.writeString(key_blob);
    try w.writeString(data);
    try w.writeU32(flags);
    std.mem.writeInt(u32, out[0..4], @intCast(w.pos - 4), .big);
    return out[0..w.pos];
}

test "OpenSSH Ed25519 user certificate sign/verify, tamper, principal, and expiry checks" {
    var ca_seed: wipe.Secret(ED25519_SEED_LEN) = .empty;
    defer ca_seed.deinit();
    ca_seed.copyFrom(&@as([ED25519_SEED_LEN]u8, @splat(0x11)));

    var ca_kp = try Ed25519.KeyPair.generateDeterministic(ca_seed.asSlice()[0..ED25519_SEED_LEN].*);
    defer wipe.slice(std.mem.asBytes(&ca_kp));

    var user_seed: wipe.Secret(ED25519_SEED_LEN) = .empty;
    defer user_seed.deinit();
    user_seed.copyFrom(&@as([ED25519_SEED_LEN]u8, @splat(0x22)));

    var user_kp = try Ed25519.KeyPair.generateDeterministic(user_seed.asSlice()[0..ED25519_SEED_LEN].*);
    defer wipe.slice(std.mem.asBytes(&user_kp));

    const nonce: [CERT_NONCE_LEN]u8 = @splat(0x33);
    const principals = [_][]const u8{ "git", "runner-01" };
    const now: u64 = 1_700_000_000;

    var cert_buf: [1024]u8 = undefined;
    const cert = try signUserCertDeterministic(
        &ca_seed,
        &user_kp.public_key.bytes,
        &nonce,
        .{
            .serial = 42,
            .key_id = "runner-01-session",
            .principals = &principals,
            .valid_after = now,
            .valid_before = now + 900,
        },
        &cert_buf,
    );

    const verified = try verifyUserCert(cert, &ca_kp.public_key.bytes, "git", now + 100);
    try std.testing.expectEqual(@as(u64, 42), verified.serial);
    try std.testing.expectEqualSlices(u8, &user_kp.public_key.bytes, &verified.user_pk);
    try std.testing.expectEqualStrings("runner-01-session", verified.keyIdSlice());

    // Wrong principal, not-yet-valid, expired, wrong CA, and bit-flip all fail closed
    try std.testing.expectError(error.PrincipalMismatch, verifyUserCert(cert, &ca_kp.public_key.bytes, "root", now + 100));
    try std.testing.expectError(error.CertNotYetValid, verifyUserCert(cert, &ca_kp.public_key.bytes, "git", now - 1));
    try std.testing.expectError(error.CertExpired, verifyUserCert(cert, &ca_kp.public_key.bytes, "git", now + 900));

    const wrong_ca: [ED25519_PK_LEN]u8 = @splat(0x99);
    try std.testing.expectError(error.CaKeyMismatch, verifyUserCert(cert, &wrong_ca, "git", now + 100));

    var tampered = cert_buf;
    tampered[60] ^= 0x01;
    try std.testing.expectError(error.SignatureInvalid, verifyUserCert(tampered[0..cert.len], &ca_kp.public_key.bytes, "git", now + 100));
}

test "AgentStore handles REQUEST_IDENTITIES, SIGN_REQUEST, cert-backed keys, expiry, and read-only refusal" {
    var store: AgentStore = .{};
    defer store.deinit();
    store.assertInvariants();

    var seed: wipe.Secret(ED25519_SEED_LEN) = .empty;
    defer seed.deinit();
    seed.copyFrom(&@as([ED25519_SEED_LEN]u8, @splat(0x44)));

    const now: u64 = 1_700_000_000;
    const pub_blob = try store.addEd25519Key(&seed, "git-signing", now, 300);
    store.assertInvariants();

    // 1. REQUEST_IDENTITIES returns 1 key
    var req_id: [5]u8 = undefined;
    encodeRequestIdentitiesFrame(&req_id);
    var resp_buf: [2048]u8 = undefined;
    const id_resp = try store.handleFrame(&req_id, now + 10, &resp_buf);
    var r: WireReader = .{ .buf = id_resp[4..] };
    try std.testing.expectEqual(SSH_AGENT_IDENTITIES_ANSWER, try r.readU8());
    try std.testing.expectEqual(@as(u32, 1), try r.readU32());
    try std.testing.expectEqualSlices(u8, &pub_blob, try r.readString());
    try std.testing.expectEqualStrings("git-signing", try r.readString());
    try std.testing.expectEqual(@as(usize, 0), r.remaining());

    // 2. SIGN_REQUEST produces a strictly verifiable Ed25519 signature
    const payload = "commit-or-ssh-session-challenge";
    var sign_req_buf: [256]u8 = undefined;
    const sign_req = try encodeSignRequestFrame(&pub_blob, payload, 0, &sign_req_buf);
    const sign_resp = try store.handleFrame(sign_req, now + 10, &resp_buf);

    var sr: WireReader = .{ .buf = sign_resp[4..] };
    try std.testing.expectEqual(SSH_AGENT_SIGN_RESPONSE, try sr.readU8());
    const sig_blob = try sr.readString();
    try std.testing.expectEqual(@as(usize, 0), sr.remaining());

    const sig_bytes = try decodeEd25519SignatureBlob(sig_blob);
    const pk_bytes = try decodeEd25519PublicKeyBlob(&pub_blob);
    const pk_obj = try Ed25519.PublicKey.fromBytes(pk_bytes);
    const sig_obj = Ed25519.Signature.fromBytes(sig_bytes);
    try sig_obj.verifyStrict(payload, pk_obj);

    // 3. Non-zero flags, unknown message type (e.g. ADD_IDENTITY=17), and expired time fail closed
    const bad_flags_req = try encodeSignRequestFrame(&pub_blob, payload, 2, &sign_req_buf);
    const bf_resp = try store.handleFrame(bad_flags_req, now + 10, &resp_buf);
    try std.testing.expectEqual(SSH_AGENT_FAILURE, bf_resp[4]);

    const add_id_req = [_]u8{ 0, 0, 0, 1, 17 };
    const mut_resp = try store.handleFrame(&add_id_req, now + 10, &resp_buf);
    try std.testing.expectEqual(SSH_AGENT_FAILURE, mut_resp[4]);

    const exp_resp = try store.handleFrame(sign_req, now + 300, &resp_buf);
    try std.testing.expectEqual(SSH_AGENT_FAILURE, exp_resp[4]);

    // 4. Expired key is hidden from REQUEST_IDENTITIES and reclaimed by pruneExpired
    const exp_id_resp = try store.handleFrame(&req_id, now + 300, &resp_buf);
    var er: WireReader = .{ .buf = exp_id_resp[4..] };
    try std.testing.expectEqual(SSH_AGENT_IDENTITIES_ANSWER, try er.readU8());
    try std.testing.expectEqual(@as(u32, 0), try er.readU32());
    try std.testing.expectEqual(@as(usize, 1), store.pruneExpired(now + 300));
    store.assertInvariants();
}

test "AgentStore seeded DST chaos driver preserves invariants and error-path atomicity" {
    var store: AgentStore = .{};
    defer store.deinit();
    store.assertInvariants();

    var prng = std.Random.DefaultPrng.init(0xca15_5017_f00d_cafe);
    const rng = prng.random();

    var known_blobs: [MAX_IDENTITIES][ED25519_PUBKEY_BLOB_LEN]u8 = @splat(@splat(0));
    var known_count: usize = 0;
    var now: u64 = 1_700_000_000;

    var req_buf: [512]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;

    for (0..150) |_| {
        const op = rng.uintLessThan(u8, 6);
        switch (op) {
            0, 1 => {
                var seed: wipe.Secret(ED25519_SEED_LEN) = .empty;
                defer seed.deinit();
                rng.bytes(seed.asMutSlice());
                const ttl = rng.uintLessThan(u64, 300) + 1;
                const before = store.stateHash64();
                if (store.addEd25519Key(&seed, "dst-key", now, ttl)) |blob| {
                    if (known_count < MAX_IDENTITIES) {
                        known_blobs[known_count] = blob;
                        known_count += 1;
                    }
                } else |_| {
                    try std.testing.expectEqual(before, store.stateHash64());
                }
                store.assertInvariants();
            },
            2 => {
                // Sign request against known key (valid or expired/revoked)
                if (known_count > 0) {
                    const idx = rng.uintLessThan(usize, known_count);
                    const req = try encodeSignRequestFrame(&known_blobs[idx], "dst-challenge", 0, &req_buf);
                    const resp = try store.handleFrame(req, now, &resp_buf);
                    try std.testing.expect(resp[4] == SSH_AGENT_SIGN_RESPONSE or resp[4] == SSH_AGENT_FAILURE);
                }
                store.assertInvariants();
            },
            3 => {
                // Request identities
                var req_id: [5]u8 = undefined;
                encodeRequestIdentitiesFrame(&req_id);
                const resp = try store.handleFrame(&req_id, now, &resp_buf);
                try std.testing.expectEqual(SSH_AGENT_IDENTITIES_ANSWER, resp[4]);
                store.assertInvariants();
            },
            4 => {
                // Revoke a known key
                if (known_count > 0) {
                    const idx = rng.uintLessThan(usize, known_count);
                    _ = store.revokeKey(&known_blobs[idx]);
                }
                store.assertInvariants();
            },
            else => {
                // Advance clock + prune expired + error-path atomicity check
                now += rng.uintLessThan(u64, 200);
                _ = store.pruneExpired(now);
                var bad_seed: wipe.Secret(ED25519_SEED_LEN) = .empty;
                defer bad_seed.deinit();
                const before = store.stateHash64();
                try std.testing.expectError(error.InvalidTtl, store.addEd25519Key(&bad_seed, "bad", now, 0));
                try std.testing.expectEqual(before, store.stateHash64());
                store.assertInvariants();
            },
        }
    }
}
