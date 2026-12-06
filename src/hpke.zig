const std = @import("std");
const wipe = @import("wipe.zig");
const bech32 = @import("bech32.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const P256 = std.crypto.ecc.P256;
const HybridXWing = std.crypto.kem.hybrid.MlKem768X25519;
const HybridMlKem768P256 = std.crypto.kem.hybrid.MlKem768P256;

pub const MODE_BASE: u8 = 0x00;
pub const KDF_HKDF_SHA256: u16 = 0x0001;
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

pub const KEM_DHKEM_P256: u16 = 0x0010;
pub const KEM_MLKEM768_P256: u16 = 0x0050;
pub const KEM_MLKEM768_X25519: u16 = 0x647a;

pub const KEY_LEN: usize = ChaCha20Poly1305.key_length;
pub const NONCE_LEN: usize = ChaCha20Poly1305.nonce_length;
pub const TAG_LEN: usize = ChaCha20Poly1305.tag_length;
pub const HASH_LEN: usize = HkdfSha256.prk_length;
pub const SHARED_SECRET_LEN: usize = 32;
pub const MAX_EXPORT_LEN: usize = 255 * HASH_LEN;
pub const MAX_PLAINTEXT_LEN: u64 = 64 * ((@as(u64, 1) << 32) - 1);

pub const Error = error{
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidEncapsulatedKey,
    DeriveKeyPairFailed,
    EncapsFailed,
    DecapsFailed,
    UninitializedContext,
    InvalidRole,
    InvalidCiphertext,
    OpenFailed,
    OutputTooSmall,
    OutputTooLarge,
    OverlappingBuffers,
    MessageLimitReached,
};

pub const Role = enum {
    sender,
    recipient,
};

pub const Kem = enum(u16) {
    dhkem_p256 = KEM_DHKEM_P256,
    mlkem768_p256 = KEM_MLKEM768_P256,
    mlkem768_x25519 = KEM_MLKEM768_X25519,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn hpkeSuiteId(kem: Kem) [10]u8 {
    var id: [10]u8 = undefined;
    @memcpy(id[0..4], "HPKE");
    std.mem.writeInt(u16, id[4..6], @backingInt(kem), .big);
    std.mem.writeInt(u16, id[6..8], KDF_HKDF_SHA256, .big);
    std.mem.writeInt(u16, id[8..10], AEAD_CHACHA20_POLY1305, .big);
    return id;
}

fn kemSuiteId(kem_id: u16) [5]u8 {
    var id: [5]u8 = undefined;
    @memcpy(id[0..3], "KEM");
    std.mem.writeInt(u16, id[3..5], kem_id, .big);
    return id;
}

fn labeledExtract(
    suite_id: []const u8,
    salt: []const u8,
    label: []const u8,
    ikm: []const u8,
    out: *[HASH_LEN]u8,
) void {
    var st = HkdfSha256.extractInit(salt);
    defer wipe.value(HmacSha256, &st);
    st.update("HPKE-v1");
    st.update(suite_id);
    st.update(label);
    st.update(ikm);
    st.final(out);
}

fn labeledExpand(
    suite_id: []const u8,
    prk: *const [HASH_LEN]u8,
    label: []const u8,
    info: []const u8,
    out: []u8,
) Error!void {
    if (out.len > MAX_EXPORT_LEN) return error.OutputTooLarge;
    if (out.len == 0) return;

    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, @intCast(out.len), .big);

    var prev: [HASH_LEN]u8 = undefined;
    defer wipe.array(HASH_LEN, &prev);

    var written: usize = 0;
    var counter: u16 = 1;
    while (written < out.len) : (counter += 1) {
        var st = HmacSha256.init(prk);
        defer wipe.value(HmacSha256, &st);
        if (written > 0) st.update(&prev);
        st.update(&len_be);
        st.update("HPKE-v1");
        st.update(suite_id);
        st.update(label);
        st.update(info);
        st.update(&[_]u8{@intCast(counter)});
        st.final(&prev);

        const take = @min(HASH_LEN, out.len - written);
        @memcpy(out[written..][0..take], prev[0..take]);
        written += take;
    }
}

/// RFC 9180 HPKE Base-mode encryption/decryption context (HKDF-SHA256 + ChaCha20Poly1305).
/// Always initialize in place via a setup function and call `deinit()` when finished.
pub const Context = struct {
    suite_id: [10]u8 = @splat(0),
    key: wipe.Secret(KEY_LEN) = .empty,
    base_nonce: [NONCE_LEN]u8 = @splat(0),
    exporter_secret: wipe.Secret(HASH_LEN) = .empty,
    seq: u64 = 0,
    role: Role = .recipient,
    initialized: bool = false,

    pub const empty: Context = .{};

    pub fn deinit(self: *Context) void {
        self.initialized = false;
        self.role = .recipient;
        wipe.array(10, &self.suite_id);
        self.key.deinit();
        wipe.array(NONCE_LEN, &self.base_nonce);
        self.exporter_secret.deinit();
        wipe.value(u64, &self.seq);
    }

    pub fn initFromSharedSecret(
        self: *Context,
        kem: Kem,
        role: Role,
        shared_secret: *const wipe.Secret(SHARED_SECRET_LEN),
        info: []const u8,
    ) Error!void {
        self.initialized = false;
        errdefer self.deinit();
        self.suite_id = hpkeSuiteId(kem);
        self.role = role;
        self.seq = 0;

        var psk_id_hash: [HASH_LEN]u8 = undefined;
        defer wipe.array(HASH_LEN, &psk_id_hash);
        labeledExtract(&self.suite_id, "", "psk_id_hash", "", &psk_id_hash);

        var info_hash: [HASH_LEN]u8 = undefined;
        defer wipe.array(HASH_LEN, &info_hash);
        labeledExtract(&self.suite_id, "", "info_hash", info, &info_hash);

        var ks_ctx: [1 + 2 * HASH_LEN]u8 = undefined;
        defer wipe.array(ks_ctx.len, &ks_ctx);
        ks_ctx[0] = MODE_BASE;
        @memcpy(ks_ctx[1 .. 1 + HASH_LEN], &psk_id_hash);
        @memcpy(ks_ctx[1 + HASH_LEN ..], &info_hash);

        var secret: [HASH_LEN]u8 = undefined;
        defer wipe.array(HASH_LEN, &secret);
        labeledExtract(&self.suite_id, shared_secret.asSlice(), "secret", "", &secret);

        try labeledExpand(&self.suite_id, &secret, "key", &ks_ctx, self.key.asMutSlice());
        try labeledExpand(&self.suite_id, &secret, "base_nonce", &ks_ctx, &self.base_nonce);
        try labeledExpand(&self.suite_id, &secret, "exp", &ks_ctx, self.exporter_secret.asMutSlice());
        self.initialized = true;
    }

    fn computeNonce(self: *const Context, out: *[NONCE_LEN]u8) void {
        out.* = self.base_nonce;
        var seq_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_be, self.seq, .big);
        for (0..8) |i| {
            out[4 + i] ^= seq_be[i];
        }
    }

    pub fn seal(
        self: *Context,
        aad: []const u8,
        plaintext: []const u8,
        ciphertext_out: []u8,
    ) Error![]u8 {
        if (!self.initialized) return error.UninitializedContext;
        if (self.role != .sender) return error.InvalidRole;
        if (self.seq == std.math.maxInt(u64)) return error.MessageLimitReached;
        if (@as(u64, plaintext.len) > MAX_PLAINTEXT_LEN) return error.OutputTooLarge;
        const total_len = std.math.add(usize, plaintext.len, TAG_LEN) catch return error.OutputTooSmall;
        if (ciphertext_out.len < total_len) return error.OutputTooSmall;
        if (slicesOverlap(ciphertext_out[0..total_len], plaintext) or
            slicesOverlap(ciphertext_out[0..total_len], aad))
        {
            return error.OverlappingBuffers;
        }

        var nonce: [NONCE_LEN]u8 = undefined;
        defer wipe.array(NONCE_LEN, &nonce);
        self.computeNonce(&nonce);

        var key_copy: [KEY_LEN]u8 = self.key.asSlice()[0..KEY_LEN].*;
        defer wipe.array(KEY_LEN, &key_copy);

        const ct_body = ciphertext_out[0..plaintext.len];
        const tag_ptr: *[TAG_LEN]u8 = ciphertext_out[plaintext.len..][0..TAG_LEN];
        ChaCha20Poly1305.encrypt(ct_body, tag_ptr, plaintext, aad, nonce, key_copy);
        self.seq += 1;
        return ciphertext_out[0..total_len];
    }

    pub fn open(
        self: *Context,
        aad: []const u8,
        ciphertext: []const u8,
        plaintext_out: []u8,
    ) Error![]u8 {
        if (!self.initialized) return error.UninitializedContext;
        if (self.role != .recipient) return error.InvalidRole;
        if (self.seq == std.math.maxInt(u64)) return error.MessageLimitReached;
        if (ciphertext.len < TAG_LEN) return error.InvalidCiphertext;
        const pt_len = ciphertext.len - TAG_LEN;
        if (@as(u64, pt_len) > MAX_PLAINTEXT_LEN) return error.OutputTooLarge;
        if (plaintext_out.len < pt_len) return error.OutputTooSmall;
        if (slicesOverlap(plaintext_out[0..pt_len], ciphertext) or
            slicesOverlap(plaintext_out[0..pt_len], aad))
        {
            return error.OverlappingBuffers;
        }

        errdefer wipe.slice(plaintext_out[0..pt_len]);

        var nonce: [NONCE_LEN]u8 = undefined;
        defer wipe.array(NONCE_LEN, &nonce);
        self.computeNonce(&nonce);

        var key_copy: [KEY_LEN]u8 = self.key.asSlice()[0..KEY_LEN].*;
        defer wipe.array(KEY_LEN, &key_copy);

        const ct_body = ciphertext[0..pt_len];
        const tag: [TAG_LEN]u8 = ciphertext[pt_len..][0..TAG_LEN].*;
        ChaCha20Poly1305.decrypt(plaintext_out[0..pt_len], ct_body, tag, aad, nonce, key_copy) catch {
            return error.OpenFailed;
        };
        self.seq += 1;
        return plaintext_out[0..pt_len];
    }

    pub fn exportSecret(self: *const Context, exporter_context: []const u8, out: []u8) Error!void {
        if (!self.initialized) return error.UninitializedContext;
        if (slicesOverlap(out, exporter_context)) return error.OverlappingBuffers;
        errdefer wipe.slice(out);
        try labeledExpand(&self.suite_id, self.exporter_secret.asSlice()[0..HASH_LEN], "sec", exporter_context, out);
    }
};

fn HybridSuite(comptime kem_enum: Kem, comptime Impl: type) type {
    return struct {
        pub const KEM_ID: u16 = @backingInt(kem_enum);
        pub const PUBLIC_KEY_LEN: usize = Impl.PublicKey.encoded_length;
        pub const SECRET_KEY_LEN: usize = Impl.SecretKey.encoded_length;
        pub const ENC_LEN: usize = Impl.EncapsulatedSecret.ciphertext_length;
        pub const ENCAPS_SEED_LEN: usize = Impl.encaps_seed_length;

        pub fn derivePublicKey(
            seed: *const wipe.Secret(SECRET_KEY_LEN),
            pk_out: *[PUBLIC_KEY_LEN]u8,
        ) Error!void {
            errdefer wipe.array(PUBLIC_KEY_LEN, pk_out);
            var seed_copy: [SECRET_KEY_LEN]u8 = seed.asSlice()[0..SECRET_KEY_LEN].*;
            defer wipe.array(SECRET_KEY_LEN, &seed_copy);
            var kp = Impl.KeyPair.generateDeterministic(seed_copy) catch return error.DeriveKeyPairFailed;
            defer wipe.array(SECRET_KEY_LEN, &kp.secret_key.seed);
            pk_out.* = kp.public_key.toBytes();
        }

        /// Sets up an HPKE Base-mode sender context deterministically from `encaps_seed`.
        /// Callers MUST supply fresh cryptographically random seed material for every
        /// independent setup outside fixed test vectors; reusing a seed with the same
        /// recipient and `info` reuses the ChaCha20-Poly1305 key and base nonce.
        /// Callers sending multiple records should reuse a single `Context` so its
        /// sequence number advances per record.
        pub fn setupBaseSenderDeterministic(
            pk_r: *const [PUBLIC_KEY_LEN]u8,
            info: []const u8,
            encaps_seed: *const wipe.Secret(ENCAPS_SEED_LEN),
            enc_out: *[ENC_LEN]u8,
            ctx_out: *Context,
        ) Error!void {
            if (slicesOverlap(enc_out, pk_r) or
                slicesOverlap(enc_out, encaps_seed.asSlice()) or
                slicesOverlap(enc_out, info))
            {
                return error.OverlappingBuffers;
            }
            ctx_out.deinit();
            errdefer wipe.array(ENC_LEN, enc_out);
            errdefer ctx_out.deinit();

            const pk = Impl.PublicKey.fromBytes(pk_r);
            var enc_res = pk.encapsDeterministic(encaps_seed.asSlice()[0..ENCAPS_SEED_LEN]) catch return error.EncapsFailed;
            defer wipe.array(SHARED_SECRET_LEN, &enc_res.shared_secret);

            var ss: wipe.Secret(SHARED_SECRET_LEN) = .empty;
            defer ss.deinit();
            ss.copyFrom(&enc_res.shared_secret);

            enc_out.* = enc_res.ciphertext;
            try ctx_out.initFromSharedSecret(kem_enum, .sender, &ss, info);
        }

        pub fn setupBaseRecipient(
            enc: *const [ENC_LEN]u8,
            sk_r: *const wipe.Secret(SECRET_KEY_LEN),
            info: []const u8,
            ctx_out: *Context,
        ) Error!void {
            ctx_out.deinit();
            errdefer ctx_out.deinit();

            var sk_copy = Impl.SecretKey.fromBytes(sk_r.asSlice()[0..SECRET_KEY_LEN]);
            defer wipe.array(SECRET_KEY_LEN, &sk_copy.seed);

            var raw_ss = sk_copy.decaps(enc) catch return error.DecapsFailed;
            defer wipe.array(SHARED_SECRET_LEN, &raw_ss);

            var ss: wipe.Secret(SHARED_SECRET_LEN) = .empty;
            defer ss.deinit();
            ss.copyFrom(&raw_ss);

            try ctx_out.initFromSharedSecret(kem_enum, .recipient, &ss, info);
        }

        /// One-shot HPKE Base-mode seal using deterministic `encaps_seed`.
        /// Callers MUST supply fresh cryptographically random seed material for every
        /// call outside fixed test vectors; for multi-record encryption, reuse a single
        /// sender `Context` from `setupBaseSenderDeterministic`.
        pub fn sealBaseDeterministic(
            pk_r: *const [PUBLIC_KEY_LEN]u8,
            info: []const u8,
            aad: []const u8,
            plaintext: []const u8,
            encaps_seed: *const wipe.Secret(ENCAPS_SEED_LEN),
            enc_out: *[ENC_LEN]u8,
            ciphertext_out: []u8,
        ) Error![]u8 {
            if (@as(u64, plaintext.len) > MAX_PLAINTEXT_LEN) return error.OutputTooLarge;
            const total_len = std.math.add(usize, plaintext.len, TAG_LEN) catch return error.OutputTooSmall;
            if (ciphertext_out.len < total_len) return error.OutputTooSmall;
            if (slicesOverlap(enc_out, plaintext) or
                slicesOverlap(enc_out, aad) or
                slicesOverlap(enc_out, ciphertext_out[0..total_len]))
            {
                return error.OverlappingBuffers;
            }

            var ctx: Context = .empty;
            defer ctx.deinit();
            try setupBaseSenderDeterministic(pk_r, info, encaps_seed, enc_out, &ctx);
            return ctx.seal(aad, plaintext, ciphertext_out);
        }

        pub fn openBase(
            enc: *const [ENC_LEN]u8,
            sk_r: *const wipe.Secret(SECRET_KEY_LEN),
            info: []const u8,
            aad: []const u8,
            ciphertext: []const u8,
            plaintext_out: []u8,
        ) Error![]u8 {
            var ctx: Context = .empty;
            defer ctx.deinit();
            try setupBaseRecipient(enc, sk_r, info, &ctx);
            return ctx.open(aad, ciphertext, plaintext_out);
        }
    };
}

/// MLKEM768-X25519 (X-Wing, KEM ID 0x647a) HPKE Base mode suite.
pub const XWing = HybridSuite(.mlkem768_x25519, HybridXWing);

/// MLKEM768-P256 (KEM ID 0x0050) HPKE Base mode suite.
pub const MlKem768P256 = HybridSuite(.mlkem768_p256, HybridMlKem768P256);

/// DHKEM(P-256, HKDF-SHA256) (KEM ID 0x0010) HPKE Base mode suite per RFC 9180.
pub const DhkemP256 = struct {
    pub const KEM_ID: u16 = KEM_DHKEM_P256;
    pub const PUBLIC_KEY_LEN: usize = 65;
    pub const SECRET_KEY_LEN: usize = 32;
    pub const ENC_LEN: usize = 65;
    pub const ENCAPS_SEED_LEN: usize = 32;

    const suite_id = kemSuiteId(KEM_DHKEM_P256);

    pub fn deriveKeyPair(
        ikm: *const wipe.Secret(SECRET_KEY_LEN),
        sk_out: *wipe.Secret(SECRET_KEY_LEN),
        pk_out: *[PUBLIC_KEY_LEN]u8,
    ) Error!void {
        if (slicesOverlap(pk_out, ikm.asSlice()) or slicesOverlap(pk_out, sk_out.asSlice())) {
            return error.OverlappingBuffers;
        }
        errdefer sk_out.deinit();
        errdefer wipe.array(PUBLIC_KEY_LEN, pk_out);

        var dkp_prk: [HASH_LEN]u8 = undefined;
        defer wipe.array(HASH_LEN, &dkp_prk);
        labeledExtract(&suite_id, "", "dkp_prk", ikm.asSlice(), &dkp_prk);

        var candidate: [SECRET_KEY_LEN]u8 = undefined;
        defer wipe.array(SECRET_KEY_LEN, &candidate);

        var counter: u16 = 0;
        while (counter <= 255) : (counter += 1) {
            const c_byte = [1]u8{@intCast(counter)};
            try labeledExpand(&suite_id, &dkp_prk, "candidate", &c_byte, &candidate);
            var scalar = P256.scalar.Scalar.fromBytes(candidate, .big) catch continue;
            defer wipe.value(P256.scalar.Scalar, &scalar);
            if (scalar.isZero()) continue;
            const point = P256.basePoint.mul(candidate, .big) catch return error.DeriveKeyPairFailed;
            sk_out.copyFrom(&candidate);
            pk_out.* = point.toUncompressedSec1();
            return;
        }
        return error.DeriveKeyPairFailed;
    }

    fn extractAndExpand(
        dh: *const [32]u8,
        enc: *const [ENC_LEN]u8,
        pk_r: *const [PUBLIC_KEY_LEN]u8,
        ss_out: *wipe.Secret(SHARED_SECRET_LEN),
    ) Error!void {
        errdefer ss_out.deinit();
        var eae_prk: [HASH_LEN]u8 = undefined;
        defer wipe.array(HASH_LEN, &eae_prk);
        labeledExtract(&suite_id, "", "eae_prk", dh, &eae_prk);

        var kem_context: [ENC_LEN + PUBLIC_KEY_LEN]u8 = undefined;
        @memcpy(kem_context[0..ENC_LEN], enc);
        @memcpy(kem_context[ENC_LEN..], pk_r);
        try labeledExpand(&suite_id, &eae_prk, "shared_secret", &kem_context, ss_out.asMutSlice());
    }

    fn decodeUncompressedP256(bytes: *const [PUBLIC_KEY_LEN]u8) Error!P256 {
        if (bytes[0] != 0x04) return error.InvalidPublicKey;
        return P256.fromSec1(bytes) catch return error.InvalidPublicKey;
    }

    /// Sets up an HPKE Base-mode sender context deterministically from `ephemeral_ikm`.
    /// Callers MUST supply fresh cryptographically random seed material for every
    /// independent setup outside fixed test vectors; reusing `ephemeral_ikm` with the
    /// same recipient and `info` reuses the ChaCha20-Poly1305 key and base nonce.
    /// Callers sending multiple records should reuse a single `Context` so its
    /// sequence number advances per record.
    pub fn setupBaseSenderDeterministic(
        pk_r: *const [PUBLIC_KEY_LEN]u8,
        info: []const u8,
        ephemeral_ikm: *const wipe.Secret(ENCAPS_SEED_LEN),
        enc_out: *[ENC_LEN]u8,
        ctx_out: *Context,
    ) Error!void {
        if (slicesOverlap(enc_out, pk_r) or
            slicesOverlap(enc_out, ephemeral_ikm.asSlice()) or
            slicesOverlap(enc_out, info))
        {
            return error.OverlappingBuffers;
        }
        ctx_out.deinit();
        errdefer wipe.array(ENC_LEN, enc_out);
        errdefer ctx_out.deinit();

        const pk_r_point = try decodeUncompressedP256(pk_r);

        var sk_e: wipe.Secret(SECRET_KEY_LEN) = .empty;
        defer sk_e.deinit();
        var pk_e: [PUBLIC_KEY_LEN]u8 = undefined;
        try deriveKeyPair(ephemeral_ikm, &sk_e, &pk_e);

        var sk_e_copy: [SECRET_KEY_LEN]u8 = sk_e.asSlice()[0..SECRET_KEY_LEN].*;
        defer wipe.array(SECRET_KEY_LEN, &sk_e_copy);
        var shared_point = pk_r_point.mul(sk_e_copy, .big) catch return error.EncapsFailed;
        defer wipe.value(P256, &shared_point);
        var affine = shared_point.affineCoordinates();
        defer wipe.value(@TypeOf(affine), &affine);
        var dh = affine.x.toBytes(.big);
        defer wipe.array(32, &dh);

        var ss: wipe.Secret(SHARED_SECRET_LEN) = .empty;
        defer ss.deinit();
        try extractAndExpand(&dh, &pk_e, pk_r, &ss);

        enc_out.* = pk_e;
        try ctx_out.initFromSharedSecret(.dhkem_p256, .sender, &ss, info);
    }

    pub fn setupBaseRecipient(
        enc: *const [ENC_LEN]u8,
        sk_r: *const wipe.Secret(SECRET_KEY_LEN),
        info: []const u8,
        ctx_out: *Context,
    ) Error!void {
        ctx_out.deinit();
        errdefer ctx_out.deinit();

        const pk_e_point = decodeUncompressedP256(enc) catch return error.InvalidEncapsulatedKey;
        var sk_r_copy: [SECRET_KEY_LEN]u8 = sk_r.asSlice()[0..SECRET_KEY_LEN].*;
        defer wipe.array(SECRET_KEY_LEN, &sk_r_copy);

        var scalar = P256.scalar.Scalar.fromBytes(sk_r_copy, .big) catch return error.InvalidSecretKey;
        defer wipe.value(P256.scalar.Scalar, &scalar);
        if (scalar.isZero()) return error.InvalidSecretKey;

        const pk_r_point = P256.basePoint.mul(sk_r_copy, .big) catch return error.InvalidSecretKey;
        const pk_r = pk_r_point.toUncompressedSec1();

        var shared_point = pk_e_point.mul(sk_r_copy, .big) catch return error.DecapsFailed;
        defer wipe.value(P256, &shared_point);
        var affine = shared_point.affineCoordinates();
        defer wipe.value(@TypeOf(affine), &affine);
        var dh = affine.x.toBytes(.big);
        defer wipe.array(32, &dh);

        var ss: wipe.Secret(SHARED_SECRET_LEN) = .empty;
        defer ss.deinit();
        try extractAndExpand(&dh, enc, &pk_r, &ss);

        try ctx_out.initFromSharedSecret(.dhkem_p256, .recipient, &ss, info);
    }

    /// One-shot HPKE Base-mode seal using deterministic `ephemeral_ikm`.
    /// Callers MUST supply fresh cryptographically random seed material for every
    /// call outside fixed test vectors; for multi-record encryption, reuse a single
    /// sender `Context` from `setupBaseSenderDeterministic`.
    pub fn sealBaseDeterministic(
        pk_r: *const [PUBLIC_KEY_LEN]u8,
        info: []const u8,
        aad: []const u8,
        plaintext: []const u8,
        ephemeral_ikm: *const wipe.Secret(ENCAPS_SEED_LEN),
        enc_out: *[ENC_LEN]u8,
        ciphertext_out: []u8,
    ) Error![]u8 {
        if (@as(u64, plaintext.len) > MAX_PLAINTEXT_LEN) return error.OutputTooLarge;
        const total_len = std.math.add(usize, plaintext.len, TAG_LEN) catch return error.OutputTooSmall;
        if (ciphertext_out.len < total_len) return error.OutputTooSmall;
        if (slicesOverlap(enc_out, plaintext) or
            slicesOverlap(enc_out, aad) or
            slicesOverlap(enc_out, ciphertext_out[0..total_len]))
        {
            return error.OverlappingBuffers;
        }

        var ctx: Context = .empty;
        defer ctx.deinit();
        try setupBaseSenderDeterministic(pk_r, info, ephemeral_ikm, enc_out, &ctx);
        return ctx.seal(aad, plaintext, ciphertext_out);
    }

    pub fn openBase(
        enc: *const [ENC_LEN]u8,
        sk_r: *const wipe.Secret(SECRET_KEY_LEN),
        info: []const u8,
        aad: []const u8,
        ciphertext: []const u8,
        plaintext_out: []u8,
    ) Error![]u8 {
        var ctx: Context = .empty;
        defer ctx.deinit();
        try setupBaseRecipient(enc, sk_r, info, &ctx);
        return ctx.open(aad, ciphertext, plaintext_out);
    }
};

comptime {
    std.debug.assert(bech32.PQ_RECIPIENT_KEY_LEN == XWing.PUBLIC_KEY_LEN);
    std.debug.assert(bech32.TAGPQ_RECIPIENT_KEY_LEN == MlKem768P256.PUBLIC_KEY_LEN);
    std.debug.assert(bech32.PQ_IDENTITY_SEED_LEN == XWing.SECRET_KEY_LEN);
}

test "RFC 9180 Appendix A.5.1 DHKEM(P-256) + HKDF-SHA256 + ChaCha20Poly1305 vector" {
    const info = "Ode on a Grecian Urn";
    const pt = "Beauty is truth, truth beauty";

    var ikm_r_raw: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&ikm_r_raw, "61092f3f56994dd424405899154a9918353e3e008171517ad576b900ddb275e7");
    var ikm_r: wipe.Secret(32) = .empty;
    defer ikm_r.deinit();
    ikm_r.copyFrom(&ikm_r_raw);

    var sk_r: wipe.Secret(32) = .empty;
    defer sk_r.deinit();
    var pk_r: [DhkemP256.PUBLIC_KEY_LEN]u8 = undefined;
    try DhkemP256.deriveKeyPair(&ikm_r, &sk_r, &pk_r);

    var ikm_e_raw: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&ikm_e_raw, "f1f1a3bc95416871539ecb51c3a8f0cf608afb40fbbe305c0a72819d35c33f1f");
    var ikm_e: wipe.Secret(32) = .empty;
    defer ikm_e.deinit();
    ikm_e.copyFrom(&ikm_e_raw);

    var enc: [DhkemP256.ENC_LEN]u8 = undefined;
    var ctx_s: Context = .empty;
    defer ctx_s.deinit();
    try DhkemP256.setupBaseSenderDeterministic(&pk_r, info, &ikm_e, &enc, &ctx_s);

    var expected_key: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_key, "a8f45490a92a3b04d1dbf6cf2c3939ad8bfc9bfcb97c04bffe116730c9dfe3fc");
    try std.testing.expectEqualSlices(u8, &expected_key, ctx_s.key.asSlice());

    var expected_nonce: [12]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_nonce, "726b4390ed2209809f58c693");
    try std.testing.expectEqualSlices(u8, &expected_nonce, &ctx_s.base_nonce);

    var expected_exp: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_exp, "4f9bd9b3a8db7d7c3a5b9d44fdc1f6e37d5d77689ade5ec44a7242016e6aa205");
    try std.testing.expectEqualSlices(u8, &expected_exp, ctx_s.exporter_secret.asSlice());

    var ctx_r: Context = .empty;
    defer ctx_r.deinit();
    try DhkemP256.setupBaseRecipient(&enc, &sk_r, info, &ctx_r);

    const vectors = [_]struct { aad: []const u8, ct_hex: []const u8 }{
        .{ .aad = "Count-0", .ct_hex = "6469c41c5c81d3aa85432531ecf6460ec945bde1eb428cb2fedf7a29f5a685b4ccb0d057f03ea2952a27bb458b" },
        .{ .aad = "Count-1", .ct_hex = "f1564199f7e0e110ec9c1bcdde332177fc35c1adf6e57f8d1df24022227ffa8716862dbda2b1dc546c9d114374" },
        .{ .aad = "Count-2", .ct_hex = "39de89728bcb774269f882af8dc5369e4f3d6322d986e872b3a8d074c7c18e8549ff3f85b6d6592ff87c3f310c" },
    };

    for (vectors) |v| {
        var expected_ct: [pt.len + TAG_LEN]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_ct, v.ct_hex);
        var ct_buf: [pt.len + TAG_LEN]u8 = undefined;
        const ct = try ctx_s.seal(v.aad, pt, &ct_buf);
        try std.testing.expectEqualSlices(u8, &expected_ct, ct);

        var pt_out: [pt.len]u8 = undefined;
        const opened = try ctx_r.open(v.aad, ct, &pt_out);
        try std.testing.expectEqualStrings(pt, opened);
    }
}

test "X-Wing, MLKEM768-P256, and DHKEM(P-256) Base-mode round-trips and tamper rejection" {
    const info = "age-encryption.org/mlkem768x25519";
    const file_key = [_]u8{ 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f };

    // 1. X-Wing (MLKEM768-X25519)
    {
        const seed_raw: [32]u8 = @splat(0x2a);
        var sk: wipe.Secret(32) = .empty;
        defer sk.deinit();
        sk.copyFrom(&seed_raw);

        var pk: [XWing.PUBLIC_KEY_LEN]u8 = undefined;
        try XWing.derivePublicKey(&sk, &pk);

        const enc_seed_raw: [XWing.ENCAPS_SEED_LEN]u8 = @splat(0x5b);
        var enc_seed: wipe.Secret(XWing.ENCAPS_SEED_LEN) = .empty;
        defer enc_seed.deinit();
        enc_seed.copyFrom(&enc_seed_raw);

        // Adjacent slices in one serialized record buffer must work.
        var record_buf: [XWing.ENC_LEN + file_key.len + TAG_LEN]u8 = undefined;
        const enc_ptr: *[XWing.ENC_LEN]u8 = record_buf[0..XWing.ENC_LEN];
        const ct_slice = record_buf[XWing.ENC_LEN..];
        const ct = try XWing.sealBaseDeterministic(&pk, info, "", &file_key, &enc_seed, enc_ptr, ct_slice);

        var pt_out: [file_key.len]u8 = undefined;
        const opened = try XWing.openBase(enc_ptr, &sk, info, "", ct, &pt_out);
        try std.testing.expectEqualSlices(u8, &file_key, opened);

        // Overlapping enc_out with info, plaintext, aad, or ciphertext_out must fail.
        try std.testing.expectError(
            error.OverlappingBuffers,
            XWing.sealBaseDeterministic(&pk, enc_ptr[0..8], "", &file_key, &enc_seed, enc_ptr, ct_slice),
        );
        try std.testing.expectError(
            error.OverlappingBuffers,
            XWing.sealBaseDeterministic(&pk, info, "", enc_ptr[0..16], &enc_seed, enc_ptr, ct_slice),
        );
        try std.testing.expectError(
            error.OverlappingBuffers,
            XWing.sealBaseDeterministic(&pk, info, enc_ptr[0..4], &file_key, &enc_seed, enc_ptr, ct_slice),
        );
        try std.testing.expectError(
            error.OverlappingBuffers,
            XWing.sealBaseDeterministic(&pk, info, "", &file_key, &enc_seed, enc_ptr, record_buf[16..]),
        );

        // Tampered ciphertext must fail OpenFailed and wipe plaintext_out.
        ct_slice[0] ^= 0x01;
        @memset(&pt_out, 0xaa);
        try std.testing.expectError(error.OpenFailed, XWing.openBase(enc_ptr, &sk, info, "", ct, &pt_out));
        try std.testing.expect(wipe.isAllZero(&pt_out));
    }

    // 2. MLKEM768-P256
    {
        const seed_raw: [32]u8 = @splat(0x3c);
        var sk: wipe.Secret(32) = .empty;
        defer sk.deinit();
        sk.copyFrom(&seed_raw);

        var pk: [MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
        try MlKem768P256.derivePublicKey(&sk, &pk);

        const enc_seed_raw: [MlKem768P256.ENCAPS_SEED_LEN]u8 = @splat(0x6d);
        var enc_seed: wipe.Secret(MlKem768P256.ENCAPS_SEED_LEN) = .empty;
        defer enc_seed.deinit();
        enc_seed.copyFrom(&enc_seed_raw);

        var enc: [MlKem768P256.ENC_LEN]u8 = undefined;
        var ct_buf: [file_key.len + TAG_LEN]u8 = undefined;
        const ct = try MlKem768P256.sealBaseDeterministic(
            &pk,
            "age-encryption.org/mlkem768p256tag",
            "",
            &file_key,
            &enc_seed,
            &enc,
            &ct_buf,
        );

        var pt_out: [file_key.len]u8 = undefined;
        const opened = try MlKem768P256.openBase(
            &enc,
            &sk,
            "age-encryption.org/mlkem768p256tag",
            "",
            ct,
            &pt_out,
        );
        try std.testing.expectEqualSlices(u8, &file_key, opened);
    }

    // 3. DHKEM(P-256, HKDF-SHA256)
    {
        var ikm_r_raw: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&ikm_r_raw, "61092f3f56994dd424405899154a9918353e3e008171517ad576b900ddb275e7");
        var ikm_r: wipe.Secret(32) = .empty;
        defer ikm_r.deinit();
        ikm_r.copyFrom(&ikm_r_raw);

        var sk_r: wipe.Secret(32) = .empty;
        defer sk_r.deinit();
        var pk_r: [DhkemP256.PUBLIC_KEY_LEN]u8 = undefined;
        try DhkemP256.deriveKeyPair(&ikm_r, &sk_r, &pk_r);

        var expected_sk_r: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_sk_r, "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b");
        try std.testing.expectEqualSlices(u8, &expected_sk_r, sk_r.asSlice());

        var expected_pk_r: [65]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_pk_r, "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40bad9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006");
        try std.testing.expectEqualSlices(u8, &expected_pk_r, &pk_r);

        var ikm_e_raw: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&ikm_e_raw, "f1f1a3bc95416871539ecb51c3a8f0cf608afb40fbbe305c0a72819d35c33f1f");
        var ikm_e: wipe.Secret(32) = .empty;
        defer ikm_e.deinit();
        ikm_e.copyFrom(&ikm_e_raw);

        var enc: [DhkemP256.ENC_LEN]u8 = undefined;
        var ct_buf: [file_key.len + TAG_LEN]u8 = undefined;
        const ct = try DhkemP256.sealBaseDeterministic(
            &pk_r,
            "age-encryption.org/p256tag",
            "",
            &file_key,
            &ikm_e,
            &enc,
            &ct_buf,
        );

        var expected_enc: [65]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_enc, "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824fc1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291");
        try std.testing.expectEqualSlices(u8, &expected_enc, &enc);

        var pt_out: [file_key.len]u8 = undefined;
        const opened = try DhkemP256.openBase(
            &enc,
            &sk_r,
            "age-encryption.org/p256tag",
            "",
            ct,
            &pt_out,
        );
        try std.testing.expectEqualSlices(u8, &file_key, opened);

        // Overlapping enc_out with info or ciphertext_out must fail.
        try std.testing.expectError(
            error.OverlappingBuffers,
            DhkemP256.sealBaseDeterministic(&pk_r, enc[0..4], "", &file_key, &ikm_e, &enc, &ct_buf),
        );
        try std.testing.expectError(
            error.OverlappingBuffers,
            DhkemP256.sealBaseDeterministic(&pk_r, "info", "", &file_key, &ikm_e, &enc, enc[0 .. file_key.len + TAG_LEN]),
        );
    }
}

test "Context rejects uninitialized/deinited use, enforces role/seq/export bounds" {
    // Uninitialized Context.empty must reject seal, open, and exportSecret.
    var empty_ctx: Context = .empty;
    var buf: [64]u8 = undefined;
    var exp_small: [32]u8 = undefined;
    try std.testing.expectError(error.UninitializedContext, empty_ctx.seal("", "hi", &buf));
    try std.testing.expectError(error.UninitializedContext, empty_ctx.open("", buf[0..TAG_LEN], &buf));
    try std.testing.expectError(error.UninitializedContext, empty_ctx.exportSecret("ctx", &exp_small));

    const raw_ss: [32]u8 = @splat(0x44);
    var ss: wipe.Secret(32) = .empty;
    defer ss.deinit();
    ss.copyFrom(&raw_ss);

    var ctx_s: Context = .empty;
    defer ctx_s.deinit();
    try ctx_s.initFromSharedSecret(.mlkem768_x25519, .sender, &ss, "test-info");

    var ctx_r: Context = .empty;
    defer ctx_r.deinit();
    try ctx_r.initFromSharedSecret(.mlkem768_x25519, .recipient, &ss, "test-info");

    try std.testing.expectError(error.InvalidRole, ctx_s.open("", buf[0..TAG_LEN], &buf));
    try std.testing.expectError(error.InvalidRole, ctx_r.seal("", "hi", &buf));
    try std.testing.expectError(error.OverlappingBuffers, ctx_s.seal("", buf[0..4], &buf));

    var exp_s: [32]u8 = undefined;
    var exp_r: [32]u8 = undefined;
    try ctx_s.exportSecret("ctx", &exp_s);
    try ctx_r.exportSecret("ctx", &exp_r);
    try std.testing.expectEqualSlices(u8, &exp_s, &exp_r);

    // Maximum HKDF-SHA256 export lengths (8128 and 8160) must succeed without counter overflow,
    // while 8161 must return OutputTooLarge.
    var max_export: [MAX_EXPORT_LEN + 1]u8 = undefined;
    try ctx_s.exportSecret("max", max_export[0..8128]);
    try ctx_s.exportSecret("max", max_export[0..MAX_EXPORT_LEN]);
    try std.testing.expectError(error.OutputTooLarge, ctx_s.exportSecret("max", &max_export));

    ctx_s.seq = std.math.maxInt(u64);
    try std.testing.expectError(error.MessageLimitReached, ctx_s.seal("", "x", &buf));

    // After deinit(), sender context must reject seal/open/exportSecret.
    ctx_s.deinit();
    try std.testing.expectError(error.UninitializedContext, ctx_s.seal("", "hi", &buf));
    try std.testing.expectError(error.UninitializedContext, ctx_s.open("", buf[0..TAG_LEN], &buf));
    try std.testing.expectError(error.UninitializedContext, ctx_s.exportSecret("ctx", &exp_small));
}
