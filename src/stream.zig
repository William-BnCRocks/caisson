const std = @import("std");
const wipe = @import("wipe.zig");
const stanza = @import("stanza.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const NONCE_LEN: usize = 16;
pub const PAYLOAD_KEY_LEN: usize = ChaCha20Poly1305.key_length;
pub const AEAD_NONCE_LEN: usize = ChaCha20Poly1305.nonce_length;
pub const TAG_LEN: usize = ChaCha20Poly1305.tag_length;
pub const CHUNK_SIZE: usize = 64 * 1024;
pub const ENCRYPTED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_LEN;
pub const PAYLOAD_INFO = "payload";

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    InvalidChunkSize,
    EmptyFinalChunk,
    InvalidStream,
    StreamFinished,
    StreamTooLong,
    AuthenticationFailed,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

/// Derives the 32-byte STREAM payload key per C2SP age v1:
/// `HKDF-SHA-256(ikm = file_key, salt = nonce, info = "payload")`.
pub fn derivePayloadKey(
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    nonce: *const [NONCE_LEN]u8,
    key_out: *wipe.Secret(PAYLOAD_KEY_LEN),
) void {
    var extract = HkdfSha256.extractInit(nonce);
    defer wipe.value(HmacSha256, &extract);
    extract.update(file_key.asSlice());
    var prk: [HkdfSha256.prk_length]u8 = undefined;
    defer wipe.array(HkdfSha256.prk_length, &prk);
    extract.final(&prk);

    var expand = HmacSha256.init(&prk);
    defer wipe.value(HmacSha256, &expand);
    expand.update(PAYLOAD_INFO);
    expand.update(&[_]u8{1});
    expand.final(key_out.asMutSlice()[0..PAYLOAD_KEY_LEN]);
}

/// Constructs the 12-byte STREAM AEAD nonce:
/// 11-byte big-endian chunk counter || 1-byte final-chunk flag (`0x00` or `0x01`).
pub fn makeChunkNonce(chunk_index: u64, is_final: bool) [AEAD_NONCE_LEN]u8 {
    var nonce: [AEAD_NONCE_LEN]u8 = @splat(0);
    std.mem.writeInt(u64, nonce[3..11], chunk_index, .big);
    nonce[11] = if (is_final) 1 else 0;
    return nonce;
}

/// Returns the exact encrypted STREAM payload byte length (including the 16-byte nonce)
/// for a plaintext of length `plaintext_len` chunked into `chunk_size`-byte frames.
/// Rejects `chunk_size == 0` with `error.InvalidChunkSize` and arithmetic overflow with `error.StreamTooLong`.
pub fn maxCipherLen(plaintext_len: usize, chunk_size: usize) Error!usize {
    if (chunk_size == 0) return error.InvalidChunkSize;
    if (plaintext_len == 0) return NONCE_LEN + TAG_LEN;
    const num_chunks = (plaintext_len - 1) / chunk_size + 1;
    const tags_len = std.math.mul(usize, num_chunks, TAG_LEN) catch return error.StreamTooLong;
    const body_len = std.math.add(usize, plaintext_len, tags_len) catch return error.StreamTooLong;
    return std.math.add(usize, NONCE_LEN, body_len) catch return error.StreamTooLong;
}

/// Returns the exact encrypted STREAM payload byte length (including the 16-byte nonce)
/// for a plaintext of length `plaintext_len` using the standard 64 KiB C2SP age chunk size.
pub fn encryptedPayloadLen(plaintext_len: usize) Error!usize {
    return maxCipherLen(plaintext_len, CHUNK_SIZE);
}

/// Validates a complete STREAM payload length (including the 16-byte nonce) and returns
/// the exact decrypted plaintext length.
pub fn decryptedPayloadLen(payload_len: usize) Error!usize {
    if (payload_len < NONCE_LEN + TAG_LEN) return error.InvalidStream;
    const body_len = payload_len - NONCE_LEN;
    const full_chunks = body_len / ENCRYPTED_CHUNK_SIZE;
    const rem = body_len % ENCRYPTED_CHUNK_SIZE;

    if (rem == 0) {
        return std.math.mul(usize, full_chunks, CHUNK_SIZE) catch return error.StreamTooLong;
    }
    if (rem < TAG_LEN) return error.InvalidStream;
    if (rem == TAG_LEN and full_chunks > 0) return error.EmptyFinalChunk;

    const full_pt = std.math.mul(usize, full_chunks, CHUNK_SIZE) catch return error.StreamTooLong;
    return std.math.add(usize, full_pt, rem - TAG_LEN) catch return error.StreamTooLong;
}

/// Stateful chunk-by-chunk C2SP age STREAM encryptor (zero heap allocation).
/// Initialize in place via `var enc: Encryptor = .empty; defer enc.deinit(); enc.init(...)`.
pub const Encryptor = struct {
    key: wipe.Secret(PAYLOAD_KEY_LEN),
    chunk_index: u64,
    finished: bool,

    pub const empty: Encryptor = .{
        .key = .empty,
        .chunk_index = 0,
        .finished = true,
    };

    pub fn init(
        self: *Encryptor,
        file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
        nonce: *const [NONCE_LEN]u8,
    ) void {
        self.key.deinit();
        self.chunk_index = 0;
        self.finished = false;
        derivePayloadKey(file_key, nonce, &self.key);
    }

    pub fn deinit(self: *Encryptor) void {
        self.key.deinit();
        self.chunk_index = 0;
        self.finished = true;
    }

    /// Encrypts one plaintext chunk into `out`.
    /// Non-final chunks MUST be exactly `CHUNK_SIZE` bytes; final chunks MUST be
    /// `<= CHUNK_SIZE` bytes and may be empty only when `chunk_index == 0`.
    pub fn encryptChunk(
        self: *Encryptor,
        plaintext: []const u8,
        is_final: bool,
        out: []u8,
    ) Error![]u8 {
        if (self.finished) return error.StreamFinished;
        if (!is_final) {
            if (plaintext.len != CHUNK_SIZE) return error.InvalidChunkSize;
            if (self.chunk_index == std.math.maxInt(u64)) return error.StreamTooLong;
        } else {
            if (plaintext.len > CHUNK_SIZE) return error.InvalidChunkSize;
            if (plaintext.len == 0 and self.chunk_index > 0) return error.EmptyFinalChunk;
        }

        const needed = plaintext.len + TAG_LEN;
        if (out.len < needed) return error.OutputTooSmall;
        if (slicesOverlap(out[0..needed], plaintext)) return error.OverlappingBuffers;

        const aead_nonce = makeChunkNonce(self.chunk_index, is_final);
        var key_copy: [PAYLOAD_KEY_LEN]u8 = undefined;
        defer wipe.array(PAYLOAD_KEY_LEN, &key_copy);
        @memcpy(&key_copy, self.key.asSlice());

        ChaCha20Poly1305.encrypt(
            out[0..plaintext.len],
            out[plaintext.len..][0..TAG_LEN],
            plaintext,
            "",
            aead_nonce,
            key_copy,
        );

        if (is_final) {
            self.finished = true;
        } else {
            self.chunk_index += 1;
        }
        return out[0..needed];
    }
};

/// Stateful chunk-by-chunk C2SP age STREAM decryptor (zero heap allocation).
/// Initialize in place via `var dec: Decryptor = .empty; defer dec.deinit(); dec.init(...)`.
pub const Decryptor = struct {
    key: wipe.Secret(PAYLOAD_KEY_LEN),
    chunk_index: u64,
    finished: bool,

    pub const empty: Decryptor = .{
        .key = .empty,
        .chunk_index = 0,
        .finished = true,
    };

    pub fn init(
        self: *Decryptor,
        file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
        nonce: *const [NONCE_LEN]u8,
    ) void {
        self.key.deinit();
        self.chunk_index = 0;
        self.finished = false;
        derivePayloadKey(file_key, nonce, &self.key);
    }

    pub fn deinit(self: *Decryptor) void {
        self.key.deinit();
        self.chunk_index = 0;
        self.finished = true;
    }

    /// Decrypts and authenticates one ciphertext chunk (ciphertext || 16-byte tag) into `out`.
    /// Wipes `out[0..plaintext_len]` on authentication failure.
    pub fn decryptChunk(
        self: *Decryptor,
        ciphertext: []const u8,
        is_final: bool,
        out: []u8,
    ) Error![]u8 {
        if (self.finished) return error.StreamFinished;
        if (ciphertext.len < TAG_LEN) return error.InvalidChunkSize;

        const pt_len = ciphertext.len - TAG_LEN;
        if (!is_final) {
            if (pt_len != CHUNK_SIZE) return error.InvalidChunkSize;
            if (self.chunk_index == std.math.maxInt(u64)) return error.StreamTooLong;
        } else {
            if (pt_len > CHUNK_SIZE) return error.InvalidChunkSize;
            if (pt_len == 0 and self.chunk_index > 0) return error.EmptyFinalChunk;
        }

        if (out.len < pt_len) return error.OutputTooSmall;
        if (slicesOverlap(out[0..pt_len], ciphertext)) return error.OverlappingBuffers;

        errdefer wipe.slice(out[0..pt_len]);
        const aead_nonce = makeChunkNonce(self.chunk_index, is_final);
        var key_copy: [PAYLOAD_KEY_LEN]u8 = undefined;
        defer wipe.array(PAYLOAD_KEY_LEN, &key_copy);
        @memcpy(&key_copy, self.key.asSlice());

        ChaCha20Poly1305.decrypt(
            out[0..pt_len],
            ciphertext[0..pt_len],
            ciphertext[pt_len..][0..TAG_LEN].*,
            "",
            aead_nonce,
            key_copy,
        ) catch return error.AuthenticationFailed;

        if (is_final) {
            self.finished = true;
        } else {
            self.chunk_index += 1;
        }
        return out[0..pt_len];
    }
};

/// Encrypts `plaintext` into a complete C2SP age STREAM payload (`nonce || encrypted_chunks`).
/// Callers MUST supply a fresh CSPRNG `nonce` for every seal outside fixed test vectors.
pub fn encryptPayload(
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    nonce: *const [NONCE_LEN]u8,
    plaintext: []const u8,
    out: []u8,
) Error![]u8 {
    const needed = try encryptedPayloadLen(plaintext.len);
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], plaintext) or
        slicesOverlap(out[0..needed], nonce) or
        slicesOverlap(out[0..needed], file_key.asSlice()))
    {
        return error.OverlappingBuffers;
    }

    @memcpy(out[0..NONCE_LEN], nonce);
    var enc: Encryptor = .empty;
    defer enc.deinit();
    enc.init(file_key, nonce);

    var src_pos: usize = 0;
    var dst_pos: usize = NONCE_LEN;
    if (plaintext.len == 0) {
        const chunk = try enc.encryptChunk("", true, out[dst_pos..]);
        dst_pos += chunk.len;
        std.debug.assert(dst_pos == needed);
        return out[0..dst_pos];
    }

    while (src_pos < plaintext.len) {
        const rem = plaintext.len - src_pos;
        const is_final = (rem <= CHUNK_SIZE);
        const take = if (is_final) rem else CHUNK_SIZE;
        const chunk = try enc.encryptChunk(plaintext[src_pos..][0..take], is_final, out[dst_pos..]);
        src_pos += take;
        dst_pos += chunk.len;
    }

    std.debug.assert(dst_pos == needed);
    return out[0..dst_pos];
}

/// Decrypts and authenticates a complete C2SP age STREAM payload (`nonce || encrypted_chunks`).
/// Wipes all previously decrypted chunks in `out` if any chunk fails authentication.
pub fn decryptPayload(
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload: []const u8,
    out: []u8,
) Error![]u8 {
    const expected_pt_len = try decryptedPayloadLen(payload.len);
    if (out.len < expected_pt_len) return error.OutputTooSmall;
    if (slicesOverlap(out[0..expected_pt_len], payload) or
        slicesOverlap(out[0..expected_pt_len], file_key.asSlice()))
    {
        return error.OverlappingBuffers;
    }

    const nonce: *const [NONCE_LEN]u8 = payload[0..NONCE_LEN];
    var dec: Decryptor = .empty;
    defer dec.deinit();
    dec.init(file_key, nonce);

    var src_pos: usize = NONCE_LEN;
    var dst_pos: usize = 0;
    errdefer wipe.slice(out[0..dst_pos]);

    while (src_pos < payload.len) {
        const rem = payload.len - src_pos;
        const is_final = (rem <= ENCRYPTED_CHUNK_SIZE);
        const take = if (is_final) rem else ENCRYPTED_CHUNK_SIZE;
        const pt = try dec.decryptChunk(payload[src_pos..][0..take], is_final, out[dst_pos..]);
        src_pos += take;
        dst_pos += pt.len;
    }

    std.debug.assert(dst_pos == expected_pt_len);
    return out[0..dst_pos];
}

test "derivePayloadKey matches std HKDF-SHA-256 and chunk nonces are big-endian" {
    const fk_raw: [stanza.FILE_KEY_LEN]u8 = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const nonce: [NONCE_LEN]u8 = .{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    var derived: wipe.Secret(PAYLOAD_KEY_LEN) = .empty;
    defer derived.deinit();
    derivePayloadKey(&fk, &nonce, &derived);

    const prk = HkdfSha256.extract(&nonce, &fk_raw);
    var expected: [PAYLOAD_KEY_LEN]u8 = undefined;
    HkdfSha256.expand(&expected, PAYLOAD_INFO, prk);
    try std.testing.expectEqualSlices(u8, &expected, derived.asSlice());

    const n0 = makeChunkNonce(0, false);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, &n0);
    const n1_final = makeChunkNonce(0x0102, true);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 1 }, &n1_final);
}

test "STREAM payload round-trip across empty, 64 KiB boundary, and multi-chunk sizes" {
    const fk_raw: [stanza.FILE_KEY_LEN]u8 = @splat(0x42);
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const nonce: [NONCE_LEN]u8 = @splat(0x24);

    // 0-byte plaintext -> 16-byte nonce + 16-byte tag = 32 bytes.
    var small_ct: [64]u8 = undefined;
    var small_pt: [64]u8 = undefined;
    const ct0 = try encryptPayload(&fk, &nonce, "", &small_ct);
    try std.testing.expectEqual(@as(usize, NONCE_LEN + TAG_LEN), ct0.len);
    const pt0 = try decryptPayload(&fk, ct0, &small_pt);
    try std.testing.expectEqual(@as(usize, 0), pt0.len);

    // Exact 64 KiB (1 chunk, final flag = 1) and 64 KiB + 17 bytes (2 chunks).
    var buf_pt: [CHUNK_SIZE + 17]u8 = undefined;
    for (&buf_pt, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

    var buf_ct: [NONCE_LEN + 2 * ENCRYPTED_CHUNK_SIZE]u8 = undefined;
    var buf_dec: [CHUNK_SIZE + 17]u8 = undefined;

    // Exact 64 KiB: must produce 1 chunk, NOT a trailing empty final chunk.
    const ct_exact = try encryptPayload(&fk, &nonce, buf_pt[0..CHUNK_SIZE], &buf_ct);
    try std.testing.expectEqual(@as(usize, NONCE_LEN + ENCRYPTED_CHUNK_SIZE), ct_exact.len);
    const dec_exact = try decryptPayload(&fk, ct_exact, &buf_dec);
    try std.testing.expectEqualSlices(u8, buf_pt[0..CHUNK_SIZE], dec_exact);

    // 64 KiB + 17 bytes: 2 chunks.
    const ct_multi = try encryptPayload(&fk, &nonce, &buf_pt, &buf_ct);
    try std.testing.expectEqual(@as(usize, NONCE_LEN + ENCRYPTED_CHUNK_SIZE + 17 + TAG_LEN), ct_multi.len);
    const dec_multi = try decryptPayload(&fk, ct_multi, &buf_dec);
    try std.testing.expectEqualSlices(u8, &buf_pt, dec_multi);

    // Tampering the 2nd chunk must fail AuthenticationFailed AND wipe chunk 0 plaintext in buf_dec!
    buf_ct[ct_multi.len - 1] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, decryptPayload(&fk, ct_multi, &buf_dec));
    try std.testing.expect(wipe.isAllZero(&buf_dec));
}

test "STREAM rejects uninitialized/finished use, truncation, reordering, and non-zero empty final chunk" {
    const fk_raw: [stanza.FILE_KEY_LEN]u8 = @splat(0x77);
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const nonce: [NONCE_LEN]u8 = @splat(0x88);

    // Uninitialized .empty Encryptor/Decryptor must reject chunk operations.
    var out: [64]u8 = undefined;
    var uninit_enc: Encryptor = .empty;
    try std.testing.expectError(error.StreamFinished, uninit_enc.encryptChunk("", true, &out));
    var uninit_dec: Decryptor = .empty;
    const dummy_tag: [TAG_LEN]u8 = @splat(0);
    try std.testing.expectError(error.StreamFinished, uninit_dec.decryptChunk(&dummy_tag, true, &out));

    // Payload shorter than NONCE_LEN + TAG_LEN must fail.
    const too_short: [NONCE_LEN + TAG_LEN - 1]u8 = @splat(0);
    try std.testing.expectError(error.InvalidStream, decryptPayload(&fk, &too_short, &out));

    // Non-zero empty final chunk (1 full chunk + 16-byte empty final tag) must fail EmptyFinalChunk.
    try std.testing.expectError(
        error.EmptyFinalChunk,
        decryptedPayloadLen(NONCE_LEN + ENCRYPTED_CHUNK_SIZE + TAG_LEN),
    );

    // Encryptor must also reject empty final chunk when chunk_index > 0.
    var enc: Encryptor = .empty;
    defer enc.deinit();
    enc.init(&fk, &nonce);
    const full_pt: [CHUNK_SIZE]u8 = @splat(0x11);
    var chunk0_ct: [ENCRYPTED_CHUNK_SIZE]u8 = undefined;
    _ = try enc.encryptChunk(&full_pt, false, &chunk0_ct);
    var empty_ct: [TAG_LEN]u8 = undefined;
    try std.testing.expectError(error.EmptyFinalChunk, enc.encryptChunk("", true, &empty_ct));

    // Non-final chunk with wrong length must fail InvalidChunkSize.
    var enc2: Encryptor = .empty;
    defer enc2.deinit();
    enc2.init(&fk, &nonce);
    try std.testing.expectError(error.InvalidChunkSize, enc2.encryptChunk("short", false, &out));

    // Replaying chunk 0 as final chunk (truncating stream) must fail AuthenticationFailed (final flag mismatch).
    var dec: Decryptor = .empty;
    defer dec.deinit();
    dec.init(&fk, &nonce);
    var chunk0_pt: [CHUNK_SIZE]u8 = @splat(0xee);
    try std.testing.expectError(error.AuthenticationFailed, dec.decryptChunk(&chunk0_ct, true, &chunk0_pt));
    try std.testing.expect(wipe.isAllZero(&chunk0_pt));
}

test "maxCipherLen computes exact chunked STREAM overhead and rejects zero chunk size or overflow" {
    try std.testing.expectError(error.InvalidChunkSize, maxCipherLen(0, 0));
    try std.testing.expectError(error.InvalidChunkSize, maxCipherLen(1024, 0));

    try std.testing.expectEqual(@as(usize, NONCE_LEN + TAG_LEN), try maxCipherLen(0, CHUNK_SIZE));
    try std.testing.expectEqual(@as(usize, NONCE_LEN + TAG_LEN), try maxCipherLen(0, 4096));

    try std.testing.expectEqual(
        try encryptedPayloadLen(CHUNK_SIZE),
        try maxCipherLen(CHUNK_SIZE, CHUNK_SIZE),
    );
    try std.testing.expectEqual(
        try encryptedPayloadLen(CHUNK_SIZE + 1),
        try maxCipherLen(CHUNK_SIZE + 1, CHUNK_SIZE),
    );

    try std.testing.expectEqual(@as(usize, NONCE_LEN + 4096 + TAG_LEN), try maxCipherLen(4096, 4096));
    try std.testing.expectEqual(@as(usize, NONCE_LEN + 4097 + 2 * TAG_LEN), try maxCipherLen(4097, 4096));
    try std.testing.expectEqual(@as(usize, NONCE_LEN + 100 + 100 * TAG_LEN), try maxCipherLen(100, 1));

    try std.testing.expectError(error.StreamTooLong, maxCipherLen(std.math.maxInt(usize), 1));
    try std.testing.expectError(error.StreamTooLong, maxCipherLen(std.math.maxInt(usize), CHUNK_SIZE));
}
