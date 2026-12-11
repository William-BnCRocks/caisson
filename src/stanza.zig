const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const timing_safe = std.crypto.timing_safe;
const b64 = std.base64.standard_no_pad;

pub const VERSION_LINE = "age-encryption.org/v1\n";
pub const FOOTER_PREFIX = "--- ";
pub const STANZA_PREFIX = "-> ";

pub const FILE_KEY_LEN: usize = 16;
pub const WRAPPED_FILE_KEY_LEN: usize = FILE_KEY_LEN + hpke.TAG_LEN;
pub const MAC_LEN: usize = HmacSha256.mac_length;
pub const MAC_B64_LEN: usize = 43;
pub const TAG_LEN: usize = 4;

pub const STANZA_LINE_WRAP: usize = 64;
pub const STANZA_CHUNK_RAW_BYTES: usize = 48;
pub const MAX_HEADER_STANZAS: usize = 1024;
pub const MAX_HEADER_LEN: usize = 256 * 1024;

pub const MLKEM768_X25519_STANZA_TYPE = "mlkem768x25519";
pub const MLKEM768_X25519_INFO = "age-encryption.org/mlkem768x25519";

pub const MLKEM768_P256_TAG_STANZA_TYPE = "mlkem768p256tagv2";
pub const MLKEM768_P256_TAG_INFO = "age-encryption.org/mlkem768p256tagv2";
pub const MLKEM768_P256_TAG_V1_STANZA_TYPE = "mlkem768p256tag";

pub const P256_TAG_STANZA_TYPE = "p256tag";
pub const P256_TAG_V2_STANZA_TYPE = "p256tagv2";
pub const P256_TAG_INFO = "age-encryption.org/p256tag";

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    InvalidBase64,
    InvalidHeader,
    UnsupportedVersion,
    HeaderTooLarge,
    TooManyStanzas,
    InvalidStanza,
    InvalidMac,
    NoMatchingIdentity,
    ClassicalRecipientPresent,
    LegacyTagV1Present,
    PassphraseRecipientPresent,
    HpkeFailed,
};

pub const PqPosture = enum {
    pq_only,
    legacy_tag_v1,
    mixed_passphrase,
    passphrase_only,
    mixed_classical_downgrade,
    classical_only,
    unknown_only,

    pub fn name(self: PqPosture) []const u8 {
        return switch (self) {
            .pq_only => "pq_only",
            .legacy_tag_v1 => "legacy_tag_v1",
            .mixed_passphrase => "mixed_passphrase",
            .passphrase_only => "passphrase_only",
            .mixed_classical_downgrade => "mixed_classical_downgrade",
            .classical_only => "classical_only",
            .unknown_only => "unknown_only",
        };
    }
};

pub const PqPolicy = enum {
    strict_pq,
    allow_mixed,
};

pub const StanzaClass = enum {
    pq,
    legacy_pq_tag_v1,
    passphrase,
    classical,
    unknown,
};

pub const HeaderInspection = struct {
    stanza_count: usize = 0,
    pq_stanza_count: usize = 0,
    legacy_tag_v1_count: usize = 0,
    passphrase_stanza_count: usize = 0,
    classical_stanza_count: usize = 0,
    unknown_stanza_count: usize = 0,
    payload_offset: usize = 0,
    posture: PqPosture = .unknown_only,
};

pub fn classifyStanzaType(kind: []const u8) StanzaClass {
    if (std.mem.eql(u8, kind, MLKEM768_X25519_STANZA_TYPE) or
        std.mem.eql(u8, kind, MLKEM768_P256_TAG_STANZA_TYPE))
    {
        return .pq;
    }
    if (std.mem.eql(u8, kind, MLKEM768_P256_TAG_V1_STANZA_TYPE)) {
        return .legacy_pq_tag_v1;
    }
    if (std.mem.eql(u8, kind, "scrypt")) {
        return .passphrase;
    }
    if (std.mem.eql(u8, kind, "X25519") or
        std.mem.eql(u8, kind, "ssh-ed25519") or
        std.mem.eql(u8, kind, "ssh-rsa") or
        std.mem.eql(u8, kind, P256_TAG_STANZA_TYPE) or
        std.mem.eql(u8, kind, P256_TAG_V2_STANZA_TYPE) or
        std.mem.eql(u8, kind, "piv-p256"))
    {
        return .classical;
    }
    return .unknown;
}

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn isVchar(c: u8) bool {
    return c >= 0x21 and c <= 0x7e;
}

pub fn base64EncodedLen(raw_len: usize) Error!usize {
    if (raw_len > MAX_HEADER_LEN) return error.HeaderTooLarge;
    return b64.Encoder.calcSize(raw_len);
}

pub fn encodeBase64(data: []const u8, out: []u8) Error![]u8 {
    const needed = b64.Encoder.calcSize(data.len);
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], data)) return error.OverlappingBuffers;
    _ = b64.Encoder.encode(out[0..needed], data);
    return out[0..needed];
}

/// Decodes strict canonical unpadded base64 (RFC 4648 Section 3.5).
/// Rejects `=` padding, invalid characters, `len % 4 == 1`, and non-zero trailing bits.
pub fn decodeBase64(encoded: []const u8, out: []u8) Error![]u8 {
    const needed = b64.Decoder.calcSizeForSlice(encoded) catch return error.InvalidBase64;
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], encoded)) return error.OverlappingBuffers;
    errdefer wipe.slice(out[0..needed]);
    b64.Decoder.decode(out[0..needed], encoded) catch return error.InvalidBase64;
    return out[0..needed];
}

/// Returns exact byte length of a 64-column wrapped age stanza body (including trailing `\n`).
pub fn wrappedBodyEncodedLen(raw_len: usize) Error!usize {
    if (raw_len > MAX_HEADER_LEN) return error.HeaderTooLarge;
    const full_lines = raw_len / STANZA_CHUNK_RAW_BYTES;
    const rem_bytes = raw_len % STANZA_CHUNK_RAW_BYTES;
    const rem_chars = b64.Encoder.calcSize(rem_bytes);
    return full_lines * (STANZA_LINE_WRAP + 1) + rem_chars + 1;
}

/// Encodes `raw` as a 64-column wrapped unpadded base64 stanza body ending in a line
/// shorter than 64 characters (which is empty when `raw.len % 48 == 0`), per C2SP age.
pub fn encodeWrappedBody(raw: []const u8, out: []u8) Error![]u8 {
    const needed = try wrappedBodyEncodedLen(raw.len);
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], raw)) return error.OverlappingBuffers;

    var src_pos: usize = 0;
    var dst_pos: usize = 0;
    while (src_pos + STANZA_CHUNK_RAW_BYTES <= raw.len) : (src_pos += STANZA_CHUNK_RAW_BYTES) {
        const line = b64.Encoder.encode(
            out[dst_pos..][0..STANZA_LINE_WRAP],
            raw[src_pos..][0..STANZA_CHUNK_RAW_BYTES],
        );
        std.debug.assert(line.len == STANZA_LINE_WRAP);
        dst_pos += STANZA_LINE_WRAP;
        out[dst_pos] = '\n';
        dst_pos += 1;
    }

    const rem = raw[src_pos..];
    const rem_chars = b64.Encoder.calcSize(rem.len);
    _ = b64.Encoder.encode(out[dst_pos..][0..rem_chars], rem);
    dst_pos += rem_chars;
    out[dst_pos] = '\n';
    dst_pos += 1;

    std.debug.assert(dst_pos == needed);
    return out[0..dst_pos];
}

/// Decodes a 64-column wrapped age stanza body (including its terminating `\n`).
pub fn decodeWrappedBody(body_raw: []const u8, out: []u8) Error![]u8 {
    if (body_raw.len == 0 or body_raw[body_raw.len - 1] != '\n') return error.InvalidStanza;
    if (slicesOverlap(out, body_raw)) return error.OverlappingBuffers;

    var pos: usize = 0;
    var written: usize = 0;
    errdefer wipe.slice(out[0..written]);

    while (pos < body_raw.len) {
        const nl = std.mem.indexOfScalarPos(u8, body_raw, pos, '\n') orelse return error.InvalidStanza;
        const line = body_raw[pos..nl];
        pos = nl + 1;

        if (line.len > STANZA_LINE_WRAP) return error.InvalidStanza;
        const is_final = (line.len < STANZA_LINE_WRAP);
        if (is_final and pos != body_raw.len) return error.InvalidStanza;
        if (!is_final and pos == body_raw.len) return error.InvalidStanza;

        if (line.len > 0) {
            const decoded = try decodeBase64(line, out[written..]);
            written += decoded.len;
        }
    }

    return out[0..written];
}

/// Computes the C2SP age header MAC:
/// `HMAC-SHA-256(key = HKDF-SHA-256(salt = "", ikm = file_key, info = "header"), msg = header_without_mac)`.
pub fn computeHeaderMac(
    file_key: *const wipe.Secret(FILE_KEY_LEN),
    header_without_mac: []const u8,
    mac_out: *[MAC_LEN]u8,
) void {
    var extract = HkdfSha256.extractInit("");
    defer wipe.value(HmacSha256, &extract);
    extract.update(file_key.asSlice());
    var prk: [HkdfSha256.prk_length]u8 = undefined;
    defer wipe.array(HkdfSha256.prk_length, &prk);
    extract.final(&prk);

    var expand = HmacSha256.init(&prk);
    defer wipe.value(HmacSha256, &expand);
    expand.update("header");
    expand.update(&[_]u8{1});
    var hmac_key: [32]u8 = undefined;
    defer wipe.array(32, &hmac_key);
    expand.final(&hmac_key);

    var mac_ctx = HmacSha256.init(&hmac_key);
    defer wipe.value(HmacSha256, &mac_ctx);
    mac_ctx.update(header_without_mac);
    mac_ctx.final(mac_out);
}

pub fn verifyHeaderMac(
    file_key: *const wipe.Secret(FILE_KEY_LEN),
    header_without_mac: []const u8,
    expected_mac: *const [MAC_LEN]u8,
) Error!void {
    var computed: [MAC_LEN]u8 = undefined;
    defer wipe.array(MAC_LEN, &computed);
    computeHeaderMac(file_key, header_without_mac, &computed);
    if (!timing_safe.eql([MAC_LEN]u8, computed, expected_mac.*)) {
        return error.InvalidMac;
    }
}

pub const StanzaView = struct {
    args_line: []const u8,
    body_raw: []const u8,

    pub fn argCount(self: StanzaView) usize {
        if (self.args_line.len == 0) return 0;
        var count: usize = 1;
        for (self.args_line) |c| {
            if (c == ' ') count += 1;
        }
        return count;
    }

    pub fn arg(self: StanzaView, index: usize) ?[]const u8 {
        var cur: usize = 0;
        var start: usize = 0;
        for (self.args_line, 0..) |c, i| {
            if (c == ' ') {
                if (cur == index) return self.args_line[start..i];
                cur += 1;
                start = i + 1;
            }
        }
        if (cur == index) return self.args_line[start..];
        return null;
    }

    pub fn decodeBody(self: StanzaView, out: []u8) Error![]u8 {
        return decodeWrappedBody(self.body_raw, out);
    }
};

pub const StanzaIterator = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn next(self: *StanzaIterator) Error!?StanzaView {
        if (self.pos >= self.buf.len) return null;
        if (!std.mem.startsWith(u8, self.buf[self.pos..], STANZA_PREFIX)) {
            return error.InvalidStanza;
        }
        const args_start = self.pos + STANZA_PREFIX.len;
        const args_nl = std.mem.indexOfScalarPos(u8, self.buf, args_start, '\n') orelse {
            return error.InvalidStanza;
        };
        const args_line = self.buf[args_start..args_nl];

        const body_start = args_nl + 1;
        var scan = body_start;
        var saw_final_line = false;
        while (scan < self.buf.len) {
            const nl = std.mem.indexOfScalarPos(u8, self.buf, scan, '\n') orelse {
                return error.InvalidStanza;
            };
            const line_len = nl - scan;
            scan = nl + 1;
            if (line_len < STANZA_LINE_WRAP) {
                saw_final_line = true;
                break;
            }
        }
        if (!saw_final_line) return error.InvalidStanza;
        self.pos = scan;
        return .{
            .args_line = args_line,
            .body_raw = self.buf[body_start..scan],
        };
    }
};

pub const HeaderView = struct {
    header_without_mac: []const u8,
    stanzas_raw: []const u8,
    mac: [MAC_LEN]u8,
    stanza_count: usize,
    payload_offset: usize,

    pub fn stanzas(self: HeaderView) StanzaIterator {
        return .{ .buf = self.stanzas_raw };
    }
};

fn validateArgsLine(args_line: []const u8) Error!void {
    if (args_line.len == 0) return error.InvalidStanza;
    var prev_space = true;
    for (args_line) |c| {
        if (c == ' ') {
            if (prev_space) return error.InvalidStanza;
            prev_space = true;
        } else if (isVchar(c)) {
            prev_space = false;
        } else {
            return error.InvalidStanza;
        }
    }
    if (prev_space) return error.InvalidStanza;
}

fn validateBase64Line(line: []const u8) Error!void {
    if (line.len == 0) return;
    if (line.len > STANZA_LINE_WRAP) return error.InvalidStanza;
    var scratch: [STANZA_CHUNK_RAW_BYTES]u8 = undefined;
    defer wipe.array(STANZA_CHUNK_RAW_BYTES, &scratch);
    const needed = b64.Decoder.calcSizeForSlice(line) catch return error.InvalidBase64;
    if (needed > scratch.len) return error.InvalidStanza;
    b64.Decoder.decode(scratch[0..needed], line) catch return error.InvalidBase64;
}

const StanzaScanResult = struct {
    end: usize,
    count: usize,
};

fn scanStanzas(buf: []const u8, stop_at_footer: bool, truncated_by_limit: bool) Error!StanzaScanResult {
    var pos: usize = 0;
    var stanza_count: usize = 0;

    while (pos < buf.len) {
        if (stop_at_footer and std.mem.startsWith(u8, buf[pos..], FOOTER_PREFIX)) {
            break;
        }
        if (!std.mem.startsWith(u8, buf[pos..], STANZA_PREFIX)) {
            return error.InvalidHeader;
        }
        stanza_count += 1;
        if (stanza_count > MAX_HEADER_STANZAS) return error.TooManyStanzas;

        const args_start = pos + STANZA_PREFIX.len;
        const args_nl = std.mem.indexOfScalarPos(u8, buf, args_start, '\n') orelse {
            return if (truncated_by_limit) error.HeaderTooLarge else error.InvalidHeader;
        };
        try validateArgsLine(buf[args_start..args_nl]);
        pos = args_nl + 1;

        var saw_final_line = false;
        while (pos < buf.len) {
            const nl = std.mem.indexOfScalarPos(u8, buf, pos, '\n') orelse {
                return if (truncated_by_limit) error.HeaderTooLarge else error.InvalidHeader;
            };
            const line = buf[pos..nl];
            try validateBase64Line(line);
            pos = nl + 1;
            if (line.len < STANZA_LINE_WRAP) {
                saw_final_line = true;
                break;
            }
        }
        if (!saw_final_line) {
            return if (truncated_by_limit) error.HeaderTooLarge else error.InvalidHeader;
        }
    }

    if (stanza_count == 0) return error.InvalidHeader;
    return .{ .end = pos, .count = stanza_count };
}

/// Parses and structurally validates a C2SP age v1 header from the start of `input`.
/// Does not verify the header MAC until a recipient unwraps the file key.
pub fn parseHeader(input: []const u8) Error!HeaderView {
    const truncated = input.len > MAX_HEADER_LEN;
    const scan_limit = @min(input.len, MAX_HEADER_LEN);
    const window = input[0..scan_limit];

    const ver_nl = std.mem.indexOfScalar(u8, window, '\n') orelse {
        return if (truncated) error.HeaderTooLarge else error.InvalidHeader;
    };
    const ver_line = window[0 .. ver_nl + 1];
    if (!std.mem.startsWith(u8, ver_line, "age-encryption.org/")) return error.InvalidHeader;
    if (!std.mem.eql(u8, ver_line, VERSION_LINE)) return error.UnsupportedVersion;

    const stanzas_start = ver_nl + 1;
    const scanned = try scanStanzas(window[stanzas_start..], true, truncated);
    const pos = stanzas_start + scanned.end;

    if (!std.mem.startsWith(u8, window[pos..], FOOTER_PREFIX)) {
        return if (truncated) error.HeaderTooLarge else error.InvalidHeader;
    }

    const stanzas_end = pos;
    const mac_start = pos + FOOTER_PREFIX.len;
    const mac_nl = std.mem.indexOfScalarPos(u8, window, mac_start, '\n') orelse {
        return if (truncated) error.HeaderTooLarge else error.InvalidHeader;
    };
    const mac_b64 = window[mac_start..mac_nl];
    if (mac_b64.len != MAC_B64_LEN) return error.InvalidHeader;

    var mac: [MAC_LEN]u8 = undefined;
    const decoded_mac = try decodeBase64(mac_b64, &mac);
    if (decoded_mac.len != MAC_LEN) return error.InvalidHeader;

    return .{
        .header_without_mac = input[0 .. stanzas_end + 3],
        .stanzas_raw = input[stanzas_start..stanzas_end],
        .mac = mac,
        .stanza_count = scanned.count,
        .payload_offset = mac_nl + 1,
    };
}

fn validateKnownPqStanza(stanza: StanzaView, kind: []const u8) Error!void {
    if (std.mem.eql(u8, kind, MLKEM768_X25519_STANZA_TYPE)) {
        if (stanza.argCount() != 2) return error.InvalidStanza;
        const enc_b64 = stanza.arg(1) orelse return error.InvalidStanza;
        if (enc_b64.len != b64.Encoder.calcSize(hpke.XWing.ENC_LEN)) return error.InvalidStanza;
        var enc: [hpke.XWing.ENC_LEN]u8 = undefined;
        const enc_dec = decodeBase64(enc_b64, &enc) catch return error.InvalidStanza;
        if (enc_dec.len != hpke.XWing.ENC_LEN) return error.InvalidStanza;
        var wrapped: [WRAPPED_FILE_KEY_LEN + 1]u8 = undefined;
        const body_dec = stanza.decodeBody(&wrapped) catch return error.InvalidStanza;
        if (body_dec.len != WRAPPED_FILE_KEY_LEN) return error.InvalidStanza;
        return;
    }
    if (std.mem.eql(u8, kind, MLKEM768_P256_TAG_STANZA_TYPE) or
        std.mem.eql(u8, kind, MLKEM768_P256_TAG_V1_STANZA_TYPE))
    {
        if (stanza.argCount() != 3) return error.InvalidStanza;
        const tag_b64 = stanza.arg(1) orelse return error.InvalidStanza;
        if (tag_b64.len != b64.Encoder.calcSize(TAG_LEN)) return error.InvalidStanza;
        var tag: [TAG_LEN]u8 = undefined;
        const tag_dec = decodeBase64(tag_b64, &tag) catch return error.InvalidStanza;
        if (tag_dec.len != TAG_LEN) return error.InvalidStanza;
        const enc_b64 = stanza.arg(2) orelse return error.InvalidStanza;
        if (enc_b64.len != b64.Encoder.calcSize(hpke.MlKem768P256.ENC_LEN)) return error.InvalidStanza;
        var enc: [hpke.MlKem768P256.ENC_LEN]u8 = undefined;
        const enc_dec = decodeBase64(enc_b64, &enc) catch return error.InvalidStanza;
        if (enc_dec.len != hpke.MlKem768P256.ENC_LEN) return error.InvalidStanza;
        var wrapped: [WRAPPED_FILE_KEY_LEN + 1]u8 = undefined;
        const body_dec = stanza.decodeBody(&wrapped) catch return error.InvalidStanza;
        if (body_dec.len != WRAPPED_FILE_KEY_LEN) return error.InvalidStanza;
    }
}

/// Classifies recipient stanzas in a parsed age v1 header without requiring any private key.
/// Structurally validates known post-quantum stanzas (exact arg count, canonical base64
/// encapsulation/tag lengths, and wrapped file-key body length) before classifying them.
pub fn inspectParsedHeader(hdr: HeaderView) Error!HeaderInspection {
    var out = HeaderInspection{
        .stanza_count = hdr.stanza_count,
        .payload_offset = hdr.payload_offset,
    };
    var it = hdr.stanzas();
    while (try it.next()) |stanza| {
        const kind = stanza.arg(0) orelse return error.InvalidStanza;
        switch (classifyStanzaType(kind)) {
            .pq => {
                try validateKnownPqStanza(stanza, kind);
                out.pq_stanza_count += 1;
            },
            .legacy_pq_tag_v1 => {
                try validateKnownPqStanza(stanza, kind);
                out.legacy_tag_v1_count += 1;
            },
            .passphrase => out.passphrase_stanza_count += 1,
            .classical => out.classical_stanza_count += 1,
            .unknown => out.unknown_stanza_count += 1,
        }
    }
    if (out.classical_stanza_count > 0) {
        out.posture = if (out.pq_stanza_count > 0 or out.legacy_tag_v1_count > 0 or out.passphrase_stanza_count > 0)
            .mixed_classical_downgrade
        else
            .classical_only;
    } else if (out.passphrase_stanza_count > 0) {
        out.posture = if (out.pq_stanza_count > 0 or out.legacy_tag_v1_count > 0)
            .mixed_passphrase
        else
            .passphrase_only;
    } else if (out.legacy_tag_v1_count > 0) {
        out.posture = .legacy_tag_v1;
    } else if (out.pq_stanza_count > 0) {
        out.posture = .pq_only;
    } else {
        out.posture = .unknown_only;
    }
    return out;
}

/// Parses an age v1 header and returns its recipient post-quantum posture without any private key.
pub fn inspectHeader(input: []const u8) Error!HeaderInspection {
    const hdr = try parseHeader(input);
    return inspectParsedHeader(hdr);
}

/// Computes the 4-byte `mlkem768p256tagv2` recipient tag per age v1.4.0 / C2SP:
/// `HKDF-Extract-SHA-256(salt = "age-encryption.org/mlkem768p256tagv2", ikm = enc || SHA-256(pk_r[0..1249]))[0..4]`.
pub fn computeMlKem768P256Tag(
    pk_r: *const [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8,
    enc: *const [hpke.MlKem768P256.ENC_LEN]u8,
    tag_out: *[TAG_LEN]u8,
) void {
    var pk_hash: [Sha256.digest_length]u8 = undefined;
    defer wipe.array(Sha256.digest_length, &pk_hash);
    Sha256.hash(pk_r, &pk_hash, .{});

    var extract = HkdfSha256.extractInit(MLKEM768_P256_TAG_INFO);
    defer wipe.value(HmacSha256, &extract);
    extract.update(enc);
    extract.update(&pk_hash);
    var prk: [HkdfSha256.prk_length]u8 = undefined;
    defer wipe.array(HkdfSha256.prk_length, &prk);
    extract.final(&prk);
    @memcpy(tag_out, prk[0..TAG_LEN]);
}

/// Formats a `mlkem768x25519` recipient stanza wrapping `file_key` using `encaps_seed`.
/// Callers MUST supply fresh CSPRNG seed material for every seal outside fixed test vectors.
pub fn formatMlKem768X25519Stanza(
    pk_r: *const [hpke.XWing.PUBLIC_KEY_LEN]u8,
    file_key: *const wipe.Secret(FILE_KEY_LEN),
    encaps_seed: *const wipe.Secret(hpke.XWing.ENCAPS_SEED_LEN),
    out: []u8,
) Error![]u8 {
    const enc_b64_len = b64.Encoder.calcSize(hpke.XWing.ENC_LEN);
    const body_len = try wrappedBodyEncodedLen(WRAPPED_FILE_KEY_LEN);
    const needed = STANZA_PREFIX.len + MLKEM768_X25519_STANZA_TYPE.len + 1 + enc_b64_len + 1 + body_len;
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], pk_r) or
        slicesOverlap(out[0..needed], file_key.asSlice()) or
        slicesOverlap(out[0..needed], encaps_seed.asSlice()))
    {
        return error.OverlappingBuffers;
    }

    var enc: [hpke.XWing.ENC_LEN]u8 = undefined;
    var wrapped: [WRAPPED_FILE_KEY_LEN]u8 = undefined;
    _ = hpke.XWing.sealBaseDeterministic(
        pk_r,
        MLKEM768_X25519_INFO,
        "",
        file_key.asSlice(),
        encaps_seed,
        &enc,
        &wrapped,
    ) catch return error.HpkeFailed;

    var pos: usize = 0;
    @memcpy(out[pos..][0..STANZA_PREFIX.len], STANZA_PREFIX);
    pos += STANZA_PREFIX.len;
    @memcpy(out[pos..][0..MLKEM768_X25519_STANZA_TYPE.len], MLKEM768_X25519_STANZA_TYPE);
    pos += MLKEM768_X25519_STANZA_TYPE.len;
    out[pos] = ' ';
    pos += 1;
    _ = b64.Encoder.encode(out[pos..][0..enc_b64_len], &enc);
    pos += enc_b64_len;
    out[pos] = '\n';
    pos += 1;
    const body = try encodeWrappedBody(&wrapped, out[pos..][0..body_len]);
    pos += body.len;
    std.debug.assert(pos == needed);
    return out[0..pos];
}

/// Attempts to unwrap a `mlkem768x25519` stanza with `sk_r`.
/// Always clears `file_key_out` unless unwrapping succeeds.
/// Returns `false` if the stanza is a different type or does not match `sk_r`.
/// Returns `error.InvalidStanza` if a `mlkem768x25519` stanza is structurally malformed.
pub fn unwrapMlKem768X25519Stanza(
    stanza: StanzaView,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    file_key_out: *wipe.Secret(FILE_KEY_LEN),
) Error!bool {
    if (slicesOverlap(stanza.args_line, file_key_out.asSlice()) or slicesOverlap(stanza.body_raw, file_key_out.asSlice())) {
        return error.OverlappingBuffers;
    }
    file_key_out.deinit();
    errdefer file_key_out.deinit();

    const kind = stanza.arg(0) orelse return error.InvalidStanza;
    if (!std.mem.eql(u8, kind, MLKEM768_X25519_STANZA_TYPE)) return false;
    if (stanza.argCount() != 2) return error.InvalidStanza;

    const enc_b64 = stanza.arg(1) orelse return error.InvalidStanza;
    if (enc_b64.len != b64.Encoder.calcSize(hpke.XWing.ENC_LEN)) return error.InvalidStanza;
    var enc: [hpke.XWing.ENC_LEN]u8 = undefined;
    const enc_dec = decodeBase64(enc_b64, &enc) catch return error.InvalidStanza;
    if (enc_dec.len != hpke.XWing.ENC_LEN) return error.InvalidStanza;

    var wrapped: [WRAPPED_FILE_KEY_LEN + 1]u8 = undefined;
    const body_dec = stanza.decodeBody(&wrapped) catch |err| return switch (err) {
        error.OutputTooSmall => error.InvalidStanza,
        else => error.InvalidStanza,
    };
    if (body_dec.len != WRAPPED_FILE_KEY_LEN) return error.InvalidStanza;

    _ = hpke.XWing.openBase(
        &enc,
        sk_r,
        MLKEM768_X25519_INFO,
        "",
        body_dec,
        file_key_out.asMutSlice(),
    ) catch |err| switch (err) {
        error.OpenFailed => {
            file_key_out.deinit();
            return false;
        },
        else => return error.HpkeFailed,
    };
    return true;
}

/// Formats a `mlkem768p256tagv2` recipient stanza wrapping `file_key` using `encaps_seed`.
/// Callers MUST supply fresh CSPRNG seed material for every seal outside fixed test vectors.
pub fn formatMlKem768P256TagStanza(
    pk_r: *const [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8,
    file_key: *const wipe.Secret(FILE_KEY_LEN),
    encaps_seed: *const wipe.Secret(hpke.MlKem768P256.ENCAPS_SEED_LEN),
    out: []u8,
) Error![]u8 {
    const tag_b64_len = b64.Encoder.calcSize(TAG_LEN);
    const enc_b64_len = b64.Encoder.calcSize(hpke.MlKem768P256.ENC_LEN);
    const body_len = try wrappedBodyEncodedLen(WRAPPED_FILE_KEY_LEN);
    const needed = STANZA_PREFIX.len + MLKEM768_P256_TAG_STANZA_TYPE.len + 1 + tag_b64_len + 1 + enc_b64_len + 1 + body_len;
    if (out.len < needed) return error.OutputTooSmall;
    if (slicesOverlap(out[0..needed], pk_r) or
        slicesOverlap(out[0..needed], file_key.asSlice()) or
        slicesOverlap(out[0..needed], encaps_seed.asSlice()))
    {
        return error.OverlappingBuffers;
    }

    var enc: [hpke.MlKem768P256.ENC_LEN]u8 = undefined;
    var wrapped: [WRAPPED_FILE_KEY_LEN]u8 = undefined;
    _ = hpke.MlKem768P256.sealBaseDeterministic(
        pk_r,
        MLKEM768_P256_TAG_INFO,
        "",
        file_key.asSlice(),
        encaps_seed,
        &enc,
        &wrapped,
    ) catch return error.HpkeFailed;

    var tag: [TAG_LEN]u8 = undefined;
    computeMlKem768P256Tag(pk_r, &enc, &tag);

    var pos: usize = 0;
    @memcpy(out[pos..][0..STANZA_PREFIX.len], STANZA_PREFIX);
    pos += STANZA_PREFIX.len;
    @memcpy(out[pos..][0..MLKEM768_P256_TAG_STANZA_TYPE.len], MLKEM768_P256_TAG_STANZA_TYPE);
    pos += MLKEM768_P256_TAG_STANZA_TYPE.len;
    out[pos] = ' ';
    pos += 1;
    _ = b64.Encoder.encode(out[pos..][0..tag_b64_len], &tag);
    pos += tag_b64_len;
    out[pos] = ' ';
    pos += 1;
    _ = b64.Encoder.encode(out[pos..][0..enc_b64_len], &enc);
    pos += enc_b64_len;
    out[pos] = '\n';
    pos += 1;
    const body = try encodeWrappedBody(&wrapped, out[pos..][0..body_len]);
    pos += body.len;
    std.debug.assert(pos == needed);
    return out[0..pos];
}

/// Assembles a complete C2SP age v1 header from pre-formatted `stanzas_raw` and `file_key`,
/// structurally validating `stanzas_raw` before computing and appending the `--- <mac>\n` footer.
pub fn buildHeader(
    stanzas_raw: []const u8,
    file_key: *const wipe.Secret(FILE_KEY_LEN),
    out: []u8,
) Error![]u8 {
    const footer_len = FOOTER_PREFIX.len + MAC_B64_LEN + 1;
    const needed = std.math.add(usize, VERSION_LINE.len, stanzas_raw.len) catch return error.HeaderTooLarge;
    const total = std.math.add(usize, needed, footer_len) catch return error.HeaderTooLarge;
    if (total > MAX_HEADER_LEN) return error.HeaderTooLarge;
    if (out.len < total) return error.OutputTooSmall;
    if (slicesOverlap(out[0..total], stanzas_raw) or slicesOverlap(out[0..total], file_key.asSlice())) {
        return error.OverlappingBuffers;
    }

    const scanned = try scanStanzas(stanzas_raw, false, false);
    if (scanned.end != stanzas_raw.len) return error.InvalidHeader;

    var pos: usize = 0;
    @memcpy(out[pos..][0..VERSION_LINE.len], VERSION_LINE);
    pos += VERSION_LINE.len;
    @memcpy(out[pos..][0..stanzas_raw.len], stanzas_raw);
    pos += stanzas_raw.len;
    @memcpy(out[pos..][0..3], "---");
    const mac_input = out[0 .. pos + 3];

    var mac: [MAC_LEN]u8 = undefined;
    defer wipe.array(MAC_LEN, &mac);
    computeHeaderMac(file_key, mac_input, &mac);

    out[pos + 3] = ' ';
    pos += 4;
    _ = b64.Encoder.encode(out[pos..][0..MAC_B64_LEN], &mac);
    pos += MAC_B64_LEN;
    out[pos] = '\n';
    pos += 1;
    std.debug.assert(pos == total);
    return out[0..pos];
}

/// Parses an age v1 header, enforces `policy`, unwraps the file key using an X-Wing identity `sk_r`,
/// and verifies the header MAC before returning the parsed `HeaderView`.
/// Under `.strict_pq`, any header containing a classical recipient stanza, a passphrase (`scrypt`)
/// stanza, or a legacy `mlkem768p256tag` v1 stanza is rejected before attempting HPKE decryption.
pub fn unwrapHeaderXWingWithPolicy(
    input: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: PqPolicy,
    file_key_out: *wipe.Secret(FILE_KEY_LEN),
) Error!HeaderView {
    if (slicesOverlap(input, file_key_out.asSlice())) return error.OverlappingBuffers;
    file_key_out.deinit();
    errdefer file_key_out.deinit();
    const hdr = try parseHeader(input);
    if (policy == .strict_pq) {
        const info = try inspectParsedHeader(hdr);
        if (info.classical_stanza_count > 0) return error.ClassicalRecipientPresent;
        if (info.passphrase_stanza_count > 0) return error.PassphraseRecipientPresent;
        if (info.legacy_tag_v1_count > 0) return error.LegacyTagV1Present;
    }
    var it = hdr.stanzas();
    while (try it.next()) |stanza| {
        if (try unwrapMlKem768X25519Stanza(stanza, sk_r, file_key_out)) {
            try verifyHeaderMac(file_key_out, hdr.header_without_mac, &hdr.mac);
            return hdr;
        }
    }
    return error.NoMatchingIdentity;
}

/// Parses an age v1 header under `.strict_pq` policy, unwraps the file key using an X-Wing
/// identity `sk_r`, and verifies the header MAC before returning the parsed `HeaderView`.
pub fn unwrapHeaderXWing(
    input: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    file_key_out: *wipe.Secret(FILE_KEY_LEN),
) Error!HeaderView {
    return unwrapHeaderXWingWithPolicy(input, sk_r, .strict_pq, file_key_out);
}

test "canonical unpadded base64 and 64-column wrapped stanza body" {
    var out: [128]u8 = undefined;
    try std.testing.expectEqualStrings("", try encodeBase64("", &out));
    try std.testing.expectEqualStrings("Zg", try encodeBase64("f", &out));
    try std.testing.expectEqualStrings("Zm8", try encodeBase64("fo", &out));
    try std.testing.expectEqualStrings("Zm9v", try encodeBase64("foo", &out));

    // Reject '=' padding, len % 4 == 1, and non-canonical trailing bits ("Zh" has bit 0 set).
    try std.testing.expectError(error.InvalidBase64, decodeBase64("Zg==", &out));
    try std.testing.expectError(error.InvalidBase64, decodeBase64("A", &out));
    try std.testing.expectError(error.InvalidBase64, decodeBase64("Zh", &out));

    // decodeWrappedBody must wipe bytes decoded from a failing line ("Zh\n").
    var dirty_out: [16]u8 = @splat(0xaa);
    try std.testing.expectError(error.InvalidBase64, decodeWrappedBody("Zh\n", &dirty_out));
    try std.testing.expectEqual(@as(u8, 0), dirty_out[0]);

    // Empty body encodes to a single newline.
    var body_buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("\n", try encodeWrappedBody("", &body_buf));
    try std.testing.expectEqualSlices(u8, "", try decodeWrappedBody("\n", &out));

    // Exact 48-byte body encodes to 64 chars + '\n' + empty terminating '\n'.
    const raw48: [48]u8 = @splat(0xab);
    const wrapped48 = try encodeWrappedBody(&raw48, &body_buf);
    try std.testing.expectEqual(@as(usize, 66), wrapped48.len);
    try std.testing.expectEqual(@as(u8, '\n'), wrapped48[64]);
    try std.testing.expectEqual(@as(u8, '\n'), wrapped48[65]);
    try std.testing.expectEqualSlices(u8, &raw48, try decodeWrappedBody(wrapped48, &out));

    // Missing empty terminating line after 64-char line must fail.
    try std.testing.expectError(error.InvalidStanza, decodeWrappedBody(wrapped48[0..65], &out));
}

test "computeHeaderMac matches std HKDF-SHA-256 + HMAC-SHA-256" {
    const fk_raw: [FILE_KEY_LEN]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    var fk: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const msg = "age-encryption.org/v1\n-> test\n\n---";
    var actual: [MAC_LEN]u8 = undefined;
    computeHeaderMac(&fk, msg, &actual);

    const prk = HkdfSha256.extract("", &fk_raw);
    var hmac_key: [32]u8 = undefined;
    HkdfSha256.expand(&hmac_key, "header", prk);
    var expected: [MAC_LEN]u8 = undefined;
    HmacSha256.create(&expected, msg, &hmac_key);

    try std.testing.expectEqualSlices(u8, &expected, &actual);
}

test "StanzaIterator rejects malformed/truncated input without panicking" {
    var bad_prefix = StanzaIterator{ .buf = "not-a-stanza\n" };
    try std.testing.expectError(error.InvalidStanza, bad_prefix.next());

    var missing_args_nl = StanzaIterator{ .buf = "-> test" };
    try std.testing.expectError(error.InvalidStanza, missing_args_nl.next());

    var missing_body_nl = StanzaIterator{ .buf = "-> test\nAAAA" };
    try std.testing.expectError(error.InvalidStanza, missing_body_nl.next());

    // 64-char body line with no terminating short line must fail.
    const full64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    var missing_short_line = StanzaIterator{ .buf = "-> test\n" ++ full64 ++ "\n" };
    try std.testing.expectError(error.InvalidStanza, missing_short_line.next());
}

test "buildHeader validates stanza list and parseHeader accepts >16 unknown stanza args" {
    const fk_raw: [FILE_KEY_LEN]u8 = @splat(0x5a);
    var fk: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    var out: [4096]u8 = undefined;
    // Non-canonical base64 body rejected by buildHeader.
    try std.testing.expectError(error.InvalidBase64, buildHeader("-> test\nZh\n", &fk, &out));
    // Embedded footer line rejected by buildHeader.
    try std.testing.expectError(error.InvalidHeader, buildHeader("-> test\n\n--- fake\n", &fk, &out));
    // Missing stanza body rejected by buildHeader.
    try std.testing.expectError(error.InvalidHeader, buildHeader("-> test\n", &fk, &out));

    // Unknown stanza with 20 arguments is valid per C2SP age.
    const many_args =
        "-> custom a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19\n\n";
    const built = try buildHeader(many_args, &fk, &out);
    const parsed = try parseHeader(built);
    try std.testing.expectEqual(@as(usize, 1), parsed.stanza_count);
    var it = parsed.stanzas();
    const first = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 20), first.argCount());
    try std.testing.expectEqualStrings("a19", first.arg(19).?);
    try std.testing.expect((try it.next()) == null);
}

test "multi-recipient PQ header round-trip, MAC tamper detection, and stale key wiping" {
    const seed_xwing_raw: [32]u8 = @splat(0x11);
    var sk_xwing: wipe.Secret(32) = .empty;
    defer sk_xwing.deinit();
    sk_xwing.copyFrom(&seed_xwing_raw);
    var pk_xwing: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_xwing, &pk_xwing);

    const seed_tagpq_raw: [32]u8 = @splat(0x22);
    var sk_tagpq: wipe.Secret(32) = .empty;
    defer sk_tagpq.deinit();
    sk_tagpq.copyFrom(&seed_tagpq_raw);
    var pk_tagpq: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.MlKem768P256.derivePublicKey(&sk_tagpq, &pk_tagpq);

    const fk_raw: [FILE_KEY_LEN]u8 = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    var fk: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const enc_seed_tagpq_raw: [hpke.MlKem768P256.ENCAPS_SEED_LEN]u8 = @splat(0x33);
    var enc_seed_tagpq: wipe.Secret(hpke.MlKem768P256.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed_tagpq.deinit();
    enc_seed_tagpq.copyFrom(&enc_seed_tagpq_raw);

    const enc_seed_xwing_raw: [hpke.XWing.ENCAPS_SEED_LEN]u8 = @splat(0x44);
    var enc_seed_xwing: wipe.Secret(hpke.XWing.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed_xwing.deinit();
    enc_seed_xwing.copyFrom(&enc_seed_xwing_raw);

    var stanzas_buf: [8192]u8 = undefined;
    const s1 = try formatMlKem768P256TagStanza(&pk_tagpq, &fk, &enc_seed_tagpq, &stanzas_buf);
    const s2 = try formatMlKem768X25519Stanza(&pk_xwing, &fk, &enc_seed_xwing, stanzas_buf[s1.len..]);
    const all_stanzas = stanzas_buf[0 .. s1.len + s2.len];

    var header_buf: [8192]u8 = undefined;
    const hdr_bytes = try buildHeader(all_stanzas, &fk, &header_buf);

    // Unwrap with X-Wing identity must skip the mlkem768p256tag stanza and verify header MAC.
    var recovered: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer recovered.deinit();
    const view = try unwrapHeaderXWing(hdr_bytes, &sk_xwing, &recovered);
    try std.testing.expectEqual(@as(usize, 2), view.stanza_count);
    try std.testing.expectEqual(hdr_bytes.len, view.payload_offset);
    try std.testing.expect(fk.eql(&recovered));

    // unwrapMlKem768X25519Stanza must wipe stale key bytes on type mismatch and malformed stanza.
    const other_stanza = StanzaView{ .args_line = "custom arg1", .body_raw = "\n" };
    try std.testing.expect(!try unwrapMlKem768X25519Stanza(other_stanza, &sk_xwing, &recovered));
    try std.testing.expect(wipe.isAllZero(recovered.asSlice()));

    recovered.copyFrom(&fk_raw);
    const malformed_stanza = StanzaView{ .args_line = "mlkem768x25519 AAAA extra", .body_raw = "\n" };
    try std.testing.expectError(error.InvalidStanza, unwrapMlKem768X25519Stanza(malformed_stanza, &sk_xwing, &recovered));
    try std.testing.expect(wipe.isAllZero(recovered.asSlice()));

    // Wrong X-Wing identity must fail NoMatchingIdentity and leave recovered zeroed.
    recovered.copyFrom(&fk_raw);
    const wrong_raw: [32]u8 = @splat(0x99);
    var sk_wrong: wipe.Secret(32) = .empty;
    defer sk_wrong.deinit();
    sk_wrong.copyFrom(&wrong_raw);
    try std.testing.expectError(error.NoMatchingIdentity, unwrapHeaderXWing(hdr_bytes, &sk_wrong, &recovered));
    try std.testing.expect(wipe.isAllZero(recovered.asSlice()));

    // Tampered MAC must fail InvalidMac and wipe recovered file key.
    header_buf[hdr_bytes.len - 2] = if (header_buf[hdr_bytes.len - 2] == 'A') 'B' else 'A';
    try std.testing.expectError(error.InvalidMac, unwrapHeaderXWing(hdr_bytes, &sk_xwing, &recovered));
    try std.testing.expect(wipe.isAllZero(recovered.asSlice()));

    // Malformed mlkem768x25519 stanza (extra arg) must fail InvalidStanza.
    const bad_hdr =
        "age-encryption.org/v1\n" ++
        "-> mlkem768x25519 AAAA extra\n" ++
        "\n" ++
        "--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    try std.testing.expectError(error.InvalidStanza, unwrapHeaderXWing(bad_hdr, &sk_xwing, &recovered));
}

test "mlkem768p256tagv2 tag calculation and stanza format match age v1.4.0 spec" {
    const seed_tagpq_raw: [32]u8 = @splat(0x2a);
    var sk_tagpq: wipe.Secret(32) = .empty;
    defer sk_tagpq.deinit();
    sk_tagpq.copyFrom(&seed_tagpq_raw);
    var pk_tagpq: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.MlKem768P256.derivePublicKey(&sk_tagpq, &pk_tagpq);

    const fk_raw: [FILE_KEY_LEN]u8 = .{ 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    var fk: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const enc_seed_raw: [hpke.MlKem768P256.ENCAPS_SEED_LEN]u8 = @splat(0x5c);
    var enc_seed: wipe.Secret(hpke.MlKem768P256.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    enc_seed.copyFrom(&enc_seed_raw);

    var stanza_buf: [4096]u8 = undefined;
    const stanza_bytes = try formatMlKem768P256TagStanza(&pk_tagpq, &fk, &enc_seed, &stanza_buf);
    try std.testing.expect(std.mem.startsWith(u8, stanza_bytes, "-> mlkem768p256tagv2 "));

    var hdr_buf: [4096]u8 = undefined;
    const hdr_bytes = try buildHeader(stanza_bytes, &fk, &hdr_buf);
    const info = try inspectHeader(hdr_bytes);
    try std.testing.expectEqual(PqPosture.pq_only, info.posture);
    try std.testing.expectEqual(@as(usize, 1), info.pq_stanza_count);
    try std.testing.expectEqual(@as(usize, 0), info.legacy_tag_v1_count);

    const hdr = try parseHeader(hdr_bytes);
    var it = hdr.stanzas();
    const st = (try it.next()).?;
    try std.testing.expectEqualStrings("mlkem768p256tagv2", st.arg(0).?);
    var tag: [TAG_LEN]u8 = undefined;
    _ = try decodeBase64(st.arg(1).?, &tag);
    var enc: [hpke.MlKem768P256.ENC_LEN]u8 = undefined;
    _ = try decodeBase64(st.arg(2).?, &enc);

    // Independent reference: HKDF-Extract(salt="age-encryption.org/mlkem768p256tagv2", ikm=enc||SHA256(pk_r))[0..4]
    var full_pk_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&pk_tagpq, &full_pk_hash, .{});
    var ikm: [hpke.MlKem768P256.ENC_LEN + Sha256.digest_length]u8 = undefined;
    @memcpy(ikm[0..hpke.MlKem768P256.ENC_LEN], &enc);
    @memcpy(ikm[hpke.MlKem768P256.ENC_LEN..], &full_pk_hash);
    const prk = HkdfSha256.extract("age-encryption.org/mlkem768p256tagv2", &ikm);
    try std.testing.expectEqualSlices(u8, prk[0..TAG_LEN], &tag);

    var wrapped: [WRAPPED_FILE_KEY_LEN + 1]u8 = undefined;
    const body = try st.decodeBody(&wrapped);
    var recovered: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer recovered.deinit();
    _ = try hpke.MlKem768P256.openBase(&enc, &sk_tagpq, "age-encryption.org/mlkem768p256tagv2", "", body, recovered.asMutSlice());
    try std.testing.expect(fk.eql(&recovered));
}

test "inspectHeader posture classification and strict_pq vs allow_mixed unwrap policy" {
    const seed_xwing_raw: [32]u8 = @splat(0x71);
    var sk_xwing: wipe.Secret(32) = .empty;
    defer sk_xwing.deinit();
    sk_xwing.copyFrom(&seed_xwing_raw);
    var pk_xwing: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_xwing, &pk_xwing);

    const fk_raw: [FILE_KEY_LEN]u8 = @splat(0x42);
    var fk: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const enc_seed_raw: [hpke.XWing.ENCAPS_SEED_LEN]u8 = @splat(0x88);
    var enc_seed: wipe.Secret(hpke.XWing.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    enc_seed.copyFrom(&enc_seed_raw);

    var xwing_buf: [4096]u8 = undefined;
    const xwing_stanza = try formatMlKem768X25519Stanza(&pk_xwing, &fk, &enc_seed, &xwing_buf);

    // 1. Mixed classical + PQ header must classify as mixed_classical_downgrade and fail closed by default.
    var stanzas_buf: [8192]u8 = undefined;
    const classical_stanza = "-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAA\n";
    @memcpy(stanzas_buf[0..classical_stanza.len], classical_stanza);
    @memcpy(stanzas_buf[classical_stanza.len..][0..xwing_stanza.len], xwing_stanza);
    var mixed_hdr_buf: [8192]u8 = undefined;
    const mixed_hdr = try buildHeader(stanzas_buf[0 .. classical_stanza.len + xwing_stanza.len], &fk, &mixed_hdr_buf);

    const mixed_info = try inspectHeader(mixed_hdr);
    try std.testing.expectEqual(PqPosture.mixed_classical_downgrade, mixed_info.posture);
    try std.testing.expectEqual(@as(usize, 1), mixed_info.pq_stanza_count);
    try std.testing.expectEqual(@as(usize, 1), mixed_info.classical_stanza_count);

    var recovered: wipe.Secret(FILE_KEY_LEN) = .empty;
    defer recovered.deinit();
    recovered.copyFrom(&fk_raw);
    try std.testing.expectError(error.ClassicalRecipientPresent, unwrapHeaderXWing(mixed_hdr, &sk_xwing, &recovered));
    try std.testing.expect(wipe.isAllZero(recovered.asSlice()));

    // Explicit allow_mixed escape hatch succeeds.
    _ = try unwrapHeaderXWingWithPolicy(mixed_hdr, &sk_xwing, .allow_mixed, &recovered);
    try std.testing.expect(fk.eql(&recovered));

    // 2. GREASE unknown stanza + PQ stanza remains pq_only and unseals under strict_pq.
    const grease_stanza = "-> grease-abc123 arg1\nAAAA\n";
    @memcpy(stanzas_buf[0..grease_stanza.len], grease_stanza);
    @memcpy(stanzas_buf[grease_stanza.len..][0..xwing_stanza.len], xwing_stanza);
    var grease_hdr_buf: [8192]u8 = undefined;
    const grease_hdr = try buildHeader(stanzas_buf[0 .. grease_stanza.len + xwing_stanza.len], &fk, &grease_hdr_buf);
    const grease_info = try inspectHeader(grease_hdr);
    try std.testing.expectEqual(PqPosture.pq_only, grease_info.posture);
    try std.testing.expectEqual(@as(usize, 1), grease_info.unknown_stanza_count);
    _ = try unwrapHeaderXWing(grease_hdr, &sk_xwing, &recovered);
    try std.testing.expect(fk.eql(&recovered));

    // 3. Structurally valid legacy mlkem768p256tag v1 classifies as legacy_tag_v1
    //    and fails closed under strict_pq even when paired with a valid X-Wing stanza.
    var tag_seed: wipe.Secret(hpke.MlKem768P256.SECRET_KEY_LEN) = .empty;
    defer tag_seed.deinit();
    @memset(tag_seed.asMutSlice(), 0x55);
    var pk_tagpq: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.MlKem768P256.derivePublicKey(&tag_seed, &pk_tagpq);
    var tag_enc_seed: wipe.Secret(hpke.MlKem768P256.ENCAPS_SEED_LEN) = .empty;
    defer tag_enc_seed.deinit();
    @memset(tag_enc_seed.asMutSlice(), 0x66);
    var tagv2_stanza_buf: [4096]u8 = undefined;
    const tagv2_stanza = try formatMlKem768P256TagStanza(&pk_tagpq, &fk, &tag_enc_seed, &tagv2_stanza_buf);
    // Rewrite only the stanza type label from mlkem768p256tagv2 -> mlkem768p256tag.
    var v1_stanza_buf: [4096]u8 = undefined;
    const v1_prefix = "-> mlkem768p256tag";
    const v2_prefix = "-> mlkem768p256tagv2";
    @memcpy(v1_stanza_buf[0..v1_prefix.len], v1_prefix);
    const v1_tail = tagv2_stanza[v2_prefix.len..];
    @memcpy(v1_stanza_buf[v1_prefix.len..][0..v1_tail.len], v1_tail);
    const v1_stanza = v1_stanza_buf[0 .. v1_prefix.len + v1_tail.len];

    var v1_hdr_buf: [8192]u8 = undefined;
    const v1_hdr = try buildHeader(v1_stanza, &fk, &v1_hdr_buf);
    try std.testing.expectEqual(PqPosture.legacy_tag_v1, (try inspectHeader(v1_hdr)).posture);

    @memcpy(stanzas_buf[0..v1_stanza.len], v1_stanza);
    @memcpy(stanzas_buf[v1_stanza.len..][0..xwing_stanza.len], xwing_stanza);
    var v1_mixed_hdr_buf: [8192]u8 = undefined;
    const v1_mixed_hdr = try buildHeader(stanzas_buf[0 .. v1_stanza.len + xwing_stanza.len], &fk, &v1_mixed_hdr_buf);
    try std.testing.expectEqual(PqPosture.legacy_tag_v1, (try inspectHeader(v1_mixed_hdr)).posture);
    try std.testing.expectError(error.LegacyTagV1Present, unwrapHeaderXWing(v1_mixed_hdr, &sk_xwing, &recovered));
    _ = try unwrapHeaderXWingWithPolicy(v1_mixed_hdr, &sk_xwing, .allow_mixed, &recovered);
    try std.testing.expect(fk.eql(&recovered));

    // 4. Passphrase (scrypt) stanzas classify as non-PQ and fail closed under strict_pq.
    const scrypt_stanza = "-> scrypt AAAAAAAAAAAAAAAAAAAAAA 18\nAAAA\n";
    var scrypt_only_buf: [4096]u8 = undefined;
    const scrypt_only_hdr = try buildHeader(scrypt_stanza, &fk, &scrypt_only_buf);
    const scrypt_only_info = try inspectHeader(scrypt_only_hdr);
    try std.testing.expectEqual(PqPosture.passphrase_only, scrypt_only_info.posture);
    try std.testing.expectEqual(@as(usize, 1), scrypt_only_info.passphrase_stanza_count);
    try std.testing.expectEqual(@as(usize, 0), scrypt_only_info.pq_stanza_count);

    @memcpy(stanzas_buf[0..scrypt_stanza.len], scrypt_stanza);
    @memcpy(stanzas_buf[scrypt_stanza.len..][0..xwing_stanza.len], xwing_stanza);
    var scrypt_mixed_buf: [8192]u8 = undefined;
    const scrypt_mixed_hdr = try buildHeader(stanzas_buf[0 .. scrypt_stanza.len + xwing_stanza.len], &fk, &scrypt_mixed_buf);
    try std.testing.expectEqual(PqPosture.mixed_passphrase, (try inspectHeader(scrypt_mixed_hdr)).posture);
    try std.testing.expectError(error.PassphraseRecipientPresent, unwrapHeaderXWing(scrypt_mixed_hdr, &sk_xwing, &recovered));
    _ = try unwrapHeaderXWingWithPolicy(scrypt_mixed_hdr, &sk_xwing, .allow_mixed, &recovered);
    try std.testing.expect(fk.eql(&recovered));

    // 5. Malformed known PQ stanzas (short share, extra arg, bad body len) fail inspectHeader.
    var bad_pq_buf: [4096]u8 = undefined;
    const short_xwing = try buildHeader("-> mlkem768x25519 AAAA\nAAAA\n", &fk, &bad_pq_buf);
    try std.testing.expectError(error.InvalidStanza, inspectHeader(short_xwing));
    const bad_v1 = try buildHeader("-> mlkem768p256tag AAAA AAAA\nAAAA\n", &fk, &bad_pq_buf);
    try std.testing.expectError(error.InvalidStanza, inspectHeader(bad_v1));
    const bad_v2 = try buildHeader("-> mlkem768p256tagv2 AAAA AAAA\nAAAA\n", &fk, &bad_pq_buf);
    try std.testing.expectError(error.InvalidStanza, inspectHeader(bad_v2));

    // 6. Classical-only classifies as classical_only.
    var cls_hdr_buf: [4096]u8 = undefined;
    const cls_hdr = try buildHeader(classical_stanza, &fk, &cls_hdr_buf);
    try std.testing.expectEqual(PqPosture.classical_only, (try inspectHeader(cls_hdr)).posture);

    // 7. Unknown-only classifies as unknown_only.
    var unk_hdr_buf: [4096]u8 = undefined;
    const unk_hdr = try buildHeader(grease_stanza, &fk, &unk_hdr_buf);
    try std.testing.expectEqual(PqPosture.unknown_only, (try inspectHeader(unk_hdr)).posture);
}
