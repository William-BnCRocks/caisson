const std = @import("std");
const wipe = @import("wipe.zig");
const bech32 = @import("bech32.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");

const b64 = std.base64.standard_no_pad;

pub const MAX_ENTRIES: usize = 512;
pub const MAX_KEY_LEN: usize = 256;
pub const MAX_VALUE_LEN: usize = 32 * 1024;
pub const MAX_MANIFEST_LEN: usize = 256 * 1024;
pub const MAX_RECIPIENTS: usize = 32;

pub const ENCAPS_SEED_LEN: usize = @max(
    hpke.XWing.ENCAPS_SEED_LEN,
    hpke.MlKem768P256.ENCAPS_SEED_LEN,
);

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    InvalidRecipient,
    TooManyRecipients,
    NoRecipients,
    SeedCountMismatch,
    InvalidKey,
    InvalidValue,
    DuplicateKey,
    TooManyEntries,
    ManifestTooLarge,
    InvalidManifest,
    InvalidEscape,
    UnterminatedQuote,
    InvalidHeader,
    UnsupportedVersion,
    HeaderTooLarge,
    TooManyStanzas,
    InvalidStanza,
    InvalidBase64,
    InvalidMac,
    NoMatchingIdentity,
    ClassicalRecipientPresent,
    LegacyTagV1Present,
    PassphraseRecipientPresent,
    HpkeFailed,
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

pub const Recipient = union(enum) {
    mlkem768_x25519: [hpke.XWing.PUBLIC_KEY_LEN]u8,
    mlkem768_p256_tag: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8,

    /// Parses a lowercase Bech32 post-quantum age recipient (`age1pq1...` or `age1tagpq1...`).
    pub fn parse(encoded: []const u8) Error!Recipient {
        if (std.mem.startsWith(u8, encoded, "age1pq1")) {
            var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
            bech32.decodePqRecipient(encoded, &pk) catch return error.InvalidRecipient;
            return .{ .mlkem768_x25519 = pk };
        }
        if (std.mem.startsWith(u8, encoded, "age1tagpq1")) {
            var pk: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
            bech32.decodeTagPqRecipient(encoded, &pk) catch return error.InvalidRecipient;
            return .{ .mlkem768_p256_tag = pk };
        }
        return error.InvalidRecipient;
    }
};

pub const Entry = struct {
    key: []const u8,
    value: []const u8,
};

/// Returns true iff `key` is a valid POSIX-style environment variable identifier:
/// `[A-Za-z_][A-Za-z0-9_]*`, non-empty, and `<= MAX_KEY_LEN`.
pub fn isValidEnvKey(key: []const u8) bool {
    if (key.len == 0 or key.len > MAX_KEY_LEN) return false;
    const first = key[0];
    if (!((first >= 'A' and first <= 'Z') or (first >= 'a' and first <= 'z') or first == '_')) {
        return false;
    }
    for (key[1..]) |c| {
        if (!((c >= 'A' and c <= 'Z') or
            (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or
            c == '_'))
        {
            return false;
        }
    }
    return true;
}

fn valueNeedsQuoting(value: []const u8) bool {
    if (value.len == 0) return false;
    if (value[0] == ' ' or value[0] == '\t' or value[value.len - 1] == ' ' or value[value.len - 1] == '\t') {
        return true;
    }
    for (value) |c| {
        if (c < 0x20 or c == 0x7f or c == '"' or c == '\'' or c == '\\' or c == '#') {
            return true;
        }
    }
    return false;
}

/// Formats `entries` into a canonical `KEY=VALUE\n` secret manifest with strict quoting
/// for multiline or special values. Rejects invalid keys, NUL bytes, and duplicate keys.
/// Wipes partial output on error.
pub fn formatManifest(entries: []const Entry, out: []u8) Error![]u8 {
    if (entries.len > MAX_ENTRIES) return error.TooManyEntries;
    if (slicesOverlap(out, std.mem.sliceAsBytes(entries))) return error.OverlappingBuffers;
    for (entries) |entry| {
        if (slicesOverlap(out, entry.key) or slicesOverlap(out, entry.value)) {
            return error.OverlappingBuffers;
        }
    }

    var pos: usize = 0;
    errdefer wipe.slice(out[0..pos]);

    for (entries, 0..) |entry, i| {
        if (!isValidEnvKey(entry.key)) return error.InvalidKey;
        if (entry.value.len > MAX_VALUE_LEN) return error.InvalidValue;
        for (entries[0..i]) |prev| {
            if (std.mem.eql(u8, prev.key, entry.key)) return error.DuplicateKey;
        }
        for (entry.value) |c| {
            if (c == 0) return error.InvalidValue;
        }

        if (pos + entry.key.len + 1 > out.len) return error.OutputTooSmall;
        if (pos + entry.key.len + 1 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
        @memcpy(out[pos..][0..entry.key.len], entry.key);
        pos += entry.key.len;
        out[pos] = '=';
        pos += 1;

        if (!valueNeedsQuoting(entry.value)) {
            if (pos + entry.value.len + 1 > out.len) return error.OutputTooSmall;
            if (pos + entry.value.len + 1 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
            @memcpy(out[pos..][0..entry.value.len], entry.value);
            pos += entry.value.len;
        } else {
            if (pos + 1 > out.len) return error.OutputTooSmall;
            if (pos + 1 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
            out[pos] = '"';
            pos += 1;
            for (entry.value) |c| {
                const esc: ?u8 = switch (c) {
                    '\n' => 'n',
                    '\r' => 'r',
                    '\t' => 't',
                    '"' => '"',
                    '\\' => '\\',
                    else => null,
                };
                if (esc) |e| {
                    if (pos + 2 > out.len) return error.OutputTooSmall;
                    if (pos + 2 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
                    out[pos] = '\\';
                    out[pos + 1] = e;
                    pos += 2;
                } else {
                    if (pos + 1 > out.len) return error.OutputTooSmall;
                    if (pos + 1 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
                    out[pos] = c;
                    pos += 1;
                }
            }
            if (pos + 2 > out.len) return error.OutputTooSmall;
            if (pos + 2 > MAX_MANIFEST_LEN) return error.ManifestTooLarge;
            out[pos] = '"';
            pos += 1;
        }

        out[pos] = '\n';
        pos += 1;
    }

    return out[0..pos];
}

/// Parses a `KEY=VALUE` secret manifest into `entries_out` and copies all decoded keys
/// and secret values into `storage_buf` so `input` may be wiped immediately after parsing
/// and callers can wipe all decoded secrets with a single `wipe.slice(storage_buf)`.
/// Wipes `storage_buf` on any non-overlap parse error.
pub fn parseManifest(
    input: []const u8,
    entries_out: []Entry,
    storage_buf: []u8,
) Error![]Entry {
    const entries_bytes = std.mem.sliceAsBytes(entries_out);
    if (slicesOverlap(storage_buf, input) or
        slicesOverlap(entries_bytes, storage_buf) or
        slicesOverlap(entries_bytes, input))
    {
        return error.OverlappingBuffers;
    }

    errdefer wipe.slice(storage_buf);

    if (input.len > MAX_MANIFEST_LEN) return error.ManifestTooLarge;

    var count: usize = 0;
    var buf_pos: usize = 0;

    var pos: usize = 0;
    while (pos < input.len) {
        const nl = std.mem.indexOfScalarPos(u8, input, pos, '\n') orelse input.len;
        var line = input[pos..nl];
        pos = if (nl < input.len) nl + 1 else input.len;

        if (line.len > 0 and line[line.len - 1] == '\r') {
            line = line[0 .. line.len - 1];
        }

        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidManifest;
        const raw_key = line[0..eq];
        if (!isValidEnvKey(raw_key)) return error.InvalidKey;

        for (entries_out[0..count]) |prev| {
            if (std.mem.eql(u8, prev.key, raw_key)) return error.DuplicateKey;
        }
        if (count >= MAX_ENTRIES or count >= entries_out.len) return error.TooManyEntries;

        if (buf_pos + raw_key.len > storage_buf.len) return error.OutputTooSmall;
        const key_start = buf_pos;
        @memcpy(storage_buf[buf_pos..][0..raw_key.len], raw_key);
        buf_pos += raw_key.len;
        const stored_key = storage_buf[key_start..buf_pos];

        const raw_val = line[eq + 1 ..];
        const val_start = buf_pos;

        if (raw_val.len > 0 and raw_val[0] == '"') {
            var i: usize = 1;
            var closed = false;
            while (i < raw_val.len) {
                const c = raw_val[i];
                if (c == '"') {
                    closed = true;
                    i += 1;
                    break;
                }
                if (c == 0) return error.InvalidValue;
                if (c == '\\') {
                    if (i + 1 >= raw_val.len) return error.InvalidEscape;
                    const decoded: u8 = switch (raw_val[i + 1]) {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '"' => '"',
                        '\\' => '\\',
                        else => return error.InvalidEscape,
                    };
                    if (buf_pos - val_start >= MAX_VALUE_LEN) return error.InvalidValue;
                    if (buf_pos >= storage_buf.len) return error.OutputTooSmall;
                    storage_buf[buf_pos] = decoded;
                    buf_pos += 1;
                    i += 2;
                } else {
                    if (buf_pos - val_start >= MAX_VALUE_LEN) return error.InvalidValue;
                    if (buf_pos >= storage_buf.len) return error.OutputTooSmall;
                    storage_buf[buf_pos] = c;
                    buf_pos += 1;
                    i += 1;
                }
            }
            if (!closed) return error.UnterminatedQuote;
            const trailing = std.mem.trim(u8, raw_val[i..], " \t");
            if (trailing.len != 0) return error.InvalidManifest;
        } else {
            if (raw_val.len > MAX_VALUE_LEN) return error.InvalidValue;
            if (buf_pos + raw_val.len > storage_buf.len) return error.OutputTooSmall;
            for (raw_val) |c| {
                if (c == 0) return error.InvalidValue;
            }
            @memcpy(storage_buf[buf_pos..][0..raw_val.len], raw_val);
            buf_pos += raw_val.len;
        }

        entries_out[count] = .{
            .key = stored_key,
            .value = storage_buf[val_start..buf_pos],
        };
        count += 1;
    }

    return entries_out[0..count];
}

/// Seals `plaintext` into a standard C2SP age v1.3 blob for one or more PQ recipients.
/// Callers MUST supply fresh CSPRNG `file_key`, `payload_nonce`, and per-recipient `encaps_seeds`
/// for every seal outside fixed test vectors.
pub fn sealDeterministic(
    recipients: []const Recipient,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(ENCAPS_SEED_LEN),
    plaintext: []const u8,
    out: []u8,
) Error![]u8 {
    if (recipients.len == 0) return error.NoRecipients;
    if (recipients.len > MAX_RECIPIENTS) return error.TooManyRecipients;
    if (encaps_seeds.len != recipients.len) return error.SeedCountMismatch;

    if (slicesOverlap(out, std.mem.sliceAsBytes(recipients)) or
        slicesOverlap(out, std.mem.sliceAsBytes(encaps_seeds)) or
        slicesOverlap(out, plaintext) or
        slicesOverlap(out, payload_nonce) or
        slicesOverlap(out, file_key.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    for (encaps_seeds) |*seed| {
        if (slicesOverlap(out, seed.asSlice())) return error.OverlappingBuffers;
    }

    const payload_len = try stream.encryptedPayloadLen(plaintext.len);
    var pos: usize = 0;
    errdefer wipe.slice(out[0..pos]);

    if (out.len < stanza.VERSION_LINE.len) return error.OutputTooSmall;
    @memcpy(out[pos..][0..stanza.VERSION_LINE.len], stanza.VERSION_LINE);
    pos += stanza.VERSION_LINE.len;

    for (recipients, 0..) |*recipient, i| {
        const written = switch (recipient.*) {
            .mlkem768_x25519 => |*pk| blk: {
                var xwing_seed: wipe.Secret(hpke.XWing.ENCAPS_SEED_LEN) = .empty;
                defer xwing_seed.deinit();
                xwing_seed.copyFrom(encaps_seeds[i].asSlice()[0..hpke.XWing.ENCAPS_SEED_LEN]);
                break :blk try stanza.formatMlKem768X25519Stanza(
                    pk,
                    file_key,
                    &xwing_seed,
                    out[pos..],
                );
            },
            .mlkem768_p256_tag => |*pk| try stanza.formatMlKem768P256TagStanza(
                pk,
                file_key,
                &encaps_seeds[i],
                out[pos..],
            ),
        };
        pos += written.len;
        if (pos > stanza.MAX_HEADER_LEN) return error.HeaderTooLarge;
    }

    const footer_len = stanza.FOOTER_PREFIX.len + stanza.MAC_B64_LEN + 1;
    const header_total = std.math.add(usize, pos, footer_len) catch return error.HeaderTooLarge;
    if (header_total > stanza.MAX_HEADER_LEN) return error.HeaderTooLarge;
    const total_len = std.math.add(usize, header_total, payload_len) catch return error.StreamTooLong;
    if (out.len < total_len) return error.OutputTooSmall;

    @memcpy(out[pos..][0..3], "---");
    const mac_input = out[0 .. pos + 3];
    var mac: [stanza.MAC_LEN]u8 = undefined;
    defer wipe.array(stanza.MAC_LEN, &mac);
    stanza.computeHeaderMac(file_key, mac_input, &mac);

    out[pos + 3] = ' ';
    pos += 4;
    _ = b64.Encoder.encode(out[pos..][0..stanza.MAC_B64_LEN], &mac);
    pos += stanza.MAC_B64_LEN;
    out[pos] = '\n';
    pos += 1;
    std.debug.assert(pos == header_total);

    const payload = try stream.encryptPayload(file_key, payload_nonce, plaintext, out[pos..]);
    pos += payload.len;
    std.debug.assert(pos == total_len);
    return out[0..pos];
}

/// Unseals a C2SP age v1.4 blob using an X-Wing identity `sk_r` under `policy` into `out`.
/// Under `.strict_pq`, rejects headers containing known classical recipient stanzas before HPKE open.
/// Verifies header MAC before decrypting the STREAM payload, and wipes `out` on any non-overlap failure.
pub fn unsealXWingWithPolicy(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: stanza.PqPolicy,
    out: []u8,
) Error![]u8 {
    if (slicesOverlap(out, age_blob) or slicesOverlap(out, sk_r.asSlice())) {
        return error.OverlappingBuffers;
    }
    errdefer wipe.slice(out);

    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();

    const hdr = try stanza.unwrapHeaderXWingWithPolicy(age_blob, sk_r, policy, &file_key);
    return stream.decryptPayload(&file_key, age_blob[hdr.payload_offset..], out);
}

/// Unseals a C2SP age v1.4 blob under `.strict_pq` policy using an X-Wing identity `sk_r` into `out`.
/// Verifies header MAC before decrypting the STREAM payload, and wipes `out` on any non-overlap failure.
pub fn unsealXWing(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    out: []u8,
) Error![]u8 {
    return unsealXWingWithPolicy(age_blob, sk_r, .strict_pq, out);
}

/// Unseals an encrypted secret manifest blob using `sk_r` under `policy` and parses all entries into
/// `entries_out` and `storage_buf`. Always wipes `plaintext_scratch` before returning
/// (after rejecting overlapping buffers) and wipes `storage_buf` on non-overlap failure.
pub fn unsealManifestXWingWithPolicy(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: stanza.PqPolicy,
    plaintext_scratch: []u8,
    entries_out: []Entry,
    storage_buf: []u8,
) Error![]Entry {
    const entries_bytes = std.mem.sliceAsBytes(entries_out);
    if (slicesOverlap(plaintext_scratch, age_blob) or
        slicesOverlap(plaintext_scratch, sk_r.asSlice()) or
        slicesOverlap(plaintext_scratch, storage_buf) or
        slicesOverlap(plaintext_scratch, entries_bytes) or
        slicesOverlap(storage_buf, age_blob) or
        slicesOverlap(storage_buf, sk_r.asSlice()) or
        slicesOverlap(storage_buf, entries_bytes) or
        slicesOverlap(entries_bytes, age_blob) or
        slicesOverlap(entries_bytes, sk_r.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    defer wipe.slice(plaintext_scratch);
    errdefer wipe.slice(storage_buf);

    const plaintext = try unsealXWingWithPolicy(age_blob, sk_r, policy, plaintext_scratch);
    return parseManifest(plaintext, entries_out, storage_buf);
}

/// Unseals an encrypted secret manifest blob under `.strict_pq` policy using `sk_r` and parses all
/// entries into `entries_out` and `storage_buf`. Always wipes `plaintext_scratch` before returning
/// (after rejecting overlapping buffers) and wipes `storage_buf` on non-overlap failure.
pub fn unsealManifestXWing(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    plaintext_scratch: []u8,
    entries_out: []Entry,
    storage_buf: []u8,
) Error![]Entry {
    return unsealManifestXWingWithPolicy(age_blob, sk_r, .strict_pq, plaintext_scratch, entries_out, storage_buf);
}

test "manifest format and parse round-trip with quoting, comments, and error wiping" {
    const entries = [_]Entry{
        .{ .key = "API_URL", .value = "https://api.example.com/v1" },
        .{ .key = "PRIVATE_KEY", .value = "line1\nline2\t\"quoted\"\\end" },
        .{ .key = "PADDED", .value = " spaced " },
        .{ .key = "EMPTY_VAL", .value = "" },
    };

    var manifest_buf: [1024]u8 = undefined;
    const encoded = try formatManifest(&entries, &manifest_buf);

    var parsed_entries: [8]Entry = undefined;
    var storage_buf: [1024]u8 = undefined;
    defer wipe.slice(&storage_buf);
    const parsed = try parseManifest(encoded, &parsed_entries, &storage_buf);

    try std.testing.expectEqual(entries.len, parsed.len);
    for (entries, parsed) |exp, act| {
        try std.testing.expectEqualStrings(exp.key, act.key);
        try std.testing.expectEqualStrings(exp.value, act.value);
    }

    // Comments, blank lines, and CRLF are accepted on parse.
    const with_comments = "# comment\r\n\nFOO=bar\r\n  # indented comment\nBAZ=\"a\\nb\"\n";
    const parsed2 = try parseManifest(with_comments, &parsed_entries, &storage_buf);
    try std.testing.expectEqual(@as(usize, 2), parsed2.len);
    try std.testing.expectEqualStrings("FOO", parsed2[0].key);
    try std.testing.expectEqualStrings("bar", parsed2[0].value);
    try std.testing.expectEqualStrings("BAZ", parsed2[1].key);
    try std.testing.expectEqualStrings("a\nb", parsed2[1].value);

    // Duplicate key and early first-line errors must wipe all of storage_buf.
    const dup_input = "SECRET_A=topsecret\nSECRET_A=other\n";
    try std.testing.expectError(error.DuplicateKey, parseManifest(dup_input, &parsed_entries, &storage_buf));
    try std.testing.expect(wipe.isAllZero(&storage_buf));

    @memset(&storage_buf, 0xdd);
    try std.testing.expectError(error.InvalidManifest, parseManifest("BROKEN_LINE\n", &parsed_entries, &storage_buf));
    try std.testing.expect(wipe.isAllZero(&storage_buf));

    // Overlapping entries_out and storage_buf must be rejected cleanly.
    try std.testing.expectError(
        error.OverlappingBuffers,
        parseManifest("A=1\n", &parsed_entries, std.mem.sliceAsBytes(&parsed_entries)),
    );

    // formatManifest must reject later-entry overlap without mutating out.
    var overlap_out: [64]u8 = @splat('Z');
    const overlap_entries = [_]Entry{
        .{ .key = "A", .value = "x" },
        .{ .key = "B", .value = overlap_out[0..4] },
    };
    try std.testing.expectError(error.OverlappingBuffers, formatManifest(&overlap_entries, &overlap_out));
    try std.testing.expectEqualStrings("ZZZZ", overlap_out[0..4]);

    // Invalid key and NUL byte in value must be rejected.
    const bad_key = [_]Entry{.{ .key = "1BAD", .value = "ok" }};
    try std.testing.expectError(error.InvalidKey, formatManifest(&bad_key, &manifest_buf));
    const nul_val = [_]Entry{.{ .key = "GOOD", .value = "a\x00b" }};
    try std.testing.expectError(error.InvalidValue, formatManifest(&nul_val, &manifest_buf));
}

test "multi-recipient PQ age seal/unseal manifest end-to-end and overlap/wipe guards" {
    const seed_xwing_raw: [32]u8 = @splat(0x13);
    var sk_xwing: wipe.Secret(32) = .empty;
    defer sk_xwing.deinit();
    sk_xwing.copyFrom(&seed_xwing_raw);
    var pk_xwing: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_xwing, &pk_xwing);

    const seed_tagpq_raw: [32]u8 = @splat(0x27);
    var sk_tagpq: wipe.Secret(32) = .empty;
    defer sk_tagpq.deinit();
    sk_tagpq.copyFrom(&seed_tagpq_raw);
    var pk_tagpq: [hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.MlKem768P256.derivePublicKey(&sk_tagpq, &pk_tagpq);

    // Encode both recipients to Bech32 and parse them back via Recipient.parse.
    var rec1_str_buf: [bech32.MAX_ENCODED_LEN]u8 = undefined;
    const rec1_str = try bech32.encodeTagPqRecipient(&pk_tagpq, &rec1_str_buf);
    var rec2_str_buf: [bech32.MAX_ENCODED_LEN]u8 = undefined;
    const rec2_str = try bech32.encodePqRecipient(&pk_xwing, &rec2_str_buf);

    var recipients = [_]Recipient{
        try Recipient.parse(rec1_str),
        try Recipient.parse(rec2_str),
    };

    const entries = [_]Entry{
        .{ .key = "DB_PASSWORD", .value = "s3cr3t!#pass" },
        .{ .key = "TLS_CERT", .value = "-----BEGIN-----\nABC\n-----END-----" },
    };
    var manifest_buf: [1024]u8 = undefined;
    defer wipe.slice(&manifest_buf);
    const manifest = try formatManifest(&entries, &manifest_buf);

    const fk_raw: [stanza.FILE_KEY_LEN]u8 = .{ 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 10, 11, 12, 13, 14, 15 };
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&fk_raw);

    const nonce: [stream.NONCE_LEN]u8 = @splat(0x55);

    var seeds: [2]wipe.Secret(ENCAPS_SEED_LEN) = .{ .empty, .empty };
    defer for (&seeds) |*s| s.deinit();
    const s0_raw: [ENCAPS_SEED_LEN]u8 = @splat(0xa1);
    const s1_raw: [ENCAPS_SEED_LEN]u8 = @splat(0xb2);
    seeds[0].copyFrom(&s0_raw);
    seeds[1].copyFrom(&s1_raw);

    // sealDeterministic must reject overlapping recipients without mutating them.
    try std.testing.expectError(
        error.OverlappingBuffers,
        sealDeterministic(&recipients, &fk, &nonce, &seeds, manifest, std.mem.sliceAsBytes(&recipients)),
    );

    var age_buf: [8192]u8 = undefined;
    const sealed = try sealDeterministic(&recipients, &fk, &nonce, &seeds, manifest, &age_buf);

    // Header must pass stanza.parseHeader cleanly.
    const parsed_hdr = try stanza.parseHeader(sealed);
    try std.testing.expectEqual(@as(usize, 2), parsed_hdr.stanza_count);

    // Unseal and parse manifest; plaintext_scratch must be wiped on return while keys+values stay intact.
    var pt_scratch: [1024]u8 = @splat(0xcc);
    var out_entries: [8]Entry = undefined;
    var storage_buf: [1024]u8 = undefined;
    defer wipe.slice(&storage_buf);
    const unsealed = try unsealManifestXWing(sealed, &sk_xwing, &pt_scratch, &out_entries, &storage_buf);
    try std.testing.expect(wipe.isAllZero(&pt_scratch));
    try std.testing.expectEqual(@as(usize, 2), unsealed.len);
    try std.testing.expectEqualStrings("DB_PASSWORD", unsealed[0].key);
    try std.testing.expectEqualStrings("s3cr3t!#pass", unsealed[0].value);
    try std.testing.expectEqualStrings("TLS_CERT", unsealed[1].key);
    try std.testing.expectEqualStrings("-----BEGIN-----\nABC\n-----END-----", unsealed[1].value);

    // unsealManifestXWing must reject sk_r-aliased scratch WITHOUT wiping sk_r.
    try std.testing.expectError(
        error.OverlappingBuffers,
        unsealManifestXWing(sealed, &sk_xwing, sk_xwing.asMutSlice(), &out_entries, &storage_buf),
    );
    try std.testing.expectEqualSlices(u8, &seed_xwing_raw, sk_xwing.asSlice());

    // Early invalid-header error in unsealXWing must wipe stale plaintext in out.
    var stale_out: [64]u8 = @splat(0xee);
    try std.testing.expectError(error.InvalidHeader, unsealXWing("not-an-age-file\n", &sk_xwing, &stale_out));
    try std.testing.expect(wipe.isAllZero(&stale_out));

    // Tampering a payload byte must fail AuthenticationFailed and wipe pt_scratch and storage_buf.
    @memset(&storage_buf, 0xaa);
    age_buf[sealed.len - 1] ^= 0x80;
    try std.testing.expectError(
        error.AuthenticationFailed,
        unsealManifestXWing(sealed, &sk_xwing, &pt_scratch, &out_entries, &storage_buf),
    );
    try std.testing.expect(wipe.isAllZero(&pt_scratch));
    try std.testing.expect(wipe.isAllZero(&storage_buf));
}
