const std = @import("std");
const wipe = @import("wipe.zig");

pub const MAX_HRP_LEN: usize = 32;
pub const MAX_DATA_LEN: usize = 1280;
pub const MAX_ENCODED_LEN: usize = 2100;
pub const CHECKSUM_LEN: usize = 6;

pub const AGE_PQ_RECIPIENT_HRP = "age1pq";
pub const AGE_TAGPQ_RECIPIENT_HRP = "age1tagpq";
pub const AGE_PQ_IDENTITY_HRP = "AGE-SECRET-KEY-PQ-";
pub const AGE_PQ_IDENTITY_HRP_LOWER = "age-secret-key-pq-";

pub const PQ_RECIPIENT_KEY_LEN: usize = 1216;
pub const TAGPQ_RECIPIENT_KEY_LEN: usize = 1249;
pub const PQ_IDENTITY_SEED_LEN: usize = 32;

pub const Error = error{
    InputTooLong,
    OutputTooSmall,
    OverlappingBuffers,
    EmptyHrp,
    HrpTooLong,
    InvalidHrpChar,
    MissingSeparator,
    InvalidLength,
    MixedCase,
    InvalidCharacter,
    InvalidChecksum,
    InvalidPadding,
    UnexpectedHrp,
    InvalidCase,
};

pub const Decoded = struct {
    hrp: []const u8,
    data: []const u8,
    uppercase: bool,
};

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const rev_table: [128]i8 = blk: {
    var table: [128]i8 = @splat(-1);
    for (charset, 0..) |c, idx| {
        table[c] = @intCast(idx);
        if (c >= 'a' and c <= 'z') {
            table[c - 32] = @intCast(idx);
        }
    }
    break :blk table;
};

const generator = [5]u32{
    0x3b6a57b2,
    0x26508e6d,
    0x1ea119fa,
    0x3d4233dd,
    0x2a1462b3,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn polymodStep(chk: u32, v: u5) u32 {
    const top = chk >> 25;
    var next = ((chk & 0x01ff_ffff) << 5) ^ @as(u32, v);
    inline for (generator, 0..) |g, i| {
        if (((top >> @intCast(i)) & 1) != 0) {
            next ^= g;
        }
    }
    return next;
}

fn hrpExpandPolymod(hrp: []const u8) u32 {
    var chk: u32 = 1;
    for (hrp) |c| {
        const lower = std.ascii.toLower(c);
        chk = polymodStep(chk, @intCast(lower >> 5));
    }
    chk = polymodStep(chk, 0);
    for (hrp) |c| {
        const lower = std.ascii.toLower(c);
        chk = polymodStep(chk, @intCast(lower & 0x1f));
    }
    return chk;
}

/// Returns the exact Bech32 encoded byte length for `hrp_len` and `data_len`.
pub fn encodedLen(hrp_len: usize, data_len: usize) Error!usize {
    if (hrp_len == 0) return error.EmptyHrp;
    if (hrp_len > MAX_HRP_LEN) return error.HrpTooLong;
    if (data_len > MAX_DATA_LEN) return error.InputTooLong;
    const data_chars = (data_len * 8 + 4) / 5;
    const total = hrp_len + 1 + data_chars + CHECKSUM_LEN;
    if (total > MAX_ENCODED_LEN) return error.InputTooLong;
    return total;
}

/// Encodes `hrp` and raw 8-bit `data` into `out` using BIP-173 Bech32 (constant 1)
/// without the 90-character Bitcoin cap so post-quantum keys fit directly.
/// Case of `out` matches `hrp` (all-lowercase or all-uppercase; mixed-case is rejected).
pub fn encode(hrp: []const u8, data: []const u8, out: []u8) Error![]u8 {
    const total_len = try encodedLen(hrp.len, data.len);

    var has_lower = false;
    var has_upper = false;
    for (hrp) |c| {
        if (c < 33 or c > 126) return error.InvalidHrpChar;
        if (c >= 'a' and c <= 'z') has_lower = true;
        if (c >= 'A' and c <= 'Z') has_upper = true;
    }
    if (has_lower and has_upper) return error.MixedCase;

    if (out.len < total_len) return error.OutputTooSmall;
    if (slicesOverlap(out[0..total_len], hrp) or slicesOverlap(out[0..total_len], data)) {
        return error.OverlappingBuffers;
    }

    const uppercase = has_upper;
    @memcpy(out[0..hrp.len], hrp);
    out[hrp.len] = '1';

    var chk = hrpExpandPolymod(hrp);
    defer wipe.value(u32, &chk);
    var pos: usize = hrp.len + 1;

    var acc: u16 = 0;
    defer wipe.value(u16, &acc);
    var bits: u4 = 0;
    for (data) |b| {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            const v: u5 = @intCast((acc >> bits) & 0x1f);
            chk = polymodStep(chk, v);
            const ch = charset[v];
            out[pos] = if (uppercase) std.ascii.toUpper(ch) else ch;
            pos += 1;
        }
    }
    if (bits > 0) {
        const v: u5 = @intCast((acc << (5 - bits)) & 0x1f);
        chk = polymodStep(chk, v);
        const ch = charset[v];
        out[pos] = if (uppercase) std.ascii.toUpper(ch) else ch;
        pos += 1;
    }

    var cs_chk = chk;
    defer wipe.value(u32, &cs_chk);
    for (0..CHECKSUM_LEN) |_| {
        cs_chk = polymodStep(cs_chk, 0);
    }
    var polymod = cs_chk ^ 1;
    defer wipe.value(u32, &polymod);
    for (0..CHECKSUM_LEN) |i| {
        const shift: u5 = @intCast(5 * (5 - i));
        const v: u5 = @intCast((polymod >> shift) & 0x1f);
        const ch = charset[v];
        out[pos] = if (uppercase) std.ascii.toUpper(ch) else ch;
        pos += 1;
    }

    std.debug.assert(pos == total_len);
    return out[0..pos];
}

/// Decodes a BIP-173 Bech32 string into caller-owned `hrp_out` (normalized to
/// lowercase) and `data_out` (8-bit bytes). Wipes any partial `hrp_out` and
/// `data_out` bytes on error so corrupted secret keys never leave fragments
/// in caller memory.
pub fn decode(input: []const u8, hrp_out: []u8, data_out: []u8) Error!Decoded {
    if (input.len > MAX_ENCODED_LEN) return error.InputTooLong;

    var has_lower = false;
    var has_upper = false;
    var sep_idx: ?usize = null;

    for (input, 0..) |c, i| {
        if (c < 33 or c > 126) return error.InvalidCharacter;
        if (c >= 'a' and c <= 'z') has_lower = true;
        if (c >= 'A' and c <= 'Z') has_upper = true;
        if (c == '1') sep_idx = i;
    }
    if (has_lower and has_upper) return error.MixedCase;

    const sep = sep_idx orelse return error.MissingSeparator;
    if (sep == 0) return error.EmptyHrp;
    if (sep > MAX_HRP_LEN) return error.HrpTooLong;

    const data_part = input[sep + 1 ..];
    if (data_part.len < CHECKSUM_LEN) return error.InvalidLength;

    const payload_chars = data_part.len - CHECKSUM_LEN;
    const expected_bytes = (payload_chars * 5) / 8;
    if (expected_bytes > MAX_DATA_LEN) return error.InputTooLong;
    if (hrp_out.len < sep or data_out.len < expected_bytes) return error.OutputTooSmall;

    if (slicesOverlap(input, hrp_out[0..sep]) or
        slicesOverlap(input, data_out[0..expected_bytes]) or
        slicesOverlap(hrp_out[0..sep], data_out[0..expected_bytes]))
    {
        return error.OverlappingBuffers;
    }

    for (input[0..sep], 0..) |c, i| {
        hrp_out[i] = std.ascii.toLower(c);
    }
    errdefer wipe.slice(hrp_out[0..sep]);

    var chk = hrpExpandPolymod(hrp_out[0..sep]);
    defer wipe.value(u32, &chk);
    var written: usize = 0;
    errdefer wipe.slice(data_out[0..written]);

    var acc: u16 = 0;
    defer wipe.value(u16, &acc);
    var bits: u4 = 0;

    for (data_part, 0..) |c, idx| {
        if (c >= 128) return error.InvalidCharacter;
        const val = rev_table[c];
        if (val < 0) return error.InvalidCharacter;
        const v: u5 = @intCast(val);
        chk = polymodStep(chk, v);

        if (idx < payload_chars) {
            acc = (acc << 5) | v;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                data_out[written] = @intCast((acc >> bits) & 0xff);
                written += 1;
            }
        }
    }

    if (chk != 1) return error.InvalidChecksum;
    if (bits >= 5) return error.InvalidPadding;
    if (bits > 0) {
        const mask: u16 = (@as(u16, 1) << bits) - 1;
        if ((acc & mask) != 0) return error.InvalidPadding;
    }

    std.debug.assert(written == expected_bytes);
    return .{
        .hrp = hrp_out[0..sep],
        .data = data_out[0..written],
        .uppercase = has_upper,
    };
}

pub fn encodePqRecipient(key: *const [PQ_RECIPIENT_KEY_LEN]u8, out: []u8) Error![]u8 {
    return encode(AGE_PQ_RECIPIENT_HRP, key, out);
}

pub fn decodePqRecipient(input: []const u8, out: *[PQ_RECIPIENT_KEY_LEN]u8) Error!void {
    if (slicesOverlap(input, out)) return error.OverlappingBuffers;
    errdefer wipe.array(PQ_RECIPIENT_KEY_LEN, out);
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    defer wipe.array(MAX_HRP_LEN, &hrp_buf);
    const dec = decode(input, &hrp_buf, out) catch |err| return switch (err) {
        error.OutputTooSmall => error.InvalidLength,
        else => err,
    };
    if (dec.uppercase) return error.InvalidCase;
    if (!std.mem.eql(u8, dec.hrp, AGE_PQ_RECIPIENT_HRP)) return error.UnexpectedHrp;
    if (dec.data.len != PQ_RECIPIENT_KEY_LEN) return error.InvalidLength;
}

pub fn encodeTagPqRecipient(key: *const [TAGPQ_RECIPIENT_KEY_LEN]u8, out: []u8) Error![]u8 {
    return encode(AGE_TAGPQ_RECIPIENT_HRP, key, out);
}

pub fn decodeTagPqRecipient(input: []const u8, out: *[TAGPQ_RECIPIENT_KEY_LEN]u8) Error!void {
    if (slicesOverlap(input, out)) return error.OverlappingBuffers;
    errdefer wipe.array(TAGPQ_RECIPIENT_KEY_LEN, out);
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    defer wipe.array(MAX_HRP_LEN, &hrp_buf);
    const dec = decode(input, &hrp_buf, out) catch |err| return switch (err) {
        error.OutputTooSmall => error.InvalidLength,
        else => err,
    };
    if (dec.uppercase) return error.InvalidCase;
    if (!std.mem.eql(u8, dec.hrp, AGE_TAGPQ_RECIPIENT_HRP)) return error.UnexpectedHrp;
    if (dec.data.len != TAGPQ_RECIPIENT_KEY_LEN) return error.InvalidLength;
}

pub fn encodePqIdentity(seed: *const wipe.Secret(PQ_IDENTITY_SEED_LEN), out: []u8) Error![]u8 {
    return encode(AGE_PQ_IDENTITY_HRP, seed.asSlice(), out);
}

pub fn decodePqIdentity(input: []const u8, out: *wipe.Secret(PQ_IDENTITY_SEED_LEN)) Error!void {
    if (slicesOverlap(input, out.asSlice())) return error.OverlappingBuffers;
    errdefer out.deinit();
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    defer wipe.array(MAX_HRP_LEN, &hrp_buf);
    const dec = decode(input, &hrp_buf, out.asMutSlice()) catch |err| return switch (err) {
        error.OutputTooSmall => error.InvalidLength,
        else => err,
    };
    if (!dec.uppercase) return error.InvalidCase;
    if (!std.mem.eql(u8, dec.hrp, AGE_PQ_IDENTITY_HRP_LOWER)) return error.UnexpectedHrp;
    if (dec.data.len != PQ_IDENTITY_SEED_LEN) return error.InvalidLength;
}

test "BIP-173 reference vectors" {
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    var data_buf: [64]u8 = undefined;

    const empty_lower = try decode("a12uel5l", &hrp_buf, &data_buf);
    try std.testing.expectEqualStrings("a", empty_lower.hrp);
    try std.testing.expectEqual(@as(usize, 0), empty_lower.data.len);
    try std.testing.expect(!empty_lower.uppercase);

    const empty_upper = try decode("A12UEL5L", &hrp_buf, &data_buf);
    try std.testing.expectEqualStrings("a", empty_upper.hrp);
    try std.testing.expectEqual(@as(usize, 0), empty_upper.data.len);
    try std.testing.expect(empty_upper.uppercase);

    var enc_buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("a12uel5l", try encode("a", &.{}, &enc_buf));
    try std.testing.expectEqualStrings("A12UEL5L", try encode("A", &.{}, &enc_buf));
}

test "PQ recipient, tagpq recipient, and PQ identity round-trips" {
    // 1. age1pq1... (1216 bytes)
    var pq_key: [PQ_RECIPIENT_KEY_LEN]u8 = undefined;
    for (&pq_key, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);

    var enc_buf: [MAX_ENCODED_LEN]u8 = undefined;
    const pq_str = try encodePqRecipient(&pq_key, &enc_buf);
    try std.testing.expect(std.mem.startsWith(u8, pq_str, "age1pq1"));
    try std.testing.expectEqual(@as(usize, 1959), pq_str.len);

    var pq_decoded: [PQ_RECIPIENT_KEY_LEN]u8 = undefined;
    try decodePqRecipient(pq_str, &pq_decoded);
    try std.testing.expectEqualSlices(u8, &pq_key, &pq_decoded);

    // 2. age1tagpq1... (1249 bytes)
    var tagpq_key: [TAGPQ_RECIPIENT_KEY_LEN]u8 = undefined;
    for (&tagpq_key, 0..) |*b, i| b.* = @truncate(i *% 53 +% 7);

    const tagpq_str = try encodeTagPqRecipient(&tagpq_key, &enc_buf);
    try std.testing.expect(std.mem.startsWith(u8, tagpq_str, "age1tagpq1"));
    try std.testing.expectEqual(@as(usize, 2015), tagpq_str.len);

    var tagpq_decoded: [TAGPQ_RECIPIENT_KEY_LEN]u8 = undefined;
    try decodeTagPqRecipient(tagpq_str, &tagpq_decoded);
    try std.testing.expectEqualSlices(u8, &tagpq_key, &tagpq_decoded);

    // 3. AGE-SECRET-KEY-PQ-1... (32-byte seed)
    var seed_raw: [PQ_IDENTITY_SEED_LEN]u8 = undefined;
    for (&seed_raw, 0..) |*b, i| b.* = @truncate(i *% 19 +% 3);

    var seed: wipe.Secret(PQ_IDENTITY_SEED_LEN) = .empty;
    defer seed.deinit();
    seed.copyFrom(&seed_raw);

    var id_enc_buf: [128]u8 = undefined;
    defer wipe.slice(&id_enc_buf);
    const id_str = try encodePqIdentity(&seed, &id_enc_buf);
    try std.testing.expect(std.mem.startsWith(u8, id_str, "AGE-SECRET-KEY-PQ-1"));
    try std.testing.expectEqual(@as(usize, 77), id_str.len);

    var seed_out: wipe.Secret(PQ_IDENTITY_SEED_LEN) = .empty;
    defer seed_out.deinit();
    try decodePqIdentity(id_str, &seed_out);
    try std.testing.expect(seed.eql(&seed_out));
}

test "decode rejects mixed case, bad checksum, bad padding, wrong case, and wipes on failure" {
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    var data_buf: [64]u8 = undefined;

    try std.testing.expectError(error.MixedCase, decode("A12uel5l", &hrp_buf, &data_buf));
    try std.testing.expectError(error.InvalidChecksum, decode("a12uel5q", &hrp_buf, &data_buf));
    try std.testing.expectError(error.MissingSeparator, decode("abcdef", &hrp_buf, &data_buf));
    try std.testing.expectError(error.EmptyHrp, decode("12uel5l", &hrp_buf, &data_buf));
    try std.testing.expectError(error.InvalidLength, decode("a12uel", &hrp_buf, &data_buf));
    try std.testing.expectError(error.InvalidPadding, decode("a1q3g6mn3", &hrp_buf, &data_buf));
    try std.testing.expectError(error.InvalidPadding, decode("a1qpamnt9j", &hrp_buf, &data_buf));
    const single_zero = try decode("a1qqqd87cq", &hrp_buf, &data_buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{0}, single_zero.data);

    // Corrupted PQ identity must fail checksum AND leave Secret and hrp_out zeroed.
    const raw: [PQ_IDENTITY_SEED_LEN]u8 = @splat(0x7c);
    var seed: wipe.Secret(PQ_IDENTITY_SEED_LEN) = .empty;
    defer seed.deinit();
    seed.copyFrom(&raw);

    var id_buf: [128]u8 = undefined;
    defer wipe.slice(&id_buf);
    const encoded = try encodePqIdentity(&seed, &id_buf);
    var corrupted: [77]u8 = undefined;
    defer wipe.slice(&corrupted);
    @memcpy(&corrupted, encoded);
    corrupted[corrupted.len - 1] = if (corrupted[corrupted.len - 1] == 'Q') 'P' else 'Q';

    var out_secret: wipe.Secret(PQ_IDENTITY_SEED_LEN) = .empty;
    defer out_secret.deinit();
    try std.testing.expectError(error.InvalidChecksum, decodePqIdentity(&corrupted, &out_secret));
    try std.testing.expect(wipe.isAllZero(out_secret.asSlice()));

    // Replacing a payload character with '1' shifts the separator into the payload;
    // decode must wipe hrp_out on InvalidChecksum so no secret characters linger.
    @memcpy(&corrupted, encoded);
    corrupted[AGE_PQ_IDENTITY_HRP.len + 5] = '1';
    @memset(&hrp_buf, 0xaa);
    try std.testing.expectError(error.InvalidChecksum, decode(&corrupted, &hrp_buf, &data_buf));
    try std.testing.expect(wipe.isAllZero(hrp_buf[0 .. AGE_PQ_IDENTITY_HRP.len + 5]));

    // Lowercase identity must fail InvalidCase and leave Secret zeroed.
    var lower_id: [77]u8 = undefined;
    defer wipe.slice(&lower_id);
    for (encoded, 0..) |c, i| lower_id[i] = std.ascii.toLower(c);
    try std.testing.expectError(error.InvalidCase, decodePqIdentity(&lower_id, &out_secret));
    try std.testing.expect(wipe.isAllZero(out_secret.asSlice()));

    // Passing a valid uppercase PQ identity to recipient decoders must fail InvalidCase
    // AND wipe the recipient output buffer so no secret bytes remain.
    var pq_out: [PQ_RECIPIENT_KEY_LEN]u8 = @splat(0x55);
    try std.testing.expectError(error.InvalidCase, decodePqRecipient(encoded, &pq_out));
    try std.testing.expect(wipe.isAllZero(&pq_out));

    var tagpq_out: [TAGPQ_RECIPIENT_KEY_LEN]u8 = @splat(0x55);
    try std.testing.expectError(error.InvalidCase, decodeTagPqRecipient(encoded, &tagpq_out));
    try std.testing.expect(wipe.isAllZero(&tagpq_out));
}

test "encodedLen validates bounds without overflow and codec rejects overlapping buffers" {
    try std.testing.expectError(error.EmptyHrp, encodedLen(0, 32));
    try std.testing.expectError(error.HrpTooLong, encodedLen(MAX_HRP_LEN + 1, 32));
    try std.testing.expectError(error.InputTooLong, encodedLen(1, MAX_DATA_LEN + 1));
    try std.testing.expectError(error.InputTooLong, encodedLen(1, std.math.maxInt(usize) / 8 + 1));
    try std.testing.expectEqual(@as(usize, 1959), try encodedLen(AGE_PQ_RECIPIENT_HRP.len, PQ_RECIPIENT_KEY_LEN));
    try std.testing.expectEqual(@as(usize, 2015), try encodedLen(AGE_TAGPQ_RECIPIENT_HRP.len, TAGPQ_RECIPIENT_KEY_LEN));
    try std.testing.expectEqual(@as(usize, 77), try encodedLen(AGE_PQ_IDENTITY_HRP.len, PQ_IDENTITY_SEED_LEN));

    // Overlapping encode buffers (hrp or data aliasing out) must be rejected.
    var shared: [128]u8 = undefined;
    @memcpy(shared[0..4], "test");
    try std.testing.expectError(error.OverlappingBuffers, encode(shared[0..4], "abc", &shared));
    try std.testing.expectError(error.OverlappingBuffers, encode("test", shared[0..4], &shared));

    // Overlapping decode buffers must be rejected without mutating input.
    var enc_non_empty: [64]u8 = undefined;
    const valid = try encode("test", "abc", &enc_non_empty);
    @memcpy(shared[0..valid.len], valid);
    var hrp_buf: [MAX_HRP_LEN]u8 = undefined;
    var data_buf: [64]u8 = undefined;
    try std.testing.expectError(error.OverlappingBuffers, decode(shared[0..valid.len], shared[0..valid.len], &data_buf));
    try std.testing.expectError(error.OverlappingBuffers, decode(shared[0..valid.len], &hrp_buf, shared[0..valid.len]));
    try std.testing.expectError(error.OverlappingBuffers, decode(valid, shared[0..valid.len], shared[0..valid.len]));
}
