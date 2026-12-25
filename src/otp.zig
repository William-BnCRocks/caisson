const std = @import("std");
const wipe = @import("wipe.zig");

pub const max_secret_bytes: usize = 64;
pub const max_uri_len: usize = 512;
pub const max_label_len: usize = 128;
pub const max_issuer_len: usize = 64;
pub const max_period_seconds: u32 = 86_400;
pub const max_skew_steps: u8 = 10;

pub const Kind = enum {
    totp,
    hotp,
};

pub const Algorithm = enum {
    sha1,
    sha256,
    sha512,
};

pub const Digits = enum(u8) {
    six = 6,
    eight = 8,
};

pub const Error = error{
    InvalidUri,
    UnsupportedKind,
    UnsupportedAlgorithm,
    UnsupportedDigits,
    InvalidPeriod,
    InvalidCounter,
    MissingSecret,
    InvalidSecret,
    InvalidBase32,
    DuplicateParameter,
    LabelTooLong,
    IssuerTooLong,
    BufferTooSmall,
    OverlappingBuffers,
    InvalidSkew,
};

pub const SecretBuffer = struct {
    const Storage = union {
        bytes: [max_secret_bytes]u8,
    };

    storage: Storage = .{ .bytes = @splat(0) },
    len: u8 = 0,

    pub fn set(self: *SecretBuffer, src: []const u8) Error!void {
        if (src.len == 0 or src.len > max_secret_bytes) return error.InvalidSecret;
        if (slicesOverlap(src, &self.storage.bytes)) return error.OverlappingBuffers;
        wipe.array(max_secret_bytes, &self.storage.bytes);
        @memcpy(self.storage.bytes[0..src.len], src);
        self.len = @intCast(src.len);
    }

    pub fn slice(self: *const SecretBuffer) []const u8 {
        const clamped: usize = @min(@as(usize, self.len), max_secret_bytes);
        return self.storage.bytes[0..clamped];
    }

    pub fn deinit(self: *SecretBuffer) void {
        wipe.array(max_secret_bytes, &self.storage.bytes);
        self.len = 0;
    }

    pub fn format(self: *const SecretBuffer, writer: anytype) !void {
        _ = self;
        try writer.writeAll("[REDACTED]");
    }
};

pub const Config = struct {
    kind: Kind = .totp,
    algorithm: Algorithm = .sha1,
    digits: Digits = .six,
    period: u32 = 30,
    counter: u64 = 0,
    secret: SecretBuffer = .{},
    label: [max_label_len]u8 = @splat(0),
    label_len: u8 = 0,
    issuer: [max_issuer_len]u8 = @splat(0),
    issuer_len: u8 = 0,

    pub fn deinit(self: *Config) void {
        self.secret.deinit();
        wipe.array(max_label_len, &self.label);
        wipe.array(max_issuer_len, &self.issuer);
        self.label_len = 0;
        self.issuer_len = 0;
    }

    pub fn setLabel(self: *Config, src: []const u8) Error!void {
        if (src.len > max_label_len) return error.LabelTooLong;
        if (slicesOverlap(src, &self.label)) return error.OverlappingBuffers;
        wipe.array(max_label_len, &self.label);
        if (src.len > 0) @memcpy(self.label[0..src.len], src);
        self.label_len = @intCast(src.len);
    }

    pub fn setIssuer(self: *Config, src: []const u8) Error!void {
        if (src.len > max_issuer_len) return error.IssuerTooLong;
        if (slicesOverlap(src, &self.issuer)) return error.OverlappingBuffers;
        wipe.array(max_issuer_len, &self.issuer);
        if (src.len > 0) @memcpy(self.issuer[0..src.len], src);
        self.issuer_len = @intCast(src.len);
    }

    pub fn labelSlice(self: *const Config) []const u8 {
        const clamped: usize = @min(@as(usize, self.label_len), max_label_len);
        return self.label[0..clamped];
    }

    pub fn issuerSlice(self: *const Config) []const u8 {
        const clamped: usize = @min(@as(usize, self.issuer_len), max_issuer_len);
        return self.issuer[0..clamped];
    }
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len;
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len;
    return a_start < b_end and b_start < a_end;
}

/// Computes an RFC 4226 HOTP code for `secret` at `counter`.
pub fn hotp(algorithm: Algorithm, secret: []const u8, counter: u64, digits: Digits) Error!u32 {
    if (secret.len == 0 or secret.len > max_secret_bytes) return error.InvalidSecret;

    var counter_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_be, counter, .big);

    var digest_buf: [64]u8 = @splat(0);
    defer wipe.array(digest_buf.len, &digest_buf);

    const digest_len: usize = switch (algorithm) {
        .sha1 => blk: {
            const Hmac = std.crypto.auth.hmac.HmacSha1;
            var state = Hmac.init(secret);
            defer wipe.value(Hmac, &state);
            state.update(&counter_be);
            var mac: [Hmac.mac_length]u8 = undefined;
            defer wipe.array(mac.len, &mac);
            state.final(&mac);
            @memcpy(digest_buf[0..mac.len], &mac);
            break :blk mac.len;
        },
        .sha256 => blk: {
            const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
            var state = Hmac.init(secret);
            defer wipe.value(Hmac, &state);
            state.update(&counter_be);
            var mac: [Hmac.mac_length]u8 = undefined;
            defer wipe.array(mac.len, &mac);
            state.final(&mac);
            @memcpy(digest_buf[0..mac.len], &mac);
            break :blk mac.len;
        },
        .sha512 => blk: {
            const Hmac = std.crypto.auth.hmac.sha2.HmacSha512;
            var state = Hmac.init(secret);
            defer wipe.value(Hmac, &state);
            state.update(&counter_be);
            var mac: [Hmac.mac_length]u8 = undefined;
            defer wipe.array(mac.len, &mac);
            state.final(&mac);
            @memcpy(digest_buf[0..mac.len], &mac);
            break :blk mac.len;
        },
    };

    const offset: usize = @intCast(digest_buf[digest_len - 1] & 0x0f);
    const bin_code: u32 =
        (@as(u32, digest_buf[offset] & 0x7f) << 24) |
        (@as(u32, digest_buf[offset + 1]) << 16) |
        (@as(u32, digest_buf[offset + 2]) << 8) |
        @as(u32, digest_buf[offset + 3]);

    const modulus: u32 = switch (digits) {
        .six => 1_000_000,
        .eight => 100_000_000,
    };
    return bin_code % modulus;
}

/// Computes an RFC 6238 TOTP code for `secret` at `unix_seconds`.
pub fn totp(algorithm: Algorithm, secret: []const u8, unix_seconds: u64, period: u32, digits: Digits) Error!u32 {
    if (period == 0 or period > max_period_seconds) return error.InvalidPeriod;
    const step: u64 = unix_seconds / @as(u64, period);
    return hotp(algorithm, secret, step, digits);
}

/// Formats an OTP integer code as zero-padded ASCII digits into `out`.
pub fn formatCode(code: u32, digits: Digits, out: []u8) Error![]const u8 {
    const width: usize = @backingInt(digits);
    if (out.len < width) return error.BufferTooSmall;
    var rem = code;
    var i: usize = width;
    while (i > 0) {
        i -= 1;
        out[i] = @intCast('0' + (rem % 10));
        rem /= 10;
    }
    return out[0..width];
}

/// Constant-time verification of a candidate ASCII OTP string against TOTP steps
/// within `[-skew_steps, +skew_steps]`.
pub fn verifyTotp(
    algorithm: Algorithm,
    secret: []const u8,
    unix_seconds: u64,
    period: u32,
    digits: Digits,
    candidate: []const u8,
    skew_steps: u8,
) Error!bool {
    if (period == 0 or period > max_period_seconds) return error.InvalidPeriod;
    if (skew_steps > max_skew_steps) return error.InvalidSkew;

    const width: usize = @backingInt(digits);
    if (candidate.len != width) return false;
    for (candidate) |ch| {
        if (ch < '0' or ch > '9') return false;
    }

    const base_step: u64 = unix_seconds / @as(u64, period);
    const min_step: u64 = if (base_step > skew_steps) base_step - skew_steps else 0;
    const max_step: u64 = base_step +| skew_steps;

    var expected_buf: [8]u8 = @splat(0);
    defer wipe.array(expected_buf.len, &expected_buf);

    var matched: u8 = 0;
    var step: u64 = min_step;
    while (step <= max_step) : (step += 1) {
        const code = try hotp(algorithm, secret, step, digits);
        const expected = try formatCode(code, digits, &expected_buf);
        var diff: u8 = 0;
        for (expected, candidate) |a, b| {
            diff |= a ^ b;
        }
        const is_eq: u8 = @intFromBool(diff == 0);
        matched |= is_eq;
        if (step == std.math.maxInt(u64)) break;
    }

    return matched != 0;
}

/// Decodes an RFC 4648 Base32 string (case-insensitive, optional `=` padding)
/// into `out`, returning the decoded slice. Rejects overlapping buffers and
/// wipes partial decoded bytes and accumulator state on error.
pub fn decodeBase32(encoded: []const u8, out: []u8) Error![]const u8 {
    if (slicesOverlap(encoded, out)) return error.OverlappingBuffers;
    if (encoded.len == 0) return error.InvalidBase32;

    var unpadded_len: usize = encoded.len;
    while (unpadded_len > 0 and encoded[unpadded_len - 1] == '=') {
        unpadded_len -= 1;
    }
    const pad_len = encoded.len - unpadded_len;
    if (pad_len > 6) return error.InvalidBase32;
    if (pad_len > 0 and (encoded.len % 8) != 0) return error.InvalidBase32;
    if (unpadded_len == 0) return error.InvalidBase32;

    var out_idx: usize = 0;
    errdefer wipe.slice(out[0..out_idx]);

    var acc: u32 = 0;
    defer wipe.value(u32, &acc);
    var bits: u5 = 0;

    for (encoded[0..unpadded_len]) |ch| {
        const val: u5 = base32CharValue(ch) orelse return error.InvalidBase32;
        acc = (acc << 5) | val;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (out_idx >= out.len) return error.BufferTooSmall;
            out[out_idx] = @intCast((acc >> bits) & 0xff);
            out_idx += 1;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }

    // Remaining bits from the final Base32 quantum must be zero.
    if (bits >= 5) return error.InvalidBase32;
    if (acc != 0) return error.InvalidBase32;

    return out[0..out_idx];
}

fn base32CharValue(ch: u8) ?u5 {
    if (ch >= 'A' and ch <= 'Z') return @intCast(ch - 'A');
    if (ch >= 'a' and ch <= 'z') return @intCast(ch - 'a');
    if (ch >= '2' and ch <= '7') return @intCast(26 + (ch - '2'));
    return null;
}

/// Parses an `otpauth://` URI in place into caller-owned `out`, ensuring no
/// by-value stack copies of decoded secret material occur. Rejects fragments,
/// unknown query keys, malformed percent escapes, and HOTP URIs without `counter`.
pub fn parseUri(uri: []const u8, out: *Config) Error!void {
    out.* = .{};
    errdefer out.deinit();

    if (uri.len == 0 or uri.len > max_uri_len) return error.InvalidUri;
    if (std.mem.indexOfScalar(u8, uri, '#') != null) return error.InvalidUri;

    const scheme = "otpauth://";
    if (!std.mem.startsWith(u8, uri, scheme)) return error.InvalidUri;
    const after_scheme = uri[scheme.len..];

    const slash_idx = std.mem.indexOfScalar(u8, after_scheme, '/') orelse return error.InvalidUri;
    const kind_str = after_scheme[0..slash_idx];
    const rest = after_scheme[slash_idx + 1 ..];

    if (std.mem.eql(u8, kind_str, "totp")) {
        out.kind = .totp;
    } else if (std.mem.eql(u8, kind_str, "hotp")) {
        out.kind = .hotp;
    } else {
        return error.UnsupportedKind;
    }

    const q_idx = std.mem.indexOfScalar(u8, rest, '?') orelse return error.MissingSecret;
    const raw_label = rest[0..q_idx];
    const query = rest[q_idx + 1 ..];

    if (raw_label.len > 0) {
        const decoded_label = decodePercent(raw_label, &out.label) catch |err| switch (err) {
            error.BufferTooSmall => return error.LabelTooLong,
            else => return err,
        };
        out.label_len = @intCast(decoded_label.len);
    }

    var key_buf: [max_uri_len]u8 = @splat(0);
    defer wipe.array(key_buf.len, &key_buf);
    var val_buf: [max_uri_len]u8 = @splat(0);
    defer wipe.array(val_buf.len, &val_buf);

    var seen_secret = false;
    var seen_algorithm = false;
    var seen_digits = false;
    var seen_period = false;
    var seen_counter = false;
    var seen_issuer = false;

    var param_it = std.mem.splitScalar(u8, query, '&');
    while (param_it.next()) |param| {
        if (param.len == 0) continue;
        const eq_idx = std.mem.indexOfScalar(u8, param, '=') orelse return error.InvalidUri;
        const raw_key = param[0..eq_idx];
        const raw_val = param[eq_idx + 1 ..];

        const key = try decodePercent(raw_key, &key_buf);
        const val = try decodePercent(raw_val, &val_buf);

        if (std.mem.eql(u8, key, "secret")) {
            if (seen_secret) return error.DuplicateParameter;
            seen_secret = true;
            const decoded = decodeBase32(val, &out.secret.storage.bytes) catch |err| switch (err) {
                error.BufferTooSmall => return error.InvalidSecret,
                else => return err,
            };
            if (decoded.len == 0) return error.InvalidSecret;
            out.secret.len = @intCast(decoded.len);
        } else if (std.mem.eql(u8, key, "algorithm")) {
            if (seen_algorithm) return error.DuplicateParameter;
            seen_algorithm = true;
            out.algorithm = parseAlgorithm(val) orelse return error.UnsupportedAlgorithm;
        } else if (std.mem.eql(u8, key, "digits")) {
            if (seen_digits) return error.DuplicateParameter;
            seen_digits = true;
            if (std.mem.eql(u8, val, "6")) {
                out.digits = .six;
            } else if (std.mem.eql(u8, val, "8")) {
                out.digits = .eight;
            } else {
                return error.UnsupportedDigits;
            }
        } else if (std.mem.eql(u8, key, "period")) {
            if (seen_period) return error.DuplicateParameter;
            seen_period = true;
            const p = std.fmt.parseInt(u32, val, 10) catch return error.InvalidPeriod;
            if (p == 0 or p > max_period_seconds) return error.InvalidPeriod;
            out.period = p;
        } else if (std.mem.eql(u8, key, "counter")) {
            if (out.kind != .hotp) return error.InvalidUri;
            if (seen_counter) return error.DuplicateParameter;
            seen_counter = true;
            out.counter = std.fmt.parseInt(u64, val, 10) catch return error.InvalidCounter;
        } else if (std.mem.eql(u8, key, "issuer")) {
            if (seen_issuer) return error.DuplicateParameter;
            seen_issuer = true;
            try out.setIssuer(val);
        } else {
            return error.InvalidUri;
        }
    }

    if (!seen_secret) return error.MissingSecret;
    if (out.kind == .hotp and !seen_counter) return error.InvalidCounter;
}

fn parseAlgorithm(val: []const u8) ?Algorithm {
    if (std.ascii.eqlIgnoreCase(val, "SHA1")) return .sha1;
    if (std.ascii.eqlIgnoreCase(val, "SHA256")) return .sha256;
    if (std.ascii.eqlIgnoreCase(val, "SHA512")) return .sha512;
    return null;
}

fn decodePercent(src: []const u8, out: []u8) Error![]const u8 {
    var idx: usize = 0;
    var out_idx: usize = 0;
    errdefer wipe.slice(out[0..out_idx]);
    while (idx < src.len) {
        if (out_idx >= out.len) return error.BufferTooSmall;
        const ch = src[idx];
        if (ch == '%') {
            if (idx + 2 >= src.len) return error.InvalidUri;
            const hi = hexVal(src[idx + 1]) orelse return error.InvalidUri;
            const lo = hexVal(src[idx + 2]) orelse return error.InvalidUri;
            const decoded = (hi << 4) | lo;
            if (decoded < 0x20 or decoded == 0x7f) return error.InvalidUri;
            out[out_idx] = decoded;
            out_idx += 1;
            idx += 3;
        } else {
            if (ch < 0x20 or ch == 0x7f) return error.InvalidUri;
            out[out_idx] = ch;
            out_idx += 1;
            idx += 1;
        }
    }
    return out[0..out_idx];
}

fn hexVal(ch: u8) ?u8 {
    if (ch >= '0' and ch <= '9') return ch - '0';
    if (ch >= 'A' and ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' and ch <= 'f') return ch - 'a' + 10;
    return null;
}

test "RFC 4226 Appendix D HOTP test vectors" {
    const secret = "12345678901234567890";
    const expected = [_]u32{
        755224, 287082, 359152, 969429, 338314,
        254676, 287922, 162583, 399871, 520489,
    };
    for (expected, 0..) |want, counter| {
        const got = try hotp(.sha1, secret, @intCast(counter), .six);
        try std.testing.expectEqual(want, got);
    }
}

test "RFC 6238 Appendix B TOTP test vectors (SHA1, SHA256, SHA512)" {
    const seed_sha1 = "12345678901234567890";
    const seed_sha256 = "12345678901234567890123456789012";
    const seed_sha512 = "1234567890123456789012345678901234567890123456789012345678901234";

    const Vector = struct {
        time: u64,
        sha1: u32,
        sha256: u32,
        sha512: u32,
    };
    const vectors = [_]Vector{
        .{ .time = 59, .sha1 = 94287082, .sha256 = 46119246, .sha512 = 90693936 },
        .{ .time = 1111111109, .sha1 = 7081804, .sha256 = 68084774, .sha512 = 25091201 },
        .{ .time = 1111111111, .sha1 = 14050471, .sha256 = 67062674, .sha512 = 99943326 },
        .{ .time = 1234567890, .sha1 = 89005924, .sha256 = 91819424, .sha512 = 93441116 },
        .{ .time = 2000000000, .sha1 = 69279037, .sha256 = 90698825, .sha512 = 38618901 },
        .{ .time = 20000000000, .sha1 = 65353130, .sha256 = 77737706, .sha512 = 47863826 },
    };

    for (vectors) |v| {
        try std.testing.expectEqual(v.sha1, try totp(.sha1, seed_sha1, v.time, 30, .eight));
        try std.testing.expectEqual(v.sha256, try totp(.sha256, seed_sha256, v.time, 30, .eight));
        try std.testing.expectEqual(v.sha512, try totp(.sha512, seed_sha512, v.time, 30, .eight));
    }
}

test "otpauth URI parsing, formatting, skew verification, and redaction" {
    const uri = "otpauth://totp/Example%3Aalice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Co&algorithm=SHA256&digits=6&period=30";
    var cfg: Config = .{};
    try parseUri(uri, &cfg);
    defer cfg.deinit();

    try std.testing.expectEqual(Kind.totp, cfg.kind);
    try std.testing.expectEqual(Algorithm.sha256, cfg.algorithm);
    try std.testing.expectEqual(Digits.six, cfg.digits);
    try std.testing.expectEqual(@as(u32, 30), cfg.period);
    try std.testing.expectEqualStrings("Example:alice@example.com", cfg.labelSlice());
    try std.testing.expectEqualStrings("Example Co", cfg.issuerSlice());
    try std.testing.expectEqualStrings("Hello!\xde\xad\xbe\xef", cfg.secret.slice());

    const code = try totp(cfg.algorithm, cfg.secret.slice(), 1_700_000_000, cfg.period, cfg.digits);
    var buf: [8]u8 = undefined;
    const formatted = try formatCode(code, cfg.digits, &buf);
    try std.testing.expectEqual(@as(usize, 6), formatted.len);

    // Adjacent step within skew=1 should verify; outside skew=0 should fail.
    try std.testing.expect(try verifyTotp(cfg.algorithm, cfg.secret.slice(), 1_700_000_030, cfg.period, cfg.digits, formatted, 1));
    try std.testing.expect(!(try verifyTotp(cfg.algorithm, cfg.secret.slice(), 1_700_000_030, cfg.period, cfg.digits, formatted, 0)));

    // Redacted formatting must never leak secret bytes.
    var red_buf: [32]u8 = undefined;
    const red = try std.fmt.bufPrint(&red_buf, "{f}", .{cfg.secret});
    try std.testing.expectEqualStrings("[REDACTED]", red);
}

test "otpauth percent-encoded query parameters and explicit HOTP counter=0" {
    var cfg: Config = .{};
    try parseUri("otpauth://totp/acct?secret=MY%3D%3D%3D%3D%3D%3D&per%69od=60&digits=%38", &cfg);
    defer cfg.deinit();
    try std.testing.expectEqualStrings("f", cfg.secret.slice());
    try std.testing.expectEqual(@as(u32, 60), cfg.period);
    try std.testing.expectEqual(Digits.eight, cfg.digits);

    var hotp_cfg: Config = .{};
    try parseUri("otpauth://hotp/acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0", &hotp_cfg);
    defer hotp_cfg.deinit();
    try std.testing.expectEqual(Kind.hotp, hotp_cfg.kind);
    try std.testing.expectEqual(@as(u64, 0), hotp_cfg.counter);
    try std.testing.expectEqual(@as(u32, 755224), try hotp(hotp_cfg.algorithm, hotp_cfg.secret.slice(), hotp_cfg.counter, hotp_cfg.digits));
}

test "decodeBase32 wipes output on error and rejects overlapping buffers" {
    var out: [4]u8 = @splat(0);
    try std.testing.expectError(error.InvalidBase32, decodeBase32("MY!", &out));
    try std.testing.expect(wipe.isAllZero(&out));

    var tiny: [1]u8 = @splat(0);
    try std.testing.expectError(error.BufferTooSmall, decodeBase32("MZXQ", &tiny));
    try std.testing.expect(wipe.isAllZero(&tiny));

    var overlap: [16]u8 = "JBSWY3DPEHPK3PXP".*;
    try std.testing.expectError(error.OverlappingBuffers, decodeBase32(overlap[0..16], overlap[2..12]));
}

test "parseUri fails closed on fragments, unknown/duplicate keys, missing HOTP counter, and clamped lengths" {
    var cfg: Config = .{};
    try std.testing.expectError(error.MissingSecret, parseUri("otpauth://totp/acct?issuer=Ex", &cfg));
    try std.testing.expectError(error.UnsupportedKind, parseUri("otpauth://webauthn/acct?secret=JBSWY3DPEHPK3PXP", &cfg));
    try std.testing.expectError(error.UnsupportedDigits, parseUri("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP&digits=7", &cfg));
    try std.testing.expectError(error.InvalidPeriod, parseUri("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP&period=0", &cfg));
    try std.testing.expectError(error.InvalidCounter, parseUri("otpauth://hotp/acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &cfg));
    try std.testing.expectError(error.InvalidUri, parseUri("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP&counter=0", &cfg));
    try std.testing.expectError(error.InvalidUri, parseUri("otpauth://totp/acct?issuer=Example#x&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &cfg));
    try std.testing.expectError(error.InvalidUri, parseUri("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP&perod=60", &cfg));
    try std.testing.expectError(error.DuplicateParameter, parseUri("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP&period=30&per%69od=60", &cfg));

    // Corrupt public length fields clamp safely instead of panicking or reading OOB.
    var bad: Config = .{};
    bad.secret.len = 200;
    bad.label_len = 250;
    bad.issuer_len = 200;
    try std.testing.expectEqual(max_secret_bytes, bad.secret.slice().len);
    try std.testing.expectEqual(max_label_len, bad.labelSlice().len);
    try std.testing.expectEqual(max_issuer_len, bad.issuerSlice().len);
}
