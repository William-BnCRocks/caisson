const std = @import("std");
const wipe = @import("wipe.zig");
const vault = @import("vault.zig");

pub const MIN_RSA_BITS: usize = 2048;
pub const MAX_RSA_BITS: usize = 4096;
pub const MIN_RSA_BYTES: usize = MIN_RSA_BITS / 8;
pub const MAX_RSA_BYTES: usize = MAX_RSA_BITS / 8;
pub const MAX_EXPONENT_BYTES: usize = 8;
pub const MAX_PEM_BYTES: usize = 8192;
pub const MAX_DER_BYTES: usize = 4096;
pub const MAX_APP_ID_LEN: usize = 64;
pub const MAX_JWT_TTL_SECONDS: u64 = 600;
pub const MAX_JWT_LEN: usize = 1024;
pub const MAX_REPO_COUNT: usize = 32;
pub const MAX_REPO_NAME_LEN: usize = 100;
pub const MAX_TOKEN_LEN: usize = 2048;
pub const MAX_RESPONSE_JSON_BYTES: usize = 262144;
pub const MAX_JSON_NESTING: usize = 16;

/// ASN.1 OID for rsaEncryption (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION_OID = [_]u8{
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
};

/// RFC 8017 Section 9.2 DigestInfo DER prefix for SHA-256.
const SHA256_DIGEST_INFO_PREFIX = [_]u8{
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
};

const JWT_RS256_HEADER_B64 = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";

const PEM_PKCS1_BEGIN = "-----BEGIN RSA PRIVATE KEY-----";
const PEM_PKCS1_END = "-----END RSA PRIVATE KEY-----";
const PEM_PKCS8_BEGIN = "-----BEGIN PRIVATE KEY-----";
const PEM_PKCS8_END = "-----END PRIVATE KEY-----";

pub const Error = error{
    BufferTooSmall,
    InvalidPem,
    InvalidDer,
    InvalidKey,
    KeyTooSmall,
    KeyTooLarge,
    KeyMismatch,
    InvalidAppId,
    InvalidTimestamp,
    JwtTtlTooLong,
    InvalidInstallationId,
    EmptyRepositoryScope,
    TooManyRepositories,
    InvalidRepositoryName,
    DuplicateRepository,
    EmptyPermissions,
    InvalidResponse,
};

pub const RsaPrivateKey = struct {
    loaded: bool = false,
    n_buf: [MAX_RSA_BYTES]u8 = @splat(0),
    n_len: u16 = 0,
    e_buf: [MAX_EXPONENT_BYTES]u8 = @splat(0),
    e_len: u8 = 0,
    /// Private exponent right-aligned to `n_len` bytes inside a redacted `wipe.Secret`
    /// so `{any}` formatting cannot expose raw key material and signing runs over the
    /// full modulus length.
    d: wipe.Secret(MAX_RSA_BYTES) = .empty,
    d_len: u16 = 0,

    pub fn deinit(self: *RsaPrivateKey) void {
        wipe.array(MAX_RSA_BYTES, &self.n_buf);
        wipe.array(MAX_EXPONENT_BYTES, &self.e_buf);
        self.d.deinit();
        self.n_len = 0;
        self.e_len = 0;
        self.d_len = 0;
        self.loaded = false;
    }

    /// Runtime validation enforced even in ReleaseFast builds so malformed or
    /// manually constructed key structs cannot bypass buffer bounds.
    pub fn validate(self: *const RsaPrivateKey) Error!void {
        if (!self.loaded) return error.InvalidKey;
        if (self.n_len < MIN_RSA_BYTES or self.n_len > MAX_RSA_BYTES) return error.InvalidKey;
        if (self.e_len < 1 or self.e_len > MAX_EXPONENT_BYTES) return error.InvalidKey;
        if (self.d_len < 1 or self.d_len > self.n_len) return error.InvalidKey;
        if ((self.n_buf[self.n_len - 1] & 1) == 0) return error.InvalidKey;
        if ((self.e_buf[self.e_len - 1] & 1) == 0) return error.InvalidKey;
    }

    pub fn assertInvariants(self: *const RsaPrivateKey) void {
        if (!self.loaded) {
            std.debug.assert(self.n_len == 0);
            std.debug.assert(self.e_len == 0);
            std.debug.assert(self.d_len == 0);
            return;
        }
        std.debug.assert(self.n_len >= MIN_RSA_BYTES and self.n_len <= MAX_RSA_BYTES);
        std.debug.assert(self.e_len >= 1 and self.e_len <= MAX_EXPONENT_BYTES);
        std.debug.assert(self.d_len >= 1 and self.d_len <= self.n_len);
        std.debug.assert((self.n_buf[self.n_len - 1] & 1) == 1);
        std.debug.assert((self.e_buf[self.e_len - 1] & 1) == 1);
    }

    pub fn modulus(self: *const RsaPrivateKey) []const u8 {
        self.assertInvariants();
        return self.n_buf[0..self.n_len];
    }

    pub fn publicExponent(self: *const RsaPrivateKey) []const u8 {
        self.assertInvariants();
        return self.e_buf[0..self.e_len];
    }

    pub fn privateExponent(self: *const RsaPrivateKey) []const u8 {
        self.assertInvariants();
        return self.d.asSlice()[0..self.d_len];
    }

    pub fn modulusLen(self: *const RsaPrivateKey) usize {
        self.assertInvariants();
        return self.n_len;
    }

    pub fn format(self: *const RsaPrivateKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = self;
        try writer.writeAll("<redacted:rsa_private_key>");
    }
};

const DerReader = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn readByte(self: *DerReader) Error!u8 {
        if (self.pos >= self.bytes.len) return error.InvalidDer;
        const b = self.bytes[self.pos];
        self.pos += 1;
        return b;
    }

    fn readTlv(self: *DerReader, expected_tag: u8) Error![]const u8 {
        const tag = try self.readByte();
        if (tag != expected_tag) return error.InvalidDer;

        const first_len = try self.readByte();
        var content_len: usize = 0;
        if (first_len < 0x80) {
            content_len = first_len;
        } else {
            if (first_len == 0x80) return error.InvalidDer;
            const num_bytes: usize = first_len & 0x7f;
            if (num_bytes == 0 or num_bytes > 4) return error.InvalidDer;
            for (0..num_bytes) |i| {
                const lb = try self.readByte();
                if (i == 0 and lb == 0) return error.InvalidDer;
                content_len = (content_len << 8) | lb;
            }
            if (content_len < 0x80) return error.InvalidDer;
        }

        if (content_len > self.bytes.len - self.pos) return error.InvalidDer;
        const slice = self.bytes[self.pos .. self.pos + content_len];
        self.pos += content_len;
        return slice;
    }

    fn readZeroInteger(self: *DerReader) Error!void {
        const raw = try self.readTlv(0x02);
        if (raw.len != 1 or raw[0] != 0) return error.InvalidDer;
    }

    fn readPositiveInteger(self: *DerReader) Error![]const u8 {
        const raw = try self.readTlv(0x02);
        if (raw.len == 0) return error.InvalidDer;
        if ((raw[0] & 0x80) != 0) return error.InvalidDer;

        if (raw.len == 1) {
            if (raw[0] == 0) return error.InvalidDer;
            return raw;
        }
        if (raw[0] == 0) {
            // Canonical DER requires leading 0x00 only when the next byte has MSB set.
            if ((raw[1] & 0x80) == 0) return error.InvalidDer;
            return raw[1..];
        }
        return raw;
    }

    fn expectAtEnd(self: *const DerReader) Error!void {
        if (self.pos != self.bytes.len) return error.InvalidDer;
    }
};

fn bigEndianBitLen(mag: []const u8) usize {
    if (mag.len == 0) return 0;
    const lead: usize = @clz(mag[0]);
    return mag.len * 8 - lead;
}

fn bigEndianLessThan(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return a.len < b.len;
    for (a, b) |x, y| {
        if (x != y) return x < y;
    }
    return false;
}

/// Parses an unencrypted PKCS#1 RSAPrivateKey DER structure in place into `out`.
pub fn parsePkcs1Der(der: []const u8, out: *RsaPrivateKey) Error!void {
    out.deinit();
    errdefer out.deinit();

    if (der.len == 0 or der.len > MAX_DER_BYTES) return error.InvalidDer;

    var outer: DerReader = .{ .bytes = der };
    const seq_bytes = try outer.readTlv(0x30);
    try outer.expectAtEnd();

    var seq: DerReader = .{ .bytes = seq_bytes };
    try seq.readZeroInteger(); // version = two-prime (0)

    const n = try seq.readPositiveInteger();
    const n_bits = bigEndianBitLen(n);
    if (n_bits < MIN_RSA_BITS) return error.KeyTooSmall;
    if (n_bits > MAX_RSA_BITS or n.len > MAX_RSA_BYTES) return error.KeyTooLarge;
    if ((n[n.len - 1] & 1) == 0) return error.InvalidKey;

    const e = try seq.readPositiveInteger();
    if (e.len > MAX_EXPONENT_BYTES) return error.InvalidKey;
    if ((e[e.len - 1] & 1) == 0) return error.InvalidKey;
    if (e.len == 1 and e[0] < 3) return error.InvalidKey;

    const d = try seq.readPositiveInteger();
    if (d.len > n.len or !bigEndianLessThan(d, n)) return error.InvalidKey;

    // Validate remaining CRT components are present and well-formed positive integers.
    _ = try seq.readPositiveInteger(); // prime1 (p)
    _ = try seq.readPositiveInteger(); // prime2 (q)
    _ = try seq.readPositiveInteger(); // exponent1 (dp)
    _ = try seq.readPositiveInteger(); // exponent2 (dq)
    _ = try seq.readPositiveInteger(); // coefficient (qinv)
    try seq.expectAtEnd();

    @memcpy(out.n_buf[0..n.len], n);
    out.n_len = @intCast(n.len);
    @memcpy(out.e_buf[0..e.len], e);
    out.e_len = @intCast(e.len);

    // Right-align `d` to `n.len` zero-padded bytes so signing runs over a constant
    // full-modulus exponent length regardless of leading zero bytes in `d`.
    const d_pad = n.len - d.len;
    @memcpy(out.d.asMutSlice()[d_pad..n.len], d);
    out.d_len = @intCast(n.len);

    out.loaded = true;
    out.assertInvariants();
}

/// Parses an unencrypted PKCS#8 PrivateKeyInfo DER structure (rsaEncryption OID)
/// in place into `out`. Accepts the optional RFC 5208 `[0]` attributes field.
pub fn parsePkcs8Der(der: []const u8, out: *RsaPrivateKey) Error!void {
    out.deinit();
    errdefer out.deinit();

    if (der.len == 0 or der.len > MAX_DER_BYTES) return error.InvalidDer;

    var outer: DerReader = .{ .bytes = der };
    const seq_bytes = try outer.readTlv(0x30);
    try outer.expectAtEnd();

    var seq: DerReader = .{ .bytes = seq_bytes };
    try seq.readZeroInteger(); // version = 0

    const alg_bytes = try seq.readTlv(0x30);
    var alg: DerReader = .{ .bytes = alg_bytes };
    const oid = try alg.readTlv(0x06);
    if (!std.mem.eql(u8, oid, &RSA_ENCRYPTION_OID)) return error.InvalidKey;
    const params = try alg.readTlv(0x05);
    if (params.len != 0) return error.InvalidDer;
    try alg.expectAtEnd();

    const pkcs1_der = try seq.readTlv(0x04);
    // Optional RFC 5208 Section 5 `attributes [0] IMPLICIT Attributes`.
    if (seq.pos < seq.bytes.len and seq.bytes[seq.pos] == 0xa0) {
        _ = try seq.readTlv(0xa0);
    }
    try seq.expectAtEnd();

    try parsePkcs1Der(pkcs1_der, out);
}

fn isAsciiWhitespace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n';
}

/// Parses an unencrypted PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`)
/// PEM private key in place into `out`.
pub fn parsePem(pem: []const u8, out: *RsaPrivateKey) Error!void {
    out.deinit();
    errdefer out.deinit();

    if (pem.len == 0 or pem.len > MAX_PEM_BYTES) return error.InvalidPem;

    const trimmed = std.mem.trim(u8, pem, " \t\r\n");
    var is_pkcs8 = false;
    var body: []const u8 = undefined;

    if (std.mem.startsWith(u8, trimmed, PEM_PKCS1_BEGIN) and std.mem.endsWith(u8, trimmed, PEM_PKCS1_END)) {
        if (trimmed.len < PEM_PKCS1_BEGIN.len + PEM_PKCS1_END.len) return error.InvalidPem;
        is_pkcs8 = false;
        body = trimmed[PEM_PKCS1_BEGIN.len .. trimmed.len - PEM_PKCS1_END.len];
    } else if (std.mem.startsWith(u8, trimmed, PEM_PKCS8_BEGIN) and std.mem.endsWith(u8, trimmed, PEM_PKCS8_END)) {
        if (trimmed.len < PEM_PKCS8_BEGIN.len + PEM_PKCS8_END.len) return error.InvalidPem;
        is_pkcs8 = true;
        body = trimmed[PEM_PKCS8_BEGIN.len .. trimmed.len - PEM_PKCS8_END.len];
    } else {
        return error.InvalidPem;
    }

    // Reject concatenated PEM blocks or embedded headers.
    if (std.mem.indexOf(u8, body, "-----") != null) return error.InvalidPem;

    var b64_buf: [MAX_PEM_BYTES]u8 = undefined;
    defer wipe.array(MAX_PEM_BYTES, &b64_buf);
    var b64_len: usize = 0;

    for (body) |ch| {
        if (isAsciiWhitespace(ch)) continue;
        if (b64_len >= b64_buf.len) return error.InvalidPem;
        b64_buf[b64_len] = ch;
        b64_len += 1;
    }
    if (b64_len == 0 or (b64_len % 4) != 0) return error.InvalidPem;

    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_buf[0..b64_len]) catch
        return error.InvalidPem;
    if (decoded_len == 0 or decoded_len > MAX_DER_BYTES) return error.InvalidDer;

    var der_buf: [MAX_DER_BYTES]u8 = undefined;
    defer wipe.array(MAX_DER_BYTES, &der_buf);
    std.base64.standard.Decoder.decode(der_buf[0..decoded_len], b64_buf[0..b64_len]) catch
        return error.InvalidPem;

    if (is_pkcs8) {
        try parsePkcs8Der(der_buf[0..decoded_len], out);
    } else {
        try parsePkcs1Der(der_buf[0..decoded_len], out);
    }
}

/// Signs `message` using RSASSA-PKCS1-v1_5 with SHA-256 (RS256) and performs a
/// post-sign public-exponent verification self-check to reject corrupted keys or
/// faulted modular exponentiations.
pub fn signPkcs1v15Sha256(
    key: *const RsaPrivateKey,
    message: []const u8,
    out_sig: []u8,
) Error![]u8 {
    try key.validate();
    key.assertInvariants();

    const em_len: usize = key.n_len;
    if (out_sig.len < em_len) return error.BufferTooSmall;

    var digest: [32]u8 = undefined;
    defer wipe.array(32, &digest);
    std.crypto.hash.sha2.Sha256.hash(message, &digest, .{});

    var em: [MAX_RSA_BYTES]u8 = @splat(0);
    defer wipe.array(MAX_RSA_BYTES, &em);

    const t_len = SHA256_DIGEST_INFO_PREFIX.len + digest.len;
    if (em_len < t_len + 11 or em_len > MAX_RSA_BYTES) return error.InvalidKey;
    const ps_len = em_len - t_len - 3;

    em[0] = 0x00;
    em[1] = 0x01;
    @memset(em[2 .. 2 + ps_len], 0xff);
    em[2 + ps_len] = 0x00;
    @memcpy(em[3 + ps_len .. 3 + ps_len + SHA256_DIGEST_INFO_PREFIX.len], &SHA256_DIGEST_INFO_PREFIX);
    @memcpy(em[3 + ps_len + SHA256_DIGEST_INFO_PREFIX.len .. em_len], &digest);

    const M = std.crypto.ff.Modulus(MAX_RSA_BITS);
    const mod = M.fromBytes(key.modulus(), .big) catch return error.InvalidKey;
    var em_fe = M.Fe.fromBytes(mod, em[0..em_len], .big) catch return error.InvalidKey;
    defer wipe.value(M.Fe, &em_fe);

    var sig_fe = mod.powWithEncodedExponent(em_fe, key.privateExponent(), .big) catch
        return error.InvalidKey;
    defer wipe.value(M.Fe, &sig_fe);

    var verify_fe = mod.powWithEncodedPublicExponent(sig_fe, key.publicExponent(), .big) catch
        return error.KeyMismatch;
    defer wipe.value(M.Fe, &verify_fe);
    if (!verify_fe.eql(em_fe)) return error.KeyMismatch;

    sig_fe.toBytes(out_sig[0..em_len], .big) catch return error.InvalidKey;
    return out_sig[0..em_len];
}

pub fn isValidAppId(app_id: []const u8) bool {
    if (app_id.len == 0 or app_id.len > MAX_APP_ID_LEN) return false;
    for (app_id) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

/// Mints a signed GitHub App RS256 JWT (`header.payload.signature`) into `out_buf`.
/// Enforces `exp > iat` and `exp - iat <= 600` (GitHub's 10-minute hard maximum).
pub fn mintAppJwt(
    key: *const RsaPrivateKey,
    app_id: []const u8,
    iat_unix: u64,
    exp_unix: u64,
    out_buf: []u8,
) Error![]u8 {
    try key.validate();
    key.assertInvariants();
    if (!isValidAppId(app_id)) return error.InvalidAppId;
    if (exp_unix <= iat_unix) return error.InvalidTimestamp;
    if (exp_unix - iat_unix > MAX_JWT_TTL_SECONDS) return error.JwtTtlTooLong;

    var payload_json_buf: [192]u8 = undefined;
    defer wipe.array(192, &payload_json_buf);
    const payload_json = std.fmt.bufPrint(
        &payload_json_buf,
        "{{\"iat\":{d},\"exp\":{d},\"iss\":\"{s}\"}}",
        .{ iat_unix, exp_unix, app_id },
    ) catch return error.BufferTooSmall;

    const payload_b64_len = std.base64.url_safe_no_pad.Encoder.calcSize(payload_json.len);
    const sig_raw_len: usize = key.n_len;
    const sig_b64_len = std.base64.url_safe_no_pad.Encoder.calcSize(sig_raw_len);
    const signing_input_len = JWT_RS256_HEADER_B64.len + 1 + payload_b64_len;
    const total_len = signing_input_len + 1 + sig_b64_len;

    if (total_len > out_buf.len) return error.BufferTooSmall;

    @memcpy(out_buf[0..JWT_RS256_HEADER_B64.len], JWT_RS256_HEADER_B64);
    out_buf[JWT_RS256_HEADER_B64.len] = '.';
    _ = std.base64.url_safe_no_pad.Encoder.encode(
        out_buf[JWT_RS256_HEADER_B64.len + 1 .. signing_input_len],
        payload_json,
    );

    var sig_raw: [MAX_RSA_BYTES]u8 = undefined;
    defer wipe.array(MAX_RSA_BYTES, &sig_raw);
    const sig = try signPkcs1v15Sha256(key, out_buf[0..signing_input_len], sig_raw[0..sig_raw_len]);

    out_buf[signing_input_len] = '.';
    _ = std.base64.url_safe_no_pad.Encoder.encode(
        out_buf[signing_input_len + 1 .. total_len],
        sig,
    );

    return out_buf[0..total_len];
}

pub const PermissionLevel = enum {
    none,
    read,
    write,

    pub fn jsonValue(self: PermissionLevel) ?[]const u8 {
        return switch (self) {
            .none => null,
            .read => "read",
            .write => "write",
        };
    }
};

pub const InstallationPermissions = struct {
    contents: PermissionLevel = .write,
    metadata: PermissionLevel = .read,
    pull_requests: PermissionLevel = .none,
    issues: PermissionLevel = .none,
    checks: PermissionLevel = .none,
    statuses: PermissionLevel = .none,

    pub fn hasAny(self: InstallationPermissions) bool {
        return self.contents != .none or
            self.metadata != .none or
            self.pull_requests != .none or
            self.issues != .none or
            self.checks != .none or
            self.statuses != .none;
    }
};

pub fn isValidRepoName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_REPO_NAME_LEN) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

pub const InstallationTokenRequest = struct {
    installation_id: u64 = 0,
    repos: [MAX_REPO_COUNT][MAX_REPO_NAME_LEN]u8 = @splat(@splat(0)),
    repo_lens: [MAX_REPO_COUNT]u8 = @splat(0),
    repo_count: usize = 0,
    permissions: InstallationPermissions = .{},

    pub fn assertInvariants(self: *const InstallationTokenRequest) void {
        std.debug.assert(self.repo_count <= MAX_REPO_COUNT);
        for (0..self.repo_count) |i| {
            std.debug.assert(self.repo_lens[i] > 0 and self.repo_lens[i] <= MAX_REPO_NAME_LEN);
        }
    }

    /// Returns the repository name at `index`, or `null` if `index`, `repo_count`,
    /// or `repo_lens[index]` is out of bounds. Safe in ReleaseFast builds.
    pub fn repoAt(self: *const InstallationTokenRequest, index: usize) ?[]const u8 {
        if (self.repo_count > MAX_REPO_COUNT or index >= self.repo_count) return null;
        const len: usize = self.repo_lens[index];
        if (len == 0 or len > MAX_REPO_NAME_LEN) return null;
        return self.repos[index][0..len];
    }

    pub fn addRepo(self: *InstallationTokenRequest, name: []const u8) Error!void {
        if (self.repo_count > MAX_REPO_COUNT) return error.TooManyRepositories;
        if (!isValidRepoName(name)) return error.InvalidRepositoryName;
        for (0..self.repo_count) |i| {
            const existing = self.repoAt(i) orelse return error.InvalidRepositoryName;
            if (std.mem.eql(u8, existing, name)) return error.DuplicateRepository;
        }
        if (self.repo_count >= MAX_REPO_COUNT) return error.TooManyRepositories;
        @memcpy(self.repos[self.repo_count][0..name.len], name);
        self.repo_lens[self.repo_count] = @intCast(name.len);
        self.repo_count += 1;
        self.assertInvariants();
    }
};

/// Formats the GitHub REST API path for minting an installation access token:
/// `/app/installations/{installation_id}/access_tokens`.
pub fn formatInstallationTokenPath(installation_id: u64, out_buf: []u8) Error![]u8 {
    if (installation_id == 0) return error.InvalidInstallationId;
    return std.fmt.bufPrint(
        out_buf,
        "/app/installations/{d}/access_tokens",
        .{installation_id},
    ) catch return error.BufferTooSmall;
}

fn appendSlice(buf: []u8, pos: *usize, s: []const u8) Error!void {
    if (s.len > buf.len - pos.*) return error.BufferTooSmall;
    @memcpy(buf[pos.* .. pos.* + s.len], s);
    pos.* += s.len;
}

fn appendPermission(
    buf: []u8,
    pos: *usize,
    first: *bool,
    name: []const u8,
    level: PermissionLevel,
) Error!void {
    const val = level.jsonValue() orelse return;
    if (!first.*) try appendSlice(buf, pos, ",");
    first.* = false;
    try appendSlice(buf, pos, "\"");
    try appendSlice(buf, pos, name);
    try appendSlice(buf, pos, "\":\"");
    try appendSlice(buf, pos, val);
    try appendSlice(buf, pos, "\"");
}

/// Formats the JSON request body for `POST /app/installations/{id}/access_tokens`.
/// Fails closed if `installation_id == 0`, `repo_count == 0`, `repo_count > MAX_REPO_COUNT`,
/// any repository name is invalid or duplicated, or all permissions are `.none`.
pub fn formatInstallationTokenRequestJson(
    req: *const InstallationTokenRequest,
    out_buf: []u8,
) Error![]u8 {
    if (req.installation_id == 0) return error.InvalidInstallationId;
    if (req.repo_count == 0) return error.EmptyRepositoryScope;
    if (req.repo_count > MAX_REPO_COUNT) return error.TooManyRepositories;
    if (!req.permissions.hasAny()) return error.EmptyPermissions;

    var pos: usize = 0;
    try appendSlice(out_buf, &pos, "{\"repositories\":[");
    for (0..req.repo_count) |i| {
        const name = req.repoAt(i) orelse return error.InvalidRepositoryName;
        if (!isValidRepoName(name)) return error.InvalidRepositoryName;
        for (0..i) |j| {
            const prev = req.repoAt(j) orelse return error.InvalidRepositoryName;
            if (std.mem.eql(u8, prev, name)) return error.DuplicateRepository;
        }
        if (i > 0) try appendSlice(out_buf, &pos, ",");
        try appendSlice(out_buf, &pos, "\"");
        try appendSlice(out_buf, &pos, name);
        try appendSlice(out_buf, &pos, "\"");
    }
    try appendSlice(out_buf, &pos, "],\"permissions\":{");

    var first = true;
    try appendPermission(out_buf, &pos, &first, "contents", req.permissions.contents);
    try appendPermission(out_buf, &pos, &first, "metadata", req.permissions.metadata);
    try appendPermission(out_buf, &pos, &first, "pull_requests", req.permissions.pull_requests);
    try appendPermission(out_buf, &pos, &first, "issues", req.permissions.issues);
    try appendPermission(out_buf, &pos, &first, "checks", req.permissions.checks);
    try appendPermission(out_buf, &pos, &first, "statuses", req.permissions.statuses);
    try appendSlice(out_buf, &pos, "}}");

    return out_buf[0..pos];
}

pub const InstallationTokenResponse = struct {
    token: vault.RedactedBuffer(MAX_TOKEN_LEN) = .{},
    expires_at_unix: u64 = 0,

    pub fn deinit(self: *InstallationTokenResponse) void {
        self.token.deinit();
        self.expires_at_unix = 0;
    }

    pub fn format(self: *const InstallationTokenResponse, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = self;
        try writer.writeAll("<redacted:installation_token_response>");
    }
};

fn parseFixedDigits(slice: []const u8) Error!u32 {
    if (slice.len == 0 or slice.len > 4) return error.InvalidTimestamp;
    var acc: u32 = 0;
    for (slice) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidTimestamp;
        acc = acc * 10 + (ch - '0');
    }
    return acc;
}

fn isLeapYear(year: u32) bool {
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0);
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional seconds)
/// into Unix epoch seconds. Rejects non-UTC offsets, pre-1970 dates, and invalid dates.
pub fn parseRfc3339Utc(ts: []const u8) Error!u64 {
    if (ts.len < 20 or ts.len > 30) return error.InvalidTimestamp;
    if (ts[4] != '-' or ts[7] != '-' or ts[10] != 'T' or ts[13] != ':' or ts[16] != ':') {
        return error.InvalidTimestamp;
    }
    if (ts[ts.len - 1] != 'Z') return error.InvalidTimestamp;

    if (ts.len > 20) {
        if (ts[19] != '.') return error.InvalidTimestamp;
        const frac = ts[20 .. ts.len - 1];
        if (frac.len == 0) return error.InvalidTimestamp;
        for (frac) |ch| {
            if (ch < '0' or ch > '9') return error.InvalidTimestamp;
        }
    }

    const year = try parseFixedDigits(ts[0..4]);
    const month = try parseFixedDigits(ts[5..7]);
    const day = try parseFixedDigits(ts[8..10]);
    const hour = try parseFixedDigits(ts[11..13]);
    const minute = try parseFixedDigits(ts[14..16]);
    const second = try parseFixedDigits(ts[17..19]);

    if (year < 1970 or year > 9999) return error.InvalidTimestamp;
    if (month < 1 or month > 12) return error.InvalidTimestamp;
    const max_day = daysInMonth(year, month);
    if (day < 1 or day > max_day) return error.InvalidTimestamp;
    if (hour > 23 or minute > 59 or second > 59) return error.InvalidTimestamp;

    // Howard Hinnant's days_from_civil algorithm (exact for proleptic Gregorian calendar).
    const y_adj: i64 = @as(i64, year) - (if (month <= 2) @as(i64, 1) else @as(i64, 0));
    const era: i64 = @divFloor(y_adj, 400);
    const yoe: u64 = @intCast(y_adj - era * 400);
    const m_adj: u64 = if (month > 2) @as(u64, month - 3) else @as(u64, month + 9);
    const doy: u64 = (153 * m_adj + 2) / 5 + (day - 1);
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const days_since_epoch: i64 = era * 146097 + @as(i64, @intCast(doe)) - 719468;
    if (days_since_epoch < 0) return error.InvalidTimestamp;

    return @as(u64, @intCast(days_since_epoch)) * 86400 +
        @as(u64, hour) * 3600 +
        @as(u64, minute) * 60 +
        @as(u64, second);
}

fn parseHex4(hex: []const u8) Error!u16 {
    if (hex.len != 4) return error.InvalidResponse;
    var acc: u16 = 0;
    for (hex) |ch| {
        const nibble: u16 = if (ch >= '0' and ch <= '9')
            ch - '0'
        else if (ch >= 'a' and ch <= 'f')
            ch - 'a' + 10
        else if (ch >= 'A' and ch <= 'F')
            ch - 'A' + 10
        else
            return error.InvalidResponse;
        acc = (acc << 4) | nibble;
    }
    return acc;
}

const JsonScanner = struct {
    src: []const u8,
    pos: usize = 0,

    fn skipWs(self: *JsonScanner) void {
        while (self.pos < self.src.len and isAsciiWhitespace(self.src[self.pos])) {
            self.pos += 1;
        }
    }

    fn expectChar(self: *JsonScanner, expected: u8) Error!void {
        self.skipWs();
        if (self.pos >= self.src.len or self.src[self.pos] != expected) return error.InvalidResponse;
        self.pos += 1;
    }

    /// Reads a JSON string into `out_buf` (supporting basic escapes `\"`, `\\`, `\/`,
    /// `\b`, `\f`, `\n`, `\r`, `\t`, and ASCII `\u00XX`). Rejects unescaped control chars.
    fn readString(self: *JsonScanner, out_buf: []u8) Error![]const u8 {
        try self.expectChar('"');
        var out_len: usize = 0;

        while (self.pos < self.src.len) {
            const ch = self.src[self.pos];
            self.pos += 1;
            if (ch == '"') return out_buf[0..out_len];
            if (ch < 0x20) return error.InvalidResponse;

            if (ch == '\\') {
                if (self.pos >= self.src.len) return error.InvalidResponse;
                const esc = self.src[self.pos];
                self.pos += 1;
                const decoded: u8 = switch (esc) {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => 0x08,
                    'f' => 0x0c,
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => blk: {
                        if (self.pos + 4 > self.src.len) return error.InvalidResponse;
                        const cp = try parseHex4(self.src[self.pos .. self.pos + 4]);
                        self.pos += 4;
                        if (cp > 0x7f) return error.InvalidResponse;
                        break :blk @intCast(cp);
                    },
                    else => return error.InvalidResponse,
                };
                if (out_len >= out_buf.len) return error.InvalidResponse;
                out_buf[out_len] = decoded;
                out_len += 1;
            } else {
                if (out_len >= out_buf.len) return error.InvalidResponse;
                out_buf[out_len] = ch;
                out_len += 1;
            }
        }
        return error.InvalidResponse;
    }

    fn skipString(self: *JsonScanner) Error!void {
        try self.expectChar('"');
        while (self.pos < self.src.len) {
            const ch = self.src[self.pos];
            self.pos += 1;
            if (ch == '"') return;
            if (ch < 0x20) return error.InvalidResponse;
            if (ch == '\\') {
                if (self.pos >= self.src.len) return error.InvalidResponse;
                const esc = self.src[self.pos];
                self.pos += 1;
                switch (esc) {
                    '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => {},
                    'u' => {
                        if (self.pos + 4 > self.src.len) return error.InvalidResponse;
                        _ = try parseHex4(self.src[self.pos .. self.pos + 4]);
                        self.pos += 4;
                    },
                    else => return error.InvalidResponse,
                }
            }
        }
        return error.InvalidResponse;
    }

    fn skipNumber(self: *JsonScanner) Error!void {
        // RFC 8259 Section 6: number = [ minus ] int [ frac ] [ exp ]
        if (self.pos < self.src.len and self.src[self.pos] == '-') {
            self.pos += 1;
        }
        if (self.pos >= self.src.len) return error.InvalidResponse;

        if (self.src[self.pos] == '0') {
            self.pos += 1;
            if (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') {
                return error.InvalidResponse; // leading zero not allowed
            }
        } else if (self.src[self.pos] >= '1' and self.src[self.pos] <= '9') {
            self.pos += 1;
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') {
                self.pos += 1;
            }
        } else {
            return error.InvalidResponse;
        }

        if (self.pos < self.src.len and self.src[self.pos] == '.') {
            self.pos += 1;
            if (self.pos >= self.src.len or self.src[self.pos] < '0' or self.src[self.pos] > '9') {
                return error.InvalidResponse;
            }
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') {
                self.pos += 1;
            }
        }

        if (self.pos < self.src.len and (self.src[self.pos] == 'e' or self.src[self.pos] == 'E')) {
            self.pos += 1;
            if (self.pos < self.src.len and (self.src[self.pos] == '+' or self.src[self.pos] == '-')) {
                self.pos += 1;
            }
            if (self.pos >= self.src.len or self.src[self.pos] < '0' or self.src[self.pos] > '9') {
                return error.InvalidResponse;
            }
            while (self.pos < self.src.len and self.src[self.pos] >= '0' and self.src[self.pos] <= '9') {
                self.pos += 1;
            }
        }
    }

    fn skipPrimitive(self: *JsonScanner) Error!void {
        self.skipWs();
        if (self.pos >= self.src.len) return error.InvalidResponse;
        const ch = self.src[self.pos];
        if (ch == 't') {
            if (!std.mem.startsWith(u8, self.src[self.pos..], "true")) return error.InvalidResponse;
            self.pos += 4;
            return;
        }
        if (ch == 'f') {
            if (!std.mem.startsWith(u8, self.src[self.pos..], "false")) return error.InvalidResponse;
            self.pos += 5;
            return;
        }
        if (ch == 'n') {
            if (!std.mem.startsWith(u8, self.src[self.pos..], "null")) return error.InvalidResponse;
            self.pos += 4;
            return;
        }
        if (ch == '-' or (ch >= '0' and ch <= '9')) {
            return self.skipNumber();
        }
        return error.InvalidResponse;
    }

    /// Iteratively skips any JSON value with an explicit stack bounded by `MAX_JSON_NESTING`.
    fn skipValue(self: *JsonScanner) Error!void {
        const Container = enum(u8) { object, array };
        const State = struct { kind: Container, expect_value: bool };

        var stack: [MAX_JSON_NESTING]State = undefined;
        var depth: usize = 0;

        while (true) {
            self.skipWs();
            if (self.pos >= self.src.len) return error.InvalidResponse;
            const ch = self.src[self.pos];

            if (ch == '{' or ch == '[') {
                if (depth >= MAX_JSON_NESTING) return error.InvalidResponse;
                self.pos += 1;
                self.skipWs();
                const close_ch: u8 = if (ch == '{') '}' else ']';
                if (self.pos < self.src.len and self.src[self.pos] == close_ch) {
                    self.pos += 1;
                } else {
                    stack[depth] = .{
                        .kind = if (ch == '{') .object else .array,
                        .expect_value = ch == '[',
                    };
                    depth += 1;
                    if (ch == '{') {
                        try self.skipString();
                        try self.expectChar(':');
                    }
                    continue;
                }
            } else if (ch == '"') {
                try self.skipString();
            } else {
                try self.skipPrimitive();
            }

            // Advance enclosing containers after completing one value.
            while (depth > 0) {
                self.skipWs();
                if (self.pos >= self.src.len) return error.InvalidResponse;
                const sep = self.src[self.pos];
                const top = stack[depth - 1];
                const close_ch: u8 = if (top.kind == .object) '}' else ']';
                if (sep == close_ch) {
                    self.pos += 1;
                    depth -= 1;
                    continue;
                }
                if (sep == ',') {
                    self.pos += 1;
                    if (top.kind == .object) {
                        try self.skipString();
                        try self.expectChar(':');
                    }
                    break;
                }
                return error.InvalidResponse;
            }
            if (depth == 0) return;
        }
    }
};

fn isValidTokenBytes(tok: []const u8) bool {
    if (tok.len == 0 or tok.len > MAX_TOKEN_LEN) return false;
    for (tok) |ch| {
        if (ch < 0x21 or ch == 0x7f) return false;
    }
    return true;
}

/// Parses a GitHub `POST /app/installations/{id}/access_tokens` JSON response in place
/// into `out`, extracting `token` and `expires_at` without heap allocation.
pub fn parseInstallationTokenResponseJson(
    json_bytes: []const u8,
    out: *InstallationTokenResponse,
) Error!void {
    out.deinit();
    errdefer out.deinit();

    if (json_bytes.len == 0 or json_bytes.len > MAX_RESPONSE_JSON_BYTES) {
        return error.InvalidResponse;
    }
    if (!std.unicode.utf8ValidateSlice(json_bytes)) {
        return error.InvalidResponse;
    }

    var scanner: JsonScanner = .{ .src = json_bytes };
    try scanner.expectChar('{');
    scanner.skipWs();

    var has_token = false;
    var has_expires = false;

    var key_buf: [64]u8 = undefined;
    var val_buf: [MAX_TOKEN_LEN]u8 = undefined;
    defer wipe.array(MAX_TOKEN_LEN, &val_buf);

    if (scanner.pos < scanner.src.len and scanner.src[scanner.pos] == '}') {
        return error.InvalidResponse;
    }

    while (true) {
        // Read key; keys longer than 64 bytes cannot be "token" or "expires_at",
        // so skip them without failing on long unrelated GitHub fields.
        scanner.skipWs();
        const key_start = scanner.pos;
        const maybe_key = scanner.readString(&key_buf) catch blk: {
            scanner.pos = key_start;
            try scanner.skipString();
            break :blk @as([]const u8, "");
        };
        try scanner.expectChar(':');

        if (std.mem.eql(u8, maybe_key, "token")) {
            if (has_token) return error.InvalidResponse;
            const tok = try scanner.readString(&val_buf);
            if (!isValidTokenBytes(tok)) return error.InvalidResponse;
            out.token.set(tok) catch return error.InvalidResponse;
            has_token = true;
        } else if (std.mem.eql(u8, maybe_key, "expires_at")) {
            if (has_expires) return error.InvalidResponse;
            const ts = try scanner.readString(&val_buf);
            out.expires_at_unix = parseRfc3339Utc(ts) catch return error.InvalidResponse;
            has_expires = true;
        } else {
            try scanner.skipValue();
        }

        scanner.skipWs();
        if (scanner.pos >= scanner.src.len) return error.InvalidResponse;
        const sep = scanner.src[scanner.pos];
        if (sep == ',') {
            scanner.pos += 1;
            continue;
        }
        if (sep == '}') {
            scanner.pos += 1;
            break;
        }
        return error.InvalidResponse;
    }

    scanner.skipWs();
    if (scanner.pos != scanner.src.len) return error.InvalidResponse;
    if (!has_token or !has_expires) return error.InvalidResponse;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// Throwaway 2048-bit RSA test key (generated exclusively for unit tests).
const TEST_RSA_PKCS1_PEM =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEA5NGwDYM6tl/trRdGwC4uTpWZsCauC9/Mv2dmLAEUkGv8lRH3
    \\eKtnWgWgVVnqWpuGZ74ukKBXsgNt4z0Z2W1xbKNnuQ5M2/j4SwEi/bfdZY0J0wqY
    \\PYN4VBzQ6h2DXp9NPrrablB7GKAl8r9f9bxS+S8g3oLGcgmuRGt1RAQ2l8SiKoJk
    \\U5wiuQOQtVjp4LC8UiX0OC4cg3cwHICdrXqGfTDTvenl9VlLyyxUTlkJGnmSpajd
    \\TeLmAA4k1+4hDmKFoUVR3Su5YS1/A1MuTh+s69xBHhKbPFI+bgZHj9xYGqmlU3ao
    \\0FaeA0K+HdXyS5HxFDepoMEei6BQ8gM4ydvh3QIDAQABAoIBADMy1/muC00TWdMJ
    \\CkOmEaZzwtevT/JIOT/6mtntw/QstW+FfaH6eD2kVKPEYrOzaPd9jl2+AuFJ8ySN
    \\X2NPIbn1NhgqIvh1VNkzf+jVYyx9ylz2WeopqJrpd7VqtSJO8rG+jXFxgJmZ++O8
    \\/nO1l7s52FjxWgXaNKwKf0qgxrZeVK7UyQ7Za+fF/EJlekL+edGtPLIF+ROJavg/
    \\ZDopyVO0HrXzlXMgDctNPRTPRQWgC7kGA39S8WBcf3YnJDRob9un80SRTKVKE/7i
    \\AsNkqViai2b+sat5XJoNgMlcOGtmFn42Updl/4rhZY1w52ockqwSs1Gfl9AcD5tE
    \\pK5oLwECgYEA+Wt8omvhD7Ut7mR+0md8bD0e/cvuIWju4NEc9CAxSXnk+ECh/DGy
    \\iFdw79ZT1u1PJ544JoPfPftZTX+v7RQhX7AOXAfESuMbS3IIcHup2rLnOsF379dF
    \\RL3bm+ZPzwR8WCGqom6JAGe5tr7gls6EkFVh5JUF3HMjqs0OIaIBUjkCgYEA6tsR
    \\oXCyFnxUYGOJSS9PdnyIdRvl2E0vpo3Tu4qHDCzSB7nao2Wz4CnwCcrnRsLLbK+z
    \\z/mGyVcBGX+DJ6AXdFxWrqq6Oted1zv+UVmpsU9f75HrGmNSYss5bNWYPGtBzH2w
    \\W52RcJ8CqqfjiRrwqeq8FSLdT4IkqsPRekMkfMUCgYAG+OI7CBj6f24RQ+3no8zu
    \\mabMIW8+r9g9oJrWmC/IhgfIiMX+bsU22nrluXAOigO0b8/SA82xxdzxNaiNUAq+
    \\ygUcvXrXPRH+QenKeyp8WpPsKIxZwALHsSb6bK2+c7mmHQrQD5b00/F1ElDk5lD+
    \\V+Sspx3K080jcSf7+LNgwQKBgBBhZTJoZNNyqoPqjVnAZf9yoiXg40AZ6hfoznrH
    \\J7Iusht92AULg+c/pZFZSJZD4eJbwuPfmIoUemwn26L45InmItmd6M1P2p93fL55
    \\zX8jdSKFf+tgQA/J8uBnaW3VYUp8/b72F33OaWYzvYgDjAOd7q5etybjgeEzNToc
    \\0r+tAoGBAOIx8i2DoxnmJcBFuT5V/WOklCLFkOYhqDMJijDWA0P0Mq8+YpWHy8v2
    \\iADdT2/+pjLmNlInqsM3W7xQb+E+Pm/R37bgDIHVQLENv7WTeYRfZLtDU5WQ/NmL
    \\bfBvQp7AsySt8zSjAcfGXR4qsXRu4T6doz1SrUIFRghNjYMeeFEP
    \\-----END RSA PRIVATE KEY-----
;

const TEST_RSA_PKCS8_PEM =
    \\-----BEGIN PRIVATE KEY-----
    \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk0bANgzq2X+2t
    \\F0bALi5OlZmwJq4L38y/Z2YsARSQa/yVEfd4q2daBaBVWepam4Znvi6QoFeyA23j
    \\PRnZbXFso2e5Dkzb+PhLASL9t91ljQnTCpg9g3hUHNDqHYNen00+utpuUHsYoCXy
    \\v1/1vFL5LyDegsZyCa5Ea3VEBDaXxKIqgmRTnCK5A5C1WOngsLxSJfQ4LhyDdzAc
    \\gJ2teoZ9MNO96eX1WUvLLFROWQkaeZKlqN1N4uYADiTX7iEOYoWhRVHdK7lhLX8D
    \\Uy5OH6zr3EEeEps8Uj5uBkeP3FgaqaVTdqjQVp4DQr4d1fJLkfEUN6mgwR6LoFDy
    \\AzjJ2+HdAgMBAAECggEAMzLX+a4LTRNZ0wkKQ6YRpnPC169P8kg5P/qa2e3D9Cy1
    \\b4V9ofp4PaRUo8Ris7No932OXb4C4UnzJI1fY08hufU2GCoi+HVU2TN/6NVjLH3K
    \\XPZZ6imomul3tWq1Ik7ysb6NcXGAmZn747z+c7WXuznYWPFaBdo0rAp/SqDGtl5U
    \\rtTJDtlr58X8QmV6Qv550a08sgX5E4lq+D9kOinJU7QetfOVcyANy009FM9FBaAL
    \\uQYDf1LxYFx/dickNGhv26fzRJFMpUoT/uICw2SpWJqLZv6xq3lcmg2AyVw4a2YW
    \\fjZSl2X/iuFljXDnahySrBKzUZ+X0BwPm0SkrmgvAQKBgQD5a3yia+EPtS3uZH7S
    \\Z3xsPR79y+4haO7g0Rz0IDFJeeT4QKH8MbKIV3Dv1lPW7U8nnjgmg989+1lNf6/t
    \\FCFfsA5cB8RK4xtLcghwe6nasuc6wXfv10VEvdub5k/PBHxYIaqibokAZ7m2vuCW
    \\zoSQVWHklQXccyOqzQ4hogFSOQKBgQDq2xGhcLIWfFRgY4lJL092fIh1G+XYTS+m
    \\jdO7iocMLNIHudqjZbPgKfAJyudGwstsr7PP+YbJVwEZf4MnoBd0XFauqro6153X
    \\O/5RWamxT1/vkesaY1Jiyzls1Zg8a0HMfbBbnZFwnwKqp+OJGvCp6rwVIt1PgiSq
    \\w9F6QyR8xQKBgAb44jsIGPp/bhFD7eejzO6Zpswhbz6v2D2gmtaYL8iGB8iIxf5u
    \\xTbaeuW5cA6KA7Rvz9IDzbHF3PE1qI1QCr7KBRy9etc9Ef5B6cp7Knxak+wojFnA
    \\AsexJvpsrb5zuaYdCtAPlvTT8XUSUOTmUP5X5KynHcrTzSNxJ/v4s2DBAoGAEGFl
    \\Mmhk03Kqg+qNWcBl/3KiJeDjQBnqF+jOescnsi6yG33YBQuD5z+lkVlIlkPh4lvC
    \\49+YihR6bCfbovjkieYi2Z3ozU/an3d8vnnNfyN1IoV/62BAD8ny4GdpbdVhSnz9
    \\vvYXfc5pZjO9iAOMA53url63JuOB4TM1OhzSv60CgYEA4jHyLYOjGeYlwEW5PlX9
    \\Y6SUIsWQ5iGoMwmKMNYDQ/Qyrz5ilYfLy/aIAN1Pb/6mMuY2UieqwzdbvFBv4T4+
    \\b9HftuAMgdVAsQ2/tZN5hF9ku0NTlZD82Ytt8G9CnsCzJK3zNKMBx8ZdHiqxdG7h
    \\Pp2jPVKtQgVGCE2Ngx54UQ8=
    \\-----END PRIVATE KEY-----
;

test "parsePem loads PKCS#1 and PKCS#8 equivalently and mintAppJwt verifies with std RSA" {
    var k1: RsaPrivateKey = .{};
    defer k1.deinit();
    try parsePem(TEST_RSA_PKCS1_PEM, &k1);
    try std.testing.expectEqual(@as(usize, 256), k1.modulusLen());
    try std.testing.expectEqual(@as(usize, 256), k1.privateExponent().len);

    var k8: RsaPrivateKey = .{};
    defer k8.deinit();
    try parsePem(TEST_RSA_PKCS8_PEM, &k8);
    try std.testing.expectEqualSlices(u8, k1.modulus(), k8.modulus());
    try std.testing.expectEqualSlices(u8, k1.publicExponent(), k8.publicExponent());
    try std.testing.expectEqualSlices(u8, k1.privateExponent(), k8.privateExponent());

    // Redaction check: both `{f}` and `{any}` must omit private exponent bytes.
    var fmt_buf: [8192]u8 = undefined;
    try std.testing.expectEqualStrings(
        "<redacted:rsa_private_key>",
        try std.fmt.bufPrint(&fmt_buf, "{f}", .{&k8}),
    );
    const any_rendered = try std.fmt.bufPrint(&fmt_buf, "{any}", .{k8});
    var d_prefix_buf: [64]u8 = undefined;
    const d_prefix = try std.fmt.bufPrint(&d_prefix_buf, "{d}, {d}, {d}, {d}", .{
        k8.privateExponent()[0],
        k8.privateExponent()[1],
        k8.privateExponent()[2],
        k8.privateExponent()[3],
    });
    try std.testing.expect(std.mem.indexOf(u8, any_rendered, d_prefix) == null);

    var jwt_buf: [MAX_JWT_LEN]u8 = undefined;
    const jwt = try mintAppJwt(&k8, "123456", 1700000000, 1700000540, &jwt_buf);

    var parts = std.mem.splitScalar(u8, jwt, '.');
    const hdr_b64 = parts.next() orelse return error.TestUnexpectedResult;
    const pay_b64 = parts.next() orelse return error.TestUnexpectedResult;
    const sig_b64 = parts.next() orelse return error.TestUnexpectedResult;
    try std.testing.expect(parts.next() == null);
    try std.testing.expectEqualStrings(JWT_RS256_HEADER_B64, hdr_b64);

    var pay_decoded: [192]u8 = undefined;
    const pay_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(pay_b64);
    try std.base64.url_safe_no_pad.Decoder.decode(pay_decoded[0..pay_len], pay_b64);
    try std.testing.expectEqualStrings(
        "{\"iat\":1700000000,\"exp\":1700000540,\"iss\":\"123456\"}",
        pay_decoded[0..pay_len],
    );

    var sig_bytes: [256]u8 = undefined;
    const sig_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(sig_b64);
    try std.testing.expectEqual(@as(usize, 256), sig_len);
    try std.base64.url_safe_no_pad.Decoder.decode(&sig_bytes, sig_b64);

    const signing_input = jwt[0 .. hdr_b64.len + 1 + pay_b64.len];
    const pub_key = try std.crypto.Certificate.rsa.PublicKey.fromBytes(
        k8.publicExponent(),
        k8.modulus(),
    );
    try std.crypto.Certificate.rsa.PKCS1v1_5Signature.verify(
        256,
        &sig_bytes,
        signing_input,
        pub_key,
        std.crypto.hash.sha2.Sha256,
    );

    // Corrupted private exponent must fail closed with KeyMismatch.
    k1.d.asMutSlice()[0] ^= 0x01;
    try std.testing.expectError(
        error.KeyMismatch,
        mintAppJwt(&k1, "123456", 1700000000, 1700000540, &jwt_buf),
    );

    k1.deinit();
    try std.testing.expect(wipe.isAllZero(k1.d.asSlice()));
    try std.testing.expect(wipe.isAllZero(&k1.n_buf));
}

test "parsePem rejects overlapping markers and sign/mint reject malformed key lengths" {
    var k: RsaPrivateKey = .{};
    defer k.deinit();
    try std.testing.expectError(
        error.InvalidPem,
        parsePem("-----BEGIN RSA PRIVATE KEY-----END RSA PRIVATE KEY-----", &k),
    );
    try std.testing.expectError(
        error.InvalidPem,
        parsePem("-----BEGIN PRIVATE KEY-----END PRIVATE KEY-----", &k),
    );

    // Malformed manually constructed key must fail closed at runtime.
    var bad: RsaPrivateKey = .{
        .loaded = true,
        .n_len = MAX_RSA_BYTES + 64,
        .e_len = 3,
        .d_len = 256,
    };
    var sig_buf: [MAX_RSA_BYTES]u8 = undefined;
    var jwt_buf: [MAX_JWT_LEN]u8 = undefined;
    try std.testing.expectError(error.InvalidKey, signPkcs1v15Sha256(&bad, "msg", &sig_buf));
    try std.testing.expectError(error.InvalidKey, mintAppJwt(&bad, "123", 1000, 1300, &jwt_buf));
}

test "mintAppJwt enforces TTL <= 600, valid timestamps, and valid app_id" {
    var k: RsaPrivateKey = .{};
    defer k.deinit();
    try parsePem(TEST_RSA_PKCS1_PEM, &k);

    var jwt_buf: [MAX_JWT_LEN]u8 = undefined;
    try std.testing.expectError(error.JwtTtlTooLong, mintAppJwt(&k, "123", 1000, 1601, &jwt_buf));
    try std.testing.expectError(error.InvalidTimestamp, mintAppJwt(&k, "123", 1000, 1000, &jwt_buf));
    try std.testing.expectError(error.InvalidTimestamp, mintAppJwt(&k, "123", 1000, 999, &jwt_buf));
    try std.testing.expectError(error.InvalidAppId, mintAppJwt(&k, "", 1000, 1300, &jwt_buf));
    try std.testing.expectError(error.InvalidAppId, mintAppJwt(&k, "123\"bad", 1000, 1300, &jwt_buf));
}

test "installation token path and JSON request fail closed on invalid, out-of-range, or duplicate repos" {
    var path_buf: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidInstallationId, formatInstallationTokenPath(0, &path_buf));
    try std.testing.expectEqualStrings(
        "/app/installations/987654/access_tokens",
        try formatInstallationTokenPath(987654, &path_buf),
    );

    var req: InstallationTokenRequest = .{ .installation_id = 987654 };
    try std.testing.expect(req.repoAt(0) == null);
    try std.testing.expect(req.repoAt(MAX_REPO_COUNT) == null);

    var json_buf: [512]u8 = undefined;
    try std.testing.expectError(
        error.EmptyRepositoryScope,
        formatInstallationTokenRequestJson(&req, &json_buf),
    );

    try std.testing.expectError(error.InvalidRepositoryName, req.addRepo(""));
    try std.testing.expectError(error.InvalidRepositoryName, req.addRepo(".."));
    try std.testing.expectError(error.InvalidRepositoryName, req.addRepo("owner/repo"));
    try std.testing.expectError(error.InvalidRepositoryName, req.addRepo("bad\"repo"));

    try req.addRepo("caisson");
    try std.testing.expectError(error.DuplicateRepository, req.addRepo("caisson"));
    try req.addRepo("sluice");

    const body = try formatInstallationTokenRequestJson(&req, &json_buf);
    try std.testing.expectEqualStrings(
        "{\"repositories\":[\"caisson\",\"sluice\"],\"permissions\":{\"contents\":\"write\",\"metadata\":\"read\"}}",
        body,
    );

    // Direct-initialized duplicates and out-of-range counts/lengths must fail closed.
    var dup_req: InstallationTokenRequest = .{ .installation_id = 987654, .repo_count = 2 };
    @memcpy(dup_req.repos[0][0..7], "caisson");
    dup_req.repo_lens[0] = 7;
    @memcpy(dup_req.repos[1][0..7], "caisson");
    dup_req.repo_lens[1] = 7;
    try std.testing.expectError(
        error.DuplicateRepository,
        formatInstallationTokenRequestJson(&dup_req, &json_buf),
    );

    var bad_count_req: InstallationTokenRequest = .{
        .installation_id = 987654,
        .repo_count = MAX_REPO_COUNT + 1,
    };
    try std.testing.expectError(
        error.TooManyRepositories,
        formatInstallationTokenRequestJson(&bad_count_req, &json_buf),
    );

    var bad_len_req: InstallationTokenRequest = .{ .installation_id = 987654, .repo_count = 1 };
    bad_len_req.repo_lens[0] = MAX_REPO_NAME_LEN + 1;
    try std.testing.expect(bad_len_req.repoAt(0) == null);
    try std.testing.expectError(
        error.InvalidRepositoryName,
        formatInstallationTokenRequestJson(&bad_len_req, &json_buf),
    );

    req.permissions = .{ .contents = .none, .metadata = .none };
    try std.testing.expectError(
        error.EmptyPermissions,
        formatInstallationTokenRequestJson(&req, &json_buf),
    );
}

test "parseRfc3339Utc and parseInstallationTokenResponseJson handle valid, stateless, and hostile inputs" {
    try std.testing.expectEqual(@as(u64, 0), try parseRfc3339Utc("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(u64, 1700000000), try parseRfc3339Utc("2023-11-14T22:13:20Z"));
    try std.testing.expectEqual(@as(u64, 1709208000), try parseRfc3339Utc("2024-02-29T12:00:00Z"));
    try std.testing.expectEqual(@as(u64, 1709208000), try parseRfc3339Utc("2024-02-29T12:00:00.123Z"));

    // Non-leap Feb 29, non-UTC offset, bad month must fail.
    try std.testing.expectError(error.InvalidTimestamp, parseRfc3339Utc("2023-02-29T12:00:00Z"));
    try std.testing.expectError(error.InvalidTimestamp, parseRfc3339Utc("2024-02-29T12:00:00+00:00"));
    try std.testing.expectError(error.InvalidTimestamp, parseRfc3339Utc("2024-13-01T00:00:00Z"));

    const sample_json =
        \\{
        \\  "token": "ghs_16C7e42F292c6912E7710c838347Ae178B4a",
        \\  "expires_at": "2026-12-09T02:00:00Z",
        \\  "permissions": { "contents": "write", "metadata": "read" },
        \\  "repository_selection": "selected",
        \\  "repositories": [
        \\    { "id": 1, "name": "caisson", "private": false, "score": 1.5e-2, "desc": "caf\u0041 \u00e9 é", "topics": ["zig", "security"] }
        \\  ]
        \\}
    ;

    var resp: InstallationTokenResponse = .{};
    defer resp.deinit();
    try parseInstallationTokenResponseJson(sample_json, &resp);
    try std.testing.expectEqualStrings("ghs_16C7e42F292c6912E7710c838347Ae178B4a", resp.token.slice());
    try std.testing.expectEqual(@as(u64, 1796781600), resp.expires_at_unix);

    // Stateless GitHub App installation token (> 512 bytes) must succeed.
    var long_tok: [600]u8 = @splat('a');
    @memcpy(long_tok[0..4], "ghs_");
    var long_json_buf: [1024]u8 = undefined;
    const long_json = try std.fmt.bufPrint(
        &long_json_buf,
        "{{\"token\":\"{s}\",\"expires_at\":\"2026-12-09T02:00:00Z\"}}",
        .{long_tok[0..]},
    );
    try parseInstallationTokenResponseJson(long_json, &resp);
    try std.testing.expectEqualStrings(&long_tok, resp.token.slice());

    // Hostile JSON: duplicate token, missing expires_at, trailing garbage, control char,
    // invalid UTF-8, malformed \u escape with '+', and malformed JSON numbers.
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"token\":\"ghs_b\",\"expires_at\":\"2026-12-09T02:00:00Z\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\"} trailing", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\\nb\",\"expires_at\":\"2026-12-09T02:00:00Z\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_\\u+041\",\"expires_at\":\"2026-12-09T02:00:00Z\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"x\":\"\\u+041\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"x\":\"\xff\"}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"extra\":1e}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"extra\":1.}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"extra\":01}", &resp),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        parseInstallationTokenResponseJson("{\"token\":\"ghs_a\",\"expires_at\":\"2026-12-09T02:00:00Z\",\"extra\":1+2}", &resp),
    );
}
