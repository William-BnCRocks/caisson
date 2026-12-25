const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const otp = @import("otp.zig");
const vault = @import("vault.zig");
const revocation = @import("revocation.zig");
const capsule = @import("capsule.zig");
const oauth = @import("oauth.zig");
const audit_log = @import("audit_log.zig");

pub const MAX_CLIENT_HEADERS: usize = 64;
pub const MAX_CONNECTION_TOKENS: usize = 16;
pub const MAX_POP_REPLAY_ENTRIES: usize = 128;
pub const MAX_INJECT_VALUE_LEN: usize = std.base64.standard.Encoder.calcSize(vault.MAX_SECRET_LEN) + 16;

pub const Error = capsule.Error || oauth.Error || audit_log.Error || otp.Error || error{
    InvalidUrl,
    InsecureScheme,
    SsrfBlocked,
    InvalidHeader,
    SmugglingDetected,
    TooManyHeaders,
    UnsupportedInjectMode,
    RedirectDenied,
    PortDenied,
    PopReplay,
};

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

/// Configurable dial-time SSRF protection policy (fail closed by default).
pub const SsrfPolicy = struct {
    block_private_ips: bool = true,
    allow_loopback: bool = false,
    allow_private_rfc1918: bool = false,
};

/// Configurable broker security policy for request injection and redirects.
pub const BrokerPolicy = struct {
    ssrf: SsrfPolicy = .{},
    require_https: bool = true,
    /// When false (default), only standard ports (443 for https, 80 for http) are permitted.
    allow_non_default_ports: bool = false,
    strip_auth_on_redirect: bool = true,
    allow_same_origin_redirect_with_auth: bool = false,
    max_pop_skew_secs: u64 = 60,
    oauth_skew_secs: u64 = 60,
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const PopProof = struct {
    timestamp_unix: u64,
    nonce: [capsule.POP_NONCE_LEN]u8,
    signature: [capsule.POP_SIG_LEN]u8,
};

pub const PopReplayEntry = struct {
    active: bool = false,
    capsule_digest: [32]u8 = @splat(0),
    nonce: [capsule.POP_NONCE_LEN]u8 = @splat(0),
    proof_timestamp_unix: u64 = 0,
    /// Last Unix second (inclusive) during which the proof remains valid.
    valid_until_unix: u64 = 0,
};

/// Fixed-capacity replay cache keyed by `(capsule_digest, nonce)`.
/// Retains each nonce strictly past `proof_timestamp_unix + max_pop_skew_secs`
/// and tracks `pruned_up_to_ts` so neither backward clock steps nor later
/// skew widening can admit a previously pruned proof.
/// Fails closed with `error.StoreFull` if full of unexpired nonces.
pub const PopReplayCache = struct {
    entries: [MAX_POP_REPLAY_ENTRIES]PopReplayEntry = @splat(.{}),
    has_pruned: bool = false,
    pruned_up_to_ts: u64 = 0,

    pub fn assertInvariants(self: *const PopReplayCache) void {
        for (&self.entries, 0..) |*slot, i| {
            if (!slot.active) continue;
            std.debug.assert(slot.valid_until_unix >= slot.proof_timestamp_unix);
            for (self.entries[i + 1 ..]) |*other| {
                if (!other.active) continue;
                const dup = std.mem.eql(u8, &slot.capsule_digest, &other.capsule_digest) and
                    std.mem.eql(u8, &slot.nonce, &other.nonce);
                std.debug.assert(!dup);
            }
        }
    }

    pub fn stateHash64(self: *const PopReplayCache) u64 {
        var h = std.hash.Wyhash.init(0xca15_5006_0001_0001);
        var buf8: [8]u8 = undefined;
        h.update(&.{@intFromBool(self.has_pruned)});
        std.mem.writeInt(u64, &buf8, self.pruned_up_to_ts, .little);
        h.update(&buf8);
        var active: u64 = 0;
        for (&self.entries) |*slot| {
            if (slot.active) active += 1;
        }
        std.mem.writeInt(u64, &buf8, active, .little);
        h.update(&buf8);
        for (&self.entries) |*slot| {
            if (!slot.active) continue;
            h.update(&slot.capsule_digest);
            h.update(&slot.nonce);
            std.mem.writeInt(u64, &buf8, slot.proof_timestamp_unix, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, slot.valid_until_unix, .little);
            h.update(&buf8);
        }
        return h.final();
    }

    pub fn pruneExpired(self: *PopReplayCache, now_unix: u64) usize {
        var pruned: usize = 0;
        for (&self.entries) |*slot| {
            if (slot.active and now_unix > slot.valid_until_unix) {
                if (!self.has_pruned or slot.proof_timestamp_unix > self.pruned_up_to_ts) {
                    self.pruned_up_to_ts = slot.proof_timestamp_unix;
                    self.has_pruned = true;
                }
                slot.* = .{};
                pruned += 1;
            }
        }
        return pruned;
    }

    pub fn check(
        self: *PopReplayCache,
        capsule_digest: *const [32]u8,
        nonce: *const [capsule.POP_NONCE_LEN]u8,
        proof_timestamp_unix: u64,
        now_unix: u64,
    ) Error!void {
        _ = self.pruneExpired(now_unix);
        if (self.has_pruned and proof_timestamp_unix <= self.pruned_up_to_ts) {
            return error.PopReplay;
        }
        for (&self.entries) |*slot| {
            if (slot.active and
                std.crypto.timing_safe.eql([32]u8, slot.capsule_digest, capsule_digest.*) and
                std.crypto.timing_safe.eql([capsule.POP_NONCE_LEN]u8, slot.nonce, nonce.*))
            {
                return error.PopReplay;
            }
        }
    }

    pub fn record(
        self: *PopReplayCache,
        capsule_digest: *const [32]u8,
        nonce: *const [capsule.POP_NONCE_LEN]u8,
        proof_timestamp_unix: u64,
        now_unix: u64,
        max_pop_skew_secs: u64,
    ) Error!void {
        try self.check(capsule_digest, nonce, proof_timestamp_unix, now_unix);
        const valid_until = std.math.add(u64, proof_timestamp_unix, max_pop_skew_secs) catch std.math.maxInt(u64);
        for (&self.entries) |*slot| {
            if (!slot.active) {
                slot.* = .{
                    .active = true,
                    .capsule_digest = capsule_digest.*,
                    .nonce = nonce.*,
                    .proof_timestamp_unix = proof_timestamp_unix,
                    .valid_until_unix = valid_until,
                };
                return;
            }
        }
        return error.StoreFull;
    }

    pub fn checkAndRecord(
        self: *PopReplayCache,
        capsule_digest: *const [32]u8,
        nonce: *const [capsule.POP_NONCE_LEN]u8,
        proof_timestamp_unix: u64,
        now_unix: u64,
        max_pop_skew_secs: u64,
    ) Error!void {
        return self.record(capsule_digest, nonce, proof_timestamp_unix, now_unix, max_pop_skew_secs);
    }

    pub const WIRE_MAGIC = "CPR1";
    pub const WIRE_VERSION: u8 = 1;
    pub const WIRE_HEADER_LEN: usize = 4 + 1 + 1 + 8 + 2;
    pub const WIRE_ENTRY_LEN: usize = 32 + capsule.POP_NONCE_LEN + 8 + 8;
    pub const WIRE_CHECKSUM_LEN: usize = 32;
    pub const MAX_WIRE_LEN: usize = WIRE_HEADER_LEN + MAX_POP_REPLAY_ENTRIES * WIRE_ENTRY_LEN + WIRE_CHECKSUM_LEN;

    /// Serializes active replay entries and the pruned high-water mark into `out`,
    /// followed by a BLAKE3-256 integrity checksum covering header and entries.
    pub fn encode(self: *const PopReplayCache, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;

        var count: usize = 0;
        for (&self.entries) |*slot| {
            if (slot.active) count += 1;
        }
        const body_len = WIRE_HEADER_LEN + count * WIRE_ENTRY_LEN;
        const total = body_len + WIRE_CHECKSUM_LEN;
        if (out.len < total) return error.OutputTooSmall;

        var pos: usize = 0;
        @memcpy(out[pos..][0..4], WIRE_MAGIC);
        pos += 4;
        out[pos] = WIRE_VERSION;
        pos += 1;
        out[pos] = if (self.has_pruned) 1 else 0;
        pos += 1;
        std.mem.writeInt(u64, out[pos..][0..8], self.pruned_up_to_ts, .little);
        pos += 8;
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(count), .little);
        pos += 2;

        for (&self.entries) |*slot| {
            if (!slot.active) continue;
            @memcpy(out[pos..][0..32], &slot.capsule_digest);
            pos += 32;
            @memcpy(out[pos..][0..capsule.POP_NONCE_LEN], &slot.nonce);
            pos += capsule.POP_NONCE_LEN;
            std.mem.writeInt(u64, out[pos..][0..8], slot.proof_timestamp_unix, .little);
            pos += 8;
            std.mem.writeInt(u64, out[pos..][0..8], slot.valid_until_unix, .little);
            pos += 8;
        }
        std.debug.assert(pos == body_len);

        var checksum: [WIRE_CHECKSUM_LEN]u8 = undefined;
        std.crypto.hash.Blake3.hash(out[0..body_len], &checksum, .{});
        @memcpy(out[body_len..][0..WIRE_CHECKSUM_LEN], &checksum);
        return out[0..total];
    }

    /// Decodes a persisted replay cache from `src` into `out` atomically.
    /// Leaves `out.*` untouched on error and fails closed on truncated,
    /// trailing, duplicate, or corrupted payloads.
    pub fn decode(src: []const u8, out: *PopReplayCache) Error!void {
        if (slicesOverlap(src, std.mem.asBytes(out))) return error.OverlappingBuffers;

        if (src.len < WIRE_HEADER_LEN + WIRE_CHECKSUM_LEN) return error.InvalidFormat;
        if (!std.mem.eql(u8, src[0..4], WIRE_MAGIC)) return error.InvalidFormat;
        if (src[4] != WIRE_VERSION) return error.InvalidFormat;
        if (src[5] > 1) return error.InvalidFormat;

        const has_pruned = src[5] == 1;
        const pruned_up_to_ts = std.mem.readInt(u64, src[6..14], .little);
        const count: usize = std.mem.readInt(u16, src[14..16], .little);
        if (count > MAX_POP_REPLAY_ENTRIES) return error.InvalidFormat;
        const body_len = WIRE_HEADER_LEN + count * WIRE_ENTRY_LEN;
        if (src.len != body_len + WIRE_CHECKSUM_LEN) return error.InvalidFormat;

        var expected_checksum: [WIRE_CHECKSUM_LEN]u8 = undefined;
        std.crypto.hash.Blake3.hash(src[0..body_len], &expected_checksum, .{});
        if (!std.crypto.timing_safe.eql([WIRE_CHECKSUM_LEN]u8, expected_checksum, src[body_len..][0..WIRE_CHECKSUM_LEN].*)) {
            return error.InvalidFormat;
        }

        var decoded: PopReplayCache = .{
            .has_pruned = has_pruned,
            .pruned_up_to_ts = pruned_up_to_ts,
        };

        var pos: usize = WIRE_HEADER_LEN;
        for (0..count) |i| {
            var entry: PopReplayEntry = .{ .active = true };
            @memcpy(&entry.capsule_digest, src[pos..][0..32]);
            pos += 32;
            @memcpy(&entry.nonce, src[pos..][0..capsule.POP_NONCE_LEN]);
            pos += capsule.POP_NONCE_LEN;
            entry.proof_timestamp_unix = std.mem.readInt(u64, src[pos..][0..8], .little);
            pos += 8;
            entry.valid_until_unix = std.mem.readInt(u64, src[pos..][0..8], .little);
            pos += 8;
            if (entry.valid_until_unix < entry.proof_timestamp_unix) return error.InvalidFormat;
            for (decoded.entries[0..i]) |*prev| {
                if (std.crypto.timing_safe.eql([32]u8, prev.capsule_digest, entry.capsule_digest) and
                    std.crypto.timing_safe.eql([capsule.POP_NONCE_LEN]u8, prev.nonce, entry.nonce))
                {
                    return error.InvalidFormat;
                }
            }
            decoded.entries[i] = entry;
        }

        out.* = decoded;
    }
};

pub const ParsedUrl = struct {
    is_https: bool = true,
    /// Unbracketed host (DNS name, IPv4 literal, or raw IPv6 literal without `[` / `]`).
    host: []const u8 = "",
    /// True if `host` is a bracketed IPv6 literal in the URI.
    is_ipv6_literal: bool = false,
    /// Parsed IP literal if `host` is an IPv4 or IPv6 address literal; null for DNS names.
    literal_ip: ?IpAddr = null,
    port: u16 = 443,
    /// Always starts with `/`.
    path: []const u8 = "/",
    /// Optional `?query` when the URL had an empty path before `?` (e.g. `https://a.example.com?x=1`).
    query: []const u8 = "",
};

pub const PlanAction = enum(u8) {
    forward_request = 1,
    needs_oauth_refresh = 2,
};

pub const RequestPlan = struct {
    action: PlanAction = .forward_request,
    is_https: bool = true,
    port: u16 = 443,
    /// Unbracketed dial host (DNS name or raw IP literal).
    dial_host: [capsule.MAX_HOST_LEN]u8 = @splat(0),
    dial_host_len: u8 = 0,
    /// TLS SNI hostname (empty for IPv4/IPv6 literals per RFC 6066 §3).
    sni_host: [capsule.MAX_HOST_LEN]u8 = @splat(0),
    sni_host_len: u8 = 0,
    wire_len: usize = 0,
    capsule_id: revocation.CapsuleId = @splat(0),
    capsule_digest: [32]u8 = @splat(0),
    has_rotated_lease: bool = false,

    pub fn dialHostSlice(self: *const RequestPlan) []const u8 {
        return self.dial_host[0..@min(@as(usize, self.dial_host_len), capsule.MAX_HOST_LEN)];
    }

    pub fn sniHostSlice(self: *const RequestPlan) []const u8 {
        return self.sni_host[0..@min(@as(usize, self.sni_host_len), capsule.MAX_HOST_LEN)];
    }
};

pub const RedirectDecision = struct {
    next_url: ParsedUrl,
    effective_method: []const u8,
    same_origin: bool,
    strip_auth: bool,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn isHttpTokenChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
}

fn isSafeHeaderValue(val: []const u8) bool {
    for (val) |ch| {
        if (ch == '\r' or ch == '\n' or ch == 0) return false;
        if ((ch < 0x20 and ch != '\t') or ch >= 0x7f) return false;
    }
    return true;
}

fn isValidBearerSecret(secret: []const u8) bool {
    if (secret.len == 0) return false;
    for (secret) |ch| {
        if (ch < 0x21 or ch >= 0x7f) return false;
    }
    return true;
}

fn isValidCustomSecret(secret: []const u8) bool {
    if (secret.len == 0) return false;
    for (secret) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
    }
    return true;
}

fn isValidContentLength(val: []const u8) bool {
    if (val.len == 0 or val.len > 20) return false;
    for (val) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    _ = std.fmt.parseInt(u64, val, 10) catch return false;
    return true;
}

/// Computes the canonical 32-byte BLAKE3 binding digest of a sealed capsule.
pub fn computeCapsuleDigest(capsule_bytes: []const u8, out_digest: *[32]u8) void {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("caisson-capsule-digest-v1\x00");
    hasher.update(capsule_bytes);
    hasher.final(out_digest);
}

/// Computes the broker v2 PoP digest binding `(capsule_id, method, scheme, host, port, path, query, timestamp, nonce)`.
pub fn computeBrokerPopDigest(
    capsule_id: *const revocation.CapsuleId,
    method: []const u8,
    is_https: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
    query: []const u8,
    timestamp_unix: u64,
    nonce: *const [capsule.POP_NONCE_LEN]u8,
    out_digest: *[32]u8,
) void {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("caisson-broker-pop-v2\x00");
    hasher.update(capsule_id);
    hasher.update("\x00");
    hasher.update(method);
    hasher.update("\x00");
    hasher.update(if (is_https) "https" else "http");
    hasher.update("\x00");
    hasher.update(host);
    hasher.update("\x00");
    var port_le: [2]u8 = undefined;
    std.mem.writeInt(u16, &port_le, port, .little);
    hasher.update(&port_le);
    hasher.update("\x00");
    hasher.update(path);
    hasher.update(query);
    hasher.update("\x00");
    var ts_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts_le, timestamp_unix, .little);
    hasher.update(&ts_le);
    hasher.update(nonce);
    hasher.final(out_digest);
}

/// Validates a resolved dial IP address against `SsrfPolicy` before opening a socket.
/// Automatically unwraps IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`),
/// and 6to4 (`2002::/16`) IPv6 encodings, and blocks site-local (`fec0::/10`),
/// Teredo (`2001::/32`), and deprecated IPv4-compatible (`::/96`) ranges.
pub fn validateDialIp(ip: IpAddr, policy: SsrfPolicy) Error!void {
    if (!policy.block_private_ips) return;
    switch (ip) {
        .v4 => |b| try validateIpv4(b, policy),
        .v6 => |b| try validateIpv6(b, policy),
    }
}

fn validateIpv4(b: [4]u8, policy: SsrfPolicy) Error!void {
    if (b[0] == 0) return error.SsrfBlocked;
    if (b[0] == 127) {
        if (!policy.allow_loopback) return error.SsrfBlocked;
        return;
    }
    if (b[0] == 10) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    if (b[0] == 172 and (b[1] & 0xf0) == 16) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    if (b[0] == 192 and b[1] == 168) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    if (b[0] == 169 and b[1] == 254) return error.SsrfBlocked;
    if (b[0] == 100 and (b[1] & 0xc0) == 64) return error.SsrfBlocked;
    if (b[0] == 192 and b[1] == 0 and (b[2] == 0 or b[2] == 2)) return error.SsrfBlocked;
    if (b[0] == 198 and (b[1] == 18 or b[1] == 19)) return error.SsrfBlocked;
    if ((b[0] == 198 and b[1] == 51 and b[2] == 100) or (b[0] == 203 and b[1] == 0 and b[2] == 113)) {
        return error.SsrfBlocked;
    }
    if (b[0] >= 224) return error.SsrfBlocked;
}

fn validateIpv6(b: [16]u8, policy: SsrfPolicy) Error!void {
    const all_zero_prefix12 = std.mem.eql(u8, b[0..12], &@as([12]u8, @splat(0)));
    // :: (unspecified)
    if (all_zero_prefix12 and b[12] == 0 and b[13] == 0 and b[14] == 0 and b[15] == 0) {
        return error.SsrfBlocked;
    }
    // ::1 (loopback)
    if (all_zero_prefix12 and b[12] == 0 and b[13] == 0 and b[14] == 0 and b[15] == 1) {
        if (!policy.allow_loopback) return error.SsrfBlocked;
        return;
    }
    // ::/96 (deprecated IPv4-compatible IPv6, e.g. ::169.254.169.254)
    if (all_zero_prefix12) return error.SsrfBlocked;
    // ::ffff:0:0/96 (IPv4-mapped IPv6) -> unwrap and validate IPv4
    if (std.mem.eql(u8, b[0..10], &@as([10]u8, @splat(0))) and b[10] == 0xff and b[11] == 0xff) {
        return validateIpv4(b[12..16].*, policy);
    }
    // 64:ff9b::/96 (NAT64 well-known prefix) -> unwrap and validate IPv4
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and
        std.mem.eql(u8, b[4..12], &@as([8]u8, @splat(0))))
    {
        return validateIpv4(b[12..16].*, policy);
    }
    // 64:ff9b:1::/48 (NAT64 local-use prefix)
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and b[4] == 0x00 and b[5] == 0x01) {
        return error.SsrfBlocked;
    }
    // 2002::/16 (6to4 transition) -> unwrap embedded IPv4 in bytes 2..6
    if (b[0] == 0x20 and b[1] == 0x02) {
        return validateIpv4(b[2..6].*, policy);
    }
    // 2001:0000::/32 (Teredo transition)
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and b[3] == 0x00) {
        return error.SsrfBlocked;
    }
    // fc00::/7 (Unique Local Address)
    if ((b[0] & 0xfe) == 0xfc) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    // fe80::/10 (link-local) and fec0::/10 (deprecated site-local)
    if (b[0] == 0xfe and ((b[1] & 0xc0) == 0x80 or (b[1] & 0xc0) == 0xc0)) {
        return error.SsrfBlocked;
    }
    // ff00::/8 (multicast)
    if (b[0] == 0xff) return error.SsrfBlocked;
    // 100::/64 (discard-only)
    if (b[0] == 0x01 and b[1] == 0x00 and std.mem.eql(u8, b[2..8], &@as([6]u8, @splat(0)))) {
        return error.SsrfBlocked;
    }
    // 2001:db8::/32 (documentation)
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x0d and b[3] == 0xb8) {
        return error.SsrfBlocked;
    }
}

fn parseIpv4Literal(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    var idx: usize = 0;
    while (it.next()) |part| {
        if (idx >= 4 or part.len == 0 or part.len > 3) return null;
        if (part.len > 1 and part[0] == '0') return null;
        for (part) |ch| {
            if (ch < '0' or ch > '9') return null;
        }
        const val = std.fmt.parseInt(u16, part, 10) catch return null;
        if (val > 255) return null;
        out[idx] = @intCast(val);
        idx += 1;
    }
    if (idx != 4) return null;
    return out;
}

fn parseHexGroup(s: []const u8) ?u16 {
    if (s.len == 0 or s.len > 4) return null;
    var val: u16 = 0;
    for (s) |ch| {
        const nib: u16 = switch (ch) {
            '0'...'9' => ch - '0',
            'a'...'f' => ch - 'a' + 10,
            'A'...'F' => ch - 'A' + 10,
            else => return null,
        };
        val = (val << 4) | nib;
    }
    return val;
}

fn parseIpv6Literal(s: []const u8) ?[16]u8 {
    if (s.len < 2 or s.len > 45) return null;
    var out: [16]u8 = @splat(0);
    const double_colon = std.mem.indexOf(u8, s, "::");
    if (double_colon) |dc| {
        if (std.mem.indexOf(u8, s[dc + 2 ..], "::") != null) return null;
    }

    var left_groups: [8]u16 = @splat(0);
    var left_n: usize = 0;
    var right_groups: [8]u16 = @splat(0);
    var right_n: usize = 0;

    const left_part = if (double_colon) |dc| s[0..dc] else s;
    const right_part = if (double_colon) |dc| s[dc + 2 ..] else "";

    if (left_part.len > 0) {
        var it = std.mem.splitScalar(u8, left_part, ':');
        while (it.next()) |seg| {
            if (std.mem.indexOfScalar(u8, seg, '.') != null) {
                if (double_colon != null or it.next() != null or left_n > 6) return null;
                const v4 = parseIpv4Literal(seg) orelse return null;
                left_groups[left_n] = (@as(u16, v4[0]) << 8) | v4[1];
                left_groups[left_n + 1] = (@as(u16, v4[2]) << 8) | v4[3];
                left_n += 2;
                break;
            }
            if (left_n >= 8) return null;
            left_groups[left_n] = parseHexGroup(seg) orelse return null;
            left_n += 1;
        }
    }

    if (right_part.len > 0) {
        var it = std.mem.splitScalar(u8, right_part, ':');
        while (it.next()) |seg| {
            if (std.mem.indexOfScalar(u8, seg, '.') != null) {
                if (it.next() != null or right_n > 6) return null;
                const v4 = parseIpv4Literal(seg) orelse return null;
                right_groups[right_n] = (@as(u16, v4[0]) << 8) | v4[1];
                right_groups[right_n + 1] = (@as(u16, v4[2]) << 8) | v4[3];
                right_n += 2;
                break;
            }
            if (right_n >= 8) return null;
            right_groups[right_n] = parseHexGroup(seg) orelse return null;
            right_n += 1;
        }
    }

    if (double_colon == null) {
        if (left_n != 8) return null;
        for (0..8) |i| {
            out[i * 2] = @intCast(left_groups[i] >> 8);
            out[i * 2 + 1] = @intCast(left_groups[i] & 0xff);
        }
        return out;
    }

    if (left_n + right_n >= 8) return null;
    for (0..left_n) |i| {
        out[i * 2] = @intCast(left_groups[i] >> 8);
        out[i * 2 + 1] = @intCast(left_groups[i] & 0xff);
    }
    const right_start = 8 - right_n;
    for (0..right_n) |i| {
        out[(right_start + i) * 2] = @intCast(right_groups[i] >> 8);
        out[(right_start + i) * 2 + 1] = @intCast(right_groups[i] & 0xff);
    }
    return out;
}

/// Strict zero-heap URL parser for absolute `https://` (or `http://` when permitted) targets.
/// Rejects userinfo (`@`), fragments (`#`), backslashes, whitespace, control bytes,
/// malformed ports (`+443`, `4_43`), and invalid bracketed IPv6 literals.
/// Normalizes empty-path queries (`https://api.example.com?a=1`) to `path = "/"`, `query = "?a=1"`.
pub fn parseUrl(raw_url: []const u8, require_https: bool) Error!ParsedUrl {
    if (raw_url.len == 0) return error.InvalidUrl;
    for (raw_url) |ch| {
        if (ch <= 0x20 or ch >= 0x7f or ch == '\\' or ch == '#') return error.InvalidUrl;
    }

    var is_https = true;
    var rest: []const u8 = undefined;
    if (raw_url.len >= 8 and std.ascii.eqlIgnoreCase(raw_url[0..8], "https://")) {
        is_https = true;
        rest = raw_url[8..];
    } else if (raw_url.len >= 7 and std.ascii.eqlIgnoreCase(raw_url[0..7], "http://")) {
        if (require_https) return error.InsecureScheme;
        is_https = false;
        rest = raw_url[7..];
    } else {
        return error.InvalidUrl;
    }

    const path_start = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
    const authority = rest[0..path_start];
    if (authority.len == 0) return error.InvalidUrl;
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return error.InvalidUrl;

    var host: []const u8 = authority;
    var is_ipv6_literal = false;
    var literal_ip: ?IpAddr = null;
    var port: u16 = if (is_https) 443 else 80;

    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl;
        const inner = authority[1..close];
        const v6 = parseIpv6Literal(inner) orelse return error.InvalidUrl;
        host = inner;
        is_ipv6_literal = true;
        literal_ip = .{ .v6 = v6 };
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':' or after.len == 1) return error.InvalidUrl;
            port = parseStrictPort(after[1..]) orelse return error.InvalidUrl;
        }
    } else {
        if (std.mem.indexOfScalar(u8, authority, '[') != null or std.mem.indexOfScalar(u8, authority, ']') != null) {
            return error.InvalidUrl;
        }
        if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
            host = authority[0..colon];
            const port_str = authority[colon + 1 ..];
            if (port_str.len == 0 or std.mem.indexOfScalar(u8, port_str, ':') != null) return error.InvalidUrl;
            port = parseStrictPort(port_str) orelse return error.InvalidUrl;
        }
        if (parseIpv4Literal(host)) |v4| {
            literal_ip = .{ .v4 = v4 };
        }
    }

    if (host.len == 0 or host.len > capsule.MAX_HOST_LEN) return error.InvalidUrl;
    if (!is_ipv6_literal) {
        if (host[0] == '.' or host[host.len - 1] == '.') return error.InvalidUrl;
        for (host) |ch| {
            if (ch == '*' or ch == '?' or ch == '@' or ch == ':') return error.InvalidUrl;
        }
    }

    var path: []const u8 = "/";
    var query: []const u8 = "";
    if (path_start < rest.len) {
        if (rest[path_start] == '?') {
            path = "/";
            query = rest[path_start..];
        } else {
            path = rest[path_start..];
            query = "";
        }
    }

    return .{
        .is_https = is_https,
        .host = host,
        .is_ipv6_literal = is_ipv6_literal,
        .literal_ip = literal_ip,
        .port = port,
        .path = path,
        .query = query,
    };
}

fn parseStrictPort(s: []const u8) ?u16 {
    if (s.len == 0 or s.len > 5) return null;
    if (s[0] == '0') return null;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return null;
    }
    const p = std.fmt.parseInt(u16, s, 10) catch return null;
    if (p == 0) return null;
    return p;
}

fn isHopByHopHeader(name: []const u8) bool {
    const hop_headers = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    };
    for (hop_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

fn isForbiddenInjectHeader(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "host") or
        std.ascii.eqlIgnoreCase(name, "content-length") or
        isHopByHopHeader(name);
}

fn collectConnectionTokens(
    client_headers: []const Header,
    out_tokens: *[MAX_CONNECTION_TOKENS][]const u8,
) Error!usize {
    var count: usize = 0;
    for (client_headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "connection")) continue;
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |raw_tok| {
            const tok = std.mem.trim(u8, raw_tok, " \t");
            if (tok.len == 0) continue;
            for (tok) |ch| {
                if (!isHttpTokenChar(ch)) return error.InvalidHeader;
            }
            if (std.ascii.eqlIgnoreCase(tok, "content-length") or
                std.ascii.eqlIgnoreCase(tok, "host") or
                std.ascii.eqlIgnoreCase(tok, "transfer-encoding"))
            {
                return error.SmugglingDetected;
            }
            if (count >= MAX_CONNECTION_TOKENS) return error.TooManyHeaders;
            out_tokens[count] = tok;
            count += 1;
        }
    }
    return count;
}

fn appendBytes(out: []u8, pos: *usize, src: []const u8) Error!void {
    if (pos.* + src.len > out.len) return error.OutputTooSmall;
    @memcpy(out[pos.*..][0..src.len], src);
    pos.* += src.len;
}

fn appendPort(out: []u8, pos: *usize, port: u16) Error!void {
    var digits: [5]u8 = undefined;
    var n: u16 = port;
    var i: usize = digits.len;
    while (n > 0) {
        i -= 1;
        digits[i] = @intCast('0' + (n % 10));
        n /= 10;
    }
    try appendBytes(out, pos, digits[i..]);
}

fn checkTargetSsrf(parsed: ParsedUrl, resolved_ips: []const IpAddr, policy: SsrfPolicy) Error!void {
    if (!policy.block_private_ips) return;
    if (parsed.literal_ip) |lit_ip| {
        try validateDialIp(lit_ip, policy);
    }
    if (resolved_ips.len == 0) {
        if (parsed.literal_ip == null) return error.SsrfBlocked;
        return;
    }
    for (resolved_ips) |ip| {
        try validateDialIp(ip, policy);
    }
}

fn checkPortAllowed(parsed: ParsedUrl, policy: BrokerPolicy) Error!void {
    const default_port: u16 = if (parsed.is_https) 443 else 80;
    if (!policy.allow_non_default_ports and parsed.port != default_port) {
        return error.PortDenied;
    }
}

/// Zero-IPC sans-IO HTTP/OAuth/TOTP credential injection engine.
///
/// 1. Validates buffer non-overlap across all inputs/stores/outputs and wipes reusable outputs up front.
/// 2. Parses `target_url`, enforces `policy.ssrf` on literal and `resolved_ips`, and enforces port policy.
/// 3. Unseals `capsule_bytes` with pre-unseal `RevocationStore` checks.
/// 4. Verifies optional Ed25519 PoP (bound to scheme, host, port, path, query, timestamp, nonce) with replay tracking.
/// 5. Evaluates method/host/path caveats, blocks HTTP smuggling, overwrites auth headers, and injects credentials
///    using capsule-digest-bound OAuth cache/lease lookups.
/// 6. Records a secret-blind `AuditEvent` on both allow and deny paths.
pub fn prepareAuthorizedRequest(
    capsule_bytes: []const u8,
    revocations: *const revocation.RevocationStore,
    access_cache: *const oauth.AccessTokenCache,
    lease_store: *const oauth.RefreshLeaseStore,
    pop_replay: *PopReplayCache,
    sk_broker: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: BrokerPolicy,
    now_unix: u64,
    method: []const u8,
    target_url: []const u8,
    resolved_ips: []const IpAddr,
    client_headers: []const Header,
    pop: ?PopProof,
    out_wire: []u8,
    out_audit: *audit_log.AuditEvent,
    out_plan: *RequestPlan,
) Error![]u8 {
    const outs = [_][]const u8{
        out_wire,
        std.mem.asBytes(out_audit),
        std.mem.asBytes(out_plan),
        std.mem.asBytes(pop_replay),
    };
    const ins = [_][]const u8{
        capsule_bytes,
        std.mem.asBytes(revocations),
        std.mem.asBytes(access_cache),
        std.mem.asBytes(lease_store),
        sk_broker.asSlice(),
        method,
        target_url,
        std.mem.sliceAsBytes(resolved_ips),
        std.mem.sliceAsBytes(client_headers),
    };

    for (outs, 0..) |o, i| {
        for (outs[i + 1 ..]) |o2| {
            if (slicesOverlap(o, o2)) return error.OverlappingBuffers;
        }
        for (ins) |inp| {
            if (slicesOverlap(o, inp)) return error.OverlappingBuffers;
        }
    }
    for (client_headers) |h| {
        for (outs) |o| {
            if (slicesOverlap(h.name, o) or slicesOverlap(h.value, o)) {
                return error.OverlappingBuffers;
            }
        }
    }

    // Reset and wipe all reusable outputs immediately after overlap verification.
    out_audit.* = .{ .timestamp_unix = now_unix, .decision = .deny_invalid };
    out_plan.* = .{};
    wipe.slice(out_wire);
    errdefer wipe.slice(out_wire);

    if (client_headers.len > MAX_CLIENT_HEADERS) return error.TooManyHeaders;

    const parsed = try parseUrl(target_url, policy.require_https);
    try out_audit.setMethod(method);
    try out_audit.setHost(parsed.host);
    try out_audit.setPath(parsed.path);

    checkTargetSsrf(parsed, resolved_ips, policy.ssrf) catch |err| {
        out_audit.decision = .deny_ssrf;
        return err;
    };
    checkPortAllowed(parsed, policy) catch |err| {
        out_audit.decision = .deny_host;
        return err;
    };

    var capsule_digest: [32]u8 = undefined;
    computeCapsuleDigest(capsule_bytes, &capsule_digest);

    var hdr: capsule.CapsuleHeader = .{};
    var payload: capsule.ActionPayload = .{};
    defer payload.deinit();

    capsule.unsealCheckedXWing(capsule_bytes, revocations, now_unix, sk_broker, &hdr, &payload) catch |err| {
        out_audit.capsule_id = hdr.capsule_id;
        out_audit.epoch = hdr.epoch;
        if (hdr.runnerIdSlice().len > 0) out_audit.setRunnerId(hdr.runnerIdSlice()) catch {};
        out_audit.decision = switch (err) {
            error.Revoked => .deny_revoked,
            error.Expired => .deny_expired,
            else => .deny_invalid,
        };
        return err;
    };

    out_audit.capsule_id = hdr.capsule_id;
    out_audit.epoch = hdr.epoch;
    try out_audit.setRunnerId(hdr.runnerIdSlice());

    if (payload.require_pop) {
        const proof = pop orelse {
            out_audit.decision = .deny_pop;
            return error.PopRequired;
        };
        const delta = if (now_unix >= proof.timestamp_unix)
            now_unix - proof.timestamp_unix
        else
            proof.timestamp_unix - now_unix;
        if (delta > policy.max_pop_skew_secs) {
            out_audit.decision = .deny_pop;
            return error.InvalidPop;
        }
        var msg_hash: [32]u8 = undefined;
        computeBrokerPopDigest(
            &hdr.capsule_id,
            method,
            parsed.is_https,
            parsed.host,
            parsed.port,
            parsed.path,
            parsed.query,
            proof.timestamp_unix,
            &proof.nonce,
            &msg_hash,
        );
        const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(payload.pop_ed25519_pk) catch {
            out_audit.decision = .deny_pop;
            return error.InvalidPop;
        };
        const sig = std.crypto.sign.Ed25519.Signature.fromBytes(proof.signature);
        sig.verify(&msg_hash, pk) catch {
            out_audit.decision = .deny_pop;
            return error.InvalidPop;
        };
        pop_replay.check(&capsule_digest, &proof.nonce, proof.timestamp_unix, now_unix) catch |err| {
            out_audit.decision = .deny_pop;
            return err;
        };
    }

    payload.evaluateRequest(method, parsed.host, parsed.path) catch |err| {
        out_audit.decision = switch (err) {
            error.MethodDenied => .deny_method,
            error.HostDenied => .deny_host,
            error.PathDenied => .deny_path,
            else => .deny_invalid,
        };
        return err;
    };

    // Validate client headers & block request smuggling before injecting secrets.
    var conn_tokens: [MAX_CONNECTION_TOKENS][]const u8 = undefined;
    const conn_n = try collectConnectionTokens(client_headers, &conn_tokens);
    var seen_content_length = false;
    for (client_headers) |h| {
        if (h.name.len == 0) return error.InvalidHeader;
        for (h.name) |ch| {
            if (!isHttpTokenChar(ch)) return error.InvalidHeader;
        }
        if (!isSafeHeaderValue(h.value)) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) {
            return error.SmugglingDetected;
        }
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            if (seen_content_length or !isValidContentLength(h.value)) return error.SmugglingDetected;
            seen_content_length = true;
        }
    }

    // Resolve credential to inject based on capsule inject_mode.
    var inj_name: []const u8 = "Authorization";
    var inj_val_buf: [MAX_INJECT_VALUE_LEN]u8 = @splat(0);
    defer wipe.array(inj_val_buf.len, &inj_val_buf);
    var inj_val: []const u8 = "";

    switch (payload.inject_mode) {
        .bearer_header => {
            const sec = payload.secret.slice();
            if (!isValidBearerSecret(sec)) return error.InvalidToken;
            if ("Bearer ".len + sec.len > inj_val_buf.len) return error.OutputTooSmall;
            @memcpy(inj_val_buf[0.."Bearer ".len], "Bearer ");
            @memcpy(inj_val_buf["Bearer ".len..][0..sec.len], sec);
            inj_val = inj_val_buf[0 .. "Bearer ".len + sec.len];
        },
        .basic_auth => {
            const sec = payload.secret.slice();
            if (sec.len == 0) return error.InvalidToken;
            const b64_len = std.base64.standard.Encoder.calcSize(sec.len);
            if ("Basic ".len + b64_len > inj_val_buf.len) return error.OutputTooSmall;
            @memcpy(inj_val_buf[0.."Basic ".len], "Basic ");
            const enc = std.base64.standard.Encoder.encode(inj_val_buf["Basic ".len..][0..b64_len], sec);
            inj_val = inj_val_buf[0 .. "Basic ".len + enc.len];
        },
        .custom_header => {
            const hname = payload.headerNameSlice();
            if (hname.len == 0) return error.InvalidCapsule;
            if (isForbiddenInjectHeader(hname)) return error.InvalidHeader;
            const sec = payload.secret.slice();
            if (!isValidCustomSecret(sec) or sec.len > inj_val_buf.len) return error.InvalidToken;
            inj_name = hname;
            @memcpy(inj_val_buf[0..sec.len], sec);
            inj_val = inj_val_buf[0..sec.len];
        },
        .oauth_refresh => {
            if (access_cache.getValidBound(&hdr.capsule_id, &capsule_digest, now_unix, policy.oauth_skew_secs)) |tok| {
                if (!isValidBearerSecret(tok)) return error.InvalidToken;
                if ("Bearer ".len + tok.len > inj_val_buf.len) return error.OutputTooSmall;
                @memcpy(inj_val_buf[0.."Bearer ".len], "Bearer ");
                @memcpy(inj_val_buf["Bearer ".len..][0..tok.len], tok);
                inj_val = inj_val_buf[0 .. "Bearer ".len + tok.len];
            } else {
                const has_lease = lease_store.getBound(&hdr.capsule_id, &capsule_digest) != null;
                const has_capsule_rt = isValidBearerSecret(payload.secret.slice());
                if (!has_lease and !has_capsule_rt) {
                    out_audit.decision = .deny_invalid;
                    return error.InvalidToken;
                }
                out_audit.decision = .allow;
                out_plan.action = .needs_oauth_refresh;
                out_plan.is_https = parsed.is_https;
                out_plan.port = parsed.port;
                out_plan.capsule_id = hdr.capsule_id;
                out_plan.capsule_digest = capsule_digest;
                out_plan.has_rotated_lease = has_lease;
                @memcpy(out_plan.dial_host[0..parsed.host.len], parsed.host);
                out_plan.dial_host_len = @intCast(parsed.host.len);
                if (parsed.literal_ip == null) {
                    @memcpy(out_plan.sni_host[0..parsed.host.len], parsed.host);
                    out_plan.sni_host_len = @intCast(parsed.host.len);
                }
                out_plan.wire_len = 0;
                return out_wire[0..0];
            }
        },
        .totp_inject => {
            const hname = if (payload.headerNameSlice().len > 0) payload.headerNameSlice() else "X-OTP-Code";
            if (isForbiddenInjectHeader(hname)) return error.InvalidHeader;
            var cfg: otp.Config = .{};
            defer cfg.deinit();
            try otp.parseUri(payload.secret.slice(), &cfg);
            if (cfg.kind != .totp) return error.UnsupportedKind;
            const code = try otp.totp(cfg.algorithm, cfg.secret.slice(), now_unix, cfg.period, cfg.digits);
            const formatted = try otp.formatCode(code, cfg.digits, inj_val_buf[0..8]);
            inj_name = hname;
            inj_val = formatted;
        },
        .totp_code => return error.UnsupportedInjectMode,
    }

    if (isForbiddenInjectHeader(inj_name)) return error.InvalidHeader;

    // Serialize sanitized HTTP/1.1 request head with URL-derived Host and overwritten auth header.
    var pos: usize = 0;
    try appendBytes(out_wire, &pos, method);
    try appendBytes(out_wire, &pos, " ");
    try appendBytes(out_wire, &pos, parsed.path);
    try appendBytes(out_wire, &pos, parsed.query);
    try appendBytes(out_wire, &pos, " HTTP/1.1\r\nHost: ");
    if (parsed.is_ipv6_literal) {
        try appendBytes(out_wire, &pos, "[");
        try appendBytes(out_wire, &pos, parsed.host);
        try appendBytes(out_wire, &pos, "]");
    } else {
        try appendBytes(out_wire, &pos, parsed.host);
    }
    const default_port: u16 = if (parsed.is_https) 443 else 80;
    if (parsed.port != default_port) {
        try appendBytes(out_wire, &pos, ":");
        try appendPort(out_wire, &pos, parsed.port);
    }
    try appendBytes(out_wire, &pos, "\r\n");

    for (client_headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "host")) continue;
        if (std.ascii.eqlIgnoreCase(h.name, inj_name)) continue;
        if (isHopByHopHeader(h.name)) continue;

        var listed_in_connection = false;
        for (conn_tokens[0..conn_n]) |tok| {
            if (std.ascii.eqlIgnoreCase(h.name, tok)) {
                listed_in_connection = true;
                break;
            }
        }
        if (listed_in_connection) continue;

        try appendBytes(out_wire, &pos, h.name);
        try appendBytes(out_wire, &pos, ": ");
        try appendBytes(out_wire, &pos, h.value);
        try appendBytes(out_wire, &pos, "\r\n");
    }

    try appendBytes(out_wire, &pos, inj_name);
    try appendBytes(out_wire, &pos, ": ");
    try appendBytes(out_wire, &pos, inj_val);
    try appendBytes(out_wire, &pos, "\r\n\r\n");

    // Commit PoP nonce only when a request is actually forwarded so
    // `.needs_oauth_refresh` and pre-forwarding errors (e.g. `OutputTooSmall`)
    // do not consume the proof before the caller can retry.
    if (payload.require_pop) {
        const proof = pop.?;
        pop_replay.record(&capsule_digest, &proof.nonce, proof.timestamp_unix, now_unix, policy.max_pop_skew_secs) catch |err| {
            out_audit.decision = .deny_pop;
            return err;
        };
    }

    out_audit.decision = .allow;
    out_plan.action = .forward_request;
    out_plan.is_https = parsed.is_https;
    out_plan.port = parsed.port;
    out_plan.capsule_id = hdr.capsule_id;
    out_plan.capsule_digest = capsule_digest;
    @memcpy(out_plan.dial_host[0..parsed.host.len], parsed.host);
    out_plan.dial_host_len = @intCast(parsed.host.len);
    if (parsed.literal_ip == null) {
        @memcpy(out_plan.sni_host[0..parsed.host.len], parsed.host);
        out_plan.sni_host_len = @intCast(parsed.host.len);
    }
    out_plan.wire_len = pos;
    return out_wire[0..pos];
}

/// Evaluates an upstream HTTP redirect (`Location`) against the capsule's caveats,
/// `policy.ssrf` (on literal and `resolved_ips`), port policy, and redirect status
/// (preserving `original_method` for 307/308 and switching to `GET` for 301/302/303).
/// Always strips credentials on cross-origin hops and by default on every redirect hop.
pub fn evaluateRedirectHop(
    current: ParsedUrl,
    redirect_status: u16,
    original_method: []const u8,
    location_header: []const u8,
    resolved_ips: []const IpAddr,
    payload: *const capsule.ActionPayload,
    policy: BrokerPolicy,
) Error!RedirectDecision {
    const effective_method = switch (redirect_status) {
        307, 308 => original_method,
        301, 302, 303 => "GET",
        else => return error.RedirectDenied,
    };
    const next = parseUrl(location_header, policy.require_https) catch return error.RedirectDenied;
    checkTargetSsrf(next, resolved_ips, policy.ssrf) catch return error.SsrfBlocked;
    checkPortAllowed(next, policy) catch return error.RedirectDenied;
    payload.evaluateRequest(effective_method, next.host, next.path) catch return error.RedirectDenied;

    const same_origin = (current.is_https == next.is_https) and
        (current.port == next.port) and
        std.ascii.eqlIgnoreCase(current.host, next.host);

    const strip_auth = !same_origin or (policy.strip_auth_on_redirect and !policy.allow_same_origin_redirect_with_auth);
    return .{
        .next_url = next,
        .effective_method = effective_method,
        .same_origin = same_origin,
        .strip_auth = strip_auth,
    };
}

test "validateDialIp blocks private, metadata, loopback, IPv4-mapped, 6to4, Teredo, site-local, and IPv4-compat IPv6" {
    const strict: SsrfPolicy = .{};
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 169, 254, 169, 254 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 127, 0, 0, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 10, 0, 0, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 172, 16, 5, 4 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 192, 168, 1, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 100, 64, 0, 1 } }, strict));

    // IPv4-mapped, loopback, site-local fec0::1, IPv4-compat ::169.254.169.254, 6to4 2002:a9fe:a9fe::, Teredo 2001::1
    const v6_meta = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_meta }, strict));
    const v6_loop = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_loop }, strict));
    const v6_sitelocal = [16]u8{ 0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_sitelocal }, strict));
    const v6_compat = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_compat }, strict));
    const v6_6to4_meta = [16]u8{ 0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_6to4_meta }, strict));
    const v6_teredo = [16]u8{ 0x20, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_teredo }, strict));

    // Public IPv4 & IPv6 allowed
    try validateDialIp(.{ .v4 = .{ 142, 250, 190, 78 } }, strict);
    const v6_pub = [16]u8{ 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    try validateDialIp(.{ .v6 = v6_pub }, strict);

    // Configurable opt-in
    try validateDialIp(.{ .v4 = .{ 127, 0, 0, 1 } }, .{ .allow_loopback = true });
    try validateDialIp(.{ .v4 = .{ 192, 168, 1, 10 } }, .{ .allow_private_rfc1918 = true });
}

test "broker sans-IO injection enforces SSRF, ports, PoP replay, capsule-bound OAuth, framing guards, and 307/308 redirects" {
    const bundle = @import("bundle.zig");
    const stanza = @import("stanza.zig");
    const stream = @import("stream.zig");

    const pub_ips = [_]IpAddr{.{ .v4 = .{ 142, 250, 190, 78 } }};
    const meta_ips = [_]IpAddr{.{ .v4 = .{ 169, 254, 169, 254 } }};

    // URL parsing hardening
    try std.testing.expectError(error.InvalidUrl, parseUrl("https://[]/v1", true));
    try std.testing.expectError(error.InvalidUrl, parseUrl("https://api.example.com:+443/v1", true));
    try std.testing.expectError(error.InvalidUrl, parseUrl("https://api.example.com:4_43/v1", true));
    const empty_path_q = try parseUrl("https://api.example.com?a=1", true);
    try std.testing.expectEqualStrings("/", empty_path_q.path);
    try std.testing.expectEqualStrings("?a=1", empty_path_q.query);
    const v6_url = try parseUrl("https://[2606:4700::1111]/v1", true);
    try std.testing.expect(v6_url.is_ipv6_literal);
    try std.testing.expectEqualStrings("2606:4700::1111", v6_url.host);

    var sk_broker: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_broker.deinit();
    sk_broker.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x33)));
    var pk_broker: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_broker, &pk_broker);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk_broker }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x44)));
    const nonce_stream: [stream.NONCE_LEN]u8 = @splat(0x55);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x66)));

    const pop_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x88)) catch unreachable;

    var hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0xcc), .epoch = 1 };
    try hdr.setRunnerId("runner-api-01");
    try hdr.addTag("api");

    var payload: capsule.ActionPayload = .{
        .issued_at = 1_700_000_000,
        .expires_at = 0,
        .require_pop = true,
        .pop_ed25519_pk = pop_kp.public_key.toBytes(),
        .method_mask = .{ .get = true, .post = true },
        .inject_mode = .bearer_header,
    };
    defer payload.deinit();
    try payload.addAllowedHost("api.example.com");
    try payload.addAllowedPath("/v1/items");
    try payload.secret.set("live_secret_token_xyz");

    var cap_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const cap_bytes = try capsule.sealCapsuleDeterministic(&hdr, &payload, &recipients, &file_key, &nonce_stream, &seeds, &cap_wire);

    var rev: revocation.RevocationStore = .{};
    var access_cache: oauth.AccessTokenCache = .{};
    defer access_cache.deinit();
    var lease_store: oauth.RefreshLeaseStore = .{};
    defer lease_store.deinit();
    var pop_replay: PopReplayCache = .{};

    const pop_nonce: [capsule.POP_NONCE_LEN]u8 = @splat(0x77);
    var pop_digest: [32]u8 = undefined;
    computeBrokerPopDigest(&hdr.capsule_id, "GET", true, "api.example.com", 443, "/v1/items/42?token=QUERY_SECRET", "", 1_700_001_000, &pop_nonce, &pop_digest);
    const sig = try pop_kp.sign(&pop_digest, null);
    const proof: PopProof = .{ .timestamp_unix = 1_700_001_000, .nonce = pop_nonce, .signature = sig.toBytes() };

    const client_headers = [_]Header{
        .{ .name = "Host", .value = "spoofed.evil.com" },
        .{ .name = "Authorization", .value = "Bearer attacker_override" },
        .{ .name = "Connection", .value = "keep-alive, X-Hop-Secret" },
        .{ .name = "X-Hop-Secret", .value = "drop-me" },
        .{ .name = "Accept", .value = "application/json" },
    };

    var out_wire: [2048]u8 = @splat(0);
    defer wipe.array(out_wire.len, &out_wire);
    var audit_ev: audit_log.AuditEvent = .{};
    var plan: RequestPlan = .{};

    const req = try prepareAuthorizedRequest(
        cap_bytes,
        &rev,
        &access_cache,
        &lease_store,
        &pop_replay,
        &sk_broker,
        .{},
        1_700_001_000,
        "GET",
        "https://api.example.com/v1/items/42?token=QUERY_SECRET",
        &pub_ips,
        &client_headers,
        proof,
        &out_wire,
        &audit_ev,
        &plan,
    );

    try std.testing.expectEqual(PlanAction.forward_request, plan.action);
    try std.testing.expectEqualStrings("api.example.com", plan.sniHostSlice());
    try std.testing.expect(std.mem.indexOf(u8, req, "Host: api.example.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Authorization: Bearer live_secret_token_xyz\r\n") != null);
    try std.testing.expectEqual(audit_log.Decision.allow, audit_ev.decision);
    try std.testing.expectEqualStrings("/v1/items/42", audit_ev.pathSlice());

    // Replaying the same PoP nonce fails closed with PopReplay and wipes out_wire
    try std.testing.expectError(
        error.PopReplay,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_001, "GET", "https://api.example.com/v1/items/42?token=QUERY_SECRET", &pub_ips, &client_headers, proof, &out_wire, &audit_ev, &plan),
    );
    try std.testing.expectEqual(audit_log.Decision.deny_pop, audit_ev.decision);
    try std.testing.expectEqual(@as(u8, 0), out_wire[0]);

    // SSRF enforcement at prepareAuthorizedRequest produces deny_ssrf
    try std.testing.expectError(
        error.SsrfBlocked,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "GET", "https://api.example.com/v1/items/42", &meta_ips, &.{}, proof, &out_wire, &audit_ev, &plan),
    );
    try std.testing.expectEqual(audit_log.Decision.deny_ssrf, audit_ev.decision);

    // Non-default port denied by default
    try std.testing.expectError(
        error.PortDenied,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "GET", "https://api.example.com:8443/v1/items/42", &pub_ips, &.{}, proof, &out_wire, &audit_ev, &plan),
    );

    // Smuggling via Connection: Content-Length or malformed Content-Length fails closed
    const bad_conn = [_]Header{
        .{ .name = "Connection", .value = "Content-Length" },
        .{ .name = "Content-Length", .value = "10" },
    };
    var no_pop_pay = payload;
    no_pop_pay.require_pop = false;
    var no_pop_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const no_pop_cap = try capsule.sealCapsuleDeterministic(&hdr, &no_pop_pay, &recipients, &file_key, &nonce_stream, &seeds, &no_pop_wire);
    try std.testing.expectError(
        error.SmugglingDetected,
        prepareAuthorizedRequest(no_pop_cap, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "POST", "https://api.example.com/v1/items/42", &pub_ips, &bad_conn, null, &out_wire, &audit_ev, &plan),
    );
    const bad_cl = [_]Header{.{ .name = "Content-Length", .value = "10, 20" }};
    try std.testing.expectError(
        error.SmugglingDetected,
        prepareAuthorizedRequest(no_pop_cap, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "POST", "https://api.example.com/v1/items/42", &pub_ips, &bad_cl, null, &out_wire, &audit_ev, &plan),
    );

    // Custom header injection cannot emit Host or framing headers
    var bad_hdr_pay: capsule.ActionPayload = .{
        .issued_at = 1_700_000_000,
        .method_mask = .read_only,
        .inject_mode = .custom_header,
    };
    defer bad_hdr_pay.deinit();
    try bad_hdr_pay.setHeaderName("Host");
    try bad_hdr_pay.addAllowedHost("api.example.com");
    try bad_hdr_pay.addAllowedPath("/v1/items");
    try bad_hdr_pay.secret.set("evil.example.com");
    var bad_hdr_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const bad_hdr_cap = try capsule.sealCapsuleDeterministic(&hdr, &bad_hdr_pay, &recipients, &file_key, &nonce_stream, &seeds, &bad_hdr_wire);
    try std.testing.expectError(
        error.InvalidHeader,
        prepareAuthorizedRequest(bad_hdr_cap, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "GET", "https://api.example.com/v1/items", &pub_ips, &.{}, null, &out_wire, &audit_ev, &plan),
    );

    // 307 redirect preserves POST method; cross-host and SSRF redirects denied
    const cur = try parseUrl("https://api.example.com/v1/items/42", true);
    const r307 = try evaluateRedirectHop(cur, 307, "POST", "https://api.example.com/v1/items/99", &pub_ips, &payload, .{});
    try std.testing.expectEqualStrings("POST", r307.effective_method);
    try std.testing.expect(r307.same_origin);
    try std.testing.expect(r307.strip_auth);
    try std.testing.expectError(error.SsrfBlocked, evaluateRedirectHop(cur, 302, "GET", "https://api.example.com/v1/items/99", &meta_ips, &payload, .{}));

    // OAuth capsule isolation: second capsule with same capsule_id cannot steal first capsule's cached token
    var oauth_pay1: capsule.ActionPayload = .{ .issued_at = 1_700_000_000, .method_mask = .read_only, .inject_mode = .oauth_refresh };
    defer oauth_pay1.deinit();
    try oauth_pay1.addAllowedHost("api.example.com");
    try oauth_pay1.addAllowedPath("/v1/items");
    try oauth_pay1.secret.set("rt_cap1");
    var cap1_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const cap1 = try capsule.sealCapsuleDeterministic(&hdr, &oauth_pay1, &recipients, &file_key, &nonce_stream, &seeds, &cap1_wire);
    var cap1_digest: [32]u8 = undefined;
    computeCapsuleDigest(cap1, &cap1_digest);
    try access_cache.putBound(&hdr, &cap1_digest, "ya29.cap1_token", 1_700_005_000, 1_700_000_000);
    // Positive check: cap1 forwards its own bound token
    const cap1_req = try prepareAuthorizedRequest(cap1, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "GET", "https://api.example.com/v1/items", &pub_ips, &.{}, null, &out_wire, &audit_ev, &plan);
    try std.testing.expect(std.mem.indexOf(u8, cap1_req, "Authorization: Bearer ya29.cap1_token\r\n") != null);

    var oauth_pay2: capsule.ActionPayload = .{ .issued_at = 1_700_000_001, .method_mask = .read_only, .inject_mode = .oauth_refresh };
    defer oauth_pay2.deinit();
    try oauth_pay2.addAllowedHost("api.example.com");
    try oauth_pay2.addAllowedPath("/v1/items");
    // Empty refresh token in cap2 + cache miss -> must fail closed with InvalidToken instead of stealing cap1's token!
    var cap2_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const cap2 = try capsule.sealCapsuleDeterministic(&hdr, &oauth_pay2, &recipients, &file_key, &nonce_stream, &seeds, &cap2_wire);
    try std.testing.expectError(
        error.InvalidToken,
        prepareAuthorizedRequest(cap2, &rev, &access_cache, &lease_store, &pop_replay, &sk_broker, .{}, 1_700_001_002, "GET", "https://api.example.com/v1/items", &pub_ips, &.{}, null, &out_wire, &audit_ev, &plan),
    );

    // PoP upper-skew boundary, backward-clock, skew-widening, and OutputTooSmall retry
    var replay2: PopReplayCache = .{};
    const n2: [capsule.POP_NONCE_LEN]u8 = @splat(0x91);
    var d2: [32]u8 = undefined;
    computeBrokerPopDigest(&hdr.capsule_id, "GET", true, "api.example.com", 443, "/v1/items/42", "", 1_700_002_000, &n2, &d2);
    const sig2 = try pop_kp.sign(&d2, null);
    const proof2: PopProof = .{ .timestamp_unix = 1_700_002_000, .nonce = n2, .signature = sig2.toBytes() };

    // OutputTooSmall must not consume the PoP nonce; retry with larger buffer succeeds
    var tiny_wire: [16]u8 = @splat(0);
    try std.testing.expectError(
        error.OutputTooSmall,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &replay2, &sk_broker, .{}, 1_700_001_940, "GET", "https://api.example.com/v1/items/42", &pub_ips, &.{}, proof2, &tiny_wire, &audit_ev, &plan),
    );
    _ = try prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &replay2, &sk_broker, .{}, 1_700_001_940, "GET", "https://api.example.com/v1/items/42", &pub_ips, &.{}, proof2, &out_wire, &audit_ev, &plan);
    // Replay at upper skew boundary (T + 60) must still fail with PopReplay
    try std.testing.expectError(
        error.PopReplay,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &replay2, &sk_broker, .{}, 1_700_002_060, "GET", "https://api.example.com/v1/items/42", &pub_ips, &.{}, proof2, &out_wire, &audit_ev, &plan),
    );
    // Prune at T + 61; neither backward clock jump nor wider skew policy may replay proof2
    try std.testing.expectEqual(@as(usize, 1), replay2.pruneExpired(1_700_002_061));
    try std.testing.expectError(
        error.PopReplay,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &replay2, &sk_broker, .{}, 1_700_002_000, "GET", "https://api.example.com/v1/items/42", &pub_ips, &.{}, proof2, &out_wire, &audit_ev, &plan),
    );
    try std.testing.expectError(
        error.PopReplay,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &replay2, &sk_broker, .{ .max_pop_skew_secs = 180 }, 1_700_002_100, "GET", "https://api.example.com/v1/items/42", &pub_ips, &.{}, proof2, &out_wire, &audit_ev, &plan),
    );
}

test "PopReplayCache binary encode/decode preserves entries, pruned watermark, and rejects corruption" {
    var cache: PopReplayCache = .{};
    const cap_a: [32]u8 = @splat(0xaa);
    const n1: [capsule.POP_NONCE_LEN]u8 = @splat(0x11);
    const n2: [capsule.POP_NONCE_LEN]u8 = @splat(0x22);

    try cache.record(&cap_a, &n1, 1_700_000_000, 1_700_000_000, 60);
    // Advance past n1 expiry so pruneExpired updates pruned_up_to_ts.
    try cache.record(&cap_a, &n2, 1_700_000_100, 1_700_000_100, 60);

    var wire_buf: [PopReplayCache.MAX_WIRE_LEN]u8 = undefined;
    const encoded = try cache.encode(&wire_buf);

    var restored: PopReplayCache = .{};
    try PopReplayCache.decode(encoded, &restored);
    try std.testing.expect(restored.has_pruned);
    try std.testing.expectEqual(@as(u64, 1_700_000_000), restored.pruned_up_to_ts);
    // Replaying n2 or a timestamp <= pruned_up_to_ts fails closed after reload.
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &n2, 1_700_000_105, 1_700_000_105));
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &@as([capsule.POP_NONCE_LEN]u8, @splat(0x33)), 1_700_000_000, 1_700_000_105));

    // Corrupted magic, single-bit payload flip, and truncated buffer all fail closed
    // while leaving existing live state in `restored` intact.
    var bad_buf: [PopReplayCache.WIRE_HEADER_LEN + PopReplayCache.WIRE_ENTRY_LEN + PopReplayCache.WIRE_CHECKSUM_LEN]u8 = undefined;
    @memcpy(bad_buf[0..encoded.len], encoded);
    bad_buf[0] ^= 0xff;
    try std.testing.expectError(error.InvalidFormat, PopReplayCache.decode(bad_buf[0..encoded.len], &restored));
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &n2, 1_700_000_105, 1_700_000_105));

    // Flipping a single nonce byte inside the payload must be caught by the integrity checksum.
    @memcpy(bad_buf[0..encoded.len], encoded);
    bad_buf[PopReplayCache.WIRE_HEADER_LEN + 32] ^= 0x01;
    try std.testing.expectError(error.InvalidFormat, PopReplayCache.decode(bad_buf[0..encoded.len], &restored));
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &n2, 1_700_000_105, 1_700_000_105));

    try std.testing.expectError(error.InvalidFormat, PopReplayCache.decode(encoded[0 .. encoded.len - 1], &restored));
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &n2, 1_700_000_105, 1_700_000_105));

    // Aliased buffers are rejected with OverlappingBuffers without mutating state.
    try std.testing.expectError(error.OverlappingBuffers, cache.encode(std.mem.asBytes(&cache)));
    try std.testing.expectError(error.OverlappingBuffers, PopReplayCache.decode(std.mem.asBytes(&restored), &restored));
    try std.testing.expectError(error.PopReplay, restored.check(&cap_a, &n2, 1_700_000_105, 1_700_000_105));
}

test "PopReplayCache seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5006_beef_cafe);
    const rng = prng.random();

    var cache: PopReplayCache = .{};
    cache.assertInvariants();
    var wire_buf: [PopReplayCache.MAX_WIRE_LEN]u8 = undefined;
    var now: u64 = 1_700_000_000;

    for (0..300) |_| {
        const op = rng.uintLessThan(u8, 6);
        switch (op) {
            0, 1 => {
                now += rng.uintLessThan(u64, 5);
                var dig: [32]u8 = @splat(0xaa);
                var nonce: [capsule.POP_NONCE_LEN]u8 = @splat(0);
                nonce[0] = rng.uintLessThan(u8, 32);
                const proof_ts = now;
                const before = cache.stateHash64();
                if (cache.record(&dig, &nonce, proof_ts, now, 60)) |_| {
                    cache.assertInvariants();
                } else |_| {
                    // Note: check() inside record() may legitimately prune expired slots before returning PopReplay,
                    // so re-check invariants unconditionally.
                    cache.assertInvariants();
                }
                _ = before;
            },
            2 => {
                // Backward clock jump or replay of pruned watermark must fail closed.
                now += 80;
                _ = cache.pruneExpired(now);
                cache.assertInvariants();
                if (cache.has_pruned) {
                    var dig: [32]u8 = @splat(0xaa);
                    var nonce: [capsule.POP_NONCE_LEN]u8 = @splat(0xfe);
                    const before = cache.stateHash64();
                    try std.testing.expectError(error.PopReplay, cache.record(&dig, &nonce, cache.pruned_up_to_ts, now, 60));
                    try std.testing.expectEqual(before, cache.stateHash64());
                }
            },
            3 => {
                const encoded = try cache.encode(&wire_buf);
                var decoded: PopReplayCache = .{};
                try PopReplayCache.decode(encoded, &decoded);
                decoded.assertInvariants();
                // Re-encoding decoded must match byte-for-byte.
                var wire_buf2: [PopReplayCache.MAX_WIRE_LEN]u8 = undefined;
                const reencoded = try decoded.encode(&wire_buf2);
                try std.testing.expectEqualSlices(u8, encoded, reencoded);
            },
            4 => {
                // Single-bit flip in encoded payload must fail closed and leave live cache untouched.
                const encoded = try cache.encode(&wire_buf);
                var bad: [PopReplayCache.MAX_WIRE_LEN]u8 = undefined;
                @memcpy(bad[0..encoded.len], encoded);
                const flip_idx = rng.uintLessThan(usize, encoded.len);
                bad[flip_idx] ^= 0x01;
                const before = cache.stateHash64();
                try std.testing.expectError(error.InvalidFormat, PopReplayCache.decode(bad[0..encoded.len], &cache));
                try std.testing.expectEqual(before, cache.stateHash64());
                cache.assertInvariants();
            },
            else => {
                // Aliased buffers and OutputTooSmall must leave live cache untouched.
                const before = cache.stateHash64();
                var tiny: [4]u8 = .{ 0, 0, 0, 0 };
                try std.testing.expectError(error.OutputTooSmall, cache.encode(&tiny));
                try std.testing.expectEqual(before, cache.stateHash64());
                try std.testing.expectError(error.OverlappingBuffers, PopReplayCache.decode(std.mem.asBytes(&cache), &cache));
                try std.testing.expectEqual(before, cache.stateHash64());
                cache.assertInvariants();
            },
        }
    }
}
