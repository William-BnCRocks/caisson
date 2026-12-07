const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const otp = @import("otp.zig");
const revocation = @import("revocation.zig");
const capsule = @import("capsule.zig");
const oauth = @import("oauth.zig");
const audit_log = @import("audit_log.zig");

pub const MAX_CLIENT_HEADERS: usize = 64;
pub const MAX_CONNECTION_TOKENS: usize = 16;

pub const Error = capsule.Error || oauth.Error || audit_log.Error || otp.Error || error{
    InvalidUrl,
    InsecureScheme,
    SsrfBlocked,
    InvalidHeader,
    SmugglingDetected,
    TooManyHeaders,
    UnsupportedInjectMode,
    RedirectDenied,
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

pub const ParsedUrl = struct {
    is_https: bool = true,
    host: []const u8 = "",
    port: u16 = 443,
    path: []const u8 = "/",
};

pub const PlanAction = enum(u8) {
    forward_request = 1,
    needs_oauth_refresh = 2,
};

pub const RequestPlan = struct {
    action: PlanAction = .forward_request,
    is_https: bool = true,
    port: u16 = 443,
    sni_host: [capsule.MAX_HOST_LEN]u8 = @splat(0),
    sni_host_len: u8 = 0,
    wire_len: usize = 0,
    capsule_id: revocation.CapsuleId = @splat(0),
    has_rotated_lease: bool = false,

    pub fn sniHostSlice(self: *const RequestPlan) []const u8 {
        return self.sni_host[0..@min(@as(usize, self.sni_host_len), capsule.MAX_HOST_LEN)];
    }
};

pub const RedirectDecision = struct {
    next_url: ParsedUrl,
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

/// Validates a resolved dial IP address against `SsrfPolicy` before opening a socket.
/// Automatically unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`)
/// addresses so IPv6 encodings cannot bypass IPv4 internal/metadata blocks.
pub fn validateDialIp(ip: IpAddr, policy: SsrfPolicy) Error!void {
    if (!policy.block_private_ips) return;
    switch (ip) {
        .v4 => |b| try validateIpv4(b, policy),
        .v6 => |b| try validateIpv6(b, policy),
    }
}

fn validateIpv4(b: [4]u8, policy: SsrfPolicy) Error!void {
    // 0.0.0.0/8 (unspecified / "this network")
    if (b[0] == 0) return error.SsrfBlocked;
    // 127.0.0.0/8 (loopback)
    if (b[0] == 127) {
        if (!policy.allow_loopback) return error.SsrfBlocked;
        return;
    }
    // 10.0.0.0/8 (RFC 1918)
    if (b[0] == 10) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    // 172.16.0.0/12 (RFC 1918)
    if (b[0] == 172 and (b[1] & 0xf0) == 16) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    // 192.168.0.0/16 (RFC 1918)
    if (b[0] == 192 and b[1] == 168) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if (b[0] == 169 and b[1] == 254) return error.SsrfBlocked;
    // 100.64.0.0/10 (CGNAT / shared address space)
    if (b[0] == 100 and (b[1] & 0xc0) == 64) return error.SsrfBlocked;
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if (b[0] == 192 and b[1] == 0 and (b[2] == 0 or b[2] == 2)) return error.SsrfBlocked;
    // 198.18.0.0/15 (benchmarking)
    if (b[0] == 198 and (b[1] == 18 or b[1] == 19)) return error.SsrfBlocked;
    // 198.51.100.0/24 (TEST-NET-2) & 203.0.113.0/24 (TEST-NET-3)
    if ((b[0] == 198 and b[1] == 51 and b[2] == 100) or (b[0] == 203 and b[1] == 0 and b[2] == 113)) {
        return error.SsrfBlocked;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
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
    // fc00::/7 (Unique Local Address)
    if ((b[0] & 0xfe) == 0xfc) {
        if (!policy.allow_private_rfc1918) return error.SsrfBlocked;
        return;
    }
    // fe80::/10 (link-local)
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return error.SsrfBlocked;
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

/// Strict zero-heap URL parser for absolute `https://` (or `http://` when permitted) targets.
/// Rejects userinfo (`@`), fragments (`#`), backslashes, whitespace, and control bytes.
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
    // Reject userinfo (`user:pass@host`) in authority.
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return error.InvalidUrl;

    var host: []const u8 = authority;
    var port: u16 = if (is_https) 443 else 80;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl;
        host = authority[0 .. close + 1];
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':' or after.len == 1) return error.InvalidUrl;
            port = parseStrictPort(after[1..]) orelse return error.InvalidUrl;
        }
    } else if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        const port_str = authority[colon + 1 ..];
        if (port_str.len == 0 or std.mem.indexOfScalar(u8, port_str, ':') != null) return error.InvalidUrl;
        port = parseStrictPort(port_str) orelse return error.InvalidUrl;
    }

    if (host.len == 0 or host.len > capsule.MAX_HOST_LEN) return error.InvalidUrl;
    if (host[0] == '.' or host[host.len - 1] == '.') return error.InvalidUrl;
    for (host) |ch| {
        if (ch == '*' or ch == '?' or ch == '@') return error.InvalidUrl;
    }

    const path = if (path_start == rest.len)
        "/"
    else if (rest[path_start] == '?')
        return error.InvalidUrl
    else
        rest[path_start..];

    return .{
        .is_https = is_https,
        .host = host,
        .port = port,
        .path = path,
    };
}

fn parseStrictPort(s: []const u8) ?u16 {
    if (s.len == 0 or s.len > 5) return null;
    if (s[0] == '0') return null;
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

/// Zero-IPC sans-IO HTTP/OAuth/TOTP credential injection engine.
///
/// 1. Parses and validates `target_url` (deriving upstream `Host`/SNI strictly from URL).
/// 2. Unseals `capsule_bytes` with pre-unseal `RevocationStore` enforcement.
/// 3. Verifies optional Ed25519 PoP and evaluates method/host/path caveats.
/// 4. Strips hop-by-hop headers, blocks HTTP request smuggling (`Transfer-Encoding` /
///    duplicate `Content-Length` / CRLF), overwrites any client-supplied auth header,
///    and emits the sanitized HTTP/1.1 request head with the injected credential.
/// 5. Records a secret-blind `AuditEvent` on both allow and deny paths.
pub fn prepareAuthorizedRequest(
    capsule_bytes: []const u8,
    revocations: *const revocation.RevocationStore,
    access_cache: *const oauth.AccessTokenCache,
    lease_store: *const oauth.RefreshLeaseStore,
    sk_broker: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    policy: BrokerPolicy,
    now_unix: u64,
    method: []const u8,
    target_url: []const u8,
    client_headers: []const Header,
    pop: ?PopProof,
    out_wire: []u8,
    out_audit: *audit_log.AuditEvent,
    out_plan: *RequestPlan,
) Error![]u8 {
    if (slicesOverlap(capsule_bytes, out_wire) or
        slicesOverlap(capsule_bytes, std.mem.asBytes(out_audit)) or
        slicesOverlap(capsule_bytes, std.mem.asBytes(out_plan)) or
        slicesOverlap(sk_broker.asSlice(), out_wire) or
        slicesOverlap(sk_broker.asSlice(), std.mem.asBytes(out_audit)) or
        slicesOverlap(sk_broker.asSlice(), std.mem.asBytes(out_plan)) or
        slicesOverlap(method, out_wire) or
        slicesOverlap(target_url, out_wire) or
        slicesOverlap(out_wire, std.mem.asBytes(out_audit)) or
        slicesOverlap(out_wire, std.mem.asBytes(out_plan)) or
        slicesOverlap(std.mem.asBytes(out_audit), std.mem.asBytes(out_plan)))
    {
        return error.OverlappingBuffers;
    }
    if (client_headers.len > MAX_CLIENT_HEADERS) return error.TooManyHeaders;
    for (client_headers) |h| {
        if (slicesOverlap(h.name, out_wire) or slicesOverlap(h.value, out_wire)) {
            return error.OverlappingBuffers;
        }
    }

    out_audit.* = .{ .timestamp_unix = now_unix, .decision = .deny_invalid };
    out_plan.* = .{};
    errdefer wipe.slice(out_wire);

    const parsed = try parseUrl(target_url, policy.require_https);
    try out_audit.setMethod(method);
    try out_audit.setHost(parsed.host);
    try out_audit.setPath(parsed.path);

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
        capsule.verifyPop(
            &payload,
            &hdr.capsule_id,
            method,
            parsed.host,
            parsed.path,
            proof.timestamp_unix,
            &proof.nonce,
            &proof.signature,
            now_unix,
            policy.max_pop_skew_secs,
        ) catch |err| {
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
            if (seen_content_length) return error.SmugglingDetected;
            seen_content_length = true;
        }
    }

    // Resolve credential to inject based on capsule inject_mode.
    var inj_name: []const u8 = "Authorization";
    var inj_val_buf: [oauth.MAX_TOKEN_LEN + 16]u8 = @splat(0);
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
            const sec = payload.secret.slice();
            if (!isValidCustomSecret(sec) or sec.len > inj_val_buf.len) return error.InvalidToken;
            inj_name = hname;
            @memcpy(inj_val_buf[0..sec.len], sec);
            inj_val = inj_val_buf[0..sec.len];
        },
        .oauth_refresh => {
            if (access_cache.getValid(&hdr.capsule_id, now_unix, policy.oauth_skew_secs)) |tok| {
                if (!isValidBearerSecret(tok)) return error.InvalidToken;
                if ("Bearer ".len + tok.len > inj_val_buf.len) return error.OutputTooSmall;
                @memcpy(inj_val_buf[0.."Bearer ".len], "Bearer ");
                @memcpy(inj_val_buf["Bearer ".len..][0..tok.len], tok);
                inj_val = inj_val_buf[0 .. "Bearer ".len + tok.len];
            } else {
                out_audit.decision = .allow;
                out_plan.action = .needs_oauth_refresh;
                out_plan.is_https = parsed.is_https;
                out_plan.port = parsed.port;
                out_plan.capsule_id = hdr.capsule_id;
                out_plan.has_rotated_lease = lease_store.get(&hdr.capsule_id) != null;
                @memcpy(out_plan.sni_host[0..parsed.host.len], parsed.host);
                out_plan.sni_host_len = @intCast(parsed.host.len);
                out_plan.wire_len = 0;
                return out_wire[0..0];
            }
        },
        .totp_inject => {
            var cfg: otp.Config = .{};
            defer cfg.deinit();
            try otp.parseUri(payload.secret.slice(), &cfg);
            if (cfg.kind != .totp) return error.UnsupportedKind;
            const code = try otp.totp(cfg.algorithm, cfg.secret.slice(), now_unix, cfg.period, cfg.digits);
            const formatted = try otp.formatCode(code, cfg.digits, inj_val_buf[0..8]);
            inj_name = if (payload.headerNameSlice().len > 0) payload.headerNameSlice() else "X-OTP-Code";
            inj_val = formatted;
        },
        .totp_code => return error.UnsupportedInjectMode,
    }

    // Serialize sanitized HTTP/1.1 request head with URL-derived Host and overwritten auth header.
    var pos: usize = 0;
    try appendBytes(out_wire, &pos, method);
    try appendBytes(out_wire, &pos, " ");
    try appendBytes(out_wire, &pos, parsed.path);
    try appendBytes(out_wire, &pos, " HTTP/1.1\r\nHost: ");
    try appendBytes(out_wire, &pos, parsed.host);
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

    out_audit.decision = .allow;
    out_plan.action = .forward_request;
    out_plan.is_https = parsed.is_https;
    out_plan.port = parsed.port;
    out_plan.capsule_id = hdr.capsule_id;
    @memcpy(out_plan.sni_host[0..parsed.host.len], parsed.host);
    out_plan.sni_host_len = @intCast(parsed.host.len);
    out_plan.wire_len = pos;
    return out_wire[0..pos];
}

/// Evaluates an upstream HTTP redirect (`Location`) against the capsule's caveats
/// and `BrokerPolicy`. Always strips credentials on cross-origin hops and by default
/// strips credentials on every redirect hop.
pub fn evaluateRedirectHop(
    current: ParsedUrl,
    location_header: []const u8,
    payload: *const capsule.ActionPayload,
    policy: BrokerPolicy,
) Error!RedirectDecision {
    const next = parseUrl(location_header, policy.require_https) catch return error.RedirectDenied;
    payload.evaluateRequest("GET", next.host, next.path) catch return error.RedirectDenied;

    const same_origin = (current.is_https == next.is_https) and
        (current.port == next.port) and
        std.ascii.eqlIgnoreCase(current.host, next.host);

    const strip_auth = !same_origin or (policy.strip_auth_on_redirect and !policy.allow_same_origin_redirect_with_auth);
    return .{
        .next_url = next,
        .same_origin = same_origin,
        .strip_auth = strip_auth,
    };
}

test "validateDialIp blocks private, metadata, loopback, and IPv4-mapped IPv6 SSRF targets" {
    const strict: SsrfPolicy = .{};
    // Cloud metadata, loopback, RFC 1918, CGNAT
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 169, 254, 169, 254 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 127, 0, 0, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 10, 0, 0, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 172, 16, 5, 4 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 192, 168, 1, 1 } }, strict));
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v4 = .{ 100, 64, 0, 1 } }, strict));

    // IPv4-mapped IPv6 cloud metadata & IPv6 loopback/ULA
    const v6_meta = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_meta }, strict));
    const v6_loop = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectError(error.SsrfBlocked, validateDialIp(.{ .v6 = v6_loop }, strict));

    // Public IPv4 & IPv6 allowed
    try validateDialIp(.{ .v4 = .{ 142, 250, 190, 78 } }, strict);
    const v6_pub = [16]u8{ 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    try validateDialIp(.{ .v6 = v6_pub }, strict);

    // Configurable opt-in for loopback & LAN
    try validateDialIp(.{ .v4 = .{ 127, 0, 0, 1 } }, .{ .allow_loopback = true });
    try validateDialIp(.{ .v4 = .{ 192, 168, 1, 10 } }, .{ .allow_private_rfc1918 = true });
}

test "broker sans-IO injection overwrites auth, strips hop-by-hop, blocks smuggling, supports OAuth/TOTP, and guards redirects" {
    const bundle = @import("bundle.zig");
    const stanza = @import("stanza.zig");
    const stream = @import("stream.zig");
    const vault = @import("vault.zig");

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

    var hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0xcc), .epoch = 1 };
    try hdr.setRunnerId("runner-api-01");
    try hdr.addTag("api");

    var payload: capsule.ActionPayload = .{
        .issued_at = 1_700_000_000,
        .expires_at = 0,
        .method_mask = .read_only,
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
        &sk_broker,
        .{},
        1_700_001_000,
        "GET",
        "https://api.example.com/v1/items/42?token=QUERY_SECRET",
        &client_headers,
        null,
        &out_wire,
        &audit_ev,
        &plan,
    );

    try std.testing.expectEqual(PlanAction.forward_request, plan.action);
    try std.testing.expectEqualStrings("api.example.com", plan.sniHostSlice());
    try std.testing.expect(std.mem.indexOf(u8, req, "Host: api.example.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "spoofed.evil.com") == null);
    try std.testing.expect(std.mem.indexOf(u8, req, "attacker_override") == null);
    try std.testing.expect(std.mem.indexOf(u8, req, "X-Hop-Secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Accept: application/json\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Authorization: Bearer live_secret_token_xyz\r\n") != null);
    try std.testing.expectEqual(audit_log.Decision.allow, audit_ev.decision);
    try std.testing.expectEqualStrings("/v1/items/42", audit_ev.pathSlice());

    // Smuggling via Transfer-Encoding fails closed
    const smuggle_headers = [_]Header{
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    try std.testing.expectError(
        error.SmugglingDetected,
        prepareAuthorizedRequest(cap_bytes, &rev, &access_cache, &lease_store, &sk_broker, .{}, 1_700_001_000, "GET", "https://api.example.com/v1/items/42", &smuggle_headers, null, &out_wire, &audit_ev, &plan),
    );

    // Redirect-hop policy: strips auth by default, denies cross-host redirects outside allowlist
    const cur = try parseUrl("https://api.example.com/v1/items/42", true);
    const same = try evaluateRedirectHop(cur, "https://api.example.com/v1/items/99", &payload, .{});
    try std.testing.expect(same.same_origin);
    try std.testing.expect(same.strip_auth);
    try std.testing.expectError(error.RedirectDenied, evaluateRedirectHop(cur, "https://evil.example/v1/items/99", &payload, .{}));

    // Broker-side TOTP injection
    var totp_pay: capsule.ActionPayload = .{
        .issued_at = 1_700_000_000,
        .method_mask = .read_only,
        .inject_mode = .totp_inject,
    };
    defer totp_pay.deinit();
    try totp_pay.setHeaderName("X-2FA-Code");
    try totp_pay.addAllowedHost("api.example.com");
    try totp_pay.addAllowedPath("/v1/items");
    try totp_pay.secret.set("otpauth://totp/Example:bot?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30");
    var totp_cap_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const totp_cap = try capsule.sealCapsuleDeterministic(&hdr, &totp_pay, &recipients, &file_key, &nonce_stream, &seeds, &totp_cap_wire);

    const totp_req = try prepareAuthorizedRequest(
        totp_cap,
        &rev,
        &access_cache,
        &lease_store,
        &sk_broker,
        .{},
        59, // RFC 6238 SHA-1 test vector at t=59 -> 94287082
        "GET",
        "https://api.example.com/v1/items",
        &.{},
        null,
        &out_wire,
        &audit_ev,
        &plan,
    );
    try std.testing.expect(std.mem.indexOf(u8, totp_req, "X-2FA-Code: 94287082\r\n") != null);
}
