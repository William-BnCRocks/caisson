const std = @import("std");
const wipe = @import("wipe.zig");
const revocation = @import("revocation.zig");
const capsule = @import("capsule.zig");
const broker = @import("broker.zig");

pub const HANDLE_VERSION: u8 = 1;
pub const HANDLE_MARKER = "csn_cap_v1.";
pub const KEY_LEN: usize = 32;
pub const SCOPE_HASH_LEN: usize = 16;
pub const MAC_LEN: usize = 16;
pub const MAX_SDK_PREFIX_LEN: usize = 16;
pub const MAX_HEADER_SCAN: usize = broker.MAX_CLIENT_HEADERS;

pub const FLAG_STRICT_PATH: u8 = 0x01;
pub const KNOWN_FLAGS_MASK: u8 = FLAG_STRICT_PATH;

/// Fixed binary payload layout (little-endian):
/// version(1) || flags(1) || reserved(2) || capsule_id(16) ||
/// issued_at(8) || expires_at(8) || epoch(8) || scope_hash(16)
pub const PAYLOAD_LEN: usize = 1 + 1 + 2 + revocation.CAPSULE_ID_LEN + 8 + 8 + 8 + SCOPE_HASH_LEN;
pub const FRAME_LEN: usize = PAYLOAD_LEN + MAC_LEN;
pub const ENCODED_FRAME_LEN: usize = std.base64.url_safe_no_pad.Encoder.calcSize(FRAME_LEN);
pub const MIN_HANDLE_LEN: usize = HANDLE_MARKER.len + ENCODED_FRAME_LEN;
pub const MAX_HANDLE_LEN: usize = MAX_SDK_PREFIX_LEN + MIN_HANDLE_LEN;

const SCOPE_DOMAIN = "caisson-cap-scope-v1";
const MAC_DOMAIN = "caisson-cap-handle-v1";

pub const Error = error{
    InvalidHandle,
    InvalidPrefix,
    InvalidScope,
    InvalidTimeRange,
    UnsupportedVersion,
    InvalidMac,
    Expired,
    NotYetValid,
    Revoked,
    ScopeMismatch,
    OutputTooSmall,
    OverlappingBuffers,
    HandleNotFound,
};

pub const Scope = struct {
    host: []const u8,
    method_mask: capsule.MethodMask,
    path_prefix: []const u8,
    inject_mode: capsule.InjectMode,
    runner_id: []const u8,
    class_tags: []const []const u8 = &.{},
};

pub const Claims = struct {
    version: u8 = HANDLE_VERSION,
    flags: u8 = 0,
    capsule_id: revocation.CapsuleId,
    issued_at: u64,
    expires_at: u64,
    epoch: u64,
    scope_hash: [SCOPE_HASH_LEN]u8,
};

pub const MintParams = struct {
    sdk_prefix: []const u8 = "",
    flags: u8 = 0,
    capsule_id: revocation.CapsuleId,
    issued_at: u64,
    expires_at: u64,
    epoch: u64,
    scope: Scope,
};

pub const VerifiedHandle = struct {
    claims: Claims,
    sdk_prefix_len: u8 = 0,
    sdk_prefix_buf: [MAX_SDK_PREFIX_LEN]u8 = @splat(0),

    pub fn sdkPrefix(self: *const VerifiedHandle) []const u8 {
        return self.sdk_prefix_buf[0..@min(@as(usize, self.sdk_prefix_len), MAX_SDK_PREFIX_LEN)];
    }
};

pub const HeaderExtraction = struct {
    verified: VerifiedHandle,
    header_index: usize,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

fn isSafePathPrefix(path: []const u8) bool {
    if (path.len == 0 or path.len > capsule.MAX_PATH_LEN or path[0] != '/') return false;
    for (path) |ch| {
        if (ch <= 0x20 or ch >= 0x7f or ch == '\\' or ch == '?' or ch == '#') return false;
    }
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    var i: usize = 0;
    while (i < path.len) : (i += 1) {
        if (path[i] == '%') {
            if (i + 2 >= path.len) return false;
            const hi = hexNibble(path[i + 1]) orelse return false;
            const lo = hexNibble(path[i + 2]) orelse return false;
            const decoded: u8 = (hi << 4) | lo;
            if (decoded == '.' or decoded == '/' or decoded == '\\' or decoded == '%' or decoded < 0x20 or decoded == 0x7f) {
                return false;
            }
            i += 2;
        }
    }
    return true;
}

/// Validates an optional SDK-compatible prefix (e.g. `""`, `"sk-"`, `"ghp_"`).
/// Disallows `.` so a prefix can never spoof `HANDLE_MARKER`.
pub fn isValidSdkPrefix(prefix: []const u8) bool {
    if (prefix.len > MAX_SDK_PREFIX_LEN) return false;
    for (prefix) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn validateScope(scope: Scope) Error!void {
    if (scope.host.len == 0 or scope.host.len > capsule.MAX_HOST_LEN) {
        return error.InvalidScope;
    }
    for (scope.host) |ch| {
        if (ch <= 0x20 or ch >= 0x7f or ch == '*' or ch == '/' or ch == '\\' or ch == '@') {
            return error.InvalidScope;
        }
    }
    if (!isSafePathPrefix(scope.path_prefix)) {
        return error.InvalidScope;
    }
    const raw_mask: u8 = @bitCast(scope.method_mask);
    if (scope.method_mask._reserved != 0 or raw_mask == 0) {
        return error.InvalidScope;
    }
    if (!revocation.isValidIdentifier(scope.runner_id, revocation.MAX_RUNNER_ID_LEN)) {
        return error.InvalidScope;
    }
    if (scope.class_tags.len > revocation.MAX_CLASS_TAGS) {
        return error.InvalidScope;
    }
    for (scope.class_tags) |tag| {
        if (!revocation.isValidIdentifier(tag, revocation.MAX_TAG_LEN)) {
            return error.InvalidScope;
        }
    }
}

/// Computes the 16-byte domain-separated BLAKE3 digest binding target host
/// (ASCII-lowercased), allowed HTTP methods, path prefix, injection mode,
/// runner ID, and class tags (ASCII-lowercased).
pub fn computeScopeHash(scope: Scope) Error![SCOPE_HASH_LEN]u8 {
    try validateScope(scope);

    var h = std.crypto.hash.Blake3.init(.{});
    h.update(SCOPE_DOMAIN);
    h.update(&.{0});

    var len_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_buf, @intCast(scope.host.len), .little);
    h.update(&len_buf);
    for (scope.host) |ch| {
        h.update(&.{std.ascii.toLower(ch)});
    }

    const mask_byte: u8 = @bitCast(scope.method_mask);
    h.update(&.{mask_byte});

    std.mem.writeInt(u16, &len_buf, @intCast(scope.path_prefix.len), .little);
    h.update(&len_buf);
    h.update(scope.path_prefix);

    h.update(&.{@backingInt(scope.inject_mode)});

    std.mem.writeInt(u16, &len_buf, @intCast(scope.runner_id.len), .little);
    h.update(&len_buf);
    h.update(scope.runner_id);

    h.update(&.{@intCast(scope.class_tags.len)});
    for (scope.class_tags) |tag| {
        std.mem.writeInt(u16, &len_buf, @intCast(tag.len), .little);
        h.update(&len_buf);
        for (tag) |ch| {
            h.update(&.{std.ascii.toLower(ch)});
        }
    }

    var out: [SCOPE_HASH_LEN]u8 = undefined;
    h.final(&out);
    return out;
}

fn computeMac(
    key: *const [KEY_LEN]u8,
    sdk_prefix: []const u8,
    payload: *const [PAYLOAD_LEN]u8,
) [MAC_LEN]u8 {
    var key_copy: [KEY_LEN]u8 = key.*;
    defer wipe.array(KEY_LEN, &key_copy);

    var h = std.crypto.hash.Blake3.init(.{ .key = key_copy });
    defer wipe.value(std.crypto.hash.Blake3, &h);

    h.update(MAC_DOMAIN);
    h.update(&.{0});
    h.update(&.{@intCast(sdk_prefix.len)});
    h.update(sdk_prefix);
    h.update(payload);

    var mac: [MAC_LEN]u8 = undefined;
    h.final(&mac);
    return mac;
}

/// Mints a stateless, MAC-authenticated capability handle (`[<sdk_prefix>]csn_cap_v1.<base64url>`)
/// into `out` without heap allocation.
pub fn mint(
    key: *const [KEY_LEN]u8,
    params: MintParams,
    out: []u8,
) Error![]const u8 {
    if (slicesOverlap(out, key[0..]) or slicesOverlap(out, params.sdk_prefix)) {
        return error.OverlappingBuffers;
    }
    if (!isValidSdkPrefix(params.sdk_prefix)) {
        return error.InvalidPrefix;
    }
    if ((params.flags & ~KNOWN_FLAGS_MASK) != 0) {
        return error.InvalidHandle;
    }
    if (params.epoch == 0) {
        return error.InvalidHandle;
    }
    if (params.expires_at <= params.issued_at) {
        return error.InvalidTimeRange;
    }

    const needed = params.sdk_prefix.len + HANDLE_MARKER.len + ENCODED_FRAME_LEN;
    if (out.len < needed) {
        return error.OutputTooSmall;
    }

    const scope_hash = try computeScopeHash(params.scope);

    var frame: [FRAME_LEN]u8 = undefined;
    defer wipe.slice(&frame);

    frame[0] = HANDLE_VERSION;
    frame[1] = params.flags;
    frame[2] = 0;
    frame[3] = 0;
    @memcpy(frame[4..20], &params.capsule_id);
    std.mem.writeInt(u64, frame[20..28], params.issued_at, .little);
    std.mem.writeInt(u64, frame[28..36], params.expires_at, .little);
    std.mem.writeInt(u64, frame[36..44], params.epoch, .little);
    @memcpy(frame[44..60], &scope_hash);

    const mac = computeMac(key, params.sdk_prefix, frame[0..PAYLOAD_LEN]);
    @memcpy(frame[PAYLOAD_LEN..FRAME_LEN], &mac);

    var cursor: usize = 0;
    @memcpy(out[cursor .. cursor + params.sdk_prefix.len], params.sdk_prefix);
    cursor += params.sdk_prefix.len;
    @memcpy(out[cursor .. cursor + HANDLE_MARKER.len], HANDLE_MARKER);
    cursor += HANDLE_MARKER.len;
    _ = std.base64.url_safe_no_pad.Encoder.encode(out[cursor .. cursor + ENCODED_FRAME_LEN], &frame);
    cursor += ENCODED_FRAME_LEN;

    return out[0..cursor];
}

/// Verifies a stateless capability handle in constant time against `key`,
/// `[issued_at, expires_at)`, `expected_scope` (authenticating host, method,
/// path, inject mode, runner ID, and class tags), and `revocations`.
pub fn verify(
    key: *const [KEY_LEN]u8,
    handle: []const u8,
    expected_scope: Scope,
    now_unix: u64,
    revocations: *const revocation.RevocationStore,
) Error!VerifiedHandle {
    if (handle.len < MIN_HANDLE_LEN or handle.len > MAX_HANDLE_LEN) {
        return error.InvalidHandle;
    }

    const marker_idx = std.mem.indexOf(u8, handle, HANDLE_MARKER) orelse return error.InvalidHandle;
    const sdk_prefix = handle[0..marker_idx];
    if (!isValidSdkPrefix(sdk_prefix)) {
        return error.InvalidPrefix;
    }

    const encoded = handle[marker_idx + HANDLE_MARKER.len ..];
    if (encoded.len != ENCODED_FRAME_LEN) {
        return error.InvalidHandle;
    }

    var frame: [FRAME_LEN]u8 = undefined;
    defer wipe.slice(&frame);

    std.base64.url_safe_no_pad.Decoder.decode(&frame, encoded) catch return error.InvalidHandle;

    // Reject non-canonical trailing base64url bits.
    var canonical: [ENCODED_FRAME_LEN]u8 = undefined;
    defer wipe.slice(&canonical);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&canonical, &frame);
    if (!std.crypto.timing_safe.eql([ENCODED_FRAME_LEN]u8, canonical, encoded[0..ENCODED_FRAME_LEN].*)) {
        return error.InvalidHandle;
    }

    // Verify MAC before trusting any parsed claim field.
    const expected_mac = computeMac(key, sdk_prefix, frame[0..PAYLOAD_LEN]);
    if (!std.crypto.timing_safe.eql([MAC_LEN]u8, expected_mac, frame[PAYLOAD_LEN..FRAME_LEN].*)) {
        return error.InvalidMac;
    }

    const version = frame[0];
    if (version != HANDLE_VERSION) {
        return error.UnsupportedVersion;
    }
    const flags = frame[1];
    if ((flags & ~KNOWN_FLAGS_MASK) != 0) {
        return error.InvalidHandle;
    }
    if (frame[2] != 0 or frame[3] != 0) {
        return error.InvalidHandle;
    }

    var capsule_id: revocation.CapsuleId = undefined;
    @memcpy(&capsule_id, frame[4..20]);
    const issued_at = std.mem.readInt(u64, frame[20..28], .little);
    const expires_at = std.mem.readInt(u64, frame[28..36], .little);
    const epoch = std.mem.readInt(u64, frame[36..44], .little);
    var scope_hash: [SCOPE_HASH_LEN]u8 = undefined;
    @memcpy(&scope_hash, frame[44..60]);

    if (epoch == 0) {
        return error.InvalidHandle;
    }
    if (expires_at <= issued_at) {
        return error.InvalidTimeRange;
    }
    if (now_unix < issued_at) {
        return error.NotYetValid;
    }
    if (now_unix >= expires_at) {
        return error.Expired;
    }

    // Authenticate scope (including runner_id and class_tags) before revocation lookup.
    const expected_scope_hash = try computeScopeHash(expected_scope);
    if (!std.crypto.timing_safe.eql([SCOPE_HASH_LEN]u8, expected_scope_hash, scope_hash)) {
        return error.ScopeMismatch;
    }

    if (revocations.isRevoked(epoch, &capsule_id, expected_scope.runner_id, expected_scope.class_tags)) {
        return error.Revoked;
    }

    var result: VerifiedHandle = .{
        .claims = .{
            .version = version,
            .flags = flags,
            .capsule_id = capsule_id,
            .issued_at = issued_at,
            .expires_at = expires_at,
            .epoch = epoch,
            .scope_hash = scope_hash,
        },
        .sdk_prefix_len = @intCast(sdk_prefix.len),
    };
    @memcpy(result.sdk_prefix_buf[0..sdk_prefix.len], sdk_prefix);
    return result;
}

/// Extracts and verifies a capability handle from HTTP headers (e.g.
/// `Authorization: Bearer sk-csn_cap_v1....` or a custom header like `x-api-key`).
/// Fails closed if duplicate matching headers are present.
pub fn extractAndVerifyFromHeaders(
    key: *const [KEY_LEN]u8,
    headers: []const broker.Header,
    header_name: []const u8,
    bearer_scheme: bool,
    expected_scope: Scope,
    now_unix: u64,
    revocations: *const revocation.RevocationStore,
) Error!HeaderExtraction {
    if (header_name.len == 0 or headers.len > MAX_HEADER_SCAN) {
        return error.InvalidHandle;
    }

    var found_idx: ?usize = null;
    for (headers, 0..) |hdr, idx| {
        if (std.ascii.eqlIgnoreCase(hdr.name, header_name)) {
            if (found_idx != null) {
                return error.InvalidHandle;
            }
            found_idx = idx;
        }
    }

    const idx = found_idx orelse return error.HandleNotFound;
    const raw_val = headers[idx].value;

    const handle_slice = if (bearer_scheme) blk: {
        const scheme = "bearer";
        if (raw_val.len <= scheme.len + 1 or
            !std.ascii.eqlIgnoreCase(raw_val[0..scheme.len], scheme) or
            raw_val[scheme.len] != ' ')
        {
            return error.InvalidHandle;
        }
        var pos: usize = scheme.len + 1;
        while (pos < raw_val.len and raw_val[pos] == ' ') : (pos += 1) {}
        if (pos >= raw_val.len) {
            return error.InvalidHandle;
        }
        break :blk raw_val[pos..];
    } else raw_val;

    const verified = try verify(key, handle_slice, expected_scope, now_unix, revocations);
    return .{
        .verified = verified,
        .header_index = idx,
    };
}

test "mint and verify stateless capability handle with SDK prefixes" {
    const key: [KEY_LEN]u8 = @splat(0x42);
    const capsule_id: revocation.CapsuleId = @splat(0x9a);
    const revocations: revocation.RevocationStore = .{};
    const tags = [_][]const u8{ "prod", "llm" };
    const scope: Scope = .{
        .host = "api.openai.com",
        .method_mask = .{ .post = true },
        .path_prefix = "/v1/responses",
        .inject_mode = .bearer_header,
        .runner_id = "runner-openai-1",
        .class_tags = &tags,
    };

    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    const handle = try mint(&key, .{
        .sdk_prefix = "sk-",
        .flags = FLAG_STRICT_PATH,
        .capsule_id = capsule_id,
        .issued_at = 1_700_000_000,
        .expires_at = 1_700_003_600,
        .epoch = 1,
        .scope = scope,
    }, &buf);

    try std.testing.expect(std.mem.startsWith(u8, handle, "sk-csn_cap_v1."));

    // Host and class tag comparisons are ASCII case-insensitive.
    const upper_tags = [_][]const u8{ "PROD", "LLM" };
    const verified = try verify(&key, handle, .{
        .host = "API.OPENAI.COM",
        .method_mask = .{ .post = true },
        .path_prefix = "/v1/responses",
        .inject_mode = .bearer_header,
        .runner_id = "runner-openai-1",
        .class_tags = &upper_tags,
    }, 1_700_000_100, &revocations);

    try std.testing.expectEqualStrings("sk-", verified.sdkPrefix());
    try std.testing.expectEqual(HANDLE_VERSION, verified.claims.version);
    try std.testing.expectEqual(FLAG_STRICT_PATH, verified.claims.flags);
    try std.testing.expectEqualSlices(u8, &capsule_id, &verified.claims.capsule_id);
    try std.testing.expectEqual(@as(u64, 1), verified.claims.epoch);
}

test "verify rejects tampered MAC, wrong key, and prefix substitution" {
    const key: [KEY_LEN]u8 = @splat(0x11);
    const wrong_key: [KEY_LEN]u8 = @splat(0x22);
    const revocations: revocation.RevocationStore = .{};
    const scope: Scope = .{
        .host = "api.github.com",
        .method_mask = .{ .get = true, .post = true },
        .path_prefix = "/repos/",
        .inject_mode = .bearer_header,
        .runner_id = "runner-gh-1",
    };

    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    const handle = try mint(&key, .{
        .sdk_prefix = "ghp_",
        .capsule_id = @splat(0x01),
        .issued_at = 100,
        .expires_at = 200,
        .epoch = 1,
        .scope = scope,
    }, &buf);

    try std.testing.expectError(error.InvalidMac, verify(&wrong_key, handle, scope, 150, &revocations));

    // Flip a character in the encoded frame.
    var tampered: [MAX_HANDLE_LEN]u8 = undefined;
    @memcpy(tampered[0..handle.len], handle);
    tampered[handle.len - 2] = if (tampered[handle.len - 2] == 'A') 'B' else 'A';
    try std.testing.expectError(error.InvalidMac, verify(&key, tampered[0..handle.len], scope, 150, &revocations));

    // Swap SDK prefix ("ghp_" -> "gho_") without re-signing.
    var swapped: [MAX_HANDLE_LEN]u8 = undefined;
    @memcpy(swapped[0..handle.len], handle);
    swapped[2] = 'o';
    try std.testing.expectError(error.InvalidMac, verify(&key, swapped[0..handle.len], scope, 150, &revocations));
}

test "verify enforces time window, hierarchical revocations, and confused-deputy scope binding" {
    const key: [KEY_LEN]u8 = @splat(0x55);
    const capsule_id: revocation.CapsuleId = @splat(0x7c);
    var revocations: revocation.RevocationStore = .{};
    const tags = [_][]const u8{"payments"};
    const scope: Scope = .{
        .host = "api.stripe.com",
        .method_mask = .{ .post = true },
        .path_prefix = "/v1/charges",
        .inject_mode = .bearer_header,
        .runner_id = "runner-stripe-1",
        .class_tags = &tags,
    };

    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    const handle = try mint(&key, .{
        .sdk_prefix = "rk_live_",
        .capsule_id = capsule_id,
        .issued_at = 1000,
        .expires_at = 2000,
        .epoch = 2,
        .scope = scope,
    }, &buf);

    // Time bounds: [issued_at, expires_at).
    try std.testing.expectError(error.NotYetValid, verify(&key, handle, scope, 999, &revocations));
    _ = try verify(&key, handle, scope, 1000, &revocations);
    _ = try verify(&key, handle, scope, 1999, &revocations);
    try std.testing.expectError(error.Expired, verify(&key, handle, scope, 2000, &revocations));

    // Confused-deputy checks: host, method, path, inject mode, runner_id, class_tags.
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = "evil.example.com",
        .method_mask = scope.method_mask,
        .path_prefix = scope.path_prefix,
        .inject_mode = scope.inject_mode,
        .runner_id = scope.runner_id,
        .class_tags = scope.class_tags,
    }, 1500, &revocations));
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = scope.host,
        .method_mask = .{ .delete = true },
        .path_prefix = scope.path_prefix,
        .inject_mode = scope.inject_mode,
        .runner_id = scope.runner_id,
        .class_tags = scope.class_tags,
    }, 1500, &revocations));
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = scope.host,
        .method_mask = scope.method_mask,
        .path_prefix = "/v1/refunds",
        .inject_mode = scope.inject_mode,
        .runner_id = scope.runner_id,
        .class_tags = scope.class_tags,
    }, 1500, &revocations));
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = scope.host,
        .method_mask = scope.method_mask,
        .path_prefix = scope.path_prefix,
        .inject_mode = .custom_header,
        .runner_id = scope.runner_id,
        .class_tags = scope.class_tags,
    }, 1500, &revocations));
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = scope.host,
        .method_mask = scope.method_mask,
        .path_prefix = scope.path_prefix,
        .inject_mode = scope.inject_mode,
        .runner_id = "runner-other",
        .class_tags = scope.class_tags,
    }, 1500, &revocations));
    try std.testing.expectError(error.ScopeMismatch, verify(&key, handle, .{
        .host = scope.host,
        .method_mask = scope.method_mask,
        .path_prefix = scope.path_prefix,
        .inject_mode = scope.inject_mode,
        .runner_id = scope.runner_id,
        .class_tags = &.{},
    }, 1500, &revocations));

    // Revocation by runner_id.
    var runner_revocations: revocation.RevocationStore = .{};
    try runner_revocations.revokeRunner("runner-stripe-1", 0);
    try std.testing.expectError(error.Revoked, verify(&key, handle, scope, 1500, &runner_revocations));

    // Revocation by class tag (case-insensitive).
    var tag_revocations: revocation.RevocationStore = .{};
    try tag_revocations.revokeTag("PAYMENTS", 0);
    try std.testing.expectError(error.Revoked, verify(&key, handle, scope, 1500, &tag_revocations));

    // Revocation by capsule_id.
    try revocations.revokeCapsule(capsule_id, 0);
    try std.testing.expectError(error.Revoked, verify(&key, handle, scope, 1500, &revocations));

    // Revocation by global panic epoch.
    var epoch_revocations: revocation.RevocationStore = .{};
    epoch_revocations.revokeAll(3);
    try std.testing.expectError(error.Revoked, verify(&key, handle, scope, 1500, &epoch_revocations));
}

test "extractAndVerifyFromHeaders handles Bearer (1*SP), custom headers, and rejects duplicates" {
    const key: [KEY_LEN]u8 = @splat(0xaa);
    const revocations: revocation.RevocationStore = .{};
    const scope: Scope = .{
        .host = "api.anthropic.com",
        .method_mask = .{ .post = true },
        .path_prefix = "/v1/messages",
        .inject_mode = .custom_header,
        .runner_id = "runner-anth-1",
    };

    var handle_buf: [MAX_HANDLE_LEN]u8 = undefined;
    const handle = try mint(&key, .{
        .sdk_prefix = "sk-ant-",
        .capsule_id = @splat(0x33),
        .issued_at = 500,
        .expires_at = 600,
        .epoch = 1,
        .scope = scope,
    }, &handle_buf);

    // RFC 6750 §2.1 permits 1*SP between Bearer and the token.
    var bearer_buf: [MAX_HANDLE_LEN + 9]u8 = undefined;
    @memcpy(bearer_buf[0..9], "Bearer   ");
    @memcpy(bearer_buf[9 .. 9 + handle.len], handle);
    const bearer_val = bearer_buf[0 .. 9 + handle.len];

    const headers_bearer = [_]broker.Header{
        .{ .name = "Content-Type", .value = "application/json" },
        .{ .name = "authorization", .value = bearer_val },
    };
    const extracted = try extractAndVerifyFromHeaders(
        &key,
        &headers_bearer,
        "Authorization",
        true,
        scope,
        550,
        &revocations,
    );
    try std.testing.expectEqual(@as(usize, 1), extracted.header_index);
    try std.testing.expectEqualStrings("sk-ant-", extracted.verified.sdkPrefix());

    // Empty Bearer token after spaces fails closed.
    const headers_empty_bearer = [_]broker.Header{
        .{ .name = "Authorization", .value = "Bearer   " },
    };
    try std.testing.expectError(
        error.InvalidHandle,
        extractAndVerifyFromHeaders(&key, &headers_empty_bearer, "Authorization", true, scope, 550, &revocations),
    );

    // Custom header without Bearer scheme.
    const headers_custom = [_]broker.Header{
        .{ .name = "x-api-key", .value = handle },
    };
    const extracted_custom = try extractAndVerifyFromHeaders(
        &key,
        &headers_custom,
        "x-api-key",
        false,
        scope,
        550,
        &revocations,
    );
    try std.testing.expectEqual(@as(usize, 0), extracted_custom.header_index);

    // Duplicate matching headers fail closed.
    const headers_dup = [_]broker.Header{
        .{ .name = "x-api-key", .value = handle },
        .{ .name = "X-Api-Key", .value = handle },
    };
    try std.testing.expectError(
        error.InvalidHandle,
        extractAndVerifyFromHeaders(&key, &headers_dup, "x-api-key", false, scope, 550, &revocations),
    );

    // Missing header returns HandleNotFound.
    const headers_missing = [_]broker.Header{
        .{ .name = "Accept", .value = "application/json" },
    };
    try std.testing.expectError(
        error.HandleNotFound,
        extractAndVerifyFromHeaders(&key, &headers_missing, "Authorization", true, scope, 550, &revocations),
    );
}

test "mint rejects invalid prefixes, epoch 0, wildcards, traversal paths, bad time ranges, small/overlapping buffers" {
    const key: [KEY_LEN]u8 = @splat(0x77);
    const valid_scope: Scope = .{
        .host = "api.example.com",
        .method_mask = .{ .get = true },
        .path_prefix = "/v1/",
        .inject_mode = .bearer_header,
        .runner_id = "runner-1",
    };
    var buf: [MAX_HANDLE_LEN]u8 = undefined;

    try std.testing.expectError(error.InvalidPrefix, mint(&key, .{
        .sdk_prefix = "sk.bad",
        .capsule_id = @splat(1),
        .issued_at = 1,
        .expires_at = 2,
        .epoch = 1,
        .scope = valid_scope,
    }, &buf));

    try std.testing.expectError(error.InvalidHandle, mint(&key, .{
        .capsule_id = @splat(1),
        .issued_at = 1,
        .expires_at = 2,
        .epoch = 0,
        .scope = valid_scope,
    }, &buf));

    try std.testing.expectError(error.InvalidTimeRange, mint(&key, .{
        .capsule_id = @splat(1),
        .issued_at = 10,
        .expires_at = 10,
        .epoch = 1,
        .scope = valid_scope,
    }, &buf));

    // Wildcard host, traversal paths, query/fragment, encoded separators, empty runner_id.
    const bad_scopes = [_]Scope{
        .{ .host = "*", .method_mask = .{ .get = true }, .path_prefix = "/v1/", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "*.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/../admin", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/%2e%2e/admin", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/items?a=1", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/items#frag", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1\\admin", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{}, .path_prefix = "/v1/", .inject_mode = .bearer_header, .runner_id = "runner-1" },
        .{ .host = "api.example.com", .method_mask = .{ .get = true }, .path_prefix = "/v1/", .inject_mode = .bearer_header, .runner_id = "" },
    };
    for (bad_scopes) |bad| {
        try std.testing.expectError(error.InvalidScope, mint(&key, .{
            .capsule_id = @splat(1),
            .issued_at = 1,
            .expires_at = 2,
            .epoch = 1,
            .scope = bad,
        }, &buf));
    }

    try std.testing.expectError(error.OutputTooSmall, mint(&key, .{
        .capsule_id = @splat(1),
        .issued_at = 1,
        .expires_at = 2,
        .epoch = 1,
        .scope = valid_scope,
    }, buf[0 .. MIN_HANDLE_LEN - 1]));

    try std.testing.expectError(error.OverlappingBuffers, mint(&key, .{
        .sdk_prefix = buf[0..3],
        .capsule_id = @splat(1),
        .issued_at = 1,
        .expires_at = 2,
        .epoch = 1,
        .scope = valid_scope,
    }, &buf));
}
