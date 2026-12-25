const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");
const vault = @import("vault.zig");
const revocation = @import("revocation.zig");

pub const CAPSULE_MAGIC = "CSN1";
pub const CAPSULE_VERSION: u8 = 1;
pub const HEADER_HASH_LEN: usize = 32;
pub const POP_PK_LEN: usize = std.crypto.sign.Ed25519.PublicKey.encoded_length;
pub const POP_SIG_LEN: usize = std.crypto.sign.Ed25519.Signature.encoded_length;
pub const POP_NONCE_LEN: usize = 16;

pub const MAX_ALLOWED_HOSTS: usize = 8;
pub const MAX_HOST_LEN: usize = 128;
pub const MAX_ALLOWED_PATHS: usize = 8;
pub const MAX_PATH_LEN: usize = 128;
pub const MAX_HEADER_NAME_LEN: usize = 64;
pub const MAX_EXTRA_SECRET_LEN: usize = 512;
pub const MAX_OUTER_HEADER_LEN: usize = 512;

pub const MethodMask = packed struct(u8) {
    get: bool = false,
    head: bool = false,
    post: bool = false,
    put: bool = false,
    patch: bool = false,
    delete: bool = false,
    options: bool = false,
    _reserved: u1 = 0,

    pub const read_only: MethodMask = .{ .get = true, .head = true };

    pub fn allows(self: MethodMask, method: []const u8) bool {
        if (std.mem.eql(u8, method, "GET")) return self.get;
        if (std.mem.eql(u8, method, "HEAD")) return self.head;
        if (std.mem.eql(u8, method, "POST")) return self.post;
        if (std.mem.eql(u8, method, "PUT")) return self.put;
        if (std.mem.eql(u8, method, "PATCH")) return self.patch;
        if (std.mem.eql(u8, method, "DELETE")) return self.delete;
        if (std.mem.eql(u8, method, "OPTIONS")) return self.options;
        return false;
    }
};

pub const InjectMode = enum(u8) {
    bearer_header = 1,
    basic_auth = 2,
    custom_header = 3,
    oauth_refresh = 4,
    totp_inject = 5,
    totp_code = 6,

    pub fn fromByte(b: u8) Error!InjectMode {
        return switch (b) {
            1 => .bearer_header,
            2 => .basic_auth,
            3 => .custom_header,
            4 => .oauth_refresh,
            5 => .totp_inject,
            6 => .totp_code,
            else => error.InvalidCapsule,
        };
    }
};

pub const Error = vault.Error || error{
    InvalidCapsule,
    Revoked,
    Expired,
    HeaderTampered,
    PopRequired,
    InvalidPop,
    MethodDenied,
    HostDenied,
    PathDenied,
    TooManyCaveats,
    InvalidIdentifier,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

pub const TagSlot = struct {
    buf: [revocation.MAX_TAG_LEN]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const TagSlot) []const u8 {
        return self.buf[0..@min(@as(usize, self.len), revocation.MAX_TAG_LEN)];
    }
};

/// Unencrypted routing header checked against `RevocationStore` *before*
/// running ML-KEM-768 decapsulation. Cryptographically bound to the sealed
/// payload via `BLAKE3(canonical_header_bytes)`.
pub const CapsuleHeader = struct {
    capsule_id: revocation.CapsuleId = @splat(0),
    epoch: u64 = 1,
    runner_id: [revocation.MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    tags: [revocation.MAX_CLASS_TAGS]TagSlot = @splat(.{}),
    tag_count: u8 = 0,

    pub fn setRunnerId(self: *CapsuleHeader, src: []const u8) Error!void {
        if (!revocation.isValidIdentifier(src, revocation.MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        if (slicesOverlap(src, &self.runner_id)) return error.OverlappingBuffers;
        wipe.array(revocation.MAX_RUNNER_ID_LEN, &self.runner_id);
        @memcpy(self.runner_id[0..src.len], src);
        self.runner_id_len = @intCast(src.len);
    }

    pub fn runnerIdSlice(self: *const CapsuleHeader) []const u8 {
        return self.runner_id[0..@min(@as(usize, self.runner_id_len), revocation.MAX_RUNNER_ID_LEN)];
    }

    pub fn addTag(self: *CapsuleHeader, tag: []const u8) Error!void {
        if (!revocation.isValidIdentifier(tag, revocation.MAX_TAG_LEN)) return error.InvalidIdentifier;
        const cur = @min(@as(usize, self.tag_count), revocation.MAX_CLASS_TAGS);
        for (self.tags[0..cur]) |*existing| {
            if (std.ascii.eqlIgnoreCase(existing.slice(), tag)) return;
        }
        if (cur >= revocation.MAX_CLASS_TAGS) return error.TooManyCaveats;
        self.tags[cur] = .{ .len = @intCast(tag.len) };
        @memcpy(self.tags[cur].buf[0..tag.len], tag);
        self.tag_count = @intCast(cur + 1);
    }

    pub fn tagSlices(self: *const CapsuleHeader, out: *[revocation.MAX_CLASS_TAGS][]const u8) []const []const u8 {
        const cur = @min(@as(usize, self.tag_count), revocation.MAX_CLASS_TAGS);
        for (0..cur) |i| {
            out[i] = self.tags[i].slice();
        }
        return out[0..cur];
    }

    pub fn encode(self: *const CapsuleHeader, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;
        const runner = self.runnerIdSlice();
        if (runner.len == 0) return error.InvalidIdentifier;

        var pos: usize = 0;
        const fixed = 4 + 1 + revocation.CAPSULE_ID_LEN + 8 + 1;
        if (out.len < fixed + runner.len + 1) return error.OutputTooSmall;

        @memcpy(out[pos..][0..4], CAPSULE_MAGIC);
        pos += 4;
        out[pos] = CAPSULE_VERSION;
        pos += 1;
        @memcpy(out[pos..][0..revocation.CAPSULE_ID_LEN], &self.capsule_id);
        pos += revocation.CAPSULE_ID_LEN;
        std.mem.writeInt(u64, out[pos..][0..8], self.epoch, .little);
        pos += 8;
        out[pos] = @intCast(runner.len);
        pos += 1;
        @memcpy(out[pos..][0..runner.len], runner);
        pos += runner.len;

        const cur_tags = @min(@as(usize, self.tag_count), revocation.MAX_CLASS_TAGS);
        out[pos] = @intCast(cur_tags);
        pos += 1;
        for (self.tags[0..cur_tags]) |*slot| {
            const s = slot.slice();
            if (pos + 1 + s.len > out.len) return error.OutputTooSmall;
            out[pos] = @intCast(s.len);
            pos += 1;
            @memcpy(out[pos..][0..s.len], s);
            pos += s.len;
        }
        return out[0..pos];
    }

    pub fn assertInvariants(self: *const CapsuleHeader) void {
        std.debug.assert(self.runner_id_len <= revocation.MAX_RUNNER_ID_LEN);
        if (self.runner_id_len > 0) {
            std.debug.assert(revocation.isValidIdentifier(self.runnerIdSlice(), revocation.MAX_RUNNER_ID_LEN));
        }
        std.debug.assert(self.tag_count <= revocation.MAX_CLASS_TAGS);
        const cur = @min(@as(usize, self.tag_count), revocation.MAX_CLASS_TAGS);
        for (self.tags[0..cur], 0..) |*t, i| {
            std.debug.assert(revocation.isValidIdentifier(t.slice(), revocation.MAX_TAG_LEN));
            for (self.tags[i + 1 .. cur]) |*other| {
                std.debug.assert(!std.ascii.eqlIgnoreCase(t.slice(), other.slice()));
            }
        }
    }

    pub fn stateHash64(self: *const CapsuleHeader) u64 {
        var h = std.hash.Wyhash.init(0xca15_5003_0001_0001);
        var buf8: [8]u8 = undefined;
        h.update(&self.capsule_id);
        std.mem.writeInt(u64, &buf8, self.epoch, .little);
        h.update(&buf8);
        h.update(&.{self.runner_id_len});
        h.update(self.runnerIdSlice());
        h.update(&.{self.tag_count});
        for (self.tags[0..@min(@as(usize, self.tag_count), revocation.MAX_CLASS_TAGS)]) |*t| {
            h.update(&.{t.len});
            h.update(t.slice());
        }
        return h.final();
    }

    pub fn decode(data: []const u8, out: *CapsuleHeader) Error!usize {
        if (slicesOverlap(data, std.mem.asBytes(out))) return error.OverlappingBuffers;

        const fixed = 4 + 1 + revocation.CAPSULE_ID_LEN + 8 + 1;
        if (data.len < fixed) return error.InvalidCapsule;
        if (!std.mem.eql(u8, data[0..4], CAPSULE_MAGIC)) return error.InvalidCapsule;
        if (data[4] != CAPSULE_VERSION) return error.UnsupportedVersion;

        var decoded: CapsuleHeader = .{};
        var pos: usize = 5;
        @memcpy(&decoded.capsule_id, data[pos..][0..revocation.CAPSULE_ID_LEN]);
        pos += revocation.CAPSULE_ID_LEN;
        decoded.epoch = std.mem.readInt(u64, data[pos..][0..8], .little);
        pos += 8;

        const runner_len: usize = data[pos];
        pos += 1;
        if (pos + runner_len + 1 > data.len) return error.InvalidCapsule;
        try decoded.setRunnerId(data[pos..][0..runner_len]);
        pos += runner_len;

        const tag_n: usize = data[pos];
        pos += 1;
        if (tag_n > revocation.MAX_CLASS_TAGS) return error.InvalidCapsule;
        for (0..tag_n) |_| {
            if (pos + 1 > data.len) return error.InvalidCapsule;
            const tlen: usize = data[pos];
            pos += 1;
            if (pos + tlen > data.len) return error.InvalidCapsule;
            try decoded.addTag(data[pos..][0..tlen]);
            pos += tlen;
        }
        out.* = decoded;
        return pos;
    }
};

pub const HostSlot = struct {
    buf: [MAX_HOST_LEN]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const HostSlot) []const u8 {
        return self.buf[0..@min(@as(usize, self.len), MAX_HOST_LEN)];
    }
};

pub const PathSlot = struct {
    buf: [MAX_PATH_LEN]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const PathSlot) []const u8 {
        return self.buf[0..@min(@as(usize, self.len), MAX_PATH_LEN)];
    }
};

pub const ActionPayload = struct {
    header_hash: [HEADER_HASH_LEN]u8 = @splat(0),
    issued_at: u64 = 0,
    /// 0 = long-term (non-expiring until explicitly revoked).
    expires_at: u64 = 0,
    high_privilege: bool = false,
    require_pop: bool = false,
    pop_ed25519_pk: [POP_PK_LEN]u8 = @splat(0),

    method_mask: MethodMask = .read_only,
    inject_mode: InjectMode = .bearer_header,
    header_name: [MAX_HEADER_NAME_LEN]u8 = @splat(0),
    header_name_len: u8 = 0,

    allowed_hosts: [MAX_ALLOWED_HOSTS]HostSlot = @splat(.{}),
    host_count: u8 = 0,
    allowed_paths: [MAX_ALLOWED_PATHS]PathSlot = @splat(.{}),
    path_count: u8 = 0,

    secret: vault.RedactedBuffer(vault.MAX_SECRET_LEN) = .{},
    extra_secret: vault.RedactedBuffer(MAX_EXTRA_SECRET_LEN) = .{},

    pub fn assertInvariants(self: *const ActionPayload) void {
        std.debug.assert(self.header_name_len <= MAX_HEADER_NAME_LEN);
        std.debug.assert(self.host_count <= MAX_ALLOWED_HOSTS);
        std.debug.assert(self.path_count <= MAX_ALLOWED_PATHS);
        std.debug.assert(self.secret.len <= vault.MAX_SECRET_LEN);
        std.debug.assert(self.extra_secret.len <= MAX_EXTRA_SECRET_LEN);
        const h_n = @min(@as(usize, self.host_count), MAX_ALLOWED_HOSTS);
        for (self.allowed_hosts[0..h_n]) |*slot| {
            std.debug.assert(slot.len > 0 and slot.len <= MAX_HOST_LEN);
        }
        const p_n = @min(@as(usize, self.path_count), MAX_ALLOWED_PATHS);
        for (self.allowed_paths[0..p_n]) |*slot| {
            std.debug.assert(slot.len > 0 and slot.len <= MAX_PATH_LEN);
            std.debug.assert(slot.buf[0] == '/');
        }
    }

    fn stateHash64(self: *const ActionPayload) u64 {
        var h = std.hash.Wyhash.init(0xca15_5003_0002_0002);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;
        h.update(&self.header_hash);
        std.mem.writeInt(u64, &buf8, self.issued_at, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, self.expires_at, .little);
        h.update(&buf8);
        h.update(&.{
            @intFromBool(self.high_privilege),
            @intFromBool(self.require_pop),
            @as(u8, @bitCast(self.method_mask)),
            @backingInt(self.inject_mode),
            self.header_name_len,
            self.host_count,
            self.path_count,
        });
        h.update(&self.pop_ed25519_pk);
        h.update(self.headerNameSlice());
        for (self.allowed_hosts[0..@min(@as(usize, self.host_count), MAX_ALLOWED_HOSTS)]) |*slot| {
            h.update(&.{slot.len});
            h.update(slot.slice());
        }
        for (self.allowed_paths[0..@min(@as(usize, self.path_count), MAX_ALLOWED_PATHS)]) |*slot| {
            h.update(&.{slot.len});
            h.update(slot.slice());
        }
        std.mem.writeInt(u64, &buf8, self.secret.len, .little);
        h.update(&buf8);
        h.update(self.secret.slice());
        std.mem.writeInt(u64, &buf8, self.extra_secret.len, .little);
        h.update(&buf8);
        h.update(self.extra_secret.slice());
        return h.final();
    }

    pub fn deinit(self: *ActionPayload) void {
        self.secret.deinit();
        self.extra_secret.deinit();
        wipe.array(HEADER_HASH_LEN, &self.header_hash);
        wipe.array(POP_PK_LEN, &self.pop_ed25519_pk);
        wipe.array(MAX_HEADER_NAME_LEN, &self.header_name);
        self.header_name_len = 0;
        self.host_count = 0;
        self.path_count = 0;
        self.require_pop = false;
        self.high_privilege = false;
        self.issued_at = 0;
        self.expires_at = 0;
    }

    pub fn setHeaderName(self: *ActionPayload, src: []const u8) Error!void {
        if (src.len > MAX_HEADER_NAME_LEN) return error.FieldTooLong;
        if (slicesOverlap(src, &self.header_name)) return error.OverlappingBuffers;
        for (src) |ch| {
            if (!isHttpTokenChar(ch)) return error.InvalidCapsule;
        }
        wipe.array(MAX_HEADER_NAME_LEN, &self.header_name);
        if (src.len > 0) @memcpy(self.header_name[0..src.len], src);
        self.header_name_len = @intCast(src.len);
    }

    pub fn headerNameSlice(self: *const ActionPayload) []const u8 {
        return self.header_name[0..@min(@as(usize, self.header_name_len), MAX_HEADER_NAME_LEN)];
    }

    pub fn addAllowedHost(self: *ActionPayload, host: []const u8) Error!void {
        if (host.len == 0 or host.len > MAX_HOST_LEN) return error.InvalidCapsule;
        for (host) |ch| {
            if (ch <= 0x20 or ch == 0x7f or ch == '*' or ch == '/' or ch == '@') return error.InvalidCapsule;
        }
        const cur = @min(@as(usize, self.host_count), MAX_ALLOWED_HOSTS);
        if (cur >= MAX_ALLOWED_HOSTS) return error.TooManyCaveats;
        self.allowed_hosts[cur] = .{ .len = @intCast(host.len) };
        @memcpy(self.allowed_hosts[cur].buf[0..host.len], host);
        self.host_count = @intCast(cur + 1);
    }

    pub fn addAllowedPath(self: *ActionPayload, path: []const u8) Error!void {
        if (path.len == 0 or path.len > MAX_PATH_LEN) return error.InvalidCapsule;
        if (std.mem.indexOfAny(u8, path, "?#") != null) return error.InvalidCapsule;
        if (!isSafePath(path)) return error.InvalidCapsule;
        const cur = @min(@as(usize, self.path_count), MAX_ALLOWED_PATHS);
        if (cur >= MAX_ALLOWED_PATHS) return error.TooManyCaveats;
        self.allowed_paths[cur] = .{ .len = @intCast(path.len) };
        @memcpy(self.allowed_paths[cur].buf[0..path.len], path);
        self.path_count = @intCast(cur + 1);
    }

    /// Evaluates method, host, and path-prefix caveats (fail closed on sibling routes and traversal).
    pub fn evaluateRequest(self: *const ActionPayload, method: []const u8, host: []const u8, path: []const u8) Error!void {
        if (!self.method_mask.allows(method)) return error.MethodDenied;

        var host_ok = false;
        const h_n = @min(@as(usize, self.host_count), MAX_ALLOWED_HOSTS);
        for (self.allowed_hosts[0..h_n]) |*slot| {
            if (std.ascii.eqlIgnoreCase(slot.slice(), host)) {
                host_ok = true;
                break;
            }
        }
        if (!host_ok) return error.HostDenied;

        if (!isSafePath(path)) return error.PathDenied;
        var path_ok = false;
        const p_n = @min(@as(usize, self.path_count), MAX_ALLOWED_PATHS);
        for (self.allowed_paths[0..p_n]) |*slot| {
            if (pathMatchesPrefix(path, slot.slice())) {
                path_ok = true;
                break;
            }
        }
        if (!path_ok) return error.PathDenied;
    }
};

fn isHttpTokenChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

fn isSafePath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    for (path) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == '\\') return false;
    }
    const path_only = path[0 .. std.mem.indexOfAny(u8, path, "?#") orelse path.len];
    var it = std.mem.splitScalar(u8, path_only, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    var i: usize = 0;
    while (i < path_only.len) : (i += 1) {
        if (path_only[i] == '%') {
            if (i + 2 >= path_only.len) return false;
            const hi = hexNibble(path_only[i + 1]) orelse return false;
            const lo = hexNibble(path_only[i + 2]) orelse return false;
            const decoded: u8 = (hi << 4) | lo;
            if (decoded == '.' or decoded == '/' or decoded == '\\' or decoded == '%' or decoded < 0x20 or decoded == 0x7f) {
                return false;
            }
            i += 2;
        }
    }
    return true;
}

fn pathMatchesPrefix(path: []const u8, prefix: []const u8) bool {
    if (prefix.len == 0) return false;
    const path_only = path[0 .. std.mem.indexOfAny(u8, path, "?#") orelse path.len];
    if (!std.mem.startsWith(u8, path_only, prefix)) return false;
    if (prefix[prefix.len - 1] == '/') return true;
    return path_only.len == prefix.len or path_only[prefix.len] == '/';
}

fn appendU16(out: []u8, pos: *usize, data: []const u8) Error!void {
    if (pos.* + 2 + data.len > out.len) return error.OutputTooSmall;
    std.mem.writeInt(u16, out[pos.*..][0..2], @intCast(data.len), .little);
    pos.* += 2;
    if (data.len > 0) {
        @memcpy(out[pos.*..][0..data.len], data);
        pos.* += data.len;
    }
}

fn readU16(src: []const u8, pos: *usize, max_len: usize) Error![]const u8 {
    if (pos.* + 2 > src.len) return error.InvalidCapsule;
    const len: usize = std.mem.readInt(u16, src[pos.*..][0..2], .little);
    pos.* += 2;
    if (len > max_len or pos.* + len > src.len) return error.InvalidCapsule;
    const s = src[pos.*..][0..len];
    pos.* += len;
    return s;
}

fn encodeActionPayload(p: *const ActionPayload, header_hash: *const [HEADER_HASH_LEN]u8, out: []u8) Error![]u8 {
    var pos: usize = 0;
    errdefer wipe.slice(out[0..pos]);

    const hdr_name = p.headerNameSlice();
    if (p.inject_mode == .custom_header and hdr_name.len == 0) return error.InvalidCapsule;
    for (hdr_name) |ch| {
        if (!isHttpTokenChar(ch)) return error.InvalidCapsule;
    }

    const fixed = HEADER_HASH_LEN + 8 + 8 + 1 + 1 + POP_PK_LEN + 1 + 1;
    if (out.len < fixed) return error.OutputTooSmall;

    @memcpy(out[pos..][0..HEADER_HASH_LEN], header_hash);
    pos += HEADER_HASH_LEN;
    std.mem.writeInt(u64, out[pos..][0..8], p.issued_at, .little);
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], p.expires_at, .little);
    pos += 8;
    out[pos] = @intFromBool(p.high_privilege);
    pos += 1;
    out[pos] = @intFromBool(p.require_pop);
    pos += 1;
    @memcpy(out[pos..][0..POP_PK_LEN], &p.pop_ed25519_pk);
    pos += POP_PK_LEN;
    out[pos] = @bitCast(p.method_mask);
    pos += 1;
    out[pos] = @backingInt(p.inject_mode);
    pos += 1;

    try appendU16(out, &pos, hdr_name);

    const h_n = @min(@as(usize, p.host_count), MAX_ALLOWED_HOSTS);
    if (pos + 1 > out.len) return error.OutputTooSmall;
    out[pos] = @intCast(h_n);
    pos += 1;
    for (p.allowed_hosts[0..h_n]) |*slot| {
        try appendU16(out, &pos, slot.slice());
    }

    const p_n = @min(@as(usize, p.path_count), MAX_ALLOWED_PATHS);
    if (pos + 1 > out.len) return error.OutputTooSmall;
    out[pos] = @intCast(p_n);
    pos += 1;
    for (p.allowed_paths[0..p_n]) |*slot| {
        try appendU16(out, &pos, slot.slice());
    }

    try appendU16(out, &pos, p.secret.slice());
    try appendU16(out, &pos, p.extra_secret.slice());

    return out[0..pos];
}

fn decodeActionPayload(src: []const u8, out: *ActionPayload) Error!void {
    out.deinit();
    out.* = .{};
    errdefer out.deinit();

    const fixed = HEADER_HASH_LEN + 8 + 8 + 1 + 1 + POP_PK_LEN + 1 + 1;
    if (src.len < fixed) return error.InvalidCapsule;

    var pos: usize = 0;
    @memcpy(&out.header_hash, src[pos..][0..HEADER_HASH_LEN]);
    pos += HEADER_HASH_LEN;
    out.issued_at = std.mem.readInt(u64, src[pos..][0..8], .little);
    pos += 8;
    out.expires_at = std.mem.readInt(u64, src[pos..][0..8], .little);
    pos += 8;
    if (src[pos] > 1) return error.InvalidCapsule;
    out.high_privilege = src[pos] == 1;
    pos += 1;
    if (src[pos] > 1) return error.InvalidCapsule;
    out.require_pop = src[pos] == 1;
    pos += 1;
    @memcpy(&out.pop_ed25519_pk, src[pos..][0..POP_PK_LEN]);
    pos += POP_PK_LEN;
    out.method_mask = @bitCast(src[pos]);
    pos += 1;
    out.inject_mode = try InjectMode.fromByte(src[pos]);
    pos += 1;

    const decoded_hdr_name = try readU16(src, &pos, MAX_HEADER_NAME_LEN);
    if (out.inject_mode == .custom_header and decoded_hdr_name.len == 0) return error.InvalidCapsule;
    try out.setHeaderName(decoded_hdr_name);

    if (pos + 1 > src.len) return error.InvalidCapsule;
    const h_n: usize = src[pos];
    pos += 1;
    if (h_n > MAX_ALLOWED_HOSTS) return error.InvalidCapsule;
    for (0..h_n) |_| {
        try out.addAllowedHost(try readU16(src, &pos, MAX_HOST_LEN));
    }

    if (pos + 1 > src.len) return error.InvalidCapsule;
    const p_n: usize = src[pos];
    pos += 1;
    if (p_n > MAX_ALLOWED_PATHS) return error.InvalidCapsule;
    for (0..p_n) |_| {
        try out.addAllowedPath(try readU16(src, &pos, MAX_PATH_LEN));
    }

    try out.secret.set(try readU16(src, &pos, vault.MAX_SECRET_LEN));
    try out.extra_secret.set(try readU16(src, &pos, MAX_EXTRA_SECRET_LEN));

    if (pos != src.len) return error.InvalidCapsule;
}

/// Seals a `csn1.` Action Capsule to one or more broker PQ recipients.
/// Format: `[2B outer_header_len LE][outer_header_bytes][age v1.3 sealed padded payload]`.
pub fn sealCapsuleDeterministic(
    header: *const CapsuleHeader,
    payload: *const ActionPayload,
    broker_recipients: []const bundle.Recipient,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    out: []u8,
) Error![]u8 {
    if (slicesOverlap(std.mem.asBytes(header), out) or
        slicesOverlap(std.mem.asBytes(payload), out) or
        slicesOverlap(std.mem.sliceAsBytes(broker_recipients), out) or
        slicesOverlap(file_key.asSlice(), out) or
        slicesOverlap(payload_nonce, out) or
        slicesOverlap(std.mem.sliceAsBytes(encaps_seeds), out))
    {
        return error.OverlappingBuffers;
    }

    var hdr_buf: [MAX_OUTER_HEADER_LEN]u8 = @splat(0);
    const hdr_bytes = try header.encode(&hdr_buf);

    var hdr_hash: [HEADER_HASH_LEN]u8 = undefined;
    std.crypto.hash.Blake3.hash(hdr_bytes, &hdr_hash, .{});

    var plain_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(plain_buf.len, &plain_buf);
    const plain = try encodeActionPayload(payload, &hdr_hash, &plain_buf);

    var frame_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = try vault.encodePaddedFrame(.record, plain, &frame_buf);

    if (out.len < 2 + hdr_bytes.len) return error.OutputTooSmall;
    errdefer wipe.slice(out);

    std.mem.writeInt(u16, out[0..2], @intCast(hdr_bytes.len), .little);
    @memcpy(out[2..][0..hdr_bytes.len], hdr_bytes);

    const sealed = bundle.sealDeterministic(
        broker_recipients,
        file_key,
        payload_nonce,
        encaps_seeds,
        frame,
        out[2 + hdr_bytes.len ..],
    ) catch |err| return vault.mapBundleError(err);

    return out[0 .. 2 + hdr_bytes.len + sealed.len];
}

/// Parses only the unencrypted outer routing header (for pre-unseal revocation checks).
pub fn peekHeader(capsule_bytes: []const u8, out_header: *CapsuleHeader) Error![]const u8 {
    if (slicesOverlap(capsule_bytes, std.mem.asBytes(out_header))) return error.OverlappingBuffers;
    if (capsule_bytes.len < 2) return error.InvalidCapsule;
    const hdr_len: usize = std.mem.readInt(u16, capsule_bytes[0..2], .little);
    if (hdr_len == 0 or hdr_len > MAX_OUTER_HEADER_LEN or 2 + hdr_len > capsule_bytes.len) {
        return error.InvalidCapsule;
    }
    const hdr_bytes = capsule_bytes[2..][0..hdr_len];
    const consumed = try CapsuleHeader.decode(hdr_bytes, out_header);
    if (consumed != hdr_len) return error.InvalidCapsule;
    return hdr_bytes;
}

/// Broker unseal gate: checks `RevocationStore` *before* decapsulating,
/// unseals in place into `out_payload`, authenticates the outer header hash,
/// and enforces `expires_at` when non-zero.
pub fn unsealCheckedXWing(
    capsule_bytes: []const u8,
    revocations: *const revocation.RevocationStore,
    now_unix: u64,
    sk_broker: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    out_header: *CapsuleHeader,
    out_payload: *ActionPayload,
) Error!void {
    if (slicesOverlap(capsule_bytes, std.mem.asBytes(out_header)) or
        slicesOverlap(capsule_bytes, std.mem.asBytes(out_payload)) or
        slicesOverlap(sk_broker.asSlice(), std.mem.asBytes(out_header)) or
        slicesOverlap(sk_broker.asSlice(), std.mem.asBytes(out_payload)))
    {
        return error.OverlappingBuffers;
    }

    out_payload.deinit();
    out_payload.* = .{};
    errdefer out_payload.deinit();

    const hdr_bytes = try peekHeader(capsule_bytes, out_header);
    var tag_slices_buf: [revocation.MAX_CLASS_TAGS][]const u8 = undefined;
    const tags = out_header.tagSlices(&tag_slices_buf);
    if (revocations.isRevoked(out_header.epoch, &out_header.capsule_id, out_header.runnerIdSlice(), tags)) {
        return error.Revoked;
    }

    const age_blob = capsule_bytes[2 + hdr_bytes.len ..];
    var frame_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = bundle.unsealXWing(age_blob, sk_broker, &frame_buf) catch |err| return vault.mapBundleError(err);
    const plain = try vault.decodePaddedFrame(.record, frame);

    try decodeActionPayload(plain, out_payload);

    var actual_hdr_hash: [HEADER_HASH_LEN]u8 = undefined;
    std.crypto.hash.Blake3.hash(hdr_bytes, &actual_hdr_hash, .{});
    if (!std.crypto.timing_safe.eql([HEADER_HASH_LEN]u8, actual_hdr_hash, out_payload.header_hash)) {
        return error.HeaderTampered;
    }

    if (out_payload.expires_at != 0 and now_unix >= out_payload.expires_at) {
        return error.Expired;
    }
}

/// Verifies a sender-constrained Ed25519 Proof-of-Possession signature over
/// `(capsule_id, method, host, path, timestamp_unix, nonce)`.
pub fn verifyPop(
    payload: *const ActionPayload,
    capsule_id: *const revocation.CapsuleId,
    method: []const u8,
    host: []const u8,
    path: []const u8,
    timestamp_unix: u64,
    nonce: *const [POP_NONCE_LEN]u8,
    signature_bytes: *const [POP_SIG_LEN]u8,
    now_unix: u64,
    max_skew_secs: u64,
) Error!void {
    if (!payload.require_pop) return;
    const delta = if (now_unix >= timestamp_unix) now_unix - timestamp_unix else timestamp_unix - now_unix;
    if (delta > max_skew_secs) return error.InvalidPop;

    var msg_hash: [32]u8 = undefined;
    computePopDigest(capsule_id, method, host, path, timestamp_unix, nonce, &msg_hash);

    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(payload.pop_ed25519_pk) catch return error.InvalidPop;
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(signature_bytes.*);
    sig.verify(&msg_hash, pk) catch return error.InvalidPop;
}

pub fn computePopDigest(
    capsule_id: *const revocation.CapsuleId,
    method: []const u8,
    host: []const u8,
    path: []const u8,
    timestamp_unix: u64,
    nonce: *const [POP_NONCE_LEN]u8,
    out_digest: *[32]u8,
) void {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("caisson-pop-v1\x00");
    hasher.update(capsule_id);
    hasher.update("\x00");
    hasher.update(method);
    hasher.update("\x00");
    hasher.update(host);
    hasher.update("\x00");
    hasher.update(path);
    hasher.update("\x00");
    var ts_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts_le, timestamp_unix, .little);
    hasher.update(&ts_le);
    hasher.update(nonce);
    hasher.final(out_digest);
}

test "Action Capsule seal, pre-unseal revocation, header tamper rejection, caveats, and Ed25519 PoP" {
    var sk_broker: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_broker.deinit();
    sk_broker.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x31)));
    var pk_broker: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_broker, &pk_broker);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk_broker }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x41)));
    const nonce_stream: [stream.NONCE_LEN]u8 = @splat(0x51);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x61)));

    const pop_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x71)) catch unreachable;

    var hdr: CapsuleHeader = .{ .capsule_id = @splat(0xaa), .epoch = 2 };
    try hdr.setRunnerId("runner-gmail-01");
    try hdr.addTag("runners");
    try hdr.addTag("gmail");

    var payload: ActionPayload = .{
        .issued_at = 1_700_000_000,
        .expires_at = 0, // long-term capsule
        .high_privilege = true,
        .require_pop = true,
        .pop_ed25519_pk = pop_kp.public_key.toBytes(),
        .method_mask = .read_only,
        .inject_mode = .oauth_refresh,
    };
    defer payload.deinit();
    try payload.addAllowedHost("gmail.googleapis.com");
    try payload.addAllowedPath("/gmail/v1/users/me/messages");
    try payload.secret.set("1//refresh-token-secret");

    var wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const capsule_bytes = try sealCapsuleDeterministic(&hdr, &payload, &recipients, &file_key, &nonce_stream, &seeds, &wire);

    var rev: revocation.RevocationStore = .{};
    var out_hdr: CapsuleHeader = .{};
    var out_pay: ActionPayload = .{};
    defer out_pay.deinit();

    // Valid unseal + caveat enforcement + Ed25519 PoP verification
    try unsealCheckedXWing(capsule_bytes, &rev, 1_700_001_000, &sk_broker, &out_hdr, &out_pay);
    try std.testing.expectEqualStrings("1//refresh-token-secret", out_pay.secret.slice());
    try out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/123");
    try std.testing.expectError(error.MethodDenied, out_pay.evaluateRequest("POST", "gmail.googleapis.com", "/gmail/v1/users/me/messages"));
    try std.testing.expectError(error.HostDenied, out_pay.evaluateRequest("GET", "evil.example.com", "/gmail/v1/users/me/messages"));
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/../../settings"));

    const pop_nonce: [POP_NONCE_LEN]u8 = @splat(0x99);
    var digest: [32]u8 = undefined;
    computePopDigest(&out_hdr.capsule_id, "GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/123", 1_700_001_000, &pop_nonce, &digest);
    const sig = try pop_kp.sign(&digest, null);
    const sig_bytes = sig.toBytes();
    try verifyPop(&out_pay, &out_hdr.capsule_id, "GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/123", 1_700_001_000, &pop_nonce, &sig_bytes, 1_700_001_005, 60);

    // Sibling routes, percent-encoded traversal, backslashes, and control chars must fail closed
    try out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages");
    try out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages?q=unread");
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages-admin"));
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/%2e%2e/settings"));
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/%2E%2E/settings"));
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages/%2fadmin"));
    try std.testing.expectError(error.PathDenied, out_pay.evaluateRequest("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages\\admin"));

    // Custom header name must reject CRLF, colons, spaces, and control characters
    try std.testing.expectError(error.InvalidCapsule, out_pay.setHeaderName("X-Api-Key: a\r\nX-Admin"));
    try std.testing.expectError(error.InvalidCapsule, out_pay.setHeaderName("X Bad"));
    try out_pay.setHeaderName("X-Api-Key");

    // Sealing must reject file_key overlapping outer header prefix of `out` without mutating it
    var alias_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = @splat(0x42);
    const aliased_fk: *const wipe.Secret(stanza.FILE_KEY_LEN) = @ptrCast(&alias_buf[0]);
    try std.testing.expectError(
        error.OverlappingBuffers,
        sealCapsuleDeterministic(&hdr, &payload, &recipients, aliased_fk, &nonce_stream, &seeds, &alias_buf),
    );
    try std.testing.expectEqual(@as(u8, 0x42), alias_buf[0]);

    // Tampering outer header fails closed with HeaderTampered and wipes out_pay
    var tampered_wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    @memcpy(tampered_wire[0..capsule_bytes.len], capsule_bytes);
    tampered_wire[7] ^= 0x01; // flip a byte in outer capsule_id
    try std.testing.expectError(error.HeaderTampered, unsealCheckedXWing(tampered_wire[0..capsule_bytes.len], &rev, 1_700_001_000, &sk_broker, &out_hdr, &out_pay));
    try std.testing.expectEqual(@as(usize, 0), out_pay.secret.len);

    // Re-unseal valid capsule, then verify early Revoked error wipes stale secret in out_payload
    try unsealCheckedXWing(capsule_bytes, &rev, 1_700_001_000, &sk_broker, &out_hdr, &out_pay);
    try std.testing.expectEqualStrings("1//refresh-token-secret", out_pay.secret.slice());
    try rev.revokeTag("gmail", 0);
    try std.testing.expectError(error.Revoked, unsealCheckedXWing(capsule_bytes, &rev, 1_700_001_000, &sk_broker, &out_hdr, &out_pay));
    try std.testing.expectEqual(@as(usize, 0), out_pay.secret.len);
}

test "CapsuleHeader and ActionPayload seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5003_beef_cafe);
    const rng = prng.random();

    var hdr: CapsuleHeader = .{ .capsule_id = @splat(0x42), .epoch = 1 };
    try hdr.setRunnerId("runner-01");
    hdr.assertInvariants();

    var pay: ActionPayload = .{ .issued_at = 1_700_000_000 };
    defer pay.deinit();
    pay.assertInvariants();

    var wire_buf: [MAX_OUTER_HEADER_LEN]u8 = undefined;
    const good_tags = [_][]const u8{ "api", "API", "infra", "prod", "read", "svc" };
    const good_hosts = [_][]const u8{ "api.example.com", "hooks.example.com", "cdn.example.com" };
    const good_paths = [_][]const u8{ "/v1/", "/v2/items", "/health" };

    for (0..200) |_| {
        const op = rng.uintLessThan(u8, 6);
        switch (op) {
            0 => {
                const t = good_tags[rng.uintLessThan(usize, good_tags.len)];
                const before = hdr.stateHash64();
                if (hdr.addTag(t)) |_| {} else |_| {
                    try std.testing.expectEqual(before, hdr.stateHash64());
                }
                hdr.assertInvariants();
            },
            1 => {
                const before = hdr.stateHash64();
                try std.testing.expectError(error.InvalidIdentifier, hdr.setRunnerId("bad runner"));
                try std.testing.expectEqual(before, hdr.stateHash64());
                try std.testing.expectError(error.InvalidIdentifier, hdr.addTag("bad tag!"));
                try std.testing.expectEqual(before, hdr.stateHash64());
                hdr.assertInvariants();
            },
            2 => {
                const encoded = try hdr.encode(&wire_buf);
                var decoded: CapsuleHeader = .{};
                _ = try CapsuleHeader.decode(encoded, &decoded);
                decoded.assertInvariants();
                try std.testing.expectEqual(hdr.stateHash64(), decoded.stateHash64());
                // Corrupt/truncated decode into live header must preserve state.
                const before = hdr.stateHash64();
                try std.testing.expectError(error.InvalidCapsule, CapsuleHeader.decode(encoded[0 .. encoded.len - 1], &hdr));
                try std.testing.expectEqual(before, hdr.stateHash64());
                hdr.assertInvariants();
            },
            3 => {
                const host = good_hosts[rng.uintLessThan(usize, good_hosts.len)];
                const before = pay.stateHash64();
                if (pay.addAllowedHost(host)) |_| {} else |_| {
                    try std.testing.expectEqual(before, pay.stateHash64());
                }
                pay.assertInvariants();
            },
            4 => {
                const path = good_paths[rng.uintLessThan(usize, good_paths.len)];
                const before = pay.stateHash64();
                if (pay.addAllowedPath(path)) |_| {} else |_| {
                    try std.testing.expectEqual(before, pay.stateHash64());
                }
                pay.assertInvariants();
            },
            else => {
                const before = pay.stateHash64();
                try std.testing.expectError(error.InvalidCapsule, pay.addAllowedHost("*.evil.com"));
                try std.testing.expectEqual(before, pay.stateHash64());
                try std.testing.expectError(error.InvalidCapsule, pay.addAllowedPath("relative/path"));
                try std.testing.expectEqual(before, pay.stateHash64());
                pay.assertInvariants();
            },
        }
    }
}
