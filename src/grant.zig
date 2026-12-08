const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");
const session = @import("session.zig");
const lease = @import("lease.zig");
const vault = @import("vault.zig");

pub const GRANT_MAGIC = "CSG1";
pub const GRANT_VERSION: u8 = 1;

pub const MAX_GRANT_ENTRIES: usize = 16;
pub const MAX_ENDPOINT_LEN: usize = 256;
pub const MAX_SECRET_LEN: usize = 2048;
pub const MAX_GRANT_TTL_SECS: u64 = 15 * 60; // 15-minute ceiling for ephemeral caller grants

/// Upper bound for a serialized `LeaseGrant` plaintext payload.
pub const MAX_PLAIN_GRANT_BYTES: usize = 64 * 1024;
/// Upper bound for an X-Wing sealed `LeaseGrant` wire blob.
pub const MAX_SEALED_GRANT_BYTES: usize = MAX_PLAIN_GRANT_BYTES + stanza.MAX_HEADER_LEN + 4096;

pub const Error = error{
    InvalidFormat,
    UnsupportedVersion,
    ExternalLocalOnlyDisallowed,
    SigningKeyExportDisallowed,
    InvalidIdentifier,
    InvalidEnvName,
    InvalidOrigin,
    InvalidPlaceholder,
    InvalidEndpoint,
    InvalidSecret,
    InvalidTtl,
    SessionExpired,
    TooManyEntries,
    DuplicateEntry,
    UnsupportedRecipient,
    OutputTooSmall,
    OverlappingBuffers,
    AuthenticationFailed,
    SealFailed,
    UnsealFailed,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn isValidEndpoint(s: []const u8) bool {
    if (s.len == 0 or s.len > MAX_ENDPOINT_LEN) return false;
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn isValidPlaceholder(s: []const u8) bool {
    if (s.len != lease.PLACEHOLDER_LEN) return false;
    if (!std.mem.startsWith(u8, s, lease.PLACEHOLDER_PREFIX)) return false;
    for (s[lease.PLACEHOLDER_PREFIX.len..]) |c| {
        const hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!hex) return false;
    }
    return true;
}

fn isAllZero(bytes: []const u8) bool {
    var acc: u8 = 0;
    for (bytes) |b| acc |= b;
    return acc == 0;
}

pub const GrantEntry = struct {
    lease_id: [lease.LEASE_ID_LEN]u8 = @splat(0),
    kind: lease.LeaseKind = .ephemeral_token,
    item_name: [lease.MAX_ITEM_NAME_LEN]u8 = @splat(0),
    item_name_len: u8 = 0,
    env_name: [lease.MAX_ENV_NAME_LEN]u8 = @splat(0),
    env_name_len: u8 = 0,
    origin: [lease.MAX_ORIGIN_LEN]u8 = @splat(0),
    origin_len: u8 = 0,
    handle_name: [lease.MAX_HANDLE_NAME_LEN]u8 = @splat(0),
    handle_name_len: u8 = 0,
    placeholder: [lease.PLACEHOLDER_LEN]u8 = @splat(0),
    has_placeholder: bool = false,
    endpoint: [MAX_ENDPOINT_LEN]u8 = @splat(0),
    endpoint_len: u16 = 0,
    secret: vault.RedactedBuffer(MAX_SECRET_LEN) = .{},
    expires_at: u64 = 0,

    pub fn itemNameSlice(self: *const GrantEntry) []const u8 {
        return self.item_name[0..@min(self.item_name_len, lease.MAX_ITEM_NAME_LEN)];
    }

    pub fn envNameSlice(self: *const GrantEntry) []const u8 {
        return self.env_name[0..@min(self.env_name_len, lease.MAX_ENV_NAME_LEN)];
    }

    pub fn originSlice(self: *const GrantEntry) []const u8 {
        return self.origin[0..@min(self.origin_len, lease.MAX_ORIGIN_LEN)];
    }

    pub fn handleNameSlice(self: *const GrantEntry) []const u8 {
        return self.handle_name[0..@min(self.handle_name_len, lease.MAX_HANDLE_NAME_LEN)];
    }

    pub fn placeholderSlice(self: *const GrantEntry) ?[]const u8 {
        if (!self.has_placeholder) return null;
        return &self.placeholder;
    }

    pub fn endpointSlice(self: *const GrantEntry) []const u8 {
        return self.endpoint[0..@min(self.endpoint_len, MAX_ENDPOINT_LEN)];
    }

    pub fn secretSlice(self: *const GrantEntry) []const u8 {
        return self.secret.slice();
    }

    pub fn deinit(self: *GrantEntry) void {
        wipe.array(self.lease_id.len, &self.lease_id);
        wipe.array(self.item_name.len, &self.item_name);
        wipe.array(self.env_name.len, &self.env_name);
        wipe.array(self.origin.len, &self.origin);
        wipe.array(self.handle_name.len, &self.handle_name);
        wipe.array(self.placeholder.len, &self.placeholder);
        wipe.array(self.endpoint.len, &self.endpoint);
        self.secret.deinit();
        self.kind = .ephemeral_token;
        self.item_name_len = 0;
        self.env_name_len = 0;
        self.origin_len = 0;
        self.handle_name_len = 0;
        self.has_placeholder = false;
        self.endpoint_len = 0;
        self.expires_at = 0;
    }

    pub fn initEphemeralToken(
        lease_id: *const [lease.LEASE_ID_LEN]u8,
        item_name: []const u8,
        env_name: []const u8,
        secret: []const u8,
        expires_at: u64,
    ) Error!GrantEntry {
        if (!lease.isValidIdent(item_name, lease.MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;
        if (!lease.isValidEnvName(env_name)) return error.InvalidEnvName;
        if (secret.len == 0 or secret.len > MAX_SECRET_LEN) return error.InvalidSecret;
        var e: GrantEntry = .{
            .lease_id = lease_id.*,
            .kind = .ephemeral_token,
            .item_name_len = @intCast(item_name.len),
            .env_name_len = @intCast(env_name.len),
            .expires_at = expires_at,
        };
        @memcpy(e.item_name[0..item_name.len], item_name);
        @memcpy(e.env_name[0..env_name.len], env_name);
        e.secret.set(secret) catch return error.InvalidSecret;
        return e;
    }

    pub fn initBrokeredOrigin(
        lease_id: *const [lease.LEASE_ID_LEN]u8,
        item_name: []const u8,
        env_name: []const u8,
        origin_raw: []const u8,
        placeholder: *const [lease.PLACEHOLDER_LEN]u8,
        secret: []const u8,
        expires_at: u64,
    ) Error!GrantEntry {
        if (!lease.isValidIdent(item_name, lease.MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;
        if (!lease.isValidEnvName(env_name)) return error.InvalidEnvName;
        if (!isValidPlaceholder(placeholder)) return error.InvalidPlaceholder;
        if (secret.len == 0 or secret.len > MAX_SECRET_LEN) return error.InvalidSecret;
        var e: GrantEntry = .{
            .lease_id = lease_id.*,
            .kind = .brokered_origin,
            .item_name_len = @intCast(item_name.len),
            .env_name_len = @intCast(env_name.len),
            .placeholder = placeholder.*,
            .has_placeholder = true,
            .expires_at = expires_at,
        };
        const nlen = lease.normalizeOrigin(origin_raw, &e.origin) catch return error.InvalidOrigin;
        e.origin_len = @intCast(nlen);
        @memcpy(e.item_name[0..item_name.len], item_name);
        @memcpy(e.env_name[0..env_name.len], env_name);
        e.secret.set(secret) catch return error.InvalidSecret;
        return e;
    }

    pub fn initSigningHandle(
        lease_id: *const [lease.LEASE_ID_LEN]u8,
        item_name: []const u8,
        handle_name: []const u8,
        endpoint: []const u8,
        expires_at: u64,
    ) Error!GrantEntry {
        if (!lease.isValidIdent(item_name, lease.MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;
        if (!lease.isValidIdent(handle_name, lease.MAX_HANDLE_NAME_LEN)) return error.InvalidIdentifier;
        if (!isValidEndpoint(endpoint)) return error.InvalidEndpoint;
        var e: GrantEntry = .{
            .lease_id = lease_id.*,
            .kind = .signing_handle,
            .item_name_len = @intCast(item_name.len),
            .handle_name_len = @intCast(handle_name.len),
            .endpoint_len = @intCast(endpoint.len),
            .expires_at = expires_at,
        };
        @memcpy(e.item_name[0..item_name.len], item_name);
        @memcpy(e.handle_name[0..handle_name.len], handle_name);
        @memcpy(e.endpoint[0..endpoint.len], endpoint);
        return e;
    }

    pub fn validate(self: *const GrantEntry, grant_issued_at: u64, grant_expires_at: u64) Error!void {
        if (self.item_name_len > lease.MAX_ITEM_NAME_LEN or !lease.isValidIdent(self.itemNameSlice(), lease.MAX_ITEM_NAME_LEN)) {
            return error.InvalidIdentifier;
        }
        if (self.expires_at <= grant_issued_at or self.expires_at > grant_expires_at) {
            return error.InvalidTtl;
        }
        if (self.env_name_len > lease.MAX_ENV_NAME_LEN) return error.InvalidEnvName;
        if (self.origin_len > lease.MAX_ORIGIN_LEN) return error.InvalidOrigin;
        if (self.handle_name_len > lease.MAX_HANDLE_NAME_LEN) return error.InvalidIdentifier;
        if (self.endpoint_len > MAX_ENDPOINT_LEN) return error.InvalidEndpoint;
        if (self.secret.len > MAX_SECRET_LEN) return error.InvalidSecret;

        switch (self.kind) {
            .external_local_only => return error.ExternalLocalOnlyDisallowed,
            .ephemeral_token => {
                if (!lease.isValidEnvName(self.envNameSlice())) return error.InvalidEnvName;
                if (self.origin_len != 0 or self.handle_name_len != 0 or self.has_placeholder or self.endpoint_len != 0) {
                    return error.InvalidFormat;
                }
                if (self.secret.len == 0) return error.InvalidSecret;
            },
            .brokered_origin => {
                if (!lease.isValidEnvName(self.envNameSlice())) return error.InvalidEnvName;
                var norm: [lease.MAX_ORIGIN_LEN]u8 = undefined;
                const nlen = lease.normalizeOrigin(self.originSlice(), &norm) catch return error.InvalidOrigin;
                if (!std.mem.eql(u8, norm[0..nlen], self.originSlice())) return error.InvalidOrigin;
                if (!self.has_placeholder or !isValidPlaceholder(&self.placeholder)) return error.InvalidPlaceholder;
                if (self.handle_name_len != 0 or self.endpoint_len != 0) return error.InvalidFormat;
                if (self.secret.len == 0) return error.InvalidSecret;
            },
            .signing_handle => {
                if (!lease.isValidIdent(self.handleNameSlice(), lease.MAX_HANDLE_NAME_LEN)) return error.InvalidIdentifier;
                if (!isValidEndpoint(self.endpointSlice())) return error.InvalidEndpoint;
                if (self.env_name_len != 0 or self.origin_len != 0 or self.has_placeholder) {
                    return error.InvalidFormat;
                }
                if (self.secret.len != 0) return error.SigningKeyExportDisallowed;
            },
        }
    }
};

/// Single-runner, bounded-TTL capability grant sealed by a custody daemon to a
/// caller's ephemeral in-memory X-Wing public key.
///
/// Security invariants:
/// - `expires_at` is strictly clamped to `<= session_expires_at` and `<= issued_at + MAX_GRANT_TTL_SECS`.
/// - `.external_local_only` is never permitted inside a grant.
/// - `.signing_handle` entries carry only per-runner endpoint metadata and MUST have `secret.len == 0`.
pub const LeaseGrant = struct {
    session_id: [session.SESSION_ID_LEN]u8 = @splat(0),
    runner_id: [lease.MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    issued_at: u64 = 0,
    expires_at: u64 = 0,
    entries: [MAX_GRANT_ENTRIES]GrantEntry = @splat(.{}),
    entry_count: usize = 0,

    pub fn runnerIdSlice(self: *const LeaseGrant) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, lease.MAX_RUNNER_ID_LEN)];
    }

    pub fn entrySlice(self: *const LeaseGrant) []const GrantEntry {
        return self.entries[0..@min(self.entry_count, MAX_GRANT_ENTRIES)];
    }

    pub fn deinit(self: *LeaseGrant) void {
        wipe.array(self.session_id.len, &self.session_id);
        wipe.array(self.runner_id.len, &self.runner_id);
        for (&self.entries) |*e| e.deinit();
        self.runner_id_len = 0;
        self.issued_at = 0;
        self.expires_at = 0;
        self.entry_count = 0;
    }

    /// Initializes a new grant header, clamping `expires_at` to `<= session_expires_at`.
    /// Leaves `self` untouched on validation error.
    pub fn init(
        self: *LeaseGrant,
        session_id: *const [session.SESSION_ID_LEN]u8,
        runner_id: []const u8,
        now_unix: u64,
        requested_ttl_secs: u64,
        session_expires_at: u64,
    ) Error!void {
        const self_bytes = std.mem.asBytes(self);
        if (slicesOverlap(self_bytes, session_id) or slicesOverlap(self_bytes, runner_id)) {
            return error.OverlappingBuffers;
        }
        if (!lease.isValidIdent(runner_id, lease.MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        if (requested_ttl_secs == 0 or requested_ttl_secs > MAX_GRANT_TTL_SECS) return error.InvalidTtl;
        if (session_expires_at <= now_unix) return error.SessionExpired;

        const raw_exp = std.math.add(u64, now_unix, requested_ttl_secs) catch return error.InvalidTtl;
        const clamped_exp = @min(raw_exp, session_expires_at);
        if (clamped_exp <= now_unix) return error.SessionExpired;

        self.deinit();
        self.session_id = session_id.*;
        @memcpy(self.runner_id[0..runner_id.len], runner_id);
        self.runner_id_len = @intCast(runner_id.len);
        self.issued_at = now_unix;
        self.expires_at = clamped_exp;
        self.entry_count = 0;
    }

    pub fn isActive(self: *const LeaseGrant, now_unix: u64) bool {
        if (self.runner_id_len == 0 or self.expires_at <= self.issued_at) return false;
        return now_unix >= self.issued_at and now_unix < self.expires_at;
    }

    /// Appends a validated `GrantEntry`, clamping or checking expiry against `self.expires_at`.
    /// Leaves `self` untouched on any error.
    pub fn addEntry(self: *LeaseGrant, entry: *const GrantEntry) Error!void {
        if (self.runner_id_len == 0 or self.expires_at <= self.issued_at) return error.InvalidFormat;
        if (self.entry_count >= MAX_GRANT_ENTRIES) return error.TooManyEntries;
        try entry.validate(self.issued_at, self.expires_at);

        for (self.entries[0..self.entry_count]) |*existing| {
            if (std.crypto.timing_safe.eql([lease.LEASE_ID_LEN]u8, existing.lease_id, entry.lease_id)) {
                return error.DuplicateEntry;
            }
            if (std.mem.eql(u8, existing.itemNameSlice(), entry.itemNameSlice())) {
                return error.DuplicateEntry;
            }
            if (entry.env_name_len > 0 and existing.env_name_len > 0 and
                std.mem.eql(u8, existing.envNameSlice(), entry.envNameSlice()))
            {
                return error.DuplicateEntry;
            }
            if (entry.handle_name_len > 0 and existing.handle_name_len > 0 and
                std.mem.eql(u8, existing.handleNameSlice(), entry.handleNameSlice()))
            {
                return error.DuplicateEntry;
            }
            if (entry.has_placeholder and existing.has_placeholder and
                std.crypto.timing_safe.eql([lease.PLACEHOLDER_LEN]u8, existing.placeholder, entry.placeholder))
            {
                return error.DuplicateEntry;
            }
        }

        self.entries[self.entry_count] = entry.*;
        self.entry_count += 1;
    }

    pub fn assertInvariants(self: *const LeaseGrant) void {
        std.debug.assert(self.entry_count <= MAX_GRANT_ENTRIES);
        const count = @min(self.entry_count, MAX_GRANT_ENTRIES);
        if (self.runner_id_len == 0) {
            std.debug.assert(self.entry_count == 0);
            std.debug.assert(self.issued_at == 0 and self.expires_at == 0);
            std.debug.assert(isAllZero(&self.session_id));
            return;
        }
        std.debug.assert(lease.isValidIdent(self.runnerIdSlice(), lease.MAX_RUNNER_ID_LEN));
        std.debug.assert(self.expires_at > self.issued_at);
        std.debug.assert(self.expires_at - self.issued_at <= MAX_GRANT_TTL_SECS);

        for (self.entries[0..count], 0..) |*e, i| {
            std.debug.assert(e.kind != .external_local_only);
            std.debug.assert(e.expires_at > self.issued_at and e.expires_at <= self.expires_at);
            if (e.kind == .signing_handle) {
                std.debug.assert(e.secret.len == 0);
                std.debug.assert(e.endpoint_len > 0);
            }
            for (self.entries[i + 1 .. count]) |*other| {
                std.debug.assert(!std.mem.eql(u8, &e.lease_id, &other.lease_id));
                std.debug.assert(!std.mem.eql(u8, e.itemNameSlice(), other.itemNameSlice()));
            }
        }
        for (self.entries[count..]) |*unused| {
            std.debug.assert(unused.item_name_len == 0);
            std.debug.assert(unused.secret.len == 0);
            std.debug.assert(isAllZero(&unused.secret.storage.bytes));
        }
    }

    pub fn stateHash64(self: *const LeaseGrant) u64 {
        var h = std.hash.Wyhash.init(0xca15_5021_0001_0001);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;

        h.update(&self.session_id);
        h.update(&.{self.runner_id_len});
        h.update(self.runnerIdSlice());
        std.mem.writeInt(u64, &buf8, self.issued_at, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, self.expires_at, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, @intCast(self.entry_count), .little);
        h.update(&buf8);

        for (self.entrySlice()) |*e| {
            h.update(&e.lease_id);
            h.update(&.{@backingInt(e.kind)});
            h.update(&.{e.item_name_len});
            h.update(e.itemNameSlice());
            h.update(&.{e.env_name_len});
            h.update(e.envNameSlice());
            h.update(&.{e.origin_len});
            h.update(e.originSlice());
            h.update(&.{e.handle_name_len});
            h.update(e.handleNameSlice());
            h.update(&.{@intFromBool(e.has_placeholder)});
            if (e.has_placeholder) h.update(&e.placeholder);
            std.mem.writeInt(u64, &buf8, e.endpoint_len, .little);
            h.update(&buf8);
            h.update(e.endpointSlice());
            std.mem.writeInt(u64, &buf8, @intCast(e.secret.len), .little);
            h.update(&buf8);
            h.update(e.secretSlice());
            std.mem.writeInt(u64, &buf8, e.expires_at, .little);
            h.update(&buf8);
        }
        return h.final();
    }

    /// Encodes a validated `LeaseGrant` into canonical binary `CSG1` wire format.
    /// Wipes any partially written bytes in `out` if encoding fails.
    pub fn encode(self: *const LeaseGrant, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;
        if (self.runner_id_len == 0 or self.runner_id_len > lease.MAX_RUNNER_ID_LEN) return error.InvalidIdentifier;
        if (!lease.isValidIdent(self.runnerIdSlice(), lease.MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        if (self.expires_at <= self.issued_at or self.expires_at - self.issued_at > MAX_GRANT_TTL_SECS) {
            return error.InvalidTtl;
        }
        if (self.entry_count > MAX_GRANT_ENTRIES) return error.TooManyEntries;

        const entries = self.entrySlice();
        for (entries, 0..) |*e, i| {
            try e.validate(self.issued_at, self.expires_at);
            for (entries[0..i]) |*prev| {
                if (std.crypto.timing_safe.eql([lease.LEASE_ID_LEN]u8, prev.lease_id, e.lease_id)) return error.DuplicateEntry;
                if (std.mem.eql(u8, prev.itemNameSlice(), e.itemNameSlice())) return error.DuplicateEntry;
                if (e.env_name_len > 0 and prev.env_name_len > 0 and std.mem.eql(u8, prev.envNameSlice(), e.envNameSlice())) {
                    return error.DuplicateEntry;
                }
                if (e.handle_name_len > 0 and prev.handle_name_len > 0 and std.mem.eql(u8, prev.handleNameSlice(), e.handleNameSlice())) {
                    return error.DuplicateEntry;
                }
                if (e.has_placeholder and prev.has_placeholder and std.crypto.timing_safe.eql([lease.PLACEHOLDER_LEN]u8, prev.placeholder, e.placeholder)) {
                    return error.DuplicateEntry;
                }
            }
        }

        var pos: usize = 0;
        errdefer wipe.slice(out[0..pos]);

        const putBytes = struct {
            fn run(dst: []u8, p: *usize, src: []const u8) Error!void {
                if (src.len > dst.len - p.*) return error.OutputTooSmall;
                @memcpy(dst[p.*..][0..src.len], src);
                p.* += src.len;
            }
        }.run;
        const putU8 = struct {
            fn run(dst: []u8, p: *usize, v: u8) Error!void {
                if (p.* >= dst.len) return error.OutputTooSmall;
                dst[p.*] = v;
                p.* += 1;
            }
        }.run;
        const putU16 = struct {
            fn run(dst: []u8, p: *usize, v: u16) Error!void {
                if (2 > dst.len - p.*) return error.OutputTooSmall;
                std.mem.writeInt(u16, dst[p.*..][0..2], v, .little);
                p.* += 2;
            }
        }.run;
        const putU64 = struct {
            fn run(dst: []u8, p: *usize, v: u64) Error!void {
                if (8 > dst.len - p.*) return error.OutputTooSmall;
                std.mem.writeInt(u64, dst[p.*..][0..8], v, .little);
                p.* += 8;
            }
        }.run;

        try putBytes(out, &pos, GRANT_MAGIC);
        try putU8(out, &pos, GRANT_VERSION);
        try putU8(out, &pos, self.runner_id_len);
        try putU8(out, &pos, @intCast(self.entry_count));
        try putU8(out, &pos, 0); // reserved
        try putBytes(out, &pos, &self.session_id);
        try putU64(out, &pos, self.issued_at);
        try putU64(out, &pos, self.expires_at);
        try putBytes(out, &pos, self.runnerIdSlice());

        for (entries) |*e| {
            try putBytes(out, &pos, &e.lease_id);
            try putU8(out, &pos, @backingInt(e.kind));
            try putU8(out, &pos, e.item_name_len);
            try putU8(out, &pos, e.env_name_len);
            try putU8(out, &pos, e.origin_len);
            try putU8(out, &pos, e.handle_name_len);
            try putU8(out, &pos, @intFromBool(e.has_placeholder));
            try putU16(out, &pos, e.endpoint_len);
            try putU16(out, &pos, @intCast(e.secret.len));
            try putU64(out, &pos, e.expires_at);
            try putBytes(out, &pos, e.itemNameSlice());
            try putBytes(out, &pos, e.envNameSlice());
            try putBytes(out, &pos, e.originSlice());
            try putBytes(out, &pos, e.handleNameSlice());
            if (e.has_placeholder) try putBytes(out, &pos, &e.placeholder);
            try putBytes(out, &pos, e.endpointSlice());
            try putBytes(out, &pos, e.secretSlice());
        }

        if (pos > MAX_PLAIN_GRANT_BYTES) return error.OutputTooSmall;
        return out[0..pos];
    }

    /// Two-pass zero-heap atomic decode of `CSG1` bytes into `out`.
    /// Pass 1 validates all framing, bounds, kinds, invariants, and uniqueness without
    /// modifying `out`, so `out` is untouched on any error.
    pub fn decode(raw: []const u8, out: *LeaseGrant) Error!void {
        if (slicesOverlap(raw, std.mem.asBytes(out))) return error.OverlappingBuffers;
        if (raw.len > MAX_PLAIN_GRANT_BYTES) return error.InvalidFormat;

        const Header = struct {
            runner_id: []const u8,
            session_id: *const [session.SESSION_ID_LEN]u8,
            issued_at: u64,
            expires_at: u64,
            entry_count: usize,
            entries_offset: usize,
        };

        const parseHeader = struct {
            fn run(buf: []const u8) Error!Header {
                const fixed_len = 4 + 1 + 1 + 1 + 1 + session.SESSION_ID_LEN + 8 + 8;
                if (buf.len < fixed_len) return error.InvalidFormat;
                if (!std.mem.eql(u8, buf[0..4], GRANT_MAGIC)) return error.InvalidFormat;
                if (buf[4] != GRANT_VERSION) return error.UnsupportedVersion;
                const runner_len = buf[5];
                const entry_count: usize = buf[6];
                if (buf[7] != 0) return error.InvalidFormat;
                if (entry_count > MAX_GRANT_ENTRIES) return error.TooManyEntries;

                const sid: *const [session.SESSION_ID_LEN]u8 = buf[8..][0..session.SESSION_ID_LEN];
                const issued_at = std.mem.readInt(u64, buf[8 + session.SESSION_ID_LEN ..][0..8], .little);
                const expires_at = std.mem.readInt(u64, buf[16 + session.SESSION_ID_LEN ..][0..8], .little);
                if (expires_at <= issued_at or expires_at - issued_at > MAX_GRANT_TTL_SECS) {
                    return error.InvalidTtl;
                }
                if (fixed_len + runner_len > buf.len) return error.InvalidFormat;
                const runner_id = buf[fixed_len..][0..runner_len];
                if (!lease.isValidIdent(runner_id, lease.MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
                return .{
                    .runner_id = runner_id,
                    .session_id = sid,
                    .issued_at = issued_at,
                    .expires_at = expires_at,
                    .entry_count = entry_count,
                    .entries_offset = fixed_len + runner_len,
                };
            }
        }.run;

        const RawEntryView = struct {
            lease_id: *const [lease.LEASE_ID_LEN]u8,
            kind: lease.LeaseKind,
            item_name: []const u8,
            env_name: []const u8,
            origin: []const u8,
            handle_name: []const u8,
            placeholder: ?*const [lease.PLACEHOLDER_LEN]u8,
            endpoint: []const u8,
            secret: []const u8,
            expires_at: u64,
        };

        const hdr = try parseHeader(raw);
        var views: [MAX_GRANT_ENTRIES]RawEntryView = undefined;
        var pos: usize = hdr.entries_offset;

        for (0..hdr.entry_count) |idx| {
            const entry_fixed = lease.LEASE_ID_LEN + 1 + 1 + 1 + 1 + 1 + 1 + 2 + 2 + 8;
            if (entry_fixed > raw.len - pos) return error.InvalidFormat;

            const lid: *const [lease.LEASE_ID_LEN]u8 = raw[pos..][0..lease.LEASE_ID_LEN];
            pos += lease.LEASE_ID_LEN;
            const kind_raw = raw[pos];
            pos += 1;
            const kind: lease.LeaseKind = switch (kind_raw) {
                @backingInt(lease.LeaseKind.ephemeral_token) => .ephemeral_token,
                @backingInt(lease.LeaseKind.brokered_origin) => .brokered_origin,
                @backingInt(lease.LeaseKind.signing_handle) => .signing_handle,
                @backingInt(lease.LeaseKind.external_local_only) => return error.ExternalLocalOnlyDisallowed,
                else => return error.InvalidFormat,
            };
            const item_len = raw[pos];
            pos += 1;
            const env_len = raw[pos];
            pos += 1;
            const origin_len = raw[pos];
            pos += 1;
            const handle_len = raw[pos];
            pos += 1;
            const has_ph_byte = raw[pos];
            pos += 1;
            if (has_ph_byte > 1) return error.InvalidFormat;
            const has_ph = has_ph_byte == 1;
            const endpoint_len = std.mem.readInt(u16, raw[pos..][0..2], .little);
            pos += 2;
            const secret_len = std.mem.readInt(u16, raw[pos..][0..2], .little);
            pos += 2;
            const entry_exp = std.mem.readInt(u64, raw[pos..][0..8], .little);
            pos += 8;

            if (item_len > lease.MAX_ITEM_NAME_LEN) return error.InvalidIdentifier;
            if (env_len > lease.MAX_ENV_NAME_LEN) return error.InvalidEnvName;
            if (origin_len > lease.MAX_ORIGIN_LEN) return error.InvalidOrigin;
            if (handle_len > lease.MAX_HANDLE_NAME_LEN) return error.InvalidIdentifier;
            if (endpoint_len > MAX_ENDPOINT_LEN) return error.InvalidEndpoint;
            if (secret_len > MAX_SECRET_LEN) return error.InvalidSecret;
            if (entry_exp <= hdr.issued_at or entry_exp > hdr.expires_at) return error.InvalidTtl;

            const ph_len: usize = if (has_ph) lease.PLACEHOLDER_LEN else 0;
            const var_len: usize = @as(usize, item_len) + env_len + origin_len + handle_len + ph_len + endpoint_len + secret_len;
            if (var_len > raw.len - pos) return error.InvalidFormat;

            const item_name = raw[pos..][0..item_len];
            pos += item_len;
            const env_name = raw[pos..][0..env_len];
            pos += env_len;
            const origin = raw[pos..][0..origin_len];
            pos += origin_len;
            const handle_name = raw[pos..][0..handle_len];
            pos += handle_len;
            const placeholder: ?*const [lease.PLACEHOLDER_LEN]u8 = if (has_ph) blk: {
                const p: *const [lease.PLACEHOLDER_LEN]u8 = raw[pos..][0..lease.PLACEHOLDER_LEN];
                pos += lease.PLACEHOLDER_LEN;
                break :blk p;
            } else null;
            const endpoint = raw[pos..][0..endpoint_len];
            pos += endpoint_len;
            const secret = raw[pos..][0..secret_len];
            pos += secret_len;

            if (!lease.isValidIdent(item_name, lease.MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;
            switch (kind) {
                .ephemeral_token => {
                    if (!lease.isValidEnvName(env_name)) return error.InvalidEnvName;
                    if (origin_len != 0 or handle_len != 0 or has_ph or endpoint_len != 0) return error.InvalidFormat;
                    if (secret_len == 0) return error.InvalidSecret;
                },
                .brokered_origin => {
                    if (!lease.isValidEnvName(env_name)) return error.InvalidEnvName;
                    var norm: [lease.MAX_ORIGIN_LEN]u8 = undefined;
                    const nlen = lease.normalizeOrigin(origin, &norm) catch return error.InvalidOrigin;
                    if (!std.mem.eql(u8, norm[0..nlen], origin)) return error.InvalidOrigin;
                    if (!has_ph or !isValidPlaceholder(placeholder.?)) return error.InvalidPlaceholder;
                    if (handle_len != 0 or endpoint_len != 0) return error.InvalidFormat;
                    if (secret_len == 0) return error.InvalidSecret;
                },
                .signing_handle => {
                    if (!lease.isValidIdent(handle_name, lease.MAX_HANDLE_NAME_LEN)) return error.InvalidIdentifier;
                    if (!isValidEndpoint(endpoint)) return error.InvalidEndpoint;
                    if (env_len != 0 or origin_len != 0 or has_ph) return error.InvalidFormat;
                    if (secret_len != 0) return error.SigningKeyExportDisallowed;
                },
                .external_local_only => unreachable,
            }

            // Uniqueness checks against prior entries
            for (views[0..idx]) |prev| {
                if (std.crypto.timing_safe.eql([lease.LEASE_ID_LEN]u8, prev.lease_id.*, lid.*)) return error.DuplicateEntry;
                if (std.mem.eql(u8, prev.item_name, item_name)) return error.DuplicateEntry;
                if (env_len > 0 and prev.env_name.len > 0 and std.mem.eql(u8, prev.env_name, env_name)) return error.DuplicateEntry;
                if (handle_len > 0 and prev.handle_name.len > 0 and std.mem.eql(u8, prev.handle_name, handle_name)) return error.DuplicateEntry;
                if (placeholder != null and prev.placeholder != null and
                    std.crypto.timing_safe.eql([lease.PLACEHOLDER_LEN]u8, prev.placeholder.?.*, placeholder.?.*))
                {
                    return error.DuplicateEntry;
                }
            }

            views[idx] = .{
                .lease_id = lid,
                .kind = kind,
                .item_name = item_name,
                .env_name = env_name,
                .origin = origin,
                .handle_name = handle_name,
                .placeholder = placeholder,
                .endpoint = endpoint,
                .secret = secret,
                .expires_at = entry_exp,
            };
        }

        if (pos != raw.len) return error.InvalidFormat;

        // Pass 2: commit validated grant directly into `out` without stack copies of secrets.
        out.deinit();
        out.session_id = hdr.session_id.*;
        @memcpy(out.runner_id[0..hdr.runner_id.len], hdr.runner_id);
        out.runner_id_len = @intCast(hdr.runner_id.len);
        out.issued_at = hdr.issued_at;
        out.expires_at = hdr.expires_at;
        out.entry_count = hdr.entry_count;

        for (views[0..hdr.entry_count], 0..) |v, idx| {
            const dst = &out.entries[idx];
            dst.lease_id = v.lease_id.*;
            dst.kind = v.kind;
            dst.item_name_len = @intCast(v.item_name.len);
            dst.env_name_len = @intCast(v.env_name.len);
            dst.origin_len = @intCast(v.origin.len);
            dst.handle_name_len = @intCast(v.handle_name.len);
            dst.has_placeholder = v.placeholder != null;
            dst.endpoint_len = @intCast(v.endpoint.len);
            dst.expires_at = v.expires_at;
            @memcpy(dst.item_name[0..v.item_name.len], v.item_name);
            @memcpy(dst.env_name[0..v.env_name.len], v.env_name);
            @memcpy(dst.origin[0..v.origin.len], v.origin);
            @memcpy(dst.handle_name[0..v.handle_name.len], v.handle_name);
            if (v.placeholder) |p| dst.placeholder = p.*;
            @memcpy(dst.endpoint[0..v.endpoint.len], v.endpoint);
            dst.secret.set(v.secret) catch unreachable;
        }
    }

    /// Seals this `LeaseGrant` to an ephemeral X-Wing caller recipient (`age1pq1...`).
    /// Always wipes `plain_scratch` before returning (unless buffers overlap, in which
    /// case `error.OverlappingBuffers` is returned without mutating any argument).
    pub fn sealDeterministic(
        self: *const LeaseGrant,
        caller_recipient: bundle.Recipient,
        file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
        payload_nonce: *const [stream.NONCE_LEN]u8,
        encaps_seed: *const wipe.Secret(bundle.ENCAPS_SEED_LEN),
        plain_scratch: []u8,
        out_buf: []u8,
    ) Error![]u8 {
        const self_bytes = std.mem.asBytes(self);
        const fk_bytes = file_key.asSlice();
        const seed_bytes = encaps_seed.asSlice();
        if (slicesOverlap(plain_scratch, self_bytes) or
            slicesOverlap(plain_scratch, fk_bytes) or
            slicesOverlap(plain_scratch, payload_nonce) or
            slicesOverlap(plain_scratch, seed_bytes) or
            slicesOverlap(plain_scratch, out_buf) or
            slicesOverlap(out_buf, self_bytes) or
            slicesOverlap(out_buf, fk_bytes) or
            slicesOverlap(out_buf, payload_nonce) or
            slicesOverlap(out_buf, seed_bytes))
        {
            return error.OverlappingBuffers;
        }
        defer wipe.slice(plain_scratch);
        if (caller_recipient != .mlkem768_x25519) return error.UnsupportedRecipient;

        const plain = try self.encode(plain_scratch);
        const recipients = [_]bundle.Recipient{caller_recipient};
        const seeds: *const [1]wipe.Secret(bundle.ENCAPS_SEED_LEN) = @ptrCast(encaps_seed);
        return bundle.sealDeterministic(&recipients, file_key, payload_nonce, seeds, plain, out_buf) catch |err| switch (err) {
            error.OutputTooSmall => return error.OutputTooSmall,
            else => return error.SealFailed,
        };
    }

    /// Unseals a `LeaseGrant` sealed to `caller_sk` into `out_grant` atomically.
    /// Always wipes `plain_scratch` before returning (unless buffers overlap, in which
    /// case `error.OverlappingBuffers` is returned without mutating any argument);
    /// leaves `out_grant` untouched on error.
    pub fn unsealXWing(
        sealed_blob: []const u8,
        caller_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
        plain_scratch: []u8,
        out_grant: *LeaseGrant,
    ) Error!void {
        const out_bytes = std.mem.asBytes(out_grant);
        if (slicesOverlap(sealed_blob, plain_scratch) or
            slicesOverlap(plain_scratch, caller_sk.asSlice()) or
            slicesOverlap(plain_scratch, out_bytes) or
            slicesOverlap(sealed_blob, out_bytes))
        {
            return error.OverlappingBuffers;
        }
        defer wipe.slice(plain_scratch);

        const plain = bundle.unsealXWing(sealed_blob, caller_sk, plain_scratch) catch |err| switch (err) {
            error.AuthenticationFailed, error.NoMatchingIdentity, error.InvalidMac => return error.AuthenticationFailed,
            error.OutputTooSmall => return error.OutputTooSmall,
            else => return error.UnsealFailed,
        };
        try decode(plain, out_grant);
    }
};

// ---------------------------------------------------------------------------
// Tests & Seeded Adversarial DST
// ---------------------------------------------------------------------------

test "LeaseGrant clamps TTL to session_expires_at and rejects expired sessions" {
    const sid: [session.SESSION_ID_LEN]u8 = @splat(0x11);
    var g: LeaseGrant = .{};
    defer g.deinit();

    // Requested 600s, but session expires in 120s -> clamped to now + 120.
    // Colon in runner_id matches lease.isValidIdent rules.
    try g.init(&sid, "agent:1", 1000, 600, 1120);
    g.assertInvariants();
    try std.testing.expectEqual(@as(u64, 1120), g.expires_at);
    try std.testing.expect(g.isActive(1000));
    try std.testing.expect(g.isActive(1119));
    try std.testing.expect(!g.isActive(1120));

    // Expired session fails closed without mutating `g`.
    const before = g.stateHash64();
    try std.testing.expectError(error.SessionExpired, g.init(&sid, "agent-2", 2000, 60, 2000));
    try std.testing.expectEqual(before, g.stateHash64());

    // Self-aliased init fails closed without mutating `g`.
    try std.testing.expectError(error.OverlappingBuffers, g.init(&g.session_id, "agent-2", 1000, 60, 1120));
    try std.testing.expectEqual(before, g.stateHash64());
    try std.testing.expectError(error.OverlappingBuffers, g.init(&sid, g.runnerIdSlice(), 1000, 60, 1120));
    try std.testing.expectEqual(before, g.stateHash64());

    // TTL above MAX_GRANT_TTL_SECS fails closed.
    try std.testing.expectError(error.InvalidTtl, g.init(&sid, "agent-2", 1000, MAX_GRANT_TTL_SECS + 1, 999999));
    try std.testing.expectEqual(before, g.stateHash64());
}

test "LeaseGrant enforces zero signing-key export, external_local_only ban, redaction, and X-Wing seal/unseal round-trip" {
    const gpa = std.testing.allocator;
    const sid: [session.SESSION_ID_LEN]u8 = @splat(0x21);

    const g = try gpa.create(LeaseGrant);
    g.* = .{};
    defer {
        g.deinit();
        gpa.destroy(g);
    }

    try g.init(&sid, "runner-alpha", 5000, 300, 5200);

    const lid1: [lease.LEASE_ID_LEN]u8 = @splat(0x01);
    const lid2: [lease.LEASE_ID_LEN]u8 = @splat(0x02);
    const lid3: [lease.LEASE_ID_LEN]u8 = @splat(0x03);
    var ph: [lease.PLACEHOLDER_LEN]u8 = undefined;
    const ph_ent: [lease.PLACEHOLDER_ENTROPY_LEN]u8 = @splat(0xab);
    lease.formatPlaceholder(&ph_ent, &ph);

    // Lowercase env_name is rejected identically to src/lease.zig.
    try std.testing.expectError(
        error.InvalidEnvName,
        GrantEntry.initEphemeralToken(&lid1, "gh_token", "gh_token", "ghp_secret_1", 5150),
    );

    var e1 = try GrantEntry.initEphemeralToken(&lid1, "gh_token", "GH_TOKEN", "ghp_secret_1", 5150);
    defer e1.deinit();
    var e2 = try GrantEntry.initBrokeredOrigin(&lid2, "openai_key", "OPENAI_KEY", "API.OpenAI.com:443", &ph, "sk_live_2", 5200);
    defer e2.deinit();
    var e3 = try GrantEntry.initSigningHandle(&lid3, "git_key", "git_commit", "/run/user/1000/caisson/ssh-a.sock", 5180);
    defer e3.deinit();

    // Formatting secret or entry must never reveal raw secret bytes.
    var fmt_buf: [512]u8 = undefined;
    const fmt_secret = try std.fmt.bufPrint(&fmt_buf, "{f}", .{e1.secret});
    try std.testing.expectEqualStrings("[REDACTED]", fmt_secret);
    const fmt_any = try std.fmt.bufPrint(&fmt_buf, "{any}", .{e1.secret});
    try std.testing.expect(std.mem.indexOf(u8, fmt_any, "ghp_secret_1") == null);

    try g.addEntry(&e1);
    try g.addEntry(&e2);
    try g.addEntry(&e3);
    g.assertInvariants();

    // Signing handle with non-empty secret must fail closed without mutating `g`.
    const before = g.stateHash64();
    var bad_sign = e3;
    defer bad_sign.deinit();
    bad_sign.lease_id = @splat(0x04);
    @memcpy(bad_sign.item_name[0..8], "bad_sign");
    bad_sign.item_name_len = 8;
    @memcpy(bad_sign.handle_name[0..8], "bad_hndl");
    bad_sign.handle_name_len = 8;
    try bad_sign.secret.set("x");
    try std.testing.expectError(error.SigningKeyExportDisallowed, g.addEntry(&bad_sign));
    try std.testing.expectEqual(before, g.stateHash64());

    // external_local_only must fail closed.
    var bad_ext: GrantEntry = .{
        .lease_id = @splat(0x05),
        .kind = .external_local_only,
        .expires_at = 5100,
    };
    @memcpy(bad_ext.item_name[0..4], "ext1");
    bad_ext.item_name_len = 4;
    try std.testing.expectError(error.ExternalLocalOnlyDisallowed, g.addEntry(&bad_ext));
    try std.testing.expectEqual(before, g.stateHash64());

    // Partial encode failure (OutputTooSmall) must wipe any bytes already written.
    var tiny_out: [120]u8 = @splat(0xfe);
    try std.testing.expectError(error.OutputTooSmall, g.encode(&tiny_out));
    try std.testing.expect(std.mem.indexOf(u8, &tiny_out, "ghp_secret_1") == null);
    try std.testing.expectEqual(@as(u8, 0), tiny_out[0]);

    // Seal to ephemeral caller X-Wing keypair and unseal.
    var caller_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer caller_sk.deinit();
    @memset(caller_sk.asMutSlice(), 0x33);
    var caller_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&caller_sk, &caller_pk);

    var wrong_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer wrong_sk.deinit();
    @memset(wrong_sk.asMutSlice(), 0x44);

    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x55);
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x66);
    var enc_seed: wipe.Secret(bundle.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    @memset(enc_seed.asMutSlice(), 0x77);

    const plain_scratch = try gpa.alloc(u8, MAX_PLAIN_GRANT_BYTES);
    defer gpa.free(plain_scratch);
    const sealed_buf = try gpa.alloc(u8, MAX_SEALED_GRANT_BYTES);
    defer gpa.free(sealed_buf);

    // UnsupportedRecipient must still wipe plain_scratch.
    @memset(plain_scratch[0..32], 0xaa);
    try std.testing.expectError(
        error.UnsupportedRecipient,
        g.sealDeterministic(.{ .mlkem768_p256_tag = @splat(0x11) }, &fk, &nonce, &enc_seed, plain_scratch, sealed_buf),
    );
    try std.testing.expect(isAllZero(plain_scratch[0..32]));

    // Overlapping plain_scratch with key material must return OverlappingBuffers without wiping the key.
    try std.testing.expectError(
        error.OverlappingBuffers,
        g.sealDeterministic(.{ .mlkem768_x25519 = caller_pk }, &fk, &nonce, &enc_seed, fk.asMutSlice(), sealed_buf),
    );
    try std.testing.expectEqual(@as(u8, 0x55), fk.asSlice()[0]);

    const sealed = try g.sealDeterministic(
        .{ .mlkem768_x25519 = caller_pk },
        &fk,
        &nonce,
        &enc_seed,
        plain_scratch,
        sealed_buf,
    );

    // Scratch buffer must be wiped after sealDeterministic.
    try std.testing.expect(isAllZero(plain_scratch));

    const opened = try gpa.create(LeaseGrant);
    opened.* = .{};
    defer {
        opened.deinit();
        gpa.destroy(opened);
    }

    // Overlapping plain_scratch with caller_sk must fail without wiping caller_sk.
    try std.testing.expectError(
        error.OverlappingBuffers,
        LeaseGrant.unsealXWing(sealed, &caller_sk, caller_sk.asMutSlice(), opened),
    );
    try std.testing.expectEqual(@as(u8, 0x33), caller_sk.asSlice()[0]);

    // Wrong caller key must fail closed with AuthenticationFailed and leave `opened` untouched.
    const empty_hash = opened.stateHash64();
    try std.testing.expectError(
        error.AuthenticationFailed,
        LeaseGrant.unsealXWing(sealed, &wrong_sk, plain_scratch, opened),
    );
    try std.testing.expectEqual(empty_hash, opened.stateHash64());

    // Correct caller key succeeds and preserves exact state hash.
    try LeaseGrant.unsealXWing(sealed, &caller_sk, plain_scratch, opened);
    try std.testing.expect(isAllZero(plain_scratch));
    opened.assertInvariants();
    try std.testing.expectEqual(g.stateHash64(), opened.stateHash64());
    try std.testing.expectEqualStrings("api.openai.com:443", opened.entries[1].originSlice());
    try std.testing.expectEqualStrings("/run/user/1000/caisson/ssh-a.sock", opened.entries[2].endpointSlice());
    try std.testing.expectEqual(@as(usize, 0), opened.entries[2].secret.len);

    // Tampering with ciphertext fails closed without mutating `opened`.
    const opened_hash = opened.stateHash64();
    sealed_buf[sealed.len - 1] ^= 0x01;
    try std.testing.expectError(
        error.AuthenticationFailed,
        LeaseGrant.unsealXWing(sealed_buf[0..sealed.len], &caller_sk, plain_scratch, opened),
    );
    try std.testing.expectEqual(opened_hash, opened.stateHash64());
}

test "LeaseGrant seeded adversarial DST: atomicity, codec fuzzing, and invariant preservation" {
    const gpa = std.testing.allocator;
    const g = try gpa.create(LeaseGrant);
    g.* = .{};
    defer {
        g.deinit();
        gpa.destroy(g);
    }
    const decoded = try gpa.create(LeaseGrant);
    decoded.* = .{};
    defer {
        decoded.deinit();
        gpa.destroy(decoded);
    }
    const wire = try gpa.alloc(u8, MAX_PLAIN_GRANT_BYTES);
    defer gpa.free(wire);

    var prng = std.Random.DefaultPrng.init(0xca15_5021_d570_0001);
    const rng = prng.random();

    const sid: [session.SESSION_ID_LEN]u8 = @splat(0xaa);
    try g.init(&sid, "dst-runner", 10_000, 600, 10_500);
    g.assertInvariants();

    var step: usize = 0;
    while (step < 120) : (step += 1) {
        const before = g.stateHash64();
        const op = rng.intRangeAtMost(u8, 0, 5);
        switch (op) {
            0 => {
                // Valid ephemeral_token entry (may hit DuplicateEntry or TooManyEntries)
                var lid: [lease.LEASE_ID_LEN]u8 = undefined;
                rng.bytes(&lid);
                var item_buf: [16]u8 = undefined;
                const item = std.fmt.bufPrint(&item_buf, "item_{d}", .{rng.intRangeAtMost(u8, 0, 20)}) catch unreachable;
                var env_buf: [16]u8 = undefined;
                const env = std.fmt.bufPrint(&env_buf, "ENV_{d}", .{rng.intRangeAtMost(u8, 0, 20)}) catch unreachable;
                var e = GrantEntry.initEphemeralToken(&lid, item, env, "tok-val", g.expires_at) catch unreachable;
                defer e.deinit();
                if (g.addEntry(&e)) |_| {
                    g.assertInvariants();
                } else |_| {
                    try std.testing.expectEqual(before, g.stateHash64());
                }
            },
            1 => {
                // Hostile: signing_handle with leaked secret -> must fail & preserve hash
                var lid: [lease.LEASE_ID_LEN]u8 = undefined;
                rng.bytes(&lid);
                var e = GrantEntry.initSigningHandle(&lid, "sign_x", "h_x", "/tmp/x.sock", g.expires_at) catch unreachable;
                defer e.deinit();
                try e.secret.set("B");
                try std.testing.expectError(error.SigningKeyExportDisallowed, g.addEntry(&e));
                try std.testing.expectEqual(before, g.stateHash64());
            },
            2 => {
                // Hostile: entry expires after grant_expires_at -> must fail & preserve hash
                var lid: [lease.LEASE_ID_LEN]u8 = undefined;
                rng.bytes(&lid);
                var e = GrantEntry.initEphemeralToken(&lid, "late_item", "LATE_ENV", "v", g.expires_at + 1) catch unreachable;
                defer e.deinit();
                try std.testing.expectError(error.InvalidTtl, g.addEntry(&e));
                try std.testing.expectEqual(before, g.stateHash64());
            },
            3 => {
                // Encode -> decode round-trip must preserve exact stateHash64
                const enc = try g.encode(wire);
                try LeaseGrant.decode(enc, decoded);
                decoded.assertInvariants();
                try std.testing.expectEqual(before, decoded.stateHash64());
            },
            4 => {
                // Corrupted / truncated wire bytes must fail closed without mutating `decoded`
                const enc = try g.encode(wire);
                const dec_before = decoded.stateHash64();
                const trunc_len = rng.intRangeAtMost(usize, 0, enc.len - 1);
                try std.testing.expect(std.meta.isError(LeaseGrant.decode(enc[0..trunc_len], decoded)));
                try std.testing.expectEqual(dec_before, decoded.stateHash64());
            },
            else => {
                // Reset grant with fresh clamped TTL
                const req_ttl = rng.intRangeAtMost(u64, 1, MAX_GRANT_TTL_SECS);
                const sess_exp = 10_000 + rng.intRangeAtMost(u64, 1, 1000);
                try g.init(&sid, "dst-runner", 10_000, req_ttl, sess_exp);
                g.assertInvariants();
                try std.testing.expect(g.expires_at <= sess_exp);
            },
        }
    }
}
