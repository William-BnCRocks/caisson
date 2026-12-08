const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");
const vault = @import("vault.zig");
const revocation = @import("revocation.zig");
const capsule = @import("capsule.zig");

pub const MAX_TOKEN_LEN: usize = 2048;
pub const MAX_ACCESS_CACHE_ENTRIES: usize = 16;
pub const MAX_REFRESH_LEASES: usize = 12;
pub const LEASE_WIRE_MAGIC = "COL1";
pub const LEASE_WIRE_VERSION: u8 = 2;
pub const MAX_LEASE_WIRE_LEN: usize = vault.MAX_BUCKET_LEN - vault.FRAME_HEADER_LEN;
pub const MAX_JSON_NESTING: usize = 16;

pub const Error = vault.Error || capsule.Error || error{
    StoreFull,
    InvalidToken,
    InvalidResponse,
    DuplicateCapsuleId,
    InvalidFormat,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn isValidTokenBytes(tok: []const u8) bool {
    if (tok.len == 0 or tok.len > MAX_TOKEN_LEN) return false;
    for (tok) |ch| {
        if (ch < 0x21 or ch == 0x7f) return false;
    }
    return true;
}

pub const AccessTokenEntry = struct {
    active: bool = false,
    header: capsule.CapsuleHeader = .{},
    capsule_digest: [32]u8 = @splat(0),
    expires_at: u64 = 0,
    token: vault.RedactedBuffer(MAX_TOKEN_LEN) = .{},

    pub fn deinit(self: *AccessTokenEntry) void {
        self.token.deinit();
        self.header = .{};
        wipe.array(32, &self.capsule_digest);
        self.expires_at = 0;
        self.active = false;
    }
};

/// Bounded in-RAM OAuth access-token cache keyed by `capsule_id`.
/// Host callers may lock the backing struct memory with `mlock`; `deinit()`
/// securely wipes every cached token, and `purgeRevoked()` immediately evicts
/// and wipes tokens matching any revoked capsule, runner, tag, or epoch.
pub const AccessTokenCache = struct {
    entries: [MAX_ACCESS_CACHE_ENTRIES]AccessTokenEntry = @splat(.{}),

    pub fn deinit(self: *AccessTokenCache) void {
        for (&self.entries) |*slot| {
            slot.deinit();
        }
    }

    pub fn assertInvariants(self: *const AccessTokenCache) void {
        for (&self.entries, 0..) |*slot, i| {
            if (!slot.active) {
                std.debug.assert(slot.token.len == 0);
                continue;
            }
            slot.header.assertInvariants();
            std.debug.assert(slot.token.len > 0 and slot.token.len <= MAX_TOKEN_LEN);
            for (self.entries[i + 1 ..]) |*other| {
                if (!other.active) continue;
                const same_key = std.mem.eql(u8, &slot.header.capsule_id, &other.header.capsule_id) and
                    std.mem.eql(u8, &slot.capsule_digest, &other.capsule_digest);
                std.debug.assert(!same_key);
            }
        }
    }

    fn stateHash64(self: *const AccessTokenCache) u64 {
        var h = std.hash.Wyhash.init(0xca15_5004_0001_0001);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf8, self.activeCount(), .little);
        h.update(&buf8);
        for (&self.entries) |*slot| {
            if (!slot.active) continue;
            std.mem.writeInt(u64, &buf8, slot.header.stateHash64(), .little);
            h.update(&buf8);
            h.update(&slot.capsule_digest);
            std.mem.writeInt(u64, &buf8, slot.expires_at, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, slot.token.len, .little);
            h.update(&buf8);
            h.update(slot.token.slice());
        }
        return h.final();
    }

    pub fn activeCount(self: *const AccessTokenCache) usize {
        var count: usize = 0;
        for (&self.entries) |*slot| {
            if (slot.active) count += 1;
        }
        return count;
    }

    /// Returns a cached access token slice if present and valid beyond `now_unix + skew_secs`.
    pub fn getValid(
        self: *const AccessTokenCache,
        capsule_id: *const revocation.CapsuleId,
        now_unix: u64,
        skew_secs: u64,
    ) ?[]const u8 {
        const zero_digest: [32]u8 = @splat(0);
        return self.getValidBound(capsule_id, &zero_digest, now_unix, skew_secs);
    }

    /// Returns a cached access token slice bound to both `capsule_id` and `capsule_digest`.
    pub fn getValidBound(
        self: *const AccessTokenCache,
        capsule_id: *const revocation.CapsuleId,
        capsule_digest: *const [32]u8,
        now_unix: u64,
        skew_secs: u64,
    ) ?[]const u8 {
        const threshold = std.math.add(u64, now_unix, skew_secs) catch return null;
        for (&self.entries) |*slot| {
            if (slot.active and
                std.mem.eql(u8, &slot.header.capsule_id, capsule_id) and
                std.crypto.timing_safe.eql([32]u8, slot.capsule_digest, capsule_digest.*))
            {
                if (slot.expires_at > threshold) {
                    return slot.token.slice();
                }
                return null;
            }
        }
        return null;
    }

    /// Inserts or updates a cached access token for `header.capsule_id`.
    pub fn put(
        self: *AccessTokenCache,
        header: *const capsule.CapsuleHeader,
        access_token: []const u8,
        expires_at: u64,
        now_unix: u64,
    ) Error!void {
        const zero_digest: [32]u8 = @splat(0);
        return self.putBound(header, &zero_digest, access_token, expires_at, now_unix);
    }

    /// Inserts or updates a cached access token bound to `(header.capsule_id, capsule_digest)`.
    /// Evicts expired entries first, then the soonest-expiring slot if full,
    /// wiping any displaced secret before overwriting.
    pub fn putBound(
        self: *AccessTokenCache,
        header: *const capsule.CapsuleHeader,
        capsule_digest: *const [32]u8,
        access_token: []const u8,
        expires_at: u64,
        now_unix: u64,
    ) Error!void {
        if (!isValidTokenBytes(access_token)) return error.InvalidToken;
        if (expires_at <= now_unix) return error.InvalidToken;
        if (header.runnerIdSlice().len == 0) return error.InvalidIdentifier;
        if (slicesOverlap(access_token, std.mem.asBytes(self)) or
            slicesOverlap(std.mem.asBytes(header), std.mem.asBytes(self)) or
            slicesOverlap(capsule_digest, std.mem.asBytes(self)))
        {
            return error.OverlappingBuffers;
        }

        // 1. Update existing slot for same (capsule_id, capsule_digest)
        for (&self.entries) |*slot| {
            if (slot.active and
                std.mem.eql(u8, &slot.header.capsule_id, &header.capsule_id) and
                std.crypto.timing_safe.eql([32]u8, slot.capsule_digest, capsule_digest.*))
            {
                slot.token.deinit();
                try slot.token.set(access_token);
                slot.header = header.*;
                slot.capsule_digest = capsule_digest.*;
                slot.expires_at = expires_at;
                return;
            }
        }

        // 2. Purge expired entries to reclaim space cleanly
        _ = self.purgeExpired(now_unix);

        // 3. Use first free slot
        for (&self.entries) |*slot| {
            if (!slot.active) {
                slot.deinit();
                try slot.token.set(access_token);
                slot.header = header.*;
                slot.capsule_digest = capsule_digest.*;
                slot.expires_at = expires_at;
                slot.active = true;
                return;
            }
        }

        // 4. Evict soonest-expiring slot (always wiping prior secret first)
        var victim: usize = 0;
        for (self.entries[1..], 1..) |*slot, idx| {
            if (slot.expires_at < self.entries[victim].expires_at) {
                victim = idx;
            }
        }
        self.entries[victim].deinit();
        try self.entries[victim].token.set(access_token);
        self.entries[victim].header = header.*;
        self.entries[victim].capsule_digest = capsule_digest.*;
        self.entries[victim].expires_at = expires_at;
        self.entries[victim].active = true;
    }

    pub fn purgeCapsule(self: *AccessTokenCache, capsule_id: *const revocation.CapsuleId) bool {
        var purged = false;
        for (&self.entries) |*slot| {
            if (slot.active and std.mem.eql(u8, &slot.header.capsule_id, capsule_id)) {
                slot.deinit();
                purged = true;
            }
        }
        return purged;
    }

    pub fn purgeExpired(self: *AccessTokenCache, now_unix: u64) usize {
        var purged: usize = 0;
        for (&self.entries) |*slot| {
            if (slot.active and slot.expires_at <= now_unix) {
                slot.deinit();
                purged += 1;
            }
        }
        return purged;
    }

    /// Immediately wipes every cached access token whose capsule, runner, tag,
    /// or epoch is revoked in `revocations`.
    pub fn purgeRevoked(self: *AccessTokenCache, revocations: *const revocation.RevocationStore) usize {
        var purged: usize = 0;
        var tag_buf: [revocation.MAX_CLASS_TAGS][]const u8 = undefined;
        for (&self.entries) |*slot| {
            if (!slot.active) continue;
            const tags = slot.header.tagSlices(&tag_buf);
            if (revocations.isRevoked(slot.header.epoch, &slot.header.capsule_id, slot.header.runnerIdSlice(), tags)) {
                slot.deinit();
                purged += 1;
            }
        }
        return purged;
    }
};

pub const RefreshLease = struct {
    active: bool = false,
    header: capsule.CapsuleHeader = .{},
    capsule_digest: [32]u8 = @splat(0),
    rotated_at: u64 = 0,
    generation: u64 = 0,
    refresh_token: vault.RedactedBuffer(MAX_TOKEN_LEN) = .{},

    pub fn deinit(self: *RefreshLease) void {
        self.refresh_token.deinit();
        self.header = .{};
        wipe.array(32, &self.capsule_digest);
        self.rotated_at = 0;
        self.generation = 0;
        self.active = false;
    }
};

/// Broker-side sealed lease store for rotating OAuth refresh tokens
/// (`capsule_id -> latest_refresh_token`). Never silently evicts active leases;
/// immediately wipes leases when their capsule, runner, tag, or epoch is revoked.
pub const RefreshLeaseStore = struct {
    leases: [MAX_REFRESH_LEASES]RefreshLease = @splat(.{}),

    pub fn deinit(self: *RefreshLeaseStore) void {
        for (&self.leases) |*slot| {
            slot.deinit();
        }
    }

    pub fn assertInvariants(self: *const RefreshLeaseStore) void {
        for (&self.leases, 0..) |*slot, i| {
            if (!slot.active) {
                std.debug.assert(slot.refresh_token.len == 0);
                continue;
            }
            slot.header.assertInvariants();
            std.debug.assert(slot.generation >= 1);
            std.debug.assert(slot.refresh_token.len > 0 and slot.refresh_token.len <= MAX_TOKEN_LEN);
            for (self.leases[i + 1 ..]) |*other| {
                if (!other.active) continue;
                const same_key = std.mem.eql(u8, &slot.header.capsule_id, &other.header.capsule_id) and
                    std.mem.eql(u8, &slot.capsule_digest, &other.capsule_digest);
                std.debug.assert(!same_key);
            }
        }
    }

    fn stateHash64(self: *const RefreshLeaseStore) u64 {
        var h = std.hash.Wyhash.init(0xca15_5004_0002_0002);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf8, self.activeCount(), .little);
        h.update(&buf8);
        for (&self.leases) |*slot| {
            if (!slot.active) continue;
            std.mem.writeInt(u64, &buf8, slot.header.stateHash64(), .little);
            h.update(&buf8);
            h.update(&slot.capsule_digest);
            std.mem.writeInt(u64, &buf8, slot.rotated_at, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, slot.generation, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, slot.refresh_token.len, .little);
            h.update(&buf8);
            h.update(slot.refresh_token.slice());
        }
        return h.final();
    }

    pub fn activeCount(self: *const RefreshLeaseStore) usize {
        var count: usize = 0;
        for (&self.leases) |*slot| {
            if (slot.active) count += 1;
        }
        return count;
    }

    pub fn get(self: *const RefreshLeaseStore, capsule_id: *const revocation.CapsuleId) ?[]const u8 {
        const zero_digest: [32]u8 = @splat(0);
        return self.getBound(capsule_id, &zero_digest);
    }

    pub fn getBound(
        self: *const RefreshLeaseStore,
        capsule_id: *const revocation.CapsuleId,
        capsule_digest: *const [32]u8,
    ) ?[]const u8 {
        for (&self.leases) |*slot| {
            if (slot.active and
                std.mem.eql(u8, &slot.header.capsule_id, capsule_id) and
                std.crypto.timing_safe.eql([32]u8, slot.capsule_digest, capsule_digest.*))
            {
                return slot.refresh_token.slice();
            }
        }
        return null;
    }

    pub fn set(
        self: *RefreshLeaseStore,
        header: *const capsule.CapsuleHeader,
        refresh_token: []const u8,
        now_unix: u64,
    ) Error!u64 {
        const zero_digest: [32]u8 = @splat(0);
        return self.setBound(header, &zero_digest, refresh_token, now_unix);
    }

    pub fn setBound(
        self: *RefreshLeaseStore,
        header: *const capsule.CapsuleHeader,
        capsule_digest: *const [32]u8,
        refresh_token: []const u8,
        now_unix: u64,
    ) Error!u64 {
        if (!isValidTokenBytes(refresh_token)) return error.InvalidToken;
        if (header.runnerIdSlice().len == 0) return error.InvalidIdentifier;
        if (slicesOverlap(refresh_token, std.mem.asBytes(self)) or
            slicesOverlap(std.mem.asBytes(header), std.mem.asBytes(self)) or
            slicesOverlap(capsule_digest, std.mem.asBytes(self)))
        {
            return error.OverlappingBuffers;
        }

        for (&self.leases) |*slot| {
            if (slot.active and
                std.mem.eql(u8, &slot.header.capsule_id, &header.capsule_id) and
                std.crypto.timing_safe.eql([32]u8, slot.capsule_digest, capsule_digest.*))
            {
                const next_gen = std.math.add(u64, slot.generation, 1) catch return error.InvalidFormat;
                slot.refresh_token.deinit();
                try slot.refresh_token.set(refresh_token);
                slot.header = header.*;
                slot.capsule_digest = capsule_digest.*;
                slot.rotated_at = now_unix;
                slot.generation = next_gen;
                return slot.generation;
            }
        }

        for (&self.leases) |*slot| {
            if (!slot.active) {
                slot.deinit();
                try slot.refresh_token.set(refresh_token);
                slot.header = header.*;
                slot.capsule_digest = capsule_digest.*;
                slot.rotated_at = now_unix;
                slot.generation = 1;
                slot.active = true;
                return 1;
            }
        }
        return error.StoreFull;
    }

    pub fn purgeCapsule(self: *RefreshLeaseStore, capsule_id: *const revocation.CapsuleId) bool {
        var purged = false;
        for (&self.leases) |*slot| {
            if (slot.active and std.mem.eql(u8, &slot.header.capsule_id, capsule_id)) {
                slot.deinit();
                purged = true;
            }
        }
        return purged;
    }

    pub fn purgeRevoked(self: *RefreshLeaseStore, revocations: *const revocation.RevocationStore) usize {
        var purged: usize = 0;
        var tag_buf: [revocation.MAX_CLASS_TAGS][]const u8 = undefined;
        for (&self.leases) |*slot| {
            if (!slot.active) continue;
            const tags = slot.header.tagSlices(&tag_buf);
            if (revocations.isRevoked(slot.header.epoch, &slot.header.capsule_id, slot.header.runnerIdSlice(), tags)) {
                slot.deinit();
                purged += 1;
            }
        }
        return purged;
    }

    pub fn encodePlaintext(self: *const RefreshLeaseStore, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;
        const cap = @min(out.len, MAX_LEASE_WIRE_LEN);
        if (cap < 7) return error.OutputTooSmall;

        var pos: usize = 0;
        errdefer wipe.slice(out[0..pos]);

        @memcpy(out[pos..][0..4], LEASE_WIRE_MAGIC);
        pos += 4;
        out[pos] = LEASE_WIRE_VERSION;
        pos += 1;

        const count = self.activeCount();
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(count), .little);
        pos += 2;

        var hdr_buf: [capsule.MAX_OUTER_HEADER_LEN]u8 = @splat(0);
        for (&self.leases) |*slot| {
            if (!slot.active) continue;
            const hdr_bytes = try slot.header.encode(&hdr_buf);
            const tok = slot.refresh_token.slice();
            if (!isValidTokenBytes(tok)) return error.InvalidToken;

            const needed = 2 + hdr_bytes.len + 32 + 8 + 8 + 2 + tok.len;
            if (pos + needed > cap) return error.OutputTooSmall;

            std.mem.writeInt(u16, out[pos..][0..2], @intCast(hdr_bytes.len), .little);
            pos += 2;
            @memcpy(out[pos..][0..hdr_bytes.len], hdr_bytes);
            pos += hdr_bytes.len;
            @memcpy(out[pos..][0..32], &slot.capsule_digest);
            pos += 32;
            std.mem.writeInt(u64, out[pos..][0..8], slot.rotated_at, .little);
            pos += 8;
            std.mem.writeInt(u64, out[pos..][0..8], slot.generation, .little);
            pos += 8;
            std.mem.writeInt(u16, out[pos..][0..2], @intCast(tok.len), .little);
            pos += 2;
            @memcpy(out[pos..][0..tok.len], tok);
            pos += tok.len;
        }
        return out[0..pos];
    }

    /// Decodes a serialized lease store atomically into `out`.
    /// On any parse or validation error, `out` is left completely untouched.
    pub fn decodePlaintext(src: []const u8, out: *RefreshLeaseStore) Error!void {
        if (slicesOverlap(src, std.mem.asBytes(out))) return error.OverlappingBuffers;
        if (src.len < 7 or src.len > MAX_LEASE_WIRE_LEN) return error.InvalidFormat;
        if (!std.mem.eql(u8, src[0..4], LEASE_WIRE_MAGIC)) return error.InvalidFormat;
        if (src[4] != LEASE_WIRE_VERSION) return error.UnsupportedVersion;

        const count: usize = std.mem.readInt(u16, src[5..7], .little);
        if (count > MAX_REFRESH_LEASES) return error.InvalidFormat;

        var tmp: RefreshLeaseStore = .{};
        defer tmp.deinit();

        var pos: usize = 7;
        for (0..count) |idx| {
            if (pos + 2 > src.len) return error.InvalidFormat;
            const hdr_len: usize = std.mem.readInt(u16, src[pos..][0..2], .little);
            pos += 2;
            if (hdr_len == 0 or hdr_len > capsule.MAX_OUTER_HEADER_LEN or pos + hdr_len > src.len) {
                return error.InvalidFormat;
            }
            var hdr: capsule.CapsuleHeader = .{};
            const consumed = capsule.CapsuleHeader.decode(src[pos..][0..hdr_len], &hdr) catch return error.InvalidFormat;
            if (consumed != hdr_len) return error.InvalidFormat;
            pos += hdr_len;

            if (pos + 32 + 8 + 8 + 2 > src.len) return error.InvalidFormat;
            var digest: [32]u8 = undefined;
            @memcpy(&digest, src[pos..][0..32]);
            pos += 32;

            for (tmp.leases[0..idx]) |*prev| {
                if (std.mem.eql(u8, &prev.header.capsule_id, &hdr.capsule_id) and
                    std.mem.eql(u8, &prev.capsule_digest, &digest))
                {
                    return error.DuplicateCapsuleId;
                }
            }

            const rotated_at = std.mem.readInt(u64, src[pos..][0..8], .little);
            pos += 8;
            const generation = std.mem.readInt(u64, src[pos..][0..8], .little);
            pos += 8;
            if (generation == 0 or generation == std.math.maxInt(u64)) return error.InvalidFormat;
            const tok_len: usize = std.mem.readInt(u16, src[pos..][0..2], .little);
            pos += 2;
            if (tok_len == 0 or tok_len > MAX_TOKEN_LEN or pos + tok_len > src.len) {
                return error.InvalidFormat;
            }
            const tok = src[pos..][0..tok_len];
            if (!isValidTokenBytes(tok)) return error.InvalidToken;
            pos += tok_len;

            tmp.leases[idx].active = true;
            tmp.leases[idx].header = hdr;
            tmp.leases[idx].capsule_digest = digest;
            tmp.leases[idx].rotated_at = rotated_at;
            tmp.leases[idx].generation = generation;
            try tmp.leases[idx].refresh_token.set(tok);
        }

        if (pos != src.len) return error.InvalidFormat;
        out.deinit();
        out.* = tmp;
    }

    /// Seals the rotating refresh-token lease store as a fixed-bucket padded `age v1.3` blob.
    pub fn sealDeterministic(
        self: *const RefreshLeaseStore,
        broker_recipients: []const bundle.Recipient,
        file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
        payload_nonce: *const [stream.NONCE_LEN]u8,
        encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
        out: []u8,
    ) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out) or
            slicesOverlap(std.mem.sliceAsBytes(broker_recipients), out) or
            slicesOverlap(file_key.asSlice(), out) or
            slicesOverlap(payload_nonce, out) or
            slicesOverlap(std.mem.sliceAsBytes(encaps_seeds), out))
        {
            return error.OverlappingBuffers;
        }

        var plain_buf: [MAX_LEASE_WIRE_LEN]u8 = @splat(0);
        defer wipe.array(plain_buf.len, &plain_buf);
        const plain = try self.encodePlaintext(&plain_buf);

        var frame_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
        defer wipe.array(frame_buf.len, &frame_buf);
        const frame = try vault.encodePaddedFrame(.record, plain, &frame_buf);

        return bundle.sealDeterministic(
            broker_recipients,
            file_key,
            payload_nonce,
            encaps_seeds,
            frame,
            out,
        ) catch |err| return vault.mapBundleError(err);
    }

    /// Atomically unseals a broker-encrypted `RefreshLeaseStore` blob into `out`.
    pub fn unsealXWing(
        age_blob: []const u8,
        sk_broker: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
        out: *RefreshLeaseStore,
    ) Error!void {
        if (slicesOverlap(age_blob, std.mem.asBytes(out)) or
            slicesOverlap(sk_broker.asSlice(), std.mem.asBytes(out)))
        {
            return error.OverlappingBuffers;
        }

        var frame_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
        defer wipe.array(frame_buf.len, &frame_buf);
        const frame = bundle.unsealXWing(age_blob, sk_broker, &frame_buf) catch |err| return vault.mapBundleError(err);
        const plain = try vault.decodePaddedFrame(.record, frame);
        try decodePlaintext(plain, out);
    }
};

fn isUnreservedUrlByte(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        ch == '-' or ch == '_' or ch == '.' or ch == '~';
}

fn appendPercentEncoded(out: []u8, pos: *usize, src: []const u8) Error!void {
    const hex = "0123456789ABCDEF";
    for (src) |ch| {
        if (isUnreservedUrlByte(ch)) {
            if (pos.* + 1 > out.len) return error.OutputTooSmall;
            out[pos.*] = ch;
            pos.* += 1;
        } else {
            if (pos.* + 3 > out.len) return error.OutputTooSmall;
            out[pos.*] = '%';
            out[pos.* + 1] = hex[ch >> 4];
            out[pos.* + 2] = hex[ch & 0x0f];
            pos.* += 3;
        }
    }
}

fn appendLiteral(out: []u8, pos: *usize, lit: []const u8) Error!void {
    if (pos.* + lit.len > out.len) return error.OutputTooSmall;
    @memcpy(out[pos.*..][0..lit.len], lit);
    pos.* += lit.len;
}

/// Formats an `application/x-www-form-urlencoded` OAuth2 refresh_token request body
/// without heap allocation, wiping partial output on error.
pub fn buildRefreshFormBody(
    refresh_token: []const u8,
    client_id: []const u8,
    client_secret: []const u8,
    out: []u8,
) Error![]u8 {
    if (slicesOverlap(refresh_token, out) or
        slicesOverlap(client_id, out) or
        slicesOverlap(client_secret, out))
    {
        return error.OverlappingBuffers;
    }
    if (!isValidTokenBytes(refresh_token)) return error.InvalidToken;

    var pos: usize = 0;
    errdefer wipe.slice(out[0..pos]);

    try appendLiteral(out, &pos, "grant_type=refresh_token&refresh_token=");
    try appendPercentEncoded(out, &pos, refresh_token);
    if (client_id.len > 0) {
        try appendLiteral(out, &pos, "&client_id=");
        try appendPercentEncoded(out, &pos, client_id);
    }
    if (client_secret.len > 0) {
        try appendLiteral(out, &pos, "&client_secret=");
        try appendPercentEncoded(out, &pos, client_secret);
    }
    return out[0..pos];
}

pub const TokenResponseMeta = struct {
    expires_at: u64,
    has_rotated_refresh: bool,
};

fn readJsonStringInto(
    scanner: *std.json.Scanner,
    out: *vault.RedactedBuffer(MAX_TOKEN_LEN),
) Error!void {
    out.deinit();
    errdefer out.deinit();

    var buf: [MAX_TOKEN_LEN]u8 = @splat(0);
    defer wipe.array(buf.len, &buf);
    var len: usize = 0;

    while (true) {
        const tok = scanner.next() catch return error.InvalidResponse;
        switch (tok) {
            .partial_string => |s| {
                if (len + s.len > MAX_TOKEN_LEN) return error.FieldTooLong;
                @memcpy(buf[len..][0..s.len], s);
                len += s.len;
            },
            .partial_string_escaped_1 => |arr| {
                if (len + 1 > MAX_TOKEN_LEN) return error.FieldTooLong;
                buf[len] = arr[0];
                len += 1;
            },
            .partial_string_escaped_2 => |arr| {
                if (len + 2 > MAX_TOKEN_LEN) return error.FieldTooLong;
                @memcpy(buf[len..][0..2], &arr);
                len += 2;
            },
            .partial_string_escaped_3 => |arr| {
                if (len + 3 > MAX_TOKEN_LEN) return error.FieldTooLong;
                @memcpy(buf[len..][0..3], &arr);
                len += 3;
            },
            .partial_string_escaped_4 => |arr| {
                if (len + 4 > MAX_TOKEN_LEN) return error.FieldTooLong;
                @memcpy(buf[len..][0..4], &arr);
                len += 4;
            },
            .string => |s| {
                if (len + s.len > MAX_TOKEN_LEN) return error.FieldTooLong;
                @memcpy(buf[len..][0..s.len], s);
                len += s.len;
                break;
            },
            else => return error.InvalidResponse,
        }
    }

    if (!isValidTokenBytes(buf[0..len])) return error.InvalidToken;
    try out.set(buf[0..len]);
}

fn readJsonKeyInto(scanner: *std.json.Scanner, key_buf: *[64]u8) Error!?[]const u8 {
    var len: usize = 0;
    var overflow = false;
    while (true) {
        const tok = scanner.next() catch return error.InvalidResponse;
        switch (tok) {
            .object_end => return null,
            .partial_string => |s| {
                if (len + s.len <= key_buf.len) {
                    @memcpy(key_buf[len..][0..s.len], s);
                    len += s.len;
                } else {
                    overflow = true;
                }
            },
            .partial_string_escaped_1 => |arr| {
                if (len + 1 <= key_buf.len) {
                    key_buf[len] = arr[0];
                    len += 1;
                } else overflow = true;
            },
            .partial_string_escaped_2 => |arr| {
                if (len + 2 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..2], &arr);
                    len += 2;
                } else overflow = true;
            },
            .partial_string_escaped_3 => |arr| {
                if (len + 3 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..3], &arr);
                    len += 3;
                } else overflow = true;
            },
            .partial_string_escaped_4 => |arr| {
                if (len + 4 <= key_buf.len) {
                    @memcpy(key_buf[len..][0..4], &arr);
                    len += 4;
                } else overflow = true;
            },
            .string => |s| {
                if (!overflow and len + s.len <= key_buf.len) {
                    @memcpy(key_buf[len..][0..s.len], s);
                    len += s.len;
                    return key_buf[0..len];
                }
                return key_buf[0..0];
            },
            else => return error.InvalidResponse,
        }
    }
}

fn skipJsonValueIterative(scanner: *std.json.Scanner) Error!void {
    var depth: usize = 0;
    while (true) {
        const tok = scanner.next() catch return error.InvalidResponse;
        switch (tok) {
            .object_begin, .array_begin => {
                depth += 1;
                if (depth > MAX_JSON_NESTING) return error.InvalidResponse;
            },
            .object_end, .array_end => {
                if (depth == 0) return error.InvalidResponse;
                depth -= 1;
                if (depth == 0) return;
            },
            .partial_string,
            .partial_string_escaped_1,
            .partial_string_escaped_2,
            .partial_string_escaped_3,
            .partial_string_escaped_4,
            .partial_number,
            => {},
            .string, .number, .true, .false, .null => {
                if (depth == 0) return;
            },
            else => return error.InvalidResponse,
        }
    }
}

/// Parses an OAuth2 JSON token response without heap allocation or recursion.
/// Extracts `access_token`, `expires_in` (seconds), and optional rotating `refresh_token`.
/// Always wipes `out_access` and `out_refresh` at entry and on any error.
pub fn parseTokenResponse(
    json_body: []const u8,
    now_unix: u64,
    out_access: *vault.RedactedBuffer(MAX_TOKEN_LEN),
    out_refresh: *vault.RedactedBuffer(MAX_TOKEN_LEN),
) Error!TokenResponseMeta {
    if (slicesOverlap(json_body, std.mem.asBytes(out_access)) or
        slicesOverlap(json_body, std.mem.asBytes(out_refresh)) or
        slicesOverlap(std.mem.asBytes(out_access), std.mem.asBytes(out_refresh)))
    {
        return error.OverlappingBuffers;
    }

    out_access.deinit();
    out_refresh.deinit();
    errdefer out_access.deinit();
    errdefer out_refresh.deinit();

    var scanner_mem: [256]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&scanner_mem);
    var scanner = std.json.Scanner.initCompleteInput(fba.allocator(), json_body);
    defer scanner.deinit();

    const first = scanner.next() catch return error.InvalidResponse;
    if (first != .object_begin) return error.InvalidResponse;

    var has_access = false;
    var has_refresh = false;
    var has_bearer_type = false;
    var expires_in: u64 = 0;
    var key_buf: [64]u8 = @splat(0);
    var type_buf: [64]u8 = @splat(0);

    while (try readJsonKeyInto(&scanner, &key_buf)) |key| {
        if (std.mem.eql(u8, key, "access_token")) {
            try readJsonStringInto(&scanner, out_access);
            has_access = true;
        } else if (std.mem.eql(u8, key, "refresh_token")) {
            try readJsonStringInto(&scanner, out_refresh);
            has_refresh = true;
        } else if (std.mem.eql(u8, key, "token_type")) {
            const tok_type = (try readJsonKeyInto(&scanner, &type_buf)) orelse return error.InvalidResponse;
            if (!std.ascii.eqlIgnoreCase(tok_type, "Bearer")) return error.InvalidResponse;
            has_bearer_type = true;
        } else if (std.mem.eql(u8, key, "expires_in")) {
            const num_tok = scanner.next() catch return error.InvalidResponse;
            switch (num_tok) {
                .number => |digits| {
                    expires_in = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidResponse;
                },
                else => return error.InvalidResponse,
            }
        } else {
            try skipJsonValueIterative(&scanner);
        }
    }

    const eof = scanner.next() catch return error.InvalidResponse;
    if (eof != .end_of_document) return error.InvalidResponse;
    if (!has_access or !has_bearer_type or expires_in == 0) return error.InvalidResponse;

    const expires_at = std.math.add(u64, now_unix, expires_in) catch return error.InvalidResponse;
    return .{
        .expires_at = expires_at,
        .has_rotated_refresh = has_refresh,
    };
}

test "AccessTokenCache caches, validates skew, evicts, and purges on hierarchical revocation" {
    var cache: AccessTokenCache = .{};
    defer cache.deinit();

    var hdr1: capsule.CapsuleHeader = .{ .capsule_id = @splat(0x11), .epoch = 2 };
    try hdr1.setRunnerId("runner-gmail-01");
    try hdr1.addTag("gmail");

    var hdr2: capsule.CapsuleHeader = .{ .capsule_id = @splat(0x22), .epoch = 2 };
    try hdr2.setRunnerId("runner-github-01");
    try hdr2.addTag("github");

    try cache.put(&hdr1, "ya29.access-token-1", 1_700_003_600, 1_700_000_000);
    try cache.put(&hdr2, "ghu_access-token-2", 1_700_003_600, 1_700_000_000);
    try std.testing.expectEqual(@as(usize, 2), cache.activeCount());

    try std.testing.expectEqualStrings("ya29.access-token-1", cache.getValid(&hdr1.capsule_id, 1_700_003_500, 60).?);
    try std.testing.expect(cache.getValid(&hdr1.capsule_id, 1_700_003_550, 60) == null);

    var rev: revocation.RevocationStore = .{};
    try rev.revokeTag("gmail", 0);
    try std.testing.expectEqual(@as(usize, 1), cache.purgeRevoked(&rev));
    try std.testing.expect(cache.getValid(&hdr1.capsule_id, 1_700_001_000, 60) == null);
    try std.testing.expectEqualStrings("ghu_access-token-2", cache.getValid(&hdr2.capsule_id, 1_700_001_000, 60).?);

    // Global epoch panic switch wipes remaining cached tokens
    rev.revokeAll(3);
    try std.testing.expectEqual(@as(usize, 1), cache.purgeRevoked(&rev));
    try std.testing.expectEqual(@as(usize, 0), cache.activeCount());
}

test "RefreshLeaseStore seals, unseals atomically, rotates, and wipes on revocation" {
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

    var store: RefreshLeaseStore = .{};
    defer store.deinit();

    var hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0xaa), .epoch = 1 };
    try hdr.setRunnerId("runner-linear-01");
    try hdr.addTag("runners");

    try std.testing.expectEqual(@as(u64, 1), try store.set(&hdr, "rt_v1_secret", 1_700_000_000));
    try std.testing.expectEqual(@as(u64, 2), try store.set(&hdr, "rt_v2_rotated", 1_700_000_500));
    try std.testing.expectEqualStrings("rt_v2_rotated", store.get(&hdr.capsule_id).?);

    var wire: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed = try store.sealDeterministic(&recipients, &file_key, &nonce_stream, &seeds, &wire);

    var restored: RefreshLeaseStore = .{};
    defer restored.deinit();
    try RefreshLeaseStore.unsealXWing(sealed, &sk_broker, &restored);
    try std.testing.expectEqualStrings("rt_v2_rotated", restored.get(&hdr.capsule_id).?);

    // Corrupt reload leaves live lease store untouched
    try std.testing.expectError(error.AuthenticationFailed, RefreshLeaseStore.unsealXWing(sealed[0 .. sealed.len - 4], &sk_broker, &restored));
    try std.testing.expectEqualStrings("rt_v2_rotated", restored.get(&hdr.capsule_id).?);

    // Runner revocation purges lease immediately
    var rev: revocation.RevocationStore = .{};
    try rev.revokeRunner("runner-linear-01", 0);
    try std.testing.expectEqual(@as(usize, 1), restored.purgeRevoked(&rev));
    try std.testing.expect(restored.get(&hdr.capsule_id) == null);
}

test "OAuth form encoding and zero-heap JSON token response parsing" {
    var form_buf: [512]u8 = undefined;
    const form = try buildRefreshFormBody("1//a+b=c", "cid-1", "sec/ret", &form_buf);
    try std.testing.expectEqualStrings(
        "grant_type=refresh_token&refresh_token=1%2F%2Fa%2Bb%3Dc&client_id=cid-1&client_secret=sec%2Fret",
        form,
    );

    const json =
        \\{"access_token":"ya29.fresh","expires_in":3600,"token_type":"Bearer","meta":{"nested":[1,2,3]},"refresh_token":"1//rotated"}
    ;
    var access: vault.RedactedBuffer(MAX_TOKEN_LEN) = .{};
    defer access.deinit();
    var refresh: vault.RedactedBuffer(MAX_TOKEN_LEN) = .{};
    defer refresh.deinit();

    const meta = try parseTokenResponse(json, 1_700_000_000, &access, &refresh);
    try std.testing.expectEqual(@as(u64, 1_700_003_600), meta.expires_at);
    try std.testing.expect(meta.has_rotated_refresh);
    try std.testing.expectEqualStrings("ya29.fresh", access.slice());
    try std.testing.expectEqualStrings("1//rotated", refresh.slice());

    // Missing or non-Bearer token_type must fail closed and wipe prior tokens
    try std.testing.expectError(
        error.InvalidResponse,
        parseTokenResponse("{\"access_token\":\"ya29.x\",\"expires_in\":3600}", 1_700_000_000, &access, &refresh),
    );
    try std.testing.expectEqual(@as(usize, 0), access.len);
    try std.testing.expectEqual(@as(usize, 0), refresh.len);
    try std.testing.expectError(
        error.InvalidResponse,
        parseTokenResponse("{\"access_token\":\"ya29.x\",\"expires_in\":3600,\"token_type\":\"DPoP\"}", 1_700_000_000, &access, &refresh),
    );

    // Empty runner_id and aliased header pointers must be rejected
    var cache: AccessTokenCache = .{};
    defer cache.deinit();
    const empty_hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0x55), .epoch = 1 };
    try std.testing.expectError(error.InvalidIdentifier, cache.put(&empty_hdr, "tok", 1_700_003_600, 1_700_000_000));

    var valid_hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0x55), .epoch = 1 };
    try valid_hdr.setRunnerId("runner-01");
    try cache.put(&valid_hdr, "tok", 1_700_003_600, 1_700_000_000);
    try std.testing.expectError(error.OverlappingBuffers, cache.put(&cache.entries[0].header, "tok2", 1_700_003_700, 1_700_000_000));

    // Max-u64 generation in wire bytes must be rejected on decode
    var store: RefreshLeaseStore = .{};
    defer store.deinit();
    _ = try store.set(&valid_hdr, "rt_1", 1_700_000_000);
    try std.testing.expectError(error.OverlappingBuffers, store.set(&store.leases[0].header, "rt_2", 1_700_000_100));
    var plain_wire: [256]u8 = undefined;
    const encoded = try store.encodePlaintext(&plain_wire);
    const hdr_len: usize = std.mem.readInt(u16, encoded[7..9], .little);
    const gen_off = 9 + hdr_len + 32 + 8;
    std.mem.writeInt(u64, encoded[gen_off..][0..8], std.math.maxInt(u64), .little);
    var decoded: RefreshLeaseStore = .{};
    defer decoded.deinit();
    try std.testing.expectError(error.InvalidFormat, RefreshLeaseStore.decodePlaintext(encoded, &decoded));
}

test "purgeCapsule wipes all digest variants and v1 lease blobs return UnsupportedVersion" {
    var cache: AccessTokenCache = .{};
    defer cache.deinit();
    var store: RefreshLeaseStore = .{};
    defer store.deinit();

    var hdr: capsule.CapsuleHeader = .{ .capsule_id = @splat(0x77), .epoch = 1 };
    try hdr.setRunnerId("runner-multi-01");
    const d1: [32]u8 = @splat(0x01);
    const d2: [32]u8 = @splat(0x02);

    try cache.putBound(&hdr, &d1, "ya29.tok1", 1_700_003_600, 1_700_000_000);
    try cache.putBound(&hdr, &d2, "ya29.tok2", 1_700_003_600, 1_700_000_000);
    try std.testing.expectEqual(@as(usize, 2), cache.activeCount());
    try std.testing.expect(cache.purgeCapsule(&hdr.capsule_id));
    try std.testing.expectEqual(@as(usize, 0), cache.activeCount());
    try std.testing.expect(cache.getValidBound(&hdr.capsule_id, &d1, 1_700_001_000, 60) == null);
    try std.testing.expect(cache.getValidBound(&hdr.capsule_id, &d2, 1_700_001_000, 60) == null);

    _ = try store.setBound(&hdr, &d1, "rt_d1", 1_700_000_000);
    _ = try store.setBound(&hdr, &d2, "rt_d2", 1_700_000_000);
    try std.testing.expectEqual(@as(usize, 2), store.activeCount());
    try std.testing.expect(store.purgeCapsule(&hdr.capsule_id));
    try std.testing.expectEqual(@as(usize, 0), store.activeCount());
    try std.testing.expect(store.getBound(&hdr.capsule_id, &d1) == null);
    try std.testing.expect(store.getBound(&hdr.capsule_id, &d2) == null);

    // Legacy v1 COL1 blob must fail with UnsupportedVersion rather than InvalidFormat
    const legacy_v1 = [_]u8{ 'C', 'O', 'L', '1', 1, 0, 0 };
    var out_store: RefreshLeaseStore = .{};
    defer out_store.deinit();
    try std.testing.expectError(error.UnsupportedVersion, RefreshLeaseStore.decodePlaintext(&legacy_v1, &out_store));
}

test "AccessTokenCache and RefreshLeaseStore seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5004_beef_cafe);
    const rng = prng.random();

    var cache: AccessTokenCache = .{};
    defer cache.deinit();
    var leases: RefreshLeaseStore = .{};
    defer leases.deinit();
    cache.assertInvariants();
    leases.assertInvariants();

    var rev: revocation.RevocationStore = .{};
    var plain_buf: [64 * 1024]u8 = undefined;
    defer wipe.array(plain_buf.len, &plain_buf);

    for (0..250) |step| {
        var hdr: capsule.CapsuleHeader = .{
            .capsule_id = @splat(@intCast(rng.uintLessThan(u8, 12) + 1)),
            .epoch = rng.uintLessThan(u64, 4) + 1,
        };
        try hdr.setRunnerId("r-dst");
        var digest: [32]u8 = @splat(@intCast(rng.uintLessThan(u8, 3) + 1));
        var tok_buf: [32]u8 = undefined;
        const tok = std.fmt.bufPrint(&tok_buf, "tok-{d}", .{step}) catch unreachable;

        const op = rng.uintLessThan(u8, 7);
        switch (op) {
            0 => {
                const now: u64 = 1_700_000_000 + rng.uintLessThan(u64, 200);
                const exp: u64 = now + rng.uintLessThan(u64, 500) + 1;
                const before = cache.stateHash64();
                if (cache.putBound(&hdr, &digest, tok, exp, now)) |_| {} else |_| {
                    try std.testing.expectEqual(before, cache.stateHash64());
                }
                cache.assertInvariants();
            },
            1 => {
                const before = cache.stateHash64();
                try std.testing.expectError(error.InvalidToken, cache.putBound(&hdr, &digest, "", 1_700_001_000, 1_700_000_000));
                try std.testing.expectEqual(before, cache.stateHash64());
                cache.assertInvariants();
            },
            2 => {
                const now: u64 = 1_700_000_000 + rng.uintLessThan(u64, 200);
                const before = leases.stateHash64();
                if (leases.setBound(&hdr, &digest, tok, now)) |_| {} else |_| {
                    try std.testing.expectEqual(before, leases.stateHash64());
                }
                leases.assertInvariants();
            },
            3 => {
                const before = leases.stateHash64();
                try std.testing.expectError(error.InvalidToken, leases.setBound(&hdr, &digest, "bad\r\ntok", 1_700_000_000));
                try std.testing.expectEqual(before, leases.stateHash64());
                leases.assertInvariants();
            },
            4 => {
                _ = cache.purgeExpired(1_700_000_000 + rng.uintLessThan(u64, 800));
                cache.assertInvariants();
            },
            5 => {
                if (rng.boolean()) {
                    try rev.revokeCapsule(hdr.capsule_id, 0);
                }
                _ = cache.purgeRevoked(&rev);
                _ = leases.purgeRevoked(&rev);
                cache.assertInvariants();
                leases.assertInvariants();
            },
            else => {
                const encoded = try leases.encodePlaintext(&plain_buf);
                var decoded: RefreshLeaseStore = .{};
                defer decoded.deinit();
                try RefreshLeaseStore.decodePlaintext(encoded, &decoded);
                decoded.assertInvariants();
                try std.testing.expectEqual(leases.stateHash64(), decoded.stateHash64());

                // Truncated/corrupt decode into live lease store must preserve state.
                const before = leases.stateHash64();
                try std.testing.expectError(error.InvalidFormat, RefreshLeaseStore.decodePlaintext(encoded[0 .. encoded.len - 1], &leases));
                try std.testing.expectEqual(before, leases.stateHash64());
                leases.assertInvariants();
            },
        }
    }
}
