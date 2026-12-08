const std = @import("std");
const wipe = @import("wipe.zig");

pub const CAPSULE_ID_LEN: usize = 16;
pub const MAX_RUNNER_ID_LEN: usize = 64;
pub const MAX_TAG_LEN: usize = 32;
pub const MAX_CLASS_TAGS: usize = 8;

pub const MAX_REVOKED_CAPSULES: usize = 256;
pub const MAX_REVOKED_RUNNERS: usize = 64;
pub const MAX_REVOKED_TAGS: usize = 64;

pub const WIRE_MAGIC = "CRV1";
pub const WIRE_VERSION: u8 = 1;

pub const CapsuleId = [CAPSULE_ID_LEN]u8;

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    InvalidFormat,
    UnsupportedVersion,
    StoreFull,
    InvalidIdentifier,
    TooManyTags,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

pub fn isValidIdentifier(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_' or ch == '.' or ch == ':' or ch == '/';
        if (!ok) return false;
    }
    return true;
}

pub const RevokedCapsule = struct {
    id: CapsuleId = @splat(0),
    /// 0 means non-expiring (never auto-pruned); non-zero is Unix seconds.
    expires_at: u64 = 0,
};

pub const RevokedRunner = struct {
    id: [MAX_RUNNER_ID_LEN]u8 = @splat(0),
    len: u8 = 0,
    expires_at: u64 = 0,

    pub fn slice(self: *const RevokedRunner) []const u8 {
        return self.id[0..@min(@as(usize, self.len), MAX_RUNNER_ID_LEN)];
    }
};

pub const RevokedTag = struct {
    tag: [MAX_TAG_LEN]u8 = @splat(0),
    len: u8 = 0,
    expires_at: u64 = 0,

    pub fn slice(self: *const RevokedTag) []const u8 {
        return self.tag[0..@min(@as(usize, self.len), MAX_TAG_LEN)];
    }
};

/// Zero-secret hierarchical revocation store checked *before* ML-KEM-768 unsealing.
/// Supports revoking by capsule ID (`--capsule`), runner ID (`--runner`),
/// class/category tag (`--tag infra`, `--tag runners`), or global panic epoch (`--all`).
pub const RevocationStore = struct {
    min_epoch: u64 = 1,
    capsules: [MAX_REVOKED_CAPSULES]RevokedCapsule = @splat(.{}),
    capsule_count: u16 = 0,
    runners: [MAX_REVOKED_RUNNERS]RevokedRunner = @splat(.{}),
    runner_count: u16 = 0,
    tags: [MAX_REVOKED_TAGS]RevokedTag = @splat(.{}),
    tag_count: u16 = 0,

    /// Verifies structural, identifier, and uniqueness invariants of the store.
    pub fn assertInvariants(self: *const RevocationStore) void {
        std.debug.assert(self.capsule_count <= MAX_REVOKED_CAPSULES);
        std.debug.assert(self.runner_count <= MAX_REVOKED_RUNNERS);
        std.debug.assert(self.tag_count <= MAX_REVOKED_TAGS);
        const caps = self.capsulesSlice();
        for (caps, 0..) |*c, i| {
            for (caps[i + 1 ..]) |*other| {
                std.debug.assert(!std.mem.eql(u8, &c.id, &other.id));
            }
        }
        const runs = self.runnersSlice();
        for (runs, 0..) |*r, i| {
            std.debug.assert(isValidIdentifier(r.slice(), MAX_RUNNER_ID_LEN));
            for (runs[i + 1 ..]) |*other| {
                std.debug.assert(!std.mem.eql(u8, r.slice(), other.slice()));
            }
        }
        const tgs = self.tagsSlice();
        for (tgs, 0..) |*t, i| {
            std.debug.assert(isValidIdentifier(t.slice(), MAX_TAG_LEN));
            for (tgs[i + 1 ..]) |*other| {
                std.debug.assert(!std.ascii.eqlIgnoreCase(t.slice(), other.slice()));
            }
        }
    }

    /// Computes a deterministic 64-bit hash over canonical semantic state
    /// for error-path atomicity and DST checks.
    pub fn stateHash64(self: *const RevocationStore) u64 {
        var h = std.hash.Wyhash.init(0xca15_5002_0002_0002);
        var buf8: [8]u8 = undefined;
        var buf2: [2]u8 = undefined;
        std.mem.writeInt(u64, &buf8, self.min_epoch, .little);
        h.update(&buf8);
        std.mem.writeInt(u16, &buf2, self.capsule_count, .little);
        h.update(&buf2);
        for (self.capsulesSlice()) |*c| {
            h.update(&c.id);
            std.mem.writeInt(u64, &buf8, c.expires_at, .little);
            h.update(&buf8);
        }
        std.mem.writeInt(u16, &buf2, self.runner_count, .little);
        h.update(&buf2);
        for (self.runnersSlice()) |*r| {
            h.update(&.{r.len});
            h.update(r.slice());
            std.mem.writeInt(u64, &buf8, r.expires_at, .little);
            h.update(&buf8);
        }
        std.mem.writeInt(u16, &buf2, self.tag_count, .little);
        h.update(&buf2);
        for (self.tagsSlice()) |*t| {
            h.update(&.{t.len});
            h.update(t.slice());
            std.mem.writeInt(u64, &buf8, t.expires_at, .little);
            h.update(&buf8);
        }
        return h.final();
    }

    pub fn capsulesSlice(self: *const RevocationStore) []const RevokedCapsule {
        return self.capsules[0..@min(@as(usize, self.capsule_count), MAX_REVOKED_CAPSULES)];
    }

    pub fn runnersSlice(self: *const RevocationStore) []const RevokedRunner {
        return self.runners[0..@min(@as(usize, self.runner_count), MAX_REVOKED_RUNNERS)];
    }

    pub fn tagsSlice(self: *const RevocationStore) []const RevokedTag {
        return self.tags[0..@min(@as(usize, self.tag_count), MAX_REVOKED_TAGS)];
    }

    /// Global panic switch (`--all`): monotonically bumps `min_epoch` so every
    /// capsule with `epoch < min_epoch` is rejected immediately before unsealing.
    pub fn revokeAll(self: *RevocationStore, new_min_epoch: u64) void {
        if (new_min_epoch > self.min_epoch) {
            self.min_epoch = new_min_epoch;
        }
    }

    pub fn revokeCapsule(self: *RevocationStore, id: CapsuleId, expires_at: u64) Error!void {
        const cur = @min(@as(usize, self.capsule_count), MAX_REVOKED_CAPSULES);
        for (self.capsules[0..cur]) |*entry| {
            if (std.mem.eql(u8, &entry.id, &id)) {
                entry.expires_at = mergeExpiry(entry.expires_at, expires_at);
                return;
            }
        }
        if (cur >= MAX_REVOKED_CAPSULES) return error.StoreFull;
        self.capsules[cur] = .{ .id = id, .expires_at = expires_at };
        self.capsule_count = @intCast(cur + 1);
    }

    pub fn revokeRunner(self: *RevocationStore, runner_id: []const u8, expires_at: u64) Error!void {
        if (!isValidIdentifier(runner_id, MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        const cur = @min(@as(usize, self.runner_count), MAX_REVOKED_RUNNERS);
        for (self.runners[0..cur]) |*entry| {
            if (std.mem.eql(u8, entry.slice(), runner_id)) {
                entry.expires_at = mergeExpiry(entry.expires_at, expires_at);
                return;
            }
        }
        if (cur >= MAX_REVOKED_RUNNERS) return error.StoreFull;
        var item: RevokedRunner = .{ .expires_at = expires_at, .len = @intCast(runner_id.len) };
        @memcpy(item.id[0..runner_id.len], runner_id);
        self.runners[cur] = item;
        self.runner_count = @intCast(cur + 1);
    }

    pub fn revokeTag(self: *RevocationStore, tag: []const u8, expires_at: u64) Error!void {
        if (!isValidIdentifier(tag, MAX_TAG_LEN)) return error.InvalidIdentifier;
        const cur = @min(@as(usize, self.tag_count), MAX_REVOKED_TAGS);
        for (self.tags[0..cur]) |*entry| {
            if (std.ascii.eqlIgnoreCase(entry.slice(), tag)) {
                entry.expires_at = mergeExpiry(entry.expires_at, expires_at);
                return;
            }
        }
        if (cur >= MAX_REVOKED_TAGS) return error.StoreFull;
        var item: RevokedTag = .{ .expires_at = expires_at, .len = @intCast(tag.len) };
        @memcpy(item.tag[0..tag.len], tag);
        self.tags[cur] = item;
        self.tag_count = @intCast(cur + 1);
    }

    /// Checks whether a capsule with `(epoch, capsule_id, runner_id, tags)` is revoked.
    /// Safe to run *before* any cryptographic decryption.
    pub fn isRevoked(
        self: *const RevocationStore,
        epoch: u64,
        capsule_id: *const CapsuleId,
        runner_id: []const u8,
        class_tags: []const []const u8,
    ) bool {
        if (epoch < self.min_epoch) return true;
        for (self.capsulesSlice()) |*entry| {
            if (std.mem.eql(u8, &entry.id, capsule_id)) return true;
        }
        for (self.runnersSlice()) |*entry| {
            if (std.mem.eql(u8, entry.slice(), runner_id)) return true;
        }
        for (class_tags) |t| {
            for (self.tagsSlice()) |*entry| {
                if (std.ascii.eqlIgnoreCase(entry.slice(), t)) return true;
            }
        }
        return false;
    }

    /// Auto-prunes revoked entries with finite `expires_at > 0` where `expires_at <= now_unix`.
    /// Entries with `expires_at == 0` (non-expiring) are retained indefinitely.
    pub fn pruneExpired(self: *RevocationStore, now_unix: u64) usize {
        var pruned: usize = 0;

        // Prune capsules
        {
            const cur = @min(@as(usize, self.capsule_count), MAX_REVOKED_CAPSULES);
            var keep: usize = 0;
            for (self.capsules[0..cur]) |entry| {
                if (entry.expires_at != 0 and entry.expires_at <= now_unix) {
                    pruned += 1;
                } else {
                    self.capsules[keep] = entry;
                    keep += 1;
                }
            }
            for (self.capsules[keep..cur]) |*slot| slot.* = .{};
            self.capsule_count = @intCast(keep);
        }

        // Prune runners
        {
            const cur = @min(@as(usize, self.runner_count), MAX_REVOKED_RUNNERS);
            var keep: usize = 0;
            for (self.runners[0..cur]) |entry| {
                if (entry.expires_at != 0 and entry.expires_at <= now_unix) {
                    pruned += 1;
                } else {
                    self.runners[keep] = entry;
                    keep += 1;
                }
            }
            for (self.runners[keep..cur]) |*slot| slot.* = .{};
            self.runner_count = @intCast(keep);
        }

        // Prune tags
        {
            const cur = @min(@as(usize, self.tag_count), MAX_REVOKED_TAGS);
            var keep: usize = 0;
            for (self.tags[0..cur]) |entry| {
                if (entry.expires_at != 0 and entry.expires_at <= now_unix) {
                    pruned += 1;
                } else {
                    self.tags[keep] = entry;
                    keep += 1;
                }
            }
            for (self.tags[keep..cur]) |*slot| slot.* = .{};
            self.tag_count = @intCast(keep);
        }

        return pruned;
    }

    /// Serializes the zero-secret revocation store into canonical binary format.
    pub fn encode(self: *const RevocationStore, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;
        const header_len: usize = 4 + 1 + 8 + 2 + 2 + 2;
        if (out.len < header_len) return error.OutputTooSmall;

        var pos: usize = 0;
        errdefer wipe.slice(out[0..pos]);

        @memcpy(out[pos..][0..4], WIRE_MAGIC);
        pos += 4;
        out[pos] = WIRE_VERSION;
        pos += 1;
        std.mem.writeInt(u64, out[pos..][0..8], self.min_epoch, .little);
        pos += 8;

        const caps = self.capsulesSlice();
        const runs = self.runnersSlice();
        const tgs = self.tagsSlice();
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(caps.len), .little);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(runs.len), .little);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(tgs.len), .little);
        pos += 2;

        for (caps) |*c| {
            if (pos + CAPSULE_ID_LEN + 8 > out.len) return error.OutputTooSmall;
            @memcpy(out[pos..][0..CAPSULE_ID_LEN], &c.id);
            pos += CAPSULE_ID_LEN;
            std.mem.writeInt(u64, out[pos..][0..8], c.expires_at, .little);
            pos += 8;
        }
        for (runs) |*r| {
            const s = r.slice();
            if (pos + 1 + s.len + 8 > out.len) return error.OutputTooSmall;
            out[pos] = @intCast(s.len);
            pos += 1;
            @memcpy(out[pos..][0..s.len], s);
            pos += s.len;
            std.mem.writeInt(u64, out[pos..][0..8], r.expires_at, .little);
            pos += 8;
        }
        for (tgs) |*t| {
            const s = t.slice();
            if (pos + 1 + s.len + 8 > out.len) return error.OutputTooSmall;
            out[pos] = @intCast(s.len);
            pos += 1;
            @memcpy(out[pos..][0..s.len], s);
            pos += s.len;
            std.mem.writeInt(u64, out[pos..][0..8], t.expires_at, .little);
            pos += 8;
        }
        return out[0..pos];
    }

    /// Decodes a binary revocation store atomically into caller-owned `out`.
    /// On any parse or validation error, `out` is left completely untouched so a
    /// failed reload never drops active revocations or lowers `min_epoch`.
    pub fn decode(data: []const u8, out: *RevocationStore) Error!void {
        if (slicesOverlap(data, std.mem.asBytes(out))) return error.OverlappingBuffers;

        const header_len: usize = 4 + 1 + 8 + 2 + 2 + 2;
        if (data.len < header_len) return error.InvalidFormat;
        if (!std.mem.eql(u8, data[0..4], WIRE_MAGIC)) return error.InvalidFormat;
        if (data[4] != WIRE_VERSION) return error.UnsupportedVersion;

        var tmp: RevocationStore = .{};
        var pos: usize = 5;
        tmp.min_epoch = std.mem.readInt(u64, data[pos..][0..8], .little);
        pos += 8;
        const cap_n: usize = std.mem.readInt(u16, data[pos..][0..2], .little);
        pos += 2;
        const run_n: usize = std.mem.readInt(u16, data[pos..][0..2], .little);
        pos += 2;
        const tag_n: usize = std.mem.readInt(u16, data[pos..][0..2], .little);
        pos += 2;

        if (cap_n > MAX_REVOKED_CAPSULES or run_n > MAX_REVOKED_RUNNERS or tag_n > MAX_REVOKED_TAGS) {
            return error.InvalidFormat;
        }

        for (0..cap_n) |_| {
            if (pos + CAPSULE_ID_LEN + 8 > data.len) return error.InvalidFormat;
            var id: CapsuleId = undefined;
            @memcpy(&id, data[pos..][0..CAPSULE_ID_LEN]);
            pos += CAPSULE_ID_LEN;
            const exp = std.mem.readInt(u64, data[pos..][0..8], .little);
            pos += 8;
            try tmp.revokeCapsule(id, exp);
        }
        for (0..run_n) |_| {
            if (pos + 1 > data.len) return error.InvalidFormat;
            const len: usize = data[pos];
            pos += 1;
            if (pos + len + 8 > data.len) return error.InvalidFormat;
            const s = data[pos..][0..len];
            pos += len;
            const exp = std.mem.readInt(u64, data[pos..][0..8], .little);
            pos += 8;
            try tmp.revokeRunner(s, exp);
        }
        for (0..tag_n) |_| {
            if (pos + 1 > data.len) return error.InvalidFormat;
            const len: usize = data[pos];
            pos += 1;
            if (pos + len + 8 > data.len) return error.InvalidFormat;
            const s = data[pos..][0..len];
            pos += len;
            const exp = std.mem.readInt(u64, data[pos..][0..8], .little);
            pos += 8;
            try tmp.revokeTag(s, exp);
        }
        if (pos != data.len) return error.InvalidFormat;
        out.* = tmp;
    }
};

fn mergeExpiry(a: u64, b: u64) u64 {
    // 0 means non-expiring and dominates any finite expiry.
    if (a == 0 or b == 0) return 0;
    return @max(a, b);
}

test "RevocationStore supports capsule, runner, tag, global epoch, auto-pruning, and wire round-trip" {
    var store: RevocationStore = .{};
    const c1: CapsuleId = @splat(0x11);
    const c2: CapsuleId = @splat(0x22);
    const tags_infra = [_][]const u8{ "infra", "prod" };
    const tags_gmail = [_][]const u8{"gmail"};

    try std.testing.expect(!store.isRevoked(1, &c1, "runner-a", &tags_infra));

    // Capsule-level revocation with finite expiry
    try store.revokeCapsule(c1, 1000);
    try std.testing.expect(store.isRevoked(1, &c1, "runner-a", &tags_infra));
    try std.testing.expect(!store.isRevoked(1, &c2, "runner-a", &tags_infra));

    // Runner-level non-expiring revocation
    try store.revokeRunner("runner-b", 0);
    try std.testing.expect(store.isRevoked(1, &c2, "runner-b", &tags_gmail));

    // Class/tag revocation (case-insensitive)
    try store.revokeTag("INFRA", 2000);
    try std.testing.expect(store.isRevoked(1, &c2, "runner-a", &tags_infra));
    try std.testing.expect(!store.isRevoked(1, &c2, "runner-a", &tags_gmail));

    // Auto-prune at t=1500: removes c1 (exp 1000), keeps runner-b (exp 0) and INFRA (exp 2000)
    try std.testing.expectEqual(@as(usize, 1), store.pruneExpired(1500));
    try std.testing.expect(!store.isRevoked(1, &c1, "runner-a", &tags_gmail));
    try std.testing.expect(store.isRevoked(1, &c2, "runner-b", &tags_gmail));
    try std.testing.expect(store.isRevoked(1, &c2, "runner-a", &tags_infra));

    // Global panic switch (--all)
    store.revokeAll(5);
    try std.testing.expect(store.isRevoked(4, &c2, "runner-a", &tags_gmail));
    try std.testing.expect(!store.isRevoked(5, &c2, "runner-a", &tags_gmail));

    // Wire encode/decode round-trip
    var wire: [1024]u8 = undefined;
    const encoded = try store.encode(&wire);
    var restored: RevocationStore = .{};
    try RevocationStore.decode(encoded, &restored);
    try std.testing.expectEqual(@as(u64, 5), restored.min_epoch);
    try std.testing.expect(restored.isRevoked(5, &c2, "runner-b", &tags_gmail));
    try std.testing.expect(restored.isRevoked(5, &c2, "runner-a", &tags_infra));

    // Failed reload into live store must preserve active revocations and min_epoch
    try std.testing.expectError(error.InvalidFormat, RevocationStore.decode(encoded[0 .. encoded.len - 3], &restored));
    try std.testing.expectEqual(@as(u64, 5), restored.min_epoch);
    try std.testing.expect(restored.isRevoked(5, &c2, "runner-b", &tags_gmail));
    try std.testing.expect(restored.isRevoked(5, &c2, "runner-a", &tags_infra));
}

test "RevocationStore seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5002_beef_cafe);
    const rng = prng.random();

    var store: RevocationStore = .{};
    store.assertInvariants();
    var wire_buf: [16 * 1024]u8 = undefined;
    const runners = [_][]const u8{ "runner-a", "runner-b", "runner-c", "runner-d" };
    const tags = [_][]const u8{ "infra", "INFRA", "prod", "staging", "db" };

    for (0..300) |_| {
        const op = rng.uintLessThan(u8, 8);
        const exp: u64 = if (rng.boolean()) 0 else 1_700_000_000 + rng.uintLessThan(u64, 500);
        switch (op) {
            0 => {
                var cid: CapsuleId = @splat(0);
                cid[0] = rng.uintLessThan(u8, 20);
                const before = store.stateHash64();
                if (store.revokeCapsule(cid, exp)) |_| {} else |_| {
                    try std.testing.expectEqual(before, store.stateHash64());
                }
                store.assertInvariants();
            },
            1 => {
                const r = runners[rng.uintLessThan(usize, runners.len)];
                const before = store.stateHash64();
                if (store.revokeRunner(r, exp)) |_| {} else |_| {
                    try std.testing.expectEqual(before, store.stateHash64());
                }
                store.assertInvariants();
            },
            2 => {
                const t = tags[rng.uintLessThan(usize, tags.len)];
                const before = store.stateHash64();
                if (store.revokeTag(t, exp)) |_| {} else |_| {
                    try std.testing.expectEqual(before, store.stateHash64());
                }
                store.assertInvariants();
            },
            3 => {
                store.revokeAll(rng.uintLessThan(u64, 16));
                store.assertInvariants();
            },
            4 => {
                _ = store.pruneExpired(1_700_000_000 + rng.uintLessThan(u64, 600));
                store.assertInvariants();
            },
            5 => {
                const encoded = try store.encode(&wire_buf);
                var decoded: RevocationStore = .{};
                try RevocationStore.decode(encoded, &decoded);
                decoded.assertInvariants();
                try std.testing.expectEqual(store.stateHash64(), decoded.stateHash64());
            },
            6 => {
                // Hostile invalid identifiers must leave store hash untouched.
                const before = store.stateHash64();
                try std.testing.expectError(error.InvalidIdentifier, store.revokeRunner("bad runner!", 0));
                try std.testing.expectEqual(before, store.stateHash64());
                try std.testing.expectError(error.InvalidIdentifier, store.revokeTag("", 0));
                try std.testing.expectEqual(before, store.stateHash64());
                store.assertInvariants();
            },
            else => {
                // Corrupt/truncated/overlapping decode must leave live store untouched.
                const encoded = try store.encode(&wire_buf);
                const before = store.stateHash64();
                try std.testing.expectError(error.InvalidFormat, RevocationStore.decode(encoded[0 .. encoded.len - 1], &store));
                try std.testing.expectEqual(before, store.stateHash64());
                try std.testing.expectError(error.OverlappingBuffers, RevocationStore.decode(std.mem.asBytes(&store), &store));
                try std.testing.expectEqual(before, store.stateHash64());
                store.assertInvariants();
            },
        }
    }
}
