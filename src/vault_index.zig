const std = @import("std");
const wipe = @import("wipe.zig");
const bech32 = @import("bech32.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");
const vault = @import("vault.zig");

pub const MAX_INDEX_ENTRIES: usize = 256;
pub const RECIPIENTS_DIGEST_LEN: usize = 32;
const RECIPIENTS_TRAILER_LEN: usize = 1 + RECIPIENTS_DIGEST_LEN;
const RECIPIENTS_TRAILER_TAG: u8 = 0x01;
pub const MAX_INDEX_PAYLOAD_LEN: usize = vault.MAX_BUCKET_LEN - vault.FRAME_HEADER_LEN;
const ENTRY_FIXED_LEN: usize = vault.RECORD_ID_LEN + vault.BLOB_ID_LEN + 1 + 8 + 8 + 2 + 2 + 2;

pub const Error = vault.Error || error{
    IndexFull,
    UnauthenticatedRecipients,
    RecipientConfigTampered,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

fn entryPayloadLen(title_len: usize, url_len: usize, tags_len: usize) usize {
    return ENTRY_FIXED_LEN + title_len + url_len + tags_len;
}

fn isVaultBucketLen(len: usize) bool {
    for (vault.BUCKET_SIZES) |bucket| {
        if (len == bucket) return true;
    }
    return false;
}

/// Lightweight metadata entry stored in the disposable encrypted local index.
/// Intentionally holds zero secret or OTP bytes.
pub const IndexEntry = struct {
    record_id: vault.RecordId = @splat(0),
    blob_id: vault.BlobId = @splat(0),
    kind: vault.RecordKind = .login,
    lamport: u64 = 0,
    updated_at: u64 = 0,
    title: [vault.MAX_TITLE_LEN]u8 = @splat(0),
    title_len: u16 = 0,
    url: [vault.MAX_URL_LEN]u8 = @splat(0),
    url_len: u16 = 0,
    tags: [vault.MAX_TAGS_LEN]u8 = @splat(0),
    tags_len: u16 = 0,

    pub fn titleSlice(self: *const IndexEntry) []const u8 {
        return self.title[0..@min(@as(usize, self.title_len), vault.MAX_TITLE_LEN)];
    }

    pub fn urlSlice(self: *const IndexEntry) []const u8 {
        return self.url[0..@min(@as(usize, self.url_len), vault.MAX_URL_LEN)];
    }

    pub fn tagsSlice(self: *const IndexEntry) []const u8 {
        return self.tags[0..@min(@as(usize, self.tags_len), vault.MAX_TAGS_LEN)];
    }

    pub fn deinit(self: *IndexEntry) void {
        wipe.array(vault.RECORD_ID_LEN, &self.record_id);
        wipe.array(vault.BLOB_ID_LEN, &self.blob_id);
        wipe.array(vault.MAX_TITLE_LEN, &self.title);
        wipe.array(vault.MAX_URL_LEN, &self.url);
        wipe.array(vault.MAX_TAGS_LEN, &self.tags);
        self.title_len = 0;
        self.url_len = 0;
        self.tags_len = 0;
        self.lamport = 0;
        self.updated_at = 0;
    }
};

pub const VaultIndex = struct {
    entries: [MAX_INDEX_ENTRIES]IndexEntry = @splat(.{}),
    count: u16 = 0,
    recipients_digest: [RECIPIENTS_DIGEST_LEN]u8 = @splat(0),
    has_recipients_digest: bool = false,

    pub fn deinit(self: *VaultIndex) void {
        for (&self.entries) |*e| e.deinit();
        self.count = 0;
        wipe.array(RECIPIENTS_DIGEST_LEN, &self.recipients_digest);
        self.has_recipients_digest = false;
    }

    /// Verifies that `recipients` matches the authenticated canonical recipient
    /// digest bound inside this unsealed `VaultIndex`. Fails closed if no digest
    /// is present or if the canonical recipient set differs.
    pub fn verifyRecipients(self: *const VaultIndex, recipients: []const bundle.Recipient) Error!void {
        if (!self.has_recipients_digest) return error.UnauthenticatedRecipients;
        const actual = try computeRecipientsDigest(recipients);
        if (!std.crypto.timing_safe.eql([RECIPIENTS_DIGEST_LEN]u8, actual, self.recipients_digest)) {
            return error.RecipientConfigTampered;
        }
    }

    /// Verifies structural and capacity invariants of the index.
    pub fn assertInvariants(self: *const VaultIndex) void {
        std.debug.assert(self.count <= MAX_INDEX_ENTRIES);
        std.debug.assert(self.serializedPayloadLen() <= MAX_INDEX_PAYLOAD_LEN);
        const cur = self.slice();
        for (cur, 0..) |*e, i| {
            std.debug.assert(e.title_len <= vault.MAX_TITLE_LEN);
            std.debug.assert(e.url_len <= vault.MAX_URL_LEN);
            std.debug.assert(e.tags_len <= vault.MAX_TAGS_LEN);
            for (cur[i + 1 ..]) |*other| {
                std.debug.assert(!std.mem.eql(u8, &e.record_id, &other.record_id));
            }
        }
    }

    /// Computes a deterministic 64-bit hash over canonical semantic state
    /// (excluding struct padding) for error-path atomicity and DST checks.
    pub fn stateHash64(self: *const VaultIndex) u64 {
        var h = std.hash.Wyhash.init(0xca15_5001_0001_0001);
        var buf8: [8]u8 = undefined;
        var buf2: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf2, self.count, .little);
        h.update(&buf2);
        h.update(&.{@intFromBool(self.has_recipients_digest)});
        h.update(&self.recipients_digest);
        for (self.slice()) |*e| {
            h.update(&e.record_id);
            h.update(&e.blob_id);
            h.update(&.{@backingInt(e.kind)});
            std.mem.writeInt(u64, &buf8, e.lamport, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, e.updated_at, .little);
            h.update(&buf8);
            std.mem.writeInt(u16, &buf2, e.title_len, .little);
            h.update(&buf2);
            h.update(e.titleSlice());
            std.mem.writeInt(u16, &buf2, e.url_len, .little);
            h.update(&buf2);
            h.update(e.urlSlice());
            std.mem.writeInt(u16, &buf2, e.tags_len, .little);
            h.update(&buf2);
            h.update(e.tagsSlice());
        }
        return h.final();
    }

    pub fn slice(self: *const VaultIndex) []const IndexEntry {
        return self.entries[0..@min(@as(usize, self.count), MAX_INDEX_ENTRIES)];
    }

    /// Returns true if `blob_id` is already present in the index so incremental
    /// sync can skip decrypting previously seen immutable blobs.
    pub fn containsBlob(self: *const VaultIndex, blob_id: *const vault.BlobId) bool {
        for (self.slice()) |*entry| {
            if (std.mem.eql(u8, &entry.blob_id, blob_id)) return true;
        }
        return false;
    }

    /// Returns the exact serialized payload size in bytes for all current entries.
    pub fn serializedPayloadLen(self: *const VaultIndex) usize {
        var total: usize = 2;
        for (self.slice()) |*entry| {
            total += entryPayloadLen(entry.titleSlice().len, entry.urlSlice().len, entry.tagsSlice().len);
        }
        return total;
    }

    /// Inserts or updates a record's metadata using deterministic LWW conflict
    /// resolution ordered by `(lamport, updated_at, blob_id)`.
    /// Enforces `MAX_INDEX_PAYLOAD_LEN` so every accepted index is guaranteed sealable.
    pub fn upsertFromRecord(
        self: *VaultIndex,
        blob_id: vault.BlobId,
        record: *const vault.Record,
    ) Error!bool {
        const cur_count = @min(@as(usize, self.count), MAX_INDEX_ENTRIES);
        const cur_bytes = self.serializedPayloadLen();
        const new_entry_bytes = entryPayloadLen(
            record.titleSlice().len,
            record.urlSlice().len,
            record.tagsSlice().len,
        );

        for (self.entries[0..cur_count]) |*existing| {
            if (std.mem.eql(u8, &existing.record_id, &record.id)) {
                if (!isNewer(record.lamport, record.updated_at, &blob_id, existing)) {
                    return false;
                }
                const old_entry_bytes = entryPayloadLen(
                    existing.titleSlice().len,
                    existing.urlSlice().len,
                    existing.tagsSlice().len,
                );
                if (cur_bytes - old_entry_bytes + new_entry_bytes > MAX_INDEX_PAYLOAD_LEN) {
                    return error.IndexFull;
                }
                populateEntry(existing, blob_id, record);
                return true;
            }
        }

        if (cur_count >= MAX_INDEX_ENTRIES) return error.IndexFull;
        if (cur_bytes + new_entry_bytes > MAX_INDEX_PAYLOAD_LEN) return error.IndexFull;
        populateEntry(&self.entries[cur_count], blob_id, record);
        self.count = @intCast(cur_count + 1);
        return true;
    }

    /// Case-insensitive substring search across non-tombstone `title`, `url`,
    /// and `tags`. Writes matching entry indices into `out_indices`.
    pub fn search(self: *const VaultIndex, query: []const u8, out_indices: []u16) Error![]u16 {
        var matched: usize = 0;
        for (self.slice(), 0..) |*entry, idx| {
            if (entry.kind == .tombstone) continue;
            if (query.len == 0 or
                containsIgnoreCase(entry.titleSlice(), query) or
                containsIgnoreCase(entry.urlSlice(), query) or
                containsIgnoreCase(entry.tagsSlice(), query))
            {
                if (matched >= out_indices.len) return error.OutputTooSmall;
                out_indices[matched] = @intCast(idx);
                matched += 1;
            }
        }
        return out_indices[0..matched];
    }
};

fn isNewer(lamport: u64, updated_at: u64, blob_id: *const vault.BlobId, existing: *const IndexEntry) bool {
    if (lamport != existing.lamport) return lamport > existing.lamport;
    if (updated_at != existing.updated_at) return updated_at > existing.updated_at;
    return std.mem.order(u8, blob_id, &existing.blob_id) == .gt;
}

fn populateEntry(dst: *IndexEntry, blob_id: vault.BlobId, record: *const vault.Record) void {
    dst.deinit();
    dst.record_id = record.id;
    dst.blob_id = blob_id;
    dst.kind = record.kind;
    dst.lamport = record.lamport;
    dst.updated_at = record.updated_at;

    const t = record.titleSlice();
    if (t.len > 0) @memcpy(dst.title[0..t.len], t);
    dst.title_len = @intCast(t.len);

    const u = record.urlSlice();
    if (u.len > 0) @memcpy(dst.url[0..u.len], u);
    dst.url_len = @intCast(u.len);

    const g = record.tagsSlice();
    if (g.len > 0) @memcpy(dst.tags[0..g.len], g);
    dst.tags_len = @intCast(g.len);
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return true;
    }
    return false;
}

fn appendU16Field(out: []u8, pos: *usize, data: []const u8) Error!void {
    if (pos.* + 2 + data.len > out.len) return error.OutputTooSmall;
    std.mem.writeInt(u16, out[pos.*..][0..2], @intCast(data.len), .little);
    pos.* += 2;
    if (data.len > 0) {
        @memcpy(out[pos.*..][0..data.len], data);
        pos.* += data.len;
    }
}

fn readU16Field(src: []const u8, pos: *usize, max_len: usize) Error![]const u8 {
    if (pos.* + 2 > src.len) return error.InvalidFrame;
    const len: usize = std.mem.readInt(u16, src[pos.*..][0..2], .little);
    pos.* += 2;
    if (len > max_len or pos.* + len > src.len) return error.InvalidFrame;
    const s = src[pos.*..][0..len];
    pos.* += len;
    return s;
}

/// Computes a canonical, order-independent, deduplicated BLAKE3-256 digest of
/// a vault's recipient set for binding into the authenticated `VaultIndex`.
pub fn computeRecipientsDigest(recipients: []const bundle.Recipient) Error![RECIPIENTS_DIGEST_LEN]u8 {
    if (recipients.len == 0) return error.NoRecipients;
    if (recipients.len > bundle.MAX_RECIPIENTS) return error.TooManyRecipients;

    const EncSlot = struct {
        buf: [bech32.MAX_ENCODED_LEN]u8 = @splat(0),
        len: u16 = 0,
        fn slice(self: *const @This()) []const u8 {
            return self.buf[0..self.len];
        }
    };

    var slots: [bundle.MAX_RECIPIENTS]EncSlot = @splat(.{});
    var count: usize = 0;
    for (recipients) |r| {
        var enc_buf: [bech32.MAX_ENCODED_LEN]u8 = undefined;
        const encoded = switch (r) {
            .mlkem768_x25519 => |pk| bech32.encodePqRecipient(&pk, &enc_buf) catch return error.InvalidFrame,
            .mlkem768_p256_tag => |pk| bech32.encodeTagPqRecipient(&pk, &enc_buf) catch return error.InvalidFrame,
        };
        var dup = false;
        for (slots[0..count]) |*existing| {
            if (std.mem.eql(u8, existing.slice(), encoded)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        @memcpy(slots[count].buf[0..encoded.len], encoded);
        slots[count].len = @intCast(encoded.len);
        count += 1;
    }

    // Insertion-sort canonical Bech32 recipient strings lexicographically.
    var i: usize = 1;
    while (i < count) : (i += 1) {
        const key = slots[i];
        var j: usize = i;
        while (j > 0 and std.mem.lessThan(u8, key.slice(), slots[j - 1].slice())) : (j -= 1) {
            slots[j] = slots[j - 1];
        }
        slots[j] = key;
    }

    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("caisson/vault-recipients/v1\n");
    for (slots[0..count]) |*slot| {
        hasher.update(slot.slice());
        hasher.update("\n");
    }
    var out: [RECIPIENTS_DIGEST_LEN]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Seals the local `VaultIndex` into a fixed-bucket padded C2SP age v1.3 blob.
pub fn sealIndexDeterministic(
    index: *const VaultIndex,
    recipients: []const bundle.Recipient,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    out: []u8,
) Error![]u8 {
    var payload_buf: [vault.MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(payload_buf.len, &payload_buf);

    var pos: usize = 0;
    const entries = index.slice();
    for (entries, 0..) |*a, i| {
        for (entries[i + 1 ..]) |*b| {
            if (std.mem.eql(u8, &a.record_id, &b.record_id)) return error.InvalidFrame;
        }
    }
    std.mem.writeInt(u16, payload_buf[pos..][0..2], @intCast(entries.len), .little);
    pos += 2;

    for (entries) |*entry| {
        const fixed = vault.RECORD_ID_LEN + vault.BLOB_ID_LEN + 1 + 8 + 8;
        if (pos + fixed > payload_buf.len) return error.RecordTooLarge;
        @memcpy(payload_buf[pos..][0..vault.RECORD_ID_LEN], &entry.record_id);
        pos += vault.RECORD_ID_LEN;
        @memcpy(payload_buf[pos..][0..vault.BLOB_ID_LEN], &entry.blob_id);
        pos += vault.BLOB_ID_LEN;
        payload_buf[pos] = @backingInt(entry.kind);
        pos += 1;
        std.mem.writeInt(u64, payload_buf[pos..][0..8], entry.lamport, .little);
        pos += 8;
        std.mem.writeInt(u64, payload_buf[pos..][0..8], entry.updated_at, .little);
        pos += 8;

        try appendU16Field(&payload_buf, &pos, entry.titleSlice());
        try appendU16Field(&payload_buf, &pos, entry.urlSlice());
        try appendU16Field(&payload_buf, &pos, entry.tagsSlice());
    }

    const rec_digest = try computeRecipientsDigest(recipients);

    var frame_buf: [vault.MAX_BUCKET_LEN + RECIPIENTS_TRAILER_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = try vault.encodePaddedFrame(.index, payload_buf[0..pos], frame_buf[0..vault.MAX_BUCKET_LEN]);
    frame_buf[frame.len] = RECIPIENTS_TRAILER_TAG;
    @memcpy(frame_buf[frame.len + 1 ..][0..RECIPIENTS_DIGEST_LEN], &rec_digest);
    const sealed_plain = frame_buf[0 .. frame.len + RECIPIENTS_TRAILER_LEN];

    return bundle.sealDeterministic(
        recipients,
        file_key,
        payload_nonce,
        encaps_seeds,
        sealed_plain,
        out,
    ) catch |err| return vault.mapBundleError(err);
}

/// Unseals an encrypted `VaultIndex` in place into caller-owned `out_index`.
pub fn unsealIndexXWing(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    out_index: *VaultIndex,
) Error!void {
    if (slicesOverlap(std.mem.asBytes(out_index), age_blob) or
        slicesOverlap(std.mem.asBytes(out_index), sk_r.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    out_index.deinit();
    errdefer out_index.deinit();

    var frame_buf: [vault.MAX_BUCKET_LEN + RECIPIENTS_TRAILER_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const plain = bundle.unsealXWing(age_blob, sk_r, &frame_buf) catch |err| return vault.mapBundleError(err);

    var frame: []const u8 = plain;
    if (plain.len > RECIPIENTS_TRAILER_LEN and isVaultBucketLen(plain.len - RECIPIENTS_TRAILER_LEN)) {
        const trailer_start = plain.len - RECIPIENTS_TRAILER_LEN;
        if (plain[trailer_start] != RECIPIENTS_TRAILER_TAG) return error.InvalidFrame;
        @memcpy(&out_index.recipients_digest, plain[trailer_start + 1 ..][0..RECIPIENTS_DIGEST_LEN]);
        out_index.has_recipients_digest = true;
        frame = plain[0..trailer_start];
    }
    const payload = try vault.decodePaddedFrame(.index, frame);

    if (payload.len < 2) return error.InvalidFrame;
    var pos: usize = 0;
    const count: usize = std.mem.readInt(u16, payload[pos..][0..2], .little);
    pos += 2;
    if (count > MAX_INDEX_ENTRIES) return error.InvalidFrame;

    for (0..count) |i| {
        const fixed = vault.RECORD_ID_LEN + vault.BLOB_ID_LEN + 1 + 8 + 8;
        if (pos + fixed > payload.len) return error.InvalidFrame;
        var entry = &out_index.entries[i];
        @memcpy(&entry.record_id, payload[pos..][0..vault.RECORD_ID_LEN]);
        pos += vault.RECORD_ID_LEN;
        for (out_index.entries[0..i]) |*prev| {
            if (std.mem.eql(u8, &prev.record_id, &entry.record_id)) return error.InvalidFrame;
        }
        @memcpy(&entry.blob_id, payload[pos..][0..vault.BLOB_ID_LEN]);
        pos += vault.BLOB_ID_LEN;
        entry.kind = try vault.RecordKind.fromByte(payload[pos]);
        pos += 1;
        entry.lamport = std.mem.readInt(u64, payload[pos..][0..8], .little);
        pos += 8;
        entry.updated_at = std.mem.readInt(u64, payload[pos..][0..8], .little);
        pos += 8;

        const t = try readU16Field(payload, &pos, vault.MAX_TITLE_LEN);
        if (t.len > 0) @memcpy(entry.title[0..t.len], t);
        entry.title_len = @intCast(t.len);

        const u = try readU16Field(payload, &pos, vault.MAX_URL_LEN);
        if (u.len > 0) @memcpy(entry.url[0..u.len], u);
        entry.url_len = @intCast(u.len);

        const g = try readU16Field(payload, &pos, vault.MAX_TAGS_LEN);
        if (g.len > 0) @memcpy(entry.tags[0..g.len], g);
        entry.tags_len = @intCast(g.len);

        out_index.count = @intCast(i + 1);
    }

    if (pos != payload.len) return error.InvalidFrame;
}

test "VaultIndex LWW conflict resolution, tombstone hiding, search, and encrypted round-trip" {
    var idx: VaultIndex = .{};
    defer idx.deinit();

    const blob_v1: vault.BlobId = @splat(0x10);
    const blob_v2: vault.BlobId = @splat(0x20);
    const blob_del: vault.BlobId = @splat(0x30);

    var r1: vault.Record = .{ .id = @splat(0xaa), .lamport = 1, .updated_at = 100, .kind = .login };
    defer r1.deinit();
    try r1.setTitle("GitHub Personal");
    try r1.setUrl("https://git.example.com");
    try r1.setTags("dev,git");

    var r1_newer: vault.Record = .{ .id = @splat(0xaa), .lamport = 2, .updated_at = 200, .kind = .login };
    defer r1_newer.deinit();
    try r1_newer.setTitle("GitHub Work");
    try r1_newer.setUrl("https://git.example.com/org");
    try r1_newer.setTags("work,git");

    var r2_tombstone: vault.Record = .{ .id = @splat(0xbb), .lamport = 1, .updated_at = 300, .kind = .tombstone };
    defer r2_tombstone.deinit();
    try r2_tombstone.setTitle("Deleted Account");

    // Out-of-order arrival: newer first, stale second -> stale ignored.
    try std.testing.expect(try idx.upsertFromRecord(blob_v2, &r1_newer));
    try std.testing.expect(!(try idx.upsertFromRecord(blob_v1, &r1)));
    try std.testing.expect(try idx.upsertFromRecord(blob_del, &r2_tombstone));
    try std.testing.expect(idx.containsBlob(&blob_v2));
    try std.testing.expect(!idx.containsBlob(&blob_v1));

    var hits: [8]u16 = undefined;
    const found = try idx.search("WORK", &hits);
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings("GitHub Work", idx.slice()[found[0]].titleSlice());

    // Tombstones are excluded from search.
    const del_hits = try idx.search("Deleted", &hits);
    try std.testing.expectEqual(@as(usize, 0), del_hits.len);

    // Encrypted index round-trip.
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x5a)));
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x6b)));
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x7c);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x8d)));

    var out_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed = try sealIndexDeterministic(&idx, &recipients, &file_key, &nonce, &seeds, &out_buf);

    var restored: VaultIndex = .{};
    defer restored.deinit();
    try unsealIndexXWing(sealed, &sk, &restored);
    try std.testing.expectEqual(@as(usize, 2), restored.slice().len);
    try std.testing.expectEqualStrings("GitHub Work", restored.slice()[0].titleSlice());
}

test "VaultIndex enforces sealable byte budget and rejects duplicate record_ids on seal" {
    var idx: VaultIndex = .{};
    defer idx.deinit();

    const max_title: [vault.MAX_TITLE_LEN]u8 = @splat('T');
    const max_url: [vault.MAX_URL_LEN]u8 = @splat('U');
    const max_tags: [vault.MAX_TAGS_LEN]u8 = @splat('G');

    // 56 max-length entries fit (2 + 56 * 583 = 32650 <= 32756); 57th must return IndexFull.
    var i: usize = 0;
    while (i < 56) : (i += 1) {
        var r: vault.Record = .{ .id = @splat(0), .lamport = 1, .kind = .login };
        defer r.deinit();
        r.id[0] = @intCast(i);
        try r.setTitle(&max_title);
        try r.setUrl(&max_url);
        try r.setTags(&max_tags);
        const bid: vault.BlobId = @splat(@intCast(i));
        try std.testing.expect(try idx.upsertFromRecord(bid, &r));
    }

    var r57: vault.Record = .{ .id = @splat(0), .lamport = 1, .kind = .login };
    defer r57.deinit();
    r57.id[0] = 56;
    try r57.setTitle(&max_title);
    try r57.setUrl(&max_url);
    try r57.setTags(&max_tags);
    try std.testing.expectError(error.IndexFull, idx.upsertFromRecord(@splat(56), &r57));

    // The 56-entry index must seal cleanly.
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x2a)));
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);
    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x3b)));
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x4c);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x5d)));

    var out_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed = try sealIndexDeterministic(&idx, &recipients, &file_key, &nonce, &seeds, &out_buf);
    var restored: VaultIndex = .{};
    defer restored.deinit();
    try unsealIndexXWing(sealed, &sk, &restored);
    try std.testing.expectEqual(@as(usize, 56), restored.slice().len);

    // Manually injected duplicate record_id must fail closed on seal.
    var dup_idx: VaultIndex = .{};
    defer dup_idx.deinit();
    dup_idx.count = 2;
    dup_idx.entries[0].record_id = @splat(0xee);
    dup_idx.entries[1].record_id = @splat(0xee);
    try std.testing.expectError(error.InvalidFrame, sealIndexDeterministic(&dup_idx, &recipients, &file_key, &nonce, &seeds, &out_buf));
}

test "VaultIndex binds and verifies canonical recipient configuration" {
    var sk_a: wipe.Secret(32) = .empty;
    defer sk_a.deinit();
    @memset(sk_a.asMutSlice(), 0x31);
    var pk_a: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_a, &pk_a);

    var sk_b: wipe.Secret(32) = .empty;
    defer sk_b.deinit();
    @memset(sk_b.asMutSlice(), 0x32);
    var pk_b: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_b, &pk_b);

    var sk_c: wipe.Secret(32) = .empty;
    defer sk_c.deinit();
    @memset(sk_c.asMutSlice(), 0x33);
    var pk_c: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_c, &pk_c);

    const recs_ab = [_]bundle.Recipient{
        .{ .mlkem768_x25519 = pk_a },
        .{ .mlkem768_x25519 = pk_b },
    };
    const recs_ba_dup = [_]bundle.Recipient{
        .{ .mlkem768_x25519 = pk_b },
        .{ .mlkem768_x25519 = pk_a },
        .{ .mlkem768_x25519 = pk_b },
    };
    const recs_abc = [_]bundle.Recipient{
        .{ .mlkem768_x25519 = pk_a },
        .{ .mlkem768_x25519 = pk_b },
        .{ .mlkem768_x25519 = pk_c },
    };

    var idx: VaultIndex = .{};
    defer idx.deinit();
    try std.testing.expectError(error.UnauthenticatedRecipients, idx.verifyRecipients(&recs_ab));

    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x41);
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x42);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){ .empty, .empty };
    defer for (&seeds) |*sd| sd.deinit();
    @memset(seeds[0].asMutSlice(), 0x43);
    @memset(seeds[1].asMutSlice(), 0x44);

    var out_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed = try sealIndexDeterministic(&idx, &recs_ab, &fk, &nonce, &seeds, &out_buf);

    var opened: VaultIndex = .{};
    defer opened.deinit();
    try unsealIndexXWing(sealed, &sk_a, &opened);

    try opened.verifyRecipients(&recs_ab);
    try opened.verifyRecipients(&recs_ba_dup);
    try std.testing.expectError(error.RecipientConfigTampered, opened.verifyRecipients(&recs_abc));
}

test "VaultIndex migrates full 32756-byte legacy index and preserves recipient count errors" {
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x51);
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x52);
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x53);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    @memset(seeds[0].asMutSlice(), 0x54);

    // Build an index that uses the exact full 32,756-byte legacy payload limit:
    // 2 + 56 * 583 + (71 + 35) = 32,756 bytes.
    var idx: VaultIndex = .{};
    defer idx.deinit();
    const max_title: [vault.MAX_TITLE_LEN]u8 = @splat('T');
    const max_url: [vault.MAX_URL_LEN]u8 = @splat('U');
    const max_tags: [vault.MAX_TAGS_LEN]u8 = @splat('G');
    var i: usize = 0;
    while (i < 56) : (i += 1) {
        var r: vault.Record = .{ .id = @splat(0), .lamport = 1, .kind = .login };
        defer r.deinit();
        r.id[0] = @intCast(i);
        try r.setTitle(&max_title);
        try r.setUrl(&max_url);
        try r.setTags(&max_tags);
        try std.testing.expect(try idx.upsertFromRecord(@splat(@intCast(i)), &r));
    }
    var r_exact: vault.Record = .{ .id = @splat(0), .lamport = 1, .kind = .login };
    defer r_exact.deinit();
    r_exact.id[0] = 56;
    const rem_title: [35]u8 = @splat('X');
    try r_exact.setTitle(&rem_title);
    try std.testing.expect(try idx.upsertFromRecord(@splat(56), &r_exact));
    try std.testing.expectEqual(MAX_INDEX_PAYLOAD_LEN, idx.serializedPayloadLen());

    // Construct a legacy unauthenticated 32,756-byte CSN2 index (no trailer),
    // verify it unseals with has_recipients_digest == false, fails verifyRecipients,
    // and migrates losslessly when re-sealed with the authenticated trailer.
    var out_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed_auth = try sealIndexDeterministic(&idx, &recipients, &fk, &nonce, &seeds, &out_buf);
    var plain_auth: [vault.MAX_BUCKET_LEN + RECIPIENTS_TRAILER_LEN]u8 = @splat(0);
    const decrypted_auth = try bundle.unsealXWing(sealed_auth, &sk, &plain_auth);
    try std.testing.expectEqual(vault.MAX_BUCKET_LEN + RECIPIENTS_TRAILER_LEN, decrypted_auth.len);

    // Strip trailer to form an exact 32,768-byte legacy v0.2.0 CSN2 frame and re-seal via bundle.
    var legacy_buf: [vault.MAX_BUCKET_LEN + 4096]u8 = undefined;
    const legacy_blob = try bundle.sealDeterministic(
        &recipients,
        &fk,
        &nonce,
        &seeds,
        decrypted_auth[0..vault.MAX_BUCKET_LEN],
        &legacy_buf,
    );

    var legacy_opened: VaultIndex = .{};
    defer legacy_opened.deinit();
    try unsealIndexXWing(legacy_blob, &sk, &legacy_opened);
    try std.testing.expectEqual(@as(usize, 57), legacy_opened.slice().len);
    try std.testing.expect(!legacy_opened.has_recipients_digest);
    try std.testing.expectError(error.UnauthenticatedRecipients, legacy_opened.verifyRecipients(&recipients));

    // Re-seal the migrated legacy index at the exact 32,756-byte limit.
    const migrated = try sealIndexDeterministic(&legacy_opened, &recipients, &fk, &nonce, &seeds, &out_buf);
    var restored: VaultIndex = .{};
    defer restored.deinit();
    try unsealIndexXWing(migrated, &sk, &restored);
    try std.testing.expectEqual(@as(usize, 57), restored.slice().len);
    try restored.verifyRecipients(&recipients);

    // Verify recipient count errors are preserved by sealIndexDeterministic & computeRecipientsDigest.
    try std.testing.expectError(error.NoRecipients, computeRecipientsDigest(&.{}));
    try std.testing.expectError(error.NoRecipients, sealIndexDeterministic(&idx, &.{}, &fk, &nonce, &.{}, &out_buf));

    var too_many: [bundle.MAX_RECIPIENTS + 1]bundle.Recipient = undefined;
    for (&too_many) |*slot| slot.* = .{ .mlkem768_x25519 = pk };
    try std.testing.expectError(error.TooManyRecipients, computeRecipientsDigest(&too_many));
    try std.testing.expectError(error.TooManyRecipients, sealIndexDeterministic(&idx, &too_many, &fk, &nonce, &seeds, &out_buf));
}

test "VaultIndex seeded DST chaos driver preserves invariants and error-path atomicity" {
    var prng = std.Random.DefaultPrng.init(0xca15_5001_beef_cafe);
    const rng = prng.random();

    const gpa = std.testing.allocator;
    const idx = try gpa.create(VaultIndex);
    idx.* = .{};
    defer {
        idx.deinit();
        gpa.destroy(idx);
    }
    const roundtrip = try gpa.create(VaultIndex);
    roundtrip.* = .{};
    defer {
        roundtrip.deinit();
        gpa.destroy(roundtrip);
    }
    idx.assertInvariants();

    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x51);
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);
    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};

    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    @memset(file_key.asMutSlice(), 0x52);
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x53);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    @memset(seeds[0].asMutSlice(), 0x54);

    const wire_buf = try gpa.alloc(u8, vault.MAX_BUCKET_LEN + 4096);
    defer gpa.free(wire_buf);

    var id_pool: [24]vault.RecordId = undefined;
    for (&id_pool) |*rid| rng.bytes(rid);

    for (0..200) |step| {
        const op = rng.uintLessThan(u8, 5);
        switch (op) {
            0, 1, 2 => {
                var rec: vault.Record = .{
                    .id = id_pool[rng.uintLessThan(usize, id_pool.len)],
                    .kind = .api_token,
                    .lamport = rng.uintLessThan(u64, 16) + 1,
                    .updated_at = 1_700_000_000 + rng.uintLessThan(u64, 500),
                };
                defer rec.deinit();
                var title_buf: [24]u8 = undefined;
                const title = std.fmt.bufPrint(&title_buf, "rec-{d}", .{step % 19}) catch unreachable;
                try rec.setTitle(title);
                var blob_id: vault.BlobId = undefined;
                rng.bytes(&blob_id);

                const before = idx.stateHash64();
                if (idx.upsertFromRecord(blob_id, &rec)) |_| {
                    idx.assertInvariants();
                } else |_| {
                    try std.testing.expectEqual(before, idx.stateHash64());
                    idx.assertInvariants();
                }
            },
            3 => {
                // Overlapping unseal must fail closed without mutating live index state.
                const before = idx.stateHash64();
                try std.testing.expectError(error.OverlappingBuffers, unsealIndexXWing(std.mem.asBytes(idx), &sk, idx));
                try std.testing.expectEqual(before, idx.stateHash64());
                idx.assertInvariants();
            },
            else => {
                // OutputTooSmall seal and search must preserve stateHash64.
                var tiny: [4]u8 = .{ 0, 0, 0, 0 };
                const before = idx.stateHash64();
                try std.testing.expectError(
                    error.OutputTooSmall,
                    sealIndexDeterministic(idx, &recipients, &file_key, &nonce, &seeds, &tiny),
                );
                try std.testing.expectEqual(before, idx.stateHash64());
                idx.assertInvariants();
            },
        }
    }

    // Full seal/unseal round-trip verifies canonical stateHash64 + authenticated recipient digest.
    const sealed = try sealIndexDeterministic(idx, &recipients, &file_key, &nonce, &seeds, wire_buf);
    try unsealIndexXWing(sealed, &sk, roundtrip);
    roundtrip.assertInvariants();
    try roundtrip.verifyRecipients(&recipients);
    try std.testing.expectEqual(idx.count, roundtrip.count);
    for (idx.slice(), roundtrip.slice()) |*a, *b| {
        try std.testing.expectEqualSlices(u8, &a.record_id, &b.record_id);
        try std.testing.expectEqualSlices(u8, &a.blob_id, &b.blob_id);
    }
}
