const std = @import("std");
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const stanza = @import("stanza.zig");
const stream = @import("stream.zig");
const bundle = @import("bundle.zig");

pub const BLOB_ID_LEN: usize = 32;
pub const BLOB_ID_HEX_LEN: usize = 64;
pub const BLOB_PATH_LEN: usize = "blobs/".len + BLOB_ID_HEX_LEN + ".age".len;
pub const RECORD_ID_LEN: usize = 16;

pub const FRAME_MAGIC = "CSN2";
pub const FRAME_VERSION: u8 = 1;
pub const FRAME_HEADER_LEN: usize = 12;

pub const BUCKET_SIZES = [_]usize{ 512, 2048, 8192, 32768 };
pub const MAX_BUCKET_LEN: usize = BUCKET_SIZES[BUCKET_SIZES.len - 1];

pub const MAX_TITLE_LEN: usize = 128;
pub const MAX_USERNAME_LEN: usize = 128;
pub const MAX_URL_LEN: usize = 256;
pub const MAX_TAGS_LEN: usize = 128;
pub const MAX_SECRET_LEN: usize = 4096;
pub const MAX_OTP_URI_LEN: usize = 512;
pub const MAX_NOTES_LEN: usize = 2048;

pub const MAX_DEVICE_ID_LEN: usize = 64;
pub const MAX_HEAD_REFS: usize = 256;

pub const BlobId = [BLOB_ID_LEN]u8;
pub const RecordId = [RECORD_ID_LEN]u8;

pub const RecordKind = enum(u8) {
    login = 1,
    api_token = 2,
    oauth_client = 3,
    ssh_key = 4,
    ssh_ca = 5,
    note = 6,
    tombstone = 7,

    pub fn fromByte(b: u8) Error!RecordKind {
        return switch (b) {
            1 => .login,
            2 => .api_token,
            3 => .oauth_client,
            4 => .ssh_key,
            5 => .ssh_ca,
            6 => .note,
            7 => .tombstone,
            else => error.UnsupportedKind,
        };
    }
};

pub const FrameType = enum(u8) {
    record = 1,
    head = 2,
    index = 3,
};

pub const Error = error{
    OutputTooSmall,
    OverlappingBuffers,
    RecordTooLarge,
    InvalidFrame,
    InvalidPadding,
    UnsupportedVersion,
    UnsupportedKind,
    HashMismatch,
    FieldTooLong,
    TooManyRefs,
    DuplicateRef,
    InvalidBlobId,
    NoRecipients,
    TooManyRecipients,
    SeedCountMismatch,
    InvalidHeader,
    HeaderTooLarge,
    TooManyStanzas,
    InvalidStanza,
    InvalidBase64,
    InvalidMac,
    NoMatchingIdentity,
    ClassicalRecipientPresent,
    LegacyTagV1Present,
    PassphraseRecipientPresent,
    HpkeFailed,
    InvalidChunkSize,
    EmptyFinalChunk,
    InvalidStream,
    StreamFinished,
    StreamTooLong,
    AuthenticationFailed,
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

/// Computes the content-addressed BLAKE3-256 `BlobId` of a sealed `.age` blob.
pub fn computeBlobId(age_blob: []const u8) BlobId {
    var out: BlobId = undefined;
    std.crypto.hash.Blake3.hash(age_blob, &out, .{});
    return out;
}

/// Formats `blobs/<64-hex>.age` into `out` (zero metadata in filenames).
pub fn formatBlobPath(id: *const BlobId, out: []u8) Error![]const u8 {
    if (out.len < BLOB_PATH_LEN) return error.OutputTooSmall;
    if (slicesOverlap(out, id)) return error.OverlappingBuffers;
    const hex_chars = "0123456789abcdef";
    @memcpy(out[0..6], "blobs/");
    for (id.*, 0..) |b, i| {
        out[6 + i * 2] = hex_chars[b >> 4];
        out[6 + i * 2 + 1] = hex_chars[b & 0x0f];
    }
    @memcpy(out[6 + BLOB_ID_HEX_LEN ..][0..4], ".age");
    return out[0..BLOB_PATH_LEN];
}

/// Selects the smallest fixed padding bucket `>= total_len`.
pub fn selectBucket(total_len: usize) Error!usize {
    for (BUCKET_SIZES) |bucket| {
        if (total_len <= bucket) return bucket;
    }
    return error.RecordTooLarge;
}

fn isValidBucket(len: usize) bool {
    for (BUCKET_SIZES) |bucket| {
        if (len == bucket) return true;
    }
    return false;
}

/// Wraps `payload` in a fixed-bucket zero-padded `CSN2` frame inside `out`.
pub fn encodePaddedFrame(frame_type: FrameType, payload: []const u8, out: []u8) Error![]u8 {
    if (slicesOverlap(out, payload)) return error.OverlappingBuffers;
    const unpadded = std.math.add(usize, FRAME_HEADER_LEN, payload.len) catch return error.RecordTooLarge;
    const bucket = try selectBucket(unpadded);
    if (out.len < bucket) return error.OutputTooSmall;
    errdefer wipe.slice(out[0..bucket]);

    @memcpy(out[0..4], FRAME_MAGIC);
    out[4] = FRAME_VERSION;
    out[5] = @backingInt(frame_type);
    out[6] = 0;
    out[7] = 0;
    std.mem.writeInt(u32, out[8..12], @intCast(payload.len), .little);
    if (payload.len > 0) @memcpy(out[FRAME_HEADER_LEN..][0..payload.len], payload);
    if (bucket > unpadded) @memset(out[unpadded..bucket], 0);
    return out[0..bucket];
}

/// Validates a fixed-bucket `CSN2` frame and returns the inner payload slice.
/// Rejects non-bucket sizes, mismatched frame types, and non-zero padding bytes.
pub fn decodePaddedFrame(expected_type: FrameType, frame: []const u8) Error![]const u8 {
    if (!isValidBucket(frame.len)) return error.InvalidFrame;
    if (!std.mem.eql(u8, frame[0..4], FRAME_MAGIC)) return error.InvalidFrame;
    if (frame[4] != FRAME_VERSION) return error.UnsupportedVersion;
    if (frame[5] != @backingInt(expected_type)) return error.UnsupportedKind;
    if (frame[6] != 0 or frame[7] != 0) return error.InvalidFrame;

    const payload_len: usize = std.mem.readInt(u32, frame[8..12], .little);
    const end = std.math.add(usize, FRAME_HEADER_LEN, payload_len) catch return error.InvalidFrame;
    if (end > frame.len) return error.InvalidFrame;

    // Verify canonical bucket selection and zero padding.
    const expected_bucket = try selectBucket(end);
    if (frame.len != expected_bucket) return error.InvalidPadding;
    for (frame[end..]) |b| {
        if (b != 0) return error.InvalidPadding;
    }

    return frame[FRAME_HEADER_LEN..end];
}

pub fn RedactedBuffer(comptime N: usize) type {
    return struct {
        const Self = @This();
        const Storage = union {
            bytes: [N]u8,
        };

        storage: Storage = .{ .bytes = @splat(0) },
        len: usize = 0,

        pub fn set(self: *Self, src: []const u8) Error!void {
            if (src.len > N) return error.FieldTooLong;
            if (slicesOverlap(src, &self.storage.bytes)) return error.OverlappingBuffers;
            wipe.array(N, &self.storage.bytes);
            if (src.len > 0) @memcpy(self.storage.bytes[0..src.len], src);
            self.len = src.len;
        }

        pub fn slice(self: *const Self) []const u8 {
            const clamped: usize = @min(self.len, N);
            return self.storage.bytes[0..clamped];
        }

        pub fn deinit(self: *Self) void {
            wipe.array(N, &self.storage.bytes);
            self.len = 0;
        }

        pub fn format(self: *const Self, writer: anytype) !void {
            _ = self;
            try writer.writeAll("[REDACTED]");
        }
    };
}

pub const Record = struct {
    id: RecordId = @splat(0),
    parent_blob: BlobId = @splat(0),
    has_parent: bool = false,
    lamport: u64 = 0,
    updated_at: u64 = 0,
    kind: RecordKind = .login,

    title: [MAX_TITLE_LEN]u8 = @splat(0),
    title_len: u16 = 0,
    username: [MAX_USERNAME_LEN]u8 = @splat(0),
    username_len: u16 = 0,
    url: [MAX_URL_LEN]u8 = @splat(0),
    url_len: u16 = 0,
    tags: [MAX_TAGS_LEN]u8 = @splat(0),
    tags_len: u16 = 0,

    secret: RedactedBuffer(MAX_SECRET_LEN) = .{},
    otp_uri: RedactedBuffer(MAX_OTP_URI_LEN) = .{},
    notes: RedactedBuffer(MAX_NOTES_LEN) = .{},

    pub fn deinit(self: *Record) void {
        self.secret.deinit();
        self.otp_uri.deinit();
        self.notes.deinit();
        wipe.array(MAX_TITLE_LEN, &self.title);
        wipe.array(MAX_USERNAME_LEN, &self.username);
        wipe.array(MAX_URL_LEN, &self.url);
        wipe.array(MAX_TAGS_LEN, &self.tags);
        wipe.array(RECORD_ID_LEN, &self.id);
        wipe.array(BLOB_ID_LEN, &self.parent_blob);
        self.title_len = 0;
        self.username_len = 0;
        self.url_len = 0;
        self.tags_len = 0;
        self.has_parent = false;
        self.lamport = 0;
        self.updated_at = 0;
    }

    pub fn setTitle(self: *Record, src: []const u8) Error!void {
        return setPlainField(MAX_TITLE_LEN, &self.title, &self.title_len, src);
    }

    pub fn setUsername(self: *Record, src: []const u8) Error!void {
        return setPlainField(MAX_USERNAME_LEN, &self.username, &self.username_len, src);
    }

    pub fn setUrl(self: *Record, src: []const u8) Error!void {
        return setPlainField(MAX_URL_LEN, &self.url, &self.url_len, src);
    }

    pub fn setTags(self: *Record, src: []const u8) Error!void {
        return setPlainField(MAX_TAGS_LEN, &self.tags, &self.tags_len, src);
    }

    pub fn titleSlice(self: *const Record) []const u8 {
        return self.title[0..@min(@as(usize, self.title_len), MAX_TITLE_LEN)];
    }

    pub fn usernameSlice(self: *const Record) []const u8 {
        return self.username[0..@min(@as(usize, self.username_len), MAX_USERNAME_LEN)];
    }

    pub fn urlSlice(self: *const Record) []const u8 {
        return self.url[0..@min(@as(usize, self.url_len), MAX_URL_LEN)];
    }

    pub fn tagsSlice(self: *const Record) []const u8 {
        return self.tags[0..@min(@as(usize, self.tags_len), MAX_TAGS_LEN)];
    }
};

fn setPlainField(comptime N: usize, dst: *[N]u8, dst_len: *u16, src: []const u8) Error!void {
    if (src.len > N) return error.FieldTooLong;
    if (slicesOverlap(src, dst)) return error.OverlappingBuffers;
    wipe.array(N, dst);
    if (src.len > 0) @memcpy(dst[0..src.len], src);
    dst_len.* = @intCast(src.len);
}

fn appendField(out: []u8, pos: *usize, data: []const u8) Error!void {
    if (pos.* + 2 + data.len > out.len) return error.OutputTooSmall;
    std.mem.writeInt(u16, out[pos.*..][0..2], @intCast(data.len), .little);
    pos.* += 2;
    if (data.len > 0) {
        @memcpy(out[pos.*..][0..data.len], data);
        pos.* += data.len;
    }
}

fn readField(src: []const u8, pos: *usize, max_len: usize) Error![]const u8 {
    if (pos.* + 2 > src.len) return error.InvalidFrame;
    const len: usize = std.mem.readInt(u16, src[pos.*..][0..2], .little);
    pos.* += 2;
    if (len > max_len or pos.* + len > src.len) return error.InvalidFrame;
    const slice = src[pos.*..][0..len];
    pos.* += len;
    return slice;
}

/// Encodes `record` into a canonical binary payload inside `out`.
pub fn encodeRecordPayload(record: *const Record, out: []u8) Error![]u8 {
    if (slicesOverlap(out, std.mem.asBytes(record))) return error.OverlappingBuffers;
    const fixed_len: usize = RECORD_ID_LEN + BLOB_ID_LEN + 1 + 8 + 8 + 1;
    if (out.len < fixed_len) return error.OutputTooSmall;

    var pos: usize = 0;
    errdefer wipe.slice(out[0..pos]);

    @memcpy(out[pos..][0..RECORD_ID_LEN], &record.id);
    pos += RECORD_ID_LEN;
    @memcpy(out[pos..][0..BLOB_ID_LEN], &record.parent_blob);
    pos += BLOB_ID_LEN;
    out[pos] = @intFromBool(record.has_parent);
    pos += 1;
    std.mem.writeInt(u64, out[pos..][0..8], record.lamport, .little);
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], record.updated_at, .little);
    pos += 8;
    out[pos] = @backingInt(record.kind);
    pos += 1;

    try appendField(out, &pos, record.titleSlice());
    try appendField(out, &pos, record.usernameSlice());
    try appendField(out, &pos, record.urlSlice());
    try appendField(out, &pos, record.tagsSlice());
    try appendField(out, &pos, record.secret.slice());
    try appendField(out, &pos, record.otp_uri.slice());
    try appendField(out, &pos, record.notes.slice());

    return out[0..pos];
}

/// Decodes a canonical binary record payload in place into caller-owned `out`.
pub fn decodeRecordPayload(payload: []const u8, out: *Record) Error!void {
    if (slicesOverlap(payload, std.mem.asBytes(out))) return error.OverlappingBuffers;
    out.* = .{};
    errdefer out.deinit();

    const fixed_len: usize = RECORD_ID_LEN + BLOB_ID_LEN + 1 + 8 + 8 + 1;
    if (payload.len < fixed_len) return error.InvalidFrame;

    var pos: usize = 0;
    @memcpy(&out.id, payload[pos..][0..RECORD_ID_LEN]);
    pos += RECORD_ID_LEN;
    @memcpy(&out.parent_blob, payload[pos..][0..BLOB_ID_LEN]);
    pos += BLOB_ID_LEN;
    if (payload[pos] > 1) return error.InvalidFrame;
    out.has_parent = payload[pos] == 1;
    pos += 1;
    out.lamport = std.mem.readInt(u64, payload[pos..][0..8], .little);
    pos += 8;
    out.updated_at = std.mem.readInt(u64, payload[pos..][0..8], .little);
    pos += 8;
    out.kind = try RecordKind.fromByte(payload[pos]);
    pos += 1;

    try out.setTitle(try readField(payload, &pos, MAX_TITLE_LEN));
    try out.setUsername(try readField(payload, &pos, MAX_USERNAME_LEN));
    try out.setUrl(try readField(payload, &pos, MAX_URL_LEN));
    try out.setTags(try readField(payload, &pos, MAX_TAGS_LEN));
    try out.secret.set(try readField(payload, &pos, MAX_SECRET_LEN));
    try out.otp_uri.set(try readField(payload, &pos, MAX_OTP_URI_LEN));
    try out.notes.set(try readField(payload, &pos, MAX_NOTES_LEN));

    if (pos != payload.len) return error.InvalidFrame;
}

pub const SealedBlob = struct {
    id: BlobId,
    bytes: []u8,
};

/// Seals `record` into a fixed-bucket padded C2SP age v1.3 blind blob and
/// returns its content-addressed BLAKE3 `BlobId` alongside the ciphertext slice.
pub fn sealRecordDeterministic(
    record: *const Record,
    recipients: []const bundle.Recipient,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    out: []u8,
) Error!SealedBlob {
    var payload_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(payload_buf.len, &payload_buf);
    const payload = try encodeRecordPayload(record, &payload_buf);

    var frame_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = try encodePaddedFrame(.record, payload, &frame_buf);

    const sealed = bundle.sealDeterministic(
        recipients,
        file_key,
        payload_nonce,
        encaps_seeds,
        frame,
        out,
    ) catch |err| return mapBundleError(err);

    return .{
        .id = computeBlobId(sealed),
        .bytes = sealed,
    };
}

/// Unseals a blind `.age` record blob in place into `out_record`.
/// If `expected_id` is provided, verifies the BLAKE3 content hash before decrypting.
pub fn unsealRecordXWing(
    age_blob: []const u8,
    expected_id: ?*const BlobId,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    out_record: *Record,
) Error!void {
    if (slicesOverlap(std.mem.asBytes(out_record), age_blob) or
        slicesOverlap(std.mem.asBytes(out_record), sk_r.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    const expected_copy: ?BlobId = if (expected_id) |want| want.* else null;

    if (expected_copy) |want| {
        const actual = computeBlobId(age_blob);
        if (!std.crypto.timing_safe.eql(BlobId, actual, want)) return error.HashMismatch;
    }

    out_record.deinit();
    out_record.* = .{};
    errdefer out_record.deinit();

    var frame_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = bundle.unsealXWing(age_blob, sk_r, &frame_buf) catch |err| return mapBundleError(err);

    const payload = try decodePaddedFrame(.record, frame);
    try decodeRecordPayload(payload, out_record);
}

pub const Head = struct {
    device_id: [MAX_DEVICE_ID_LEN]u8 = @splat(0),
    device_id_len: u8 = 0,
    epoch: u64 = 1,
    updated_at: u64 = 0,
    refs: [MAX_HEAD_REFS]BlobId = @splat(@splat(0)),
    ref_count: u16 = 0,

    pub fn setDeviceId(self: *Head, src: []const u8) Error!void {
        if (src.len == 0 or src.len > MAX_DEVICE_ID_LEN) return error.FieldTooLong;
        if (slicesOverlap(src, &self.device_id)) return error.OverlappingBuffers;
        wipe.array(MAX_DEVICE_ID_LEN, &self.device_id);
        @memcpy(self.device_id[0..src.len], src);
        self.device_id_len = @intCast(src.len);
    }

    pub fn deviceIdSlice(self: *const Head) []const u8 {
        return self.device_id[0..@min(@as(usize, self.device_id_len), MAX_DEVICE_ID_LEN)];
    }

    pub fn refsSlice(self: *const Head) []const BlobId {
        return self.refs[0..@min(@as(usize, self.ref_count), MAX_HEAD_REFS)];
    }

    pub fn addRef(self: *Head, id: BlobId) Error!void {
        for (self.refsSlice()) |existing| {
            if (std.mem.eql(u8, &existing, &id)) return error.DuplicateRef;
        }
        if (self.ref_count >= MAX_HEAD_REFS) return error.TooManyRefs;
        self.refs[self.ref_count] = id;
        self.ref_count += 1;
    }

    pub fn deinit(self: *Head) void {
        wipe.array(MAX_DEVICE_ID_LEN, &self.device_id);
        wipe.slice(std.mem.sliceAsBytes(&self.refs));
        self.device_id_len = 0;
        self.ref_count = 0;
        self.epoch = 0;
        self.updated_at = 0;
    }
};

pub fn sealHeadDeterministic(
    head: *const Head,
    recipients: []const bundle.Recipient,
    file_key: *const wipe.Secret(stanza.FILE_KEY_LEN),
    payload_nonce: *const [stream.NONCE_LEN]u8,
    encaps_seeds: []const wipe.Secret(bundle.ENCAPS_SEED_LEN),
    out: []u8,
) Error![]u8 {
    var payload_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(payload_buf.len, &payload_buf);

    var pos: usize = 0;
    const dev = head.deviceIdSlice();
    if (dev.len == 0) return error.FieldTooLong;
    payload_buf[pos] = @intCast(dev.len);
    pos += 1;
    @memcpy(payload_buf[pos..][0..dev.len], dev);
    pos += dev.len;
    std.mem.writeInt(u64, payload_buf[pos..][0..8], head.epoch, .little);
    pos += 8;
    std.mem.writeInt(u64, payload_buf[pos..][0..8], head.updated_at, .little);
    pos += 8;
    const refs = head.refsSlice();
    std.mem.writeInt(u16, payload_buf[pos..][0..2], @intCast(refs.len), .little);
    pos += 2;
    for (refs) |ref| {
        @memcpy(payload_buf[pos..][0..BLOB_ID_LEN], &ref);
        pos += BLOB_ID_LEN;
    }

    var frame_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = try encodePaddedFrame(.head, payload_buf[0..pos], &frame_buf);

    return bundle.sealDeterministic(
        recipients,
        file_key,
        payload_nonce,
        encaps_seeds,
        frame,
        out,
    ) catch |err| return mapBundleError(err);
}

pub fn unsealHeadXWing(
    age_blob: []const u8,
    sk_r: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    out_head: *Head,
) Error!void {
    if (slicesOverlap(std.mem.asBytes(out_head), age_blob) or
        slicesOverlap(std.mem.asBytes(out_head), sk_r.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    out_head.deinit();
    out_head.* = .{};
    errdefer out_head.deinit();

    var frame_buf: [MAX_BUCKET_LEN]u8 = @splat(0);
    defer wipe.array(frame_buf.len, &frame_buf);
    const frame = bundle.unsealXWing(age_blob, sk_r, &frame_buf) catch |err| return mapBundleError(err);
    const payload = try decodePaddedFrame(.head, frame);

    if (payload.len < 1 + 8 + 8 + 2) return error.InvalidFrame;
    var pos: usize = 0;
    const dev_len: usize = payload[pos];
    pos += 1;
    if (dev_len == 0 or dev_len > MAX_DEVICE_ID_LEN or pos + dev_len + 18 > payload.len) {
        return error.InvalidFrame;
    }
    try out_head.setDeviceId(payload[pos..][0..dev_len]);
    pos += dev_len;
    out_head.epoch = std.mem.readInt(u64, payload[pos..][0..8], .little);
    pos += 8;
    out_head.updated_at = std.mem.readInt(u64, payload[pos..][0..8], .little);
    pos += 8;
    const ref_count: usize = std.mem.readInt(u16, payload[pos..][0..2], .little);
    pos += 2;
    if (ref_count > MAX_HEAD_REFS or pos + ref_count * BLOB_ID_LEN != payload.len) {
        return error.InvalidFrame;
    }
    for (0..ref_count) |_| {
        var id: BlobId = undefined;
        @memcpy(&id, payload[pos..][0..BLOB_ID_LEN]);
        pos += BLOB_ID_LEN;
        try out_head.addRef(id);
    }
}

/// Computes the set of `BlobId`s in `all_blobs` that are not referenced by any
/// head in `live_heads`, writing garbage-collectable IDs into `out`.
pub fn computeUnreferencedBlobs(
    all_blobs: []const BlobId,
    live_heads: []const *const Head,
    out: []BlobId,
) Error![]BlobId {
    const out_bytes = std.mem.sliceAsBytes(out);
    if (slicesOverlap(std.mem.sliceAsBytes(all_blobs), out_bytes) or
        slicesOverlap(std.mem.sliceAsBytes(live_heads), out_bytes))
    {
        return error.OverlappingBuffers;
    }
    for (live_heads) |head| {
        if (slicesOverlap(std.mem.asBytes(head), out_bytes)) {
            return error.OverlappingBuffers;
        }
    }
    var count: usize = 0;
    for (all_blobs) |candidate| {
        var referenced = false;
        for (live_heads) |head| {
            for (head.refsSlice()) |ref| {
                if (std.mem.eql(u8, &candidate, &ref)) {
                    referenced = true;
                    break;
                }
            }
            if (referenced) break;
        }
        if (!referenced) {
            if (count >= out.len) return error.OutputTooSmall;
            out[count] = candidate;
            count += 1;
        }
    }
    return out[0..count];
}

pub fn mapBundleError(err: bundle.Error) Error {
    return switch (err) {
        error.OutputTooSmall => error.OutputTooSmall,
        error.OverlappingBuffers => error.OverlappingBuffers,
        error.NoRecipients => error.NoRecipients,
        error.TooManyRecipients => error.TooManyRecipients,
        error.SeedCountMismatch => error.SeedCountMismatch,
        error.InvalidHeader => error.InvalidHeader,
        error.UnsupportedVersion => error.UnsupportedVersion,
        error.HeaderTooLarge => error.HeaderTooLarge,
        error.TooManyStanzas => error.TooManyStanzas,
        error.InvalidStanza => error.InvalidStanza,
        error.InvalidBase64 => error.InvalidBase64,
        error.InvalidMac => error.InvalidMac,
        error.NoMatchingIdentity => error.NoMatchingIdentity,
        error.ClassicalRecipientPresent => error.ClassicalRecipientPresent,
        error.LegacyTagV1Present => error.LegacyTagV1Present,
        error.PassphraseRecipientPresent => error.PassphraseRecipientPresent,
        error.HpkeFailed => error.HpkeFailed,
        error.InvalidChunkSize => error.InvalidChunkSize,
        error.EmptyFinalChunk => error.EmptyFinalChunk,
        error.InvalidStream => error.InvalidStream,
        error.StreamFinished => error.StreamFinished,
        error.StreamTooLong => error.StreamTooLong,
        error.AuthenticationFailed => error.AuthenticationFailed,
        else => error.InvalidFrame,
    };
}

test "mapBundleError preserves strict PQ policy errors" {
    try std.testing.expectEqual(Error.ClassicalRecipientPresent, mapBundleError(bundle.Error.ClassicalRecipientPresent));
    try std.testing.expectEqual(Error.LegacyTagV1Present, mapBundleError(bundle.Error.LegacyTagV1Present));
    try std.testing.expectEqual(Error.PassphraseRecipientPresent, mapBundleError(bundle.Error.PassphraseRecipientPresent));
}

test "fixed-bucket padding conceals secret size and rejects tampered padding" {
    var frame_small: [MAX_BUCKET_LEN]u8 = undefined;
    var frame_medium: [MAX_BUCKET_LEN]u8 = undefined;

    const a = try encodePaddedFrame(.record, "short", &frame_small);
    const b = try encodePaddedFrame(.record, "a somewhat longer secret value that still fits under 500 bytes", &frame_medium);
    try std.testing.expectEqual(@as(usize, 512), a.len);
    try std.testing.expectEqual(@as(usize, 512), b.len);

    const decoded = try decodePaddedFrame(.record, a);
    try std.testing.expectEqualStrings("short", decoded);

    // Flipping a padding byte must fail closed.
    frame_small[511] = 1;
    try std.testing.expectError(error.InvalidPadding, decodePaddedFrame(.record, a));
}

test "sealRecordDeterministic and unsealRecordXWing round-trip with content-hash check and recovery recipient" {
    var sk_primary: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_primary.deinit();
    sk_primary.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x11)));
    var pk_primary: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_primary, &pk_primary);

    var sk_recovery: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk_recovery.deinit();
    sk_recovery.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x22)));
    var pk_recovery: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk_recovery, &pk_recovery);

    const recipients = [_]bundle.Recipient{
        .{ .mlkem768_x25519 = pk_primary },
        .{ .mlkem768_x25519 = pk_recovery },
    };

    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x33)));
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x44);

    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){ .empty, .empty };
    defer for (&seeds) |*s| s.deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x55)));
    seeds[1].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x66)));

    var rec: Record = .{
        .id = @splat(0xab),
        .lamport = 42,
        .updated_at = 1_700_000_000,
        .kind = .login,
    };
    defer rec.deinit();
    try rec.setTitle("Gmail Personal");
    try rec.setUsername("user@example.com");
    try rec.setUrl("https://mail.example.com");
    try rec.setTags("email,personal");
    try rec.secret.set("super-secret-password");
    try rec.otp_uri.set("otpauth://totp/Gmail?secret=JBSWY3DPEHPK3PXP");

    var out_buf: [MAX_BUCKET_LEN + 8192]u8 = undefined;
    const sealed = try sealRecordDeterministic(&rec, &recipients, &file_key, &nonce, &seeds, &out_buf);

    var path_buf: [BLOB_PATH_LEN]u8 = undefined;
    const path = try formatBlobPath(&sealed.id, &path_buf);
    try std.testing.expect(std.mem.startsWith(u8, path, "blobs/"));
    try std.testing.expect(std.mem.endsWith(u8, path, ".age"));

    // Unseal with recovery key and verify expected hash.
    var recovered: Record = .{};
    defer recovered.deinit();
    try unsealRecordXWing(sealed.bytes, &sealed.id, &sk_recovery, &recovered);
    try std.testing.expectEqualStrings("Gmail Personal", recovered.titleSlice());
    try std.testing.expectEqualStrings("super-secret-password", recovered.secret.slice());
    try std.testing.expectEqualStrings("otpauth://totp/Gmail?secret=JBSWY3DPEHPK3PXP", recovered.otp_uri.slice());

    // Wrong expected hash fails before decryption.
    var wrong_id = sealed.id;
    wrong_id[0] ^= 0xff;
    try std.testing.expectError(error.HashMismatch, unsealRecordXWing(sealed.bytes, &wrong_id, &sk_primary, &recovered));
}

test "Head round-trip and computeUnreferencedBlobs GC" {
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x77)));
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x88)));
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x99);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0xaa)));

    const id1: BlobId = @splat(0x01);
    const id2: BlobId = @splat(0x02);
    const id3: BlobId = @splat(0x03);

    var head: Head = .{ .epoch = 3, .updated_at = 1_700_000_123 };
    defer head.deinit();
    try head.setDeviceId("laptop-primary");
    try head.addRef(id1);
    try head.addRef(id2);

    var out_buf: [MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed = try sealHeadDeterministic(&head, &recipients, &file_key, &nonce, &seeds, &out_buf);

    var parsed: Head = .{};
    defer parsed.deinit();
    try unsealHeadXWing(sealed, &sk, &parsed);
    try std.testing.expectEqualStrings("laptop-primary", parsed.deviceIdSlice());
    try std.testing.expectEqual(@as(u64, 3), parsed.epoch);
    try std.testing.expectEqual(@as(usize, 2), parsed.refsSlice().len);

    const all_blobs = [_]BlobId{ id1, id2, id3 };
    const heads = [_]*const Head{&parsed};
    var garbage: [4]BlobId = undefined;
    const unref = try computeUnreferencedBlobs(&all_blobs, &heads, &garbage);
    try std.testing.expectEqual(@as(usize, 1), unref.len);
    try std.testing.expectEqualSlices(u8, &id3, &unref[0]);
}

test "RedactedBuffer supports 65535 and 65536 capacities without truncation" {
    var b65535: RedactedBuffer(65535) = .{};
    defer b65535.deinit();
    const src65535: [65535]u8 = @splat(0x41);
    try b65535.set(&src65535);
    try std.testing.expectEqual(@as(usize, 65535), b65535.slice().len);

    var b65536: RedactedBuffer(65536) = .{};
    defer b65536.deinit();
    const src65536: [65536]u8 = @splat(0x42);
    try b65536.set(&src65536);
    try std.testing.expectEqual(@as(usize, 65536), b65536.slice().len);
}

test "in-place parent-chain unseal preserves expected_id and GC rejects head aliasing" {
    var sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x19)));
    var pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&sk, &pk);

    const recipients = [_]bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var file_key: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x29)));
    const nonce: [stream.NONCE_LEN]u8 = @splat(0x39);
    var seeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x49)));

    var parent_rec: Record = .{ .id = @splat(0xaa), .lamport = 1, .kind = .note };
    defer parent_rec.deinit();
    try parent_rec.setTitle("Parent");

    var parent_buf: [MAX_BUCKET_LEN + 4096]u8 = undefined;
    const sealed_parent = try sealRecordDeterministic(&parent_rec, &recipients, &file_key, &nonce, &seeds, &parent_buf);

    var child_rec: Record = .{ .id = @splat(0xaa), .parent_blob = sealed_parent.id, .has_parent = true, .lamport = 2, .kind = .note };
    defer child_rec.deinit();
    try child_rec.setTitle("Child");

    // Walk parent chain in place using &child_rec.parent_blob as expected_id.
    try unsealRecordXWing(sealed_parent.bytes, &child_rec.parent_blob, &sk, &child_rec);
    try std.testing.expectEqualStrings("Parent", child_rec.titleSlice());

    // GC must reject output aliasing head.refs.
    var head: Head = .{};
    defer head.deinit();
    try head.setDeviceId("dev");
    const live_id: BlobId = @splat(0x02);
    const orphan_id: BlobId = @splat(0x01);
    try head.addRef(live_id);
    const all_blobs = [_]BlobId{ orphan_id, live_id };
    const heads = [_]*const Head{&head};
    try std.testing.expectError(error.OverlappingBuffers, computeUnreferencedBlobs(&all_blobs, &heads, head.refs[0..2]));
}
