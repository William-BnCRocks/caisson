//! Public-data C entry points. Never expose a Zig slice, allocator, or error
//! ordinal to a foreign caller. See caisson.h for the caller's obligations.
const std = @import("std");
const caisson = @import("caisson");
const vault = caisson.vault;
const key_len = caisson.limits.XWING_PUBLIC_KEY_LEN;

comptime {
    if (vault.BLOB_ID_LEN != 32 or vault.BLOB_PATH_LEN + 1 != 75 or
        caisson.limits.ENVELOPE_DIGEST_LEN != 32 or key_len != 1216)
        @compileError("kernel sizes no longer match the v1 C contract");
}

const ok: i32 = 0;
const invalid_argument: i32 = 1;
const buffer_too_small: i32 = 2;
const overlap: i32 = 3;
const invalid_key: i32 = 4;

export fn caisson_abi_version() u32 {
    return 1;
}

const Operation = enum { blob_id, blob_path, bundle_digest, xwing_fingerprint };

fn validRange(address: usize, len: usize) bool {
    return len <= std.math.maxInt(isize) and len <= std.math.maxInt(usize) - address;
}

fn run(comptime op: Operation, input: ?[*]const u8, len: usize, output: ?[*]u8, capacity: usize) i32 {
    const out = output orelse return invalid_argument;
    if (input == null and len != 0) return invalid_argument;
    if (op == .blob_path and len != vault.BLOB_ID_LEN) return invalid_argument;
    if (op == .xwing_fingerprint and len != key_len) return invalid_argument;

    const start = @intFromPtr(input);
    const dest = @intFromPtr(out);
    if (!validRange(start, len) or !validRange(dest, capacity)) return invalid_argument;
    const needed = switch (op) {
        .blob_path => vault.BLOB_PATH_LEN + 1,
        .blob_id => vault.BLOB_ID_LEN,
        .bundle_digest, .xwing_fingerprint => caisson.limits.ENVELOPE_DIGEST_LEN,
    };
    if (capacity < needed) return buffer_too_small;
    if (len != 0 and start < dest + capacity and dest < start + len) return overlap;

    const bytes: []const u8 = if (len == 0) &.{} else input.?[0..len];
    switch (op) {
        .blob_id => out[0..needed].* = vault.computeBlobId(bytes),
        .bundle_digest => out[0..needed].* = caisson.bundleDigest(bytes),
        .blob_path => {
            _ = vault.formatBlobPath(bytes[0..vault.BLOB_ID_LEN], out[0..vault.BLOB_PATH_LEN]) catch return invalid_argument;
            out[vault.BLOB_PATH_LEN] = 0;
        },
        .xwing_fingerprint => {
            const recipient: caisson.bundle.Recipient = .{ .mlkem768_x25519 = bytes[0..key_len].* };
            out[0..needed].* = caisson.recipientFingerprint(recipient) catch return invalid_key;
        },
    }
    return ok;
}

export fn caisson_v1_blob_id(blob: ?[*]const u8, len: usize, out: ?[*]u8, capacity: usize) i32 {
    return run(.blob_id, blob, len, out, capacity);
}

export fn caisson_v1_blob_path(id: ?[*]const u8, len: usize, out: ?[*]u8, capacity: usize) i32 {
    return run(.blob_path, id, len, out, capacity);
}

export fn caisson_v1_bundle_digest(blob: ?[*]const u8, len: usize, out: ?[*]u8, capacity: usize) i32 {
    return run(.bundle_digest, blob, len, out, capacity);
}

export fn caisson_v1_xwing_fingerprint(key: ?[*]const u8, len: usize, out: ?[*]u8, capacity: usize) i32 {
    return run(.xwing_fingerprint, key, len, out, capacity);
}
