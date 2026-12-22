const std = @import("std");
const caisson = @import("caisson");
const vectors_hmac_stream = @import("vectors_hmac_stream.zig");
const vectors_hybrid_1 = @import("vectors_hybrid_1.zig");
const vectors_hybrid_2 = @import("vectors_hybrid_2.zig");
const vectors_hybrid_3 = @import("vectors_hybrid_3.zig");
const vectors_hybrid_4 = @import("vectors_hybrid_4.zig");

const all_vector_groups = .{
    &vectors_hmac_stream.vectors,
    &vectors_hybrid_1.vectors,
    &vectors_hybrid_2.vectors,
    &vectors_hybrid_3.vectors,
    &vectors_hybrid_4.vectors,
};

const Sha256 = std.crypto.hash.sha2.Sha256;

const Expect = enum {
    success,
    no_match,
    header_failure,
    hmac_failure,
    payload_failure,
};

const ParsedMeta = struct {
    expect: Expect,
    payload_sha256: ?[32]u8 = null,
    file_key: ?[caisson.stanza.FILE_KEY_LEN]u8 = null,
    pq_identity: ?[]const u8 = null,
    age_blob: []const u8,
};

fn parseHexExact(comptime N: usize, hex: []const u8) ![N]u8 {
    if (hex.len != N * 2) return error.InvalidHexLength;
    var out: [N]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex);
    return out;
}

fn parseCctvVector(raw: []const u8) !ParsedMeta {
    const sep = std.mem.indexOf(u8, raw, "\n\n") orelse return error.InvalidVector;
    const header = raw[0..sep];
    const age_blob = raw[sep + 2 ..];

    var expect: ?Expect = null;
    var payload_sha256: ?[32]u8 = null;
    var file_key: ?[caisson.stanza.FILE_KEY_LEN]u8 = null;
    var pq_identity: ?[]const u8 = null;

    var pos: usize = 0;
    while (pos < header.len) {
        const nl = std.mem.indexOfScalarPos(u8, header, pos, '\n') orelse header.len;
        const line = header[pos..nl];
        pos = if (nl < header.len) nl + 1 else header.len;

        if (std.mem.startsWith(u8, line, "expect: ")) {
            const val = line["expect: ".len..];
            if (std.mem.eql(u8, val, "success")) expect = .success else if (std.mem.eql(u8, val, "no match")) expect = .no_match else if (std.mem.eql(u8, val, "header failure")) expect = .header_failure else if (std.mem.eql(u8, val, "HMAC failure")) expect = .hmac_failure else if (std.mem.eql(u8, val, "payload failure")) expect = .payload_failure else return error.UnknownExpect;
        } else if (std.mem.startsWith(u8, line, "payload: ")) {
            payload_sha256 = try parseHexExact(32, line["payload: ".len..]);
        } else if (std.mem.startsWith(u8, line, "file key: ")) {
            file_key = parseHexExact(caisson.stanza.FILE_KEY_LEN, line["file key: ".len..]) catch null;
        } else if (std.mem.startsWith(u8, line, "identity: ")) {
            const id_val = line["identity: ".len..];
            if (std.mem.startsWith(u8, id_val, "AGE-SECRET-KEY-PQ-1")) {
                pq_identity = id_val;
            }
        }
    }

    return .{
        .expect = expect orelse return error.MissingExpect,
        .payload_sha256 = payload_sha256,
        .file_key = file_key,
        .pq_identity = pq_identity,
        .age_blob = age_blob,
    };
}

/// Runs `blob` through the streaming unseal with short reads and requires the one-shot result.
fn expectStreamingMatches(
    blob: []const u8,
    sk: *const caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
    policy: caisson.stanza.PqPolicy,
) !void {
    const gpa = std.testing.allocator;
    const one_shot_buf = try gpa.alloc(u8, blob.len);
    defer gpa.free(one_shot_buf);
    const streamed_buf = try gpa.alloc(u8, blob.len);
    defer gpa.free(streamed_buf);
    const scratch = try gpa.create(caisson.bundle.StreamScratch);
    defer gpa.destroy(scratch);

    var read_buf: [16]u8 = undefined;
    var reader: std.testing.Reader = .init(&read_buf, &.{.{ .buffer = blob }});
    reader.artificial_limit = .limited(7);
    var writer: std.Io.Writer = .fixed(streamed_buf);
    const streamed = caisson.bundle.unsealXWingStream(&reader.interface, sk, policy, &writer, scratch);

    if (caisson.bundle.unsealXWingWithPolicy(blob, sk, policy, one_shot_buf)) |plaintext| {
        try streamed;
        try std.testing.expectEqualSlices(u8, plaintext, writer.buffered());
    } else |err| {
        try std.testing.expectError(err, streamed);
    }
}

/// Puts a vector's payload behind a new PQ header for `file_key`, so that vectors written for
/// other recipient types still exercise the streaming payload path.
fn expectStreamingPayloadMatches(
    file_key: *const caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN),
    payload: []const u8,
) !void {
    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x71);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);
    const seeds = [_]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN){.empty};

    const gpa = std.testing.allocator;
    const blob = try gpa.alloc(u8, 4096 + payload.len);
    defer gpa.free(blob);
    const header = try caisson.bundle.formatHeader(&.{.{ .mlkem768_x25519 = pk }}, file_key, &seeds, blob);
    @memcpy(blob[header.len..][0..payload.len], payload);
    try expectStreamingMatches(blob[0 .. header.len + payload.len], &sk, .strict_pq);
}

test "C2SP CCTV official age test vectors (mlkem768x25519, HMAC, STREAM)" {
    var raw_buf: [8192]u8 = undefined;
    var pt_buf: [64 * 1024]u8 = undefined;
    defer caisson.wipe.slice(&pt_buf);

    inline for (all_vector_groups) |group| {
        for (group) |vec| {
            const raw_len = try std.base64.standard.Decoder.calcSizeForSlice(vec.b64);
            try std.base64.standard.Decoder.decode(raw_buf[0..raw_len], vec.b64);
            const meta = try parseCctvVector(raw_buf[0..raw_len]);

            if (meta.pq_identity) |id_str| {
                var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
                defer sk.deinit();
                try caisson.bech32.decodePqIdentity(id_str, &sk);
                try expectStreamingMatches(meta.age_blob, &sk, .strict_pq);
                try expectStreamingMatches(meta.age_blob, &sk, .allow_mixed);

                if (std.mem.eql(u8, vec.name, "hybrid_and_x25519")) {
                    const info = try caisson.stanza.inspectHeader(meta.age_blob);
                    try std.testing.expectEqual(caisson.stanza.PqPosture.mixed_classical_downgrade, info.posture);
                    try std.testing.expectEqual(@as(usize, 1), info.pq_stanza_count);
                    try std.testing.expectEqual(@as(usize, 1), info.classical_stanza_count);
                    try std.testing.expectError(
                        error.ClassicalRecipientPresent,
                        caisson.bundle.unsealXWing(meta.age_blob, &sk, &pt_buf),
                    );
                    const pt = try caisson.bundle.unsealXWingWithPolicy(meta.age_blob, &sk, .allow_mixed, &pt_buf);
                    if (meta.payload_sha256) |expected_hash| {
                        var actual_hash: [32]u8 = undefined;
                        Sha256.hash(pt, &actual_hash, .{});
                        try std.testing.expectEqualSlices(u8, &expected_hash, &actual_hash);
                    }
                    continue;
                }
                if (std.mem.eql(u8, vec.name, "hybrid_grease")) {
                    const info = try caisson.stanza.inspectHeader(meta.age_blob);
                    try std.testing.expectEqual(caisson.stanza.PqPosture.pq_only, info.posture);
                }
                if (std.mem.eql(u8, vec.name, "hybrid_extra_argument") or
                    std.mem.eql(u8, vec.name, "hybrid_short_share"))
                {
                    try std.testing.expectError(error.InvalidStanza, caisson.stanza.inspectHeader(meta.age_blob));
                }

                const res = caisson.bundle.unsealXWing(meta.age_blob, &sk, &pt_buf);
                switch (meta.expect) {
                    .success => {
                        const pt = try res;
                        if (meta.payload_sha256) |expected_hash| {
                            var actual_hash: [32]u8 = undefined;
                            Sha256.hash(pt, &actual_hash, .{});
                            try std.testing.expectEqualSlices(u8, &expected_hash, &actual_hash);
                        }
                    },
                    .no_match => {
                        try std.testing.expectError(error.NoMatchingIdentity, res);
                    },
                    .header_failure => {
                        if (res) |_| {
                            std.debug.print("CCTV vector '{s}' unexpectedly succeeded (expected header_failure)\n", .{vec.name});
                            return error.TestExpectedError;
                        } else |err| switch (err) {
                            error.InvalidHeader,
                            error.UnsupportedVersion,
                            error.HeaderTooLarge,
                            error.TooManyStanzas,
                            error.InvalidStanza,
                            error.InvalidBase64,
                            error.HpkeFailed,
                            => {},
                            else => {
                                std.debug.print("CCTV vector '{s}' failed with unexpected error: {s}\n", .{ vec.name, @errorName(err) });
                                return error.TestUnexpectedResult;
                            },
                        }
                    },
                    .hmac_failure => {
                        try std.testing.expectError(error.InvalidMac, res);
                    },
                    .payload_failure => {
                        if (res) |_| {
                            return error.TestExpectedError;
                        } else |err| switch (err) {
                            error.InvalidStream,
                            error.EmptyFinalChunk,
                            error.AuthenticationFailed,
                            => {},
                            else => return error.TestUnexpectedResult,
                        }
                    },
                }
            } else {
                const hdr_res = caisson.stanza.parseHeader(meta.age_blob);
                switch (meta.expect) {
                    .header_failure => {
                        if (hdr_res) |hdr| {
                            const fk_bytes = meta.file_key orelse return error.TestExpectedError;
                            var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
                            defer fk.deinit();
                            fk.copyFrom(&fk_bytes);
                            try caisson.stanza.verifyHeaderMac(&fk, hdr.header_without_mac, &hdr.mac);
                            try std.testing.expectError(
                                error.InvalidStream,
                                caisson.stream.decryptPayload(&fk, meta.age_blob[hdr.payload_offset..], &pt_buf),
                            );
                        } else |_| {}
                    },
                    .hmac_failure => {
                        const hdr = try hdr_res;
                        const fk_bytes = meta.file_key orelse return error.MissingFileKey;
                        var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
                        defer fk.deinit();
                        fk.copyFrom(&fk_bytes);
                        try std.testing.expectError(
                            error.InvalidMac,
                            caisson.stanza.verifyHeaderMac(&fk, hdr.header_without_mac, &hdr.mac),
                        );
                    },
                    .success => {
                        const hdr = try hdr_res;
                        const fk_bytes = meta.file_key orelse return error.MissingFileKey;
                        var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
                        defer fk.deinit();
                        fk.copyFrom(&fk_bytes);
                        try caisson.stanza.verifyHeaderMac(&fk, hdr.header_without_mac, &hdr.mac);
                        try expectStreamingPayloadMatches(&fk, meta.age_blob[hdr.payload_offset..]);
                        const pt = try caisson.stream.decryptPayload(&fk, meta.age_blob[hdr.payload_offset..], &pt_buf);
                        if (meta.payload_sha256) |expected_hash| {
                            var actual_hash: [32]u8 = undefined;
                            Sha256.hash(pt, &actual_hash, .{});
                            try std.testing.expectEqualSlices(u8, &expected_hash, &actual_hash);
                        }
                    },
                    .payload_failure => {
                        const hdr = try hdr_res;
                        const fk_bytes = meta.file_key orelse return error.MissingFileKey;
                        var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
                        defer fk.deinit();
                        fk.copyFrom(&fk_bytes);
                        try caisson.stanza.verifyHeaderMac(&fk, hdr.header_without_mac, &hdr.mac);
                        try expectStreamingPayloadMatches(&fk, meta.age_blob[hdr.payload_offset..]);
                        const dec_res = caisson.stream.decryptPayload(&fk, meta.age_blob[hdr.payload_offset..], &pt_buf);
                        if (dec_res) |_| {
                            return error.TestExpectedError;
                        } else |err| switch (err) {
                            error.InvalidStream,
                            error.EmptyFinalChunk,
                            error.AuthenticationFailed,
                            => {},
                            else => return error.TestUnexpectedResult,
                        }
                    },
                    .no_match => return error.TestUnexpectedResult,
                }
            }
        }
    }
}
