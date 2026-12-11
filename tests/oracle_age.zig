const std = @import("std");
const caisson = @import("caisson");
const sinebar = @import("sinebar");

const boundary_sizes = [_]usize{
    0,
    1,
    15,
    16,
    47,
    48,
    49,
    65535,
    65536,
    65537,
    131072,
};

fn fillBytes(prng: *std.Random.SplitMix64, out: []u8) void {
    var i: usize = 0;
    while (i < out.len) {
        const word = prng.next();
        const bytes = std.mem.toBytes(word);
        const take = @min(bytes.len, out.len - i);
        @memcpy(out[i..][0..take], bytes[0..take]);
        i += take;
    }
}

fn verifyTagPqStanza(
    sealed: []const u8,
    pk_tagpq: *const [caisson.hpke.MlKem768P256.PUBLIC_KEY_LEN]u8,
    sk_tagpq: *const caisson.wipe.Secret(caisson.hpke.MlKem768P256.SECRET_KEY_LEN),
    expected_fk: *const caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN),
) !void {
    const hdr = try caisson.stanza.parseHeader(sealed);
    var it = hdr.stanzas();
    var found = false;
    while (try it.next()) |stanza| {
        const kind = stanza.arg(0) orelse return error.InvalidStanza;
        if (!std.mem.eql(u8, kind, caisson.stanza.MLKEM768_P256_TAG_STANZA_TYPE)) continue;
        try std.testing.expectEqual(@as(usize, 3), stanza.argCount());

        var tag: [caisson.stanza.TAG_LEN]u8 = undefined;
        const tag_dec = try caisson.stanza.decodeBase64(stanza.arg(1).?, &tag);
        try std.testing.expectEqual(caisson.stanza.TAG_LEN, tag_dec.len);

        var enc: [caisson.hpke.MlKem768P256.ENC_LEN]u8 = undefined;
        const enc_dec = try caisson.stanza.decodeBase64(stanza.arg(2).?, &enc);
        try std.testing.expectEqual(caisson.hpke.MlKem768P256.ENC_LEN, enc_dec.len);

        var expected_tag: [caisson.stanza.TAG_LEN]u8 = undefined;
        caisson.stanza.computeMlKem768P256Tag(pk_tagpq, &enc, &expected_tag);
        try std.testing.expectEqualSlices(u8, &expected_tag, &tag);

        var wrapped: [caisson.stanza.WRAPPED_FILE_KEY_LEN + 1]u8 = undefined;
        const body_dec = try stanza.decodeBody(&wrapped);
        try std.testing.expectEqual(caisson.stanza.WRAPPED_FILE_KEY_LEN, body_dec.len);

        var recovered_fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
        defer recovered_fk.deinit();
        _ = try caisson.hpke.MlKem768P256.openBase(
            &enc,
            sk_tagpq,
            caisson.stanza.MLKEM768_P256_TAG_INFO,
            "",
            body_dec,
            recovered_fk.asMutSlice(),
        );
        try std.testing.expectEqualSlices(u8, expected_fk.asSlice(), recovered_fk.asSlice());
        try caisson.stanza.verifyHeaderMac(&recovered_fk, hdr.header_without_mac, &hdr.mac);
        found = true;
    }
    try std.testing.expect(found);
}

test "Sinebar deterministic differential oracle across chunk boundaries and multi-recipient headers" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Require stock `age` v1.3+ on PATH; fail closed rather than silently skipping external verification.
    const probe = std.process.run(gpa, io, .{
        .argv = &.{ "age", "--version" },
    }) catch |err| {
        std.debug.print("differential oracle requires stock `age` v1.3+ on PATH (probe failed: {s})\n", .{@errorName(err)});
        return error.AgeBinaryRequired;
    };
    defer gpa.free(probe.stdout);
    defer gpa.free(probe.stderr);
    if (!probe.term.success()) {
        std.debug.print("differential oracle requires working stock `age` v1.3+ on PATH\n", .{});
        return error.AgeBinaryRequired;
    }

    var env = sinebar.Env.initSeeded(0xca15_5001);

    // Derive deterministic X-Wing and ML-KEM-768+P-256 recipient pairs.
    var sk_xwing: caisson.wipe.Secret(32) = .empty;
    defer sk_xwing.deinit();
    fillBytes(&env.prng, sk_xwing.asMutSlice());
    var pk_xwing: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_xwing, &pk_xwing);

    var sk_tagpq: caisson.wipe.Secret(32) = .empty;
    defer sk_tagpq.deinit();
    fillBytes(&env.prng, sk_tagpq.asMutSlice());
    var pk_tagpq: [caisson.hpke.MlKem768P256.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.MlKem768P256.derivePublicKey(&sk_tagpq, &pk_tagpq);

    const recipients = [_]caisson.bundle.Recipient{
        .{ .mlkem768_p256_tag = pk_tagpq },
        .{ .mlkem768_x25519 = pk_xwing },
    };

    var sec_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
    defer caisson.wipe.array(sec_buf.len, &sec_buf);
    const sec_str = try caisson.bech32.encodePqIdentity(&sk_xwing, &sec_buf);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var id_file_buf: [caisson.bech32.MAX_ENCODED_LEN + 16]u8 = undefined;
    defer caisson.wipe.array(id_file_buf.len, &id_file_buf);
    const id_content = try std.fmt.bufPrint(&id_file_buf, "{s}\n", .{sec_str});
    try tmp.dir.writeFile(io, .{ .sub_path = "id.txt", .data = id_content });

    var id_path_buf: [512]u8 = undefined;
    const id_path_len = try tmp.dir.realPathFile(io, "id.txt", &id_path_buf);
    const id_path_slice = id_path_buf[0..id_path_len];

    for (boundary_sizes, 0..) |size, case_idx| {
        const pt = try gpa.alloc(u8, size);
        defer gpa.free(pt);
        fillBytes(&env.prng, pt);

        var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
        defer fk.deinit();
        fillBytes(&env.prng, fk.asMutSlice());

        var nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
        fillBytes(&env.prng, &nonce);

        var seeds: [2]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = .{ .empty, .empty };
        defer for (&seeds) |*s| s.deinit();
        fillBytes(&env.prng, seeds[0].asMutSlice());
        fillBytes(&env.prng, seeds[1].asMutSlice());

        const payload_len = try caisson.stream.encryptedPayloadLen(size);
        const sealed_buf = try gpa.alloc(u8, 8192 + payload_len);
        defer gpa.free(sealed_buf);

        const sealed = try caisson.bundle.sealDeterministic(
            &recipients,
            &fk,
            &nonce,
            &seeds,
            pt,
            sealed_buf,
        );

        // Verify both recipients in the mixed-recipient header: mlkem768p256tagv2 + mlkem768x25519.
        const info = try caisson.stanza.inspectHeader(sealed);
        try std.testing.expectEqual(caisson.stanza.PqPosture.pq_only, info.posture);
        try std.testing.expectEqual(@as(usize, 2), info.pq_stanza_count);
        try std.testing.expectEqual(@as(usize, 0), info.classical_stanza_count);
        try verifyTagPqStanza(sealed, &pk_tagpq, &sk_tagpq, &fk);

        const dec_buf = try gpa.alloc(u8, size + 64);
        defer gpa.free(dec_buf);
        const dec = try caisson.bundle.unsealXWing(sealed, &sk_xwing, dec_buf);
        try std.testing.expectEqualSlices(u8, pt, dec);

        // Cross-implementation differential oracle against stock `age -d`.
        var name_buf: [32]u8 = undefined;
        const blob_name = try std.fmt.bufPrint(&name_buf, "case_{d}.age", .{case_idx});
        try tmp.dir.writeFile(io, .{ .sub_path = blob_name, .data = sealed });

        var blob_path_buf: [512]u8 = undefined;
        const blob_path_len = try tmp.dir.realPathFile(io, blob_name, &blob_path_buf);
        const blob_path = blob_path_buf[0..blob_path_len];

        const run_res = try std.process.run(gpa, io, .{
            .argv = &.{ "age", "-d", "-i", id_path_slice, blob_path },
            .stdout_limit = .limited(256 * 1024),
        });
        defer gpa.free(run_res.stdout);
        defer gpa.free(run_res.stderr);
        try std.testing.expect(run_res.term.success());
        try std.testing.expectEqualSlices(u8, pt, run_res.stdout);
    }
}
