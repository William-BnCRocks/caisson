const std = @import("std");
const Io = std.Io;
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

test "Sinebar deterministic differential oracle across chunk boundaries and multi-recipient headers" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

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

    // Check if stock `age` binary is available on PATH for live cross-implementation oracle.
    const age_available = blk: {
        const probe = std.process.run(gpa, io, .{
            .argv = &.{ "age", "--version" },
        }) catch break :blk false;
        defer gpa.free(probe.stdout);
        defer gpa.free(probe.stderr);
        break :blk probe.term.success();
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var id_path_buf: [512]u8 = undefined;
    var id_path_slice: []const u8 = "";
    if (age_available) {
        var id_file_buf: [caisson.bech32.MAX_ENCODED_LEN + 16]u8 = undefined;
        defer caisson.wipe.array(id_file_buf.len, &id_file_buf);
        const id_content = try std.fmt.bufPrint(&id_file_buf, "{s}\n", .{sec_str});
        try tmp.dir.writeFile(io, .{ .sub_path = "id.txt", .data = id_content });
        const len = try tmp.dir.realPathFile(io, "id.txt", &id_path_buf);
        id_path_slice = id_path_buf[0..len];
    }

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

        // Self-unseal oracle check.
        const dec_buf = try gpa.alloc(u8, size + 64);
        defer gpa.free(dec_buf);
        const dec = try caisson.bundle.unsealXWing(sealed, &sk_xwing, dec_buf);
        try std.testing.expectEqualSlices(u8, pt, dec);

        // Cross-implementation differential oracle against stock `age -d`.
        if (age_available) {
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
}
