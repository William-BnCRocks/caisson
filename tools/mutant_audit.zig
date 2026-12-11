const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_WALK_FILES: usize = 1024;
const WORK_ROOT = ".zig-cache/mutant-audit";

pub const Category = enum {
    crypto_break,
    security_boundary,

    pub fn label(self: Category) []const u8 {
        return switch (self) {
            .crypto_break => "crypto",
            .security_boundary => "policy",
        };
    }
};

pub const CompileMode = enum {
    standalone_file,
    cli_main,
};

pub const MutantSpec = struct {
    id: []const u8,
    category: Category,
    file_path: []const u8,
    fn_name: []const u8,
    replacement_body: []const u8,
    test_root: []const u8,
    compile_mode: CompileMode,
    test_filter: ?[]const u8 = null,
    summary: []const u8,
};

/// Curated set of 12 AST-anchored mutants covering both common cryptographic
/// failure modes (MAC bypass, AEAD nonce reuse, secret-wipe no-op, AAD drop,
/// Bech32 checksum collapse) and security-policy boundaries (pre-unseal
/// revocation, capsule revocation, SSRF dial-IP guard, PoP replay cache,
/// child environment injection filter, and ephemeral session expiry).
pub const CURATED_MUTANTS = [_]MutantSpec{
    .{
        .id = "crypto_skip_header_mac",
        .category = .crypto_break,
        .file_path = "src/stanza.zig",
        .fn_name = "verifyHeaderMac",
        .replacement_body = "{ _ = file_key; _ = header_without_mac; _ = expected_mac; }",
        .test_root = "src/stanza.zig",
        .compile_mode = .standalone_file,
        .summary = "skip age header HMAC-SHA256 verification",
    },
    .{
        .id = "crypto_stream_zero_nonce",
        .category = .crypto_break,
        .file_path = "src/stream.zig",
        .fn_name = "makeChunkNonce",
        .replacement_body = "{ _ = chunk_index; _ = is_final; return @splat(0); }",
        .test_root = "src/stream.zig",
        .compile_mode = .standalone_file,
        .summary = "collapse STREAM AEAD chunk nonce to all-zero (nonce reuse / reorder)",
    },
    .{
        .id = "crypto_wipe_noop",
        .category = .crypto_break,
        .file_path = "src/wipe.zig",
        .fn_name = "slice",
        .replacement_body = "{ _ = buf; }",
        .test_root = "src/wipe.zig",
        .compile_mode = .standalone_file,
        .summary = "turn explicit secret slice zeroization into a no-op",
    },
    .{
        .id = "crypto_aad_constant_digest",
        .category = .crypto_break,
        .file_path = "src/envelope.zig",
        .fn_name = "computeAadDigest",
        .replacement_body = "{ _ = aad; return @splat(0); }",
        .test_root = "src/envelope.zig",
        .compile_mode = .standalone_file,
        .summary = "ignore BundleAad app_id/bundle_version binding in envelope digest",
    },
    .{
        .id = "crypto_bech32_broken_polymod",
        .category = .crypto_break,
        .file_path = "src/bech32.zig",
        .fn_name = "polymodStep",
        .replacement_body = "{ _ = chk; _ = v; return 1; }",
        .test_root = "src/bech32.zig",
        .compile_mode = .standalone_file,
        .summary = "collapse Bech32 checksum polymod verification",
    },
    .{
        .id = "crypto_hpke_static_nonce",
        .category = .crypto_break,
        .file_path = "src/hpke.zig",
        .fn_name = "computeNonce",
        .replacement_body = "{ out.* = self.base_nonce; }",
        .test_root = "src/hpke.zig",
        .compile_mode = .standalone_file,
        .summary = "ignore HPKE sequence counter in AEAD nonce derivation (multi-message nonce reuse)",
    },
    .{
        .id = "policy_skip_pre_unseal_revocation",
        .category = .security_boundary,
        .file_path = "src/envelope.zig",
        .fn_name = "checkRevocationBeforeUnseal",
        .replacement_body = "{ _ = sealed_blob; _ = aad; _ = recipient_sk; _ = policy; }",
        .test_root = "src/envelope.zig",
        .compile_mode = .standalone_file,
        .summary = "skip pre-decapsulation RevocationPolicy enforcement",
    },
    .{
        .id = "policy_revocation_never_revoked",
        .category = .security_boundary,
        .file_path = "src/revocation.zig",
        .fn_name = "isRevoked",
        .replacement_body = "{ _ = self; _ = epoch; _ = capsule_id; _ = runner_id; _ = class_tags; return false; }",
        .test_root = "src/revocation.zig",
        .compile_mode = .standalone_file,
        .summary = "allow revoked capsules, runners, tags, and epochs",
    },
    .{
        .id = "policy_ssrf_allow_all",
        .category = .security_boundary,
        .file_path = "src/broker.zig",
        .fn_name = "validateDialIp",
        .replacement_body = "{ _ = ip; _ = policy; }",
        .test_root = "src/broker.zig",
        .compile_mode = .standalone_file,
        .summary = "bypass dial-time SSRF private/loopback/metadata IP guard",
    },
    .{
        .id = "policy_pop_replay_bypass",
        .category = .security_boundary,
        .file_path = "src/broker.zig",
        .fn_name = "record",
        .replacement_body = "{ _ = self; _ = capsule_digest; _ = nonce; _ = proof_timestamp_unix; _ = now_unix; _ = max_pop_skew_secs; }",
        .test_root = "src/broker.zig",
        .compile_mode = .standalone_file,
        .summary = "bypass PoP proof freshness and single-use replay protection",
    },
    .{
        .id = "policy_session_always_valid",
        .category = .security_boundary,
        .file_path = "src/session.zig",
        .fn_name = "isValid",
        .replacement_body = "{ _ = self; _ = now_unix; return true; }",
        .test_root = "src/session.zig",
        .compile_mode = .standalone_file,
        .summary = "bypass ephemeral session expiry and active-state check",
    },
    .{
        .id = "policy_blocked_env_key_bypass",
        .category = .security_boundary,
        .file_path = "cmd/caisson/main.zig",
        .fn_name = "isBlockedEnvKey",
        .replacement_body = "{ _ = key; return false; }",
        .test_root = "cmd/caisson/main.zig",
        .compile_mode = .cli_main,
        .test_filter = "isBlockedEnvKey",
        .summary = "allow blocked loader/shell environment keys in child process injection",
    },
};

pub const AstMutateError = error{
    SourceParseError,
    AnchorNotFound,
    AmbiguousAnchor,
    MutantParseError,
    OutOfMemory,
};

/// Parses `src_z` with `std.zig.Ast`, locates the single function declaration named
/// `fn_name`, replaces its `{ ... }` body block with `replacement_body`, and verifies
/// that the resulting Zig source parses with zero syntax errors.
pub fn applyAstFunctionMutant(
    gpa: std.mem.Allocator,
    src_z: [:0]const u8,
    fn_name: []const u8,
    replacement_body: []const u8,
) AstMutateError![:0]u8 {
    var tree = try std.zig.Ast.parse(gpa, src_z, .{});
    defer tree.deinit(gpa);
    if (tree.errors.len > 0) return error.SourceParseError;

    var match_start: ?usize = null;
    var match_end: ?usize = null;
    var match_count: usize = 0;

    var proto_buf: [1]std.zig.Ast.Node.Index = undefined;
    for (0..tree.nodes.len) |raw_idx| {
        const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        const proto = tree.fullFnProto(&proto_buf, node) orelse continue;
        const name_tok = proto.name_token orelse continue;
        if (!std.mem.eql(u8, tree.tokenSlice(name_tok), fn_name)) continue;

        const body_node = tree.nodeData(node).node_and_node[1];
        const first_tok = tree.firstToken(body_node);
        const last_tok = tree.lastToken(body_node);
        const start_byte = tree.tokenStart(first_tok);
        const end_byte = tree.tokenStart(last_tok) + tree.tokenSlice(last_tok).len;

        match_start = start_byte;
        match_end = end_byte;
        match_count += 1;
    }

    if (match_count == 0) return error.AnchorNotFound;
    if (match_count > 1) return error.AmbiguousAnchor;

    const start = match_start.?;
    const end = match_end.?;
    const out_len = start + replacement_body.len + (src_z.len - end);
    const out = try gpa.allocSentinel(u8, out_len, 0);
    errdefer gpa.free(out);

    @memcpy(out[0..start], src_z[0..start]);
    @memcpy(out[start .. start + replacement_body.len], replacement_body);
    @memcpy(out[start + replacement_body.len ..], src_z[end..]);

    var check_tree = try std.zig.Ast.parse(gpa, out, .{});
    defer check_tree.deinit(gpa);
    if (check_tree.errors.len > 0) return error.MutantParseError;

    return out;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const stdout = &stdout_fw.interface;

    var stderr_buf: [4096]u8 = undefined;
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr = &stderr_fw.interface;

    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.next();

    const zig_exe = args.next() orelse "zig";
    var filter_substr: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--filter")) {
            filter_substr = args.next() orelse {
                try stderr.writeAll("mutant-audit: --filter requires a substring argument\n");
                try stderr.flush();
                std.process.exit(2);
            };
        } else {
            try stderr.print("mutant-audit: unknown argument: {s}\n", .{arg});
            try stderr.flush();
            std.process.exit(2);
        }
    }

    const work_dir = WORK_ROOT ++ "/work";
    const cache_dir = WORK_ROOT ++ "/cache";
    const bin_dir = WORK_ROOT ++ "/bin";
    const build_opts_path = WORK_ROOT ++ "/build_options.zig";

    Io.Dir.cwd().deleteTree(io, WORK_ROOT) catch {};
    defer Io.Dir.cwd().deleteTree(io, WORK_ROOT) catch {};

    try Io.Dir.cwd().createDirPath(io, work_dir);
    try Io.Dir.cwd().createDirPath(io, cache_dir);
    try Io.Dir.cwd().createDirPath(io, bin_dir);

    try copyTree(gpa, io, "src", work_dir ++ "/src");
    try copyTree(gpa, io, "cmd", work_dir ++ "/cmd");
    try copyTree(gpa, io, "client", work_dir ++ "/client");
    try writeFileBytes(io, build_opts_path, "pub const enable_https: bool = false;\n");

    var total: usize = 0;
    var killed: usize = 0;
    var survived: usize = 0;
    var compile_errors: usize = 0;

    for (CURATED_MUTANTS) |spec| {
        if (filter_substr) |flt| {
            if (std.mem.indexOf(u8, spec.id, flt) == null and
                std.mem.indexOf(u8, spec.category.label(), flt) == null)
            {
                continue;
            }
        }
        total += 1;

        const target_work_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ work_dir, spec.file_path });
        defer gpa.free(target_work_path);

        const orig_raw = try Io.Dir.cwd().readFileAlloc(io, target_work_path, gpa, .limited(MAX_FILE_BYTES));
        defer gpa.free(orig_raw);
        const orig_z = try gpa.allocSentinel(u8, orig_raw.len, 0);
        defer gpa.free(orig_z);
        @memcpy(orig_z, orig_raw);

        const mutated_z = applyAstFunctionMutant(gpa, orig_z, spec.fn_name, spec.replacement_body) catch |err| {
            compile_errors += 1;
            try stderr.print("[ANCHOR_ERROR] {s} ({s}::{s}): {s}\n", .{
                spec.id,
                spec.file_path,
                spec.fn_name,
                @errorName(err),
            });
            continue;
        };
        defer gpa.free(mutated_z);

        try writeFileBytes(io, target_work_path, mutated_z);
        defer writeFileBytes(io, target_work_path, orig_raw) catch {};

        const exe_ext = if (builtin.os.tag == .windows) ".exe" else "";
        const bin_path = try std.fmt.allocPrint(gpa, "{s}/{s}{s}", .{ bin_dir, spec.id, exe_ext });
        defer gpa.free(bin_path);
        const emit_arg = try std.fmt.allocPrint(gpa, "-femit-bin={s}", .{bin_path});
        defer gpa.free(emit_arg);

        const compile_res = try compileMutant(
            gpa,
            io,
            zig_exe,
            work_dir,
            cache_dir,
            build_opts_path,
            emit_arg,
            spec,
        );
        defer gpa.free(compile_res.stdout);
        defer gpa.free(compile_res.stderr);

        if (!compile_res.term.success()) {
            compile_errors += 1;
            try stderr.print("[COMPILE_ERROR] {s} ({s}::{s})\n{s}\n", .{
                spec.id,
                spec.file_path,
                spec.fn_name,
                compile_res.stderr,
            });
            continue;
        }

        const run_res = try runMutantBinary(gpa, io, bin_path, spec.test_filter);
        defer gpa.free(run_res.stdout);
        defer gpa.free(run_res.stderr);

        if (run_res.term.success()) {
            survived += 1;
            try stderr.print("[SURVIVED]      {s} [{s}] ({s}::{s}) - {s}\n", .{
                spec.id,
                spec.category.label(),
                spec.file_path,
                spec.fn_name,
                spec.summary,
            });
        } else {
            killed += 1;
            try stdout.print("[KILLED]        {s} [{s}] ({s}::{s}) - {s}\n", .{
                spec.id,
                spec.category.label(),
                spec.file_path,
                spec.fn_name,
                spec.summary,
            });
        }
    }

    try stdout.print("mutant-audit summary: killed={d}/{d} survived={d} compile_errors={d}\n", .{
        killed,
        total,
        survived,
        compile_errors,
    });
    try stdout.flush();
    try stderr.flush();

    if (total == 0 or survived > 0 or compile_errors > 0) {
        Io.Dir.cwd().deleteTree(io, WORK_ROOT) catch {};
        std.process.exit(1);
    }
}

fn compileMutant(
    gpa: std.mem.Allocator,
    io: Io,
    zig_exe: []const u8,
    work_dir: []const u8,
    cache_dir: []const u8,
    build_opts_path: []const u8,
    emit_arg: []const u8,
    spec: MutantSpec,
) !std.process.RunResult {
    switch (spec.compile_mode) {
        .standalone_file => {
            const root_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ work_dir, spec.test_root });
            defer gpa.free(root_path);
            return std.process.run(gpa, io, .{
                .argv = &.{
                    zig_exe,
                    "test",
                    root_path,
                    "--test-no-exec",
                    emit_arg,
                    "--cache-dir",
                    cache_dir,
                },
            });
        },
        .cli_main => {
            const m_root = try std.fmt.allocPrint(gpa, "-Mroot={s}/{s}", .{ work_dir, spec.test_root });
            defer gpa.free(m_root);
            const m_caisson = try std.fmt.allocPrint(gpa, "-Mcaisson={s}/src/root.zig", .{work_dir});
            defer gpa.free(m_caisson);
            const m_client = try std.fmt.allocPrint(gpa, "-Mcaisson_client={s}/client/caisson_client.zig", .{work_dir});
            defer gpa.free(m_client);
            const m_opts = try std.fmt.allocPrint(gpa, "-Mbuild_options={s}", .{build_opts_path});
            defer gpa.free(m_opts);
            return std.process.run(gpa, io, .{
                .argv = &.{
                    zig_exe,
                    "test",
                    "--dep",
                    "caisson",
                    "--dep",
                    "caisson_client",
                    "--dep",
                    "build_options",
                    m_root,
                    m_caisson,
                    "--dep",
                    "caisson",
                    "--dep",
                    "build_options",
                    m_client,
                    m_opts,
                    "--test-no-exec",
                    emit_arg,
                    "--cache-dir",
                    cache_dir,
                },
            });
        },
    }
}

fn runMutantBinary(
    gpa: std.mem.Allocator,
    io: Io,
    bin_path: []const u8,
    test_filter: ?[]const u8,
) !std.process.RunResult {
    if (test_filter) |flt| {
        return std.process.run(gpa, io, .{
            .argv = &.{ bin_path, "--test-filter", flt },
        });
    }
    return std.process.run(gpa, io, .{
        .argv = &.{bin_path},
    });
}

fn copyTree(
    gpa: std.mem.Allocator,
    io: Io,
    src_subpath: []const u8,
    dst_subpath: []const u8,
) !void {
    try Io.Dir.cwd().createDirPath(io, dst_subpath);
    var dir = try Io.Dir.cwd().openDir(io, src_subpath, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(gpa);
    defer walker.deinit();

    var seen: usize = 0;
    while (try walker.next(io)) |entry| {
        seen += 1;
        if (seen > MAX_WALK_FILES) return error.TooManyFiles;
        const dst_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dst_subpath, entry.path });
        defer gpa.free(dst_path);

        switch (entry.kind) {
            .directory => try Io.Dir.cwd().createDirPath(io, dst_path),
            .file => {
                if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
                const src_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ src_subpath, entry.path });
                defer gpa.free(src_path);
                if (std.fs.path.dirname(dst_path)) |parent| {
                    try Io.Dir.cwd().createDirPath(io, parent);
                }
                const data = try Io.Dir.cwd().readFileAlloc(io, src_path, gpa, .limited(MAX_FILE_BYTES));
                defer gpa.free(data);
                try writeFileBytes(io, dst_path, data);
            },
            else => {},
        }
    }
}

fn writeFileBytes(io: Io, path: []const u8, bytes: []const u8) !void {
    var f = try Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, bytes);
}

test "applyAstFunctionMutant rewrites top-level and struct method bodies and rejects missing or ambiguous anchors" {
    const gpa = std.testing.allocator;
    const sample: [:0]const u8 =
        \\pub fn checkMac(x: u32) bool {
        \\    return x == 42;
        \\}
        \\pub const Guard = struct {
        \\    pub fn allow(self: *const Guard, v: u32) bool {
        \\        _ = self;
        \\        return v > 0;
        \\    }
        \\};
    ;

    const m1 = try applyAstFunctionMutant(gpa, sample, "checkMac", "{ _ = x; return true; }");
    defer gpa.free(m1);
    try std.testing.expect(std.mem.indexOf(u8, m1, "pub fn checkMac(x: u32) bool { _ = x; return true; }") != null);
    try std.testing.expect(std.mem.indexOf(u8, m1, "return v > 0;") != null);

    const m2 = try applyAstFunctionMutant(gpa, sample, "allow", "{ _ = self; _ = v; return true; }");
    defer gpa.free(m2);
    try std.testing.expect(std.mem.indexOf(u8, m2, "pub fn allow(self: *const Guard, v: u32) bool { _ = self; _ = v; return true; }") != null);
    try std.testing.expect(std.mem.indexOf(u8, m2, "return x == 42;") != null);

    try std.testing.expectError(
        error.AnchorNotFound,
        applyAstFunctionMutant(gpa, sample, "missingFn", "{}"),
    );

    const dup_sample: [:0]const u8 =
        \\const A = struct { fn f() void {} };
        \\const B = struct { fn f() void {} };
    ;
    try std.testing.expectError(
        error.AmbiguousAnchor,
        applyAstFunctionMutant(gpa, dup_sample, "f", "{}"),
    );
}

test "all curated security-boundary and crypto-break mutant anchors resolve uniquely on repo files" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var crypto_count: usize = 0;
    var policy_count: usize = 0;
    for (CURATED_MUTANTS) |spec| {
        const raw = try Io.Dir.cwd().readFileAlloc(io, spec.file_path, gpa, .limited(MAX_FILE_BYTES));
        defer gpa.free(raw);
        const src_z = try gpa.allocSentinel(u8, raw.len, 0);
        defer gpa.free(src_z);
        @memcpy(src_z, raw);

        const mutated = try applyAstFunctionMutant(gpa, src_z, spec.fn_name, spec.replacement_body);
        defer gpa.free(mutated);
        try std.testing.expect(!std.mem.eql(u8, src_z, mutated));

        switch (spec.category) {
            .crypto_break => crypto_count += 1,
            .security_boundary => policy_count += 1,
        }
    }
    try std.testing.expect(crypto_count >= 5);
    try std.testing.expect(policy_count >= 5);
}
