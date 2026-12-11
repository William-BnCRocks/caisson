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

/// Parses the passed-test count emitted by Zig's default test runner on stderr
/// (`All N tests passed.` or `N passed; ...`). Returns `null` if no recognized
/// summary line is present.
pub fn parsePassedTestCount(stderr_text: []const u8) ?usize {
    var lines = std.mem.splitScalar(u8, stderr_text, '\n');
    var result: ?usize = null;
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \r\t");
        if (std.mem.startsWith(u8, line, "All ") and std.mem.endsWith(u8, line, " tests passed.")) {
            const num_slice = line["All ".len .. line.len - " tests passed.".len];
            if (std.fmt.parseInt(usize, num_slice, 10)) |n| {
                result = n;
            } else |_| {}
            continue;
        }
        if (std.mem.indexOf(u8, line, " passed;")) |idx| {
            const num_slice = line[0..idx];
            if (std.fmt.parseInt(usize, num_slice, 10)) |n| {
                result = n;
            } else |_| {}
        }
    }
    return result;
}

const BaselineState = enum {
    passed,
    failed,
};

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

    var rand_bytes: [16]u8 = undefined;
    io.random(&rand_bytes);
    const run_id = std.fmt.bytesToHex(rand_bytes, .lower);
    const run_root = try std.fmt.allocPrint(gpa, "{s}/run-{s}", .{ WORK_ROOT, run_id });
    defer gpa.free(run_root);

    const work_dir = try std.fmt.allocPrint(gpa, "{s}/work", .{run_root});
    defer gpa.free(work_dir);
    const cache_dir = try std.fmt.allocPrint(gpa, "{s}/cache", .{run_root});
    defer gpa.free(cache_dir);
    const bin_dir = try std.fmt.allocPrint(gpa, "{s}/bin", .{run_root});
    defer gpa.free(bin_dir);
    const build_opts_path = try std.fmt.allocPrint(gpa, "{s}/build_options.zig", .{run_root});
    defer gpa.free(build_opts_path);

    defer Io.Dir.cwd().deleteTree(io, run_root) catch {};

    try Io.Dir.cwd().createDirPath(io, work_dir);
    try Io.Dir.cwd().createDirPath(io, cache_dir);
    try Io.Dir.cwd().createDirPath(io, bin_dir);

    const work_src = try std.fmt.allocPrint(gpa, "{s}/src", .{work_dir});
    defer gpa.free(work_src);
    const work_cmd = try std.fmt.allocPrint(gpa, "{s}/cmd", .{work_dir});
    defer gpa.free(work_cmd);
    const work_client = try std.fmt.allocPrint(gpa, "{s}/client", .{work_dir});
    defer gpa.free(work_client);

    try copyTree(gpa, io, "src", work_src);
    try copyTree(gpa, io, "cmd", work_cmd);
    try copyTree(gpa, io, "client", work_client);
    try writeFileBytes(io, build_opts_path, "pub const enable_https: bool = false;\n");

    var baselines: std.StringHashMap(BaselineState) = .init(gpa);
    defer {
        var it = baselines.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        baselines.deinit();
    }

    var total: usize = 0;
    var killed: usize = 0;
    var survived: usize = 0;
    var compile_errors: usize = 0;
    var baseline_errors: usize = 0;
    var baseline_seq: usize = 0;

    const exe_ext = if (builtin.os.tag == .windows) ".exe" else "";

    for (CURATED_MUTANTS) |spec| {
        if (filter_substr) |flt| {
            if (std.mem.indexOf(u8, spec.id, flt) == null and
                std.mem.indexOf(u8, spec.category.label(), flt) == null)
            {
                continue;
            }
        }
        total += 1;

        const baseline_key = try std.fmt.allocPrint(gpa, "{s}:{s}:{s}", .{
            @tagName(spec.compile_mode),
            spec.test_root,
            spec.test_filter orelse "",
        });
        const baseline_state = if (baselines.get(baseline_key)) |existing| blk: {
            gpa.free(baseline_key);
            break :blk existing;
        } else blk: {
            baseline_seq += 1;
            const base_bin = try std.fmt.allocPrint(gpa, "{s}/baseline_{d}{s}", .{ bin_dir, baseline_seq, exe_ext });
            defer gpa.free(base_bin);
            const base_emit = try std.fmt.allocPrint(gpa, "-femit-bin={s}", .{base_bin});
            defer gpa.free(base_emit);

            const base_compile = try compileMutant(
                gpa,
                io,
                zig_exe,
                work_dir,
                cache_dir,
                build_opts_path,
                base_emit,
                spec,
            );
            defer gpa.free(base_compile.stdout);
            defer gpa.free(base_compile.stderr);

            if (!base_compile.term.success()) {
                try stderr.print("[BASELINE_ERR]  {s} (compile failed)\n{s}\n", .{
                    spec.test_root,
                    base_compile.stderr,
                });
                try baselines.put(baseline_key, .failed);
                break :blk BaselineState.failed;
            }

            const base_run = try runMutantBinary(gpa, io, base_bin);
            defer gpa.free(base_run.stdout);
            defer gpa.free(base_run.stderr);

            const passed_count = parsePassedTestCount(base_run.stderr) orelse 0;
            if (!base_run.term.success() or passed_count == 0) {
                try stderr.print("[BASELINE_ERR]  {s} (filter={s}, passed={d})\n{s}\n", .{
                    spec.test_root,
                    spec.test_filter orelse "<all>",
                    passed_count,
                    base_run.stderr,
                });
                try baselines.put(baseline_key, .failed);
                break :blk BaselineState.failed;
            }

            try baselines.put(baseline_key, .passed);
            break :blk BaselineState.passed;
        };

        if (baseline_state == .failed) {
            baseline_errors += 1;
            continue;
        }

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

        const run_res = try runMutantBinary(gpa, io, bin_path);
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

    try stdout.print("mutant-audit summary: killed={d}/{d} survived={d} compile_errors={d} baseline_errors={d}\n", .{
        killed,
        total,
        survived,
        compile_errors,
        baseline_errors,
    });
    try stdout.flush();
    try stderr.flush();

    if (total == 0 or survived > 0 or compile_errors > 0 or baseline_errors > 0) {
        Io.Dir.cwd().deleteTree(io, run_root) catch {};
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
    var argv_buf: [24][]const u8 = undefined;
    var argc: usize = 0;

    switch (spec.compile_mode) {
        .standalone_file => {
            const root_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ work_dir, spec.test_root });
            defer gpa.free(root_path);

            argv_buf[argc] = zig_exe;
            argc += 1;
            argv_buf[argc] = "test";
            argc += 1;
            argv_buf[argc] = root_path;
            argc += 1;
            if (spec.test_filter) |flt| {
                argv_buf[argc] = "--test-filter";
                argc += 1;
                argv_buf[argc] = flt;
                argc += 1;
            }
            argv_buf[argc] = "--test-no-exec";
            argc += 1;
            argv_buf[argc] = emit_arg;
            argc += 1;
            argv_buf[argc] = "--cache-dir";
            argc += 1;
            argv_buf[argc] = cache_dir;
            argc += 1;

            return std.process.run(gpa, io, .{
                .argv = argv_buf[0..argc],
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

            const base_args = [_][]const u8{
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
            };
            for (base_args) |a| {
                argv_buf[argc] = a;
                argc += 1;
            }
            if (spec.test_filter) |flt| {
                argv_buf[argc] = "--test-filter";
                argc += 1;
                argv_buf[argc] = flt;
                argc += 1;
            }
            argv_buf[argc] = "--test-no-exec";
            argc += 1;
            argv_buf[argc] = emit_arg;
            argc += 1;
            argv_buf[argc] = "--cache-dir";
            argc += 1;
            argv_buf[argc] = cache_dir;
            argc += 1;

            return std.process.run(gpa, io, .{
                .argv = argv_buf[0..argc],
            });
        },
    }
}

fn runMutantBinary(
    gpa: std.mem.Allocator,
    io: Io,
    bin_path: []const u8,
) !std.process.RunResult {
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

test "parsePassedTestCount distinguishes passing, zero-test, and malformed runner output" {
    try std.testing.expectEqual(@as(?usize, 1), parsePassedTestCount("1/1 t.test.alpha...OK\nAll 1 tests passed.\n"));
    try std.testing.expectEqual(@as(?usize, 12), parsePassedTestCount("All 12 tests passed.\n"));
    try std.testing.expectEqual(@as(?usize, 0), parsePassedTestCount("All 0 tests passed.\n"));
    try std.testing.expectEqual(@as(?usize, 3), parsePassedTestCount("3 passed; 1 skipped; 0 failed.\n"));
    try std.testing.expectEqual(@as(?usize, null), parsePassedTestCount("error: unrecognized flag\n"));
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
