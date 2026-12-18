const std = @import("std");
const manifest = @import("build.zig.zon");

comptime {
    const deps = manifest.dependencies;
    for (@typeInfo(@TypeOf(deps)).@"struct".field_names) |dep_name| {
        const dep = @field(deps, dep_name);
        if (!@hasField(@TypeOf(dep), "lazy") or !dep.lazy) {
            @compileError("non-lazy runtime dependency '" ++ dep_name ++ "' is forbidden in root build.zig.zon");
        }
    }
}

/// Sluice module triplet required when enabling HTTPS transport in `caisson_client`.
pub const SluiceModules = struct {
    client: *std.Build.Module,
    http_wire: *std.Build.Module,
    core_io: *std.Build.Module,

    /// Extracts the required Sluice modules from a parent project's `sluice` dependency
    /// built with `.profile = .tls` (or `.h2`/`.full`).
    pub fn fromDependency(sluice_dep: *std.Build.Dependency) SluiceModules {
        return .{
            .client = sluice_dep.module("client"),
            .http_wire = sluice_dep.module("http_wire"),
            .core_io = sluice_dep.module("core_io"),
        };
    }
};

/// Options for configuring the `caisson_client` module in a parent Zig project.
pub const ClientModuleOptions = struct {
    /// Pass the parent's own Sluice modules to share a single Sluice/TLS build
    /// instead of fetching a second copy through Caisson's lazy dependency.
    /// When `null`, returns `caisson_dep.module("caisson_client")` unchanged
    /// (preserving whatever `.https` setting `caisson_dep` was configured with).
    sluice: ?SluiceModules = null,
};

fn attachSluiceImports(mod: *std.Build.Module, sluice: SluiceModules) void {
    mod.addImport("sluice_client", sluice.client);
    mod.addImport("sluice_http_wire", sluice.http_wire);
    mod.addImport("sluice_core_io", sluice.core_io);
}

/// Returns the shared `caisson_client` module from `caisson_dep`, optionally
/// injecting the parent project's own Sluice modules so the build shares a single
/// Sluice/TLS graph and never creates duplicate `caisson_client` module roots.
pub fn createClientModule(
    b: *std.Build,
    caisson_dep: *std.Build.Dependency,
    opts: ClientModuleOptions,
) *std.Build.Module {
    const mod = caisson_dep.module("caisson_client");
    if (opts.sluice) |s| {
        if (mod.import_table.get("sluice_client")) |existing_client| {
            const existing_wire = mod.import_table.get("sluice_http_wire");
            const existing_io = mod.import_table.get("sluice_core_io");
            if (existing_client != s.client or existing_wire != s.http_wire or existing_io != s.core_io) {
                @panic("caisson.createClientModule called with conflicting Sluice modules on the same caisson dependency");
            }
            return mod;
        }
        const client_options = b.addOptions();
        client_options.addOption(bool, "enable_https", true);
        mod.addImport("build_options", client_options.createModule());
        attachSluiceImports(mod, s);
    }
    return mod;
}

fn addFileTestRun(
    b: *std.Build,
    path: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Run {
    const t = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path(path),
            .target = target,
            .optimize = optimize,
        }),
    });
    return b.addRunArtifact(t);
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_https = b.option(
        bool,
        "https",
        "Enable outbound HTTPS via Sluice TLS 1.3 client (fetches lazy sluice dependency)",
    ) orelse false;

    const client_options = b.addOptions();
    client_options.addOption(bool, "enable_https", enable_https);
    const client_options_mod = client_options.createModule();

    const caisson_mod = b.addModule("caisson", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The C distribution is opt-in. Embedding it needs neither the CLI nor
    // the network client, and a system C linker can use the archive directly.
    const c_lib = b.addLibrary(.{
        .name = "caisson",
        .linkage = .static,
        // Zig 0.17.1's native x86_64 debug backend omits .note.GNU-stack.
        // GNU ld otherwise gives a consumer an executable stack by default.
        .use_llvm = if (target.result.os.tag == .linux and target.result.cpu.arch == .x86_64) true else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("client/c/abi.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
            .imports = &.{.{ .name = "caisson", .module = caisson_mod }},
        }),
    });
    c_lib.bundle_compiler_rt = true;
    c_lib.installHeader(b.path("client/c/caisson.h"), "caisson.h");
    const c_abi = b.step("c-abi", "Install the standalone C header and static library");
    c_abi.dependOn(&b.addInstallArtifact(c_lib, .{}).step);

    const caisson_client_mod = b.addModule("caisson_client", .{
        .root_source_file = b.path("client/caisson_client.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
            .{ .name = "build_options", .module = client_options_mod },
        },
    });

    const cli_exe = b.addExecutable(.{
        .name = "caisson",
        .root_module = b.createModule(.{
            .root_source_file = b.path("cmd/caisson/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "caisson", .module = caisson_mod },
                .{ .name = "caisson_client", .module = caisson_client_mod },
                .{ .name = "build_options", .module = client_options_mod },
            },
        }),
    });

    if (enable_https) {
        if (b.lazyDependency("sluice", .{
            .target = target,
            .optimize = optimize,
            .profile = .tls,
        })) |sluice_dep| {
            attachSluiceImports(caisson_client_mod, SluiceModules.fromDependency(sluice_dep));
        }
    }

    b.installArtifact(cli_exe);

    const run_cmd = b.addRunArtifact(cli_exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the caisson CLI");
    run_step.dependOn(&run_cmd.step);

    // Core umbrella and per-subsystem test steps
    const run_core_tests = addFileTestRun(b, "src/root.zig", target, optimize);
    const test_core_step = b.step("test-core", "Run all core library unit tests");
    test_core_step.dependOn(&run_core_tests.step);

    const test_age_step = b.step("test-age", "Run post-quantum age v1.3 kernel tests");
    for ([_][]const u8{
        "src/wipe.zig",
        "src/bech32.zig",
        "src/hpke.zig",
        "src/stanza.zig",
        "src/stream.zig",
        "src/bundle.zig",
    }) |p| {
        test_age_step.dependOn(&addFileTestRun(b, p, target, optimize).step);
    }

    const test_otp_step = b.step("test-otp", "Run HOTP/TOTP and otpauth URI tests");
    test_otp_step.dependOn(&addFileTestRun(b, "src/otp.zig", target, optimize).step);

    const test_vault_step = b.step("test-vault", "Run blind-blob vault and encrypted index tests");
    test_vault_step.dependOn(&addFileTestRun(b, "src/vault.zig", target, optimize).step);
    test_vault_step.dependOn(&addFileTestRun(b, "src/vault_index.zig", target, optimize).step);

    const test_capsule_step = b.step("test-capsule", "Run action capsule and revocation store tests");
    test_capsule_step.dependOn(&addFileTestRun(b, "src/capsule.zig", target, optimize).step);
    test_capsule_step.dependOn(&addFileTestRun(b, "src/revocation.zig", target, optimize).step);

    const test_oauth_step = b.step("test-oauth", "Run OAuth refresh lease and audit log tests");
    test_oauth_step.dependOn(&addFileTestRun(b, "src/oauth.zig", target, optimize).step);
    test_oauth_step.dependOn(&addFileTestRun(b, "src/audit_log.zig", target, optimize).step);

    const test_broker_step = b.step("test-broker", "Run sans-IO capability broker tests");
    test_broker_step.dependOn(&addFileTestRun(b, "src/broker.zig", target, optimize).step);
    test_broker_step.dependOn(&addFileTestRun(b, "src/capability_handle.zig", target, optimize).step);

    const cli_tests = b.addTest(.{
        .root_module = cli_exe.root_module,
    });
    const run_cli_tests = b.addRunArtifact(cli_tests);
    const test_cli_step = b.step("test-cli", "Run CLI unit tests");
    test_cli_step.dependOn(&run_cli_tests.step);

    const client_tests = b.addTest(.{
        .root_module = caisson_client_mod,
    });
    const run_client_tests = b.addRunArtifact(client_tests);
    const test_client_step = b.step("test-client", "Run caisson_client unit tests");
    test_client_step.dependOn(&run_client_tests.step);

    // Offline C2SP/CCTV official test vectors
    const vector_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/c2sp_vectors.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "caisson", .module = caisson_mod },
            },
        }),
    });
    const run_vector_tests = b.addRunArtifact(vector_tests);
    const test_vectors_step = b.step("test-vectors", "Run official C2SP/CCTV age test vectors");
    test_vectors_step.dependOn(&run_vector_tests.step);

    // Opt-in Sinebar differential oracle (uses lazy sinebar dep only when requested)
    const with_oracle = b.option(bool, "oracle", "Enable Sinebar differential oracle step") orelse false;
    const oracle_step = b.step("oracle", "Run Sinebar differential oracle against stock age (pass -Doracle=true)");
    if (with_oracle) {
        if (b.lazyDependency("sinebar", .{
            .target = target,
            .optimize = optimize,
        })) |sinebar_dep| {
            const oracle_tests = b.addTest(.{
                .root_module = b.createModule(.{
                    .root_source_file = b.path("tests/oracle_age.zig"),
                    .target = target,
                    .optimize = optimize,
                    .imports = &.{
                        .{ .name = "caisson", .module = caisson_mod },
                        .{ .name = "sinebar", .module = sinebar_dep.module("sinebar") },
                    },
                }),
            });
            const run_oracle_tests = b.addRunArtifact(oracle_tests);
            oracle_step.dependOn(&run_oracle_tests.step);
        }
    } else {
        const fail_oracle = b.addFail("oracle step requires -Doracle=true (fetches lazy sinebar dependency and requires stock `age` v1.3+ on PATH)");
        oracle_step.dependOn(&fail_oracle.step);
    }

    // Host tools: audit-boundaries and audit-map
    const host_target = b.graph.host;

    const audit_boundaries_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_boundaries.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const audit_boundaries_exe = b.addExecutable(.{
        .name = "audit_boundaries",
        .root_module = audit_boundaries_mod,
    });
    const run_audit_boundaries = b.addRunArtifact(audit_boundaries_exe);
    const audit_boundaries_tests = b.addTest(.{
        .root_module = audit_boundaries_mod,
    });
    const run_audit_boundaries_tests = b.addRunArtifact(audit_boundaries_tests);

    const audit_boundaries_step = b.step("audit-boundaries", "Enforce kernel purity and comment boundaries");
    audit_boundaries_step.dependOn(&run_audit_boundaries.step);
    audit_boundaries_step.dependOn(&run_audit_boundaries_tests.step);

    const audit_map_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_map.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const audit_map_exe = b.addExecutable(.{
        .name = "audit_map",
        .root_module = audit_map_mod,
    });
    const run_audit_map = b.addRunArtifact(audit_map_exe);
    const audit_map_tests = b.addTest(.{
        .root_module = audit_map_mod,
    });
    const run_audit_map_tests = b.addRunArtifact(audit_map_tests);

    const audit_map_step = b.step("audit-map", "Print live file-to-test-target inventory");
    audit_map_step.dependOn(&run_audit_map.step);
    audit_map_step.dependOn(&run_audit_map_tests.step);

    const mutant_audit_mod = b.createModule(.{
        .root_source_file = b.path("tools/mutant_audit.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const mutant_audit_exe = b.addExecutable(.{
        .name = "mutant_audit",
        .root_module = mutant_audit_mod,
    });
    const run_mutant_audit = b.addRunArtifact(mutant_audit_exe);
    run_mutant_audit.addArg(b.graph.zig_exe);
    run_mutant_audit.addPassthruArgs();
    const mutant_audit_tests = b.addTest(.{
        .root_module = mutant_audit_mod,
    });
    const run_mutant_audit_tests = b.addRunArtifact(mutant_audit_tests);
    for ([_][]const u8{
        "src/stanza.zig",
        "src/stream.zig",
        "src/wipe.zig",
        "src/envelope.zig",
        "src/bech32.zig",
        "src/hpke.zig",
        "src/revocation.zig",
        "src/broker.zig",
        "src/session.zig",
        "cmd/caisson/main.zig",
    }) |p| {
        run_mutant_audit_tests.addFileInput(b.path(p));
    }

    const test_mutants_step = b.step("test-mutants", "Run AST-anchored security-boundary and crypto-break mutant audit");
    test_mutants_step.dependOn(&run_mutant_audit.step);

    const test_step = b.step("test", "Run all unit tests");
    test_step.dependOn(&run_core_tests.step);
    test_step.dependOn(&run_cli_tests.step);
    test_step.dependOn(&run_client_tests.step);
    test_step.dependOn(&run_vector_tests.step);
    test_step.dependOn(&run_audit_boundaries_tests.step);
    test_step.dependOn(&run_audit_map_tests.step);
    test_step.dependOn(&run_mutant_audit_tests.step);

    // Consumer smoke check (offline isolated cache, 1 MB stack)
    const consumer_smoke_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "run",
        "--cache-dir",
        "../../.zig-cache/consumer-smoke-local",
    });
    consumer_smoke_cmd.setCwd(b.path("examples/consumer_smoke"));
    consumer_smoke_cmd.setEnvironmentVariable(
        "ZIG_GLOBAL_CACHE_DIR",
        "../../.zig-cache/consumer-smoke-global",
    );
    const consumer_smoke_step = b.step("consumer-smoke", "Build and run consumer smoke test under 1 MB thread stack");
    consumer_smoke_step.dependOn(&consumer_smoke_cmd.step);

    // Format check
    const fmt_check = b.addFmt(.{
        .paths = &.{
            b.path("build.zig"),
            b.path("build.zig.zon"),
            b.path("src"),
            b.path("cmd"),
            b.path("client"),
            b.path("tests"),
            b.path("tools"),
            b.path("examples"),
        },
        .check = true,
    });

    // ReleaseSafe test pass
    const core_tests_safe = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        }),
    });
    const run_core_tests_safe = b.addRunArtifact(core_tests_safe);

    // Freestanding non-WASM kernel purity compile check
    const freestanding_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .freestanding,
        .abi = .none,
    });
    const freestanding_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = freestanding_target,
        .optimize = .ReleaseSafe,
    });
    const freestanding_obj = b.addObject(.{
        .name = "caisson_freestanding_check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/freestanding_check.zig"),
            .target = freestanding_target,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "caisson", .module = freestanding_caisson_mod },
            },
        }),
    });

    // Windows cross-compile check (offline, zero C deps)
    const windows_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .windows,
        .abi = .gnu,
    });
    const win_options = b.addOptions();
    win_options.addOption(bool, "enable_https", false);
    const win_options_mod = win_options.createModule();

    const windows_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = windows_target,
        .optimize = .ReleaseSafe,
    });
    const windows_caisson_client_mod = b.createModule(.{
        .root_source_file = b.path("client/caisson_client.zig"),
        .target = windows_target,
        .optimize = .ReleaseSafe,
        .imports = &.{
            .{ .name = "caisson", .module = windows_caisson_mod },
            .{ .name = "build_options", .module = win_options_mod },
        },
    });
    const windows_cli_exe = b.addExecutable(.{
        .name = "caisson",
        .root_module = b.createModule(.{
            .root_source_file = b.path("cmd/caisson/main.zig"),
            .target = windows_target,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "caisson", .module = windows_caisson_mod },
                .{ .name = "caisson_client", .module = windows_caisson_client_mod },
                .{ .name = "build_options", .module = win_options_mod },
            },
        }),
    });

    // PIC-safe mobile static-library cross-compile checks (offline, zero C deps)
    const mobile_pic_step = b.step(
        "check-mobile-pic",
        "Verify PIC-safe ReleaseSafe static-library emission and Android .so linking for aarch64-linux-android and aarch64-ios",
    );
    const android_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .android,
    });
    const android_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = android_target,
        .optimize = .ReleaseSafe,
        .pic = true,
    });
    const android_pic_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "caisson_android_aarch64_pic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/mobile_pic_probe.zig"),
            .target = android_target,
            .optimize = .ReleaseSafe,
            .pic = true,
            .imports = &.{
                .{ .name = "caisson", .module = android_caisson_mod },
            },
        }),
    });
    const check_android_archive = b.addCheckFile(android_pic_lib.getEmittedBin(), .{
        .expected_matches = &.{"!<arch>\n"},
    });
    mobile_pic_step.dependOn(&check_android_archive.step);

    const android_so_wf = b.addWriteFiles();
    const android_so_shim = android_so_wf.add("android_so_shim.zig",
        \\extern fn caisson_mobile_pic_anchor() usize;
        \\extern fn caisson_mobile_pic_bundle_digest([*]const u8, usize, *[32]u8) void;
        \\extern fn caisson_mobile_pic_recipient_fp(*const [1216]u8, *[32]u8) i32;
        \\extern fn caisson_mobile_pic_max_cipher_len(usize, usize) usize;
        \\extern fn caisson_mobile_pic_seal_unseal(*const [32]u8, *const [32]u8, *const [16]u8, *const [64]u8, [*]const u8, usize, [*]u8, usize) i32;
        \\export fn caisson_android_so_probe(
        \\    seed: *const [32]u8,
        \\    fk: *const [32]u8,
        \\    nonce: *const [16]u8,
        \\    eseed: *const [64]u8,
        \\    pk: *const [1216]u8,
        \\    in_ptr: [*]const u8,
        \\    in_len: usize,
        \\    out_ptr: [*]u8,
        \\    out_cap: usize,
        \\    digest_out: *[32]u8,
        \\) i32 {
        \\    _ = caisson_mobile_pic_anchor();
        \\    caisson_mobile_pic_bundle_digest(in_ptr, in_len, digest_out);
        \\    _ = caisson_mobile_pic_recipient_fp(pk, digest_out);
        \\    _ = caisson_mobile_pic_max_cipher_len(in_len, 65536);
        \\    return caisson_mobile_pic_seal_unseal(seed, fk, nonce, eseed, in_ptr, in_len, out_ptr, out_cap);
        \\}
        \\
    );
    const android_pic_so = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "caisson_android_aarch64_pic_so",
        .root_module = b.createModule(.{
            .root_source_file = android_so_shim,
            .target = android_target,
            .optimize = .ReleaseSafe,
            .pic = true,
        }),
    });
    android_pic_so.root_module.addObjectFile(android_pic_lib.getEmittedBin());
    android_pic_so.link_z_notext = false;
    const check_android_so = b.addCheckFile(android_pic_so.getEmittedBin(), .{
        .expected_matches = &.{"\x7fELF"},
    });
    mobile_pic_step.dependOn(&check_android_so.step);

    const ios_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .ios,
        .abi = .none,
    });
    const ios_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = ios_target,
        .optimize = .ReleaseSafe,
        .pic = true,
    });
    const ios_pic_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "caisson_ios_aarch64_pic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/mobile_pic_probe.zig"),
            .target = ios_target,
            .optimize = .ReleaseSafe,
            .pic = true,
            .imports = &.{
                .{ .name = "caisson", .module = ios_caisson_mod },
            },
        }),
    });
    const check_ios_archive = b.addCheckFile(ios_pic_lib.getEmittedBin(), .{
        .expected_matches = &.{"!<arch>\n"},
    });
    mobile_pic_step.dependOn(&check_ios_archive.step);

    // Umbrella mechanical audit gate
    const audit_step = b.step("audit", "Run full deterministic verification gate");
    audit_step.dependOn(&fmt_check.step);
    audit_step.dependOn(&run_audit_boundaries.step);
    audit_step.dependOn(&run_audit_boundaries_tests.step);
    audit_step.dependOn(&run_audit_map.step);
    audit_step.dependOn(&run_audit_map_tests.step);
    audit_step.dependOn(&run_mutant_audit_tests.step);
    audit_step.dependOn(&run_core_tests.step);
    audit_step.dependOn(&run_cli_tests.step);
    audit_step.dependOn(&run_client_tests.step);
    audit_step.dependOn(&run_vector_tests.step);
    audit_step.dependOn(&run_core_tests_safe.step);
    audit_step.dependOn(&freestanding_obj.step);
    audit_step.dependOn(&windows_cli_exe.step);
    audit_step.dependOn(mobile_pic_step);
    audit_step.dependOn(&consumer_smoke_cmd.step);
}
