const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const vault_store = @import("vault_store.zig");
const cmd_vault = @import("cmd_vault.zig");
const cmd_capsule = @import("cmd_capsule.zig");
const cmd_proxy = @import("cmd_proxy.zig");
const adapters = @import("adapters.zig");
const cmd_exec = @import("cmd_exec.zig");
const cmd_serve = @import("cmd_serve.zig");
const win_platform = @import("win_platform.zig");

const MAX_CLI_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDENTITY_FILE_BYTES: usize = 64 * 1024;
const MAX_RECIPIENTS_FILE_BYTES: usize = 256 * 1024;

pub const Command = enum {
    check,
    keygen,
    seal,
    unseal,
    inspect,
    run,
    vault,
    import_secret,
    grant,
    revoke,
    gc,
    rekey,
    proxy,
    exec,
    serve,
    git_credential,
    help,
    version,
    unknown,
};

pub fn parseCommand(args: []const []const u8) Command {
    if (args.len <= 1) return .help;
    const first = args[1];
    if (std.mem.eql(u8, first, "check")) return .check;
    if (std.mem.eql(u8, first, "keygen")) return .keygen;
    if (std.mem.eql(u8, first, "seal")) return .seal;
    if (std.mem.eql(u8, first, "unseal")) return .unseal;
    if (std.mem.eql(u8, first, "inspect")) return .inspect;
    if (std.mem.eql(u8, first, "run")) return .run;
    if (std.mem.eql(u8, first, "vault")) return .vault;
    if (std.mem.eql(u8, first, "import")) return .import_secret;
    if (std.mem.eql(u8, first, "grant")) return .grant;
    if (std.mem.eql(u8, first, "revoke")) return .revoke;
    if (std.mem.eql(u8, first, "gc")) return .gc;
    if (std.mem.eql(u8, first, "rekey")) return .rekey;
    if (std.mem.eql(u8, first, "proxy")) return .proxy;
    if (std.mem.eql(u8, first, "exec")) return .exec;
    if (std.mem.eql(u8, first, "serve")) return .serve;
    if (std.mem.eql(u8, first, "git-credential")) return .git_credential;
    if (std.mem.eql(u8, first, "--version") or std.mem.eql(u8, first, "-V") or std.mem.eql(u8, first, "version")) {
        return .version;
    }
    if (std.mem.eql(u8, first, "--help") or std.mem.eql(u8, first, "-h") or std.mem.eql(u8, first, "help")) {
        return .help;
    }
    return .unknown;
}

pub const MAX_ALLOW_ENV_RULES: usize = 64;

pub const RunArgs = struct {
    identity_path: ?[]const u8 = null,
    bundle_path: []const u8,
    child_argv: []const []const u8,
    allow_legacy_stanzas: bool = false,
    allow_keys: [MAX_ALLOW_ENV_RULES][]const u8 = @splat(""),
    allow_key_count: usize = 0,
    allow_prefixes: [MAX_ALLOW_ENV_RULES][]const u8 = @splat(""),
    allow_prefix_count: usize = 0,

    pub fn allowKeysSlice(self: *const RunArgs) []const []const u8 {
        return self.allow_keys[0..self.allow_key_count];
    }

    pub fn allowPrefixesSlice(self: *const RunArgs) []const []const u8 {
        return self.allow_prefixes[0..self.allow_prefix_count];
    }
};

/// Parses `caisson run [-k <identity-file>] [--allow-legacy-stanzas] [--allow-key <KEY>] [--allow-prefix <PREFIX>] [--] <bundle.age> -- <cmd> [args...]`.
pub fn parseRunArgs(args: []const []const u8) !RunArgs {
    var identity_path: ?[]const u8 = null;
    var allow_legacy_stanzas = false;
    var allow_keys: [MAX_ALLOW_ENV_RULES][]const u8 = @splat("");
    var allow_key_count: usize = 0;
    var allow_prefixes: [MAX_ALLOW_ENV_RULES][]const u8 = @splat("");
    var allow_prefix_count: usize = 0;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--allow-key")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const key = args[i + 1];
            if (!caisson.bundle.isValidEnvKey(key)) return error.InvalidKey;
            if (isBlockedEnvKey(key)) return error.BlockedEnvKey;
            if (allow_key_count >= MAX_ALLOW_ENV_RULES) return error.TooManyAllowRules;
            allow_keys[allow_key_count] = key;
            allow_key_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--allow-prefix")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const prefix = args[i + 1];
            if (!caisson.bundle.isValidEnvKey(prefix)) return error.InvalidKey;
            if (hasBlockedEnvPrefix(prefix)) return error.BlockedEnvKey;
            if (allow_prefix_count >= MAX_ALLOW_ENV_RULES) return error.TooManyAllowRules;
            allow_prefixes[allow_prefix_count] = prefix;
            allow_prefix_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--allow-legacy-stanzas")) {
            allow_legacy_stanzas = true;
            i += 1;
        } else if (std.mem.eql(u8, arg, "--")) {
            i += 1;
            break;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownFlag;
        } else {
            break;
        }
    }

    if (i >= args.len) return error.MissingBundlePath;
    const bundle_path = args[i];
    i += 1;

    if (i >= args.len or !std.mem.eql(u8, args[i], "--")) return error.MissingCommandSeparator;
    i += 1;
    if (i >= args.len) return error.MissingCommand;
    if (args[i].len == 0 or std.mem.indexOfScalar(u8, args[i], 0) != null) return error.InvalidCommand;

    return .{
        .identity_path = identity_path,
        .bundle_path = bundle_path,
        .child_argv = args[i..],
        .allow_legacy_stanzas = allow_legacy_stanzas,
        .allow_keys = allow_keys,
        .allow_key_count = allow_key_count,
        .allow_prefixes = allow_prefixes,
        .allow_prefix_count = allow_prefix_count,
    };
}

/// Returns true if `key` starts with a blocked privileged-startup prefix.
pub fn hasBlockedEnvPrefix(key: []const u8) bool {
    const blocked_prefixes = [_][]const u8{
        "LD_",
        "DYLD_",
        "BASH_FUNC_",
        "CORECLR_",
        "COR_PROFILER",
        "NPM_CONFIG_",
        "CAISSON_",
        "XDG_",
        "CARGO_TARGET_",
        "LUA_INIT_",
        "LUA_PATH_",
        "LUA_CPATH_",
    };
    for (blocked_prefixes) |prefix| {
        if (key.len >= prefix.len and std.ascii.eqlIgnoreCase(key[0..prefix.len], prefix)) return true;
    }
    return false;
}

/// Returns true if `key` is a dynamic-linker, executable-selection, shell,
/// TLS/proxy, or runtime startup hook variable that must never be injected
/// from an age-encrypted manifest.
pub fn isBlockedEnvKey(key: []const u8) bool {
    if (hasBlockedEnvPrefix(key)) return true;

    const blocked_exact = [_][]const u8{
        // Executable selection & OS/shell startup
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "PROGRAMFILES",
        "PROGRAMDATA",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERPROFILE",
        "PSMODULEPATH",
        "HOME",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "BASHOPTS",
        "SHELLOPTS",
        "ZDOTDIR",
        "CDPATH",
        "FPATH",
        "GLOBIGNORE",
        "HISTFILE",
        "PS4",
        "PROMPT_COMMAND",
        "TMPDIR",
        "TMP",
        "TEMP",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "BROWSER",
        "MANPAGER",
        "LESSOPEN",
        "LESSCLOSE",
        // C library & resolver hooks
        "GLIBC_TUNABLES",
        "MALLOC_CHECK_",
        "MALLOC_TRACE",
        "GCONV_PATH",
        "GETCONF_DIR",
        "LOCPATH",
        "NLSPATH",
        "NIS_PATH",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "RESOLV_HOST_CONF",
        // TLS, CA trust, and proxy redirection
        "SSLKEYLOGFILE",
        "OPENSSL_CONF",
        "OPENSSL_CONF_INCLUDE",
        "OPENSSL_ENGINES",
        "OPENSSL_MODULES",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "CURL_HOME",
        "WGETRC",
        "NETRC",
        // Language runtime & interpreter hooks
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONEXECUTABLE",
        "PYTHONBREAKPOINT",
        "PYTHONINSPECT",
        "NODE_OPTIONS",
        "NODE_PATH",
        "RUBYOPT",
        "RUBYLIB",
        "RUBYPATH",
        "GEM_PATH",
        "GEM_HOME",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "PERL5DB",
        "PERL5SHELL",
        "PHP_INI_SCAN_DIR",
        "PHPRC",
        "LUA_PATH",
        "LUA_CPATH",
        "LUA_INIT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "JAVA_HOME",
        "GRADLE_OPTS",
        "MAVEN_OPTS",
        "DOTNET_STARTUP_HOOKS",
        "DOTNET_ADDITIONAL_DEPS",
        "COR_ENABLE_PROFILING",
        "GOFLAGS",
        "GOPATH",
        "GOROOT",
        "GOCACHE",
        "GOMODCACHE",
        "RUSTFLAGS",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTDOC_WRAPPER",
        "CARGO_HOME",
        "ZIG_GLOBAL_CACHE_DIR",
        "ZIG_LOCAL_CACHE_DIR",
        "ZIG_LIB_DIR",
        "CC",
        "CXX",
        "AR",
        "LD",
        "PKG_CONFIG",
        "MAKEFLAGS",
        "MAKEFILES",
        "GNUMAKEFLAGS",
        "CMAKE_TOOLCHAIN_FILE",
        "AWKPATH",
        "AWKLIBPATH",
        // Git, sudo, askpass & identity lookup hooks
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_SSL_NO_VERIFY",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        "SUDO_EDITOR",
        "CREDENTIALS_DIRECTORY",
    };
    for (blocked_exact) |name| {
        if (std.ascii.eqlIgnoreCase(key, name)) return true;
    }
    return false;
}

/// Validates manifest environment entries against the privileged startup denylist
/// and any caller-supplied `--allow-key` / `--allow-prefix` contract rules.
pub fn validateManifestEnvKeys(
    entries: []const caisson.bundle.Entry,
    allow_keys: []const []const u8,
    allow_prefixes: []const []const u8,
) !void {
    for (allow_keys) |k| {
        if (!caisson.bundle.isValidEnvKey(k)) return error.InvalidKey;
        if (isBlockedEnvKey(k)) return error.BlockedEnvKey;
    }
    for (allow_prefixes) |prefix| {
        if (!caisson.bundle.isValidEnvKey(prefix)) return error.InvalidKey;
        if (hasBlockedEnvPrefix(prefix)) return error.BlockedEnvKey;
    }
    const has_contract = allow_keys.len > 0 or allow_prefixes.len > 0;
    for (entries) |entry| {
        if (!caisson.bundle.isValidEnvKey(entry.key)) return error.InvalidKey;
        if (isBlockedEnvKey(entry.key)) return error.BlockedEnvKey;
        if (has_contract) {
            var allowed = false;
            for (allow_keys) |k| {
                if (std.mem.eql(u8, entry.key, k)) {
                    allowed = true;
                    break;
                }
            }
            if (!allowed) {
                for (allow_prefixes) |prefix| {
                    if (std.mem.startsWith(u8, entry.key, prefix)) {
                        allowed = true;
                        break;
                    }
                }
            }
            if (!allowed) return error.DisallowedEnvKey;
        }
    }
}

/// Extracts the first `AGE-SECRET-KEY-PQ-1...` identity from an identity file's text
/// (ignoring blank lines and `#` comments) and decodes it in place into `sk_out`.
pub fn parseIdentityText(
    text: []const u8,
    sk_out: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
) !void {
    sk_out.deinit();
    errdefer sk_out.deinit();

    var pos: usize = 0;
    while (pos < text.len) {
        const nl = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        const line = std.mem.trim(u8, text[pos..nl], " \t\r");
        pos = if (nl < text.len) nl + 1 else text.len;
        if (line.len == 0 or line[0] == '#') continue;
        try caisson.bech32.decodePqIdentity(line, sk_out);
        return;
    }
    return error.MissingIdentity;
}

/// Parses one or more Bech32 PQ recipients from a recipients file's text
/// (one per line, ignoring blank lines and `#` comments).
pub fn parseRecipientsText(
    text: []const u8,
    out: []caisson.bundle.Recipient,
    count_io: *usize,
) !void {
    var pos: usize = 0;
    while (pos < text.len) {
        const nl = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        const line = std.mem.trim(u8, text[pos..nl], " \t\r");
        pos = if (nl < text.len) nl + 1 else text.len;
        if (line.len == 0 or line[0] == '#') continue;
        if (count_io.* >= out.len) return error.TooManyRecipients;
        out[count_io.*] = try caisson.bundle.Recipient.parse(line);
        count_io.* += 1;
    }
}

fn secretFilePermissions() Io.File.Permissions {
    return if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
}

fn readAllBoundedWiping(
    gpa: std.mem.Allocator,
    io: Io,
    file: Io.File,
    max_bytes: usize,
) ![]u8 {
    var chunk: [4096]u8 = undefined;
    defer caisson.wipe.array(chunk.len, &chunk);

    var buf: []u8 = &.{};
    var len: usize = 0;
    errdefer if (buf.len > 0) {
        caisson.wipe.slice(buf);
        gpa.free(buf);
    };

    while (true) {
        const n = file.readStreaming(io, &.{&chunk}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) continue;
        if (n > max_bytes - len) return error.StreamTooLong;

        if (len + n > buf.len) {
            const next_cap = @min(max_bytes, @max(@as(usize, 4096), @max(buf.len * 2, len + n)));
            const next_buf = try gpa.alloc(u8, next_cap);
            if (len > 0) @memcpy(next_buf[0..len], buf[0..len]);
            if (buf.len > 0) {
                caisson.wipe.slice(buf);
                gpa.free(buf);
            }
            buf = next_buf;
        }
        @memcpy(buf[len..][0..n], chunk[0..n]);
        len += n;
    }

    if (len == buf.len) return buf;
    const exact = try gpa.alloc(u8, len);
    if (len > 0) @memcpy(exact, buf[0..len]);
    if (buf.len > 0) {
        caisson.wipe.slice(buf);
        gpa.free(buf);
    }
    return exact;
}

fn readInputBytes(gpa: std.mem.Allocator, io: Io, path: ?[]const u8, max_bytes: usize) ![]u8 {
    if (path) |p| {
        var file = try Io.Dir.cwd().openFile(io, p, .{});
        defer file.close(io);
        return readAllBoundedWiping(gpa, io, file, max_bytes);
    }
    return readAllBoundedWiping(gpa, io, .stdin(), max_bytes);
}

fn readHeaderPrefixFromFile(gpa: std.mem.Allocator, io: Io, file: Io.File) ![]u8 {
    const max_bytes = caisson.stanza.MAX_HEADER_LEN;
    var chunk: [4096]u8 = undefined;
    var buf: []u8 = &.{};
    var len: usize = 0;
    var footer_start: ?usize = null;
    errdefer if (buf.len > 0) gpa.free(buf);

    while (true) {
        if (len >= max_bytes) return error.HeaderTooLarge;
        const want = @min(chunk.len, max_bytes - len);
        const n = file.readStreaming(io, &.{chunk[0..want]}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) continue;

        const prev_len = len;
        if (len + n > buf.len) {
            const next_cap = @min(max_bytes, @max(@as(usize, 4096), @max(buf.len * 2, len + n)));
            const next_buf = try gpa.alloc(u8, next_cap);
            if (len > 0) @memcpy(next_buf[0..len], buf[0..len]);
            if (buf.len > 0) gpa.free(buf);
            buf = next_buf;
        }
        @memcpy(buf[len..][0..n], chunk[0..n]);
        len += n;

        if (footer_start == null) {
            const scan_from = if (prev_len >= 4) prev_len - 4 else 0;
            if (std.mem.indexOfPos(u8, buf[0..len], scan_from, "\n--- ")) |idx| {
                footer_start = idx + 1;
            }
        }
        if (footer_start) |fstart| {
            if (std.mem.indexOfScalarPos(u8, buf[0..len], fstart, '\n')) |nl| {
                len = nl + 1;
                break;
            }
        }
    }

    if (len == buf.len) return buf;
    const exact = try gpa.alloc(u8, len);
    if (len > 0) @memcpy(exact, buf[0..len]);
    if (buf.len > 0) gpa.free(buf);
    return exact;
}

fn readHeaderPrefix(gpa: std.mem.Allocator, io: Io, path: ?[]const u8) ![]u8 {
    if (path) |p| {
        var file = try Io.Dir.cwd().openFile(io, p, .{});
        defer file.close(io);
        return readHeaderPrefixFromFile(gpa, io, file);
    }
    return readHeaderPrefixFromFile(gpa, io, .stdin());
}

fn writeOutputBytes(
    gpa: std.mem.Allocator,
    io: Io,
    path: ?[]const u8,
    data: []const u8,
    secret_mode: bool,
    no_replace: bool,
) !void {
    if (path) |p| {
        if (!secret_mode) {
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = data });
            return;
        }
        if (no_replace) {
            var file = try Io.Dir.cwd().createFile(io, p, .{
                .exclusive = true,
                .permissions = secretFilePermissions(),
            });
            errdefer Io.Dir.cwd().deleteFile(io, p) catch {};
            defer file.close(io);
            try file.writeStreamingAll(io, data);
            try file.sync(io);
            return;
        }
        var rand_bytes: [8]u8 = undefined;
        try io.randomSecure(&rand_bytes);
        const dir_name = std.fs.path.dirname(p);
        const hex = std.fmt.bytesToHex(rand_bytes, .lower);
        const tmp_path = if (dir_name) |d|
            try std.fmt.allocPrint(gpa, "{s}/.caisson.tmp.{s}", .{ d, hex })
        else
            try std.fmt.allocPrint(gpa, ".caisson.tmp.{s}", .{hex});
        defer gpa.free(tmp_path);

        var file = try Io.Dir.cwd().createFile(io, tmp_path, .{
            .exclusive = true,
            .permissions = secretFilePermissions(),
        });
        var cleanup_tmp = true;
        errdefer if (cleanup_tmp) Io.Dir.cwd().deleteFile(io, tmp_path) catch {};

        {
            defer file.close(io);
            try file.writeStreamingAll(io, data);
            try file.sync(io);
        }

        try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), p, io);
        cleanup_tmp = false;
        return;
    }

    var stdout_buf: [4096]u8 = undefined;
    defer if (secret_mode) caisson.wipe.array(stdout_buf.len, &stdout_buf);
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    try stdout_fw.interface.writeAll(data);
    try stdout_fw.interface.flush();
}

fn resolveIdentityPath(
    gpa: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    flag_path: ?[]const u8,
) !struct { path: []const u8, owned: bool } {
    if (flag_path) |p| return .{ .path = p, .owned = false };
    if (env_map.get("CREDENTIALS_DIRECTORY")) |cred_dir| {
        if (cred_dir.len == 0) return error.MissingIdentity;
        const joined = try std.fs.path.join(gpa, &.{ cred_dir, "identity" });
        return .{ .path = joined, .owned = true };
    }
    return error.MissingIdentity;
}

fn loadIdentityFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    sk_out: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
) !void {
    var file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    const raw = try readAllBoundedWiping(gpa, io, file, MAX_IDENTITY_FILE_BYTES);
    defer {
        caisson.wipe.slice(raw);
        gpa.free(raw);
    }
    try parseIdentityText(raw, sk_out);
}

fn runKeygen(gpa: std.mem.Allocator, io: Io, args: []const []const u8, stderr: *Io.Writer) !void {
    var out_path: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "-o") or std.mem.eql(u8, args[i], "--output")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            out_path = args[i + 1];
            i += 2;
        } else {
            return error.UnknownFlag;
        }
    }

    var seed: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer seed.deinit();
    try io.randomSecure(seed.asMutSlice());

    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&seed, &pk);

    var pub_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
    const pub_str = try caisson.bech32.encodePqRecipient(&pk, &pub_buf);

    var sec_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
    defer caisson.wipe.array(sec_buf.len, &sec_buf);
    const sec_str = try caisson.bech32.encodePqIdentity(&seed, &sec_buf);

    var file_buf: [caisson.bech32.MAX_ENCODED_LEN * 2 + 64]u8 = undefined;
    defer caisson.wipe.array(file_buf.len, &file_buf);
    const formatted = try std.fmt.bufPrint(&file_buf, "# public key: {s}\n{s}\n", .{ pub_str, sec_str });

    try writeOutputBytes(gpa, io, out_path, formatted, true, true);
    if (out_path != null) {
        try stderr.print("Public key: {s}\n", .{pub_str});
        try stderr.flush();
    }
}

fn runSeal(gpa: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    var rec_count: usize = 0;
    var in_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-r") or std.mem.eql(u8, arg, "--recipient")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (rec_count >= recipients.len) return error.TooManyRecipients;
            recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
            rec_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, arg, "-R") or std.mem.eql(u8, arg, "--recipients-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const raw_recs = try Io.Dir.cwd().readFileAlloc(io, args[i + 1], gpa, .limited(MAX_RECIPIENTS_FILE_BYTES));
            defer gpa.free(raw_recs);
            try parseRecipientsText(raw_recs, &recipients, &rec_count);
            i += 2;
        } else if (std.mem.eql(u8, arg, "-i") or std.mem.eql(u8, arg, "--input")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            in_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-o") or std.mem.eql(u8, arg, "--output")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            out_path = args[i + 1];
            i += 2;
        } else {
            return error.UnknownFlag;
        }
    }
    if (rec_count == 0) return error.NoRecipients;

    const plaintext = try readInputBytes(gpa, io, in_path, MAX_CLI_INPUT_BYTES);
    defer {
        caisson.wipe.slice(plaintext);
        gpa.free(plaintext);
    }

    var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    try io.randomSecure(file_key.asMutSlice());

    var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
    defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
    try io.randomSecure(&payload_nonce);

    var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();
    for (0..rec_count) |idx| {
        try io.randomSecure(seeds[idx].asMutSlice());
    }

    const payload_len = try caisson.stream.encryptedPayloadLen(plaintext.len);
    const out_cap = caisson.stanza.MAX_HEADER_LEN + payload_len;
    const out_buf = try gpa.alloc(u8, out_cap);
    defer gpa.free(out_buf);

    const sealed = try caisson.bundle.sealDeterministic(
        recipients[0..rec_count],
        &file_key,
        &payload_nonce,
        seeds[0..rec_count],
        plaintext,
        out_buf,
    );
    try writeOutputBytes(gpa, io, out_path, sealed, false, false);
}

fn runUnseal(gpa: std.mem.Allocator, io: Io, env_map: *const std.process.Environ.Map, args: []const []const u8) !void {
    var identity_path: ?[]const u8 = null;
    var in_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var allow_legacy_stanzas = false;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-i") or std.mem.eql(u8, arg, "--input")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            in_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-o") or std.mem.eql(u8, arg, "--output")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            out_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--allow-legacy-stanzas")) {
            allow_legacy_stanzas = true;
            i += 1;
        } else {
            return error.UnknownFlag;
        }
    }

    const resolved_id = try resolveIdentityPath(gpa, env_map, identity_path);
    defer if (resolved_id.owned) gpa.free(resolved_id.path);

    var sk_r: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_r.deinit();
    try loadIdentityFile(gpa, io, resolved_id.path, &sk_r);

    const age_blob = try readInputBytes(gpa, io, in_path, MAX_CLI_INPUT_BYTES + caisson.stanza.MAX_HEADER_LEN);
    defer gpa.free(age_blob);

    const out_buf = try gpa.alloc(u8, age_blob.len);
    defer {
        caisson.wipe.slice(out_buf);
        gpa.free(out_buf);
    }

    const policy: caisson.stanza.PqPolicy = if (allow_legacy_stanzas) .allow_mixed else .strict_pq;
    const plaintext = try caisson.bundle.unsealXWingWithPolicy(age_blob, &sk_r, policy, out_buf);
    try writeOutputBytes(gpa, io, out_path, plaintext, true, false);
}

pub const InspectArgs = struct {
    in_path: ?[]const u8 = null,
    strict: bool = false,
};

pub fn parseInspectArgs(args: []const []const u8) !InspectArgs {
    var out = InspectArgs{};
    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-i") or std.mem.eql(u8, arg, "--input")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (out.in_path != null) return error.DuplicateInput;
            out.in_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--strict")) {
            out.strict = true;
            i += 1;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownFlag;
        } else {
            if (out.in_path != null) return error.DuplicateInput;
            out.in_path = arg;
            i += 1;
        }
    }
    return out;
}

fn runInspect(gpa: std.mem.Allocator, io: Io, args: []const []const u8, stdout: *Io.Writer) !u8 {
    const parsed = try parseInspectArgs(args);
    const age_header = try readHeaderPrefix(gpa, io, parsed.in_path);
    defer gpa.free(age_header);

    const info = try caisson.stanza.inspectHeader(age_header);
    try stdout.print(
        "posture: {s}\n" ++
            "stanzas: {d}\n" ++
            "pq: {d}\n" ++
            "legacy_tag_v1: {d}\n" ++
            "passphrase: {d}\n" ++
            "classical: {d}\n" ++
            "unknown: {d}\n" ++
            "payload_offset: {d}\n",
        .{
            info.posture.name(),
            info.stanza_count,
            info.pq_stanza_count,
            info.legacy_tag_v1_count,
            info.passphrase_stanza_count,
            info.classical_stanza_count,
            info.unknown_stanza_count,
            info.payload_offset,
        },
    );
    try stdout.flush();
    if (parsed.strict and info.posture != .pq_only) return 2;
    return 0;
}

fn runExec(gpa: std.mem.Allocator, io: Io, env_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    const parsed_args = try parseRunArgs(args);
    const resolved_id = try resolveIdentityPath(gpa, env_map, parsed_args.identity_path);
    defer if (resolved_id.owned) gpa.free(resolved_id.path);

    var sk_r: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_r.deinit();
    try loadIdentityFile(gpa, io, resolved_id.path, &sk_r);

    const age_blob = try Io.Dir.cwd().readFileAlloc(
        io,
        parsed_args.bundle_path,
        gpa,
        .limited(caisson.bundle.MAX_MANIFEST_LEN + caisson.stanza.MAX_HEADER_LEN + 4096),
    );
    defer gpa.free(age_blob);

    const pt_scratch = try gpa.alloc(u8, caisson.bundle.MAX_MANIFEST_LEN);
    defer {
        caisson.wipe.slice(pt_scratch);
        gpa.free(pt_scratch);
    }

    const storage_buf = try gpa.alloc(u8, caisson.bundle.MAX_MANIFEST_LEN);
    defer {
        caisson.wipe.slice(storage_buf);
        gpa.free(storage_buf);
    }

    const policy: caisson.stanza.PqPolicy = if (parsed_args.allow_legacy_stanzas) .allow_mixed else .strict_pq;
    var entries_buf: [caisson.bundle.MAX_ENTRIES]caisson.bundle.Entry = undefined;
    const entries = try caisson.bundle.unsealManifestXWingWithPolicy(
        age_blob,
        &sk_r,
        policy,
        pt_scratch,
        &entries_buf,
        storage_buf,
    );

    try validateManifestEnvKeys(entries, parsed_args.allowKeysSlice(), parsed_args.allowPrefixesSlice());

    var child_env = try env_map.clone(gpa);
    defer {
        for (child_env.array_hash_map.values()) |val| {
            caisson.wipe.slice(@constCast(val));
        }
        child_env.deinit();
    }

    for (entries) |entry| {
        if (child_env.get(entry.key)) |old_val| {
            caisson.wipe.slice(@constCast(old_val));
        }
        try child_env.put(entry.key, entry.value);
    }

    var child = try std.process.spawn(io, .{
        .argv = parsed_args.child_argv,
        .environ_map = &child_env,
    });
    const term = try child.wait(io);
    return switch (term) {
        .exited => |code| code,
        .signal => |sig| @truncate(128 +% @backingInt(sig)),
        else => 1,
    };
}

fn printHelp(stdout: *Io.Writer) !void {
    try stdout.print(
        "caisson {s} — post-quantum age v1.4 sealing kernel & capability vault\n" ++
            "usage:\n" ++
            "  caisson check [--require-https]  (offline installation self-test)\n" ++
            "  caisson keygen [-o <identity-file>]\n" ++
            "  caisson seal -r <recipient> [-r ...] [-R <recipients-file>] [-i <in>] [-o <out>]\n" ++
            "  caisson unseal -k <identity-file> [-i <in>] [-o <out>] [--allow-legacy-stanzas]\n" ++
            "  caisson inspect [-i <in> | <in>] [--strict]\n" ++
            "  caisson run -k <identity-file> [--allow-legacy-stanzas] [--allow-key <KEY>] [--allow-prefix <PREFIX>] [--] <bundle.age> -- <cmd> [args...]\n" ++
            "  caisson vault <init|put|get|list> --dir <vault-dir> ...\n" ++
            "  caisson import --from <bw|op> --ref <id-or-op-uri> --dir <vault-dir> ...\n" ++
            "  caisson grant --broker-recipient <age1pq1...> --runner <id> --host <host> ...\n" ++
            "  caisson revoke --file <revocations.bin> [--capsule <hex> | --runner <id> | --tag <tag> | --all <epoch>]\n" ++
            "  caisson gc --dir <vault-dir> -k <identity-file> [--apply]\n" ++
            "  caisson rekey --dir <vault-dir> -k <old-identity> -r <new-recipient> [-r ...]\n" ++
            "  caisson proxy --capsule <capsule.csn1> -k <broker-id> --url <https://...> --resolved-ip <ip> [--dry-run]\n" ++
            "  caisson exec --manifest <manifest.txt> (--dir <vault-dir> [-k <id>] [--passphrase-env <ENV>] | --daemon [endpoint] [--token-file <path>]) [--revocations <rev.bin>] -- <cmd> [args...]\n" ++
            "  caisson serve --dir <vault-dir> [--socket <path> | --pipe <name> | --bind 127.0.0.1:0 --token-file <path>] [--token-file <path>] [-k <id>] [--passphrase-env <ENV>] [--revocations <rev.bin>] [--ttl <secs>]\n" ++
            "  caisson git-credential <get|store|erase> (--dir <vault-dir> [-k <id>] [--passphrase-env <ENV>] | --daemon [endpoint] [--token-file <path>] [--runner <id>])\n" ++
            "  caisson [--version | --help]\n",
        .{caisson.versionSlice()},
    );
    try stdout.flush();
}

/// In-memory preflight. Never opens a vault, identity file or network connection.
fn checkInstall(io: Io, args: []const []const u8, out: *Io.Writer) !void {
    const https = @import("caisson_client").httpsEnabled();
    if (args.len != 2 and !(args.len == 3 and std.mem.eql(u8, args[2], "--require-https")))
        return error.InvalidCheckArguments;
    try out.print("caisson {s} ({s}-{s})\nHTTPS client: {s}\n", .{
        caisson.versionSlice(),                                                   @tagName(builtin.cpu.arch), @tagName(builtin.os.tag),
        if (https) "enabled" else "disabled (build with -Dhttps=true to enable)",
    });
    try out.flush();
    if (args.len == 3 and !https) return error.HttpsDisabled;

    const suite = caisson.hpke.XWing;
    var seed: caisson.wipe.Secret(suite.SECRET_KEY_LEN) = .empty;
    defer seed.deinit();
    var coins: caisson.wipe.Secret(suite.ENCAPS_SEED_LEN) = .empty;
    defer coins.deinit();
    try io.randomSecure(seed.asMutSlice());
    try io.randomSecure(coins.asMutSlice());
    var pk: [suite.PUBLIC_KEY_LEN]u8 = undefined;
    try suite.derivePublicKey(&seed, &pk);
    const sample = "caisson check";
    var enc: [suite.ENC_LEN]u8 = undefined;
    var ciphertext: [sample.len + caisson.hpke.TAG_LEN]u8 = undefined;
    var plaintext: [sample.len]u8 = undefined;
    const ct = try suite.sealBaseDeterministic(&pk, sample, "", sample, &coins, &enc, &ciphertext);
    const opened = try suite.openBase(&enc, &seed, sample, "", ct, &plaintext);
    if (!std.mem.eql(u8, sample, opened)) return error.RoundTripFailed;
    try out.writeAll("Secure randomness: OK\nX-Wing round trip: OK\n");
    try out.flush();
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(arena);
    const io = init.io;

    var stdout_buf: [1024]u8 = undefined;
    defer caisson.wipe.array(stdout_buf.len, &stdout_buf);
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const stdout = &stdout_fw.interface;

    var stderr_buf: [1024]u8 = undefined;
    defer caisson.wipe.array(stderr_buf.len, &stderr_buf);
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr = &stderr_fw.interface;

    switch (parseCommand(args)) {
        .check => checkInstall(io, args, stdout) catch |err| {
            try stderr.print("caisson check: {s} (usage: caisson check [--require-https])\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .version => {
            try stdout.print("caisson {s}\n", .{caisson.versionSlice()});
            try stdout.flush();
        },
        .help => try printHelp(stdout),
        .keygen => runKeygen(gpa, io, args, stderr) catch |err| {
            try stderr.print("caisson keygen: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .seal => runSeal(gpa, io, args) catch |err| {
            try stderr.print("caisson seal: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .unseal => runUnseal(gpa, io, init.environ_map, args) catch |err| {
            try stderr.print("caisson unseal: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .inspect => {
            const code = runInspect(gpa, io, args, stdout) catch |err| {
                try stderr.print("caisson inspect: {s}\n", .{@errorName(err)});
                try stderr.flush();
                std.process.exit(1);
            };
            if (code != 0) std.process.exit(code);
        },
        .run => {
            const code = runExec(gpa, io, init.environ_map, args) catch |err| {
                try stderr.print("caisson run: {s}\n", .{@errorName(err)});
                try stderr.flush();
                std.process.exit(1);
            };
            if (code != 0) std.process.exit(code);
        },
        .vault => cmd_vault.runVault(gpa, io, init.environ_map, args, stdout) catch |err| {
            try stderr.print("caisson vault: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .import_secret => cmd_vault.runImport(gpa, io, init.environ_map, args, stdout) catch |err| {
            try stderr.print("caisson import: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .grant => cmd_capsule.runGrant(gpa, io, init.environ_map, args, stderr) catch |err| {
            try stderr.print("caisson grant: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .revoke => cmd_capsule.runRevoke(gpa, io, args, stdout) catch |err| {
            try stderr.print("caisson revoke: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .gc => cmd_vault.runGc(gpa, io, init.environ_map, args, stdout) catch |err| {
            try stderr.print("caisson gc: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .rekey => cmd_vault.runRekey(gpa, io, init.environ_map, args, stdout) catch |err| {
            try stderr.print("caisson rekey: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .proxy => cmd_proxy.runProxy(gpa, io, init.environ_map, args, stdout) catch |err| {
            try stderr.print("caisson proxy: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .exec => {
            const code = cmd_exec.runExecCommand(gpa, io, init.environ_map, args, &isBlockedEnvKey) catch |err| {
                try stderr.print("caisson exec: {s}\n", .{@errorName(err)});
                try stderr.flush();
                std.process.exit(1);
            };
            if (code != 0) std.process.exit(code);
        },
        .serve => cmd_serve.runServeCommand(gpa, io, init.environ_map, args, &isBlockedEnvKey, stdout) catch |err| {
            try stderr.print("caisson serve: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .git_credential => cmd_exec.runGitCredential(gpa, io, init.environ_map, args, null, stdout) catch |err| {
            try stderr.print("caisson git-credential: {s}\n", .{@errorName(err)});
            try stderr.flush();
            std.process.exit(1);
        },
        .unknown => {
            try stderr.print("caisson: unknown command '{s}'\n", .{args[1]});
            try stderr.flush();
            std.process.exit(2);
        },
    }
}

test "parseCommand recognizes all Stage 1 commands" {
    try std.testing.expectEqual(Command.check, parseCommand(&.{ "caisson", "check" }));
    try std.testing.expectEqual(Command.help, parseCommand(&.{"caisson"}));
    try std.testing.expectEqual(Command.help, parseCommand(&.{ "caisson", "--help" }));
    try std.testing.expectEqual(Command.version, parseCommand(&.{ "caisson", "--version" }));
    try std.testing.expectEqual(Command.keygen, parseCommand(&.{ "caisson", "keygen" }));
    try std.testing.expectEqual(Command.seal, parseCommand(&.{ "caisson", "seal" }));
    try std.testing.expectEqual(Command.unseal, parseCommand(&.{ "caisson", "unseal" }));
    try std.testing.expectEqual(Command.inspect, parseCommand(&.{ "caisson", "inspect" }));
    try std.testing.expectEqual(Command.run, parseCommand(&.{ "caisson", "run" }));
    try std.testing.expectEqual(Command.unknown, parseCommand(&.{ "caisson", "bogus" }));
}

test "parseRunArgs handles flags, optional bundle separator, and command argv" {
    const r1 = try parseRunArgs(&.{ "caisson", "run", "-k", "id.txt", "secrets.age", "--", "env", "-0" });
    try std.testing.expectEqualStrings("id.txt", r1.identity_path.?);
    try std.testing.expectEqualStrings("secrets.age", r1.bundle_path);
    try std.testing.expectEqual(@as(usize, 2), r1.child_argv.len);
    try std.testing.expectEqualStrings("env", r1.child_argv[0]);

    const r2 = try parseRunArgs(&.{ "caisson", "run", "--", "secrets.age", "--", "sh", "-c", "true" });
    try std.testing.expect(r2.identity_path == null);
    try std.testing.expectEqualStrings("secrets.age", r2.bundle_path);
    try std.testing.expectEqual(@as(usize, 3), r2.child_argv.len);

    try std.testing.expectError(error.MissingCommandSeparator, parseRunArgs(&.{ "caisson", "run", "secrets.age" }));
    try std.testing.expectError(error.MissingCommand, parseRunArgs(&.{ "caisson", "run", "secrets.age", "--" }));
}

test "isBlockedEnvKey blocks loader, shell, proxy, and runtime startup hooks" {
    try std.testing.expect(isBlockedEnvKey("LD_PRELOAD"));
    try std.testing.expect(isBlockedEnvKey("ld_library_path"));
    try std.testing.expect(isBlockedEnvKey("DYLD_INSERT_LIBRARIES"));
    try std.testing.expect(isBlockedEnvKey("BASH_ENV"));
    try std.testing.expect(isBlockedEnvKey("BASH_FUNC_evil"));
    try std.testing.expect(isBlockedEnvKey("GLIBC_TUNABLES"));
    try std.testing.expect(isBlockedEnvKey("JAVA_TOOL_OPTIONS"));
    try std.testing.expect(isBlockedEnvKey("DOTNET_STARTUP_HOOKS"));
    try std.testing.expect(isBlockedEnvKey("CORECLR_PROFILER"));
    try std.testing.expect(isBlockedEnvKey("GIT_SSH_COMMAND"));
    try std.testing.expect(isBlockedEnvKey("OPENSSL_CONF"));
    try std.testing.expect(isBlockedEnvKey("HTTPS_PROXY"));
    try std.testing.expect(isBlockedEnvKey("CAISSON_IDENTITY"));
    try std.testing.expect(isBlockedEnvKey("NODE_OPTIONS"));
    try std.testing.expect(isBlockedEnvKey("PATH"));
    try std.testing.expect(isBlockedEnvKey("HOME"));
    try std.testing.expect(isBlockedEnvKey("USERPROFILE"));
    try std.testing.expect(isBlockedEnvKey("XDG_CONFIG_HOME"));
    try std.testing.expect(isBlockedEnvKey("GIT_SSL_NO_VERIFY"));
    try std.testing.expect(isBlockedEnvKey("RUSTC"));
    try std.testing.expect(isBlockedEnvKey("RUSTDOC"));
    try std.testing.expect(isBlockedEnvKey("RUSTC_WORKSPACE_WRAPPER"));
    try std.testing.expect(isBlockedEnvKey("RUSTDOC_WRAPPER"));
    try std.testing.expect(isBlockedEnvKey("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"));
    try std.testing.expect(isBlockedEnvKey("LUA_INIT_5_4"));
    try std.testing.expect(isBlockedEnvKey("LUA_PATH_5_4"));
    try std.testing.expect(isBlockedEnvKey("LUA_CPATH_5_4"));
    try std.testing.expect(isBlockedEnvKey("MAKEFILES"));
    try std.testing.expect(isBlockedEnvKey("GNUMAKEFLAGS"));
    try std.testing.expect(isBlockedEnvKey("AWKLIBPATH"));
    try std.testing.expect(isBlockedEnvKey("PKG_CONFIG"));
    try std.testing.expect(isBlockedEnvKey("SUDO_EDITOR"));
    try std.testing.expect(isBlockedEnvKey("CREDENTIALS_DIRECTORY"));

    // Ordinary application secrets remain permitted.
    try std.testing.expect(!isBlockedEnvKey("API_KEY"));
    try std.testing.expect(!isBlockedEnvKey("DATABASE_URL"));
    try std.testing.expect(!isBlockedEnvKey("GITHUB_TOKEN"));
    try std.testing.expect(!isBlockedEnvKey("GIT_TOKEN"));
    try std.testing.expect(!isBlockedEnvKey("STRIPE_SECRET_KEY"));
}

test "parseRunArgs and validateManifestEnvKeys enforce application env contract" {
    const r = try parseRunArgs(&.{
        "caisson",
        "run",
        "-k",
        "id.txt",
        "--allow-key",
        "DATABASE_URL",
        "--allow-prefix",
        "APP_",
        "secrets.age",
        "--",
        "env",
    });
    try std.testing.expectEqual(@as(usize, 1), r.allowKeysSlice().len);
    try std.testing.expectEqual(@as(usize, 1), r.allowPrefixesSlice().len);

    // Caller cannot allow-list a blocked startup hook.
    try std.testing.expectError(
        error.BlockedEnvKey,
        parseRunArgs(&.{ "caisson", "run", "--allow-key", "LD_PRELOAD", "secrets.age", "--", "env" }),
    );
    try std.testing.expectError(
        error.BlockedEnvKey,
        parseRunArgs(&.{ "caisson", "run", "--allow-prefix", "CAISSON_", "secrets.age", "--", "env" }),
    );

    const ok_entries = [_]caisson.bundle.Entry{
        .{ .key = "DATABASE_URL", .value = "postgres://localhost/app" },
        .{ .key = "APP_API_KEY", .value = "sk-live-123" },
    };
    try validateManifestEnvKeys(&ok_entries, r.allowKeysSlice(), r.allowPrefixesSlice());
    try validateManifestEnvKeys(&ok_entries, &.{}, &.{});

    const out_of_contract = [_]caisson.bundle.Entry{
        .{ .key = "OTHER_SECRET", .value = "nope" },
    };
    try std.testing.expectError(
        error.DisallowedEnvKey,
        validateManifestEnvKeys(&out_of_contract, r.allowKeysSlice(), r.allowPrefixesSlice()),
    );

    const blocked_entry = [_]caisson.bundle.Entry{
        .{ .key = "GLIBC_TUNABLES", .value = "glibc.malloc.check=1" },
    };
    try std.testing.expectError(
        error.BlockedEnvKey,
        validateManifestEnvKeys(&blocked_entry, &.{}, &.{}),
    );

    // Exact blocked names may be used as --allow-prefix for safe suffixed keys
    // while the exact blocked key itself remains rejected.
    const r_path_prefix = try parseRunArgs(&.{ "caisson", "run", "--allow-prefix", "PATH", "secrets.age", "--", "env" });
    const safe_path_token = [_]caisson.bundle.Entry{.{ .key = "PATH_TOKEN", .value = "tok" }};
    try validateManifestEnvKeys(&safe_path_token, &.{}, r_path_prefix.allowPrefixesSlice());
    const exact_path = [_]caisson.bundle.Entry{.{ .key = "PATH", .value = "/tmp" }};
    try std.testing.expectError(
        error.BlockedEnvKey,
        validateManifestEnvKeys(&exact_path, &.{}, r_path_prefix.allowPrefixesSlice()),
    );

    // Direct callers passing an empty or invalid allow-prefix must fail closed.
    try std.testing.expectError(
        error.InvalidKey,
        validateManifestEnvKeys(&ok_entries, &.{}, &.{""}),
    );
    try std.testing.expectError(
        error.InvalidKey,
        validateManifestEnvKeys(&ok_entries, &.{""}, &.{}),
    );
}

test "parseIdentityText and parseRecipientsText skip comments and decode PQ keys" {
    const seed_raw: [32]u8 = @splat(0x41);
    var seed: caisson.wipe.Secret(32) = .empty;
    defer seed.deinit();
    seed.copyFrom(&seed_raw);

    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&seed, &pk);

    var sec_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
    defer caisson.wipe.array(sec_buf.len, &sec_buf);
    const sec_str = try caisson.bech32.encodePqIdentity(&seed, &sec_buf);

    var id_file_buf: [caisson.bech32.MAX_ENCODED_LEN + 64]u8 = undefined;
    defer caisson.wipe.array(id_file_buf.len, &id_file_buf);
    const id_text = try std.fmt.bufPrint(&id_file_buf, "# comment\n\n{s}\n", .{sec_str});

    var decoded: caisson.wipe.Secret(32) = .empty;
    defer decoded.deinit();
    try parseIdentityText(id_text, &decoded);
    try std.testing.expect(seed.eql(&decoded));

    var pub_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
    const pub_str = try caisson.bech32.encodePqRecipient(&pk, &pub_buf);
    var rec_file_buf: [caisson.bech32.MAX_ENCODED_LEN + 64]u8 = undefined;
    const rec_text = try std.fmt.bufPrint(&rec_file_buf, "# recipient list\n{s}\n", .{pub_str});

    var recs: [4]caisson.bundle.Recipient = undefined;
    var count: usize = 0;
    try parseRecipientsText(rec_text, &recs, &count);
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "parseCommand recognizes Stage 2 commands and references submodules" {
    try std.testing.expectEqual(Command.vault, parseCommand(&.{ "caisson", "vault" }));
    try std.testing.expectEqual(Command.import_secret, parseCommand(&.{ "caisson", "import" }));
    try std.testing.expectEqual(Command.grant, parseCommand(&.{ "caisson", "grant" }));
    try std.testing.expectEqual(Command.revoke, parseCommand(&.{ "caisson", "revoke" }));
    try std.testing.expectEqual(Command.gc, parseCommand(&.{ "caisson", "gc" }));
    try std.testing.expectEqual(Command.rekey, parseCommand(&.{ "caisson", "rekey" }));
    try std.testing.expectEqual(Command.proxy, parseCommand(&.{ "caisson", "proxy" }));
    try std.testing.expectEqual(Command.exec, parseCommand(&.{ "caisson", "exec" }));
    try std.testing.expectEqual(Command.serve, parseCommand(&.{ "caisson", "serve" }));
    try std.testing.expectEqual(Command.git_credential, parseCommand(&.{ "caisson", "git-credential" }));
    std.testing.refAllDecls(vault_store);
    std.testing.refAllDecls(cmd_vault);
    std.testing.refAllDecls(cmd_capsule);
    std.testing.refAllDecls(cmd_proxy);
    std.testing.refAllDecls(adapters);
    std.testing.refAllDecls(cmd_exec);
    std.testing.refAllDecls(cmd_serve);
    std.testing.refAllDecls(win_platform);
    std.testing.refAllDecls(@import("vfs_fault_test.zig"));
    std.testing.refAllDecls(@import("chaos_clock_ipc_test.zig"));
}

test "runExec injects ordinary secrets and rejects blocked or out-of-contract manifest keys" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x61);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "id.txt" });
    defer gpa.free(id_path);
    try vault_store.writeAtomicFile(gpa, io, id_path, id_str, true);

    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = pk }};
    var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x62);
    const nonce: [caisson.stream.NONCE_LEN]u8 = @splat(0x63);
    var seeds = [_]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    @memset(seeds[0].asMutSlice(), 0x64);

    var manifest_scratch: [4096]u8 = undefined;
    var sealed_buf: [8192]u8 = undefined;

    // 1. Ordinary secret manifest succeeds and injects API_KEY into child env.
    const ok_entries = [_]caisson.bundle.Entry{
        .{ .key = "API_KEY", .value = "secret-value-42" },
    };
    const ok_plain = try caisson.bundle.formatManifest(&ok_entries, &manifest_scratch);
    const ok_blob = try caisson.bundle.sealDeterministic(
        &recipients,
        &fk,
        &nonce,
        &seeds,
        ok_plain,
        &sealed_buf,
    );
    const ok_path = try std.fs.path.join(gpa, &.{ tmp_path, "ok.age" });
    defer gpa.free(ok_path);
    try vault_store.writeAtomicFile(gpa, io, ok_path, ok_blob, true);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("PATH", "/usr/bin:/bin");

    const code_ok = try runExec(gpa, io, &env_map, &.{
        "caisson",
        "run",
        "-k",
        id_path,
        "--allow-key",
        "API_KEY",
        ok_path,
        "--",
        "/bin/sh",
        "-c",
        "test \"$API_KEY\" = \"secret-value-42\"",
    });
    try std.testing.expectEqual(@as(u8, 0), code_ok);

    // 2. Out-of-contract key is rejected before spawning child.
    try std.testing.expectError(
        error.DisallowedEnvKey,
        runExec(gpa, io, &env_map, &.{
            "caisson",
            "run",
            "-k",
            id_path,
            "--allow-key",
            "OTHER_KEY",
            ok_path,
            "--",
            "/bin/sh",
            "-c",
            "true",
        }),
    );

    // 3. Privileged startup hook in manifest is rejected before spawning child.
    const bad_entries = [_]caisson.bundle.Entry{
        .{ .key = "GLIBC_TUNABLES", .value = "glibc.malloc.check=1" },
    };
    const bad_plain = try caisson.bundle.formatManifest(&bad_entries, &manifest_scratch);
    const bad_blob = try caisson.bundle.sealDeterministic(
        &recipients,
        &fk,
        &nonce,
        &seeds,
        bad_plain,
        &sealed_buf,
    );
    const bad_path = try std.fs.path.join(gpa, &.{ tmp_path, "bad.age" });
    defer gpa.free(bad_path);
    try vault_store.writeAtomicFile(gpa, io, bad_path, bad_blob, true);

    try std.testing.expectError(
        error.BlockedEnvKey,
        runExec(gpa, io, &env_map, &.{
            "caisson",
            "run",
            "-k",
            id_path,
            bad_path,
            "--",
            "/bin/sh",
            "-c",
            "true",
        }),
    );
}

test "parseInspectArgs handles positional file, -i flag, --strict, and duplicate input rejection" {
    const a1 = try parseInspectArgs(&.{ "caisson", "inspect" });
    try std.testing.expect(a1.in_path == null);
    try std.testing.expect(!a1.strict);

    const a2 = try parseInspectArgs(&.{ "caisson", "inspect", "--strict", "backup.age" });
    try std.testing.expectEqualStrings("backup.age", a2.in_path.?);
    try std.testing.expect(a2.strict);

    const a3 = try parseInspectArgs(&.{ "caisson", "inspect", "-i", "backup.age" });
    try std.testing.expectEqualStrings("backup.age", a3.in_path.?);
    try std.testing.expect(!a3.strict);

    try std.testing.expectError(error.DuplicateInput, parseInspectArgs(&.{ "caisson", "inspect", "-i", "a.age", "b.age" }));
    try std.testing.expectError(error.UnknownFlag, parseInspectArgs(&.{ "caisson", "inspect", "--bogus" }));

    const run_strict = try parseRunArgs(&.{ "caisson", "run", "-k", "id.txt", "env.age", "--", "/bin/true" });
    try std.testing.expect(!run_strict.allow_legacy_stanzas);
    const run_legacy = try parseRunArgs(&.{ "caisson", "run", "-k", "id.txt", "--allow-legacy-stanzas", "env.age", "--", "/bin/true" });
    try std.testing.expect(run_legacy.allow_legacy_stanzas);
}

test "readHeaderPrefix stops at header footer without reading trailing payload" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const file_path = try std.fs.path.join(gpa, &.{ dir_buf[0..tmp_len], "big.age" });
    defer gpa.free(file_path);

    var sk: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x31);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x32);
    var enc_seed: caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    @memset(enc_seed.asMutSlice(), 0x33);

    var stanza_buf: [4096]u8 = undefined;
    const st = try caisson.stanza.formatMlKem768X25519Stanza(&pk, &fk, &enc_seed, &stanza_buf);
    var hdr_buf: [4096]u8 = undefined;
    const hdr = try caisson.stanza.buildHeader(st, &fk, &hdr_buf);

    {
        var f = try Io.Dir.cwd().createFile(io, file_path, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, hdr);
        // Append 17 MiB of trailing payload (exceeds MAX_CLI_INPUT_BYTES) to prove header-only stop.
        const zero_block: [64 * 1024]u8 = @splat(0);
        for (0..272) |_| {
            try f.writeStreamingAll(io, &zero_block);
        }
    }

    const prefix = try readHeaderPrefix(gpa, io, file_path);
    defer gpa.free(prefix);
    try std.testing.expectEqual(hdr.len, prefix.len);
    const info = try caisson.stanza.inspectHeader(prefix);
    try std.testing.expectEqual(caisson.stanza.PqPosture.pq_only, info.posture);
    try std.testing.expectEqual(hdr.len, info.payload_offset);
}
