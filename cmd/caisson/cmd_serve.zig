const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const caisson_client = @import("caisson_client");
const store = @import("vault_store.zig");
const cmd_exec = @import("cmd_exec.zig");
const win_platform = @import("win_platform.zig");

pub const MAX_SERVE_REQ_BYTES: usize = 64 * 1024;
pub const MAX_SERVE_RESP_BYTES: usize = 256 * 1024;
pub const BEARER_TOKEN_BYTES: usize = 32;
pub const BEARER_TOKEN_HEX_LEN: usize = BEARER_TOKEN_BYTES * 2;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
pub const DEFAULT_CONN_TIMEOUT_MS: u64 = 5000;
pub const MAX_TETHERS: usize = 32;
pub const MAX_RUNNER_SIGNERS: usize = 16;
const SOCKET_IO_TIMEOUT_SECS: i64 = 5;
const WATCHDOG_TICK_MS: u64 = 100;

pub const ControlTransport = enum {
    unix_socket,
    named_pipe,
    tcp_loopback,
};

pub fn defaultTransport() ControlTransport {
    return if (builtin.os.tag == .windows) .named_pipe else .unix_socket;
}

pub const ServeArgs = struct {
    vault_dir: []const u8,
    transport: ControlTransport = defaultTransport(),
    socket_path: ?[]const u8 = null,
    pipe_name: ?[]const u8 = null,
    token_file: ?[]const u8 = null,
    identity_path: ?[]const u8 = null,
    passphrase_env: ?[]const u8 = null,
    revocations_path: ?[]const u8 = null,
    bind: cmd_exec.LoopbackTarget = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 },
    ttl_secs: u64 = DEFAULT_SESSION_TTL_SECS,
    conn_timeout_ms: u64 = DEFAULT_CONN_TIMEOUT_MS,
};

fn parseIpv4Literal(host: []const u8) ?[4]u8 {
    var parts: [4]u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        if (count >= 4 or seg.len == 0 or seg.len > 3) return null;
        parts[count] = std.fmt.parseInt(u8, seg, 10) catch return null;
        count += 1;
    }
    return if (count == 4) parts else null;
}

/// Parses and validates a loopback-only IPv4 `127.x.y.z:port` bind address.
/// Port `0` is allowed to request an ephemeral OS-assigned loopback port.
/// Fails closed with `error.NonLoopbackBind` for any address outside `127.0.0.0/8`.
pub fn parseLoopbackBind(raw: []const u8) !cmd_exec.LoopbackTarget {
    const colon = std.mem.indexOfScalar(u8, raw, ':') orelse return error.NonLoopbackBind;
    if (std.mem.indexOfScalarPos(u8, raw, colon + 1, ':') != null) return error.NonLoopbackBind;
    const host = raw[0..colon];
    const port_str = raw[colon + 1 ..];
    if (port_str.len == 0) return error.NonLoopbackBind;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.NonLoopbackBind;
    const ipv4 = parseIpv4Literal(host) orelse return error.NonLoopbackBind;
    if (ipv4[0] != 127) return error.NonLoopbackBind;
    return .{ .ipv4 = ipv4, .port = port };
}

/// Parses:
/// `caisson serve --dir <vault-dir> [--socket <path> | --pipe <name> | --bind <127.x.y.z:port> --token-file <path>] [--token-file <path>] [-k <id>] [--passphrase-env <ENV>] [--revocations <rev.bin>] [--ttl <secs>]`
///
/// Defaults to OS-ACL local transport (`AF_UNIX` in a `0700` directory on POSIX,
/// owner-only DACL Named Pipe on Windows). Opt-in `--bind` TCP loopback strictly
/// requires `--token-file`.
pub fn parseServeArgs(args: []const []const u8) !ServeArgs {
    var vault_dir: ?[]const u8 = null;
    var socket_path: ?[]const u8 = null;
    var pipe_name: ?[]const u8 = null;
    var token_file: ?[]const u8 = null;
    var identity_path: ?[]const u8 = null;
    var passphrase_env: ?[]const u8 = null;
    var revocations_path: ?[]const u8 = null;
    var bind: cmd_exec.LoopbackTarget = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 };
    var ttl_secs: u64 = DEFAULT_SESSION_TTL_SECS;
    var saw_socket = false;
    var saw_pipe = false;
    var saw_bind = false;

    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--socket")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const sp = args[i + 1];
            if (sp.len == 0 or sp[0] == '-') return error.InvalidSocketPath;
            socket_path = sp;
            saw_socket = true;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--pipe")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const pn = args[i + 1];
            if (!win_platform.isValidWindowsServePipeName(pn)) return error.InvalidPipeName;
            pipe_name = pn;
            saw_pipe = true;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--token-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            token_file = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--passphrase-env")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const env_name = args[i + 1];
            if (env_name.len == 0 or env_name[0] == '-' or !caisson.bundle.isValidEnvKey(env_name)) {
                return error.MissingFlagValue;
            }
            passphrase_env = env_name;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--revocations")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            revocations_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, arg, "--bind")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            bind = try parseLoopbackBind(args[i + 1]);
            saw_bind = true;
            i += 2;
        } else if (std.mem.eql(u8, arg, "--ttl")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            const parsed_ttl = std.fmt.parseInt(u64, args[i + 1], 10) catch return error.InvalidSessionTtl;
            if (parsed_ttl == 0 or parsed_ttl > caisson.session.MAX_SESSION_TTL_SECS) {
                return error.InvalidSessionTtl;
            }
            ttl_secs = parsed_ttl;
            i += 2;
        } else {
            return error.UnknownFlag;
        }
    }

    const transport_count: u8 = @as(u8, @intFromBool(saw_socket)) + @as(u8, @intFromBool(saw_pipe)) + @as(u8, @intFromBool(saw_bind));
    if (transport_count > 1) return error.ConflictingTransport;

    const transport: ControlTransport = if (saw_bind)
        .tcp_loopback
    else if (saw_socket)
        .unix_socket
    else if (saw_pipe)
        .named_pipe
    else
        defaultTransport();

    if (transport == .tcp_loopback and token_file == null) {
        return error.MissingTokenFile;
    }

    return .{
        .vault_dir = vault_dir orelse return error.MissingVaultDir,
        .transport = transport,
        .socket_path = socket_path,
        .pipe_name = pipe_name,
        .token_file = token_file,
        .identity_path = identity_path,
        .passphrase_env = passphrase_env,
        .revocations_path = revocations_path,
        .bind = bind,
        .ttl_secs = ttl_secs,
    };
}

fn containsCtlOrLineBreak(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

pub const GitHubAppRecordConfig = struct {
    app_id: [32]u8 = @splat(0),
    app_id_len: u8 = 0,
    installation_id: [32]u8 = @splat(0),
    installation_id_len: u8 = 0,
    api_host: [caisson.lease.MAX_ORIGIN_LEN]u8 = @splat(0),
    api_host_len: u8 = 0,
    api_port: u16 = 443,
    req: caisson.github_app.InstallationTokenRequest = .{},

    pub fn appIdSlice(self: *const GitHubAppRecordConfig) []const u8 {
        return self.app_id[0..@min(self.app_id_len, self.app_id.len)];
    }

    pub fn installationIdSlice(self: *const GitHubAppRecordConfig) []const u8 {
        return self.installation_id[0..@min(self.installation_id_len, self.installation_id.len)];
    }

    pub fn apiHostSlice(self: *const GitHubAppRecordConfig) []const u8 {
        return self.api_host[0..@min(self.api_host_len, self.api_host.len)];
    }
};

fn isAsciiDigits(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        if (c < '0' or c > '9') return false;
    }
    return true;
}

/// Returns true if `secret` is an RSA private key PEM block (PKCS#1 or PKCS#8).
pub fn isRsaPrivateKeyPem(secret: []const u8) bool {
    const trimmed = std.mem.trim(u8, secret, " \t\r\n");
    return std.mem.startsWith(u8, trimmed, "-----BEGIN RSA PRIVATE KEY-----") or
        std.mem.startsWith(u8, trimmed, "-----BEGIN PRIVATE KEY-----");
}

fn parseGitHubAppKvSource(text: []const u8, cfg: *GitHubAppRecordConfig) !void {
    var it = std.mem.tokenizeAny(u8, text, "\r\n;");
    while (it.next()) |raw_tok| {
        const tok = std.mem.trim(u8, raw_tok, " \t");
        if (tok.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, tok, '=') orelse continue;
        const key = std.mem.trim(u8, tok[0..eq], " \t");
        const val = std.mem.trim(u8, tok[eq + 1 ..], " \t");
        if (std.mem.eql(u8, key, "app_id")) {
            if (!isAsciiDigits(val, cfg.app_id.len)) return error.InvalidGitHubAppConfig;
            @memcpy(cfg.app_id[0..val.len], val);
            cfg.app_id_len = @intCast(val.len);
        } else if (std.mem.eql(u8, key, "installation_id")) {
            if (!isAsciiDigits(val, cfg.installation_id.len)) return error.InvalidGitHubAppConfig;
            const parsed_id = std.fmt.parseInt(u64, val, 10) catch return error.InvalidGitHubAppConfig;
            if (parsed_id == 0) return error.InvalidGitHubAppConfig;
            @memcpy(cfg.installation_id[0..val.len], val);
            cfg.installation_id_len = @intCast(val.len);
            cfg.req.installation_id = parsed_id;
        } else if (std.mem.eql(u8, key, "repositories")) {
            var repos = std.mem.splitScalar(u8, val, ',');
            while (repos.next()) |raw_repo| {
                const repo = std.mem.trim(u8, raw_repo, " \t");
                if (repo.len == 0) continue;
                cfg.req.addRepo(repo) catch return error.InvalidGitHubAppConfig;
            }
        } else if (std.mem.eql(u8, key, "permissions")) {
            if (std.mem.eql(u8, val, "read")) {
                cfg.req.permissions.contents = .read;
            } else if (std.mem.eql(u8, val, "write")) {
                cfg.req.permissions.contents = .write;
            } else {
                return error.InvalidGitHubAppConfig;
            }
        } else if (std.mem.eql(u8, key, "api_host")) {
            var host_part = val;
            var port: u16 = 443;
            if (std.mem.indexOfScalar(u8, val, ':')) |colon| {
                host_part = val[0..colon];
                port = std.fmt.parseInt(u16, val[colon + 1 ..], 10) catch return error.InvalidGitHubAppConfig;
                if (port == 0) return error.InvalidGitHubAppConfig;
            }
            const nlen = caisson.lease.normalizeOrigin(host_part, &cfg.api_host) catch return error.InvalidGitHubAppConfig;
            cfg.api_host_len = @intCast(nlen);
            cfg.api_port = port;
        }
    }
}

/// Parses GitHub App metadata (`app_id`, `installation_id`, required `repositories`,
/// optional `permissions`, `api_host`) from a vault record's `notes` and `username` fields.
pub fn parseGitHubAppRecordConfig(rec: *const caisson.vault.Record) !GitHubAppRecordConfig {
    var cfg: GitHubAppRecordConfig = .{};
    const default_host = "api.github.com";
    @memcpy(cfg.api_host[0..default_host.len], default_host);
    cfg.api_host_len = default_host.len;
    cfg.api_port = 443;

    try parseGitHubAppKvSource(rec.usernameSlice(), &cfg);
    try parseGitHubAppKvSource(rec.notes.slice(), &cfg);

    if (cfg.app_id_len == 0 or cfg.installation_id_len == 0 or cfg.req.repo_count == 0) {
        return error.InvalidGitHubAppConfig;
    }
    return cfg;
}

pub const MAX_MINT_WORKERS: usize = 4;
pub const MINT_GRANT_DEADLINE_MS: u64 = 10_000;

pub const GitHubTokenMinterFn = *const fn (
    gpa: std.mem.Allocator,
    io: Io,
    api_host: []const u8,
    api_port: u16,
    installation_id: []const u8,
    app_jwt: []const u8,
    request_json: []const u8,
    timeout_ms: u32,
    out_token: *caisson.github_app.InstallationTokenResponse,
) anyerror!void;

pub fn defaultMintGitHubAppToken(
    gpa: std.mem.Allocator,
    io: Io,
    api_host: []const u8,
    api_port: u16,
    installation_id: []const u8,
    app_jwt: []const u8,
    request_json: []const u8,
    timeout_ms: u32,
    out_token: *caisson.github_app.InstallationTokenResponse,
) anyerror!void {
    var path_buf: [128]u8 = undefined;
    const path = std.fmt.bufPrint(
        &path_buf,
        "/app/installations/{s}/access_tokens",
        .{installation_id},
    ) catch return error.InvalidGitHubAppConfig;

    var auth_buf: [caisson.github_app.MAX_JWT_LEN + 16]u8 = undefined;
    defer caisson.wipe.array(auth_buf.len, &auth_buf);
    const auth_val = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{app_jwt}) catch return error.InvalidGitHubAppConfig;

    const headers = [_]caisson_client.HttpHeader{
        .{ .name = "Authorization", .value = auth_val },
        .{ .name = "Accept", .value = "application/vnd.github+json" },
        .{ .name = "X-GitHub-Api-Version", .value = "2022-11-28" },
        .{ .name = "Content-Type", .value = "application/json" },
        .{ .name = "User-Agent", .value = "caisson" },
    };

    var resp = try caisson_client.sendHttpsRequest(
        gpa,
        io,
        .{ .host = api_host, .port = api_port },
        .POST,
        path,
        &headers,
        request_json,
        caisson.github_app.MAX_RESPONSE_JSON_BYTES,
        .{ .total_timeout_ms = if (timeout_ms > 0) timeout_ms else 1 },
    );
    defer resp.deinit(gpa);

    if (resp.status_code != 201 and resp.status_code != 200) {
        return error.GitHubTokenMintRejected;
    }
    try caisson.github_app.parseInstallationTokenResponseJson(resp.body(), out_token);
}

const SessionRecord = struct {
    title: [caisson.vault.MAX_TITLE_LEN]u8 = @splat(0),
    title_len: u8 = 0,
    kind: caisson.vault.RecordKind = .api_token,
    blob_id: caisson.vault.BlobId = @splat(0),
    sealed_bytes: []u8 = &.{},

    fn titleSlice(self: *const SessionRecord) []const u8 {
        return self.title[0..@min(self.title_len, caisson.vault.MAX_TITLE_LEN)];
    }

    fn deinit(self: *SessionRecord, gpa: std.mem.Allocator) void {
        if (self.sealed_bytes.len > 0) {
            caisson.wipe.slice(self.sealed_bytes);
            gpa.free(self.sealed_bytes);
            self.sealed_bytes = &.{};
        }
        caisson.wipe.array(self.title.len, &self.title);
        caisson.wipe.array(self.blob_id.len, &self.blob_id);
        self.title_len = 0;
    }
};

/// In-memory vault cache where every record is re-sealed under the daemon's
/// ephemeral `EphemeralSession` X-Wing public key. The master identity key is
/// wiped immediately after startup, and expiring or destroying the session
/// renders every cached record cryptographically unreadable.
pub const SessionVault = struct {
    entries: std.ArrayList(SessionRecord) = .empty,

    /// Idempotent cleanup: wipes all sealed record buffers and resets `entries` to `.empty`.
    pub fn deinit(self: *SessionVault, gpa: std.mem.Allocator) void {
        for (self.entries.items) |*e| e.deinit(gpa);
        self.entries.deinit(gpa);
        self.entries = .empty;
    }

    pub fn count(self: *const SessionVault) usize {
        return self.entries.items.len;
    }

    /// Populates `self` and initializes `session` in place, unconditionally wiping `master_sk`.
    /// Caller owns `self.deinit(gpa)` and `session.deinit()` on error.
    pub fn loadAndWipeMaster(
        self: *SessionVault,
        gpa: std.mem.Allocator,
        io: Io,
        vault_dir: []const u8,
        master_sk: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
        session: *caisson.session.EphemeralSession,
        now_unix: u64,
        ttl_secs: u64,
    ) !void {
        defer master_sk.deinit();

        var session_id: [caisson.session.SESSION_ID_LEN]u8 = undefined;
        defer caisson.wipe.array(session_id.len, &session_id);
        try io.randomSecure(&session_id);

        var session_seed: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
        defer session_seed.deinit();
        try io.randomSecure(session_seed.asMutSlice());

        var session_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
        defer caisson.wipe.array(session_pk.len, &session_pk);
        try caisson.hpke.XWing.derivePublicKey(&session_seed, &session_pk);
        const session_recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = session_pk }};

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try store.loadVaultIndex(gpa, io, vault_dir, master_sk, index);

        const wire_buf = try gpa.alloc(u8, store.MAX_BLOB_FILE_BYTES);
        defer {
            caisson.wipe.slice(wire_buf);
            gpa.free(wire_buf);
        }

        for (index.slice()) |*idx_entry| {
            if (idx_entry.kind == .tombstone) continue;

            var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
            const rel_path = try caisson.vault.formatBlobPath(&idx_entry.blob_id, &rel_buf);
            const full_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
            defer gpa.free(full_path);

            const blob_bytes = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
            defer gpa.free(blob_bytes);

            const rec = try gpa.create(caisson.vault.Record);
            rec.* = .{};
            defer {
                rec.deinit();
                gpa.destroy(rec);
            }
            try caisson.vault.unsealRecordXWing(blob_bytes, &idx_entry.blob_id, master_sk, rec);

            var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
            defer file_key.deinit();
            var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
            defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
            var seeds = [_]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN){.empty};
            defer seeds[0].deinit();
            try store.fillSealRandom(io, &file_key, &payload_nonce, &seeds);

            const sealed = try caisson.vault.sealRecordDeterministic(
                rec,
                &session_recipients,
                &file_key,
                &payload_nonce,
                &seeds,
                wire_buf,
            );

            const owned_blob = try gpa.alloc(u8, sealed.bytes.len);
            errdefer {
                caisson.wipe.slice(owned_blob);
                gpa.free(owned_blob);
            }
            @memcpy(owned_blob, sealed.bytes);

            var sr: SessionRecord = .{
                .kind = rec.kind,
                .blob_id = sealed.id,
                .sealed_bytes = owned_blob,
            };
            const title = idx_entry.titleSlice();
            @memcpy(sr.title[0..title.len], title);
            sr.title_len = @intCast(title.len);
            try self.entries.append(gpa, sr);
        }

        // Initialize the ephemeral session in place and unconditionally wipe `master_sk`.
        try session.initFromMasterKey(master_sk, &session_id, &session_seed, now_unix, ttl_secs);
    }

    pub fn unsealByTitle(
        self: *const SessionVault,
        title: []const u8,
        session: *const caisson.session.EphemeralSession,
        now_unix: u64,
        out_record: *caisson.vault.Record,
    ) !void {
        const sk = try session.secretKey(now_unix);
        for (self.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.titleSlice(), title)) {
                try caisson.vault.unsealRecordXWing(entry.sealed_bytes, &entry.blob_id, sk, out_record);
                return;
            }
        }
        return error.RecordNotFound;
    }
};

/// Constant-time verification of an `Authorization: Bearer <64-hex>` header value.
pub fn verifyBearerHeader(header_value: []const u8, expected_hex: *const [BEARER_TOKEN_HEX_LEN]u8) bool {
    const prefix = "Bearer ";
    if (header_value.len != prefix.len + BEARER_TOKEN_HEX_LEN) return false;
    if (!std.ascii.eqlIgnoreCase(header_value[0..prefix.len], prefix)) return false;
    var candidate: [BEARER_TOKEN_HEX_LEN]u8 = undefined;
    defer caisson.wipe.array(candidate.len, &candidate);
    @memcpy(&candidate, header_value[prefix.len..]);
    return std.crypto.timing_safe.eql([BEARER_TOKEN_HEX_LEN]u8, candidate, expected_hex.*);
}

/// Returns true for transient `accept()` errors that should be retried while the daemon runs.
pub fn isTransientAcceptError(err: Io.net.Server.AcceptError) bool {
    return switch (err) {
        error.ConnectionAborted,
        error.WouldBlock,
        error.ProcessFdQuotaExceeded,
        error.SystemFdQuotaExceeded,
        error.SystemResources,
        error.BlockedByFirewall,
        error.ProtocolFailure,
        => true,
        error.SocketNotListening,
        error.NetworkDown,
        error.Unexpected,
        error.Canceled,
        => false,
    };
}

fn monotonicMs(io: Io) u64 {
    if (builtin.os.tag == .windows) {
        return WinWatchdogApi.GetTickCount64();
    }
    const ms = Io.Clock.awake.now(io).toMilliseconds();
    return if (ms > 0) @intCast(ms) else 0;
}

fn setSocketTimeouts(stream: Io.net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = SOCKET_IO_TIMEOUT_SECS, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, tv_bytes) catch {};
}

fn clearSocketReadTimeout(stream: Io.net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const tv: std.posix.timeval = .{ .sec = 0, .usec = 0 };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
}

fn verifyOwnerPrivateParentDir(io: Io, sock_path: []const u8) !void {
    if (builtin.os.tag == .windows) return;
    const parent = std.fs.path.dirname(sock_path) orelse ".";
    const st = Io.Dir.cwd().statFile(io, parent, .{}) catch return error.InsecureSocketDirectory;
    if (st.kind != .directory) return error.InsecureSocketDirectory;
    if ((st.permissions.toMode() & 0o077) != 0) return error.InsecureSocketDirectory;
}

fn setSocketOwnerOnlyPerms(sock_path: []const u8) !void {
    if (builtin.os.tag == .windows) return;
    if (sock_path.len >= Io.net.UnixAddress.max_len) return error.SocketPermissionFailed;
    var z: [Io.net.UnixAddress.max_len + 1]u8 = @splat(0);
    @memcpy(z[0..sock_path.len], sock_path);
    z[sock_path.len] = 0;
    if (builtin.os.tag == .linux) {
        const rc = std.os.linux.chmod(@ptrCast(&z), 0o600);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.SocketPermissionFailed;
    } else {
        if (std.c.chmod(@ptrCast(&z), 0o600) != 0) return error.SocketPermissionFailed;
    }
}

const WinWatchdogApi = if (builtin.os.tag == .windows) struct {
    const win = std.os.windows;
    const HANDLE = win.HANDLE;
    const BOOL = win.BOOL;
    const DWORD = win.DWORD;
    const LPCWSTR = ?[*:0]const u16;
    const INFINITE: DWORD = 0xFFFFFFFF;

    extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: LPCWSTR,
    ) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;

    fn abortAfdSocket(handle: HANDLE) void {
        const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return;
        defer win.CloseHandle(ev);
        var info: win.AFD.PARTIAL_DISCONNECT_INFO = .{
            .DisconnectMode = .{ .SEND = true, .RECEIVE = true, .ABORTIVE = true },
            .Timeout = -1,
        };
        var iosb: win.IO_STATUS_BLOCK = undefined;
        const status = win.ntdll.NtDeviceIoControlFile(
            handle,
            ev,
            null,
            null,
            &iosb,
            win.IOCTL.AFD.PARTIAL_DISCONNECT,
            @ptrCast(&info),
            @sizeOf(win.AFD.PARTIAL_DISCONNECT_INFO),
            null,
            0,
        );
        if (status == .PENDING) {
            _ = WaitForSingleObject(ev, INFINITE);
        }
    }
} else struct {};

const ActiveSocketSlot = struct {
    const Handle = Io.net.Socket.Handle;
    const EMPTY: usize = std.math.maxInt(usize);

    mutex: Io.Mutex = .init,
    raw: usize = EMPTY,

    fn set(self: *ActiveSocketSlot, io: Io, h: Handle) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = if (builtin.os.tag == .windows) @intFromPtr(h) else @intCast(h);
    }

    fn clear(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.raw = EMPTY;
    }

    fn shutdown(self: *ActiveSocketSlot, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.raw == EMPTY) return;
        const handle: Handle = if (builtin.os.tag == .windows) @ptrFromInt(self.raw) else @intCast(self.raw);
        if (builtin.os.tag == .windows) {
            WinWatchdogApi.abortAfdSocket(handle);
            return;
        }
        const st: Io.net.Stream = .{
            .socket = .{
                .handle = handle,
                .address = .{ .ip4 = .loopback(0) },
            },
        };
        st.shutdown(io, .both) catch {};
    }
};

const TetherSlot = struct {
    active: bool = false,
    runner_id: [caisson.lease.MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    expires_at: u64 = 0,
    sock: ActiveSocketSlot = .{},
    win_pipe_conn: ?*win_platform.WindowsControlPipeConn = null,
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),

    fn runnerSlice(self: *const TetherSlot) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, caisson.lease.MAX_RUNNER_ID_LEN)];
    }

    fn disconnect(self: *TetherSlot, io: Io) void {
        self.sock.shutdown(io);
        if (self.win_pipe_conn) |conn| {
            conn.cancelIo();
        }
    }
};

const DetachedSigner = struct {
    agent: *caisson.ssh_agent.AgentStore,
    listener: *cmd_exec.SshAgentListener,
};

const SigningKeyRef = struct {
    active: bool = false,
    lease_id: [caisson.lease.LEASE_ID_LEN]u8 = @splat(0),
    key_blob: [caisson.ssh_agent.ED25519_PUBKEY_BLOB_LEN]u8 = @splat(0),

    fn clear(self: *SigningKeyRef) void {
        caisson.wipe.array(self.lease_id.len, &self.lease_id);
        caisson.wipe.array(self.key_blob.len, &self.key_blob);
        self.active = false;
    }
};

const RunnerSignerSlot = struct {
    active: bool = false,
    runner_id: [caisson.lease.MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    expires_at: u64 = 0,
    agent: ?*caisson.ssh_agent.AgentStore = null,
    listener: ?*cmd_exec.SshAgentListener = null,
    keys: [caisson.ssh_agent.MAX_IDENTITIES]SigningKeyRef = @splat(.{}),
    key_count: usize = 0,

    fn runnerSlice(self: *const RunnerSignerSlot) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, caisson.lease.MAX_RUNNER_ID_LEN)];
    }

    fn revokeLeaseKey(self: *RunnerSignerSlot, lease_id: *const [caisson.lease.LEASE_ID_LEN]u8) bool {
        if (!self.active) return false;
        const listener = self.listener orelse return false;
        for (&self.keys) |*k| {
            if (k.active and std.crypto.timing_safe.eql([caisson.lease.LEASE_ID_LEN]u8, k.lease_id, lease_id.*)) {
                _ = listener.revokeKey(&k.key_blob);
                k.clear();
                if (self.key_count > 0) self.key_count -= 1;
                return true;
            }
        }
        return false;
    }

    fn detach(self: *RunnerSignerSlot) ?DetachedSigner {
        if (!self.active) return null;
        const res: ?DetachedSigner = if (self.agent != null and self.listener != null)
            .{ .agent = self.agent.?, .listener = self.listener.? }
        else
            null;
        caisson.wipe.array(self.runner_id.len, &self.runner_id);
        self.runner_id_len = 0;
        self.expires_at = 0;
        for (&self.keys) |*k| k.clear();
        self.key_count = 0;
        self.agent = null;
        self.listener = null;
        self.active = false;
        return res;
    }
};

fn destroyDetachedSigners(gpa: std.mem.Allocator, list: []const DetachedSigner) void {
    for (list) |s| {
        s.listener.stopAndDestroy();
        s.agent.deinit();
        gpa.destroy(s.agent);
    }
}

const ResponseSink = union(enum) {
    stream: Io.net.Stream,
    win_pipe: *const win_platform.WindowsControlPipeConn,

    fn writeHttp(
        self: ResponseSink,
        io: Io,
        status_line: []const u8,
        content_type: []const u8,
        extra_header: ?[]const u8,
        body: []const u8,
    ) bool {
        var hdr_buf: [512]u8 = undefined;
        var fbs = Io.Writer.fixed(&hdr_buf);
        fbs.print("HTTP/1.1 {s}\r\nContent-Type: {s}\r\n", .{ status_line, content_type }) catch return false;
        if (extra_header) |hdr| {
            fbs.print("{s}\r\n", .{hdr}) catch return false;
        }
        fbs.print("Content-Length: {d}\r\nConnection: close\r\n\r\n", .{body.len}) catch return false;
        const head = hdr_buf[0..fbs.end];

        switch (self) {
            .stream => |st| {
                var wbuf: [4096]u8 = undefined;
                defer caisson.wipe.array(wbuf.len, &wbuf);
                var w = st.writer(io, &wbuf);
                w.interface.writeAll(head) catch return false;
                if (body.len > 0) w.interface.writeAll(body) catch return false;
                w.interface.flush() catch return false;
                return true;
            },
            .win_pipe => |pipe| {
                if (!pipe.writeAll(head)) return false;
                if (body.len > 0 and !pipe.writeAll(body)) return false;
                return true;
            },
        }
    }
};

const PendingGitHubMint = struct {
    entry_idx: usize = 0,
    pem: caisson.wipe.Secret(caisson.vault.MAX_SECRET_LEN) = .empty,
    pem_len: usize = 0,
    cfg: GitHubAppRecordConfig = .{},

    fn deinit(self_pm: *@This()) void {
        self_pm.pem.deinit();
        self_pm.pem_len = 0;
    }
};

const MintWorkerSlot = struct {
    active: bool = false,
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
};

const GrantMintJob = struct {
    daemon: *ServeDaemon,
    slot_idx: usize,
    sink: ResponseSink,
    raw_stream: ?Io.net.Stream,
    raw_win_conn: ?*win_platform.WindowsControlPipeConn,
    caller_recipient: caisson.bundle.Recipient,
    manifest: *caisson.lease.Manifest,
    signing_count: usize,
    max_entry_ttl: u64,
    pending_mints: [caisson.grant.MAX_GRANT_ENTRIES]?*PendingGitHubMint,
    requested_username: [caisson.vault.MAX_USERNAME_LEN]u8 = @splat(0),
    requested_username_len: u8 = 0,
    deadline_ms: u64,

    fn requestedUsernameSlice(self: *const GrantMintJob) []const u8 {
        return self.requested_username[0..@min(self.requested_username_len, caisson.vault.MAX_USERNAME_LEN)];
    }

    fn deinit(self: *GrantMintJob, gpa: std.mem.Allocator) void {
        for (&self.pending_mints) |*pm_opt| {
            if (pm_opt.*) |pm| {
                pm.deinit();
                gpa.destroy(pm);
                pm_opt.* = null;
            }
        }
        gpa.destroy(self.manifest);
        caisson.wipe.array(self.requested_username.len, &self.requested_username);
        self.requested_username_len = 0;
    }
};

pub const ServeDaemon = struct {
    gpa: std.mem.Allocator,
    io: Io,
    transport: ControlTransport = defaultTransport(),
    server: ?Io.net.Server = null,
    win_pipe: ?win_platform.WindowsControlPipeServer = null,
    win_pipe_name: ?[]u8 = null,
    unix_sock_dir: ?[]u8 = null,
    unix_sock_path: ?[]u8 = null,
    bind_ipv4: [4]u8 = .{ 127, 0, 0, 1 },
    port: u16 = 0,
    conn_timeout_ms: u64 = DEFAULT_CONN_TIMEOUT_MS,
    require_bearer: bool = false,
    token_hex: [BEARER_TOKEN_HEX_LEN]u8 = @splat(0),
    token_file_path: ?[]u8 = null,
    token_file_written: bool = false,
    revocations_path: ?[]u8 = null,
    state_mutex: Io.Mutex = .init,
    session: caisson.session.EphemeralSession = .{},
    vault: SessionVault = .{},
    leases: caisson.lease.LeaseTable = .{},
    tethers: [MAX_TETHERS]TetherSlot = @splat(.{}),
    signers: [MAX_RUNNER_SIGNERS]RunnerSignerSlot = @splat(.{}),
    mint_workers: [MAX_MINT_WORKERS]MintWorkerSlot = @splat(.{}),
    fatal_err: ?Io.net.Server.AcceptError = null,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    stop: std.atomic.Value(bool) = .init(false),
    active_client_fd: ActiveSocketSlot = .{},
    conn_deadline_ms: std.atomic.Value(u64) = .init(0),
    win_wake_event: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void = if (builtin.os.tag == .windows) null else {},
    watchdog_thread: ?std.Thread = null,
    thread: ?std.Thread = null,
    test_clock_offset_secs: std.atomic.Value(u64) = .init(0),
    github_token_minter: GitHubTokenMinterFn = defaultMintGitHubAppToken,

    pub fn endpointSlice(self: *const ServeDaemon) ?[]const u8 {
        return switch (self.transport) {
            .unix_socket => self.unix_sock_path,
            .named_pipe => self.win_pipe_name,
            .tcp_loopback => null,
        };
    }

    fn nowUnix(self: *const ServeDaemon) u64 {
        return store.nowUnix(self.io) +| self.test_clock_offset_secs.load(.acquire);
    }

    fn armConnectionDeadline(self: *ServeDaemon) void {
        self.conn_deadline_ms.store(monotonicMs(self.io) +| self.conn_timeout_ms, .release);
    }

    fn clearConnectionDeadline(self: *ServeDaemon) void {
        self.conn_deadline_ms.store(0, .release);
    }

    fn disconnectTethersLocked(self: *ServeDaemon, runner_filter: ?[]const u8) void {
        for (&self.tethers) |*t| {
            if (!t.active) continue;
            if (runner_filter) |rf| {
                if (!std.mem.eql(u8, t.runnerSlice(), rf)) continue;
            }
            t.disconnect(self.io);
        }
    }

    fn detachSignersLocked(
        self: *ServeDaemon,
        runner_filter: ?[]const u8,
        expired_before: ?u64,
        out: *[MAX_RUNNER_SIGNERS]DetachedSigner,
    ) usize {
        var count: usize = 0;
        for (&self.signers) |*s| {
            if (!s.active) continue;
            var match = false;
            if (runner_filter == null and expired_before == null) {
                match = true;
            } else {
                if (runner_filter) |rf| {
                    if (std.mem.eql(u8, s.runnerSlice(), rf)) match = true;
                }
                if (expired_before) |now| {
                    if (now >= s.expires_at) match = true;
                }
            }
            if (match) {
                if (s.detach()) |d| {
                    out[count] = d;
                    count += 1;
                }
            }
        }
        return count;
    }

    /// Background watchdog running on both POSIX and Windows:
    /// 1. Enforces a fixed total connection deadline (immune to slow-trickle byte-by-byte stalls).
    /// 2. Proactively expires and wipes `session_sk` past TTL even while `accept()` is idle,
    ///    severing all active tethers and tearing down all per-runner SSH signing listeners.
    fn watchdogLoop(self: *ServeDaemon) void {
        while (!self.stop.load(.acquire)) {
            if (builtin.os.tag == .windows) {
                const wake_ev = self.win_wake_event orelse break;
                _ = WinWatchdogApi.WaitForSingleObject(wake_ev, @intCast(WATCHDOG_TICK_MS));
            } else {
                self.io.sleep(.fromMilliseconds(@intCast(WATCHDOG_TICK_MS)), .awake) catch {};
            }
            if (self.stop.load(.acquire)) break;

            const deadline = self.conn_deadline_ms.load(.acquire);
            if (deadline != 0 and monotonicMs(self.io) >= deadline) {
                self.active_client_fd.shutdown(self.io);
                self.conn_deadline_ms.store(0, .release);
            }

            const now = self.nowUnix();
            var detached: [MAX_RUNNER_SIGNERS]DetachedSigner = undefined;
            var detached_count: usize = 0;
            {
                self.state_mutex.lockUncancelable(self.io);
                defer self.state_mutex.unlock(self.io);
                const expired_session = self.session.expireIfNeeded(now) or !self.session.isValid(now);
                _ = self.leases.pruneExpired(now);
                if (expired_session) {
                    self.disconnectTethersLocked(null);
                    detached_count = self.detachSignersLocked(null, null, &detached);
                } else {
                    for (&self.tethers) |*t| {
                        if (t.active and now >= t.expires_at) {
                            t.disconnect(self.io);
                        }
                    }
                    detached_count = self.detachSignersLocked(null, now, &detached);
                }
            }
            if (detached_count > 0) {
                destroyDetachedSigners(self.gpa, detached[0..detached_count]);
            }
        }
    }

    fn cleanupOwned(self: *ServeDaemon) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| _ = WinWatchdogApi.SetEvent(ev);
            if (self.win_pipe) |*p| p.cancelIo();
        }
        self.active_client_fd.shutdown(self.io);
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            self.disconnectTethersLocked(null);
        }

        if (self.thread != null) {
            switch (self.transport) {
                .tcp_loopback => if (self.port != 0) {
                    const wake_addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = self.bind_ipv4, .port = self.port } };
                    if (wake_addr.connect(self.io, .{ .mode = .stream })) |s| {
                        s.close(self.io);
                    } else |_| {}
                },
                .unix_socket => if (builtin.os.tag != .windows) {
                    if (self.unix_sock_path) |sp| {
                        if (Io.net.UnixAddress.init(sp)) |ua| {
                            if (ua.connect(self.io)) |s| {
                                s.close(self.io);
                            } else |_| {}
                        } else |_| {}
                    }
                },
                .named_pipe => {},
            }
        }
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.watchdog_thread) |wt| {
            wt.join();
            self.watchdog_thread = null;
        }
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            self.disconnectTethersLocked(null);
        }
        for (&self.tethers) |*t| {
            if (t.thread) |th| {
                th.join();
                t.thread = null;
            }
            caisson.wipe.array(t.runner_id.len, &t.runner_id);
            t.runner_id_len = 0;
            t.active = false;
        }
        for (&self.mint_workers) |*mw| {
            if (mw.thread) |th| {
                th.join();
                mw.thread = null;
            }
            mw.active = false;
            mw.done.store(false, .release);
        }

        var detached: [MAX_RUNNER_SIGNERS]DetachedSigner = undefined;
        var detached_count: usize = 0;
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            detached_count = self.detachSignersLocked(null, null, &detached);
        }
        destroyDetachedSigners(self.gpa, detached[0..detached_count]);

        if (builtin.os.tag == .windows) {
            if (self.win_wake_event) |ev| {
                std.os.windows.CloseHandle(ev);
                self.win_wake_event = null;
            }
            if (self.win_pipe) |*p| {
                p.close();
                self.win_pipe = null;
            }
        }
        if (self.server) |*srv| {
            srv.deinit(self.io);
            self.server = null;
        }
        if (self.unix_sock_path) |sp| {
            Io.Dir.cwd().deleteFile(self.io, sp) catch {};
            self.gpa.free(sp);
            self.unix_sock_path = null;
        }
        if (self.unix_sock_dir) |sd| {
            Io.Dir.cwd().deleteDir(self.io, sd) catch {};
            self.gpa.free(sd);
            self.unix_sock_dir = null;
        }
        if (self.win_pipe_name) |pn| {
            self.gpa.free(pn);
            self.win_pipe_name = null;
        }
        if (self.token_file_path) |tfp| {
            if (self.token_file_written) {
                Io.Dir.cwd().deleteFile(self.io, tfp) catch {};
                self.token_file_written = false;
            }
            self.gpa.free(tfp);
            self.token_file_path = null;
        }
        if (self.revocations_path) |rp| {
            self.gpa.free(rp);
            self.revocations_path = null;
        }
        caisson.wipe.array(self.token_hex.len, &self.token_hex);
        self.session.deinit();
        self.vault.deinit(self.gpa);
        self.leases.deinit();
        self.gpa.destroy(self);
    }

    pub fn start(
        gpa: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        parsed: ServeArgs,
        isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    ) !*ServeDaemon {
        if (parsed.ttl_secs == 0 or parsed.ttl_secs > caisson.session.MAX_SESSION_TTL_SECS) {
            return error.InvalidSessionTtl;
        }
        if (parsed.conn_timeout_ms == 0) return error.InvalidTimeout;
        if (parsed.transport == .tcp_loopback and parsed.token_file == null) {
            return error.MissingTokenFile;
        }
        if (parsed.transport == .unix_socket and builtin.os.tag == .windows) {
            return error.UnsupportedTransport;
        }
        if (parsed.transport == .named_pipe and builtin.os.tag != .windows) {
            return error.UnsupportedTransport;
        }

        const self = try gpa.create(ServeDaemon);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .transport = parsed.transport,
            .bind_ipv4 = parsed.bind.ipv4,
            .conn_timeout_ms = parsed.conn_timeout_ms,
            .require_bearer = parsed.token_file != null,
            .isBlockedEnvKeyFn = isBlockedEnvKeyFn,
        };
        errdefer self.cleanupOwned();

        var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer master_sk.deinit();
        try cmd_exec.loadMasterIdentity(gpa, io, env_map, parsed.identity_path, parsed.passphrase_env, &master_sk);

        const now_unix = store.nowUnix(io);
        try self.vault.loadAndWipeMaster(gpa, io, parsed.vault_dir, &master_sk, &self.session, now_unix, parsed.ttl_secs);

        if (parsed.token_file) |tfp| {
            var raw_token: [BEARER_TOKEN_BYTES]u8 = undefined;
            defer caisson.wipe.array(raw_token.len, &raw_token);
            try io.randomSecure(&raw_token);
            self.token_hex = std.fmt.bytesToHex(raw_token, .lower);

            var token_line: [BEARER_TOKEN_HEX_LEN + 1]u8 = undefined;
            defer caisson.wipe.array(token_line.len, &token_line);
            @memcpy(token_line[0..BEARER_TOKEN_HEX_LEN], &self.token_hex);
            token_line[BEARER_TOKEN_HEX_LEN] = '\n';

            self.token_file_path = try gpa.dupe(u8, tfp);
            try store.writeAtomicFile(gpa, io, self.token_file_path.?, &token_line, true);
            self.token_file_written = true;
        }

        if (parsed.revocations_path) |rp| {
            self.revocations_path = try gpa.dupe(u8, rp);
        }

        switch (parsed.transport) {
            .tcp_loopback => {
                const addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = parsed.bind.ipv4, .port = parsed.bind.port } };
                const server = try addr.listen(io, .{ .reuse_address = true });
                self.server = server;
                self.port = server.socket.address.getPort();
            },
            .unix_socket => {
                if (builtin.os.tag == .windows) return error.UnsupportedTransport;
                if (parsed.socket_path) |explicit| {
                    // Fail closed before listening if the parent directory is accessible to group/other.
                    try verifyOwnerPrivateParentDir(io, explicit);
                    const owned_sp = try gpa.dupe(u8, explicit);
                    errdefer gpa.free(owned_sp);
                    const ua = try Io.net.UnixAddress.init(owned_sp);
                    var server = try ua.listen(io, .{});
                    errdefer {
                        server.deinit(io);
                        Io.Dir.cwd().deleteFile(io, owned_sp) catch {};
                    }
                    try setSocketOwnerOnlyPerms(owned_sp);
                    self.unix_sock_path = owned_sp;
                    self.server = server;
                } else {
                    const base_dir = std.mem.trimEnd(
                        u8,
                        env_map.get("XDG_RUNTIME_DIR") orelse env_map.get("TMPDIR") orelse "/tmp",
                        "/",
                    );
                    var rand: [8]u8 = undefined;
                    try io.randomSecure(&rand);
                    const hex = std.fmt.bytesToHex(rand, .lower);
                    const suffix_len = "/caisson-serve-".len + hex.len + "/serve.sock".len;
                    const root = if (base_dir.len > 0 and base_dir.len + suffix_len < Io.net.UnixAddress.max_len)
                        base_dir
                    else
                        "/tmp";
                    const dir_path = try std.fmt.allocPrint(gpa, "{s}/caisson-serve-{s}", .{ root, hex });
                    errdefer gpa.free(dir_path);
                    try Io.Dir.cwd().createDir(io, dir_path, .fromMode(0o700));
                    errdefer Io.Dir.cwd().deleteDir(io, dir_path) catch {};

                    const sock_path = try std.fmt.allocPrint(gpa, "{s}/serve.sock", .{dir_path});
                    errdefer gpa.free(sock_path);
                    const ua = try Io.net.UnixAddress.init(sock_path);
                    var server = try ua.listen(io, .{});
                    errdefer {
                        server.deinit(io);
                        Io.Dir.cwd().deleteFile(io, sock_path) catch {};
                    }
                    try setSocketOwnerOnlyPerms(sock_path);
                    self.unix_sock_dir = dir_path;
                    self.unix_sock_path = sock_path;
                    self.server = server;
                }
            },
            .named_pipe => {
                if (builtin.os.tag != .windows) return error.UnsupportedTransport;
                const pname = if (parsed.pipe_name) |explicit|
                    try gpa.dupe(u8, explicit)
                else blk: {
                    var rand: [win_platform.PIPE_RAND_LEN]u8 = undefined;
                    try io.randomSecure(&rand);
                    var pbuf: [win_platform.SERVE_PIPE_NAME_LEN]u8 = undefined;
                    const formatted = try win_platform.formatWindowsServePipeName(&rand, &pbuf);
                    break :blk try gpa.dupe(u8, formatted);
                };
                self.win_pipe_name = pname;
                self.win_pipe = try win_platform.WindowsControlPipeServer.create(pname);
            },
        }

        if (builtin.os.tag == .windows) {
            self.win_wake_event = WinWatchdogApi.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.WatchdogInitFailed;
        }
        self.watchdog_thread = try std.Thread.spawn(.{}, watchdogLoop, .{self});
        self.thread = if (parsed.transport == .named_pipe)
            try std.Thread.spawn(.{}, serveWindowsPipeLoop, .{self})
        else
            try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    pub fn wait(self: *ServeDaemon) !void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.state_mutex.lockUncancelable(self.io);
        const err = self.fatal_err;
        self.state_mutex.unlock(self.io);
        if (err) |e| return e;
    }

    pub fn stopAndDestroy(self: *ServeDaemon) void {
        self.cleanupOwned();
    }

    fn serveWindowsPipeLoop(self: *ServeDaemon) void {
        if (builtin.os.tag != .windows) return;
        const pipe = &(self.win_pipe orelse return);
        while (!self.stop.load(.acquire)) {
            var accepted = pipe.acceptOne(&self.stop) orelse break;
            if (self.stop.load(.acquire)) {
                accepted.close();
                break;
            }
            const conn = self.gpa.create(win_platform.WindowsControlPipeConn) catch {
                accepted.close();
                continue;
            };
            conn.* = accepted;
            const transferred = self.handleWindowsPipeConnection(conn);
            if (!transferred) {
                conn.drainAndClose(250);
                self.gpa.destroy(conn);
            }
        }
    }

    fn handleWindowsPipeConnection(self: *ServeDaemon, conn: *win_platform.WindowsControlPipeConn) bool {
        const req_buf = self.gpa.alloc(u8, MAX_SERVE_REQ_BYTES) catch return false;
        defer {
            caisson.wipe.slice(req_buf);
            self.gpa.free(req_buf);
        }
        const sink: ResponseSink = .{ .win_pipe = conn };
        const deadline_ms = monotonicMs(self.io) +| self.conn_timeout_ms;

        var total: usize = 0;
        var head_end: ?usize = null;
        while (total < req_buf.len) {
            const prev_total = total;
            const remaining_ms = deadline_ms -| monotonicMs(self.io);
            const n = if (remaining_ms == 0) 0 else conn.readSome(req_buf[total..], remaining_ms);
            if (n == 0) break;
            total += n;
            const scan_start = prev_total -| 3;
            if (std.mem.indexOf(u8, req_buf[scan_start..total], "\r\n\r\n")) |idx| {
                head_end = scan_start + idx + 4;
                break;
            }
            if (std.mem.indexOf(u8, req_buf[scan_start..total], "\n\n")) |idx| {
                head_end = scan_start + idx + 2;
                break;
            }
        }
        const hdr_end = head_end orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_http_request\n");
            return false;
        };

        const parsed_hdr = self.parseRequestHeaders(req_buf[0..hdr_end], sink) orelse return false;
        if (parsed_hdr.content_len > req_buf.len - hdr_end) {
            _ = sink.writeHttp(self.io, "413 Payload Too Large", "text/plain; charset=utf-8", null, "payload_too_large\n");
            return false;
        }
        while (total < hdr_end + parsed_hdr.content_len) {
            const remaining_ms = deadline_ms -| monotonicMs(self.io);
            const n = if (remaining_ms == 0) 0 else conn.readSome(req_buf[total .. hdr_end + parsed_hdr.content_len], remaining_ms);
            if (n == 0) {
                _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "truncated_body\n");
                return false;
            }
            total += n;
        }
        return self.dispatchRequest(parsed_hdr, req_buf[hdr_end .. hdr_end + parsed_hdr.content_len], sink, null, conn);
    }

    fn serveLoop(self: *ServeDaemon) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.server.?.accept(self.io) catch |err| {
                if (self.stop.load(.acquire)) break;
                if (isTransientAcceptError(err)) {
                    self.io.sleep(.fromMilliseconds(20), .awake) catch {};
                    continue;
                }
                self.state_mutex.lockUncancelable(self.io);
                self.fatal_err = err;
                self.state_mutex.unlock(self.io);
                self.stop.store(true, .release);
                break;
            };
            if (self.stop.load(.acquire)) {
                stream.close(self.io);
                break;
            }
            setSocketTimeouts(stream);
            self.active_client_fd.set(self.io, stream.socket.handle);
            self.armConnectionDeadline();
            if (self.stop.load(.acquire)) {
                self.clearConnectionDeadline();
                self.active_client_fd.clear(self.io);
                stream.close(self.io);
                break;
            }
            const transferred = self.handleStreamConnection(stream);
            self.clearConnectionDeadline();
            self.active_client_fd.clear(self.io);
            if (!transferred) {
                stream.close(self.io);
            }
        }
    }

    const ParsedRequestHead = struct {
        method: []const u8,
        target: []const u8,
        content_len: usize,
        recipient_hdr: ?[]const u8,
        username_hdr: ?[]const u8,
    };

    fn parseRequestHeaders(self: *ServeDaemon, head: []const u8, sink: ResponseSink) ?ParsedRequestHead {
        const first_nl = std.mem.indexOfScalar(u8, head, '\n') orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_request_line\n");
            return null;
        };
        const req_line = std.mem.trimEnd(u8, head[0..first_nl], "\r");
        var tok = std.mem.tokenizeScalar(u8, req_line, ' ');
        const method = tok.next() orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_request_line\n");
            return null;
        };
        const target = tok.next() orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_request_line\n");
            return null;
        };
        const version = tok.next() orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_request_line\n");
            return null;
        };
        if (tok.next() != null or !std.mem.startsWith(u8, version, "HTTP/1.")) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_request_line\n");
            return null;
        }

        var content_len: usize = 0;
        var saw_content_len = false;
        var saw_auth = false;
        var auth_ok = false;
        var recipient_hdr: ?[]const u8 = null;
        var username_hdr: ?[]const u8 = null;

        var lines = std.mem.splitScalar(u8, head[first_nl + 1 ..], '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (line.len == 0) break;
            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const name = std.mem.trim(u8, line[0..colon], " \t");
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                    _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "unsupported_transfer_encoding\n");
                    return null;
                }
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    if (saw_content_len) {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "duplicate_content_length\n");
                        return null;
                    }
                    content_len = std.fmt.parseInt(usize, val, 10) catch {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_content_length\n");
                        return null;
                    };
                    saw_content_len = true;
                }
                if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                    if (saw_auth) {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "duplicate_authorization\n");
                        return null;
                    }
                    saw_auth = true;
                    if (self.require_bearer) {
                        auth_ok = verifyBearerHeader(val, &self.token_hex);
                    }
                }
                if (std.ascii.eqlIgnoreCase(name, "x-caisson-recipient")) {
                    if (recipient_hdr != null) {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "duplicate_recipient\n");
                        return null;
                    }
                    recipient_hdr = val;
                }
                if (std.ascii.eqlIgnoreCase(name, "x-caisson-username")) {
                    if (username_hdr != null) {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "duplicate_username\n");
                        return null;
                    }
                    if (val.len > caisson.vault.MAX_USERNAME_LEN or containsCtlOrLineBreak(val)) {
                        _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_username\n");
                        return null;
                    }
                    username_hdr = val;
                }
            }
        }

        if (self.require_bearer and (!saw_auth or !auth_ok)) {
            _ = sink.writeHttp(self.io, "401 Unauthorized", "text/plain; charset=utf-8", "WWW-Authenticate: Bearer", "unauthorized\n");
            return null;
        }

        return .{
            .method = method,
            .target = target,
            .content_len = content_len,
            .recipient_hdr = recipient_hdr,
            .username_hdr = username_hdr,
        };
    }

    fn handleStreamConnection(self: *ServeDaemon, stream: Io.net.Stream) bool {
        const req_buf = self.gpa.alloc(u8, MAX_SERVE_REQ_BYTES) catch return false;
        defer {
            caisson.wipe.slice(req_buf);
            self.gpa.free(req_buf);
        }
        const sink: ResponseSink = .{ .stream = stream };

        var read_scratch: [4096]u8 = undefined;
        defer caisson.wipe.array(read_scratch.len, &read_scratch);
        var r = stream.reader(self.io, &read_scratch);

        var total: usize = 0;
        var head_end: ?usize = null;

        while (total < req_buf.len) {
            const line = r.interface.takeDelimiterInclusive('\n') catch break;
            if (line.len > req_buf.len - total) {
                _ = sink.writeHttp(self.io, "413 Payload Too Large", "text/plain; charset=utf-8", null, "payload_too_large\n");
                return false;
            }
            @memcpy(req_buf[total..][0..line.len], line);
            total += line.len;
            if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) {
                head_end = total;
                break;
            }
        }

        const header_bytes = head_end orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_http_request\n");
            return false;
        };

        const parsed_hdr = self.parseRequestHeaders(req_buf[0..header_bytes], sink) orelse return false;

        if (parsed_hdr.content_len > 0) {
            if (parsed_hdr.content_len > req_buf.len - total) {
                _ = sink.writeHttp(self.io, "413 Payload Too Large", "text/plain; charset=utf-8", null, "payload_too_large\n");
                return false;
            }
            const body_dst = req_buf[total..][0..parsed_hdr.content_len];
            var body_read: usize = 0;
            while (body_read < parsed_hdr.content_len) {
                const n = r.interface.readSliceShort(body_dst[body_read..]) catch break;
                if (n == 0) break;
                body_read += n;
            }
            if (body_read < parsed_hdr.content_len) {
                _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "truncated_body\n");
                return false;
            }
            total += parsed_hdr.content_len;
        }

        return self.dispatchRequest(parsed_hdr, req_buf[header_bytes..total], sink, stream, null);
    }

    fn dispatchRequest(
        self: *ServeDaemon,
        hdr: ParsedRequestHead,
        body: []const u8,
        sink: ResponseSink,
        raw_stream: ?Io.net.Stream,
        raw_win_conn: ?*win_platform.WindowsControlPipeConn,
    ) bool {
        if (std.mem.eql(u8, hdr.target, "/healthz")) {
            if (!std.mem.eql(u8, hdr.method, "GET")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            self.handleHealthz(sink);
            return false;
        } else if (std.mem.eql(u8, hdr.target, "/v1/lease")) {
            if (!std.mem.eql(u8, hdr.method, "POST")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            self.handleLease(sink, body);
            return false;
        } else if (std.mem.eql(u8, hdr.target, "/v1/grant")) {
            if (!std.mem.eql(u8, hdr.method, "POST")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            return self.handleGrant(sink, hdr.recipient_hdr, hdr.username_hdr, body, raw_stream, raw_win_conn);
        } else if (std.mem.startsWith(u8, hdr.target, "/v1/tether?")) {
            if (!std.mem.eql(u8, hdr.method, "GET")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            const runner_query = hdr.target["/v1/tether?".len..];
            if (!std.mem.startsWith(u8, runner_query, "runner=")) {
                _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "missing_runner\n");
                return false;
            }
            const runner_id = runner_query["runner=".len..];
            if (raw_stream) |st| {
                return self.handleTetherStream(st, runner_id);
            }
            if (raw_win_conn) |conn| {
                return self.handleTetherPipe(conn, runner_id);
            }
            _ = sink.writeHttp(self.io, "501 Not Implemented", "text/plain; charset=utf-8", null, "tether_requires_stream\n");
            return false;
        } else if (std.mem.eql(u8, hdr.target, "/v1/revoke")) {
            if (!std.mem.eql(u8, hdr.method, "POST")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            self.handleRevoke(sink, body);
            return false;
        } else if (std.mem.eql(u8, hdr.target, "/v1/shutdown")) {
            if (!std.mem.eql(u8, hdr.method, "POST")) {
                _ = sink.writeHttp(self.io, "405 Method Not Allowed", "text/plain; charset=utf-8", null, "method_not_allowed\n");
                return false;
            }
            self.stop.store(true, .release);
            _ = sink.writeHttp(self.io, "200 OK", "text/plain; charset=utf-8", null, "status=shutting_down\n");
            return false;
        } else {
            _ = sink.writeHttp(self.io, "404 Not Found", "text/plain; charset=utf-8", null, "not_found\n");
            return false;
        }
    }

    fn handleHealthz(self: *ServeDaemon, sink: ResponseSink) void {
        const now = self.nowUnix();
        var buf: [256]u8 = undefined;
        var is_valid = false;
        var expires_at: u64 = 0;
        var active_leases: usize = 0;
        var cached_records: usize = 0;
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            is_valid = self.session.isValid(now);
            expires_at = self.session.expires_at;
            active_leases = self.leases.active_count;
            cached_records = self.vault.count();
        }
        if (!is_valid) {
            _ = sink.writeHttp(self.io, "503 Service Unavailable", "text/plain; charset=utf-8", null, "status=locked\n");
            return;
        }
        const msg = std.fmt.bufPrint(
            &buf,
            "status=ok\nsession_expires_at={d}\nactive_leases={d}\ncached_records={d}\n",
            .{ expires_at, active_leases, cached_records },
        ) catch return;
        _ = sink.writeHttp(self.io, "200 OK", "text/plain; charset=utf-8", null, msg);
    }

    fn isRunnerExternallyRevoked(self: *ServeDaemon, runner_id: []const u8, now_unix: u64) !bool {
        const rev_path = self.revocations_path orelse return false;
        const rev_raw = try Io.Dir.cwd().readFileAlloc(self.io, rev_path, self.gpa, .limited(store.MAX_REVOCATION_FILE_BYTES));
        defer self.gpa.free(rev_raw);
        var rev_store: caisson.revocation.RevocationStore = .{};
        try caisson.revocation.RevocationStore.decode(rev_raw, &rev_store);
        _ = rev_store.pruneExpired(now_unix);
        for (rev_store.runnersSlice()) |*rev_entry| {
            if (std.mem.eql(u8, rev_entry.slice(), runner_id)) {
                return true;
            }
        }
        return false;
    }

    fn reapFinishedTethers(self: *ServeDaemon) void {
        var to_join: [MAX_TETHERS]?std.Thread = @splat(null);
        var count: usize = 0;
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            for (&self.tethers) |*t| {
                if (t.done.load(.acquire) and t.thread != null) {
                    to_join[count] = t.thread;
                    t.thread = null;
                    t.done.store(false, .release);
                    count += 1;
                }
            }
        }
        for (to_join[0..count]) |th_opt| {
            if (th_opt) |th| th.join();
        }
    }

    fn tetherWaitLoop(self: *ServeDaemon, slot_idx: usize, stream: Io.net.Stream) void {
        defer stream.close(self.io);
        clearSocketReadTimeout(stream);
        var rbuf: [64]u8 = undefined;
        var r = stream.reader(self.io, &rbuf);
        var scratch: [32]u8 = undefined;
        while (!self.stop.load(.acquire)) {
            const n = r.interface.readSliceShort(&scratch) catch break;
            if (n == 0) break;
        }
        self.state_mutex.lockUncancelable(self.io);
        const t = &self.tethers[slot_idx];
        t.sock.clear(self.io);
        caisson.wipe.array(t.runner_id.len, &t.runner_id);
        t.runner_id_len = 0;
        t.expires_at = 0;
        t.active = false;
        t.done.store(true, .release);
        self.state_mutex.unlock(self.io);
    }

    fn handleTetherStream(self: *ServeDaemon, stream: Io.net.Stream, runner_id: []const u8) bool {
        const sink: ResponseSink = .{ .stream = stream };
        if (!caisson.lease.isValidIdent(runner_id, caisson.lease.MAX_RUNNER_ID_LEN)) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_runner\n");
            return false;
        }

        const now = self.nowUnix();
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "revocation_store_error\n");
            return false;
        };
        if (ext_revoked) {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "runner_revoked\n");
            return false;
        }

        self.reapFinishedTethers();

        var slot_idx: ?usize = null;
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            _ = self.session.expireIfNeeded(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id) or self.leases.revocation_saturated) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                for (&self.tethers, 0..) |*t, idx| {
                    if (!t.active and t.thread == null) {
                        slot_idx = idx;
                        t.active = true;
                        @memcpy(t.runner_id[0..runner_id.len], runner_id);
                        t.runner_id_len = @intCast(runner_id.len);
                        t.expires_at = self.session.expires_at;
                        t.done.store(false, .release);
                        t.sock.set(self.io, stream.socket.handle);
                        break;
                    }
                }
                if (slot_idx == null) {
                    err_status = "503 Service Unavailable";
                    err_body = "tether_table_full\n";
                }
            }
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return false;
        }

        const idx = slot_idx.?;
        // Write headers + initial tethered status line and keep socket open until revocation or expiry.
        var wbuf: [256]u8 = undefined;
        var w = stream.writer(self.io, &wbuf);
        w.interface.writeAll(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nstatus=tethered\n",
        ) catch {
            self.state_mutex.lockUncancelable(self.io);
            self.tethers[idx].sock.clear(self.io);
            self.tethers[idx].active = false;
            self.state_mutex.unlock(self.io);
            return false;
        };
        w.interface.flush() catch {
            self.state_mutex.lockUncancelable(self.io);
            self.tethers[idx].sock.clear(self.io);
            self.tethers[idx].active = false;
            self.state_mutex.unlock(self.io);
            return false;
        };

        const th = std.Thread.spawn(.{}, tetherWaitLoop, .{ self, idx, stream }) catch {
            self.state_mutex.lockUncancelable(self.io);
            self.tethers[idx].sock.clear(self.io);
            self.tethers[idx].active = false;
            self.state_mutex.unlock(self.io);
            return false;
        };
        self.state_mutex.lockUncancelable(self.io);
        self.tethers[idx].thread = th;
        self.state_mutex.unlock(self.io);
        return true;
    }

    fn tetherWaitPipeLoop(self: *ServeDaemon, slot_idx: usize, conn: *win_platform.WindowsControlPipeConn) void {
        conn.waitForClose(&self.stop);
        self.state_mutex.lockUncancelable(self.io);
        const t = &self.tethers[slot_idx];
        t.win_pipe_conn = null;
        caisson.wipe.array(t.runner_id.len, &t.runner_id);
        t.runner_id_len = 0;
        t.expires_at = 0;
        t.active = false;
        t.done.store(true, .release);
        self.state_mutex.unlock(self.io);
        conn.close();
        self.gpa.destroy(conn);
    }

    fn handleTetherPipe(self: *ServeDaemon, conn: *win_platform.WindowsControlPipeConn, runner_id: []const u8) bool {
        const sink: ResponseSink = .{ .win_pipe = conn };
        if (!caisson.lease.isValidIdent(runner_id, caisson.lease.MAX_RUNNER_ID_LEN)) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_runner\n");
            return false;
        }

        const now = self.nowUnix();
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "revocation_store_error\n");
            return false;
        };
        if (ext_revoked) {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "runner_revoked\n");
            return false;
        }

        self.reapFinishedTethers();

        var slot_idx: ?usize = null;
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);
            _ = self.session.expireIfNeeded(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id) or self.leases.revocation_saturated) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                for (&self.tethers, 0..) |*t, idx| {
                    if (!t.active and t.thread == null) {
                        slot_idx = idx;
                        t.active = true;
                        @memcpy(t.runner_id[0..runner_id.len], runner_id);
                        t.runner_id_len = @intCast(runner_id.len);
                        t.expires_at = self.session.expires_at;
                        t.done.store(false, .release);
                        t.win_pipe_conn = conn;
                        break;
                    }
                }
                if (slot_idx == null) {
                    err_status = "503 Service Unavailable";
                    err_body = "tether_table_full\n";
                }
            }
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return false;
        }

        const idx = slot_idx.?;
        if (!conn.writeAll(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nstatus=tethered\n",
        )) {
            self.state_mutex.lockUncancelable(self.io);
            self.tethers[idx].win_pipe_conn = null;
            self.tethers[idx].active = false;
            self.state_mutex.unlock(self.io);
            return false;
        }

        const th = std.Thread.spawn(.{}, tetherWaitPipeLoop, .{ self, idx, conn }) catch {
            self.state_mutex.lockUncancelable(self.io);
            self.tethers[idx].win_pipe_conn = null;
            self.tethers[idx].active = false;
            self.state_mutex.unlock(self.io);
            return false;
        };
        self.state_mutex.lockUncancelable(self.io);
        self.tethers[idx].thread = th;
        self.state_mutex.unlock(self.io);
        return true;
    }

    /// Custody-only `POST /v1/grant`: seals a single-runner `LeaseGrant` to the caller's
    /// ephemeral X-Wing public key (`X-Caisson-Recipient: age1pq1...`), clamping all TTLs
    /// to `<= session.expires_at`. For `signing_handle` entries, starts a per-runner ephemeral
    /// SSH signing listener inside `caisson serve` and returns only its endpoint path (zero
    /// private signing key bytes ever leave `caisson serve`).
    fn handleGrant(
        self: *ServeDaemon,
        sink: ResponseSink,
        recipient_hdr: ?[]const u8,
        username_hdr: ?[]const u8,
        body: []const u8,
        raw_stream: ?Io.net.Stream,
        raw_win_conn: ?*win_platform.WindowsControlPipeConn,
    ) bool {
        const now = self.nowUnix();
        const recip_str = recipient_hdr orelse {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "missing_recipient\n");
            return false;
        };
        const caller_recipient = caisson.bundle.Recipient.parse(recip_str) catch {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_recipient\n");
            return false;
        };
        if (caller_recipient != .mlkem768_x25519) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "unsupported_recipient\n");
            return false;
        }
        const req_user = username_hdr orelse "";

        const manifest = self.gpa.create(caisson.lease.Manifest) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return false;
        };
        manifest.* = .{};
        var manifest_transferred = false;
        defer if (!manifest_transferred) self.gpa.destroy(manifest);

        caisson.lease.Manifest.parse(body, manifest) catch {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_manifest\n");
            return false;
        };

        manifest.assertVaultSyncAllowed() catch {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "external_local_only_disallowed\n");
            return false;
        };

        if (manifest.entry_count == 0 or manifest.entry_count > caisson.grant.MAX_GRANT_ENTRIES) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_entry_count\n");
            return false;
        }

        var signing_count: usize = 0;
        var max_entry_ttl: u64 = 1;
        for (manifest.entrySlice()) |*entry| {
            if (entry.ttl_secs > max_entry_ttl) max_entry_ttl = entry.ttl_secs;
            switch (entry.kind) {
                .ephemeral_token, .brokered_origin => {
                    if (self.isBlockedEnvKeyFn(entry.envNameSlice())) {
                        _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "blocked_env_key\n");
                        return false;
                    }
                },
                .signing_handle => signing_count += 1,
                .external_local_only => unreachable,
            }
        }
        if (signing_count > caisson.ssh_agent.MAX_IDENTITIES) {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "too_many_signing_handles\n");
            return false;
        }

        const runner_id = manifest.runnerIdSlice();
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "revocation_store_error\n");
            return false;
        };
        if (ext_revoked) {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "runner_revoked\n");
            return false;
        }

        var pending_mints: [caisson.grant.MAX_GRANT_ENTRIES]?*PendingGitHubMint = @splat(null);
        var mints_transferred = false;
        defer if (!mints_transferred) {
            for (&pending_mints) |*pm_opt| {
                if (pm_opt.*) |pm| {
                    pm.deinit();
                    self.gpa.destroy(pm);
                    pm_opt.* = null;
                }
            }
        };
        var pending_mint_count: usize = 0;

        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        // Phase 1 (under lock): validate session/runner/records and extract any GitHub App PEMs for off-lock minting.
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id)) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                for (manifest.entrySlice(), 0..) |*entry, eidx| {
                    const rec = self.gpa.create(caisson.vault.Record) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "out_of_memory\n";
                        break;
                    };
                    rec.* = .{};
                    defer {
                        rec.deinit();
                        self.gpa.destroy(rec);
                    }
                    self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch |err| {
                        switch (err) {
                            error.RecordNotFound => {
                                err_status = "404 Not Found";
                                err_body = "record_not_found\n";
                            },
                            error.SessionExpired, error.SessionLocked => {
                                err_status = "503 Service Unavailable";
                                err_body = "session_locked\n";
                            },
                            else => {
                                err_status = "500 Internal Server Error";
                                err_body = "unseal_failed\n";
                            },
                        }
                        break;
                    };
                    const sec = rec.secret.slice();
                    if (entry.kind == .signing_handle) {
                        if (rec.kind != .ssh_key) {
                            err_status = "400 Bad Request";
                            err_body = "record_kind_mismatch\n";
                            break;
                        }
                        var seed_chk: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
                        defer seed_chk.deinit();
                        cmd_exec.parseSigningSeed(sec, &seed_chk) catch {
                            err_status = "400 Bad Request";
                            err_body = "invalid_signing_key\n";
                            break;
                        };
                    } else if (rec.kind == .ssh_key) {
                        err_status = "403 Forbidden";
                        err_body = "signing_key_custody_violation\n";
                        break;
                    } else if (isRsaPrivateKeyPem(sec)) {
                        // Custody invariant: raw RSA private key PEMs must never be exported in grants.
                        // Mint a short-lived GitHub App installation token instead if configured.
                        const cfg = parseGitHubAppRecordConfig(rec) catch {
                            err_status = "403 Forbidden";
                            err_body = "signing_key_custody_violation\n";
                            break;
                        };
                        const pm = self.gpa.create(PendingGitHubMint) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "out_of_memory\n";
                            break;
                        };
                        pm.* = .{
                            .entry_idx = eidx,
                            .pem_len = sec.len,
                            .cfg = cfg,
                        };
                        @memcpy(pm.pem.asMutSlice()[0..sec.len], sec);
                        pending_mints[eidx] = pm;
                        pending_mint_count += 1;
                    } else {
                        if (sec.len == 0 or sec.len > caisson.grant.MAX_SECRET_LEN or containsCtlOrLineBreak(sec)) {
                            err_status = "400 Bad Request";
                            err_body = "invalid_secret_value\n";
                            break;
                        }
                        const rec_user = rec.usernameSlice();
                        if (req_user.len > 0 and rec_user.len > 0 and !std.mem.eql(u8, rec_user, req_user)) {
                            err_status = "409 Conflict";
                            err_body = "username_mismatch\n";
                            break;
                        }
                    }
                }
            }
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return false;
        }

        // Offload grants requiring outbound GitHub App minting to a bounded worker thread
        // so the accept loop stays responsive for /healthz, /v1/revoke, and other grants,
        // and the 5s inbound connection watchdog does not abort an active upstream mint.
        if (pending_mint_count > 0) {
            var finished_threads: [MAX_MINT_WORKERS]?std.Thread = @splat(null);
            var finished_count: usize = 0;
            var free_slot: ?usize = null;
            {
                self.state_mutex.lockUncancelable(self.io);
                defer self.state_mutex.unlock(self.io);
                for (&self.mint_workers, 0..) |*mw, idx| {
                    if (mw.active and mw.done.load(.acquire)) {
                        finished_threads[finished_count] = mw.thread;
                        finished_count += 1;
                        mw.thread = null;
                        mw.active = false;
                        mw.done.store(false, .release);
                    }
                    if (!mw.active and mw.thread == null and free_slot == null) {
                        free_slot = idx;
                    }
                }
                if (free_slot) |idx| {
                    self.mint_workers[idx].active = true;
                    self.mint_workers[idx].done.store(false, .release);
                }
            }
            for (finished_threads[0..finished_count]) |th_opt| {
                if (th_opt) |th| th.join();
            }

            const slot_idx = free_slot orelse {
                _ = sink.writeHttp(self.io, "503 Service Unavailable", "text/plain; charset=utf-8", null, "mint_queue_full\n");
                return false;
            };

            const job = self.gpa.create(GrantMintJob) catch {
                self.state_mutex.lockUncancelable(self.io);
                self.mint_workers[slot_idx].active = false;
                self.state_mutex.unlock(self.io);
                _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
                return false;
            };
            job.* = .{
                .daemon = self,
                .slot_idx = slot_idx,
                .sink = sink,
                .raw_stream = raw_stream,
                .raw_win_conn = raw_win_conn,
                .caller_recipient = caller_recipient,
                .manifest = manifest,
                .signing_count = signing_count,
                .max_entry_ttl = max_entry_ttl,
                .pending_mints = pending_mints,
                .deadline_ms = monotonicMs(self.io) +| MINT_GRANT_DEADLINE_MS,
            };
            if (req_user.len > 0) {
                @memcpy(job.requested_username[0..req_user.len], req_user);
                job.requested_username_len = @intCast(req_user.len);
            }

            const th = std.Thread.spawn(.{}, runGrantMintWorker, .{job}) catch {
                self.gpa.destroy(job);
                self.state_mutex.lockUncancelable(self.io);
                self.mint_workers[slot_idx].active = false;
                self.state_mutex.unlock(self.io);
                _ = sink.writeHttp(self.io, "503 Service Unavailable", "text/plain; charset=utf-8", null, "mint_worker_spawn_failed\n");
                return false;
            };
            manifest_transferred = true;
            mints_transferred = true;
            self.state_mutex.lockUncancelable(self.io);
            self.mint_workers[slot_idx].thread = th;
            self.state_mutex.unlock(self.io);
            return true;
        }

        var empty_minted: [caisson.grant.MAX_GRANT_ENTRIES]?*caisson.github_app.InstallationTokenResponse = @splat(null);
        self.completeGrantPhase3(
            sink,
            caller_recipient,
            manifest,
            signing_count,
            max_entry_ttl,
            req_user,
            &empty_minted,
            false,
        );
        return false;
    }

    fn runGrantMintWorker(job: *GrantMintJob) void {
        const self = job.daemon;
        const slot_idx = job.slot_idx;
        const raw_stream = job.raw_stream;
        const raw_win_conn = job.raw_win_conn;
        defer {
            if (raw_stream) |st| st.close(self.io);
            if (builtin.os.tag == .windows) {
                if (raw_win_conn) |conn| {
                    conn.drainAndClose(250);
                    self.gpa.destroy(conn);
                }
            }
            job.deinit(self.gpa);
            self.gpa.destroy(job);
            self.mint_workers[slot_idx].done.store(true, .release);
        }

        var minted_tokens: [caisson.grant.MAX_GRANT_ENTRIES]?*caisson.github_app.InstallationTokenResponse = @splat(null);
        defer for (&minted_tokens) |*mt_opt| {
            if (mt_opt.*) |mt| {
                mt.deinit();
                self.gpa.destroy(mt);
                mt_opt.* = null;
            }
        };

        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        // Phase 2 (off-lock, on worker thread): sign RS256 App JWT and mint short-lived installation token(s),
        // bounded by the grant's total mint deadline.
        const minter_fn = self.github_token_minter;
        for (job.pending_mints[0..job.manifest.entry_count], 0..) |pm_opt, eidx| {
            const pm = pm_opt orelse continue;
            if (self.stop.load(.acquire)) {
                err_status = "503 Service Unavailable";
                err_body = "daemon_shutting_down\n";
                break;
            }
            const rem_ms = job.deadline_ms -| monotonicMs(self.io);
            if (rem_ms == 0) {
                err_status = "504 Gateway Timeout";
                err_body = "github_app_mint_timeout\n";
                break;
            }

            const rsa_key = self.gpa.create(caisson.github_app.RsaPrivateKey) catch {
                err_status = "500 Internal Server Error";
                err_body = "out_of_memory\n";
                break;
            };
            rsa_key.* = .{};
            defer {
                rsa_key.deinit();
                self.gpa.destroy(rsa_key);
            }
            caisson.github_app.parsePem(pm.pem.asSlice()[0..pm.pem_len], rsa_key) catch {
                err_status = "400 Bad Request";
                err_body = "invalid_github_app_key\n";
                break;
            };

            const sign_now = self.nowUnix();
            var jwt_buf: [caisson.github_app.MAX_JWT_LEN]u8 = undefined;
            defer caisson.wipe.array(jwt_buf.len, &jwt_buf);
            const iat_unix = sign_now -| 60;
            const exp_unix = sign_now +| 300;
            const app_jwt = caisson.github_app.mintAppJwt(
                rsa_key,
                pm.cfg.appIdSlice(),
                iat_unix,
                exp_unix,
                &jwt_buf,
            ) catch {
                err_status = "500 Internal Server Error";
                err_body = "github_app_jwt_failed\n";
                break;
            };

            var req_json_buf: [4096]u8 = undefined;
            const req_json = caisson.github_app.formatInstallationTokenRequestJson(
                &pm.cfg.req,
                &req_json_buf,
            ) catch {
                err_status = "400 Bad Request";
                err_body = "invalid_github_app_request\n";
                break;
            };

            const tok = self.gpa.create(caisson.github_app.InstallationTokenResponse) catch {
                err_status = "500 Internal Server Error";
                err_body = "out_of_memory\n";
                break;
            };
            tok.* = .{};
            minted_tokens[eidx] = tok;

            const call_rem_ms = job.deadline_ms -| monotonicMs(self.io);
            if (call_rem_ms == 0) {
                err_status = "504 Gateway Timeout";
                err_body = "github_app_mint_timeout\n";
                break;
            }
            const call_timeout_u32: u32 = @intCast(@min(call_rem_ms, std.math.maxInt(u32)));

            minter_fn(
                self.gpa,
                self.io,
                pm.cfg.apiHostSlice(),
                pm.cfg.api_port,
                pm.cfg.installationIdSlice(),
                app_jwt,
                req_json,
                call_timeout_u32,
                tok,
            ) catch |err| {
                if (err == error.HttpsDisabled) {
                    err_status = "503 Service Unavailable";
                    err_body = "https_disabled\n";
                } else {
                    err_status = "502 Bad Gateway";
                    err_body = "github_app_mint_failed\n";
                }
                break;
            };

            const after_mint_now = self.nowUnix();
            const minted_val = tok.token.slice();
            if (minted_val.len == 0 or
                minted_val.len > caisson.grant.MAX_SECRET_LEN or
                containsCtlOrLineBreak(minted_val) or
                tok.expires_at_unix <= after_mint_now)
            {
                err_status = "502 Bad Gateway";
                err_body = "invalid_minted_token\n";
                break;
            }
        }

        if (err_status) |st| {
            _ = job.sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return;
        }

        self.completeGrantPhase3(
            job.sink,
            job.caller_recipient,
            job.manifest,
            job.signing_count,
            job.max_entry_ttl,
            job.requestedUsernameSlice(),
            &minted_tokens,
            true,
        );
    }

    fn completeGrantPhase3(
        self: *ServeDaemon,
        sink: ResponseSink,
        caller_recipient: caisson.bundle.Recipient,
        manifest: *const caisson.lease.Manifest,
        signing_count: usize,
        max_entry_ttl: u64,
        req_user: []const u8,
        minted_tokens: *const [caisson.grant.MAX_GRANT_ENTRIES]?*caisson.github_app.InstallationTokenResponse,
        recheck_external_revocation: bool,
    ) void {
        const runner_id = manifest.runnerIdSlice();

        if (recheck_external_revocation) {
            const recheck_now = self.nowUnix();
            const ext_revoked = self.isRunnerExternallyRevoked(runner_id, recheck_now) catch {
                _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "revocation_store_error\n");
                return;
            };
            if (ext_revoked) {
                _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "runner_revoked\n");
                return;
            }
        }

        const grant = self.gpa.create(caisson.grant.LeaseGrant) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return;
        };
        grant.* = .{};
        defer {
            grant.deinit();
            self.gpa.destroy(grant);
        }

        const plain_scratch = self.gpa.alloc(u8, caisson.grant.MAX_PLAIN_GRANT_BYTES) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return;
        };
        defer {
            caisson.wipe.slice(plain_scratch);
            self.gpa.free(plain_scratch);
        }

        const sealed_buf = self.gpa.alloc(u8, caisson.grant.MAX_SEALED_GRANT_BYTES) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return;
        };
        defer {
            caisson.wipe.slice(sealed_buf);
            self.gpa.free(sealed_buf);
        }

        var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
        defer fk.deinit();
        var nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
        defer caisson.wipe.array(nonce.len, &nonce);
        var enc_seed: caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = .empty;
        defer enc_seed.deinit();
        self.io.randomSecure(fk.asMutSlice()) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "entropy_failed\n");
            return;
        };
        self.io.randomSecure(&nonce) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "entropy_failed\n");
            return;
        };
        self.io.randomSecure(enc_seed.asMutSlice()) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "entropy_failed\n");
            return;
        };
        var sealed_len: usize = 0;

        var pending_agent: ?*caisson.ssh_agent.AgentStore = null;
        var pending_listener: ?*cmd_exec.SshAgentListener = null;
        var signer_committed = false;
        var committed_signer_idx: ?usize = null;
        var committed_signer_listener: ?*cmd_exec.SshAgentListener = null;
        var issued_ids: [caisson.grant.MAX_GRANT_ENTRIES][caisson.lease.LEASE_ID_LEN]u8 = @splat(@splat(0));
        var issued_count: usize = 0;
        defer for (&issued_ids) |*id| caisson.wipe.array(id.len, id);
        defer {
            if (!signer_committed) {
                if (pending_listener) |l| l.stopAndDestroy();
                if (pending_agent) |a| {
                    a.deinit();
                    self.gpa.destroy(a);
                }
            }
        }

        var resp_user_buf: [caisson.vault.MAX_USERNAME_LEN]u8 = @splat(0);
        var resp_user_len: usize = 0;
        defer caisson.wipe.array(resp_user_buf.len, &resp_user_buf);

        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        // Phase 3 (under lock): refresh clock, re-verify session/runner, issue leases, and seal the X-Wing LeaseGrant.
        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            const commit_now = self.nowUnix();
            _ = self.session.expireIfNeeded(commit_now);
            _ = self.leases.pruneExpired(commit_now);
            if (!self.session.isValid(commit_now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id)) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                const grant_ttl = @min(max_entry_ttl, caisson.grant.MAX_GRANT_TTL_SECS);
                grant.init(&self.session.session_id, runner_id, commit_now, grant_ttl, self.session.expires_at) catch {
                    err_status = "503 Service Unavailable";
                    err_body = "session_locked\n";
                };

                var free_signer_idx: ?usize = null;
                if (err_status == null and signing_count > 0) {
                    for (&self.signers, 0..) |*s, idx| {
                        if (!s.active) {
                            free_signer_idx = idx;
                            break;
                        }
                    }
                    if (free_signer_idx == null) {
                        err_status = "503 Service Unavailable";
                        err_body = "signer_table_full\n";
                    }
                }

                if (err_status == null and signing_count > 0) {
                    if (self.gpa.create(caisson.ssh_agent.AgentStore)) |agent| {
                        agent.* = .{};
                        pending_agent = agent;
                    } else |_| {
                        err_status = "500 Internal Server Error";
                        err_body = "out_of_memory\n";
                    }
                }

                if (err_status == null) {
                    var pending_key_blobs: [caisson.ssh_agent.MAX_IDENTITIES][caisson.ssh_agent.ED25519_PUBKEY_BLOB_LEN]u8 = @splat(@splat(0));
                    var pending_key_count: usize = 0;
                    var pending_key_refs: [caisson.ssh_agent.MAX_IDENTITIES]SigningKeyRef = @splat(.{});
                    defer {
                        for (&pending_key_blobs) |*b| caisson.wipe.array(b.len, b);
                        for (&pending_key_refs) |*r| r.clear();
                    }

                    var committed = false;
                    defer {
                        if (!committed) {
                            for (issued_ids[0..issued_count]) |*id| {
                                _ = self.leases.revokeLease(id);
                            }
                            issued_count = 0;
                        }
                    }

                    // Populate signing handles first so we know the listener endpoint before building GrantEntries.
                    if (pending_agent) |agent| {
                        for (manifest.entrySlice()) |*entry| {
                            if (entry.kind != .signing_handle) continue;
                            const rec = self.gpa.create(caisson.vault.Record) catch {
                                err_status = "500 Internal Server Error";
                                err_body = "out_of_memory\n";
                                break;
                            };
                            rec.* = .{};
                            defer {
                                rec.deinit();
                                self.gpa.destroy(rec);
                            }
                            self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, commit_now, rec) catch {
                                err_status = "503 Service Unavailable";
                                err_body = "session_locked\n";
                                break;
                            };
                            var seed: caisson.wipe.Secret(caisson.ssh_agent.ED25519_SEED_LEN) = .empty;
                            defer seed.deinit();
                            cmd_exec.parseSigningSeed(rec.secret.slice(), &seed) catch {
                                err_status = "400 Bad Request";
                                err_body = "invalid_signing_key\n";
                                break;
                            };
                            const entry_exp = @min(commit_now +| entry.ttl_secs, grant.expires_at);
                            const entry_ttl = if (entry_exp > commit_now) entry_exp - commit_now else 1;
                            const pub_blob = agent.addEd25519Key(&seed, entry.handleNameSlice(), commit_now, entry_ttl) catch {
                                err_status = "500 Internal Server Error";
                                err_body = "signing_key_load_failed\n";
                                break;
                            };
                            pending_key_blobs[pending_key_count] = pub_blob;
                            pending_key_count += 1;
                        }
                        if (err_status == null) {
                            var empty_env: std.process.Environ.Map = .init(self.gpa);
                            defer empty_env.deinit();
                            if (cmd_exec.SshAgentListener.start(self.gpa, self.io, &empty_env, agent)) |listener| {
                                pending_listener = listener;
                            } else |_| {
                                err_status = "500 Internal Server Error";
                                err_body = "signing_listener_failed\n";
                            }
                        }
                    }

                    if (err_status == null) {
                        var signing_idx: usize = 0;
                        const max_grant_ttl = if (grant.expires_at > commit_now) grant.expires_at - commit_now else 1;
                        for (manifest.entrySlice(), 0..) |*entry, eidx| {
                            var clamped_entry = entry.*;
                            clamped_entry.ttl_secs = @min(entry.ttl_secs, max_grant_ttl);
                            if (minted_tokens[eidx]) |mt| {
                                if (mt.expires_at_unix <= commit_now) {
                                    err_status = "502 Bad Gateway";
                                    err_body = "invalid_minted_token\n";
                                    break;
                                }
                                const tok_rem = mt.expires_at_unix - commit_now;
                                clamped_entry.ttl_secs = @min(clamped_entry.ttl_secs, tok_rem);
                            }

                            var lease_id: [caisson.lease.LEASE_ID_LEN]u8 = undefined;
                            defer caisson.wipe.array(lease_id.len, &lease_id);
                            self.io.randomSecure(&lease_id) catch {
                                err_status = "500 Internal Server Error";
                                err_body = "entropy_failed\n";
                                break;
                            };

                            var ph_ent: [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = undefined;
                            defer caisson.wipe.array(ph_ent.len, &ph_ent);
                            var ent_ptr: ?*const [caisson.lease.PLACEHOLDER_ENTROPY_LEN]u8 = null;
                            if (entry.kind == .brokered_origin) {
                                self.io.randomSecure(&ph_ent) catch {
                                    err_status = "500 Internal Server Error";
                                    err_body = "entropy_failed\n";
                                    break;
                                };
                                ent_ptr = &ph_ent;
                            }

                            var info = self.leases.issueLease(runner_id, &clamped_entry, &lease_id, ent_ptr, commit_now) catch |err| {
                                err_status = switch (err) {
                                    error.StoreFull => "503 Service Unavailable",
                                    error.RunnerRevoked, error.RevocationStoreFull => "403 Forbidden",
                                    else => "400 Bad Request",
                                };
                                err_body = "lease_issue_failed\n";
                                break;
                            };
                            defer info.deinit();

                            issued_ids[issued_count] = lease_id;
                            issued_count += 1;

                            const entry_exp = @min(info.expires_at, grant.expires_at);

                            if (entry.kind == .signing_handle) {
                                pending_key_refs[signing_idx] = .{
                                    .active = true,
                                    .lease_id = lease_id,
                                    .key_blob = pending_key_blobs[signing_idx],
                                };
                                signing_idx += 1;

                                const ep = pending_listener.?.authSockValue();
                                var ge = caisson.grant.GrantEntry.initSigningHandle(
                                    &lease_id,
                                    entry.itemNameSlice(),
                                    entry.handleNameSlice(),
                                    ep,
                                    entry_exp,
                                ) catch {
                                    err_status = "500 Internal Server Error";
                                    err_body = "grant_entry_failed\n";
                                    break;
                                };
                                defer ge.deinit();
                                grant.addEntry(&ge) catch {
                                    err_status = "400 Bad Request";
                                    err_body = "grant_entry_failed\n";
                                    break;
                                };
                            } else {
                                var static_rec: ?*caisson.vault.Record = null;
                                defer if (static_rec) |r| {
                                    r.deinit();
                                    self.gpa.destroy(r);
                                };
                                var secret_val: []const u8 = "";
                                if (minted_tokens[eidx]) |mt| {
                                    secret_val = mt.token.slice();
                                    if (manifest.entry_count == 1) {
                                        const gh_user = "x-access-token";
                                        @memcpy(resp_user_buf[0..gh_user.len], gh_user);
                                        resp_user_len = gh_user.len;
                                    }
                                } else {
                                    const rec = self.gpa.create(caisson.vault.Record) catch {
                                        err_status = "500 Internal Server Error";
                                        err_body = "out_of_memory\n";
                                        break;
                                    };
                                    rec.* = .{};
                                    static_rec = rec;
                                    self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, commit_now, rec) catch {
                                        err_status = "503 Service Unavailable";
                                        err_body = "session_locked\n";
                                        break;
                                    };
                                    const rec_user = rec.usernameSlice();
                                    if (req_user.len > 0 and rec_user.len > 0 and !std.mem.eql(u8, rec_user, req_user)) {
                                        err_status = "409 Conflict";
                                        err_body = "username_mismatch\n";
                                        break;
                                    }
                                    if (manifest.entry_count == 1 and rec_user.len > 0 and !containsCtlOrLineBreak(rec_user)) {
                                        @memcpy(resp_user_buf[0..rec_user.len], rec_user);
                                        resp_user_len = rec_user.len;
                                    }
                                    secret_val = rec.secret.slice();
                                }

                                var ge = switch (entry.kind) {
                                    .ephemeral_token => caisson.grant.GrantEntry.initEphemeralToken(
                                        &lease_id,
                                        entry.itemNameSlice(),
                                        entry.envNameSlice(),
                                        secret_val,
                                        entry_exp,
                                    ) catch {
                                        err_status = "400 Bad Request";
                                        err_body = "grant_entry_failed\n";
                                        break;
                                    },
                                    .brokered_origin => caisson.grant.GrantEntry.initBrokeredOrigin(
                                        &lease_id,
                                        entry.itemNameSlice(),
                                        entry.envNameSlice(),
                                        entry.originSlice(),
                                        &info.placeholder,
                                        secret_val,
                                        entry_exp,
                                    ) catch {
                                        err_status = "400 Bad Request";
                                        err_body = "grant_entry_failed\n";
                                        break;
                                    },
                                    else => unreachable,
                                };
                                defer ge.deinit();
                                grant.addEntry(&ge) catch {
                                    err_status = "400 Bad Request";
                                    err_body = "grant_entry_failed\n";
                                    break;
                                };
                            }
                        }
                    }

                    if (err_status == null) {
                        if (grant.sealDeterministic(
                            caller_recipient,
                            &fk,
                            &nonce,
                            &enc_seed,
                            plain_scratch,
                            sealed_buf,
                        )) |sealed| {
                            sealed_len = sealed.len;
                        } else |_| {
                            err_status = "500 Internal Server Error";
                            err_body = "seal_failed\n";
                        }
                    }

                    if (err_status == null) {
                        if (free_signer_idx) |sidx| {
                            var slot = &self.signers[sidx];
                            slot.active = true;
                            @memcpy(slot.runner_id[0..runner_id.len], runner_id);
                            slot.runner_id_len = @intCast(runner_id.len);
                            slot.expires_at = grant.expires_at;
                            slot.agent = pending_agent;
                            slot.listener = pending_listener;
                            slot.keys = pending_key_refs;
                            slot.key_count = pending_key_count;
                            committed_signer_idx = sidx;
                            committed_signer_listener = pending_listener;
                            signer_committed = true;
                        }
                        committed = true;
                    }
                }
            }
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return;
        }

        var extra_hdr_buf: [caisson.vault.MAX_USERNAME_LEN + 64]u8 = undefined;
        defer caisson.wipe.array(extra_hdr_buf.len, &extra_hdr_buf);
        const extra_hdr: []const u8 = if (resp_user_len > 0)
            std.fmt.bufPrint(&extra_hdr_buf, "Cache-Control: no-store\r\nX-Caisson-Username: {s}", .{resp_user_buf[0..resp_user_len]}) catch "Cache-Control: no-store"
        else
            "Cache-Control: no-store";

        if (!sink.writeHttp(self.io, "200 OK", "application/octet-stream", extra_hdr, sealed_buf[0..sealed_len])) {
            // Client disconnected before receiving the sealed grant: roll back this request's leases and signer slot.
            var rollback_detached: [1]DetachedSigner = undefined;
            var rollback_count: usize = 0;
            {
                self.state_mutex.lockUncancelable(self.io);
                defer self.state_mutex.unlock(self.io);
                for (issued_ids[0..issued_count]) |*id| {
                    _ = self.leases.revokeLease(id);
                }
                if (committed_signer_idx) |sidx| {
                    const slot = &self.signers[sidx];
                    if (slot.active and slot.listener == committed_signer_listener) {
                        if (slot.detach()) |d| {
                            rollback_detached[0] = d;
                            rollback_count = 1;
                        }
                    }
                }
            }
            if (rollback_count > 0) {
                destroyDetachedSigners(self.gpa, rollback_detached[0..rollback_count]);
            }
        }
    }
    fn handleLease(self: *ServeDaemon, sink: ResponseSink, body: []const u8) void {
        const now = self.nowUnix();

        const manifest = self.gpa.create(caisson.lease.Manifest) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return;
        };
        manifest.* = .{};
        defer self.gpa.destroy(manifest);

        caisson.lease.Manifest.parse(body, manifest) catch {
            _ = sink.writeHttp(self.io, "400 Bad Request", "text/plain; charset=utf-8", null, "invalid_manifest\n");
            return;
        };

        manifest.assertVaultSyncAllowed() catch {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "external_local_only_disallowed\n");
            return;
        };

        // Fail closed on lease kinds that require sealed grants (`POST /v1/grant`).
        for (manifest.entrySlice()) |*entry| {
            switch (entry.kind) {
                .ephemeral_token => {
                    if (self.isBlockedEnvKeyFn(entry.envNameSlice())) {
                        _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "blocked_env_key\n");
                        return;
                    }
                },
                .brokered_origin, .signing_handle => {
                    _ = sink.writeHttp(self.io, "501 Not Implemented", "text/plain; charset=utf-8", null, "unsupported_lease_kind\n");
                    return;
                },
                .external_local_only => unreachable,
            }
        }

        const runner_id = manifest.runnerIdSlice();
        const ext_revoked = self.isRunnerExternallyRevoked(runner_id, now) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "revocation_store_error\n");
            return;
        };
        if (ext_revoked) {
            _ = sink.writeHttp(self.io, "403 Forbidden", "text/plain; charset=utf-8", null, "runner_revoked\n");
            return;
        }

        const resp_buf = self.gpa.alloc(u8, MAX_SERVE_RESP_BYTES) catch {
            _ = sink.writeHttp(self.io, "500 Internal Server Error", "text/plain; charset=utf-8", null, "out_of_memory\n");
            return;
        };
        defer {
            caisson.wipe.slice(resp_buf);
            self.gpa.free(resp_buf);
        }

        var fbs = Io.Writer.fixed(resp_buf);
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            _ = self.session.expireIfNeeded(now);
            _ = self.leases.pruneExpired(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (self.leases.isRunnerRevoked(runner_id)) {
                err_status = "403 Forbidden";
                err_body = "runner_revoked\n";
            } else {
                for (manifest.entrySlice()) |*entry| {
                    const rec = self.gpa.create(caisson.vault.Record) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "out_of_memory\n";
                        break;
                    };
                    rec.* = .{};
                    defer {
                        rec.deinit();
                        self.gpa.destroy(rec);
                    }
                    self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch |err| {
                        switch (err) {
                            error.RecordNotFound => {
                                err_status = "404 Not Found";
                                err_body = "record_not_found\n";
                            },
                            error.SessionExpired, error.SessionLocked => {
                                err_status = "503 Service Unavailable";
                                err_body = "session_locked\n";
                            },
                            else => {
                                err_status = "500 Internal Server Error";
                                err_body = "unseal_failed\n";
                            },
                        }
                        break;
                    };
                    if (rec.kind == .ssh_key or isRsaPrivateKeyPem(rec.secret.slice())) {
                        err_status = "403 Forbidden";
                        err_body = "signing_key_custody_violation\n";
                        break;
                    }
                    const sec = rec.secret.slice();
                    if (sec.len == 0 or containsCtlOrLineBreak(sec)) {
                        err_status = "400 Bad Request";
                        err_body = "invalid_secret_value\n";
                        break;
                    }
                }

                if (err_status == null) {
                    var issued_ids: [caisson.lease.MAX_MANIFEST_ENTRIES][caisson.lease.LEASE_ID_LEN]u8 = @splat(@splat(0));
                    var issued_count: usize = 0;
                    var committed = false;
                    defer {
                        if (!committed) {
                            for (issued_ids[0..issued_count]) |*id| {
                                _ = self.leases.revokeLease(id);
                            }
                        }
                        for (&issued_ids) |*id| caisson.wipe.array(id.len, id);
                    }

                    for (manifest.entrySlice()) |*entry| {
                        var lease_id: [caisson.lease.LEASE_ID_LEN]u8 = undefined;
                        defer caisson.wipe.array(lease_id.len, &lease_id);
                        self.io.randomSecure(&lease_id) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "entropy_failed\n";
                            break;
                        };

                        var info = self.leases.issueLease(runner_id, entry, &lease_id, null, now) catch |err| {
                            err_status = switch (err) {
                                error.StoreFull => "503 Service Unavailable",
                                error.RunnerRevoked, error.RevocationStoreFull => "403 Forbidden",
                                else => "400 Bad Request",
                            };
                            err_body = "lease_issue_failed\n";
                            break;
                        };
                        defer info.deinit();

                        issued_ids[issued_count] = lease_id;
                        issued_count += 1;

                        const rec = self.gpa.create(caisson.vault.Record) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "out_of_memory\n";
                            break;
                        };
                        rec.* = .{};
                        defer {
                            rec.deinit();
                            self.gpa.destroy(rec);
                        }
                        self.vault.unsealByTitle(entry.itemNameSlice(), &self.session, now, rec) catch {
                            err_status = "503 Service Unavailable";
                            err_body = "session_locked\n";
                            break;
                        };

                        const id_hex = std.fmt.bytesToHex(lease_id, .lower);
                        fbs.print(
                            "lease kind=ephemeral_token id={s} item={s} env={s} expires_at={d} value={s}\n",
                            .{ id_hex, info.itemNameSlice(), info.envNameSlice(), info.expires_at, rec.secret.slice() },
                        ) catch {
                            err_status = "500 Internal Server Error";
                            err_body = "response_too_large\n";
                            break;
                        };
                    }

                    if (err_status == null) {
                        committed = true;
                    }
                }
            }
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return;
        }
        _ = sink.writeHttp(self.io, "200 OK", "text/plain; charset=utf-8", null, resp_buf[0..fbs.end]);
    }

    fn handleRevoke(self: *ServeDaemon, sink: ResponseSink, body: []const u8) void {
        const now = self.nowUnix();
        const trimmed = std.mem.trim(u8, body, " \t\r\n");
        var resp_buf: [64]u8 = undefined;
        var err_status: ?[]const u8 = null;
        var err_body: []const u8 = "";
        var ok_len: usize = 0;

        var detached: [MAX_RUNNER_SIGNERS]DetachedSigner = undefined;
        var detached_count: usize = 0;

        {
            self.state_mutex.lockUncancelable(self.io);
            defer self.state_mutex.unlock(self.io);

            _ = self.session.expireIfNeeded(now);
            if (!self.session.isValid(now)) {
                err_status = "503 Service Unavailable";
                err_body = "session_locked\n";
            } else if (std.mem.startsWith(u8, trimmed, "runner=")) {
                const runner_id = trimmed["runner=".len..];
                if (self.leases.revokeRunner(runner_id)) |count| {
                    self.disconnectTethersLocked(runner_id);
                    detached_count = self.detachSignersLocked(runner_id, null, &detached);
                    const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{count}) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "format_error\n";
                        return;
                    };
                    ok_len = msg.len;
                } else |err| switch (err) {
                    error.RevocationStoreFull => {
                        self.disconnectTethersLocked(runner_id);
                        detached_count = self.detachSignersLocked(runner_id, null, &detached);
                        err_status = "503 Service Unavailable";
                        err_body = "revocation_store_full\n";
                    },
                    else => {
                        err_status = "400 Bad Request";
                        err_body = "invalid_runner\n";
                    },
                }
            } else if (std.mem.startsWith(u8, trimmed, "lease=")) {
                const hex = trimmed["lease=".len..];
                if (store.parseHexFixed(caisson.lease.LEASE_ID_LEN, hex)) |lease_id| {
                    const removed: usize = if (self.leases.revokeLease(&lease_id)) 1 else 0;
                    for (&self.signers) |*slot| {
                        if (slot.revokeLeaseKey(&lease_id)) {
                            if (slot.key_count == 0) {
                                if (slot.detach()) |d| {
                                    detached[detached_count] = d;
                                    detached_count += 1;
                                }
                            }
                            break;
                        }
                    }
                    const msg = std.fmt.bufPrint(&resp_buf, "revoked={d}\n", .{removed}) catch {
                        err_status = "500 Internal Server Error";
                        err_body = "format_error\n";
                        return;
                    };
                    ok_len = msg.len;
                } else |_| {
                    err_status = "400 Bad Request";
                    err_body = "invalid_lease_id\n";
                }
            } else {
                err_status = "400 Bad Request";
                err_body = "expected_runner_or_lease\n";
            }
        }

        if (detached_count > 0) {
            destroyDetachedSigners(self.gpa, detached[0..detached_count]);
        }

        if (err_status) |st| {
            _ = sink.writeHttp(self.io, st, "text/plain; charset=utf-8", null, err_body);
            return;
        }
        _ = sink.writeHttp(self.io, "200 OK", "text/plain; charset=utf-8", null, resp_buf[0..ok_len]);
    }
};

/// CLI entry point for `caisson serve`.
pub fn runServeCommand(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    isBlockedEnvKeyFn: *const fn ([]const u8) bool,
    stdout: *Io.Writer,
) !void {
    const parsed = try parseServeArgs(args);
    const daemon = try ServeDaemon.start(gpa, io, env_map, parsed, isBlockedEnvKeyFn);
    defer daemon.stopAndDestroy();

    switch (daemon.transport) {
        .tcp_loopback => try stdout.print(
            "caisson serve listening on {d}.{d}.{d}.{d}:{d} (session_expires_at={d}, token_file={s})\n",
            .{
                daemon.bind_ipv4[0],
                daemon.bind_ipv4[1],
                daemon.bind_ipv4[2],
                daemon.bind_ipv4[3],
                daemon.port,
                daemon.session.expires_at,
                parsed.token_file orelse "",
            },
        ),
        .unix_socket => try stdout.print(
            "caisson serve listening on unix://{s} (session_expires_at={d})\n",
            .{ daemon.unix_sock_path orelse "", daemon.session.expires_at },
        ),
        .named_pipe => try stdout.print(
            "caisson serve listening on {s} (session_expires_at={d})\n",
            .{ daemon.win_pipe_name orelse "", daemon.session.expires_at },
        ),
    }
    try stdout.flush();
    try daemon.wait();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn testIsBlockedEnvKey(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "LD_PRELOAD") or std.ascii.eqlIgnoreCase(key, "PATH");
}

fn sendRawStreamHttp(gpa: std.mem.Allocator, io: Io, stream: Io.net.Stream, raw_req: []const u8) ![]u8 {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(raw_req);
    try w.interface.flush();

    var rbuf: [4096]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var chunk: [2048]u8 = undefined;
    while (true) {
        const n = r.interface.readSliceShort(&chunk) catch break;
        if (n == 0) break;
        try out.appendSlice(gpa, chunk[0..n]);
        if (out.items.len > 256 * 1024) return error.ResponseTooLarge;
    }
    return try out.toOwnedSlice(gpa);
}

fn sendRawLoopbackHttp(
    gpa: std.mem.Allocator,
    io: Io,
    port: u16,
    raw_req: []const u8,
) ![]u8 {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    return sendRawStreamHttp(gpa, io, stream, raw_req);
}

fn sendRawUnixHttp(
    gpa: std.mem.Allocator,
    io: Io,
    sock_path: []const u8,
    raw_req: []const u8,
) ![]u8 {
    const ua = try Io.net.UnixAddress.init(sock_path);
    const stream = try ua.connect(io);
    defer stream.close(io);
    return sendRawStreamHttp(gpa, io, stream, raw_req);
}

test "parseLoopbackBind accepts 127.0.0.0/8 with ephemeral port 0 and rejects non-loopback" {
    const ok0 = try parseLoopbackBind("127.0.0.1:0");
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &ok0.ipv4);
    try std.testing.expectEqual(@as(u16, 0), ok0.port);

    const ok1 = try parseLoopbackBind("127.1.2.3:8443");
    try std.testing.expectEqualSlices(u8, &.{ 127, 1, 2, 3 }, &ok1.ipv4);
    try std.testing.expectEqual(@as(u16, 8443), ok1.port);

    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("0.0.0.0:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("10.0.0.1:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("localhost:8080"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("127.0.0.1"));
    try std.testing.expectError(error.NonLoopbackBind, parseLoopbackBind("[::1]:8080"));
}

test "parseServeArgs defaults to OS-ACL transport, enforces token-file on TCP bind, and validates TTL bounds" {
    // Default transport requires only --dir (no --token-file needed for OS-ACL local socket/pipe).
    const def = try parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v" });
    try std.testing.expectEqual(defaultTransport(), def.transport);
    try std.testing.expect(def.token_file == null);

    // Explicit --socket without --token-file succeeds.
    const sock = try parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--socket", "/tmp/caisson.sock" });
    try std.testing.expectEqual(ControlTransport.unix_socket, sock.transport);
    try std.testing.expectEqualStrings("/tmp/caisson.sock", sock.socket_path.?);

    // Explicit --bind without --token-file fails closed.
    try std.testing.expectError(
        error.MissingTokenFile,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--bind", "127.0.0.1:9000" }),
    );

    // Conflicting transports fail closed.
    try std.testing.expectError(
        error.ConflictingTransport,
        parseServeArgs(&.{
            "caisson",
            "serve",
            "--dir",
            "/tmp/v",
            "--socket",
            "/tmp/a.sock",
            "--bind",
            "127.0.0.1:9000",
            "--token-file",
            "/tmp/tok",
        }),
    );

    const parsed = try parseServeArgs(&.{
        "caisson",
        "serve",
        "--dir",
        "/tmp/v",
        "--token-file",
        "/tmp/v/token",
        "-k",
        "/tmp/id.csk1",
        "--passphrase-env",
        "CAISSON_PASS",
        "--bind",
        "127.0.0.1:9000",
        "--ttl",
        "600",
    });
    try std.testing.expectEqual(ControlTransport.tcp_loopback, parsed.transport);
    try std.testing.expectEqualStrings("/tmp/v", parsed.vault_dir);
    try std.testing.expectEqualStrings("/tmp/v/token", parsed.token_file.?);
    try std.testing.expectEqualStrings("/tmp/id.csk1", parsed.identity_path.?);
    try std.testing.expectEqualStrings("CAISSON_PASS", parsed.passphrase_env.?);
    try std.testing.expectEqual(@as(u16, 9000), parsed.bind.port);
    try std.testing.expectEqual(@as(u64, 600), parsed.ttl_secs);

    try std.testing.expectError(
        error.InvalidSessionTtl,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--ttl", "0" }),
    );
    try std.testing.expectError(
        error.InvalidSessionTtl,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--ttl", "999999" }),
    );
    try std.testing.expectError(
        error.NonLoopbackBind,
        parseServeArgs(&.{ "caisson", "serve", "--dir", "/tmp/v", "--token-file", "/tmp/tok", "--bind", "0.0.0.0:9000" }),
    );
}

test "isTransientAcceptError distinguishes retryable vs fatal accept failures" {
    try std.testing.expect(isTransientAcceptError(error.ConnectionAborted));
    try std.testing.expect(isTransientAcceptError(error.ProcessFdQuotaExceeded));
    try std.testing.expect(isTransientAcceptError(error.SystemResources));
    try std.testing.expect(!isTransientAcceptError(error.SocketNotListening));
    try std.testing.expect(!isTransientAcceptError(error.NetworkDown));
}

test "ServeDaemon.start cleans up cleanly without double-free when a later vault blob is missing" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    try Io.Dir.cwd().createDir(io, vault_dir, .default_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDir(io, blobs_dir, .default_dir);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x71);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    const rec1 = try gpa.create(caisson.vault.Record);
    rec1.* = .{ .kind = .api_token };
    defer {
        rec1.deinit();
        gpa.destroy(rec1);
    }
    try store.prepareRecordIdentity(index, "first_item", io, rec1);
    try rec1.setTitle("first_item");
    try rec1.secret.set("first-secret");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, rec1, &recipients, index);

    const rec2 = try gpa.create(caisson.vault.Record);
    rec2.* = .{ .kind = .api_token };
    defer {
        rec2.deinit();
        gpa.destroy(rec2);
    }
    try store.prepareRecordIdentity(index, "missing_item", io, rec2);
    try rec2.setTitle("missing_item");
    try rec2.secret.set("second-secret");
    const blob2_id = try store.sealAndStoreRecord(gpa, io, vault_dir, rec2, &recipients, index);

    var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
    const rel_path = try caisson.vault.formatBlobPath(&blob2_id, &rel_buf);
    const blob2_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
    defer gpa.free(blob2_path);
    try Io.Dir.cwd().deleteFile(io, blob2_path);

    const token_path = try std.fs.path.join(gpa, &.{ tmp_path, "missing.token" });
    defer gpa.free(token_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    try std.testing.expectError(
        error.FileNotFound,
        ServeDaemon.start(
            gpa,
            io,
            &env_map,
            .{
                .vault_dir = vault_dir,
                .transport = .tcp_loopback,
                .token_file = token_path,
                .identity_path = id_path,
            },
            &testIsBlockedEnvKey,
        ),
    );
}

test "ServeDaemon end-to-end: Argon2id unlock, bearer auth, leasing, revocations, idle TTL wipe, trickle deadline, and shutdown" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    try Io.Dir.cwd().createDir(io, vault_dir, .default_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDir(io, blobs_dir, .default_dir);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x51);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    const salt: [caisson.session.SALT_LEN]u8 = @splat(0x52);
    const nonce: [caisson.session.NONCE_LEN]u8 = @splat(0x53);
    var wrapped_buf: [caisson.session.WRAPPED_IDENTITY_LEN]u8 = undefined;
    const wrapped = try caisson.session.wrapIdentityDeterministic(
        gpa,
        io,
        &master_sk,
        "serve-passphrase-123",
        &salt,
        &nonce,
        .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 },
        &wrapped_buf,
    );
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "master.csk1" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, wrapped, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "github_pat", io, api_rec);
    try api_rec.setTitle("github_pat");
    try api_rec.secret.set("ghp_serve_secret_987");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    const ssh_rec = try gpa.create(caisson.vault.Record);
    ssh_rec.* = .{ .kind = .ssh_key };
    defer {
        ssh_rec.deinit();
        gpa.destroy(ssh_rec);
    }
    try store.prepareRecordIdentity(index, "git_sign", io, ssh_rec);
    try ssh_rec.setTitle("git_sign");
    try ssh_rec.secret.set("1111111111111111111111111111111111111111111111111111111111111111");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, ssh_rec, &recipients, index);

    const now_unix = store.nowUnix(io);
    var rev_store: caisson.revocation.RevocationStore = .{};
    try rev_store.revokeRunner("revoked-agent", now_unix + 3600);
    try rev_store.revokeRunner("expired-revoked-agent", now_unix -| 60);
    var rev_wire: [4096]u8 = undefined;
    const rev_bytes = try rev_store.encode(&rev_wire);
    const rev_path = try std.fs.path.join(gpa, &.{ tmp_path, "revocations.bin" });
    defer gpa.free(rev_path);
    try store.writeAtomicFile(gpa, io, rev_path, rev_bytes, true);

    const token_path = try std.fs.path.join(gpa, &.{ tmp_path, "serve.token" });
    defer gpa.free(token_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("TEST_SERVE_PASS", "serve-passphrase-123");

    const daemon = try ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .transport = .tcp_loopback,
            .token_file = token_path,
            .identity_path = id_path,
            .passphrase_env = "TEST_SERVE_PASS",
            .revocations_path = rev_path,
            .bind = .{ .ipv4 = .{ 127, 0, 0, 1 }, .port = 0 },
            .ttl_secs = 300,
            .conn_timeout_ms = 400,
        },
        &testIsBlockedEnvKey,
    );
    var cleaned = false;
    defer if (!cleaned) daemon.stopAndDestroy();

    const token_raw = try store.readFileBoundedWiping(gpa, io, token_path, 256);
    defer {
        caisson.wipe.slice(token_raw);
        gpa.free(token_raw);
    }
    const token = std.mem.trim(u8, token_raw, " \t\r\n");
    try std.testing.expectEqual(@as(usize, BEARER_TOKEN_HEX_LEN), token.len);

    // Unauthenticated & wrong-token requests must fail closed with 401.
    const unauth_resp = try sendRawLoopbackHttp(
        gpa,
        io,
        daemon.port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    defer gpa.free(unauth_resp);
    try std.testing.expect(std.mem.startsWith(u8, unauth_resp, "HTTP/1.1 401 Unauthorized"));

    const wrong_tok_resp = try sendRawLoopbackHttp(
        gpa,
        io,
        daemon.port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n",
    );
    defer gpa.free(wrong_tok_resp);
    try std.testing.expect(std.mem.startsWith(u8, wrong_tok_resp, "HTTP/1.1 401 Unauthorized"));

    // Slow-trickle client is cut off by the fixed total connection deadline.
    {
        const trickle_addr: Io.net.IpAddress = .{ .ip4 = .loopback(daemon.port) };
        const trickle = try trickle_addr.connect(io, .{ .mode = .stream });
        defer trickle.close(io);
        var twbuf: [64]u8 = undefined;
        var tw = trickle.writer(io, &twbuf);
        const partial = "GET /healthz HTTP/1.1\r\nX-Slow: ";
        try tw.interface.writeAll(partial);
        try tw.interface.flush();
        var disconnected = false;
        var step: usize = 0;
        while (step < 30) : (step += 1) {
            io.sleep(.fromMilliseconds(50), .awake) catch {};
            tw.interface.writeAll("a") catch {
                disconnected = true;
                break;
            };
            tw.interface.flush() catch {
                disconnected = true;
                break;
            };
        }
        if (!disconnected) {
            var trbuf: [64]u8 = undefined;
            var tr = trickle.reader(io, &trbuf);
            var probe: [16]u8 = undefined;
            const n = tr.interface.readSliceShort(&probe) catch 0;
            try std.testing.expectEqual(@as(usize, 0), n);
        }
    }

    // Authenticated GET /healthz succeeds.
    const health_req = try std.fmt.allocPrint(
        gpa,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{token},
    );
    defer gpa.free(health_req);
    const health_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, health_req);
    defer gpa.free(health_resp);
    try std.testing.expect(std.mem.startsWith(u8, health_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, health_resp, "status=ok\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, health_resp, "cached_records=2\n") != null);

    // Chunked Transfer-Encoding rejected with 400.
    const chunked_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        .{token},
    );
    defer gpa.free(chunked_req);
    const chunked_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, chunked_req);
    defer gpa.free(chunked_resp);
    try std.testing.expect(std.mem.startsWith(u8, chunked_resp, "HTTP/1.1 400 Bad Request"));

    // POST /v1/lease rejects external_local_only (403) and brokered/signing kinds (501).
    const ext_body = "runner = agent-1\nlease external_local_only claude_auth ttl=60\n";
    const ext_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, ext_body.len, ext_body },
    );
    defer gpa.free(ext_req);
    const ext_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, ext_req);
    defer gpa.free(ext_resp);
    try std.testing.expect(std.mem.startsWith(u8, ext_resp, "HTTP/1.1 403 Forbidden"));

    const broker_body = "runner = agent-1\nlease brokered_origin github_pat env=API_PH origin=api.github.com ttl=60\n";
    const broker_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, broker_body.len, broker_body },
    );
    defer gpa.free(broker_req);
    const broker_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, broker_req);
    defer gpa.free(broker_resp);
    try std.testing.expect(std.mem.startsWith(u8, broker_resp, "HTTP/1.1 501 Not Implemented"));

    // POST /v1/lease rejects active revoked runner (403) and permits expired runner revocation.
    const rev_body = "runner = revoked-agent\nlease ephemeral_token github_pat env=GH_TOKEN ttl=60\n";
    const rev_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, rev_body.len, rev_body },
    );
    defer gpa.free(rev_req);
    const rev_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, rev_req);
    defer gpa.free(rev_resp);
    try std.testing.expect(std.mem.startsWith(u8, rev_resp, "HTTP/1.1 403 Forbidden"));

    const ok_body = "runner = expired-revoked-agent\nlease ephemeral_token github_pat env=GH_TOKEN ttl=120\n";
    const ok_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/lease HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, ok_body.len, ok_body },
    );
    defer gpa.free(ok_req);
    const ok_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, ok_req);
    defer gpa.free(ok_resp);
    try std.testing.expect(std.mem.startsWith(u8, ok_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, ok_resp, "value=ghp_serve_secret_987") != null);

    // POST /v1/revoke immediately revokes active lease for that runner.
    const revoke_body = "runner=expired-revoked-agent\n";
    const revoke_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, revoke_body.len, revoke_body },
    );
    defer gpa.free(revoke_req);
    const revoke_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, revoke_req);
    defer gpa.free(revoke_resp);
    try std.testing.expect(std.mem.startsWith(u8, revoke_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, revoke_resp, "revoked=1\n") != null);

    // Idle session TTL expiry wipes session_sk.
    daemon.test_clock_offset_secs.store(301, .release);
    io.sleep(.fromMilliseconds(300), .awake) catch {};
    {
        daemon.state_mutex.lockUncancelable(io);
        defer daemon.state_mutex.unlock(io);
        try std.testing.expect(!daemon.session.active);
        for (daemon.session.session_sk.asSlice()) |b| {
            try std.testing.expectEqual(@as(u8, 0), b);
        }
    }
    const expired_health = try sendRawLoopbackHttp(gpa, io, daemon.port, health_req);
    defer gpa.free(expired_health);
    try std.testing.expect(std.mem.startsWith(u8, expired_health, "HTTP/1.1 503 Service Unavailable"));

    const shutdown_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\n\r\n",
        .{token},
    );
    defer gpa.free(shutdown_req);
    const shutdown_resp = try sendRawLoopbackHttp(gpa, io, daemon.port, shutdown_req);
    defer gpa.free(shutdown_resp);
    try std.testing.expect(std.mem.startsWith(u8, shutdown_resp, "HTTP/1.1 200 OK"));
    daemon.stopAndDestroy();
    cleaned = true;
}

test "ServeDaemon custody-only AF_UNIX: X-Wing /v1/grant, per-runner SSH signing, and live /v1/tether revocation EOF" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    try Io.Dir.cwd().createDir(io, vault_dir, .default_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDir(io, blobs_dir, .default_dir);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x61);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "openai_key", io, api_rec);
    try api_rec.setTitle("openai_key");
    try api_rec.secret.set("sk_live_custody_42");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    const ssh_rec = try gpa.create(caisson.vault.Record);
    ssh_rec.* = .{ .kind = .ssh_key };
    defer {
        ssh_rec.deinit();
        gpa.destroy(ssh_rec);
    }
    try store.prepareRecordIdentity(index, "git_key", io, ssh_rec);
    try ssh_rec.setTitle("git_key");
    try ssh_rec.secret.set("2222222222222222222222222222222222222222222222222222222222222222");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, ssh_rec, &recipients, index);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    // Start custody-only daemon on default AF_UNIX transport (no --token-file).
    const daemon = try ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .transport = .unix_socket,
            .identity_path = id_path,
            .ttl_secs = 200,
        },
        &testIsBlockedEnvKey,
    );
    defer daemon.stopAndDestroy();

    const sock_path = daemon.endpointSlice().?;

    // 1. Open GET /v1/tether?runner=agent-custody over AF_UNIX and read initial tethered line.
    const tether_ua = try Io.net.UnixAddress.init(sock_path);
    const tether_stream = try tether_ua.connect(io);
    defer tether_stream.close(io);
    {
        var twbuf: [256]u8 = undefined;
        var tw = tether_stream.writer(io, &twbuf);
        try tw.interface.writeAll("GET /v1/tether?runner=agent-custody HTTP/1.1\r\nHost: localhost\r\n\r\n");
        try tw.interface.flush();
    }
    var trbuf: [256]u8 = undefined;
    var tr = tether_stream.reader(io, &trbuf);
    var tether_head: [256]u8 = undefined;
    var th_len: usize = 0;
    while (th_len < tether_head.len) {
        const line = try tr.interface.takeDelimiterInclusive('\n');
        @memcpy(tether_head[th_len..][0..line.len], line);
        th_len += line.len;
        if (std.mem.eql(u8, line, "status=tethered\n")) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, tether_head[0..th_len], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, tether_head[0..th_len], "status=tethered\n") != null);

    // 2. Request POST /v1/grant with ephemeral caller X-Wing pubkey for brokered_origin + signing_handle.
    var caller_sk: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer caller_sk.deinit();
    @memset(caller_sk.asMutSlice(), 0x88);
    var caller_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&caller_sk, &caller_pk);
    var recip_buf: [2048]u8 = undefined;
    const recip_str = try caisson.bech32.encodePqRecipient(&caller_pk, &recip_buf);

    const manifest_body =
        "runner = agent-custody\n" ++
        "lease brokered_origin openai_key env=OPENAI_KEY origin=API.OpenAI.com:443 ttl=600\n" ++
        "lease signing_handle git_key handle=git_commit ttl=600\n";

    const grant_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nX-Caisson-Recipient: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ recip_str, manifest_body.len, manifest_body },
    );
    defer gpa.free(grant_req);

    const grant_resp = try sendRawUnixHttp(gpa, io, sock_path, grant_req);
    defer gpa.free(grant_resp);
    try std.testing.expect(std.mem.startsWith(u8, grant_resp, "HTTP/1.1 200 OK"));

    const body_sep = std.mem.indexOf(u8, grant_resp, "\r\n\r\n").?;
    const sealed_grant = grant_resp[body_sep + 4 ..];

    // 3. Unseal LeaseGrant with caller_sk; verify TTL clamping, brokered placeholder, and zero signing key export.
    const plain_scratch = try gpa.alloc(u8, caisson.grant.MAX_PLAIN_GRANT_BYTES);
    defer gpa.free(plain_scratch);
    const opened = try gpa.create(caisson.grant.LeaseGrant);
    opened.* = .{};
    defer {
        opened.deinit();
        gpa.destroy(opened);
    }
    try caisson.grant.LeaseGrant.unsealXWing(sealed_grant, &caller_sk, plain_scratch, opened);
    opened.assertInvariants();
    try std.testing.expectEqual(@as(usize, 2), opened.entry_count);
    try std.testing.expect(opened.expires_at <= daemon.session.expires_at);
    try std.testing.expectEqualStrings("api.openai.com:443", opened.entries[0].originSlice());
    try std.testing.expectEqualStrings("sk_live_custody_42", opened.entries[0].secretSlice());
    try std.testing.expect(opened.entries[0].placeholderSlice() != null);
    try std.testing.expectEqual(@as(usize, 0), opened.entries[1].secret.len);

    // 4. Verify per-runner SSH signing socket responds to SSH_AGENTC_REQUEST_IDENTITIES (11).
    const ssh_sock_path = opened.entries[1].endpointSlice();
    {
        const ssh_ua = try Io.net.UnixAddress.init(ssh_sock_path);
        const ssh_stream = try ssh_ua.connect(io);
        defer ssh_stream.close(io);
        var swbuf: [32]u8 = undefined;
        var sw = ssh_stream.writer(io, &swbuf);
        const req_ids = [_]u8{ 0, 0, 0, 1, 11 };
        try sw.interface.writeAll(&req_ids);
        try sw.interface.flush();

        var srbuf: [256]u8 = undefined;
        var sr = ssh_stream.reader(io, &srbuf);
        var hdr4: [4]u8 = undefined;
        try sr.interface.readSliceAll(&hdr4);
        const rlen = std.mem.readInt(u32, &hdr4, .big);
        try std.testing.expect(rlen >= 5);
        const rbody = try gpa.alloc(u8, rlen);
        defer gpa.free(rbody);
        try sr.interface.readSliceAll(rbody);
        try std.testing.expectEqual(@as(u8, 12), rbody[0]); // SSH_AGENT_IDENTITIES_ANSWER
        try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, rbody[1..5], .big));
    }

    // 5. Revoke runner -> live tether receives immediate EOF AND per-runner SSH signing socket is torn down!
    const rev_body = "runner=agent-custody\n";
    const rev_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/revoke HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ rev_body.len, rev_body },
    );
    defer gpa.free(rev_req);
    const rev_resp = try sendRawUnixHttp(gpa, io, sock_path, rev_req);
    defer gpa.free(rev_resp);
    try std.testing.expect(std.mem.startsWith(u8, rev_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, rev_resp, "revoked=2\n") != null);

    // Tether stream must now return EOF (0 bytes).
    var eof_probe: [16]u8 = undefined;
    const eof_n = tr.interface.readSliceShort(&eof_probe) catch 0;
    try std.testing.expectEqual(@as(usize, 0), eof_n);

    // Per-runner SSH signing socket must no longer accept connections.
    const dead_ua = try Io.net.UnixAddress.init(ssh_sock_path);
    try std.testing.expect(std.meta.isError(dead_ua.connect(io)));
}

test "ServeDaemon enforces ssh_key custody, per-lease signing revoke, TTL clamping, and private explicit socket dir" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);
    try Io.Dir.cwd().createDir(io, vault_dir, .default_dir);
    const blobs_dir = try std.fs.path.join(gpa, &.{ vault_dir, "blobs" });
    defer gpa.free(blobs_dir);
    try Io.Dir.cwd().createDir(io, blobs_dir, .default_dir);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x71);
    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    // Put 1 api_token and 2 ssh_key records.
    const api_rec = try gpa.create(caisson.vault.Record);
    api_rec.* = .{ .kind = .api_token };
    defer {
        api_rec.deinit();
        gpa.destroy(api_rec);
    }
    try store.prepareRecordIdentity(index, "plain_tok", io, api_rec);
    try api_rec.setTitle("plain_tok");
    try api_rec.secret.set("tok_12345");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, api_rec, &recipients, index);

    const ssh1 = try gpa.create(caisson.vault.Record);
    ssh1.* = .{ .kind = .ssh_key };
    defer {
        ssh1.deinit();
        gpa.destroy(ssh1);
    }
    try store.prepareRecordIdentity(index, "ssh_k1", io, ssh1);
    try ssh1.setTitle("ssh_k1");
    try ssh1.secret.set("1111111111111111111111111111111111111111111111111111111111111111");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, ssh1, &recipients, index);

    const ssh2 = try gpa.create(caisson.vault.Record);
    ssh2.* = .{ .kind = .ssh_key };
    defer {
        ssh2.deinit();
        gpa.destroy(ssh2);
    }
    try store.prepareRecordIdentity(index, "ssh_k2", io, ssh2);
    try ssh2.setTitle("ssh_k2");
    try ssh2.secret.set("3333333333333333333333333333333333333333333333333333333333333333");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, ssh2, &recipients, index);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    // 1. Explicit --socket in world-accessible /tmp must be rejected fail-closed BEFORE listening.
    try std.testing.expectError(
        error.InsecureSocketDirectory,
        ServeDaemon.start(
            gpa,
            io,
            &env_map,
            .{
                .vault_dir = vault_dir,
                .transport = .unix_socket,
                .socket_path = "/tmp/caisson-insecure-test.sock",
                .identity_path = id_path,
                .ttl_secs = 200,
            },
            &testIsBlockedEnvKey,
        ),
    );

    const daemon = try ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .transport = .unix_socket,
            .identity_path = id_path,
            .ttl_secs = 150,
        },
        &testIsBlockedEnvKey,
    );
    defer daemon.stopAndDestroy();

    const sock_path = daemon.endpointSlice().?;

    var caller_sk: caisson.wipe.Secret(caisson.hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer caller_sk.deinit();
    @memset(caller_sk.asMutSlice(), 0x99);
    var caller_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&caller_sk, &caller_pk);
    var recip_buf: [2048]u8 = undefined;
    const recip_str = try caisson.bech32.encodePqRecipient(&caller_pk, &recip_buf);

    // 2. Requesting an .ssh_key record as ephemeral_token must fail closed (403) on BOTH /v1/grant and /v1/lease.
    {
        const bad_body = "runner = r1\nlease ephemeral_token ssh_k1 env=LEAKED_KEY ttl=60\n";
        const req = try std.fmt.allocPrint(
            gpa,
            "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nX-Caisson-Recipient: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ recip_str, bad_body.len, bad_body },
        );
        defer gpa.free(req);
        const resp = try sendRawUnixHttp(gpa, io, sock_path, req);
        defer gpa.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 403 Forbidden"));
    }
    {
        const bad_body = "runner = r1\nlease ephemeral_token ssh_k1 env=LEAKED_KEY ttl=60\n";
        const req = try std.fmt.allocPrint(
            gpa,
            "POST /v1/lease HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ bad_body.len, bad_body },
        );
        defer gpa.free(req);
        const resp = try sendRawUnixHttp(gpa, io, sock_path, req);
        defer gpa.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 403 Forbidden"));
    }
    // Requesting a non-.ssh_key record as signing_handle must fail closed (400).
    {
        const bad_body = "runner = r1\nlease signing_handle plain_tok handle=bad ttl=60\n";
        const req = try std.fmt.allocPrint(
            gpa,
            "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nX-Caisson-Recipient: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ recip_str, bad_body.len, bad_body },
        );
        defer gpa.free(req);
        const resp = try sendRawUnixHttp(gpa, io, sock_path, req);
        defer gpa.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request"));
    }

    // 3. Issue a grant with TWO signing handles and ttl=600 (must clamp stored leases to <= session.expires_at).
    const two_body =
        "runner = r-sign\n" ++
        "lease signing_handle ssh_k1 handle=k1 ttl=600\n" ++
        "lease signing_handle ssh_k2 handle=k2 ttl=600\n";
    const grant_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/grant HTTP/1.1\r\nHost: localhost\r\nX-Caisson-Recipient: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ recip_str, two_body.len, two_body },
    );
    defer gpa.free(grant_req);
    const grant_resp = try sendRawUnixHttp(gpa, io, sock_path, grant_req);
    defer gpa.free(grant_resp);
    try std.testing.expect(std.mem.startsWith(u8, grant_resp, "HTTP/1.1 200 OK"));

    const sep = std.mem.indexOf(u8, grant_resp, "\r\n\r\n").?;
    const plain_scratch = try gpa.alloc(u8, caisson.grant.MAX_PLAIN_GRANT_BYTES);
    defer gpa.free(plain_scratch);
    const opened = try gpa.create(caisson.grant.LeaseGrant);
    opened.* = .{};
    defer {
        opened.deinit();
        gpa.destroy(opened);
    }
    try caisson.grant.LeaseGrant.unsealXWing(grant_resp[sep + 4 ..], &caller_sk, plain_scratch, opened);
    try std.testing.expectEqual(@as(usize, 2), opened.entry_count);

    // Verify stored leases in LeaseTable are clamped to <= grant.expires_at.
    {
        daemon.state_mutex.lockUncancelable(io);
        defer daemon.state_mutex.unlock(io);
        for (&daemon.leases.slots) |*slot| {
            if (slot.active) {
                try std.testing.expect(slot.info.expires_at <= opened.expires_at);
            }
        }
    }

    const ssh_sock_path = opened.entries[0].endpointSlice();

    // Helper to query identity count on ssh_sock_path.
    const countIdentities = struct {
        fn run(a: std.mem.Allocator, io_ctx: Io, sp: []const u8) !u32 {
            const ua = try Io.net.UnixAddress.init(sp);
            const st = try ua.connect(io_ctx);
            defer st.close(io_ctx);
            var wb: [32]u8 = undefined;
            var w = st.writer(io_ctx, &wb);
            try w.interface.writeAll(&[_]u8{ 0, 0, 0, 1, 11 });
            try w.interface.flush();
            var rb: [256]u8 = undefined;
            var r = st.reader(io_ctx, &rb);
            var h4: [4]u8 = undefined;
            try r.interface.readSliceAll(&h4);
            const rlen = std.mem.readInt(u32, &h4, .big);
            const body = try a.alloc(u8, rlen);
            defer a.free(body);
            try r.interface.readSliceAll(body);
            try std.testing.expectEqual(@as(u8, 12), body[0]);
            return std.mem.readInt(u32, body[1..5], .big);
        }
    }.run;

    try std.testing.expectEqual(@as(u32, 2), try countIdentities(gpa, io, ssh_sock_path));

    // 4. Per-lease-ID revoke of the FIRST signing lease must remove ONLY that identity (count drops 2 -> 1).
    const id0_hex = std.fmt.bytesToHex(opened.entries[0].lease_id, .lower);
    const rev0_body = try std.fmt.allocPrint(gpa, "lease={s}\n", .{id0_hex});
    defer gpa.free(rev0_body);
    const rev0_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/revoke HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ rev0_body.len, rev0_body },
    );
    defer gpa.free(rev0_req);
    const rev0_resp = try sendRawUnixHttp(gpa, io, sock_path, rev0_req);
    defer gpa.free(rev0_resp);
    try std.testing.expect(std.mem.startsWith(u8, rev0_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, rev0_resp, "revoked=1\n") != null);

    try std.testing.expectEqual(@as(u32, 1), try countIdentities(gpa, io, ssh_sock_path));

    // 5. Per-lease-ID revoke of the SECOND signing lease tears down the listener cleanly.
    const id1_hex = std.fmt.bytesToHex(opened.entries[1].lease_id, .lower);
    const rev1_body = try std.fmt.allocPrint(gpa, "lease={s}\n", .{id1_hex});
    defer gpa.free(rev1_body);
    const rev1_req = try std.fmt.allocPrint(
        gpa,
        "POST /v1/revoke HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ rev1_body.len, rev1_body },
    );
    defer gpa.free(rev1_req);
    const rev1_resp = try sendRawUnixHttp(gpa, io, sock_path, rev1_req);
    defer gpa.free(rev1_resp);
    try std.testing.expect(std.mem.startsWith(u8, rev1_resp, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, rev1_resp, "revoked=1\n") != null);

    const dead_ua = try Io.net.UnixAddress.init(ssh_sock_path);
    try std.testing.expect(std.meta.isError(dead_ua.connect(io)));
}

test "ServeDaemon mints GitHub App installation tokens on /v1/grant, refuses raw RSA PEM export, and serves caisson git-credential --daemon" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_path);

    const vault_dir = try std.fmt.allocPrint(gpa, "{s}/vault", .{root_path});
    defer gpa.free(vault_dir);
    const id_path = try std.fmt.allocPrint(gpa, "{s}/id.txt", .{root_path});
    defer gpa.free(id_path);

    var master_sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer master_sk.deinit();
    @memset(master_sk.asMutSlice(), 0x55);

    var master_pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&master_sk, &master_pk);

    var id_line: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&master_sk, &id_line);
    try store.writeAtomicFile(gpa, io, id_path, id_str, true);

    try tmp.dir.createDirPath(io, "vault/blobs");
    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = master_pk }};
    try store.saveVaultRecipients(gpa, io, vault_dir, &recipients);

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.saveVaultIndex(gpa, io, vault_dir, index, &recipients, true);

    // 1. Raw RSA PEM without app_id/installation_id must be rejected with 403 custody violation.
    const raw_pem_rec = try gpa.create(caisson.vault.Record);
    raw_pem_rec.* = .{ .kind = .api_token };
    defer {
        raw_pem_rec.deinit();
        gpa.destroy(raw_pem_rec);
    }
    try store.prepareRecordIdentity(index, "raw-rsa-key", io, raw_pem_rec);
    try raw_pem_rec.setTitle("raw-rsa-key");
    try raw_pem_rec.secret.set("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, raw_pem_rec, &recipients, index);

    // 1b. Single-line RSA PEM without newlines must also be rejected on /v1/lease (custody invariant).
    const oneline_pem_rec = try gpa.create(caisson.vault.Record);
    oneline_pem_rec.* = .{ .kind = .api_token };
    defer {
        oneline_pem_rec.deinit();
        gpa.destroy(oneline_pem_rec);
    }
    try store.prepareRecordIdentity(index, "oneline-rsa-key", io, oneline_pem_rec);
    try oneline_pem_rec.setTitle("oneline-rsa-key");
    try oneline_pem_rec.secret.set("-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY-----");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, oneline_pem_rec, &recipients, index);

    // 1c. Static git credential record bound to username "ci-bot".
    const static_git_rec = try gpa.create(caisson.vault.Record);
    static_git_rec.* = .{ .kind = .api_token };
    defer {
        static_git_rec.deinit();
        gpa.destroy(static_git_rec);
    }
    try store.prepareRecordIdentity(index, "git:git.example.com", io, static_git_rec);
    try static_git_rec.setTitle("git:git.example.com");
    try static_git_rec.setUsername("ci-bot");
    try static_git_rec.secret.set("static_pat_secret_123");
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, static_git_rec, &recipients, index);

    // 2. GitHub App RSA-2048 PEM record with app_id + installation_id + repo scope.
    const test_rsa_pem =
        \\-----BEGIN RSA PRIVATE KEY-----
        \\MIIEowIBAAKCAQEA5NGwDYM6tl/trRdGwC4uTpWZsCauC9/Mv2dmLAEUkGv8lRH3
        \\eKtnWgWgVVnqWpuGZ74ukKBXsgNt4z0Z2W1xbKNnuQ5M2/j4SwEi/bfdZY0J0wqY
        \\PYN4VBzQ6h2DXp9NPrrablB7GKAl8r9f9bxS+S8g3oLGcgmuRGt1RAQ2l8SiKoJk
        \\U5wiuQOQtVjp4LC8UiX0OC4cg3cwHICdrXqGfTDTvenl9VlLyyxUTlkJGnmSpajd
        \\TeLmAA4k1+4hDmKFoUVR3Su5YS1/A1MuTh+s69xBHhKbPFI+bgZHj9xYGqmlU3ao
        \\0FaeA0K+HdXyS5HxFDepoMEei6BQ8gM4ydvh3QIDAQABAoIBADMy1/muC00TWdMJ
        \\CkOmEaZzwtevT/JIOT/6mtntw/QstW+FfaH6eD2kVKPEYrOzaPd9jl2+AuFJ8ySN
        \\X2NPIbn1NhgqIvh1VNkzf+jVYyx9ylz2WeopqJrpd7VqtSJO8rG+jXFxgJmZ++O8
        \\/nO1l7s52FjxWgXaNKwKf0qgxrZeVK7UyQ7Za+fF/EJlekL+edGtPLIF+ROJavg/
        \\ZDopyVO0HrXzlXMgDctNPRTPRQWgC7kGA39S8WBcf3YnJDRob9un80SRTKVKE/7i
        \\AsNkqViai2b+sat5XJoNgMlcOGtmFn42Updl/4rhZY1w52ockqwSs1Gfl9AcD5tE
        \\pK5oLwECgYEA+Wt8omvhD7Ut7mR+0md8bD0e/cvuIWju4NEc9CAxSXnk+ECh/DGy
        \\iFdw79ZT1u1PJ544JoPfPftZTX+v7RQhX7AOXAfESuMbS3IIcHup2rLnOsF379dF
        \\RL3bm+ZPzwR8WCGqom6JAGe5tr7gls6EkFVh5JUF3HMjqs0OIaIBUjkCgYEA6tsR
        \\oXCyFnxUYGOJSS9PdnyIdRvl2E0vpo3Tu4qHDCzSB7nao2Wz4CnwCcrnRsLLbK+z
        \\z/mGyVcBGX+DJ6AXdFxWrqq6Oted1zv+UVmpsU9f75HrGmNSYss5bNWYPGtBzH2w
        \\W52RcJ8CqqfjiRrwqeq8FSLdT4IkqsPRekMkfMUCgYAG+OI7CBj6f24RQ+3no8zu
        \\mabMIW8+r9g9oJrWmC/IhgfIiMX+bsU22nrluXAOigO0b8/SA82xxdzxNaiNUAq+
        \\ygUcvXrXPRH+QenKeyp8WpPsKIxZwALHsSb6bK2+c7mmHQrQD5b00/F1ElDk5lD+
        \\V+Sspx3K080jcSf7+LNgwQKBgBBhZTJoZNNyqoPqjVnAZf9yoiXg40AZ6hfoznrH
        \\J7Iusht92AULg+c/pZFZSJZD4eJbwuPfmIoUemwn26L45InmItmd6M1P2p93fL55
        \\zX8jdSKFf+tgQA/J8uBnaW3VYUp8/b72F33OaWYzvYgDjAOd7q5etybjgeEzNToc
        \\0r+tAoGBAOIx8i2DoxnmJcBFuT5V/WOklCLFkOYhqDMJijDWA0P0Mq8+YpWHy8v2
        \\iADdT2/+pjLmNlInqsM3W7xQb+E+Pm/R37bgDIHVQLENv7WTeYRfZLtDU5WQ/NmL
        \\bfBvQp7AsySt8zSjAcfGXR4qsXRu4T6doz1SrUIFRghNjYMeeFEP
        \\-----END RSA PRIVATE KEY-----
    ;

    const gh_rec = try gpa.create(caisson.vault.Record);
    gh_rec.* = .{ .kind = .api_token };
    defer {
        gh_rec.deinit();
        gpa.destroy(gh_rec);
    }
    try store.prepareRecordIdentity(index, "git:github.com", io, gh_rec);
    try gh_rec.setTitle("git:github.com");
    try gh_rec.notes.set("app_id=123456\ninstallation_id=789012\nrepositories=caisson\npermissions=write\napi_host=api.github.com\n");
    try gh_rec.secret.set(test_rsa_pem);
    _ = try store.sealAndStoreRecord(gpa, io, vault_dir, gh_rec, &recipients, index);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    const daemon = try ServeDaemon.start(
        gpa,
        io,
        &env_map,
        .{
            .vault_dir = vault_dir,
            .transport = .unix_socket,
            .identity_path = id_path,
            .ttl_secs = 600,
        },
        &testIsBlockedEnvKey,
    );
    defer daemon.stopAndDestroy();

    // Inject deterministic mock GitHub App token minter that validates JWT & request JSON
    // and returns a 560-byte stateless installation token.
    const MockMinter = struct {
        fn mint(
            _: std.mem.Allocator,
            _: Io,
            api_host: []const u8,
            api_port: u16,
            installation_id: []const u8,
            app_jwt: []const u8,
            request_json: []const u8,
            timeout_ms: u32,
            out_token: *caisson.github_app.InstallationTokenResponse,
        ) anyerror!void {
            if (timeout_ms == 0 or timeout_ms > MINT_GRANT_DEADLINE_MS) return error.InvalidTimeout;
            if (!std.mem.eql(u8, api_host, "api.github.com")) return error.UnexpectedHost;
            if (api_port != 443) return error.UnexpectedPort;
            if (!std.mem.eql(u8, installation_id, "789012")) return error.UnexpectedInstallation;
            // Verify RS256 JWT has 3 dot-separated segments starting with RS256 header.
            if (!std.mem.startsWith(u8, app_jwt, "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.")) return error.InvalidJwt;
            var dots: usize = 0;
            for (app_jwt) |c| {
                if (c == '.') dots += 1;
            }
            if (dots != 2) return error.InvalidJwt;
            if (std.mem.indexOf(u8, request_json, "\"repositories\":[\"caisson\"]") == null) return error.InvalidRequestJson;

            var tok_val: [560]u8 = @splat('a');
            @memcpy(tok_val[0..4], "ghs_");
            var json_buf: [1024]u8 = undefined;
            const json_body = try std.fmt.bufPrint(
                &json_buf,
                "{{\"token\":\"{s}\",\"expires_at\":\"2099-01-01T00:00:00Z\"}}",
                .{&tok_val},
            );
            try caisson.github_app.parseInstallationTokenResponseJson(json_body, out_token);
        }
    };
    daemon.github_token_minter = &MockMinter.mint;

    const sock_path = daemon.endpointSlice().?;
    const ep = try caisson_client.parseDaemonEndpoint(sock_path);

    // 1. Raw RSA PEM without app_id/installation_id must fail closed with error.Forbidden.
    const bad_grant = try gpa.create(caisson.grant.LeaseGrant);
    bad_grant.* = .{};
    defer {
        bad_grant.deinit();
        gpa.destroy(bad_grant);
    }
    try std.testing.expectError(
        error.Forbidden,
        caisson_client.requestSealedGrant(
            gpa,
            io,
            ep,
            null,
            "runner=r-custody\nlease ephemeral_token raw-rsa-key env=BAD ttl=60\n",
            bad_grant,
        ),
    );

    // 2. `caisson git-credential --daemon <sock> get` receives the freshly minted 560-byte ghs_ token
    // over X-Wing sealed grant (RSA PEM never leaves the daemon).
    var out_aw: Io.Writer.Allocating = .init(gpa);
    defer out_aw.deinit();
    try cmd_exec.runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "--daemon", sock_path, "get" },
        "protocol=https\nhost=github.com\n\n",
        &out_aw.writer,
    );

    var expected_tok: [560]u8 = @splat('a');
    @memcpy(expected_tok[0..4], "ghs_");
    const expected_resp = try std.fmt.allocPrint(
        gpa,
        "protocol=https\nhost=github.com\nusername=x-access-token\npassword={s}\n\n",
        .{&expected_tok},
    );
    defer gpa.free(expected_resp);
    try std.testing.expectEqualStrings(expected_resp, out_aw.written());

    // 3. Static record in daemon mode enforces stored username: mismatch emits no output; empty request emits stored username.
    var mismatch_aw: Io.Writer.Allocating = .init(gpa);
    defer mismatch_aw.deinit();
    try cmd_exec.runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "--daemon", sock_path, "get" },
        "protocol=https\nhost=git.example.com\nusername=other-user\n\n",
        &mismatch_aw.writer,
    );
    try std.testing.expectEqualStrings("", mismatch_aw.written());

    var match_aw: Io.Writer.Allocating = .init(gpa);
    defer match_aw.deinit();
    try cmd_exec.runGitCredential(
        gpa,
        io,
        &env_map,
        &.{ "caisson", "git-credential", "--daemon", sock_path, "get" },
        "protocol=https\nhost=git.example.com\n\n",
        &match_aw.writer,
    );
    try std.testing.expectEqualStrings(
        "protocol=https\nhost=git.example.com\nusername=ci-bot\npassword=static_pat_secret_123\n\n",
        match_aw.written(),
    );

    // 4. Single-line RSA PEM must be rejected with 403 Forbidden on POST /v1/lease.
    {
        const ua = try Io.net.UnixAddress.init(sock_path);
        const st = try ua.connect(io);
        defer st.close(io);
        const lease_body = "runner=r-lease-custody\nlease ephemeral_token oneline-rsa-key env=BAD ttl=60\n";
        var wbuf: [512]u8 = undefined;
        var w = st.writer(io, &wbuf);
        try w.interface.print(
            "POST /v1/lease HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ lease_body.len, lease_body },
        );
        try w.interface.flush();
        var rbuf: [512]u8 = undefined;
        var r = st.reader(io, &rbuf);
        var resp_buf: [512]u8 = undefined;
        const n = try r.interface.readSliceShort(&resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, resp_buf[0..n], "HTTP/1.1 403 Forbidden"));
        try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..n], "signing_key_custody_violation") != null);
    }

    // 5. Expired upstream minted token must be rejected (502 -> error.ServerError), never extended.
    const ExpiredMinter = struct {
        fn mint(
            _: std.mem.Allocator,
            _: Io,
            _: []const u8,
            _: u16,
            _: []const u8,
            _: []const u8,
            _: []const u8,
            _: u32,
            out_token: *caisson.github_app.InstallationTokenResponse,
        ) anyerror!void {
            try caisson.github_app.parseInstallationTokenResponseJson(
                "{\"token\":\"ghs_expired_token\",\"expires_at\":\"2020-01-01T00:00:00Z\"}",
                out_token,
            );
        }
    };
    daemon.github_token_minter = &ExpiredMinter.mint;
    try std.testing.expectError(
        error.ServerError,
        caisson_client.requestSealedGrant(
            gpa,
            io,
            ep,
            null,
            "runner=r-expired\nlease ephemeral_token git:github.com env=GH ttl=60\n",
            bad_grant,
        ),
    );
}
