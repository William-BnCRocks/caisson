const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const adapters = @import("adapters.zig");

const MAX_RECIPIENTS_FILE_BYTES: usize = 256 * 1024;
const MAX_BLOB_FILE_BYTES: usize = caisson.vault.MAX_BUCKET_LEN + caisson.stanza.MAX_HEADER_LEN + 4096;
const MAX_REVOCATION_FILE_BYTES: usize = 64 * 1024;
const MAX_PROXY_IPS: usize = 16;
const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn nowUnix(io: Io) u64 {
    const ts = Io.Clock.real.now(io);
    const secs = ts.toSeconds();
    return if (secs > 0) @intCast(secs) else 0;
}

fn secretPerms() Io.File.Permissions {
    return if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
}

/// Cross-platform exclusive advisory file lock (`flock` / `LockFileEx`).
/// Automatically released by the OS on process termination.
const FileLock = struct {
    file: Io.File,
    io: Io,

    fn acquire(io: Io, path: []const u8) !FileLock {
        const file = try Io.Dir.cwd().createFile(io, path, .{
            .truncate = false,
            .permissions = secretPerms(),
        });
        errdefer file.close(io);
        try file.lock(io, .exclusive);
        return .{ .file = file, .io = io };
    }

    fn release(self: *FileLock) void {
        self.file.unlock(self.io);
        self.file.close(self.io);
    }
};

fn acquireVaultLock(gpa: std.mem.Allocator, io: Io, vault_dir: []const u8) !FileLock {
    const lock_path = try std.fs.path.join(gpa, &.{ vault_dir, ".caisson.lock" });
    defer gpa.free(lock_path);
    return FileLock.acquire(io, lock_path);
}

/// Reads an entire stream (`stdin` or an opened file) to EOF up to `max_bytes`,
/// rejecting oversized inputs with `error.StreamTooLong` and wiping all staging
/// memory unconditionally on both success and error paths.
fn readStreamBoundedWiping(
    gpa: std.mem.Allocator,
    io: Io,
    file: Io.File,
    max_bytes: usize,
) ![]u8 {
    const staging = try gpa.alloc(u8, max_bytes + 1);
    defer {
        caisson.wipe.slice(staging);
        gpa.free(staging);
    }

    var total: usize = 0;
    while (true) {
        const n = file.readStreaming(io, &.{staging[total..]}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        total += n;
        if (total > max_bytes) return error.StreamTooLong;
    }

    const out = try gpa.alloc(u8, total);
    @memcpy(out, staging[0..total]);
    return out;
}

/// Reads a file to EOF up to `max_bytes` while ensuring any staged secret or
/// identity bytes are wiped on all error paths (including `error.StreamTooLong`).
fn readFileBoundedWiping(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    max_bytes: usize,
) ![]u8 {
    var file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    return readStreamBoundedWiping(gpa, io, file, max_bytes);
}

fn writeAtomicFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    data: []const u8,
    secret_mode: bool,
) !void {
    var rand_bytes: [8]u8 = undefined;
    try io.randomSecure(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const dir_name = std.fs.path.dirname(path);
    const tmp_path = if (dir_name) |d|
        try std.fmt.allocPrint(gpa, "{s}/.caisson.tmp.{s}", .{ d, hex })
    else
        try std.fmt.allocPrint(gpa, ".caisson.tmp.{s}", .{hex});
    defer gpa.free(tmp_path);

    var file = try Io.Dir.cwd().createFile(io, tmp_path, .{
        .exclusive = true,
        .permissions = if (secret_mode) secretPerms() else .default_file,
    });
    var cleanup_tmp = true;
    errdefer if (cleanup_tmp) Io.Dir.cwd().deleteFile(io, tmp_path) catch {};

    {
        defer file.close(io);
        try file.writeStreamingAll(io, data);
        try file.sync(io);
    }

    try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), path, io);
    cleanup_tmp = false;
}

/// Appends a complete NDJSON audit record to `path` under an exclusive file lock
/// without loading the existing history into memory.
fn appendAuditLine(io: Io, path: []const u8, ndjson: []const u8) !void {
    var file = try Io.Dir.cwd().createFile(io, path, .{
        .truncate = false,
        .permissions = secretPerms(),
    });
    defer file.close(io);

    try file.lock(io, .exclusive);
    defer file.unlock(io);

    const end_off = try file.length(io);
    try file.writePositionalAll(io, ndjson, end_off);
}

fn parseIdentityText(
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

fn loadIdentity(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    flag_path: ?[]const u8,
    sk_out: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
) !void {
    const owned_path: ?[]u8 = if (flag_path == null) blk: {
        const cred_dir = env_map.get("CREDENTIALS_DIRECTORY") orelse return error.MissingIdentity;
        if (cred_dir.len == 0) return error.MissingIdentity;
        break :blk try std.fs.path.join(gpa, &.{ cred_dir, "identity" });
    } else null;
    defer if (owned_path) |p| gpa.free(p);

    const path = flag_path orelse owned_path.?;
    const raw = try readFileBoundedWiping(gpa, io, path, 64 * 1024);
    defer {
        caisson.wipe.slice(raw);
        gpa.free(raw);
    }
    try parseIdentityText(raw, sk_out);
}

fn parseRecipientsFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    out: []caisson.bundle.Recipient,
    count_io: *usize,
) !void {
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_RECIPIENTS_FILE_BYTES));
    defer gpa.free(raw);
    var pos: usize = 0;
    while (pos < raw.len) {
        const nl = std.mem.indexOfScalarPos(u8, raw, pos, '\n') orelse raw.len;
        const line = std.mem.trim(u8, raw[pos..nl], " \t\r");
        pos = if (nl < raw.len) nl + 1 else raw.len;
        if (line.len == 0 or line[0] == '#') continue;
        if (count_io.* >= out.len) return error.TooManyRecipients;
        out[count_io.*] = try caisson.bundle.Recipient.parse(line);
        count_io.* += 1;
    }
}

fn recipientEql(a: caisson.bundle.Recipient, b: caisson.bundle.Recipient) bool {
    return switch (a) {
        .mlkem768_x25519 => |ak| switch (b) {
            .mlkem768_x25519 => |bk| std.mem.eql(u8, &ak, &bk),
            .mlkem768_p256_tag => false,
        },
        .mlkem768_p256_tag => |ak| switch (b) {
            .mlkem768_p256_tag => |bk| std.mem.eql(u8, &ak, &bk),
            .mlkem768_x25519 => false,
        },
    };
}

fn recipientsSetEqual(
    a: []const caisson.bundle.Recipient,
    b: []const caisson.bundle.Recipient,
) bool {
    if (a.len == 0 or b.len == 0) return false;
    for (a) |ra| {
        var found = false;
        for (b) |rb| {
            if (recipientEql(ra, rb)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    for (b) |rb| {
        var found = false;
        for (a) |ra| {
            if (recipientEql(ra, rb)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

/// Validates that a vault recipient set contains at least one X-Wing recipient
/// (`age1pq1...`) so the CLI can reopen the vault index and records.
pub fn validateVaultRecipients(recipients: []const caisson.bundle.Recipient) !void {
    if (recipients.len == 0) return error.NoRecipients;
    for (recipients) |r| {
        if (r == .mlkem768_x25519) return;
    }
    return error.NoSupportedRecipient;
}

fn saveVaultRecipients(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    recipients: []const caisson.bundle.Recipient,
) !void {
    var out_list: std.ArrayList(u8) = .empty;
    defer out_list.deinit(gpa);

    var enc_buf: [2048]u8 = undefined;
    for (recipients) |r| {
        const line = switch (r) {
            .mlkem768_x25519 => |pk| try caisson.bech32.encodePqRecipient(&pk, &enc_buf),
            .mlkem768_p256_tag => |pk| try caisson.bech32.encodeTagPqRecipient(&pk, &enc_buf),
        };
        try out_list.appendSlice(gpa, line);
        try out_list.append(gpa, '\n');
    }

    const rec_path = try std.fs.path.join(gpa, &.{ vault_dir, "recipients.txt" });
    defer gpa.free(rec_path);
    try writeAtomicFile(gpa, io, rec_path, out_list.items, false);
}

fn loadVaultRecipients(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    out: []caisson.bundle.Recipient,
    count_io: *usize,
) !void {
    const rec_path = try std.fs.path.join(gpa, &.{ vault_dir, "recipients.txt" });
    defer gpa.free(rec_path);
    try parseRecipientsFile(gpa, io, rec_path, out, count_io);
}

/// Resolves the canonical recipient set for `vault put` and `import`:
/// loads `<vault_dir>/recipients.txt` and, if CLI `-r`/`-R` flags were also
/// passed, verifies they match the canonical set (recipient changes require `rekey`).
fn resolveCanonicalVaultRecipients(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    cli_recipients: []const caisson.bundle.Recipient,
    out_buf: *[caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient,
) ![]const caisson.bundle.Recipient {
    var canon_count: usize = 0;
    loadVaultRecipients(gpa, io, vault_dir, out_buf, &canon_count) catch |err| switch (err) {
        error.FileNotFound => {
            if (cli_recipients.len == 0) return error.NoRecipients;
            try validateVaultRecipients(cli_recipients);
            @memcpy(out_buf[0..cli_recipients.len], cli_recipients);
            return out_buf[0..cli_recipients.len];
        },
        else => return err,
    };
    try validateVaultRecipients(out_buf[0..canon_count]);
    if (cli_recipients.len > 0 and !recipientsSetEqual(cli_recipients, out_buf[0..canon_count])) {
        return error.RecipientSetMismatch;
    }
    return out_buf[0..canon_count];
}

/// Normalizes a Bitwarden or manual TOTP value: preserves `otpauth://` URIs
/// unchanged, and wraps bare Base32 secrets into a standard SHA-1 / 6-digit /
/// 30-second `otpauth://totp/<label>?secret=<b32>` URI.
pub fn normalizeTotpUri(
    raw: []const u8,
    label: []const u8,
    out: *caisson.vault.RedactedBuffer(caisson.vault.MAX_OTP_URI_LEN),
) !void {
    out.deinit();
    errdefer out.deinit();

    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidOtpUri;

    if (std.mem.startsWith(u8, trimmed, "otpauth://")) {
        var cfg: caisson.otp.Config = .{};
        defer cfg.deinit();
        try caisson.otp.parseUri(trimmed, &cfg);
        try out.set(trimmed);
        return;
    }

    // Bare Base32 secret: strip spaces/hyphens and wrap into otpauth://totp/...
    var clean_b32: [256]u8 = @splat(0);
    defer caisson.wipe.array(clean_b32.len, &clean_b32);
    var b32_len: usize = 0;
    for (trimmed) |ch| {
        if (ch == ' ' or ch == '-' or ch == '\t') continue;
        if (b32_len >= clean_b32.len) return error.InvalidOtpUri;
        clean_b32[b32_len] = std.ascii.toUpper(ch);
        b32_len += 1;
    }
    if (b32_len == 0) return error.InvalidOtpUri;

    var safe_label: [64]u8 = @splat(0);
    var label_len: usize = 0;
    for (label) |ch| {
        if (label_len >= safe_label.len) break;
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.' or ch == ':') {
            safe_label[label_len] = ch;
            label_len += 1;
        }
    }
    const use_label = if (label_len > 0) safe_label[0..label_len] else "account";

    var uri_buf: [caisson.vault.MAX_OTP_URI_LEN]u8 = @splat(0);
    defer caisson.wipe.array(uri_buf.len, &uri_buf);
    const uri = std.fmt.bufPrint(
        &uri_buf,
        "otpauth://totp/{s}?secret={s}&algorithm=SHA1&digits=6&period=30",
        .{ use_label, clean_b32[0..b32_len] },
    ) catch return error.InvalidOtpUri;

    var cfg: caisson.otp.Config = .{};
    defer cfg.deinit();
    try caisson.otp.parseUri(uri, &cfg);
    if (cfg.kind != .totp) return error.UnsupportedKind;
    try out.set(uri);
}

pub fn parseRecordKind(name: []const u8) !caisson.vault.RecordKind {
    if (std.mem.eql(u8, name, "login")) return .login;
    if (std.mem.eql(u8, name, "api_token")) return .api_token;
    if (std.mem.eql(u8, name, "oauth_client")) return .oauth_client;
    if (std.mem.eql(u8, name, "ssh_key")) return .ssh_key;
    if (std.mem.eql(u8, name, "ssh_ca")) return .ssh_ca;
    if (std.mem.eql(u8, name, "note")) return .note;
    if (std.mem.eql(u8, name, "tombstone")) return .tombstone;
    return error.UnsupportedKind;
}

pub fn parseInjectMode(name: []const u8) !caisson.capsule.InjectMode {
    if (std.mem.eql(u8, name, "bearer") or std.mem.eql(u8, name, "bearer_header")) return .bearer_header;
    if (std.mem.eql(u8, name, "basic") or std.mem.eql(u8, name, "basic_auth")) return .basic_auth;
    if (std.mem.eql(u8, name, "custom") or std.mem.eql(u8, name, "custom_header")) return .custom_header;
    if (std.mem.eql(u8, name, "oauth") or std.mem.eql(u8, name, "oauth_refresh")) return .oauth_refresh;
    if (std.mem.eql(u8, name, "totp") or std.mem.eql(u8, name, "totp_inject")) return .totp_inject;
    return error.UnsupportedInjectMode;
}

pub fn parseMethodMask(csv: []const u8) !caisson.capsule.MethodMask {
    var mask: caisson.capsule.MethodMask = .{};
    var any = false;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        if (tok.len == 0) continue;
        any = true;
        if (std.ascii.eqlIgnoreCase(tok, "GET")) {
            mask.get = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "HEAD")) {
            mask.head = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "POST")) {
            mask.post = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "PUT")) {
            mask.put = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "PATCH")) {
            mask.patch = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "DELETE")) {
            mask.delete = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "OPTIONS")) {
            mask.options = true;
        } else {
            return error.InvalidMethod;
        }
    }
    if (!any) return error.InvalidMethod;
    return mask;
}

pub fn parseHexFixed(comptime N: usize, hex: []const u8) ![N]u8 {
    if (hex.len != N * 2) return error.InvalidHex;
    var out: [N]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

pub fn parseIpAddr(s: []const u8) !caisson.broker.IpAddr {
    if (std.mem.indexOfScalar(u8, s, ':') != null) {
        var wrapped_buf: [64]u8 = undefined;
        const wrapped = std.fmt.bufPrint(&wrapped_buf, "https://[{s}]/", .{s}) catch return error.InvalidIp;
        const parsed = caisson.broker.parseUrl(wrapped, true) catch return error.InvalidIp;
        return parsed.literal_ip orelse error.InvalidIp;
    }
    var url_buf: [64]u8 = undefined;
    const url = std.fmt.bufPrint(&url_buf, "https://{s}/", .{s}) catch return error.InvalidIp;
    const parsed = caisson.broker.parseUrl(url, true) catch return error.InvalidIp;
    return parsed.literal_ip orelse error.InvalidIp;
}

pub fn parseHeaderFlag(raw: []const u8) !caisson.broker.Header {
    const colon = std.mem.indexOfScalar(u8, raw, ':') orelse return error.InvalidHeader;
    const name = std.mem.trim(u8, raw[0..colon], " \t");
    const val = std.mem.trim(u8, raw[colon + 1 ..], " \t");
    if (name.len == 0) return error.InvalidHeader;
    return .{ .name = name, .value = val };
}

fn fillSealRandom(
    io: Io,
    file_key: *caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN),
    payload_nonce: *[caisson.stream.NONCE_LEN]u8,
    seeds: []caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN),
) !void {
    try io.randomSecure(file_key.asMutSlice());
    try io.randomSecure(payload_nonce);
    for (seeds) |*s| {
        try io.randomSecure(s.asMutSlice());
    }
}

fn loadVaultIndex(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    sk: *const caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
    out_index: *caisson.vault_index.VaultIndex,
) !void {
    const idx_path = try std.fs.path.join(gpa, &.{ vault_dir, "index.age" });
    defer gpa.free(idx_path);
    const blob = try Io.Dir.cwd().readFileAlloc(io, idx_path, gpa, .limited(MAX_BLOB_FILE_BYTES));
    defer gpa.free(blob);
    try caisson.vault_index.unsealIndexXWing(blob, sk, out_index);
}

fn saveVaultIndex(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    index: *const caisson.vault_index.VaultIndex,
    recipients: []const caisson.bundle.Recipient,
    exclusive_create: bool,
) !void {
    var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
    defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
    var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();

    try fillSealRandom(io, &file_key, &payload_nonce, seeds[0..recipients.len]);

    const wire_buf = try gpa.alloc(u8, MAX_BLOB_FILE_BYTES);
    defer gpa.free(wire_buf);

    const sealed = try caisson.vault_index.sealIndexDeterministic(
        index,
        recipients,
        &file_key,
        &payload_nonce,
        seeds[0..recipients.len],
        wire_buf,
    );

    const idx_path = try std.fs.path.join(gpa, &.{ vault_dir, "index.age" });
    defer gpa.free(idx_path);
    if (exclusive_create) {
        var file = try Io.Dir.cwd().createFile(io, idx_path, .{
            .exclusive = true,
            .permissions = .default_file,
        });
        var cleanup = true;
        errdefer if (cleanup) Io.Dir.cwd().deleteFile(io, idx_path) catch {};
        {
            defer file.close(io);
            try file.writeStreamingAll(io, sealed);
            try file.sync(io);
        }
        cleanup = false;
    } else {
        try writeAtomicFile(gpa, io, idx_path, sealed, false);
    }
}

/// Assigns `rec.id` and `rec.lamport`: if an entry with `label` already exists
/// in `index`, reuses its `record_id` and increments `lamport` so updates
/// replace the existing record in place instead of creating a shadowed duplicate.
fn prepareRecordIdentity(
    index: *const caisson.vault_index.VaultIndex,
    label: []const u8,
    io: Io,
    rec: *caisson.vault.Record,
) !void {
    for (index.slice()) |*entry| {
        if (std.mem.eql(u8, entry.titleSlice(), label)) {
            rec.id = entry.record_id;
            rec.lamport = entry.lamport +| 1;
            return;
        }
    }
    try io.randomSecure(&rec.id);
    rec.lamport = 1;
}

fn sealAndStoreRecord(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    record: *const caisson.vault.Record,
    recipients: []const caisson.bundle.Recipient,
    index: *caisson.vault_index.VaultIndex,
) !caisson.vault.BlobId {
    var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
    defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
    var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();

    try fillSealRandom(io, &file_key, &payload_nonce, seeds[0..recipients.len]);

    const wire_buf = try gpa.alloc(u8, MAX_BLOB_FILE_BYTES);
    defer gpa.free(wire_buf);

    const sealed = try caisson.vault.sealRecordDeterministic(
        record,
        recipients,
        &file_key,
        &payload_nonce,
        seeds[0..recipients.len],
        wire_buf,
    );

    var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
    const rel_path = try caisson.vault.formatBlobPath(&sealed.id, &rel_buf);
    const full_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
    defer gpa.free(full_path);

    try writeAtomicFile(gpa, io, full_path, sealed.bytes, false);
    _ = try index.upsertFromRecord(sealed.id, record);
    try saveVaultIndex(gpa, io, vault_dir, index, recipients, false);
    return sealed.id;
}

fn findRecordInVault(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    sk: *const caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
    name: []const u8,
    out_record: *caisson.vault.Record,
) !void {
    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try loadVaultIndex(gpa, io, vault_dir, sk, index);

    var found_blob: ?caisson.vault.BlobId = null;
    for (index.slice()) |*entry| {
        if (std.mem.eql(u8, entry.titleSlice(), name)) {
            found_blob = entry.blob_id;
            break;
        }
    }
    const blob_id = found_blob orelse return error.RecordNotFound;

    var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
    const rel_path = try caisson.vault.formatBlobPath(&blob_id, &rel_buf);
    const full_path = try std.fs.path.join(gpa, &.{ vault_dir, rel_path });
    defer gpa.free(full_path);

    const blob_bytes = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(MAX_BLOB_FILE_BYTES));
    defer gpa.free(blob_bytes);

    try caisson.vault.unsealRecordXWing(blob_bytes, &blob_id, sk, out_record);
}

pub fn runVault(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    if (args.len < 3) return error.MissingSubcommand;
    const sub = args[2];

    if (std.mem.eql(u8, sub, "init")) {
        var vault_dir: ?[]const u8 = null;
        var recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
        var rec_count: usize = 0;

        var i: usize = 3;
        while (i < args.len) {
            if (std.mem.eql(u8, args[i], "--dir")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                vault_dir = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-r") or std.mem.eql(u8, args[i], "--recipient")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                if (rec_count >= recipients.len) return error.TooManyRecipients;
                recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
                rec_count += 1;
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                try parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
                i += 2;
            } else return error.UnknownFlag;
        }
        const dir = vault_dir orelse return error.MissingVaultDir;
        try validateVaultRecipients(recipients[0..rec_count]);

        const blobs_dir = try std.fs.path.join(gpa, &.{ dir, "blobs" });
        defer gpa.free(blobs_dir);
        try Io.Dir.cwd().createDirPath(io, blobs_dir);

        var vlock = try acquireVaultLock(gpa, io, dir);
        defer vlock.release();

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        // Exclusive creation refuses to replace an existing index.age.
        try saveVaultIndex(gpa, io, dir, index, recipients[0..rec_count], true);
        try saveVaultRecipients(gpa, io, dir, recipients[0..rec_count]);
        try stdout.print("initialized vault at {s}\n", .{dir});
        try stdout.flush();
        return;
    }

    if (std.mem.eql(u8, sub, "put")) {
        var vault_dir: ?[]const u8 = null;
        var id_path: ?[]const u8 = null;
        var name: ?[]const u8 = null;
        var kind: caisson.vault.RecordKind = .api_token;
        var tags: []const u8 = "";
        var url: []const u8 = "";
        var username: []const u8 = "";
        var in_path: ?[]const u8 = null;
        var cli_recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
        var cli_rec_count: usize = 0;

        var i: usize = 3;
        while (i < args.len) {
            if (std.mem.eql(u8, args[i], "--dir")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                vault_dir = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                id_path = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-r") or std.mem.eql(u8, args[i], "--recipient")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                if (cli_rec_count >= cli_recipients.len) return error.TooManyRecipients;
                cli_recipients[cli_rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
                cli_rec_count += 1;
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                try parseRecipientsFile(gpa, io, args[i + 1], &cli_recipients, &cli_rec_count);
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--name")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                name = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--kind")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                kind = try parseRecordKind(args[i + 1]);
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--tags")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                tags = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--url")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                url = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--username")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                username = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-i") or std.mem.eql(u8, args[i], "--input")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                in_path = args[i + 1];
                i += 2;
            } else return error.UnknownFlag;
        }
        const dir = vault_dir orelse return error.MissingVaultDir;
        const label = name orelse return error.MissingRecordName;

        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try loadIdentity(gpa, io, env_map, id_path, &sk);

        const raw_secret = if (in_path) |p|
            try readFileBoundedWiping(gpa, io, p, caisson.vault.MAX_SECRET_LEN + 16)
        else
            try readStreamBoundedWiping(gpa, io, Io.File.stdin(), caisson.vault.MAX_SECRET_LEN + 16);
        defer {
            caisson.wipe.slice(raw_secret);
            gpa.free(raw_secret);
        }
        const trimmed_secret = std.mem.trimEnd(u8, raw_secret, "\r\n");

        var vlock = try acquireVaultLock(gpa, io, dir);
        defer vlock.release();

        var canon_buf: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
        const recipients = try resolveCanonicalVaultRecipients(
            gpa,
            io,
            dir,
            cli_recipients[0..cli_rec_count],
            &canon_buf,
        );

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try loadVaultIndex(gpa, io, dir, &sk, index);

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{ .kind = kind, .updated_at = nowUnix(io) };
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try prepareRecordIdentity(index, label, io, rec);
        try rec.setTitle(label);
        if (username.len > 0) try rec.setUsername(username);
        if (url.len > 0) try rec.setUrl(url);
        if (tags.len > 0) try rec.setTags(tags);
        if (std.mem.startsWith(u8, trimmed_secret, "otpauth://")) {
            try rec.otp_uri.set(trimmed_secret);
        } else {
            try rec.secret.set(trimmed_secret);
        }

        const blob_id = try sealAndStoreRecord(gpa, io, dir, rec, recipients, index);
        const hex = std.fmt.bytesToHex(blob_id, .lower);
        try stdout.print("{s}\n", .{hex});
        try stdout.flush();
        return;
    }

    if (std.mem.eql(u8, sub, "get")) {
        var vault_dir: ?[]const u8 = null;
        var id_path: ?[]const u8 = null;
        var name: ?[]const u8 = null;
        var want_totp = false;

        var i: usize = 3;
        while (i < args.len) {
            if (std.mem.eql(u8, args[i], "--dir")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                vault_dir = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                id_path = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--name")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                name = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--totp")) {
                want_totp = true;
                i += 1;
            } else return error.UnknownFlag;
        }
        const dir = vault_dir orelse return error.MissingVaultDir;
        const label = name orelse return error.MissingRecordName;

        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try loadIdentity(gpa, io, env_map, id_path, &sk);

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try findRecordInVault(gpa, io, dir, &sk, label, rec);

        if (want_totp) {
            const uri = if (rec.otp_uri.slice().len > 0) rec.otp_uri.slice() else rec.secret.slice();
            var cfg: caisson.otp.Config = .{};
            defer cfg.deinit();
            try caisson.otp.parseUri(uri, &cfg);
            if (cfg.kind != .totp) return error.UnsupportedKind;
            const code = try caisson.otp.totp(cfg.algorithm, cfg.secret.slice(), nowUnix(io), cfg.period, cfg.digits);
            var code_buf: [8]u8 = @splat(0);
            defer caisson.wipe.array(code_buf.len, &code_buf);
            const fmt_code = try caisson.otp.formatCode(code, cfg.digits, &code_buf);
            try stdout.print("{s}\n", .{fmt_code});
        } else {
            try stdout.print("{s}\n", .{rec.secret.slice()});
        }
        try stdout.flush();
        return;
    }

    if (std.mem.eql(u8, sub, "list")) {
        var vault_dir: ?[]const u8 = null;
        var id_path: ?[]const u8 = null;
        var i: usize = 3;
        while (i < args.len) {
            if (std.mem.eql(u8, args[i], "--dir")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                vault_dir = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                id_path = args[i + 1];
                i += 2;
            } else return error.UnknownFlag;
        }
        const dir = vault_dir orelse return error.MissingVaultDir;

        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try loadIdentity(gpa, io, env_map, id_path, &sk);

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try loadVaultIndex(gpa, io, dir, &sk, index);

        for (index.slice()) |*entry| {
            const hex = std.fmt.bytesToHex(entry.blob_id, .lower);
            try stdout.print("{s}\t{s}\t{s}\t{s}\n", .{
                entry.titleSlice(),
                @tagName(entry.kind),
                entry.tagsSlice(),
                hex[0..16],
            });
        }
        try stdout.flush();
        return;
    }

    return error.UnknownSubcommand;
}

pub fn runImport(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var from_kind: ?adapters.AdapterKind = null;
    var ref: ?[]const u8 = null;
    var bw_field: adapters.BwField = .password;
    var vault_dir: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var name: ?[]const u8 = null;
    var kind: caisson.vault.RecordKind = .api_token;
    var tags: []const u8 = "";
    var cli_recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    var cli_rec_count: usize = 0;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--from")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            from_kind = try adapters.AdapterKind.parse(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--ref")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            ref = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--field")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            bw_field = try adapters.BwField.parse(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-r") or std.mem.eql(u8, args[i], "--recipient")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (cli_rec_count >= cli_recipients.len) return error.TooManyRecipients;
            cli_recipients[cli_rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
            cli_rec_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try parseRecipientsFile(gpa, io, args[i + 1], &cli_recipients, &cli_rec_count);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--name")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            name = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--kind")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            kind = try parseRecordKind(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--tags")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            tags = args[i + 1];
            i += 2;
        } else return error.UnknownFlag;
    }

    const adapter = from_kind orelse return error.MissingAdapter;
    const item_ref = ref orelse return error.MissingReference;
    const dir = vault_dir orelse return error.MissingVaultDir;
    const label = name orelse return error.MissingRecordName;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    var fetched: caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN) = .{};
    defer fetched.deinit();
    try adapters.fetchLocalSecret(gpa, io, env_map, adapter, item_ref, bw_field, &fetched);

    var vlock = try acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    var canon_buf: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    const recipients = try resolveCanonicalVaultRecipients(
        gpa,
        io,
        dir,
        cli_recipients[0..cli_rec_count],
        &canon_buf,
    );

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try loadVaultIndex(gpa, io, dir, &sk, index);

    const rec = try gpa.create(caisson.vault.Record);
    rec.* = .{ .kind = kind, .updated_at = nowUnix(io) };
    defer {
        rec.deinit();
        gpa.destroy(rec);
    }
    try prepareRecordIdentity(index, label, io, rec);
    try rec.setTitle(label);
    if (tags.len > 0) try rec.setTags(tags);
    if (bw_field == .totp or std.mem.startsWith(u8, fetched.slice(), "otpauth://")) {
        try normalizeTotpUri(fetched.slice(), label, &rec.otp_uri);
    } else {
        try rec.secret.set(fetched.slice());
    }

    const blob_id = try sealAndStoreRecord(gpa, io, dir, rec, recipients, index);
    const hex = std.fmt.bytesToHex(blob_id, .lower);
    try stdout.print("{s}\n", .{hex});
    try stdout.flush();
}

pub fn runGrant(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stderr: *Io.Writer,
) !void {
    var broker_recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    var rec_count: usize = 0;
    var runner_id: ?[]const u8 = null;
    var epoch: u64 = 1;
    var ttl_secs: u64 = 0;
    var out_path: ?[]const u8 = null;

    var vault_dir: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var vault_name: ?[]const u8 = null;
    var from_adapter: ?adapters.AdapterKind = null;
    var adapter_ref: ?[]const u8 = null;
    var bw_field: adapters.BwField = .password;
    var in_path: ?[]const u8 = null;

    var hdr: caisson.capsule.CapsuleHeader = .{};
    const payload = try gpa.create(caisson.capsule.ActionPayload);
    payload.* = .{ .method_mask = .read_only, .inject_mode = .bearer_header };
    defer {
        payload.deinit();
        gpa.destroy(payload);
    }

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--broker-recipient") or std.mem.eql(u8, args[i], "-r")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (rec_count >= broker_recipients.len) return error.TooManyRecipients;
            broker_recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
            rec_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--runner")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            runner_id = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--tag")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try hdr.addTag(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--epoch")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            epoch = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--ttl")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            ttl_secs = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--host")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try payload.addAllowedHost(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--path")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try payload.addAllowedPath(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--methods")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            payload.method_mask = try parseMethodMask(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--mode")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            payload.inject_mode = try parseInjectMode(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--header")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try payload.setHeaderName(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-pk")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            payload.pop_ed25519_pk = try parseHexFixed(caisson.capsule.POP_PK_LEN, args[i + 1]);
            payload.require_pop = true;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--name")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_name = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--from")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            from_adapter = try adapters.AdapterKind.parse(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--ref")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            adapter_ref = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--field")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            bw_field = try adapters.BwField.parse(args[i + 1]);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-i") or std.mem.eql(u8, args[i], "--input")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            in_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-o") or std.mem.eql(u8, args[i], "--output")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            out_path = args[i + 1];
            i += 2;
        } else return error.UnknownFlag;
    }

    if (rec_count == 0) return error.NoRecipients;
    const rid = runner_id orelse return error.MissingRunnerId;
    if (payload.host_count == 0) return error.MissingAllowedHost;
    if (payload.path_count == 0) return error.MissingAllowedPath;

    try io.randomSecure(&hdr.capsule_id);
    try hdr.setRunnerId(rid);
    hdr.epoch = epoch;

    const now = nowUnix(io);
    payload.issued_at = now;
    payload.expires_at = if (ttl_secs > 0) std.math.add(u64, now, ttl_secs) catch return error.InvalidTtl else 0;

    if (from_adapter) |adapter| {
        const ref = adapter_ref orelse return error.MissingReference;
        try adapters.fetchLocalSecret(gpa, io, env_map, adapter, ref, bw_field, &payload.secret);
    } else if (vault_dir) |dir| {
        const label = vault_name orelse return error.MissingRecordName;
        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try loadIdentity(gpa, io, env_map, id_path, &sk);
        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try findRecordInVault(gpa, io, dir, &sk, label, rec);
        const sec = if (payload.inject_mode == .totp_inject and rec.otp_uri.slice().len > 0)
            rec.otp_uri.slice()
        else
            rec.secret.slice();
        try payload.secret.set(sec);
    } else if (in_path) |p| {
        const raw = try readFileBoundedWiping(gpa, io, p, caisson.vault.MAX_SECRET_LEN + 16);
        defer {
            caisson.wipe.slice(raw);
            gpa.free(raw);
        }
        try payload.secret.set(std.mem.trimEnd(u8, raw, "\r\n"));
    } else {
        return error.MissingSecretSource;
    }

    var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
    defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
    var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();
    try fillSealRandom(io, &file_key, &payload_nonce, seeds[0..rec_count]);

    const wire_buf = try gpa.alloc(u8, MAX_BLOB_FILE_BYTES);
    defer gpa.free(wire_buf);

    const cap_bytes = try caisson.capsule.sealCapsuleDeterministic(
        &hdr,
        payload,
        broker_recipients[0..rec_count],
        &file_key,
        &payload_nonce,
        seeds[0..rec_count],
        wire_buf,
    );

    if (out_path) |p| {
        try writeAtomicFile(gpa, io, p, cap_bytes, true);
    } else {
        var stdout_buf: [4096]u8 = undefined;
        defer caisson.wipe.array(stdout_buf.len, &stdout_buf);
        var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
        try stdout_fw.interface.writeAll(cap_bytes);
        try stdout_fw.interface.flush();
    }

    const hex_id = std.fmt.bytesToHex(hdr.capsule_id, .lower);
    try stderr.print("capsule_id: {s}\n", .{hex_id});
    try stderr.flush();
}

pub fn runRevoke(
    gpa: std.mem.Allocator,
    io: Io,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var file_path: ?[]const u8 = null;
    var capsule_hex: ?[]const u8 = null;
    var runner_id: ?[]const u8 = null;
    var tag_name: ?[]const u8 = null;
    var all_epoch: ?u64 = null;
    var expires_at: u64 = 0;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--file") or std.mem.eql(u8, args[i], "-f")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            file_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--capsule")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            capsule_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--runner")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            runner_id = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--tag")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            tag_name = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--all")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            all_epoch = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--expires-at")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            expires_at = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else return error.UnknownFlag;
    }

    const path = file_path orelse return error.MissingRevocationFile;
    if (capsule_hex == null and runner_id == null and tag_name == null and all_epoch == null) {
        return error.MissingRevocationTarget;
    }

    const lock_path = try std.fmt.allocPrint(gpa, "{s}.lock", .{path});
    defer gpa.free(lock_path);
    var rlock = try FileLock.acquire(io, lock_path);
    defer rlock.release();

    const store = try gpa.create(caisson.revocation.RevocationStore);
    store.* = .{};
    defer gpa.destroy(store);

    if (Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_REVOCATION_FILE_BYTES))) |existing| {
        defer gpa.free(existing);
        try caisson.revocation.RevocationStore.decode(existing, store);
        _ = store.pruneExpired(nowUnix(io));
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    if (capsule_hex) |hex| {
        const id = try parseHexFixed(caisson.revocation.CAPSULE_ID_LEN, hex);
        try store.revokeCapsule(id, expires_at);
    }
    if (runner_id) |rid| {
        try store.revokeRunner(rid, expires_at);
    }
    if (tag_name) |tag| {
        try store.revokeTag(tag, expires_at);
    }
    if (all_epoch) |ep| {
        store.revokeAll(ep);
    }

    const out_buf = try gpa.alloc(u8, MAX_REVOCATION_FILE_BYTES);
    defer gpa.free(out_buf);
    const encoded = try store.encode(out_buf);
    try writeAtomicFile(gpa, io, path, encoded, false);

    try stdout.print("updated revocations at {s} (min_epoch={d}, capsules={d}, runners={d}, tags={d})\n", .{
        path,
        store.min_epoch,
        store.capsulesSlice().len,
        store.runnersSlice().len,
        store.tagsSlice().len,
    });
    try stdout.flush();
}

pub fn runGc(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var vault_dir: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var apply = false;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--apply")) {
            apply = true;
            i += 1;
        } else return error.UnknownFlag;
    }

    const dir = vault_dir orelse return error.MissingVaultDir;
    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    // Hold the vault lock across index load and blob scan/deletion so GC cannot
    // delete a blob being published by a concurrent `put`, `import`, or `rekey`.
    var vlock = try acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try loadVaultIndex(gpa, io, dir, &sk, index);

    const blobs_dir_path = try std.fs.path.join(gpa, &.{ dir, "blobs" });
    defer gpa.free(blobs_dir_path);

    var blobs_dir = try Io.Dir.cwd().openDir(io, blobs_dir_path, .{ .iterate = true });
    defer blobs_dir.close(io);

    var iter = blobs_dir.iterate();
    var orphan_count: usize = 0;
    while (try iter.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, ".age")) continue;
        const stem = entry.name[0 .. entry.name.len - 4];
        const blob_id = parseHexFixed(caisson.vault.BLOB_ID_LEN, stem) catch continue;
        if (!index.containsBlob(&blob_id)) {
            orphan_count += 1;
            if (apply) {
                try blobs_dir.deleteFile(io, entry.name);
            }
            try stdout.print("{s}: blobs/{s}\n", .{ if (apply) "deleted" else "orphan", entry.name });
        }
    }
    try stdout.print("gc complete ({s}): {d} unreferenced blob(s)\n", .{
        if (apply) "applied" else "dry-run",
        orphan_count,
    });
    try stdout.flush();
}

pub fn runRekey(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var vault_dir: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    var rec_count: usize = 0;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--dir")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            vault_dir = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-r") or std.mem.eql(u8, args[i], "--recipient")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (rec_count >= recipients.len) return error.TooManyRecipients;
            recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
            rec_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
            i += 2;
        } else return error.UnknownFlag;
    }

    const dir = vault_dir orelse return error.MissingVaultDir;
    try validateVaultRecipients(recipients[0..rec_count]);

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    var vlock = try acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    const old_index = try gpa.create(caisson.vault_index.VaultIndex);
    old_index.* = .{};
    defer {
        old_index.deinit();
        gpa.destroy(old_index);
    }
    try loadVaultIndex(gpa, io, dir, &sk, old_index);

    const new_index = try gpa.create(caisson.vault_index.VaultIndex);
    new_index.* = .{};
    defer {
        new_index.deinit();
        gpa.destroy(new_index);
    }

    const wire_buf = try gpa.alloc(u8, MAX_BLOB_FILE_BYTES);
    defer gpa.free(wire_buf);

    var rekeyed: usize = 0;
    for (old_index.slice()) |*entry| {
        var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
        const rel_path = try caisson.vault.formatBlobPath(&entry.blob_id, &rel_buf);
        const full_path = try std.fs.path.join(gpa, &.{ dir, rel_path });
        defer gpa.free(full_path);

        const blob_bytes = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(MAX_BLOB_FILE_BYTES));
        defer gpa.free(blob_bytes);

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try caisson.vault.unsealRecordXWing(blob_bytes, &entry.blob_id, &sk, rec);

        var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
        defer file_key.deinit();
        var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
        defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
        var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
        defer for (&seeds) |*s| s.deinit();
        try fillSealRandom(io, &file_key, &payload_nonce, seeds[0..rec_count]);

        const sealed = try caisson.vault.sealRecordDeterministic(
            rec,
            recipients[0..rec_count],
            &file_key,
            &payload_nonce,
            seeds[0..rec_count],
            wire_buf,
        );
        var new_rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
        const new_rel = try caisson.vault.formatBlobPath(&sealed.id, &new_rel_buf);
        const new_full = try std.fs.path.join(gpa, &.{ dir, new_rel });
        defer gpa.free(new_full);

        try writeAtomicFile(gpa, io, new_full, sealed.bytes, false);
        _ = try new_index.upsertFromRecord(sealed.id, rec);
        rekeyed += 1;
    }

    try saveVaultIndex(gpa, io, dir, new_index, recipients[0..rec_count], false);
    try saveVaultRecipients(gpa, io, dir, recipients[0..rec_count]);

    // Remove old blobs sealed to the retired recipient set so the compromised
    // or retired key cannot decrypt leftover ciphertext files on disk.
    for (old_index.slice()) |*entry| {
        if (new_index.containsBlob(&entry.blob_id)) continue;
        var old_rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
        const old_rel = try caisson.vault.formatBlobPath(&entry.blob_id, &old_rel_buf);
        const old_full = try std.fs.path.join(gpa, &.{ dir, old_rel });
        defer gpa.free(old_full);
        Io.Dir.cwd().deleteFile(io, old_full) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
    }

    try stdout.print("rekeyed {d} blob(s) to {d} recipient(s)\n", .{ rekeyed, rec_count });
    try stdout.flush();
}

fn toIoIpAddress(ip: caisson.broker.IpAddr, port: u16) Io.net.IpAddress {
    return switch (ip) {
        .v4 => |b| .{ .ip4 = .{ .bytes = b, .port = port } },
        .v6 => |b| .{ .ip6 = .{ .bytes = b, .port = port } },
    };
}

/// Inserts `Connection: close\r\n` immediately before the terminating `\r\n\r\n`
/// of a broker-serialized HTTP/1.1 request head so upstream servers close the
/// socket after sending the response instead of holding keep-alive open.
fn appendConnectionClose(wire_buf: []u8, wire_len: usize) ![]const u8 {
    const conn_hdr = "Connection: close\r\n";
    if (wire_len < 4 or !std.mem.eql(u8, wire_buf[wire_len - 4 .. wire_len], "\r\n\r\n")) {
        return error.InvalidWireRequest;
    }
    if (wire_len + conn_hdr.len > wire_buf.len) return error.OutputTooSmall;
    const insert_at = wire_len - 2;
    @memcpy(wire_buf[insert_at..][0..conn_hdr.len], conn_hdr);
    @memcpy(wire_buf[insert_at + conn_hdr.len ..][0..2], "\r\n");
    return wire_buf[0 .. wire_len + conn_hdr.len];
}

fn parseHttpStatusCode(prefix: []const u8) u16 {
    // Expect "HTTP/1.x NNN"
    if (!std.mem.startsWith(u8, prefix, "HTTP/")) return 0;
    const sp1 = std.mem.indexOfScalar(u8, prefix, ' ') orelse return 0;
    if (sp1 + 4 > prefix.len) return 0;
    return std.fmt.parseInt(u16, prefix[sp1 + 1 .. sp1 + 4], 10) catch 0;
}

fn forwardAuthorizedRequest(
    gpa: std.mem.Allocator,
    io: Io,
    plan: *const caisson.broker.RequestPlan,
    resolved_ips: []const caisson.broker.IpAddr,
    wire_req: []const u8,
    response_out: *Io.Writer,
) !u16 {
    const target_ip = if (resolved_ips.len > 0)
        resolved_ips[0]
    else
        try parseIpAddr(plan.dialHostSlice());
    const addr = toIoIpAddress(target_ip, plan.port);

    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var status_prefix: [32]u8 = @splat(0);
    var prefix_len: usize = 0;
    var total_resp: usize = 0;

    if (plan.is_https) {
        var ca_bundle: std.crypto.Certificate.Bundle = .empty;
        defer ca_bundle.deinit(gpa);
        const now_ts = Io.Clock.real.now(io);
        try ca_bundle.rescan(gpa, io, now_ts);

        const net_read_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer gpa.free(net_read_buf);
        const net_write_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(net_write_buf);
            gpa.free(net_write_buf);
        }
        const tls_read_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer gpa.free(tls_read_buf);
        const tls_write_buf = try gpa.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        defer {
            caisson.wipe.slice(tls_write_buf);
            gpa.free(tls_write_buf);
        }

        var stream_reader = stream.reader(io, net_read_buf);
        var stream_writer = stream.writer(io, net_write_buf);

        var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
        defer caisson.wipe.array(entropy.len, &entropy);
        try io.randomSecure(&entropy);

        var rw_lock: Io.RwLock = .init;
        const host_slice = if (plan.sniHostSlice().len > 0) plan.sniHostSlice() else plan.dialHostSlice();
        var tls_client = try std.crypto.tls.Client.init(
            &stream_reader.interface,
            &stream_writer.interface,
            .{
                .host = .{ .explicit = host_slice },
                .ca = .{ .bundle = .{
                    .gpa = gpa,
                    .io = io,
                    .lock = &rw_lock,
                    .bundle = &ca_bundle,
                } },
                .read_buffer = tls_read_buf,
                .write_buffer = tls_write_buf,
                .entropy = &entropy,
                .realtime_now = now_ts,
                .allow_truncation_attacks = false,
            },
        );

        try tls_client.writer.writeAll(wire_req);
        try tls_client.writer.flush();
        try stream_writer.interface.flush();

        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = try tls_client.reader.readSliceShort(&chunk);
            if (n == 0) break;
            if (prefix_len < status_prefix.len) {
                const take = @min(n, status_prefix.len - prefix_len);
                @memcpy(status_prefix[prefix_len..][0..take], chunk[0..take]);
                prefix_len += take;
            }
            total_resp += n;
            if (total_resp > MAX_PROXY_RESPONSE_BYTES) return error.ResponseTooLarge;
            try response_out.writeAll(chunk[0..n]);
        }
        try response_out.flush();
        tls_client.end() catch {};
        stream_writer.interface.flush() catch {};
    } else {
        var net_read_buf: [4096]u8 = undefined;
        var net_write_buf: [4096]u8 = undefined;
        defer caisson.wipe.array(net_write_buf.len, &net_write_buf);
        var stream_reader = stream.reader(io, &net_read_buf);
        var stream_writer = stream.writer(io, &net_write_buf);

        try stream_writer.interface.writeAll(wire_req);
        try stream_writer.interface.flush();

        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = try stream_reader.interface.readSliceShort(&chunk);
            if (n == 0) break;
            if (prefix_len < status_prefix.len) {
                const take = @min(n, status_prefix.len - prefix_len);
                @memcpy(status_prefix[prefix_len..][0..take], chunk[0..take]);
                prefix_len += take;
            }
            total_resp += n;
            if (total_resp > MAX_PROXY_RESPONSE_BYTES) return error.ResponseTooLarge;
            try response_out.writeAll(chunk[0..n]);
        }
        try response_out.flush();
    }

    return parseHttpStatusCode(status_prefix[0..prefix_len]);
}

pub fn runProxy(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    var capsule_path: ?[]const u8 = null;
    var id_path: ?[]const u8 = null;
    var rev_path: ?[]const u8 = null;
    var audit_path: ?[]const u8 = null;
    var target_url: ?[]const u8 = null;
    var method: []const u8 = "GET";
    var policy: caisson.broker.BrokerPolicy = .{};
    var dry_run = false;
    var ips: [MAX_PROXY_IPS]caisson.broker.IpAddr = undefined;
    var ip_count: usize = 0;
    var headers: [caisson.broker.MAX_CLIENT_HEADERS]caisson.broker.Header = undefined;
    var hdr_count: usize = 0;

    var pop_sig_hex: ?[]const u8 = null;
    var pop_nonce_hex: ?[]const u8 = null;
    var pop_ts: ?u64 = null;

    var i: usize = 2;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "--capsule")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            capsule_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-k") or std.mem.eql(u8, args[i], "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            id_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--revocations")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            rev_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--audit-log")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            audit_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--url")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            target_url = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--method") or std.mem.eql(u8, args[i], "-X")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            method = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--resolved-ip")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (ip_count >= ips.len) return error.TooManyIps;
            ips[ip_count] = try parseIpAddr(args[i + 1]);
            ip_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-H") or std.mem.eql(u8, args[i], "--header")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (hdr_count >= headers.len) return error.TooManyHeaders;
            headers[hdr_count] = try parseHeaderFlag(args[i + 1]);
            hdr_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-sig")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_sig_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-nonce")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_nonce_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--pop-ts")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            pop_ts = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--allow-loopback")) {
            policy.ssrf.allow_loopback = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-private")) {
            policy.ssrf.allow_private_rfc1918 = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-non-default-ports")) {
            policy.allow_non_default_ports = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-http")) {
            policy.require_https = false;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--dry-run")) {
            dry_run = true;
            i += 1;
        } else return error.UnknownFlag;
    }

    const cap_file = capsule_path orelse return error.MissingCapsulePath;
    const url = target_url orelse return error.MissingTargetUrl;

    var pop_proof: ?caisson.broker.PopProof = null;
    if (pop_sig_hex != null or pop_nonce_hex != null or pop_ts != null) {
        const sig_hex = pop_sig_hex orelse return error.IncompletePopProof;
        const nonce_hex = pop_nonce_hex orelse return error.IncompletePopProof;
        const ts_val = pop_ts orelse return error.IncompletePopProof;
        pop_proof = .{
            .timestamp_unix = ts_val,
            .nonce = try parseHexFixed(caisson.capsule.POP_NONCE_LEN, nonce_hex),
            .signature = try parseHexFixed(caisson.capsule.POP_SIG_LEN, sig_hex),
        };
    }

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    const cap_bytes = try Io.Dir.cwd().readFileAlloc(io, cap_file, gpa, .limited(MAX_BLOB_FILE_BYTES));
    defer gpa.free(cap_bytes);

    const now = nowUnix(io);
    const rev_store = try gpa.create(caisson.revocation.RevocationStore);
    rev_store.* = .{};
    defer gpa.destroy(rev_store);
    if (rev_path) |rp| {
        const rev_bytes = try Io.Dir.cwd().readFileAlloc(io, rp, gpa, .limited(MAX_REVOCATION_FILE_BYTES));
        defer gpa.free(rev_bytes);
        try caisson.revocation.RevocationStore.decode(rev_bytes, rev_store);
        _ = rev_store.pruneExpired(now);
    }

    const access_cache = try gpa.create(caisson.oauth.AccessTokenCache);
    access_cache.* = .{};
    defer {
        access_cache.deinit();
        gpa.destroy(access_cache);
    }
    const lease_store = try gpa.create(caisson.oauth.RefreshLeaseStore);
    lease_store.* = .{};
    defer {
        lease_store.deinit();
        gpa.destroy(lease_store);
    }
    const pop_replay = try gpa.create(caisson.broker.PopReplayCache);
    pop_replay.* = .{};
    defer gpa.destroy(pop_replay);

    const out_wire = try gpa.alloc(u8, 16 * 1024);
    defer {
        caisson.wipe.slice(out_wire);
        gpa.free(out_wire);
    }

    var audit_ev: caisson.audit_log.AuditEvent = .{};
    var plan: caisson.broker.RequestPlan = .{};
    var final_err: ?anyerror = if (caisson.broker.prepareAuthorizedRequest(
        cap_bytes,
        rev_store,
        access_cache,
        lease_store,
        pop_replay,
        &sk,
        policy,
        now,
        method,
        url,
        ips[0..ip_count],
        headers[0..hdr_count],
        pop_proof,
        out_wire,
        &audit_ev,
        &plan,
    )) |_| null else |err| err;

    if (final_err == null and plan.action == .needs_oauth_refresh) {
        // Fail closed: single-shot CLI proxy does not execute OAuth refresh flows.
        audit_ev.decision = .deny_invalid;
        final_err = error.OAuthRefreshUnsupported;
    }

    if (final_err == null and !dry_run) {
        const outbound_wire = try appendConnectionClose(out_wire, plan.wire_len);
        const status_code = forwardAuthorizedRequest(
            gpa,
            io,
            &plan,
            ips[0..ip_count],
            outbound_wire,
            stdout,
        ) catch |err| {
            audit_ev.decision = .deny_invalid;
            var err_line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
            if (audit_ev.formatNdjsonLine(&err_line_buf)) |err_ndjson| {
                if (audit_path) |ap| {
                    appendAuditLine(io, ap, err_ndjson) catch {};
                }
            } else |_| {}
            return err;
        };
        audit_ev.status_code = status_code;
        var line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
        const ndjson = try audit_ev.formatNdjsonLine(&line_buf);
        if (audit_path) |ap| {
            try appendAuditLine(io, ap, ndjson);
        }
        return;
    }

    var line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
    const ndjson = try audit_ev.formatNdjsonLine(&line_buf);
    if (audit_path) |ap| {
        try appendAuditLine(io, ap, ndjson);
    }

    // Secret-blind dry-run / denial output: never print out_wire credential bytes.
    try stdout.writeAll(ndjson);
    try stdout.flush();

    if (final_err) |err| return err;
}

test "stage2 CLI parsers validate kinds, inject modes, method masks, hex, IPs, and headers" {
    try std.testing.expectEqual(caisson.vault.RecordKind.api_token, try parseRecordKind("api_token"));
    try std.testing.expectEqual(caisson.vault.RecordKind.oauth_client, try parseRecordKind("oauth_client"));
    try std.testing.expectError(error.UnsupportedKind, parseRecordKind("bogus"));

    try std.testing.expectEqual(caisson.capsule.InjectMode.bearer_header, try parseInjectMode("bearer"));
    try std.testing.expectEqual(caisson.capsule.InjectMode.totp_inject, try parseInjectMode("totp"));
    try std.testing.expectError(error.UnsupportedInjectMode, parseInjectMode("unknown"));

    const m = try parseMethodMask("GET, POST, delete");
    try std.testing.expect(m.get and m.post and m.delete and !m.put);
    try std.testing.expectError(error.InvalidMethod, parseMethodMask("TRACE"));

    const h16 = try parseHexFixed(4, "deadbeef");
    try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, &h16);
    try std.testing.expectError(error.InvalidHex, parseHexFixed(4, "dead"));

    const v4 = try parseIpAddr("142.250.190.78");
    try std.testing.expectEqual(caisson.broker.IpAddr{ .v4 = .{ 142, 250, 190, 78 } }, v4);
    const v6 = try parseIpAddr("2606:4700::1111");
    try std.testing.expect(v6 == .v6);
    try std.testing.expectError(error.InvalidIp, parseIpAddr("not-an-ip"));

    const hdr = try parseHeaderFlag("Accept: application/json");
    try std.testing.expectEqualStrings("Accept", hdr.name);
    try std.testing.expectEqualStrings("application/json", hdr.value);
    try std.testing.expectError(error.InvalidHeader, parseHeaderFlag("MalformedHeader"));
}

test "validateVaultRecipients requires at least one X-Wing recipient" {
    const tag_only = [_]caisson.bundle.Recipient{
        .{ .mlkem768_p256_tag = @splat(0x11) },
    };
    try std.testing.expectError(error.NoSupportedRecipient, validateVaultRecipients(&tag_only));
    try std.testing.expectError(error.NoRecipients, validateVaultRecipients(&.{}));

    const mixed = [_]caisson.bundle.Recipient{
        .{ .mlkem768_p256_tag = @splat(0x11) },
        .{ .mlkem768_x25519 = @splat(0x22) },
    };
    try validateVaultRecipients(&mixed);
}

test "normalizeTotpUri wraps bare Base32 secrets and preserves otpauth URIs" {
    var out: caisson.vault.RedactedBuffer(caisson.vault.MAX_OTP_URI_LEN) = .{};
    defer out.deinit();

    try normalizeTotpUri("JBSW Y3DP EHPK 3PXP", "GitHub", &out);
    try std.testing.expect(std.mem.startsWith(u8, out.slice(), "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"));

    const full_uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30";
    try normalizeTotpUri(full_uri, "Ignored", &out);
    try std.testing.expectEqualStrings(full_uri, out.slice());
}

test "vault init refuses overwrite, put updates existing name, rekey removes old blobs" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];
    const vault_dir = try std.fs.path.join(gpa, &.{ tmp_path, "vault" });
    defer gpa.free(vault_dir);

    // Generate two X-Wing identities (A and B).
    var sk_a: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_a.deinit();
    @memset(sk_a.asMutSlice(), 0x11);
    var pk_a: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_a, &pk_a);

    var sk_b: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_b.deinit();
    @memset(sk_b.asMutSlice(), 0x22);
    var pk_b: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_b, &pk_b);

    var id_a_buf: [256]u8 = undefined;
    const id_a_str = try caisson.bech32.encodePqIdentity(&sk_a, &id_a_buf);
    const id_a_path = try std.fs.path.join(gpa, &.{ tmp_path, "id_a.txt" });
    defer gpa.free(id_a_path);
    try writeAtomicFile(gpa, io, id_a_path, id_a_str, true);

    var id_b_buf: [256]u8 = undefined;
    const id_b_str = try caisson.bech32.encodePqIdentity(&sk_b, &id_b_buf);
    const id_b_path = try std.fs.path.join(gpa, &.{ tmp_path, "id_b.txt" });
    defer gpa.free(id_b_path);
    try writeAtomicFile(gpa, io, id_b_path, id_b_str, true);

    var rec_a_buf: [2048]u8 = undefined;
    const rec_a_str = try caisson.bech32.encodePqRecipient(&pk_a, &rec_a_buf);
    var rec_b_buf: [2048]u8 = undefined;
    const rec_b_str = try caisson.bech32.encodePqRecipient(&pk_b, &rec_b_buf);

    const sec1_path = try std.fs.path.join(gpa, &.{ tmp_path, "sec1.txt" });
    defer gpa.free(sec1_path);
    try writeAtomicFile(gpa, io, sec1_path, "first-value\n", true);

    const sec2_path = try std.fs.path.join(gpa, &.{ tmp_path, "sec2.txt" });
    defer gpa.free(sec2_path);
    try writeAtomicFile(gpa, io, sec2_path, "rotated-value\n", true);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);

    // 1. vault init succeeds once and refuses overwrite on second call.
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "init", "--dir", vault_dir, "-r", rec_a_str }, &out_writer);
    try std.testing.expectError(
        error.PathAlreadyExists,
        runVault(gpa, io, &env_map, &.{ "caisson", "vault", "init", "--dir", vault_dir, "-r", rec_a_str }, &out_writer),
    );

    // 2. vault put rejects mismatched recipient B.
    try std.testing.expectError(
        error.RecipientSetMismatch,
        runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "-r", rec_b_str, "--name", "api", "-i", sec1_path }, &out_writer),
    );

    // 3. vault put uses canonical recipients when -r is omitted, and updates same --name in place.
    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "--name", "api", "-i", sec1_path }, &out_writer);

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "--name", "api", "-i", sec2_path }, &out_writer);
    const second_blob_hex = std.mem.trimEnd(u8, out_writer.buffered(), "\r\n");

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_a_path, "--name", "api" }, &out_writer);
    try std.testing.expectEqualStrings("rotated-value\n", out_writer.buffered());

    // 4. rekey to B deletes old blob and makes record readable by B (not A).
    out_writer = Io.Writer.fixed(&out_buf);
    try runRekey(gpa, io, &env_map, &.{ "caisson", "rekey", "--dir", vault_dir, "-k", id_a_path, "-r", rec_b_str }, &out_writer);

    const old_blob_rel = try std.fmt.allocPrint(gpa, "blobs/{s}.age", .{second_blob_hex});
    defer gpa.free(old_blob_rel);
    const old_blob_full = try std.fs.path.join(gpa, &.{ vault_dir, old_blob_rel });
    defer gpa.free(old_blob_full);
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, old_blob_full, .{}));

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_b_path, "--name", "api" }, &out_writer);
    try std.testing.expectEqualStrings("rotated-value\n", out_writer.buffered());
}

test "proxy forwards authorized HTTP request over loopback and honors --dry-run" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_len = try tmp.dir.realPath(io, &dir_buf);
    const tmp_path = dir_buf[0..tmp_len];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x33);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "broker_id.txt" });
    defer gpa.free(id_path);
    try writeAtomicFile(gpa, io, id_path, id_str, true);

    var rec_buf: [2048]u8 = undefined;
    const rec_str = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);

    const sec_path = try std.fs.path.join(gpa, &.{ tmp_path, "token.txt" });
    defer gpa.free(sec_path);
    try writeAtomicFile(gpa, io, sec_path, "tok_live_42\n", true);

    const cap_path = try std.fs.path.join(gpa, &.{ tmp_path, "cap.csn1" });
    defer gpa.free(cap_path);
    const audit_path = try std.fs.path.join(gpa, &.{ tmp_path, "audit.ndjson" });
    defer gpa.free(audit_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    var err_buf: [1024]u8 = undefined;
    var err_writer = Io.Writer.fixed(&err_buf);

    // Grant requires --path.
    try std.testing.expectError(
        error.MissingAllowedPath,
        runGrant(gpa, io, &env_map, &.{ "caisson", "grant", "-r", rec_str, "--runner", "r1", "--host", "127.0.0.1", "-i", sec_path, "-o", cap_path }, &err_writer),
    );

    try runGrant(gpa, io, &env_map, &.{ "caisson", "grant", "-r", rec_str, "--runner", "r1", "--host", "127.0.0.1", "--path", "/v1/", "-i", sec_path, "-o", cap_path }, &err_writer);

    // Bind a loopback TCP server on an ephemeral port.
    const listen_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{});
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/v1/ping", .{port});
    defer gpa.free(url);

    // 1. --dry-run emits NDJSON audit line without connecting.
    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--dry-run",
        "--audit-log",               audit_path,
    }, &out_writer);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "\"decision\":\"allow\"") != null);

    // 2. Live proxy connects, injects Authorization: Bearer tok_live_42, and returns upstream response.
    const ServerCtx = struct {
        srv: *Io.net.Server,
        io: Io,
        saw_bearer: bool = false,
        saw_conn_close: bool = false,

        fn run(ctx: *@This()) void {
            const conn = ctx.srv.accept(ctx.io) catch return;
            defer conn.close(ctx.io);
            var rbuf: [2048]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var r = conn.reader(ctx.io, &rbuf);
            var w = conn.writer(ctx.io, &wbuf);
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch break;
                if (std.mem.eql(u8, line, "Authorization: Bearer tok_live_42\r\n")) {
                    ctx.saw_bearer = true;
                }
                if (std.mem.eql(u8, line, "Connection: close\r\n")) {
                    ctx.saw_conn_close = true;
                }
                if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
            }
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong") catch {};
            w.interface.flush() catch {};
        }
    };
    var sctx: ServerCtx = .{ .srv = &server, .io = io };
    var srv_thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

    out_writer = Io.Writer.fixed(&out_buf);
    try runProxy(gpa, io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--audit-log",
        audit_path,
    }, &out_writer);
    srv_thread.join();

    try std.testing.expect(sctx.saw_bearer);
    try std.testing.expect(sctx.saw_conn_close);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "HTTP/1.1 200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "pong"));

    // Both dry-run and live proxy appended to audit_path.
    const audit_bytes = try Io.Dir.cwd().readFileAlloc(io, audit_path, gpa, .limited(64 * 1024));
    defer gpa.free(audit_bytes);
    try std.testing.expect(std.mem.indexOf(u8, audit_bytes, "\"status\":200") != null);
}
