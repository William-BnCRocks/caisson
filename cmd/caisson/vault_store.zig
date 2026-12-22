const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");

pub const MAX_RECIPIENTS_FILE_BYTES: usize = 256 * 1024;
pub const MAX_BLOB_FILE_BYTES: usize = caisson.vault.MAX_BUCKET_LEN + caisson.stanza.MAX_HEADER_LEN + 4096;
pub const MAX_REVOCATION_FILE_BYTES: usize = 64 * 1024;

pub fn nowUnix(io: Io) u64 {
    const ts = Io.Clock.real.now(io);
    const secs = ts.toSeconds();
    return if (secs > 0) @intCast(secs) else 0;
}

pub fn secretPerms() Io.File.Permissions {
    return if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
}

/// Cross-platform exclusive advisory file lock (`flock` / `LockFileEx`).
/// Automatically released by the OS on process termination.
pub const FileLock = struct {
    file: Io.File,
    io: Io,

    pub fn acquire(io: Io, path: []const u8) !FileLock {
        const file = try Io.Dir.cwd().createFile(io, path, .{
            .truncate = false,
            .permissions = secretPerms(),
        });
        errdefer file.close(io);
        try file.lock(io, .exclusive);
        return .{ .file = file, .io = io };
    }

    pub fn release(self: *FileLock) void {
        self.file.unlock(self.io);
        self.file.close(self.io);
    }
};

pub fn acquireVaultLock(gpa: std.mem.Allocator, io: Io, vault_dir: []const u8) !FileLock {
    const lock_path = try std.fs.path.join(gpa, &.{ vault_dir, ".caisson.lock" });
    defer gpa.free(lock_path);
    return FileLock.acquire(io, lock_path);
}

/// Reads an entire stream (`stdin` or an opened file) to EOF up to `max_bytes`,
/// rejecting oversized inputs with `error.StreamTooLong` and wiping all staging
/// memory unconditionally on both success and error paths.
pub fn readStreamBoundedWiping(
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
pub fn readFileBoundedWiping(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    max_bytes: usize,
) ![]u8 {
    var file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    return readStreamBoundedWiping(gpa, io, file, max_bytes);
}

/// A file written under a temporary name in the destination directory. `path` changes only when
/// `publish` renames the complete, synced file over it. `deinit` removes an unpublished file.
pub const AtomicFile = struct {
    gpa: std.mem.Allocator,
    io: Io,
    path: []u8,
    tmp_path: []u8,
    file: Io.File,
    is_open: bool = true,
    is_published: bool = false,

    pub fn create(
        gpa: std.mem.Allocator,
        io: Io,
        path: []const u8,
        permissions: Io.File.Permissions,
    ) !AtomicFile {
        var rand_bytes: [8]u8 = undefined;
        try io.randomSecure(&rand_bytes);
        const hex = std.fmt.bytesToHex(rand_bytes, .lower);
        const tmp_path = if (std.fs.path.dirname(path)) |d|
            try std.fmt.allocPrint(gpa, "{s}/.caisson.tmp.{s}", .{ d, hex })
        else
            try std.fmt.allocPrint(gpa, ".caisson.tmp.{s}", .{hex});
        errdefer gpa.free(tmp_path);
        const owned_path = try gpa.dupe(u8, path);
        errdefer gpa.free(owned_path);

        const file = try Io.Dir.cwd().createFile(io, tmp_path, .{
            .exclusive = true,
            .permissions = permissions,
        });
        return .{ .gpa = gpa, .io = io, .path = owned_path, .tmp_path = tmp_path, .file = file };
    }

    pub fn publish(self: *AtomicFile) !void {
        const io = self.io;
        try self.file.sync(io);
        self.file.close(io);
        self.is_open = false;
        try Io.Dir.cwd().rename(self.tmp_path, Io.Dir.cwd(), self.path, io);
        self.is_published = true;

        if (builtin.os.tag != .windows) {
            const dir_name = std.fs.path.dirname(self.path) orelse ".";
            var parent_dir = try Io.Dir.cwd().openDir(io, dir_name, .{ .iterate = true });
            defer parent_dir.close(io);
            const dir_file: Io.File = .{ .handle = parent_dir.handle, .flags = .{ .nonblocking = false } };
            try dir_file.sync(io);
        }
    }

    pub fn deinit(self: *AtomicFile) void {
        if (self.is_open) self.file.close(self.io);
        if (!self.is_published) Io.Dir.cwd().deleteFile(self.io, self.tmp_path) catch {};
        self.gpa.free(self.tmp_path);
        self.gpa.free(self.path);
    }
};

pub fn writeAtomicFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    data: []const u8,
    secret_mode: bool,
) !void {
    var out: AtomicFile = try .create(gpa, io, path, if (secret_mode) secretPerms() else .default_file);
    defer out.deinit();
    try out.file.writeStreamingAll(io, data);
    try out.publish();
}

pub fn writeAtomicFileExclusive(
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

    if (builtin.os.tag != .windows) {
        try Io.Dir.cwd().hardLink(tmp_path, Io.Dir.cwd(), path, io, .{});
        cleanup_tmp = false;
        Io.Dir.cwd().deleteFile(io, tmp_path) catch {};

        var parent_dir = try Io.Dir.cwd().openDir(io, dir_name orelse ".", .{ .iterate = true });
        defer parent_dir.close(io);
        const dir_file: Io.File = .{ .handle = parent_dir.handle, .flags = .{ .nonblocking = false } };
        try dir_file.sync(io);
    } else {
        if (Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false })) |_| {
            return error.PathAlreadyExists;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
        try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), path, io);
        cleanup_tmp = false;
    }
}

/// Appends a complete NDJSON audit record to `path` under an exclusive file lock
/// without loading the existing history into memory.
pub fn appendAuditLine(io: Io, path: []const u8, ndjson: []const u8) !void {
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

pub fn loadIdentity(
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

pub fn parseRecipientsFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    out: []caisson.bundle.Recipient,
    count_io: *usize,
) !void {
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_RECIPIENTS_FILE_BYTES));
    defer gpa.free(raw);
    try parseRecipientsText(raw, out, count_io);
}

pub fn recipientEql(a: caisson.bundle.Recipient, b: caisson.bundle.Recipient) bool {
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

pub fn recipientsSetEqual(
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

pub fn saveVaultRecipients(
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

pub fn loadVaultRecipients(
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
pub fn resolveCanonicalVaultRecipients(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    index: *const caisson.vault_index.VaultIndex,
    cli_recipients: []const caisson.bundle.Recipient,
    out_buf: *[caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient,
) ![]const caisson.bundle.Recipient {
    var canon_count: usize = 0;
    loadVaultRecipients(gpa, io, vault_dir, out_buf, &canon_count) catch |err| switch (err) {
        error.FileNotFound => return error.MissingRecipientsConfig,
        else => return err,
    };
    try validateVaultRecipients(out_buf[0..canon_count]);
    try index.verifyRecipients(out_buf[0..canon_count]);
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

pub fn fillSealRandom(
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

pub fn loadVaultIndex(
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

pub fn saveVaultIndex(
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
        try writeAtomicFileExclusive(gpa, io, idx_path, sealed, false);
    } else {
        try writeAtomicFile(gpa, io, idx_path, sealed, false);
    }
}

/// Assigns `rec.id` and `rec.lamport`: if an entry with `label` already exists
/// in `index`, reuses its `record_id` and increments `lamport` so updates
/// replace the existing record in place instead of creating a shadowed duplicate.
pub fn prepareRecordIdentity(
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

pub fn sealAndStoreRecord(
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

pub fn findRecordInVault(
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

test "parseRecordKind validates supported kinds" {
    try std.testing.expectEqual(caisson.vault.RecordKind.api_token, try parseRecordKind("api_token"));
    try std.testing.expectEqual(caisson.vault.RecordKind.oauth_client, try parseRecordKind("oauth_client"));
    try std.testing.expectError(error.UnsupportedKind, parseRecordKind("bogus"));
}

pub fn parseHexFixed(comptime N: usize, hex: []const u8) ![N]u8 {
    if (hex.len != N * 2) return error.InvalidHex;
    var out: [N]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

test "parseHexFixed validates fixed-length hex" {
    const h16 = try parseHexFixed(4, "deadbeef");
    try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, &h16);
    try std.testing.expectError(error.InvalidHex, parseHexFixed(4, "dead"));
}
