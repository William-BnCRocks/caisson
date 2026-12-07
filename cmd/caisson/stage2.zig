const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const adapters = @import("adapters.zig");

const MAX_RECIPIENTS_FILE_BYTES: usize = 256 * 1024;
const MAX_BLOB_FILE_BYTES: usize = caisson.vault.MAX_BUCKET_LEN + caisson.stanza.MAX_HEADER_LEN + 4096;
const MAX_REVOCATION_FILE_BYTES: usize = 64 * 1024;
const MAX_PROXY_IPS: usize = 16;

fn nowUnix(io: Io) u64 {
    const ts = Io.Clock.real.now(io);
    const secs = ts.toSeconds();
    return if (secs > 0) @intCast(secs) else 0;
}

fn secretPerms() Io.File.Permissions {
    return if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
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
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 * 1024));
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
    try writeAtomicFile(gpa, io, idx_path, sealed, false);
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
    try saveVaultIndex(gpa, io, vault_dir, index, recipients);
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
        if (rec_count == 0) return error.NoRecipients;

        const blobs_dir = try std.fs.path.join(gpa, &.{ dir, "blobs" });
        defer gpa.free(blobs_dir);
        try Io.Dir.cwd().createDirPath(io, blobs_dir);

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try saveVaultIndex(gpa, io, dir, index, recipients[0..rec_count]);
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
        var recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
        var rec_count: usize = 0;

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
                if (rec_count >= recipients.len) return error.TooManyRecipients;
                recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
                rec_count += 1;
                i += 2;
            } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                try parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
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
        if (rec_count == 0) return error.NoRecipients;

        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try loadIdentity(gpa, io, env_map, id_path, &sk);

        const raw_secret = if (in_path) |p|
            try Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(caisson.vault.MAX_SECRET_LEN + 16))
        else blk: {
            var tmp: [caisson.vault.MAX_SECRET_LEN + 16]u8 = undefined;
            defer caisson.wipe.array(tmp.len, &tmp);
            const n = Io.File.stdin().readStreaming(io, &.{&tmp}) catch |err| switch (err) {
                error.EndOfStream => 0,
                else => return err,
            };
            const dup = try gpa.alloc(u8, n);
            @memcpy(dup, tmp[0..n]);
            break :blk dup;
        };
        defer {
            caisson.wipe.slice(raw_secret);
            gpa.free(raw_secret);
        }
        const trimmed_secret = std.mem.trimEnd(u8, raw_secret, "\r\n");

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
        try io.randomSecure(&rec.id);
        try rec.setTitle(label);
        if (username.len > 0) try rec.setUsername(username);
        if (url.len > 0) try rec.setUrl(url);
        if (tags.len > 0) try rec.setTags(tags);
        if (std.mem.startsWith(u8, trimmed_secret, "otpauth://")) {
            try rec.otp_uri.set(trimmed_secret);
        } else {
            try rec.secret.set(trimmed_secret);
        }

        const blob_id = try sealAndStoreRecord(gpa, io, dir, rec, recipients[0..rec_count], index);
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
    var recipients: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    var rec_count: usize = 0;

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
            if (rec_count >= recipients.len) return error.TooManyRecipients;
            recipients[rec_count] = try caisson.bundle.Recipient.parse(args[i + 1]);
            rec_count += 1;
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-R") or std.mem.eql(u8, args[i], "--recipients-file")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            try parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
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
    if (rec_count == 0) return error.NoRecipients;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    var fetched: caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN) = .{};
    defer fetched.deinit();
    try adapters.fetchLocalSecret(gpa, io, env_map, adapter, item_ref, bw_field, &fetched);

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
    try io.randomSecure(&rec.id);
    try rec.setTitle(label);
    if (tags.len > 0) try rec.setTags(tags);
    if (bw_field == .totp or std.mem.startsWith(u8, fetched.slice(), "otpauth://")) {
        try rec.otp_uri.set(fetched.slice());
    } else {
        try rec.secret.set(fetched.slice());
    }

    const blob_id = try sealAndStoreRecord(gpa, io, dir, rec, recipients[0..rec_count], index);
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
        const raw = try Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(caisson.vault.MAX_SECRET_LEN + 16));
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

    const store = try gpa.create(caisson.revocation.RevocationStore);
    store.* = .{};
    defer gpa.destroy(store);

    if (Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_REVOCATION_FILE_BYTES))) |existing| {
        defer gpa.free(existing);
        try caisson.revocation.RevocationStore.decode(existing, store);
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
    if (rec_count == 0) return error.NoRecipients;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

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

    try saveVaultIndex(gpa, io, dir, new_index, recipients[0..rec_count]);
    try stdout.print("rekeyed {d} blob(s) to {d} recipient(s)\n", .{ rekeyed, rec_count });
    try stdout.flush();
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
    var ips: [MAX_PROXY_IPS]caisson.broker.IpAddr = undefined;
    var ip_count: usize = 0;
    var headers: [caisson.broker.MAX_CLIENT_HEADERS]caisson.broker.Header = undefined;
    var hdr_count: usize = 0;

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
        } else if (std.mem.eql(u8, args[i], "--allow-loopback")) {
            policy.ssrf.allow_loopback = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-private")) {
            policy.ssrf.allow_private_rfc1918 = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--allow-non-default-ports")) {
            policy.allow_non_default_ports = true;
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--dry-run")) {
            i += 1;
        } else return error.UnknownFlag;
    }

    const cap_file = capsule_path orelse return error.MissingCapsulePath;
    const url = target_url orelse return error.MissingTargetUrl;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try loadIdentity(gpa, io, env_map, id_path, &sk);

    const cap_bytes = try Io.Dir.cwd().readFileAlloc(io, cap_file, gpa, .limited(MAX_BLOB_FILE_BYTES));
    defer gpa.free(cap_bytes);

    const rev_store = try gpa.create(caisson.revocation.RevocationStore);
    rev_store.* = .{};
    defer gpa.destroy(rev_store);
    if (rev_path) |rp| {
        const rev_bytes = try Io.Dir.cwd().readFileAlloc(io, rp, gpa, .limited(MAX_REVOCATION_FILE_BYTES));
        defer gpa.free(rev_bytes);
        try caisson.revocation.RevocationStore.decode(rev_bytes, rev_store);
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
    const broker_err: ?anyerror = if (caisson.broker.prepareAuthorizedRequest(
        cap_bytes,
        rev_store,
        access_cache,
        lease_store,
        pop_replay,
        &sk,
        policy,
        nowUnix(io),
        method,
        url,
        ips[0..ip_count],
        headers[0..hdr_count],
        null,
        out_wire,
        &audit_ev,
        &plan,
    )) |_| null else |err| err;

    var line_buf: [caisson.audit_log.MAX_NDJSON_LINE_LEN]u8 = undefined;
    const ndjson = try audit_ev.formatNdjsonLine(&line_buf);
    if (audit_path) |ap| {
        const existing = Io.Dir.cwd().readFileAlloc(io, ap, gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => try gpa.alloc(u8, 0),
            else => return err,
        };
        defer gpa.free(existing);
        const combined = try gpa.alloc(u8, existing.len + ndjson.len);
        defer gpa.free(combined);
        @memcpy(combined[0..existing.len], existing);
        @memcpy(combined[existing.len..], ndjson);
        try writeAtomicFile(gpa, io, ap, combined, false);
    }

    // Secret-blind output: never print out_wire credential bytes.
    try stdout.writeAll(ndjson);
    try stdout.flush();

    if (broker_err) |err| return err;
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
