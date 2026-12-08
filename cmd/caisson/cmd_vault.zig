const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const adapters = @import("adapters.zig");
const store = @import("vault_store.zig");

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
                try store.parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
                i += 2;
            } else return error.UnknownFlag;
        }
        const dir = vault_dir orelse return error.MissingVaultDir;
        try store.validateVaultRecipients(recipients[0..rec_count]);

        const blobs_dir = try std.fs.path.join(gpa, &.{ dir, "blobs" });
        defer gpa.free(blobs_dir);
        try Io.Dir.cwd().createDirPath(io, blobs_dir);

        var vlock = try store.acquireVaultLock(gpa, io, dir);
        defer vlock.release();

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        // Exclusive creation refuses to replace an existing index.age.
        try store.saveVaultIndex(gpa, io, dir, index, recipients[0..rec_count], true);
        try store.saveVaultRecipients(gpa, io, dir, recipients[0..rec_count]);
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
                try store.parseRecipientsFile(gpa, io, args[i + 1], &cli_recipients, &cli_rec_count);
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--name")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                name = args[i + 1];
                i += 2;
            } else if (std.mem.eql(u8, args[i], "--kind")) {
                if (i + 1 >= args.len) return error.MissingFlagValue;
                kind = try store.parseRecordKind(args[i + 1]);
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
        try store.loadIdentity(gpa, io, env_map, id_path, &sk);

        const raw_secret = if (in_path) |p|
            try store.readFileBoundedWiping(gpa, io, p, caisson.vault.MAX_SECRET_LEN + 16)
        else
            try store.readStreamBoundedWiping(gpa, io, Io.File.stdin(), caisson.vault.MAX_SECRET_LEN + 16);
        defer {
            caisson.wipe.slice(raw_secret);
            gpa.free(raw_secret);
        }
        const trimmed_secret = std.mem.trimEnd(u8, raw_secret, "\r\n");

        var vlock = try store.acquireVaultLock(gpa, io, dir);
        defer vlock.release();

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try store.loadVaultIndex(gpa, io, dir, &sk, index);

        var canon_buf: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
        const recipients = try store.resolveCanonicalVaultRecipients(
            gpa,
            io,
            dir,
            index,
            cli_recipients[0..cli_rec_count],
            &canon_buf,
        );

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{ .kind = kind, .updated_at = store.nowUnix(io) };
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try store.prepareRecordIdentity(index, label, io, rec);
        try rec.setTitle(label);
        if (username.len > 0) try rec.setUsername(username);
        if (url.len > 0) try rec.setUrl(url);
        if (tags.len > 0) try rec.setTags(tags);
        if (std.mem.startsWith(u8, trimmed_secret, "otpauth://")) {
            try rec.otp_uri.set(trimmed_secret);
        } else {
            try rec.secret.set(trimmed_secret);
        }

        const blob_id = try store.sealAndStoreRecord(gpa, io, dir, rec, recipients, index);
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
        try store.loadIdentity(gpa, io, env_map, id_path, &sk);

        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try store.findRecordInVault(gpa, io, dir, &sk, label, rec);

        if (want_totp) {
            const uri = if (rec.otp_uri.slice().len > 0) rec.otp_uri.slice() else rec.secret.slice();
            var cfg: caisson.otp.Config = .{};
            defer cfg.deinit();
            try caisson.otp.parseUri(uri, &cfg);
            if (cfg.kind != .totp) return error.UnsupportedKind;
            const code = try caisson.otp.totp(cfg.algorithm, cfg.secret.slice(), store.nowUnix(io), cfg.period, cfg.digits);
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
        try store.loadIdentity(gpa, io, env_map, id_path, &sk);

        const index = try gpa.create(caisson.vault_index.VaultIndex);
        index.* = .{};
        defer {
            index.deinit();
            gpa.destroy(index);
        }
        try store.loadVaultIndex(gpa, io, dir, &sk, index);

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
            try store.parseRecipientsFile(gpa, io, args[i + 1], &cli_recipients, &cli_rec_count);
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--name")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            name = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "--kind")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            kind = try store.parseRecordKind(args[i + 1]);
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
    try store.loadIdentity(gpa, io, env_map, id_path, &sk);

    var fetched: caisson.vault.RedactedBuffer(caisson.vault.MAX_SECRET_LEN) = .{};
    defer fetched.deinit();
    try adapters.fetchLocalSecret(gpa, io, env_map, adapter, item_ref, bw_field, &fetched);

    var vlock = try store.acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.loadVaultIndex(gpa, io, dir, &sk, index);

    var canon_buf: [caisson.bundle.MAX_RECIPIENTS]caisson.bundle.Recipient = undefined;
    const recipients = try store.resolveCanonicalVaultRecipients(
        gpa,
        io,
        dir,
        index,
        cli_recipients[0..cli_rec_count],
        &canon_buf,
    );

    const rec = try gpa.create(caisson.vault.Record);
    rec.* = .{ .kind = kind, .updated_at = store.nowUnix(io) };
    defer {
        rec.deinit();
        gpa.destroy(rec);
    }
    try store.prepareRecordIdentity(index, label, io, rec);
    try rec.setTitle(label);
    if (tags.len > 0) try rec.setTags(tags);
    if (bw_field == .totp or std.mem.startsWith(u8, fetched.slice(), "otpauth://")) {
        try store.normalizeTotpUri(fetched.slice(), label, &rec.otp_uri);
    } else {
        try rec.secret.set(fetched.slice());
    }

    const blob_id = try store.sealAndStoreRecord(gpa, io, dir, rec, recipients, index);
    const hex = std.fmt.bytesToHex(blob_id, .lower);
    try stdout.print("{s}\n", .{hex});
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
    try store.loadIdentity(gpa, io, env_map, id_path, &sk);

    // Hold the vault lock across index load and blob scan/deletion so GC cannot
    // delete a blob being published by a concurrent `put`, `import`, or `rekey`.
    var vlock = try store.acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    const index = try gpa.create(caisson.vault_index.VaultIndex);
    index.* = .{};
    defer {
        index.deinit();
        gpa.destroy(index);
    }
    try store.loadVaultIndex(gpa, io, dir, &sk, index);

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
        const blob_id = store.parseHexFixed(caisson.vault.BLOB_ID_LEN, stem) catch continue;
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
            try store.parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
            i += 2;
        } else return error.UnknownFlag;
    }

    const dir = vault_dir orelse return error.MissingVaultDir;
    try store.validateVaultRecipients(recipients[0..rec_count]);

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try store.loadIdentity(gpa, io, env_map, id_path, &sk);

    var vlock = try store.acquireVaultLock(gpa, io, dir);
    defer vlock.release();

    const old_index = try gpa.create(caisson.vault_index.VaultIndex);
    old_index.* = .{};
    defer {
        old_index.deinit();
        gpa.destroy(old_index);
    }
    try store.loadVaultIndex(gpa, io, dir, &sk, old_index);

    const new_index = try gpa.create(caisson.vault_index.VaultIndex);
    new_index.* = .{};
    defer {
        new_index.deinit();
        gpa.destroy(new_index);
    }

    const wire_buf = try gpa.alloc(u8, store.MAX_BLOB_FILE_BYTES);
    defer gpa.free(wire_buf);

    var rekeyed: usize = 0;
    for (old_index.slice()) |*entry| {
        var rel_buf: [caisson.vault.BLOB_PATH_LEN]u8 = undefined;
        const rel_path = try caisson.vault.formatBlobPath(&entry.blob_id, &rel_buf);
        const full_path = try std.fs.path.join(gpa, &.{ dir, rel_path });
        defer gpa.free(full_path);

        const blob_bytes = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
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
        try store.fillSealRandom(io, &file_key, &payload_nonce, seeds[0..rec_count]);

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

        try store.writeAtomicFile(gpa, io, new_full, sealed.bytes, false);
        _ = try new_index.upsertFromRecord(sealed.id, rec);
        rekeyed += 1;
    }

    try store.saveVaultRecipients(gpa, io, dir, recipients[0..rec_count]);
    try store.saveVaultIndex(gpa, io, dir, new_index, recipients[0..rec_count], false);

    // Retire all local ciphertext blobs in `<vault_dir>/blobs/` not referenced by
    // `new_index` — both superseded live blobs from `old_index` and any unreferenced
    // historical blobs left behind by earlier updates — so retired keys cannot decrypt
    // leftover local files. Collect before deleting to avoid mutating the directory
    // during iteration.
    var retired_superseded: usize = 0;
    var retired_historical: usize = 0;
    const blobs_dir_path = try std.fs.path.join(gpa, &.{ dir, "blobs" });
    defer gpa.free(blobs_dir_path);

    if (Io.Dir.cwd().openDir(io, blobs_dir_path, .{ .iterate = true })) |opened_dir| {
        var blobs_dir = opened_dir;
        defer blobs_dir.close(io);

        var to_delete: std.ArrayList(caisson.vault.BlobId) = .empty;
        defer to_delete.deinit(gpa);

        var iter = blobs_dir.iterate();
        while (try iter.next(io)) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.name, ".age")) continue;
            const stem = entry.name[0 .. entry.name.len - 4];
            const blob_id = store.parseHexFixed(caisson.vault.BLOB_ID_LEN, stem) catch continue;
            if (new_index.containsBlob(&blob_id)) continue;
            try to_delete.append(gpa, blob_id);
        }

        for (to_delete.items) |blob_id| {
            const hex = std.fmt.bytesToHex(blob_id, .lower);
            var name_buf: [caisson.vault.BLOB_ID_LEN * 2 + 4]u8 = undefined;
            const fname = try std.fmt.bufPrint(&name_buf, "{s}.age", .{hex});
            blobs_dir.deleteFile(io, fname) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            if (old_index.containsBlob(&blob_id)) {
                retired_superseded += 1;
            } else {
                retired_historical += 1;
            }
        }

        if (builtin.os.tag != .windows) {
            const dir_file: Io.File = .{ .handle = blobs_dir.handle, .flags = .{ .nonblocking = false } };
            try dir_file.sync(io);
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    try stdout.print(
        "rekeyed {d} live blob(s) to {d} recipient(s); retired {d} local blob(s) ({d} superseded, {d} unreferenced historical)\n" ++
            "note: off-system backups, snapshots, and copies still retain old ciphertexts; rotate underlying secrets if a retired key was compromised\n",
        .{ rekeyed, rec_count, retired_superseded + retired_historical, retired_superseded, retired_historical },
    );
    try stdout.flush();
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
    try store.writeAtomicFile(gpa, io, id_a_path, id_a_str, true);

    var id_b_buf: [256]u8 = undefined;
    const id_b_str = try caisson.bech32.encodePqIdentity(&sk_b, &id_b_buf);
    const id_b_path = try std.fs.path.join(gpa, &.{ tmp_path, "id_b.txt" });
    defer gpa.free(id_b_path);
    try store.writeAtomicFile(gpa, io, id_b_path, id_b_str, true);

    var rec_a_buf: [2048]u8 = undefined;
    const rec_a_str = try caisson.bech32.encodePqRecipient(&pk_a, &rec_a_buf);
    var rec_b_buf: [2048]u8 = undefined;
    const rec_b_str = try caisson.bech32.encodePqRecipient(&pk_b, &rec_b_buf);

    const sec1_path = try std.fs.path.join(gpa, &.{ tmp_path, "sec1.txt" });
    defer gpa.free(sec1_path);
    try store.writeAtomicFile(gpa, io, sec1_path, "first-value\n", true);

    const sec2_path = try std.fs.path.join(gpa, &.{ tmp_path, "sec2.txt" });
    defer gpa.free(sec2_path);
    try store.writeAtomicFile(gpa, io, sec2_path, "rotated-value\n", true);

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
    const first_blob_hex = try gpa.dupe(u8, std.mem.trimEnd(u8, out_writer.buffered(), "\r\n"));
    defer gpa.free(first_blob_hex);

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "--name", "api", "-i", sec2_path }, &out_writer);
    const second_blob_hex = try gpa.dupe(u8, std.mem.trimEnd(u8, out_writer.buffered(), "\r\n"));
    defer gpa.free(second_blob_hex);

    // Prior version blob remains on disk as unreferenced history before rekey.
    const hist_blob_rel = try std.fmt.allocPrint(gpa, "blobs/{s}.age", .{first_blob_hex});
    defer gpa.free(hist_blob_rel);
    const hist_blob_full = try std.fs.path.join(gpa, &.{ vault_dir, hist_blob_rel });
    defer gpa.free(hist_blob_full);
    {
        var f = try Io.Dir.cwd().openFile(io, hist_blob_full, .{});
        f.close(io);
    }

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_a_path, "--name", "api" }, &out_writer);
    try std.testing.expectEqualStrings("rotated-value\n", out_writer.buffered());

    // 4. rekey to B deletes both superseded live and unreferenced historical blobs,
    //    prints explicit retirement and off-system backup notice, and makes record readable by B (not A).
    out_writer = Io.Writer.fixed(&out_buf);
    try runRekey(gpa, io, &env_map, &.{ "caisson", "rekey", "--dir", vault_dir, "-k", id_a_path, "-r", rec_b_str }, &out_writer);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "retired 2 local blob(s) (1 superseded, 1 unreferenced historical)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_writer.buffered(), "off-system backups") != null);

    const old_blob_rel = try std.fmt.allocPrint(gpa, "blobs/{s}.age", .{second_blob_hex});
    defer gpa.free(old_blob_rel);
    const old_blob_full = try std.fs.path.join(gpa, &.{ vault_dir, old_blob_rel });
    defer gpa.free(old_blob_full);
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, old_blob_full, .{}));
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().openFile(io, hist_blob_full, .{}));

    // Retired key A can no longer read the vault.
    out_writer = Io.Writer.fixed(&out_buf);
    try std.testing.expectError(
        error.NoMatchingIdentity,
        runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_a_path, "--name", "api" }, &out_writer),
    );

    out_writer = Io.Writer.fixed(&out_buf);
    try runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_b_path, "--name", "api" }, &out_writer);
    try std.testing.expectEqualStrings("rotated-value\n", out_writer.buffered());

    // 5. Tampering with recipients.txt (appending retired key A) fails closed on vault put.
    const rec_path = try std.fs.path.join(gpa, &.{ vault_dir, "recipients.txt" });
    defer gpa.free(rec_path);
    const tampered = try std.fmt.allocPrint(gpa, "{s}\n{s}\n", .{ rec_b_str, rec_a_str });
    defer gpa.free(tampered);
    try store.writeAtomicFile(gpa, io, rec_path, tampered, false);
    try std.testing.expectError(
        error.RecipientConfigTampered,
        runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_b_path, "--name", "api2", "-i", sec1_path }, &out_writer),
    );

    // 6. Deleting recipients.txt fails closed even when -r is passed on the CLI.
    try Io.Dir.cwd().deleteFile(io, rec_path);
    try std.testing.expectError(
        error.MissingRecipientsConfig,
        runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_b_path, "-r", rec_b_str, "--name", "api2", "-i", sec1_path }, &out_writer),
    );
}
