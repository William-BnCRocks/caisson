const std = @import("std");
const Io = std.Io;
const caisson = @import("caisson");
const adapters = @import("adapters.zig");
const vault_store = @import("vault_store.zig");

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
            payload.pop_ed25519_pk = try vault_store.parseHexFixed(caisson.capsule.POP_PK_LEN, args[i + 1]);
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

    const now = vault_store.nowUnix(io);
    payload.issued_at = now;
    payload.expires_at = if (ttl_secs > 0) std.math.add(u64, now, ttl_secs) catch return error.InvalidTtl else 0;

    if (from_adapter) |adapter| {
        const ref = adapter_ref orelse return error.MissingReference;
        try adapters.fetchLocalSecret(gpa, io, env_map, adapter, ref, bw_field, &payload.secret);
    } else if (vault_dir) |dir| {
        const label = vault_name orelse return error.MissingRecordName;
        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        defer sk.deinit();
        try vault_store.loadIdentity(gpa, io, env_map, id_path, &sk);
        const rec = try gpa.create(caisson.vault.Record);
        rec.* = .{};
        defer {
            rec.deinit();
            gpa.destroy(rec);
        }
        try vault_store.findRecordInVault(gpa, io, dir, &sk, label, rec);
        const sec = if (payload.inject_mode == .totp_inject and rec.otp_uri.slice().len > 0)
            rec.otp_uri.slice()
        else
            rec.secret.slice();
        try payload.secret.set(sec);
    } else if (in_path) |p| {
        const raw = try vault_store.readFileBoundedWiping(gpa, io, p, caisson.vault.MAX_SECRET_LEN + 16);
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
    try vault_store.fillSealRandom(io, &file_key, &payload_nonce, seeds[0..rec_count]);

    const wire_buf = try gpa.alloc(u8, vault_store.MAX_BLOB_FILE_BYTES);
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
        try vault_store.writeAtomicFile(gpa, io, p, cap_bytes, true);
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
    var rlock = try vault_store.FileLock.acquire(io, lock_path);
    defer rlock.release();

    const store = try gpa.create(caisson.revocation.RevocationStore);
    store.* = .{};
    defer gpa.destroy(store);

    if (Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(vault_store.MAX_REVOCATION_FILE_BYTES))) |existing| {
        defer gpa.free(existing);
        try caisson.revocation.RevocationStore.decode(existing, store);
        _ = store.pruneExpired(vault_store.nowUnix(io));
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    if (capsule_hex) |hex| {
        const id = try vault_store.parseHexFixed(caisson.revocation.CAPSULE_ID_LEN, hex);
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

    const out_buf = try gpa.alloc(u8, vault_store.MAX_REVOCATION_FILE_BYTES);
    defer gpa.free(out_buf);
    const encoded = try store.encode(out_buf);
    try vault_store.writeAtomicFile(gpa, io, path, encoded, false);

    try stdout.print("updated revocations at {s} (min_epoch={d}, capsules={d}, runners={d}, tags={d})\n", .{
        path,
        store.min_epoch,
        store.capsulesSlice().len,
        store.runnersSlice().len,
        store.tagsSlice().len,
    });
    try stdout.flush();
}

test "capsule CLI parsers validate inject modes, method masks, and hex" {
    try std.testing.expectEqual(caisson.capsule.InjectMode.bearer_header, try parseInjectMode("bearer"));
    try std.testing.expectEqual(caisson.capsule.InjectMode.totp_inject, try parseInjectMode("totp"));
    try std.testing.expectError(error.UnsupportedInjectMode, parseInjectMode("unknown"));

    const m = try parseMethodMask("GET, POST, delete");
    try std.testing.expect(m.get and m.post and m.delete and !m.put);
    try std.testing.expectError(error.InvalidMethod, parseMethodMask("TRACE"));

    const h16 = try vault_store.parseHexFixed(4, "deadbeef");
    try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, &h16);
    try std.testing.expectError(error.InvalidHex, vault_store.parseHexFixed(4, "dead"));
}
