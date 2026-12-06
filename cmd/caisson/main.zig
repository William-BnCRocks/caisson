const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");

const MAX_CLI_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDENTITY_FILE_BYTES: usize = 64 * 1024;
const MAX_RECIPIENTS_FILE_BYTES: usize = 256 * 1024;

pub const Command = enum {
    keygen,
    seal,
    unseal,
    run,
    help,
    version,
    unknown,
};

pub fn parseCommand(args: []const []const u8) Command {
    if (args.len <= 1) return .help;
    const first = args[1];
    if (std.mem.eql(u8, first, "keygen")) return .keygen;
    if (std.mem.eql(u8, first, "seal")) return .seal;
    if (std.mem.eql(u8, first, "unseal")) return .unseal;
    if (std.mem.eql(u8, first, "run")) return .run;
    if (std.mem.eql(u8, first, "--version") or std.mem.eql(u8, first, "-V") or std.mem.eql(u8, first, "version")) {
        return .version;
    }
    if (std.mem.eql(u8, first, "--help") or std.mem.eql(u8, first, "-h") or std.mem.eql(u8, first, "help")) {
        return .help;
    }
    return .unknown;
}

pub const RunArgs = struct {
    identity_path: ?[]const u8 = null,
    bundle_path: []const u8,
    child_argv: []const []const u8,
};

/// Parses `caisson run [-k <identity-file>] [--] <bundle.age> -- <cmd> [args...]`.
pub fn parseRunArgs(args: []const []const u8) !RunArgs {
    var identity_path: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--identity")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            identity_path = args[i + 1];
            i += 2;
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

    return .{
        .identity_path = identity_path,
        .bundle_path = bundle_path,
        .child_argv = args[i..],
    };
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

fn readInputBytes(gpa: std.mem.Allocator, io: Io, path: ?[]const u8, max_bytes: usize) ![]u8 {
    if (path) |p| {
        return Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(max_bytes));
    }
    var stdin_buf: [4096]u8 = undefined;
    var stdin_fr: Io.File.Reader = .init(.stdin(), io, &stdin_buf);
    return stdin_fr.interface.allocRemaining(gpa, .limited(max_bytes));
}

fn writeOutputBytes(io: Io, path: ?[]const u8, data: []const u8, secret_mode: bool) !void {
    if (path) |p| {
        try Io.Dir.cwd().writeFile(io, .{
            .sub_path = p,
            .data = data,
            .flags = .{
                .permissions = if (secret_mode) secretFilePermissions() else .default_file,
            },
        });
        return;
    }
    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    try stdout_fw.interface.writeAll(data);
    try stdout_fw.interface.flush();
}

fn loadIdentityFile(
    gpa: std.mem.Allocator,
    io: Io,
    path: []const u8,
    sk_out: *caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
) !void {
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(MAX_IDENTITY_FILE_BYTES));
    defer {
        caisson.wipe.slice(raw);
        gpa.free(raw);
    }
    try parseIdentityText(raw, sk_out);
}

fn runKeygen(io: Io, args: []const []const u8, stderr: *Io.Writer) !void {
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

    try writeOutputBytes(io, out_path, formatted, true);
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
    try writeOutputBytes(io, out_path, sealed, false);
}

fn runUnseal(gpa: std.mem.Allocator, io: Io, env_map: *const std.process.Environ.Map, args: []const []const u8) !void {
    var identity_path: ?[]const u8 = null;
    var in_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;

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
        } else {
            return error.UnknownFlag;
        }
    }

    const id_path = identity_path orelse env_map.get("CAISSON_IDENTITY_FILE") orelse return error.MissingIdentity;

    var sk_r: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_r.deinit();
    try loadIdentityFile(gpa, io, id_path, &sk_r);

    const age_blob = try readInputBytes(gpa, io, in_path, MAX_CLI_INPUT_BYTES + caisson.stanza.MAX_HEADER_LEN);
    defer gpa.free(age_blob);

    const out_buf = try gpa.alloc(u8, age_blob.len);
    defer {
        caisson.wipe.slice(out_buf);
        gpa.free(out_buf);
    }

    const plaintext = try caisson.bundle.unsealXWing(age_blob, &sk_r, out_buf);
    try writeOutputBytes(io, out_path, plaintext, true);
}

fn runExec(gpa: std.mem.Allocator, io: Io, env_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    const parsed_args = try parseRunArgs(args);
    const id_path = parsed_args.identity_path orelse env_map.get("CAISSON_IDENTITY_FILE") orelse return error.MissingIdentity;

    var sk_r: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_r.deinit();
    try loadIdentityFile(gpa, io, id_path, &sk_r);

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

    var entries_buf: [caisson.bundle.MAX_ENTRIES]caisson.bundle.Entry = undefined;
    const entries = try caisson.bundle.unsealManifestXWing(
        age_blob,
        &sk_r,
        pt_scratch,
        &entries_buf,
        storage_buf,
    );

    var child_env = try env_map.clone(gpa);
    defer {
        for (entries) |entry| {
            if (child_env.get(entry.key)) |val| {
                caisson.wipe.slice(@constCast(val));
            }
        }
        child_env.deinit();
    }

    for (entries) |entry| {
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
        "caisson {s} — post-quantum age v1.3 sealing kernel\n" ++
            "usage:\n" ++
            "  caisson keygen [-o <identity-file>]\n" ++
            "  caisson seal -r <recipient> [-r ...] [-R <recipients-file>] [-i <in>] [-o <out>]\n" ++
            "  caisson unseal [-k <identity-file>] [-i <in>] [-o <out>]\n" ++
            "  caisson run [-k <identity-file>] [--] <bundle.age> -- <cmd> [args...]\n" ++
            "  caisson [--version | --help]\n",
        .{caisson.versionSlice()},
    );
    try stdout.flush();
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(arena);
    const io = init.io;

    var stdout_buf: [1024]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const stdout = &stdout_fw.interface;

    var stderr_buf: [1024]u8 = undefined;
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr = &stderr_fw.interface;

    switch (parseCommand(args)) {
        .version => {
            try stdout.print("caisson {s}\n", .{caisson.versionSlice()});
            try stdout.flush();
        },
        .help => try printHelp(stdout),
        .keygen => runKeygen(io, args, stderr) catch |err| {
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
        .run => {
            const code = runExec(gpa, io, init.environ_map, args) catch |err| {
                try stderr.print("caisson run: {s}\n", .{@errorName(err)});
                try stderr.flush();
                std.process.exit(1);
            };
            if (code != 0) std.process.exit(code);
        },
        .unknown => {
            try stderr.print("caisson: unknown command '{s}'\n", .{args[1]});
            try stderr.flush();
            std.process.exit(2);
        },
    }
}

test "parseCommand recognizes all Stage 1 commands" {
    try std.testing.expectEqual(Command.help, parseCommand(&.{"caisson"}));
    try std.testing.expectEqual(Command.help, parseCommand(&.{ "caisson", "--help" }));
    try std.testing.expectEqual(Command.version, parseCommand(&.{ "caisson", "--version" }));
    try std.testing.expectEqual(Command.keygen, parseCommand(&.{ "caisson", "keygen" }));
    try std.testing.expectEqual(Command.seal, parseCommand(&.{ "caisson", "seal" }));
    try std.testing.expectEqual(Command.unseal, parseCommand(&.{ "caisson", "unseal" }));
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
