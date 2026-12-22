const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const store = @import("vault_store.zig");

const IO_BUFFER_LEN = 4096;
/// The number of links Linux follows before it reports a loop.
const MAX_SYMLINKS = 40;

/// The input of a seal or unseal: a named file, or stdin.
const Input = struct {
    file: Io.File,
    owned: bool,
    reader: Io.File.Reader,

    fn open(self: *Input, io: Io, path: ?[]const u8, buffer: []u8) !void {
        self.file = if (path) |p| try Io.Dir.cwd().openFile(io, p, .{}) else .stdin();
        self.owned = path != null;
        self.reader = .init(self.file, io, buffer);
        // Positional reads start at offset 0. An inherited stdin may already be further along.
        self.reader.mode = .streaming;
    }

    fn close(self: *Input, io: Io) void {
        if (self.owned) self.file.close(io);
        self.owned = false;
    }

    /// Fails when the kind of input is unknown, so a regular file is never treated as a pipe.
    fn canRewind(self: *const Input, io: Io) !bool {
        const st = try self.file.stat(io);
        return st.kind == .file;
    }

    /// Fails when stdout is the file being read, under any name. Writing would then change the
    /// input, and appending to it could go on until the disk is full.
    fn rejectStdoutAlias(self: *const Input, io: Io) !void {
        const in = try self.file.stat(io);
        if (in.kind != .file) return;
        const out = try Io.File.stdout().stat(io);
        // `Stat` has no device number. Size and change time tell apart files on different
        // filesystems that happen to share an inode number.
        if (out.kind == .file and out.inode == in.inode and out.size == in.size and
            out.ctime.nanoseconds == in.ctime.nanoseconds) return error.OutputIsInput;
    }

    /// Returns to where this process started reading, which is not always offset 0.
    fn rewind(self: *Input) !void {
        try self.reader.seekBy(-@as(i64, @intCast(self.reader.logicalPos())));
    }
};

/// Where sealed bytes go. A regular file is replaced atomically, so it may also be the input.
/// Pipes and devices are written directly, because renaming over them would destroy them.
const SealOutput = union(enum) {
    direct: struct { file: Io.File, owned: bool },
    atomic: store.AtomicFile,

    fn open(gpa: std.mem.Allocator, io: Io, path: ?[]const u8) !SealOutput {
        const p = path orelse return .{ .direct = .{ .file = .stdout(), .owned = false } };
        const existing = Io.Dir.cwd().statFile(io, p, .{}) catch |err| switch (err) {
            error.FileNotFound => {
                var arena: std.heap.ArenaAllocator = .init(gpa);
                defer arena.deinit();
                const target = try resolveMissing(arena.allocator(), io, p);
                return .{ .atomic = try .create(gpa, io, target, .default_file) };
            },
            else => return err,
        };
        if (existing.kind != .file) {
            const file = try Io.Dir.cwd().createFile(io, p, .{ .truncate = false });
            return .{ .direct = .{ .file = file, .owned = true } };
        }
        // Write through a symlink instead of replacing the link itself.
        const real_path = try Io.Dir.cwd().realPathFileAlloc(io, p, gpa);
        defer gpa.free(real_path);
        const permissions: Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else existing.permissions;
        return .{ .atomic = try .create(gpa, io, real_path, permissions) };
    }

    fn handle(self: *const SealOutput) Io.File {
        return switch (self.*) {
            .direct => |d| d.file,
            .atomic => |a| a.file,
        };
    }

    fn deinit(self: *SealOutput, io: Io) void {
        switch (self.*) {
            .direct => |d| if (d.owned) d.file.close(io),
            .atomic => |*a| a.deinit(),
        }
    }
};

/// Follows symlinks from `path` to the name where the missing file belongs.
fn resolveMissing(arena: std.mem.Allocator, io: Io, path: []const u8) ![]const u8 {
    var current = path;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    for (0..MAX_SYMLINKS) |_| {
        const len = Io.Dir.cwd().readLink(io, current, &buf) catch |err| switch (err) {
            error.FileNotFound, error.NotLink => return current,
            else => return err,
        };
        const target = buf[0..len];
        const link_dir = std.fs.path.dirname(current);
        current = if (link_dir == null or std.fs.path.isAbsolute(target))
            try arena.dupe(u8, target)
        else
            try std.fs.path.join(arena, &.{ link_dir.?, target });
    }
    return error.SymLinkLoop;
}

/// Replaces the generic reader and writer failures with the file error behind them.
fn ioCause(err: anyerror, reader: *const Io.File.Reader, writer: ?*const Io.File.Writer) anyerror {
    return switch (err) {
        error.ReadFailed => reader.err orelse err,
        error.WriteFailed => if (writer) |w| w.err orelse err else err,
        else => err,
    };
}

pub fn runSeal(gpa: std.mem.Allocator, io: Io, args: []const []const u8) !void {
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
            try store.parseRecipientsFile(gpa, io, args[i + 1], &recipients, &rec_count);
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

    var in_buf: [IO_BUFFER_LEN]u8 = undefined;
    defer caisson.wipe.array(in_buf.len, &in_buf);
    var input: Input = undefined;
    try input.open(io, in_path, &in_buf);
    defer input.close(io);

    if (out_path == null) try input.rejectStdoutAlias(io);
    var output = try SealOutput.open(gpa, io, out_path);
    defer output.deinit(io);
    var out_buf: [IO_BUFFER_LEN]u8 = undefined;
    var writer: Io.File.Writer = .initStreaming(output.handle(), io, &out_buf);

    var file_key: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer file_key.deinit();
    var payload_nonce: [caisson.stream.NONCE_LEN]u8 = undefined;
    defer caisson.wipe.array(payload_nonce.len, &payload_nonce);
    var seeds: [caisson.bundle.MAX_RECIPIENTS]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();
    try store.fillSealRandom(io, &file_key, &payload_nonce, seeds[0..rec_count]);

    const scratch = try gpa.create(caisson.bundle.StreamScratch);
    defer gpa.destroy(scratch);
    caisson.bundle.sealStream(
        recipients[0..rec_count],
        &file_key,
        &payload_nonce,
        seeds[0..rec_count],
        &input.reader.interface,
        &writer.interface,
        scratch,
    ) catch |err| return ioCause(err, &input.reader, &writer);
    writer.interface.flush() catch |err| return ioCause(err, &input.reader, &writer);

    // Windows cannot replace a file that is still open, and the output may be the input.
    input.close(io);
    if (output == .atomic) try output.atomic.publish();
}

pub fn runUnseal(
    gpa: std.mem.Allocator,
    io: Io,
    env_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var identity_path: ?[]const u8 = null;
    var in_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var policy: caisson.stanza.PqPolicy = .strict_pq;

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
            policy = .allow_mixed;
            i += 1;
        } else {
            return error.UnknownFlag;
        }
    }

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    try store.loadIdentity(gpa, io, env_map, identity_path, &sk);

    var in_buf: [IO_BUFFER_LEN]u8 = undefined;
    var input: Input = undefined;
    try input.open(io, in_path, &in_buf);
    defer input.close(io);

    const scratch = try gpa.create(caisson.bundle.StreamScratch);
    defer gpa.destroy(scratch);

    var out_buf: [IO_BUFFER_LEN]u8 = undefined;
    defer caisson.wipe.array(out_buf.len, &out_buf);

    if (out_path) |p| {
        // Plaintext appears under its real name only after the final chunk authenticates.
        var output: store.AtomicFile = try .create(gpa, io, p, store.secretPerms());
        defer output.deinit();
        var writer: Io.File.Writer = .initStreaming(output.file, io, &out_buf);
        try unsealTo(&input, &sk, policy, &writer, scratch);
        input.close(io);
        return output.publish();
    }

    try input.rejectStdoutAlias(io);
    // Stdout cannot be taken back, so authenticate the whole input first when it can be reread.
    // From a pipe, each chunk is released once it authenticates.
    if (try input.canRewind(io)) {
        var discard: Io.Writer.Discarding = .init(&.{});
        caisson.bundle.unsealXWingStream(&input.reader.interface, &sk, policy, &discard.writer, scratch) catch |err|
            return ioCause(err, &input.reader, null);
        try input.rewind();
    }
    var writer: Io.File.Writer = .initStreaming(.stdout(), io, &out_buf);
    try unsealTo(&input, &sk, policy, &writer, scratch);
}

fn unsealTo(
    input: *Input,
    sk: *const caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN),
    policy: caisson.stanza.PqPolicy,
    writer: *Io.File.Writer,
    scratch: *caisson.bundle.StreamScratch,
) !void {
    caisson.bundle.unsealXWingStream(&input.reader.interface, sk, policy, &writer.interface, scratch) catch |err|
        return ioCause(err, &input.reader, writer);
    writer.interface.flush() catch |err| return ioCause(err, &input.reader, writer);
}

const TestFiles = struct {
    tmp: std.testing.TmpDir,
    dir_buf: [std.fs.max_path_bytes]u8 = undefined,
    dir_len: usize = 0,
    recipient_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined,
    recipient: []const u8 = "",
    env: std.process.Environ.Map,
    arena: std.heap.ArenaAllocator,

    fn init(self: *TestFiles) !void {
        const io = std.testing.io;
        self.* = .{
            .tmp = std.testing.tmpDir(.{ .iterate = true }),
            .env = .init(std.testing.allocator),
            .arena = .init(std.testing.allocator),
        };
        self.dir_len = try self.tmp.dir.realPath(io, &self.dir_buf);

        var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
        @memset(sk.asMutSlice(), 0x2a);
        var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
        try caisson.hpke.XWing.derivePublicKey(&sk, &pk);
        self.recipient = try caisson.bech32.encodePqRecipient(&pk, &self.recipient_buf);
        var id_buf: [caisson.bech32.MAX_ENCODED_LEN]u8 = undefined;
        try self.write("id.txt", try caisson.bech32.encodePqIdentity(&sk, &id_buf));
    }

    fn deinit(self: *TestFiles) void {
        self.arena.deinit();
        self.env.deinit();
        self.tmp.cleanup();
    }

    fn path(self: *TestFiles, name: []const u8) ![]const u8 {
        return std.fs.path.join(self.arena.allocator(), &.{ self.dir_buf[0..self.dir_len], name });
    }

    fn write(self: *TestFiles, name: []const u8, data: []const u8) !void {
        try self.tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = data });
    }

    fn read(self: *TestFiles, name: []const u8) ![]u8 {
        return self.tmp.dir.readFileAlloc(std.testing.io, name, self.arena.allocator(), .limited(8 << 20));
    }

    fn seal(self: *TestFiles, gpa: std.mem.Allocator, in: []const u8, out: []const u8) !void {
        try runSeal(gpa, std.testing.io, &.{
            "caisson", "seal", "-r", self.recipient, "-i", try self.path(in), "-o", try self.path(out),
        });
    }

    fn unseal(self: *TestFiles, gpa: std.mem.Allocator, io: Io, in: []const u8, out: []const u8) !void {
        try runUnseal(gpa, io, &self.env, &.{
            "caisson", "unseal",
            "-k",      try self.path("id.txt"),
            "-i",      try self.path(in),
            "-o",      try self.path(out),
        });
    }

    fn countTemporaryFiles(self: *TestFiles) !usize {
        var count: usize = 0;
        var it = self.tmp.dir.iterate();
        while (try it.next(std.testing.io)) |entry| {
            if (std.mem.startsWith(u8, entry.name, ".caisson.tmp.")) count += 1;
        }
        return count;
    }
};

test "seal and unseal use less heap than the file they process" {
    var files: TestFiles = undefined;
    try files.init();
    defer files.deinit();

    const plaintext = try files.arena.allocator().alloc(u8, 1536 * 1024 + 9);
    for (plaintext, 0..) |*b, i| b.* = @truncate(i *% 167 +% (i >> 11));
    try files.write("plain", plaintext);

    const heap = try std.testing.allocator.alloc(u8, plaintext.len / 2);
    defer std.testing.allocator.free(heap);
    var fba: std.heap.FixedBufferAllocator = .init(heap);
    try files.seal(fba.allocator(), "plain", "sealed");
    fba.reset();
    try files.unseal(fba.allocator(), std.testing.io, "sealed", "opened");
    try std.testing.expectEqualSlices(u8, plaintext, try files.read("opened"));
}

test "seal replaces its own input and writes through a symlink" {
    var files: TestFiles = undefined;
    try files.init();
    defer files.deinit();
    const gpa = std.testing.allocator;

    try files.write("data", "sealed in place");
    try files.seal(gpa, "data", "data");
    try files.unseal(gpa, std.testing.io, "data", "data");
    try std.testing.expectEqualStrings("sealed in place", try files.read("data"));
    try std.testing.expectEqual(@as(usize, 0), try files.countTemporaryFiles());

    if (builtin.os.tag == .windows) return; // Creating symlinks needs extra privileges there.
    try files.write("target", "old");
    try files.tmp.dir.symLink(std.testing.io, "target", "link", .{});
    try files.seal(gpa, "data", "link");
    const link = try files.tmp.dir.statFile(std.testing.io, "link", .{ .follow_symlinks = false });
    try std.testing.expectEqual(Io.File.Kind.sym_link, link.kind);
    try files.unseal(gpa, std.testing.io, "target", "opened");
    try std.testing.expectEqualStrings("sealed in place", try files.read("opened"));
}

test "seal creates the missing target of a symlink" {
    if (builtin.os.tag == .windows) return error.SkipZigTest; // Creating symlinks needs extra privileges there.
    const io = std.testing.io;
    var files: TestFiles = undefined;
    try files.init();
    defer files.deinit();
    const gpa = std.testing.allocator;

    try files.write("data", "through the link");
    try files.tmp.dir.createDir(io, "sub", .default_dir);
    // One relative link in another directory, then one absolute link.
    try files.tmp.dir.symLink(io, "sub/second", "first", .{});
    try files.tmp.dir.symLink(io, "../third", "sub/second", .{});
    try files.tmp.dir.symLink(io, try files.path("target"), "third", .{});
    try files.seal(gpa, "data", "first");

    for ([_][]const u8{ "first", "sub/second", "third" }) |name| {
        const link = try files.tmp.dir.statFile(io, name, .{ .follow_symlinks = false });
        try std.testing.expectEqual(Io.File.Kind.sym_link, link.kind);
    }
    try files.unseal(gpa, io, "target", "opened");
    try std.testing.expectEqualStrings("through the link", try files.read("opened"));
}

test "unseal to stdout fails when it cannot tell a file from a pipe" {
    const io = std.testing.io;
    var files: TestFiles = undefined;
    try files.init();
    defer files.deinit();
    // Not a sealed file, so a regression fails here without writing to the test's stdout.
    try files.write("damaged", "not sealed");

    var vtable = io.vtable.*;
    vtable.fileStat = struct {
        fn fail(_: ?*anyopaque, _: Io.File) Io.File.StatError!Io.File.Stat {
            return error.AccessDenied;
        }
    }.fail;
    const no_stat: Io = .{ .userdata = io.userdata, .vtable = &vtable };

    var buf: [16]u8 = undefined;
    var input: Input = undefined;
    try input.open(io, try files.path("damaged"), &buf);
    defer input.close(io);
    try std.testing.expect(try input.canRewind(io));
    try std.testing.expectError(error.AccessDenied, input.canRewind(no_stat));
    try std.testing.expectError(error.AccessDenied, runUnseal(std.testing.allocator, no_stat, &files.env, &.{
        "caisson", "unseal", "-k", try files.path("id.txt"), "-i", try files.path("damaged"),
    }));
}

test "unseal never publishes partial plaintext when any write step fails" {
    const FaultingIo = @import("vfs_fault_test.zig").FaultingIo;
    var files: TestFiles = undefined;
    try files.init();
    defer files.deinit();
    const gpa = std.testing.allocator;

    const plaintext = try files.arena.allocator().alloc(u8, caisson.stream.CHUNK_SIZE + 500);
    @memset(plaintext, 'n');
    try files.write("plain", plaintext);
    try files.seal(gpa, "plain", "sealed");

    var discover: FaultingIo = .init(std.testing.io, null, .none);
    try files.unseal(gpa, discover.io(), "sealed", "opened");
    try std.testing.expect(discover.op_count >= 5); // create, two chunks, sync, rename

    for (1..discover.op_count + 1) |cut| {
        try files.write("opened", "old");
        var faulty: FaultingIo = .init(std.testing.io, cut, .enospc_or_io);
        const result = files.unseal(gpa, faulty.io(), "sealed", "opened");
        try std.testing.expect(faulty.fault_triggered);
        try std.testing.expect(std.meta.isError(result));
        const on_disk = try files.read("opened");
        try std.testing.expect(std.mem.eql(u8, on_disk, "old") or std.mem.eql(u8, on_disk, plaintext));
        try std.testing.expectEqual(@as(usize, 0), try files.countTemporaryFiles());
    }
}
