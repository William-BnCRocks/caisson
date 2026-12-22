//! Drives the real `caisson` binary over a file larger than its memory budget.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const build_options = @import("build_options");

const Sha256 = std.crypto.hash.sha2.Sha256;

/// Over 20 MiB, and not a whole number of chunks.
const PLAINTEXT_LEN: u64 = 24 * 1024 * 1024 + 12_345;
/// Well below the input size, so a CLI that buffers the whole file cannot pass.
const MAX_PEAK_RSS: usize = 16 * 1024 * 1024;

const Cli = struct {
    io: Io,
    exe: []const u8,
    dir: Io.Dir,

    const Streams = struct {
        stdin: ?[]const u8 = null,
        stdout: ?[]const u8 = null,
        truncate_stdout: bool = true,
    };

    /// Runs `caisson` in the test directory and returns whether it exited with 0.
    fn run(self: Cli, args: []const []const u8, streams: Streams) !bool {
        var argv_buf: [16][]const u8 = undefined;
        argv_buf[0] = self.exe;
        @memcpy(argv_buf[1..][0..args.len], args);

        const stdin: ?Io.File = if (streams.stdin) |p| try self.dir.openFile(self.io, p, .{}) else null;
        defer if (stdin) |f| f.close(self.io);
        const stdout: ?Io.File = if (streams.stdout) |p| try self.dir.createFile(self.io, p, .{ .truncate = streams.truncate_stdout }) else null;
        defer if (stdout) |f| f.close(self.io);

        var child = try std.process.spawn(self.io, .{
            .argv = argv_buf[0 .. args.len + 1],
            .cwd = .{ .dir = self.dir },
            .stdin = if (stdin) |f| .{ .file = f } else .ignore,
            .stdout = if (stdout) |f| .{ .file = f } else .ignore,
            .stderr = .ignore,
            .request_resource_usage_statistics = true,
        });
        const term = try child.wait(self.io);
        const peak = child.resource_usage_statistics.getMaxRss() orelse return error.PeakRssUnavailable;
        if (peak > MAX_PEAK_RSS) {
            std.debug.print("caisson {s}: peak RSS {d} bytes\n", .{ args[0], peak });
            return error.PeakRssTooHigh;
        }
        return term.success();
    }

    fn unsealFile(self: Cli) !bool {
        return self.run(&.{ "unseal", "-k", "id.txt", "-i", "big.sealed", "-o", "opened.bin" }, .{});
    }

    fn hash(self: Cli, path: []const u8) ![Sha256.digest_length]u8 {
        const file = try self.dir.openFile(self.io, path, .{});
        defer file.close(self.io);
        var reader = file.readerStreaming(self.io, &.{});
        var hasher: Sha256 = .init(.{});
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = try reader.interface.readSliceShort(&buf);
            hasher.update(buf[0..n]);
            if (n < buf.len) return hasher.finalResult();
        }
    }

    fn size(self: Cli, path: []const u8) !u64 {
        return (try self.dir.statFile(self.io, path, .{})).size;
    }

    /// Reading `input` while stdout is `file`, the same file, must fail and change nothing.
    /// Stdout starts at offset 0 here, so a regression ends instead of filling the disk.
    fn expectAliasRejected(self: Cli, args: []const []const u8, input: []const u8, file: []const u8) !void {
        const before = try self.hash(file);
        try std.testing.expect(!try self.run(args, .{
            .stdin = input,
            .stdout = file,
            .truncate_stdout = false,
        }));
        try std.testing.expectEqual(before, try self.hash(file));
    }

    /// A failed unseal must leave the old output alone and no temporary file behind.
    fn expectRejected(self: Cli) !void {
        const sentinel = "previous output";
        try self.dir.writeFile(self.io, .{ .sub_path = "opened.bin", .data = sentinel });
        try std.testing.expect(!try self.unsealFile());
        var buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings(sentinel, try self.dir.readFile(self.io, "opened.bin", &buf));

        var it = self.dir.iterate();
        while (try it.next(self.io)) |entry| {
            try std.testing.expect(!std.mem.startsWith(u8, entry.name, ".caisson.tmp."));
        }

        // An input that can be reread is authenticated in full before stdout gets any of it.
        try std.testing.expect(!try self.run(&.{ "unseal", "-k", "id.txt" }, .{
            .stdin = "big.sealed",
            .stdout = "stdout.bin",
        }));
        try std.testing.expectEqual(@as(u64, 0), try self.size("stdout.bin"));
    }
};

fn writePlaintext(io: Io, dir: Io.Dir, path: []const u8) !void {
    const file = try dir.createFile(io, path, .{});
    defer file.close(io);
    var prng: std.Random.DefaultPrng = .init(0x5ea1);
    var buf: [64 * 1024]u8 = undefined;
    var left = PLAINTEXT_LEN;
    while (left > 0) {
        const chunk = buf[0..@intCast(@min(left, buf.len))];
        prng.random().bytes(chunk);
        try file.writeStreamingAll(io, chunk);
        left -= chunk.len;
    }
}

test "CLI streams a file over 20 MiB in bounded memory and rejects a damaged tail" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // The build passes a path relative to its own directory, but the CLI runs in `tmp`.
    const exe = try Io.Dir.cwd().realPathFileAlloc(io, build_options.caisson_exe, std.testing.allocator);
    defer std.testing.allocator.free(exe);
    const cli: Cli = .{ .io = io, .exe = exe, .dir = tmp.dir };

    try std.testing.expect(try cli.run(&.{ "keygen", "-o", "id.txt" }, .{}));
    var id_buf: [4096]u8 = undefined;
    const id_text = try tmp.dir.readFile(io, "id.txt", &id_buf);
    const recipient_prefix = "# public key: ";
    const recipient_end = std.mem.indexOfScalar(u8, id_text, '\n').?;
    const recipient = id_text[recipient_prefix.len..recipient_end];

    try writePlaintext(io, tmp.dir, "big.bin");
    const expected = try cli.hash("big.bin");

    // Seal, inspect, unseal.
    try std.testing.expect(try cli.run(&.{ "seal", "-r", recipient, "-i", "big.bin", "-o", "big.sealed" }, .{}));
    try std.testing.expect(try cli.run(&.{ "inspect", "--strict", "big.sealed" }, .{ .stdout = "posture.txt" }));
    var posture_buf: [512]u8 = undefined;
    const posture = try tmp.dir.readFile(io, "posture.txt", &posture_buf);
    try std.testing.expect(std.mem.startsWith(u8, posture, "posture: pq_only"));
    const offset_key = "payload_offset: ";
    const offset_at = std.mem.indexOf(u8, posture, offset_key).? + offset_key.len;
    const offset_text = std.mem.trimEnd(u8, posture[offset_at..], "\r\n");
    const payload_offset = try std.fmt.parseInt(u64, offset_text, 10);
    const sealed_len = try cli.size("big.sealed");
    try std.testing.expectEqual(
        payload_offset + try caisson.stream.encryptedPayloadLen(PLAINTEXT_LEN),
        sealed_len,
    );
    try std.testing.expect(try cli.unsealFile());
    try std.testing.expectEqual(expected, try cli.hash("opened.bin"));

    // The same through redirected stdin and stdout.
    try std.testing.expect(try cli.run(&.{ "unseal", "-k", "id.txt" }, .{
        .stdin = "big.sealed",
        .stdout = "stdout.bin",
    }));
    try std.testing.expectEqual(expected, try cli.hash("stdout.bin"));

    // Stdout may not be the input, even through a hard link.
    try cli.expectAliasRejected(&.{ "seal", "-r", recipient }, "big.bin", "big.bin");
    try cli.expectAliasRejected(&.{ "unseal", "-k", "id.txt" }, "big.sealed", "big.sealed");
    if (builtin.os.tag != .windows) {
        try tmp.dir.hardLink("big.bin", tmp.dir, "big.hardlink", io, .{});
        try cli.expectAliasRejected(&.{ "seal", "-r", recipient }, "big.hardlink", "big.bin");
    }

    const sealed = try tmp.dir.openFile(io, "big.sealed", .{ .mode = .read_write });
    defer sealed.close(io);

    // One flipped bit in the last tag.
    var last: [1]u8 = undefined;
    try std.testing.expectEqual(1, try sealed.readPositionalAll(io, &last, sealed_len - 1));
    try sealed.writePositionalAll(io, &.{last[0] ^ 1}, sealed_len - 1);
    try cli.expectRejected();
    try sealed.writePositionalAll(io, &last, sealed_len - 1);

    // One byte missing, then the whole final chunk missing.
    try sealed.setLength(io, sealed_len - 1);
    try cli.expectRejected();
    const full_chunks = PLAINTEXT_LEN / caisson.stream.CHUNK_SIZE;
    try sealed.setLength(
        io,
        payload_offset + caisson.stream.NONCE_LEN + full_chunks * caisson.stream.ENCRYPTED_CHUNK_SIZE,
    );
    try cli.expectRejected();
}
