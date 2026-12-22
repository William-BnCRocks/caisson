//! Fails when no test in the given test binaries matches `-Dtest-filter`.
//! Zig compiles a filter into the binary and calls an empty test run a success, so this asks
//! each binary which tests it contains, without running them.
const std = @import("std");
const Io = std.Io;
const ToRunner = std.zig.Client.Message;
const FromRunner = std.zig.Server.Message;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var stderr_buf: [4096]u8 = undefined;
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr = &stderr_fw.interface;

    var filters: std.ArrayList([]const u8) = .empty;
    var total: usize = 0;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--filter")) {
            i += 1;
            try filters.append(arena, args[i]);
            continue;
        }
        const names = listTests(arena, io, args[i]) catch |err| switch (err) {
            // What the OS reports for another platform's binary with no emulator registered.
            error.InvalidExe => {
                try stderr.print("test-filter: this machine cannot run {s}\n" ++
                    "test-filter: -Dtest-filter does not support foreign targets, even with -fqemu or -fwine; " ++
                    "remove the filter or -Dtarget\n", .{args[i]});
                try stderr.flush();
                std.process.exit(1);
            },
            else => return err,
        };
        for (names) |name| {
            try stderr.print("test-filter: {s}\n", .{name});
            total += 1;
        }
    }

    if (total == 0) {
        try stderr.writeAll("test-filter: no test in this step matches");
        for (filters.items) |filter| try stderr.print(" \"{s}\"", .{filter});
        try stderr.writeAll(" (names look like \"stream.test.<title>\"; matching is case-sensitive)\n");
    }
    try stderr.flush();
    if (total == 0) std.process.exit(1);
}

/// Returns the names compiled into the default Zig test runner at `exe`.
fn listTests(arena: std.mem.Allocator, io: Io, exe: []const u8) ![]const []const u8 {
    var child = try std.process.spawn(io, .{
        .argv = &.{ exe, "--listen=-" },
        .stdin = .pipe,
        .stdout = .pipe,
    });
    defer child.kill(io);

    var in_buf: [64]u8 = undefined;
    var to_runner = child.stdin.?.writerStreaming(io, &in_buf);
    for ([_]ToRunner.Tag{ .query_test_metadata, .exit }) |tag| {
        try to_runner.interface.writeStruct(ToRunner.Header{ .tag = tag, .bytes_len = 0 }, .little);
    }
    try to_runner.interface.flush();

    var out_buf: [4096]u8 = undefined;
    var from_runner = child.stdout.?.readerStreaming(io, &out_buf);
    const names = try readTestNames(arena, &from_runner.interface);
    const term = try child.wait(io);
    if (!term.success()) return error.TestRunnerFailed;
    return names;
}

fn readTestNames(arena: std.mem.Allocator, reader: *Io.Reader) ![]const []const u8 {
    while (true) {
        const header = try reader.takeStruct(FromRunner.Header, .little);
        if (header.tag != .test_metadata) {
            try reader.discardAll(header.bytes_len);
            continue;
        }
        const meta = try reader.takeStruct(FromRunner.TestMetadata, .little);
        const offsets = try arena.alloc(u32, meta.tests_len);
        for (offsets) |*offset| offset.* = try reader.takeInt(u32, .little);
        try reader.discardAll(@as(usize, meta.tests_len) * @sizeOf(u32)); // expected panic messages
        const strings = try reader.readAlloc(arena, meta.string_bytes_len);

        const names = try arena.alloc([]const u8, meta.tests_len);
        for (names, offsets) |*name, offset| name.* = std.mem.sliceTo(strings[offset..], 0);
        return names;
    }
}
