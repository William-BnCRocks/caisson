const std = @import("std");
const Io = std.Io;
const caisson = @import("caisson");

pub const Command = enum {
    help,
    version,
    unknown,
};

pub fn parseCommand(args: []const []const u8) Command {
    if (args.len <= 1) return .help;
    const first = args[1];
    if (std.mem.eql(u8, first, "--version") or std.mem.eql(u8, first, "-V") or std.mem.eql(u8, first, "version")) {
        return .version;
    }
    if (std.mem.eql(u8, first, "--help") or std.mem.eql(u8, first, "-h") or std.mem.eql(u8, first, "help")) {
        return .help;
    }
    return .unknown;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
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
        .help => {
            try stdout.print(
                "caisson {s} — post-quantum age v1.3 sealing kernel\n" ++
                    "usage: caisson [--version | --help]\n",
                .{caisson.versionSlice()},
            );
            try stdout.flush();
        },
        .unknown => {
            try stderr.print("caisson: unknown command '{s}'\n", .{args[1]});
            try stderr.flush();
            std.process.exit(2);
        },
    }
}

test "parseCommand recognizes help, version, and unknown" {
    try std.testing.expectEqual(Command.help, parseCommand(&.{"caisson"}));
    try std.testing.expectEqual(Command.help, parseCommand(&.{ "caisson", "--help" }));
    try std.testing.expectEqual(Command.version, parseCommand(&.{ "caisson", "--version" }));
    try std.testing.expectEqual(Command.unknown, parseCommand(&.{ "caisson", "bogus" }));
}
