const std = @import("std");
const Io = std.Io;

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_WALK_FILES = 1024;

const Entry = struct {
    path: []const u8,
    code_lines: usize,
    test_lines: usize,
    target: []const u8,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const stdout = &stdout_fw.interface;

    var entries: std.ArrayList(Entry) = .empty;
    defer {
        for (entries.items) |e| gpa.free(e.path);
        entries.deinit(gpa);
    }

    try collectDir(gpa, io, "src", "zig build test-core", &entries);
    try collectDir(gpa, io, "cmd", "zig build test-cli", &entries);
    try collectDir(gpa, io, "client", "zig build test-client", &entries);
    try collectDir(gpa, io, "tests", "zig build test-vectors", &entries);
    try collectDir(gpa, io, "tools", "zig build audit", &entries);
    try collectDir(gpa, io, "examples", "zig build consumer-smoke", &entries);

    std.mem.sort(Entry, entries.items, {}, struct {
        fn lessThan(_: void, a: Entry, b: Entry) bool {
            return std.mem.lessThan(u8, a.path, b.path);
        }
    }.lessThan);

    var total_code: usize = 0;
    var total_test: usize = 0;

    try stdout.print("caisson audit-map (file -> verification target)\n", .{});
    for (entries.items) |e| {
        total_code += e.code_lines;
        total_test += e.test_lines;
        try stdout.print("  {s:<42} code:{d:>5}  test:{d:>5}  -> {s}\n", .{
            e.path,
            e.code_lines,
            e.test_lines,
            e.target,
        });
    }
    try stdout.print("total: {d} files, code:{d}, test:{d}\n", .{
        entries.items.len,
        total_code,
        total_test,
    });
    try stdout.flush();
}

fn mapSourceTarget(full_path: []const u8, default_target: []const u8) []const u8 {
    if (std.mem.eql(u8, full_path, "src/freestanding_check.zig")) {
        return "zig build audit (freestanding)";
    }
    if (std.mem.eql(u8, full_path, "tests/oracle_age.zig")) {
        return "zig build oracle -Doracle=true";
    }
    if (std.mem.eql(u8, full_path, "tests/stream_cli.zig")) {
        return "zig build test-stream";
    }
    if (std.mem.eql(u8, full_path, "tests/mobile_pic_probe.zig")) {
        return "zig build check-mobile-pic";
    }
    if (std.mem.eql(u8, full_path, "src/otp.zig")) {
        return "zig build test-otp";
    }
    if (std.mem.eql(u8, full_path, "src/vault.zig") or
        std.mem.eql(u8, full_path, "src/vault_index.zig"))
    {
        return "zig build test-vault";
    }
    if (std.mem.eql(u8, full_path, "src/capsule.zig") or
        std.mem.eql(u8, full_path, "src/revocation.zig"))
    {
        return "zig build test-capsule";
    }
    if (std.mem.eql(u8, full_path, "src/oauth.zig") or
        std.mem.eql(u8, full_path, "src/audit_log.zig"))
    {
        return "zig build test-oauth";
    }
    if (std.mem.eql(u8, full_path, "src/broker.zig") or
        std.mem.eql(u8, full_path, "src/capability_handle.zig"))
    {
        return "zig build test-broker";
    }
    if (std.mem.eql(u8, full_path, "src/wipe.zig") or
        std.mem.eql(u8, full_path, "src/bech32.zig") or
        std.mem.eql(u8, full_path, "src/hpke.zig") or
        std.mem.eql(u8, full_path, "src/stanza.zig") or
        std.mem.eql(u8, full_path, "src/stream.zig") or
        std.mem.eql(u8, full_path, "src/bundle.zig"))
    {
        return "zig build test-age";
    }
    return default_target;
}

fn collectDir(
    gpa: std.mem.Allocator,
    io: Io,
    subpath: []const u8,
    target: []const u8,
    entries: *std.ArrayList(Entry),
) !void {
    var dir = Io.Dir.cwd().openDir(io, subpath, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(gpa);
    defer walker.deinit();

    var seen: usize = 0;
    while (try walker.next(io)) |entry| {
        seen += 1;
        if (seen > MAX_WALK_FILES) return error.TooManyFiles;
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const full_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ subpath, entry.path });
        errdefer gpa.free(full_path);

        const content = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(MAX_FILE_BYTES));
        defer gpa.free(content);

        const counts = countLines(content);
        const mapped = mapSourceTarget(full_path, target);

        try entries.append(gpa, .{
            .path = full_path,
            .code_lines = counts.code,
            .test_lines = counts.tests,
            .target = mapped,
        });
    }
}

const LineCounts = struct {
    code: usize,
    tests: usize,
};

fn countLines(content: []const u8) LineCounts {
    var code: usize = 0;
    var tests: usize = 0;
    var in_test = false;
    var brace_depth: usize = 0;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");
        if (!in_test and std.mem.startsWith(u8, trimmed, "test ")) {
            in_test = true;
            brace_depth = 0;
        }
        if (in_test) {
            tests += 1;
            if (std.mem.startsWith(u8, trimmed, "\\\\")) continue;

            var quote: ?u8 = null;
            var escaped = false;
            var i: usize = 0;
            while (i < trimmed.len) : (i += 1) {
                const c = trimmed[i];
                if (quote) |q| {
                    if (escaped) {
                        escaped = false;
                    } else if (c == '\\') {
                        escaped = true;
                    } else if (c == q) {
                        quote = null;
                    }
                    continue;
                }
                if (c == '/' and i + 1 < trimmed.len and trimmed[i + 1] == '/') {
                    break;
                }
                if (c == '"' or c == '\'') {
                    quote = c;
                    continue;
                }
                if (c == '{') {
                    brace_depth += 1;
                } else if (c == '}' and brace_depth > 0) {
                    brace_depth -= 1;
                    if (brace_depth == 0) in_test = false;
                }
            }
        } else {
            code += 1;
        }
    }
    return .{ .code = code, .tests = tests };
}

test "countLines ignores braces inside strings and comments" {
    const sample =
        \\pub fn f() void {}
        \\test "braces in string and comment" {
        \\    // comment with } brace
        \\    try std.testing.expectEqualStrings("}", "}");
        \\}
    ;
    const counts = countLines(sample);
    try std.testing.expectEqual(@as(usize, 1), counts.code);
    try std.testing.expectEqual(@as(usize, 4), counts.tests);
}

test "mapSourceTarget maps each subsystem to its per-package test target" {
    try std.testing.expectEqualStrings("zig build test-age", mapSourceTarget("src/bundle.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-otp", mapSourceTarget("src/otp.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-vault", mapSourceTarget("src/vault.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-capsule", mapSourceTarget("src/capsule.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-oauth", mapSourceTarget("src/oauth.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-broker", mapSourceTarget("src/broker.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-broker", mapSourceTarget("src/capability_handle.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-stream", mapSourceTarget("tests/stream_cli.zig", "zig build test-vectors"));
    try std.testing.expectEqualStrings("zig build test-core", mapSourceTarget("src/session.zig", "zig build test-core"));
    try std.testing.expectEqualStrings("zig build test-core", mapSourceTarget("src/root.zig", "zig build test-core"));
}
