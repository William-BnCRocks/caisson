const std = @import("std");
const Io = std.Io;

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_WALK_FILES = 1024;

const forbidden_kernel_tokens = [_][]const u8{
    "std.process",
    "std.fs",
    "std.net",
    "std.os",
    "std.posix",
    "std.heap.page_allocator",
    "std.heap.c_allocator",
    "@cImport",
    "@extern",
};

const workaround_markers = [_][]const u8{
    "hack",
    "workaround",
    "release later",
    "temporary fix",
    "temporary hack",
    "temporary workaround",
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var stderr_buf: [4096]u8 = undefined;
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr = &stderr_fw.interface;

    var violations: usize = 0;

    violations += try scanDir(gpa, io, "src", true, stderr);
    violations += try scanDir(gpa, io, "cmd", false, stderr);
    violations += try scanDir(gpa, io, "tools", false, stderr);
    violations += try scanDir(gpa, io, "examples", false, stderr);

    const zon_content = try Io.Dir.cwd().readFileAlloc(io, "build.zig.zon", gpa, .limited(MAX_FILE_BYTES));
    defer gpa.free(zon_content);
    violations += try checkZonDependenciesContent("build.zig.zon", zon_content, stderr);

    try stderr.flush();
    if (violations > 0) {
        std.process.exit(1);
    }
}

fn scanDir(
    gpa: std.mem.Allocator,
    io: Io,
    subpath: []const u8,
    enforce_kernel_purity: bool,
    stderr: *Io.Writer,
) !usize {
    var dir = Io.Dir.cwd().openDir(io, subpath, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return 0,
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(gpa);
    defer walker.deinit();

    var violations: usize = 0;
    var seen: usize = 0;
    while (try walker.next(io)) |entry| {
        seen += 1;
        if (seen > MAX_WALK_FILES) {
            try stderr.print("audit-boundaries: exceeded MAX_WALK_FILES in {s}\n", .{subpath});
            return violations + 1;
        }
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const full_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ subpath, entry.path });
        defer gpa.free(full_path);

        const content = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(MAX_FILE_BYTES));
        defer gpa.free(content);

        violations += try checkFile(full_path, content, enforce_kernel_purity, stderr);
    }
    return violations;
}

/// Returns the byte index of the first `//` comment token outside string literals.
fn findLineComment(line: []const u8) ?usize {
    var in_string = false;
    var escaped = false;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
            continue;
        }
        if (c == '/' and i + 1 < line.len and line[i + 1] == '/') {
            return i;
        }
    }
    return null;
}

fn checkFile(
    path: []const u8,
    content: []const u8,
    enforce_kernel_purity: bool,
    stderr: *Io.Writer,
) !usize {
    var violations: usize = 0;
    var line_no: usize = 0;
    var lines = std.mem.splitScalar(u8, content, '\n');

    const skip_self_markers = std.mem.eql(u8, path, "tools/audit_boundaries.zig");

    while (lines.next()) |raw_line| {
        line_no += 1;
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        const trimmed = std.mem.trimStart(u8, line, " \t");

        // Skip Zig multiline string literal lines (`\\...`).
        if (std.mem.startsWith(u8, trimmed, "\\\\")) continue;

        const comment_idx = findLineComment(line);

        if (!skip_self_markers) {
            if (comment_idx) |idx| {
                const comment = std.mem.trimStart(u8, line[idx + 2 ..], " \t/");
                for (workaround_markers) |marker| {
                    if (startsWithIgnoreCase(comment, marker)) {
                        try stderr.print(
                            "{s}:{d}: blocked workaround comment marker '{s}'\n",
                            .{ path, line_no, marker },
                        );
                        violations += 1;
                    }
                }
            }
        }

        if (enforce_kernel_purity) {
            const code_part = if (comment_idx) |idx| line[0..idx] else line;
            for (forbidden_kernel_tokens) |tok| {
                if (std.mem.indexOf(u8, code_part, tok) != null) {
                    try stderr.print(
                        "{s}:{d}: forbidden OS/allocator symbol '{s}' in pure kernel\n",
                        .{ path, line_no, tok },
                    );
                    violations += 1;
                }
            }
        }
    }
    return violations;
}

fn checkZonDependenciesContent(
    path: []const u8,
    content: []const u8,
    stderr: *Io.Writer,
) !usize {
    var violations: usize = 0;
    var in_deps = false;
    var dep_depth: usize = 0;
    var block_has_source = false;
    var block_has_lazy = false;
    var line_no: usize = 0;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        line_no += 1;
        const trimmed = std.mem.trimEnd(u8, raw_line, "\r");
        const line = if (findLineComment(trimmed)) |idx| trimmed[0..idx] else trimmed;

        var scan_slice = line;
        if (!in_deps) {
            if (std.mem.indexOf(u8, line, ".dependencies")) |idx| {
                in_deps = true;
                dep_depth = 0;
                scan_slice = line[idx + ".dependencies".len ..];
            } else {
                continue;
            }
        }

        var in_string = false;
        var escaped = false;
        var i: usize = 0;
        while (i < scan_slice.len) : (i += 1) {
            const c = scan_slice[i];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
                continue;
            }
            if (c == '"') {
                in_string = true;
                continue;
            }
            if (c == '{') {
                dep_depth += 1;
                if (dep_depth == 2) {
                    block_has_source = false;
                    block_has_lazy = false;
                }
            } else if (c == '}') {
                if (dep_depth == 2 and block_has_source and !block_has_lazy) {
                    try stderr.print(
                        "{s}:{d}: non-lazy runtime dependency is forbidden in root build.zig.zon\n",
                        .{ path, line_no },
                    );
                    violations += 1;
                }
                if (dep_depth > 0) dep_depth -= 1;
                if (dep_depth == 0) {
                    in_deps = false;
                    break;
                }
            } else if (dep_depth >= 2) {
                const rest = scan_slice[i..];
                if (std.mem.startsWith(u8, rest, ".url") or std.mem.startsWith(u8, rest, ".path")) {
                    block_has_source = true;
                } else if (std.mem.startsWith(u8, rest, ".lazy = true")) {
                    block_has_lazy = true;
                }
            }
        }
    }
    return violations;
}

fn startsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (haystack.len < needle.len) return false;
    for (needle, 0..) |nc, i| {
        if (std.ascii.toLower(haystack[i]) != std.ascii.toLower(nc)) return false;
    }
    return true;
}

test "checkFile rejects forbidden kernel symbol and accepts clean kernel" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    const bad = "const std = @import(\"std\");\npub fn f() void { std.process.exit(1); }\n";
    const bad_count = try checkFile("src/bad.zig", bad, true, &w);
    try std.testing.expectEqual(@as(usize, 1), bad_count);

    // Forbidden symbol after a URL string containing `//` must still be caught.
    w = .fixed(&out_buf);
    const bad_after_url = "const u = \"https://example.com\"; std.process.exit(1);\n";
    try std.testing.expectEqual(@as(usize, 1), try checkFile("src/bad.zig", bad_after_url, true, &w));

    w = .fixed(&out_buf);
    const good = "const std = @import(\"std\");\npub fn f(buf: []u8) void { std.crypto.secureZero(u8, buf); }\n";
    const good_count = try checkFile("src/good.zig", good, true, &w);
    try std.testing.expectEqual(@as(usize, 0), good_count);
}

test "checkFile rejects workaround comments but ignores string literals" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    const bad = "const x = 1; // workaround: fix later\n";
    try std.testing.expectEqual(@as(usize, 1), try checkFile("src/bad.zig", bad, true, &w));

    w = .fixed(&out_buf);
    const url_in_str = "const u = \"https://hack.example.com\";\n";
    try std.testing.expectEqual(@as(usize, 0), try checkFile("src/good.zig", url_in_str, true, &w));
}

test "checkZonDependenciesContent rejects non-lazy dep (multiline, inline HTTPS, spoofed string) and accepts lazy dep" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    const bad_zon =
        \\.{
        \\    .dependencies = .{
        \\        .foo = .{
        \\            .url = "https://example.com/foo.tar.gz",
        \\        },
        \\    },
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent("build.zig.zon", bad_zon, &w));

    w = .fixed(&out_buf);
    const bad_inline_https = ".{ .dependencies = .{ .foo = .{ .url = \"https://example.com/foo.tar.gz\" } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent("build.zig.zon", bad_inline_https, &w));

    w = .fixed(&out_buf);
    const bad_spoofed_lazy = ".{ .dependencies = .{ .foo = .{ .url = \"https://example.com/.lazy = true\" } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent("build.zig.zon", bad_spoofed_lazy, &w));

    w = .fixed(&out_buf);
    const good_zon =
        \\.{
        \\    .dependencies = .{
        \\        .oracle = .{
        \\            .url = "https://example.com/oracle.tar.gz",
        \\            .lazy = true,
        \\        },
        \\    },
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try checkZonDependenciesContent("build.zig.zon", good_zon, &w));
}
