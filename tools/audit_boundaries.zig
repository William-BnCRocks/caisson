const std = @import("std");
const Io = std.Io;
const Ast = std.zig.Ast;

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
    const zon_z = try gpa.allocSentinel(u8, zon_content.len, 0);
    defer gpa.free(zon_z);
    @memcpy(zon_z, zon_content);
    violations += try checkZonDependenciesContent(gpa, "build.zig.zon", zon_z, stderr);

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

/// Returns the byte index of the first `//` comment token outside string and char literals.
fn findLineComment(line: []const u8) ?usize {
    var quote: ?u8 = null;
    var escaped = false;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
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
        if (c == '"' or c == '\'') {
            quote = c;
            continue;
        }
        if (c == '/' and i + 1 < line.len and line[i + 1] == '/') {
            return i;
        }
    }
    return null;
}

/// Returns true if `needle` appears in `code` outside double-quoted and char literals.
fn containsOutsideStrings(code: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or code.len < needle.len) return false;
    var quote: ?u8 = null;
    var escaped = false;
    var i: usize = 0;
    while (i < code.len) : (i += 1) {
        const c = code[i];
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
        if (c == '"' or c == '\'') {
            quote = c;
            continue;
        }
        if (std.mem.startsWith(u8, code[i..], needle)) {
            return true;
        }
    }
    return false;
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
                if (containsOutsideStrings(code_part, tok)) {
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

fn identifierMatches(gpa: std.mem.Allocator, token_slice: []const u8, expected: []const u8) !bool {
    if (std.mem.eql(u8, token_slice, expected)) return true;
    if (std.mem.startsWith(u8, token_slice, "@\"")) {
        const parsed = std.zig.string_literal.parseAlloc(gpa, token_slice[1..]) catch return false;
        defer gpa.free(parsed);
        return std.mem.eql(u8, parsed, expected);
    }
    return false;
}

fn checkZonDependenciesContent(
    gpa: std.mem.Allocator,
    path: []const u8,
    source_z: [:0]const u8,
    stderr: *Io.Writer,
) !usize {
    var tree = try Ast.parse(gpa, source_z, .{ .mode = .zon });
    defer tree.deinit(gpa);

    if (tree.errors.len > 0) {
        try stderr.print("{s}: failed to parse ZON manifest ({d} syntax errors)\n", .{ path, tree.errors.len });
        return 1;
    }

    const root_decls = tree.rootDecls();
    if (root_decls.len == 0) return 0;

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = tree.fullStructInit(&root_buf, root_decls[0]) orelse return 0;

    var violations: usize = 0;
    for (root_struct.ast.fields) |field_val| {
        const field_name_tok = tree.firstToken(field_val) - 2;
        if (!try identifierMatches(gpa, tree.tokenSlice(field_name_tok), "dependencies")) continue;

        var deps_buf: [2]Ast.Node.Index = undefined;
        const deps_struct = tree.fullStructInit(&deps_buf, field_val) orelse continue;

        for (deps_struct.ast.fields) |dep_val| {
            var dep_buf: [2]Ast.Node.Index = undefined;
            const dep_struct = tree.fullStructInit(&dep_buf, dep_val) orelse continue;

            var has_source = false;
            var is_lazy = false;
            for (dep_struct.ast.fields) |prop_val| {
                const prop_name_tok = tree.firstToken(prop_val) - 2;
                const prop_name = tree.tokenSlice(prop_name_tok);
                if (try identifierMatches(gpa, prop_name, "url") or try identifierMatches(gpa, prop_name, "path")) {
                    has_source = true;
                } else if (try identifierMatches(gpa, prop_name, "lazy")) {
                    if (tree.nodeTag(prop_val) == .identifier and
                        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(prop_val)), "true"))
                    {
                        is_lazy = true;
                    }
                }
            }

            if (has_source and !is_lazy) {
                const loc = tree.tokenLocation(0, tree.firstToken(dep_val));
                try stderr.print(
                    "{s}:{d}: non-lazy runtime dependency is forbidden in root build.zig.zon\n",
                    .{ path, loc.line + 1 },
                );
                violations += 1;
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

test "checkFile rejects forbidden kernel symbol and ignores string literals" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    const bad = "const std = @import(\"std\");\npub fn f() void { std.process.exit(1); }\n";
    try std.testing.expectEqual(@as(usize, 1), try checkFile("src/bad.zig", bad, true, &w));

    w = .fixed(&out_buf);
    const bad_after_url = "const u = \"https://example.com\"; std.process.exit(1);\n";
    try std.testing.expectEqual(@as(usize, 1), try checkFile("src/bad.zig", bad_after_url, true, &w));

    w = .fixed(&out_buf);
    const str_mention = "const msg = \"never call std.fs in the kernel\";\n";
    try std.testing.expectEqual(@as(usize, 0), try checkFile("src/good.zig", str_mention, true, &w));

    w = .fixed(&out_buf);
    const good = "const std = @import(\"std\");\npub fn f(buf: []u8) void { std.crypto.secureZero(u8, buf); }\n";
    try std.testing.expectEqual(@as(usize, 0), try checkFile("src/good.zig", good, true, &w));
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

test "checkZonDependenciesContent enforces AST-level lazy-only rule" {
    const gpa = std.testing.allocator;
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    const bad_zon: [:0]const u8 =
        \\.{
        \\    .dependencies = .{
        \\        .foo = .{
        \\            .url = "https://example.com/foo.tar.gz",
        \\        },
        \\    },
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent(gpa, "build.zig.zon", bad_zon, &w));

    w = .fixed(&out_buf);
    const bad_inline_https: [:0]const u8 = ".{ .dependencies = .{ .foo = .{ .url = \"https://example.com/foo.tar.gz\" } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent(gpa, "build.zig.zon", bad_inline_https, &w));

    w = .fixed(&out_buf);
    const bad_spoofed_lazy: [:0]const u8 = ".{ .dependencies = .{ .foo = .{ .url = \"https://example.com/.lazy = true\" } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent(gpa, "build.zig.zon", bad_spoofed_lazy, &w));

    w = .fixed(&out_buf);
    const bad_nested_lazy: [:0]const u8 = ".{ .dependencies = .{ .fixture = .{ .path = \"missing\", .metadata = .{ .lazy = true } } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent(gpa, "build.zig.zon", bad_nested_lazy, &w));

    w = .fixed(&out_buf);
    const bad_quoted_ident: [:0]const u8 = ".{ .note = \".dependencies\", .@\"dependencies\" = .{ .foo = .{ .url = \"https://example.com/foo.tar.gz\" } } }";
    try std.testing.expectEqual(@as(usize, 1), try checkZonDependenciesContent(gpa, "build.zig.zon", bad_quoted_ident, &w));

    w = .fixed(&out_buf);
    const good_zon: [:0]const u8 =
        \\.{
        \\    .dependencies = .{
        \\        .oracle = .{
        \\            .url = "https://example.com/oracle.tar.gz",
        \\            .lazy = true,
        \\        },
        \\    },
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try checkZonDependenciesContent(gpa, "build.zig.zon", good_zon, &w));
}
