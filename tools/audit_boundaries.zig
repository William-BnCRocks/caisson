const std = @import("std");
const Io = std.Io;

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_WALK_FILES = 1024;

const forbidden_std_namespaces = [_][]const u8{
    "process",
    "fs",
    "net",
    "os",
    "posix",
};

const forbidden_builtins = [_][]const u8{
    "@cImport",
    "@extern",
};

const forbidden_std_heap_allocators = [_][]const u8{
    "page_allocator",
    "c_allocator",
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
    violations += try scanDir(gpa, io, "client", false, stderr);
    violations += try scanDir(gpa, io, "tools", false, stderr);
    violations += try scanDir(gpa, io, "examples", false, stderr);

    try stderr.flush();
    if (violations > 0) std.process.exit(1);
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
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const full_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ subpath, entry.path });
        defer gpa.free(full_path);

        const raw = try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(MAX_FILE_BYTES));
        defer gpa.free(raw);
        const src_z = try gpa.allocSentinel(u8, raw.len, 0);
        defer gpa.free(src_z);
        @memcpy(src_z, raw);

        violations += try checkSource(full_path, src_z, enforce_kernel_purity, stderr);
    }
    return violations;
}

const StdPathState = enum {
    none,
    std_ident,
    std_dot,
    std_heap,
    std_heap_dot,
};

/// Zero-inference token ratchet backed by `std.zig.Tokenizer`.
fn checkSource(
    path: []const u8,
    src_z: [:0]const u8,
    enforce_kernel_purity: bool,
    stderr: *Io.Writer,
) !usize {
    var violations: usize = 0;
    var tokenizer: std.zig.Tokenizer = .init(src_z);
    const skip_self_markers = std.mem.eql(u8, path, "tools/audit_boundaries.zig");

    var state: StdPathState = .none;
    var prev_end: usize = if (std.mem.startsWith(u8, src_z, "\xef\xbb\xbf")) 3 else 0;

    while (true) {
        const tok = tokenizer.next();

        if (!skip_self_markers and tok.loc.start > prev_end) {
            violations += try checkCommentTrivia(path, src_z, prev_end, tok.loc.start, stderr);
        }
        if (tok.tag == .eof) break;

        if (tok.tag == .invalid) {
            try stderr.print("{s}:{d}: invalid Zig token\n", .{ path, lineAt(src_z, tok.loc.start) });
            violations += 1;
            prev_end = tok.loc.end;
            state = .none;
            continue;
        }

        if (!skip_self_markers and (tok.tag == .doc_comment or tok.tag == .container_doc_comment)) {
            violations += try checkCommentTrivia(path, src_z, tok.loc.start, tok.loc.end, stderr);
        }

        const slice = src_z[tok.loc.start..tok.loc.end];
        if (enforce_kernel_purity) {
            if (tok.tag == .builtin and containsSlice(&forbidden_builtins, slice)) {
                try stderr.print("{s}:{d}: forbidden builtin '{s}' in pure kernel\n", .{ path, lineAt(src_z, tok.loc.start), slice });
                violations += 1;
            } else if (tok.tag == .identifier) {
                if (state == .std_dot and containsSlice(&forbidden_std_namespaces, slice)) {
                    try stderr.print("{s}:{d}: forbidden OS namespace 'std.{s}' in pure kernel\n", .{ path, lineAt(src_z, tok.loc.start), slice });
                    violations += 1;
                } else if (state == .std_heap_dot and containsSlice(&forbidden_std_heap_allocators, slice)) {
                    try stderr.print("{s}:{d}: forbidden allocator 'std.heap.{s}' in pure kernel\n", .{ path, lineAt(src_z, tok.loc.start), slice });
                    violations += 1;
                }
            }
        }

        state = switch (tok.tag) {
            .identifier => if (std.mem.eql(u8, slice, "std"))
                .std_ident
            else if (state == .std_dot and std.mem.eql(u8, slice, "heap"))
                .std_heap
            else
                .none,
            .period => switch (state) {
                .std_ident => .std_dot,
                .std_heap => .std_heap_dot,
                else => .none,
            },
            else => .none,
        };
        prev_end = tok.loc.end;
    }

    return violations;
}

fn checkCommentTrivia(
    path: []const u8,
    src_z: [:0]const u8,
    start: usize,
    end: usize,
    stderr: *Io.Writer,
) !usize {
    var violations: usize = 0;
    var offset = start;
    var lines = std.mem.splitScalar(u8, src_z[start..end], '\n');
    while (lines.next()) |raw_line| {
        const trimmed = std.mem.trimStart(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, trimmed, "//")) {
            const comment = std.mem.trimStart(u8, trimmed[2..], " \t/!");
            for (workaround_markers) |marker| {
                if (startsWithIgnoreCase(comment, marker)) {
                    try stderr.print("{s}:{d}: blocked workaround comment marker '{s}'\n", .{ path, lineAt(src_z, offset), marker });
                    violations += 1;
                }
            }
        }
        offset += raw_line.len + 1;
    }
    return violations;
}

fn containsSlice(list: []const []const u8, item: []const u8) bool {
    for (list) |entry| {
        if (std.mem.eql(u8, entry, item)) return true;
    }
    return false;
}

fn lineAt(src: []const u8, byte_offset: usize) usize {
    return 1 + std.mem.count(u8, src[0..@min(byte_offset, src.len)], "\n");
}

fn startsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (haystack.len < needle.len) return false;
    for (needle, 0..) |nc, i| {
        if (std.ascii.toLower(haystack[i]) != std.ascii.toLower(nc)) return false;
    }
    return true;
}

test "checkSource rejects forbidden std kernel tokens and allows unrelated field names" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "pub fn f() void { std.process.exit(1); }\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "const u = \"https://example.com\"; std.fs.cwd();\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "const a = std.heap.page_allocator;\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 0), try checkSource("src/good.zig", "const cfg = .{ .page_allocator = false, .c_allocator = false };\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 0), try checkSource("src/good.zig", "const msg = \"never call std.fs in the kernel\";\n", true, &w));
}

test "checkSource rejects workaround comments across line, container-doc, BOM, and invalid tokens" {
    var out_buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&out_buf);

    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "const x = 1; // workaround: fix later\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "//! workaround: remove later\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "\xef\xbb\xbf// hack: line 1 with BOM\npub const x = 1;\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 1), try checkSource("src/bad.zig", "const x = @;\n", true, &w));

    w = .fixed(&out_buf);
    try std.testing.expectEqual(@as(usize, 0), try checkSource("src/good.zig", "const u = \"https://hack.example.com\";\n", true, &w));
}
