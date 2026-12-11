const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const caisson = @import("caisson");
const store = @import("vault_store.zig");
const cmd_vault = @import("cmd_vault.zig");
const cmd_capsule = @import("cmd_capsule.zig");
const cmd_proxy = @import("cmd_proxy.zig");

pub const FaultMode = enum {
    none,
    enospc_or_io,
    torn_write_leave_tmp,
};

pub const FaultingIo = struct {
    inner: Io,
    op_count: usize = 0,
    fault_at: ?usize = null,
    fault_mode: FaultMode = .none,
    fault_triggered: bool = false,
    torn_bytes_written: usize = 0,
    connect_count: usize = 0,

    pub fn init(inner: Io, fault_at: ?usize, fault_mode: FaultMode) FaultingIo {
        return .{
            .inner = inner,
            .fault_at = fault_at,
            .fault_mode = fault_mode,
        };
    }

    pub fn io(self: *FaultingIo) Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    fn fromUserdata(userdata: ?*anyopaque) *FaultingIo {
        return @ptrCast(@alignCast(userdata.?));
    }

    fn shouldFault(self: *FaultingIo) bool {
        if (self.fault_triggered) {
            return self.fault_mode == .torn_write_leave_tmp;
        }
        self.op_count += 1;
        if (self.fault_at) |target| {
            if (self.op_count == target and self.fault_mode != .none) {
                self.fault_triggered = true;
                return true;
            }
        }
        return false;
    }

    fn isWriteOperation(op: Io.Operation) bool {
        return switch (op) {
            .file_write_streaming => true,
            else => false,
        };
    }

    fn operateHook(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const self = fromUserdata(userdata);
        if (isWriteOperation(op)) {
            if (self.shouldFault()) {
                if (self.fault_mode == .torn_write_leave_tmp) {
                    const fws = op.file_write_streaming;
                    if (fws.header.len > 1) {
                        var torn = fws;
                        torn.header = fws.header[0 .. fws.header.len / 2];
                        torn.data = &.{};
                        torn.splat = 0;
                        if (self.inner.vtable.operate(self.inner.userdata, .{ .file_write_streaming = torn })) |res| {
                            if (res.file_write_streaming) |n| self.torn_bytes_written += n else |_| {}
                        } else |_| {}
                    } else if (fws.data.len > 0 and fws.data[0].len > 1) {
                        const first = fws.data[0];
                        const partial_slice = [_][]const u8{first[0 .. first.len / 2]};
                        var torn = fws;
                        torn.header = &.{};
                        torn.data = &partial_slice;
                        torn.splat = 1;
                        if (self.inner.vtable.operate(self.inner.userdata, .{ .file_write_streaming = torn })) |res| {
                            if (res.file_write_streaming) |n| self.torn_bytes_written += n else |_| {}
                        } else |_| {}
                    }
                }
                return .{ .file_write_streaming = error.NoSpaceLeft };
            }
        }
        return self.inner.vtable.operate(self.inner.userdata, op);
    }

    fn dirCreateFileHook(
        userdata: ?*anyopaque,
        dir: Io.Dir,
        sub_path: []const u8,
        options: Io.Dir.CreateFileOptions,
    ) Io.File.OpenError!Io.File {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            return error.NoSpaceLeft;
        }
        return self.inner.vtable.dirCreateFile(self.inner.userdata, dir, sub_path, options);
    }

    fn dirDeleteFileHook(
        userdata: ?*anyopaque,
        dir: Io.Dir,
        sub_path: []const u8,
    ) Io.Dir.DeleteFileError!void {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            return error.AccessDenied;
        }
        return self.inner.vtable.dirDeleteFile(self.inner.userdata, dir, sub_path);
    }

    fn dirRenameHook(
        userdata: ?*anyopaque,
        old_dir: Io.Dir,
        old_sub_path: []const u8,
        new_dir: Io.Dir,
        new_sub_path: []const u8,
    ) Io.Dir.RenameError!void {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            return error.NoSpaceLeft;
        }
        return self.inner.vtable.dirRename(self.inner.userdata, old_dir, old_sub_path, new_dir, new_sub_path);
    }

    fn dirHardLinkHook(
        userdata: ?*anyopaque,
        old_dir: Io.Dir,
        old_sub_path: []const u8,
        new_dir: Io.Dir,
        new_sub_path: []const u8,
        options: Io.Dir.HardLinkOptions,
    ) Io.Dir.HardLinkError!void {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            return error.NoSpaceLeft;
        }
        return self.inner.vtable.dirHardLink(self.inner.userdata, old_dir, old_sub_path, new_dir, new_sub_path, options);
    }

    fn netConnectIpHook(
        userdata: ?*anyopaque,
        address: *const Io.net.IpAddress,
        options: Io.net.IpAddress.ConnectOptions,
    ) Io.net.IpAddress.ConnectError!Io.net.Socket {
        const self = fromUserdata(userdata);
        self.connect_count += 1;
        return self.inner.vtable.netConnectIp(self.inner.userdata, address, options);
    }

    fn fileWritePositionalHook(
        userdata: ?*anyopaque,
        file: Io.File,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) Io.File.WritePositionalError!usize {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            if (self.fault_mode == .torn_write_leave_tmp) {
                if (header.len > 1) {
                    if (self.inner.vtable.fileWritePositional(
                        self.inner.userdata,
                        file,
                        header[0 .. header.len / 2],
                        &.{},
                        0,
                        offset,
                    )) |n| {
                        self.torn_bytes_written += n;
                    } else |_| {}
                } else if (data.len > 0 and data[0].len > 1) {
                    const partial_slice = [_][]const u8{data[0][0 .. data[0].len / 2]};
                    if (self.inner.vtable.fileWritePositional(
                        self.inner.userdata,
                        file,
                        &.{},
                        &partial_slice,
                        1,
                        offset,
                    )) |n| {
                        self.torn_bytes_written += n;
                    } else |_| {}
                }
            }
            return error.NoSpaceLeft;
        }
        return self.inner.vtable.fileWritePositional(self.inner.userdata, file, header, data, splat, offset);
    }

    fn fileSyncHook(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = fromUserdata(userdata);
        if (self.shouldFault()) {
            return error.InputOutput;
        }
        return self.inner.vtable.fileSync(self.inner.userdata, file);
    }

    fn makeForwarder(comptime field_name: []const u8) @FieldType(Io.VTable, field_name) {
        const FnPtr = @FieldType(Io.VTable, field_name);
        const Fn = @typeInfo(FnPtr).pointer.child;
        const info = @typeInfo(Fn).@"fn";
        const Ret = info.return_type.?;
        const P = info.param_types;

        return switch (P.len) {
            1 => &struct {
                fn f(u: P[0].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata);
                }
            }.f,
            2 => &struct {
                fn f(u: P[0].?, a1: P[1].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1);
                }
            }.f,
            3 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2);
                }
            }.f,
            4 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3);
                }
            }.f,
            5 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4);
                }
            }.f,
            6 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?, a5: P[5].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4, a5);
                }
            }.f,
            7 => &struct {
                fn f(u: P[0].?, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?, a5: P[5].?, a6: P[6].?) Ret {
                    const s = fromUserdata(u);
                    return @field(s.inner.vtable, field_name)(s.inner.userdata, a1, a2, a3, a4, a5, a6);
                }
            }.f,
            else => @compileError("unsupported std.Io.VTable arity for " ++ field_name),
        };
    }

    const vtable: Io.VTable = blk: {
        @setEvalBranchQuota(4000);
        var vt: Io.VTable = undefined;
        for (@typeInfo(Io.VTable).@"struct".field_names) |field_name| {
            if (std.mem.eql(u8, field_name, "operate")) {
                @field(vt, field_name) = &operateHook;
            } else if (std.mem.eql(u8, field_name, "dirCreateFile")) {
                @field(vt, field_name) = &dirCreateFileHook;
            } else if (std.mem.eql(u8, field_name, "dirDeleteFile")) {
                @field(vt, field_name) = &dirDeleteFileHook;
            } else if (std.mem.eql(u8, field_name, "dirRename")) {
                @field(vt, field_name) = &dirRenameHook;
            } else if (std.mem.eql(u8, field_name, "dirHardLink")) {
                @field(vt, field_name) = &dirHardLinkHook;
            } else if (std.mem.eql(u8, field_name, "netConnectIp")) {
                @field(vt, field_name) = &netConnectIpHook;
            } else if (std.mem.eql(u8, field_name, "fileWritePositional")) {
                @field(vt, field_name) = &fileWritePositionalHook;
            } else if (std.mem.eql(u8, field_name, "fileSync")) {
                @field(vt, field_name) = &fileSyncHook;
            } else {
                @field(vt, field_name) = makeForwarder(field_name);
            }
        }
        break :blk vt;
    };
};

fn setupTwoIdentityVault(
    gpa: std.mem.Allocator,
    io: Io,
    base_dir: []const u8,
) !struct {
    vault_dir: []u8,
    id_a_path: []u8,
    id_b_path: []u8,
    rec_a_str: []u8,
    rec_b_str: []u8,
    sec1_path: []u8,
    sec2_path: []u8,
    db_path: []u8,
} {
    const vault_dir = try std.fs.path.join(gpa, &.{ base_dir, "vault" });
    errdefer gpa.free(vault_dir);

    var sk_a: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_a.deinit();
    @memset(sk_a.asMutSlice(), 0x31);
    var pk_a: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_a, &pk_a);

    var sk_b: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_b.deinit();
    @memset(sk_b.asMutSlice(), 0x32);
    var pk_b: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_b, &pk_b);

    var id_a_buf: [256]u8 = undefined;
    const id_a_str = try caisson.bech32.encodePqIdentity(&sk_a, &id_a_buf);
    const id_a_path = try std.fs.path.join(gpa, &.{ base_dir, "id_a.txt" });
    errdefer gpa.free(id_a_path);
    try store.writeAtomicFile(gpa, io, id_a_path, id_a_str, true);

    var id_b_buf: [256]u8 = undefined;
    const id_b_str = try caisson.bech32.encodePqIdentity(&sk_b, &id_b_buf);
    const id_b_path = try std.fs.path.join(gpa, &.{ base_dir, "id_b.txt" });
    errdefer gpa.free(id_b_path);
    try store.writeAtomicFile(gpa, io, id_b_path, id_b_str, true);

    var rec_a_buf: [2048]u8 = undefined;
    const rec_a_str = try gpa.dupe(u8, try caisson.bech32.encodePqRecipient(&pk_a, &rec_a_buf));
    errdefer gpa.free(rec_a_str);

    var rec_b_buf: [2048]u8 = undefined;
    const rec_b_str = try gpa.dupe(u8, try caisson.bech32.encodePqRecipient(&pk_b, &rec_b_buf));
    errdefer gpa.free(rec_b_str);

    const sec1_path = try std.fs.path.join(gpa, &.{ base_dir, "sec1.txt" });
    errdefer gpa.free(sec1_path);
    try store.writeAtomicFile(gpa, io, sec1_path, "secret-v1\n", true);

    const sec2_path = try std.fs.path.join(gpa, &.{ base_dir, "sec2.txt" });
    errdefer gpa.free(sec2_path);
    try store.writeAtomicFile(gpa, io, sec2_path, "secret-v2\n", true);

    const db_path = try std.fs.path.join(gpa, &.{ base_dir, "db.txt" });
    errdefer gpa.free(db_path);
    try store.writeAtomicFile(gpa, io, db_path, "db-steady\n", true);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);

    try cmd_vault.runVault(gpa, io, &env_map, &.{ "caisson", "vault", "init", "--dir", vault_dir, "-r", rec_a_str }, &out_writer);
    out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "--name", "api", "-i", sec1_path }, &out_writer);
    out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runVault(gpa, io, &env_map, &.{ "caisson", "vault", "put", "--dir", vault_dir, "-k", id_a_path, "--name", "db", "-i", db_path }, &out_writer);

    return .{
        .vault_dir = vault_dir,
        .id_a_path = id_a_path,
        .id_b_path = id_b_path,
        .rec_a_str = rec_a_str,
        .rec_b_str = rec_b_str,
        .sec1_path = sec1_path,
        .sec2_path = sec2_path,
        .db_path = db_path,
    };
}

fn readVaultRecord(
    gpa: std.mem.Allocator,
    io: Io,
    vault_dir: []const u8,
    id_path: []const u8,
    name: []const u8,
) ![]u8 {
    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    var out_buf: [4096]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runVault(gpa, io, &env_map, &.{ "caisson", "vault", "get", "--dir", vault_dir, "-k", id_path, "--name", name }, &out_writer);
    return gpa.dupe(u8, out_writer.buffered());
}

test "FaultingIo exhaustive cut-points on writeAtomicFile never leave torn target files" {
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];

    const target = try std.fs.path.join(gpa, &.{ tmp_path, "secret.age" });
    defer gpa.free(target);
    try store.writeAtomicFile(gpa, real_io, target, "original-v1-payload", true);

    var discover = FaultingIo.init(real_io, null, .none);
    try store.writeAtomicFile(gpa, discover.io(), target, "updated-v2-payload-longer", true);
    const total_ops = discover.op_count;
    try std.testing.expect(total_ops >= 4);

    var verified_torn_staged_file = false;
    for ([_]FaultMode{ .enospc_or_io, .torn_write_leave_tmp }) |mode| {
        for (1..total_ops + 1) |cut| {
            var cut_tmp = std.testing.tmpDir(.{});
            defer cut_tmp.cleanup();
            var cut_buf: [std.fs.max_path_bytes]u8 = undefined;
            const cut_path = cut_buf[0..try cut_tmp.dir.realPath(real_io, &cut_buf)];
            const cut_target = try std.fs.path.join(gpa, &.{ cut_path, "secret.age" });
            defer gpa.free(cut_target);

            try store.writeAtomicFile(gpa, real_io, cut_target, "original-v1-payload", true);
            var fio = FaultingIo.init(real_io, cut, mode);
            const res = store.writeAtomicFile(gpa, fio.io(), cut_target, "updated-v2-payload-longer", true);
            try std.testing.expect(fio.fault_triggered);
            try std.testing.expectError(
                if (res) |_| error.UnexpectedSuccess else |e| e,
                res,
            );

            const on_disk = try Io.Dir.cwd().readFileAlloc(real_io, cut_target, gpa, .limited(4096));
            defer gpa.free(on_disk);
            const is_v1 = std.mem.eql(u8, on_disk, "original-v1-payload");
            const is_v2 = std.mem.eql(u8, on_disk, "updated-v2-payload-longer");
            try std.testing.expect(is_v1 or is_v2);

            if (mode == .torn_write_leave_tmp and fio.torn_bytes_written > 0) {
                // At the torn-write cut, target must remain v1 and the staged .caisson.tmp.* must hold the exact prefix.
                try std.testing.expect(is_v1);
                var d = try Io.Dir.cwd().openDir(real_io, cut_path, .{ .iterate = true });
                defer d.close(real_io);
                var it = d.iterate();
                var found_prefix = false;
                while (try it.next(real_io)) |entry| {
                    if (!std.mem.startsWith(u8, entry.name, ".caisson.tmp.")) continue;
                    const staged_bytes = try d.readFileAlloc(real_io, entry.name, gpa, .limited(4096));
                    defer gpa.free(staged_bytes);
                    try std.testing.expectEqual(fio.torn_bytes_written, staged_bytes.len);
                    try std.testing.expect(std.mem.startsWith(u8, "updated-v2-payload-longer", staged_bytes));
                    found_prefix = true;
                }
                try std.testing.expect(found_prefix);
                verified_torn_staged_file = true;
            }
        }
    }
    try std.testing.expect(verified_torn_staged_file);

    // writeAtomicFileExclusive must refuse to replace an existing destination and leave it untouched.
    try store.writeAtomicFile(gpa, real_io, target, "keep-existing", true);
    try std.testing.expectError(
        error.PathAlreadyExists,
        store.writeAtomicFileExclusive(gpa, real_io, target, "should-not-overwrite", true),
    );
    const preserved = try Io.Dir.cwd().readFileAlloc(real_io, target, gpa, .limited(4096));
    defer gpa.free(preserved);
    try std.testing.expectEqualStrings("keep-existing", preserved);
}

test "FaultingIo exhaustive cut-points across vault put, gc, and rekey preserve recoverability" {
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    // 1. Discover op counts for vault put, gc, and rekey.
    var disc_tmp = std.testing.tmpDir(.{});
    defer disc_tmp.cleanup();
    var disc_buf: [std.fs.max_path_bytes]u8 = undefined;
    const disc_path = disc_buf[0..try disc_tmp.dir.realPath(real_io, &disc_buf)];

    const disc_setup = try setupTwoIdentityVault(gpa, real_io, disc_path);
    defer {
        gpa.free(disc_setup.vault_dir);
        gpa.free(disc_setup.id_a_path);
        gpa.free(disc_setup.id_b_path);
        gpa.free(disc_setup.rec_a_str);
        gpa.free(disc_setup.rec_b_str);
        gpa.free(disc_setup.sec1_path);
        gpa.free(disc_setup.sec2_path);
        gpa.free(disc_setup.db_path);
    }

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    var out_buf: [4096]u8 = undefined;

    var put_disc = FaultingIo.init(real_io, null, .none);
    var out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runVault(gpa, put_disc.io(), &env_map, &.{
        "caisson", "vault", "put", "--dir", disc_setup.vault_dir, "-k", disc_setup.id_a_path, "--name", "api", "-i", disc_setup.sec2_path,
    }, &out_writer);
    const put_ops = put_disc.op_count;
    try std.testing.expect(put_ops >= 6);

    var gc_disc = FaultingIo.init(real_io, null, .none);
    out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runGc(gpa, gc_disc.io(), &env_map, &.{
        "caisson", "gc", "--dir", disc_setup.vault_dir, "-k", disc_setup.id_a_path, "--apply",
    }, &out_writer);
    const gc_ops = gc_disc.op_count;
    try std.testing.expect(gc_ops >= 2);

    var rekey_disc = FaultingIo.init(real_io, null, .none);
    out_writer = Io.Writer.fixed(&out_buf);
    try cmd_vault.runRekey(gpa, rekey_disc.io(), &env_map, &.{
        "caisson", "rekey", "--dir", disc_setup.vault_dir, "-k", disc_setup.id_a_path, "-r", disc_setup.rec_b_str,
    }, &out_writer);
    const rekey_ops = rekey_disc.op_count;
    try std.testing.expect(rekey_ops >= 10);

    // 2. Exhaustive torn-write + suppressed-cleanup sweep over vault put.
    for (1..put_ops + 1) |cut| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const base = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];

        const s = try setupTwoIdentityVault(gpa, real_io, base);
        defer {
            gpa.free(s.vault_dir);
            gpa.free(s.id_a_path);
            gpa.free(s.id_b_path);
            gpa.free(s.rec_a_str);
            gpa.free(s.rec_b_str);
            gpa.free(s.sec1_path);
            gpa.free(s.sec2_path);
            gpa.free(s.db_path);
        }

        var fio = FaultingIo.init(real_io, cut, .torn_write_leave_tmp);
        out_writer = Io.Writer.fixed(&out_buf);
        _ = cmd_vault.runVault(gpa, fio.io(), &env_map, &.{
            "caisson", "vault", "put", "--dir", s.vault_dir, "-k", s.id_a_path, "--name", "api", "-i", s.sec2_path,
        }, &out_writer) catch {};
        try std.testing.expect(fio.fault_triggered);

        const api_val = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "api");
        defer gpa.free(api_val);
        try std.testing.expect(std.mem.eql(u8, api_val, "secret-v1\n") or std.mem.eql(u8, api_val, "secret-v2\n"));

        const db_val = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "db");
        defer gpa.free(db_val);
        try std.testing.expectEqualStrings("db-steady\n", db_val);

        // Clean retry + gc must succeed even with leftover .caisson.tmp.* files.
        out_writer = Io.Writer.fixed(&out_buf);
        try cmd_vault.runVault(gpa, real_io, &env_map, &.{
            "caisson", "vault", "put", "--dir", s.vault_dir, "-k", s.id_a_path, "--name", "api", "-i", s.sec2_path,
        }, &out_writer);
        out_writer = Io.Writer.fixed(&out_buf);
        try cmd_vault.runGc(gpa, real_io, &env_map, &.{
            "caisson", "gc", "--dir", s.vault_dir, "-k", s.id_a_path, "--apply",
        }, &out_writer);
        const final_api = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "api");
        defer gpa.free(final_api);
        try std.testing.expectEqualStrings("secret-v2\n", final_api);
    }

    // 3. Exhaustive torn-write + suppressed-cleanup sweep over vault gc.
    for (1..gc_ops + 1) |cut| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const base = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];

        const s = try setupTwoIdentityVault(gpa, real_io, base);
        defer {
            gpa.free(s.vault_dir);
            gpa.free(s.id_a_path);
            gpa.free(s.id_b_path);
            gpa.free(s.rec_a_str);
            gpa.free(s.rec_b_str);
            gpa.free(s.sec1_path);
            gpa.free(s.sec2_path);
            gpa.free(s.db_path);
        }

        out_writer = Io.Writer.fixed(&out_buf);
        try cmd_vault.runVault(gpa, real_io, &env_map, &.{
            "caisson", "vault", "put", "--dir", s.vault_dir, "-k", s.id_a_path, "--name", "api", "-i", s.sec2_path,
        }, &out_writer);

        var fio = FaultingIo.init(real_io, cut, .torn_write_leave_tmp);
        out_writer = Io.Writer.fixed(&out_buf);
        _ = cmd_vault.runGc(gpa, fio.io(), &env_map, &.{
            "caisson", "gc", "--dir", s.vault_dir, "-k", s.id_a_path, "--apply",
        }, &out_writer) catch {};
        try std.testing.expect(fio.fault_triggered);

        const api_val = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "api");
        defer gpa.free(api_val);
        try std.testing.expectEqualStrings("secret-v2\n", api_val);

        const db_val = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "db");
        defer gpa.free(db_val);
        try std.testing.expectEqualStrings("db-steady\n", db_val);
    }

    // 4. Exhaustive torn-write + suppressed-cleanup sweep over vault rekey (A -> B).
    for (1..rekey_ops + 1) |cut| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const base = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];

        const s = try setupTwoIdentityVault(gpa, real_io, base);
        defer {
            gpa.free(s.vault_dir);
            gpa.free(s.id_a_path);
            gpa.free(s.id_b_path);
            gpa.free(s.rec_a_str);
            gpa.free(s.rec_b_str);
            gpa.free(s.sec1_path);
            gpa.free(s.sec2_path);
            gpa.free(s.db_path);
        }

        var fio = FaultingIo.init(real_io, cut, .torn_write_leave_tmp);
        out_writer = Io.Writer.fixed(&out_buf);
        _ = cmd_vault.runRekey(gpa, fio.io(), &env_map, &.{
            "caisson", "rekey", "--dir", s.vault_dir, "-k", s.id_a_path, "-r", s.rec_b_str,
        }, &out_writer) catch {};
        try std.testing.expect(fio.fault_triggered);

        // Vault MUST be cleanly openable by either identity A (pre-commit) or identity B (post-commit).
        if (readVaultRecord(gpa, real_io, s.vault_dir, s.id_b_path, "api")) |api_b| {
            defer gpa.free(api_b);
            try std.testing.expectEqualStrings("secret-v1\n", api_b);
            const db_b = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_b_path, "db");
            defer gpa.free(db_b);
            try std.testing.expectEqualStrings("db-steady\n", db_b);
            // Post-commit vault must be immediately writable under B (recipients.txt matches index.age).
            out_writer = Io.Writer.fixed(&out_buf);
            try cmd_vault.runVault(gpa, real_io, &env_map, &.{
                "caisson", "vault", "put", "--dir", s.vault_dir, "-k", s.id_b_path, "--name", "api", "-i", s.sec2_path,
            }, &out_writer);
            const updated_b = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_b_path, "api");
            defer gpa.free(updated_b);
            try std.testing.expectEqualStrings("secret-v2\n", updated_b);
        } else |_| {
            const api_a = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "api");
            defer gpa.free(api_a);
            try std.testing.expectEqualStrings("secret-v1\n", api_a);
            const db_a = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_a_path, "db");
            defer gpa.free(db_a);
            try std.testing.expectEqualStrings("db-steady\n", db_a);

            // Clean retry of rekey completes transition to B and restores normal writes under B.
            out_writer = Io.Writer.fixed(&out_buf);
            try cmd_vault.runRekey(gpa, real_io, &env_map, &.{
                "caisson", "rekey", "--dir", s.vault_dir, "-k", s.id_a_path, "-r", s.rec_b_str,
            }, &out_writer);
            out_writer = Io.Writer.fixed(&out_buf);
            try cmd_vault.runVault(gpa, real_io, &env_map, &.{
                "caisson", "vault", "put", "--dir", s.vault_dir, "-k", s.id_b_path, "--name", "api", "-i", s.sec2_path,
            }, &out_writer);
            const final_b = try readVaultRecord(gpa, real_io, s.vault_dir, s.id_b_path, "api");
            defer gpa.free(final_b);
            try std.testing.expectEqualStrings("secret-v2\n", final_b);
        }
    }
}

test "FaultingIo exhaustive cut-points on PopReplayCache persistence never corrupt or reopen spent proofs" {
    if (builtin.os.tag == .windows) return;
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x71);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    const id_path = try std.fs.path.join(gpa, &.{ tmp_path, "broker_id.txt" });
    defer gpa.free(id_path);
    try store.writeAtomicFile(gpa, real_io, id_path, id_str, true);

    var rec_buf: [2048]u8 = undefined;
    const rec_str = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);

    const sec_path = try std.fs.path.join(gpa, &.{ tmp_path, "token.txt" });
    defer gpa.free(sec_path);
    try store.writeAtomicFile(gpa, real_io, sec_path, "tok_fault_secret\n", true);

    const pop_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x72)) catch unreachable;
    const pop_pk_hex = std.fmt.bytesToHex(pop_kp.public_key.bytes, .lower);

    const cap_path = try std.fs.path.join(gpa, &.{ tmp_path, "pop_cap.csn1" });
    defer gpa.free(cap_path);
    const replay_path = try std.fs.path.join(gpa, &.{ tmp_path, "pop_replay.bin" });
    defer gpa.free(replay_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    var err_buf: [1024]u8 = undefined;
    var err_writer = Io.Writer.fixed(&err_buf);
    try cmd_capsule.runGrant(gpa, real_io, &env_map, &.{
        "caisson",  "grant",
        "-r",       rec_str,
        "--runner", "r-fault",
        "--host",   "127.0.0.1",
        "--path",   "/v1/",
        "--pop-pk", &pop_pk_hex,
        "-i",       sec_path,
        "-o",       cap_path,
    }, &err_writer);

    const cap_bytes = try Io.Dir.cwd().readFileAlloc(real_io, cap_path, gpa, .limited(store.MAX_BLOB_FILE_BYTES));
    defer gpa.free(cap_bytes);
    var hdr: caisson.capsule.CapsuleHeader = .{};
    _ = try caisson.capsule.peekHeader(cap_bytes, &hdr);

    const listen_addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(real_io, .{});
    defer server.deinit(real_io);
    const port = server.socket.address.getPort();
    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/v1/items", .{port});
    defer gpa.free(url);

    const ServerCtx = struct {
        srv: *Io.net.Server,
        io: Io,
        stop: std.atomic.Value(bool) = .init(false),
        exited: std.atomic.Value(bool) = .init(false),
        handled: std.atomic.Value(usize) = .init(0),

        fn run(ctx: *@This()) void {
            defer ctx.exited.store(true, .release);
            while (!ctx.stop.load(.acquire)) {
                const conn = ctx.srv.accept(ctx.io) catch return;
                defer conn.close(ctx.io);
                if (ctx.stop.load(.acquire)) return;
                var rbuf: [2048]u8 = undefined;
                var wbuf: [512]u8 = undefined;
                var r = conn.reader(ctx.io, &rbuf);
                var w = conn.writer(ctx.io, &wbuf);
                while (true) {
                    const line = r.interface.takeDelimiterInclusive('\n') catch break;
                    if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
                }
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
                w.interface.flush() catch {};
                _ = ctx.handled.fetchAdd(1, .acq_rel);
            }
        }
    };
    var sctx: ServerCtx = .{ .srv = &server, .io = real_io };
    var srv_thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer {
        sctx.stop.store(true, .release);
        const wake_addr: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
        var attempts: usize = 0;
        while (!sctx.exited.load(.acquire) and attempts < 64) : (attempts += 1) {
            if (wake_addr.connect(real_io, .{ .mode = .stream })) |wake| {
                wake.close(real_io);
            } else |_| {}
            std.atomic.spinLoopHint();
        }
        srv_thread.join();
    }

    const now = store.nowUnix(real_io);
    var ts_buf: [32]u8 = undefined;
    const ts_str = try std.fmt.bufPrint(&ts_buf, "{d}", .{now});

    const signProof = struct {
        fn call(
            kp: std.crypto.sign.Ed25519.KeyPair,
            capsule_id: *const caisson.revocation.CapsuleId,
            p: u16,
            ts: u64,
            nonce: [caisson.capsule.POP_NONCE_LEN]u8,
        ) [caisson.capsule.POP_SIG_LEN * 2]u8 {
            var digest: [32]u8 = undefined;
            caisson.broker.computeBrokerPopDigest(
                capsule_id,
                "GET",
                false,
                "127.0.0.1",
                p,
                "/v1/items",
                "",
                ts,
                &nonce,
                &digest,
            );
            const sig = kp.sign(&digest, null) catch unreachable;
            return std.fmt.bytesToHex(sig.toBytes(), .lower);
        }
    }.call;

    // 1. Seed replay cache cleanly with proof #1.
    const nonce1: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x11);
    const nonce1_hex = std.fmt.bytesToHex(nonce1, .lower);
    const sig1_hex = signProof(pop_kp, &hdr.capsule_id, port, now, nonce1);

    var out_buf: [2048]u8 = undefined;
    var out_writer = Io.Writer.fixed(&out_buf);
    try cmd_proxy.runProxy(gpa, real_io, &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--method",                  "GET",
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--pop-nonce",
        &nonce1_hex,                 "--pop-ts",
        ts_str,                      "--pop-sig",
        &sig1_hex,                   "--pop-replay",
        replay_path,
    }, &out_writer);

    const baseline_replay = try Io.Dir.cwd().readFileAlloc(
        real_io,
        replay_path,
        gpa,
        .limited(caisson.broker.PopReplayCache.MAX_WIRE_LEN + 64),
    );
    defer gpa.free(baseline_replay);

    // 2. Discover total storage ops for proof #2.
    const nonce2: [caisson.capsule.POP_NONCE_LEN]u8 = @splat(0x22);
    const nonce2_hex = std.fmt.bytesToHex(nonce2, .lower);
    const sig2_hex = signProof(pop_kp, &hdr.capsule_id, port, now, nonce2);

    var disc = FaultingIo.init(real_io, null, .none);
    out_writer = Io.Writer.fixed(&out_buf);
    try cmd_proxy.runProxy(gpa, disc.io(), &env_map, &.{
        "caisson",                   "proxy",
        "--capsule",                 cap_path,
        "-k",                        id_path,
        "--method",                  "GET",
        "--url",                     url,
        "--allow-loopback",          "--allow-http",
        "--allow-non-default-ports", "--pop-nonce",
        &nonce2_hex,                 "--pop-ts",
        ts_str,                      "--pop-sig",
        &sig2_hex,                   "--pop-replay",
        replay_path,
    }, &out_writer);
    const proxy_ops = disc.op_count;
    try std.testing.expect(proxy_ops >= 4);
    try std.testing.expectEqual(@as(usize, 1), disc.connect_count);

    // 3. Exhaustively fault every storage op during proof #2 persistence.
    for (1..proxy_ops + 1) |cut| {
        try store.writeAtomicFile(gpa, real_io, replay_path, baseline_replay, true);
        const handled_before = sctx.handled.load(.acquire);

        const cut_now = store.nowUnix(real_io);
        var cut_ts_buf: [32]u8 = undefined;
        const cut_ts_str = try std.fmt.bufPrint(&cut_ts_buf, "{d}", .{cut_now});
        const cut_sig1_hex = signProof(pop_kp, &hdr.capsule_id, port, cut_now, nonce1);
        const cut_sig2_hex = signProof(pop_kp, &hdr.capsule_id, port, cut_now, nonce2);

        var fio = FaultingIo.init(real_io, cut, .torn_write_leave_tmp);
        out_writer = Io.Writer.fixed(&out_buf);
        const res = cmd_proxy.runProxy(gpa, fio.io(), &env_map, &.{
            "caisson",                   "proxy",
            "--capsule",                 cap_path,
            "-k",                        id_path,
            "--method",                  "GET",
            "--url",                     url,
            "--allow-loopback",          "--allow-http",
            "--allow-non-default-ports", "--pop-nonce",
            &nonce2_hex,                 "--pop-ts",
            cut_ts_str,                  "--pop-sig",
            &cut_sig2_hex,               "--pop-replay",
            replay_path,
        }, &out_writer);
        try std.testing.expect(fio.fault_triggered);
        try std.testing.expectError(if (res) |_| error.UnexpectedSuccess else |e| e, res);

        // Must fail closed before any upstream TCP connect attempt (observed synchronously on proxy side).
        try std.testing.expectEqual(@as(usize, 0), fio.connect_count);
        try std.testing.expectEqual(handled_before, sctx.handled.load(.acquire));

        // Persisted replay cache on disk must remain valid and still reject proof #1.
        const raw = try Io.Dir.cwd().readFileAlloc(
            real_io,
            replay_path,
            gpa,
            .limited(caisson.broker.PopReplayCache.MAX_WIRE_LEN + 64),
        );
        defer gpa.free(raw);
        const decoded = try gpa.create(caisson.broker.PopReplayCache);
        defer gpa.destroy(decoded);
        try caisson.broker.PopReplayCache.decode(raw, decoded);

        out_writer = Io.Writer.fixed(&out_buf);
        try std.testing.expectError(
            error.PopReplay,
            cmd_proxy.runProxy(gpa, real_io, &env_map, &.{
                "caisson",                   "proxy",
                "--capsule",                 cap_path,
                "-k",                        id_path,
                "--method",                  "GET",
                "--url",                     url,
                "--allow-loopback",          "--allow-http",
                "--allow-non-default-ports", "--pop-nonce",
                &nonce1_hex,                 "--pop-ts",
                cut_ts_str,                  "--pop-sig",
                &cut_sig1_hex,               "--pop-replay",
                replay_path,
            }, &out_writer),
        );
    }
}

test "FaultingIo exhaustive cut-points on vault init never leave torn index or missing recipients" {
    const gpa = std.testing.allocator;
    const real_io = std.testing.io;

    var sk: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk.deinit();
    @memset(sk.asMutSlice(), 0x81);
    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk, &pk);

    var id_buf: [256]u8 = undefined;
    const id_str = try caisson.bech32.encodePqIdentity(&sk, &id_buf);
    var rec_buf: [2048]u8 = undefined;
    const rec_str = try caisson.bech32.encodePqRecipient(&pk, &rec_buf);

    var sk_other: caisson.wipe.Secret(caisson.bech32.PQ_IDENTITY_SEED_LEN) = .empty;
    defer sk_other.deinit();
    @memset(sk_other.asMutSlice(), 0x82);
    var pk_other: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try caisson.hpke.XWing.derivePublicKey(&sk_other, &pk_other);
    var rec_other_buf: [2048]u8 = undefined;
    const rec_other_str = try caisson.bech32.encodePqRecipient(&pk_other, &rec_other_buf);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    var out_buf: [2048]u8 = undefined;

    var init_ops: usize = 0;
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const base = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];
        const vdir = try std.fs.path.join(gpa, &.{ base, "v" });
        defer gpa.free(vdir);

        var disc = FaultingIo.init(real_io, null, .none);
        var out_w = Io.Writer.fixed(&out_buf);
        try cmd_vault.runVault(gpa, disc.io(), &env_map, &.{
            "caisson", "vault", "init", "--dir", vdir, "-r", rec_str,
        }, &out_w);
        init_ops = disc.op_count;
    }
    try std.testing.expect(init_ops >= 6);

    for (1..init_ops + 1) |cut| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const base = dir_buf[0..try tmp.dir.realPath(real_io, &dir_buf)];
        const vdir = try std.fs.path.join(gpa, &.{ base, "v" });
        defer gpa.free(vdir);
        const id_path = try std.fs.path.join(gpa, &.{ base, "id.txt" });
        defer gpa.free(id_path);
        try store.writeAtomicFile(gpa, real_io, id_path, id_str, true);

        var fio = FaultingIo.init(real_io, cut, .torn_write_leave_tmp);
        var out_w = Io.Writer.fixed(&out_buf);
        _ = cmd_vault.runVault(gpa, fio.io(), &env_map, &.{
            "caisson", "vault", "init", "--dir", vdir, "-r", rec_str,
        }, &out_w) catch {};
        try std.testing.expect(fio.fault_triggered);

        const idx_path = try std.fs.path.join(gpa, &.{ vdir, "index.age" });
        defer gpa.free(idx_path);
        const rec_path = try std.fs.path.join(gpa, &.{ vdir, "recipients.txt" });
        defer gpa.free(rec_path);

        const sec_path = try std.fs.path.join(gpa, &.{ base, "sec.txt" });
        defer gpa.free(sec_path);
        try store.writeAtomicFile(gpa, real_io, sec_path, "init-check-secret\n", true);

        const has_index = if (Io.Dir.cwd().statFile(real_io, idx_path, .{ .follow_symlinks = false })) |_| true else |_| false;
        if (has_index) {
            // Committed: recipients.txt must match index.age (validated by a real vault put).
            const rec_before = try Io.Dir.cwd().readFileAlloc(real_io, rec_path, gpa, .limited(store.MAX_RECIPIENTS_FILE_BYTES));
            defer gpa.free(rec_before);

            out_w = Io.Writer.fixed(&out_buf);
            try cmd_vault.runVault(gpa, real_io, &env_map, &.{
                "caisson", "vault", "put", "--dir", vdir, "-k", id_path, "--name", "smoke", "-i", sec_path,
            }, &out_w);

            // Re-running init with a DIFFERENT recipient must fail closed and leave recipients.txt unchanged.
            out_w = Io.Writer.fixed(&out_buf);
            try std.testing.expectError(
                error.PathAlreadyExists,
                cmd_vault.runVault(gpa, real_io, &env_map, &.{
                    "caisson", "vault", "init", "--dir", vdir, "-r", rec_other_str,
                }, &out_w),
            );
            const rec_after = try Io.Dir.cwd().readFileAlloc(real_io, rec_path, gpa, .limited(store.MAX_RECIPIENTS_FILE_BYTES));
            defer gpa.free(rec_after);
            try std.testing.expectEqualStrings(rec_before, rec_after);
        } else {
            // Uncommitted: retrying vault init must succeed cleanly without wedging.
            out_w = Io.Writer.fixed(&out_buf);
            try cmd_vault.runVault(gpa, real_io, &env_map, &.{
                "caisson", "vault", "init", "--dir", vdir, "-r", rec_str,
            }, &out_w);
            _ = try Io.Dir.cwd().statFile(real_io, rec_path, .{ .follow_symlinks = false });
        }
    }
}
