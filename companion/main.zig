//! Standalone Linux owner CLI for the offline pilot, one process per command.
const std = @import("std");
const db = @import("store.zig");
const records = @import("receipts.zig");
const tracker = @import("mock_tracker.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const eq = std.mem.eql;
const Args = []const [:0]const u8;

fn ask(io: Io, deadline: u64) !bool {
    const linux = std.os.linux;
    var line: [32]u8 = undefined;
    for (&line, 0..) |*byte, i| {
        const t = try db.now(io);
        if (t >= deadline) return error.Expired;
        var fds = [_]linux.pollfd{.{ .fd = 0, .events = linux.POLL.IN, .revents = 0 }};
        const remaining: i32 = @intCast(@min(deadline - t, 600));
        if (linux.poll(&fds, 1, remaining * 1000) != 1) return error.NoDecision;
        if (linux.read(0, byte[0..1], 1) != 1) return error.NoDecision;
        if (byte.* == '\n') {
            if (eq(u8, line[0..i], "approve once")) return true;
            if (eq(u8, line[0..i], "deny")) return false;
            return error.NoDecision;
        }
    }
    return error.NoDecision;
}

fn review(a: Allocator, io: Io, id: u64, out: *Io.Writer) !void {
    const preview = blk: {
        var s = try db.Store.open(a, io, false);
        defer s.close();
        const r = try s.state.find(id);
        if (r.denied or r.approved_at != null) return error.AlreadyDecided;
        try s.check(.A, r.intent, try db.now(io));
        break :blk .{ .intent = r.intent, .public = s.key.public_key.toBytes() };
    };
    var buf: [512]u8 = undefined;
    try out.print("{s}\nType 'approve once' or 'deny': ", .{try preview.intent.preview(&buf)});
    try out.flush();
    const approved = try ask(io, preview.intent.deadline);

    // Reload under the lock. Never hold up a revocation during a prompt.
    var s = try db.Store.open(a, io, false);
    defer s.close();
    const r = try s.state.find(id);
    if (!std.meta.eql(preview.intent, r.intent) or !std.meta.eql(preview.public, s.key.public_key.toBytes())) return error.Changed;
    if (r.denied or r.approved_at != null) return error.AlreadyDecided;
    const t = try db.now(io);
    try s.check(.A, r.intent, t);
    if (approved) r.approved_at = t else r.denied = true;
    try s.save();
    try out.print("{s} request={d}\n", .{ if (approved) "approved" else "denied", id });
}

fn confirm(s: *db.Store, r: *db.Request) !void {
    const bundle = if (r.receipts) |*b| b else return error.NotCommitted;
    try bundle.verify(s.a, s.key.public_key);
    if (bundle.outcome != null) return;
    const evidence = try tracker.observe(s, r.intent);
    bundle.outcome = try records.Outcome.sign(s.a, &s.key, .{
        .commitment_signature = bundle.commitment.signature,
        .observed_at = try db.now(s.io),
        .evidence = evidence,
    });
    try bundle.verify(s.a, s.key.public_key);
    try s.save();
}

fn commit(s: *db.Store, r: *db.Request, lose_ack: bool) !void {
    if (r.receipts != null) return error.Consumed;
    if (r.denied) return error.Denied;
    const t = try db.now(s.io);
    try s.check(.A, r.intent, t);
    const approved = r.approved_at orelse return error.NeedsApproval;
    r.receipts = .{ .commitment = try records.Commitment.sign(s.a, &s.key, .{
        .intent = r.intent,
        .approved_at = approved,
        .committed_at = t,
    }) };
    try r.receipts.?.verify(s.a, s.key.public_key);
    // This snapshot is the consumption record. No later invocation of commit
    // can issue the same write, even if this process dies before dispatch.
    try s.save();
    try tracker.dispatch(s, r.intent);
    if (!lose_ack) try confirm(s, r);
}

fn status(s: *db.Store, r: *db.Request) ![]const u8 {
    if (r.receipts) |bundle| {
        try bundle.verify(s.a, s.key.public_key);
        return if (bundle.outcome == null) "uncertain" else "confirmed";
    }
    if (r.denied) return "denied";
    s.check(.A, r.intent, try db.now(s.io)) catch |err| switch (err) {
        error.Revoked => return "revoked",
        error.Expired => return "expired",
        else => return err,
    };
    return if (r.approved_at != null) "approved" else "needs_approval";
}

fn grantId(name: []const u8) !db.Grant {
    for (std.enums.values(db.Grant)) |grant| {
        if (eq(u8, name, @tagName(grant)) or eq(u8, name, &std.fmt.bytesToHex(grant.id(), .lower))) return grant;
    }
    return error.UnknownGrant;
}

fn printReadExpiry(out: *Io.Writer, expiry: u64) !void {
    if (expiry == std.math.maxInt(u64)) return out.writeAll("read grant B expires=until-revoked\n");
    try out.print("read grant B expires={d}\n", .{expiry});
}

fn run(a: Allocator, io: Io, args: Args, out: *Io.Writer) !void {
    if (args.len == 0) return error.InvalidArguments;
    const cmd = args[0];
    if (eq(u8, cmd, "verify") and args.len == 3) {
        var key: [32]u8 = undefined;
        if (args[1].len != 64) return error.InvalidPublicKey;
        _ = try std.fmt.hexToBytes(&key, args[1]);
        const raw = try Io.Dir.cwd().readFileAlloc(io, args[2], a, .limited(16384));
        const bundle = try records.parse(records.Bundle, a, std.mem.trimEnd(u8, raw, "\r\n"));
        try bundle.verify(a, try records.Ed.PublicKey.fromBytes(key));
        try out.print("verified {s} request={d}\n", .{ if (bundle.outcome == null) "uncertain" else "confirmed", bundle.commitment.payload.intent.request });
        return;
    }
    if (eq(u8, cmd, "review") and args.len == 2) return review(a, io, try std.fmt.parseInt(u64, args[1], 10), out);

    const create = eq(u8, cmd, "init") and args.len == 1;
    var s = try db.Store.open(a, io, create);
    defer s.close();
    if (create) {
        try out.print("public_key={s}\n", .{std.fmt.bytesToHex(s.key.public_key.toBytes(), .lower)});
    } else if (eq(u8, cmd, "grant") and args.len == 3 and eq(u8, args[1], "expiry") and eq(u8, args[2], "B")) {
        try printReadExpiry(out, try s.readExpiry());
    } else if (eq(u8, cmd, "grant") and args.len == 3 and eq(u8, args[1], "until-revoked") and eq(u8, args[2], "B")) {
        try printReadExpiry(out, try s.setReadLifetime(true));
    } else if (eq(u8, cmd, "grant") and args.len == 3 and eq(u8, args[1], "extend-read-90d") and eq(u8, args[2], "B")) {
        try printReadExpiry(out, try s.setReadLifetime(false));
    } else if (eq(u8, cmd, "grant") and args.len == 3 and eq(u8, args[1], "status")) {
        const grant = try grantId(args[2]);
        const t = try db.now(io);
        _ = try s.checkedIntent(grant, 0, t + 1, 1, t);
        try out.writeAll("active\n");
    } else if (eq(u8, cmd, "grant") and args.len == 3 and eq(u8, args[1], "revoke")) {
        const grant = try grantId(args[2]);
        s.state.grants[@backingInt(grant)].revoked = true;
        try s.save();
        try out.print("revoked {s} grant={s}\n", .{ @tagName(grant), std.fmt.bytesToHex(grant.id(), .lower) });
    } else if (eq(u8, cmd, "read") and args.len == 2) {
        const grant = try grantId(args[1]);
        const t = try db.now(io);
        if (grant != .B) return error.Denied;
        _ = try s.checkedIntent(.B, 0, t + 1, 0, t);
        try out.writeAll("green\n");
    } else if (eq(u8, cmd, "compact") and args.len == 1) {
        try out.print("archived={d}\n", .{try s.compact()});
    } else if ((eq(u8, cmd, "propose") or eq(u8, cmd, "propose-remote")) and (args.len == 2 or args.len == 3)) {
        const ttl = if (args.len == 3) try std.fmt.parseInt(u16, args[2], 10) else 300;
        const id = try s.propose(try std.fmt.parseInt(u16, args[1], 10), ttl, eq(u8, cmd, "propose-remote"));
        try out.print("request={d}\n", .{id});
    } else if (args.len == 2 or (args.len == 3 and eq(u8, cmd, "commit") and eq(u8, args[2], "--lose-ack"))) {
        const id = try std.fmt.parseInt(u64, args[1], 10);
        if (eq(u8, cmd, "status")) {
            var record = try s.inspect(id);
            return out.print("{s} request={d}\n", .{ try status(&s, &record), id });
        }
        if (eq(u8, cmd, "receipts")) {
            const bundle = (try s.inspect(id)).receipts orelse return error.NotCommitted;
            try bundle.verify(a, s.key.public_key);
            try out.print("{s}\n", .{try records.encode(a, bundle)});
            return;
        }
        const committing = eq(u8, cmd, "commit");
        const r = if (committing) try s.forCommit(id) else try s.state.find(id);
        if (committing) {
            commit(&s, r, args.len == 3) catch |err| {
                if (r.receipts != null and err != error.Consumed) return error.UncertainCheckStatus;
                return err;
            };
        } else if (eq(u8, cmd, "reconcile")) {
            try confirm(&s, r);
        } else return error.InvalidArguments;
        try out.print("{s} request={d}\n", .{ try status(&s, r), id });
    } else return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    var buf: [4096]u8 = undefined;
    var writer = Io.File.stdout().writer(init.io, &buf);
    run(a, init.io, args[1..], &writer.interface) catch |err| {
        std.debug.print("caisson companion: {s}\n", .{@errorName(err)});
        return 1;
    };
    try writer.interface.flush();
    return 0;
}
