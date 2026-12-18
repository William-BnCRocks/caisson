const std = @import("std");
const caisson = @import("caisson");
const cap = caisson.capability_handle;
const pilot = @import("pilot.zig");
const expect = std.testing.expect;
const equal = std.testing.expectEqual;

const Host = enum { gateway, embedded };
const Op = enum { read, write };
const Condition = enum { approved, denied, expired, revoked, changed_target, missing_ack };
const key: [cap.KEY_LEN]u8 = @splat(0x77);
const grant_a: caisson.revocation.CapsuleId = @splat(0xaa);
const grant_b: caisson.revocation.CapsuleId = @splat(0xbb);

// Mock gateway receives the name and arguments of a tools/call. The local
// host supplies neither caller nor grant through JSON.
fn gateway(name: []const u8, args: []const u8) !pilot.Call {
    if (std.mem.eql(u8, name, "project_status")) {
        const parsed = try std.json.parseFromSlice(struct { project: pilot.Project }, std.testing.allocator, args, .{});
        defer parsed.deinit();
        return .{ .project = parsed.value.project, .action = .project_status };
    }
    if (std.mem.eql(u8, name, "draft_issue")) {
        const Args = struct { project: pilot.Project, title: @FieldType(pilot.Draft, "title"), estimate_minutes: u16 };
        const parsed = try std.json.parseFromSlice(Args, std.testing.allocator, args, .{});
        defer parsed.deinit();
        const v = parsed.value;
        return .{ .project = v.project, .action = .{ .draft_issue = .{ .title = v.title, .minutes = v.estimate_minutes } } };
    }
    return error.Unmapped;
}

fn fixture(host: Host, op: Op) !pilot.Intent {
    const call: pilot.Call = switch (host) {
        .gateway => switch (op) {
            .read => try gateway("project_status", "{\"project\":\"kiwi\"}"),
            .write => try gateway("draft_issue", "{\"project\":\"kiwi\",\"title\":\"Review\",\"estimate_minutes\":30}"),
        },
        .embedded => .{ .project = .kiwi, .action = switch (op) {
            .read => .project_status,
            .write => .{ .draft_issue = .{ .title = .Review, .minutes = 30 } },
        } },
    };
    return .{ .grant = if (op == .read) grant_b else grant_a, .request = 17, .deadline = 400, .call = call };
}

fn issue(intent: pilot.Intent, buf: []u8) ![]const u8 {
    return cap.mint(&key, .{
        .capsule_id = intent.grant,
        .issued_at = 100,
        .expires_at = 700,
        .epoch = 1,
        .flags = cap.FLAG_STRICT_PATH,
        .scope = intent.scope(),
    }, buf);
}

const MockService = struct {
    calls: usize = 0,
    drafts: usize = 0,
    path: []const u8 = "",
    method: []const u8 = "",
    title: []const u8 = "",
    seconds: u32 = 0,
    private: bool = false,
    lose_ack: bool = false,

    pub fn dispatch(self: *MockService, intent: pilot.Intent) ?pilot.Output {
        self.calls += 1;
        self.path = intent.path();
        const result: pilot.Output = switch (intent.call.action) {
            .project_status => blk: {
                self.method = "GET";
                break :blk .{ .status = .green };
            },
            .draft_issue => |draft| blk: {
                self.method = "POST";
                self.drafts += 1;
                self.title = @tagName(draft.title);
                self.seconds = @as(u32, draft.minutes) * 60;
                self.private = true;
                break :blk .{ .draft_id = 7 };
            },
        };
        return if (self.lose_ack) null else result;
    }
};

// Written independently of the preview and dispatch code. Inspect service
// state even when no acknowledgment reached the caller.
fn observed(service: MockService, op: Op) bool {
    if (service.calls != 1) return false;
    return switch (op) {
        .read => service.drafts == 0 and std.mem.eql(u8, service.method, "GET") and
            std.mem.eql(u8, service.path, "/projects/kiwi/status"),
        .write => service.drafts == 1 and std.mem.eql(u8, service.method, "POST") and
            std.mem.eql(u8, service.path, "/projects/kiwi/drafts") and
            std.mem.eql(u8, service.title, "Review") and service.seconds == 1800 and service.private,
    };
}

fn runCase(host: Host, op: Op, condition: Condition) !void {
    const original = try fixture(host, op);
    var buf: [cap.MAX_HANDLE_LEN]u8 = undefined;
    var store: caisson.revocation.RevocationStore = .{};
    var auth: pilot.Authority = .{ .key = key, .handle = try issue(original, &buf), .current = &store };
    var proposal: pilot.Proposal = .{ .original = original };
    var service: MockService = .{ .lose_ack = condition == .missing_ack };
    if (op == .write) {
        var preview: [256]u8 = undefined;
        try std.testing.expectEqualStrings("owner=Ada caller=robin grant=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa request=17 deadline=400 connection=tracker.temp.zone POST tracker.temp.zone/projects/kiwi/drafts private draft title=Review estimate=30 minutes", try original.preview(&preview));
        proposal.approved = condition != .denied;
    } else auth.permitted = condition != .denied;
    try equal(0, service.calls);
    var actual = original;
    if (condition == .changed_target) actual.call.project = .lime;
    if (condition == .revoked) try store.revokeCapsule(original.grant, 700);
    const now: u64 = if (condition == .expired) 400 else 200;
    const result = proposal.commit(actual, now, auth, &service);
    const expected: pilot.Decision = switch (condition) {
        .approved => .confirmed,
        .denied, .changed_target => .denied,
        .expired => .expired,
        .revoked => .revoked,
        .missing_ack => .uncertain,
    };
    try equal(expected, result.decision);
    const output: ?pilot.Output = if (condition != .approved) null else switch (op) {
        .read => .{ .status = .green },
        .write => .{ .draft_id = 7 },
    };
    try expect(std.meta.eql(output, result.output));
    if (condition == .approved or condition == .missing_ack) {
        if (op == .write) try equal(pilot.Decision.consumed, proposal.commit(actual, now, auth, &service).decision);
        try expect(observed(service, op));
    } else {
        try equal(0, service.calls);
        try equal(0, service.drafts);
    }
}

test "two hosts x two operations x six outcomes" {
    var count: usize = 0;
    for (std.enums.values(Host)) |host| {
        for (std.enums.values(Op)) |op| {
            for (std.enums.values(Condition)) |condition| {
                errdefer std.debug.print("failed {s}/{s}/{s}\n", .{ @tagName(host), @tagName(op), @tagName(condition) });
                try runCase(host, op, condition);
                count += 1;
            }
        }
    }
    try equal(24, count);
}

test "independent observer catches unit and privacy drift" {
    var service: MockService = .{};
    _ = service.dispatch(try fixture(.embedded, .write));
    try expect(observed(service, .write));
    service.seconds = 30;
    try expect(!observed(service, .write));
    service.seconds = 1800;
    service.private = false;
    try expect(!observed(service, .write));
}

test "grant A revocation blocks an approved write, grant B remains usable" {
    const a = try fixture(.gateway, .write);
    const b = try fixture(.embedded, .read);
    var buf: [cap.MAX_HANDLE_LEN]u8 = undefined;
    var store: caisson.revocation.RevocationStore = .{};
    var auth: pilot.Authority = .{ .key = key, .handle = try issue(a, &buf), .current = null };
    var proposal: pilot.Proposal = .{ .original = a, .approved = true };
    var service: MockService = .{};
    try equal(pilot.Decision.paused, proposal.commit(a, 200, auth, &service).decision);
    auth.current = &store;
    var edit = a;
    edit.call.action.draft_issue.minutes = 31;
    try equal(pilot.Decision.denied, proposal.commit(edit, 200, auth, &service).decision);
    try store.revokeCapsule(grant_a, 700);
    try equal(pilot.Decision.revoked, proposal.commit(a, 200, auth, &service).decision);
    try equal(0, service.calls);
    auth.handle = try issue(b, &buf);
    var read: pilot.Proposal = .{ .original = b };
    try equal(pilot.Decision.confirmed, read.commit(b, 200, auth, &service).decision);
    try expect(observed(service, .read));
}

test "gateway rejects unmapped tools and extra arguments" {
    try std.testing.expectError(error.Unmapped, gateway("other", "{}"));
    try std.testing.expectError(error.UnknownField, gateway("project_status", "{\"project\":\"kiwi\",\"caller\":\"jay\"}"));
}

test "approval cannot be transferred or extended" {
    const a = try fixture(.gateway, .write);
    var buf: [cap.MAX_HANDLE_LEN]u8 = undefined;
    const store: caisson.revocation.RevocationStore = .{};
    const auth: pilot.Authority = .{ .key = key, .handle = try issue(a, &buf), .current = &store };
    var proposal: pilot.Proposal = .{ .original = a, .approved = true };
    var service: MockService = .{};
    var edits: [8]pilot.Intent = @splat(a);
    edits[0].owner = .Sam;
    edits[1].caller = .jay;
    edits[2].request += 1;
    edits[3].deadline += 1;
    edits[4].grant = grant_b;
    edits[5].call.action.draft_issue.title = .Revised;
    edits[6].call.action = .project_status;
    edits[7].connection = .tracker;
    for (edits) |edited| try equal(pilot.Decision.denied, proposal.commit(edited, 200, auth, &service).decision);
    try equal(0, service.calls);
}

test "old and current mock handles never authorize the other destination" {
    const current = try fixture(.gateway, .write);
    var legacy = current;
    legacy.connection = .tracker;
    const store: caisson.revocation.RevocationStore = .{};
    for ([_]pilot.Intent{ current, legacy }, [_]pilot.Intent{ legacy, current }) |bound, other| {
        var buf: [cap.MAX_HANDLE_LEN]u8 = undefined;
        const auth: pilot.Authority = .{ .key = key, .handle = try issue(bound, &buf), .current = &store };
        try expect(pilot.Proposal.checkGrant(bound, 200, auth) == null);
        try equal(pilot.Decision.denied, pilot.Proposal.checkGrant(other, 200, auth).?.decision);
    }
}

test "owner status distinguishes expired grants from saved revocations" {
    const db = @import("store.zig");
    // Status uses just the signed state and the capability key, with no I/O.
    var store: db.Store = undefined;
    store.capability_key = key;
    store.state = .{ .grants = undefined };
    for (std.enums.values(db.Grant)) |grant| {
        const access = &store.state.grants[@backingInt(grant)];
        access.* = .{ .token = undefined };
        _ = try issue(grant.intent(0, 400, 1), &access.token);
    }
    for (std.enums.values(db.Grant)) |grant| {
        try store.grantStatus(grant, 699);
        try std.testing.expectError(error.Expired, store.grantStatus(grant, 700));
        store.state.grants[@backingInt(grant)].revoked = true;
        try std.testing.expectError(error.Revoked, store.grantStatus(grant, 699));
        try std.testing.expectError(error.Revoked, store.grantStatus(grant, 700));
    }
}

test "a read result cannot confirm a write" {
    const WrongResult = struct {
        pub fn dispatch(_: @This(), _: pilot.Intent) ?pilot.Output {
            return .{ .status = .green };
        }
    };
    const a = try fixture(.embedded, .write);
    var buf: [cap.MAX_HANDLE_LEN]u8 = undefined;
    const store: caisson.revocation.RevocationStore = .{};
    const auth: pilot.Authority = .{ .key = key, .handle = try issue(a, &buf), .current = &store };
    var proposal: pilot.Proposal = .{ .original = a, .approved = true };
    const result = proposal.commit(a, 200, auth, WrongResult{});
    try equal(pilot.Decision.uncertain, result.decision);
    try expect(result.output == null);
    try equal(pilot.Decision.consumed, proposal.commit(a, 201, auth, WrongResult{}).decision);
}
