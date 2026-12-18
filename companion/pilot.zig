//! Offline pilot only. The calling host owns the clock, grant lookup and
//! owner decision. Never accept these fields from tool arguments.
const std = @import("std");
const caisson = @import("caisson");
const cap = caisson.capability_handle;

pub const Project = enum { kiwi, lime };
pub const Draft = struct { title: enum { Review, Revised }, minutes: u16 };
pub const Action = union(enum) { project_status, draft_issue: Draft };
pub const Call = struct { project: Project, action: Action };

pub const Intent = struct {
    owner: enum { Ada, Sam } = .Ada,
    caller: enum { robin, jay } = .robin,
    // The signed connection identifies the mock destination. Keep the old tag
    // readable so previous approvals and receipts retain their exact target.
    connection: enum { tracker, @"tracker.temp.zone" } = .@"tracker.temp.zone",
    grant: caisson.revocation.CapsuleId,
    request: u64,
    deadline: u64,
    call: Call,

    pub fn path(self: Intent) []const u8 {
        return switch (self.call.project) {
            .kiwi => switch (self.call.action) {
                .project_status => "/projects/kiwi/status",
                .draft_issue => "/projects/kiwi/drafts",
            },
            .lime => switch (self.call.action) {
                .project_status => "/projects/lime/status",
                .draft_issue => "/projects/lime/drafts",
            },
        };
    }

    pub fn scope(self: Intent) cap.Scope {
        return .{
            .host = switch (self.connection) {
                .tracker => "tracker.example", // Immutable pre-dev.8 handle scope.
                .@"tracker.temp.zone" => "tracker.temp.zone",
            },
            .method_mask = switch (self.call.action) {
                .project_status => .{ .get = true },
                .draft_issue => .{ .post = true },
            },
            .path_prefix = self.path(),
            .inject_mode = .bearer_header,
            .runner_id = @tagName(self.caller),
        };
    }

    pub fn preview(self: Intent, buf: []u8) ![]const u8 {
        if (self.call.action != .draft_issue) return error.NoWrite;
        const draft = self.call.action.draft_issue;
        return std.fmt.bufPrint(buf, "owner={s} caller={s} grant={s} request={d} deadline={d} connection={s} POST {s}{s} private draft title={s} estimate={d} minutes", .{
            @tagName(self.owner), @tagName(self.caller), std.fmt.bytesToHex(self.grant, .lower),
            self.request,         self.deadline,         @tagName(self.connection),
            self.scope().host,    self.path(),           @tagName(draft.title),
            draft.minutes,
        });
    }
};

pub const Decision = enum { confirmed, denied, expired, revoked, uncertain, paused, consumed };
pub const Output = union(enum) { status: enum { green, amber }, draft_id: u64 };
pub const Result = struct { decision: Decision, output: ?Output = null };

pub const Authority = struct {
    key: [cap.KEY_LEN]u8,
    handle: []const u8,
    current: ?*const caisson.revocation.RevocationStore,
    permitted: bool = true,
};

/// One trusted host-owned slot per proposal. The host serializes access and
/// must persist consumption before handing the intent to an external executor.
pub const Proposal = struct {
    original: Intent,
    approved: bool = false,
    consumed: bool = false,

    pub fn checkGrant(actual: Intent, now: u64, authority: Authority) ?Result {
        if (now >= actual.deadline) return .{ .decision = .expired };
        if (!authority.permitted) return .{ .decision = .denied };
        const current = authority.current orelse return .{ .decision = .paused };
        const verified = cap.verify(&authority.key, authority.handle, actual.scope(), now, current) catch |err| {
            return .{ .decision = switch (err) {
                error.Revoked => .revoked,
                error.Expired => .expired,
                else => .denied,
            } };
        };
        if (!std.meta.eql(verified.claims.capsule_id, actual.grant) or
            verified.claims.flags != cap.FLAG_STRICT_PATH) return .{ .decision = .denied };
        return null;
    }

    pub fn authorize(self: *Proposal, actual: Intent, now: u64, authority: Authority) ?Result {
        if (self.consumed) return .{ .decision = .consumed };
        if (!std.meta.eql(self.original, actual)) return .{ .decision = .denied };
        if (checkGrant(actual, now, authority)) |failure| return failure;
        if (actual.call.action == .draft_issue) {
            if (!self.approved) return .{ .decision = .denied };
            self.consumed = true;
        }
        return null;
    }

    pub fn commit(self: *Proposal, actual: Intent, now: u64, authority: Authority, executor: anytype) Result {
        if (self.authorize(actual, now, authority)) |result| return result;
        const output = executor.dispatch(actual) orelse return .{ .decision = .uncertain };
        const matches = switch (actual.call.action) {
            .project_status => output == .status,
            .draft_issue => output == .draft_id,
        };
        if (!matches) return .{ .decision = .uncertain };
        return .{ .decision = .confirmed, .output = output };
    }
};
