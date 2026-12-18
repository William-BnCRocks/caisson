//! Linux pilot. Use a trusted local working directory and a single lock inode
//! independent of the replaced snapshot. All commands except init fail closed
//! on a missing snapshot. The process arena lives for one command.
const std = @import("std");
const caisson = @import("caisson");
const pilot = @import("pilot.zig");
const records = @import("receipts.zig");
const cap = caisson.capability_handle;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const cwd = Io.Dir.cwd();

pub const Grant = enum {
    A,
    B,

    pub fn id(self: Grant) caisson.revocation.CapsuleId {
        return @splat(if (self == .A) 0xaa else 0xbb);
    }

    pub fn intent(self: Grant, request: u64, deadline: u64, minutes: u16) pilot.Intent {
        return .{
            .grant = self.id(),
            .request = request,
            .deadline = deadline,
            .call = .{ .project = .kiwi, .action = switch (self) {
                .A => .{ .draft_issue = .{ .title = .Review, .minutes = minutes } },
                .B => .project_status,
            } },
        };
    }
};

pub const Request = struct {
    intent: pilot.Intent,
    denied: bool = false,
    approved_at: ?u64 = null,
    receipts: ?records.Bundle = null,
};

const Access = struct {
    token: [cap.MIN_HANDLE_LEN]u8,
    revoked: bool = false,
};

const State = struct {
    grants: [2]Access,
    requests: []Request = &.{},

    pub fn find(self: State, id: u64) !*Request {
        for (self.requests) |*request| {
            if (request.intent.request == id) return request;
        }
        return error.UnknownRequest;
    }
};
const Snapshot = records.Signed(State, "snapshot");
const Archive = records.Signed(Request, "closed-request");

pub fn now(io: Io) !u64 {
    const t = Io.Clock.real.now(io).toSeconds();
    if (t <= 0) return error.ClockUnavailable;
    return @intCast(t);
}

fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const file: Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    try file.sync(io);
}

pub fn writeNew(dir: Io.Dir, io: Io, path: []const u8, data: []const u8) !void {
    const f = try dir.createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer f.close(io);
    try f.writeStreamingAll(io, data);
    try f.sync(io);
    try syncDirectory(dir, io);
}

pub const Store = struct {
    a: Allocator,
    io: Io,
    dir: Io.Dir,
    lock: Io.File,
    key: records.Ed.KeyPair,
    capability_key: [32]u8,
    state: State,

    pub fn open(a: Allocator, io: Io, create: bool) !Store {
        if (create) try cwd.createDir(io, "pilot-state", .fromMode(0o700));
        const dir = try cwd.openDir(io, "pilot-state", .{ .iterate = true, .follow_symlinks = false });
        errdefer dir.close(io);
        const lock = if (create)
            try dir.createFile(io, "lock", .{ .exclusive = true, .permissions = .fromMode(0o600) })
        else
            try dir.openFile(io, "lock", .{ .mode = .read_write });
        errdefer lock.close(io);
        try lock.lock(io, .exclusive);

        var secrets: [65]u8 = undefined;
        defer caisson.wipe.slice(&secrets);
        if (create) {
            try io.randomSecure(secrets[0..64]);
            try writeNew(dir, io, "keys", secrets[0..64]);
        } else {
            const bytes = try dir.readFile(io, "keys", &secrets);
            if (bytes.len != 64) return error.InvalidKeys;
        }
        var self: Store = .{
            .a = a,
            .io = io,
            .dir = dir,
            .lock = lock,
            .key = try records.Ed.KeyPair.generateDeterministic(secrets[0..32].*),
            .capability_key = secrets[32..64].*,
            .state = .{ .grants = undefined },
        };
        errdefer self.wipe();
        if (create) {
            const t = try now(io);
            for (std.enums.values(Grant)) |grant| {
                var access: Access = .{ .token = undefined };
                _ = try cap.mint(&self.capability_key, .{
                    .capsule_id = grant.id(),
                    .issued_at = t,
                    .expires_at = t + 86400,
                    .epoch = 1,
                    .flags = cap.FLAG_STRICT_PATH,
                    .scope = grant.intent(0, 0, 0).scope(),
                }, &access.token);
                self.state.grants[@backingInt(grant)] = access;
            }
            try self.save();
            const parent = try cwd.openDir(io, ".", .{ .iterate = true });
            defer parent.close(io);
            try syncDirectory(parent, io);
        } else {
            const raw = try dir.readFileAlloc(io, "authority.json", a, .limited(2 * 1024 * 1024));
            const snapshot = try records.parse(Snapshot, a, raw);
            try snapshot.verify(a, self.key.public_key);
            self.state = snapshot.payload;
        }
        return self;
    }

    fn wipe(self: *Store) void {
        caisson.wipe.slice(&self.capability_key);
        caisson.wipe.slice(std.mem.asBytes(&self.key));
    }

    pub fn close(self: *Store) void {
        self.wipe();
        self.lock.unlock(self.io);
        self.lock.close(self.io);
        self.dir.close(self.io);
    }

    pub fn save(self: *Store) !void {
        const bytes = try records.encode(self.a, try Snapshot.sign(self.a, &self.key, self.state));
        if (bytes.len > 2 * 1024 * 1024) return error.StoreFull;
        // Discard only an unpublished staging file left by an interrupted save.
        self.dir.deleteFile(self.io, "pending") catch |err| if (err != error.FileNotFound) return err;
        try writeNew(self.dir, self.io, "pending", bytes);
        try self.dir.rename("pending", self.dir, "authority.json", self.io);
        try syncDirectory(self.dir, self.io);
    }

    /// Only for constructing a new local operation. A previous installation
    /// may have a grant signed for the old mock host. Select that host only
    /// when the stored handle authenticates it. Never retarget a saved request.
    pub fn checkedIntent(self: *Store, grant: Grant, request: u64, deadline: u64, minutes: u16, t: u64) !pilot.Intent {
        var intent = grant.intent(request, deadline, minutes);
        self.check(grant, intent, t) catch |err| {
            if (err != error.Denied) return err;
            intent.connection = .tracker;
            try self.check(grant, intent, t);
        };
        return intent;
    }

    /// Report the owner's saved decision even after the handle has expired.
    /// This is a status query only. Execution still checks the full handle.
    pub fn grantStatus(self: *Store, grant: Grant, t: u64) !void {
        if (self.state.grants[@backingInt(grant)].revoked) return error.Revoked;
        _ = try self.checkedIntent(grant, 0, t + 1, 1, t);
    }

    pub fn readExpiry(self: *Store) !u64 {
        const grant = Grant.B;
        const t = try now(self.io);
        const intent = try self.checkedIntent(grant, 0, t + 1, 0, t);
        const access = &self.state.grants[@backingInt(grant)];
        const current: caisson.revocation.RevocationStore = .{};
        const verified = try cap.verify(&self.capability_key, &access.token, intent.scope(), t, &current);
        // Confirm a visible rename following an interrupted directory sync.
        try syncDirectory(self.dir, self.io);
        return verified.claims.expires_at;
    }

    /// Explicit local owner operation. Never called by the gateway or on boot.
    pub fn setReadLifetime(self: *Store, until_revoked: bool) !u64 {
        const grant = Grant.B;
        const access = &self.state.grants[@backingInt(grant)];
        if (access.revoked) return error.Revoked;
        const t = try now(self.io);
        const intent = try self.checkedIntent(grant, 0, t + 1, 0, t);
        // The wire format has a mandatory u64 deadline. Its maximum is
        // beyond every representable host clock value. Revocation still wins.
        const expires = if (until_revoked) std.math.maxInt(u64) else t + 90 * 86400;
        _ = try cap.mint(&self.capability_key, .{
            .capsule_id = grant.id(),
            .issued_at = t,
            .expires_at = expires,
            .epoch = 1,
            .flags = cap.FLAG_STRICT_PATH,
            .scope = intent.scope(),
        }, &access.token);
        try self.save();
        return expires;
    }

    pub fn check(self: *Store, grant: Grant, intent: pilot.Intent, t: u64) !void {
        const access = &self.state.grants[@backingInt(grant)];
        var revocations: caisson.revocation.RevocationStore = .{};
        if (access.revoked) try revocations.revokeCapsule(grant.id(), 0);
        if (pilot.Proposal.checkGrant(intent, t, .{ .key = self.capability_key, .handle = &access.token, .current = &revocations })) |failure| {
            return switch (failure.decision) {
                .revoked => error.Revoked,
                .expired => error.Expired,
                else => error.Denied,
            };
        }
    }

    fn archiveName(self: *Store, id: u64) ![]const u8 {
        return std.fmt.allocPrint(self.a, "closed-{d}.json", .{id});
    }

    fn archived(self: *Store, id: u64) !?Request {
        const raw = self.dir.readFileAlloc(self.io, try self.archiveName(id), self.a, .limited(32768)) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        const entry = try records.parse(Archive, self.a, raw);
        try entry.verify(self.a, self.key.public_key);
        if (entry.payload.intent.request != id) return error.InvalidArchive;
        return entry.payload;
    }

    // A signed archive can explain a refusal, never authorize a dispatch.
    // Check it first in case compaction stopped before replacing the snapshot.
    pub fn forCommit(self: *Store, id: u64) !*Request {
        if (try self.archived(id)) |r| {
            if (r.receipts != null) return error.Consumed;
            if (r.denied) return error.Denied;
            // Only expiry closes an uncommitted, non-denied request.
            return error.Expired;
        }
        return self.state.find(id);
    }

    pub fn inspect(self: *Store, id: u64) !Request {
        if (try self.archived(id)) |r| return r;
        return (try self.state.find(id)).*;
    }

    pub fn compact(self: *Store) !usize {
        const t = try now(self.io);
        const before = self.state.requests.len;
        var kept: usize = 0;
        for (self.state.requests) |r| {
            const closed = if (r.receipts) |bundle| bundle.outcome != null else r.denied or t >= r.intent.deadline;
            if (!closed) {
                self.state.requests[kept] = r;
                kept += 1;
                continue;
            }
            // Publish and sync each immutable record before dropping its live
            // copy. A crash can leave two copies of the same terminal record.
            const name = try self.archiveName(r.intent.request);
            const bytes = try records.encode(self.a, try Archive.sign(self.a, &self.key, r));
            self.dir.deleteFile(self.io, "archiving") catch |err| if (err != error.FileNotFound) return err;
            try writeNew(self.dir, self.io, "archiving", bytes);
            try self.dir.rename("archiving", self.dir, name, self.io);
            try syncDirectory(self.dir, self.io);
        }
        self.state.requests = self.state.requests[0..kept];
        if (kept != before) try self.save();
        return before - kept;
    }

    pub fn propose(self: *Store, minutes: u16, ttl: u16, remote: bool) !u64 {
        if (ttl == 0 or ttl > 600 or minutes == 0) return error.InvalidArguments;
        // Keep the final 32 active slots available to the local owner.
        if (self.state.requests.len >= 128 or (remote and self.state.requests.len >= 96)) return error.StoreFull;
        var id: u64 = undefined;
        try self.io.randomSecure(std.mem.asBytes(&id));
        // Keep IDs lossless for a future JSON client using binary64 numbers.
        id &= std.math.maxInt(u53);
        if (id == 0) return error.InvalidRequestId;
        if (try self.archived(id) != null) return error.DuplicateRequest;
        for (self.state.requests) |old| {
            if (old.intent.request == id) return error.DuplicateRequest;
        }
        const t = try now(self.io);
        const intent = try self.checkedIntent(.A, id, t + ttl, minutes, t);
        self.state.requests = try std.mem.concat(self.a, Request, &.{ self.state.requests, &.{.{ .intent = intent }} });
        try self.save();
        return id;
    }
};
