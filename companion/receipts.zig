//! Versioned signed records. Sign typed, compact JSON with domain separation.
//! The verifier receives the trusted public key independently of the bundle.
const std = @import("std");
const pilot = @import("pilot.zig");
const Allocator = std.mem.Allocator;
pub const Ed = std.crypto.sign.Ed25519;

pub fn encode(a: Allocator, value: anytype) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, value, .{ .emit_strings_as_arrays = true });
}

pub fn parse(comptime T: type, a: Allocator, raw: []const u8) !T {
    const value = try std.json.parseFromSliceLeaky(T, a, raw, .{});
    if (!std.mem.eql(u8, raw, try encode(a, value))) return error.NonCanonicalRecord;
    return value;
}

pub fn Signed(comptime T: type, comptime domain: []const u8) type {
    return struct {
        payload: T,
        signature: [64]u8,

        const Self = @This();

        fn message(a: Allocator, value: T) ![]const u8 {
            return std.mem.concat(a, u8, &.{ "caisson/companion/v1/" ++ domain ++ "\n", try encode(a, value) });
        }

        pub fn sign(a: Allocator, key: *const Ed.KeyPair, value: T) !Self {
            const sig = try key.sign(try message(a, value), null);
            return .{ .payload = value, .signature = sig.toBytes() };
        }

        pub fn verify(self: Self, a: Allocator, public: Ed.PublicKey) !void {
            try Ed.Signature.fromBytes(self.signature).verify(try message(a, self.payload), public);
        }
    };
}

pub const Commitment = Signed(struct {
    intent: pilot.Intent,
    approved_at: u64,
    committed_at: u64,
}, "commitment");

/// The mock external service supplies a read-back of the actual draft.
pub const Evidence = struct {
    request: u64,
    project: pilot.Project,
    title: @FieldType(pilot.Draft, "title"),
    private: bool,
    estimate_seconds: u32,
    draft_id: u64,

    pub fn matches(self: Evidence, intent: pilot.Intent) bool {
        if (intent.call.action != .draft_issue) return false;
        const draft = intent.call.action.draft_issue;
        return self.request == intent.request and self.project == intent.call.project and
            self.title == draft.title and self.private and self.draft_id != 0 and
            self.estimate_seconds == @as(u32, draft.minutes) * 60;
    }
};

pub const Outcome = Signed(struct {
    commitment_signature: [64]u8,
    observed_at: u64,
    evidence: Evidence,
}, "outcome");

pub const Bundle = struct {
    commitment: Commitment,
    outcome: ?Outcome = null,

    pub fn verify(self: Bundle, a: Allocator, public: Ed.PublicKey) !void {
        try self.commitment.verify(a, public);
        const c = self.commitment.payload;
        if (c.approved_at > c.committed_at or c.committed_at >= c.intent.deadline or
            c.intent.call.action != .draft_issue) return error.InvalidCommitment;
        if (self.outcome) |record| {
            try record.verify(a, public);
            const o = record.payload;
            if (!std.meta.eql(o.commitment_signature, self.commitment.signature) or
                o.observed_at < c.committed_at or !o.evidence.matches(c.intent)) return error.InvalidOutcome;
        }
    }
};
