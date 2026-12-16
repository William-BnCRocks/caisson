//! A local mock external adapter. Only the adapter creates service effects.
//! A successful write alone is insufficient; read the resulting draft back.
const std = @import("std");
const store = @import("store.zig");
const records = @import("receipts.zig");
const pilot = @import("pilot.zig");

fn path(s: *store.Store, id: u64) ![]const u8 {
    return std.fmt.allocPrint(s.a, "draft-{d}.json", .{id});
}

pub fn dispatch(s: *store.Store, intent: pilot.Intent) !void {
    const draft = intent.call.action.draft_issue;
    const observed: records.Evidence = .{
        .request = intent.request,
        .project = intent.call.project,
        .title = draft.title,
        .private = true,
        .estimate_seconds = @as(u32, draft.minutes) * 60,
        .draft_id = intent.request,
    };
    try store.writeNew(s.dir, s.io, try path(s, intent.request), try records.encode(s.a, observed));
}

pub fn observe(s: *store.Store, intent: pilot.Intent) !records.Evidence {
    const raw = try s.dir.readFileAlloc(s.io, try path(s, intent.request), s.a, .limited(4096));
    const evidence = try records.parse(records.Evidence, s.a, raw);
    if (!evidence.matches(intent)) return error.EvidenceMismatch;
    return evidence;
}
