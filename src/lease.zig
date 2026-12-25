const std = @import("std");
const wipe = @import("wipe.zig");

pub const MAX_LEASES: usize = 32;
pub const MAX_REVOKED_RUNNERS: usize = 64;
pub const MAX_MANIFEST_ENTRIES: usize = 32;
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;

pub const MAX_ENV_NAME_LEN: usize = 64;
pub const MAX_ITEM_NAME_LEN: usize = 64;
pub const MAX_ORIGIN_LEN: usize = 128;
pub const MAX_HANDLE_NAME_LEN: usize = 64;
pub const MAX_RUNNER_ID_LEN: usize = 64;

pub const MAX_LEASE_TTL_SECS: u64 = 24 * 60 * 60;
pub const LEASE_ID_LEN: usize = 16;

pub const PLACEHOLDER_PREFIX = "caisson_ph_";
pub const PLACEHOLDER_ENTROPY_LEN: usize = 16; // 128-bit random entropy
pub const PLACEHOLDER_LEN: usize = PLACEHOLDER_PREFIX.len + PLACEHOLDER_ENTROPY_LEN * 2; // 43 bytes

pub const Error = error{
    InvalidManifest,
    ManifestTooLarge,
    TooManyEntries,
    DuplicateEntry,
    InvalidIdentifier,
    InvalidEnvName,
    InvalidOrigin,
    InvalidTtl,
    MissingField,
    ForbiddenField,
    OutputTooSmall,
    OverlappingBuffers,
    ExternalLocalOnlyRefused,
    RunnerRevoked,
    DuplicateLeaseId,
    DuplicatePlaceholder,
    StoreFull,
    RevocationStoreFull,
    LeaseNotFound,
    LeaseExpired,
    LeaseKindMismatch,
    OriginMismatch,
    HandleMismatch,
};

pub const LeaseKind = enum(u8) {
    ephemeral_token = 1,
    brokered_origin = 2,
    signing_handle = 3,
    external_local_only = 4,

    pub fn name(self: LeaseKind) []const u8 {
        return switch (self) {
            .ephemeral_token => "ephemeral_token",
            .brokered_origin => "brokered_origin",
            .signing_handle => "signing_handle",
            .external_local_only => "external_local_only",
        };
    }

    pub fn parse(raw: []const u8) Error!LeaseKind {
        if (std.mem.eql(u8, raw, "ephemeral_token")) return .ephemeral_token;
        if (std.mem.eql(u8, raw, "brokered_origin")) return .brokered_origin;
        if (std.mem.eql(u8, raw, "signing_handle")) return .signing_handle;
        if (std.mem.eql(u8, raw, "external_local_only")) return .external_local_only;
        return error.InvalidManifest;
    }

    /// Returns false for `external_local_only` so non-shareable OS-isolated runner
    /// logins can never be synced into or exported from the vault.
    pub fn allowVaultSync(self: LeaseKind) bool {
        return self != .external_local_only;
    }
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

pub fn isValidIdent(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '_' or c == '-' or c == '.' or c == ':';
        if (!ok) return false;
    }
    return true;
}

pub fn isValidEnvName(s: []const u8) bool {
    if (s.len == 0 or s.len > MAX_ENV_NAME_LEN) return false;
    const first = s[0];
    if (!((first >= 'A' and first <= 'Z') or first == '_')) return false;
    for (s[1..]) |c| {
        const ok = (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_';
        if (!ok) return false;
    }
    return true;
}

/// Validates and lowercases an ASCII `host` or `host:port` origin string.
/// Rejects schemes (`://`), paths (`/`), query/fragment, userinfo (`@`),
/// whitespace, control characters, empty labels, and invalid ports.
pub fn normalizeOrigin(raw: []const u8, out: *[MAX_ORIGIN_LEN]u8) Error!usize {
    if (raw.len == 0 or raw.len > MAX_ORIGIN_LEN) return error.InvalidOrigin;

    var host_part = raw;
    var port_part: ?[]const u8 = null;

    if (std.mem.indexOfScalar(u8, raw, ':')) |colon_idx| {
        if (std.mem.indexOfScalarPos(u8, raw, colon_idx + 1, ':') != null) {
            return error.InvalidOrigin;
        }
        host_part = raw[0..colon_idx];
        port_part = raw[colon_idx + 1 ..];
    }

    if (host_part.len == 0) return error.InvalidOrigin;
    if (host_part[0] == '.' or host_part[host_part.len - 1] == '.') return error.InvalidOrigin;
    var label_iter = std.mem.splitScalar(u8, host_part, '.');
    while (label_iter.next()) |label| {
        if (label.len == 0 or label[0] == '-' or label[label.len - 1] == '-') {
            return error.InvalidOrigin;
        }
        for (label) |c| {
            const ok = (c >= 'a' and c <= 'z') or
                (c >= 'A' and c <= 'Z') or
                (c >= '0' and c <= '9') or
                c == '-';
            if (!ok) return error.InvalidOrigin;
        }
    }

    if (port_part) |p| {
        if (p.len == 0 or p.len > 5) return error.InvalidOrigin;
        if (p.len > 1 and p[0] == '0') return error.InvalidOrigin;
        for (p) |c| {
            if (c < '0' or c > '9') return error.InvalidOrigin;
        }
        const port_val = std.fmt.parseInt(u16, p, 10) catch return error.InvalidOrigin;
        if (port_val == 0) return error.InvalidOrigin;
    }

    for (raw, 0..) |c, i| {
        out[i] = std.ascii.toLower(c);
    }
    return raw.len;
}

/// Encodes 128-bit random entropy into a `caisson_ph_<32 lowercase hex>` placeholder.
pub fn formatPlaceholder(entropy: *const [PLACEHOLDER_ENTROPY_LEN]u8, out: *[PLACEHOLDER_LEN]u8) void {
    const hex_chars = "0123456789abcdef";
    @memcpy(out[0..PLACEHOLDER_PREFIX.len], PLACEHOLDER_PREFIX);
    for (entropy.*, 0..) |b, i| {
        out[PLACEHOLDER_PREFIX.len + i * 2] = hex_chars[b >> 4];
        out[PLACEHOLDER_PREFIX.len + i * 2 + 1] = hex_chars[b & 0x0f];
    }
}

pub const ManifestEntry = struct {
    kind: LeaseKind = .ephemeral_token,
    item_name: [MAX_ITEM_NAME_LEN]u8 = @splat(0),
    item_name_len: u8 = 0,
    env_name: [MAX_ENV_NAME_LEN]u8 = @splat(0),
    env_name_len: u8 = 0,
    origin: [MAX_ORIGIN_LEN]u8 = @splat(0),
    origin_len: u8 = 0,
    handle_name: [MAX_HANDLE_NAME_LEN]u8 = @splat(0),
    handle_name_len: u8 = 0,
    ttl_secs: u64 = 0,

    pub fn itemNameSlice(self: *const ManifestEntry) []const u8 {
        return self.item_name[0..@min(self.item_name_len, MAX_ITEM_NAME_LEN)];
    }

    pub fn envNameSlice(self: *const ManifestEntry) []const u8 {
        return self.env_name[0..@min(self.env_name_len, MAX_ENV_NAME_LEN)];
    }

    pub fn originSlice(self: *const ManifestEntry) []const u8 {
        return self.origin[0..@min(self.origin_len, MAX_ORIGIN_LEN)];
    }

    pub fn handleNameSlice(self: *const ManifestEntry) []const u8 {
        return self.handle_name[0..@min(self.handle_name_len, MAX_HANDLE_NAME_LEN)];
    }

    /// Structural guardrail: returns `error.ExternalLocalOnlyRefused` if this entry
    /// represents non-shareable OS-isolated runner state that must not sync to the vault.
    pub fn assertVaultSyncAllowed(self: *const ManifestEntry) Error!void {
        if (!self.kind.allowVaultSync()) return error.ExternalLocalOnlyRefused;
    }

    pub fn validate(self: *const ManifestEntry) Error!void {
        if (self.item_name_len > MAX_ITEM_NAME_LEN) return error.InvalidIdentifier;
        if (self.env_name_len > MAX_ENV_NAME_LEN) return error.InvalidEnvName;
        if (self.origin_len > MAX_ORIGIN_LEN) return error.InvalidOrigin;
        if (self.handle_name_len > MAX_HANDLE_NAME_LEN) return error.InvalidIdentifier;
        if (!isValidIdent(self.itemNameSlice(), MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;
        if (self.ttl_secs == 0 or self.ttl_secs > MAX_LEASE_TTL_SECS) return error.InvalidTtl;

        switch (self.kind) {
            .ephemeral_token => {
                if (self.env_name_len == 0) return error.MissingField;
                if (!isValidEnvName(self.envNameSlice())) return error.InvalidEnvName;
                if (self.origin_len != 0 or self.handle_name_len != 0) return error.ForbiddenField;
            },
            .brokered_origin => {
                if (self.env_name_len == 0 or self.origin_len == 0) return error.MissingField;
                if (!isValidEnvName(self.envNameSlice())) return error.InvalidEnvName;
                if (self.handle_name_len != 0) return error.ForbiddenField;
                var norm: [MAX_ORIGIN_LEN]u8 = undefined;
                const nlen = try normalizeOrigin(self.originSlice(), &norm);
                if (!std.mem.eql(u8, self.originSlice(), norm[0..nlen])) return error.InvalidOrigin;
            },
            .signing_handle => {
                if (self.handle_name_len == 0) return error.MissingField;
                if (!isValidIdent(self.handleNameSlice(), MAX_HANDLE_NAME_LEN)) return error.InvalidIdentifier;
                if (self.env_name_len != 0 or self.origin_len != 0) return error.ForbiddenField;
            },
            .external_local_only => {
                if (self.env_name_len != 0 or self.origin_len != 0 or self.handle_name_len != 0) {
                    return error.ForbiddenField;
                }
            },
        }
    }
};

pub const Manifest = struct {
    runner_id: [MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    entries: [MAX_MANIFEST_ENTRIES]ManifestEntry = @splat(.{}),
    entry_count: usize = 0,

    pub fn runnerIdSlice(self: *const Manifest) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, MAX_RUNNER_ID_LEN)];
    }

    pub fn entrySlice(self: *const Manifest) []const ManifestEntry {
        return self.entries[0..@min(self.entry_count, MAX_MANIFEST_ENTRIES)];
    }

    /// Fails closed if any entry is `external_local_only` so callers cannot
    /// accidentally serialize or sync non-shareable runner login state to a vault.
    pub fn assertVaultSyncAllowed(self: *const Manifest) Error!void {
        if (self.entry_count > MAX_MANIFEST_ENTRIES) return error.TooManyEntries;
        for (self.entrySlice()) |*e| {
            try e.assertVaultSyncAllowed();
        }
    }

    /// Parses a minimal declarative runner manifest into `out` atomically.
    /// Syntax:
    ///   runner = <runner_id>
    ///   lease <kind> <item_name> [env=<ENV>] [origin=<host[:port]>] [handle=<name>] ttl=<secs>
    pub fn parse(input: []const u8, out: *Manifest) Error!void {
        if (slicesOverlap(input, std.mem.asBytes(out))) return error.OverlappingBuffers;
        if (input.len > MAX_MANIFEST_BYTES) return error.ManifestTooLarge;

        var next: Manifest = .{};
        var saw_runner = false;

        var line_iter = std.mem.splitScalar(u8, input, '\n');
        while (line_iter.next()) |raw_line| {
            for (raw_line) |c| {
                if (c == 0 or (c < 0x20 and c != '\r' and c != '\t')) {
                    return error.InvalidManifest;
                }
            }
            const trimmed = std.mem.trim(u8, raw_line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == '#') continue;

            if (std.mem.startsWith(u8, trimmed, "runner")) {
                if (saw_runner) return error.DuplicateEntry;
                const eq_idx = std.mem.indexOfScalar(u8, trimmed, '=') orelse return error.InvalidManifest;
                const lhs = std.mem.trim(u8, trimmed[0..eq_idx], " \t");
                if (!std.mem.eql(u8, lhs, "runner")) return error.InvalidManifest;
                const rhs = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \t");
                if (!isValidIdent(rhs, MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
                @memcpy(next.runner_id[0..rhs.len], rhs);
                next.runner_id_len = @intCast(rhs.len);
                saw_runner = true;
                continue;
            }

            if (std.mem.startsWith(u8, trimmed, "lease ") or std.mem.startsWith(u8, trimmed, "lease\t")) {
                if (next.entry_count >= MAX_MANIFEST_ENTRIES) return error.TooManyEntries;
                var tok = std.mem.tokenizeAny(u8, trimmed, " \t");
                const kw = tok.next() orelse return error.InvalidManifest;
                if (!std.mem.eql(u8, kw, "lease")) return error.InvalidManifest;

                const kind_str = tok.next() orelse return error.InvalidManifest;
                const item_str = tok.next() orelse return error.InvalidManifest;
                if (!isValidIdent(item_str, MAX_ITEM_NAME_LEN)) return error.InvalidIdentifier;

                var entry: ManifestEntry = .{
                    .kind = try LeaseKind.parse(kind_str),
                };
                @memcpy(entry.item_name[0..item_str.len], item_str);
                entry.item_name_len = @intCast(item_str.len);

                var saw_env = false;
                var saw_origin = false;
                var saw_handle = false;
                var saw_ttl = false;

                while (tok.next()) |kv| {
                    const eq = std.mem.indexOfScalar(u8, kv, '=') orelse return error.InvalidManifest;
                    const k = kv[0..eq];
                    const v = kv[eq + 1 ..];
                    if (std.mem.eql(u8, k, "env")) {
                        if (saw_env) return error.DuplicateEntry;
                        if (!isValidEnvName(v)) return error.InvalidEnvName;
                        @memcpy(entry.env_name[0..v.len], v);
                        entry.env_name_len = @intCast(v.len);
                        saw_env = true;
                    } else if (std.mem.eql(u8, k, "origin")) {
                        if (saw_origin) return error.DuplicateEntry;
                        const nlen = try normalizeOrigin(v, &entry.origin);
                        entry.origin_len = @intCast(nlen);
                        saw_origin = true;
                    } else if (std.mem.eql(u8, k, "handle")) {
                        if (saw_handle) return error.DuplicateEntry;
                        if (!isValidIdent(v, MAX_HANDLE_NAME_LEN)) return error.InvalidIdentifier;
                        @memcpy(entry.handle_name[0..v.len], v);
                        entry.handle_name_len = @intCast(v.len);
                        saw_handle = true;
                    } else if (std.mem.eql(u8, k, "ttl")) {
                        if (saw_ttl) return error.DuplicateEntry;
                        entry.ttl_secs = std.fmt.parseInt(u64, v, 10) catch return error.InvalidTtl;
                        saw_ttl = true;
                    } else {
                        return error.InvalidManifest;
                    }
                }

                if (!saw_ttl) return error.MissingField;
                try entry.validate();

                // Reject duplicate item_name, env_name, or handle_name across entries
                for (next.entries[0..next.entry_count]) |*existing| {
                    if (std.mem.eql(u8, existing.itemNameSlice(), entry.itemNameSlice())) {
                        return error.DuplicateEntry;
                    }
                    if (entry.env_name_len > 0 and existing.env_name_len > 0 and
                        std.mem.eql(u8, existing.envNameSlice(), entry.envNameSlice()))
                    {
                        return error.DuplicateEntry;
                    }
                    if (entry.handle_name_len > 0 and existing.handle_name_len > 0 and
                        std.mem.eql(u8, existing.handleNameSlice(), entry.handleNameSlice()))
                    {
                        return error.DuplicateEntry;
                    }
                }

                next.entries[next.entry_count] = entry;
                next.entry_count += 1;
                continue;
            }

            return error.InvalidManifest;
        }

        if (!saw_runner) return error.MissingField;
        out.* = next;
    }

    /// Encodes a validated manifest into canonical declarative text.
    pub fn encode(self: *const Manifest, out: []u8) Error![]u8 {
        if (slicesOverlap(std.mem.asBytes(self), out)) return error.OverlappingBuffers;
        if (self.runner_id_len > MAX_RUNNER_ID_LEN) return error.InvalidIdentifier;
        if (!isValidIdent(self.runnerIdSlice(), MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        if (self.entry_count > MAX_MANIFEST_ENTRIES) return error.TooManyEntries;

        const entries = self.entrySlice();
        for (entries, 0..) |*e, i| {
            try e.validate();
            for (entries[0..i]) |*existing| {
                if (std.mem.eql(u8, existing.itemNameSlice(), e.itemNameSlice())) {
                    return error.DuplicateEntry;
                }
                if (e.env_name_len > 0 and existing.env_name_len > 0 and
                    std.mem.eql(u8, existing.envNameSlice(), e.envNameSlice()))
                {
                    return error.DuplicateEntry;
                }
                if (e.handle_name_len > 0 and existing.handle_name_len > 0 and
                    std.mem.eql(u8, existing.handleNameSlice(), e.handleNameSlice()))
                {
                    return error.DuplicateEntry;
                }
            }
        }

        var fbs = std.Io.Writer.fixed(out);
        fbs.print("runner = {s}\n", .{self.runnerIdSlice()}) catch return error.OutputTooSmall;

        for (entries) |*e| {
            fbs.print("lease {s} {s}", .{ e.kind.name(), e.itemNameSlice() }) catch return error.OutputTooSmall;
            if (e.env_name_len > 0) {
                fbs.print(" env={s}", .{e.envNameSlice()}) catch return error.OutputTooSmall;
            }
            if (e.origin_len > 0) {
                fbs.print(" origin={s}", .{e.originSlice()}) catch return error.OutputTooSmall;
            }
            if (e.handle_name_len > 0) {
                fbs.print(" handle={s}", .{e.handleNameSlice()}) catch return error.OutputTooSmall;
            }
            fbs.print(" ttl={d}\n", .{e.ttl_secs}) catch return error.OutputTooSmall;
        }

        return out[0..fbs.end];
    }
};

pub const LeaseInfo = struct {
    lease_id: [LEASE_ID_LEN]u8 = @splat(0),
    kind: LeaseKind = .ephemeral_token,
    runner_id: [MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,
    item_name: [MAX_ITEM_NAME_LEN]u8 = @splat(0),
    item_name_len: u8 = 0,
    env_name: [MAX_ENV_NAME_LEN]u8 = @splat(0),
    env_name_len: u8 = 0,
    origin: [MAX_ORIGIN_LEN]u8 = @splat(0),
    origin_len: u8 = 0,
    handle_name: [MAX_HANDLE_NAME_LEN]u8 = @splat(0),
    handle_name_len: u8 = 0,
    placeholder: [PLACEHOLDER_LEN]u8 = @splat(0),
    has_placeholder: bool = false,
    issued_at: u64 = 0,
    expires_at: u64 = 0,

    pub fn runnerIdSlice(self: *const LeaseInfo) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, MAX_RUNNER_ID_LEN)];
    }

    pub fn itemNameSlice(self: *const LeaseInfo) []const u8 {
        return self.item_name[0..@min(self.item_name_len, MAX_ITEM_NAME_LEN)];
    }

    pub fn envNameSlice(self: *const LeaseInfo) []const u8 {
        return self.env_name[0..@min(self.env_name_len, MAX_ENV_NAME_LEN)];
    }

    pub fn originSlice(self: *const LeaseInfo) []const u8 {
        return self.origin[0..@min(self.origin_len, MAX_ORIGIN_LEN)];
    }

    pub fn handleNameSlice(self: *const LeaseInfo) []const u8 {
        return self.handle_name[0..@min(self.handle_name_len, MAX_HANDLE_NAME_LEN)];
    }

    pub fn placeholderSlice(self: *const LeaseInfo) ?[]const u8 {
        if (!self.has_placeholder) return null;
        return &self.placeholder;
    }

    pub fn deinit(self: *LeaseInfo) void {
        wipe.array(LEASE_ID_LEN, &self.lease_id);
        wipe.array(PLACEHOLDER_LEN, &self.placeholder);
        wipe.array(MAX_RUNNER_ID_LEN, &self.runner_id);
        wipe.array(MAX_ITEM_NAME_LEN, &self.item_name);
        wipe.array(MAX_ENV_NAME_LEN, &self.env_name);
        wipe.array(MAX_ORIGIN_LEN, &self.origin);
        wipe.array(MAX_HANDLE_NAME_LEN, &self.handle_name);
        self.runner_id_len = 0;
        self.item_name_len = 0;
        self.env_name_len = 0;
        self.origin_len = 0;
        self.handle_name_len = 0;
        self.has_placeholder = false;
        self.issued_at = 0;
        self.expires_at = 0;
    }
};

const LeaseSlot = struct {
    active: bool = false,
    info: LeaseInfo = .{},

    fn clear(self: *LeaseSlot) void {
        self.info.deinit();
        self.active = false;
    }
};

const RevokedRunnerSlot = struct {
    active: bool = false,
    runner_id: [MAX_RUNNER_ID_LEN]u8 = @splat(0),
    runner_id_len: u8 = 0,

    fn slice(self: *const RevokedRunnerSlot) []const u8 {
        return self.runner_id[0..@min(self.runner_id_len, MAX_RUNNER_ID_LEN)];
    }

    fn clear(self: *RevokedRunnerSlot) void {
        wipe.array(MAX_RUNNER_ID_LEN, &self.runner_id);
        self.runner_id_len = 0;
        self.active = false;
    }
};

/// Zero-heap, sans-IO Unified Capability Lease Engine.
/// Manages active leases across `ephemeral_token`, `brokered_origin`,
/// `signing_handle`, and `external_local_only` with strict origin binding,
/// 128-bit `caisson_ph_` placeholder lookup, bounded TTL expiry, and immediate
/// `runner_id` revocation.
pub const LeaseTable = struct {
    slots: [MAX_LEASES]LeaseSlot = @splat(.{}),
    active_count: usize = 0,
    revoked_runners: [MAX_REVOKED_RUNNERS]RevokedRunnerSlot = @splat(.{}),
    revoked_runner_count: usize = 0,
    /// Sticky fail-closed latch set if a runner revocation overflows the tombstone table.
    /// While set, `issueLease` refuses all new leases so unrecorded revoked runners cannot re-acquire access.
    revocation_saturated: bool = false,

    pub fn deinit(self: *LeaseTable) void {
        for (&self.slots) |*s| s.clear();
        for (&self.revoked_runners) |*r| r.clear();
        self.active_count = 0;
        self.revoked_runner_count = 0;
        self.revocation_saturated = false;
    }

    pub fn assertInvariants(self: *const LeaseTable) void {
        var counted_revoked: usize = 0;
        for (&self.revoked_runners, 0..) |*r, i| {
            if (!r.active) {
                std.debug.assert(r.runner_id_len == 0);
                continue;
            }
            counted_revoked += 1;
            std.debug.assert(isValidIdent(r.slice(), MAX_RUNNER_ID_LEN));
            for (self.revoked_runners[i + 1 ..]) |*other| {
                if (!other.active) continue;
                std.debug.assert(!std.mem.eql(u8, r.slice(), other.slice()));
            }
        }
        std.debug.assert(counted_revoked == self.revoked_runner_count);
        if (self.revocation_saturated) {
            std.debug.assert(self.revoked_runner_count == MAX_REVOKED_RUNNERS);
        }

        var counted_active: usize = 0;
        for (&self.slots, 0..) |*s, i| {
            if (!s.active) {
                for (s.info.lease_id) |b| std.debug.assert(b == 0);
                for (s.info.placeholder) |b| std.debug.assert(b == 0);
                std.debug.assert(!s.info.has_placeholder);
                continue;
            }
            counted_active += 1;
            std.debug.assert(isValidIdent(s.info.runnerIdSlice(), MAX_RUNNER_ID_LEN));
            std.debug.assert(!self.isRunnerRevoked(s.info.runnerIdSlice()));
            std.debug.assert(s.info.expires_at > s.info.issued_at);
            std.debug.assert(s.info.expires_at - s.info.issued_at <= MAX_LEASE_TTL_SECS);
            if (s.info.kind == .brokered_origin) {
                std.debug.assert(s.info.has_placeholder);
                std.debug.assert(std.mem.startsWith(u8, &s.info.placeholder, PLACEHOLDER_PREFIX));
                std.debug.assert(s.info.origin_len > 0);
            } else {
                std.debug.assert(!s.info.has_placeholder);
            }

            for (self.slots[i + 1 ..]) |*other| {
                if (!other.active) continue;
                std.debug.assert(!std.mem.eql(u8, &s.info.lease_id, &other.info.lease_id));
                if (s.info.has_placeholder and other.info.has_placeholder) {
                    std.debug.assert(!std.mem.eql(u8, &s.info.placeholder, &other.info.placeholder));
                }
            }
        }
        std.debug.assert(counted_active == self.active_count);
    }

    fn stateHash64(self: *const LeaseTable) u64 {
        var h = std.hash.Wyhash.init(0xca15_5016_0001_0001);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;

        std.mem.writeInt(u64, &buf8, @intCast(self.active_count), .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, @intCast(self.revoked_runner_count), .little);
        h.update(&buf8);
        h.update(&.{@intFromBool(self.revocation_saturated)});

        for (&self.revoked_runners) |*r| {
            h.update(&.{@intFromBool(r.active)});
            if (r.active) {
                h.update(&.{r.runner_id_len});
                h.update(r.slice());
            }
        }

        for (&self.slots) |*s| {
            h.update(&.{@intFromBool(s.active)});
            if (!s.active) continue;
            h.update(&s.info.lease_id);
            h.update(&.{@backingInt(s.info.kind)});
            h.update(&.{s.info.runner_id_len});
            h.update(s.info.runnerIdSlice());
            h.update(&.{s.info.item_name_len});
            h.update(s.info.itemNameSlice());
            h.update(&.{s.info.env_name_len});
            h.update(s.info.envNameSlice());
            h.update(&.{s.info.origin_len});
            h.update(s.info.originSlice());
            h.update(&.{s.info.handle_name_len});
            h.update(s.info.handleNameSlice());
            h.update(&.{@intFromBool(s.info.has_placeholder)});
            if (s.info.has_placeholder) h.update(&s.info.placeholder);
            std.mem.writeInt(u64, &buf8, s.info.issued_at, .little);
            h.update(&buf8);
            std.mem.writeInt(u64, &buf8, s.info.expires_at, .little);
            h.update(&buf8);
        }
        return h.final();
    }

    pub fn isRunnerRevoked(self: *const LeaseTable, runner_id: []const u8) bool {
        for (&self.revoked_runners) |*r| {
            if (r.active and std.mem.eql(u8, r.slice(), runner_id)) return true;
        }
        return false;
    }

    /// Issues a bounded-TTL capability lease for `runner_id` from a validated `ManifestEntry`.
    /// For `.brokered_origin`, `placeholder_entropy` MUST be non-null (128-bit CSPRNG).
    /// Fails closed and leaves `self` untouched on any error.
    pub fn issueLease(
        self: *LeaseTable,
        runner_id: []const u8,
        entry: *const ManifestEntry,
        lease_id: *const [LEASE_ID_LEN]u8,
        placeholder_entropy: ?*const [PLACEHOLDER_ENTROPY_LEN]u8,
        now_unix: u64,
    ) Error!LeaseInfo {
        if (!isValidIdent(runner_id, MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;
        if (self.revocation_saturated) return error.RevocationStoreFull;
        if (self.isRunnerRevoked(runner_id)) return error.RunnerRevoked;
        try entry.validate();

        const exp = std.math.add(u64, now_unix, entry.ttl_secs) catch return error.InvalidTtl;

        var ph: [PLACEHOLDER_LEN]u8 = @splat(0);
        defer wipe.array(PLACEHOLDER_LEN, &ph);
        var has_ph = false;
        if (entry.kind == .brokered_origin) {
            const ent = placeholder_entropy orelse return error.MissingField;
            formatPlaceholder(ent, &ph);
            has_ph = true;
        }

        var free_idx: ?usize = null;
        for (&self.slots, 0..) |*s, i| {
            if (!s.active) {
                if (free_idx == null) free_idx = i;
                continue;
            }
            if (std.crypto.timing_safe.eql([LEASE_ID_LEN]u8, s.info.lease_id, lease_id.*)) {
                return error.DuplicateLeaseId;
            }
            if (has_ph and s.info.has_placeholder and
                std.crypto.timing_safe.eql([PLACEHOLDER_LEN]u8, s.info.placeholder, ph))
            {
                return error.DuplicatePlaceholder;
            }
        }

        const idx = free_idx orelse return error.StoreFull;

        var info: LeaseInfo = .{
            .lease_id = lease_id.*,
            .kind = entry.kind,
            .runner_id_len = @intCast(runner_id.len),
            .item_name = entry.item_name,
            .item_name_len = entry.item_name_len,
            .env_name = entry.env_name,
            .env_name_len = entry.env_name_len,
            .origin = entry.origin,
            .origin_len = entry.origin_len,
            .handle_name = entry.handle_name,
            .handle_name_len = entry.handle_name_len,
            .placeholder = ph,
            .has_placeholder = has_ph,
            .issued_at = now_unix,
            .expires_at = exp,
        };
        @memcpy(info.runner_id[0..runner_id.len], runner_id);

        self.slots[idx] = .{
            .active = true,
            .info = info,
        };
        self.active_count += 1;
        return info;
    }

    /// Constant-time lookup and strict origin verification for a `brokered_origin` placeholder.
    /// Rejects expired, revoked, non-brokered, or wrong-origin requests.
    pub fn resolveBrokeredPlaceholder(
        self: *const LeaseTable,
        placeholder: []const u8,
        request_origin: []const u8,
        now_unix: u64,
    ) Error!LeaseInfo {
        if (placeholder.len != PLACEHOLDER_LEN) return error.LeaseNotFound;
        if (!std.mem.startsWith(u8, placeholder, PLACEHOLDER_PREFIX)) return error.LeaseNotFound;

        var norm_req: [MAX_ORIGIN_LEN]u8 = undefined;
        const norm_len = try normalizeOrigin(request_origin, &norm_req);

        var matched_idx: ?usize = null;
        var ph_arr: [PLACEHOLDER_LEN]u8 = placeholder[0..PLACEHOLDER_LEN].*;
        defer wipe.array(PLACEHOLDER_LEN, &ph_arr);
        for (&self.slots, 0..) |*s, i| {
            const eq = std.crypto.timing_safe.eql([PLACEHOLDER_LEN]u8, s.info.placeholder, ph_arr);
            if (s.active and s.info.has_placeholder and eq) {
                matched_idx = i;
            }
        }

        const idx = matched_idx orelse return error.LeaseNotFound;
        const info = &self.slots[idx].info;
        if (info.kind != .brokered_origin) return error.LeaseKindMismatch;
        if (self.isRunnerRevoked(info.runnerIdSlice())) return error.RunnerRevoked;
        if (now_unix < info.issued_at or now_unix >= info.expires_at) return error.LeaseExpired;
        if (!std.mem.eql(u8, info.originSlice(), norm_req[0..norm_len])) return error.OriginMismatch;

        return info.*;
    }

    /// Verifies an active `signing_handle` lease for SSH/git signing operations.
    pub fn verifySigningHandle(
        self: *const LeaseTable,
        lease_id: *const [LEASE_ID_LEN]u8,
        handle_name: []const u8,
        now_unix: u64,
    ) Error!LeaseInfo {
        var info = try self.verifyActiveLease(lease_id, now_unix);
        errdefer info.deinit();
        if (info.kind != .signing_handle) return error.LeaseKindMismatch;
        if (!std.mem.eql(u8, info.handleNameSlice(), handle_name)) return error.HandleMismatch;
        return info;
    }

    /// Constant-time lookup and liveness check for any active lease (including
    /// `ephemeral_token` and `external_local_only`).
    pub fn verifyActiveLease(
        self: *const LeaseTable,
        lease_id: *const [LEASE_ID_LEN]u8,
        now_unix: u64,
    ) Error!LeaseInfo {
        var matched_idx: ?usize = null;
        for (&self.slots, 0..) |*s, i| {
            const eq = std.crypto.timing_safe.eql([LEASE_ID_LEN]u8, s.info.lease_id, lease_id.*);
            if (s.active and eq) {
                matched_idx = i;
            }
        }
        const idx = matched_idx orelse return error.LeaseNotFound;
        const info = &self.slots[idx].info;
        if (self.isRunnerRevoked(info.runnerIdSlice())) return error.RunnerRevoked;
        if (now_unix < info.issued_at or now_unix >= info.expires_at) return error.LeaseExpired;
        return info.*;
    }

    /// Revokes and wipes a single lease by ID. Returns true if an active lease was removed.
    pub fn revokeLease(self: *LeaseTable, lease_id: *const [LEASE_ID_LEN]u8) bool {
        var matched_idx: ?usize = null;
        for (&self.slots, 0..) |*s, i| {
            const eq = std.crypto.timing_safe.eql([LEASE_ID_LEN]u8, s.info.lease_id, lease_id.*);
            if (s.active and eq) {
                matched_idx = i;
            }
        }
        const idx = matched_idx orelse return false;
        self.slots[idx].clear();
        self.active_count -= 1;
        return true;
    }

    /// Permanently revokes `runner_id` in this table and immediately wipes all active
    /// leases belonging to that runner (including `external_local_only` bindings).
    /// Active leases for `runner_id` are always wiped even if the tombstone store is full,
    /// and a tombstone overflow latches `revocation_saturated` so future `issueLease` calls fail closed.
    /// Returns the number of active leases wiped.
    pub fn revokeRunner(self: *LeaseTable, runner_id: []const u8) Error!usize {
        if (!isValidIdent(runner_id, MAX_RUNNER_ID_LEN)) return error.InvalidIdentifier;

        // Copy runner_id to a stable local buffer so clearing a slot cannot invalidate
        // a caller slice borrowing from that slot.
        var target_buf: [MAX_RUNNER_ID_LEN]u8 = @splat(0);
        defer wipe.array(MAX_RUNNER_ID_LEN, &target_buf);
        @memcpy(target_buf[0..runner_id.len], runner_id);
        const target = target_buf[0..runner_id.len];

        var wiped: usize = 0;
        for (&self.slots) |*s| {
            if (s.active and std.mem.eql(u8, s.info.runnerIdSlice(), target)) {
                s.clear();
                self.active_count -= 1;
                wiped += 1;
            }
        }

        if (!self.isRunnerRevoked(target)) {
            var free_slot: ?usize = null;
            for (&self.revoked_runners, 0..) |*r, i| {
                if (!r.active) {
                    free_slot = i;
                    break;
                }
            }
            const ridx = free_slot orelse {
                self.revocation_saturated = true;
                return error.RevocationStoreFull;
            };
            var slot: RevokedRunnerSlot = .{
                .active = true,
                .runner_id_len = @intCast(target.len),
            };
            @memcpy(slot.runner_id[0..target.len], target);
            self.revoked_runners[ridx] = slot;
            self.revoked_runner_count += 1;
        }

        return wiped;
    }

    /// Wipes and removes all leases whose `expires_at <= now_unix`.
    pub fn pruneExpired(self: *LeaseTable, now_unix: u64) usize {
        var pruned: usize = 0;
        for (&self.slots) |*s| {
            if (s.active and now_unix >= s.info.expires_at) {
                s.clear();
                self.active_count -= 1;
                pruned += 1;
            }
        }
        return pruned;
    }
};

test "Manifest parse/encode round-trip across all 4 lease kinds and external_local_only vault guardrail" {
    const raw =
        \\# Runner capability manifest
        \\runner = runner-ci-01
        \\lease ephemeral_token gh_app_token env=GITHUB_TOKEN ttl=900
        \\lease brokered_origin service_api env=SERVICE_API_KEY origin=API.Service.Example.Com:443 ttl=1800
        \\lease signing_handle git_push_key handle=github-ed25519 ttl=600
        \\lease external_local_only local_runner_login ttl=3600
    ;

    var m: Manifest = .{};
    try Manifest.parse(raw, &m);
    try std.testing.expectEqualStrings("runner-ci-01", m.runnerIdSlice());
    try std.testing.expectEqual(@as(usize, 4), m.entry_count);

    // Origin normalized to lowercase
    try std.testing.expectEqualStrings("api.service.example.com:443", m.entries[1].originSlice());

    // First 3 kinds allow vault sync; external_local_only structurally refuses vault sync
    try m.entries[0].assertVaultSyncAllowed();
    try m.entries[1].assertVaultSyncAllowed();
    try m.entries[2].assertVaultSyncAllowed();
    try std.testing.expectError(error.ExternalLocalOnlyRefused, m.entries[3].assertVaultSyncAllowed());
    try std.testing.expectError(error.ExternalLocalOnlyRefused, m.assertVaultSyncAllowed());

    // Canonical encode -> parse round-trip
    var buf: [2048]u8 = undefined;
    const encoded = try m.encode(&buf);
    var m2: Manifest = .{};
    try Manifest.parse(encoded, &m2);
    try std.testing.expectEqualStrings(m.runnerIdSlice(), m2.runnerIdSlice());
    try std.testing.expectEqual(m.entry_count, m2.entry_count);
    for (m.entrySlice(), m2.entrySlice()) |a, b| {
        try std.testing.expectEqual(a.kind, b.kind);
        try std.testing.expectEqualStrings(a.itemNameSlice(), b.itemNameSlice());
        try std.testing.expectEqualStrings(a.envNameSlice(), b.envNameSlice());
        try std.testing.expectEqualStrings(a.originSlice(), b.originSlice());
        try std.testing.expectEqualStrings(a.handleNameSlice(), b.handleNameSlice());
        try std.testing.expectEqual(a.ttl_secs, b.ttl_secs);
    }
}

test "Manifest rejects malformed origins, forbidden fields, duplicates, and missing runner" {
    var m: Manifest = .{};

    // Missing runner directive
    try std.testing.expectError(
        error.MissingField,
        Manifest.parse("lease ephemeral_token tok env=FOO ttl=60\n", &m),
    );

    // Origin with scheme or path rejected
    try std.testing.expectError(
        error.InvalidOrigin,
        Manifest.parse("runner = r1\nlease brokered_origin k env=KEY origin=https://api.example.com ttl=60\n", &m),
    );
    try std.testing.expectError(
        error.InvalidOrigin,
        Manifest.parse("runner = r1\nlease brokered_origin k env=KEY origin=api.example.com/v1 ttl=60\n", &m),
    );

    // external_local_only with env or origin rejected
    try std.testing.expectError(
        error.ForbiddenField,
        Manifest.parse("runner = r1\nlease external_local_only login env=SECRET ttl=60\n", &m),
    );

    // signing_handle with env rejected (private key never in env)
    try std.testing.expectError(
        error.ForbiddenField,
        Manifest.parse("runner = r1\nlease signing_handle ssh env=SSH_KEY handle=ed25519 ttl=60\n", &m),
    );

    // Duplicate env name rejected
    try std.testing.expectError(
        error.DuplicateEntry,
        Manifest.parse(
            \\runner = r1
            \\lease ephemeral_token a env=SHARED ttl=60
            \\lease ephemeral_token b env=SHARED ttl=60
        , &m),
    );
}

test "LeaseTable enforces brokered origin binding, signing handle checks, expiry, and runner revocation" {
    const raw =
        \\runner = runner-01
        \\lease ephemeral_token gh_tok env=GITHUB_TOKEN ttl=300
        \\lease brokered_origin llm_key env=PROVIDER_API_KEY origin=api.example.com ttl=600
        \\lease signing_handle git_sig handle=ed25519-main ttl=600
        \\lease external_local_only local_cli ttl=600
    ;
    var m: Manifest = .{};
    try Manifest.parse(raw, &m);

    var table: LeaseTable = .{};
    defer table.deinit();
    table.assertInvariants();

    const now: u64 = 1_700_000_000;
    const id0: [LEASE_ID_LEN]u8 = @splat(0x10);
    const id1: [LEASE_ID_LEN]u8 = @splat(0x20);
    const id2: [LEASE_ID_LEN]u8 = @splat(0x30);
    const id3: [LEASE_ID_LEN]u8 = @splat(0x40);
    const ent1: [PLACEHOLDER_ENTROPY_LEN]u8 = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

    var l0 = try table.issueLease(m.runnerIdSlice(), &m.entries[0], &id0, null, now);
    defer l0.deinit();
    var l1 = try table.issueLease(m.runnerIdSlice(), &m.entries[1], &id1, &ent1, now);
    defer l1.deinit();
    var l2 = try table.issueLease(m.runnerIdSlice(), &m.entries[2], &id2, null, now);
    defer l2.deinit();
    var l3 = try table.issueLease(m.runnerIdSlice(), &m.entries[3], &id3, null, now);
    defer l3.deinit();
    table.assertInvariants();

    // Brokered placeholder matches exact origin (case-insensitive) and rejects mismatched origin
    const ph = l1.placeholderSlice().?;
    try std.testing.expectEqualStrings("caisson_ph_000102030405060708090a0b0c0d0e0f", ph);
    var resolved = try table.resolveBrokeredPlaceholder(ph, "API.EXAMPLE.COM", now + 100);
    defer resolved.deinit();
    try std.testing.expectEqualStrings("llm_key", resolved.itemNameSlice());
    try std.testing.expectError(error.OriginMismatch, table.resolveBrokeredPlaceholder(ph, "evil.example.com", now + 100));
    try std.testing.expectError(error.LeaseExpired, table.resolveBrokeredPlaceholder(ph, "api.example.com", now + 600));

    // Signing handle verification
    var sig = try table.verifySigningHandle(&id2, "ed25519-main", now + 100);
    defer sig.deinit();
    try std.testing.expectError(error.HandleMismatch, table.verifySigningHandle(&id2, "other-key", now + 100));

    // external_local_only is tracked for runner_id revocation
    var ext = try table.verifyActiveLease(&id3, now + 100);
    defer ext.deinit();
    try std.testing.expectEqual(LeaseKind.external_local_only, ext.kind);

    // Revoking runner-01 immediately wipes all 4 leases and blocks re-issuance
    const wiped = try table.revokeRunner("runner-01");
    try std.testing.expectEqual(@as(usize, 4), wiped);
    table.assertInvariants();
    try std.testing.expectError(error.LeaseNotFound, table.resolveBrokeredPlaceholder(ph, "api.example.com", now + 100));
    try std.testing.expectError(error.LeaseNotFound, table.verifyActiveLease(&id3, now + 100));

    const id_new: [LEASE_ID_LEN]u8 = @splat(0x99);
    try std.testing.expectError(error.RunnerRevoked, table.issueLease("runner-01", &m.entries[0], &id_new, null, now + 10));
}

test "LeaseTable seeded DST chaos driver preserves invariants and error-path atomicity" {
    var table: LeaseTable = .{};
    defer table.deinit();
    table.assertInvariants();

    var prng = std.Random.DefaultPrng.init(0xca15_5016_dead_beef);
    const rng = prng.random();

    const runners = [_][]const u8{ "runner-a", "runner-b", "runner-c", "runner-d" };
    const origins = [_][]const u8{ "api.alpha.example.com", "api.beta.example.com", "api.gamma.example.com" };

    var known_ids: [MAX_LEASES][LEASE_ID_LEN]u8 = @splat(@splat(0));
    var known_phs: [MAX_LEASES][PLACEHOLDER_LEN]u8 = @splat(@splat(0));
    var known_has_ph: [MAX_LEASES]bool = @splat(false);
    var known_count: usize = 0;

    var now: u64 = 1_700_000_000;

    for (0..220) |_| {
        const op = rng.uintLessThan(u8, 7);
        switch (op) {
            0, 1 => {
                // Issue a random lease kind
                const runner = runners[rng.uintLessThan(usize, runners.len)];
                const kind: LeaseKind = switch (rng.uintLessThan(u8, 4)) {
                    0 => .ephemeral_token,
                    1 => .brokered_origin,
                    2 => .signing_handle,
                    else => .external_local_only,
                };
                var entry: ManifestEntry = .{
                    .kind = kind,
                    .ttl_secs = rng.uintLessThan(u64, 300) + 1,
                };
                const item_name = "cap_item";
                @memcpy(entry.item_name[0..item_name.len], item_name);
                entry.item_name_len = item_name.len;

                var ent_buf: [PLACEHOLDER_ENTROPY_LEN]u8 = undefined;
                rng.bytes(&ent_buf);
                var ent_opt: ?*const [PLACEHOLDER_ENTROPY_LEN]u8 = null;

                switch (kind) {
                    .ephemeral_token => {
                        const env = "EPHEM_TOK";
                        @memcpy(entry.env_name[0..env.len], env);
                        entry.env_name_len = env.len;
                    },
                    .brokered_origin => {
                        const env = "BROKER_KEY";
                        @memcpy(entry.env_name[0..env.len], env);
                        entry.env_name_len = env.len;
                        const orig = origins[rng.uintLessThan(usize, origins.len)];
                        @memcpy(entry.origin[0..orig.len], orig);
                        entry.origin_len = @intCast(orig.len);
                        ent_opt = &ent_buf;
                    },
                    .signing_handle => {
                        const h = "ed25519-slot";
                        @memcpy(entry.handle_name[0..h.len], h);
                        entry.handle_name_len = h.len;
                    },
                    .external_local_only => {},
                }

                var lid: [LEASE_ID_LEN]u8 = undefined;
                rng.bytes(&lid);
                const before = table.stateHash64();
                if (table.issueLease(runner, &entry, &lid, ent_opt, now)) |info| {
                    if (known_count < MAX_LEASES) {
                        known_ids[known_count] = lid;
                        if (info.placeholderSlice()) |ph| {
                            @memcpy(&known_phs[known_count], ph);
                            known_has_ph[known_count] = true;
                        } else {
                            known_has_ph[known_count] = false;
                        }
                        known_count += 1;
                    }
                } else |_| {
                    // Error-path atomicity: failed issueLease must leave stateHash64 identical
                    try std.testing.expectEqual(before, table.stateHash64());
                }
                table.assertInvariants();
            },
            2 => {
                // Adversarial brokered resolution (wrong origin / random origin)
                if (known_count > 0) {
                    const idx = rng.uintLessThan(usize, known_count);
                    if (known_has_ph[idx]) {
                        const orig = origins[rng.uintLessThan(usize, origins.len)];
                        _ = table.resolveBrokeredPlaceholder(&known_phs[idx], orig, now) catch {};
                        const evil_res = table.resolveBrokeredPlaceholder(&known_phs[idx], "evil.attacker.invalid", now);
                        try std.testing.expect(std.meta.isError(evil_res));
                    }
                }
                table.assertInvariants();
            },
            3 => {
                // Revoke a single lease
                if (known_count > 0) {
                    const idx = rng.uintLessThan(usize, known_count);
                    _ = table.revokeLease(&known_ids[idx]);
                }
                table.assertInvariants();
            },
            4 => {
                // Revoke one runner (only runner-d so other runners stay active in DST)
                _ = try table.revokeRunner("runner-d");
                table.assertInvariants();
            },
            5 => {
                // Advance clock and prune expired leases
                now += rng.uintLessThan(u64, 150);
                _ = table.pruneExpired(now);
                table.assertInvariants();
            },
            else => {
                // Invalid TTL error-path atomicity check
                var bad: ManifestEntry = .{
                    .kind = .external_local_only,
                    .ttl_secs = MAX_LEASE_TTL_SECS + 1,
                };
                @memcpy(bad.item_name[0..4], "item");
                bad.item_name_len = 4;
                var lid: [LEASE_ID_LEN]u8 = @splat(0xee);
                const before = table.stateHash64();
                try std.testing.expectError(error.InvalidTtl, table.issueLease("runner-a", &bad, &lid, null, now));
                try std.testing.expectEqual(before, table.stateHash64());
                table.assertInvariants();
            },
        }
    }
}

test "LeaseTable wipes active leases at 64-tombstone boundary and pruneExpired reclaims full-table slots" {
    // 1. Nondecimal port spellings rejected
    var norm_buf: [MAX_ORIGIN_LEN]u8 = undefined;
    try std.testing.expectError(error.InvalidOrigin, normalizeOrigin("api.example.com:+443", &norm_buf));
    try std.testing.expectError(error.InvalidOrigin, normalizeOrigin("api.example.com:4_43", &norm_buf));

    // 2. Oversized struct length fields fail closed without trapping
    var bad_entry: ManifestEntry = .{
        .kind = .brokered_origin,
        .item_name_len = 4,
        .env_name_len = 3,
        .origin_len = MAX_ORIGIN_LEN + 1,
        .ttl_secs = 60,
    };
    @memcpy(bad_entry.item_name[0..4], "item");
    @memcpy(bad_entry.env_name[0..3], "KEY");
    try std.testing.expectError(error.InvalidOrigin, bad_entry.validate());

    var bad_manifest: Manifest = .{
        .runner_id_len = MAX_RUNNER_ID_LEN + 1,
        .entry_count = MAX_MANIFEST_ENTRIES + 1,
    };
    var enc_buf: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidIdentifier, bad_manifest.encode(&enc_buf));
    try std.testing.expectError(error.TooManyEntries, bad_manifest.assertVaultSyncAllowed());

    // 3. Manifest.encode rejects duplicate names before emitting text
    var dup_manifest: Manifest = .{ .runner_id_len = 2, .entry_count = 2 };
    @memcpy(dup_manifest.runner_id[0..2], "r1");
    dup_manifest.entries[0] = .{ .kind = .external_local_only, .item_name_len = 3, .ttl_secs = 60 };
    @memcpy(dup_manifest.entries[0].item_name[0..3], "dup");
    dup_manifest.entries[1] = .{ .kind = .external_local_only, .item_name_len = 3, .ttl_secs = 60 };
    @memcpy(dup_manifest.entries[1].item_name[0..3], "dup");
    try std.testing.expectError(error.DuplicateEntry, dup_manifest.encode(&enc_buf));

    // 4. Full 64-tombstone boundary: revokeRunner still wipes active leases even on RevocationStoreFull
    var table: LeaseTable = .{};
    defer table.deinit();

    var entry: ManifestEntry = .{ .kind = .external_local_only, .item_name_len = 5, .ttl_secs = 600 };
    @memcpy(entry.item_name[0..5], "local");
    const target_lid: [LEASE_ID_LEN]u8 = @splat(0xab);
    var l_target = try table.issueLease("victim-runner", &entry, &target_lid, null, 1_700_000_000);
    defer l_target.deinit();

    var rname_buf: [32]u8 = undefined;
    for (0..MAX_REVOKED_RUNNERS) |i| {
        const rname = std.fmt.bufPrint(&rname_buf, "revoked-{d}", .{i}) catch unreachable;
        _ = try table.revokeRunner(rname);
    }
    try std.testing.expectError(error.RevocationStoreFull, table.revokeRunner("victim-runner"));
    try std.testing.expect(table.revocation_saturated);
    try std.testing.expectError(error.LeaseNotFound, table.verifyActiveLease(&target_lid, 1_700_000_010));
    const re_lid: [LEASE_ID_LEN]u8 = @splat(0xac);
    try std.testing.expectError(error.RevocationStoreFull, table.issueLease("victim-runner", &entry, &re_lid, null, 1_700_000_010));
    try std.testing.expectError(error.RevocationStoreFull, table.issueLease("fresh-runner", &entry, &re_lid, null, 1_700_000_010));
    table.assertInvariants();

    // Clamped slice accessors never trap on oversized public length fields
    const oversized_info: LeaseInfo = .{
        .runner_id_len = 200,
        .item_name_len = 200,
        .env_name_len = 200,
        .origin_len = 200,
        .handle_name_len = 200,
    };
    try std.testing.expectEqual(@as(usize, MAX_RUNNER_ID_LEN), oversized_info.runnerIdSlice().len);
    try std.testing.expectEqual(@as(usize, MAX_ITEM_NAME_LEN), oversized_info.itemNameSlice().len);
    try std.testing.expectEqual(@as(usize, MAX_ENV_NAME_LEN), oversized_info.envNameSlice().len);
    try std.testing.expectEqual(@as(usize, MAX_ORIGIN_LEN), oversized_info.originSlice().len);
    try std.testing.expectEqual(@as(usize, MAX_HANDLE_NAME_LEN), oversized_info.handleNameSlice().len);

    // 5. Full lease table: pruneExpired removes nothing before expiry, removes 1 at expiry, and frees the slot
    var full_table: LeaseTable = .{};
    defer full_table.deinit();

    var short_entry: ManifestEntry = .{ .kind = .external_local_only, .item_name_len = 5, .ttl_secs = 10 };
    @memcpy(short_entry.item_name[0..5], "short");
    var long_entry: ManifestEntry = .{ .kind = .external_local_only, .item_name_len = 4, .ttl_secs = 600 };
    @memcpy(long_entry.item_name[0..4], "long");

    const t0: u64 = 1_700_000_000;
    for (0..MAX_LEASES) |i| {
        var lid: [LEASE_ID_LEN]u8 = @splat(0);
        lid[0] = @intCast(i + 1);
        const e_ptr = if (i == 0) &short_entry else &long_entry;
        var issued = try full_table.issueLease("runner-full", e_ptr, &lid, null, t0);
        issued.deinit();
    }
    const extra_lid: [LEASE_ID_LEN]u8 = @splat(0xff);
    try std.testing.expectError(error.StoreFull, full_table.issueLease("runner-full", &long_entry, &extra_lid, null, t0));
    try std.testing.expectEqual(@as(usize, 0), full_table.pruneExpired(t0 + 9));
    try std.testing.expectEqual(@as(usize, 1), full_table.pruneExpired(t0 + 10));
    var reclaimed = try full_table.issueLease("runner-full", &long_entry, &extra_lid, null, t0 + 10);
    reclaimed.deinit();
    full_table.assertInvariants();
}
