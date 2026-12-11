const std = @import("std");
const Io = std.Io;
const wipe = @import("wipe.zig");
const hpke = @import("hpke.zig");
const bundle = @import("bundle.zig");

pub const IDENTITY_WIRE_MAGIC = "CSK1";
pub const IDENTITY_WIRE_VERSION: u8 = 1;
pub const KDF_ID_ARGON2ID: u8 = 1;

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = std.crypto.aead.chacha_poly.ChaCha20Poly1305.nonce_length;
pub const TAG_LEN: usize = std.crypto.aead.chacha_poly.ChaCha20Poly1305.tag_length;
pub const WRAPPED_HEADER_LEN: usize = 4 + 1 + 1 + 2 + 4 + 4 + 2 + 2 + SALT_LEN + NONCE_LEN; // 64 bytes
pub const WRAPPED_IDENTITY_LEN: usize = WRAPPED_HEADER_LEN + hpke.XWing.SECRET_KEY_LEN + TAG_LEN; // 112 bytes

pub const SESSION_ID_LEN: usize = 16;
pub const MASTER_PK_DIGEST_LEN: usize = 32;

pub const MIN_ARGON2_T: u32 = 1;
pub const MAX_ARGON2_T: u32 = 64;
pub const MIN_ARGON2_M_KIB: u32 = 64;
pub const MAX_ARGON2_M_KIB: u32 = 512 * 1024; // 512 MiB upper bound against DoS headers
pub const MAX_PASSPHRASE_LEN: usize = 1024;
pub const MAX_SESSION_TTL_SECS: u64 = 24 * 60 * 60; // 24 hours max ephemeral session lifetime

pub const Error = error{
    InvalidFormat,
    UnsupportedVersion,
    UnsupportedKdf,
    InvalidKdfParams,
    EmptyPassphrase,
    PassphraseTooLong,
    OutputTooSmall,
    OverlappingBuffers,
    AuthenticationFailed,
    OutOfMemory,
    InvalidSessionTtl,
    SessionLocked,
    SessionExpired,
    InvalidKey,
};

pub const KdfParams = struct {
    t_cost: u32 = 3,
    m_cost_kib: u32 = 64 * 1024,
    p_cost: u16 = 1,

    /// Interactive production baseline (Argon2id, 64 MiB, 3 passes, single lane).
    pub const interactive: KdfParams = .{
        .t_cost = 3,
        .m_cost_kib = 64 * 1024,
        .p_cost = 1,
    };

    pub fn validate(self: KdfParams) Error!void {
        if (self.t_cost < MIN_ARGON2_T or self.t_cost > MAX_ARGON2_T) return error.InvalidKdfParams;
        if (self.m_cost_kib < MIN_ARGON2_M_KIB or self.m_cost_kib > MAX_ARGON2_M_KIB) return error.InvalidKdfParams;
        if (self.p_cost != 1) return error.InvalidKdfParams;
    }
};

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return (a_start >= b_start and a_start - b_start < b.len) or
        (b_start >= a_start and b_start - a_start < a.len);
}

/// Allocator wrapper that securely zeroes buffers before releasing them back to
/// the backing allocator so Argon2id memory-hard matrices do not linger on the heap.
const ZeroingAllocator = struct {
    child: std.mem.Allocator,

    fn allocator(self: *ZeroingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        // Refuse in-place shrinks so realloc copies to a fresh buffer and wipes the old one in `free`.
        if (new_len < memory.len) return false;
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        _ = ctx;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        // Force realloc fallback (alloc + copy + free) so retired buffers are always wiped before free.
        return null;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        wipe.slice(memory);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

fn deriveWrappingKey(
    allocator: std.mem.Allocator,
    io: Io,
    passphrase: []const u8,
    salt: *const [SALT_LEN]u8,
    params: KdfParams,
    out_key: *wipe.Secret(32),
) Error!void {
    if (passphrase.len == 0) return error.EmptyPassphrase;
    if (passphrase.len > MAX_PASSPHRASE_LEN) return error.PassphraseTooLong;
    try params.validate();

    const a2_params: std.crypto.pwhash.argon2.Params = .{
        .t = params.t_cost,
        .m = params.m_cost_kib,
        .p = params.p_cost,
    };

    var zeroing: ZeroingAllocator = .{ .child = allocator };
    std.crypto.pwhash.argon2.kdf(
        zeroing.allocator(),
        out_key.asMutSlice(),
        passphrase,
        salt,
        a2_params,
        .argon2id,
        io,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidKdfParams,
    };
}

/// Wraps a 32-byte X-Wing identity seed with pure-Zig Argon2id + ChaCha20-Poly1305.
/// Header bytes (magic, version, KDF params, salt, nonce) are bound as AEAD AAD.
/// Caller supplies fresh CSPRNG `salt` and `nonce`.
pub fn wrapIdentityDeterministic(
    allocator: std.mem.Allocator,
    io: Io,
    master_sk: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
    passphrase: []const u8,
    salt: *const [SALT_LEN]u8,
    nonce: *const [NONCE_LEN]u8,
    params: KdfParams,
    out: []u8,
) Error![]u8 {
    if (out.len < WRAPPED_IDENTITY_LEN) return error.OutputTooSmall;
    if (slicesOverlap(master_sk.asSlice(), out) or
        slicesOverlap(passphrase, out) or
        slicesOverlap(salt, out) or
        slicesOverlap(nonce, out))
    {
        return error.OverlappingBuffers;
    }

    var key: wipe.Secret(32) = .empty;
    defer key.deinit();
    try deriveWrappingKey(allocator, io, passphrase, salt, params, &key);

    var header: [WRAPPED_HEADER_LEN]u8 = @splat(0);
    var pos: usize = 0;
    @memcpy(header[pos..][0..4], IDENTITY_WIRE_MAGIC);
    pos += 4;
    header[pos] = IDENTITY_WIRE_VERSION;
    pos += 1;
    header[pos] = KDF_ID_ARGON2ID;
    pos += 1;
    header[pos] = 0;
    header[pos + 1] = 0;
    pos += 2;
    std.mem.writeInt(u32, header[pos..][0..4], params.t_cost, .little);
    pos += 4;
    std.mem.writeInt(u32, header[pos..][0..4], params.m_cost_kib, .little);
    pos += 4;
    std.mem.writeInt(u16, header[pos..][0..2], params.p_cost, .little);
    pos += 2;
    std.mem.writeInt(u16, header[pos..][0..2], 0, .little);
    pos += 2;
    @memcpy(header[pos..][0..SALT_LEN], salt);
    pos += SALT_LEN;
    @memcpy(header[pos..][0..NONCE_LEN], nonce);
    pos += NONCE_LEN;
    std.debug.assert(pos == WRAPPED_HEADER_LEN);

    var ct: [hpke.XWing.SECRET_KEY_LEN]u8 = undefined;
    var tag: [TAG_LEN]u8 = undefined;
    std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(
        &ct,
        &tag,
        master_sk.asSlice(),
        &header,
        nonce.*,
        key.asSlice()[0..32].*,
    );

    @memcpy(out[0..WRAPPED_HEADER_LEN], &header);
    @memcpy(out[WRAPPED_HEADER_LEN..][0..hpke.XWing.SECRET_KEY_LEN], &ct);
    @memcpy(out[WRAPPED_HEADER_LEN + hpke.XWing.SECRET_KEY_LEN ..][0..TAG_LEN], &tag);
    return out[0..WRAPPED_IDENTITY_LEN];
}

/// Atomically unwraps an Argon2id-protected `CSK1` identity blob into `out_sk`.
/// On any parse, KDF, or authentication error, `out_sk` is left untouched.
pub fn unwrapIdentity(
    allocator: std.mem.Allocator,
    io: Io,
    wrapped: []const u8,
    passphrase: []const u8,
    out_sk: *wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
) Error!void {
    if (slicesOverlap(wrapped, out_sk.asSlice()) or
        slicesOverlap(passphrase, out_sk.asSlice()))
    {
        return error.OverlappingBuffers;
    }
    if (wrapped.len != WRAPPED_IDENTITY_LEN) return error.InvalidFormat;
    if (!std.mem.eql(u8, wrapped[0..4], IDENTITY_WIRE_MAGIC)) return error.InvalidFormat;
    if (wrapped[4] != IDENTITY_WIRE_VERSION) return error.UnsupportedVersion;
    if (wrapped[5] != KDF_ID_ARGON2ID) return error.UnsupportedKdf;
    if (wrapped[6] != 0 or wrapped[7] != 0) return error.InvalidFormat;

    const params: KdfParams = .{
        .t_cost = std.mem.readInt(u32, wrapped[8..12], .little),
        .m_cost_kib = std.mem.readInt(u32, wrapped[12..16], .little),
        .p_cost = std.mem.readInt(u16, wrapped[16..18], .little),
    };
    const flags = std.mem.readInt(u16, wrapped[18..20], .little);
    if (flags != 0) return error.InvalidFormat;
    try params.validate();

    const salt: *const [SALT_LEN]u8 = wrapped[20..][0..SALT_LEN];
    const nonce: *const [NONCE_LEN]u8 = wrapped[20 + SALT_LEN ..][0..NONCE_LEN];
    const header = wrapped[0..WRAPPED_HEADER_LEN];
    const ct = wrapped[WRAPPED_HEADER_LEN..][0..hpke.XWing.SECRET_KEY_LEN];
    const tag: *const [TAG_LEN]u8 = wrapped[WRAPPED_HEADER_LEN + hpke.XWing.SECRET_KEY_LEN ..][0..TAG_LEN];

    var key: wipe.Secret(32) = .empty;
    defer key.deinit();
    try deriveWrappingKey(allocator, io, passphrase, salt, params, &key);

    var plain: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer plain.deinit();
    std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(
        plain.asMutSlice(),
        ct,
        tag.*,
        header,
        nonce.*,
        key.asSlice()[0..32].*,
    ) catch return error.AuthenticationFailed;

    out_sk.deinit();
    out_sk.copyFrom(plain.asSlice()[0..hpke.XWing.SECRET_KEY_LEN]);
}

/// Computes the domain-separated BLAKE3-256 digest of a master X-Wing public key.
pub fn computeMasterPkDigest(pk_master: *const [hpke.XWing.PUBLIC_KEY_LEN]u8) [MASTER_PK_DIGEST_LEN]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("caisson-master-pk-v1\x00");
    hasher.update(pk_master);
    var out: [MASTER_PK_DIGEST_LEN]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Memory-only ephemeral session keypair enforcing zero master-key residency.
/// Unlocking mints a bounded-TTL ephemeral X-Wing keypair (`session_sk`/`session_pk`)
/// and immediately wipes the master identity key from RAM.
pub const EphemeralSession = struct {
    active: bool = false,
    session_id: [SESSION_ID_LEN]u8 = @splat(0),
    created_at: u64 = 0,
    expires_at: u64 = 0,
    master_pk_digest: [MASTER_PK_DIGEST_LEN]u8 = @splat(0),
    session_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty,
    session_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = @splat(0),

    pub fn deinit(self: *EphemeralSession) void {
        self.session_sk.deinit();
        wipe.array(hpke.XWing.PUBLIC_KEY_LEN, &self.session_pk);
        wipe.array(SESSION_ID_LEN, &self.session_id);
        wipe.array(MASTER_PK_DIGEST_LEN, &self.master_pk_digest);
        self.created_at = 0;
        self.expires_at = 0;
        self.active = false;
    }

    pub fn assertInvariants(self: *const EphemeralSession) void {
        if (!self.active) {
            std.debug.assert(self.created_at == 0 and self.expires_at == 0);
            for (self.session_sk.asSlice()) |b| {
                std.debug.assert(b == 0);
            }
            return;
        }
        std.debug.assert(self.expires_at > self.created_at);
        std.debug.assert(self.expires_at - self.created_at <= MAX_SESSION_TTL_SECS);
    }

    fn stateHash64(self: *const EphemeralSession) u64 {
        var h = std.hash.Wyhash.init(0xca15_5015_0001_0001);
        defer wipe.slice(std.mem.asBytes(&h));
        var buf8: [8]u8 = undefined;
        h.update(&.{@intFromBool(self.active)});
        h.update(&self.session_id);
        std.mem.writeInt(u64, &buf8, self.created_at, .little);
        h.update(&buf8);
        std.mem.writeInt(u64, &buf8, self.expires_at, .little);
        h.update(&buf8);
        h.update(&self.master_pk_digest);
        h.update(self.session_sk.asSlice());
        h.update(&self.session_pk);
        return h.final();
    }

    /// Initializes an ephemeral session from `master_sk` and unconditionally wipes
    /// `master_sk` before returning (zero master-key residency), except when
    /// `master_sk` aliases `self` (in which case `error.OverlappingBuffers` is
    /// returned without mutating `self`).
    /// Leaves `self` untouched on validation error.
    pub fn initFromMasterKey(
        self: *EphemeralSession,
        master_sk: *wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
        session_id: *const [SESSION_ID_LEN]u8,
        session_seed: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
        now_unix: u64,
        ttl_secs: u64,
    ) Error!void {
        if (slicesOverlap(std.mem.asBytes(self), master_sk.asSlice())) {
            return error.OverlappingBuffers;
        }
        defer master_sk.deinit();

        if (slicesOverlap(std.mem.asBytes(self), session_id) or
            slicesOverlap(std.mem.asBytes(self), session_seed.asSlice()))
        {
            return error.OverlappingBuffers;
        }
        if (std.crypto.timing_safe.eql(
            [hpke.XWing.SECRET_KEY_LEN]u8,
            master_sk.asSlice()[0..hpke.XWing.SECRET_KEY_LEN].*,
            session_seed.asSlice()[0..hpke.XWing.SECRET_KEY_LEN].*,
        )) {
            return error.InvalidKey;
        }

        if (ttl_secs == 0 or ttl_secs > MAX_SESSION_TTL_SECS) return error.InvalidSessionTtl;
        const exp = std.math.add(u64, now_unix, ttl_secs) catch return error.InvalidSessionTtl;

        var master_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
        defer wipe.array(master_pk.len, &master_pk);
        hpke.XWing.derivePublicKey(master_sk, &master_pk) catch return error.InvalidKey;
        const digest = computeMasterPkDigest(&master_pk);

        var next: EphemeralSession = .{
            .active = true,
            .session_id = session_id.*,
            .created_at = now_unix,
            .expires_at = exp,
            .master_pk_digest = digest,
        };
        defer next.deinit();

        next.session_sk.copyFrom(session_seed.asSlice()[0..hpke.XWing.SECRET_KEY_LEN]);
        hpke.XWing.derivePublicKey(&next.session_sk, &next.session_pk) catch return error.InvalidKey;

        self.deinit();
        self.* = next;
    }

    /// Unwraps an Argon2id-protected `CSK1` identity blob, initializes an ephemeral
    /// session keypair, and wipes the unwrapped master key immediately on return.
    /// Leaves `self` untouched on any error.
    pub fn initFromLockedIdentity(
        self: *EphemeralSession,
        allocator: std.mem.Allocator,
        io: Io,
        wrapped_identity: []const u8,
        passphrase: []const u8,
        session_id: *const [SESSION_ID_LEN]u8,
        session_seed: *const wipe.Secret(hpke.XWing.SECRET_KEY_LEN),
        now_unix: u64,
        ttl_secs: u64,
    ) Error!void {
        if (slicesOverlap(std.mem.asBytes(self), wrapped_identity) or
            slicesOverlap(std.mem.asBytes(self), passphrase) or
            slicesOverlap(std.mem.asBytes(self), session_id) or
            slicesOverlap(std.mem.asBytes(self), session_seed.asSlice()))
        {
            return error.OverlappingBuffers;
        }
        var master_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
        defer master_sk.deinit();
        try unwrapIdentity(allocator, io, wrapped_identity, passphrase, &master_sk);
        try self.initFromMasterKey(&master_sk, session_id, session_seed, now_unix, ttl_secs);
    }

    pub fn isValid(self: *const EphemeralSession, now_unix: u64) bool {
        return self.active and now_unix >= self.created_at and now_unix < self.expires_at;
    }

    /// Automatically wipes and locks the session if `now_unix >= expires_at`.
    /// Returns true if the session was active and expired.
    pub fn expireIfNeeded(self: *EphemeralSession, now_unix: u64) bool {
        if (!self.active) return false;
        if (now_unix >= self.expires_at) {
            self.deinit();
            return true;
        }
        return false;
    }

    /// Returns the ephemeral session's PQ `age` recipient for sealing session-bound capsules.
    pub fn recipient(self: *const EphemeralSession, now_unix: u64) Error!bundle.Recipient {
        if (!self.active) return error.SessionLocked;
        if (now_unix < self.created_at or now_unix >= self.expires_at) return error.SessionExpired;
        return .{ .mlkem768_x25519 = self.session_pk };
    }

    /// Returns a read-only pointer to the ephemeral session's X-Wing secret key while valid.
    pub fn secretKey(self: *const EphemeralSession, now_unix: u64) Error!*const wipe.Secret(hpke.XWing.SECRET_KEY_LEN) {
        if (!self.active) return error.SessionLocked;
        if (now_unix < self.created_at or now_unix >= self.expires_at) return error.SessionExpired;
        return &self.session_sk;
    }
};

test "Argon2id identity wrap/unwrap round-trip, wrong passphrase, and AAD tamper detection" {
    const gpa = std.testing.allocator;
    const fast_params: KdfParams = .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 };

    var master_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer master_sk.deinit();
    master_sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x42)));

    const salt: [SALT_LEN]u8 = @splat(0x11);
    const nonce: [NONCE_LEN]u8 = @splat(0x22);

    var wire: [WRAPPED_IDENTITY_LEN]u8 = undefined;
    const wrapped = try wrapIdentityDeterministic(gpa, Io.failing, &master_sk, "correct horse battery", &salt, &nonce, fast_params, &wire);
    try std.testing.expectEqual(@as(usize, WRAPPED_IDENTITY_LEN), wrapped.len);

    var unwrapped: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer unwrapped.deinit();
    try unwrapIdentity(gpa, Io.failing, wrapped, "correct horse battery", &unwrapped);
    try std.testing.expectEqualSlices(u8, master_sk.asSlice(), unwrapped.asSlice());

    // Wrong passphrase fails closed and preserves existing out_sk
    try std.testing.expectError(error.AuthenticationFailed, unwrapIdentity(gpa, Io.failing, wrapped, "wrong passphrase", &unwrapped));
    try std.testing.expectEqualSlices(u8, master_sk.asSlice(), unwrapped.asSlice());

    // Tampering any AAD header byte (e.g. salt) fails closed with AuthenticationFailed
    var tampered = wire;
    tampered[25] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, unwrapIdentity(gpa, Io.failing, &tampered, "correct horse battery", &unwrapped));

    // DoS KDF parameters exceeding MAX_ARGON2_M_KIB fail before allocating
    var dos_wire = wire;
    std.mem.writeInt(u32, dos_wire[12..16], MAX_ARGON2_M_KIB + 1, .little);
    try std.testing.expectError(error.InvalidKdfParams, unwrapIdentity(gpa, Io.failing, &dos_wire, "correct horse battery", &unwrapped));

    // Empty passphrase rejected
    try std.testing.expectError(error.EmptyPassphrase, wrapIdentityDeterministic(gpa, Io.failing, &master_sk, "", &salt, &nonce, fast_params, &wire));
}

test "deriveWrappingKey zeroes Argon2id workspace buffers before freeing" {
    const InspectingAllocator = struct {
        child: std.mem.Allocator,
        freed_bytes: usize = 0,
        saw_nonzero_on_free: bool = false,

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = allocFn,
                    .resize = resizeFn,
                    .remap = remapFn,
                    .free = freeFn,
                },
            };
        }

        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawAlloc(len, alignment, ret_addr);
        }

        fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawResize(memory, alignment, new_len, ret_addr);
        }

        fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawRemap(memory, alignment, new_len, ret_addr);
        }

        fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.freed_bytes += memory.len;
            for (memory) |b| {
                if (b != 0) self.saw_nonzero_on_free = true;
            }
            self.child.rawFree(memory, alignment, ret_addr);
        }
    };

    var inspector: InspectingAllocator = .{ .child = std.testing.allocator };
    var master_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer master_sk.deinit();
    master_sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x5a)));

    const salt: [SALT_LEN]u8 = @splat(0x13);
    const nonce: [NONCE_LEN]u8 = @splat(0x24);
    const fast_params: KdfParams = .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 };

    var wire: [WRAPPED_IDENTITY_LEN]u8 = undefined;
    _ = try wrapIdentityDeterministic(inspector.allocator(), Io.failing, &master_sk, "wipe-check-pass", &salt, &nonce, fast_params, &wire);

    try std.testing.expect(inspector.freed_bytes >= 64 * 1024);
    try std.testing.expect(!inspector.saw_nonzero_on_free);
}

test "EphemeralSession wipes master key, seals session-bound blobs, and auto-wipes on expiry" {
    const gpa = std.testing.allocator;
    const stanza = @import("stanza.zig");
    const stream = @import("stream.zig");
    const fast_params: KdfParams = .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 };

    var master_sk: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer master_sk.deinit();
    master_sk.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x7a)));

    var expected_master_pk: [hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    try hpke.XWing.derivePublicKey(&master_sk, &expected_master_pk);
    const expected_digest = computeMasterPkDigest(&expected_master_pk);

    const salt: [SALT_LEN]u8 = @splat(0x31);
    const nonce: [NONCE_LEN]u8 = @splat(0x32);
    var wrapped_buf: [WRAPPED_IDENTITY_LEN]u8 = undefined;
    const wrapped = try wrapIdentityDeterministic(gpa, Io.failing, &master_sk, "session-pass", &salt, &nonce, fast_params, &wrapped_buf);

    var sess_seed: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer sess_seed.deinit();
    sess_seed.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0x9b)));
    const sess_id: [SESSION_ID_LEN]u8 = @splat(0x55);

    var sess: EphemeralSession = .{};
    defer sess.deinit();
    try sess.initFromLockedIdentity(gpa, Io.failing, wrapped, "session-pass", &sess_id, &sess_seed, 1_700_000_000, 3600);
    sess.assertInvariants();
    try std.testing.expect(sess.isValid(1_700_001_000));
    try std.testing.expect(!sess.isValid(1_699_999_999));
    try std.testing.expect(!sess.isValid(1_700_003_600));
    try std.testing.expectEqualSlices(u8, &expected_digest, &sess.master_pk_digest);

    // Master key is distinct from ephemeral session key
    try std.testing.expect(!std.mem.eql(u8, &expected_master_pk, &sess.session_pk));

    // Passing aliased &sess.session_sk as master_sk fails closed without corrupting live sess
    const before_alias = sess.stateHash64();
    try std.testing.expectError(
        error.OverlappingBuffers,
        sess.initFromMasterKey(&sess.session_sk, &sess_id, &sess_seed, 1_700_000_100, 3600),
    );
    try std.testing.expectEqual(before_alias, sess.stateHash64());
    sess.assertInvariants();

    // Passing external master_sk with aliased &sess.session_id still wipes external master_sk
    var ext_master: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    ext_master.copyFrom(master_sk.asSlice()[0..hpke.XWing.SECRET_KEY_LEN]);
    try std.testing.expectError(
        error.OverlappingBuffers,
        sess.initFromMasterKey(&ext_master, &sess.session_id, &sess_seed, 1_700_000_100, 3600),
    );
    for (ext_master.asSlice()) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqual(before_alias, sess.stateHash64());

    // Passing a session seed equal to master_sk is rejected with InvalidKey and wipes master_sk
    var same_master: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    same_master.copyFrom(master_sk.asSlice()[0..hpke.XWing.SECRET_KEY_LEN]);
    try std.testing.expectError(
        error.InvalidKey,
        sess.initFromMasterKey(&same_master, &sess_id, &master_sk, 1_700_000_100, 3600),
    );
    for (same_master.asSlice()) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqual(before_alias, sess.stateHash64());

    // Direct initFromMasterKey unconditionally zeroes caller's master_sk
    var sess2: EphemeralSession = .{};
    defer sess2.deinit();
    try sess2.initFromMasterKey(&master_sk, &sess_id, &sess_seed, 1_700_000_000, 3600);
    for (master_sk.asSlice()) |b| try std.testing.expectEqual(@as(u8, 0), b);

    // Seal a payload directly to the ephemeral session recipient and unseal with session secretKey
    const recips = [_]bundle.Recipient{try sess.recipient(1_700_001_000)};
    var fk: wipe.Secret(stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    fk.copyFrom(&@as([stanza.FILE_KEY_LEN]u8, @splat(0x12)));
    const pnonce: [stream.NONCE_LEN]u8 = @splat(0x34);
    var eseeds = [_]wipe.Secret(bundle.ENCAPS_SEED_LEN){.empty};
    defer eseeds[0].deinit();
    eseeds[0].copyFrom(&@as([bundle.ENCAPS_SEED_LEN]u8, @splat(0x56)));

    var sealed_buf: [4096]u8 = undefined;
    const sealed = try bundle.sealDeterministic(&recips, &fk, &pnonce, &eseeds, "session-scoped-payload", &sealed_buf);
    var pt_buf: [256]u8 = undefined;
    const opened = try bundle.unsealXWing(sealed, try sess.secretKey(1_700_001_000), &pt_buf);
    try std.testing.expectEqualStrings("session-scoped-payload", opened);

    // Expiry blocks access and expireIfNeeded wipes all key bytes
    try std.testing.expectError(error.SessionExpired, sess.recipient(1_700_003_600));
    try std.testing.expect(sess.expireIfNeeded(1_700_003_600));
    sess.assertInvariants();
    try std.testing.expectError(error.SessionLocked, sess.secretKey(1_700_001_000));
}

test "EphemeralSession seeded DST chaos driver preserves invariants and error-path atomicity" {
    const gpa = std.testing.allocator;
    const fast_params: KdfParams = .{ .t_cost = 1, .m_cost_kib = 64, .p_cost = 1 };

    var prng = std.Random.DefaultPrng.init(0xca15_5015_beef_cafe);
    const rng = prng.random();

    var master_orig: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
    defer master_orig.deinit();
    rng.bytes(master_orig.asMutSlice());

    var salt: [SALT_LEN]u8 = undefined;
    var nonce: [NONCE_LEN]u8 = undefined;
    rng.bytes(&salt);
    rng.bytes(&nonce);
    var wrapped_buf: [WRAPPED_IDENTITY_LEN]u8 = undefined;
    const wrapped = try wrapIdentityDeterministic(gpa, Io.failing, &master_orig, "dst-pass", &salt, &nonce, fast_params, &wrapped_buf);

    var sess: EphemeralSession = .{};
    defer sess.deinit();
    sess.assertInvariants();

    var now: u64 = 1_700_000_000;

    for (0..80) |_| {
        const op = rng.uintLessThan(u8, 6);
        switch (op) {
            0 => {
                var sid: [SESSION_ID_LEN]u8 = undefined;
                rng.bytes(&sid);
                var sseed: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
                defer sseed.deinit();
                rng.bytes(sseed.asMutSlice());
                const ttl = rng.uintLessThan(u64, 300) + 1;
                try sess.initFromLockedIdentity(gpa, Io.failing, wrapped, "dst-pass", &sid, &sseed, now, ttl);
                sess.assertInvariants();
            },
            1 => {
                // Wrong passphrase must fail closed and leave live session stateHash64 untouched.
                var sid: [SESSION_ID_LEN]u8 = @splat(0xaa);
                var sseed: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
                defer sseed.deinit();
                sseed.copyFrom(&@as([hpke.XWing.SECRET_KEY_LEN]u8, @splat(0xbb)));
                const before = sess.stateHash64();
                try std.testing.expectError(
                    error.AuthenticationFailed,
                    sess.initFromLockedIdentity(gpa, Io.failing, wrapped, "bad-pass", &sid, &sseed, now, 60),
                );
                try std.testing.expectEqual(before, sess.stateHash64());
                sess.assertInvariants();
            },
            2 => {
                // Single-bit flip anywhere in wrapped identity must fail closed and preserve state.
                var bad = wrapped_buf;
                const bit_byte = rng.uintLessThan(usize, bad.len);
                bad[bit_byte] ^= 0x01;
                var sid: [SESSION_ID_LEN]u8 = @splat(0xcc);
                var sseed: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
                defer sseed.deinit();
                const before = sess.stateHash64();
                const res = sess.initFromLockedIdentity(gpa, Io.failing, &bad, "dst-pass", &sid, &sseed, now, 60);
                try std.testing.expect(std.meta.isError(res));
                try std.testing.expectEqual(before, sess.stateHash64());
                sess.assertInvariants();
            },
            3 => {
                // Invalid TTL (0 or > MAX_SESSION_TTL_SECS) must preserve live session and still wipe master_sk.
                var mcopy: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
                mcopy.copyFrom(master_orig.asSlice()[0..hpke.XWing.SECRET_KEY_LEN]);
                var sid: [SESSION_ID_LEN]u8 = @splat(0xdd);
                var sseed: wipe.Secret(hpke.XWing.SECRET_KEY_LEN) = .empty;
                defer sseed.deinit();
                const bad_ttl: u64 = if (rng.boolean()) 0 else MAX_SESSION_TTL_SECS + 1;
                const before = sess.stateHash64();
                try std.testing.expectError(
                    error.InvalidSessionTtl,
                    sess.initFromMasterKey(&mcopy, &sid, &sseed, now, bad_ttl),
                );
                try std.testing.expectEqual(before, sess.stateHash64());
                for (mcopy.asSlice()) |b| try std.testing.expectEqual(@as(u8, 0), b);
                sess.assertInvariants();
            },
            4 => {
                now += rng.uintLessThan(u64, 200);
                _ = sess.expireIfNeeded(now);
                sess.assertInvariants();
            },
            else => {
                sess.deinit();
                sess.assertInvariants();
            },
        }
    }
}
