const std = @import("std");
const caisson = @import("caisson");
const caisson_client = @import("caisson_client");

const CONSUMER_STACK_BYTES = 1024 * 1024;

fn runStage1Checks(
    secret: *const caisson.wipe.Secret(32),
    pk: *const [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8,
    enc_seed: *const caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN),
) void {
    const v = caisson.versionSlice();
    if (v.len == 0) @panic("empty caisson version");

    var encoded_buf: [128]u8 = undefined;
    defer caisson.wipe.slice(&encoded_buf);
    const id_str = caisson.bech32.encodePqIdentity(secret, &encoded_buf) catch @panic("encodePqIdentity failed");

    var decoded: caisson.wipe.Secret(32) = .empty;
    defer decoded.deinit();
    caisson.bech32.decodePqIdentity(id_str, &decoded) catch @panic("decodePqIdentity failed");
    if (!secret.eql(&decoded)) @panic("bech32 identity round-trip mismatch");

    const file_key: [16]u8 = @splat(0x42);
    var enc: [caisson.hpke.XWing.ENC_LEN]u8 = undefined;
    var ct_buf: [file_key.len + caisson.hpke.TAG_LEN]u8 = undefined;
    const ct = caisson.hpke.XWing.sealBaseDeterministic(
        pk,
        "age-encryption.org/mlkem768x25519",
        "",
        &file_key,
        enc_seed,
        &enc,
        &ct_buf,
    ) catch @panic("XWing sealBaseDeterministic failed");

    var pt_out: [file_key.len]u8 = undefined;
    defer caisson.wipe.slice(&pt_out);
    const opened = caisson.hpke.XWing.openBase(
        &enc,
        secret,
        "age-encryption.org/mlkem768x25519",
        "",
        ct,
        &pt_out,
    ) catch @panic("XWing openBase failed");
    if (!std.mem.eql(u8, &file_key, opened)) @panic("XWing round-trip mismatch");
}

fn runStage2Checks(
    gpa: std.mem.Allocator,
    secret: *const caisson.wipe.Secret(32),
    pk: *const [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8,
    enc_seed: *const caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN),
) void {
    _ = enc_seed;
    // 1. OTP + hostile Base32 rejection
    var otp_cfg: caisson.otp.Config = .{};
    defer otp_cfg.deinit();
    caisson.otp.parseUri("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example", &otp_cfg) catch @panic("otp parseUri failed");
    const code = caisson.otp.totp(otp_cfg.algorithm, otp_cfg.secret.slice(), 59, otp_cfg.period, otp_cfg.digits) catch @panic("totp failed");
    var code_buf: [10]u8 = undefined;
    defer caisson.wipe.slice(&code_buf);
    _ = caisson.otp.formatCode(code, otp_cfg.digits, &code_buf) catch @panic("formatCode failed");
    if (caisson.otp.decodeBase32("INVALID!BASE32", &code_buf)) |_| {
        @panic("expected invalid base32 error");
    } else |_| {}

    // 2. Blind-blob vault round-trip + tamper rejection
    const rec = gpa.create(caisson.vault.Record) catch @panic("alloc Record");
    defer {
        rec.deinit();
        gpa.destroy(rec);
    }
    rec.* = .{ .kind = .api_token, .id = @splat(0x11), .lamport = 1, .updated_at = 100 };
    rec.setTitle("smoke-token") catch @panic("setTitle");
    rec.secret.set("tok-smoke-secret-value") catch @panic("secret.set");

    const recipients = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = pk.* }};
    const fk_raw: [16]u8 = @splat(0x33);
    var file_key: caisson.wipe.Secret(16) = .empty;
    defer file_key.deinit();
    file_key.copyFrom(&fk_raw);
    const nonce: [caisson.stream.NONCE_LEN]u8 = @splat(0x44);
    const bundle_seed_raw: [caisson.bundle.ENCAPS_SEED_LEN]u8 = @splat(0x5b);
    var seeds = [_]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN){.empty};
    defer seeds[0].deinit();
    seeds[0].copyFrom(&bundle_seed_raw);

    const blob_buf = gpa.alloc(u8, caisson.vault.MAX_BUCKET_LEN + 4096) catch @panic("alloc blob_buf");
    defer {
        caisson.wipe.slice(blob_buf);
        gpa.free(blob_buf);
    }
    const sealed = caisson.vault.sealRecordDeterministic(rec, &recipients, &file_key, &nonce, &seeds, blob_buf) catch @panic("sealRecordDeterministic");

    const rec_out = gpa.create(caisson.vault.Record) catch @panic("alloc rec_out");
    defer {
        rec_out.deinit();
        gpa.destroy(rec_out);
    }
    rec_out.* = .{};
    caisson.vault.unsealRecordXWing(sealed.bytes, &sealed.id, secret, rec_out) catch @panic("unsealRecordXWing");
    if (!std.mem.eql(u8, rec_out.secret.slice(), "tok-smoke-secret-value")) @panic("vault secret mismatch");

    // Hostile tamper check
    sealed.bytes[sealed.bytes.len - 1] ^= 0xff;
    if (caisson.vault.unsealRecordXWing(sealed.bytes, &sealed.id, secret, rec_out)) |_| {
        @panic("expected HashMismatch on tampered blob");
    } else |_| {}

    // 3. Capsule + Revocation + Broker SSRF/allowlist + AuditLog
    var rev_store = gpa.create(caisson.revocation.RevocationStore) catch @panic("alloc RevocationStore");
    defer gpa.destroy(rev_store);
    rev_store.* = .{};

    var hdr: caisson.capsule.CapsuleHeader = .{
        .capsule_id = @splat(0x21),
        .epoch = 1,
    };
    hdr.setRunnerId("smoke-runner") catch @panic("setRunnerId");

    var payload = gpa.create(caisson.capsule.ActionPayload) catch @panic("alloc ActionPayload");
    defer {
        payload.deinit();
        gpa.destroy(payload);
    }
    payload.* = .{ .issued_at = 1000, .expires_at = 2000, .method_mask = .{ .get = true }, .inject_mode = .bearer_header };
    payload.addAllowedHost("api.example.com") catch @panic("addHost");
    payload.addAllowedPath("/v1/") catch @panic("addPath");
    payload.secret.set("cap-secret-123") catch @panic("payload.secret.set");

    const cap_buf = gpa.alloc(u8, caisson.vault.MAX_BUCKET_LEN + 4096) catch @panic("alloc cap_buf");
    defer {
        caisson.wipe.slice(cap_buf);
        gpa.free(cap_buf);
    }
    const cap_bytes = caisson.capsule.sealCapsuleDeterministic(&hdr, payload, &recipients, &file_key, &nonce, &seeds, cap_buf) catch @panic("sealCapsuleDeterministic");

    var access_cache: caisson.oauth.AccessTokenCache = .{};
    defer access_cache.deinit();
    const lease_store = gpa.create(caisson.oauth.RefreshLeaseStore) catch @panic("alloc RefreshLeaseStore");
    defer {
        lease_store.deinit();
        gpa.destroy(lease_store);
    }
    lease_store.* = .{};
    const pop_replay = gpa.create(caisson.broker.PopReplayCache) catch @panic("alloc PopReplayCache");
    defer gpa.destroy(pop_replay);
    pop_replay.* = .{};

    var audit_ev: caisson.audit_log.AuditEvent = .{};
    const plan = gpa.create(caisson.broker.RequestPlan) catch @panic("alloc RequestPlan");
    defer {
        gpa.destroy(plan);
    }
    plan.* = .{};
    var wire_buf: [8192]u8 = undefined;
    defer caisson.wipe.slice(&wire_buf);

    const public_ip = [_]caisson.broker.IpAddr{.{ .v4 = .{ 93, 184, 216, 34 } }};
    const wire = caisson.broker.prepareAuthorizedRequest(
        cap_bytes,
        rev_store,
        &access_cache,
        lease_store,
        pop_replay,
        secret,
        .{},
        1500,
        "GET",
        "https://api.example.com/v1/items",
        &public_ip,
        &.{},
        null,
        &wire_buf,
        &audit_ev,
        plan,
    ) catch @panic("prepareAuthorizedRequest failed");
    if (std.mem.indexOf(u8, wire, "Authorization: Bearer cap-secret-123") == null) {
        @panic("expected injected bearer header");
    }

    // Hostile private IP rejection (SSRF guard)
    const loopback_ip = [_]caisson.broker.IpAddr{.{ .v4 = .{ 127, 0, 0, 1 } }};
    if (caisson.broker.prepareAuthorizedRequest(
        cap_bytes,
        rev_store,
        &access_cache,
        lease_store,
        pop_replay,
        secret,
        .{},
        1500,
        "GET",
        "https://api.example.com/v1/items",
        &loopback_ip,
        &.{},
        null,
        &wire_buf,
        &audit_ev,
        plan,
    )) |_| {
        @panic("expected SSRF rejection for 127.0.0.1");
    } else |_| {}

    // Revocation enforcement
    rev_store.revokeCapsule(hdr.capsule_id, 2000) catch @panic("revokeCapsule");
    if (caisson.broker.prepareAuthorizedRequest(
        cap_bytes,
        rev_store,
        &access_cache,
        lease_store,
        pop_replay,
        secret,
        .{},
        1500,
        "GET",
        "https://api.example.com/v1/items",
        &public_ip,
        &.{},
        null,
        &wire_buf,
        &audit_ev,
        plan,
    )) |_| {
        @panic("expected revocation rejection");
    } else |_| {}

    // Audit ring buffer append
    var ring = gpa.create(caisson.audit_log.AuditRingBuffer) catch @panic("alloc AuditRingBuffer");
    defer gpa.destroy(ring);
    ring.* = .{};
    ring.push(audit_ev);
    if (ring.count != 1) @panic("expected 1 audit event");
}

fn runEnvelopeChecks(
    secret: *const caisson.wipe.Secret(32),
    pk: *const [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8,
    enc_seed: *const caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN),
) void {
    var fk: caisson.wipe.Secret(caisson.stanza.FILE_KEY_LEN) = .empty;
    defer fk.deinit();
    @memset(fk.asMutSlice(), 0x77);
    const nonce: [caisson.stream.NONCE_LEN]u8 = @splat(0x88);
    const recs = [_]caisson.bundle.Recipient{.{ .mlkem768_x25519 = pk.* }};
    var seeds: [1]caisson.wipe.Secret(caisson.bundle.ENCAPS_SEED_LEN) = @splat(.empty);
    defer for (&seeds) |*s| s.deinit();
    @memcpy(seeds[0].asMutSlice()[0..enc_seed.asSlice().len], enc_seed.asSlice());
    const aad: caisson.BundleAad = .{ .app_id = "smoke-app", .bundle_version = 1 };

    var scratch: [256]u8 = undefined;
    var sealed_buf: [4096]u8 = undefined;
    const sealed = caisson.sealForRecipients(&recs, aad, "SMOKE=ok", &fk, &nonce, &seeds, &scratch, &sealed_buf) catch
        @panic("sealForRecipients failed");
    if (!caisson.wipe.isAllZero(&scratch)) @panic("envelope scratch not wiped");

    var out: [128]u8 = undefined;
    const plain = caisson.unsealForRecipient(sealed, aad, secret, .{}, &scratch, &out) catch
        @panic("unsealForRecipient failed");
    if (!std.mem.eql(u8, plain, "SMOKE=ok")) @panic("envelope round-trip mismatch");

    // Revoked bundle digest must fail closed.
    const digest = caisson.bundleDigest(sealed);
    if (caisson.unsealForRecipient(sealed, aad, secret, .{ .revoked_bundle_digests = &.{digest} }, &scratch, &out)) |_| {
        @panic("expected revoked bundle rejection");
    } else |_| {}
}

fn runClientChecks() void {
    const ep = caisson_client.parseDaemonEndpoint("unix:///tmp/caisson-smoke.sock") catch @panic("parseDaemonEndpoint unix failed");
    if (!std.mem.eql(u8, ep.unix_socket, "/tmp/caisson-smoke.sock")) @panic("unix endpoint mismatch");

    const pipe_ep = caisson_client.parseDaemonEndpoint("\\\\.\\pipe\\caisson-serve-smoke") catch @panic("parseDaemonEndpoint pipe failed");
    if (!std.mem.eql(u8, pipe_ep.named_pipe, "\\\\.\\pipe\\caisson-serve-smoke")) @panic("pipe endpoint mismatch");

    if (caisson_client.parseDaemonEndpoint("http://10.0.0.1:9443")) |_| {
        @panic("expected non-loopback endpoint rejection");
    } else |_| {}
}

fn runGitHubAppChecks(gpa: std.mem.Allocator) void {
    const req = gpa.create(caisson.github_app.InstallationTokenRequest) catch @panic("alloc InstallationTokenRequest");
    defer gpa.destroy(req);
    req.* = .{ .installation_id = 4242 };

    var json_buf: [256]u8 = undefined;
    if (caisson.github_app.formatInstallationTokenRequestJson(req, &json_buf)) |_| {
        @panic("expected EmptyRepositoryScope failure");
    } else |_| {}

    req.addRepo("caisson") catch @panic("addRepo failed");
    const body = caisson.github_app.formatInstallationTokenRequestJson(req, &json_buf) catch
        @panic("formatInstallationTokenRequestJson failed");
    if (std.mem.indexOf(u8, body, "\"repositories\":[\"caisson\"]") == null) {
        @panic("unexpected installation token request body");
    }

    var path_buf: [64]u8 = undefined;
    const path = caisson.github_app.formatInstallationTokenPath(4242, &path_buf) catch
        @panic("formatInstallationTokenPath failed");
    if (!std.mem.eql(u8, path, "/app/installations/4242/access_tokens")) {
        @panic("unexpected installation token path");
    }

    var resp: caisson.github_app.InstallationTokenResponse = .{};
    defer resp.deinit();
    caisson.github_app.parseInstallationTokenResponseJson(
        "{\"token\":\"ghs_smoke_token_value\",\"expires_at\":\"2026-12-09T02:00:00Z\"}",
        &resp,
    ) catch @panic("parseInstallationTokenResponseJson failed");
    if (!std.mem.eql(u8, resp.token.slice(), "ghs_smoke_token_value")) {
        @panic("installation token mismatch");
    }
    if (resp.expires_at_unix != 1796781600) {
        @panic("installation token expiry mismatch");
    }

    var bad_key: caisson.github_app.RsaPrivateKey = .{};
    defer bad_key.deinit();
    if (caisson.github_app.parsePem("-----BEGIN PRIVATE KEY-----\nnot-valid-base64\n-----END PRIVATE KEY-----", &bad_key)) |_| {
        @panic("expected InvalidPem rejection");
    } else |_| {}
}

fn runUnderConsumerStack() void {
    var debug_alloc: std.heap.DebugAllocator(.{}) = .init;
    defer if (debug_alloc.deinit() != .ok) @panic("consumer_smoke leaked memory");
    const gpa = debug_alloc.allocator();

    const raw: [32]u8 = @splat(0xa5);
    var secret: caisson.wipe.Secret(32) = .empty;
    defer secret.deinit();
    secret.copyFrom(&raw);
    if (caisson.wipe.isAllZero(secret.asSlice())) @panic("expected non-zero secret");

    var pk: [caisson.hpke.XWing.PUBLIC_KEY_LEN]u8 = undefined;
    caisson.hpke.XWing.derivePublicKey(&secret, &pk) catch @panic("XWing derivePublicKey failed");

    const enc_seed_raw: [caisson.hpke.XWing.ENCAPS_SEED_LEN]u8 = @splat(0x5a);
    var enc_seed: caisson.wipe.Secret(caisson.hpke.XWing.ENCAPS_SEED_LEN) = .empty;
    defer enc_seed.deinit();
    enc_seed.copyFrom(&enc_seed_raw);

    runStage1Checks(&secret, &pk, &enc_seed);
    runStage2Checks(gpa, &secret, &pk, &enc_seed);
    runEnvelopeChecks(&secret, &pk, &enc_seed);
    runClientChecks();
    runGitHubAppChecks(gpa);

    secret.deinit();
    if (!caisson.wipe.isAllZero(secret.asSlice())) @panic("secret not wiped");
}

pub fn main() !void {
    const thread = try std.Thread.spawn(.{
        .stack_size = CONSUMER_STACK_BYTES,
    }, runUnderConsumerStack, .{});
    thread.join();
}
