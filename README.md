# Caisson

A post-quantum secrets vault, environment runner, and file-sealing library written in Zig for developers and infrastructure teams.

Instead of leaving plaintext `.env` files on disk, shelling out to external encryption CLIs on servers, or handing raw API keys to coding agents, Caisson seals backups and secrets into standard post-quantum `age` files and delivers them only where they belong. Every sealed file stays compatible with standard `age` and hardware-key recovery tools even if your stack is gone.

## What Caisson Does

- **Post-Quantum Sealing in Pure Zig:** Encrypt and decrypt files to `age1pq1...` and hardware-backed `age1tagpq1...` recipients using Zig's standard library cryptography with zero external runtime dependencies.
- **In-Memory Environment Runner:** Run services and scripts with decrypted secrets injected directly into process memory, leaving no plaintext `.env` files on disk.
- **Secret-Blind Capability Broker & Blind-Blob Vault:** Store secrets in content-addressed post-quantum `age` blobs and issue scoped, revocable action capsules that inject credentials only on allowlisted outbound hosts and paths (`caisson proxy` enforces revocation when passed `--revocations <file>`).
- **Verified Against Reference Oracles:** Test every wire framing path against official C2SP `age` test vectors and live `age` decryption round-trips.

## Status & Requirements

Release `v0.2.0` (post-quantum `age` v1.3 kernel, blind-blob vault, action capsules, sans-IO capability broker, and CLI with local Bitwarden/1Password adapters). Requires **Zig 0.17.1+**.

## Quick Start

```sh
git clone https://github.com/William-BnCRocks/caisson.git
cd caisson
zig build audit -j2 --summary all
zig build test
```

Embed Caisson in a Zig project:

```zig
const caisson = @import("caisson");

// Supply fresh CSPRNG material for `file_key`, `nonce`, and `encaps_seeds`.
const recipients = [_]caisson.bundle.Recipient{
    .{ .mlkem768_x25519 = recipient_pk },
};
const sealed = try caisson.bundle.sealDeterministic(
    &recipients,
    &file_key,
    &nonce,
    &encaps_seeds,
    plaintext,
    sealed_buf,
);
const opened = try caisson.bundle.unsealXWing(sealed, &secret_key, pt_buf);
```

## Roadmap

1. **v0.1.0:** Pure-Zig post-quantum `age` v1.3 sealing kernel (`age1pq1...` and `age1tagpq1...`), thin `caisson seal` / `caisson run` CLI, and full test-vector and oracle verification.
2. **v0.2.0:** Content-addressed blind-blob vault, OTP, revocable action capsules, sans-IO capability broker, and single-shot `caisson proxy` CLI with local Bitwarden/1Password adapters.
3. **v0.3.0:** Persistent local capability daemon, hardware-backed/passkey unlock, and optional local desktop vault UI over the same encrypted store.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

MIT. See [LICENSE](LICENSE).
