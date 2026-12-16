# Caisson

A post-quantum secrets vault, environment runner, and file-sealing library written in Zig for developers and infrastructure teams.

Instead of leaving plaintext `.env` files on disk, shelling out to external encryption CLIs on servers, or handing raw API keys to coding agents, Caisson seals backups and secrets into standard post-quantum `age` files and delivers them only where they belong. Every sealed file stays compatible with standard `age` and hardware-key recovery tools even if your stack is gone.

## What Caisson Does

- **Post-Quantum Sealing in Pure Zig (`age` v1.4):** Encrypt and decrypt files to `age1pq1...` (`mlkem768x25519`) and hardware-backed `age1tagpq1...` (`mlkem768p256tagv2`) recipients using Zig's standard library cryptography with zero external runtime dependencies, fail-closed post-quantum unseal enforcement (`--allow-legacy-stanzas` opt-in), and key-free `caisson inspect [--strict]` header auditing.
- **In-Memory Environment Runner:** Run services and scripts with decrypted secrets injected directly into process memory, leaving no plaintext `.env` files on disk.
- **Secret-Blind Capability Broker & Blind-Blob Vault:** Store secrets in content-addressed post-quantum `age` blobs and issue scoped, revocable action capsules that inject credentials only on allowlisted outbound hosts and paths (`caisson proxy` enforces revocation when passed `--revocations <file>`).
- **Verified Against Reference Oracles:** Test every wire framing path against official C2SP `age` test vectors and live `age` decryption round-trips.

## Status & Requirements

Release `v0.5.0` (post-quantum `age` v1.4 kernel, blind-blob vault, action capsules, sans-IO capability broker, Unified Capability Lease Engine, Argon2id-wrapped ephemeral sessions with zero master-key residency, in-process OpenSSH agent & short-lived cert signer, custody-only OS-ACL `caisson serve` daemon with ephemeral X-Wing sealed `LeaseGrant` & live revocation tether, `caisson exec --daemon`, embeddable multi-recipient blind-blob `sealForRecipients`/`unsealForRecipient`/`rekeyForRecipients` API, pure-Zig sans-IO GitHub App RS256 JWT signer & token codec, optional `-Dhttps=true` Sluice HTTPS transport in `caisson_client`, `caisson serve` GitHub App installation-token minting, and `caisson git-credential --daemon`). Requires **Zig 0.17.1+**.

## Quick Start

Download the archive matching your system from [Caisson releases](https://github.com/William-BnCRocks/caisson/releases). Compare its SHA-256 with the entry in `SHA256SUMS` before extracting it. For example, on Linux use `sha256sum <archive>`, on macOS use `shasum -a 256 <archive>`, or in PowerShell use `Get-FileHash <archive> -Algorithm SHA256`.

| System | Architecture | Archive suffix |
|---|---|---|
| Linux | Intel/AMD 64-bit or ARM64 | `x86_64-linux.tar.gz` or `aarch64-linux.tar.gz` |
| macOS | Apple silicon or Intel | `aarch64-macos.tar.gz` or `x86_64-macos.tar.gz` |
| Windows | Intel/AMD 64-bit | `x86_64-windows.zip` |

From the extracted folder, run the offline preflight. The optional Python 3 example uses only the standard library, generates a disposable identity in a temporary directory, seals a sample, inspects its header and checks the recovered bytes.

```sh
./caisson check
python3 quickstart.py ./caisson
```

On Windows use `.\caisson.exe check` and `py quickstart.py .\caisson.exe`. Expect `X-Wing round trip: OK` and `Round trip OK`. Neither command needs a running daemon or an existing vault.

The preflight checks OS randomness and an in-memory X-Wing round trip. It reports the platform, version and HTTPS client capability. It does not contact external services or check your vault. Prebuilt binaries omit the optional HTTPS client. Use `zig build -Dhttps=true` from source if needed, then run `zig-out/bin/caisson check --require-https`. A failed check exits nonzero.

**Upgrading from v0.4.1:** `unseal` and `run` now enforce strict post-quantum policy by default. Inspect existing inputs with `caisson inspect --strict file.age` before upgrading automated jobs. Header inspection alone does not authenticate ciphertext. The explicit `--allow-legacy-stanzas` option permits mixed inputs with a supported recipient. It does not implement unsupported recipient types.

### Build from source

```sh
git clone https://github.com/William-BnCRocks/caisson.git
cd caisson
zig build
./zig-out/bin/caisson check
python3 examples/quickstart.py ./zig-out/bin/caisson
zig build audit -j2 --summary all
zig build test
```

See [the standalone Zig consumer](https://github.com/William-BnCRocks/caisson/tree/v0.5.0/examples/consumer_smoke) for a working build using both public modules. From a source checkout run `zig build consumer-smoke`.

CI checks the reviewed package manifests and resolved Zig package IDs in clean builds. The default library, CLI and consumer require no external packages. The optional HTTPS build adds Sluice, ztls and AWS-LC. The optional differential test uses Sinebar. When changing a manifest, review its full dependency graph and update the digest in `tools/public_deps.py` with SHA-256 of the LF checkout. Keep UI dependencies out of headless targets.

### Embed Caisson in a Zig project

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
3. **v0.3.0:** Pure-Zig Argon2id identity wrapping & ephemeral session keypairs (zero master-key residency), sans-IO Unified Capability Lease Engine (`ephemeral_token`, `brokered_origin`, `signing_handle`, `external_local_only`), in-process OpenSSH agent & short-lived Ed25519 cert signer, single-binary `caisson exec` / `caisson git-credential` (POSIX + Windows Named Pipe/Job Object), and optional loopback `caisson serve` daemon.
4. **v0.4.0:** Custody-only OS-ACL `caisson serve` daemon (`AF_UNIX` `0700` / Windows owner-DACL Named Pipe), sans-IO ephemeral X-Wing sealed `LeaseGrant` (`src/grant.zig`), live `/v1/tether` revocation stream & per-runner SSH signing listeners, `caisson exec --daemon`, embeddable multi-recipient blind-blob envelope API (`src/envelope.zig`), and optional `caisson_client` Zig module.
5. **v0.4.1:** Pure-Zig sans-IO GitHub App RS256 JWT signer & installation-token codec (`src/github_app.zig`), optional `-Dhttps=true` Sluice HTTPS daemon transport in `caisson_client`, `caisson serve` GitHub App token minting on `POST /v1/grant`, and `caisson git-credential --daemon` for local or HTTPS remote daemon workflows.
6. **v0.5.0:** Post-quantum `age` v1.4 tagged recipients, `caisson inspect`, strict PQ unsealing, stateless capability handles, mobile build checks and additional reliability tests.

## Vault Rekey & Key Rotation Guarantees

`caisson rekey` rotates the active recipient set of a local vault directory under an exclusive vault lock:

- **What `caisson rekey` enforces locally:** Re-seals every live record and `index.age` (with an authenticated digest of `recipients.txt`) to the new recipient set, and removes all retired local ciphertexts — superseded live blobs, unreferenced historical blobs left behind by prior `vault put` updates, and any crash-leftover `.caisson.tmp.*` staging files in `<vault-dir>/` and `<vault-dir>/blobs/`.
- **What `caisson rekey` cannot change (off-system copies):** Copies already held outside the live vault directory — including filesystem snapshots (ZFS, Btrfs, APFS), Git history, cloud object-store versions, sync replicas, and offline backups — retain historical ciphertexts sealed to the retired key.
- **Operator rotation checklist (lost or compromised key):**
  1. Run `caisson rekey --dir <vault-dir> -k <current-identity> -r <new-recipient>` to rotate the active vault and retire local old-key blobs.
  2. **Rotate the underlying secret values** (API keys, passwords, OAuth refresh tokens, SSH keys) at their upstream providers — rekeying alone cannot revoke access to secrets captured in prior backups or snapshots.
  3. Revoke any action capsules issued before rotation with `caisson revoke` and distribute the updated revocation list to brokers.
  4. Prune or expire old vault backups and snapshots according to your retention policy once secret rotation is complete.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

MIT. See [LICENSE](LICENSE).
