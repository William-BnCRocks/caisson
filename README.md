# Caisson

A post-quantum secrets vault, environment runner, and file-sealing library written in Zig for developers and infrastructure teams.

Instead of leaving plaintext `.env` files on disk, shelling out to external encryption CLIs on servers, or handing raw API keys to coding agents, Caisson seals backups and secrets into standard post-quantum `age` files and delivers them only where they belong. Every sealed file stays compatible with standard `age` and hardware-key recovery tools even if your stack is gone.

## What Caisson Does

- **Post-Quantum Sealing in Pure Zig (`age` v1.4):** Encrypt and decrypt files to `age1pq1...` (`mlkem768x25519`) and hardware-backed `age1tagpq1...` (`mlkem768p256tagv2`) recipients using Zig's standard library cryptography with zero external runtime dependencies, fail-closed post-quantum unseal enforcement (`--allow-legacy-stanzas` opt-in), and key-free `caisson inspect [--strict]` header auditing.
- **In-Memory Environment Runner:** Run services and scripts with decrypted secrets injected directly into process memory, leaving no plaintext `.env` files on disk.
- **Secret-Blind Capability Broker & Blind-Blob Vault:** Store secrets in content-addressed post-quantum `age` blobs and issue scoped, revocable action capsules that inject credentials only on allowlisted outbound hosts and paths (`caisson proxy` enforces revocation when passed `--revocations <file>`).
- **Verified Against Reference Oracles:** Test every wire framing path against official C2SP `age` test vectors and live `age` decryption round-trips.

## Status & Requirements

Release `v0.6.0` (post-quantum `age` v1.4 kernel, blind-blob vault, action capsules, sans-IO capability broker, Unified Capability Lease Engine, Argon2id-wrapped ephemeral sessions with zero master-key residency, in-process OpenSSH agent & short-lived cert signer, custody-only OS-ACL `caisson serve` daemon with ephemeral X-Wing sealed `LeaseGrant` & live revocation tether, `caisson exec --daemon`, embeddable multi-recipient blind-blob `sealForRecipients`/`unsealForRecipient`/`rekeyForRecipients` API, pure-Zig sans-IO GitHub App RS256 JWT signer & token codec, optional `-Dhttps=true` Sluice HTTPS transport in `caisson_client`, `caisson serve` GitHub App installation-token minting, and `caisson git-credential --daemon`). Requires **Zig 0.17.1+**.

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

### Seal large files

`caisson seal` and `caisson unseal` work in 64 KiB chunks, so memory use stays the
same for any file size.

```sh
caisson seal -r age1pq1... -i backup.tar -o backup.tar.age
caisson unseal -k identity.txt -i backup.tar.age -o backup.tar
```

With `-o`, `unseal` creates the output only after the whole file authenticates. A
damaged or truncated input leaves an existing output unchanged. When it writes to
stdout, it checks an input file in full before it writes anything, which means reading
the file twice. Input from a pipe cannot be read twice. Each chunk is then written
once it authenticates, so discard the output if `unseal` exits nonzero.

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

While editing, run only the tests you need. `-Dtest-filter` matches part of a test
name, can be repeated, and works with `zig build test` and the `test-*` steps other
than `test-mutants`. It fails if nothing matches, or if this machine cannot run the
`-Dtarget` you chose. `zig build audit` refuses it, because the audit always runs every test.

```sh
zig build test-cli -Dtest-filter=cmd_seal
```

`zig build test-mutants` ignores `-Dtest-filter`. It has its own filter, which matches
part of a mutant ID:

```sh
zig build test-mutants -- --filter policy_skip
```

A filtered `zig build test` leaves out the 24 MiB end-to-end test. Run that one with
`zig build test-stream`.

Run `git config core.hooksPath .githooks` once to enable the hooks. The pre-push hook
audits the commits you push. It rejects a push while the working tree has
uncommitted or untracked files.

See [the standalone Zig consumer](https://github.com/William-BnCRocks/caisson/tree/v0.6.0/examples/consumer_smoke) for a working build using both public modules. From a source checkout run `zig build consumer-smoke`.

CI checks the reviewed package manifests and resolved Zig package IDs in clean builds. The default library, CLI and consumer require no external packages. The optional HTTPS build adds Sluice, ztls and AWS-LC. The optional differential test uses Sinebar. When changing a manifest, review its full dependency graph and update the digest in `tools/public_deps.py` with SHA-256 of the LF checkout. Keep UI dependencies out of headless targets.

### Call the companion from Python or TypeScript

Use the [Python and TypeScript clients](sdk/README.md) with your application's
authenticated MCP session. The packages expose five typed calls for the
synthetic tracker. Read a project, propose a private draft, let the owner
decide separately, submit once and check the [signed result](examples/service_consumer/README.md).
Both SDKs use the distribution name `caisson-client` and have no runtime dependencies.
Their versions are independent of the CLI and companion.

### Embed Caisson in C or C++ (source preview)

The optional [C header](client/c/caisson.h) exposes four operations on public
data. A vault client can address sealed blobs and identify recipients without
handling private keys. The library does no I/O and retains no pointers.
This preview is built from source. The v0.6.0 CLI archives do not contain it.

Build the header and static library on Linux with Zig 0.17.1. The application
then needs only a C compiler, the installed header and the archive.

```sh
zig build c-abi -Doptimize=ReleaseSafe --prefix ./zig-out/c
cc -std=c11 -Izig-out/c/include examples/c_consumer/main.c \
  zig-out/c/lib/libcaisson.a -o zig-out/vault-address
./zig-out/vault-address
```

Check `caisson_abi_version()` against `CAISSON_ABI_VERSION` before calling
the versioned functions. ABI generations and package versions are independent.
The [C11 example](examples/c_consumer/main.c) prints the expected storage
path for a fixed input. The [C++17 consumer](examples/c_consumer/contract.cpp)
checks fixed vectors, buffer boundaries and failure behavior.

| Function | Input | Result |
|---|---|---|
| `caisson_v1_blob_id` | Sealed bytes | 32-byte BLAKE3 vault address |
| `caisson_v1_blob_path` | 32-byte vault address | `blobs/<64 lowercase hex digits>.age` plus a terminating NUL |
| `caisson_v1_bundle_digest` | Sealed bytes | 32-byte domain-separated SHA-256 digest for bundle revocation |
| `caisson_v1_xwing_fingerprint` | Raw 1,216-byte X-Wing public key | 32-byte fingerprint after key validation |

Use the vault address for storage and the bundle digest for revocation.
Neither hash authenticates a file. Pass the number of bytes for both regions,
including the path terminator in the output capacity. Only a zero-length
blob input may be null. The caller must supply valid disjoint buffers.
Unrepresentable lengths, missing arguments and incorrect fixed input lengths
return `CAISSON_INVALID_ARGUMENT`. A short output returns
`CAISSON_BUFFER_TOO_SMALL`, intersecting buffers return `CAISSON_OVERLAP`,
and a malformed public key returns `CAISSON_INVALID_KEY`. Check for
`CAISSON_OK` before using the output. Failures leave it unchanged.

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

For large inputs, `caisson.bundle.sealStream` and `unsealXWingStream` read from a
`std.Io.Reader` and write to a `std.Io.Writer` with one fixed `StreamScratch`. The
unsealed output is complete only if `unsealXWingStream` returns without an error.

## Roadmap

1. **v0.1.0:** Pure-Zig post-quantum `age` v1.3 sealing kernel (`age1pq1...` and `age1tagpq1...`), thin `caisson seal` / `caisson run` CLI, and full test-vector and oracle verification.
2. **v0.2.0:** Content-addressed blind-blob vault, OTP, revocable action capsules, sans-IO capability broker, and single-shot `caisson proxy` CLI with local Bitwarden/1Password adapters.
3. **v0.3.0:** Pure-Zig Argon2id identity wrapping & ephemeral session keypairs (zero master-key residency), sans-IO Unified Capability Lease Engine (`ephemeral_token`, `brokered_origin`, `signing_handle`, `external_local_only`), in-process OpenSSH agent & short-lived Ed25519 cert signer, single-binary `caisson exec` / `caisson git-credential` (POSIX + Windows Named Pipe/Job Object), and optional loopback `caisson serve` daemon.
4. **v0.4.0:** Custody-only OS-ACL `caisson serve` daemon (`AF_UNIX` `0700` / Windows owner-DACL Named Pipe), sans-IO ephemeral X-Wing sealed `LeaseGrant` (`src/grant.zig`), live `/v1/tether` revocation stream & per-runner SSH signing listeners, `caisson exec --daemon`, embeddable multi-recipient blind-blob envelope API (`src/envelope.zig`), and optional `caisson_client` Zig module.
5. **v0.4.1:** Pure-Zig sans-IO GitHub App RS256 JWT signer & installation-token codec (`src/github_app.zig`), optional `-Dhttps=true` Sluice HTTPS daemon transport in `caisson_client`, `caisson serve` GitHub App token minting on `POST /v1/grant`, and `caisson git-credential --daemon` for local or HTTPS remote daemon workflows.
6. **v0.5.0:** Post-quantum `age` v1.4 tagged recipients, `caisson inspect`, strict PQ unsealing, stateless capability handles, mobile build checks and additional reliability tests.
7. **v0.6.0:** Constant-memory streaming `caisson seal` / `caisson unseal`, source previews of the C ABI and approval companion, typed Python and TypeScript companion clients, and updated optional Sluice `v0.4.0` and Sinebar `v0.2.0` pins.

## Vault Rekey & Key Rotation Guarantees

`caisson rekey` rotates the active recipient set of a local vault directory under an exclusive vault lock:

- **What `caisson rekey` enforces locally:** Re-seals every live record and `index.age` (with an authenticated digest of `recipients.txt`) to the new recipient set, and removes all retired local ciphertexts: superseded live blobs, unreferenced historical blobs left behind by prior `vault put` updates, and any crash-leftover `.caisson.tmp.*` staging files in `<vault-dir>/` and `<vault-dir>/blobs/`.
- **What `caisson rekey` cannot change (off-system copies):** Copies already held outside the live vault directory (including filesystem snapshots such as ZFS, Btrfs, and APFS, Git history, cloud object-store versions, sync replicas, and offline backups) retain historical ciphertexts sealed to the retired key.
- **Operator rotation checklist (lost or compromised key):**
  1. Run `caisson rekey --dir <vault-dir> -k <current-identity> -r <new-recipient>` to rotate the active vault and retire local old-key blobs.
  2. **Rotate the underlying secret values** (API keys, passwords, OAuth refresh tokens, SSH keys) at their upstream providers. Rekeying alone cannot revoke access to secrets captured in prior backups or snapshots.
  3. Revoke any action capsules issued before rotation with `caisson revoke` and distribute the updated revocation list to brokers.
  4. Prune or expire old vault backups and snapshots according to your retention policy once secret rotation is complete.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

MIT. See [LICENSE](LICENSE).
