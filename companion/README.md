# Companion pilot

The companion has its own version in `VERSION`. The standalone Linux owner
CLI uses the public Zig capability module, a local authority and a mock project
tracker. The optional [HTTPS gateway](GATEWAY.md) connects MCP clients to
that same authority through a pre-registered OAuth client. The core CLI and
library have no dependency on the companion.

The [independent service example](../examples/service_consumer/README.md)
checks a captured MCP proposal, the owner preview and both Ed25519 signatures.
Run it offline with Python 3.11+ and OpenSSL 3. The gateway tests below use
the same examples against a temporary HTTPS service.

## Mock destination compatibility

The tracker is local. The companion never resolves or contacts its example
host. Starting with `0.1.0-dev.8`, new directories bind the grant and signed
intent to `tracker.temp.zone`. Existing directories retain their original
destination, including on renewal.

Use dev.8 or newer for both administration and offline verification of the
new destination. If an older verifier reports `InvalidEnumTag`, verify the
original, unmodified bundle with the newer binary and the same pinned public
key. An unreadable receipt does not justify repeating a write.

Do not downgrade a directory initialized on dev.8. A dev.7 binary cannot
exercise its grants. With a new-format request in the live snapshot, it
cannot even load the ledger to revoke a grant. If that happens, stop the
gateway and reopen the same directory with dev.8. For a write revocation,
run `./caisson grant revoke A` and wait for the saved acknowledgment
(`revoked A`). Then run `./caisson grant status A` in a fresh process.
It must report `Revoked` on stderr and exit with status 1 before you resume
service. This check reports a saved revocation even after expiry. `Expired`
alone does not confirm revocation. Substitute B for a read revocation.
Revoking a gateway login or compacting the ledger cannot replace this step.

## Run a local approval

From the repository root on Linux, use Zig 0.17.1 and a private temporary
directory on a local filesystem. The executable below is the companion build
of `caisson`. The published v0.6.0 CLI does not provide these commands.

```sh
demo=$(mktemp -d)
zig build-exe --dep caisson -Mroot=companion/main.zig -Mcaisson=src/root.zig -OReleaseSafe -femit-bin="$demo/caisson"
python3 companion/test_restart.py "$demo/caisson"
python3 companion/test_gateway.py "$demo/caisson"
python3 companion/test_registration.py "$demo/caisson"
cd "$demo"
./caisson init
./caisson read B
./caisson propose 30
```

Keep the public key from initialization separately. Copy the printed request
number into `id` below. Enter exactly `approve once` or `deny` at the prompt.
An approval permits only the stored draft. A changed estimate requires a new
proposal. The optional second argument to `propose` is the lifetime in seconds
(default 300, maximum 600). Deadlines use Unix seconds.

```sh
id=REPLACE_WITH_REQUEST_NUMBER
./caisson review "$id"
./caisson status "$id"
./caisson commit "$id"
./caisson receipts "$id" > receipt.json
./caisson verify REPLACE_WITH_PINNED_PUBLIC_KEY receipt.json
```

To test lost acknowledgment, use `commit "$id" --lose-ack` for a fresh approved
request. Check `status "$id"`, then run `reconcile "$id"`. Reconciliation
reads the mock service record without repeating the write. A missing or
mismatched record leaves the result uncertain. A process crash between
consumption and dispatch can also leave an uncertain result indefinitely.

Stage and approve another request. Before committing it, run
`./caisson grant revoke A` (or use the full hex grant ID from the preview).
The staged commit and new proposals stop. `./caisson read B` still returns
`green`. Each command starts a fresh process. Revocation has no effect on
the recorded outcome of an earlier commitment.

Run `./caisson compact` locally to move denied, expired uncommitted and
confirmed records to signed, read-only archives. They retain their request IDs
and remain available for status and receipt export. Uncertain writes stay in
the active ledger for reconciliation. The gateway stops accepting proposals
at 96 active records, reserving the last 32 slots for the local owner. Archives
use disk space until the owner retires this pilot directory.

## Persistence and receipt boundary

- The owner controls the working directory and all programs running as that
  OS user. Treat the private `pilot-state/` directory as sensitive. It holds
  plaintext test data, the signing seed and the capability key. Keep it out of
  shared directories. Never use live credentials. Initialization creates two
  synthetic 24-hour grants and refuses to replace existing state.
- A stable exclusive file lock serializes changes and mock dispatch. Review
  releases the lock while waiting, then checks the identity, request, expiry
  and current authority again. A signed snapshot stores up to 128 requests.
  Saves sync the file, replace it atomically and sync the directory. Missing
  or invalid state stops execution. A trusted clock and filesystem are required.
  A privileged restore of an old snapshot can roll back the ledger. This local
  prototype has no external monotonic counter or multi-machine coordination.
- The signed commitment records exact intent and approval and commitment
  times. Its presence permanently consumes the approval in that ledger.
  The separately signed outcome links the commitment signature to read-back
  evidence. The mock service is trusted and local. These signatures attest to
  what the companion recorded. They are not attestations by a remote provider.
- Verify exported bundles with a previously pinned Ed25519 public key, even
  on a machine without the state directory. Only `verified confirmed` means a
  matching signed outcome was supplied. A commitment alone verifies as
  `uncertain`. The verifier cannot establish the freshness of an offline copy.
  Each signature covers the ASCII prefix `caisson/companion/v1/`, the record
  type (`commitment` or `outcome`), LF, then the compact JSON payload in the
  declared Zig field order. Byte arrays are JSON integer arrays.

## Written expectations for fixture v1

Owner Ada permits caller robin on the mock connection `tracker.temp.zone` to
read project kiwi's status with grant B or propose one draft with grant A.
The mock issuer opens both grants at second 100 and expires them at 700
(exclusive). Request 17 expires at second 400. Normal calls occur at 200.
The read returns only the status. The owner approves the exact write once.
Approval alone must leave the external service unchanged.

| Tool | Input | Observable request | Permitted result |
| --- | --- | --- | --- |
| project_status | project kiwi | GET /projects/kiwi/status | green |
| draft_issue | project kiwi, title Review, estimate 30 minutes | POST /projects/kiwi/drafts, create one private draft titled Review with estimate 1800 seconds | draft ID 7 |

Both the gateway's JSON tool call and the embedded host's typed call must
match each row below. A denied read lacks policy permission. A denied
write lacks owner approval. In the changed-target case the caller selects
lime after the original scope was issued. Revocation occurs before dispatch.

| Condition | Read decision / calls | Write decision / drafts created |
| --- | --- | --- |
| Approved | confirmed / 1 | confirmed / 1 |
| Denied | denied / 0 | denied / 0 |
| Expired at 400 | expired / 0 | expired / 0 |
| Revoked | revoked / 0 | revoked / 0 |
| Changed target | denied / 0 | denied / 0 |
| Missing acknowledgment | uncertain / 1 | uncertain / 1 |

The observer checks the mock service independently, including after a lost
acknowledgment. An uncertain result carries no service output. Never retry a
consumed write. These fixed values belong to the in-memory comparison.
The restart tests use the actual clock, random request numbers and a draft
ID equal to the request number.

Run from the repository root with Zig 0.17.1.

```sh
zig test --dep caisson -Mroot=companion/conformance.zig -Mcaisson=src/root.zig
```
