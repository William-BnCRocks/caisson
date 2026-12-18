# Check a private draft from a service client

Run this example offline with Python 3.11+ and OpenSSL 3 on your path.
It uses the Python standard library and the OpenSSL command line. No Caisson
installation, identity, account or network access is needed.

```sh
python3 -I examples/service_consumer/verify.py
```

The expected output is `confirmed`. [v1.json](v1.json) is a hand-authored
contract for the companion's synthetic tracker. [confirmed.json](confirmed.json)
is a public, signed test case. Its clock and signing key are for this example
only. The mock does not contact `tracker.temp.zone`.

## Follow one operation

The [Python and TypeScript clients](../../sdk/README.md) wrap these tool calls
for an existing authenticated MCP session. Use their `reported` object as the
trace's `result`. Verify the signed record separately.

1. Read `tools/list` for this login. The five tool input schemas in the example
   are closed objects with all listed properties required. The read uses grant
   B. The private draft uses A. When A is revoked, rediscovery leaves the read
   available and the old commit call returns a JSON-RPC error.
2. Save the exact `propose_effect` name and arguments as `operation` and the
   returned `structuredContent` as `proposal`. Keep the request ID as a decimal
   string on MCP. The signed data uses an integer. The sample exercises the
   largest ID the companion issues, 9007199254740991.
3. Keep the first line from the owner CLI's review as `preview`. It includes
   the owner, caller, grant, request, deadline, destination, privacy, title
   and estimate. The owner approves separately. The service client has no
   approval tool.
4. Submit an approved request once. Save the `structuredContent` from
   `commit_effect` or `get_status` as `result`. Check both signatures against
   the public key pinned at initialization through the owner channel. The
   outcome links to the commitment signature and reports 1,800 seconds for
   the 30-minute estimate. The mock uses the request ID as the draft ID.

For a new run of this same example, supply the pinned key and your own
four-field JSON file. Keep the request and preview from your own records.
Never accept a verification key supplied by the response being checked.

```sh
python3 -I examples/service_consumer/verify.py "$PINNED_PUBLIC_KEY" trace.json
```

| Exit | Result | Client action |
| --- | --- | --- |
| 0 | Confirmed | Record the verified outcome for this request. |
| 2 | Signed commitment with no outcome | Check the existing request and reconcile. Never submit it again. |
| 1 | Invalid, inconsistent or unverifiable | Withhold confirmation and investigate. |

Only a completed response with receipts goes to this verifier. Check MCP
errors and `isError` first. A denial ends the attempt. If the authority
is unavailable, pause a read. If a commit might have reached the executor,
treat the result as uncertain even without a receipt. The `controls` in
[v1.json](v1.json) show the responses to these cases.

This is a compatibility example for one operation on fresh companion
dev.8 state. It checks the signed record against the expected action and the
captured preview. It cannot establish freshness, prove what a real external
provider did, or authorize a new action. It deliberately excludes credentials,
OAuth messages and private signing material.

The [gateway test](../../companion/test_gateway.py) exercises the same
contract against a disposable loopback HTTPS service and checks changed
fields, lost acknowledgments, reconciliation and revocation. See the
[Linux test instructions](../../companion/README.md#run-a-local-approval).
