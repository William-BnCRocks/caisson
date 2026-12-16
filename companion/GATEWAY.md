# Remote MCP pilot

One Linux process serves a Streamable HTTP endpoint at `/mcp` over HTTPS.
The gateway supports a single pre-registered public client representing robin,
one owner, and one synthetic tracker connection. It uses Python 3.11+ standard
library modules and the companion executable. No core CLI upgrade is required.
This is a development server for an isolated test network. Keep it away from
the public internet and live credentials.

## Exercise the whole flow

Run the [Linux build and tests](README.md#run-a-local-approval) from the
repository root. The automated gateway test uses OpenSSL to create a disposable
certificate for a loopback listener. Only the test client trusts that certificate.
It runs discovery, consent, PKCE, a scoped read, a separately approved write,
receipt verification, revocation, recovery and restart checks. It does not
enroll a real account or require a pre-existing daemon.

## Start a private listener

From a trusted working directory, initialize the companion once with
`./caisson init`. Pin the printed Ed25519 public key separately. Use the
same directory for every subsequent command. Set `COMPANION` to the absolute
path of this source directory. Supply a certificate and key for the actual
issuer host and an exact HTTPS callback registered for your client.

```sh
python3 "$COMPANION/gateway.py" serve \
  --binary ./caisson --listen 127.0.0.1 \
  --issuer https://gateway.example:8443 \
  --callback https://client.example/oauth/callback \
  --cert /path/to/fullchain.pem --key /path/to/private-key.pem
```

Replace the example addresses. For a separate client machine bind the listener
to its private interface address and restrict network access. The issuer is the
externally visible origin, with no trailing slash. Use its exact hostname and
port in the Host header. A browser Origin, when present, must match the issuer.
Use a native or server-side MCP client. Cross-origin browser clients and
forwarded-host rewriting are outside this pilot.

1. Configure the client with server URL `https://gateway.example:8443/mcp`,
   client ID `caisson-pilot`, no client secret, and scope `project.read`,
   `draft.write` or both. A missing scope defaults to read. Dynamic registration
   and refresh tokens are unsupported.
2. Discover the protected resource through the initial 401 challenge. The
   issuer advertises `/authorize`, `/token`, and S256. Use the authorization
   code flow with fresh state, an exact callback, and the full MCP URL as
   `resource` at both steps. Check the returned state and issuer.
3. In the owner's second terminal, run `python3 "$COMPANION/gateway.py" pair`.
   Check the callback and scopes on the consent page before entering the
   single-use code there. Keep it out of the agent conversation. Generating
   another replaces it. Pairing expires after ten minutes, authorization codes
   after one minute and bearer tokens after fifteen minutes.
4. Send the bearer token in the Authorization header. Use one JSON-RPC
   message per POST with `Accept: application/json, text/event-stream`,
   `Content-Type: application/json` and the negotiated `MCP-Protocol-Version`.
   Initialize and send `notifications/initialized` before listing tools.
   The server uses JSON responses and no server-initiated SSE stream. An
   authenticated GET returns 405. It issues no separate transport session ID.

## Execute and check a draft

| MCP tool | Example arguments | Result |
| --- | --- | --- |
| `list_capabilities` | `{}` | Currently available tracker actions |
| `project_status` | `{"project":"kiwi"}` | Status under grant B |
| `propose_effect` | `{"project":"kiwi","title":"Review","estimate_minutes":30}` | String request ID under grant A |
| `get_status` | `{"request":"123"}` | Decision, plus signed records if committed |
| `commit_effect` | `{"request":"123"}` | Execute the approved draft once |

Replace 123 with the proposal ID. In the owner terminal run
`./caisson review 123`, inspect the exact draft and enter `approve once` or
`deny`. Approval has no effect on the tracker until commitment. Only the
login that proposed a draft can check or commit it over MCP. Administrative
commands stay local. The gateway uses an explicit command allowlist and never
forwards the bearer token to the companion.

Save the returned `structuredContent.receipts` object as compact JSON in
the supplied field order and run `./caisson verify PINNED_PUBLIC_KEY FILE`.
Check the request ID and expected effect as well as the signature. If a result
is uncertain, query status. The local owner can run `./caisson reconcile 123`
to read back the draft. Never repeat the write to resolve uncertainty.

Run `./caisson grant revoke A` to remove write tools and stop a staged
commit. Grant B remains usable. Both discovery and individual actions check
live authority. A token is the login boundary. The gateway keeps login and
proposal associations in memory. Expiry or a gateway restart requires fresh
consent and prevents a new login from claiming earlier proposals. The local
owner retains the durable ledger and can inspect prior receipts even after
revocation. Never replace the authority directory while the gateway is running.

## Protocol references

The pilot targets the [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [authorization profile](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html) and
[resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html).
