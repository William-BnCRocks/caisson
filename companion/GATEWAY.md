# Remote MCP pilot

One Linux process serves a Streamable HTTP endpoint at `/mcp` over HTTPS.
The gateway supports the pre-registered public client and opt-in dynamic OAuth
clients representing robin, one owner and one synthetic tracker connection.
It uses Python 3.11+ standard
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
  --issuer https://gateway.example.com:8443 \
  --callback https://client.example.com/oauth/callback \
  --cert /path/to/fullchain.pem --key /path/to/private-key.pem
```

Replace the `example.com` example addresses with your own issuer and callback
before connecting. For a separate client machine bind the listener
to its private interface address and restrict network access. The issuer is the
externally visible origin, with no trailing slash. Use its exact hostname and
port in the Host header. A browser Origin, when present, must match the issuer.
Use a native or server-side MCP client. Cross-origin browser clients and
forwarded-host rewriting are outside this pilot.

## Dynamic client registration

Append `--dynamic-registration` to the serve command above to enable
[RFC 7591 registration](https://www.rfc-editor.org/rfc/rfc7591.html). First
obtain the connector's exact HTTPS callback from its trusted configuration.
Use that URL as `--callback`. No wildcards, additional callbacks, query
strings or fragments are allowed. Each gateway serves one callback.
The default listener omits `registration_endpoint` and returns 404 for
`/register`.

In dynamic mode, give the connector the MCP URL and select OAuth without
entering a static client ID. The connector discovers the registration endpoint
from the issuer's `/.well-known/oauth-authorization-server` document. It posts
JSON to `/register`. For example, a public client can send the following.

```json
{
  "redirect_uris": ["https://client.example.com/oauth/callback"],
  "token_endpoint_auth_method": "none",
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "scope": "project.read draft.write"
}
```

The HTTP 201 response assigns a client ID. Confidential clients also receive
a secret for `client_secret_post` or `client_secret_basic` (the default if
the method is omitted). Store these values privately. The gateway returns the
accepted grant list. By default it grants only authorization codes, even when the client
also requests refresh tokens. Reauthorize after expiry. Registration without a
scope permits requesting either supported scope. Authorization without an
explicit scope requests read access only.

Registration requires no pairing code and grants no data access. S256 PKCE
and interactive owner consent remain mandatory. The ID binds the registration
to the issuer, callback, scope ceiling and client authentication method.
The server keeps a private `pilot-state/registration.key` instead of a table of
anonymous registrations. Protect this file like a credential. IDs survive
restarts with the same key and configuration. To invalidate all dynamic
registrations, stop the gateway and retire that key before restarting.
Disabling registration also disables dynamic logins. Static access remains
available for the configured callback. Never put client secrets in URLs.

## Optional automatic renewal

Start with both `--dynamic-registration` and `--renewable`. Register a fresh
client with both `authorization_code` and `refresh_token` in `grant_types`.
Existing client IDs and static registrations stay access-only. Check the
consent page for the renewal duration. The first exchange returns a bearer
token for at most 15 minutes and a single-use refresh token. The absolute
default session limit is 24 hours from exchange. This does not extend tracker grants.

### Dedicated read-only connections

Use a separate private state directory for this service. The local owner
runs `caisson grant until-revoked B` once to give the service ongoing
authority to read the synthetic project. This changes grant B for **all**
readers of that directory, including other gateway versions. It cannot
restore an expired or revoked grant. Grant A is unchanged. Never run this
command automatically at startup. Check `caisson grant expiry B` before
the change and after any interruption. It verifies the active grant and
syncs the visible snapshot directory without changing the deadline.

Start with `--dynamic-registration --renewable --read-only`. Discovery,
registration and consent allow only `project.read`. The gateway checks
the service grant at startup and refuses a mismatched configuration.
New renewable connections default to **until revoked**. To limit all new
connections on this listener, add `--duration 6h`, for example.
Static and authorization-code-only clients receive a single token lasting
the shorter of 15 minutes and the listener limit.

At pairing, leave the optional duration empty to accept the displayed
policy or enter a shorter duration for this login. Use a positive whole
number followed by `s`, `m`, `h` or `d`. Examples include `6h`, `24h`,
`30d` and `90d`. A typed duration begins at consent. A listener default
begins at token exchange. Refresh and restart never move the deadline.
An open-ended session reports `"expires": null` and still rotates tokens.
Revoke a single login locally or use `caisson grant revoke B` to stop all
reads from that directory. Revoking B does not erase OAuth session files.

Changing the listener policy or serving without renewal retires old
renewable sessions and requires fresh consent. The legacy
`--read-only-90d` and `caisson grant extend-read-90d B` retain their
original independent deadlines. Switching the listener back does not
shorten a previously extended service grant.

### Refresh and recovery

POST a form to `/token` with `grant_type=refresh_token`, the current
`refresh_token` and the same client authentication. Public clients supply
`client_id`. An optional resource must match the original MCP URL. Scope can
only narrow. Serialize refreshes and replace both tokens together after each
success. Rotation invalidates the prior access token. Reusing a spent refresh
token revokes the entire session, including after a restart. If the response
was lost, reauthorize instead of retrying the spent token.

Before comparing refresh generations, the server durably publishes a
`session-<id>.pending` marker under the pairing lock. A storage failure
before marker publication returns HTTP 503 without deciding replay.
An interrupted rotation leaves the marked session unusable. Successful
rotation syncs the new record before clearing the marker. Replay and local
revocation sync deletion of the session before clearing its marker.
Startup and new logins retry cleanup. A stuck record costs one of the 128
slots while other logins can use the remaining capacity. Never clear markers
by hand. Repair storage and retry local revocation if it reported an error.
Failure to clear the marker may require new consent even after a durable
rotation. Only the owner can reconcile the old proposals locally.

Upgrading from a gateway without markers requires fresh consent. The
private `renewal.profile` changes on profile or registration context
changes. Never overlap gateway instances on the same state directory.
Before rolling back, stop the gateway. Use the **current** gateway CLI
to revoke every session by ID, including inactive records. Inspect the
private directory for IDs in both `session-<id>.json` and
`session-<id>.pending` filenames. The sessions command omits expired
and fenced logins. Verify that neither type of file remains, then retire the
registration key. Stop if cleanup fails. Older versions cannot inventory
null deadlines or reliably reclaim their slots. Retiring a key or revoking
the service grant alone leaves these files in place.

The initial exchange consumes the authorization code even on a storage
failure and reports `invalid_grant`. If the
replacement became visible but its directory sync failed, the token endpoint
returns HTTP 400 `invalid_grant` with a publication uncertainty description.
Do not retry that grant. Reauthorize and use
the owner ledger to reconcile any earlier proposal. Fresh consent creates a
different login and cannot recover earlier proposal associations.

Run `python3 "$COMPANION/gateway.py" sessions` in the owner directory to
inspect session IDs, Unix timestamps, scopes and rotation counters. Generation
and timestamp fields are omitted for unreadable or malformed records,
which report only the session ID and `"unavailable": true`. They cannot
authorize requests and occupy one slot each until repaired or revoked.
Generation zero is the original exchange. A successful project read attempts to update
`last_read` and `read_generation`. These markers are best effort, not a
complete audit log. Run `python3 "$COMPANION/gateway.py" revoke SESSION_ID`
to invalidate that session for subsequent requests. Already admitted requests
can finish. These commands are local only. The private directory must support
file locks, atomic replacement and directory sync. Keep a reliable host clock.
The gateway stores up to 128 live sessions in `pilot-state/session-<id>.json`
with keyed token verifiers. Protect the registration key and state together.
Never restore stale session data. Retire the key before restoring a backup.
The next renewable startup reclaims slots belonging to retired keys,
issuers and callbacks. Use one private directory per gateway.

## Connect and authorize

1. Configure the client with server URL `https://gateway.example.com:8443/mcp`,
   the dynamically assigned client settings or static ID `caisson-pilot`
   without a secret, and scope `project.read`, `draft.write` or both.
2. Discover the protected resource through the initial 401 challenge. The
   issuer advertises `/authorize`, `/token`, and S256. Use the authorization
   code flow with fresh state, an exact callback, and the full MCP URL as
   `resource` at both steps. Check the returned state and issuer.
3. In the owner's second terminal, run `python3 "$COMPANION/gateway.py" pair`.
   Check the callback and scopes on the consent page before entering the
   single-use code there. Keep it out of the agent conversation. Generating
   another replaces it. Pairing expires after ten minutes, authorization codes
   after one minute and bearer tokens after fifteen minutes.
   The owner command syncs the replacement file and directory before showing
   the code. Consent syncs deletion before issuing an authorization code.
   After a storage error, check the filesystem and generate a fresh code.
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
For new `tracker.temp.zone` receipts, use a dev.8 or newer verifier, including
on a separate machine. See [mock destination compatibility](README.md#mock-destination-compatibility)
before changing the version used for owner commands.
Check the request ID and expected effect as well as the signature. If a result
is uncertain, query status. The local owner can run `./caisson reconcile 123`
to read back the draft. Never repeat the write to resolve uncertainty.

Run `./caisson grant revoke A` to remove write tools and stop a staged
commit. Grant B remains usable. Both discovery and individual actions check
live authority. Renewable logins survive restarts. Access-only logins and
proposal associations live in memory. Rotation preserves a login's proposal
associations within a running process. A restart drops those associations,
and a new login cannot claim earlier proposals. The local
owner retains the durable ledger and can inspect prior receipts even after
revocation. Never replace the authority directory while the gateway is running.

## Protocol references

The pilot targets the [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [authorization profile](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html) and
[resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html).
