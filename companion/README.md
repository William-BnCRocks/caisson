# Companion pilot

The companion has its own version in `VERSION`. This first development slice
is an offline conformance harness. It opens no sockets and uses synthetic data.
The core package and CLI do not depend on it.

## Written expectations for fixture v1

Owner Ada permits caller robin on connection tracker at tracker.example to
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
consumed write. The in-memory model tests a single process only. Durable
consumption, signed receipts, owner CLI, OAuth and remote MCP remain pending.

Run from the repository root with Zig 0.17.1.

```sh
zig test --dep caisson -Mroot=companion/conformance.zig -Mcaisson=src/root.zig
```
