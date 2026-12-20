# Use Caisson from an MCP application

These clients wrap an **existing authenticated MCP session**. Each
method calls one tool. Your application chooses the login, owns its credentials
and decides when to submit an approved operation. It does not send credentials
to the SDK constructor. Neither package has a runtime dependency.

The [v1 example](../examples/service_consumer/v1.json) targets a fresh
[companion](../companion/README.md) 0.1.0-dev.8 instance with a synthetic
tracker. It reads project `kiwi` and proposes a private draft titled
`Review`. The mock makes no connection to `tracker.temp.zone`. The examples
below use MCP 2025-11-25. They require a session initialized by your host.

## Install version 0.1.0

The two distributions share the name `caisson-client`. Python imports
`caisson_client`. JavaScript and TypeScript import the ES module
`caisson-client`. When upgrading from the local preview, replace imports of
`@caisson/client` and remove the old local dependency. Use a clean environment.

For a published release, check that the registry links back to
[William-BnCRocks/caisson](https://github.com/William-BnCRocks/caisson)
and compare the downloaded archive with the SHA-256 in the corresponding
main CI run. If the version is unavailable, use the local build below.

```sh
# Python 3.11+
python3 -m pip install caisson-client==0.1.0

# JavaScript or TypeScript, tested on Node.js 24
npm install --save-exact caisson-client@0.1.0
```

## Build and install locally

Build both from the repository root on Linux
with Python 3.11+ including venv and pip, Node.js 24 and npm. This downloads
the pinned build tools, flit_core and TypeScript. A consumer needs only the
package for its language and its existing MCP host.

```sh
work=$(mktemp -d)
python3 -m venv "$work/build"
"$work/build/bin/python" -m pip install --only-binary=:all: --no-deps --require-hashes -r sdk/build-requirements.txt
"$work/build/bin/python" -I sdk/build.py "$work/packages"
```

The build writes a wheel and a tarball into the empty output directory.
The wheel uses `SOURCE_DATE_EPOCH` when supplied and the ZIP epoch otherwise.
In the same shell, use one of these commands in your application's environment.
These commands install the exact local files without consulting a registry.

```sh
# Python
python3 -m pip install --no-index --no-deps "$work"/packages/caisson_client-*.whl
# TypeScript or JavaScript (ES modules)
npm install --offline --ignore-scripts --no-audit --no-fund "$work"/packages/caisson-client-*.tgz
```

## Read and propose

Use the Python host's asynchronous `call_tool` method. It may return a Python
MCP `CallToolResult` or its JSON representation. For example, with an initialized
[Python ClientSession](https://github.com/modelcontextprotocol/python-sdk) inside
an async function, the following code reads the project and proposes a draft.

```python
from caisson_client import Caisson

client = Caisson(session.call_tool)
tools = (await client.list_capabilities())["operations"]
if "project_status" in tools:
    print(await client.project_status(project="kiwi"))
if "propose_effect" in tools:
    proposal = await client.propose_effect(project="kiwi", title="Review", estimate_minutes=30)
    print(proposal["request"])
```

In TypeScript, pass a function that keeps the host's `this` binding. For
example, use the initialized [TypeScript client](https://github.com/modelcontextprotocol/typescript-sdk) as `session`.

```ts
import { Caisson } from "caisson-client";

const client = new Caisson(input => session.callTool(input));
const { operations } = await client.listCapabilities();
if (operations.includes("project_status")) {
  console.log(await client.projectStatus({ project: "kiwi" }));
}
if (operations.includes("propose_effect")) {
  const proposal = await client.proposeEffect({ project: "kiwi", title: "Review", estimate_minutes: 30 });
  console.log(proposal.request);
}
```

Keep the original operation, proposal and request string. Do not convert the ID
to a number. Proposing a draft requests a decision and leaves the tracker unchanged.
The owner runs `./caisson review REQUEST` in the companion authority directory,
checks the preview and approves once or denies. Save the exact preview separately.
Approval and revocation stay outside the SDK.

## Submit once and check the outcome

Use the **same login** and the saved request. The host must disable automatic
write retries and prevent duplicate submissions, including across restarts.
A status check alone cannot coordinate concurrent application workers.

| Action | Python | TypeScript |
| --- | --- | --- |
| Read current decision | `await client.get_status(request=request)` | `await client.getStatus({ request })` |
| Submit an approved request once | `await client.commit_effect(request=request)` | `await client.commitEffect({ request })` |

Both methods return a report with `verified` set to `false`. Use
`report["reported"]["status"]` in Python or `report.reported.status` in
TypeScript. Only an `approved` status is eligible for submission. Each
commit is explicit. A prior decision can still be revoked.

The clients check the receipt fields, signature byte arrays and request IDs
before returning a report. A refusal from the gateway contains only a status
in `structuredContent`. A refusal with extra fields or an incomplete receipt
makes a commit uncertain. Preserve the original request and check its status.
These checks do not authenticate a signature.

Treat a reported `confirmed` result as a claim. To check the 30-minute example,
save a trace with the original `operation`, `proposal`, independently captured
`preview`, and the exact `reported` object as `result`. Run the
[independent verifier](../examples/service_consumer/README.md) with the public key
pinned through the owner channel. The example verifier covers that specific action.
It cannot verify arbitrary estimates, providers or destinations.

### Errors and interrupted calls

Both clients raise `CaissonError` with a `reason` and an optional numeric RPC
`code`. The host callback must return the MCP tool result with boolean `isError`
and `structuredContent`, or raise on JSON-RPC and transport failures. Do not pass
only the text block, silently reconnect as a different login or retry a write.

| Reason or status | Host action |
| --- | --- |
| `needs_approval` | Wait for the owner. |
| `denied`, `expired`, `consumed`, `revoked` | Stop the attempt. |
| `unavailable` (`-32602`) | Rediscover capabilities and check arguments. A revoked write can disappear while a read remains available. |
| `paused` | Wait for the authority to recover. |
| `uncertain` or interrupted commit | Keep the same request, check status and ask the owner to reconcile if needed. Never repeat the commit. |
| `invalid_response`, `rpc_error`, `transport` | Withhold confirmation. Inspect host connectivity and protocol compatibility. |

Invalid inputs fail before an MCP call with a Python `ValueError` or `TypeError`,
or a JavaScript `TypeError`. A lost or malformed commit reply is uncertain even
if no receipt was received. The gateway checks current permissions on every call.
A new login cannot take over another login's pending request.

## Reproduce the checks

The generator reads only the five input shapes in the hand-written example.
It does not create policy, approval previews, server handlers or signatures.
From the repository root, regenerate with `python3 tools/generate_clients.py`.
CI checks the committed output, reviews the dependency manifests and installs
both packages in a separate application directory. The same test drives each
client against a disposable loopback authority using the host's session.

Continue in the build shell with Zig 0.17.1 and OpenSSL 3 installed.

```sh
python3 -I tools/generate_clients.py --check
python3 tools/public_deps.py default
zig build-exe --dep caisson -Mroot=companion/main.zig -Mcaisson=src/root.zig -OReleaseSafe -femit-bin="$work/caisson"
"$work/build/bin/python" -I tools/test_sdk.py "$work/caisson"
```

## Release checks for maintainers

Use a successful push of the reviewed commit to `main`. The companion job
retains the two tested files in `sdk-<commit>-<run attempt>` together with
`SHA256SUMS`. Verify the commit, compare both hashes to an independent build,
then check fresh installs and the signed example. Never replace an existing
version or publish from a pull request. Change both package versions together
for a new release and update the reviewed manifest hashes.

Run [the verification workflow](../.github/workflows/publish-sdk.yml) on
`main` with the CI run ID, SDK version and both reviewed SHA-256 values.
Leave publication off for the first run. The publishing job requires a
`pypi` environment restricted to the main branch. Configure the PyPI
[trusted publisher](https://docs.pypi.org/trusted-publishers/) for this
repository, `publish-sdk.yml` and that environment. For an approved upload,
repeat the same inputs with publication enabled. Only the verified wheel
goes to PyPI.

For npm, confirm the registry account with `npm whoami` and check the package
name and current owners before publication. In the verified artifact
directory, run the following with the approved version. Use the original
tarball throughout.

```sh
sha256sum --check SHA256SUMS
npm publish ./caisson-client-0.1.0.tgz --ignore-scripts --access public --registry=https://registry.npmjs.org/
```

Download both public files, verify their hashes and try both clean installs.
If an upload was interrupted, check the remote version and digest before
taking any further action. Leave a matching file in place, stop on a
different digest and continue only the missing registry upload.
