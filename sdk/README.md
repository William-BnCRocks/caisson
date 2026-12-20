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

Follow the [verified installation instructions for 0.1.0](releases/0.1.0.md).
They download one package, check its SHA-256 against the reviewed release and
install that file offline. If that version is unavailable, build locally.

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
In the same shell, change to the application directory. For Python, activate
its virtual environment and install the local wheel.

```sh
python3 -m pip install --force-reinstall --no-index --no-deps "$work"/packages/caisson_client-*.whl
```

For JavaScript or TypeScript, start in a clean standalone npm project.
[Restore the project's other dependencies](releases/0.1.0.md#javascript-and-typescript)
first. Use a fresh copy without an existing Caisson installation or tarball.
npm records the tarball location in the project. Copy it out of the temporary
build directory and commit the copy under `vendor/` along with `package.json`
and `package-lock.json`.

```sh
(
  set -eu
  test -f package.json
  test ! -L node_modules && test ! -L vendor || exit 1
  test ! -e node_modules/caisson-client
  test ! -L node_modules/caisson-client
  set -- "$work"/packages/caisson-client-*.tgz
  test "$#" -eq 1 && test -f "$1" || exit 1
  file=${1##*/}
  mkdir -p vendor
  test ! -e "vendor/$file"
  test ! -L "vendor/$file"
  cp "$1" "vendor/$file"
  npm install --save --offline --ignore-scripts --no-audit --no-fund "./vendor/$file"
)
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

Use one release coordinator for both registries. Change both versions
together for new releases, update the reviewed manifest hashes and add a
versioned install guide with the two independent archive digests. Preserve
older guides. The companion job retains the tested files in
`sdk-<commit>-<run attempt>` with `SHA256SUMS`. The release policy requires
the entire main push CI run to succeed, including SDK retention, before any
CLI or SDK publication.

If retention fails, a partial rerun can lack the SDK pair for the new
attempt. Retry the full workflow and verify all its outputs. CLI artifacts
use fixed names. If a name conflicts, keep the original files and use a
fresh CI run from the next reviewed push to main. Recheck both SDK hashes
against that commit before publication. Never delete or overwrite a retained
artifact to make a retry pass.

1. Check the reviewed commit is still `main`. Compare both CI files against
   an independent build and the versioned guide. Test fresh installs and the
   signed example. Keep this approved pair until both public copies match.
2. Confirm both registry identities, package names and version availability.
   Check the npm account with `npm whoami --registry=https://registry.npmjs.org/`.
   Configure the PyPI [trusted publisher](https://docs.pypi.org/trusted-publishers/)
   for this repository, `publish-sdk.yml` and the main-only `pypi` environment.
3. Run [the SDK workflow](../.github/workflows/publish-sdk.yml) on `main`
   with the CI run ID, version and independently verified hashes. Keep
   publication off for the first run. After approval, use the same inputs
   with publication enabled to upload the wheel first. Download it and verify
   its hash and publisher before continuing.
4. From the verified CI artifact directory, publish the retained npm file.
   For version 0.1.0 use the commands below. Re-download and verify both
   public files and try both clean installs before announcing the release.

```sh
sha256sum --check SHA256SUMS &&
  npm publish ./caisson-client-0.1.0.tgz --ignore-scripts --access public --registry=https://registry.npmjs.org/
```

### Recover an interrupted upload

Check both registries before retrying. Never replace an existing version.
Leave a matching file in place and stop on any unexpected digest or owner.
If only npm is missing, use its retained, verified tarball even if main
has since advanced. If only PyPI is missing and main has moved, a new
reviewed main run must produce the same two hashes before retrying PyPI.
If it cannot, record the incomplete release, withhold the announcement and
prepare a new version for both registries. Never bypass the main check or
reuse the version for different bytes.
