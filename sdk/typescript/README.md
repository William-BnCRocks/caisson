# Caisson client for TypeScript and JavaScript

Call the five tools in Caisson's synthetic tracker example from an authenticated
MCP session. This ES module includes TypeScript declarations and has no runtime
dependencies. Your application supplies the MCP host and login.

Follow the [verified install for caisson-client 0.1.0](https://github.com/William-BnCRocks/caisson/blob/main/sdk/releases/0.1.0.md#javascript-and-typescript).
It checks the archive against the release digest and installs that same file.

```js
import { Caisson } from "caisson-client";

export async function readProject(session) {
  const client = new Caisson(input => session.callTool(input));
  return client.projectStatus({ project: "kiwi" });
}
```

Pass an initialized session. The read uses its current permissions. The SDK
does not approve requests, store credentials, retry writes or verify signatures.
Keep the original request ID as a string and save the owner preview. After an
interrupted write, check status with the same login before asking the owner to
reconcile.

See the [workflow and error handling guide](https://github.com/William-BnCRocks/caisson/blob/main/sdk/README.md)
and [independent receipt verifier](https://github.com/William-BnCRocks/caisson/tree/main/examples/service_consumer).
Tested with Node.js 24, a fresh Caisson companion 0.1.0-dev.8 and MCP 2025-11-25.
