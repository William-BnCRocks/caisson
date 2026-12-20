# Caisson client for Python

Call the five tools in Caisson's synthetic tracker example from an authenticated
MCP session. This typed, asynchronous client requires Python 3.11 or newer and
has no runtime dependencies. Your application supplies the MCP host and login.

Follow the [verified install for caisson-client 0.1.0](https://github.com/William-BnCRocks/caisson/blob/main/sdk/releases/0.1.0.md#python).
It checks the archive against the release digest and installs that same file.

```python
from caisson_client import Caisson

async def read_project(session):
    client = Caisson(session.call_tool)
    return await client.project_status(project="kiwi")
```

Pass an initialized session. The read uses its current permissions. The SDK
does not approve requests, store credentials, retry writes or verify signatures.
Keep the original request and owner preview. After an interrupted write,
check status with the same login before asking the owner to reconcile.

See the [workflow and error handling guide](https://github.com/William-BnCRocks/caisson/blob/main/sdk/README.md)
and [independent receipt verifier](https://github.com/William-BnCRocks/caisson/tree/main/examples/service_consumer).
Tested with a fresh Caisson companion 0.1.0-dev.8 and MCP 2025-11-25.
