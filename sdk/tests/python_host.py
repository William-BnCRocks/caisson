"""Separate installed consumer. Only this process imports the Python SDK."""
import asyncio
import json
import sys

from caisson_client import Caisson, CaissonError


class ToolResult:
    def __init__(self, content):
        self.content = content

    def model_dump(self, *, by_alias, mode, exclude_none):
        if self.content is None:
            raise ValueError("private host context")
        return self.content


async def call_tool(name, arguments):
    print(json.dumps({"call": {"name": name, "arguments": arguments}}), flush=True)
    response = json.loads(input())
    if "disconnect" in response:
        raise ConnectionError("private host context")
    if "error" in response:
        exc = RuntimeError("private host context")
        exc.code = response["error"]["code"]
        raise exc
    if "serialize" in response:
        return ToolResult(response["serialize"])
    return response["result"]


async def main():
    operation = json.loads(input())
    client = Caisson(call_tool)
    try:
        answer = await getattr(client, operation["name"])(**operation["arguments"])
        print(json.dumps({"ok": answer}))
    except CaissonError as exc:
        print(json.dumps({"error": exc.reason, "code": exc.code}))
    except (ValueError, TypeError):
        print(json.dumps({"invalid": True}))


asyncio.run(main())
