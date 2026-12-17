"""MCP adapter for the companion's closed set of mock service actions."""
import json
from pathlib import Path
import subprocess

VERSION = Path(__file__).with_name("VERSION").read_text().strip()
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
REQUEST = {"request": {"type": "string", "pattern": "^[1-9][0-9]{0,15}$"}}
PROJECT = {"type": "string", "enum": ["kiwi"]}
TOOLS = {
    "list_capabilities": (None, "List current operations for this connection.", {}),
    "project_status": ("project.read", "Read kiwi project status.", {"project": PROJECT}),
    "propose_effect": ("draft.write", "Propose a private Review draft on kiwi. Requires owner approval.",
                       {"project": PROJECT, "title": {"type": "string", "enum": ["Review"]},
                        "estimate_minutes": {"type": "integer", "minimum": 1, "maximum": 65535}}),
    "commit_effect": ("draft.write", "Execute this session's approved draft once.", REQUEST),
    "get_status": ("draft.write", "Check a proposal and retrieve verified signed receipts.", REQUEST),
}


class Unavailable(Exception):
    pass


class Refused(Exception):
    pass


def content(data, failed=False):
    return {"content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"))}],
            "structuredContent": data, "isError": failed}


def valid(args, schema):
    if not isinstance(args, dict) or args.keys() != schema.keys():
        return False
    for name, prop in schema.items():
        value = args[name]
        if prop["type"] == "integer":
            if type(value) is not int or not prop["minimum"] <= value <= prop["maximum"]:
                return False
        elif not isinstance(value, str):
            return False
        elif "enum" in prop and value not in prop["enum"]:
            return False
        elif name == "request":
            if not (value.isascii() and value.isdecimal() and 1 <= len(value) <= 16 and value[0] != "0"):
                return False
    return True


class Tools:
    def __init__(self, binary):
        self.binary = str(Path(binary).resolve(strict=True))

    def cli(self, *args):
        try:
            result = subprocess.run([self.binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise Unavailable() from None
        if result.returncode == 0:
            return result.stdout.strip()
        reason = result.stderr.strip().removeprefix("caisson companion: ")
        if reason in {"Revoked", "Expired", "Denied", "Consumed", "NeedsApproval", "UncertainCheckStatus"}:
            raise Refused(reason)
        raise Unavailable()

    def visible(self, login):
        active = set()
        for scope, grant in (("project.read", "B"), ("draft.write", "A")):
            if scope in login.scopes:
                try:
                    if self.cli("grant", "status", grant) == "active":
                        active.add(scope)
                except Refused:
                    pass
        return {name: {"name": name, "description": desc,
                       "inputSchema": {"type": "object", "properties": schema,
                                       "required": list(schema), "additionalProperties": False}}
                for name, (scope, desc, schema) in TOOLS.items() if scope is None or scope in active}

    def call(self, login, visible, name, args):
        if name == "list_capabilities":
            return {"connection": "tracker", "operations": list(visible)}
        if name == "project_status":
            return {"project": "kiwi", "status": self.cli("read", "B")}
        if name == "propose_effect":
            rid = self.cli("propose-remote", str(args["estimate_minutes"])).removeprefix("request=")
            login.requests.add(rid)
            return {"request": rid, "status": "needs_approval"}
        rid = args["request"]
        if rid not in login.requests:
            raise Refused("Denied")
        if name == "commit_effect":
            self.cli("commit", rid)
        status = self.cli("status", rid).split()[0]
        data = {"request": rid, "status": status}
        if status in {"confirmed", "uncertain"}:
            data["receipts"] = json.loads(self.cli("receipts", rid))
            data["status"] = "confirmed" if data["receipts"]["outcome"] is not None else "uncertain"
        return data

    def rpc(self, login, msg):
        def error(code, message):
            return {"error": {"code": code, "message": message}}

        method, params = msg["method"], msg.get("params", {})
        if not isinstance(params, dict):
            return error(-32602, "Invalid parameters")
        if method == "initialize":
            version = params.get("protocolVersion")
            return {"result": {"protocolVersion": version if version in PROTOCOLS else PROTOCOLS[0],
                               "capabilities": {"tools": {"listChanged": False}},
                               "serverInfo": {"name": "caisson-companion", "version": VERSION}}}
        if method == "ping":
            return {"result": {}}
        if method not in ("tools/list", "tools/call"):
            return error(-32601, "Unknown method")
        try:
            visible = self.visible(login)
            if method == "tools/list":
                return {"result": {"tools": list(visible.values())}}
            name, args = params.get("name"), params.get("arguments", {})
            if not isinstance(name, str) or name not in visible or not valid(args, TOOLS[name][2]):
                return error(-32602, "Unavailable tool or invalid arguments")
            return {"result": content(self.call(login, visible, name, args))}
        except Refused as exc:
            decision = {"NeedsApproval": "needs_approval", "UncertainCheckStatus": "uncertain"}.get(
                str(exc), str(exc).lower())
            return {"result": content({"status": decision}, True)}
        except Unavailable:
            if method == "tools/list":
                return error(-32603, "Authority unavailable")
            status = "uncertain" if params.get("name") == "commit_effect" else "paused"
            return {"result": content({"status": status}, True)}
