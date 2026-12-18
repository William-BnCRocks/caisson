"""Handle the dev.8 tracker response format. The host owns login and transport."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
import re
from typing import Any, Literal, NotRequired, TypedDict


class Capabilities(TypedDict):
    connection: str
    operations: list[str]


class Project(TypedDict):
    project: str
    status: str


class Proposal(TypedDict):
    request: str
    status: Literal["needs_approval"]


class Effect(TypedDict):
    request: str
    status: Literal["needs_approval", "approved", "denied", "expired", "revoked", "confirmed", "uncertain"]
    receipts: NotRequired[dict[str, Any]]


class Report(TypedDict):
    reported: Effect
    verified: Literal[False]


class CaissonError(Exception):
    """A failed call. Never use a failed or lost response to repeat a commit."""

    def __init__(self, reason: str, *, code: int | None = None):
        self.reason = reason
        self.code = code
        super().__init__(reason)


def valid_request(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,15}", value) is not None


_REFUSALS = ("needs_approval", "denied", "expired", "revoked", "consumed", "paused", "uncertain")
_DECISIONS = ("needs_approval", "approved", "denied", "expired", "revoked")


def _failure(tool: str, reason: str, code: object = None) -> CaissonError:
    # An unavailable tool or invalid arguments are rejected before execution.
    # Other transport and protocol failures can hide a completed write.
    number = code if type(code) is int else None
    if number == -32602:
        reason = "unavailable"
    elif tool == "commit_effect":
        reason = "uncertain"
    elif number is not None:
        reason = "rpc_error"
    return CaissonError(reason, code=number)


def _fields(value: Any, *keys: str) -> bool:
    return isinstance(value, dict) and value.keys() == set(keys)


def _octets(value: Any, size: int) -> bool:
    return (isinstance(value, list) and len(value) == size
            and all(type(n) is int and 0 <= n < 256 for n in value))


def _uint(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _payload(record: Any) -> Any:
    if _fields(record, "payload", "signature") and _octets(record["signature"], 64):
        return record["payload"]
    return None


def _receipt_shape(data: dict[str, Any]) -> bool:
    # Check the dev.8 wire structure and request identity. Only the independent
    # verifier authenticates the records and compares them to the owner preview.
    bundle = data.get("receipts")
    if not _fields(data, "request", "status", "receipts") or not _fields(bundle, "commitment", "outcome"):
        return False
    commit = _payload(bundle["commitment"])
    if not (_fields(commit, "intent", "approved_at", "committed_at")
            and _uint(commit["approved_at"]) and _uint(commit["committed_at"])):
        return False
    intent = commit["intent"]
    if not (_fields(intent, "owner", "caller", "connection", "grant", "request", "deadline", "call")
            and all(isinstance(intent[k], str) for k in ("owner", "caller", "connection"))
            and _octets(intent["grant"], 16) and _uint(intent["deadline"])
            and _uint(intent["request"]) and str(intent["request"]) == data["request"]):
        return False
    call = intent["call"]
    if not (_fields(call, "project", "action") and isinstance(call["project"], str)
            and _fields(call["action"], "draft_issue")):
        return False
    draft = call["action"]["draft_issue"]
    if not (_fields(draft, "title", "minutes") and isinstance(draft["title"], str)
            and _uint(draft["minutes"]) and draft["minutes"] < 2**16):
        return False
    if data["status"] == "uncertain":
        return bundle["outcome"] is None
    outcome = _payload(bundle["outcome"])
    if not (_fields(outcome, "commitment_signature", "observed_at", "evidence")
            and _octets(outcome["commitment_signature"], 64) and _uint(outcome["observed_at"])):
        return False
    evidence = outcome["evidence"]
    return (_fields(evidence, "request", "project", "title", "private", "estimate_seconds", "draft_id")
            and _uint(evidence["request"]) and evidence["request"] == intent["request"]
            and isinstance(evidence["project"], str) and isinstance(evidence["title"], str)
            and type(evidence["private"]) is bool and _uint(evidence["draft_id"])
            and _uint(evidence["estimate_seconds"]) and evidence["estimate_seconds"] < 2**32)


def _decode(tool: str, expected: object, result: Any) -> dict[str, Any]:
    # Accept a Python MCP CallToolResult or its JSON representation.
    invalid = _failure(tool, "invalid_response")
    if not isinstance(result, dict):
        try:
            result = result.model_dump(by_alias=True, mode="json", exclude_none=True)
        except Exception:
            # A host that cannot serialize the response may already have sent the commit.
            raise invalid from None
    if not isinstance(result, dict):
        raise invalid
    if "error" in result:
        error = result["error"]
        if not isinstance(error, dict) or "structuredContent" in result or "result" in result:
            raise invalid
        raise _failure(tool, "invalid_response", error.get("code"))
    data = result.get("structuredContent")
    if not isinstance(data, dict) or type(result.get("isError")) is not bool:
        raise invalid
    status = data.get("status")
    if result["isError"]:
        if _fields(data, "status") and status in _REFUSALS and not (tool == "commit_effect" and status == "paused"):
            raise CaissonError(status)
        raise invalid
    if tool == "list_capabilities":
        ops = data.get("operations")
        if (data.get("connection") == "tracker" and isinstance(ops, list)
                and all(isinstance(s, str) for s in ops)):
            return data
    elif tool == "project_status":
        if data.get("project") == expected and status == "green":
            return data
    elif tool == "propose_effect":
        if status == "needs_approval" and valid_request(data.get("request")):
            return data
    elif data.get("request") == expected:
        if status in ("confirmed", "uncertain"):
            if not _receipt_shape(data):
                raise invalid
        elif tool != "get_status" or status not in _DECISIONS or "receipts" in data:
            raise invalid
        # Keep the exact result for the separate pinned-key verifier.
        return {"reported": data, "verified": False}
    raise invalid


class Session:
    def __init__(self, call_tool: Callable[[str, dict[str, Any]], Awaitable[Any]]):
        self._call_tool = call_tool

    async def _call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        expected = args.get("request", args.get("project"))
        try:
            result = await self._call_tool(tool, args)
        except Exception as exc:
            code = getattr(exc, "code", getattr(getattr(exc, "error", None), "code", None))
            raise _failure(tool, "transport", code) from None
        return _decode(tool, expected, result)
