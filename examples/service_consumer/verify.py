"""Offline consumer for the companion's v1 private-draft example. No Caisson imports."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


class InvalidTrace(ValueError):
    pass


def require(ok, label):
    if not ok:
        raise InvalidTrace(label)


def distinct(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field")
    return obj


def load(path):
    with path.open("rb") as src:
        data = src.read(32769)
    require(len(data) <= 32768, "oversize example")
    return json.loads(data.decode("utf-8"), object_pairs_hook=distinct)


def encode(obj, *, sort=False):
    return json.dumps(obj, separators=(",", ":"), sort_keys=sort, allow_nan=False).encode("ascii")


def same(actual, expected, label):
    # JSON true and 1 compare equal as Python objects, but not as JSON values.
    require(encode(actual, sort=True) == encode(expected, sort=True), label)


def timestamp(n):
    require(type(n) is int and 0 <= n < 2**64, "invalid time")
    return n


def verify_record(directory, kind, record, expected):
    signature = record["signature"]
    require(isinstance(signature, list) and len(signature) == 64 and
            all(type(n) is int and 0 <= n < 256 for n in signature), "invalid signature bytes")
    same(record, {"payload": expected, "signature": signature}, kind + " does not match")
    # Reconstruct the signed field order independently of JSON object order on the wire.
    message = b"caisson/companion/v1/" + kind.encode("ascii") + b"\n" + encode(expected)
    (directory / "message").write_bytes(message)
    (directory / "signature").write_bytes(bytes(signature))
    proc = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "public.der", "-keyform", "DER",
         "-rawin", "-in", "message", "-sigfile", "signature"],
        cwd=directory, capture_output=True, timeout=5, check=False,
    )
    require(proc.returncode == 0, kind + " signature failed")
    return signature


def verify(contract, public_key, trace):
    """Check a captured proposal, exact owner preview and subsequent get_status result."""
    same(contract["version"], 1, "unknown contract")
    require(re.fullmatch(r"[a-f0-9]{64}", public_key), "invalid pinned public key")
    require(set(trace) == {"operation", "proposal", "preview", "result"}, "unexpected trace fields")
    same(trace["operation"], contract["write"], "different operation")
    proposal = trace["proposal"]
    request = proposal["request"]
    require(isinstance(request, str) and re.fullmatch(r"[1-9][0-9]{0,15}", request)
            and int(request) < 2**53, "invalid request number")
    same(proposal, {"request": request, "status": "needs_approval"}, "invalid proposal")
    result = trace["result"]
    bundle = result["receipts"]
    require(set(bundle) == {"commitment", "outcome"}, "unexpected receipt fields")
    outcome = bundle["outcome"]
    status = "uncertain" if outcome is None else "confirmed"
    same(result, {"request": request, "status": status, "receipts": bundle}, "inconsistent status")

    commit = bundle["commitment"]["payload"]
    approved = timestamp(commit["approved_at"])
    committed = timestamp(commit["committed_at"])
    deadline = timestamp(commit["intent"]["deadline"])
    require(approved <= committed < deadline, "invalid approval window")
    args = contract["write"]["arguments"]
    project, title, minutes = args["project"], args["title"], args["estimate_minutes"]
    owner, caller = contract["owner"], contract["caller"]
    connection, grant = contract["connection"], contract["grant"]
    preview = (f"owner={owner} caller={caller} grant={grant} request={request} deadline={deadline} "
               f"connection={connection} POST {connection}/projects/{project}/drafts "
               f"private draft title={title} estimate={minutes} minutes")
    same(trace["preview"], preview, "different approval preview")
    intent = {
        "owner": owner, "caller": caller, "connection": connection,
        "grant": list(bytes.fromhex(grant)), "request": int(request), "deadline": deadline,
        "call": {"project": project, "action": {"draft_issue": {"title": title, "minutes": minutes}}},
    }
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        # Ed25519 SubjectPublicKeyInfo header followed by the independently pinned public key.
        (directory / "public.der").write_bytes(bytes.fromhex("302a300506032b6570032100" + public_key))
        linked = verify_record(directory, "commitment", bundle["commitment"], {
            "intent": intent, "approved_at": approved, "committed_at": committed,
        })
        if outcome is not None:
            observed = timestamp(outcome["payload"]["observed_at"])
            require(observed >= committed, "outcome predates commitment")
            verify_record(directory, "outcome", outcome, {
                "commitment_signature": linked, "observed_at": observed,
                "evidence": {
                    "request": int(request), "project": project, "title": title, "private": True,
                    "estimate_seconds": minutes * 60, "draft_id": int(request),
                },
            })
    return status


def main(argv):
    contract = load(HERE / "v1.json")
    if not argv:
        key, path = contract["sample_public_key"], HERE / "confirmed.json"
    elif len(argv) == 2:
        key, path = argv[0], Path(argv[1])
    else:
        raise SystemExit("usage: verify.py [PINNED_PUBLIC_KEY TRACE.json]")
    status = verify(contract, key, load(path))
    if status == "uncertain":
        print("uncertain")
        print("Reconcile the existing request without retrying the write.", file=sys.stderr)
        return 2
    print("confirmed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except InvalidTrace as exc:
        print(f"verification failed ({exc})", file=sys.stderr)
        sys.exit(1)
    except (KeyError, TypeError, ValueError, RecursionError, OSError, subprocess.SubprocessError) as exc:
        print(f"verification failed ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
