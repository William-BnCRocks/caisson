"""Install the two packages outside the checkout and run the same cases on Linux."""
from contextlib import contextmanager
import copy
from email.parser import BytesParser
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "companion"))
sys.path.insert(0, str(ROOT))
import test_gateway as gateway
from sdk import build
from tools import generate_clients

SPEC = gateway.contract()
FIXTURE = json.loads((gateway.CONSUMER / "confirmed.json").read_text())
TOOLS = SPEC["input_properties"]
DRAFT = SPEC["write"]["arguments"]
READ = SPEC["read"]["arguments"]


def package_consumers(directory):
    # CI retains the actual archives installed by these tests.
    out = Path(os.environ.get("CAISSON_SDK_OUT", directory / "packages")).resolve()
    app = directory / "application"
    app.mkdir()
    compiler = build.build(out, directory / "build")
    version = tomllib.loads((ROOT / "sdk/python/pyproject.toml").read_text())["project"]["version"]
    wheel = out / f"caisson_client-{version}-py3-none-any.whl"
    archive = out / f"caisson-client-{version}.tgz"
    if set(out.iterdir()) != {wheel, archive}:
        raise AssertionError("expected exactly one wheel and one npm archive at the same version")
    with zipfile.ZipFile(wheel) as z:
        meta, = [name for name in z.namelist() if name.endswith(".dist-info/METADATA")]
        metadata = BytesParser().parsebytes(z.read(meta))
        if metadata.get_all("Requires-Dist") or "caisson_client/py.typed" not in z.namelist():
            raise AssertionError("unexpected Python dependency or missing type marker")
        if metadata.get("Version") != version or not metadata.get_payload().strip():
            raise AssertionError("unexpected wheel version or missing project description")
        if metadata.get("Name") != "caisson-client" or metadata.get("License-Expression") != "MIT":
            raise AssertionError("unexpected wheel identity")
        if not any(name.endswith(".dist-info/licenses/LICENSE") for name in z.namelist()):
            raise AssertionError("missing wheel license")
    with tarfile.open(archive) as tar:
        if any(not member.isfile() or member.mode != 0o644 for member in tar):
            raise AssertionError("expected regular non-executable npm files with mode 0644")
        package = json.load(tar.extractfile("package/package.json"))
        if package["name"] != "caisson-client" or package.get("private") or package["version"] != version:
            raise AssertionError("unexpected npm identity, visibility or version")
        if not {"package/LICENSE", "package/README.md"}.issubset(tar.getnames()):
            raise AssertionError("missing npm license or readme")
        if any(package.get(k) for k in ("dependencies", "optionalDependencies", "peerDependencies",
                                        "bundledDependencies", "bundleDependencies", "scripts")):
            raise AssertionError("unexpected npm dependency or lifecycle script")

    # No index access is permitted when installing either consumer.
    build.run(sys.executable, "-I", "-m", "venv", "--without-pip", "venv", cwd=app)
    python = app / "venv/bin/python"
    build.run(sys.executable, "-I", "-m", "pip", "--python", python, "install",
              "--no-index", "--no-deps", wheel, cwd=app)
    (app / "package.json").write_text('{"private":true,"type":"module"}')
    build.run("npm", "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", archive, cwd=app)
    for source in (ROOT / "sdk/tests").iterdir():
        if source.is_file():
            shutil.copyfile(source, app / source.name)
    build.run("node", compiler, "--strict", "--noEmit", "--module", "nodenext",
              "--target", "es2022", "consumer.mts", cwd=app)
    return app, {"Python": [python, "-I", "python_host.py"], "TypeScript": ["node", "node_host.mjs"]}


@contextmanager
def isolated_gateway():
    case = gateway.Remote()
    try:
        case.setUp()
        yield case
    finally:
        case.doCleanups()


def tool(data, *, error=False):
    return {"result": {"structuredContent": data, "isError": error}}


def failure(reason, code=None):
    return {"error": reason, "code": code}


def report(data):
    return {"ok": {"reported": data, "verified": False}}


class Clients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.app, cls.consumers = package_consumers(Path(tmp.name))

    def invoke(self, name, args, reply):
        """Run one SDK method. The host alone can issue the actual HTTPS call."""
        operation = {"name": name, "arguments": args}
        with subprocess.Popen(self.command, text=True, cwd=self.app, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(json.dumps(operation) + "\n")
                proc.stdin.flush()
                self.assertTrue(select.select([proc.stdout], [], [], 10)[0], "consumer timed out")
                line = proc.stdout.readline()
                if not line:
                    _, stderr = proc.communicate(timeout=5)
                    self.fail(stderr or "consumer stopped before replying")
                first = json.loads(line)
                if reply is None:
                    self.assertEqual({"invalid": True}, first)
                    data, err = proc.communicate(timeout=5)
                    self.assertEqual("", data)
                    answer = first
                else:
                    self.assertEqual({"call": operation}, first)
                    wire = reply(name, args) if callable(reply) else reply
                    data, err = proc.communicate(json.dumps(wire) + "\n", timeout=10)
                    # More than one tool call is a retry, including on disconnect.
                    self.assertEqual(1, len(data.splitlines()), err)
                    answer = json.loads(data)
                self.assertEqual(0, proc.returncode, err)
                self.assertNotIn("private host context", err + data)
                return answer
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()

    def test_generation_guards(self):
        # Examples, output records and authorization data are outside the generator.
        self.assertEqual(generate_clients.render(SPEC),
                         generate_clients.render({"version": 1, "input_properties": TOOLS}))
        for bad in (True, 1.5, 0, 65536):
            modified = copy.deepcopy(SPEC)
            modified["input_properties"]["propose_effect"]["estimate_minutes"]["minimum"] = bad
            with self.assertRaises(ValueError):
                generate_clients.render(modified)
        modified = copy.deepcopy(SPEC)
        modified["input_properties"]["commit_effect"]["owner"] = {"type": "string"}
        with self.assertRaises(ValueError):
            generate_clients.render(modified)

    def test_python_host_serialization(self):
        self.command = self.consumers["Python"]
        self.assertEqual({"ok": SPEC["read_result"]},
                         self.invoke("project_status", READ, {"serialize": tool(SPEC["read_result"])["result"]}))
        self.assertEqual(failure("uncertain"),
                         self.invoke("commit_effect", {"request": "17"}, {"serialize": None}))

    def test_shared_contract(self):
        for language, self.command in self.consumers.items():
            with self.subTest(language=language):
                for amount in (False, True, 0, 1.5, 65536, "30"):
                    self.invoke("propose_effect", {**DRAFT, "estimate_minutes": amount}, None)
                for args in ({"project": "lime"}, {**READ, "extra": 1}, {}):
                    self.invoke("project_status", args, None)
                for invalid in ("", "0", "01", "1\n", "1" * 17, 17, None):
                    self.invoke("commit_effect", {"request": invalid}, None)
                # A syntactically valid wire ID may exceed JavaScript's safe integer range.
                large = {"request": "9999999999999999", "status": "needs_approval"}
                self.assertEqual(report(large), self.invoke("get_status", {"request": large["request"]}, tool(large)))
                for minutes in (1, 65535):
                    self.assertEqual({"ok": FIXTURE["proposal"]},
                                     self.invoke("propose_effect", {**DRAFT, "estimate_minutes": minutes},
                                                 tool(FIXTURE["proposal"])))
                request, result = {"request": FIXTURE["proposal"]["request"]}, FIXTURE["result"]
                self.assertEqual(report(result), self.invoke("commit_effect", request, tool(result)))
                self.assertEqual(failure("invalid_response"),
                                 self.invoke("get_status", {"request": "17"}, tool(result)))
                self.assertEqual(failure("invalid_response"),
                                 self.invoke("propose_effect", DRAFT, tool({"request": 17, "status": "needs_approval"})))
                self.assertEqual(failure("invalid_response"),
                                 self.invoke("project_status", READ, {"result": {"isError": 0, "structuredContent": SPEC["read_result"]}}))
                self.assertEqual(failure("transport"), self.invoke("project_status", READ, {"disconnect": True}))
                self.assertEqual(failure("rpc_error", -32603),
                                 self.invoke("get_status", request, {"error": {"code": -32603}}))
                self.assertEqual(failure("uncertain", -32603),
                                 self.invoke("commit_effect", request, {"error": {"code": -32603}}))
                self.assertEqual(failure("unavailable", -32602),
                                 self.invoke("commit_effect", request, {"result": {"error": {"code": -32602}}}))
                for response in ({"disconnect": True}, {"result": {}}, tool(result, error=True),
                                 tool({**request, "status": "confirmed"}), tool({**result, "request": "17"})):
                    self.assertEqual(failure("uncertain"), self.invoke("commit_effect", request, response))
                # Only the independent verifier can authenticate a signed record.
                altered = copy.deepcopy(result)
                altered["receipts"]["outcome"]["signature"][0] ^= 1
                answer = self.invoke("get_status", request, tool(altered))
                self.assertEqual(report(altered), answer)
                bad = {**FIXTURE, "result": answer["ok"]["reported"]}
                self.assertEqual((1, ""), gateway.check_trace(SPEC["sample_public_key"], bad))

    def test_receipt_structure(self):
        result = FIXTURE["result"]
        request = {"request": result["request"]}
        receipts = result["receipts"]
        pending = {**result, "status": "uncertain", "receipts": {**receipts, "outcome": None}}
        for language, self.command in self.consumers.items():
            with self.subTest(language=language, case="pending"):
                self.assertEqual(report(pending), self.invoke("get_status", request, tool(pending)))
                for invalid in (tool({**pending, "status": "confirmed"}),
                                tool({**result, "status": "uncertain"}),
                                tool({**pending, "receipts": {"commitment": receipts["commitment"]}})):
                    self.assertEqual(failure("uncertain"), self.invoke("commit_effect", request, invalid))
            for path, replacement in (
                (("commitment",), {}),
                (("outcome",), {}),
                (("commitment", "payload"), {}),
                (("outcome", "payload"), []),
                (("commitment", "signature"), [0] * 63),
                (("outcome", "signature"), [0] * 63 + [True]),
                (("outcome", "payload", "commitment_signature"), [256] * 64),
                (("commitment", "payload", "intent", "request"), 17),
                (("commitment", "payload", "intent", "call", "action"), {}),
                (("commitment", "payload", "approved_at"), True),
                (("outcome", "payload", "evidence", "request"), 17),
                (("outcome", "payload", "evidence", "private"), 1),
            ):
                with self.subTest(language=language, field=path):
                    broken = copy.deepcopy(result)
                    parent = broken["receipts"]
                    for key in path[:-1]:
                        parent = parent[key]
                    parent[path[-1]] = replacement
                    self.assertEqual(failure("uncertain"), self.invoke("commit_effect", request, tool(broken)))
                    self.assertEqual(failure("invalid_response"), self.invoke("get_status", request, tool(broken)))

    def test_commit_refusals(self):
        request = {"request": "17"}
        for language, self.command in self.consumers.items():
            with self.subTest(language=language, case="authority unavailable"):
                paused = tool({"status": "paused"}, error=True)
                self.assertEqual(failure("paused"), self.invoke("get_status", request, paused))
                self.assertEqual(failure("uncertain"), self.invoke("commit_effect", request, paused))
            for status in ("denied", "needs_approval", "expired", "revoked", "consumed", "uncertain"):
                with self.subTest(language=language, status=status):
                    self.assertEqual(failure(status),
                                     self.invoke("commit_effect", request, tool({"status": status}, error=True)))
            for extra in ({"request": "18"}, request, {"receipts": FIXTURE["result"]["receipts"]}):
                with self.subTest(language=language, field=extra.get("request", "receipts")):
                    reply = tool({"status": "denied", **extra}, error=True)
                    self.assertEqual(failure("uncertain"), self.invoke("commit_effect", request, reply))
                    self.assertEqual(failure("invalid_response"), self.invoke("get_status", request, reply))

    def test_interrupted_commit(self):
        for language, self.command in self.consumers.items():
            with self.subTest(language=language), isolated_gateway() as host:
                login = host.login()

                def call(name, args):
                    return host.call(login, name, **args)

                def approve():
                    proposal = self.invoke("propose_effect", DRAFT, call)["ok"]
                    rid = proposal["request"]
                    preview = host.cli(gateway.EXE, "review", rid, answer="approve once\n").splitlines()[0]
                    return proposal, preview

                def drop_reply(name, args):
                    result = call(name, args)["result"]
                    self.assertFalse(result["isError"])
                    self.assertEqual("confirmed", result["structuredContent"]["status"])
                    return {"disconnect": True}

                proposal, preview = approve()
                req = {"request": proposal["request"]}
                self.assertEqual(failure("uncertain"), self.invoke("commit_effect", req, drop_reply))
                status = self.invoke("get_status", req, call)["ok"]["reported"]
                trace = dict(operation=SPEC["write"], proposal=proposal, preview=preview, result=status)
                self.assertEqual((0, "confirmed"), gateway.check_trace(host.key, trace))

                # A different approved request loses access to its authority.
                # Neither uncertain commit may be retried.
                other, _ = approve()
                ledger = host.root / "pilot-state/authority.json"
                offline = ledger.with_suffix(".offline")
                ledger.rename(offline)
                try:
                    self.assertEqual(failure("paused"), self.invoke("project_status", READ, call))
                    self.assertEqual(failure("uncertain"),
                                     self.invoke("commit_effect", {"request": other["request"]}, call))
                finally:
                    offline.rename(ledger)
                self.assertEqual(1, len(list((host.root / "pilot-state").glob("draft-*"))))

    def test_loopback(self):
        for language, self.command in self.consumers.items():
            with self.subTest(language=language), isolated_gateway() as host:
                self.workflow(host)

    def workflow(self, host):
        login = host.login()

        def call(name, args, session=login):
            return self.invoke(name, args, lambda tool_name, fields: host.call(session, tool_name, **fields))

        def propose():
            proposal = call("propose_effect", DRAFT)["ok"]
            self.assertEqual("needs_approval", proposal["status"])
            return proposal

        def check(proposal, preview, reply, expected):
            self.assertIs(reply["ok"]["verified"], False)
            trace = dict(operation=SPEC["write"], proposal=proposal, preview=preview,
                         result=reply["ok"]["reported"])
            self.assertEqual(expected, gateway.check_trace(host.key, trace))

        self.assertCountEqual(TOOLS, call("list_capabilities", {})["ok"]["operations"])
        self.assertEqual({"ok": SPEC["read_result"]}, call("project_status", READ))
        read_only = host.login("project.read")
        self.assertCountEqual(["list_capabilities", "project_status"],
                              call("list_capabilities", {}, read_only)["ok"]["operations"])
        self.assertEqual(failure("unavailable", -32602), call("propose_effect", DRAFT, read_only))

        proposal = propose()
        rid = proposal["request"]
        req = {"request": rid}
        self.assertEqual(report(proposal), call("get_status", req))
        self.assertEqual(failure("needs_approval"), call("commit_effect", req))
        self.assertEqual(failure("denied"), call("get_status", req, host.login()))
        preview = host.cli(gateway.EXE, "review", rid, answer="approve once\n").splitlines()[0]
        self.assertEqual(report({**req, "status": "approved"}), call("get_status", req))
        done = call("commit_effect", req)
        check(proposal, preview, done, (0, "confirmed"))
        self.assertEqual(done, call("get_status", req))

        denied = propose()["request"]
        host.cli(gateway.EXE, "review", denied, answer="deny\n")
        self.assertEqual(failure("denied"), call("commit_effect", {"request": denied}))

        proposal = propose()
        rid = proposal["request"]
        req = {"request": rid}
        preview = host.cli(gateway.EXE, "review", rid, answer="approve once\n").splitlines()[0]
        # Simulate an upstream acknowledgment lost by the synthetic executor.
        host.cli(gateway.EXE, "commit", rid, "--lose-ack")
        pending = call("get_status", req)
        check(proposal, preview, pending, (2, "uncertain"))
        host.cli(gateway.EXE, "reconcile", rid)
        final = call("get_status", req)
        check(proposal, preview, final, (0, "confirmed"))
        self.assertEqual(pending["ok"]["reported"]["receipts"]["commitment"],
                         final["ok"]["reported"]["receipts"]["commitment"])

        revoked = propose()["request"]
        host.cli(gateway.EXE, "review", revoked, answer="approve once\n")
        host.cli(gateway.EXE, "grant", "revoke", "A")
        self.assertCountEqual(SPEC["controls"]["after_write_revocation"]["tools"],
                              call("list_capabilities", {})["ok"]["operations"])
        self.assertEqual(failure("unavailable", -32602), call("commit_effect", {"request": revoked}))
        self.assertEqual({"ok": SPEC["read_result"]}, call("project_status", READ))
        self.assertEqual(2, len(list((host.root / "pilot-state").glob("draft-*"))))


if __name__ == "__main__":
    gateway.EXE = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main(verbosity=2)
