"""Black-box HTTPS checks. Each run creates its own test certificate and authority."""
import base64
import hashlib
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

EXE = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None
GATEWAY = Path(__file__).resolve().with_name("gateway.py")
CALLBACK = "https://client.example.com/callback"
VERSION = "2025-11-25"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
DRAFT = {"project": "kiwi", "title": "Review", "estimate_minutes": 30}
CONSUMER = GATEWAY.parents[1] / "examples" / "service_consumer"


def contract():
    return json.loads((CONSUMER / "v1.json").read_text())


def check_trace(key, trace):
    # Hand the external process only the public trace and a separately pinned key.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "trace.json"
        path.write_text(json.dumps(trace, sort_keys=True))
        checked = subprocess.run([sys.executable, "-I", CONSUMER / "verify.py", key, path],
                                 cwd=directory, capture_output=True, text=True, timeout=12)
        if checked.returncode == 1 and not checked.stderr.startswith("verification failed"):
            raise AssertionError(checked.stderr)
        return checked.returncode, checked.stdout.strip()


class PublicExample(unittest.TestCase):
    def test_offline_fixture(self):
        fixture = json.loads((CONSUMER / "confirmed.json").read_text())
        key = contract()["sample_public_key"]
        self.assertEqual((0, "confirmed"), check_trace(key, fixture))
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "receipts.json"
            bundle.write_text(json.dumps(fixture["result"]["receipts"], separators=(",", ":")))
            verified = subprocess.run([EXE, "verify", key, bundle], cwd=directory, check=True,
                                      capture_output=True, text=True, timeout=12)
            self.assertEqual("verified confirmed request=9007199254740991", verified.stdout.strip())
        # The sample must fail with a different pin.
        self.assertEqual((1, ""), check_trace("01" * 32, fixture))
        fixture["result"]["receipts"]["outcome"] = None
        self.assertEqual((1, ""), check_trace(key, fixture))
        fixture["result"]["status"] = "uncertain"
        self.assertEqual((2, "uncertain"), check_trace(key, fixture))

    def test_independent_changes_fail(self):
        raw = (CONSUMER / "confirmed.json").read_text()
        key = contract()["sample_public_key"]
        for field, value in (
            ("operation.arguments.estimate_minutes", 31),
            ("proposal.request", 9007199254740991),
            ("result.request", "17"),
            ("result.receipts.commitment.payload.intent.caller", "jay"),
            ("result.receipts.commitment.payload.intent.deadline", 199),
            ("result.receipts.commitment.signature", [0] * 64),
            ("result.receipts.outcome.payload.commitment_signature", [0] * 64),
            ("result.receipts.outcome.payload.evidence.private", 1),
            ("result.receipts.outcome.payload.evidence.estimate_seconds", 31),
            ("result.receipts.outcome.signature", [0] * 64),
        ):
            with self.subTest(field=field):
                changed = json.loads(raw)
                obj = changed
                *prefix, leaf = field.split(".")
                for part in prefix:
                    obj = obj[part]
                obj[leaf] = value
                self.assertEqual((1, ""), check_trace(key, changed))
        changed = json.loads(raw)
        changed["preview"] = changed["preview"].replace("/kiwi/", "/lime/")
        self.assertEqual((1, ""), check_trace(key, changed))


class Remote(unittest.TestCase):
    def cli(self, *args, answer=""):
        return subprocess.run(args, input=answer, cwd=self.root, capture_output=True,
                              check=True, text=True, timeout=12).stdout.strip()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = self.cli(EXE, "init").split("=")[1]
        self.cli("openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:prime256v1", "-days", "1", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=IP:127.0.0.1", "-out", "cert.pem", "-keyout", "key.pem")
        self.context = ssl.create_default_context(cafile=str(self.root / "cert.pem"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.issuer = f"https://127.0.0.1:{self.port}"
        self.start()

    def start(self, dynamic=False, renewable=False, long_read=False, read_only=False, duration=None):
        self.server = subprocess.Popen([sys.executable, GATEWAY, "serve",
                                       "--issuer", self.issuer, "--callback", CALLBACK,
                                       *(["--dynamic-registration"] if dynamic else []),
                                       *(["--renewable"] if renewable else []),
                                       *(["--read-only-90d"] if long_read else []),
                                       *(["--read-only"] if read_only else []),
                                       *(["--duration", duration] if duration is not None else []),
                                       "--binary", EXE, "--cert", "cert.pem", "--key", "key.pem"],
                                      cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, self.server)
        self.assertTrue(select.select([self.server.stdout], [], [], 10)[0])
        self.assertIn("Serving", self.server.stdout.readline())

    def stop(self, server):
        if server.poll() is None:
            server.terminate()
        _, err = server.communicate(timeout=5)
        self.assertEqual(err, "")

    def http(self, path, body=None, headers=None, status=200):
        c = HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=12)
        try:
            c.request("POST" if body is not None else "GET", path, body=body, headers=headers or {})
            response = c.getresponse()
            data = response.read().decode()
            self.assertEqual(status, response.status, path.split("?")[0])
            return response.headers, data
        finally:
            c.close()

    def begin(self, scopes, **overrides):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = dict(response_type="code", client_id="caisson-pilot", redirect_uri=CALLBACK,
                      code_challenge=challenge, code_challenge_method="S256", state=secrets.token_urlsafe(),
                      resource=self.issuer + "/mcp", scope=scopes)
        params.update(overrides)
        return params, verifier

    def consent(self, scopes, decision="allow", duration="", **overrides):
        params, verifier = self.begin(scopes, **overrides)
        _, page = self.http("/authorize?" + urlencode(params))
        nonce = re.search('name="nonce" value="([^"]+)"', page)[1]
        pairing = self.cli(sys.executable, GATEWAY, "pair") if decision == "allow" else ""
        headers, _ = self.http("/authorize", urlencode(dict(nonce=nonce, pair=pairing, decision=decision, duration=duration)),
                               {**FORM, "Origin": self.issuer}, 303)
        self.assertTrue(headers["Location"].startswith(CALLBACK + "?"))
        fields = parse_qs(urlsplit(headers["Location"]).query)
        self.assertEqual([params["state"]], fields["state"])
        if decision == "deny":
            self.assertEqual(["access_denied"], fields["error"])
            self.assertNotIn("code", fields)
            return
        return dict(grant_type="authorization_code", client_id=params["client_id"], resource=params["resource"],
                    redirect_uri=CALLBACK, code=fields["code"][0], code_verifier=verifier)

    def login(self, scopes="project.read draft.write"):
        exchange = self.consent(scopes)
        token = json.loads(self.http("/token", urlencode(exchange), FORM)[1])["access_token"]
        self.http("/token", urlencode(exchange), FORM, 400)
        init = self.rpc(token, "initialize", {"protocolVersion": VERSION, "capabilities": {},
                                              "clientInfo": {"name": "fixture", "version": "1"}})
        self.assertEqual(VERSION, init["result"]["protocolVersion"])
        self.rpc(token, "notifications/initialized", status=202)
        return token

    def rpc(self, token, method, params=None, status=200, **headers):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not method.startswith("notifications/"):
            msg["id"] = 7
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "Authorization": "Bearer " + token, "MCP-Protocol-Version": VERSION, **headers}
        _, raw = self.http("/mcp", json.dumps(msg), h, status)
        return json.loads(raw) if raw else None

    def call(self, token, name, **args):
        return self.rpc(token, "tools/call", {"name": name, "arguments": args})

    def data(self, token, name, **args):
        result = self.call(token, name, **args)["result"]
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    def tools(self, token):
        return {tool["name"] for tool in self.rpc(token, "tools/list")["result"]["tools"]}

    def test_end_to_end(self):
        start = time.monotonic()
        challenge = self.http("/mcp", status=401)[0]["WWW-Authenticate"]
        metadata = re.search('resource_metadata="([^"]+)"', challenge)[1]
        resource = json.loads(self.http(urlsplit(metadata).path)[1])
        self.assertEqual(self.issuer + "/mcp", resource["resource"])
        self.assertEqual([self.issuer], resource["authorization_servers"])
        auth = json.loads(self.http("/.well-known/oauth-authorization-server")[1])
        self.assertEqual(["S256"], auth["code_challenge_methods_supported"])
        token = self.login()
        spec = contract()
        tools = self.rpc(token, "tools/list")["result"]["tools"]
        self.assertEqual({"project_status", "propose_effect", "commit_effect", "get_status",
                          "list_capabilities"}, set(spec["input_properties"]))
        self.assertCountEqual(spec["input_properties"], [tool["name"] for tool in tools])
        for tool in tools:
            props = spec["input_properties"][tool["name"]]
            schema = tool["inputSchema"]
            self.assertEqual({"type", "required", "properties", "additionalProperties"}, set(schema))
            self.assertIsInstance(schema["required"], list)
            self.assertCountEqual(props, schema["required"])
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual("object", schema["type"])
            # Python equates True with 1, but they are distinct JSON schema values.
            self.assertEqual(json.dumps(props, sort_keys=True),
                             json.dumps(schema["properties"], sort_keys=True))
        read = spec["read"]
        self.assertEqual({"project": "kiwi", "status": "green"}, spec["read_result"])
        self.assertEqual(spec["read_result"], self.data(token, read["name"], **read["arguments"]))
        print(f"Automated discovery to first authorized read: {time.monotonic()-start:.2f}s", flush=True)
        write = spec["write"]
        self.assertEqual(DRAFT, write["arguments"])
        proposal = self.data(token, write["name"], **write["arguments"])
        rid = proposal["request"]
        self.assertEqual("needs_approval", self.data(token, "get_status", request=rid)["status"])
        self.assertTrue(self.call(token, "commit_effect", request=rid)["result"]["isError"])
        preview = self.cli(EXE, "review", rid, answer="approve once\n")
        self.assertIn("estimate=30 minutes", preview)
        self.assertEqual("approved", self.data(token, "get_status", request=rid)["status"])
        result = self.data(token, "commit_effect", request=rid)
        self.assertEqual("confirmed", result["status"])
        self.assertEqual(result, self.data(token, "get_status", request=rid))
        self.assertEqual((0, "confirmed"), check_trace(self.key, {
            "operation": write, "proposal": proposal, "preview": preview.splitlines()[0], "result": result,
        }))
        evidence = result["receipts"]["outcome"]["payload"]["evidence"]
        self.assertEqual(1800, evidence["estimate_seconds"])
        bundle = self.root / "bundle"
        bundle.write_text(json.dumps(result["receipts"], separators=(",", ":")))
        self.assertIn("verified confirmed", self.cli(EXE, "verify", self.key, bundle))
        self.assertTrue(self.call(token, "commit_effect", request=rid)["result"]["isError"])
        self.assertEqual(1, len(list((self.root / "pilot-state").glob("draft-*"))))

    def test_compaction_preserves_terminal_commit_refusals(self):
        token = self.login("draft.write")
        denied = self.data(token, "propose_effect", **DRAFT)["request"]
        self.cli(EXE, "review", denied, answer="deny\n")
        failure = self.call(token, "commit_effect", request=denied)["result"]
        self.assertTrue(failure["isError"])
        self.assertEqual(contract()["controls"]["denied_commit"], failure["structuredContent"])
        done = self.data(token, "propose_effect", **DRAFT)["request"]
        self.cli(EXE, "review", done, answer="approve once\n")
        original = self.data(token, "commit_effect", request=done)
        self.assertEqual("archived=2", self.cli(EXE, "compact"))
        for rid, reason in ((denied, "denied"), (done, "consumed")):
            result = self.call(token, "commit_effect", request=rid)["result"]
            self.assertTrue(result["isError"])
            self.assertEqual(reason, result["structuredContent"]["status"])
        self.assertEqual(original, self.data(token, "get_status", request=done))
        self.assertEqual(1, len(list((self.root / "pilot-state").glob("draft-*"))))

    def test_scope_session_revocation(self):
        read = self.login("project.read")
        self.assertEqual({"project_status", "list_capabilities"}, self.tools(read))
        self.assertIn("error", self.call(read, "propose_effect", **DRAFT))
        writer, other = self.login(), self.login("draft.write")
        self.assertNotIn("project_status", self.tools(other))
        rid = self.data(writer, "propose_effect", **DRAFT)["request"]
        self.cli(EXE, "review", rid, answer="approve once\n")
        for name in ("get_status", "commit_effect"):
            self.assertTrue(self.call(other, name, request=rid)["result"]["isError"])
        self.cli(EXE, "grant", "revoke", "A")
        self.assertEqual(self.tools(read), self.tools(writer))
        revoked = contract()["controls"]["after_write_revocation"]
        self.assertCountEqual(revoked["tools"], self.tools(writer))
        self.assertEqual(revoked["commit_error"], self.call(writer, "commit_effect", request=rid)["error"]["code"])
        self.assertEqual("green", self.data(writer, "project_status", project="kiwi")["status"])
        self.assertFalse(list((self.root / "pilot-state").glob("draft-*")))
        self.server.terminate()
        self.server.wait(timeout=5)
        self.start()
        self.rpc(writer, "tools/list", status=401)
        self.assertEqual({"project_status", "list_capabilities"}, self.tools(self.login()))

    def test_transport_and_oauth_contract(self):
        self.consent("project.read", decision="deny")
        for changed in ({"redirect_uri": CALLBACK + "2"}, {"code_challenge_method": "plain"},
                        {"resource": self.issuer}, {"scope": "admin"}):
            params, _ = self.begin("project.read", **changed)
            self.http("/authorize?" + urlencode(params), status=400)
        exchange = self.consent("project.read")
        self.http("/token", urlencode(dict(exchange, code_verifier="z"*48)), FORM, 400)
        self.http("/token", urlencode(exchange), FORM, 400)
        token = self.login()
        self.http("/mcp", headers={"Authorization": "Bearer " + token}, status=405)
        self.rpc(token, "tools/list", status=403, Origin="https://different.example.com")
        self.rpc(token, "tools/list", status=400, **{"MCP-Protocol-Version": "wrong"})
        self.assertIn("error", self.call(token, "propose_effect", **DRAFT, caller="jay"))
        self.assertIn("error", self.call(token, "project_status", project="lime"))
        self.assertIn("error", self.call(token, "grant_revoke", grant="A"))

    def test_authority_loss_and_reconciliation(self):
        token = self.login()
        proposal = self.data(token, "propose_effect", **DRAFT)
        rid = proposal["request"]
        preview = self.cli(EXE, "review", rid, answer="approve once\n").splitlines()[0]
        trace = {"operation": {"name": "propose_effect", "arguments": DRAFT},
                 "proposal": proposal, "preview": preview}
        ledger = self.root / "pilot-state" / "authority.json"
        saved = ledger.with_suffix(".offline")
        ledger.rename(saved)
        self.assertIn("error", self.rpc(token, "tools/list"))
        controls = contract()["controls"]
        for name, args, expected in (("project_status", {"project": "kiwi"}, controls["offline_read"]),
                                     ("commit_effect", {"request": rid}, controls["offline_commit"])):
            failed = self.call(token, name, **args)["result"]
            self.assertTrue(failed["isError"])
            self.assertEqual(expected, failed["structuredContent"])
        self.assertFalse(list(ledger.parent.glob("draft-*")))
        saved.rename(ledger)
        # Simulate a lost upstream acknowledgment through the mock executor.
        self.cli(EXE, "commit", rid, "--lose-ack")
        pending = self.data(token, "get_status", request=rid)
        self.assertEqual("uncertain", pending["status"])
        self.assertIsNone(pending["receipts"]["outcome"])
        self.assertEqual((2, "uncertain"), check_trace(self.key, {**trace, "result": pending}))
        self.assertTrue(self.call(token, "commit_effect", request=rid)["result"]["isError"])
        self.cli(EXE, "reconcile", rid)
        final = self.data(token, "get_status", request=rid)
        self.assertEqual("confirmed", final["status"])
        self.assertEqual(pending["receipts"]["commitment"], final["receipts"]["commitment"])
        self.assertEqual((0, "confirmed"), check_trace(self.key, {**trace, "result": final}))
        self.assertEqual(1, len(list(ledger.parent.glob("draft-*"))))

    def test_owner_consent_and_token_resource(self):
        params, _ = self.begin("project.read")
        pairing = self.cli(sys.executable, GATEWAY, "pair")
        for code, status in (("x"*43, 400), (pairing, 303), (pairing, 400)):
            _, page = self.http("/authorize?" + urlencode(params))
            nonce = re.search('name="nonce" value="([^"]+)"', page)[1]
            self.http("/authorize", urlencode(dict(nonce=nonce, pair=code, decision="allow")),
                      {**FORM, "Origin": self.issuer}, status)
        exchange = self.consent("project.read")
        self.http("/token", urlencode(dict(exchange, resource=self.issuer)), FORM, 400)
        self.http("/token", urlencode(dict(exchange, redirect_uri=CALLBACK + "/other")), FORM, 400)
        challenge, _ = self.http("/mcp", "{}", {"Content-Type": "application/json"}, 401)
        self.assertIn("resource_metadata", challenge["WWW-Authenticate"])

    def test_rotation_and_stateless_consent(self):
        from gateway_auth import OAuth
        auth = OAuth(self.issuer, CALLBACK)
        params, _ = self.begin("project.read")
        for _ in range(300):
            self.assertIn("Connect", auth.begin(params))
        self.assertFalse(auth.codes or auth.tokens)
        old = self.cli(sys.executable, GATEWAY, "pair")
        current = self.cli(sys.executable, GATEWAY, "pair")
        _, page = self.http("/authorize?" + urlencode(params))
        nonce = re.search('name="nonce" value="([^"]+)"', page)[1]
        for form, code, status in ((nonce, old, 400), ("invalid", current, 400), (nonce, current, 303)):
            self.http("/authorize", urlencode(dict(nonce=form, pair=code, decision="allow")),
                      {**FORM, "Origin": self.issuer}, status)

    def test_status_tracks_returned_receipts_during_reconciliation(self):
        from gateway_tools import Tools
        from gateway_auth import Login
        from unittest.mock import Mock
        tools = Tools(EXE)
        tools.cli = Mock(side_effect=["uncertain request=42", '{"outcome":{"signature":[]}}'])
        data = tools.call(Login(frozenset({"draft.write"}), {"42"}), {}, "get_status", {"request":"42"})
        self.assertEqual("confirmed", data["status"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
