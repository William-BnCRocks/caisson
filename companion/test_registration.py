"""Pairing durability and opt-in OAuth registration, with mock HTTPS callbacks."""
import base64
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import gateway_auth as auth
import test_gateway as gateway

JSON = {"Content-Type": "application/json"}
CALLBACK = gateway.CALLBACK


class Pairing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "pairing"
        location = patch.object(auth, "PAIR", self.path)
        location.start()
        self.addCleanup(location.stop)

    def issue(self):
        with patch("builtins.print") as printed:
            auth.pair()
            return printed.call_args.args[0]

    def test_durable_order_and_rotation(self):
        old = self.issue()
        events = []
        sync = os.fsync

        def observe(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                events.append("published" if self.path.exists() else "unlinked")
            else:
                self.assertEqual(os.fstat(fd).st_size, 32)
                self.assertEqual(self.path.read_bytes(), auth.digest(old))
                events.append("staged")
            sync(fd)

        with patch.object(os, "fsync", side_effect=observe):
            current = self.issue()
            self.assertEqual(events, ["staged", "published"])
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(auth.Invalid):
                auth.consume_pair(old)
            auth.consume_pair(current)
            self.assertEqual(events, ["staged", "published", "unlinked"])
            with self.assertRaises(auth.Invalid):
                auth.consume_pair(current)

    def test_rotation_sync_errors_never_print(self):
        old = self.issue()
        for failures in ([OSError()], [None, OSError()]):
            with patch.object(os, "fsync", side_effect=failures), patch("builtins.print") as printed:
                with self.assertRaises(OSError):
                    auth.pair()
                printed.assert_not_called()
            self.assertFalse(list(self.path.parent.glob("pairing-*")))
            if len(failures) == 1:
                self.assertEqual(self.path.read_bytes(), auth.digest(old))

    def test_expiry_and_failed_consumption_never_issue_authorization(self):
        code = self.issue()
        os.utime(self.path, (time.time() - 601,) * 2)
        with self.assertRaises(auth.Invalid):
            auth.consume_pair(code)
        issuer = "https://gateway.example"
        oauth = auth.OAuth(issuer, CALLBACK)
        page = oauth.begin(dict(response_type="code", client_id=auth.CLIENT, redirect_uri=CALLBACK,
                                resource=issuer + "/mcp", state="state", code_challenge="a"*43,
                                code_challenge_method="S256"))
        nonce = page.split('name="nonce" value="')[1].split('"')[0]
        code = self.issue()
        with patch.object(os, "fsync", side_effect=OSError()), self.assertRaises(OSError):
            oauth.consent(dict(nonce=nonce, pair=code, decision="allow"))
        self.assertFalse(oauth.codes or oauth.tokens)
        self.assertFalse(self.path.exists())


class Registration(unittest.TestCase):
    def setUp(self):
        self.client = gateway.Remote("test_end_to_end")
        self.addCleanup(self.client.doCleanups)
        self.client.setUp()
        self.http = self.client.http
        self.issuer = self.client.issuer
        self.assertNotIn("registration_endpoint", self.metadata())
        self.http("/register", "{}", JSON, 404)
        self.restart()

    def restart(self):
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        self.client.start(dynamic=True)

    def metadata(self):
        return json.loads(self.http("/.well-known/oauth-authorization-server")[1])

    def register(self, **overrides):
        data = dict(redirect_uris=[CALLBACK], client_name="Connector", **overrides)
        headers, raw = self.http("/register", json.dumps(data), JSON, 201)
        self.assertEqual("no-store", headers["Cache-Control"])
        return json.loads(raw)

    def test_discovery_read_write_and_restart(self):
        self.assertEqual(self.issuer + "/register", self.metadata()["registration_endpoint"])
        reg = self.register(token_endpoint_auth_method="none", grant_types=["authorization_code", "refresh_token"])
        self.assertNotIn("client_secret", reg)
        self.assertEqual(reg["grant_types"], ["authorization_code"])
        self.assertEqual(reg["redirect_uris"], [CALLBACK])
        self.restart()
        form = self.client.consent("project.read draft.write", client_id=reg["client_id"])
        token = json.loads(self.http("/token", urlencode(form), gateway.FORM)[1])["access_token"]
        self.http("/token", urlencode(form), gateway.FORM, 400)
        self.client.rpc(token, "initialize", {"protocolVersion": gateway.VERSION})
        self.client.rpc(token, "notifications/initialized", status=202)
        self.assertEqual(self.client.data(token, "project_status", project="kiwi")["status"], "green")
        rid = self.client.data(token, "propose_effect", **gateway.DRAFT)["request"]
        self.assertEqual("needs_approval", self.client.data(token, "get_status", request=rid)["status"])
        self.client.cli(gateway.EXE, "review", rid, answer="approve once\n")
        self.assertEqual("confirmed", self.client.data(token, "commit_effect", request=rid)["status"])
        self.client.cli(gateway.EXE, "grant", "revoke", "A")
        self.assertEqual(self.client.tools(token), {"list_capabilities", "project_status"})

    def test_secret_auth_methods(self):
        for method in ("client_secret_basic", "client_secret_post"):
            reg = self.register(**({} if method == "client_secret_basic" else {"token_endpoint_auth_method": method}))
            self.assertEqual(method, reg["token_endpoint_auth_method"])
            client_id, secret = reg["client_id"], reg["client_secret"]
            form = self.client.consent("project.read", client_id=client_id)
            headers = gateway.FORM.copy()
            self.http("/token", urlencode(form), headers, 400)
            if method == "client_secret_basic":
                form.pop("client_id")
                value = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
                headers["Authorization"] = "Basic " + value
            else:
                form["client_secret"] = secret
            token = json.loads(self.http("/token", urlencode(form), headers)[1])["access_token"]
            self.assertNotIn("commit_effect", self.client.tools(token))

    def test_routing_scope_and_client_binding(self):
        a, b = (self.register(token_endpoint_auth_method="none", scope="project.read")["client_id"]
                for _ in range(2))
        self.assertNotEqual(a, b)
        for changes in (dict(client_id=a, scope="draft.write"), dict(client_id=a + "x"),
                        dict(client_id=a, redirect_uri=CALLBACK + "/other")):
            params, _ = self.client.begin("project.read", **changes)
            self.http("/authorize?" + urlencode(params), status=400)
        for other in (b, auth.CLIENT):
            form = self.client.consent("project.read", client_id=a)
            self.http("/token", urlencode(dict(form, client_id=other)), gateway.FORM, 400)
            token = json.loads(self.http("/token", urlencode(form), gateway.FORM)[1])["access_token"]
            self.assertIn("project_status", self.client.tools(token))
            self.http("/token", urlencode(form), gateway.FORM, 400)
        for uri in ("https://other.example/callback", CALLBACK + "?other", CALLBACK + "#fragment"):
            _, raw = self.http("/register", json.dumps({"redirect_uris": [uri]}), JSON, 400)
            self.assertEqual(json.loads(raw)["error"], "invalid_redirect_uri")
        for bad in ({"scope": "admin"}, {"grant_types": ["password"]},
                    {"response_types": ["token"]}, {"token_endpoint_auth_method": "other"}):
            _, raw = self.http("/register", json.dumps(dict(redirect_uris=[CALLBACK], **bad)), JSON, 400)
            self.assertEqual(json.loads(raw)["error"], "invalid_client_metadata")

    def test_registration_key_rotation_invalidates_the_previous_id(self):
        client_id = self.register(token_endpoint_auth_method="none")["client_id"]
        key = self.client.root / "pilot-state" / "registration.key"
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        key.unlink()
        self.client.start(dynamic=True)
        params, _ = self.client.begin("project.read", client_id=client_id)
        self.http("/authorize?" + urlencode(params), status=400)
        self.assertEqual("green", self.client.data(self.client.login(), "project_status", project="kiwi")["status"])


if __name__ == "__main__":
    gateway.EXE = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
