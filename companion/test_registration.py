"""Pairing durability and opt-in OAuth registration, with mock HTTPS callbacks."""
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import urlencode

import gateway_auth as auth
import test_gateway as gateway

JSON = {"Content-Type": "application/json"}
CALLBACK = gateway.CALLBACK


class Pairing(unittest.TestCase):
    def test_post_replace_sync_failure_cannot_be_masked_by_cleanup(self):
        with patch.object(auth, "sync_parent", side_effect=OSError), \
                patch.object(Path, "unlink", side_effect=OSError) as cleanup:
            with self.assertRaises(auth.PublicationUncertain):
                auth.publish(self.path, b"visible")
        cleanup.assert_not_called()
        self.assertEqual(self.path.read_bytes(), b"visible")

    def test_owner_can_still_revoke_on_full_storage(self):
        sid = "2" * 32
        path = auth.session_path(sid)
        path.write_bytes(b"{}")
        with patch.object(auth, "publish", side_effect=OSError):
            self.assertTrue(auth.revoke_session(sid))
        self.assertFalse(path.exists())

    def test_revoke_retries_directory_sync_after_visible_unlink(self):
        sid = "1" * 32
        path = auth.session_path(sid)
        path.write_bytes(b"{}")
        with patch.object(auth, "sync_parent", side_effect=[None, OSError, None, None]) as sync:
            with self.assertRaises(OSError):
                auth.revoke_session(sid)
            self.assertFalse(path.exists())
            self.assertTrue(auth.fenced(sid))
            self.assertTrue(auth.revoke_session(sid))
            self.assertEqual(sync.call_count, 4)
        self.assertFalse(auth.fenced(sid))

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
        issuer = "https://gateway.example.com"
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

    def restart(self, renewable=False):
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        self.client.start(dynamic=True, renewable=renewable)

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
        for uri in ("https://other.example.com/callback", CALLBACK + "?other", CALLBACK + "#fragment"):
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

    def renewable_login(self, method="none", scopes="project.read"):
        grants = ["authorization_code", "refresh_token"]
        reg = self.register(token_endpoint_auth_method=method, grant_types=grants)
        self.assertEqual(grants, reg["grant_types"])
        client = reg["client_id"]
        form = self.client.consent(scopes, client_id=client)
        data = dict(grant_type="refresh_token", client_id=client)
        headers = gateway.FORM.copy()
        if method == "client_secret_post":
            data["client_secret"] = form["client_secret"] = reg["client_secret"]
        if method == "client_secret_basic":
            secret = reg["client_secret"]
            headers["Authorization"] = "Basic " + base64.b64encode(f"{client}:{secret}".encode()).decode()
            del form["client_id"], data["client_id"]
        tokens = json.loads(self.http("/token", urlencode(form), headers)[1])
        self.assertEqual(tokens["expires_in"], 900)
        data["refresh_token"] = tokens["refresh_token"]
        return tokens, data, headers

    def sessions(self):
        return json.loads(self.client.cli(sys.executable, gateway.GATEWAY, "sessions"))

    def test_renewal_and_owner_revocation(self):
        self.restart(renewable=True)
        self.assertIn("refresh_token", self.metadata()["grant_types_supported"])
        plain = self.register(token_endpoint_auth_method="none")
        self.assertEqual(["authorization_code"], plain["grant_types"])
        form = self.client.consent("project.read", client_id=plain["client_id"])
        self.assertNotIn("refresh_token", json.loads(self.http("/token", urlencode(form), gateway.FORM)[1]))
        first, data, headers = self.renewable_login()
        other, second, _ = self.renewable_login()
        sid = first["access_token"].split(".")[1]
        self.restart(renewable=True)
        for changes in (dict(client_id=second["client_id"]), dict(scope="draft.write"),
                        dict(resource=self.issuer + "/other"), dict(redirect_uri=CALLBACK + "/other")):
            self.http("/token", urlencode(dict(data, **changes)), headers, 400)
        self.assertIn("project_status", self.client.tools(first["access_token"]))
        fresh = json.loads(self.http("/token", urlencode(data), headers)[1])
        self.assertNotEqual(first["refresh_token"], fresh["refresh_token"])
        self.client.rpc(first["access_token"], "ping", status=401)
        self.assertEqual("green", self.client.data(fresh["access_token"], "project_status", project="kiwi")["status"])
        row = next(item for item in self.sessions() if item["id"] == sid)
        self.assertEqual((row["generation"], row["read_generation"]), (1, 1))
        self.assertGreaterEqual(row["last_read"], row["refreshed"])
        for key in ("access_token", "refresh_token"):
            self.assertNotIn(fresh[key], (self.client.root / "pilot-state" / f"session-{sid}.json").read_text())
        self.client.cli(sys.executable, gateway.GATEWAY, "revoke", sid)
        for missing in (sid, "0" * 32, "../pairing"):
            with self.assertRaises(subprocess.CalledProcessError) as failed:
                self.client.cli(sys.executable, gateway.GATEWAY, "revoke", missing)
            self.assertIn("No active session with that ID", failed.exception.stderr)
        self.client.rpc(fresh["access_token"], "ping", status=401)
        self.restart(renewable=True)
        self.http("/token", urlencode(dict(data, refresh_token=fresh["refresh_token"])), headers, 400)
        self.assertIn("project_status", self.client.tools(other["access_token"]))

    def test_renewal_binding_and_replay(self):
        self.restart(renewable=True)
        for method in ("client_secret_basic", "client_secret_post"):
            first, data, headers = self.renewable_login(method, "project.read draft.write")
            missing = data.copy()
            missing.pop("client_secret", None)
            self.http("/token", urlencode(missing), gateway.FORM, 400)
            fresh = json.loads(self.http("/token", urlencode(dict(data, scope="project.read")), headers)[1])
            self.assertNotIn("commit_effect", self.client.tools(fresh["access_token"]))
            again = dict(data, refresh_token=fresh["refresh_token"])
            for scope in ("draft.write", "", " "):
                _, raw = self.http("/token", urlencode(dict(again, scope=scope)), headers, 400)
                self.assertEqual(json.loads(raw), {"error": "invalid_scope"})
            newest = json.loads(self.http("/token", urlencode(again), headers)[1])
            self.restart(renewable=True)
            self.http("/token", urlencode(data), headers, 400)
            self.client.rpc(newest["access_token"], "ping", status=401)
            self.http("/token", urlencode(again), headers, 400)

    def test_expiry_and_simultaneous_renewal(self):
        self.restart(renewable=True)
        first, data, headers = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            created = auth.list_sessions()[0]["created"]
            pending = server.login("Bearer " + first["access_token"])
            with patch.object(auth.time, "time", return_value=created + 900):
                self.assertIsNone(server.login("Bearer " + first["access_token"]))
                fresh = server.exchange(data)
                self.assertIsNotNone(server.login("Bearer " + fresh["access_token"]))
                auth.record_read(pending)
                row = auth.list_sessions()[0]
                self.assertEqual((row["read_generation"], row["generation"]), (0, 1))
                self.assertEqual(row["last_read"], created + 900)
            data["refresh_token"] = fresh["refresh_token"]
            with patch.object(auth.time, "time", return_value=created + auth.SESSION_TTL):
                with self.assertRaises(auth.Invalid):
                    server.exchange(data)
            def attempt(_):
                try:
                    return server.exchange(data)
                except auth.Invalid:
                    return None
            with patch.object(auth.time, "time", return_value=created + 901), ThreadPoolExecutor(2) as pool:
                results = list(pool.map(attempt, range(2)))
            self.assertEqual(1, sum(bool(r) for r in results))
            auth.record_read(pending)
            self.assertEqual([], self.sessions())

    def test_session_key_retirement_reclaims_capacity(self):
        self.restart(renewable=True)
        old, data, headers = self.renewable_login()
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        root = self.client.root / "pilot-state"
        path = next(root.glob("session-*.json"))
        for i in range(auth.SESSION_LIMIT - 1):
            (root / f"session-{i:032x}.json").write_bytes(path.read_bytes())
        (root / "registration.key").unlink()
        self.client.start(dynamic=True, renewable=True)
        self.assertEqual([], self.sessions())
        self.client.rpc(old["access_token"], "ping", status=401)
        self.http("/token", urlencode(data), headers, 400)
        self.renewable_login()
        self.assertEqual(1, len(self.sessions()))

    def test_crash_with_failed_cleanup_is_isolated(self):
        self.restart(renewable=True)
        _, data, _ = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            fresh = server.exchange(data)
            sid = fresh["access_token"].split(".")[1]
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(auth, "remove_session", side_effect=OSError):
                        server.exchange(data)
                except auth.PublicationUncertain:
                    os._exit(0)
                finally:
                    os._exit(1)
            self.assertEqual(os.waitpid(pid, 0)[1], 0)
            self.assertTrue(auth.fenced(sid))
            self.assertTrue(auth.session_path(sid).exists())
            with patch.object(auth, "remove_session", side_effect=OSError):
                other = auth.OAuth(self.issuer, CALLBACK, True, True)
                self.assertIsNone(other.login("Bearer " + fresh["access_token"]))
                with self.assertRaises(auth.Invalid):
                    other.exchange(dict(data, refresh_token=fresh["refresh_token"]))
                tokens = other.renewal.create(data["client_id"], {"project.read"})
                self.assertIsNotNone(other.login("Bearer " + tokens["access_token"]))
                self.assertEqual(len(auth.list_sessions()), 1)
            auth.OAuth(self.issuer, CALLBACK, True, True)
            self.assertFalse(auth.session_path(sid).exists())
            self.assertFalse(auth.fenced(sid))

    def test_switch_back_cannot_revive_unremovable_session(self):
        self.restart(renewable=True)
        first, data, _ = self.renewable_login()
        sid = first["access_token"].split(".")[1]
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            with patch.object(auth, "remove_session", side_effect=OSError):
                old = auth.OAuth(self.issuer, CALLBACK, True, True)
                auth.OAuth(self.issuer, CALLBACK, True, True, True)
                self.assertEqual([], auth.list_sessions())
                self.assertIsNone(old.login("Bearer " + first["access_token"]))
                with self.assertRaises(auth.Invalid):
                    old.renewal.create(data["client_id"], {"project.read"})
                server = auth.OAuth(self.issuer, CALLBACK, True, True)
                self.assertTrue(auth.session_path(sid).exists())
                self.assertIsNone(server.login("Bearer " + first["access_token"]))
                with self.assertRaises(auth.Invalid):
                    server.exchange(data)
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            self.assertFalse(auth.session_path(sid).exists())

    def test_disabling_renewal_retires_read_consent_across_restarts(self):
        for dynamic in (True, False):
            self.client.server.terminate()
            self.client.server.wait(timeout=5)
            self.client.start(dynamic=True, renewable=True, long_read=True)
            first, data, headers = self.renewable_login()
            self.client.server.terminate()
            self.client.server.wait(timeout=5)
            self.client.start(dynamic=dynamic)
            self.assertEqual([], self.sessions())
            self.client.server.terminate()
            self.client.server.wait(timeout=5)
            self.client.start(dynamic=True, renewable=True, long_read=True)
            self.client.rpc(first["access_token"], "ping", status=401)
            self.http("/token", urlencode(data), headers, 400)

    def test_read_only_profile_https(self):
        self.restart(renewable=True)
        prior, _, _ = self.renewable_login()
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        self.client.cli(gateway.EXE, "grant", "extend-read-90d", "B")
        self.client.start(dynamic=True, renewable=True, long_read=True)
        self.assertEqual(["project.read"], self.metadata()["scopes_supported"])
        self.client.rpc(prior["access_token"], "ping", status=401)
        first, data, headers = self.renewable_login()
        row, = self.sessions()
        self.assertEqual(90 * 86400, row["expires"] - row["created"])
        self.assertEqual({"project_status", "list_capabilities"}, self.client.tools(first["access_token"]))
        self.http("/token", urlencode(dict(data, scope="draft.write")), headers, 400)
        fresh = json.loads(self.http("/token", urlencode(data), headers)[1])
        self.assertEqual("green", self.client.data(fresh["access_token"], "project_status", project="kiwi")["status"])
        self.client.cli(gateway.EXE, "grant", "revoke", "B")
        self.assertEqual({"list_capabilities"}, self.client.tools(fresh["access_token"]))

    def start_read(self, duration=None):
        self.client.server.terminate()
        self.client.server.wait(timeout=5)
        self.client.start(dynamic=True, renewable=True, read_only=True, duration=duration)

    def test_read_consent_until_revocation_and_per_login_deadlines(self):
        self.client.cli(gateway.EXE, "grant", "until-revoked", "B")
        self.start_read()
        first, data, headers = self.renewable_login()
        old, = self.sessions()
        self.assertIsNone(old["expires"])
        self.assertEqual(old["access_expires"] - old["created"], 900)
        self.assertEqual(old["scopes"], ["project.read"])
        client = data["client_id"]
        params, _ = self.client.begin("project.read", client_id=client)
        page = self.http("/authorize?" + urlencode(params))[1]
        self.assertIn("until revoked", page)
        self.assertIn('name="duration"', page)
        for label, seconds in (("6h", 21600), ("24h", 86400), ("30d", 2592000), ("90d", 7776000), ("17m", 1020)):
            start = int(time.time())
            form = self.client.consent("project.read", client_id=client, duration=label)
            token = json.loads(self.http("/token", urlencode(form), headers)[1])
            sid = token["access_token"].split(".")[1]
            row = next(r for r in self.sessions() if r["id"] == sid)
            self.assertLessEqual(start + seconds, row["expires"])
            self.assertLessEqual(row["expires"], row["created"] + seconds)
        self.start_read()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            with patch.object(auth.time, "time", return_value=old["created"] + 3650 * 86400):
                remote = auth.OAuth(self.issuer, CALLBACK, True, True, auth.ReadPolicy())
                self.assertIsNone(remote.login("Bearer " + first["access_token"]))
                fresh = remote.exchange(data)
                self.assertEqual(fresh["expires_in"], 900)
                self.assertIsNotNone(remote.login("Bearer " + fresh["access_token"]))
                self.assertFalse(remote.associations)
                remaining, = auth.list_sessions()
                self.assertIsNone(remaining["expires"])
                self.assertTrue(auth.revoke_session(old["id"]))
                self.assertIsNone(remote.login("Bearer " + fresh["access_token"]))
                with self.assertRaises(auth.Invalid):
                    remote.exchange(dict(data, refresh_token=fresh["refresh_token"]))

    def test_access_only_clients_obey_short_listener_limit(self):
        self.client.cli(gateway.EXE, "grant", "until-revoked", "B")
        self.start_read("2m")
        plain = self.register(token_endpoint_auth_method="none")
        for client in (auth.CLIENT, plain["client_id"]):
            params, _ = self.client.begin("project.read", client_id=client)
            self.assertIn("Access lasts 2 minutes.", self.http("/authorize?" + urlencode(params))[1])
            form = self.client.consent("project.read", client_id=client)
            tokens = json.loads(self.http("/token", urlencode(form), gateway.FORM)[1])
            self.assertEqual(tokens["expires_in"], 120)
            self.assertNotIn("refresh_token", tokens)

    def test_damaged_session_does_not_block_restart_or_admission(self):
        self.client.cli(gateway.EXE, "grant", "until-revoked", "B")
        self.start_read("6h")
        first, _, _ = self.renewable_login()
        good, _, _ = self.renewable_login()
        sid = first["access_token"].split(".")[1]
        path = self.client.root / "pilot-state" / f"session-{sid}.json"
        original = json.loads(path.read_bytes())
        for key, invalid in (("created", None), ("scopes", [{}]), ("expires", None), ("access", 9)):
            path.write_text(json.dumps(dict(original, **{key: invalid})))
            self.start_read("6h")
            self.client.rpc(first["access_token"], "ping", status=503)
            self.assertIn("project_status", self.client.tools(good["access_token"]))
            self.assertIn(dict(id=sid, unavailable=True), self.sessions())
        self.renewable_login()
        self.assertEqual(len(self.sessions()), 3)
        self.client.cli(sys.executable, gateway.GATEWAY, "revoke", sid)
        self.assertEqual(len(self.sessions()), 2)

    def test_read_duration_cap_and_malformed_inputs(self):
        self.client.cli(gateway.EXE, "grant", "until-revoked", "B")
        self.start_read("6h")
        first, data, _ = self.renewable_login()
        row, = self.sessions()
        self.assertEqual(row["expires"] - row["created"], 21600)
        params, _ = self.client.begin("project.read", client_id=data["client_id"])
        page = self.http("/authorize?" + urlencode(params))[1]
        self.assertIn("6 hours", page)
        nonce = page.split('name="nonce" value="')[1].split('"')[0]
        pair = self.client.cli(sys.executable, gateway.GATEWAY, "pair")
        for bad in ("0h", "-3h", "2", "1.2d", "1w", "7h", "until-revoked", "1" * 25 + "s"):
            form = dict(nonce=nonce, pair=pair, decision="allow", duration=bad)
            self.http("/authorize", urlencode(form), {**gateway.FORM, "Origin": self.issuer}, 400)
        self.http("/authorize", urlencode(dict(form, duration="2h")), {**gateway.FORM, "Origin": self.issuer}, 303)
        self.start_read()
        self.client.rpc(first["access_token"], "ping", status=401)
        self.assertEqual([], self.sessions())

    def test_shorter_consent_is_absolute_and_does_not_change_other_logins(self):
        self.client.cli(gateway.EXE, "grant", "until-revoked", "B")
        self.start_read()
        first, data, headers = self.renewable_login()
        client = data["client_id"]
        form = self.client.consent("project.read", client_id=client, duration="6h")
        token = json.loads(self.http("/token", urlencode(form), headers)[1])
        self.start_read()
        limited, = [r for r in self.sessions() if r["expires"] is not None]
        refresh = dict(data, refresh_token=token["refresh_token"])
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True, auth.ReadPolicy())
            with patch.object(auth.time, "time", return_value=limited["expires"] - 1):
                last = server.exchange(refresh)
                self.assertEqual(last["expires_in"], 1)
            with patch.object(auth.time, "time", return_value=limited["expires"]):
                self.assertIsNone(server.login("Bearer " + last["access_token"]))
                with self.assertRaises(auth.Invalid):
                    server.exchange(dict(refresh, refresh_token=last["refresh_token"]))
                self.assertEqual(server.exchange(data)["expires_in"], 900)
                other, = auth.list_sessions()
                self.assertEqual(other["id"], first["access_token"].split(".")[1])
                self.assertIsNone(other["expires"])

    def test_long_read_is_explicit_and_bounded(self):
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True, True)
            self.assertEqual(server.metadata()["scopes_supported"], ("project.read",))
            self.assertEqual(server.resource_metadata()["scopes_supported"], ("project.read",))
            reg = server.registration.register(dict(redirect_uris=[CALLBACK], token_endpoint_auth_method="none",
                                                    grant_types=["authorization_code", "refresh_token"]))
            client = reg["client_id"]
            params, _ = self.client.begin("project.read", client_id=client)
            self.assertIn("90 days", server.begin(params))
            with self.assertRaises(auth.Invalid):
                server.begin(dict(params, scope="draft.write"))
            with self.assertRaises(auth.Invalid):
                server.renewal.create(client, {"draft.write"})
            first = server.renewal.create(client, {"project.read"})
            row, = auth.list_sessions()
            self.assertEqual(row["expires"] - row["created"], 90 * 86400)
            form = dict(grant_type="refresh_token", client_id=client, refresh_token=first["refresh_token"])
            for timestamp, lifetime in ((row["created"] + 86401, 900), (row["expires"] - 1, 1)):
                with patch.object(auth.time, "time", return_value=timestamp):
                    server = auth.OAuth(self.issuer, CALLBACK, True, True, True)
                    result = server.exchange(form)
                    self.assertEqual(result["expires_in"], lifetime)
                    form["refresh_token"] = result["refresh_token"]
            with patch.object(auth.time, "time", return_value=row["expires"]):
                with self.assertRaises(auth.Invalid):
                    server.exchange(form)
                self.assertIsNone(server.login("Bearer " + result["access_token"]))
            auth.OAuth(self.issuer, CALLBACK, True, True)
            self.assertEqual([], auth.list_sessions())

    def test_rotation_publication_outcomes(self):
        self.restart(renewable=True)
        first, data, _ = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            with patch.object(auth.os, "fsync", side_effect=OSError):
                with self.assertRaises(OSError) as error:
                    server.exchange(data)
                self.assertNotIsInstance(error.exception, auth.PublicationUncertain)
            self.assertEqual(0, auth.list_sessions()[0]["generation"])
            self.assertIsNotNone(server.login("Bearer " + first["access_token"]))
            with patch.object(auth, "sync_parent", side_effect=[None, OSError, None, None]):
                with self.assertRaises(auth.PublicationUncertain):
                    server.exchange(data)
            self.assertEqual([], auth.list_sessions())
            self.assertIsNone(server.login("Bearer " + first["access_token"]))

    def test_replay_quarantine_and_durable_removal(self):
        self.restart(renewable=True)
        _, data, _ = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            fresh = server.exchange(data)
            bearer = "Bearer " + fresh["access_token"]
            with patch.object(auth, "remove_session", side_effect=OSError):
                with self.assertRaises(auth.PublicationUncertain):
                    server.exchange(data)
                with self.assertRaises(auth.PublicationUncertain):
                    server.login(bearer)
            self.assertIsNone(server.login(bearer))
            self.assertEqual([], auth.list_sessions())
            self.assertIsNone(auth.OAuth(self.issuer, CALLBACK, True, True).login(bearer))

    def test_consumed_code_on_initial_storage_failure(self):
        self.restart(renewable=True)
        _, data, _ = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            verifier = "v" * 43
            challenge = base64.urlsafe_b64encode(auth.digest(verifier)).decode().rstrip("=")
            client = data["client_id"]
            form = dict(grant_type="authorization_code", code="example", client_id=client,
                        resource=server.resource, redirect_uri=CALLBACK, code_verifier=verifier)
            for failure, error in (("publish", auth.Invalid), ("sync_parent", auth.PublicationUncertain)):
                server.codes[auth.digest("example")] = (time.monotonic() + 60, client, challenge, {"project.read"}, None)
                with patch.object(auth, failure, side_effect=OSError), self.assertRaises(error):
                    server.exchange(form)
                self.assertEqual(1, len(auth.list_sessions()))
                with self.assertRaises(auth.Invalid):
                    server.exchange(form)

    def test_callback_change_and_marker_failure(self):
        self.restart(renewable=True)
        old, _, _ = self.renewable_login()
        with patch.object(auth, "PAIR", self.client.root / "pilot-state/pairing"):
            server = auth.OAuth(self.issuer, CALLBACK, True, True)
            login = server.login("Bearer " + old["access_token"])
            with patch.object(auth, "save_session", side_effect=OSError):
                auth.record_read(login)
            self.assertIsNone(auth.list_sessions()[0]["last_read"])
            auth.OAuth(self.issuer, CALLBACK + "/new", True, True)
            self.assertEqual([], auth.list_sessions())


if __name__ == "__main__":
    gateway.EXE = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
