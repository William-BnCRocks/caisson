"""Single-owner authorization-code pilot with optional dynamic registration."""
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import fcntl
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import re
import secrets
from threading import Lock
import time
from urllib.parse import parse_qsl, urlencode

from gateway_registration import Registration

CLIENT = "caisson-pilot"
SCOPES = ("project.read", "draft.write")
PAIR = Path("pilot-state/pairing")
TTL = 900
SESSION_TTL = 86400
SESSION_LIMIT = 128


class Invalid(Exception):
    pass


class InvalidScope(Invalid):
    pass


class PublicationUncertain(OSError):
    """The replacement is visible but its directory sync failed."""


def require(condition):
    if not condition:
        raise Invalid()


def fields(raw):
    pairs = parse_qsl(raw, strict_parsing=True, keep_blank_values=True, max_num_fields=16)
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def digest(value):
    return hashlib.sha256(value.encode()).digest()


@contextmanager
def pairing_lock():
    # Rotation and consumption run in separate processes. Keep a stable lock
    # inode distinct from the replaceable pairing record.
    with PAIR.with_name("pairing.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def sync_parent(path):
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data):
    """Called under pairing_lock. Only acknowledge a durable replacement."""
    tmp = path.with_name(path.name + "-" + secrets.token_hex(16))
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
        try:
            sync_parent(path)
        except OSError as exc:
            raise PublicationUncertain() from exc
    finally:
        tmp.unlink(missing_ok=True)


def registration_key():
    path = PAIR.with_name("registration.key")
    with pairing_lock():
        if not path.exists():
            publish(path, secrets.token_bytes(32))
        else:
            # Also finish an interrupted initial publication before use.
            sync_parent(path)
        key = path.read_bytes()
        if len(key) != 32:
            raise OSError("Invalid registration key")
        return key


def pair():
    """Only the local owner can create a pairing code. Replace any older code."""
    code = secrets.token_urlsafe(32)
    with pairing_lock():
        publish(PAIR, digest(code))
        print(code, flush=True)


def consume_pair(code):
    require(re.fullmatch(r"[\w-]{43}", code, re.ASCII))
    try:
        with pairing_lock(), PAIR.open("rb") as f:
            require(0 <= time.time() - os.fstat(f.fileno()).st_mtime < 600)
            require(secrets.compare_digest(f.read(), digest(code)))
            PAIR.unlink()
            sync_parent(PAIR)
    except FileNotFoundError:
        raise Invalid() from None


@dataclass
class Login:
    scopes: frozenset
    requests: set = field(default_factory=set)
    session: str = ""
    generation: int = 0


@contextmanager
def sessions(write=False):
    """Serialize server and owner CLI operations. Publish before returning tokens."""
    path = PAIR.with_name("sessions.json")
    with pairing_lock():
        try:
            records = json.loads(path.read_bytes())
        except FileNotFoundError:
            records = {}
        except ValueError as exc:
            raise OSError("Invalid session store") from exc
        if not isinstance(records, dict) or len(records) > SESSION_LIMIT:
            raise OSError("Invalid session store")
        now = int(time.time())
        try:
            live = {sid: r for sid, r in records.items() if now < r["expires"]}
        except (KeyError, TypeError) as exc:
            raise OSError("Invalid session record") from exc
        yield live, now
        if write:
            publish(path, json.dumps(live, separators=(",", ":")).encode())


def list_sessions():
    with sessions() as (records, _):
        public = ("created", "expires", "generation", "refreshed", "access_expires",
                  "last_read", "read_generation", "scopes")
        return [dict(id=sid, **{key: r[key] for key in public}) for sid, r in records.items()]


def revoke_session(sid):
    with sessions(write=True) as (records, _):
        return records.pop(sid, None) is not None


def record_read(login):
    if login.session:
        with sessions(write=True) as (records, now):
            row = records.get(login.session)
            if row:
                row.update(last_read=now, read_generation=login.generation)


class Renewal:
    """One current access digest and one rotating refresh generation per consent."""

    def __init__(self, registration):
        self.registration = registration
        # One gateway per private directory. Retiring the registration key
        # invalidates every old verifier, so reclaim its slots at startup.
        self.epoch = hmac.digest(registration.key, b"caisson-session-key-v1", "sha256").hex()
        with sessions(write=True) as (records, _):
            for sid in list(records):
                if records[sid].get("epoch") != self.epoch:
                    del records[sid]

    def binding(self, client):
        return self.registration.mac(b"/binding/", client)

    def issue(self, sid, row, now):
        access = f"a1.{sid}.{secrets.token_urlsafe(32)}"
        prefix = f"r1.{sid}.{row['generation']}"
        refresh = prefix + "." + self.registration.mac(b"/refresh/", prefix + "." + row["binding"])
        row.update(access=self.registration.mac(b"/access/", access),
                   access_expires=min(now + TTL, row["expires"]))
        return dict(access_token=access, refresh_token=refresh, token_type="Bearer",
                    expires_in=row["access_expires"] - now, scope=" ".join(row["scopes"]))

    def create(self, client, scopes):
        with sessions(write=True) as (records, now):
            require(len(records) < SESSION_LIMIT)
            sid = secrets.token_hex(16)
            row = records[sid] = dict(epoch=self.epoch, binding=self.binding(client), scopes=sorted(scopes),
                                      created=now, expires=now + SESSION_TTL, generation=0,
                                      refreshed=None, last_read=None, read_generation=None)
            return self.issue(sid, row, now)

    def rotate(self, client, p):
        token = p.get("refresh_token", "")
        require(re.fullmatch(r"r1\.[0-9a-f]{32}\.[0-9]{1,16}\.[A-Za-z0-9_-]{43}", token))
        prefix, _, tag = token.rpartition(".")
        _, sid, generation = prefix.split(".")
        binding = self.binding(client)
        require(hmac.compare_digest(tag, self.registration.mac(b"/refresh/", prefix + "." + binding)))
        with sessions(write=True) as (records, now):
            row = records.get(sid)
            require(row and row["binding"] == binding and (row["refreshed"] or row["created"]) <= now)
            if int(generation) == row["generation"]:
                if "scope" in p:
                    requested = set(p["scope"].split())
                    if not requested or not requested.issubset(row["scopes"]):
                        raise InvalidScope()
                    row["scopes"] = sorted(requested)
                row.update(generation=row["generation"] + 1, refreshed=now)
                return self.issue(sid, row, now)
            # A valid spent token means two holders. Commit revocation before raising.
            del records[sid]
        raise Invalid()

    def lookup(self, token):
        if not re.fullmatch(r"a1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", token):
            return None
        sid = token.split(".")[1]
        with sessions() as (records, now):
            row = records.get(sid)
            if (row and (row["refreshed"] or row["created"]) <= now < row["access_expires"]
                    and hmac.compare_digest(row["access"], self.registration.mac(b"/access/", token))):
                return sid, row
        return None


class OAuth:
    def __init__(self, issuer, callback, dynamic=False, renewable=False):
        self.issuer = issuer
        self.resource = issuer + "/mcp"
        self.callback = callback
        self.registration = Registration(issuer, callback, SCOPES, registration_key(), renewable) if dynamic else None
        self.renewal = Renewal(self.registration) if dynamic and renewable else None
        self.associations = {}
        self.lock = Lock()
        self.form_key = secrets.token_bytes(32)
        self.codes, self.tokens = {}, {}

    def metadata(self):
        result = dict(issuer=self.issuer, authorization_endpoint=self.issuer + "/authorize",
                      token_endpoint=self.issuer + "/token", scopes_supported=SCOPES,
                      grant_types_supported=["authorization_code"], response_types_supported=["code"],
                      token_endpoint_auth_methods_supported=["none"], code_challenge_methods_supported=["S256"])
        if self.registration:
            result.update(registration_endpoint=self.issuer + "/register",
                          token_endpoint_auth_methods_supported=self.registration.methods)
        if self.renewal:
            result["grant_types_supported"].append("refresh_token")
        return result

    def resource_metadata(self):
        return dict(resource=self.resource, authorization_servers=[self.issuer],
                    scopes_supported=SCOPES, bearer_methods_supported=["header"])

    def prune(self):
        now = time.monotonic()
        for table in (self.codes, self.tokens):
            for key in list(table):
                if table[key][0] <= now:
                    del table[key]

    def begin(self, p):
        client = p.get("client_id", "")
        require(p.get("response_type") == "code")
        allowed = SCOPES
        if client != CLIENT:
            require(self.registration)
            _, allowed = self.registration.resolve(client)
        require(p.get("redirect_uri") == self.callback and p.get("resource") == self.resource)
        require(p.get("code_challenge_method") == "S256")
        require(re.fullmatch(r"[A-Za-z0-9_-]{43}", p.get("code_challenge", "")))
        require(0 < len(p.get("state", "")) <= 1024)
        scopes = frozenset(p.get("scope", "project.read").split())
        require(scopes and scopes.issubset(allowed))
        # Unpaired browsers hold their own authenticated consent state.
        # Only a successful owner pairing reserves server-side capacity.
        payload = json.dumps([time.monotonic() + 600, client, p["state"], p["code_challenge"],
                              sorted(scopes)]).encode()
        nonce = base64.urlsafe_b64encode(hmac.digest(self.form_key, payload, "sha256") + payload).decode()
        actions = []
        if "project.read" in scopes:
            actions.append("Read kiwi project status")
        if "draft.write" in scopes:
            actions.append("Propose private drafts and execute only after local owner approval")
        duration = "Access lasts 15 minutes."
        if self.renewal and client.startswith("d2."):
            duration = "Access renews every 15 minutes for up to 24 hours unless revoked."
        return f"""<!doctype html><meta charset=utf-8><title>Connect Caisson</title>
<h1>Connect as robin?</h1><p>Client ID: {html.escape(client)}</p><p>Callback: {html.escape(self.callback)}</p>
<p>{'<br>'.join(actions)}</p><p>{duration} Use a fresh code from the owner terminal.</p>
<form method="post" action="/authorize"><input type="hidden" name="nonce" value="{nonce}">
<label>Owner pairing code <input type="password" name="pair" autocomplete="off"></label>
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button></form>"""

    def consent(self, p):
        with self.lock:
            self.prune()
            raw = base64.b64decode(p.get("nonce", ""), altchars=b"-_", validate=True)
            require(hmac.compare_digest(raw[:32], hmac.digest(self.form_key, raw[32:], "sha256")))
            expires, client, state, challenge, scopes = json.loads(raw[32:])
            require(time.monotonic() < expires)
            reply = dict(state=state, iss=self.issuer)
            if p.get("decision") == "deny":
                reply["error"] = "access_denied"
            else:
                require(p.get("decision") == "allow")
                consume_pair(p.get("pair", ""))
                reply["code"] = secrets.token_urlsafe(32)
                self.codes[digest(reply["code"])] = (time.monotonic() + 60, client, challenge, frozenset(scopes))
            return self.callback + "?" + urlencode(reply)

    def exchange(self, p, authorization=None):
        require(p.get("grant_type") in ("authorization_code", "refresh_token"))
        client = p.get("client_id")
        if client == CLIENT:
            require(authorization is None and "client_secret" not in p)
        else:
            require(self.registration)
            client = self.registration.authenticate(p, authorization)
        if p["grant_type"] == "refresh_token":
            require(self.renewal and client.startswith("d2."))
            require(p.get("resource", self.resource) == self.resource)
            require(p.get("redirect_uri", self.callback) == self.callback)
            return self.renewal.rotate(client, p)
        require(p.get("resource") == self.resource and p.get("redirect_uri") == self.callback)
        verifier = p.get("code_verifier", "")
        require(re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier))
        with self.lock:
            self.prune()
            code_key = digest(p.get("code", ""))
            entry = self.codes.get(code_key)
            require(entry)
            _, registered, challenge, scopes = entry
            require(client == registered)
            del self.codes[code_key]
            actual = base64.urlsafe_b64encode(digest(verifier)).decode().rstrip("=")
            require(secrets.compare_digest(challenge, actual))
            if self.renewal and client.startswith("d2."):
                return self.renewal.create(client, scopes)
            token = secrets.token_urlsafe(32)
            self.tokens[digest(token)] = (time.monotonic() + TTL, Login(scopes))
            return dict(access_token=token, token_type="Bearer", expires_in=TTL, scope=" ".join(sorted(scopes)))

    def login(self, header):
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer":
            return None
        if self.renewal and token.startswith("a1."):
            with self.lock:
                result = self.renewal.lookup(token)
                if not result:
                    return None
                sid, row = result
                now = time.time()
                self.associations = {k: v for k, v in self.associations.items() if v[0] > now}
                _, requests = self.associations.setdefault(sid, (row["expires"], set()))
                return Login(frozenset(row["scopes"]), requests, sid, row["generation"])
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        with self.lock:
            self.prune()
            entry = self.tokens.get(digest(token))
            return entry[1] if entry else None
