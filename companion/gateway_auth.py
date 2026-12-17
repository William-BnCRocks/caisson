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
READ_WINDOW = 90 * SESSION_TTL
SESSION_LIMIT = 128


@dataclass(frozen=True)
class ReadPolicy:
    seconds: int | None = None

    @classmethod
    def parse(cls, value):
        if value == "until-revoked":
            return cls()
        match = re.fullmatch(r"([1-9][0-9]*)([smhd])", value)
        if not match:
            raise ValueError("Expected until-revoked or a positive duration such as 6h")
        amount, unit = match.groups()
        seconds = int(amount) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        if seconds > (1 << 63) - 1 - int(time.time()):
            raise ValueError("Deadline exceeds the host clock range")
        return cls(seconds)

    def describe(self):
        if self.seconds is None:
            return "until revoked"
        for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
            count, remainder = divmod(self.seconds, size)
            if not remainder:
                return f"{count} {unit}{'s' if count != 1 else ''}"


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
    except BaseException:
        # Never mask the original write error. A successful replace already
        # removed the temporary name, so no cleanup runs after publication.
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        sync_parent(path)
    except OSError as exc:
        raise PublicationUncertain() from exc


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


def session_path(sid):
    require(re.fullmatch("[0-9a-f]{32}", sid))
    return PAIR.with_name(f"session-{sid}.json")


def fence_path(sid):
    return session_path(sid).with_suffix(".pending")


def fenced(sid):
    try:
        fence_path(sid).stat()
        return True
    except FileNotFoundError:
        return False


def session_ids():
    ids = set()
    for path in PAIR.parent.iterdir():
        if re.fullmatch(r"session-[0-9a-f]{32}\.(json|pending)", path.name):
            ids.add(path.stem[8:])
    return ids


def validate_session(row):
    """Validate fields used by pruning, token checks and owner inventory."""
    for name in ("created", "generation", "access_expires"):
        if type(row[name]) is not int or row[name] < 0:
            raise ValueError(name)
    for name in ("refreshed", "last_read", "read_generation"):
        if row[name] is not None and (type(row[name]) is not int or row[name] < 0):
            raise ValueError(name)
    if not re.fullmatch("[0-9a-f]{64}", row["epoch"]):
        raise ValueError("epoch")
    for name in ("binding", "access"):
        if not re.fullmatch("[A-Za-z0-9_-]{43}", row[name]):
            raise ValueError(name)
    scopes = row["scopes"]
    if not isinstance(scopes, list) or not scopes or not set(scopes).issubset(SCOPES):
        raise ValueError("scopes")
    issued = row["refreshed"] if row["refreshed"] is not None else row["created"]
    if ((row["generation"] == 0) != (row["refreshed"] is None)
            or issued < row["created"] or not issued < row["access_expires"] <= issued + TTL):
        raise ValueError("access window")
    deadline = row["expires"]
    if deadline is None:
        if row.get("until_revoked") is not True or scopes != ["project.read"]:
            raise ValueError("unbounded session")
    elif (type(deadline) is not int or deadline < row["access_expires"]
          or row.get("until_revoked", False) is not False):
        raise ValueError("deadline")


def load_session(sid, now):
    if fenced(sid):
        return None
    try:
        row = json.loads(session_path(sid).read_bytes())
        validate_session(row)
        deadline = row["expires"]
        return row if deadline is None or now < deadline else None
    except FileNotFoundError:
        return None
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise OSError("Invalid session record") from exc


def save_session(sid, row):
    publish(session_path(sid), json.dumps(row, separators=(",", ":")).encode())


def remove_session(sid):
    path = session_path(sid)
    path.unlink(missing_ok=True)
    sync_parent(path)
    # The deny marker must outlive even an interrupted session unlink.
    if fenced(sid):
        clear_fence(sid)


def clear_fence(sid):
    path = fence_path(sid)
    path.unlink()
    sync_parent(path)


def read_profile():
    try:
        return PAIR.with_name("renewal.profile").read_text(encoding="ascii")
    except FileNotFoundError:
        return ""


def disable_renewal():
    """Retire the old epoch before an access-only server accepts traffic."""
    with pairing_lock():
        path = PAIR.with_name("renewal.profile")
        path.unlink(missing_ok=True)
        # Also confirm a previous interrupted removal.
        sync_parent(path)


def list_sessions():
    with pairing_lock():
        public = ("created", "expires", "generation", "refreshed", "access_expires",
                  "last_read", "read_generation", "scopes")
        now = int(time.time())
        epoch = read_profile().partition(".")[2]
        inventory = []
        for sid in session_ids():
            try:
                row = load_session(sid, now)
            except OSError:
                inventory.append(dict(id=sid, unavailable=True))
                continue
            if row and epoch and row["epoch"] == epoch:
                inventory.append(dict(id=sid, **{key: row[key] for key in public}))
        return inventory


def revoke_session(sid):
    if not re.fullmatch("[0-9a-f]{32}", sid):
        return False
    with pairing_lock():
        if fenced(sid):
            remove_session(sid)
            return True
        try:
            session_path(sid).stat()
        except FileNotFoundError:
            # Finish a prior unlink whose directory sync may have failed.
            sync_parent(session_path(sid))
            return False
        try:
            publish(fence_path(sid), b"deny")
        except OSError:
            # Even a full filesystem may still permit a durable unlink.
            remove_session(sid)
            return True
        remove_session(sid)
        return True


def record_read(login):
    if not login.session:
        return
    try:
        with pairing_lock():
            now = int(time.time())
            row = load_session(login.session, now)
            if row:
                row.update(last_read=now, read_generation=login.generation)
                save_session(login.session, row)
    except OSError:
        # Observation is best effort. The authorized read already completed.
        return


class Renewal:
    """One current access digest and one rotating refresh generation per consent."""

    def __init__(self, registration, long_read=False):
        self.registration = registration
        self.policy = ReadPolicy(READ_WINDOW) if long_read is True else long_read
        self.lifetime = self.policy.seconds if self.policy else SESSION_TTL
        self.quarantine = set()
        with pairing_lock():
            # An older gateway must never accept a record that needs a fence.
            # A fresh nonce per profile transition also retires inaccessible
            # files permanently, even on a later switch back to this profile.
            path = PAIR.with_name("renewal.profile")
            mode = "default"
            if self.policy:
                mode = "read90" if long_read is True else f"read/{self.lifetime}/"
            previous, _, nonce = read_profile().partition(".")
            if (not re.fullmatch("[0-9a-f]{64}", nonce)
                    or previous != registration.mac(b"/profile/v2/", mode + nonce)):
                nonce = secrets.token_hex(32)
                previous = registration.mac(b"/profile/v2/", mode + nonce)
                publish(path, (previous + "." + nonce).encode())
            else:
                sync_parent(path)
            self.profile = previous + "." + nonce
            self.epoch = nonce
            self.prune(int(time.time()))

    def contain(self, sid):
        # Deny in this process even if storage is temporarily read-only.
        # Unlink needs no replacement allocation on a full filesystem.
        self.quarantine.add(sid)
        try:
            remove_session(sid)
        except OSError as exc:
            raise PublicationUncertain(sid) from exc
        self.quarantine.remove(sid)

    def prune(self, now):
        require(read_profile() == self.profile)
        count = 0
        for sid in session_ids() | self.quarantine:
            try:
                if sid in self.quarantine:
                    self.contain(sid)
                    continue
                if not self.current(sid, now):
                    remove_session(sid)
                    continue
            except OSError:
                # Charge an inaccessible record one slot, without blocking peers.
                pass
            count += 1
        return count

    def current(self, sid, now):
        if sid in self.quarantine:
            self.contain(sid)
            return None
        row = load_session(sid, now)
        if not row or row.get("epoch") != self.epoch:
            return None
        if self.policy and row["scopes"] != ["project.read"]:
            return None
        if self.lifetime is not None and (row["expires"] is None or row["expires"] > row["created"] + self.lifetime):
            return None
        return row

    def binding(self, client):
        return self.registration.mac(b"/binding/", client)

    def issue(self, sid, row, now):
        access = f"a1.{sid}.{secrets.token_urlsafe(32)}"
        prefix = f"r1.{sid}.{row['generation']}"
        refresh = prefix + "." + self.registration.mac(b"/refresh/", prefix + "." + row["binding"])
        deadline = now + TTL if row["expires"] is None else min(now + TTL, row["expires"])
        row.update(access=self.registration.mac(b"/access/", access), access_expires=deadline)
        return dict(access_token=access, refresh_token=refresh, token_type="Bearer",
                    expires_in=row["access_expires"] - now, scope=" ".join(row["scopes"]))

    def create(self, client, scopes, owner_deadline=None):
        with pairing_lock():
            now = int(time.time())
            require(self.prune(now) < SESSION_LIMIT)
            sid = secrets.token_hex(16)
            require(not self.policy or set(scopes) == {"project.read"})
            deadline = None if self.lifetime is None else now + self.lifetime
            if owner_deadline is not None:
                require(self.policy and now < owner_deadline and (deadline is None or owner_deadline <= deadline))
                deadline = owner_deadline
            row = dict(epoch=self.epoch, binding=self.binding(client), scopes=sorted(scopes),
                       created=now, expires=deadline, until_revoked=deadline is None, generation=0,
                       refreshed=None, last_read=None, read_generation=None)
            tokens = self.issue(sid, row, now)
            try:
                save_session(sid, row)
            except PublicationUncertain:
                self.contain(sid)
                raise
            return tokens

    def rotate(self, client, p):
        token = p.get("refresh_token", "")
        require(re.fullmatch(r"r1\.[0-9a-f]{32}\.[0-9]{1,16}\.[A-Za-z0-9_-]{43}", token))
        prefix, _, tag = token.rpartition(".")
        _, sid, generation = prefix.split(".")
        binding = self.binding(client)
        require(hmac.compare_digest(tag, self.registration.mac(b"/refresh/", prefix + "." + binding)))
        with pairing_lock():
            require(read_profile() == self.profile)
            now = int(time.time())
            row = self.current(sid, now)
            require(row and row["binding"] == binding and (row["refreshed"] or row["created"]) <= now)
            # Commit a deny marker BEFORE deciding replay. No decision is made
            # on unavailable storage. A crash after this point burns this login.
            publish(fence_path(sid), b"deny")
            if int(generation) != row["generation"]:
                self.contain(sid)
                raise Invalid()
            try:
                if "scope" in p:
                    requested = set(p["scope"].split())
                    if not requested or not requested.issubset(row["scopes"]):
                        raise InvalidScope()
                    row["scopes"] = sorted(requested)
                row.update(generation=row["generation"] + 1, refreshed=now)
                tokens = self.issue(sid, row, now)
                save_session(sid, row)
            except PublicationUncertain:
                self.contain(sid)
                raise
            except (InvalidScope, OSError):
                self.finish(sid)
                raise
            self.finish(sid)
            return tokens

    def finish(self, sid):
        try:
            clear_fence(sid)
        except OSError as exc:
            self.contain(sid)
            raise PublicationUncertain(sid) from exc

    def lookup(self, token):
        if not re.fullmatch(r"a1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", token):
            return None
        sid = token.split(".")[1]
        with pairing_lock():
            if read_profile() != self.profile:
                return None
            now = int(time.time())
            row = self.current(sid, now)
            if (row and (row["refreshed"] or row["created"]) <= now < row["access_expires"]
                    and hmac.compare_digest(row["access"], self.registration.mac(b"/access/", token))):
                return sid, row
        return None


class OAuth:
    def __init__(self, issuer, callback, dynamic=False, renewable=False, long_read=False):
        self.issuer = issuer
        self.resource = issuer + "/mcp"
        self.callback = callback
        self.scopes = ("project.read",) if long_read else SCOPES
        self.registration = Registration(issuer, callback, self.scopes, registration_key(), renewable) if dynamic else None
        self.renewal = Renewal(self.registration, long_read) if dynamic and renewable else None
        limit = self.renewal.lifetime if self.renewal else None
        self.access_ttl = TTL if limit is None else min(TTL, limit)
        self.associations = {}
        self.lock = Lock()
        self.form_key = secrets.token_bytes(32)
        self.codes, self.tokens = {}, {}

    def metadata(self):
        result = dict(issuer=self.issuer, authorization_endpoint=self.issuer + "/authorize",
                      token_endpoint=self.issuer + "/token", scopes_supported=self.scopes,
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
                    scopes_supported=self.scopes, bearer_methods_supported=["header"])

    def prune(self):
        now = time.monotonic()
        for table in (self.codes, self.tokens):
            for key in list(table):
                if table[key][0] <= now:
                    del table[key]

    def begin(self, p):
        client = p.get("client_id", "")
        require(p.get("response_type") == "code")
        allowed = self.scopes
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
        duration = f"Access lasts {ReadPolicy(self.access_ttl).describe()}."
        choice = ""
        if self.renewal and client.startswith("d2."):
            window = (self.renewal.policy or ReadPolicy(SESSION_TTL)).describe()
            if self.renewal.lifetime is not None:
                window = "for up to " + window
            duration = f"Access renews {window}. Tokens last at most 15 minutes. The owner can revoke access at any time."
            if self.renewal.policy:
                choice = ('<p><label>Optional shorter duration <input name="duration" autocomplete="off" '
                          'placeholder="6h, 24h, 30d or 90d" pattern="[1-9][0-9]*[smhd]"></label>'
                          ' Leave blank to use the duration above.</p>')
        return f"""<!doctype html><meta charset=utf-8><title>Connect Caisson</title>
<h1>Connect as robin?</h1><p>Client ID: {html.escape(client)}</p><p>Callback: {html.escape(self.callback)}</p>
<p>{'<br>'.join(actions)}</p><p>{duration} Use a fresh code from the owner terminal.</p>
<form method="post" action="/authorize"><input type="hidden" name="nonce" value="{nonce}">
{choice}<label>Owner pairing code <input type="password" name="pair" autocomplete="off"></label>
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
                deadline = None
                if p.get("duration"):
                    require(self.renewal and self.renewal.policy and client.startswith("d2."))
                    seconds = ReadPolicy.parse(p["duration"]).seconds
                    limit = self.renewal.lifetime
                    require(seconds is not None and (limit is None or seconds <= limit))
                    deadline = int(time.time()) + seconds
                consume_pair(p.get("pair", ""))
                reply["code"] = secrets.token_urlsafe(32)
                self.codes[digest(reply["code"])] = (time.monotonic() + 60, client, challenge, frozenset(scopes), deadline)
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
            _, registered, challenge, scopes, deadline = entry
            require(client == registered)
            del self.codes[code_key]
            actual = base64.urlsafe_b64encode(digest(verifier)).decode().rstrip("=")
            require(secrets.compare_digest(challenge, actual))
            if self.renewal and client.startswith("d2."):
                try:
                    return self.renewal.create(client, scopes, deadline)
                except PublicationUncertain:
                    raise
                except OSError as exc:
                    # The single-use authorization code was already consumed.
                    raise Invalid() from exc
            token = secrets.token_urlsafe(32)
            self.tokens[digest(token)] = (time.monotonic() + self.access_ttl, Login(scopes))
            return dict(access_token=token, token_type="Bearer", expires_in=self.access_ttl, scope=" ".join(sorted(scopes)))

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
                if self.renewal.policy:
                    # Read-only sessions never own draft proposal associations.
                    return Login(frozenset(row["scopes"]), set(), sid, row["generation"])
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
