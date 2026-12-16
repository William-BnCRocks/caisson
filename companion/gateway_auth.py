"""Single-owner authorization-code pilot. No dynamic registration or refresh tokens."""
import base64
from dataclasses import dataclass, field
import hashlib
import html
import os
from pathlib import Path
import re
import secrets
from threading import Lock
import time
from urllib.parse import parse_qsl, urlencode

CLIENT = "caisson-pilot"
SCOPES = ("project.read", "draft.write")
PAIR = Path("pilot-state/pairing")
TTL = 900


class Invalid(Exception):
    pass


def require(condition):
    if not condition:
        raise Invalid()


def fields(raw):
    pairs = parse_qsl(raw, strict_parsing=True, keep_blank_values=True, max_num_fields=16)
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def digest(value):
    return hashlib.sha256(value.encode()).digest()


def pair():
    """Only the local owner can create a pairing code. Replace any older code."""
    code = secrets.token_urlsafe(32)
    tmp = PAIR.with_name("pairing-" + secrets.token_hex(8))
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as f:
        f.write(digest(code))
    tmp.replace(PAIR)
    print(code)


def consume_pair(code):
    require(re.fullmatch(r"[\w-]{43}", code, re.ASCII))
    try:
        with PAIR.open("rb") as f:
            require(0 <= time.time() - os.fstat(f.fileno()).st_mtime < 600)
            require(secrets.compare_digest(f.read(), digest(code)))
            PAIR.unlink()
    except FileNotFoundError:
        raise Invalid() from None


@dataclass
class Login:
    scopes: frozenset
    requests: set = field(default_factory=set)


class OAuth:
    def __init__(self, issuer, callback):
        self.issuer = issuer
        self.resource = issuer + "/mcp"
        self.callback = callback
        self.lock = Lock()
        self.pending, self.codes, self.tokens = {}, {}, {}

    def metadata(self):
        return dict(issuer=self.issuer, authorization_endpoint=self.issuer + "/authorize",
                    token_endpoint=self.issuer + "/token", scopes_supported=SCOPES,
                    grant_types_supported=["authorization_code"], response_types_supported=["code"],
                    token_endpoint_auth_methods_supported=["none"], code_challenge_methods_supported=["S256"])

    def resource_metadata(self):
        return dict(resource=self.resource, authorization_servers=[self.issuer],
                    scopes_supported=SCOPES, bearer_methods_supported=["header"])

    def prune(self):
        now = time.monotonic()
        for table in (self.pending, self.codes, self.tokens):
            for key in list(table):
                if table[key][0] <= now:
                    del table[key]

    def begin(self, p):
        require(p.get("response_type") == "code" and p.get("client_id") == CLIENT)
        require(p.get("redirect_uri") == self.callback and p.get("resource") == self.resource)
        require(p.get("code_challenge_method") == "S256")
        require(re.fullmatch(r"[A-Za-z0-9_-]{43}", p.get("code_challenge", "")))
        require(0 < len(p.get("state", "")) <= 1024)
        scopes = frozenset(p.get("scope", "project.read").split())
        require(scopes and scopes.issubset(SCOPES))
        nonce = secrets.token_urlsafe(32)
        with self.lock:
            self.prune()
            require(len(self.pending) < 256)
            self.pending[nonce] = (time.monotonic() + 600, p, scopes)
        actions = []
        if "project.read" in scopes:
            actions.append("Read kiwi project status")
        if "draft.write" in scopes:
            actions.append("Propose private drafts and execute only after local owner approval")
        return f"""<!doctype html><meta charset=utf-8><title>Connect Caisson</title>
<h1>Connect {CLIENT} as robin?</h1><p>Callback: {html.escape(self.callback)}</p>
<p>{'<br>'.join(actions)}</p><p>Access lasts 15 minutes. Use a fresh code from the owner terminal.</p>
<form method="post" action="/authorize"><input type="hidden" name="nonce" value="{nonce}">
<label>Owner pairing code <input type="password" name="pair" autocomplete="off"></label>
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button></form>"""

    def consent(self, p):
        with self.lock:
            self.prune()
            entry = self.pending.pop(p.get("nonce"), None)
            require(entry)
            _, request, scopes = entry
            reply = dict(state=request["state"], iss=self.issuer)
            if p.get("decision") == "deny":
                reply["error"] = "access_denied"
            else:
                require(p.get("decision") == "allow")
                consume_pair(p.get("pair", ""))
                reply["code"] = secrets.token_urlsafe(32)
                self.codes[digest(reply["code"])] = (time.monotonic() + 60, request["code_challenge"], scopes)
            return self.callback + "?" + urlencode(reply)

    def exchange(self, p):
        require(p.get("grant_type") == "authorization_code" and p.get("client_id") == CLIENT)
        require(p.get("resource") == self.resource and p.get("redirect_uri") == self.callback)
        verifier = p.get("code_verifier", "")
        require(re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier))
        with self.lock:
            self.prune()
            entry = self.codes.pop(digest(p.get("code", "")), None)
            require(entry)
            _, challenge, scopes = entry
            actual = base64.urlsafe_b64encode(digest(verifier)).decode().rstrip("=")
            require(secrets.compare_digest(challenge, actual))
            token = secrets.token_urlsafe(32)
            self.tokens[digest(token)] = (time.monotonic() + TTL, Login(scopes))
            return dict(access_token=token, token_type="Bearer", expires_in=TTL, scope=" ".join(sorted(scopes)))

    def login(self, header):
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        with self.lock:
            self.prune()
            entry = self.tokens.get(digest(token))
            return entry[1] if entry else None
