"""Bounded RFC 7591 profile for one operator-approved HTTPS callback."""
import base64
import hmac
import json
import secrets
import time


class RegistrationError(Exception):
    pass


class ClientError(Exception):
    pass


def encoded(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class Registration:
    # These tags and scope bit positions are part of the persistent ID format.
    methods = ("none", "client_secret_basic", "client_secret_post")

    def __init__(self, issuer, callback, scopes, key, renewable=False):
        self.renewable = renewable
        self.callback = callback
        self.scopes = scopes
        self.key = key
        self.context = json.dumps(["caisson-dcr-v1", issuer, callback, scopes, self.methods]).encode()

    def mac(self, purpose, value):
        return encoded(hmac.digest(self.key, self.context + purpose + value.encode("ascii"), "sha256"))

    def register(self, data):
        if not isinstance(data, dict):
            raise RegistrationError("invalid_client_metadata")
        if data.get("redirect_uris") != [self.callback]:
            raise RegistrationError("invalid_redirect_uri")
        method = data.get("token_endpoint_auth_method", "client_secret_basic")
        grants = data.get("grant_types", ["authorization_code"])
        if (method not in self.methods or data.get("response_types", ["code"]) != ["code"]
                or not isinstance(grants, list) or "authorization_code" not in grants
                or any(g not in ("authorization_code", "refresh_token") for g in grants)
                or len(grants) != len(set(grants)) or "software_statement" in data):
            raise RegistrationError("invalid_client_metadata")
        scope = data.get("scope", " ".join(self.scopes))
        if not isinstance(scope, str) or not scope.split() or not set(scope.split()).issubset(self.scopes):
            raise RegistrationError("invalid_client_metadata")
        requested = tuple(s for s in self.scopes if s in scope.split())
        # Authenticate the allowed metadata in the ID. Anonymous registration
        # cannot allocate unbounded files or server-side client records.
        mask = sum(1 << self.scopes.index(s) for s in requested)
        version = "d2" if self.renewable and "refresh_token" in grants else "d1"
        prefix = f"{version}.{self.methods.index(method)}.{mask}.{secrets.token_urlsafe(18)}"
        client = prefix + "." + self.mac(b"/id/", prefix)
        result = dict(client_id=client, client_id_issued_at=int(time.time()),
                      redirect_uris=[self.callback], scope=" ".join(requested),
                      token_endpoint_auth_method=method, grant_types=["authorization_code"],
                      response_types=["code"])
        if version == "d2":
            result["grant_types"].append("refresh_token")
        if method != "none":
            result.update(client_secret=self.mac(b"/secret/", client), client_secret_expires_at=0)
        return result

    def resolve(self, client):
        if not client or not client.isascii() or len(client) > 128:
            raise ClientError()
        prefix, _, signature = client.rpartition(".")
        if not hmac.compare_digest(self.mac(b"/id/", prefix), signature):
            raise ClientError()
        version, index, mask, _ = prefix.split(".")
        if version == "d2" and not self.renewable:
            raise ClientError()
        return self.methods[int(index)], tuple(s for i, s in enumerate(self.scopes) if int(mask) & (1 << i))

    def authenticate(self, params, authorization):
        client = params.get("client_id")
        supplied = params.get("client_secret")
        if authorization is not None:
            scheme, _, credentials = authorization.partition(" ")
            if scheme.lower() != "basic" or supplied is not None:
                raise ClientError()
            try:
                decoded = base64.b64decode(credentials, validate=True).decode("ascii")
            except ValueError:
                raise ClientError() from None
            # Issued identifiers and secrets contain only URI-unreserved bytes.
            basic_id, _, supplied = decoded.partition(":")
            if client is not None and client != basic_id:
                raise ClientError()
            client = basic_id
        method, _ = self.resolve(client)
        if method == "none":
            if supplied is not None:
                raise ClientError()
        else:
            if (method == "client_secret_basic") != (authorization is not None):
                raise ClientError()
            if not supplied or not supplied.isascii() or not hmac.compare_digest(
                    self.mac(b"/secret/", client), supplied):
                raise ClientError()
        return client
