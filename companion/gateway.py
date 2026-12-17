"""Linux pilot HTTPS gateway. Run with Python 3.11+ in the owner's working directory."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
from threading import BoundedSemaphore, Timer
from urllib.parse import urlsplit

from gateway_auth import (Invalid, InvalidScope, OAuth, PublicationUncertain, disable_renewal, fields, list_sessions, pair,
                          ReadPolicy, record_read, require, revoke_session)
from gateway_registration import ClientError, RegistrationError
from gateway_tools import PROTOCOLS, Refused, Tools, Unavailable


def unique(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


class Gateway(ThreadingHTTPServer):
    def __init__(self, address, context, issuer, callback, binary, dynamic=False, renewable=False, long_read=False):
        self.context = context
        self.tools = Tools(binary)
        if isinstance(long_read, ReadPolicy):
            try:
                expiry = self.tools.cli("grant", "expiry", "B")
            except (Refused, Unavailable) as exc:
                raise RuntimeError("Cannot verify active read grant B") from exc
            if expiry != "read grant B expires=until-revoked":
                raise RuntimeError("Dedicated read profile requires owner setup: caisson grant until-revoked B")
        self.capacity = BoundedSemaphore(16)
        super().__init__(address, Handler)
        try:
            if not (dynamic and renewable):
                disable_renewal()
            self.auth = OAuth(issuer, callback, dynamic, renewable, long_read)
        except BaseException:
            self.server_close()
            raise

    def process_request(self, request, client_address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(15)
            with self.context.wrap_socket(request, server_side=True, do_handshake_on_connect=False) as stream:
                # Cover handshake, headers and body with a single wall-clock budget.
                deadline = Timer(15, self.expire, (stream,))
                deadline.start()
                try:
                    stream.do_handshake()
                    self.finish_request(stream, client_address)
                finally:
                    deadline.cancel()
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self.capacity.release()

    @staticmethod
    def expire(stream):
        try:
            stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # The request finished concurrently.


class Handler(BaseHTTPRequestHandler):
    # Authorization query parameters, headers and request bodies are never logged.
    def log_message(self, *args):
        pass

    def reply(self, code, data=None, headers=None):
        raw = b""
        self.send_response(code)
        if data is not None:
            html = isinstance(data, str)
            raw = (data if html else json.dumps(data, allow_nan=False)).encode()
            self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
        self.send_header("Cache-Control", "no-store")
        # Preserve the browser's Origin on the same-origin consent POST.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def body(self, media):
        require(self.headers.get_content_type() == media and self.payload)
        return self.payload.decode("utf-8")

    def handle_route(self):
        auth = self.server.auth
        post = self.command == "POST"
        if any(len(self.headers.get_all(h, [])) > 1 for h in
               ("Host", "Origin", "Authorization", "Content-Length", "Content-Type", "MCP-Protocol-Version")):
            return self.reply(400)
        # Drain a bounded body before sending even an early error. Closing an
        # unread TLS request can discard the 401 discovery challenge.
        try:
            url = urlsplit(self.path)
            if post:
                size = int(self.headers.get("Content-Length", "0"))
                if "Transfer-Encoding" in self.headers or not 0 <= size <= 65536:
                    return self.reply(413)
                self.payload = self.rfile.read(size)
                require(len(self.payload) == size)
        except (Invalid, ValueError):
            return self.reply(400)
        if (self.headers.get("Host") != urlsplit(auth.issuer).netloc or
                self.headers.get("Origin", auth.issuer) != auth.issuer):
            return self.reply(403)
        try:
            if not post and url.path == "/.well-known/oauth-authorization-server":
                return self.reply(200, auth.metadata())
            if not post and url.path in ("/.well-known/oauth-protected-resource/mcp",
                                         "/.well-known/oauth-protected-resource"):
                return self.reply(200, auth.resource_metadata())
            if url.path == "/register" and auth.registration:
                if not post:
                    return self.reply(405, headers={"Allow": "POST"})
                require(not url.query and "Authorization" not in self.headers)
                data = json.loads(self.body("application/json"), object_pairs_hook=unique,
                                  parse_constant=lambda x: require(False))
                return self.reply(201, auth.registration.register(data))
            if url.path == "/authorize":
                if not post:
                    return self.reply(200, auth.begin(fields(url.query)))
                require(self.headers.get("Origin") == auth.issuer)
                try:
                    location = auth.consent(fields(self.body("application/x-www-form-urlencoded")))
                except OSError:
                    return self.reply(503, {"error": "temporarily_unavailable"})
                return self.reply(303, headers={"Location": location})
            if url.path == "/token" and post:
                params = fields(self.body("application/x-www-form-urlencoded"))
                try:
                    tokens = auth.exchange(params, self.headers.get("Authorization"))
                except PublicationUncertain as exc:
                    # Never invite a retry with a potentially consumed credential.
                    detail = "Token publication uncertain. Reauthorize without retrying."
                    if exc.args:
                        detail += " Owner must revoke session " + exc.args[0]
                    return self.reply(400, {"error": "invalid_grant", "error_description": detail})
                return self.reply(200, tokens)
            if url.path != "/mcp" or url.query:
                return self.reply(404)
            login = auth.login(self.headers.get("Authorization", ""))
            if not login:
                challenge = f'Bearer resource_metadata="{auth.issuer}/.well-known/oauth-protected-resource/mcp"'
                return self.reply(401, headers={"WWW-Authenticate": challenge})
            if not post:
                return self.reply(405, headers={"Allow": "POST"})
            if self.headers.get("MCP-Protocol-Version", "2025-03-26") not in PROTOCOLS:
                return self.reply(400)
            accepts = {item.split(";")[0].strip() for item in self.headers.get("Accept", "").split(",")}
            if not {"application/json", "text/event-stream"} <= accepts:
                return self.reply(406)
            raw = self.body("application/json")
            try:
                msg = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda x: require(False))
            except (ValueError, Invalid, RecursionError):
                return self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            require(isinstance(msg, dict) and msg.get("jsonrpc") == "2.0")
            if "method" not in msg:
                require("id" in msg and ("result" in msg) != ("error" in msg))
                return self.reply(202)
            require(isinstance(msg["method"], str) and "result" not in msg and "error" not in msg)
            if "id" not in msg:
                return self.reply(202)
            require(type(msg["id"]) in (str, int))
            response = self.server.tools.rpc(login, msg)
            if (msg["method"] == "tools/call" and "result" in response
                    and not response["result"].get("isError")
                    and msg.get("params", {}).get("name") == "project_status"):
                record_read(login)
            return self.reply(200, {"jsonrpc": "2.0", "id": msg["id"], **response})
        except OSError:
            return self.reply(503, {"error": "temporarily_unavailable"})
        except InvalidScope:
            return self.reply(400, {"error": "invalid_scope"})
        except RegistrationError as exc:
            return self.reply(400, {"error": str(exc)})
        except ClientError:
            if url.path == "/token" and "Authorization" in self.headers:
                return self.reply(401, {"error": "invalid_client"}, {"WWW-Authenticate": "Basic"})
            return self.reply(400, {"error": "invalid_client"})
        except (Invalid, ValueError, RecursionError):
            if url.path == "/register":
                return self.reply(400, {"error": "invalid_client_metadata"})
            return self.reply(400, {"error": "invalid_grant" if url.path == "/token" else "invalid_request"})

    do_GET = do_POST = handle_route


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pair", help="Print a single-use owner pairing code valid for ten minutes")
    commands.add_parser("sessions", help="List renewable session IDs and timestamps without tokens")
    commands.add_parser("revoke", help="Revoke a renewable session").add_argument("session_id")
    serve = commands.add_parser("serve", allow_abbrev=False)
    serve.add_argument("--listen", default="127.0.0.1")
    serve.add_argument("--renewable", action="store_true", help="Allow explicit rotating refresh grants")
    profile = serve.add_mutually_exclusive_group()
    profile.add_argument("--read-only-90d", action="store_true", help="Keep the legacy 90-day read profile")
    profile.add_argument("--read-only", action="store_true", help="Dedicated read-only consent until revoked")
    serve.add_argument("--duration", type=ReadPolicy.parse, metavar="DURATION",
                       help="Optional read consent lifetime, e.g. 6h, 24h, 30d or 90d")
    serve.add_argument("--dynamic-registration", action="store_true",
                       help="Enable OAuth registration for the exact configured HTTPS callback")
    for name in ("issuer", "callback", "cert", "key", "binary"):
        serve.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if args.command == "pair":
        return pair()
    if args.command == "sessions":
        return print(json.dumps(list_sessions()))
    if args.command == "revoke":
        if not revoke_session(args.session_id):
            parser.error("No active session with that ID")
        return
    if args.renewable and not args.dynamic_registration:
        parser.error("--renewable requires --dynamic-registration")
    if args.duration and not args.read_only:
        parser.error("--duration requires --read-only")
    if (args.read_only_90d or args.read_only) and not args.renewable:
        parser.error("read-only profiles require --renewable")
    read_policy = (args.duration or ReadPolicy()) if args.read_only else args.read_only_90d
    issuer, callback = urlsplit(args.issuer), urlsplit(args.callback)
    for url in (issuer, callback):
        if not url.hostname or url.username is not None or url.query or url.fragment or url.scheme != "https":
            parser.error("Use HTTPS URLs without credentials, query or fragment")
    if (issuer.path or not callback.path or args.callback != callback.geturl() or args.issuer != issuer.geturl()
            or any(ch.isspace() or ch in '"\\' for ch in args.issuer + args.callback)
            or not (args.issuer + args.callback).isascii()):
        parser.error("Use a bare issuer origin and an exact callback with a path")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    with Gateway((args.listen, issuer.port or 443), context, args.issuer, args.callback,
                 args.binary, args.dynamic_registration, args.renewable, read_policy) as server:
        print(f"Serving {args.issuer}/mcp", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
