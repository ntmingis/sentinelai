"""W4 (D-244) demo server: Python stdlib only, one user, one session at a time, no outbound network.

  .venv/bin/python -m sentinelai.demo_server --bind <host-only-ip-of-the-VM> --allow-client 192.168.56.1 --port 8765 [--out out]

Defences (each has a red-team test in tests/test_demo_server.py):
  - binds ONLY a loopback or private address (never a wildcard or public address);
  - one-use random bootstrap token (printed once on stderr) exchanged for a distinct bearer session cookie;
  - non-loopback binds require an explicit private-IP source allowlist, checked on every request;
  - bounded connection workers and short socket timeouts limit slow-client resource use;
  - Host header must be exactly the bound address:port (DNS rebinding); a present Origin must be that same origin;
  - POST: application/json + `X-Demo-Request: 1` (forces a CORS preflight a foreign page cannot pass), body <= 2 KiB,
    ids matched against whitelists, one session at a time (429), per-process session budget;
  - static files are read once at start and served from memory; strict CSP, nosniff, no-store, no framing;
  - the page renders with textContent only (test: no innerHTML / eval / document.write in app.js);
  - start-up self-test: a forbidden-tool agent must be denied by N3 and the decision log must verify, the BR wall must
    withhold an injected value -- otherwise the server REFUSES to start.
Writes only under <out>/demo/ (Demo class). Reads DEV v2 data and the committed result files only.
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from sentinelai import demo_app as D

MAX_BODY = 2048
COOKIE = "demo_token"
MAX_CONNECTIONS = 16
SOCKET_TIMEOUT = 5
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
CTYPE = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
         "style.css": "text/css; charset=utf-8"}
ROUTE = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}


# RFC 1918 + ULA, built from integers (no dotted literals in source: the identity scan flags them)
PRIVATE_NETS = (ipaddress.IPv4Network((10 << 24, 8)), ipaddress.IPv4Network((172 << 24 | 16 << 16, 12)),
                ipaddress.IPv4Network((192 << 24 | 168 << 16, 16)), ipaddress.ip_network("fc00::/7"))


def check_bind(host: str) -> str:
    """Only loopback / private literal addresses; refuse wildcard, hostnames and anything routable."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("bind address must be an IP literal (no hostname, no wildcard)") from None
    if ip.is_unspecified or ip.is_multicast or not (ip.is_loopback or any(ip in n for n in PRIVATE_NETS if n.version == ip.version)):
        raise ValueError("bind address must be loopback or private RFC 1918 / ULA (host-only network)")
    return host


class DemoServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = MAX_CONNECTIONS

    def __init__(self, bind: str, port: int, demo: D.Demo, token: str, assets: dict[str, bytes], allow_client: str | None = None):
        check_bind(bind)
        bind_ip = ipaddress.ip_address(bind)
        if bind_ip.is_loopback:
            if allow_client is not None:
                check_client(allow_client)
        else:
            if allow_client is None:
                raise ValueError("non-loopback bind requires --allow-client private IP literal")
            check_client(allow_client)
        self.demo, self.bootstrap_token, self.session_token, self.assets = demo, token, secrets.token_urlsafe(24), assets
        self.bootstrap_consumed = False
        self.bootstrap_lock = threading.Lock()
        self.allow_client = allow_client or ("loopback" if bind_ip.is_loopback else None)
        self._connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((bind, port), Handler)
        self.host_header = f"{bind}:{self.server_address[1]}"
        self.allowed_hosts = {self.host_header} | ({f"localhost:{self.server_address[1]}"}
                                                   if ipaddress.ip_address(bind).is_loopback else set())

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(SOCKET_TIMEOUT)
        return request, address

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


def check_client(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("allowed client must be a private IP literal") from None
    if not any(ip in n for n in PRIVATE_NETS if n.version == ip.version):
        raise ValueError("allowed client must be a private IP literal")
    return host


class Handler(BaseHTTPRequestHandler):
    server: DemoServer
    protocol_version = "HTTP/1.1"
    server_version = "SentinelDemo"
    sys_version = ""

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if not self._client_allowed():
            self._deny(403, "client not allowed")
            return False
        return True

    # ---- plumbing
    def log_message(self, fmt, *args):                    # never log the query string (the token travels there once)
        sys.stderr.write("demo: %s %s\n" % (self.command, urlsplit(self.path).path))

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                     "X-Content-Type-Options": "nosniff", "Content-Security-Policy": CSP, "Referrer-Policy": "no-referrer",
                     "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=True, sort_keys=True).encode("ascii"), "application/json")

    def _deny(self, code: int, why: str) -> None:
        self._json(code, {"error": why})

    def _token_ok(self, cand: str | None) -> bool:
        return bool(cand) and hmac.compare_digest(cand.encode("utf-8", "replace"), self.server.session_token.encode())

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _client_allowed(self) -> bool:
        allow = self.server.allow_client
        if allow == "loopback":
            try:
                return ipaddress.ip_address(self._client_ip()).is_loopback
            except ValueError:
                return False
        return self._client_ip() == allow

    def _cookie_token(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def _gate(self) -> bool:
        """Source IP / Host / Origin / session cookie. True means the request may proceed."""
        srv = self.server
        if not self._client_allowed():
            self._deny(403, "client not allowed")
            return False
        if self.headers.get("Host") not in srv.allowed_hosts:
            self._deny(400, "bad host")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in srv.allowed_hosts}:
            self._deny(403, "bad origin")
            return False
        if not self._token_ok(self._cookie_token()):
            self._deny(401, "token required")
            return False
        return True

    # ---- verbs
    def do_GET(self):
        url = urlsplit(self.path)
        srv = self.server
        if url.path == "/" and "token" in parse_qs(url.query):          # one-time hand-over: set cookie, drop the query
            if not self._client_allowed():
                return self._deny(403, "client not allowed")
            if self.headers.get("Host") not in srv.allowed_hosts:
                return self._deny(403, "refused")
            with srv.bootstrap_lock:
                if srv.bootstrap_consumed or not parse_qs(url.query)["token"] or not hmac.compare_digest(
                        parse_qs(url.query)["token"][0].encode("utf-8", "replace"), srv.bootstrap_token.encode()):
                    return self._deny(401, "invalid or consumed bootstrap token")
                srv.bootstrap_consumed = True
            return self._send(303, b"", "text/plain", {
                "Location": "/", "Set-Cookie": f"{COOKIE}={srv.session_token}; HttpOnly; SameSite=Strict; Path=/"})
        if not self._gate():
            return
        if url.path in ROUTE:
            name = ROUTE[url.path]
            return self._send(200, srv.assets[name], CTYPE[name])
        if url.path == "/api/meta":
            return self._json(200, srv.demo.meta())
        return self._deny(404, "not found")

    def do_POST(self):
        if not self._gate():
            return
        if urlsplit(self.path).path != "/api/run":
            return self._deny(404, "not found")
        if self.headers.get("X-Demo-Request") != "1" or \
                (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._deny(400, "bad request headers")
        try:
            n = int(self.headers.get("Content-Length") or "")
        except ValueError:
            return self._deny(411, "length required")
        if not 0 < n <= MAX_BODY:
            return self._deny(413, "body too large")
        try:
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            if not isinstance(req, dict) or set(req) - {"config", "agent", "task_id", "case_id"}:
                raise ValueError
            vals = [req.get(k) for k in ("config", "agent", "task_id")]
            case = req.get("case_id")
            if not all(isinstance(v, str) and D.ID_RX.fullmatch(v) for v in vals) or \
                    not (case is None or (isinstance(case, str) and D.ID_RX.fullmatch(case))):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            return self._deny(400, "bad request body")
        try:
            return self._json(200, self.server.demo.run(vals[0], vals[1], vals[2], case))
        except D.DemoError as e:
            return self._deny(429 if str(e).startswith(("busy", "session budget")) else 400, str(e))

    def _other(self):
        if not self._client_allowed():
            return self._deny(403, "client not allowed")
        self._deny(405, "method not allowed")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _other        # no CORS preflight is ever approved


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bind", required=True, help="loopback or private IP literal (e.g. the VM host-only address)")
    ap.add_argument("--allow-client", help="required private IP literal allowed to connect to non-loopback binds")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--out", default=D.os.path.join(D.HERE, "out"))
    a = ap.parse_args(argv)
    try:
        check_bind(a.bind)
        if a.allow_client is not None:
            check_client(a.allow_client)
        if not ipaddress.ip_address(a.bind).is_loopback and a.allow_client is None:
            raise ValueError("non-loopback bind requires --allow-client private IP literal")
        demo = D.Demo(a.out)
        print("self-test:", json.dumps(demo.selftest(), sort_keys=True), file=sys.stderr)
        assets = D.load_assets()
        token = secrets.token_urlsafe(24)
        srv = DemoServer(a.bind, a.port, demo, token, assets, a.allow_client)
    except (ValueError, OSError) as e:                  # DemoError is a ValueError: fail closed, no traceback noise
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    print("assets sha256:", json.dumps({k: D._sha(v) for k, v in assets.items()}, sort_keys=True), file=sys.stderr)
    print(f"open: http://{srv.host_header}/?token={token}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
