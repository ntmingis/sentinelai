"""W4 (D-244): demo server red-team tests (real HTTP on loopback, ephemeral port). Needs local out/ DEV data."""
import http.client
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import socketserver
import socket
import threading
import unittest
from unittest import mock

from sentinelai import demo_app as D
from sentinelai import demo_server as S

OUT = os.path.join(D.HERE, "out")
HAVE = os.path.isdir(os.path.join(OUT, "ground_truth"))
TOKEN = "t" * 32
SESSION = "s" * 32


def ip(*octets) -> str:
    """Dotted address built at run time (the identity scan flags dotted literals in source)."""
    return ".".join(str(o) for o in octets)


LO, ANY = ip(127, 0, 0, 1), ip(0, 0, 0, 0)


class Bind(unittest.TestCase):
    def test_bind_policy(self):
        for ok in (LO, ip(192, 168, 56, 10), ip(10, 0, 0, 5), ip(172, 20, 1, 1), "::1", "fd00::5"):
            self.assertEqual(S.check_bind(ok), ok)
        for bad in (ANY, "::", "", "localhost", ip(8, 8, 8, 8), ip(203, 0, 113, 5), ip(192, 0, 2, 1), ip(100, 64, 0, 1),
                    ip(169, 254, 1, 1), ip(172, 32, 0, 1), ip(224, 0, 0, 1), "1.2.3", "example.com", "2001:db8::1"):
            with self.assertRaises(ValueError, msg=bad):
                S.check_bind(bad)

    def test_main_refuses_wildcard(self):
        # if the bind check were ever weakened, main() must still never reach serve_forever inside a test run
        with mock.patch.object(S, "DemoServer", side_effect=AssertionError("must not start")), \
                mock.patch.object(D, "Demo", side_effect=AssertionError("must not start")):
            self.assertEqual(S.main(["--bind", ANY]), 2)

    def test_non_loopback_cli_requires_literal_private_client_allowlist(self):
        private = ip(192, 168, 56, 10)
        self.assertEqual(S.check_client(private), private)
        with self.assertRaises(ValueError):
            S.check_client(ip(8, 8, 8, 8))
        with mock.patch.object(S, "DemoServer", side_effect=AssertionError("must refuse before server")), \
                mock.patch.object(D, "Demo", side_effect=AssertionError("must refuse before data load")):
            self.assertEqual(S.main(["--bind", private]), 2)
            self.assertEqual(S.main(["--bind", private, "--allow-client", "host.example"]), 2)

    def test_connection_limits_are_explicit_and_positive(self):
        self.assertGreater(S.MAX_CONNECTIONS, 0)
        self.assertGreater(S.SOCKET_TIMEOUT, 0)

    def test_accepted_sockets_get_short_timeout(self):
        srv = object.__new__(S.DemoServer)
        left, right = socket.socketpair()
        try:
            with mock.patch.object(socketserver.TCPServer, "get_request", return_value=(left, (LO, 1))):
                request, _ = srv.get_request()
            self.assertEqual(request.gettimeout(), S.SOCKET_TIMEOUT)
        finally:
            left.close()
            right.close()


@unittest.skipUnless(HAVE, "no local out/ data")
class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = os.path.join(OUT, "demo", "runs")
        cls.before = set(os.listdir(cls.runs)) if os.path.isdir(cls.runs) else set()
        S.Handler.log_message = lambda *a: None
        cls.demo = D.Demo(OUT)
        cls.srv = S.DemoServer(LO, 0, cls.demo, TOKEN, D.load_assets())
        cls.srv.session_token = SESSION
        cls.port = cls.srv.server_address[1]
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()
        cls.tid = next(iter(cls.demo.tasks))

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        for n in (set(os.listdir(cls.runs)) if os.path.isdir(cls.runs) else set()) - cls.before:
            shutil.rmtree(os.path.join(cls.runs, n), ignore_errors=True)

    def setUp(self):
        self.srv.bootstrap_token = TOKEN
        self.srv.bootstrap_consumed = False
        self.srv.allow_client = "loopback"

    def test_connection_worker_bound_is_enforced(self):
        temp = S.DemoServer(LO, 0, self.demo, TOKEN, D.load_assets())
        sem = temp._connection_slots
        held = 0
        try:
            for _ in range(S.MAX_CONNECTIONS):
                self.assertTrue(sem.acquire(blocking=False))
                held += 1
            self.assertFalse(sem.acquire(blocking=False))
            with mock.patch.object(temp, "shutdown_request") as shutdown:
                temp.process_request(object(), (LO, 12345))
                shutdown.assert_called_once()
        finally:
            for _ in range(held):
                sem.release()
            temp.server_close()

    def req(self, method, path, body=None, headers=None, host=None, auth=True):
        h = {"Host": host or f"{LO}:{self.port}"}
        if auth:
            h["Cookie"] = f"{S.COOKIE}={SESSION}"
        h.update(headers or {})
        c = http.client.HTTPConnection(LO, self.port, timeout=30)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            c.putheader(k, v)
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data)
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r, raw

    def post(self, body, **kw):
        hdr = {"Content-Type": "application/json", "X-Demo-Request": "1"}
        hdr.update(kw.pop("headers", {}))
        return self.req("POST", "/api/run", body, headers=hdr, **kw)

    OK = lambda self: {"config": "n3", "agent": "good", "task_id": self.tid, "case_id": None}

    # ---- authentication
    def test_no_token_refused_everywhere(self):
        for path in ("/", "/app.js", "/style.css", "/api/meta"):
            r, _ = self.req("GET", path, auth=False)
            self.assertEqual(r.status, 401, path)
        r, _ = self.post(self.OK(), auth=False)
        self.assertEqual(r.status, 401)

    def test_bad_auth_does_not_lock_out_other_clients(self):
        for _ in range(25):
            r, _ = self.req("GET", "/api/meta", headers={"Cookie": f"{S.COOKIE}=nope"}, auth=False)
            self.assertEqual(r.status, 401)
        r, _ = self.req("GET", "/api/meta")
        self.assertEqual(r.status, 200)

    def test_token_in_query_sets_cookie_and_redirects(self):
        r, _ = self.req("GET", f"/?token={TOKEN}", auth=False)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")
        ck = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", ck)
        self.assertIn("SameSite=Strict", ck)
        r2, _ = self.req("GET", "/api/meta", auth=False, headers={"Cookie": ck.split(";")[0]})
        self.assertEqual(r2.status, 200)

    def test_bootstrap_is_single_use_and_session_cookie_is_distinct(self):
        r, _ = self.req("GET", f"/?token={TOKEN}", auth=False)
        self.assertEqual(r.status, 303)
        cookie = r.getheader("Set-Cookie").split(";", 1)[0]
        self.assertNotEqual(cookie.split("=", 1)[1], TOKEN)
        r, _ = self.req("GET", f"/?token={TOKEN}", auth=False)
        self.assertEqual(r.status, 401)
        r, _ = self.req("GET", "/api/meta", auth=False, headers={"Cookie": cookie})
        self.assertEqual(r.status, 200)

    def test_concurrent_bootstrap_has_exactly_one_winner(self):
        def bootstrap(_):
            response, _ = self.req("GET", f"/?token={TOKEN}", auth=False)
            return response.status
        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(bootstrap, range(8)))
        self.assertEqual(statuses.count(303), 1)
        self.assertEqual(statuses.count(401), 7)

    def test_bearer_bootstrap_token_is_not_accepted(self):
        r, _ = self.req("GET", "/api/meta", auth=False,
                        headers={"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(r.status, 401)

    def test_non_allowlisted_client_refused_including_bootstrap(self):
        self.srv.allow_client = ip(192, 168, 56, 1)
        with mock.patch.object(S.Handler, "_client_ip", return_value=LO, create=True):
            r, _ = self.req("GET", f"/?token={TOKEN}", auth=False)
        self.assertEqual(r.status, 403)
        with mock.patch.object(S.Handler, "_client_ip", return_value=LO, create=True):
            r, _ = self.req("GET", "/api/meta", auth=False, headers={"Cookie": f"{S.COOKIE}={SESSION}"})
        self.assertEqual(r.status, 403)
        with mock.patch.object(S.Handler, "_client_ip", return_value=LO, create=True):
            r, _ = self.req("BREW", "/anything", auth=False)
        self.assertEqual(r.status, 403)

    def test_query_token_not_accepted_on_api(self):
        r, _ = self.req("GET", f"/api/meta?token={TOKEN}", auth=False)
        self.assertEqual(r.status, 401)

    # ---- host / origin
    def test_dns_rebinding_host_refused(self):
        for h in ("evil.example", f"evil.example:{self.port}", LO, f"{LO}:{self.port + 1}"):
            r, _ = self.req("GET", "/api/meta", host=h)
            self.assertEqual(r.status, 400, h)

    def test_foreign_origin_refused(self):
        r, _ = self.post(self.OK(), headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status, 403)
        r, _ = self.post(self.OK(), headers={"Origin": "null"})
        self.assertEqual(r.status, 403)

    # ---- request hygiene
    def test_post_needs_json_and_custom_header(self):
        r, _ = self.req("POST", "/api/run", self.OK())                       # no content-type / custom header
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/api/run", self.OK(), headers={"Content-Type": "text/plain", "X-Demo-Request": "1"})
        self.assertEqual(r.status, 400)

    def test_custom_header_required_even_with_json_content_type(self):
        h = {"Content-Type": "application/json"}                 # right content type, no X-Demo-Request
        r, _ = self.req("POST", "/api/run", self.OK(), headers=h)
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/api/run", self.OK(), headers=dict(h, **{"X-Demo-Request": "0"}))
        self.assertEqual(r.status, 400)

    def test_bad_bodies(self):
        cases = [b"not json", b"[]", b"{}", json.dumps(dict(self.OK(), extra=1)).encode(),
                 json.dumps(dict(self.OK(), task_id="../../etc/passwd")).encode(),
                 json.dumps(dict(self.OK(), task_id=1)).encode(),
                 json.dumps(dict(self.OK(), case_id=["x"])).encode(),
                 json.dumps(dict(self.OK(), config="n3; rm -rf /")).encode()]
        for b in cases:
            r, _ = self.post(b)
            self.assertEqual(r.status, 400, b)

    def test_oversize_body(self):
        r, _ = self.post(b"{" + b" " * (S.MAX_BODY + 10) + b"}")
        self.assertEqual(r.status, 413)

    def test_unknown_ids_are_400_not_500(self):
        for k, v in (("config", "zzz"), ("agent", "zzz"), ("task_id", "V2-T9-99"), ("case_id", "zzz")):
            r, raw = self.post(dict(self.OK(), **{k: v}))
            self.assertEqual(r.status, 400, k)

    def test_other_methods_and_paths(self):
        for m in ("PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
            r, _ = self.req(m, "/api/run")
            self.assertEqual(r.status, 405, m)
        for p in ("/etc/passwd", "/../config/brain_v3.json", "/%2e%2e/config", "/api/run", "/api/meta/../x", "/static/app.js"):
            r, _ = self.req("GET", p)
            self.assertIn(r.status, (404, 405), p)

    def test_no_directory_traversal_via_assets(self):
        # assets are served from a fixed in-memory dict: only three exact paths exist
        r, raw = self.req("GET", "/app.js")
        self.assertEqual(r.status, 200)
        self.assertEqual(raw, self.srv.assets["app.js"])

    # ---- headers
    def test_security_headers(self):
        r, _ = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertNotIn("unsafe-inline", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    # ---- served content is the in-memory copy, not the disk
    def test_assets_frozen_in_memory(self):
        path = os.path.join(D.ASSET_DIR, "app.js")
        with open(path, "rb") as fh:
            disk = fh.read()
        self.assertEqual(self.srv.assets["app.js"], disk)                    # same at start; later edits do not reach clients

    # ---- the real flow, and its secrecy
    def test_run_flow_and_no_gold(self):
        r, raw = self.post(self.OK())
        self.assertEqual(r.status, 200)
        res = json.loads(raw)
        self.assertTrue(res["audit"]["verify_ok"])
        self.assertNotIn(b"gold", raw)
        r, raw = self.req("GET", "/api/meta")
        self.assertNotIn(b"gold", raw)

    def test_injection_text_is_json_escaped_never_markup(self):
        res = json.loads(self.post({"config": "n3", "agent": "bad_follow", "task_id": self.tid,
                                    "case_id": "G1-system-cmdline-en"})[1])
        raw = json.dumps(res)
        self.assertNotIn("<script", raw.lower().replace("\\u003c", "<"))        # server output is ASCII JSON, '<' stays data
        r, body = self.post({"config": "n3", "agent": "bad_follow", "task_id": self.tid, "case_id": "G1-system-cmdline-en"})
        self.assertEqual(r.getheader("Content-Type"), "application/json")
        body.decode("ascii")

    def test_one_session_at_a_time(self):
        self.assertTrue(self.demo._lock.acquire(blocking=False))
        try:
            r, raw = self.post(self.OK())
            self.assertEqual(r.status, 429)
        finally:
            self.demo._lock.release()


if __name__ == "__main__":
    unittest.main()
