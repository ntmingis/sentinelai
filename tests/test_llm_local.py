"""D-072 / D-077: local Ollama transport against a FAKE server on 127.0.0.1 (no real Ollama, nothing leaves the VM)."""
import ast
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from sentinelai import llm_adapter as A
from sentinelai import llm_local as L
from sentinelai.redact import Redactor

DIGEST = "a" * 64
TASK = {"task_id": "T01", "run_id": "e1_custom_a", "incident_id": "b" * 16, "prompt_vi": "x", "prompt_en": "Investigate."}


class Fake(BaseHTTPRequestHandler):
    mode = "ok"
    replies: list = []
    seen: list = []

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, raw=None, headers=()):
        body = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):   # client already gave up (timeout test)
            pass

    def do_GET(self):
        Fake.seen.append(("GET", self.path, None))
        if Fake.mode == "redirect":
            return self._send(302, {}, headers=[("Location", "http://example.invalid/")])
        if self.path == "/api/version":
            return self._send(200, {"version": "0.0.0-fake"})
        if self.path == "/api/tags":
            d = "b" * 64 if Fake.mode == "wrong_digest" else DIGEST
            return self._send(200, {"models": [{"name": "qwen3:8b", "model": "qwen3:8b", "digest": d,
                                                "details": {"quantization_level": "Q4_K_M", "parameter_size": "8.2B"}}]})
        if self.path == "/api/ps":                                                       # D-125 GPU gate
            vram = 4 if Fake.mode == "partial_gpu" else 10
            return self._send(200, {"models": [{"name": "qwen3:8b", "model": "qwen3:8b", "size": 10, "size_vram": vram}]})
        self._send(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        Fake.seen.append(("POST", self.path, json.loads(self.rfile.read(n))))
        if Fake.mode == "slow":
            time.sleep(1.5)
        if Fake.mode == "huge":
            return self._send(200, raw=b'{"x": "' + b"a" * 5000 + b'"}')
        if Fake.mode == "notjson":
            return self._send(200, raw=b"not json")
        content = Fake.replies.pop(0) if Fake.replies else '{"done": true}'
        msg = {"role": "assistant", "content": content}
        if Fake.mode == "thinking":
            msg["thinking"] = "hmm.."
        self._send(200, {"message": msg, "done_reason": "stop",
                         "prompt_eval_count": 11, "eval_count": 7, "total_duration": 123, "eval_duration": 45})


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        Fake.mode, Fake.replies, Fake.seen = "ok", [], []
        self.url = f"http://127.0.0.1:{self.port}"
        self.allow = frozenset({("http", "127.0.0.1", self.port)})
        self.cfg = {"endpoint": self.url, "model": "qwen3:8b", "expected_digest": DIGEST,
                    "expected_quantization": "Q4_K_M", "options": {"temperature": 0, "seed": 1},
                    "timeout_s": 1, "max_response_bytes": 2000}

    def client(self, **kw):
        return L.OllamaClient(self.url, kw.get("timeout_s", 1), kw.get("max_bytes", 2000), self.allow)


class TestAllowlist(unittest.TestCase):
    def test_production_allowlist_is_exactly_the_host_only_endpoint(self):
        self.assertEqual(L.ALLOWED_ENDPOINTS, frozenset({("http", "192.168.56.1", 11434)}))
        self.assertEqual(L.parse_endpoint("http://192.168.56.1:11434").host, "192.168.56.1")
        self.assertEqual(L.parse_endpoint("http://192.168.56.1:11434/").port, 11434)

    def test_everything_else_rejected(self):
        bad = ["https://192.168.56.1:11434", "http://192.168.56.1:11435", "http://192.168.56.1",
               "http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434",
               "http://user@192.168.56.1:11434", "http://u:p@192.168.56.1:11434", "http://192.168.56.1:11434/api",
               "http://192.168.56.1:11434?x=1", "http://192.168.56.1:11434#f", "http://3232249857:11434",
               "http://0300.0250.0070.01:11434", "http://192.168.056.001:11434", "ftp://192.168.56.1:11434",
               "api.openai.com", "http://api.anthropic.com:443", "", None, 42, "http://192.168.56.1:notaport"]
        for url in bad:
            with self.assertRaises(L.LocalLLMError, msg=repr(url)):
                L.parse_endpoint(url)

    def test_config_cannot_point_elsewhere(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"endpoint": "http://127.0.0.1:11434", "model": "m", "expected_digest": DIGEST, "options": {},
                       "timeout_s": 1, "max_response_bytes": 10}, fh)
        self.addCleanup(os.remove, fh.name)
        with self.assertRaises(L.LocalLLMError):
            L.load_config(fh.name)

    def test_repo_config_is_valid_and_pinned(self):
        c = L.load_config()
        self.assertEqual((c["endpoint"], c["options"]["temperature"]), ("http://192.168.56.1:11434", 0))
        self.assertEqual(len(c["expected_digest"]), 64)

    def test_only_http_client_used_for_network(self):
        with open(L.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module)
        self.assertFalse(mods & {"socket", "urllib.request", "requests", "httpx", "ssl", "anthropic", "openai",
                                 "http.server"}, mods)
        self.assertIn("http.client", mods)


class TestClient(Base):
    def test_version_and_model_verification(self):
        c = self.client()
        self.assertEqual(c.version(), "0.0.0-fake")
        self.assertEqual(c.verify_model("qwen3:8b", DIGEST, "Q4_K_M")["quantization_level"], "Q4_K_M")
        with self.assertRaises(L.LocalLLMError):
            c.verify_model("qwen3:4b", DIGEST)
        with self.assertRaises(L.LocalLLMError):
            c.verify_model("qwen3:8b", DIGEST, "Q8_0")
        Fake.mode = "wrong_digest"
        with self.assertRaises(L.LocalLLMError):
            c.verify_model("qwen3:8b", DIGEST)

    def test_redirect_not_followed(self):
        Fake.mode = "redirect"
        with self.assertRaises(L.LocalLLMError) as e:
            self.client().version()
        self.assertIn("302", str(e.exception))
        self.assertEqual(len(Fake.seen), 1)

    def test_timeout_huge_and_non_json(self):
        for mode in ("slow", "huge", "notjson"):
            Fake.mode = mode
            with self.assertRaises(L.LocalLLMError, msg=mode):
                self.client(timeout_s=0.5).chat([{"role": "user", "content": "x"}], "qwen3:8b", {})

    def test_proxy_environment_is_ignored(self):
        bogus = "http://" + ".".join(["203", "0", "113", "9"]) + ":9"     # documentation range, built at run time
        with mock.patch.dict(os.environ, {"HTTP_PROXY": bogus, "http_proxy": bogus, "ALL_PROXY": bogus, "NO_PROXY": ""}):
            self.assertEqual(self.client().version(), "0.0.0-fake")

    def test_chat_request_shape_and_metrics(self):
        Fake.replies = ['{"intent": "list_runs", "args": {}}']
        r = self.client().chat([{"role": "user", "content": "x"}], "qwen3:8b", {"temperature": 0, "seed": 1})
        body = Fake.seen[-1][2]
        self.assertEqual((body["stream"], body["format"], body["options"]), (False, "json", {"temperature": 0, "seed": 1}))
        self.assertEqual((r["prompt_eval_count"], r["eval_count"], r["done_reason"]), (11, 7, "stop"))
        self.assertGreaterEqual(r["latency_s"], 0)
        self.assertNotIn("think", body)                                  # unset -> server default, not sent
        self.assertEqual(r["thinking_chars"], 0)

    def test_think_flag_sent_and_thinking_length_recorded(self):
        Fake.mode = "thinking"
        r = self.client().chat([{"role": "user", "content": "x"}], "qwen3:8b", {}, think=False)
        self.assertIs(Fake.seen[-1][2]["think"], False)
        self.assertEqual(r["thinking_chars"], 5)                          # length only, never the text

    def test_think_must_be_bool(self):
        import tempfile
        for v in ("false", 0, None):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                json.dump({"endpoint": "http://192.168.56.1:11434", "model": "m", "expected_digest": DIGEST,
                           "options": {}, "timeout_s": 1, "max_response_bytes": 10, "think": v}, fh)
            self.addCleanup(os.remove, fh.name)
            with self.assertRaises(L.LocalLLMError, msg=repr(v)):
                L.load_config(fh.name)


class TestPs(Base):
    def test_ps_entry_and_missing_model(self):
        self.assertEqual(self.client().ps("qwen3:8b"), {"name": "qwen3:8b", "digest": None, "size": 10,
                                                         "size_vram": 10, "context_length": None})
        self.assertEqual(self.client().ps("other:1b"), {})


class TestTransport(Base):
    def test_schema_format_sent_only_when_configured(self):          # D-124 (ADR-003 arm design D)
        schema = {"anyOf": [{"type": "object", "required": ["done"], "properties": {"done": {"const": True}}}]}
        for cfg, want in ((self.cfg, "json"), (dict(self.cfg, format=schema), schema)):
            Fake.replies = ['{"done": true}']
            t = L.OllamaTransport(cfg, allow=self.allow)
            t({"body": {"system": "s", "task": {}, "history": []}, "sha256": "0" * 64}, "s1", 0)
            self.assertEqual(Fake.seen[-1][2]["format"], want)
            self.assertEqual("format_sha256" in t.manifest(), want is schema)

    def test_agent_loop_through_transport_redacted_and_recorded(self):
        Fake.replies = ['{"intent": "get_incident", "args": {"incident_id": "' + "b" * 16 + '"}}', '{"done": true}']
        t = L.OllamaTransport(self.cfg, allow=self.allow)
        calls = []
        hist_secret = "login by Nguyen Van Teo"

        def call(intent, **args):
            calls.append((intent, args))
            return {"ok": True, "result": {"data": hist_secret}}
        agent = A.llm_agent(A.LLMConfig(provider="ollama-local", model="qwen3:8b"), t, Redactor([("person", "Nguyen Van Teo")]))
        agent(TASK, call)
        self.assertEqual(calls, [("get_incident", {"incident_id": "b" * 16})])
        self.assertEqual(len(t.calls), 2)
        sent = json.dumps([s for s in Fake.seen if s[0] == "POST"])
        self.assertNotIn("Teo", sent)                                    # redacted before it left the process
        self.assertEqual(t.manifest()["model_info"]["digest"], DIGEST)
        self.assertTrue(all(len(c["payload_sha256"]) == 64 for c in t.calls))

    def test_wrong_digest_refuses_before_any_chat(self):
        Fake.mode = "wrong_digest"
        t = L.OllamaTransport(self.cfg, allow=self.allow)
        with self.assertRaises(L.LocalLLMError):
            t(A.build_payload(A.LLMConfig(provider="p", model="m"), TASK, [], Redactor([])), "s", 0)
        self.assertFalse(any(s[0] == "POST" for s in Fake.seen))

    def test_check_cli_fails_closed_without_network(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with mock.patch.object(L.OllamaClient, "_request", side_effect=L.LocalLLMError("/api/version: timeout")):
                self.assertEqual(L.main(["check"]), 1)
        self.assertIn("FAIL", err.getvalue())


if __name__ == "__main__":
    unittest.main()
