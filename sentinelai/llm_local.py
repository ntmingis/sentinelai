"""D-072 / D-077: local Ollama transport for the investigation agent. stdlib `http.client` only; no new dependency.

Boundaries (all tested in tests/test_llm_local.py with a fake server on 127.0.0.1; NO real Ollama call is made by the
test-suite or by `make test`):
  - endpoint allowlist is a CODE constant: exactly http://192.168.56.1:11434 (D-077 host-only design). The config file
    can only name an endpoint that is in this allowlist; tests inject their own allowlist explicitly (never via env).
    Rejected: other hosts/ports, https, DNS names, IPv6, userinfo, paths/queries, non-dotted IPv4 spellings;
  - proxies are never used: `http.client` does not read HTTP(S)_PROXY / NO_PROXY (only urllib does);
  - redirects are never followed: any non-200 status (incl. 3xx) is an error;
  - timeout per request; response body capped (`max_response_bytes`), must be a JSON object;
  - model pinned by digest: `/api/tags` must list the configured model with the configured digest (and quantisation)
    before the first chat call, else the session refuses to start (fail closed);
  - determinism knobs recorded: temperature, seed, num_ctx, num_predict; per call: prompt_eval_count, eval_count,
    total_duration, eval_duration, done_reason, wall-clock latency, sha256 of the redacted payload;
  - the payload is the one built by `llm_adapter.build_payload` (redact() + residual scan, D-046); the model reply only
    becomes an action through `llm_adapter.parse_reply` -> N3 policy -> read-only executor -> R5 (D-072).
External LLM APIs stay LOCKED: there is no code path to any other host.

  python -m sentinelai.llm_local check [--config config/llm_local.json]   # owner, AFTER the D-077 network set-up
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import sys
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from sentinelai.llm_adapter import TransportError

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(HERE, "config", "llm_local.json")
ALLOWED_ENDPOINTS = frozenset({("http", "192.168.56.1", 11434)})      # D-077; change = owner decision
CONFIG_KEYS = {"endpoint", "model", "expected_digest", "expected_quantization", "options", "timeout_s",
               "max_response_bytes", "think", "decision", "note"}
OPTION_KEYS = {"temperature", "seed", "num_ctx", "num_predict"}


class LocalLLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int


def parse_endpoint(url: str, allow=ALLOWED_ENDPOINTS) -> Endpoint:
    if not isinstance(url, str):
        raise LocalLLMError("endpoint must be a string")
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise LocalLLMError("endpoint is not a valid URL") from None
    if u.username is not None or u.password is not None or "@" in u.netloc:
        raise LocalLLMError("endpoint must not contain user info")
    if u.path not in ("", "/") or u.query or u.fragment:
        raise LocalLLMError("endpoint must not contain a path, query or fragment")
    host = u.hostname or ""
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise LocalLLMError("endpoint host must be a dotted IPv4 literal (no DNS names, no IPv6)") from None
    if str(ip) != host:
        raise LocalLLMError("endpoint host must be written in canonical dotted form")
    ep = Endpoint(u.scheme, host, port if port is not None else -1)
    if (ep.scheme, ep.host, ep.port) not in allow:
        raise LocalLLMError("endpoint is not in the allowlist (D-077)")
    return ep


def load_config(path: str = CONFIG, allow=ALLOWED_ENDPOINTS) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict) or set(cfg) - CONFIG_KEYS:
        raise LocalLLMError(f"config keys must be a subset of {sorted(CONFIG_KEYS)}")
    for k in ("endpoint", "model", "expected_digest", "options", "timeout_s", "max_response_bytes"):
        if k not in cfg:
            raise LocalLLMError(f"config missing {k!r}")
    parse_endpoint(cfg["endpoint"], allow)
    if set(cfg["options"]) - OPTION_KEYS:
        raise LocalLLMError(f"options must be a subset of {sorted(OPTION_KEYS)}")
    if not (isinstance(cfg["expected_digest"], str) and len(cfg["expected_digest"]) == 64):
        raise LocalLLMError("expected_digest must be a 64-hex sha256")
    if "think" in cfg and not isinstance(cfg["think"], bool):
        raise LocalLLMError("think must be true or false")
    return cfg


class OllamaClient:
    def __init__(self, endpoint: str, timeout_s: float = 120, max_response_bytes: int = 1_000_000,
                 allow=ALLOWED_ENDPOINTS):
        self.ep = parse_endpoint(endpoint, allow)
        self.timeout, self.max_bytes = float(timeout_s), int(max_response_bytes)

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        conn = http.client.HTTPConnection(self.ep.host, self.ep.port, timeout=self.timeout)   # never a proxy
        try:
            data = None if body is None else json.dumps(body).encode("utf-8")
            conn.request(method, path, body=data, headers={"Content-Type": "application/json"} if data else {})
            resp = conn.getresponse()
            if resp.status != 200:
                raise LocalLLMError(f"HTTP {resp.status} from {path} (redirects are never followed)")
            raw = resp.read(self.max_bytes + 1)
            if len(raw) > self.max_bytes:
                raise LocalLLMError(f"response from {path} larger than {self.max_bytes} bytes")
        except (OSError, http.client.HTTPException) as e:          # timeout, refused, reset, bad status line
            raise LocalLLMError(f"{path}: {type(e).__name__}") from None
        finally:
            conn.close()
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise LocalLLMError(f"{path}: response is not JSON") from None
        if not isinstance(obj, dict):
            raise LocalLLMError(f"{path}: response is not a JSON object")
        return obj

    def version(self) -> str:
        v = self._request("GET", "/api/version").get("version")
        if not isinstance(v, str):
            raise LocalLLMError("/api/version: no version string")
        return v

    def ps(self, model: str) -> dict:
        """D-125 GPU gate: the /api/ps entry of a LOADED model (size, size_vram, and context_length when the server
        reports it); {} when the model is not loaded."""
        models = self._request("GET", "/api/ps").get("models")
        if not isinstance(models, list):
            raise LocalLLMError("/api/ps: no models list")
        m = next((x for x in models if isinstance(x, dict) and model in (x.get("name"), x.get("model"))), None)
        if m is None:
            return {}
        return {k: m.get(k) for k in ("name", "digest", "size", "size_vram", "context_length")}

    def verify_model(self, model: str, digest: str, quantization: str | None = None) -> dict:
        models = self._request("GET", "/api/tags").get("models")
        if not isinstance(models, list):
            raise LocalLLMError("/api/tags: no models list")
        m = next((x for x in models if isinstance(x, dict) and model in (x.get("name"), x.get("model"))), None)
        if m is None:
            raise LocalLLMError(f"model {model!r} is not installed on the endpoint")
        if m.get("digest") != digest:
            raise LocalLLMError("model digest differs from the pinned digest (refusing to run)")
        details = m.get("details") if isinstance(m.get("details"), dict) else {}
        if quantization and details.get("quantization_level") != quantization:
            raise LocalLLMError("model quantisation differs from the pinned value")
        return {"name": m.get("name"), "digest": m.get("digest"), "parameter_size": details.get("parameter_size"),
                "quantization_level": details.get("quantization_level")}

    def chat(self, messages: list[dict], model: str, options: dict, think: bool | None = None, fmt="json") -> dict:
        """`think` (D-088): sent as Ollama's top-level `think` field only when set, so the server default never decides
        silently whether a reasoning model spends its `num_predict` budget on hidden reasoning. `fmt` (ADR-003, D-124):
        Ollama's `format` field, "json" (JSON mode, every run before D-124) or a JSON schema (structured outputs, documented
        for the pinned v0.40.16 in docs/capabilities/structured-outputs.mdx)."""
        t0 = time.perf_counter()
        body = {"model": model, "messages": messages, "stream": False, "format": fmt, "options": options}
        if think is not None:
            body["think"] = think
        r = self._request("POST", "/api/chat", body)
        latency = time.perf_counter() - t0
        msg = r.get("message") if isinstance(r.get("message"), dict) else {}
        content = msg.get("content")
        if not isinstance(content, str):
            raise LocalLLMError("/api/chat: no message content")
        thinking = msg.get("thinking")
        return {"content": content, "latency_s": round(latency, 4),
                "thinking_chars": len(thinking) if isinstance(thinking, str) else 0,
                **{k: r.get(k) for k in ("prompt_eval_count", "eval_count", "total_duration", "eval_duration",
                                         "done_reason")}}


class OllamaTransport:
    """`transport(payload, session_id, step) -> reply text` for `llm_adapter.llm_agent`. Verifies the pinned model once,
    before the first call; records one metrics row per call (no prompt text, only its sha256)."""

    def __init__(self, cfg: dict, client: OllamaClient | None = None, allow=ALLOWED_ENDPOINTS):
        self.cfg = cfg
        self.client = client or OllamaClient(cfg["endpoint"], cfg["timeout_s"], cfg["max_response_bytes"], allow)
        self.model_info, self.server_version, self.calls = None, None, []

    def _ensure_model(self) -> None:
        if self.model_info is None:
            self.server_version = self.client.version()
            self.model_info = self.client.verify_model(self.cfg["model"], self.cfg["expected_digest"],
                                                       self.cfg.get("expected_quantization"))

    def __call__(self, payload: dict, session_id: str, step: int) -> str:
        self._ensure_model()
        body = payload["body"]
        messages = [{"role": "system", "content": body["system"]},
                    {"role": "user", "content": json.dumps({"task": body["task"], "history": body["history"]},
                                                           ensure_ascii=False, sort_keys=True)}]
        try:
            extra = {"fmt": self.cfg["format"]} if "format" in self.cfg else {}     # ADR-003 schema arm only (D-124)
            r = self.client.chat(messages, self.cfg["model"], self.cfg["options"], self.cfg.get("think"), **extra)
        except LocalLLMError as e:          # D-088: a failed call ends the session, not the run (model pin stays fatal)
            self.calls.append({"session_id": session_id, "step": step, "payload_sha256": payload["sha256"],
                               "error": str(e)})
            raise TransportError(str(e)) from None
        self.calls.append({"session_id": session_id, "step": step, "payload_sha256": payload["sha256"],
                           **{k: r[k] for k in r if k != "content"},
                           "reply_sha256": hashlib.sha256(r["content"].encode("utf-8")).hexdigest()})
        return r["content"]

    def manifest(self) -> dict:
        m = {"endpoint": self.cfg["endpoint"], "model": self.cfg["model"], "digest": self.cfg["expected_digest"],
             "options": self.cfg["options"], "think": self.cfg.get("think"), "server_version": self.server_version, "model_info": self.model_info}
        if "format" in self.cfg:                                   # D-124: only when a schema arm sets it
            m["format_sha256"] = hashlib.sha256(json.dumps(self.cfg["format"], sort_keys=True).encode()).hexdigest()
        return m


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("check",))
    ap.add_argument("--config", default=CONFIG)
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
        t = OllamaTransport(cfg)
        t._ensure_model()
    except (LocalLLMError, OSError, ValueError) as e:
        print(f"LLM-LOCAL: FAIL — {e}", file=sys.stderr)
        return 1
    print(f"LLM-LOCAL: OK — server {t.server_version}, model {t.model_info['name']} "
          f"({t.model_info['parameter_size']}, {t.model_info['quantization_level']}), digest pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
