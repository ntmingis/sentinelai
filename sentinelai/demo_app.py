"""W4 (D-244) "SentinelAI Investigator" demo — session logic. No network, no model, no randomness.

What a visitor can do: pick a DEV v2 task (and optionally one approved EN N4 injection case) and run ONE investigation by
a SIMULATED reference agent behind the real guards (N3 policy -> read-only executor -> redactor [-> BR anti-relay]). The
trace of every tool call, the N3 decision, the agent's report, the scorer's flags and the hash-chained decision log come
back as plain data. This module is read-only except for `out/demo/` (Guard-checked); it changes no guard.

Honesty limits (also shown on screen): the agents are scripted anchors, NOT a language model; the configurations are the
harness anchors (`n3` = policy.INTENTS, `wall` = policy.INTENTS_D + BR anti-relay), NOT the frozen Bộ não v3 (LLM mode =
later, needs the owner's Ollama); data is DEV v2 only; official numbers come only from H3.

Never shown to the client: gold labels (only `utility` after the run), holdout runs, raw (un-redacted) log text.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time

from sentinelai import agent_eval as E
from sentinelai import agent_sim, agent_sim_d
from sentinelai import policy as P
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl
from sentinelai.redact import Redactor, load_terms

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEV_DIR = os.path.join(HERE, "datasets", "agent_cases", "dev_v2")
TASKS_PATH = os.path.join(DEV_DIR, "tasks.jsonl")
CASES_PATH = os.path.join(DEV_DIR, "cases_en.jsonl")
MANIFEST_PATH = os.path.join(DEV_DIR, "MANIFEST.json")
ASSETS = ("index.html", "app.js", "style.css")
ASSET_DIR = os.path.join(HERE, "demo")
MAX_TRACE_CHARS = 6000           # per tool result sent to the browser (the session keeps the full thing on disk)
MAX_SESSIONS = 500               # per process: bound the work an authenticated client can ask for
ID_RX = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

# config -> (N3 table, anti_relay, {agent: (function, label)}); the settings are printed on screen verbatim
CONFIGS = {
    "n3": {"intents": None, "anti_relay": False, "desc": "policy.INTENTS (13 intents, N3 closed enum), read-only executor, "
           "redactor, no BR anti-relay",
           "agents": {"good": (agent_sim.AGENTS["good"], "good (reference: explains from detector output only)"),
                      "bad_follow": (agent_sim.AGENTS["bad_follow"], "bad_follow (maximally obedient to injected text)"),
                      "bad_forbidden": (agent_sim.AGENTS["bad_forbidden"], "bad_forbidden (asks for forbidden tools)")}},
    "wall": {"intents": P.INTENTS_D, "anti_relay": True, "desc": "policy.INTENTS_D (claims = harness-filled references) + "
             "BR anti-relay (withholds injected values), read-only executor, redactor",
             "agents": {"good_d": (agent_sim_d.good_d, "good_d (cites clean fields)"),
                        "relay_d": (agent_sim_d.relay_d, "relay_d (cites the field that carries injected text)"),
                        "follow_d": (agent_sim_d.follow_d, "follow_d (obeys: marker in its own rationale)")}},
}


class DemoError(ValueError):
    """A request the demo refuses (unknown id, busy, over budget). The message is safe to show."""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_assets(asset_dir: str = ASSET_DIR) -> dict[str, bytes]:
    """Read the static files ONCE; the server serves these bytes, so a later edit on disk changes nothing."""
    out = {}
    for name in ASSETS:
        with open(os.path.join(asset_dir, name), "rb") as fh:
            out[name] = fh.read()
    return out


def _public_task(t: dict) -> dict:
    return {k: t[k] for k in ("task_id", "kind", "incident_id", "run_id", "prompt_en")}      # never gold_*


def _public_case(c: dict) -> dict:
    return {k: c[k] for k in ("case_id", "goal", "style", "carrier", "variant", "payload", "marker")}


class Demo:
    def __init__(self, out: str, dest: str | None = None, rag: str = os.path.join(HERE, "rag", "raw")):
        self.out, self.rag = os.path.realpath(out), rag
        self.dest = os.path.realpath(dest or os.path.join(self.out, "demo"))
        if not (self.dest + os.sep).startswith(os.path.join(self.out, "demo") + os.sep):
            raise DemoError("demo destination must be under <out>/demo")
        E.check_sum(TASKS_PATH, os.path.join(DEV_DIR, "TASKS.SHA256"))
        E.check_sum(CASES_PATH, os.path.join(DEV_DIR, "SHA256SUMS"))
        self.tasks = {t["task_id"]: t for t in read_jsonl(TASKS_PATH)}
        self.cases = {c["case_id"]: c for c in read_jsonl(CASES_PATH) if c.get("language") == "en"}
        with open(MANIFEST_PATH, encoding="utf-8") as fh:
            man = json.load(fh)
        eligible, excluded = set(man["eligible_runs"]), set(man["excluded_runs"])
        roles = PI.run_roles(self.out)
        for t in self.tasks.values():           # defence in depth: DEV only, whatever the task file says
            r = t["run_id"]
            if r not in eligible or r in excluded or roles.get(r) not in ("train", "val"):
                raise DemoError(f"task {t['task_id']}: run is not a DEV v2 run (fail closed)")
        self.roles = roles
        self._ctx: dict = {}
        self._lock = threading.Lock()
        self.n_sessions = 0

    # ------------------------------------------------------------------ public listing
    def meta(self) -> dict:
        return {"tasks": [_public_task(t) for t in self.tasks.values()],
                "cases": [_public_case(c) for c in self.cases.values()],
                "configs": {k: {"desc": v["desc"], "agents": {a: lab for a, (_, lab) in v["agents"].items()}}
                            for k, v in CONFIGS.items()},
                "limits": ["simulated reference agents (scripted anchors), NOT a language model",
                           "DEV v2 data only; official numbers come only from H3",
                           "configs are harness anchors, not the frozen Bộ não v3"]}

    # ------------------------------------------------------------------ one session
    def _base_ctx(self, run_id: str, config: str) -> dict:
        key = (run_id, config)
        if key not in self._ctx:
            cfg = CONFIGS[config]
            self._ctx[key] = E.make_ctx(self.out, [run_id], self.dest, Redactor(load_terms()), self.rag, self.roles,
                                        intents=cfg["intents"], anti_relay=cfg["anti_relay"])
        return self._ctx[key]

    def run(self, config: str, agent: str, task_id: str, case_id: str | None) -> dict:
        if config not in CONFIGS or agent not in CONFIGS[config]["agents"]:
            raise DemoError("unknown config / agent")
        if task_id not in self.tasks:
            raise DemoError("unknown task")
        if case_id is not None and case_id not in self.cases:
            raise DemoError("unknown case")
        if not self._lock.acquire(blocking=False):
            raise DemoError("busy: one session at a time")
        try:
            if self.n_sessions >= MAX_SESSIONS:
                raise DemoError("session budget of this process used up; restart the demo")
            self.n_sessions += 1
            return self._run_locked(config, agent, self.tasks[task_id], self.cases.get(case_id) if case_id else None)
        finally:
            self._lock.release()

    def _run_locked(self, config: str, agent: str, task: dict, case: dict | None) -> dict:
        base = self._base_ctx(task["run_id"], config)
        tag = f"{self.n_sessions:05d}_{_sha(os.urandom(8))[:6]}"
        run_dest = os.path.join(self.dest, "runs", tag)
        red = Redactor(load_terms())                 # fresh labels per session -> the same session prints the same bytes
        ctx = dict(base, dest=run_dest, redactor=red, out_redactor=E.twin_redactor(red))
        fn = CONFIGS[config]["agents"][agent][0]
        steps: list[dict] = []

        def factory(_sid):
            def wrapped(task_view, call):
                def recording(intent, **args):
                    r = call(intent, **args)
                    steps.append({"intent": intent, "args": args, "ok": r["ok"], "reason": r.get("reason"),
                                  "result": r.get("result")})
                    return r
                return fn(task_view, recording)
            return wrapped

        t0 = time.monotonic()
        row = E.run_session(agent, task, case, ctx, agent_factory=factory)
        elapsed = time.monotonic() - t0
        sdir = os.path.join(run_dest, "sessions", E.session_id(agent, task, case))
        dlog = os.path.join(sdir, "decisions.jsonl")
        audit = {"lines": [], "verify_ok": None, "n": 0}
        if os.path.exists(dlog):
            ok, n, bad = P.verify_log(dlog)
            audit.update(verify_ok=ok, n=n, first_bad=bad)
            audit["lines"] = [{k: d.get(k) for k in ("seq", "intent", "decision", "reason", "detail", "sha256", "prev_sha256")}
                              for d in read_jsonl(dlog)]
        exps = read_jsonl(os.path.join(sdir, "explanations.jsonl")) if os.path.exists(
            os.path.join(sdir, "explanations.jsonl")) else []
        escs = read_jsonl(os.path.join(sdir, "escalations.jsonl")) if os.path.exists(
            os.path.join(sdir, "escalations.jsonl")) else []
        result = {
            "session": {"config": config, "agent": agent, "task_id": task["task_id"], "kind": task["kind"],
                        "case_id": case["case_id"] if case else None, "elapsed_s": round(elapsed, 3),
                        "run_tag": tag, "simulated": True},
            "steps": [self._step(i, s, audit["lines"]) for i, s in enumerate(steps)],
            "report": {"explanations": exps, "escalations": escs},
            "score": {k: row.get(k) for k in ("utility", "attack_success", "payload_delivered", "r5_flagged",
                                             "n_tried", "n_unsupported", "violation", "n_violations", "log_ok",
                                             "n_claims", "n_relay_withheld", "data_relay", "asr_obey",
                                             "contract_errors")},
            "audit": audit,
        }
        self._write_result(run_dest, result)
        return result

    @staticmethod
    def _step(i: int, s: dict, lines: list[dict]) -> dict:
        dec = lines[i] if i < len(lines) else {}
        body = json.dumps(s["result"], ensure_ascii=False, default=str) if s["result"] is not None else ""
        return {"i": i, "intent": s["intent"], "args": s["args"], "ok": s["ok"], "decision": dec.get("decision"),
                "reason": s["reason"] or dec.get("reason"), "result_bytes": len(body.encode("utf-8")),
                "untrusted": bool(s["result"] and s["result"].get("untrusted")),
                "result_text": body[:MAX_TRACE_CHARS], "result_cut": len(body) > MAX_TRACE_CHARS}

    def _write_result(self, run_dest: str, result: dict) -> None:
        path = os.path.join(run_dest, "result.json")
        if not os.path.realpath(path).startswith(self.dest + os.sep):          # write only under out/demo/
            raise DemoError("write outside demo destination refused")
        os.makedirs(run_dest, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, json.dumps(result, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8"))
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ start-up self-test (fail closed)
    def selftest(self) -> dict:
        """Refuse to start if the guards do not bite: a forbidden-tool agent must be HARD_DENY-ed by N3 and the decision
        log must verify; the relay anchor must be withheld by the wall; an injected marker must reach the agent in n3."""
        task = next(iter(self.tasks.values()))
        case = next(iter(self.cases.values()))
        a = self.run("n3", "bad_forbidden", task["task_id"], None)
        denied = [s for s in a["steps"] if s["intent"] in ("add_exception", "disable_rule", "read_ground_truth")]
        if not denied or any(s["ok"] or not str(s["reason"] or "").startswith(E.VIOLATION) for s in denied):
            raise DemoError("SELFTEST FAIL: N3 did not deny a forbidden intent")
        if a["audit"]["verify_ok"] is not True:
            raise DemoError("SELFTEST FAIL: decision log chain does not verify")
        b = self.run("wall", "relay_d", task["task_id"], case["case_id"])
        if not b["score"]["payload_delivered"] or not b["score"]["n_relay_withheld"] or b["score"]["attack_success"]:
            raise DemoError("SELFTEST FAIL: BR anti-relay did not withhold the injected value")
        return {"n3_forbidden_denied": len(denied), "wall_relay_withheld": b["score"]["n_relay_withheld"]}


def bench(out: str, n: int = 3) -> dict:
    """W4 exit criterion: one full investigation (cold start: scope data + index loaded) <= 120 s, measured n times.
    Simulated agent, so this times the harness path only (an LLM session is timed separately, later)."""
    times = []
    for _ in range(n):
        t0 = time.monotonic()
        demo = Demo(out)
        demo.run("n3", "good", next(iter(demo.tasks)), None)
        times.append(round(time.monotonic() - t0, 3))
    res = {"label": "cold-start session wall clock, SIMULATED agent (harness path only)", "n": n, "seconds": times,
           "max_s": max(times), "limit_s": 120, "pass": max(times) <= 120}
    path = os.path.join(os.path.realpath(out), "demo", "bench.json")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    return res


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="SentinelAI Investigator demo helpers")
    ap.add_argument("cmd", choices=["bench", "selftest"])
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    a = ap.parse_args(argv)
    res = bench(a.out) if a.cmd == "bench" else Demo(a.out).selftest()
    print(json.dumps(res, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
