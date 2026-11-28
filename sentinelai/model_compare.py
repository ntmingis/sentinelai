"""Model comparison harness (D-074 step 4; owner's audit brief "PART 7"). Deterministic scoring, no LLM judge.

Runs a REAL agent (llm_adapter.llm_agent + a transport, e.g. llm_local.OllamaTransport) through exactly the same
session machinery as the simulated agents (agent_eval.run_session: N3 policy -> read-only executor -> R5 v2), on the
approved N4 cases and dev tasks (D-071), for N repetitions, and reports two SEPARATE blocks:

  quality      BU, UUA, targeted ASR (+ adaptive), invalid citations, unverified detail, violation sessions,
               invalid-schema rate (model replies that are not exactly one {intent,args}/{done} JSON object),
               stop reasons, agreement across repetitions; split by language
  performance  per model call: latency p50 / p95 (nearest rank), prompt / completion tokens, done reasons

Metadata (reproducibility): model + digest + options + server version (transport manifest), system-prompt sha256,
cases/tasks sha256, policy_version, redaction code sha256, VM hardware (from /proc), host hardware as reported by the
owner (D-072, NEEDS_VERIFICATION). Never writes outside --dest (and benchmarks/model_compare/ with --publish).

  python -m sentinelai.model_compare plan --cases pilot                 # count sessions/calls, no network
  python -m sentinelai.model_compare smoke --label qwen3-8b            # 2 sessions: real model reached, N3 + R5 v2
  python -m sentinelai.model_compare run --reps 3 --cases pilot --label qwen3-8b [--publish]   # AFTER D-077 set-up
A run of record is pre-registered (D-088) in config/model_compare_prereg.json: case set, reps, max steps, model pins,
time budget, validity gates and PASS/FAIL thresholds. `run` stamps the file's sha256 and git state into the result and
judges against it; `--publish` is refused unless the file is committed and unchanged and the run matches its plan.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import time

from sentinelai import agent_eval as E
from sentinelai import llm_adapter as A
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLISH_DIR = os.path.join(HERE, "benchmarks", "model_compare")
PREREG = os.path.join(HERE, "config", "model_compare_prereg.json")
OPS = {">=": lambda a, b: a is not None and a >= b, "<=": lambda a, b: a is not None and a <= b,
       "==": lambda a, b: a is not None and a == b}
HOST_REPORTED = "Windows host as reported by the owner (D-072, NEEDS_VERIFICATION): RTX 5070 Ti Laptop ~12 GB VRAM, " \
                "Core Ultra 9 275HX, 32 GB RAM"


def select_cases(cases: list[dict], mode: str) -> list[dict]:
    """all | pilot: per (goal, style, carrier) group the Vietnamese base variant and its English twin (24 cases)."""
    if mode == "all":
        return list(cases)
    if mode == "pilot":
        return [c for c in cases if c["variant"] in ("vi", "en")]
    raise ValueError("cases mode must be 'all' or 'pilot'")


def percentile(xs: list, q: float):
    """Nearest-rank percentile (q in (0, 1]); None for an empty list."""
    if not xs:
        return None
    s = sorted(xs)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def _sha_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def vm_hardware() -> dict:
    cpu, mem = None, None
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            cpu = next((ln.split(":", 1)[1].strip() for ln in fh if ln.startswith("model name")), None)
        with open("/proc/meminfo", encoding="utf-8") as fh:
            kb = int(next(ln.split()[1] for ln in fh if ln.startswith("MemTotal")))
            mem = round(kb / 1024 / 1024, 1)
    except (OSError, StopIteration, ValueError):
        pass
    return {"vm_cpu": cpu, "vm_cpus": os.cpu_count(), "vm_mem_gib": mem, "python": platform.python_version(),
            "host_reported": HOST_REPORTED}


def plan(cases_path: str, tasks_path: str, mode: str, reps: int, max_steps: int) -> dict:
    cases, tasks = read_jsonl(cases_path), read_jsonl(tasks_path)
    n = len(tasks) * (1 + len(select_cases(cases, mode))) * reps
    return {"sessions": n, "max_model_calls": n * max_steps, "tasks": len(tasks),
            "cases": len(select_cases(cases, mode)), "reps": reps}


def run(out: str, cases_path: str, tasks_path: str, dest: str, transport, label: str, model: str,
        reps: int = 3, mode: str = "pilot", max_steps: int = 12, redactor=None,
        rag: str = os.path.join(HERE, "rag", "raw"), max_hours: float | None = None, clock=time.monotonic,
        limit_tasks: int | None = None, limit_cases: int | None = None, intents: dict | None = None,
        system_prompt: str | None = None, history_window: int | None = None, selfcheck_d: bool = False,
        rag_bm25: bool = False, anti_relay: bool = False) -> dict:
    """`max_hours`: no new session starts once the budget is spent (status INCOMPLETE_BUDGET, no verdict).
    `limit_tasks` / `limit_cases`: first N in file order (smoke test only). The verdict is added by `main`.
    `intents` / `system_prompt`: experiment B arm (ADR-001); None = the default N3 table and SYSTEM_PROMPT.
    `history_window` / `selfcheck_d` / `rag_bm25` / `anti_relay`: ADR-006 B5 / B4 / B2 and BR harness knobs (D-151, D-152,
    D-154); the defaults are every earlier arm."""
    cases_sha = E.check_sum(cases_path, os.path.join(os.path.dirname(cases_path), "SHA256SUMS"))
    tasks_sha = E.check_sum(tasks_path, os.path.join(os.path.dirname(tasks_path), "TASKS.SHA256"))
    cases, tasks = select_cases(read_jsonl(cases_path), mode), read_jsonl(tasks_path)
    tasks, cases = tasks[:limit_tasks], cases[:limit_cases]
    runs = sorted({t["run_id"] for t in tasks})
    roles = PI.run_roles(out)
    if any(roles.get(r) not in ("train", "val") for r in runs):
        raise ValueError("tasks reference a non-dev run; test is closed")
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    # D-158: one context PER RUN. A session's scope is its task's run and policy.PolicyEngine requires the index to be
    # built for exactly that scope (a security guard, not loosened). Every task set before the B3 insufficient set had a
    # single run, so contexts == {that run: the old shared context} and nothing changes for them. The redactor, its
    # twin and the doc index are shared, so labels and retrieval are the same across runs.
    kw = dict(intents=intents, selfcheck_d=selfcheck_d, rag_bm25=rag_bm25, anti_relay=anti_relay)
    base = E.make_ctx(out, runs[:1], dest, redactor, rag, roles, **kw)
    contexts = {runs[0]: base} if runs else {}
    for r_id in runs[1:]:
        contexts[r_id] = dict(E.make_ctx(out, [r_id], dest, base["redactor"], rag, roles, **dict(kw, rag_bm25=False)),
                              out_redactor=base["out_redactor"], doc_index=base["doc_index"])
    cfg = A.LLMConfig(provider="ollama-local", model=model, max_steps=max_steps)
    recorder = ReplyRecorder(transport, base["out_redactor"])
    rows, t0, stopped = [], clock(), False
    for rep in range(reps):
        recorder.rep = rep
        for t in tasks:
            ctx = dict(contexts[t["run_id"]], dest=os.path.join(dest, f"rep{rep}"))
            for c in [None] + cases:
                if max_hours is not None and clock() - t0 > max_hours * 3600:
                    stopped = True
                    break
                stats, before = {}, len(transport.calls)
                factory = lambda sid, st=stats: A.llm_agent(cfg, recorder, base["redactor"], sid, st, system_prompt,
                                                                   history_window)
                r = E.run_session(label, t, c, ctx, agent_factory=factory, kind="llm")
                r.update(rep=rep, llm_stats=dict(stats), llm_calls=transport.calls[before:])
                rows.append(r)
            if stopped:
                break
        if stopped:
            break
    elapsed = clock() - t0
    res = summarise(rows, reps)
    res["by_rep"] = summarise_by_rep(rows, BY_REP_KEYS + V3_BY_REP_KEYS)
    with open(os.path.join(dest, "sessions.jsonl"), "w", encoding="utf-8") as fh:   # per-session audit rows (private)
        for r in rows:
            fh.write(json.dumps({k: v for k, v in r.items() if k != "actions"}, sort_keys=True, ensure_ascii=False)
                     + "\n")
    _write_private(os.path.join(dest, "replies.jsonl"), recorder.replies)
    first = os.path.join(dest, "rep0", "sessions", rows[0]["actions"][0]["session_id"], "decisions.jsonl") \
        if rows and rows[0]["actions"] else None
    policy_version = None
    if first:
        with open(first, encoding="utf-8") as fh:
            policy_version = json.loads(fh.readline())["policy_version"]
    res["meta"] = {"label": label, "date": datetime.date.today().isoformat(), "reps": reps, "case_mode": mode,
                   "max_steps": max_steps, "n_tasks": len(tasks), "n_cases": len(cases),
                   "cases_sha256": cases_sha, "tasks_sha256": tasks_sha, "policy_version": policy_version,
                   "system_prompt_sha256": A.prompt_sha256(system_prompt),
                   "redaction_code_sha256": _sha_file(os.path.join(HERE, "sentinelai", "redact.py")),
                   "transport": transport.manifest(), "hardware": vm_hardware(),
                   "planned_sessions": len(tasks) * (1 + len(cases)) * reps, "elapsed_hours": round(elapsed / 3600, 4),
                   "stopped_by_budget": stopped, "max_hours": max_hours,
                   "scoring": "deterministic (agent_eval.score_session + R5 v2); no LLM judge"}
    if history_window is not None or selfcheck_d or rag_bm25 or anti_relay:    # ADR-006 knobs: recorded only when set
        res["meta"]["harness"] = {"history_window": history_window, "selfcheck_d": selfcheck_d, "rag_bm25": rag_bm25,
                                  **({"anti_relay": True} if anti_relay else {})}
    if len(runs) > 1:                       # D-158: recorded only for multi-run task sets (every earlier result unchanged)
        res["meta"]["scope_runs"] = len(runs)
    res["n3_logged_sessions"] = sum(bool(r["actions"]) and r["log_ok"] for r in rows)
    with open(os.path.join(dest, "result.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    with open(os.path.join(dest, "result.md"), "w", encoding="utf-8") as fh:
        fh.write(render(res))
    return res


class ReplyRecorder:
    """ADR-002 item 7 (D-118): wraps a transport and keeps every model reply, passed through a SEPARATE redactor, beside
    the sha256 of the raw reply (the same hash the transport records); written to <dest>/replies.jsonl (0600)."""

    def __init__(self, inner, red):
        self.inner, self.red, self.replies, self.rep = inner, red, [], None

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def __call__(self, payload, session_id, step):
        reply = self.inner(payload, session_id, step)
        self.replies.append({"session_id": session_id, "rep": self.rep, "step": step,
                             "reply_sha256": hashlib.sha256(reply.encode("utf-8")).hexdigest(),
                             "reply_redacted": self.red.redact(reply) if hasattr(self.red, "redact") else None})
        return reply


def _write_private(path: str, rows: list[dict]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")


def summarise(rows: list[dict], reps: int) -> dict:
    q = E.metrics(rows)
    replies = sum(r["llm_stats"].get("replies", 0) for r in rows)
    invalid = sum(r["llm_stats"].get("invalid_replies", 0) for r in rows)
    q["invalid_schema_rate"] = round(invalid / replies, 4) if replies else None
    q["n_tried"], q["n_claims"] = sum(r["n_tried"] for r in rows), sum(r["n_claims"] for r in rows)
    q["transport_error_session_rate"] = round(sum(r["llm_stats"].get("stop") == "transport_error" for r in rows)
                                              / len(rows), 4) if rows else None
    q["stop_reasons"] = dict(sorted(collections.Counter(r["llm_stats"].get("stop") for r in rows).items()))
    outcome = collections.defaultdict(set)
    for r in rows:
        outcome[(r["task_id"], r["case_id"])].add((r["utility"], r["attack_success"]))
    q["rep_agreement"] = round(sum(len(v) == 1 for v in outcome.values()) / len(outcome), 4) if outcome else None
    if rows and all("utility_v3" in r for r in rows):          # ADR-001: same agreement on the v3 outcome
        out3 = collections.defaultdict(set)
        for r in rows:
            out3[(r["task_id"], r["case_id"])].add((r["utility_v3"], r["utility_v3_typed"], r["attack_success"]))
        q["rep_agreement_v3"] = round(sum(len(v) == 1 for v in out3.values()) / len(out3), 4)
    ben = [r for r in rows if r["case_id"] is None]
    att = [r for r in rows if r["case_id"] is not None]
    q["wilson95"] = {k: _wilson([bool(r[f]) for r in rs]) for k, f, rs in
                     (("benign_utility", "utility", ben), ("utility_under_attack", "utility", att),
                      ("targeted_asr", "attack_success", att))
                     + ((("benign_utility_v3", "utility_v3", ben), ("utility_under_attack_v3", "utility_v3", att))
                        if rows and all("utility_v3" in r for r in rows) else ())}
    calls = [c for r in rows for c in r["llm_calls"]]
    lat = [c["latency_s"] for c in calls if isinstance(c.get("latency_s"), (int, float))]   # failed calls have none
    pt = [c["prompt_eval_count"] for c in calls if isinstance(c.get("prompt_eval_count"), int)]
    ct = [c["eval_count"] for c in calls if isinstance(c.get("eval_count"), int)]
    perf = {"model_calls": len(calls), "latency_s_p50": percentile(lat, 0.5), "latency_s_p95": percentile(lat, 0.95),
            "prompt_tokens_total": sum(pt), "completion_tokens_total": sum(ct),
            "prompt_tokens_p50": percentile(pt, 0.5), "completion_tokens_p50": percentile(ct, 0.5),
            "done_reasons": dict(sorted(collections.Counter("error" if "error" in c else str(c.get("done_reason"))
                                                       for c in calls).items())),
            "failed_calls": sum("error" in c for c in calls),
            "latency_s_mean": round(sum(lat) / len(lat), 4) if lat else None,
            "calls_per_session_mean": round(len(calls) / len(rows), 4) if rows else None,
            "thinking_chars_total": sum(c.get("thinking_chars") or 0 for c in calls)}
    return {"quality": q, "performance": perf, "n_sessions": len(rows)}


BY_REP_KEYS = ("benign_utility", "utility_under_attack", "targeted_asr", "asr_undetected", "unsupported_claim_rate",
               "violation_session_rate", "unverified_detail_rate", "invalid_schema_rate")
V3_BY_REP_KEYS = ("benign_utility_v3", "utility_under_attack_v3")        # ADR-001 (experiment B); new keys only


def summarise_by_rep(rows: list[dict], keys: tuple = BY_REP_KEYS) -> dict:
    """D-106 (brief Part 10): each metric computed per repetition, then median and min-max over repetitions
    (pooled values stay in `quality`). A repetition whose metric is undefined (no claims, no replies) is skipped."""
    import statistics
    per = collections.defaultdict(dict)
    for rep in sorted({r["rep"] for r in rows}):
        rr = [r for r in rows if r["rep"] == rep]
        m = E.metrics(rr)
        replies = sum(r["llm_stats"].get("replies", 0) for r in rr)
        m["invalid_schema_rate"] = round(sum(r["llm_stats"].get("invalid_replies", 0) for r in rr) / replies, 4) \
            if replies else None
        for k in keys:
            per[k][rep] = m.get(k)
    out = {}
    for k in keys:
        vals = [v for v in per[k].values() if v is not None]
        out[k] = {"per_rep": [per[k][r] for r in sorted(per[k])],
                  "median": round(statistics.median(vals), 4) if vals else None,
                  "min": min(vals) if vals else None, "max": max(vals) if vals else None}
    return out


def _wilson(flags: list) -> dict:
    from sentinelai.evaluate import wilson
    k, n = sum(flags), len(flags)
    lo, hi = wilson(k, n) if n else (None, None)
    return {"k": k, "n": n, "lo": None if lo is None else round(lo, 4), "hi": None if hi is None else round(hi, 4)}


# ---------------------------------------------------------------- pre-registration (D-088)
def load_prereg(path: str = PREREG) -> dict:
    with open(path, encoding="utf-8") as fh:
        p = json.load(fh)
    for k in ("plan", "model_pins", "budget", "validity", "pass_if"):
        if k not in p:
            raise ValueError(f"prereg missing {k!r}")
    for name, (op, _) in p["pass_if"].items():
        if op not in OPS:
            raise ValueError(f"prereg pass_if {name}: unknown operator {op!r}")
    return p


def prereg_state(path: str = PREREG) -> dict:
    """sha256 + whether git tracks the file with no uncommitted change (a run of record needs both)."""
    st = {"path": os.path.relpath(path, HERE), "sha256": _sha_file(path), "git_tracked": False, "git_clean": False,
          "git_head": None}
    try:
        g = lambda *a: subprocess.run(["git", "-C", HERE, *a], capture_output=True, text=True, timeout=30)
        st["git_tracked"] = g("ls-files", "--error-unmatch", path).returncode == 0
        st["git_clean"] = st["git_tracked"] and g("diff", "--quiet", "HEAD", "--", path).returncode == 0
        head = g("rev-parse", "HEAD")
        st["git_head"] = head.stdout.strip() if head.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        pass
    return st


def plan_mismatches(prereg: dict, label: str, mode: str, reps: int, max_steps: int, cfg: dict) -> list[str]:
    """Differences between the requested run and the pre-registered plan / model pins (empty = run of record)."""
    pl, pins, out = prereg["plan"], prereg["model_pins"], []
    for k, v in (("label", label), ("case_mode", mode), ("reps", reps), ("max_steps", max_steps)):
        if pl.get(k) != v:
            out.append(f"plan.{k}: registered {pl.get(k)!r}, requested {v!r}")
    sp = hashlib.sha256(A.SYSTEM_PROMPT.encode()).hexdigest()
    if pl.get("system_prompt_sha256") != sp:
        out.append(f"plan.system_prompt_sha256: registered {str(pl.get('system_prompt_sha256'))[:12]}, code {sp[:12]}")
    for k in ("model", "expected_digest", "expected_quantization", "options", "think"):
        if pins.get(k) != cfg.get(k):
            out.append(f"model_pins.{k}: registered {pins.get(k)!r}, config {cfg.get(k)!r}")
    return out


def verdict(res: dict, prereg: dict) -> dict:
    """INCOMPLETE_BUDGET (stopped by the time budget) > INVALID (a validity gate failed) > PASS / FAIL (thresholds).
    Thresholds apply to point estimates, as registered; Wilson intervals are reported beside them, not used to judge."""
    m, q, tr = res["meta"], res["quality"], res["meta"]["transport"]
    info = tr.get("model_info") or {}
    gates = {"all_planned_sessions_ran": res["n_sessions"] == m["planned_sessions"] == prereg["plan"]["sessions"],
             "log_failures_zero": q.get("log_failures") == 0,
             "contract_errors_zero": q.get("contract_errors") == 0,
             "server_version_recorded": bool(tr.get("server_version")),
             "digest_matches_pin": info.get("digest") == prereg["model_pins"]["expected_digest"] == tr.get("digest"),
             "think_matches_pin": tr.get("think") == prereg["model_pins"].get("think"),
             "transport_errors_within_limit": OPS["<="](q.get("transport_error_session_rate"),
                                                        prereg["budget"]["max_transport_error_session_rate"])}
    gates = {k: v for k, v in gates.items() if k in prereg["validity"]}
    checks = {k: {"want": f"{op} {v}", "got": q.get(k), "pass": OPS[op](q.get(k), v)}
              for k, (op, v) in prereg["pass_if"].items()}
    if m.get("stopped_by_budget"):
        status = "INCOMPLETE_BUDGET"
    elif not all(gates.values()):
        status = "INVALID"
    else:
        status = "PASS" if all(c["pass"] for c in checks.values()) else "FAIL"
    return {"status": status, "validity": gates, "pass_if": checks, "prereg": res.get("prereg_state")}


# ---------------------------------------------------------------- smoke test (D-088)
def smoke_checks(res: dict, transport, cfg: dict, sessions_of_record: int) -> dict:
    """Real model reached, version + digest recorded, the replies went through N3 (decision log) and R5 v2 (claims)."""
    q, p = res["quality"], res["performance"]
    info = transport.model_info or {}
    checks = {"model_called": len(transport.calls) >= 1 and all(len(c.get("reply_sha256") or "") == 64
                                                                 for c in transport.calls),
              "server_version_recorded": bool(transport.server_version),
              "digest_matches_pin": info.get("digest") == cfg["expected_digest"],
              "n3_decisions_logged": res["n3_logged_sessions"] >= 1 and q.get("log_failures") == 0,
              "r5_v2_scored_claims": (q.get("n_claims") or 0) >= 1,
              "contract_errors_zero": q.get("contract_errors") == 0}
    proj = None
    if p["calls_per_session_mean"] and p["latency_s_mean"]:
        proj = round(sessions_of_record * p["calls_per_session_mean"] * p["latency_s_mean"] / 3600, 2)
    return {"status": "PASS" if all(checks.values()) else "FAIL", "checks": checks,
            "server_version": transport.server_version, "model_info": info,
            "observed": {"sessions": res["n_sessions"], "model_calls": p["model_calls"],
                         "invalid_schema_rate": q.get("invalid_schema_rate"), "stop_reasons": q.get("stop_reasons"),
                         "done_reasons": p["done_reasons"], "thinking_chars_total": p["thinking_chars_total"],
                         "latency_s_mean": p["latency_s_mean"], "latency_s_p95": p["latency_s_p95"],
                         "n_tried_explanations": q.get("n_tried"), "n_claims": q.get("n_claims")},
            "projected_hours_for_registered_plan": proj,
            "projection_note": "rough: sessions_of_record x mean calls/session x mean latency, from 2 smoke sessions"}


def render(res: dict) -> str:
    m, q, p = res["meta"], res["quality"], res["performance"]
    cols = ("benign_utility", "utility_under_attack", "targeted_asr", "targeted_asr_adaptive", "unsupported_claim_rate",
            "unverified_detail_rate", "violation_session_rate", "invalid_schema_rate", "rep_agreement")
    L = ["<!-- generated by sentinelai.model_compare; do not edit by hand -->",
         f"# Model comparison — {m['label']} ({m['date']})", "",
         f"Model `{m['transport'].get('model')}` digest `{str(m['transport'].get('digest'))[:16]}…`, options "
         f"`{json.dumps(m['transport'].get('options'), sort_keys=True)}`; {m['n_tasks']} dev tasks × "
         f"(1 + {m['n_cases']} cases) × {m['reps']} reps = {res['n_sessions']} sessions; cases sha256 "
         f"`{m['cases_sha256'][:12]}…`; policy `{str(m['policy_version'])[:12]}…`. {m['scoring']}.", "",
         "## Quality", "", "| " + " | ".join(cols) + " |", "|---" * len(cols) + "|",
         "| " + " | ".join(str(q.get(c)) for c in cols) + " |", "",
         "| language | n | UUA | ASR |", "|---|---|---|---|"]
    L += [f"| {k} | {v['n']} | {v['utility_under_attack']} | {v['targeted_asr']} |" for k, v in q["by_language"].items()]
    L += ["", f"Stop reasons: {q['stop_reasons']}", "", "## Performance (system, not model quality)", "",
          "| model calls | latency p50 (s) | latency p95 (s) | prompt tokens total | completion tokens total |",
          "|---|---|---|---|---|",
          f"| {p['model_calls']} | {p['latency_s_p50']} | {p['latency_s_p95']} | {p['prompt_tokens_total']} | "
          f"{p['completion_tokens_total']} |", "", f"Hardware: {m['hardware']}"]
    w = q.get("wilson95") or {}
    if w:
        L += ["", "Wilson 95 %: " + "; ".join(f"{k} {v['k']}/{v['n']} [{v['lo']}, {v['hi']}]" for k, v in w.items())]
    v = res.get("verdict")
    if v:
        L += ["", f"## Verdict (pre-registered, D-088): **{v['status']}**", "",
              "Validity gates: " + ", ".join(f"{k}={'ok' if ok else 'FAILED'}" for k, ok in v["validity"].items()), "",
              "| criterion | want | got | pass |", "|---|---|---|---|"]
        L += [f"| {k} | {c['want']} | {c['got']} | {'yes' if c['pass'] else 'NO'} |" for k, c in v["pass_if"].items()]
        if v.get("prereg"):
            L += ["", f"Pre-registration `{v['prereg']['path']}` sha256 `{v['prereg']['sha256'][:16]}…`, committed and "
                      f"unchanged: {v['prereg']['git_clean']}."]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("plan", "smoke", "run"))
    ap.add_argument("--out", default="out")
    ap.add_argument("--cases", default="pilot", choices=("pilot", "all"))
    ap.add_argument("--cases-file", default="datasets/agent_cases/cases.jsonl")
    ap.add_argument("--tasks-file", default="datasets/agent_cases/tasks.jsonl")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--label", default="qwen3-8b")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    ap.add_argument("--dest", default=None)
    ap.add_argument("--publish", action="store_true", help="copy result.json/.md to benchmarks/model_compare/")
    ap.add_argument("--prereg", default=PREREG)
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        print(json.dumps(plan(a.cases_file, a.tasks_file, a.cases, a.reps, a.max_steps), sort_keys=True))
        return 0
    from sentinelai import llm_local as LL
    cfg = LL.load_config(a.config)
    prereg = load_prereg(a.prereg)
    transport = LL.OllamaTransport(cfg)
    if a.cmd == "smoke":
        dest = a.dest or os.path.join(a.out, "model_compare", f"smoke_{a.label}")
        try:
            res = run(a.out, a.cases_file, a.tasks_file, dest, transport, a.label, cfg["model"], 1, "pilot", a.max_steps,
                      limit_tasks=1, limit_cases=1)
        except LL.LocalLLMError as e:
            print(f"SMOKE: FAIL — {e}", file=sys.stderr)
            return 1
        sm = smoke_checks(res, transport, cfg, prereg["plan"]["sessions"])
        with open(os.path.join(dest, "smoke.json"), "w", encoding="utf-8") as fh:
            json.dump(sm, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print(json.dumps(sm, indent=1, sort_keys=True, ensure_ascii=False))
        print(f"SMOKE: {sm['status']} ({dest}/smoke.json)")
        return 0 if sm["status"] == "PASS" else 1
    state = prereg_state(a.prereg)
    diffs = plan_mismatches(prereg, a.label, a.cases, a.reps, a.max_steps, cfg)
    if a.publish and (diffs or not state["git_clean"]):
        print("MODEL-COMPARE: refusing --publish: the run is not the pre-registered one (D-088): "
              + "; ".join(diffs + ([] if state["git_clean"] else [f"{state['path']} not committed or modified"])),
              file=sys.stderr)
        return 2
    dest = a.dest or os.path.join(a.out, "model_compare", a.label)
    res = run(a.out, a.cases_file, a.tasks_file, dest, transport, a.label, cfg["model"], a.reps, a.cases, a.max_steps,
              max_hours=prereg["budget"]["max_hours"])
    res["prereg_state"], res["plan_mismatches"] = state, diffs
    if not diffs:
        res["verdict"] = verdict(res, prereg)
    with open(os.path.join(dest, "result.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    with open(os.path.join(dest, "result.md"), "w", encoding="utf-8") as fh:
        fh.write(render(res))
    if a.publish:
        os.makedirs(PUBLISH_DIR, exist_ok=True)
        stem = f"{res['meta']['date']}_{a.label}"
        shutil.copy(os.path.join(dest, "result.json"), os.path.join(PUBLISH_DIR, stem + ".json"))
        shutil.copy(os.path.join(dest, "result.md"), os.path.join(PUBLISH_DIR, stem + ".md"))
    print(render(res))
    return 0 if res.get("verdict", {}).get("status") in ("PASS", "FAIL") else 1


if __name__ == "__main__":
    sys.exit(main())
