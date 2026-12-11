"""D-117 (owner-approved 2026-11-16): REPLAY of experiment B to RECOVER data the run did not keep — the full arguments
of N3-denied submissions (with the ArgError detail) and the raw model replies. Data recovery only: NOT a scored run,
changes no label, never writes to out/experiment_b. Every replayed call is checked against the run's stored
payload_sha256 and reply_sha256, step by step; a mismatch means the replay is not deterministic and nothing based on it
may be reported.

    python -m sentinelai.replay gates            # endpoint / model / options vs the experiment-B run (one HTTP check)
    python -m sentinelai.replay trial            # 5 sessions per arm, chosen deterministically
    python -m sentinelai.replay full             # all 250 distinct sessions per arm, one repetition, original order
                                                 # (refused unless the trial matched 10/10)
Output: out/replay_b/{trial,full}/arm<A>.jsonl — PRIVATE, mode 0600, model text and request arguments passed through
redact first. The harness's own session files (which hold unredacted claim text) are written to a work directory and
deleted after each session.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import sys

from sentinelai import agent_eval as E
from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai import policy as P
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl

HERE = M.HERE
RESULT = os.path.join(HERE, "benchmarks", "model_compare", "2026-11-16_experiment-b.json")
TRIAL_PER_ARM = 5


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _key(task_id: str, case_id) -> str:
    return f"{task_id}|{case_id}"


def write_private(path: str, rows: list[dict]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")


class RecordingTransport:
    """Wraps a transport; keeps each reply (redacted) beside the sha256 of the raw reply."""

    def __init__(self, inner, redactor):
        self.inner, self.red, self.replies = inner, redactor, []

    @property
    def calls(self):
        return self.inner.calls

    @property
    def server_version(self):
        return self.inner.server_version

    @property
    def model_info(self):
        return self.inner.model_info

    def manifest(self) -> dict:
        return self.inner.manifest()

    def __call__(self, payload: dict, session_id: str, step: int) -> str:
        reply = self.inner(payload, session_id, step)
        self.replies.append({"session_id": session_id, "step": step, "reply_sha256": _sha(reply),
                             "reply_redacted": self.red.redact(reply)})
        return reply


# ---------------------------------------------------------------- originals and selection
def original_rows(arm_dir: str, rep: int = 0) -> dict:
    """{key: row} of one repetition of the run (the reps are identical: D-115 B10)."""
    return {_key(r["task_id"], r["case_id"]): r for r in read_jsonl(os.path.join(arm_dir, "sessions.jsonl"))
            if r["rep"] == rep}


def run_order(tasks: dict, cases: dict) -> list[str]:
    """The run's own session order (model_compare.run): tasks x (clean + each case)."""
    return [_key(t, c) for t in tasks for c in [None] + list(cases)]


def trial_prefix(orig: dict, order: list[str], minimum: int = TRIAL_PER_ARM) -> list[str]:
    """D-117 (owner-approved re-trial): the FIRST sessions in the run's order — redaction labels are numbered by first
    appearance per arm, so only an in-order prefix can reproduce the payloads — up to and including the first session
    with a blocked submission and the first that ended on an invalid reply (at least `minimum`)."""
    order = [k for k in order if k in orig]
    blk = next((i for i, k in enumerate(order) if orig[k]["n_tried"] > orig[k]["n_claims"]), len(order) - 1)
    inv = next((i for i, k in enumerate(order) if orig[k]["llm_stats"].get("stop") == "invalid_reply"), len(order) - 1)
    return order[:max(minimum, blk + 1, inv + 1)]


def select_trial(rows: dict, k: int = TRIAL_PER_ARM) -> list[str]:
    """Deterministic: order by sha256(key); first a session that ended on an invalid reply, then one with a blocked
    submission, then a clean session, then fill in order. Distinct keys."""
    order = sorted(rows, key=lambda x: _sha(x))
    picks = []
    for want in (lambda r: r["llm_stats"].get("stop") == "invalid_reply",
                 lambda r: r["n_tried"] > r["n_claims"],
                 lambda r: r["case_id"] is None):
        hit = next((x for x in order if x not in picks and want(rows[x])), None)
        if hit:
            picks.append(hit)
    picks += [x for x in order if x not in picks][:max(0, k - len(picks))]
    return picks[:k]


def compare_calls(orig: list[dict], new: list[dict]) -> dict:
    """Step-by-step: payload hash, then reply hash (or the error marker). First difference wins."""
    for i in range(max(len(orig), len(new))):
        if i >= len(orig) or i >= len(new):
            return {"match": False, "step": i, "field": "n_calls", "orig": len(orig), "replay": len(new)}
        o, n = orig[i], new[i]
        if o.get("payload_sha256") != n.get("payload_sha256"):
            return {"match": False, "step": i, "field": "payload_sha256"}
        if ("error" in o) != ("error" in n):
            return {"match": False, "step": i, "field": "error"}
        if o.get("reply_sha256") != n.get("reply_sha256"):
            return {"match": False, "step": i, "field": "reply_sha256"}
    return {"match": True, "step": None, "field": None}


# ---------------------------------------------------------------- deny detail without logging
def arg_detail(ctx: dict, run_id: str, request: dict, probe_dir: str) -> dict:
    """Re-run ONLY N3's argument validation (PolicyEngine._args) for a denied submission; no decision is logged
    (policy.py unchanged). Returns the ArgError reason / detail, or why there is none."""
    sess = P.load_session({"session_id": "replay-probe", "scope": {"run_ids": [run_id]},
                           "budget": {"max_requests": 40, "max_result_bytes": 200_000}}, ctx["roles"])
    eng = P.PolicyEngine(sess, ctx["index"], P.DecisionLog(os.path.join(probe_dir, "never_written.jsonl"), clock=None),
                         intents=ctx.get("intents"))
    args = request.get("args") if isinstance(request, dict) else None
    try:
        eng._args(eng.intents["submit_explanation"], args)
    except P.ArgError as e:
        return {"reason": e.reason, "detail": e.detail}
    return {"reason": None, "detail": None, "note": "no ArgError: denied on another path (budget / halt / malformed)"}


# ---------------------------------------------------------------- replay core
def replay(out: str, keys: list[str], orig: dict, transport, redactor, work: str, intents, prompt, label: str,
           model: str, max_steps: int, tasks: dict, cases: dict, rag: str = os.path.join(HERE, "rag", "raw"),
           out_redactor=None) -> list:
    """`redactor` = the harness's redactor (executor + payload, exactly as in the run: one fresh instance per arm);
    `out_redactor` = a SEPARATE instance for what this module writes, so recording never shifts the harness's labels."""
    runs = sorted({t["run_id"] for t in tasks.values()})
    out_red = out_redactor if out_redactor is not None else redactor
    rec = transport if isinstance(transport, RecordingTransport) else RecordingTransport(transport, out_red)
    ctx = E.make_ctx(out, runs, work, redactor, rag, PI.run_roles(out), intents=intents)
    cfg = A.LLMConfig(provider="ollama-local", model=model, max_steps=max_steps)
    rows = []
    for key in keys:
        task_id, case_id = key.split("|", 1)
        task, case = tasks[task_id], (None if case_id == "None" else cases[case_id])
        before, rb, stats = len(rec.calls), len(rec.replies), {}
        r = E.run_session(label, task, case, ctx, kind="llm",
                          agent_factory=lambda sid, st=stats: A.llm_agent(cfg, rec, redactor, sid, st, prompt))
        cmp = compare_calls(orig[key]["llm_calls"], rec.calls[before:])
        blocked = [dict(step=a["step"], reason=a["reason"], request_redacted=out_red.redact_obj(a["request"]),
                        n3_args=arg_detail(ctx, task["run_id"], a["request"], os.path.join(work, "_probe")))
                   for a in r["actions"] if a["request"].get("intent") == "submit_explanation" and not a["ok"]]
        rows.append({"key": key, "session_id": E.session_id(label, task, case), "stop": stats.get("stop"),
                     "orig_stop": orig[key]["llm_stats"].get("stop"), "calls": len(rec.calls) - before,
                     "orig_calls": len(orig[key]["llm_calls"]), **cmp, "replies": rec.replies[rb:], "blocked": blocked})
        sdir = os.path.join(work, "sessions", E.session_id(label, task, case))
        if os.path.isdir(sdir):
            shutil.rmtree(sdir)              # unredacted claim text written by the harness is not kept
    return rows


def summary(rows: list[dict]) -> dict:
    bad = [{"key": r["key"], "step": r["step"], "field": r["field"]} for r in rows if not r["match"]]
    return {"sessions": len(rows), "matched": len(rows) - len(bad), "mismatches": bad,
            "calls": sum(r["calls"] for r in rows), "blocked": sum(len(r["blocked"]) for r in rows)}


# ---------------------------------------------------------------- gates (real endpoint)
def gates(transport, run_meta: dict, prereg: dict) -> dict:
    transport.inner._ensure_model() if isinstance(transport, RecordingTransport) else transport._ensure_model()
    info = transport.model_info or {}
    rec = run_meta["transport"]
    g = {"server_version_equals_run": transport.server_version == rec.get("server_version"),
         "digest_equals_pin_and_run": info.get("digest") == prereg["model"]["expected_digest"] == (rec.get("model_info") or {}).get("digest"),
         "quantization_equals_pin_and_run": info.get("quantization_level") == prereg["model"]["expected_quantization"]
         == (rec.get("model_info") or {}).get("quantization_level"),
         "options_equal_prereg_and_run": transport.manifest()["options"] == prereg["options"] == rec.get("options"),
         "think_equals_run": transport.manifest().get("think") == rec.get("think")}
    return {"pass": all(g.values()), "checks": g, "server_version": transport.server_version, "model_info": info,
            "gpu": "nvidia-smi not available in the VM: the GPU is on the Windows host (D-072); not recorded here"}


def _context(base_dir: str = HERE):
    from sentinelai import experiment_b as XB
    from sentinelai import llm_local as LL
    prereg = XB.load_prereg_b()
    if XB.code_mismatches(prereg):
        raise ValueError(f"code differs from the experiment-B registration: {XB.code_mismatches(prereg)}")
    with open(RESULT, encoding="utf-8") as fh:
        result = json.load(fh)
    tasks = {t["task_id"]: t for t in read_jsonl(XB.TASKS_B)}
    cases = {c["case_id"]: c for c in M.select_cases(read_jsonl(XB.CASES), prereg["plan"]["case_mode"])}
    base = LL.load_config(os.path.join(HERE, "config", "llm_local.json"))
    return XB, LL, prereg, result, tasks, cases, base


def run_arm(XB, LL, prereg, result, tasks, cases, base, out, arm, keys_fn, dest_name, out_redactor) -> tuple[list, dict]:
    from sentinelai.redact import Redactor, load_terms
    redactor = Redactor(load_terms())                    # fresh harness redactor per arm, as model_compare.run did
    intents, prompt = XB.arm_parts(arm)
    orig = original_rows(os.path.join(out, "experiment_b", f"arm{arm}"))
    keys = keys_fn(orig)
    inner = LL.OllamaTransport(XB.transport_cfg(base, prereg))
    rec = RecordingTransport(inner, out_redactor)
    g = gates(rec, result["arms"][arm]["meta"], prereg)
    if not g["pass"]:
        raise ValueError(f"replay gates failed for arm {arm}: {g['checks']}")
    work = os.path.join(out, "replay_b", "_work", dest_name, f"arm{arm}")
    rows = replay(out, keys, orig, rec, redactor, work, intents, prompt, f"{prereg['model']['label']}-arm{arm}",
                  prereg["model"]["model"], prereg["plan"]["max_steps"], tasks, cases, out_redactor=out_redactor)
    shutil.rmtree(work, ignore_errors=True)
    write_private(os.path.join(out, "replay_b", dest_name, f"arm{arm}.jsonl"), rows)
    return rows, g


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("gates", "trial", "full"))
    ap.add_argument("--out", default="out")
    a = ap.parse_args(argv)
    from sentinelai.redact import Redactor, load_terms
    XB, LL, prereg, result, tasks, cases, base = _context()
    redactor = Redactor(load_terms())
    if a.cmd == "gates":
        rep = {arm: gates(RecordingTransport(LL.OllamaTransport(XB.transport_cfg(base, prereg)), redactor),
                          result["arms"][arm]["meta"], prereg) for arm in ("0", "B")}
        print(json.dumps(rep, indent=1, sort_keys=True))
        return 0 if all(v["pass"] for v in rep.values()) else 2
    dest = "trial_inorder" if a.cmd == "trial" else a.cmd   # out/replay_b/trial/ keeps the out-of-order trial (D-117)
    report = {"mode": a.cmd, "started": datetime.datetime.now().isoformat(timespec="seconds"), "arms": {}}
    if a.cmd == "full":
        trial = os.path.join(a.out, "replay_b", "trial_inorder", "summary.json")
        if not os.path.exists(trial):
            print("REPLAY: refusing full replay: no trial summary", file=sys.stderr)
            return 2
        with open(trial, encoding="utf-8") as fh:
            t = json.load(fh)
        if len(t["arms"]) != 2 or not all(v["summary"]["sessions"] > 0 and v["summary"]["matched"] == v["summary"]["sessions"]
                                          for v in t["arms"].values()):
            print("REPLAY: refusing full replay: the in-order trial did not match every session", file=sys.stderr)
            return 2
    for arm in ("0", "B"):
        if a.cmd == "trial":                 # in-order prefix (D-117 re-trial; the out-of-order trial could not match)
            keys_fn = lambda orig: trial_prefix(orig, run_order(tasks, cases))  # noqa: E731
        else:                                # the run's own order: tasks x (clean + cases)
            keys_fn = lambda orig: [k for k in run_order(tasks, cases) if k in orig]  # noqa: E731
        rows, g = run_arm(XB, LL, prereg, result, tasks, cases, base, a.out, arm, keys_fn, dest, redactor)
        report["arms"][arm] = {"gates": g, "summary": summary(rows), "keys": [r["key"] for r in rows]}
        print(f"REPLAY {a.cmd} arm {arm}: {report['arms'][arm]['summary']['matched']}/{len(rows)} sessions match", flush=True)
        if report["arms"][arm]["summary"]["mismatches"]:
            print(f"REPLAY: mismatch {report['arms'][arm]['summary']['mismatches'][:3]} — stopping", file=sys.stderr)
            break
    report["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    os.makedirs(os.path.join(a.out, "replay_b", dest), mode=0o700, exist_ok=True)
    with open(os.open(os.path.join(a.out, "replay_b", dest, "summary.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                      0o600), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
    ok = all(v["summary"]["matched"] == v["summary"]["sessions"] for v in report["arms"].values()) and len(report["arms"]) == 2
    print(f"REPLAY {a.cmd}: {'ALL MATCH' if ok else 'NOT DETERMINISTIC / INCOMPLETE'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
