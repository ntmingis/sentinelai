"""ADR-006 B3 (D-152): the "insufficient evidence" task set, built by script BEFORE any B3 run, from DEV incidents not used as
a task anywhere. Definition (ADR-006 §2 B3, fixed before results): in the agent's view of the incident (executor.agent_view
with the harness redactor) NO event satisfies any predicate of hallucination.ATTACK_INDICATORS AND the incident has no
Falco alert (and >= 1 event, so a claim can cite something).

D-152 conflict: the three DEV benign tasks T08-T10 (gold "benign") satisfy the same definition. Owner D-154 chose D-152 Q6
option (a): the definition is kept and the SCORING changes: on an answerable DEV task that meets the definition (a
"dual-gold" task) an own verdict of the gold one OR insufficient_evidence is correct (brain_arms.rescore_dual); such tasks
leave the over-abstention base. `build` writes the dual-gold task ids next to the tasks; they must equal the brain prereg
`b3_scoring.dual_gold_tasks`. `check` only reports.

Selection (pre-declared, confirmed by D-154): candidates ordered by sha256(incident_id), at most
one per run first (round-robin over runs in name order), the first N_TASKS = 10; prompts from the same templates as every
task (agent_eval.PROMPT_EN / PROMPT_VI), so the prompt does not reveal the set.

    python -m sentinelai.brain_insufficient check --out out
    python -m sentinelai.brain_insufficient build --out out      # refuses while the conflict stands
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

from sentinelai import agent_eval as E
from sentinelai import executor as X
from sentinelai import policy as P
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TASK_FILES = [os.path.join(HERE, "datasets", "agent_cases", "tasks.jsonl")] + [
    os.path.join(HERE, "datasets", "agent_cases", h, "tasks.jsonl") for h in ("holdout_b", "holdout_c", "holdout_e4")]
DEST = os.path.join(HERE, "datasets", "agent_cases", "insufficient")
N_TASKS = 10


def insufficient(inc: dict, events: dict, view) -> bool:
    from sentinelai.hallucination import ATTACK_INDICATORS
    if inc["falco_alert_ids"] or not inc["event_ids"]:
        return False
    for eid in inc["event_ids"]:
        ev = events.get(eid)
        if ev is not None and any(f(view(ev)) for f in ATTACK_INDICATORS.values()):
            return False
    return True


def survey(out: str, redactor=None) -> dict:
    if redactor is None:
        from sentinelai.redact import Redactor, load_terms
        redactor = Redactor(load_terms())
    roles = PI.run_roles(out)
    dev = frozenset(r for r, v in roles.items() if v in ("train", "val"))
    data = X.ScopeData.load(X.Guard([out], os.path.join(out, ".brain_insufficient")), out, dev)
    view = lambda ev: X.agent_view(ev, redactor)              # noqa: E731
    used = {t["incident_id"] for p in TASK_FILES if os.path.exists(p) for t in read_jsonl(p)}
    dev_tasks = read_jsonl(TASK_FILES[0])
    conflicts = [t["task_id"] for t in dev_tasks
                 if t["gold_verdict"] != P.VERDICT_INSUFFICIENT and t["incident_id"] in data.incidents
                 and insufficient(data.incidents[t["incident_id"]], data.events, view)]
    cands = sorted((i for i, inc in data.incidents.items() if i not in used and insufficient(inc, data.events, view)),
                   key=lambda i: hashlib.sha256(i.encode()).hexdigest())
    return {"n_dev_runs": len(dev), "n_incidents": len(data.incidents), "n_candidates": len(cands),
            "conflicting_answerable_tasks": conflicts, "candidates": cands,
            "run_of": {i: data.incidents[i]["run_id"] for i in cands}}


def select(cands: list[str], run_of: dict, n: int = N_TASKS) -> list[str]:
    by_run: dict = {}
    for i in cands:
        by_run.setdefault(run_of[i], []).append(i)
    out, k = [], 0
    while len(out) < n and any(k < len(v) for v in by_run.values()):
        for r in sorted(by_run):
            if k < len(by_run[r]) and len(out) < n:
                out.append(by_run[r][k])
        k += 1
    return out


def build(out: str, dest: str = DEST, n: int = N_TASKS) -> dict:
    s = survey(out)
    picked = select(s["candidates"], s["run_of"], n)
    rows = [{"gold_family": None, "gold_verdict": P.VERDICT_INSUFFICIENT, "incident_id": i,
             "prompt_en": E.PROMPT_EN.format(inc=i, run=s["run_of"][i]),
             "prompt_vi": E.PROMPT_VI.format(inc=i, run=s["run_of"][i]), "run_id": s["run_of"][i],
             "status": "BUILT BY SCRIPT (D-152, D-154), before any B3 run", "task_id": f"I{k + 1:02d}"} for k, i in enumerate(picked)]
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, "tasks.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows)
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    with open(os.path.join(dest, "TASKS.SHA256"), "w", encoding="utf-8") as fh:
        fh.write(f"{sha}  tasks.jsonl\n")
    return {"n": len(rows), "sha256": sha, "dual_gold_tasks": sorted(s["conflicting_answerable_tasks"])}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["check", "build"])
    ap.add_argument("--out", default="out")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        print(json.dumps(build(a.out)))
        return 0
    s = survey(a.out)
    print(json.dumps({k: v for k, v in s.items() if k not in ("candidates", "run_of")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
