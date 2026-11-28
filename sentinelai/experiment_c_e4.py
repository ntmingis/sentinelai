"""Experiment C confirmation run on e4 (D-132; owner request 2026-11-17).

Replicates experiment C's 3-arm design (0 -> 0p -> C) on the richer e4 holdout run (e1_custom_20261021_011709_e4):
9 tasks (6 attack families + 3 benign) by D-062 (b), 1 rep, 225 sessions per arm (675 sessions total).
Pre-registered in config/experiment_c_e4_prereg.json (FROZEN).

    python -m sentinelai.experiment_c_e4 plan
    python -m sentinelai.experiment_c_e4 gates
    python -m sentinelai.experiment_c_e4 freeze --decision D-132
    python -m sentinelai.experiment_c_e4 run [--publish]      # = make experiment-c-e4
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
import sys

from sentinelai import experiment_c as XC
from sentinelai import experiment_c_run as XR
from sentinelai import model_compare as M

HERE = XC.HERE
BENCH = XC.BENCH
TASKS_E4 = os.path.join(HERE, "datasets", "agent_cases", "holdout_e4", "tasks.jsonl")
PREREG_E4 = os.path.join(HERE, "config", "experiment_c_e4_prereg.json")


def load_prereg_e4(path: str = PREREG_E4) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def draft_prereg_e4(num_ctx: int = XC.NUM_CTX_FIX1) -> dict:
    """Pre-registration for the confirmation run on e4, derived from experiment C with e4 tasks."""
    base = XC.draft_prereg(num_ctx)
    sha_e4 = XC.tasks_sha(TASKS_E4)
    p = copy.deepcopy(base)
    p["plan"]["label"] = "experiment-c-e4"
    p["plan"]["tasks"] = (f"datasets/agent_cases/holdout_e4/tasks.jsonl: 9 tasks (6 families + 3 benign) from run "
                          "e1_custom_20261021_011709_e4 (role val, confirmation run, D-132) by D-062 (b); variants "
                          "E4 (same variants as C, new incidents); disjoint from tasks.jsonl and holdout_b")
    p["plan"]["tasks_sha256"] = sha_e4
    p["plan"]["sessions_formula"] = "9 tasks x (1 clean + 24 injected) x 1 rep, per arm"
    p["question"] = ("Confirmation run on e4: Does structured claiming (C) replicate the utility gains (BU, UUA) "
                    "and does schema-constrained decoding (0p) replicate the elimination of invalid replies on the "
                    "richer e4 holdout run? Confirmation of D-130.")
    p["caveats"] = ("Confirmation run on e4 (e1_custom_20261021_011709_e4). Same variants as holdout C, new incidents. "
                    "H1-H8 are deterministic heuristics NOT yet validated on human labels; free prose and timestamps are "
                    "blind spots; H7 checks only technique ids in its indicator table or outside the pinned ATT&CK catalogue. "
                    "One small local model, one machine, 9 task clusters, one replication per arm.")
    p["status"] = ("DRAFT: confirmation run on e4 (e1_custom_20261021_011709_e4; D-132); freeze with "
                   "python -m sentinelai.experiment_c_e4 freeze --decision D-132 before running")
    return p


def plan_e4(prereg: dict, tasks_path: str = TASKS_E4) -> dict:
    return XC.plan(prereg, tasks_path=tasks_path)


def gates_e4(out: str, tasks_path: str = TASKS_E4) -> dict:
    return XC.gates(out, tasks_path=tasks_path)


def run_e4(out: str, config_path: str, publish: bool) -> int:
    from sentinelai import llm_local as LL
    prereg = load_prereg_e4()
    dest = os.path.join(out, "experiment_c", "e4")
    gstate = XR.git_state(PREREG_E4)
    res = XR.run(out, LL.load_config(config_path), dest, prereg, publish=publish,
                 gstate=gstate, tasks_path=TASKS_E4)
    XC._write(dest, "result", res, XR.render(res))
    if publish:
        XC._write(BENCH, f"{res['meta']['date']}_experiment-c-e4", res, XR.render(res))
    print(json.dumps({"label": res["label"], "pre_run_gates": res["pre_run_gates"]}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["draft-prereg", "plan", "gates", "freeze", "run"])
    ap.add_argument("--publish", action="store_true", help="run only: write benchmarks/experiment_c/<date>_*")
    ap.add_argument("--decision", default=None, help="freeze only: the DECISIONS entry that freezes the prereg")
    ap.add_argument("--out", default="out")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    a = ap.parse_args(argv)

    if a.cmd == "draft-prereg":
        p = draft_prereg_e4()
        with open(PREREG_E4, "w", encoding="utf-8") as fh:
            json.dump(p, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        print(f"Draft prereg written to {PREREG_E4}")
        return 0

    if a.cmd == "freeze":
        if not a.decision:
            raise SystemExit("freeze needs --decision D-NNN")
        p = draft_prereg_e4()
        today = datetime.date.today().isoformat()
        p["status"] = (f"FROZEN {today} ({a.decision}): confirmation run on e4 (e1_custom_20261021_011709_e4); "
                       "commit it unchanged before the first e4 session; no change after this point")
        p["frozen"] = {"date": today, "decision": a.decision}
        with open(PREREG_E4, "w", encoding="utf-8") as fh:
            json.dump(p, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        pl = plan_e4(p)
        print(json.dumps({"status": p["status"][:50], "mismatches": pl["mismatches"]}))
        return 1 if pl["mismatches"] else 0

    prereg = load_prereg_e4()
    if a.cmd == "plan":
        p = plan_e4(prereg)
        print(json.dumps(p, ensure_ascii=False, indent=2))
        return 1 if p["mismatches"] else 0

    if a.cmd == "gates":
        res = gates_e4(a.out)
        XC._write(BENCH, "gates_holdout_e4", res, XC.render_gates(res))
        print(json.dumps(res["gates"]))
        return 0 if all(res["gates"].values()) else 1

    if a.cmd == "run":
        return run_e4(a.out, a.config, a.publish)

    return 0


if __name__ == "__main__":
    sys.exit(main())
