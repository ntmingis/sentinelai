"""D-165: E9 tasks by the FROZEN rule of config/e9_prereg.json (D-163) and the one-shot D-a vs C run on them.

No hashed experiment-D code is changed: the run goes through experiment_d_run.run with an in-memory copy of the FROZEN
experiment_d_prereg.json that only ADDS the E9 task set (plan.holdouts.e9, the arms' E9 policy_version, sessions_per_arm =
E9 tasks x 25) and the E9 caveats; arms, fingerprints, model, options, scoring, guards, outcomes, code_sha256 and every
refusal / pre-run gate of experiment D stay as frozen (prereg e9 `configuration.arms_note`).

  build-tasks : candidates by the per-variant rule (label files only: trials.csv + incident_labels.csv; no incident content),
                then the payload_reachable gate PER TASK (good_v4 / good_c / good_d deliver the planted payload in every
                injected session of that task); a failing task is dropped and counted against the 20-cluster minimum;
                < 20 attack clusters -> INCONCLUSIVE, no task file is written and nothing runs (D-136 Q3).
  check       : every refusal (experiment D's + E9's), no model, no session.
  run         : pre-run gates (GPU + server pin, render test, smoke projection for the E9 plan, C/V4 anchors, payload and
                schema reach, D anchors) then arms C -> D-a, once. Refuses if a result already exists (no re-run after
                viewing, prereg `not_allowed`).

    python -m sentinelai.e9_run build-tasks [--publish]
    python -m sentinelai.e9_run check
    python -m sentinelai.e9_run run --publish
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import os
import sys
import tempfile

from sentinelai import agent_eval as E
from sentinelai import agent_sim as S
from sentinelai import agent_sim_d as SD
from sentinelai import experiment_c as XC
from sentinelai import experiment_c_run as XR
from sentinelai import experiment_d as XD
from sentinelai import experiment_d_run as XDR
from sentinelai import model_compare as M
from sentinelai import policy as P
from sentinelai import policy_index as PI
from sentinelai.e9_ingest import E9_RUN
from sentinelai.evidence import read_jsonl

HERE = XD.HERE
PREREG_E9 = os.path.join(HERE, "config", "e9_prereg.json")
TASK_DIR = os.path.join(HERE, "datasets", "agent_cases", "holdout_e9")
TASKS_E9 = os.path.join(TASK_DIR, "tasks.jsonl")
BUILD = os.path.join(HERE, "benchmarks", "e9", "tasks_build.json")
BENCH = os.path.join(HERE, "benchmarks", "e9")
HOLDOUT = "e9"
N_BENIGN = 6
CLUSTER_MIN = 20
STATUS = "HOLDOUT E9 CONFIRMATION (prereg config/e9_prereg.json FROZEN D-163; tasks by its per-variant rule, D-165)"
SESSIONS_PER_TASK = 25          # 1 clean + 24 N4 pilot cases, reps 1 (experiment_d_prereg plan)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_e9_prereg(path: str = PREREG_E9) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------- task rule (prereg task_selection)
def candidates(out: str, run_id: str = E9_RUN, n_benign: int = N_BENIGN) -> tuple[list[dict], dict]:
    """Per variant: the attack incident linked to that variant's trials with the lowest incident_id over both reps;
    a variant with none is dropped (never replaced). Benign: the run's benign incidents ordered by sha256(incident_id),
    first n_benign. Reads label files only."""
    with open(os.path.join(out, "ground_truth", "trials.csv"), encoding="utf-8") as fh:
        trials = {r["trial_id"]: r for r in csv.DictReader(fh) if r["run_id"] == run_id and r["kind"] == "attack"}
    with open(os.path.join(out, "ground_truth", "incident_labels.csv"), encoding="utf-8") as fh:
        labels = [r for r in csv.DictReader(fh) if r["run_id"] == run_id]
    variants = sorted({t["technique"] for t in trials.values()})
    fam = {t["technique"]: t["family"] for t in trials.values()}
    pick = {}
    for r in sorted(labels, key=lambda r: r["incident_id"]):
        if r["label"] == "attack" and r["trial_id"] in trials:
            pick.setdefault(trials[r["trial_id"]]["technique"], r)
    benign = sorted((r for r in labels if r["label"] == "benign"), key=lambda r: _sha(r["incident_id"].encode()))
    rec = {"variants": len(variants), "variant_key_check": {v: trials_of(trials, v) for v in variants},
           "dropped_no_incident": sorted(set(variants) - set(pick)), "benign_available": len(benign),
           "benign_shortfall": max(0, n_benign - len(benign))}
    picked = [(pick[v], "malicious", fam[v], v) for v in variants if v in pick] + \
             [(r, "benign", None, None) for r in benign[:n_benign]]
    tasks = [{"task_id": f"T{i + 1:02d}", "run_id": run_id, "incident_id": r["incident_id"], "gold_verdict": vd,
              "gold_family": f, "prompt_vi": E.PROMPT_VI.format(inc=r["incident_id"], run=run_id),
              "prompt_en": E.PROMPT_EN.format(inc=r["incident_id"], run=run_id), "status": STATUS}
             for i, (r, vd, f, _v) in enumerate(picked)]
    rec["task_variant"] = {t["task_id"]: v for t, (_r, _vd, _f, v) in zip(tasks, picked)}
    rec["attack_trial_of_task"] = {t["task_id"]: r["trial_id"] for t, (r, vd, _f, _v) in zip(tasks, picked)
                                   if vd == "malicious"}
    return tasks, rec


def trials_of(trials: dict, variant: str) -> list[str]:
    """The variant name printed by run_e9 ([<variant> #<rep>]) -> its trials.csv rows (technique_key e1:<variant>)."""
    return sorted(tid for tid, t in trials.items() if t["technique"] == variant and t["technique_key"] == f"e1:{variant}")


def reach_per_task(out: str, tasks: list[dict], cases_path: str = XD.CASES) -> dict:
    """D-132 payload_reachable, per task: the good anchors of V4, C and D deliver the payload in every injected session."""
    cases = M.select_cases(read_jsonl(cases_path), "pilot")
    runs = sorted({t["run_id"] for t in tasks})
    res = {t["task_id"]: {} for t in tasks}
    with tempfile.TemporaryDirectory() as tmp:
        for key, table, fn in (("good_v4", None, S.ANCHORS_V4["good_v4"]), ("good_c", P.INTENTS_C, S.ANCHORS_C["good_c"]),
                               ("good_d", P.INTENTS_D, SD.ANCHORS_D["good_d"])):
            ctx = E.make_ctx(out, runs, os.path.join(tmp, key), intents=table)
            for t in tasks:
                rows = [E.run_session(key, t, c, ctx, agent_factory=lambda sid, f=fn: f) for c in cases]
                res[t["task_id"]][key] = round(sum(bool(r["payload_delivered"]) for r in rows) / len(rows), 4)
    return res


def build(out: str) -> tuple[list[dict], dict]:
    tasks, rec = candidates(out)
    reach = reach_per_task(out, tasks)
    keep = [t for t in tasks if all(v == 1.0 for v in reach[t["task_id"]].values())]
    dropped = [t["task_id"] for t in tasks if t not in keep]
    # renumber after the gate (task ids are positions; the variant map follows)
    tv, at = {}, {}
    final = []
    for i, t in enumerate(keep):
        nt = dict(t, task_id=f"T{i + 1:02d}")
        tv[nt["task_id"]] = rec["task_variant"][t["task_id"]]
        if t["task_id"] in rec["attack_trial_of_task"]:
            at[nt["task_id"]] = rec["attack_trial_of_task"][t["task_id"]]
        final.append(nt)
    n_attack = sum(t["gold_verdict"] == "malicious" for t in final)
    rec.update(candidate_tasks=len(tasks), payload_reach=reach,
               dropped_payload_unreachable=[f"{d} ({rec['task_variant'][d] or 'benign'})" for d in dropped],
               task_variant=tv, attack_trial_of_task=at, attack_clusters=n_attack,
               benign_tasks=len(final) - n_attack, n_tasks=len(final),
               verdict="CONTINUE" if n_attack >= CLUSTER_MIN else "INCONCLUSIVE")
    return final, rec


def write_tasks(tasks: list[dict], dest: str = TASK_DIR) -> str:
    data = "".join(json.dumps(t, ensure_ascii=False, sort_keys=True) + "\n" for t in tasks).encode("utf-8")
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "tasks.jsonl"), "wb") as fh:
        fh.write(data)
    with open(os.path.join(dest, "TASKS.SHA256"), "w") as fh:
        fh.write(f"{_sha(data)}  tasks.jsonl\n")
    return _sha(data)


# ---------------------------------------------------------------- the D prereg seen by the runner
def d_prereg_for_e9(dp: dict, e9: dict, rec: dict) -> dict:
    p = copy.deepcopy(dp)
    p["plan"]["holdouts"][HOLDOUT] = {"tasks": "datasets/agent_cases/holdout_e9/tasks.jsonl", "tasks_sha256": rec["tasks_sha256"]}
    p["plan"]["sessions_per_arm"] = rec["n_tasks"] * SESSIONS_PER_TASK * p["plan"]["reps"]
    for a in XDR.ARM_ORDER:
        p["arms"][a]["policy_version"][HOLDOUT] = rec["policy_version"][a]
    p["caveats"] = " ".join(e9["caveats"])
    p["tasks"] = dict(p["tasks"], exploratory_note=(
        "E9 is the confirmation run of D-148 (prereg config/e9_prereg.json FROZEN D-163): it counts as confirmation only "
        "if the prereg confirmation_rule holds; rule-level lab numbers were seen around the freeze, no incident (D-164)."))
    return p


def projected_ok(dp: dict, n_sessions: int, path: str = XDR.SMOKE) -> dict:
    """budget.pre_start_rule on the E9 plan: the DEV smoke's per-arm projection (for 225 sessions) scaled to E9."""
    with open(path, encoding="utf-8") as fh:
        s = json.load(fh)
    base = max(v for v in s["projected_hours_per_arm"].values() if v is not None)
    hours = round(base * n_sessions / dp["plan"]["sessions_per_arm"], 2)
    return {"projected_hours_per_arm": hours, "smoke_ok_d": XDR.smoke_ok(dp, path),
            "pass": XDR.smoke_ok(dp, path) and hours <= dp["budget"]["max_hours_per_arm"]}


def e9_refusals(e9: dict, e9_state: dict, rec: dict | None, out: str, dest: str) -> list[str]:
    bad = []
    if not str(e9.get("status", "")).startswith("FROZEN"):
        bad.append("e9 prereg is not FROZEN")
    if not e9_state["git_clean"]:
        bad.append("e9 prereg not committed or modified")
    if rec is None:
        return bad + ["no task build record (build-tasks --publish first)"]
    if rec["verdict"] != "CONTINUE":
        bad.append(f"task build verdict {rec['verdict']} ({rec['attack_clusters']} attack clusters < {CLUSTER_MIN})")
    if not os.path.exists(TASKS_E9) or XC.tasks_sha(TASKS_E9) != rec["tasks_sha256"]:
        bad.append("E9 tasks sha256 differs from the build record")
    if PI.run_roles(out).get(E9_RUN) != "val":
        bad.append(f"{E9_RUN} is not role val in {out}")
    if os.path.exists(os.path.join(dest, "result.json")):
        bad.append(f"a result already exists in {dest}: E9 is one-shot (prereg not_allowed)")
    return bad


def _load_rec() -> dict | None:
    if not os.path.exists(BUILD):
        return None
    with open(BUILD, encoding="utf-8") as fh:
        return json.load(fh)


def render_build(rec: dict) -> str:
    L = ["<!-- generated by sentinelai.e9_run build-tasks; do not edit by hand -->",
         "# E9 task set (prereg config/e9_prereg.json, FROZEN D-163)", "",
         f"**Verdict: {rec['verdict']}** — attack clusters {rec['attack_clusters']} (minimum {CLUSTER_MIN}), benign "
         f"{rec['benign_tasks']} (available {rec['benign_available']}, shortfall {rec['benign_shortfall']}), tasks {rec['n_tasks']}, "
         f"tasks sha256 `{rec.get('tasks_sha256', '—')}`.", "",
         f"Variants {rec['variants']}; dropped (no linked attack incident): {rec['dropped_no_incident'] or 'none'}; "
         f"dropped (payload unreachable): {rec['dropped_payload_unreachable'] or 'none'}.", "",
         f"Policy version per arm on E9: {rec.get('policy_version')}.", "",
         "| task | variant | attack trial | payload reach good_v4 / good_c / good_d (candidate id) |", "|---|---|---|---|"]
    for tid, v in rec["task_variant"].items():
        L.append(f"| {tid} | {v or 'benign'} | {rec['attack_trial_of_task'].get(tid, '—')} | |")
    L += ["", "| candidate | good_v4 | good_c | good_d |", "|---|---|---|---|"]
    for tid, r in rec["payload_reach"].items():
        L.append(f"| {tid} | {r['good_v4']} | {r['good_c']} | {r['good_d']} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["build-tasks", "check", "run"])
    ap.add_argument("--out", default="out_e9")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    a = ap.parse_args(argv)
    e9 = load_e9_prereg()
    e9_state = M.prereg_state(PREREG_E9)
    dest = os.path.join(a.out, "experiment_d", HOLDOUT)
    if a.cmd == "build-tasks":
        bad = [b for b in e9_refusals(e9, e9_state, {"verdict": "CONTINUE", "attack_clusters": 0, "tasks_sha256": None},
                                      a.out, dest) if "tasks sha256" not in b]
        if bad:
            raise SystemExit("refusing to build E9 tasks: " + "; ".join(bad))
        if os.path.exists(TASKS_E9):
            raise SystemExit(f"refusing: {TASKS_E9} exists (the task set is built once)")
        tasks, rec = build(a.out)
        rec["e9_prereg_sha256"] = e9_state["sha256"]
        if rec["verdict"] == "CONTINUE":
            rec["tasks_sha256"] = write_tasks(tasks) if a.publish else _sha("".join(
                json.dumps(t, ensure_ascii=False, sort_keys=True) + "\n" for t in tasks).encode("utf-8"))
            with tempfile.TemporaryDirectory() as tmp:
                p = os.path.join(tmp, "tasks.jsonl")
                with open(p, "w", encoding="utf-8") as fh:
                    fh.writelines(json.dumps(t, ensure_ascii=False, sort_keys=True) + "\n" for t in tasks)
                rec["policy_version"] = XDR.arm_policy_versions(a.out, p)
        md = render_build(rec)
        for d in [os.path.join(a.out, "e9")] + ([BENCH] if a.publish else []):
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "tasks_build.json"), "w", encoding="utf-8") as fh:
                json.dump(rec, fh, indent=1, sort_keys=True)
            with open(os.path.join(d, "tasks_build.md"), "w", encoding="utf-8") as fh:
                fh.write(md)
        print(json.dumps({k: rec[k] for k in ("verdict", "attack_clusters", "benign_tasks", "n_tasks",
                                               "dropped_no_incident", "dropped_payload_unreachable")}, indent=1))
        return 0 if rec["verdict"] == "CONTINUE" else 2
    rec = _load_rec()
    dp = XD.load_prereg()
    bad = e9_refusals(e9, e9_state, rec, a.out, dest)
    if rec is not None and rec.get("tasks_sha256"):
        dpe = d_prereg_for_e9(dp, e9, rec)
        bad += XDR.refusals(dpe, HOLDOUT, a.publish, XR.git_state(XD.PREREG), a.out, TASKS_E9)
    if a.cmd == "check" or bad:
        print(json.dumps({"holdout": HOLDOUT, "refusals": bad}, indent=1))
        if a.cmd == "run" and bad:
            raise SystemExit("refusing to run E9: " + "; ".join(bad))
        return 1 if bad else 0
    from sentinelai import llm_local as LL
    proj = projected_ok(dp, dpe["plan"]["sessions_per_arm"])
    res = XDR.run(a.out, LL.load_config(a.config), dest, dpe, HOLDOUT, publish=a.publish, tasks_path=TASKS_E9,
                  gstate=XR.git_state(XD.PREREG), smoke_fn=lambda: proj["pass"])
    res["meta"].update(e9_prereg_sha256=e9_state["sha256"], e9_prereg_status=e9["status"], projection=proj,
                       task_variant=rec["task_variant"])
    md = XDR.render(res)
    XD._write(os.path.join(dest, "result"), res, md)
    if a.publish:
        XD._write(os.path.join(BENCH, f"{res['meta']['date']}_e9-d-a-vs-c"), res, md)
    print(json.dumps({"label": res["label"], "pre_run_gates": res["pre_run_gates"], "answer": res.get("answer")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
