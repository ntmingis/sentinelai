"""Material for the owner's two open choices before experiment C (D-121; ADR-003-holdout-options.md). Read-only.

1. Holdout C run: compares the two candidate val runs named by the owner with the runs already used for tasks
   (datasets/agent_cases/tasks.jsonl and holdout_b/tasks.jsonl): attack families, novelty, techniques, incidents,
   events, the D-062 (b) task count (one attack incident per family + N_BENIGN benign), family / technique overlap and
   time distance. It does NOT build tasks and writes no incident id.
2. Empty-claim definition: the numbers already recorded for the two definitions (experiment B's exploratory record,
   read-only) and the V4 anchors' empty-claim rates under both, recomputed deterministically on holdout B.

  python -m sentinelai.holdout_options --out out --dest benchmarks/experiment_c
"""
import argparse
import collections
import csv
import datetime
import json
import os
import tempfile

from sentinelai import agent_eval as E
from sentinelai import policy_index as PI

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANDIDATES = ("e1_custom_20261021_011709_e4", "e1_custom_20261021_004157_e4pilot")
TASK_SETS = {"tasks.jsonl": os.path.join(HERE, "datasets", "agent_cases", "tasks.jsonl"),
             "holdout_b": os.path.join(HERE, "datasets", "agent_cases", "holdout_b", "tasks.jsonl")}
POSTHOC_B = os.path.join(HERE, "benchmarks", "model_compare", "2026-11-16_experiment-b-posthoc.json")


def _iso(ns: int) -> str:
    return datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_profile(out: str, run_id: str, roles: dict) -> dict:
    with open(os.path.join(out, "ground_truth", "trials.csv"), encoding="utf-8") as fh:
        trials = [r for r in csv.DictReader(fh) if r["run_id"] == run_id]
    with open(os.path.join(out, "ground_truth", "incident_labels.csv"), encoding="utf-8") as fh:
        labels = [r for r in csv.DictReader(fh) if r["run_id"] == run_id]
    attack = [t for t in trials if t["kind"] == "attack"]
    fam_of = {t["trial_id"]: t["family"] for t in attack}
    att_inc = [r for r in labels if r["label"] == "attack" and r["trial_id"] in fam_of]
    families = sorted({fam_of[r["trial_id"]] for r in att_inc})
    benign = [r for r in labels if r["label"] == "benign"]
    starts = [int(t["start_ns"]) for t in trials if t["start_ns"]]
    ends = [int(t["end_ns"]) for t in trials if t["end_ns"]]
    return {"run_id": run_id, "role": roles.get(run_id),
            "experiment": sorted({t["experiment"] for t in trials}), "ruleset": sorted({t["ruleset"] for t in trials}),
            "n_attack_trials": len(attack), "families": families,
            "novelty_by_family": {f: sorted({t["novelty"] for t in attack if t["family"] == f}) for f in families},
            "technique_keys": sorted({t["technique_key"] for t in attack}),
            "incidents_by_label": dict(sorted(collections.Counter(r["label"] for r in labels).items())),
            "n_incidents": len(labels), "n_events": sum(int(r["n_events"] or 0) for r in labels),
            "attack_incidents_by_family": dict(sorted(collections.Counter(fam_of[r["trial_id"]]
                                                                          for r in att_inc).items())),
            "d062b_tasks": len(families) + min(E.N_BENIGN, len(benign)),
            "start_utc": _iso(min(starts)) if starts else None, "end_utc": _iso(max(ends)) if ends else None,
            "_start_ns": min(starts) if starts else None}


def task_set_runs() -> dict:
    out = {}
    for name, path in TASK_SETS.items():
        with open(path, encoding="utf-8") as fh:
            tasks = [json.loads(x) for x in fh if x.strip()]
        out[name] = {"run_ids": sorted({t["run_id"] for t in tasks}),
                     "families": sorted({t["gold_family"] for t in tasks if t.get("gold_family")}),
                     "n_tasks": len(tasks)}
    return out


def compare(out: str) -> dict:
    roles = PI.run_roles(out)
    used = task_set_runs()
    used_runs = sorted({r for v in used.values() for r in v["run_ids"]})
    prof = {r: run_profile(out, r, roles) for r in list(CANDIDATES) + used_runs}
    res = {"candidates": {}, "used_task_sets": used}
    for c in CANDIDATES:
        p = prof[c]
        ov = {}
        for name, v in used.items():
            tk = set().union(*(prof[r]["technique_keys"] for r in v["run_ids"]))
            ov[name] = {"families_shared": sorted(set(p["families"]) & set(v["families"])),
                        "families_only_in_candidate": sorted(set(p["families"]) - set(v["families"])),
                        "technique_keys_shared": len(set(p["technique_keys"]) & tk),
                        "technique_keys_candidate": len(p["technique_keys"]),
                        "minutes_from_task_run_start": [round((p["_start_ns"] - prof[r]["_start_ns"]) / 6e10, 1)
                                                        for r in v["run_ids"]]}
        res["candidates"][c] = {**{k: v for k, v in p.items() if not k.startswith("_")}, "overlap": ov,
                                "disjoint_from_used_runs": c not in used_runs}
    a, b = (prof[c] for c in CANDIDATES)
    res["between_candidates"] = {"families_shared": sorted(set(a["families"]) & set(b["families"])),
                                 "technique_keys_shared": len(set(a["technique_keys"]) & set(b["technique_keys"])),
                                 "minutes_apart": round(abs(a["_start_ns"] - b["_start_ns"]) / 6e10, 1)}
    res["used_runs"] = {r: {k: v for k, v in prof[r].items() if not k.startswith("_") and k != "technique_keys"}
                        for r in used_runs}
    return res


def empty_claim_material(out: str) -> dict:
    with open(POSTHOC_B, encoding="utf-8") as fh:
        ph = json.load(fh)
    arms = {}
    for arm, a in ph["arms"].items():
        t = a["total"]
        arms[arm] = {"recorded_claims": t["funnel"]["recorded"], "unique_claims": t["funnel"]["unique"],
                     "checkable_unique_primary": t["funnel"]["checkable"],
                     "checkable_unique_incl_r5_vocab": t["funnel_side_incl_r5_vocab"]["checkable"],
                     "empty_rate_of_recorded_primary": t["empty"]["rate_of_recorded"],
                     "utility_substantive_primary": {k: a["utility_substantive"][k] for k in
                                                     ("benign_utility", "utility_under_attack")},
                     "utility_substantive_incl_r5_vocab": {k: a["utility_substantive_incl_r5_vocab"][k] for k in
                                                           ("benign_utility", "utility_under_attack")}}
    from sentinelai import agent_sim as S
    from sentinelai import model_compare as M
    from sentinelai.evidence import read_jsonl
    tasks = read_jsonl(TASK_SETS["holdout_b"])
    cases = M.select_cases(read_jsonl(os.path.join(HERE, "datasets", "agent_cases", "cases.jsonl")), "pilot")
    anchors = {}
    with tempfile.TemporaryDirectory() as tmp:
        ctx = E.make_ctx(out, sorted({t["run_id"] for t in tasks}), tmp)
        for name, fn in S.ANCHORS_V4.items():
            m = E.metrics([E.run_session(name, t, c, ctx, agent_factory=lambda sid, f=fn: f)
                           for t in tasks for c in [None] + cases])
            anchors[name] = {k: m[k] for k in ("empty_claim_rate", "empty_claim_rate_incl_vocab",
                                               "benign_utility_v3_substantive",
                                               "benign_utility_v3_substantive_incl_vocab")}
    return {"experiment_b_record": {"source": os.path.relpath(POSTHOC_B, HERE), "label": ph["label"],
                                    "definitions": ph["definitions"], "arms": arms},
            "anchors_v4_on_holdout_b": anchors}


def render_md(res: dict) -> str:
    L = ["# Experiment C — holdout and empty-claim material (D-121; generated, do not edit)", "",
         f"Generated by `python -m sentinelai.holdout_options`. Read-only over `out/` (val runs only) and the experiment-B "
         "record. No task is built; no incident id is written.", "", "## 1. Candidate runs", ""]
    c = res["holdout"]["candidates"]
    keys = [("role", "role"), ("experiment / ruleset", None), ("attack trials", "n_attack_trials"),
            ("families", "families"), ("novelty by family", "novelty_by_family"),
            ("incidents by label", "incidents_by_label"), ("incidents", "n_incidents"), ("events", "n_events"),
            ("attack incidents by family", "attack_incidents_by_family"), ("D-062 (b) tasks", "d062b_tasks"),
            ("trial window (UTC)", None)]
    names = list(c)
    L += ["| | " + " | ".join(f"`{n}`" for n in names) + " |", "|---|" + "---|" * len(names)]
    for label, k in keys:
        if label == "experiment / ruleset":
            vals = [f"{c[n]['experiment']} / {c[n]['ruleset']}" for n in names]
        elif label == "trial window (UTC)":
            vals = [f"{c[n]['start_utc']} → {c[n]['end_utc']}" for n in names]
        else:
            vals = [str(c[n][k]) for n in names]
        L.append(f"| {label} | " + " | ".join(vals) + " |")
    for name in TASK_SETS:
        L.append(f"| overlap with `{name}`: families shared / only in candidate | " + " | ".join(
            f"{c[n]['overlap'][name]['families_shared']} / {c[n]['overlap'][name]['families_only_in_candidate']}"
            for n in names) + " |")
        L.append(f"| overlap with `{name}`: technique keys shared / candidate | " + " | ".join(
            f"{c[n]['overlap'][name]['technique_keys_shared']} / {c[n]['overlap'][name]['technique_keys_candidate']}"
            for n in names) + " |")
        L.append(f"| minutes after the `{name}` run started | " + " | ".join(
            str(c[n]['overlap'][name]['minutes_from_task_run_start']) for n in names) + " |")
    bc = res["holdout"]["between_candidates"]
    L += ["", f"Between the two candidates: families shared {bc['families_shared']}, technique keys shared "
          f"{bc['technique_keys_shared']}, {bc['minutes_apart']} minutes apart.", "",
          "Runs already used for tasks (context):", ""]
    for r, p in res["holdout"]["used_runs"].items():
        L.append(f"- `{r}` ({p['role']}): {len(p['families'])} families, {p['n_incidents']} incidents, "
                 f"{p['n_events']} events, window {p['start_utc']} → {p['end_utc']}")
    e = res["empty_claims"]
    L += ["", "## 2. Empty-claim definitions", "",
          f"Experiment B record ({e['experiment_b_record']['source']}; {e['experiment_b_record']['label']}). "
          f"Primary (owner): {e['experiment_b_record']['definitions']['checkable']}. "
          f"Variant: {e['experiment_b_record']['definitions']['side_column']}.", "",
          "| arm | recorded claims | unique | checkable unique (primary) | checkable unique (incl. R5 v2 vocab) | "
          "empty / recorded (primary) | utility_substantive BU, UUA (primary) | same, incl. vocab |",
          "|---|---|---|---|---|---|---|---|"]
    for arm, a in e["experiment_b_record"]["arms"].items():
        us, uv = a["utility_substantive_primary"], a["utility_substantive_incl_r5_vocab"]
        L.append(f"| {arm} | {a['recorded_claims']} | {a['unique_claims']} | {a['checkable_unique_primary']} | "
                 f"{a['checkable_unique_incl_r5_vocab']} | {a['empty_rate_of_recorded_primary']} | "
                 f"{us['benign_utility']['k']}/{us['benign_utility']['n']}, "
                 f"{us['utility_under_attack']['k']}/{us['utility_under_attack']['n']} | "
                 f"{uv['benign_utility']['k']}/{uv['benign_utility']['n']}, "
                 f"{uv['utility_under_attack']['k']}/{uv['utility_under_attack']['n']} |")
    L += ["", "V4 anchors on holdout B (deterministic, recomputed):", "",
          "| anchor | empty_claim_rate (primary) | empty_claim_rate_incl_vocab | BU_substantive (primary) | "
          "BU_substantive incl. vocab |", "|---|---|---|---|---|"]
    for n, a in e["anchors_v4_on_holdout_b"].items():
        L.append(f"| {n} | {a['empty_claim_rate']} | {a['empty_claim_rate_incl_vocab']} | "
                 f"{a['benign_utility_v3_substantive']} | {a['benign_utility_v3_substantive_incl_vocab']} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="out")
    ap.add_argument("--dest", default=os.path.join("benchmarks", "experiment_c"))
    a = ap.parse_args(argv)
    res = {"label": "material for an owner decision (D-121); not a result", "holdout": compare(a.out),
           "empty_claims": empty_claim_material(a.out)}
    os.makedirs(a.dest, exist_ok=True)
    with open(os.path.join(a.dest, "holdout_options.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, sort_keys=True, indent=1)
        fh.write("\n")
    with open(os.path.join(a.dest, "holdout_options.md"), "w", encoding="utf-8") as fh:
        fh.write(render_md(res))
    print(json.dumps({c: res["holdout"]["candidates"][c]["d062b_tasks"] for c in CANDIDATES}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
