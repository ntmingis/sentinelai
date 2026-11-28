"""D-057 (AUTOPLAN A5/P3): run-clustered bootstrap CIs as a SECONDARY column next to the primary CIs.

Primary CIs (D-034, harness default) cluster positives by variant and negatives by run. A5 asks for CIs that do
not treat windows from the same run as independent: here EVERY window is clustered by its run. Point estimates do
not change (same predictions); only the intervals do. Opening the test split for this analysis was approved by
the owner on 2026-11-13 and is logged as TEST-LOOK-3 in benchmarks/history.csv (`--history`, once).

  python -m sentinelai.ci_run --out-root out --out out/ci_run [--verify-ref benchmarks/reference/ci_run_TEST-LOOK-3.json]
                              [--history benchmarks/history.csv]   # only for the logged look itself

Fails (exit 3) if a point estimate differs from the primary reference: that would mean the data drifted.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys

from sentinelai import evaluate as E

PRIMARY_REF = "benchmarks/reference/results_TEST-LOOK-1r.json"
NOTE = "TEST-LOOK-3 run-clustered CI sensitivity (D-057); point estimates identical to TEST-LOOK-1r"


def _r(x, nd=4):
    return None if x is None or (isinstance(x, float) and math.isnan(x)) else round(float(x), nd)


def _pair(c):
    return [_r(c[0]), _r(c[1])]


def compare(primary: dict, by_run: dict, pos_runs: set | None = None) -> dict:
    """Rows per (subset, config): point estimates (must match) + primary CI + run CI. Raises on drift."""
    rows, drift = [], []
    for sname, sub in by_run["subsets"].items():
        psub = primary["subsets"].get(sname)
        if psub is None:
            drift.append(f"{sname}: subset missing in primary reference")
            continue
        for cfg, m in sub["table"].items():
            p = psub["table"].get(cfg)
            if p is None:
                drift.append(f"{sname}/{cfg}: config missing in primary reference")
                continue
            for k in ("recall", "pr_auc", "fp", "n_pos", "n_neg"):
                if _r(m[k]) != _r(p[k]):
                    drift.append(f"{sname}/{cfg}: {k} {p[k]} -> {m[k]}")
            rows.append({"subset": sname, "config": cfg, "n_runs": len(sub["runs"]),
                         "n_runs_with_pos": None if pos_runs is None else len(set(sub["runs"]) & pos_runs),
                         "n_pos": m["n_pos"],
                         "n_neg": m["n_neg"], "recall": _r(m["recall"]),
                         "recall_ci_primary": _pair(p["recall_ci95"]), "recall_ci_run": _pair(m["recall_ci95"]),
                         "pr_auc": _r(m["pr_auc"]), "pr_auc_ci_primary": _pair(p["pr_auc_ci95"]),
                         "pr_auc_ci_run": _pair(m["pr_auc_ci95"])})
    if drift:
        raise ValueError("point estimates differ from the primary reference: " + "; ".join(drift[:5]))
    return {"note": NOTE, "primary_ci": primary["notes"]["ci"], "run_ci": by_run["notes"]["ci"],
            "caveat": "when every positive window comes from ONE run (column 'runs w/ pos' = 1), the run-clustered "
                      "recall CI collapses to a point: run-level uncertainty cannot be estimated there, it is not zero",
            "rows": rows}


def _ci(c):
    return "–" if c[0] is None else f"[{c[0]:.2f}, {c[1]:.2f}]"


def render(cmp: dict) -> str:
    L = ["Run-clustered bootstrap CIs (secondary, D-057) next to the primary CIs (pos by variant, neg by run).",
         f"Caveat: {cmp['caveat']}.", "",
         "| subset | config | runs | runs w/ pos | recall | CI primary | CI by run | PR-AUC | CI primary | CI by run |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for r in cmp["rows"]:
        pa = "–" if r["pr_auc"] is None else f"{r['pr_auc']:.3f}"
        L.append(f"| {r['subset']} | {r['config']} | {r['n_runs']} | {r['n_runs_with_pos']} | {r['recall']:.3f} | {_ci(r['recall_ci_primary'])} | "
                 f"{_ci(r['recall_ci_run'])} | {pa} | {_ci(r['pr_auc_ci_primary'])} | {_ci(r['pr_auc_ci_run'])} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--sensors", default="config/run_sensors.csv")
    ap.add_argument("--out", default="out/ci_run")
    ap.add_argument("--primary", default=PRIMARY_REF)
    ap.add_argument("--verify-ref", help="frozen ci_run reference: fail unless reproduced exactly")
    ap.add_argument("--history", help="append the TEST-LOOK-3 rows (once, when the look is taken)")
    a = ap.parse_args(argv)
    with open(a.primary, encoding="utf-8") as fh:
        primary = json.load(fh)
    by_run = E.run(a.out_root, a.sensors, os.path.join(a.out, "eval_by_run"), test_look=1, cluster_by="run")
    with open(os.path.join(a.out_root, "split", "split.csv"), encoding="utf-8", newline="") as fh:
        pos_runs = {r["run_id"] for r in csv.DictReader(fh) if r["y"] == "1"}
    try:
        cmp = compare(primary, by_run, pos_runs)
    except ValueError as e:
        print(f"CI-RUN: DRIFT {e}")
        return 3
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "ci_run.json"), "w", encoding="utf-8") as fh:
        json.dump(cmp, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(a.out, "ci_run.md"), "w", encoding="utf-8") as fh:
        fh.write(render(cmp))
    print(f"wrote {a.out}/ci_run.json ({len(cmp['rows'])} rows)")
    if a.verify_ref:
        with open(a.verify_ref, encoding="utf-8") as fh:
            ok = json.load(fh) == cmp
        print("CI-RUN:", "REPRODUCED" if ok else "DIFFERS from " + a.verify_ref)
        if not ok:
            return 3
    if a.history:
        print(f"history: +{E.append_history(by_run, a.history, NOTE)} rows -> {a.history}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
