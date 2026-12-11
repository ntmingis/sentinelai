"""Module (g): group-aware train/val/test split with leakage checks.

Owner decisions (2026-11-11), fixed BEFORE any model is trained:
- temporal, run-disjoint: train/val = runs before 2026-11-04 (October sessions),
  test = runs from 2026-11-04 (rc4 session: all 19 variants, other sensor configs);
- threshold from benign only: val = the October runs with ruleset "custom" (twins of
  the "default" runs: same scenarios, Falco rules differ, audit telemetry equivalent);
  train = the other October runs. Positives in train/val runs get role
  "unused_positive": never used to fit or tune anything;
- two feature sets: "full" and "pre_e4" (drops the two features I designed after
  seeing strict-unseen E4 variants). PRIMARY = "pre_e4"; "full" is a sensitivity run
  whose strict_unseen numbers are "feature-design-aware".
- dev (owner R1, 2026-11-11): dev = unused_positive + val windows, a FLAG next to the role
  (roles unchanged, so fitting/threshold are unchanged). The development loop compares models
  on dev; test is opened only at milestones (evaluate --test-look). dev FP is NOT an unbiased
  estimate (val benign also sets the threshold): compare PR-AUC / recall on dev, FP on test.
Brief rule 2: every split takes a group key and is checked for leakage.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict
from typing import Callable, Iterable

TEST_FROM_DATE = "20261104"
DESIGN_AWARE_FEATURES = {
    "f_argv0_mismatch": "designed with E4-T3d (os.execv fake argv0) / E4-T2b (exec -a) in view",
    "f_interp_stdin": "designed with E4-T4b (python3 - via stdin) in view",
}
PRIMARY_FEATURE_SET = "pre_e4"
ROLES = ("train", "val", "test", "unused_positive", "excluded")
# keys that must never be shared between the fitting side (train/val/unused) and test
HARD_KEYS = ("run_id", "window_id", "trial_ids", "benign_trial_ids", "scope")


class LeakError(AssertionError):
    pass


def run_date(run_id: str) -> str:
    return run_id.split("_")[2]


def group_split(rows: Iterable[dict], group_key: Callable[[dict], str],
                assign: Callable[[str], str]) -> dict[str, str]:
    """Generic: every row of one group gets the same side. Returns {group: side}."""
    sides = {}
    for r in rows:
        g = group_key(r)
        if g not in sides:
            sides[g] = assign(g)
    return sides


def assign_run(run_id: str, test_from: str = TEST_FROM_DATE) -> str:
    if run_date(run_id) >= test_from:
        return "test"
    return "val" if run_id.split("_")[1] == "custom" else "train"


def window_role(row: dict, side: str) -> str:
    if row["eval_include"] != "True":
        return "excluded"
    if side == "test":
        return "test"
    return side if row["y"] == "0" else "unused_positive"


def _values(row: dict, key: str) -> set:
    v = row.get(key, "")
    vals = {x for x in v.split(";") if x}
    if key == "scope":
        vals.discard("container:?")       # generic bucket, not an identity
    return vals


def check_no_leak(rows: list[dict], keys: Iterable[str] = HARD_KEYS) -> dict:
    """Raise LeakError if a group value is shared across the fitting side and test, if train and
    val share a run, or if a positive reached train/val. Returns a report (warnings included)."""
    fit = [r for r in rows if r["role"] in ("train", "val", "unused_positive")]
    test = [r for r in rows if r["role"] == "test"]
    report = {"hard_keys": list(keys), "violations": {}, "warnings": {}}
    for k in keys:
        a = set().union(*(_values(r, k) for r in fit)) if fit else set()
        b = set().union(*(_values(r, k) for r in test)) if test else set()
        shared = sorted(a & b)
        if shared:
            report["violations"][f"{k} shared fit/test"] = shared[:10] + (["..."] if len(shared) > 10 else [])
    tr_runs = {r["run_id"] for r in rows if r["role"] == "train"}
    va_runs = {r["run_id"] for r in rows if r["role"] == "val"}
    if tr_runs & va_runs:
        report["violations"]["run_id shared train/val"] = sorted(tr_runs & va_runs)
    bad = [r["window_id"] for r in rows if r["role"] in ("train", "val") and r["y"] != "0"]
    if bad:
        report["violations"]["positive in train/val"] = bad[:10]
    tr_c = set().union(*(_values(r, "scope") for r in rows if r["role"] == "train"))
    va_c = set().union(*(_values(r, "scope") for r in rows if r["role"] == "val"))
    if tr_c & va_c:   # same container in twin runs on the same day: threshold may be optimistic
        report["warnings"]["containers shared train/val"] = len(tr_c & va_c)
    if report["violations"]:
        raise LeakError(json.dumps(report["violations"], indent=1))
    return report


def feature_sets(columns: list[str]) -> dict[str, list[str]]:
    full = [c for c in columns if c.startswith("f_")]
    missing = set(DESIGN_AWARE_FEATURES) - set(full)
    if missing:
        raise ValueError(f"design-aware features not in windows.csv: {sorted(missing)}")
    return {"full": full, "pre_e4": [c for c in full if c not in DESIGN_AWARE_FEATURES]}


def build(windows_csv: str, out_dir: str, test_from: str = TEST_FROM_DATE) -> dict:
    with open(windows_csv, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames
        rows = list(reader)
    sides = group_split(rows, lambda r: r["run_id"], lambda g: assign_run(g, test_from))
    for r in rows:
        r["role"] = window_role(r, sides[r["run_id"]])
    leak = check_no_leak(rows)

    os.makedirs(out_dir, exist_ok=True)
    for r in rows:
        r["dev"] = "1" if r["role"] in ("unused_positive", "val") else "0"
    if any(r["dev"] == "1" and sides[r["run_id"]] == "test" for r in rows):
        raise LeakError("dev window from a test run")
    keep = ["window_id", "run_id", "role", "dev", "y", "label", "novelty", "tech_ids", "families",
            "negative_sources"]
    with open(os.path.join(out_dir, "split.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keep)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in keep})

    counts = defaultdict(Counter)
    for r in rows:
        counts[r["role"]][r["label"]] += 1
    test_pos = [r for r in rows if r["role"] == "test" and r["y"] == "1"]
    manifest = {
        "rules": {"group_key": "run_id", "test": f"run date >= {test_from}",
                  "val": f"run date < {test_from} and ruleset == custom (benign only)",
                  "train": f"run date < {test_from} and ruleset != custom (benign only)",
                  "unused_positive": "positives in train/val runs: never used to fit or tune",
                  "excluded": "eval_include == False (attempted_blocked / unlabeled)"},
        "run_roles": dict(sorted(sides.items())),
        "feature_sets": feature_sets(cols),
        "primary_feature_set": PRIMARY_FEATURE_SET,
        "design_aware_features": DESIGN_AWARE_FEATURES,
        "counts_by_role": {k: dict(sorted(v.items())) for k, v in sorted(counts.items())},
        "dev": {"rule": "role in (unused_positive, val); FP on dev is biased (val sets the threshold)",
                "counts": dict(sorted(Counter(r["label"] for r in rows if r["dev"] == "1").items())),
                "positives_by_tech": dict(sorted(Counter(r["tech_ids"] for r in rows
                                                         if r["dev"] == "1" and r["y"] == "1").items()))},
        "test_positives_by_novelty": dict(sorted(Counter(r["novelty"] for r in test_pos).items())),
        "test_positives_by_tech": dict(sorted(Counter(r["tech_ids"] for r in test_pos).items())),
        "test_negatives_by_source": dict(sorted(Counter(r["negative_sources"] for r in rows
                                                        if r["role"] == "test" and r["y"] == "0").items())),
        "leak_check": leak,
    }
    with open(os.path.join(out_dir, "split_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Temporal run-disjoint split + leakage checks.")
    ap.add_argument("--windows", required=True, help="out/features/windows.csv")
    ap.add_argument("--out", required=True, help="e.g. out/split")
    ap.add_argument("--test-from", default=TEST_FROM_DATE)
    a = ap.parse_args(argv)
    try:
        m = build(a.windows, a.out, a.test_from)
    except LeakError as e:
        print("LEAK DETECTED:", e)
        return 2
    for k in ("run_roles", "counts_by_role", "test_positives_by_novelty", "test_negatives_by_source"):
        print(k, json.dumps(m[k], indent=1))
    print("primary_feature_set:", m["primary_feature_set"], "| leak warnings:", m["leak_check"]["warnings"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
