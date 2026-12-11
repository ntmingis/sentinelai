"""Module (h): Isolation Forest + baseline rule, thresholds from benign validation only.

Owner decisions (2026-11-11), frozen BEFORE any test result is seen:
- scikit-learn IsolationForest (pinned in requirements.txt), fit on role == "train"
  windows only (benign, October default runs);
- threshold: FP budget 1 % on role == "val" windows (benign, October custom twins);
- baseline rule: alert if ANY generic indicator > 0 (fixed list below, subset of pre_e4);
- both feature sets from split_manifest.json; primary = pre_e4.

Fixed hyper-parameters (not tuned on anything): log1p on every feature (all are non-negative
counts/rates; makes IF's uniform split points less dominated by heavy tails), 200 trees,
max_samples="auto", score = mean of 5 seeds (0..4) of -score_samples (higher = more anomalous).

This module never reads labels of test windows: it only fits on train, calibrates on val and
writes scores. Metrics on test belong to module (i).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys

import numpy as np

FP_BUDGET = 0.01
SEEDS = (0, 1, 2, 3, 4)
N_ESTIMATORS = 200
# Baseline rule: generic fileless indicators, frozen 2026-11-11 before seeing test results.
BASELINE_INDICATORS = (
    "f_exe_memfd", "f_exe_deleted", "f_exe_devshm", "f_exe_procfd", "f_exe_tmp",
    "f_cmd_pipe_to_shell", "f_cmd_ld_preload", "f_n_ptrace", "f_n_memfd_create", "f_n_execveat",
)


def threshold_at_budget(val_scores, budget: float = FP_BUDGET) -> float:
    """Smallest threshold t such that #(val score > t) <= floor(budget * n). Alert iff score > t."""
    s = np.sort(np.asarray(val_scores, dtype=float))[::-1]
    if s.size == 0:
        raise ValueError("empty validation set")
    k = int(math.floor(budget * s.size))
    return float(s[min(k, s.size - 1)])


def baseline_scores(X: np.ndarray, cols: list[str]) -> np.ndarray:
    """Number of indicator columns > 0 (ranking score); alert iff > 0."""
    idx = [cols.index(c) for c in BASELINE_INDICATORS]
    return (X[:, idx] > 0).sum(axis=1).astype(float)


def iforest_scores(X_train: np.ndarray, X_all: np.ndarray) -> tuple[np.ndarray, list[str]]:
    from sklearn.ensemble import IsolationForest
    per_seed = []
    for seed in SEEDS:
        m = IsolationForest(n_estimators=N_ESTIMATORS, max_samples="auto", contamination="auto",
                            random_state=seed, n_jobs=1)
        m.fit(np.log1p(X_train))
        per_seed.append(-m.score_samples(np.log1p(X_all)))
    return np.mean(per_seed, axis=0), [f"seed{s}" for s in SEEDS]


def load(windows_csv: str, split_csv: str):
    with open(split_csv, newline="", encoding="utf-8") as fh:
        role = {r["window_id"]: r for r in csv.DictReader(fh)}
    with open(windows_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["role"] = role[r["window_id"]]["role"]
    return rows


def run(windows_csv: str, split_dir: str, out_dir: str, with_iforest: bool = True) -> dict:
    with open(os.path.join(split_dir, "split_manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    rows = load(windows_csv, os.path.join(split_dir, "split.csv"))
    train = [r for r in rows if r["role"] == "train"]
    val = [r for r in rows if r["role"] == "val"]
    if any(r["y"] != "0" for r in train + val):
        raise AssertionError("positive window in train/val: split is broken")
    if not set(BASELINE_INDICATORS) <= set(man["feature_sets"][man["primary_feature_set"]]):
        raise AssertionError("baseline indicators must be a subset of the primary feature set")

    out_cols, info = {}, {"fp_budget": FP_BUDGET, "n_train": len(train), "n_val": len(val),
                          "primary_feature_set": man["primary_feature_set"], "models": {}}
    for fset, cols in sorted(man["feature_sets"].items()):
        X = np.array([[float(r[c]) for c in cols] for r in rows])
        tr = np.array([r["role"] == "train" for r in rows])
        va = np.array([r["role"] == "val" for r in rows])
        models = {"baseline_rule": baseline_scores(X, cols)} if fset == man["primary_feature_set"] else {}
        if with_iforest:
            models["iforest"], _ = iforest_scores(X[tr], X)
        for name, score in models.items():
            key = f"{name}__{fset}" if name != "baseline_rule" else name
            thr = 0.0 if name == "baseline_rule" else threshold_at_budget(score[va])
            alert = score > thr
            out_cols[f"score__{key}"] = score
            out_cols[f"alert__{key}"] = alert
            info["models"][key] = {
                "feature_set": fset, "n_features": len(cols), "threshold": thr,
                "threshold_rule": "fixed: any indicator > 0" if name == "baseline_rule"
                else f"val benign quantile, FP budget {FP_BUDGET}",
                "val_fp_rate": round(float(alert[va].mean()), 4),
                "train_fp_rate": round(float(alert[tr].mean()), 4)}
    if with_iforest:
        import sklearn
        info["sklearn_version"] = sklearn.__version__
        info["iforest_params"] = {"n_estimators": N_ESTIMATORS, "max_samples": "auto", "seeds": list(SEEDS),
                                  "transform": "log1p", "score": "mean over seeds of -score_samples"}
    info["baseline_indicators"] = list(BASELINE_INDICATORS)
    info["numpy_version"] = np.__version__

    os.makedirs(out_dir, exist_ok=True)
    keys = sorted(out_cols)
    with open(os.path.join(out_dir, "scores.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["window_id", "role"] + keys)
        for i, r in enumerate(rows):
            w.writerow([r["window_id"], r["role"]] +
                       [int(out_cols[k][i]) if k.startswith("alert__") else f"{out_cols[k][i]:.6f}" for k in keys])
    with open(os.path.join(out_dir, "models_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=2)
    return info


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fit Isolation Forest (train), calibrate (val), score all windows.")
    ap.add_argument("--windows", required=True, help="out/features/windows.csv")
    ap.add_argument("--split", required=True, help="out/split")
    ap.add_argument("--out", required=True, help="e.g. out/models")
    a = ap.parse_args(argv)
    info = run(a.windows, a.split, a.out)
    print(json.dumps({k: v for k, v in info.items() if k != "baseline_indicators"}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
