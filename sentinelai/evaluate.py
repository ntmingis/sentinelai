"""Module (i): eval harness - configs A (Falco), B (ML), C (Falco OR ML), D (+LLM, pending).

Owner decisions (2026-11-11), declared before any test metric was computed:
- main comparison only on test runs where Falco was running (config/run_sensors.csv, each
  row cites its source); B and the baseline rule also on ALL test runs (side table);
  a run without a sensor is never scored as "no alert";
- A counts every Falco alert (as deployed); A_warn (priority >= Warning) is a declared
  sensitivity row; A's ranking score = highest alert priority in the window;
- C = A OR B (no parameter). C's ranking score = max(B's val-ECDF, (A priority + 1) / 8):
  calibrated on val / fixed, never on test;
- primary ML row = IsolationForest on pre_e4; B_full is the sensitivity row whose
  strict_unseen recall is "feature-design-aware".

Detection metrics only (investigation metrics belong to D / P3). Unit = 15 s container
window (one attack trial = one window, verified in module f). Uncertainty: cluster bootstrap
(positives clustered by variant, negatives by run; 2000 resamples, seed 0) for PR-AUC and
recall; Wilson for FP rate (windows are not independent: read it as optimistic).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
from collections import Counter, defaultdict

import numpy as np

WINDOW_S = 15
N_BOOT = 2000
SEED = 0
WARNING_RANK = 3          # Falco priority rank of "Warning" (features.PRIORITY_RANK)

CONFIGS = {   # name -> (description, role)
    "A": ("Falco, all alerts (as deployed)", "primary"),
    "A_warn": ("Falco, alerts with priority >= Warning", "sensitivity"),
    "B": ("IsolationForest, pre_e4 features", "primary"),
    "B_full": ("IsolationForest, full features (strict_unseen = feature-design-aware)", "sensitivity"),
    "baseline_rule": ("any of 10 frozen indicators > 0", "comparator"),
    "C": ("A OR B", "primary"),
    "C_warn": ("A_warn OR B", "sensitivity"),
    # added 2026-11-11 AFTER the first results were seen (31/146 Falco window hits came from an
    # unrelated alert in the same window): diagnostic only, never a primary number
    "A_attr": ("Falco, TP only if an alert is attached to the attack's own incident", "post-hoc diagnostic"),
}
# M1 (owner North Star, declared 2026-11-11 after TEST-LOOK-1; supersedes the post-hoc
# default/community split of D-021): one subset per Falco ruleset. In the +v1 subset config A
# is A' (Falco with the lab's custom rules v1).
RULESET_SUBSETS = {
    "ruleset_default": lambda sens: sens["falco_ruleset"] == "default",
    "ruleset_default_community": lambda sens: sens["falco_ruleset"].startswith("default + community")
                                              and "lab custom" not in sens["falco_ruleset"],
    "ruleset_default_community_v1": lambda sens: "lab custom v1" in sens["falco_ruleset"],
}
DEV_CONFIGS = ["B", "B_full", "baseline_rule"]
# R13 (owner-approved 2026-11-11): rc4 E8 independent external variants, pre-registered as
# class=independent_external and NEVER merged with the lab test subsets. Opening them = TEST-LOOK-2.
E8_PREFIX = "e8_"
E8_CONDITION_SUBSETS = {"e8_falco_default": "e8_default_", "e8_falco_v1": "e8_v1_",
                        "e8_falco_defv1v2": "e8_defv1v2_"}


# ---------- statistics (pure) ----------
def average_precision(y, score) -> float:
    """Step-wise AP identical to sklearn.metrics.average_precision_score (ties grouped)."""
    y = np.asarray(y, dtype=int)
    s = np.asarray(score, dtype=float)
    if y.sum() == 0:
        return float("nan")
    order = np.argsort(-s, kind="mergesort")
    y, s = y[order], s[order]
    distinct = np.r_[np.where(np.diff(s))[0], y.size - 1]
    tp = np.cumsum(y)[distinct]
    fp = (distinct + 1) - tp
    precision = tp / (tp + fp)
    recall = tp / y.sum()
    return float(np.sum(np.diff(np.r_[0.0, recall]) * precision))


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def cluster_bootstrap(y, clusters, stat, n_boot: int = N_BOOT, seed: int = SEED):
    """Resample clusters with replacement, separately for positives and negatives.
    stat(idx) -> float on the resampled row indices. Returns (lo, hi) 95 % percentile."""
    y = np.asarray(y)
    clusters = np.asarray(clusters)
    rng = np.random.default_rng(seed)
    groups = {}
    for cls in (1, 0):
        idx = np.where(y == cls)[0]
        g = defaultdict(list)
        for i in idx:
            g[clusters[i]].append(i)
        groups[cls] = [np.array(v) for _, v in sorted(g.items())]
    vals = []
    for _ in range(n_boot):
        parts = []
        for cls in (1, 0):
            gl = groups[cls]
            if gl:
                pick = rng.integers(0, len(gl), len(gl))
                parts += [gl[j] for j in pick]
        v = stat(np.concatenate(parts)) if parts else float("nan")
        if not math.isnan(v):
            vals.append(v)
    if not vals:
        return (float("nan"), float("nan"))
    return (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5)))


def container_hours(windows: list[dict]) -> float:
    """Exposure: per (run, container scope), first..last observed window + one window length."""
    span = {}
    for w in windows:
        k = (w["run_id"], w["scope"])
        t = int(w["t_start_ns"])
        lo, hi = span.get(k, (t, t))
        span[k] = (min(lo, t), max(hi, t))
    return sum((hi - lo) / 3.6e12 + WINDOW_S / 3600 for lo, hi in span.values())


# ---------- metrics for one config ----------
def attribution_alert(y, any_alert, attributed):
    """Positives count only when an alert is attached to the attack's incident; negatives
    keep every alert as a false positive (attribution-aware scoring, recall only)."""
    y = np.asarray(y, dtype=int)
    return np.where(y == 1, np.asarray(attributed, dtype=bool), np.asarray(any_alert, dtype=bool))


def evaluate(y, alert, score, clusters, exposure_h: float, latencies: list) -> dict:
    y = np.asarray(y, dtype=int)
    alert = np.asarray(alert, dtype=bool)
    no_score = score is None
    score = np.zeros(y.size) if no_score else np.asarray(score, dtype=float)
    pos, neg = int(y.sum()), int((1 - y).sum())
    tp = int((alert & (y == 1)).sum())
    fp = int((alert & (y == 0)).sum())

    def rec(idx):
        yy = y[idx]
        return float((alert[idx] & (yy == 1)).sum() / yy.sum()) if yy.sum() else float("nan")

    def ap(idx):
        return average_precision(y[idx], score[idx])

    lat = sorted(latencies)
    return {
        "n_pos": pos, "n_neg": neg, "tp": tp, "fp": fp,
        "recall": tp / pos if pos else float("nan"),
        "recall_ci95": cluster_bootstrap(y, clusters, rec),
        "precision": tp / (tp + fp) if tp + fp else float("nan"),
        "fp_rate": fp / neg if neg else float("nan"),
        "fp_rate_wilson95": wilson(fp, neg),
        "fp_per_container_hour": fp / exposure_h if exposure_h else float("nan"),
        "pr_auc": float("nan") if no_score else average_precision(y, score),
        "pr_auc_ci95": (float("nan"), float("nan")) if no_score else cluster_bootstrap(y, clusters, ap),
        "latency_s_median": float(np.median(lat)) if lat else float("nan"),
        "latency_s_p95": float(np.percentile(lat, 95)) if lat else float("nan"),
        "n_latency": len(lat),
    }


# ---------- data assembly ----------
def _read_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def load_inputs(out_root: str, sensors_csv: str):
    W = {r["window_id"]: r for r in _read_csv(os.path.join(out_root, "features", "windows.csv"))}
    for r in _read_csv(os.path.join(out_root, "split", "split.csv")):
        W[r["window_id"]]["role"] = r["role"]
        W[r["window_id"]]["dev"] = r.get("dev", "0")
    for r in _read_csv(os.path.join(out_root, "models", "scores.csv")):
        W[r["window_id"]].update({k: v for k, v in r.items() if k.startswith(("score__", "alert__"))})
    sensors = {r["run_id"]: r for r in _read_csv(sensors_csv)}
    return W, sensors


def attack_first_ts(out_root: str, window_ids: set) -> dict[str, int]:
    """window_id -> ts_ns of its first attack event (for latency)."""
    ev_win = {}
    with open(os.path.join(out_root, "features", "window_events.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            wid, eid = line.rstrip("\n").split("\t")
            if wid in window_ids:
                ev_win[eid] = wid
    atk = set()
    with open(os.path.join(out_root, "ground_truth", "event_labels.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, _, lab, _, _ = line.rstrip("\n").split("\t")
            if lab == "attack" and eid in ev_win:
                atk.add(eid)
    first = {}
    with open(os.path.join(out_root, "events_auditd.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            i = line.find('"event_id": "')
            eid = line[i + 13:i + 53]
            if eid in atk:
                ts = json.loads(line)["ts_ns"]
                wid = ev_win[eid]
                first[wid] = min(first.get(wid, ts), ts)
    return first


def falco_alert_ts(out_root: str, only_incidents=None) -> dict[tuple, list]:
    """(run, scope, bucket) -> [(ts_ns, priority_rank)] of Falco alerts in container scope
    (optionally only alerts attached to one of `only_incidents`)."""
    from .features import PRIORITY_RANK
    out = defaultdict(list)
    wns = WINDOW_S * 1_000_000_000
    with open(os.path.join(out_root, "timeline", "falco_anchors.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            a = json.loads(line)
            if a["scope"] and a["scope"].startswith("container") and (
                    only_incidents is None or a["incident_id"] in only_incidents):
                out[(a["run_id"], a["scope"], a["ts_ns"] // wns)].append(
                    (a["ts_ns"], PRIORITY_RANK.get(a["priority"], 0)))
    return out


def config_columns(rows: list[dict], val_scores_b: np.ndarray):
    """alert, score per config for each row (pure on its inputs)."""
    vs = np.sort(val_scores_b)

    def ecdf(x):
        return float(np.searchsorted(vs, x, side="right") / vs.size)

    cols = {}
    prio = np.array([int(r["meta_falco_max_priority"]) for r in rows])
    n_alerts = np.array([int(r["meta_falco_alerts"]) for r in rows])
    warn_prio = np.array([int(r.get("_max_prio_warn", -1)) for r in rows])
    cols["A"] = (n_alerts > 0, prio.astype(float))
    cols["A_warn"] = (warn_prio >= WARNING_RANK, warn_prio.astype(float))
    for name, key in (("B", "iforest__pre_e4"), ("B_full", "iforest__full"), ("baseline_rule", "baseline_rule")):
        cols[name] = (np.array([r[f"alert__{key}"] == "1" for r in rows], dtype=bool),
                      np.array([float(r[f"score__{key}"]) for r in rows]))
    b_ecdf = np.array([ecdf(float(r["score__iforest__pre_e4"])) for r in rows])
    for name, a in (("C", "A"), ("C_warn", "A_warn")):
        a_alert, a_score = cols[a]
        a_norm = np.where(a_score >= 0, (a_score + 1) / 8, 0.0)
        cols[name] = (a_alert | cols["B"][0], np.maximum(b_ecdf, a_norm))
    return cols


def latencies(name, rows, alerts, first_atk, falco_ts, falco_ts_attr=None):
    wns = WINDOW_S * 1_000_000_000
    out = []
    for r, al in zip(rows, alerts):
        if r["y"] != "1" or not al or r["window_id"] not in first_atk:
            continue
        t0 = first_atk[r["window_id"]]
        ml = (int(r["t_start_ns"]) + wns - t0) / 1e9      # ML decides when the window closes
        src = falco_ts_attr if name == "A_attr" else falco_ts
        fa = [ts for ts, p in src.get((r["run_id"], r["scope"], int(r["t_start_ns"]) // wns), [])
              if name.endswith("warn") is False or p >= WARNING_RANK]
        fl = (min(fa) - t0) / 1e9 if fa else None
        if name.startswith("A"):
            if fl is not None:
                out.append(fl)
        elif name.startswith("C"):
            b_alert = r["alert__iforest__pre_e4"] == "1"
            cands = ([fl] if fl is not None else []) + ([ml] if b_alert else [])
            if cands:
                out.append(min(cands))
        else:
            out.append(ml)
    return out


def run(out_root: str, sensors_csv: str, out_dir: str, test_look: int = 0, cluster_by: str = "variant") -> dict:
    """Always evaluates dev. Test subsets only when test_look > 0 (milestones; owner R1).
    cluster_by: "variant" (PRIMARY: positives by variant, negatives by run) or "run" (D-057 sensitivity:
    every window clustered by its run). Point estimates do not depend on it, only the bootstrap CIs."""
    if cluster_by not in ("variant", "run"):
        raise ValueError(f"cluster_by must be variant|run, got {cluster_by!r}")
    W, sensors = load_inputs(out_root, sensors_csv)
    missing = {r["run_id"] for r in W.values() if r["role"] == "test"} - set(sensors)  # incl. E8
    if missing:
        raise ValueError(f"run_sensors.csv lacks test runs: {sorted(missing)}")
    falco_ts = falco_alert_ts(out_root)
    atk_inc = {r["incident_id"] for r in _read_csv(os.path.join(out_root, "ground_truth", "incident_labels.csv"))
               if r["label"] == "attack"}
    falco_ts_attr = falco_alert_ts(out_root, atk_inc)
    wns = WINDOW_S * 1_000_000_000
    for r in W.values():
        ps = [p for _, p in falco_ts.get((r["run_id"], r["scope"], int(r["t_start_ns"]) // wns), [])
              if p >= WARNING_RANK]
        r["_max_prio_warn"] = max(ps) if ps else -1
    val_b = np.array([float(r["score__iforest__pre_e4"]) for r in W.values() if r["role"] == "val"])

    test_all = [r for r in W.values() if r["role"] == "test" and not r["run_id"].startswith(E8_PREFIX)]
    e8_all = [r for r in W.values() if r["role"] == "test" and r["run_id"].startswith(E8_PREFIX)]
    dev = [r for r in W.values() if r.get("dev") == "1"]
    if not dev:
        raise ValueError("dev subset is empty: split.csv has no dev column? rerun sentinelai.split")
    subsets = {"dev": dev}
    if test_look:
        subsets["main_falco_runs"] = [r for r in test_all if sensors[r["run_id"]]["falco_running"] == "yes"]
        subsets["all_test_runs"] = test_all
        for name, pred in RULESET_SUBSETS.items():
            subsets[name] = [r for r in test_all if pred(sensors[r["run_id"]])]
    if test_look >= 2 and e8_all:
        subsets["e8_all_conditions"] = e8_all
        for name, prefix in E8_CONDITION_SUBSETS.items():
            subsets[name] = [r for r in e8_all if r["run_id"].startswith(prefix)]
    exposure_rows = {k: [r for r in W.values() if r["run_id"] in {x["run_id"] for x in v}]
                     for k, v in subsets.items()}
    first_atk = attack_first_ts(out_root, {r["window_id"] for v in subsets.values() for r in v if r["y"] == "1"})

    results = {"configs": CONFIGS, "subsets": {}, "notes": {}}
    for sname, rows in subsets.items():
        rows = sorted(rows, key=lambda r: r["window_id"])
        y = np.array([int(r["y"]) for r in rows])
        clusters = np.array([r["tech_ids"] if r["y"] == "1" and cluster_by == "variant" else r["run_id"] for r in rows])
        expo = container_hours(exposure_rows[sname])
        cols = config_columns(rows, val_b)
        attributed = [bool(falco_ts_attr.get((r["run_id"], r["scope"], int(r["t_start_ns"]) // wns))) for r in rows]
        cols["A_attr"] = (attribution_alert(y, cols["A"][0], attributed), None)
        if sname in ("all_test_runs", "dev", "e8_all_conditions"):
            names = DEV_CONFIGS
        elif sname in RULESET_SUBSETS or sname in E8_CONDITION_SUBSETS:
            names = ["A", "A_attr", "A_warn", "B", "baseline_rule", "C"]
        else:
            names = list(CONFIGS)
        sub = {"runs": sorted({r["run_id"] for r in rows}), "container_hours": round(expo, 3),
               "table": {}, "recall_by_novelty": {}, "recall_by_variant": {}}
        for name in names:
            alert, score = cols[name]
            sub["table"][name] = evaluate(y, alert, score, clusters, expo,
                                          latencies(name, rows, alert, first_atk, falco_ts, falco_ts_attr))
            by_nov, by_var = {}, {}
            for cls in sorted({r["novelty"] for r in rows if r["y"] == "1"}):
                m = np.array([r["y"] == "1" and r["novelty"] == cls for r in rows])
                idx = np.where(m)[0]
                k = int(alert[idx].sum())
                vars_ = sorted({rows[i]["tech_ids"] for i in idx})
                ci = cluster_bootstrap(np.ones(idx.size, dtype=int), clusters[idx],
                                       lambda j, a=alert[idx]: float(a[j].mean()))
                by_nov[cls] = {"k": k, "n": int(idx.size), "n_variants": len(vars_), "recall": k / idx.size,
                               "recall_ci95_by_variant": ci}
            for v in sorted({r["tech_ids"] for r in rows if r["y"] == "1"}):
                idx = [i for i, r in enumerate(rows) if r["y"] == "1" and r["tech_ids"] == v]
                k = int(alert[idx].sum())
                by_var[v] = {"k": k, "n": len(idx), "novelty": rows[idx[0]]["novelty"],
                             "wilson95": wilson(k, len(idx))}
            sub["recall_by_novelty"][name] = by_nov
            sub["recall_by_variant"][name] = by_var
        results["subsets"][sname] = sub
    if test_look >= 2 and e8_all:
        results["e8_trial_level"] = e8_trial_level(out_root, W, sensors)
    main_runs = subsets.get("main_falco_runs", [])
    results["test_look"] = test_look
    results["notes"] = {
        "D": "not evaluated: +LLM investigation metrics come with P3 (modules j-l)",
        "dev": "dev = Oct positives (unused_positive) + val benign; FP on dev is biased (val sets the threshold)",
        "falco_rulesets_in_test": sorted({sensors[x["run_id"]]["falco_ruleset"] for x in main_runs}),
        "lab_custom_rules_in_test": sorted({x["run_id"] for x in main_runs
                                            if "lab custom" in sensors[x["run_id"]]["falco_ruleset"]}),
        "unit": "15 s container window (lab test: one attack trial per window); E8 primary = trial->variant (D-034)",
        "ci": (f"cluster bootstrap n={N_BOOT} seed={SEED} (pos by variant, neg by run); FP rate Wilson (optimistic)"
               if cluster_by == "variant" else
               f"cluster bootstrap n={N_BOOT} seed={SEED} (ALL windows clustered by run, D-057 sensitivity); "
               "FP rate Wilson (optimistic)"),
        "latency": "seconds from first attack event; ML/baseline decide at window close; Falco at first alert",
        "post_hoc": "A_attr was added after TEST-LOOK-1 (diagnostic only); ruleset_* subsets declared after TEST-LOOK-1 per owner milestone M1",
        "baseline_rule_caveat": "its 10 indicators were chosen with all 19 variants in view: design-aware for every novelty class",
    }
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, default=float)
    with open(os.path.join(out_dir, "tables.md"), "w", encoding="utf-8") as fh:
        fh.write(render_markdown(results))
    return results


def _f(x, nd=3):
    return "–" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{nd}f}"


def _ci(t):
    return f"[{_f(t[0], 2)}, {_f(t[1], 2)}]"


def render_markdown(res: dict) -> str:
    out = ["<!-- generated by sentinelai.evaluate; do not edit by hand -->"]
    for sname, sub in res["subsets"].items():
        out += [f"\n## {sname}  ({len(sub['runs'])} runs, {sub['container_hours']} container-hours)\n",
                "| config | role | PR-AUC [95% CI] | recall [95% CI] | precision | FP | FP rate | FP/ctr-h | latency med (s) |",
                "|---|---|---|---|---|---|---|---|---|"]
        for name, m in sub["table"].items():
            out.append(f"| {name} | {CONFIGS[name][1]} | {_f(m['pr_auc'])} {_ci(m['pr_auc_ci95'])} | "
                       f"{_f(m['recall'])} {_ci(m['recall_ci95'])} | {_f(m['precision'])} | {m['fp']}/{m['n_neg']} | "
                       f"{_f(m['fp_rate'], 4)} | {_f(m['fp_per_container_hour'], 2)} | {_f(m['latency_s_median'], 2)} |")
        if sname == "main_falco_runs":
            out.append("| D | primary | not evaluated (P3) | | | | | | |")
        novs = sorted({c for v in sub["recall_by_novelty"].values() for c in v})
        out += ["\nRecall by novelty class (k/n, variants, 95% CI clustered by variant)\n",
                "| config | " + " | ".join(novs) + " |", "|---|" + "---|" * len(novs)]
        for name, d in sub["recall_by_novelty"].items():
            out.append(f"| {name} | " + " | ".join(
                f"{d[c]['k']}/{d[c]['n']} ({d[c]['n_variants']}v) {_ci(d[c]['recall_ci95_by_variant'])}"
                if c in d else "–" for c in novs) + " |")
        vars_ = sorted({v for d in sub["recall_by_variant"].values() for v in d})
        names = list(sub["recall_by_variant"])
        out += ["\nRecall by variant (k/n)\n", "| variant | novelty | " + " | ".join(names) + " |",
                "|---|---|" + "---|" * len(names)]
        for v in vars_:
            nov = next(d[v]["novelty"] for d in sub["recall_by_variant"].values() if v in d)
            out.append(f"| {v} | {nov} | " + " | ".join(
                f"{sub['recall_by_variant'][n][v]['k']}/{sub['recall_by_variant'][n][v]['n']}" for n in names) + " |")
    if "e8_trial_level" in res:
        out.append("\n## E8 independent variants — PRIMARY at the pre-registered unit (variant = all reps detected)\n")
        out.append("Window-level e8_* tables above are NOT primary for E8 (two attack trials can share a window).\n")
        for g, d in res["e8_trial_level"].items():
            out += [f"\n### {g}  ({d['n_trials']} attack trials; {d['trials_sharing_a_window']} share a window "
                    f"with another attack trial; {d['trials_without_window']} without a container window)\n",
                    "| config | variants direct k/n [Wilson 95%] | CP upper (k=0) | trials detected |", "|---|---|---|---|"]
            for c, m in d["configs"].items():
                cp = _f(m["cp_upper95_if_k0"], 2) if m["cp_upper95_if_k0"] is not None else "–"
                out.append(f"| {c} | {m['variants_direct_k']}/{m['variants_n']} {_ci(m['wilson95'])} | {cp} | "
                           f"{m['trials_detected']}/{m['trials_n']} |")
            names = list(d["configs"])
            vars_ = sorted(next(iter(d["configs"].values()))["variant_reps"])
            out += ["", "| variant | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
            for v in vars_:
                out.append(f"| {v} | " + " | ".join(
                    f"{d['configs'][n]['variant_states'][v]} ({d['configs'][n]['variant_reps'][v]}; solo "
                    f"{d['configs'][n]['variant_reps_solo'][v]})" for n in names) + " |")
    out.append("\nNotes: " + "; ".join(f"{k}: {v}" for k, v in res["notes"].items()))
    return "\n".join(out) + "\n"


HISTORY_COLS = ["date", "code_version", "git_commit", "subset", "config", "role", "pr_auc", "recall",
                "fp_per_container_hour", "latency_s_median", "n_pos", "n_neg", "note"]


def code_version(pkg_dir: str = os.path.dirname(os.path.abspath(__file__))) -> str:
    """sha256 over sentinelai/*.py (sorted): identifies the code when there is no git commit."""
    import hashlib
    h = hashlib.sha256()
    for name in sorted(os.listdir(pkg_dir)):
        if name.endswith(".py"):
            with open(os.path.join(pkg_dir, name), "rb") as fh:
                h.update(name.encode() + b"\0" + fh.read())
    return h.hexdigest()[:12]


def git_commit(cwd: str) -> str:
    import subprocess
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=cwd, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "no-git"


def append_history(results: dict, path: str, note: str = "", date: str = None) -> int:
    """Append one row per (subset, config) of the main subsets; numbers come only from results."""
    import datetime
    date = date or datetime.date.today().isoformat()
    new = not os.path.exists(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    n = 0
    with open(path, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(HISTORY_COLS)
        for sname, sub in results["subsets"].items():
            for cname, m in sub["table"].items():
                w.writerow([date, code_version(), git_commit(os.path.dirname(os.path.abspath(path))), sname,
                            cname, CONFIGS[cname][1], _f(m["pr_auc"], 4), _f(m["recall"], 4),
                            _f(m["fp_per_container_hour"], 3), _f(m["latency_s_median"], 3),
                            m["n_pos"], m["n_neg"], note])
                n += 1
        for g, d in results.get("e8_trial_level", {}).items():   # E8 primary unit: trial -> variant
            for cname, m in d["configs"].items():
                w.writerow([date, code_version(), git_commit(os.path.dirname(os.path.abspath(path))),
                            f"{g}@trial", cname, CONFIGS[cname][1], "",
                            _f(m["trials_detected"] / m["trials_n"], 4) if m["trials_n"] else "", "", "",
                            m["trials_n"], "", f"{note} variants direct {m['variants_direct_k']}/{m['variants_n']}".strip()])
                n += 1
        if "main_falco_runs" in results["subsets"]:
            w.writerow([date, code_version(), git_commit(os.path.dirname(os.path.abspath(path))),
                        "main_falco_runs", "D", "primary", "", "", "", "", "", "", "pending P3"])
            n += 1
    return n


def variant_state(hits: list[bool]) -> str:
    """parse_e8.py rule: direct if every rep detected, miss if none, mixed otherwise."""
    return "direct" if all(hits) else ("miss" if not any(hits) else "mixed")


def cp_upper_k0(n: int, alpha: float = 0.05) -> float:
    """One-sided 95 % Clopper-Pearson upper bound for k = 0 (pre-registered for E8)."""
    return 1 - alpha ** (1 / n) if n else float("nan")


def e8_trial_level(out_root: str, W: dict, sensors: dict) -> dict:
    """E8 primary metric at the pre-registered unit (trial -> variant), D-034. Window tables for E8
    are not primary: trials are ~5 s apart, so a 15 s window can hold two attack trials."""
    trials = [t for t in _read_csv(os.path.join(out_root, "ground_truth", "trials.csv"))
              if t["run_id"].startswith(E8_PREFIX) and t["label"] == "attack"]
    tset = {t["trial_id"] for t in trials}
    ev_trial = {}
    with open(os.path.join(out_root, "ground_truth", "event_labels.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, _, lab, tid, _ = line.rstrip("\n").split("\t")
            if lab == "attack" and tid in tset:
                ev_trial[eid] = tid
    t_windows = defaultdict(set)
    with open(os.path.join(out_root, "features", "window_events.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            wid, eid = line.rstrip("\n").split("\t")
            if eid in ev_trial:
                t_windows[ev_trial[eid]].add(wid)
    from .features import PRIORITY_RANK
    inc_prio = defaultdict(list)
    with open(os.path.join(out_root, "timeline", "falco_anchors.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            a = json.loads(line)
            if a["incident_id"] and a["run_id"].startswith(E8_PREFIX):
                inc_prio[a["incident_id"]].append(PRIORITY_RANK.get(a["priority"], 0))
    win_trials = defaultdict(set)
    for tid, ws in t_windows.items():
        for w in ws:
            win_trials[w].add(tid)

    def hit(t, cfg):
        ws = t_windows.get(t["trial_id"], set())
        incs = [i for i in t["linked_incident_ids"].split(";") if i]
        falco = any(inc_prio.get(i) for i in incs)
        falco_w = any(p >= WARNING_RANK for i in incs for p in inc_prio.get(i, []))
        ml = {k: any(W[w][f"alert__{k}"] == "1" for w in ws if w in W)
              for k in ("iforest__pre_e4", "iforest__full", "baseline_rule")}
        return {"A": falco, "A_warn": falco_w, "B": ml["iforest__pre_e4"], "B_full": ml["iforest__full"],
                "baseline_rule": ml["baseline_rule"], "C": falco or ml["iforest__pre_e4"]}[cfg]

    out = {}
    groups = {name: [t for t in trials if t["run_id"].startswith(pre)] for name, pre in E8_CONDITION_SUBSETS.items()}
    groups["e8_all_conditions"] = trials
    for gname, ts in groups.items():
        cfgs = DEV_CONFIGS if gname == "e8_all_conditions" else ["A", "A_warn", "B", "baseline_rule", "C"]
        g = {"n_trials": len(ts),
             "trials_sharing_a_window": sum(any(len(win_trials[w]) > 1 for w in t_windows.get(t["trial_id"], ()))
                                            for t in ts),
             "trials_without_window": sum(not t_windows.get(t["trial_id"]) for t in ts), "configs": {}}
        def shared(t):
            return any(len(win_trials[w]) > 1 for w in t_windows.get(t["trial_id"], ()))

        for cfg in cfgs:
            by_var, solo = defaultdict(list), defaultdict(list)
            for t in sorted(ts, key=lambda t: (t["tech_id"], t["run_id"], int(t["rep"]))):
                h = hit(t, cfg)
                by_var[t["tech_id"]].append(h)
                if not shared(t):
                    solo[t["tech_id"]].append(h)
            states = {v: variant_state(h) for v, h in sorted(by_var.items())}
            k, n = sum(st == "direct" for st in states.values()), len(states)
            kt = sum(sum(h) for h in by_var.values())
            nt = sum(len(h) for h in by_var.values())
            g["configs"][cfg] = {"variants_direct_k": k, "variants_n": n, "wilson95": wilson(k, n),
                                 "cp_upper95_if_k0": cp_upper_k0(n) if k == 0 else None,
                                 "trials_detected": kt, "trials_n": nt,
                                 "variant_states": states,
                                 "variant_reps": {v: f"{sum(h)}/{len(h)}" for v, h in sorted(by_var.items())},
                                 # sensitivity: only trials that do not share a window with another attack trial
                                 "variant_reps_solo": {v: f"{sum(solo[v])}/{len(solo[v])}" for v in sorted(by_var)}}
        out[gname] = g
    return out


def verify_against(results: dict, ref_path: str) -> list[str]:
    """Subsets present in the reference must be identical (numbers, CIs, per-variant tables)."""
    with open(ref_path, encoding="utf-8") as fh:
        ref = json.load(fh)
    new = json.loads(json.dumps(results, default=float))
    return [f"subset {k} differs" if k in new["subsets"] else f"subset {k} missing"
            for k, v in ref["subsets"].items() if new["subsets"].get(k) != v]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate configs A/B/C on the test split.")
    ap.add_argument("--out-root", default="out", help="dir holding features/ split/ models/ ground_truth/ timeline/")
    ap.add_argument("--sensors", default="config/run_sensors.csv")
    ap.add_argument("--out", default="out/eval")
    ap.add_argument("--history", help="append a summary row per config to this CSV (e.g. benchmarks/history.csv)")
    ap.add_argument("--note", default="", help="free text stored in the history row")
    ap.add_argument("--verify-ref", help="reference results.json: fail unless its subsets are reproduced exactly")
    ap.add_argument("--test-look", type=int, default=0, metavar="N",
                    help="open the TEST split (milestones only; N = running count, logged in history)")
    a = ap.parse_args(argv)
    res = run(a.out_root, a.sensors, a.out, a.test_look)
    if a.verify_ref:
        diffs = verify_against(res, a.verify_ref)
        print("VERIFY:", "REPRODUCED all reference subsets" if not diffs else "; ".join(diffs))
        if diffs:
            return 3
    if a.history:
        note = (f"TEST-LOOK-{a.test_look} " if a.test_look else "dev-only ") + a.note
        print(f"history: +{append_history(res, a.history, note.strip())} rows -> {a.history}")
    with open(os.path.join(a.out, "tables.md"), encoding="utf-8") as fh:
        print(fh.read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
