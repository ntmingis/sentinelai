"""D-076: DetectionFinding store — what every deterministic detector / offline model said about each incident.

Separates three things the architecture must never mix (audit 2026-11-14):
  kind = "rule_match"     a deterministic rule matched (Falco alert, baseline indicator rule, Sigma rule)
  kind = "anomaly_score"  an unsupervised model scored a window above its validation threshold (Isolation Forest).
                          semantics: an anomaly score is NOT evidence of malicious activity
  (an incident CONCLUSION is never stored here: only the investigation agent proposes one, through submit_explanation)

Sources (read-only, existing pipeline outputs; nothing is changed, so `make verify` stays byte-identical):
  timeline/incidents.jsonl + events_falco.jsonl           Falco alerts linked to the incident
  models/scores.csv + models/models_manifest.json          baseline_rule and iforest__pre_e4 alerts per window
  sigma/hits.tsv (from `make sigma-ci`, DEV windows only)  Sigma rule hits per window
  features/window_events.tsv + timeline/event_assign.tsv   window -> incidents
Coverage limits: Sigma hits exist only for dev windows; LOF (M6) is a dev experiment and is not stored.

  python -m sentinelai.findings_store --out-root out        -> out/findings/findings.jsonl (sorted, deterministic)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import defaultdict

ANOMALY_SEMANTICS = "anomaly score above the validation threshold; NOT evidence of malicious activity"
RULE_SEMANTICS = "deterministic rule match"


def _fid(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:20]


def _jsonl(path: str):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def window_incidents(out_root: str, windows: set) -> dict:
    """window_id -> sorted incident ids, only for the given windows."""
    ev_win = defaultdict(set)
    with open(os.path.join(out_root, "features", "window_events.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            w, e = line.rstrip("\n").split("\t")
            if w in windows:
                ev_win[e].add(w)
    out = defaultdict(set)
    with open(os.path.join(out_root, "timeline", "event_assign.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            e, _proc, inc, _scope = line.rstrip("\n").split("\t")
            for w in ev_win.get(e, ()):
                out[w].add(inc)
    return {w: sorted(v) for w, v in out.items()}


def build(out_root: str) -> list[dict]:
    rows = []
    incidents = {i["incident_id"]: i for i in _jsonl(os.path.join(out_root, "timeline", "incidents.jsonl"))
                 if i["falco_alert_ids"]}
    falco = {}
    for e in _jsonl(os.path.join(out_root, "events_falco.jsonl")):
        falco[e["event_id"]] = e
    for inc in incidents.values():
        for aid in inc["falco_alert_ids"]:
            a = falco.get(aid)
            if a is None:
                continue
            rule = a.get("falco_rule") or ""
            rows.append({"finding_id": _fid("falco", aid, inc["incident_id"]), "kind": "rule_match", "detector": "falco",
                         "incident_id": inc["incident_id"], "run_id": inc["run_id"], "window_id": None,
                         "event_id": aid, "ts_ns": a["ts_ns"], "rule": rule, "priority": a.get("falco_priority"),
                         "score": None, "threshold": None, "design_aware": rule.startswith("LAB "),
                         "semantics": RULE_SEMANTICS})
    # window-level detectors
    with open(os.path.join(out_root, "models", "models_manifest.json"), encoding="utf-8") as fh:
        thr_if = json.load(fh)["models"]["iforest__pre_e4"]["threshold"]
    win_alerts = []                                     # (window, detector, kind, rule, score, threshold, design_aware)
    with open(os.path.join(out_root, "models", "scores.csv"), newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["alert__baseline_rule"] == "1":
                win_alerts.append((r["window_id"], "baseline_rule", "rule_match", "baseline_rule (10 indicators)",
                                   float(r["score__baseline_rule"]), 0.0, True))
            if r["alert__iforest__pre_e4"] == "1":
                win_alerts.append((r["window_id"], "iforest__pre_e4", "anomaly_score", None,
                                   float(r["score__iforest__pre_e4"]), thr_if, False))
    hits = os.path.join(out_root, "sigma", "hits.tsv")
    if os.path.exists(hits):
        with open(hits, encoding="utf-8") as fh:
            next(fh)
            for line in fh:
                rule, w = line.rstrip("\n").split("\t")
                win_alerts.append((w, f"sigma:{rule}", "rule_match", rule, None, None, True))
    w2i = window_incidents(out_root, {w for w, *_ in win_alerts})
    for w, det, kind, rule, score, thr, da in win_alerts:
        run_id = w.split("/", 1)[0]
        for inc in w2i.get(w, ()):
            rows.append({"finding_id": _fid(det, w, inc), "kind": kind, "detector": det, "incident_id": inc,
                         "run_id": run_id, "window_id": w, "event_id": None, "ts_ns": None, "rule": rule,
                         "priority": None, "score": None if score is None else round(score, 6),
                         "threshold": None if thr is None else round(thr, 6), "design_aware": da,
                         "semantics": ANOMALY_SEMANTICS if kind == "anomaly_score" else RULE_SEMANTICS})
    return sorted(rows, key=lambda r: (r["run_id"], r["incident_id"], r["detector"], r["finding_id"]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-root", default="out")
    a = ap.parse_args(argv)
    rows = build(a.out_root)
    from sentinelai.agent_contracts import validate
    bad = sum(bool(validate("DetectionFinding", r)) for r in rows)
    d = os.path.join(a.out_root, "findings")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "findings.jsonl"), "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    by = defaultdict(int)
    for r in rows:
        by[r["detector"].split(":")[0] + "/" + r["kind"]] += 1
    print(f"FINDINGS: {len(rows)} ({', '.join(f'{k} {v}' for k, v in sorted(by.items()))}); contract errors {bad}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
