"""Lab 1 (D-043): Sigma detection-as-code on SentinelAI's Auditd events, DEV only (never test).

  lint    : parse every rule in detections/sigma/ and run all installed pySigma validators
  convert : Sigma -> SQLite SQL (executed here) and Splunk SPL (written out, not executed)
  eval    : load the audit events of dev windows into an in-memory SQLite table `logs`, run each rule,
            map matching events to their windows, report recall (overall + per family) and FP rate
            on dev benign; compare with baseline_rule from out/analysis/summary.json
  gate    : fail if any rule's dev recall falls below its floor in detections/sigma/floors.json

Every rule here is DESIGN-AWARE (D-027): written after all lab variants were seen, so these numbers
measure fidelity to the indicator, not generalisation. Rule FP on dev is NOT biased the way B's is
(rules have no threshold tuned on val), but val is still the only benign set looked at while writing.
Field names = the SentinelAI Event schema (syscall, exe, comm, cmdline, audit_key, argv0, paths);
the SPL assumes the same field names exist in Splunk (field aliases would be needed in practice).
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
import sqlite3
import sys

from .evaluate import wilson
from .ground_truth import mask_tokens

FIELDS = ["event_id", "window_id", "syscall", "exe", "comm", "cmdline", "audit_key", "argv0", "paths"]


def load_rules(rule_dir: str):
    """Top-level *.yml only: rules in rule_dir/posthoc/ are linted + converted but never run on dev (D-044)."""
    from sigma.collection import SigmaCollection
    paths = sorted(glob.glob(os.path.join(rule_dir, "*.yml")))
    out = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            out.append((os.path.basename(p)[:-4], SigmaCollection.from_yaml(fh.read())))
    return out


def use_pinned_attack(attack_json: str, cache_dir: str) -> None:
    """Point pySigma's ATT&CK tag data at the pinned R3 file (ATT&CK v20.1, rag/sources_ledger.tsv) instead of
    downloading GitHub master at lint time: offline, reproducible, same version as the RAG index."""
    import sigma.data.mitre_attack as ma
    if not os.path.exists(attack_json):
        raise FileNotFoundError(f"{attack_json} missing: run `python -m sentinelai.rag_fetch fetch` first")
    ma.set_cache_dir(cache_dir)
    ma.clear_cache()
    ma.set_url(os.path.abspath(attack_json))


def lint(rules) -> list[str]:
    """All installed pySigma validators; returns 'rule: issue' strings (empty = clean)."""
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.validation import SigmaValidator
    v = SigmaValidator(InstalledSigmaPlugins.autodiscover().validators.values())
    issues = []
    for name, coll in rules:
        if coll.errors:
            issues += [f"{name}: {e}" for e in coll.errors]
        issues += [f"{name}: {type(i).__name__}: {i.description}" for i in v.validate_rules(coll)]
    return issues


def to_sql(coll) -> str:
    from sigma.backends.sqlite import sqliteBackend
    q = sqliteBackend().convert(coll)
    if len(q) != 1 or not q[0].startswith("SELECT * FROM logs WHERE "):
        raise ValueError(f"unexpected SQLite conversion: {q!r}")
    return "SELECT DISTINCT window_id FROM logs WHERE " + q[0][len("SELECT * FROM logs WHERE "):]


def to_spl(coll) -> str:
    from sigma.backends.splunk import SplunkBackend
    return "\n".join(SplunkBackend().convert(coll))


def connect(rows) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.create_function("REGEXP", 2, lambda pat, s: s is not None and re.search(pat, s) is not None,
                       deterministic=True)
    db.execute(f"CREATE TABLE logs ({', '.join(FIELDS)})")
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(FIELDS))})",
                   [[r.get(f) for f in FIELDS] for r in rows])
    return db


def event_row(ev: dict, window_id: str) -> dict:
    """Token-masked text only (same view as module f); never any label."""
    x = ev.get("extra") or {}
    argv = x.get("execve_argv") or []
    return {"event_id": ev["event_id"], "window_id": window_id, "syscall": ev.get("syscall"),
            "exe": ev.get("exe"), "comm": ev.get("comm"), "cmdline": mask_tokens(ev.get("cmdline")),
            "audit_key": ev.get("audit_key"), "argv0": mask_tokens(argv[0]) if argv else None,
            "paths": ";".join(p.get("name") or "" for p in x.get("paths") or [])}


def load_dev(out_root: str):
    def rd(p):
        with open(os.path.join(out_root, p), newline="", encoding="utf-8") as fh:
            return list(csv.DictReader(fh))
    dev = {r["window_id"]: r for r in rd("split/split.csv") if r["dev"] == "1"}
    fam = {r["window_id"]: r["families"] for r in rd("features/windows.csv") if r["window_id"] in dev}
    win_of = {}
    with open(os.path.join(out_root, "features", "window_events.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            w, e = line.rstrip("\n").split("\t")
            if w in dev:
                win_of[e] = w
    rows = []
    with open(os.path.join(out_root, "events_auditd.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if '"event_id"' not in line:
                continue
            ev = json.loads(line)
            if ev["event_id"] in win_of:
                rows.append(event_row(ev, win_of[ev["event_id"]]))
    if len({r["event_id"] for r in rows}) != len(win_of):
        raise AssertionError("some dev window events were not found in events_auditd.jsonl")
    return dev, fam, rows


def score(dev: dict, fam: dict, hits: set) -> dict:
    pos = [w for w, r in dev.items() if r["y"] == "1"]
    neg = [w for w, r in dev.items() if r["y"] == "0"]
    k, f = sum(w in hits for w in pos), sum(w in hits for w in neg)
    by_fam = {}
    for w in pos:
        for fm in (fam.get(w) or "?").split(";"):
            a = by_fam.setdefault(fm, [0, 0])
            a[0] += w in hits
            a[1] += 1
    return {"recall": round(k / len(pos), 4), "recall_k": k, "n_pos": len(pos),
            "recall_wilson": [round(v, 4) for v in wilson(k, len(pos))],
            "fp_rate": round(f / len(neg), 4), "fp_k": f, "n_neg": len(neg),
            "recall_by_family": {fm: f"{a}/{n}" for fm, (a, n) in sorted(by_fam.items())}}


def run(rule_dir: str, out_root: str, out_dir: str, attack_json: str = "rag/raw/attack_enterprise") -> dict:
    use_pinned_attack(attack_json, os.path.join(out_dir, ".attack_cache"))
    rules = load_rules(rule_dir)
    issues = lint(rules)
    dev, fam, rows = load_dev(out_root)
    db = connect(rows)
    os.makedirs(os.path.join(out_dir, "spl"), exist_ok=True)
    res, union, hit_rows = {"lint_issues": issues, "n_dev_events": len(rows), "rules": {}}, set(), []
    for name, coll in rules:
        sql, err = to_sql(coll), None
        try:
            hits = {w for (w,) in db.execute(sql)}
        except sqlite3.OperationalError as e:  # e.g. a field that is not in the SentinelAI schema
            hits, err = set(), f"{name}: query failed ({e}); schema fields = {FIELDS}"
            res["lint_issues"].append(err)
        union |= hits
        hit_rows += [(name, w) for w in sorted(hits)]
        with open(os.path.join(out_dir, "spl", name + ".spl"), "w", encoding="utf-8") as fh:
            fh.write(to_spl(coll) + "\n")
        res["rules"][name] = {"sql": sql, **score(dev, fam, hits)}
    res["any_rule"] = score(dev, fam, union)
    # D-044: post-hoc rules (designed after seeing dev) are linted and converted, NOT evaluated on dev
    ph_dir = os.path.join(rule_dir, "posthoc")
    ph = load_rules(ph_dir) if os.path.isdir(ph_dir) else []
    res["lint_issues"] += lint(ph)
    res["posthoc_not_evaluated_on_dev"] = []
    for name, coll in ph:
        to_sql(coll)  # must convert
        with open(os.path.join(out_dir, "spl", name + ".spl"), "w", encoding="utf-8") as fh:
            fh.write(to_spl(coll) + "\n")
        res["posthoc_not_evaluated_on_dev"].append(name)
    summ = os.path.join(out_root, "analysis", "summary.json")
    if os.path.exists(summ):
        with open(summ, encoding="utf-8") as fh:
            abl = json.load(fh)["ablation"]
        bl = next(r for r in abl if r["features"].startswith("baseline_rule"))
        res["baseline_rule_ref"] = {"recall": bl["dev_recall_at_1pct_val_fp"], "fp_rate": bl["dev_fp_rate (biased)"],
                                    "source": "out/analysis/summary.json"}
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)
    with open(os.path.join(out_dir, "hits.tsv"), "w", encoding="utf-8") as fh:   # D-076: per-window hits for findings
        fh.write("rule\twindow_id\n" + "".join(f"{r}\t{w}\n" for r, w in sorted(hit_rows)))
    with open(os.path.join(out_dir, "results.md"), "w", encoding="utf-8") as fh:
        fh.write(render(res))
    return res


def render(res: dict) -> str:
    L = ["<!-- generated by sentinelai.sigma_eval (dev only); do not edit by hand -->",
         "# Lab 1 — Sigma rules on SentinelAI dev windows\n",
         "**All rules are DESIGN-AWARE (D-027):** written after every lab variant was seen. These numbers measure how "
         "faithfully each rule reproduces its indicator on lab data, NOT how well it generalises (only E8 can show that).\n",
         f"Lint issues: {len(res['lint_issues'])}" + ("" if not res["lint_issues"] else " — " + "; ".join(res["lint_issues"])),
         f"\nDev audit events loaded: {res['n_dev_events']}.\n",
         "| rule | design-aware | recall dev [Wilson] | FP dev benign | recall by family |", "|---|---|---|---|---|"]
    for name, r in list(res["rules"].items()) + [("any of the rules", res["any_rule"])]:
        fams = ", ".join(f"{k} {v}" for k, v in r["recall_by_family"].items() if not v.startswith("0/"))
        L.append(f"| {name} | yes (D-027) | {r['recall']} ({r['recall_k']}/{r['n_pos']}) {r['recall_wilson']} | "
                 f"{r['fp_rate']} ({r['fp_k']}/{r['n_neg']}) | {fams or '–'} |")
    if "baseline_rule_ref" in res:
        b = res["baseline_rule_ref"]
        L.append(f"| baseline_rule (10 indicators, reference) | yes (D-027) | {b['recall']} | {b['fp_rate']} | from {b['source']} |")
    if res.get("posthoc_not_evaluated_on_dev"):
        L.append("\nPost-hoc rules (D-044), linted and converted but deliberately NOT evaluated on dev (designed after "
                 "seeing dev; to be measured on test at a milestone or on E8): "
                 + ", ".join(f"`{n}`" for n in res["posthoc_not_evaluated_on_dev"]) + ".")
    L += ["\nThe 3 rules cover 3 of the 7 lab families by design; the remaining families' positives count as misses "
          "in the overall recall. SPL for each rule: `spl/<rule>.spl` (not executed; assumes SentinelAI field names)."]
    return "\n".join(L) + "\n"


def gate(res: dict, floors_path: str) -> list[str]:
    with open(floors_path, encoding="utf-8") as fh:
        floors = json.load(fh)
    bad = [f"lint: {i}" for i in res["lint_issues"]]
    for name, fl in floors["min_recall"].items():
        got = res["rules"].get(name, {}).get("recall")
        if got is None:
            bad.append(f"{name}: rule missing")
        elif got < fl:
            bad.append(f"{name}: dev recall {got} < floor {fl}")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Lint, convert and evaluate Sigma rules on dev.")
    ap.add_argument("--rules", default="detections/sigma")
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--out", default="out/sigma")
    ap.add_argument("--attack", default="rag/raw/attack_enterprise", help="pinned ATT&CK STIX (R3)")
    ap.add_argument("--gate", help="floors.json: exit 1 if lint fails or recall drops below a floor")
    ap.add_argument("--require-summary", action="store_true",
                    help="stop (exit 2, nothing written) if <out-root>/analysis/summary.json is missing (N0: "
                         "the baseline_rule reference row would silently disappear from RESULTS.md)")
    a = ap.parse_args(argv)
    summ = os.path.join(a.out_root, "analysis", "summary.json")
    if a.require_summary and not os.path.exists(summ):
        print(f"SIGMA-CI: STOP — missing {summ} (baseline_rule reference). Run `make analysis OUT={a.out_root}` "
              "first. Nothing was written; docs/lab1/RESULTS.md is unchanged.", file=sys.stderr)
        return 2
    res = run(a.rules, a.out_root, a.out, a.attack)
    with open(os.path.join(a.out, "results.md"), encoding="utf-8") as fh:
        print(fh.read())
    if a.gate:
        bad = gate(res, a.gate)
        print("SIGMA-CI: PASS" if not bad else "SIGMA-CI: FAIL\n" + "\n".join(bad))
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
