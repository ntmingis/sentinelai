"""N1 / AUTOPLAN P8 (A1 detection-as-code): rule quality gates, ATT&CK Navigator layer, per-rule scorecard.

  check     : every Sigma rule (top-level + posthoc/) must have
                - fixtures detections/sigma/fixtures/<rule>.json with >= 1 'match' and >= 1 'no_match' event,
                  run through the SAME SQLite conversion as `sigma_eval` (match must hit, no_match must not);
                - metadata: required keys, >= 1 ATT&CK technique tag that exists in the PINNED ATT&CK (R3),
                  and an explicit DESIGN-AWARE / POST-HOC statement in the description.
              Any missing fixture or tag fails (exit 1). Called by `make sigma-ci` before the dev evaluation.
  layer     : ATT&CK Navigator layer (format 4.5, spec layers/spec/v4.5/layerformat.md of mitre-attack/attack-navigator,
              opened 2026-11-14) from the rules' tags; deterministic (sorted, no timestamps).
  scorecard : docs/lab1/SCORECARD.md from out/sigma/results.json (dev) + the frozen Falco test references
              (A / A' rows, reading a reference is not a new test look, D-030). Byte-stable.

  python -m sentinelai.rule_quality check --rules detections/sigma
  python -m sentinelai.rule_quality layer --rules detections/sigma --out docs/lab1/attack_layer.json
  python -m sentinelai.rule_quality scorecard --rules detections/sigma --out-root out --out docs/lab1/SCORECARD.md
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK = os.path.join(HERE, "rag", "raw", "attack_enterprise")
ATTACK_RELEASE = "20.1"          # rag/sources_manifest.tsv: ATT&CK-v20.1 at the pinned mitre/cti commit (D-042)
REQUIRED = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection",
            "falsepositives", "level")
TECH_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
FLAG = re.compile(r"DESIGN-AWARE|POST-HOC")


def rule_files(rule_dir: str) -> list[tuple[str, str, bool]]:
    """(name, path, posthoc) for top-level and posthoc/ rules, sorted."""
    out = [(os.path.basename(p)[:-4], p, False) for p in sorted(glob.glob(os.path.join(rule_dir, "*.yml")))]
    out += [(os.path.basename(p)[:-4], p, True) for p in sorted(glob.glob(os.path.join(rule_dir, "posthoc", "*.yml")))]
    return out


def attack_names(path: str = ATTACK) -> dict:
    """Technique id -> name ('Parent: Sub' for sub-techniques), non-revoked, non-deprecated, from the pinned bundle."""
    with open(path, encoding="utf-8") as fh:
        objs = json.load(fh)["objects"]
    names = {}
    for o in objs:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack" and r.get("external_id"):
                    names[r["external_id"]] = o["name"]
    return {k: (f"{names[k.split('.')[0]]}: {v}" if "." in k and k.split(".")[0] in names else v)
            for k, v in names.items()}


def techniques(rule: dict) -> list[str]:
    return sorted({m.group(1).upper() for t in rule.get("tags") or [] for m in [TECH_TAG.match(str(t))] if m})


def check_metadata(name: str, rule: dict, known: dict) -> list[str]:
    errs = [f"{name}: missing key {k!r}" for k in REQUIRED if not rule.get(k)]
    tech = techniques(rule)
    if not tech:
        errs.append(f"{name}: no ATT&CK technique tag (attack.tNNNN)")
    errs += [f"{name}: technique {t} not in pinned ATT&CK v{ATTACK_RELEASE}" for t in tech if t not in known]
    if not FLAG.search(str(rule.get("description", ""))):
        errs.append(f"{name}: description must state DESIGN-AWARE or POST-HOC")
    return errs


def check_fixtures(name: str, path: str, fixture_dir: str) -> tuple[list[str], dict]:
    """Run the rule's SQL on its fixtures. Returns (errors, {'match': [bool], 'no_match': [bool]})."""
    from sigma.collection import SigmaCollection
    from sentinelai.sigma_eval import FIELDS, connect, to_sql
    fx_path = os.path.join(fixture_dir, name + ".json")
    if not os.path.exists(fx_path):
        return [f"{name}: fixture file missing ({os.path.relpath(fx_path, HERE)})"], {}
    with open(fx_path, encoding="utf-8") as fh:
        fx = json.load(fh)
    errs = [f"{name}: needs >= 1 '{k}' fixture" for k in ("match", "no_match") if not fx.get(k)]
    with open(path, encoding="utf-8") as fh:
        sql = to_sql(SigmaCollection.from_yaml(fh.read()))
    got = {}
    for kind in ("match", "no_match"):
        got[kind] = []
        for i, ev in enumerate(fx.get(kind) or []):
            bad = set(ev) - set(FIELDS)
            if bad:
                errs.append(f"{name}: {kind}[{i}] unknown fields {sorted(bad)}")
                got[kind].append(None)
                continue
            row = dict(ev, event_id=f"fx{i}", window_id=f"w{i}")
            hit = bool(list(connect([row]).execute(sql)))
            got[kind].append(hit)
            if hit != (kind == "match"):
                errs.append(f"{name}: {kind}[{i}] {'did not match' if kind == 'match' else 'matched'}")
    return errs, got


def check(rule_dir: str, attack: str = ATTACK) -> tuple[list[str], dict]:
    known = attack_names(attack)
    errs, per = [], {}
    for name, path, posthoc in rule_files(rule_dir):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        e1 = check_metadata(name, rule, known)
        e2, got = check_fixtures(name, path, os.path.join(rule_dir, "fixtures"))
        errs += e1 + e2
        per[name] = {"posthoc": posthoc, "techniques": techniques(rule), "level": rule.get("level"),
                     "metadata_ok": not e1, "fixtures_ok": not e2,
                     "fixtures": {k: f"{sum(1 for x in v if x == (k == 'match'))}/{len(v)}" for k, v in got.items()}}
    return errs, per


# ---------------------------------------------------------------- Navigator layer
def layer(rule_dir: str, attack: str = ATTACK) -> dict:
    known = attack_names(attack)
    by_tech: dict[str, list[str]] = {}
    for name, path, posthoc in rule_files(rule_dir):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        for t in techniques(rule):
            by_tech.setdefault(t, []).append(name + (" (post-hoc)" if posthoc else ""))
    techs = [{"techniqueID": t, "score": len(rs), "comment": "; ".join(rs), "enabled": True,
              "metadata": [{"name": "attack_name", "value": known.get(t, "?")},
                           {"name": "design_aware", "value": "yes (D-027)"}]}
             for t, rs in sorted(by_tech.items())]
    return {"name": "SentinelAI Sigma rules (lab, design-aware)",
            "versions": {"attack": ATTACK_RELEASE, "navigator": "4.9.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "Generated by sentinelai.rule_quality from detections/sigma tags. Score = number of rules "
                           "tagging the technique. Coverage by tag is a claim of intent, not of detection: see "
                           "docs/lab1/SCORECARD.md for measured recall.",
            "techniques": techs,
            "gradient": {"colors": ["#ffffff", "#66b1ff"], "minValue": 0, "maxValue": max([1] + [x["score"] for x in techs])},
            "metadata": [{"name": "source", "value": "detections/sigma (+ posthoc/)"},
                         {"name": "attack_pin", "value": f"ATT&CK v{ATTACK_RELEASE}, rag/sources_manifest.tsv"}]}


def dump(obj) -> str:
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- scorecard
def _ci(c) -> str:
    return f"[{c[0]:.2f}, {c[1]:.2f}]"


def scorecard(rule_dir: str, out_root: str, attack: str = ATTACK, root: str = HERE) -> str:
    known = attack_names(attack)
    errs, per = check(rule_dir, attack)
    res_path = os.path.join(out_root, "sigma", "results.json")
    if not os.path.exists(res_path):
        raise FileNotFoundError(f"{res_path} missing: run `make sigma-ci` first")
    with open(res_path, encoding="utf-8") as fh:
        res = json.load(fh)
    from sentinelai.eval_report import RULESETS, FalcoSrc
    fs = FalcoSrc(root)
    L = ["<!-- generated by sentinelai.rule_quality scorecard; do not edit by hand -->",
         "# Rule scorecard (N1)\n",
         "Sigma rules: dev only (`make sigma-ci`). Falco rows: frozen test reference `results_TEST-LOOK-1r.json` "
         "(reading it is not a new test look, D-030). Every lab-written rule is DESIGN-AWARE (D-027); post-hoc rules "
         "(D-044) are checked but not scored on dev.\n",
         f"Quality gate (`rule_quality check`): **{'PASS' if not errs else 'FAIL'}**"
         + ("" if not errs else " — " + "; ".join(errs)) + "\n",
         "## Sigma rules (dev)\n",
         "| rule | ATT&CK | fixtures match / no-match | recall dev [Wilson] | FP dev benign | families hit | flag |",
         "|---|---|---|---|---|---|---|"]
    for name, p in per.items():
        att = "; ".join(f"{t} {known.get(t, '?')}" for t in p["techniques"])
        fx = f"{p['fixtures'].get('match', '–')} / {p['fixtures'].get('no_match', '–')}"
        if p["posthoc"]:
            L.append(f"| `{name}` | {att} | {fx} | not scored (post-hoc, D-044) | – | – | post-hoc, design-aware |")
            continue
        r = res["rules"][name]
        fams = ", ".join(f"{k} {v}" for k, v in r["recall_by_family"].items() if not v.startswith("0/")) or "–"
        L.append(f"| `{name}` | {att} | {fx} | {r['recall']:.3f} ({r['recall_k']}/{r['n_pos']}) {_ci(r['recall_wilson'])} "
                 f"| {r['fp_rate']:.3f} ({r['fp_k']}/{r['n_neg']}) | {fams} | design-aware |")
    a = res["any_rule"]
    L.append(f"| any Sigma rule | – | – | {a['recall']:.3f} ({a['recall_k']}/{a['n_pos']}) {_ci(a['recall_wilson'])} "
             f"| {a['fp_rate']:.3f} ({a['fp_k']}/{a['n_neg']}) | – | design-aware |")
    L += ["", "## Falco rulesets (test reference, Falco alerts in window = detected)\n",
          "| ruleset | recall test [CI] | FP test benign | design-aware |", "|---|---|---|---|"]
    for key, label, da in RULESETS:
        t = fs.l1["subsets"][key]["table"]["A"]
        L.append(f"| {label} | {t['recall']:.3f} ({t['tp']}/{t['n_pos']}) {_ci(t['recall_ci95'])} | "
                 f"{t['fp']}/{t['n_neg']} | {da} |")
    L += ["", "Coverage layer for ATT&CK Navigator: `docs/lab1/attack_layer.json` (tags = intent, not detection). "
          "Dev and test numbers are on different splits and must not be compared row to row."]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("check", "layer", "scorecard"))
    ap.add_argument("--rules", default="detections/sigma")
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--attack", default=ATTACK)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        errs, per = check(a.rules, a.attack)
        for n, p in per.items():
            print(f"{'OK  ' if p['metadata_ok'] and p['fixtures_ok'] else 'FAIL'} {n}: techniques {p['techniques']}, "
                  f"fixtures match {p['fixtures'].get('match', '-')} no_match {p['fixtures'].get('no_match', '-')}")
        for e in errs:
            print("  " + e)
        print(f"RULE-QUALITY: {'PASS' if not errs else 'FAIL'}")
        return 0 if not errs else 1
    text = dump(layer(a.rules, a.attack)) if a.cmd == "layer" else scorecard(a.rules, a.out_root, a.attack)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
