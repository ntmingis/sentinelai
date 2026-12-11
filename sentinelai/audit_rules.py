"""D-073: `python -m sentinelai audit-rules --input DIR --out DIR [--dev-out OUT] [--explain]` — enterprise rule
audit on UNTRUSTED rule files (Falco and Sigma).

  Layer 0  sentinelai.rule_input   : safe discovery + read (no symlinks, limits, no YAML aliases, input unchanged)
  Layer 1  sentinelai.falco_lint   : required keys, priority, duplicates, undefined refs, ATT&CK tags, parse errors
  Layer 2  sentinelai.exception_audit : exception / allowlist branches, attacker-controlled fields; VERIFIED only from
           an evidence registry passed with --evidence (default: none -> every branch NOT_TESTED / INFERRED)
  Layer 3  sentinelai.audit_l3     : Sigma documents (logsource + detection): metadata, schema mapping, SQL conversion,
           fixtures (<input>/fixtures/<stem>.json), recall/FP on the LAB dev split (--dev-out); Falco dynamic tests
           = NOT TESTED
  --explain sentinelai.explain     : deterministic plain-language explanation of every finding above (1:1, statuses
           copied; no LLM, D-090)

Files are merged in sorted path order (Falco load order matters: name files e.g. 01_*.yaml, 02_*.yaml).
stdout prints counts only; the reports (which contain rule names and exception values) are written 0600 into --out,
which must not be inside --input. Nothing is uploaded, executed or modified.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from sentinelai import audit_l3 as L3
from sentinelai import exception_audit as XA
from sentinelai import explain as EX
from sentinelai import falco_lint as FL
from sentinelai import rule_input as RI


def _write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def run(input_dir: str, out_dir: str, evidence: str | None = None, attack: str | None = None,
        focus: str | None = None, limits: RI.Limits = RI.Limits(), dev_out: str | None = None,
        explain: bool = False) -> dict:
    real_in, real_out = os.path.realpath(input_dir), os.path.realpath(out_dir)
    if real_out == real_in or real_out.startswith(real_in + os.sep):
        raise RI.InputError("--out must not be inside --input (the input directory is never written)")
    files, ignored = RI.discover(input_dir, limits)
    before = RI.snapshot(input_dir, files + ignored)
    named, rejected, spans, texts = [], [], {}, {}
    for rel in files:
        try:
            raw = RI.read_bytes(input_dir, rel, limits)
            doc, sp = RI.load_yaml_with_lines(raw, limits)
            named.append((rel, doc))
            spans[rel], texts[rel] = sp, raw.decode("utf-8")
        except RI.YamlRejected as e:
            rejected.append({"source": rel, "error": FL.safe_reason(e) if "line" not in str(e) else str(e)[:80]})
    attack_names = None
    if attack:
        from sentinelai.rule_quality import attack_names as _an
        attack_names = _an(attack)
    sigma = [(rel, doc) for rel, doc in named if L3.is_sigma(doc)]
    named = [(rel, doc) for rel, doc in named if not L3.is_sigma(doc)]
    findings = FL.lint(named, attack_names, spans={rel: sp for rel, sp in spans.items() if sp is not None})
    rs = XA.load_rules_from_docs(named)
    defs = definitions(named, spans)
    ev = XA.load_evidence(evidence) if evidence else []
    field_docs = XA.load_field_docs()
    l2 = XA.audit(rs, field_docs, ev)
    for e in l2["parse_errors"]:
        e["error"] = FL.safe_reason(ValueError(e["error"]))
    for b in l2["branches"]:                           # D-106: where the rule and its suppression are defined
        b["line"] = (defs.get(("rule", b["rule"])) or {}).get("line")
        b["suppression_line"] = (defs.get(("macro", b["suppression"])) or {}).get("line")
    l3 = L3.layer3(input_dir, sigma, ignored, attack_names, dev_out, limits)
    RI.check_unchanged(before, RI.snapshot(input_dir, files + ignored))
    res = {"tool": "sentinelai audit-rules (D-073)", "input_files": files, "ignored_files": ignored,
           "rejected_files": rejected, "load_errors": rs["load_errors"],
           "layer1": {"summary": FL.summary(findings), "findings": findings},
           "layer2": {k: l2[k] for k in ("n_rules", "n_branches", "n_potential_bypass_inferred", "n_verified",
                                         "parse_errors", "branches")},
           "layer3": l3, "sigma_files": [rel for rel, _ in sigma],
           "evidence_registry": os.path.basename(evidence) if evidence else None,
           "field_docs": {"available": bool(field_docs), "n_fields": len(field_docs),
                          "source": os.path.relpath(XA.FIELD_DOC, XA.HERE)},
           "dynamic_falco_tests": "NOT TESTED (needs a real sensor run with owner permission)",
           "input_unchanged": True}
    res["rules_table"] = rules_table(rs, defs, findings, l2["branches"], l3)
    res["attack_coverage"] = attack_coverage(res["rules_table"], attack_names)
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    _write(os.path.join(out_dir, "report.json"), json.dumps(res, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    _write(os.path.join(out_dir, "report.md"), render(res, l2, focus))
    if explain:
        exps = EX.explain(res, texts)
        errs = EX.validate(res, exps)
        if errs:                                       # fail closed: never write an explanation that drifted
            raise RuntimeError("explanations do not match the findings 1:1: " + "; ".join(errs[:5]))
        _write(os.path.join(out_dir, "explain.json"), json.dumps(exps, indent=1, ensure_ascii=False) + "\n")
        _write(os.path.join(out_dir, "explain.md"), EX.render(exps))
        res["n_explanations"] = len(exps)
    return res


def definitions(named: list, spans: dict) -> dict:
    """(kind, name) -> {"source", "line": "file:first-last", "item"} of the definition in force (the last
    non-append definition in load order, as `exception_audit.load_rules_from_docs` merges them)."""
    out = {}
    for rel, docs in named:
        sp = spans.get(rel)
        for n, it in enumerate(docs if isinstance(docs, list) else []):
            if not isinstance(it, dict):
                continue
            kinds = [k for k in ("rule", "macro", "list") if k in it]
            if len(kinds) != 1 or not isinstance(it[kinds[0]], str):
                continue
            if bool(it.get("append")) or isinstance(it.get("override"), dict):
                continue
            out[(kinds[0], it[kinds[0]])] = {"source": rel, "item": it,
                                              "line": f"{rel}:{sp[n][0]}-{sp[n][1]}" if sp and n < len(sp) else None}
    return out


def rules_table(rs: dict, defs: dict, findings: list, branches: list, l3: dict) -> list[dict]:
    """One row per rule: no composite score (it would be arbitrary) — the facts each layer found, side by side."""
    by_item = {}
    for f in findings:
        if f["item"] is not None:
            by_item.setdefault(f["item"], []).append(f["level"])
    by_rule = {}
    for b in branches:
        by_rule.setdefault(b["rule"], []).append(b["status"])
    rows = []
    for name, r in sorted(rs["rules"].items()):
        d = defs.get(("rule", name)) or {}
        it = d.get("item") or {}
        tags = it.get("tags") if isinstance(it.get("tags"), list) else []
        lv, st = by_item.get(name, []), by_rule.get(name, [])
        rows.append({"kind": "falco", "rule": name, "line": d.get("line"), "enabled": r.get("enabled", True) is not False,
                     "priority": str(it.get("priority", "")), "techniques": sorted({str(t) for t in tags if FL.TECH.match(str(t))}),
                     "l1": {k: lv.count(k) for k in ("ERROR", "WARN", "INFO")},
                     "l2": {k: st.count(k) for k in sorted(set(st))}})
    for r in l3["sigma"]["rules"]:
        rows.append({"kind": "sigma", "rule": r["title"] or r["rule"], "line": r["source"], "enabled": True,
                     "priority": r["level"], "techniques": r["metadata"]["techniques"],
                     "l3": {k: r[k]["status"] for k in ("metadata", "mapping", "conversion", "fixtures", "dev")}})
    return rows


def attack_coverage(rows: list[dict], attack_names: dict | None) -> list[dict]:
    """Technique -> rules that TAG it. A tag is a claim of intent, not measured detection."""
    cov = {}
    for r in rows:
        for t in r["techniques"]:
            cov.setdefault(t.upper(), []).append(f"{r['kind']}:{r['rule']}")
    return [{"technique": t, "name": (attack_names or {}).get(t), "n_rules": len(v), "rules": sorted(v)}
            for t, v in sorted(cov.items())]


def render(res: dict, l2: dict, focus: str | None) -> str:
    s = res["layer1"]["summary"]
    L = ["# Rule audit (D-073) — Layers 1-2, static", "",
         "Input treated as UNTRUSTED; nothing executed or modified. Static verdicts are INFERRED; VERIFIED only from "
         f"an evidence registry ({res['evidence_registry'] or 'none given'}). Dynamic Falco tests: NOT TESTED.", "",
         f"Files: {len(res['input_files'])} read · {len(res['ignored_files'])} ignored (not .yaml/.yml) · "
         f"{len(res['rejected_files'])} rejected · load errors: {len(res['load_errors'])}", "",
         (f"Falco field documentation: {res['field_docs']['n_fields']} fields (pinned page)." if res["field_docs"]["available"]
          else "Falco field documentation: NOT AVAILABLE (pinned page not fetched: `python -m sentinelai.rag_fetch fetch`)"
               " — the per-field `doc` text is empty; attacker-control classes are unaffected (analyst table in code)."),
         "",
         "## Layer 1 — static checks", "",
         f"ERROR {s['by_level']['ERROR']} · WARN {s['by_level']['WARN']} · INFO {s['by_level']['INFO']}", "",
         "| code | count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in s["by_code"].items()]
    errs = [f for f in res["layer1"]["findings"] if f["level"] != "INFO"][:60]
    if errs:
        L += ["", "| level | code | file | item | detail |", "|---|---|---|---|---|"]
        L += [f"| {f['level']} | {f['code']} | `{f['source']}` | `{f['item']}` | {f['detail']} |" for f in errs]
    l2_md = XA.render(l2, focus)
    L += ["", "## Layer 2 — exception / allowlist audit", "", l2_md[l2_md.index("Rules: "):]]
    rows = res.get("rules_table") or []
    L += ["", "## Rules (one row per rule; no composite score)", "",
          "| kind | rule | defined at | enabled | priority | ATT&CK tags | L1 E/W/I | L2 branches by evidence status | L3 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rows[:200]:
        l1 = r.get("l1") or {}
        L.append(f"| {r['kind']} | `{r['rule']}` | `{r['line'] or '?'}` | {'yes' if r['enabled'] else 'no'} | {r['priority'] or '—'} | "
                 f"{', '.join(r['techniques']) or '—'} | "
                 + (f"{l1.get('ERROR', 0)}/{l1.get('WARN', 0)}/{l1.get('INFO', 0)}" if l1 else "—") + " | "
                 + (", ".join(f"{k} {v}" for k, v in (r.get('l2') or {}).items()) or "—") + " | "
                 + (", ".join(f"{k} {v}" for k, v in (r.get('l3') or {}).items()) or "—") + " |")
    if len(rows) > 200:
        L.append(f"\n… {len(rows) - 200} more rows in report.json.")
    cov = res.get("attack_coverage") or []
    L += ["", "## ATT&CK coverage by tag (claim of intent, NOT measured detection)", "",
          f"{len(cov)} technique(s) tagged by {sum(1 for r in rows if r['techniques'])} of {len(rows)} rule(s).", "",
          "| technique | name | rules | examples |", "|---|---|---|---|"]
    L += [f"| {c['technique']} | {c['name'] or '— (no --attack bundle)'} | {c['n_rules']} | "
          + ", ".join(f"`{x}`" for x in c["rules"][:5]) + (" …" if c["n_rules"] > 5 else "") + " |" for c in cov[:150]]
    sg = res["layer3"]["sigma"]
    L += ["", "## Layer 3 — labelled evaluation", "", f"Falco dynamic tests: {res['layer3']['falco']['dynamic']}.", "",
          f"Sigma rules: {sg['n_rules']}" + (f" · dev label: {sg['dev_label']}" if sg["dev_label"] else "")]
    if sg["rules"]:
        L += ["", "| file | metadata | mapping | conversion | fixtures | dev recall | dev FP |", "|---|---|---|---|---|---|---|"]
        for r in sg["rules"]:
            d = r["dev"]
            rec = f"{d['recall_k']}/{d['n_pos']}" if d["status"] == "MEASURED" else d["status"]
            fp = f"{d['fp_k']}/{d['n_neg']}" if d["status"] == "MEASURED" else "—"
            fx = r["fixtures"]
            fxs = f"{fx['status']} ({fx['match']}, {fx['no_match']})" if fx["status"] != "NOT_TESTED" else "NOT_TESTED"
            L += [f"| `{r['source']}` | {r['metadata']['status']} | {r['mapping']['status']} | "
                  f"{r['conversion']['status']} | {fxs} | {rec} | {fp} |"]
        L += [""] + [f"- `{r['source']}`: not executed — {r['not_executable_reason']}" for r in sg["rules"]
                     if not r["executable"]]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai audit-rules", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", required=True, help="directory of Falco rule files (UNTRUSTED)")
    ap.add_argument("--out", required=True, help="report directory (outside --input)")
    ap.add_argument("--evidence", help="evidence registry CSV (VERIFIED statuses); default none")
    ap.add_argument("--attack", help="pinned ATT&CK STIX bundle for tag checks (e.g. rag/raw/attack_enterprise)")
    ap.add_argument("--focus", help="suppression (macro) name to detail in the report")
    ap.add_argument("--dev-out", help="lab pipeline output root: Sigma recall/FP on the DEV split only (Layer 3)")
    ap.add_argument("--explain", action="store_true", help="write explain.{json,md}: deterministic, 1:1 with findings")
    a = ap.parse_args(argv)
    try:
        res = run(a.input, a.out, a.evidence, a.attack, a.focus, dev_out=a.dev_out, explain=a.explain)
    except RI.InputError as e:
        print(f"AUDIT-RULES: REFUSED — {e}", file=sys.stderr)
        return 2
    s, l2 = res["layer1"]["summary"]["by_level"], res["layer2"]
    print(f"AUDIT-RULES: files={len(res['input_files'])} rejected={len(res['rejected_files'])} "
          f"L1 error={s['ERROR']} warn={s['WARN']} info={s['INFO']} | L2 rules={l2['n_rules']} "
          f"branches={l2['n_branches']} potential_bypass_inferred={l2['n_potential_bypass_inferred']} "
          f"verified={l2['n_verified']} parse_errors={len(l2['parse_errors'])} | L3 sigma={res['layer3']['sigma']['n_rules']} "
          + " ".join(f"{k}={v}" for k, v in sorted(res['layer3']['sigma']['summary'].items()) if v)
          + (f" | explanations={res['n_explanations']}" if "n_explanations" in res else "") + " | input unchanged")
    sig_fail = any(r[k]["status"] == "FAIL" for r in res["layer3"]["sigma"]["rules"] for k in ("metadata", "conversion", "fixtures"))
    return 1 if res["rejected_files"] or s["ERROR"] or sig_fail else 0


if __name__ == "__main__":
    sys.exit(main())
