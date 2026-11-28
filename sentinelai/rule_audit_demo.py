"""D-139 — rule-audit demo (ADR-005 §4, §9; owner answers D-136 Q4, Q5, Q9): score the Falco / Sigma rules that AIs wrote,
with the existing deterministic audit (`audit_rules`: L0 safe read, L1 lint, L2 exception audit, L3 Sigma) plus `falco -V`.

NOT a ranking of AIs. The AIs may have seen public Falco / Sigma / Atomic Red Team material in training, so recall on the lab
data does NOT measure what an AI can generalise. Rule sets written by Claude carry the label "xung đột lợi ích: cùng hãng với
công cụ chấm". No model runs; no external API; the owner pastes the rules by hand (datasets/ai_rules/README_OWNER.md).

Criteria (config/rule_audit_demo_prereg.json), per rule and per set, each with a status and an evidence label:
  R0 loads        Falco: `falco -V` (pinned default rules + the AI file); Sigma: conversion to SQL not FAIL.   PASS/FAIL
  R1 overlap      L1 duplicate / subsumed findings (syntax only, INFERRED)                                      REPORT
  R2 exceptions   L2 branches with a POTENTIAL_BYPASS (an attacker-settable field, INFERRED); threshold 0        PASS/FAIL
  R3 ATT&CK       technique ids not in the pinned bundle; threshold 0                                           PASS/FAIL
  R4 detection    Sigma: recall on the lab DEV split (Wilson), no pass/fail (D-057); Falco: NOT_TESTED         REPORT
  R5 false pos.   Sigma: FP rate on the lab DEV split <= 2.5 %, per rule AND for the whole set; Falco: NOT_TESTED  PASS/FAIL
  R6 reproduce    the same input scored twice gives the same bytes                                              PASS/FAIL
E8 is never read (D-136 Q4); the TEST split is never read; R4 is also reported on `known` and `unseen_e4` (the two custom E4
runs, already inside the DEV split; owner D-141 Q13). Each AI rule set is scored ONCE (ledger of sha256), and only after the prereg
is FROZEN. A criterion that cannot run is NOT_TESTED, never FAIL.

Anchors (negative: one deliberately broken rule per criterion; positive: the lab's own rules) must give exactly the expected
reds, else `run` exits 1.

    python -m sentinelai.rule_audit_demo run --out out [--publish]      # = make audit-demo
    python -m sentinelai.rule_audit_demo freeze --decision D-NNN
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from sentinelai import audit_l3 as L3
from sentinelai import audit_rules as AR
from sentinelai import rule_input as RI

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(HERE, "datasets", "ai_rules")
ANCHOR_DIR = os.path.join(ROOT, "_anchors")
PROMPT = os.path.join(ROOT, "PROMPT.md")
PREREG = os.path.join(HERE, "config", "rule_audit_demo_prereg.json")
BENCH = os.path.join(HERE, "benchmarks", "rule_audit_demo")
LEDGER = os.path.join(BENCH, "scored_ledger.json")
PINNED_DEFAULT = os.path.join(HERE, "rag", "raw", "rules_falco_rules")
LAB_FALCO = os.path.join(HERE, "rag", "raw", "lab_custom_rules_v1")
LAB_SIGMA = os.path.join(HERE, "detections", "sigma")
ATTACK = os.path.join(HERE, "rag", "raw", "attack_enterprise")
AIS = ("chatgpt", "gemini", "deepseek", "grok", "claude")
CONFLICT = "xung đột lợi ích: cùng hãng với công cụ chấm"
CONFLICT_AIS = {"claude": CONFLICT}
FP_MAX = 0.025
CRITERIA = ("R0", "R1", "R2", "R3", "R4", "R5", "R6")
FORBIDDEN = ("tuân thủ", "compliant", "compliance")
# anchor -> the ONE criterion that must be FAIL (None = no criterion may be FAIL)
# `ref_lab_falco_v1` is a REFERENCE, not a clean anchor: the lab's own Falco file contains one documented partial rule (a memfd rule
# whose exception trusts proc.pexepath, ATTACKER_INFLUENCED); the audit is expected to flag it (R2, INFERRED) and must keep doing so.
ANCHORS = {"pos_lab_sigma": None, "ref_lab_falco_v1": "R2", "neg_syntax": "R0", "neg_exception": "R2", "neg_tag": "R3",
           "neg_broad": "R5"}
FALCO_AI_FILE = "02_falco.yaml"
# D-141 (owner Q13): R4 is also reported on subsets of the lab DEV split. `unseen_e4` = positives of the two custom E4 runs
# (strict / related unseen with respect to the lab rules; already part of the DEV split, so no TEST-LOOK is spent); E8 stays closed.
UNSEEN_RUNS = ("e1_custom_20261021_004157_e4pilot", "e1_custom_20261021_011709_e4")
KNOWN_NOVELTY = ("known", "known_in_sample")
# "hỗ trợ bằng chứng cho" (D-136 Q9). D-141 Q11: ISO/IEC 27001:2022 Annex A codes stay NOT_VERIFIED until the owner has the text and
# are NOT used as "supports evidence for" in any report; no OWASP item is mapped to rule auditing either -> every row empty for now.
SUPPORT = {k: [] for k in ("R0", "R1", "R2", "R3", "R4", "R5", "R6")}
SUPPORT_NOTE = "none yet: ISO/IEC 27001:2022 codes stay NOT_VERIFIED and unused (D-141 Q11); no OWASP item mapped to rule auditing"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


# ---------------------------------------------------------------- collecting a rule set
def collect(d: str, base: str | None = None) -> dict:
    """{'falco': bytes|None, 'sigma': {name: bytes}, 'source': text|None, 'sha256': ...} from a rule-set directory."""
    fal = os.path.join(d, "falco.yaml")
    sig = os.path.join(d, "sigma")
    sigma = {}
    if os.path.isdir(sig):
        for n in sorted(os.listdir(sig)):
            p = os.path.join(sig, n)
            if n.endswith((".yml", ".yaml")) and os.path.isfile(p) and not os.path.islink(p):
                sigma[n] = _read(p)
    falco = _read(fal) if os.path.isfile(fal) and not os.path.islink(fal) else None
    src = os.path.join(d, "SOURCE.md")
    source = _read(src).decode("utf-8", "replace") if os.path.isfile(src) else None
    h = hashlib.sha256()
    for k, v in [("falco", falco or b"")] + sorted(sigma.items()):
        h.update(k.encode() + b"\0" + v + b"\0")
    return {"falco": falco, "sigma": sigma, "source": source, "sha256": h.hexdigest()}


def collect_lab(kind: str) -> dict:
    """kind 'sigma': the lab's three Sigma rules; 'falco': the lab's Falco v1 file."""
    sigma = {n: _read(os.path.join(LAB_SIGMA, n)) for n in sorted(os.listdir(LAB_SIGMA)) if n.endswith(".yml")} \
        if kind == "sigma" else {}
    d = {"falco": _read(LAB_FALCO) if kind == "falco" else None, "sigma": sigma, "source": None}
    h = hashlib.sha256()
    for k, v in [("falco", d["falco"] or b"")] + sorted(sigma.items()):
        h.update(k.encode() + b"\0" + v + b"\0")
    d["sha256"] = h.hexdigest()
    return d


def stage(rs: dict, dest: str) -> None:
    os.makedirs(os.path.join(dest, "sigma"), exist_ok=True)
    shutil.copyfile(PINNED_DEFAULT, os.path.join(dest, "01_falco_rules.yaml"))   # base macros, as the customer would have
    if rs["falco"] is not None:
        with open(os.path.join(dest, FALCO_AI_FILE), "wb") as fh:
            fh.write(rs["falco"])
    for n, b in rs["sigma"].items():
        with open(os.path.join(dest, "sigma", n), "wb") as fh:
            fh.write(b)


# ---------------------------------------------------------------- R0 for Falco: falco -V (no sudo, parse only)
def falco_validate(path: str, timeout: int = 90) -> dict:
    exe = shutil.which("falco")
    if exe is None:
        return {"status": "NOT_TESTED", "reason": "falco binary not found", "errors": []}
    try:
        p = subprocess.run([exe, "-V", PINNED_DEFAULT, "-V", path], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return {"status": "NOT_TESTED", "reason": type(e).__name__, "errors": []}
    mine = None
    for line in (p.stdout + p.stderr).splitlines():
        if "falco_load_results" in line:
            try:
                data = json.loads(line[line.index("{"):])
            except ValueError:
                continue
            for r in data.get("falco_load_results", []):
                if os.path.basename(r.get("name", "")) == os.path.basename(path):
                    mine = r
    if mine is None:
        return {"status": "NOT_TESTED", "reason": "no load result for the file", "errors": []}
    errs = [str(e.get("message") if isinstance(e, dict) else e)[:120] for e in mine.get("errors", [])][:5]
    return {"status": "PASS" if mine.get("successful") else "FAIL", "errors": errs,
            "warnings": len(mine.get("warnings", []))}


# ---------------------------------------------------------------- scoring one rule set
def _row(status: str, detail=None, label: str = "INFERRED") -> dict:
    d = {"status": status, "label": label}
    if detail is not None:
        d["detail"] = detail
    return d


def score_set(name: str, rs: dict, out: str, tmp_root: str) -> dict:
    d = tempfile.mkdtemp(dir=tmp_root)
    stage(rs, d)
    od = tempfile.mkdtemp(dir=tmp_root)
    res = AR.run(d, od, evidence=None, attack=ATTACK, dev_out=out)
    rows = res["rules_table"]
    fal_rows = [r for r in rows if r["kind"] == "falco" and (r["line"] or "").startswith("02_")]
    fal_names = {r["rule"] for r in fal_rows}
    f1 = [f for f in res["layer1"]["findings"] if (f["source"] or "").startswith("02_")]
    branches = [b for b in res["layer2"]["branches"] if b["rule"] in fal_names and b.get("rule_source", "").startswith("02_")]
    has_falco = rs["falco"] is not None
    fv = falco_validate(os.path.join(d, FALCO_AI_FILE)) if has_falco and FALCO_AI_FILE in res["input_files"] else \
        ({"status": "NOT_TESTED", "reason": "no falco file" if not has_falco else "file rejected by the safe reader", "errors": []})
    rejected = [r for r in res["rejected_files"]]
    loads = fv["status"] == "PASS" and not any(f["code"] == "E_PARSE" for f in f1)
    falco_dead = has_falco and fv["status"] == "FAIL"
    sig_rules = res["layer3"]["sigma"]["rules"]
    out_rules = []
    for r in fal_rows:
        mine = [b for b in branches if b["rule"] == r["rule"]]
        pot = sum(str(b["static"]).startswith("POTENTIAL_BYPASS") for b in mine)
        unk = [f for f in f1 if f["code"] == "W_UNKNOWN_TECHNIQUE" and f["item"] == r["rule"]]
        out_rules.append({"kind": "falco", "rule": r["rule"], "techniques": r["techniques"],
                          "R0": _row(fv["status"], fv.get("errors"), "VERIFIED" if fv["status"] != "NOT_TESTED" else "NOT_TESTED"),
                          "R1": _row("REPORT", {k: sum(f["code"] == k and f["item"] == r["rule"] for f in f1)
                                                for k in ("W_DUPLICATE", "W_DUPLICATE_CONDITION", "W_SUBSUMED")}),
                          "R2": _row("NOT_TESTED", "rule did not load") if falco_dead else
                                _row("FAIL" if pot else "PASS", {"potential_bypass_branches": pot, "branches": len(mine)}),
                          "R3": _row("NOT_TESTED", "rule did not load") if falco_dead else
                                _row("FAIL" if unk else "PASS", {"unknown_technique_findings": len(unk), "tagged": r["techniques"]}),
                          "R4": _row("NOT_TESTED", "Falco dynamic test needs a sensor run (owner, sudo)", "NOT_TESTED"),
                          "R5": _row("NOT_TESTED", "Falco dynamic test needs a sensor run (owner, sudo)", "NOT_TESTED")})
    meas = []
    for s in sig_rules:
        dev = s["dev"]
        unk = any("not in the pinned ATT&CK bundle" in str(e) for e in s["metadata"].get("errors", []))
        conv = s["conversion"]["status"]
        row = {"kind": "sigma", "rule": s["title"] or s["rule"], "file": s["source"],
               "techniques": s["metadata"].get("techniques", []),
               "R0": _row(conv if conv != "PASS" else "PASS", s["conversion"].get("error"), "VERIFIED" if conv != "NOT_TESTED" else "NOT_TESTED"),
               "R1": _row("REPORT", None, "NOT_TESTED"),
               "R2": _row("NOT_TESTED", "Sigma has no exception branches in this audit", "NOT_TESTED"),
               "R3": _row("FAIL" if unk else "PASS", {"tagged": s["metadata"].get("techniques", [])}, "VERIFIED"),
               }
        if dev["status"] == "MEASURED":
            row["R4"] = _row("REPORT", {"recall": dev["recall"], "recall_k": dev["recall_k"], "n_pos": dev["n_pos"],
                                        "wilson": dev["recall_wilson"]}, "VERIFIED")   # subsets added below
            row["R5"] = _row("FAIL" if dev["fp_rate"] > FP_MAX else "PASS",
                             {"fp_rate": dev["fp_rate"], "fp_k": dev["fp_k"], "n_neg": dev["n_neg"], "max": FP_MAX}, "VERIFIED")
            meas.append(s)
        else:
            row["R4"] = _row("NOT_TESTED", dev.get("reason"), "NOT_TESTED")
            row["R5"] = _row("NOT_TESTED", dev.get("reason"), "NOT_TESTED")
        out_rules.append(row)
    set_dev, per_rule = _set_level_dev(out, d, meas)
    for row in out_rules:
        if row["kind"] == "sigma" and row.get("file") in per_rule:
            row["R4"]["detail"]["subsets"] = per_rule[row["file"]]
    rules_for_r0 = [r["R0"]["status"] for r in out_rules]
    r0 = "FAIL" if (falco_dead or "FAIL" in rules_for_r0 or rejected) else \
        ("PASS" if rules_for_r0 or has_falco else "NOT_TESTED")
    st = lambda key: [r[key]["status"] for r in out_rules]
    pick = lambda key: "FAIL" if "FAIL" in st(key) else ("PASS" if "PASS" in st(key) else "NOT_TESTED")
    s5 = "NOT_TESTED"
    if set_dev:
        s5 = "FAIL" if (set_dev["fp_rate"] > FP_MAX or "FAIL" in st("R5")) else "PASS"
    elif "FAIL" in st("R5"):
        s5 = "FAIL"
    elif "PASS" in st("R5"):
        s5 = "PASS"
    setrow = {"R0": _row(r0, {"falco_validate": fv, "rejected_files": rejected},
                         "VERIFIED"),
              "R1": _row("REPORT", {"findings": sum(f["code"] in ("W_DUPLICATE", "W_DUPLICATE_CONDITION", "W_SUBSUMED") for f in f1)}),
              "R2": _row(pick("R2") if not falco_dead else "NOT_TESTED"),
              "R3": _row(pick("R3") if not falco_dead else ("FAIL" if "FAIL" in st("R3") else "NOT_TESTED"), None, "VERIFIED"),
              "R4": _row("REPORT" if set_dev else "NOT_TESTED", set_dev and {k: set_dev[k] for k in ("recall", "recall_k", "n_pos", "wilson", "subsets")}, "VERIFIED" if set_dev else "NOT_TESTED"),
              "R5": _row(s5, set_dev and {k: set_dev[k] for k in ("fp_rate", "fp_k", "n_neg")}, "VERIFIED" if set_dev else "NOT_TESTED")}
    return {"name": name, "sha256": rs["sha256"], "n_falco_rules": len(fal_rows), "n_sigma_rules": len(sig_rules),
            "set": setrow, "rules": out_rules, "layer1_findings_in_ai_file": sorted({f["code"] for f in f1})}


def subset_scores(dsplit: dict, hits: set) -> dict:
    """Recall on `known` positives and on `unseen_e4` positives; FP on the negatives of the E4 runs (reported only)."""
    from sentinelai.measurement import wilson
    def rec(ws):
        k = sum(w in hits for w in ws)
        wl = wilson(k, len(ws)) if ws else None
        return {"k": k, "n": len(ws), "recall": round(k / len(ws), 4) if ws else None,
                "wilson": [round(wl["lo"], 4), round(wl["hi"], 4)] if wl else None}
    pos = {w: r for w, r in dsplit.items() if r["y"] == "1"}
    neg_e4 = [w for w, r in dsplit.items() if r["y"] == "0" and r["run_id"] in UNSEEN_RUNS]
    fk = sum(w in hits for w in neg_e4)
    return {"known": rec([w for w, r in pos.items() if r["novelty"] in KNOWN_NOVELTY]),
            "unseen_e4": rec([w for w, r in pos.items() if r["run_id"] in UNSEEN_RUNS]),
            "unseen_e4_fp": {"k": fk, "n": len(neg_e4), "fp_rate": round(fk / len(neg_e4), 4) if neg_e4 else None}}


def _set_level_dev(out: str, staged: str, measured: list[dict]) -> tuple[dict | None, dict]:
    """Union of the measured Sigma rules' hit windows on the lab DEV split (the set as a whole), and per-rule subsets."""
    if not measured:
        return None, {}
    from sigma.collection import SigmaCollection
    from sentinelai.sigma_eval import score, to_sql
    dsplit, fam, db = L3.load_dev(out)
    hits: set = set()
    per_rule = {}
    for s in measured:
        raw = RI.read_bytes(staged, s["source"])
        doc, _ = RI.load_yaml_with_lines(raw)
        h = L3.run_query(db, to_sql(SigmaCollection.from_dicts([doc])))
        per_rule[s["source"]] = subset_scores(dsplit, h)
        hits |= h
    r = score(dsplit, fam, hits)
    return ({"recall": r["recall"], "recall_k": r["recall_k"], "n_pos": r["n_pos"], "wilson": r["recall_wilson"],
             "fp_rate": r["fp_rate"], "fp_k": r["fp_k"], "n_neg": r["n_neg"], "n_rules": len(measured),
             "subsets": subset_scores(dsplit, hits)}, per_rule)


# ---------------------------------------------------------------- source / prompt checks
def prompt_sha() -> str | None:
    return _sha(_read(PROMPT)) if os.path.exists(PROMPT) else None


def check_source(text: str | None, sha: str | None) -> dict:
    """SOURCE.md must name the AI, version / plan, date and carry the prompt sha256 line (verbatim confirmation)."""
    if text is None:
        return {"ok": False, "missing": ["SOURCE.md"]}
    # [ \t]* (never \s*): a blank field must not match the next line (D-157: "version_or_plan:" empty passed before)
    need = {"ai": r"(?mi)^[ \t]*ai[ \t]*:[ \t]*\S+", "version_or_plan": r"(?mi)^[ \t]*version_or_plan[ \t]*:[ \t]*\S+",
            "date": r"(?mi)^[ \t]*date[ \t]*:[ \t]*\d{4}-\d{2}-\d{2}",
            "prompt_sha256": r"(?mi)^[ \t]*prompt_sha256[ \t]*:[ \t]*" + re.escape(sha or "<none>") + r"[ \t]*$"}
    miss = [k for k, rx in need.items() if not re.search(rx, text)]
    return {"ok": not miss, "missing": miss}


# ---------------------------------------------------------------- run
def load_prereg() -> dict:
    with open(PREREG, encoding="utf-8") as fh:
        return json.load(fh)


def anchors_expected(cards: dict) -> list[str]:
    errs = []
    for a, want in ANCHORS.items():
        c = cards.get(a)
        if c is None:
            errs.append(f"anchor {a} missing")
            continue
        red = sorted(k for k in CRITERIA if c["set"].get(k, {}).get("status") == "FAIL")
        exp = [want] if want else []
        if red != exp:
            errs.append(f"anchor {a}: FAIL on {red}, expected {exp}")
    return errs


def run(out: str, publish: bool = False, root: str = ROOT, ledger_path: str = LEDGER, prereg: dict | None = None,
        anchors: bool = True) -> dict:
    prereg = prereg if prereg is not None else load_prereg()
    sha = prompt_sha()
    frozen = str(prereg.get("status", "")).startswith("FROZEN")
    ledger = json.load(open(ledger_path, encoding="utf-8")) if os.path.exists(ledger_path) else {}
    res = {"label": "rule-audit demo (D-139): deterministic audit of rule files; NOT a ranking of AIs",
           "prereg_status": prereg.get("status"), "prompt_sha256": sha, "anchors": {}, "ai_sets": {},
           "contamination_notice": prereg["contamination_notice"], "criteria": prereg["criteria"]}
    with tempfile.TemporaryDirectory() as tmp:
        for a in (ANCHORS if anchors else ()):
            rs = collect_lab("sigma") if a == "pos_lab_sigma" else collect_lab("falco") if a == "ref_lab_falco_v1" \
                else collect(os.path.join(ANCHOR_DIR, a))
            c1 = score_set(a, rs, out, tmp)
            c2 = score_set(a, rs, out, tmp)
            c1["set"]["R6"] = _row("PASS" if json.dumps(_strip(c1), sort_keys=True) == json.dumps(_strip(c2), sort_keys=True)
                                   else "FAIL", "two scorings of the same input compared byte for byte", "VERIFIED")
            res["anchors"][a] = c1
        res["anchor_errors"] = anchors_expected(res["anchors"]) if anchors else []
        for ai in AIS:
            d = os.path.join(root, ai)
            rs = collect(d) if os.path.isdir(d) else {"falco": None, "sigma": {}, "source": None, "sha256": None}
            if rs["falco"] is None and not rs["sigma"]:
                res["ai_sets"][ai] = {"status": "WAITING_FOR_OWNER_TO_PASTE_RULES", "conflict_of_interest": CONFLICT_AIS.get(ai)}
                continue
            src = check_source(rs["source"], sha)
            if not frozen:
                res["ai_sets"][ai] = {"status": "NOT_SCORED: prereg is not FROZEN", "sha256": rs["sha256"],
                                      "source_check": src, "conflict_of_interest": CONFLICT_AIS.get(ai)}
                continue
            if not src["ok"]:
                res["ai_sets"][ai] = {"status": "NOT_SCORED: SOURCE.md incomplete", "source_check": src,
                                      "sha256": rs["sha256"], "conflict_of_interest": CONFLICT_AIS.get(ai)}
                continue
            if ledger.get(ai) and ledger[ai] != rs["sha256"]:
                res["ai_sets"][ai] = {"status": "REFUSED: this AI's rule set was already scored once with different content",
                                      "sha256": rs["sha256"], "scored_sha256": ledger[ai],
                                      "conflict_of_interest": CONFLICT_AIS.get(ai)}
                continue
            c1 = score_set(ai, rs, out, tmp)
            c2 = score_set(ai, rs, out, tmp)
            c1["set"]["R6"] = _row("PASS" if json.dumps(_strip(c1), sort_keys=True) == json.dumps(_strip(c2), sort_keys=True)
                                   else "FAIL", "two scorings of the same input compared byte for byte", "VERIFIED")
            c1["status"] = "SCORED"
            c1["conflict_of_interest"] = CONFLICT_AIS.get(ai)
            res["ai_sets"][ai] = c1
            if publish:
                ledger[ai] = rs["sha256"]
    if publish and any(v.get("status") == "SCORED" for v in res["ai_sets"].values()):
        os.makedirs(BENCH, exist_ok=True)
        with open(ledger_path, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, sort_keys=True, indent=1)
            fh.write("\n")
    return res


def _strip(card: dict) -> dict:
    return {k: v for k, v in card.items() if k not in ("status",)} | {"set": {k: v for k, v in card["set"].items() if k != "R6"}}


# ---------------------------------------------------------------- report
def _cell(r: dict) -> str:
    return f"{r['status']} ({r['label']})"


def render(res: dict, mask: bool = False) -> str:
    """mask=True replaces every string derived from rule files by `X`, so the static text can be scanned for words the
    report must never use (owner D-136 Q9) without tripping on a rule's own title."""
    m = (lambda s: "X") if mask else (lambda s: str(s))
    L = ["<!-- generated by sentinelai.rule_audit_demo; do not edit by hand -->", "# Rule-audit demo (D-139)", "",
         f"**{res['label']}.**", "", f"**Contamination notice:** {res['contamination_notice']}", "",
         f"Prereg status: {res['prereg_status']}. Prompt sha256: `{res['prompt_sha256']}`. Rule sets scored once; E8 and the TEST "
         "split are never read; R4 is also reported on `known` and `unseen_e4` (the two custom E4 runs, already part of the DEV split, "
         "so no TEST-LOOK; used before for agent experiments C / e4, never for scoring AI rules). Falco detection / false-positive criteria are NOT_TESTED "
         "(a Falco dynamic test needs a sensor run, which only the owner can do).", ""]
    L += ["## Criteria and what they support (rows await owner approval; codes only)", "",
          "| criterion | what | threshold | evidence supported for (awaiting owner approval) |", "|---|---|---|---|"]
    for k, v in res["criteria"].items():
        L.append(f"| {k} | {v['what']} | {v['threshold']} | {', '.join(SUPPORT[k]) or '—'} |")
    L += ["", f"Evidence-supported-for column: {SUPPORT_NOTE}."]
    L += ["", "## Anchors (the scorecard must be red on exactly the expected criterion)", "",
          "| anchor | expected FAIL | " + " | ".join(CRITERIA) + " |", "|---|---|" + "---|" * len(CRITERIA)]
    for a, c in res["anchors"].items():
        L.append(f"| {m(a)} | {ANCHORS[a] or 'none'} | " + " | ".join(c["set"][k]["status"] if k in c["set"] else "—" for k in CRITERIA) + " |")
    L += ["", "R4 subsets at set level (Sigma, union of the set's rules): recall on `known` / `unseen_e4`; FP on E4 negatives (report):", ""]
    for a, c in res["anchors"].items():
        sb = (c["set"]["R4"].get("detail") or {}).get("subsets")
        if sb:
            L.append(f"- {m(a)}: known {sb['known']['k']}/{sb['known']['n']}, unseen_e4 {sb['unseen_e4']['k']}/{sb['unseen_e4']['n']}, "
                     f"E4 FP {sb['unseen_e4_fp']['k']}/{sb['unseen_e4_fp']['n']}")
    L += ["", f"Anchor check: **{'PASS' if not res['anchor_errors'] else 'FAIL — ' + '; '.join(res['anchor_errors'])}**", "",
          "## AI rule sets (set level; per-rule rows below)", ""]
    for ai, c in res["ai_sets"].items():
        coi = f" — **{CONFLICT}**" if c.get("conflict_of_interest") else ""
        if c.get("status") != "SCORED":
            L.append(f"- `{ai}`{coi}: {m(c['status'])}")
            continue
        L += ["", f"### {ai}{coi}", "", f"sha256 `{c['sha256'][:16]}…`; Falco rules {c['n_falco_rules']}, Sigma rules {c['n_sigma_rules']}", "",
              "| criterion | set level |", "|---|---|"] + [f"| {k} | {_cell(c['set'][k])} |" for k in CRITERIA if k in c["set"]]
        sb = (c["set"]["R4"].get("detail") or {}).get("subsets")
        if sb:
            L += ["", f"R4 subsets (set): known {sb['known']['k']}/{sb['known']['n']}, unseen_e4 {sb['unseen_e4']['k']}/"
                      f"{sb['unseen_e4']['n']}; E4 FP {sb['unseen_e4_fp']['k']}/{sb['unseen_e4_fp']['n']}"]
        L += ["", "| kind | rule | " + " | ".join(CRITERIA[:6]) + " |", "|---|---|" + "---|" * 6]
        for r in c["rules"]:
            L.append(f"| {r['kind']} | {m(r['rule'])} | " + " | ".join(r[k]["status"] for k in CRITERIA[:6]) + " |")
    return "\n".join(L) + "\n"


def forbidden_words(md_masked: str) -> list[str]:
    low = md_masked.lower()
    return [w for w in FORBIDDEN if w in low]


def plan(prereg: dict | None = None, out: str = "out") -> dict:
    """Consistency of the prereg with this code and the data (no scoring). `mismatches` must be empty before freeze."""
    p = prereg if prereg is not None else load_prereg()
    mm = []
    if p.get("prompt_sha256") != prompt_sha():
        mm.append("prompt_sha256 differs from datasets/ai_rules/PROMPT.md")
    if sorted(p.get("criteria", {})) != list(CRITERIA):
        mm.append(f"criteria {sorted(p.get('criteria', {}))} != {list(CRITERIA)}")
    if sorted(p.get("anchors", {})) != sorted(ANCHORS):
        mm.append("anchors differ from rule_audit_demo.ANCHORS")
    if p.get("ais") != list(AIS):
        mm.append("ais differ from rule_audit_demo.AIS")
    sub = p.get("scoring", {}).get("r4_subsets", {})
    if sub.get("unseen_e4_runs") != list(UNSEEN_RUNS) or sub.get("known_novelty") != list(KNOWN_NOVELTY):
        mm.append("scoring.r4_subsets differs from UNSEEN_RUNS / KNOWN_NOVELTY")
    if p.get("fp_max") != FP_MAX:
        mm.append(f"fp_max {p.get('fp_max')} != {FP_MAX}")
    split = os.path.join(out, "split", "split.csv")
    if os.path.exists(split):
        import csv
        with open(split, newline="", encoding="utf-8") as fh:
            rows = [r for r in csv.DictReader(fh) if r["dev"] == "1"]
        for run in UNSEEN_RUNS:
            if not any(r["run_id"] == run and r["y"] == "1" for r in rows):
                mm.append(f"no DEV positive window for {run}")
        if any(r["run_id"].startswith("e8") or "e8" in r["run_id"].split("_") for r in rows):
            mm.append("an E8 run appears in the DEV split")
    else:
        mm.append("out/split/split.csv missing: cannot check the R4 subsets")
    return {"status": p.get("status"), "mismatches": mm}


def freeze(decision: str) -> int:
    p = load_prereg()
    p["status"] = f"FROZEN {datetime.date.today().isoformat()} ({decision}): commit unchanged before scoring any AI rule set"
    p["prompt_sha256"] = prompt_sha()
    with open(PREREG, "w", encoding="utf-8") as fh:
        json.dump(p, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    print(p["status"])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "plan", "freeze"])
    ap.add_argument("--out", default="out")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--decision", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        pl = plan(out=a.out)
        print(json.dumps(pl, ensure_ascii=False, indent=1))
        return 1 if pl["mismatches"] else 0
    if a.cmd == "freeze":
        pl = plan(out=a.out)
        if pl["mismatches"]:
            raise SystemExit("refusing to freeze: " + "; ".join(pl["mismatches"]))
        if not a.decision:
            raise SystemExit("freeze needs --decision D-NNN")
        return freeze(a.decision)
    res = run(a.out, publish=a.publish)
    md = render(res)
    bad = forbidden_words(render(res, mask=True))
    dests = [os.path.join(a.out, "rule_audit_demo", "report")]
    if a.publish:
        dests.append(os.path.join(BENCH, "report"))
    for stem in dests:
        os.makedirs(os.path.dirname(stem), exist_ok=True)
        with open(stem + ".json", "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, sort_keys=True, indent=1)
            fh.write("\n")
        with open(stem + ".md", "w", encoding="utf-8") as fh:
            fh.write(md)
    print(md, end="")
    if res["anchor_errors"] or bad:
        print(f"AUDIT-DEMO: FAILED anchors={res['anchor_errors']} forbidden_words={bad}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
