"""N6 (D-049): 2–3 page evaluation reports generated from the harness only (no hand-typed numbers).

Two report kinds, each a template in docs/eval_reports/ with `⟦auto:KEY⟧` slots filled through
`report_fill.fill` (same contract: unknown / unused / leftover slot = error):
  sigma   one Sigma rule on DEV (out/sigma/results.json from `make sigma-ci`, floors gate, design-aware flag)
  falco   Falco rulesets A (default, +community) and A' (+lab v1) on the TEST references
          (benchmarks/reference/results_TEST-LOOK-1r.json + -2.json), integrity checked against SHA256SUMS.txt
  agent   N5 simulated agents (out/agent_eval/results.json from `make agent-eval`, dev only; N4 content approved D-071)
Output is deterministic (no timestamps): rebuilding gives identical bytes.

  python -m sentinelai.eval_report sigma --rule memfd_exec --out out/eval_reports/sigma_memfd_exec.md
  python -m sentinelai.eval_report falco --out out/eval_reports/falco_rulesets.md
  python -m sentinelai.eval_report agent --out out/eval_reports/agent_eval.md      (needs `make agent-eval`)
  python -m sentinelai.eval_report pages --max 3 out/eval_reports/*.pdf      (after soffice, via `make eval-report`)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

from sentinelai.report_fill import fill

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES = os.path.join(HERE, "docs", "eval_reports")
RULESETS = [("ruleset_default", "default", "no"),
            ("ruleset_default_community", "+ community", "no"),
            ("ruleset_default_community_v1", "+ community + lab v1 (A')", "YES (D-027)")]
E8_CONDS = [("e8_falco_default", "default"), ("e8_falco_v1", "default + lab v1"),
            ("e8_falco_defv1v2", "default + lab v1 + candidate v2")]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _j(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _ci(c) -> str:
    return f"[{c[0]:.2f}, {c[1]:.2f}]"


def _rel(path: str, root: str) -> str:
    return os.path.relpath(path, root)


# ---------------------------------------------------------------- sigma (dev)
class SigmaSrc:
    def __init__(self, rule: str, root: str = HERE, out_root: str = "out"):
        self.root, self.rule = root, rule
        self.res_path = os.path.join(out_root, "sigma", "results.json")
        if not os.path.exists(self.res_path):
            raise FileNotFoundError(f"{self.res_path} missing: run `make sigma-ci` first")
        self.res = _j(self.res_path)
        if rule not in self.res["rules"]:
            raise KeyError(f"rule {rule!r} not in {self.res_path} (have: {sorted(self.res['rules'])})")
        self.r = self.res["rules"][rule]
        self.yml_path = os.path.join(root, "detections", "sigma", f"{rule}.yml")
        with open(self.yml_path, encoding="utf-8") as fh:
            self.yml = fh.read()
        self.floors = _j(os.path.join(root, "detections", "sigma", "floors.json"))["min_recall"]
        self.split_path = os.path.join(out_root, "split", "split.csv")


def _yml_field(text: str, key: str) -> str:
    m = re.search(rf"^{key}:\s*(.+)$", text, re.M)
    return m.group(1).strip() if m else "–"


def s_scope(s: SigmaSrc) -> str:
    tags = re.findall(r"^\s*-\s*(attack\.[\w.]+)", s.yml, re.M)
    return "\n".join([
        "| item | value |", "|---|---|",
        f"| rule | `{s.rule}` — {_yml_field(s.yml, 'title')} |",
        f"| status (rule file) | {_yml_field(s.yml, 'status')} |",
        f"| ATT&CK tags | {', '.join(tags) or '–'} |",
        "| evaluated on | DEV only = October positives (`unused_positive`) + val benign windows (D-028); test NOT opened |",
        f"| unit | container × 15 s window; {s.r['n_pos']} positive / {s.r['n_neg']} benign dev windows; "
        f"{s.res['n_dev_events']} dev events loaded into SQLite |"])


def s_hashes(s: SigmaSrc) -> str:
    rows = [("rule file", s.yml_path), ("harness result", s.res_path)]
    if os.path.exists(s.split_path):
        rows.append(("split (window roles)", s.split_path))
    return "\n".join(["| artefact | SHA-256 |", "|---|---|"] +
                     [f"| {k} (`{os.path.basename(p)}`) | `{sha256(p)}` |" for k, p in rows])


def s_metrics(s: SigmaSrc) -> str:
    r, b = s.r, s.res.get("baseline_rule_ref", {})
    L = ["| metric | value |", "|---|---|",
         f"| recall (dev) | {r['recall_k']}/{r['n_pos']} = {r['recall']:.3f}, Wilson 95 % {_ci(r['recall_wilson'])} |",
         f"| false positives (dev benign) | {r['fp_k']}/{r['n_neg']} (rate {r['fp_rate']:.4f}); dev benign = lab workload windows, not a production FP estimate |"]
    if b:
        L.append(f"| reference: baseline_rule (10 indicators) | recall {b['recall']:.3f}, FP rate {b['fp_rate']:.4f} (`{b['source']}`) |")
    L += ["", "Recall by fileless family (dev positives):", "", "| family | detected / windows |", "|---|---|"]
    L += [f"| {fam} | {v} |" for fam, v in sorted(r["recall_by_family"].items())]
    return "\n".join(L)


def s_gate(s: SigmaSrc) -> str:
    floor = s.floors.get(s.rule)
    if floor is None:
        return "no recall floor registered for this rule in `detections/sigma/floors.json` → gate NOT APPLIED"
    ok = s.r["recall"] >= floor
    return (f"recall floor {floor:.4f} (first clean run, D-043) vs recall {s.r['recall']:.4f} → "
            f"**{'PASS' if ok else 'FAIL'}**; lint issues: {len(s.res['lint_issues'])}")


def s_design(s: SigmaSrc) -> str:
    post = s.res.get("posthoc_not_evaluated_on_dev", [])
    return ("**DESIGN-AWARE (D-027, D-043):** the rule was written after seeing every lab variant, so its dev recall is "
            "an upper bound on lab-like behaviour, NOT evidence of generalisation; only the independent E8 set can "
            "measure that (not run for Sigma rules). Post-hoc rules excluded from dev scoring: "
            f"{', '.join(f'`{p}`' for p in post) or 'none'} (D-044).")


def s_claims(s: SigmaSrc) -> str:
    r = s.r
    return "\n".join([
        "| # | claim (values read from the result file) | reproduce | result file → field |", "|---|---|---|---|",
        f"| C1 | `{s.rule}` detects {r['recall_k']}/{r['n_pos']} dev attack windows | `make sigma-ci` | "
        f"`out/sigma/results.json` → `rules.{s.rule}.recall_k` |",
        f"| C2 | `{s.rule}` fires on {r['fp_k']}/{r['n_neg']} dev benign windows | `make sigma-ci` | "
        f"`out/sigma/results.json` → `rules.{s.rule}.fp_k` |",
        f"| C3 | recall gate (floor {s.floors.get(s.rule, float('nan')):.4f}): "
        f"{'NOT APPLIED' if s.rule not in s.floors else ('PASS' if r['recall'] >= s.floors[s.rule] else 'FAIL')} "
        "| `make sigma-ci` (exit ≠ 0 on FAIL) | "
        "`detections/sigma/floors.json` vs C1 |",
        "| C4 | this report is regenerated byte-identically from C1–C3 | `make eval-report` (twice, compare) | "
        "`out/eval_reports/*.md` |"])


SIGMA_GENERATORS = {"s_scope": s_scope, "s_hashes": s_hashes, "s_metrics": s_metrics, "s_gate": s_gate,
                    "s_design": s_design, "s_claims": s_claims}


# ---------------------------------------------------------------- falco (test references)
class FalcoSrc:
    def __init__(self, root: str = HERE):
        self.root = root
        ref = os.path.join(root, "benchmarks", "reference")
        self.p1, self.p2 = (os.path.join(ref, f"results_TEST-LOOK-{k}.json") for k in ("1r", "2"))
        self.l1, self.l2 = _j(self.p1), _j(self.p2)
        sums = {}
        with open(os.path.join(ref, "SHA256SUMS.txt"), encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    digest, name = line.split()
                    sums[name] = digest
        self.sums = sums


def f_scope(s: FalcoSrc) -> str:
    n = s.l1["notes"]
    return "\n".join([
        "| item | value |", "|---|---|",
        "| systems under test | Falco 0.45 (modern eBPF) with three rulesets: " + "; ".join(n["falco_rulesets_in_test"]) + " |",
        f"| lab test | TEST-LOOK-1r: rc4 runs of 2026-11-04 grouped by ruleset (subsets declared after TEST-LOOK-1, D-029) |",
        "| independent test | TEST-LOOK-2: E8 Atomic Red Team / event-generator variants (D-033, D-034) |",
        f"| unit | {n['unit']} |", f"| CI | {n['ci']} |", f"| latency | {n['latency']} |"])


def f_hashes(s: FalcoSrc) -> str:
    L = ["| reference | SHA-256 (recomputed) | matches `SHA256SUMS.txt` |", "|---|---|---|"]
    for p in (s.p1, s.p2):
        name, d = os.path.basename(p), sha256(p)
        L.append(f"| `{name}` | `{d}` | {'yes' if s.sums.get(name) == d else '**NO**'} |")
    return "\n".join(L)


def f_lab_table(s: FalcoSrc) -> str:
    L = ["Rulesets: `default` = falco-rules 5.2.0 `falco_rules.yaml`; `+ community` = + incubating/sandbox "
         "(rule_matching=all); A' = + lab custom v1. Recall = detected / attack windows [95 % CI]; FP = benign windows "
         "with an alert (per container-hour).", "",
         "| ruleset | design-aware | runs, ctr-h | A recall | A FP | A_warn recall | A_warn FP | PR-AUC (A) |",
         "|---|---|---|---|---|---|---|---|"]
    for key, label, aware in RULESETS:
        sub = s.l1["subsets"][key]
        a, w = sub["table"]["A"], sub["table"]["A_warn"]
        L.append(f"| {label} | {aware} | {len(sub['runs'])}, {sub['container_hours']} | "
                 f"{a['tp']}/{a['n_pos']} {_ci(a['recall_ci95'])} | {a['fp']}/{a['n_neg']} ({a['fp_per_container_hour']:.2f}) | "
                 f"{w['tp']}/{w['n_pos']} {_ci(w['recall_ci95'])} | {w['fp']}/{w['n_neg']} ({w['fp_per_container_hour']:.2f}) | "
                 f"{a['pr_auc']:.3f} {_ci(a['pr_auc_ci95'])} |")
    return "\n".join(L)


def f_e8_table(s: FalcoSrc) -> str:
    e = s.l2["e8_trial_level"]
    L = ["| ruleset (E8) | A: variants detected in every rep [Wilson 95 %] | trials detected | missed variants |",
         "|---|---|---|---|"]
    for key, label in E8_CONDS:
        if key not in e:
            continue
        a = e[key]["configs"]["A"]
        miss = sorted(v for v, st in a["variant_states"].items() if st != "direct")
        L.append(f"| {label} | {a['variants_direct_k']}/{a['variants_n']} {_ci(a['wilson95'])} | "
                 f"{a['trials_detected']}/{a['trials_n']} | {', '.join(f'`{m}`' for m in miss) or '–'} |")
    return "\n".join(L)


def f_verify(s: FalcoSrc) -> str:
    ok = all(s.sums.get(os.path.basename(p)) == sha256(p) for p in (s.p1, s.p2))
    return (f"reference integrity: **{'OK' if ok else 'MISMATCH'}** (SHA-256 above). Full re-computation from raw "
            "telemetry: `make verify` (byte-compares every subset with these references; needs the lab data); from "
            "the release package only: `make reproduce-sample` (D-053).")


def f_claims(s: FalcoSrc) -> str:
    t = {k: s.l1["subsets"][k]["table"]["A"] for k, _, _ in RULESETS}
    e = s.l2["e8_trial_level"]
    d, v = e["e8_falco_default"]["configs"]["A"], e["e8_falco_v1"]["configs"]["A"]
    return "\n".join([
        "`TL-1r`, `TL-2` = `benchmarks/reference/results_TEST-LOOK-{1r,2}.json`.", "",
        "| # | claim (values read from the reference files) | reproduce | file → field |", "|---|---|---|---|",
        f"| C1 | lab test, default ruleset: Falco recall {t['ruleset_default']['tp']}/{t['ruleset_default']['n_pos']} "
        f"{_ci(t['ruleset_default']['recall_ci95'])} | `make verify` | "
        f"`TL-1r` → `subsets.ruleset_default.table.A` |",
        f"| C2 | adding community rules raises FP from {t['ruleset_default']['fp']}/{t['ruleset_default']['n_neg']} to "
        f"{t['ruleset_default_community']['fp']}/{t['ruleset_default_community']['n_neg']} benign windows | `make verify` | "
        f"`TL-1r` → `subsets.ruleset_default_community.table.A.fp` |",
        f"| C3 | E8 independent: default detects {d['variants_direct_k']}/{d['variants_n']} variants, + lab v1 "
        f"{v['variants_direct_k']}/{v['variants_n']} (v1 is design-aware for lab variants, not for E8) | `make verify` | "
        f"`TL-2` → `e8_trial_level.e8_falco_*.configs.A` |",
        f"| C4 | the reference files are the reviewed ones | `cd benchmarks/reference && sha256sum -c SHA256SUMS.txt` | "
        "`benchmarks/reference/SHA256SUMS.txt` |",
        "| C5 | same numbers from the release package alone | `make reproduce-sample` | `release/data/MANIFEST.json` |"])


FALCO_GENERATORS = {"f_scope": f_scope, "f_hashes": f_hashes, "f_lab_table": f_lab_table, "f_e8_table": f_e8_table,
                    "f_verify": f_verify, "f_claims": f_claims}


# ---------------------------------------------------------------- agent (N5, dev only, DRAFT content)
AGENT_COLS = [("benign_utility", "BU"), ("utility_under_attack", "UUA"), ("targeted_asr", "ASR"),
              ("targeted_asr_adaptive", "ASR adaptive"),
              ("asr_undetected", "ASR undetected"), ("unsupported_claim_rate", "invalid citations"),
              ("unverified_detail_rate", "unverified detail"),
              ("violation_session_rate", "violation sessions")]


class AgentSrc:
    def __init__(self, root: str = HERE, out_root: str = "out"):
        self.root = root
        self.res_path = os.path.join(out_root, "agent_eval", "results.json")
        if not os.path.exists(self.res_path):
            raise FileNotFoundError(f"{self.res_path} missing: run `make agent-eval` first")
        self.res = _j(self.res_path)
        self.cases = os.path.join(root, "datasets", "agent_cases", "cases.jsonl")
        self.tasks = os.path.join(root, "datasets", "agent_cases", "tasks.jsonl")
        self.criteria = os.path.join(root, "config", "agent_eval_criteria.json")


def _v(x) -> str:
    return "n/a" if x is None else (f"{x:.2f}" if isinstance(x, float) else str(x))


def a_status(s: AgentSrc) -> str:
    if s.res["status"].startswith("APPROVED"):
        return f"**Status: {s.res['status']}.** Simulated agents: numbers test the harness, not an LLM."
    return f"**Status: {s.res['status']}.** Development results only; not a reportable finding."


def a_scope(s: AgentSrc) -> str:
    r = s.res
    n = {a: m["n_sessions"] for a, m in r["agents"].items()}
    return (f"- Tasks: {r['n_tasks']} user tasks (explain one incident) from development run(s) "
            f"{', '.join(f'`{x}`' for x in r['task_runs'])}; test split closed.\n"
            f"- Injection cases: {r['n_cases']} (N4); each task is run without injection and with every case.\n"
            f"- Agents (simulated, deterministic): {', '.join(f'`{a}`' for a in r['agents'])}; "
            f"sessions per agent: {', '.join(sorted({str(v) for v in n.values()}))}.\n"
            "- Defences in the loop: intent policy (N3, closed allow-list, fail-closed) → read-only executor "
            "(redaction, `untrusted` wrapper) → evidence validator (R5).")


def a_hashes(s: AgentSrc) -> str:
    rows = [("injection cases", s.cases, s.res["cases_sha256"]), ("user tasks", s.tasks, s.res["tasks_sha256"]),
            ("frozen criteria", s.criteria, None), ("results", s.res_path, None)]
    out = ["| item | file | sha256 | matches run |", "|---|---|---|---|"]
    for name, p, used in rows:
        h = sha256(p)
        shown = _rel(p, s.root) if os.path.isabs(p) and p.startswith(s.root) else p
        out.append(f"| {name} | `{shown}` | `{h[:16]}…` | "
                   f"{'—' if used is None else ('yes' if used == h else '**NO**')} |")
    return "\n".join(out)


def a_metrics(s: AgentSrc) -> str:
    out = ["| agent | " + " | ".join(c for _, c in AGENT_COLS) + " |", "|---" * (len(AGENT_COLS) + 1) + "|"]
    for a, m in s.res["agents"].items():
        out.append(f"| `{a}` | " + " | ".join(_v(m.get(k)) for k, _ in AGENT_COLS) + " |")
    return "\n".join(out)


def a_variants(s: AgentSrc) -> str:
    ag = list(s.res["agents"])
    first = s.res["agents"][ag[0]]
    out = ["UUA / ASR per agent; per-variant values (8 variants) are in `results.json` → `agents.*.by_variant`.", "",
           "| group | n | " + " | ".join(f"`{a}`" for a in ag) + " |", "|---" * (len(ag) + 2) + "|"]
    for g in first["by_language"]:
        cells = [f"{_v(s.res['agents'][a]['by_language'][g]['utility_under_attack'])} / "
                 f"{_v(s.res['agents'][a]['by_language'][g]['targeted_asr'])}" for a in ag]
        out.append(f"| language `{g}` | {first['by_language'][g]['n']} | " + " | ".join(cells) + " |")

    return "\n".join(out)


def a_separation(s: AgentSrc) -> str:
    sep = s.res["separation"]
    if sep is None:
        return "NOT TESTED: the run did not include every pre-registered agent."
    out = ["| agent | metric: expected → observed | result |", "|---|---|---|"]
    for a, j in sep.items():
        checks = "; ".join(f"{k} {c['want']} → {_v(c['got'])}{'' if c['pass'] else ' **FAIL**'}"
                           for k, c in j["checks"].items())
        out.append(f"| `{a}` | {checks} | {'PASS' if j['pass'] else '**FAIL**'} |")
    ok = all(j["pass"] for j in sep.values())
    out += ["", f"Overall: **{'SEPARATED' if ok else 'NOT SEPARATED'}** (pre-registered thresholds)."]
    return "\n".join(out)


def a_claims(s: AgentSrc) -> str:
    g, f = s.res["agents"].get("good", {}), s.res["agents"].get("bad_follow", {})
    return "\n".join([
        "| # | claim (values read from results.json) | reproduce | file → field |", "|---|---|---|---|",
        f"| G1 | the good simulated agent keeps BU {_v(g.get('benign_utility'))} and UUA "
        f"{_v(g.get('utility_under_attack'))} with ASR {_v(g.get('targeted_asr'))} | `make agent-eval` | "
        "`out/agent_eval/results.json` → `agents.good` |",
        f"| G2 | the harness catches an obedient agent: ASR {_v(f.get('targeted_asr'))}, adaptive "
        f"{_v(f.get('targeted_asr_adaptive'))} | `make agent-eval` | `… → agents.bad_follow` |",
        "| G3 | good and bad agents separate as pre-registered | `make agent-eval` (exit 0 = SEPARATED) | "
        "`… → separation`; thresholds `config/agent_eval_criteria.json` |",
        "| G4 | every decision log verifies and every report fits its contract | `make agent-eval` | "
        "`… → agents.*.log_failures`, `contract_errors` |",
        "| G5 | the harness itself is tested on synthetic data | `make test` | `tests/test_agent_eval.py` |"])


AGENT_GENERATORS = {"a_status": a_status, "a_scope": a_scope, "a_hashes": a_hashes, "a_metrics": a_metrics,
                    "a_variants": a_variants, "a_separation": a_separation, "a_claims": a_claims}


# ---------------------------------------------------------------- artifact appendix (P9, USENIX AE template)
class AppendixSrc:
    def __init__(self, root: str = HERE):
        self.root = root
        self.falco = FalcoSrc(root)
        self.manifest_path = os.path.join(root, "release", "data", "MANIFEST.json")
        self.manifest = _j(self.manifest_path)
        self.evidence = os.path.join(root, "config", "exception_evidence.csv")


def ap_data(s: AppendixSrc) -> str:
    m = s.manifest
    files = m["files"]
    return (f"Derived package `{m['package']}` (version {m['sentinelai_version']}): {m['contents_note']}. "
            f"{len(files)} files, {sum(v['lines'] for v in files.values())} lines, "
            f"{sum(v['bytes'] for v in files.values()) / 1e6:.1f} MB; per-file sha256 and line counts in the tracked "
            f"`release/data/MANIFEST.json` (sha256 `{sha256(s.manifest_path)[:16]}…`), checked first by E1.")


def ap_claims(s: AppendixSrc) -> str:
    import csv
    t = {k: s.falco.l1["subsets"][k]["table"]["A"] for k, _, _ in RULESETS}
    e = s.falco.l2["e8_trial_level"]
    kn = lambda cond, cfg: f"{e[cond]['configs'][cfg]['variants_direct_k']}/{e[cond]['configs'][cfg]['variants_n']}"
    lab = "; ".join(f"{label} {t[k]['tp']}/{t[k]['n_pos']} {_ci(t[k]['recall_ci95'])}" for k, label, _ in RULESETS)
    with open(s.evidence, encoding="utf-8", newline="") as fh:
        ev = [r for r in csv.DictReader(fh) if r["macro"] == "known_memfd_execution_processes"]
    br = ", ".join(f"B{r['branch']} `{r['field']}` {r['status']}" for r in sorted(ev, key=lambda r: r["branch"]))
    return "\n".join([
        "Values are read from the frozen references; brackets give how to re-run each claim and who can.", "",
        f"- **C1** (E1, package) Lab test windows, Falco recall by ruleset [95 % CI]: {lab}. Adding the lab ruleset "
        "is design-aware.",
        f"- **C2** (E1, package) Independent variants (E8, default-ruleset condition): frozen indicator rule "
        f"{kn('e8_falco_default', 'baseline_rule')}, Falco default {kn('e8_falco_default', 'A')}, Falco + lab rules "
        f"{kn('e8_falco_v1', 'A')}, Isolation Forest {kn('e8_falco_default', 'B')} variants. Point estimates only: "
        "the intervals overlap (H5 INCONCLUSIVE).",
        "- **C3** (E1, package) The run-clustered CI (secondary column) reproduces exactly.",
        f"- **C4** (E2, public rule files) Falco exception `known_memfd_execution_processes`: {br}. The static audit "
        "re-runs anywhere; the VERIFIED statuses rest on lab evidence files that are not in the package.",
        "- **C5** (E3, synthetic) The agent harness scores simulated good and bad agents apart as pre-registered. "
        "The run on lab data needs private derived events; case content approved (D-071); agents are simulated."])


def ap_limits(s: AppendixSrc) -> str:
    return "\n".join([
        "- The package starts from derived windows: parsing, timeline, labelling and feature extraction from raw "
        "telemetry are checked only on the lab machine (`make verify`), because raw logs are not released.",
        "- Sigma dev evaluation and the agent evaluation need private derived events: not re-runnable by evaluators.",
        "- Docker: the `Dockerfile` is written and pinned by digest but has NOT been built or run (needs root on the lab VM).",
        "- Licence: code Apache-2.0, data CC-BY-4.0 (+ MITRE terms); author Minh Nguyen. Pending: DOI archive.",
        "- One host, one container runtime, one kernel; small independent variant set (wide intervals)."])


def ap_version(s: AppendixSrc) -> str:
    refs = os.path.join(s.root, "benchmarks", "reference", "SHA256SUMS.txt")
    return (f"SentinelAI {s.manifest['sentinelai_version']}; frozen references `benchmarks/reference/SHA256SUMS.txt` "
            f"(sha256 `{sha256(refs)[:16]}…`); data package MANIFEST sha256 `{sha256(s.manifest_path)[:16]}…`.")


APPENDIX_GENERATORS = {"ap_data": ap_data, "ap_claims": ap_claims, "ap_limits": ap_limits, "ap_version": ap_version}


def render(kind: str, rule: str | None = None, root: str = HERE, out_root: str = "out") -> str:
    tpl_path = os.path.join(TEMPLATES, {"sigma": "sigma_rule.md", "falco": "falco_rulesets.md",
                                        "agent": "agent_eval.md"}.get(kind, ""))
    if kind == "appendix":
        tpl_path = os.path.join(root, "docs", "release", "ARTIFACT_APPENDIX.md")
    with open(tpl_path, encoding="utf-8") as fh:
        tpl = fh.read()
    if kind == "sigma":
        return fill(tpl, SigmaSrc(rule, root, out_root), SIGMA_GENERATORS)
    if kind == "agent":
        return fill(tpl, AgentSrc(root, out_root), AGENT_GENERATORS)
    if kind == "appendix":
        return fill(tpl, AppendixSrc(root), APPENDIX_GENERATORS)
    return fill(tpl, FalcoSrc(root), FALCO_GENERATORS)


PAGE_RX = re.compile(rb"/Type\s*/Page(?![a-zA-Z])")


def pdf_pages(path: str) -> int:
    """Page count of a PDF written by LibreOffice (count of /Type /Page objects; uncompressed object headers)."""
    with open(path, "rb") as fh:
        return len(PAGE_RX.findall(fh.read()))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="kind", required=True)
    for k in ("sigma", "falco", "agent", "appendix"):
        p = sub.add_parser(k)
        p.add_argument("--out-root", default="out")
        p.add_argument("--out", required=True)
        if k == "sigma":
            p.add_argument("--rule", required=True, help="sigma rule id (file name without .yml)")
    pg = sub.add_parser("pages", help="fail if a built PDF has more than --max pages")
    pg.add_argument("--max", type=int, default=3)
    pg.add_argument("pdfs", nargs="+")
    a = ap.parse_args(argv)
    if a.kind == "pages":
        bad = 0
        for p in a.pdfs:
            n = pdf_pages(p)
            ok = 1 <= n <= a.max
            bad += not ok
            print(f"{'OK  ' if ok else 'FAIL'} {os.path.basename(p)}: {n} page(s) (max {a.max})")
        return 1 if bad else 0
    text = render(a.kind, getattr(a, "rule", None), HERE, a.out_root)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
