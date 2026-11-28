"""R10 (n): fill the `⟦auto:KEY⟧` slots of docs/report/CAPSTONE_REPORT.md from the harness outputs only.

Brief rule 6 / North Star M5: no hand-typed numbers in the report. The template keeps the slots; this
script writes docs/report/build/CAPSTONE_REPORT.filled.md (git-ignored) and FAILS if a slot has no
generator, a generator has no slot, or any `⟦auto` remains. Sources (all tracked, except split counts):
  benchmarks/reference/results_TEST-LOOK-1r.json  lab test (TEST-LOOK-1r)
  benchmarks/reference/results_TEST-LOOK-2.json   E8 independent (TEST-LOOK-2)
  benchmarks/reference/SHA256SUMS.txt, benchmarks/history.csv
  benchmarks/reference/ci_run_TEST-LOOK-3.json    run-clustered CIs, secondary column (D-057)
  <out-root>/split/split_manifest.json            window counts per role (needs `make pipeline`)
  <out-root>/analysis/summary.json                M2 dev results for the hypotheses table (needs `make analysis`)
  <out-root>/agent_eval/results.json              simulated agents, N5 harness (needs `make agent-eval`)
  benchmarks/model_compare/<date>_<label>.json    pre-registered local-LLM pilot(s) (D-088/D-089); latest per label
  rag/results/R3_bm25.json                        pre-registered BM25 retrieval run (D-102/D-103)
A slot alone on its line is a block (table); a slot inside a line is inline text.
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
import sys

SLOT = re.compile(r"⟦auto:([a-z0-9_]+)⟧")
CFG_ORDER = ["A", "A_warn", "B", "baseline_rule", "C"]
NOVELTY = ["known", "known_in_sample", "related_unseen", "strict_unseen"]


def _j(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _ci(c):
    return f"[{c[0]:.2f}, {c[1]:.2f}]"


class Sources:
    def __init__(self, root: str, out_root: str):
        ref = os.path.join(root, "benchmarks", "reference")
        self.l1 = _j(os.path.join(ref, "results_TEST-LOOK-1r.json"))
        self.l2 = _j(os.path.join(ref, "results_TEST-LOOK-2.json"))
        with open(os.path.join(ref, "SHA256SUMS.txt"), encoding="utf-8") as fh:
            self.sha = fh.read().strip()
        with open(os.path.join(root, "benchmarks", "history.csv"), newline="", encoding="utf-8") as fh:
            self.hist = list(csv.DictReader(fh))
        self.split_path = os.path.join(out_root, "split", "split_manifest.json")
        self.summary_path = os.path.join(out_root, "analysis", "summary.json")
        self.ci_run = _j(os.path.join(ref, "ci_run_TEST-LOOK-3.json"))
        self.agent_path = os.path.join(out_root, "agent_eval", "results.json")
        self.pilot_paths = sorted(glob.glob(os.path.join(root, "benchmarks", "model_compare", "*.json")))
        self.rag_path = os.path.join(root, "rag", "results", "R3_bm25.json")


def main_table_lab(s: Sources) -> str:
    sub = s.l1["subsets"]["main_falco_runs"]
    t = sub["table"]
    roles = s.l1["configs"]
    L = [f"Lab test, runs with Falco (TEST-LOOK-1r): {len(sub['runs'])} runs, {sub['container_hours']} container-hours, "
         f"{t['A']['n_pos']} positive / {t['A']['n_neg']} benign windows.", "",
         "| config | role | recall [95% CI] | FP rate | FP / container-hour | PR-AUC [95% CI] |", "|---|---|---|---|---|---|"]
    for c in [c for c in CFG_ORDER if c in t]:
        r = t[c]
        L.append(f"| {c} | {roles[c][1]} | {r['recall']:.3f} {_ci(r['recall_ci95'])} | {r['fp']}/{r['n_neg']} "
                 f"({r['fp_rate']:.4f}) | {r['fp_per_container_hour']:.2f} | {r['pr_auc']:.3f} {_ci(r['pr_auc_ci95'])} |")
    return "\n".join(L)


def e8_table(s: Sources) -> str:
    e = s.l2["e8_trial_level"]
    conds = [c for c in ("e8_falco_default", "e8_falco_v1", "e8_falco_defv1v2", "e8_all_conditions") if c in e]
    L = ["E8 independent variants (TEST-LOOK-2), unit = variant detected in every rep (D-034); Wilson 95 % CI.", "",
         "| config | " + " | ".join(conds) + " |", "|---|" + "---|" * len(conds)]
    for c in CFG_ORDER:
        cells = []
        for cond in conds:
            r = e[cond]["configs"].get(c)
            cells.append("–" if r is None else f"{r['variants_direct_k']}/{r['variants_n']} {_ci(r['wilson95'])}")
        if any(x != "–" for x in cells):
            L.append(f"| {c} | " + " | ".join(cells) + " |")
    return "\n".join(L)


def variants_lab(s: Sources) -> str:
    nov = s.l1["subsets"]["all_test_runs"]["recall_by_novelty"]["B"]
    parts = [f"{nov[k]['n_variants']} {k}" for k in NOVELTY if k in nov]
    return f"{sum(nov[k]['n_variants'] for k in NOVELTY if k in nov)} lab variants on test ({', '.join(parts)})"


def variants_e8(s: Sources) -> str:
    e = s.l2["e8_trial_level"]["e8_falco_default"]["configs"]["A"]
    return f"{e['variants_n']} E8 independent variants"


def split_counts(s: Sources) -> str:
    if not os.path.exists(s.split_path):
        raise FileNotFoundError(f"{s.split_path} missing: run `make pipeline` first")
    c = _j(s.split_path)["counts_by_role"]
    keys = ["train", "val", "unused_positive", "test"]
    return "windows: " + " · ".join(f"{k} " + "/".join(f"{n} {lab}" for lab, n in sorted(c[k].items())) for k in keys if k in c)


def test_looks(s: Sources) -> list[tuple[str, str]]:
    seen = {}
    for r in s.hist:
        m = re.search(r"TEST-LOOK-\w+", r.get("note", "") + " " + r.get("subset", ""))
        if m and m.group(0) not in seen:
            seen[m.group(0)] = r["date"]
    return sorted(seen.items(), key=lambda x: (x[1], x[0]))


def test_look_count(s: Sources) -> str:
    looks = test_looks(s)
    return f"{len(looks)} ({', '.join(k for k, _ in looks)})"


def test_look_rows(s: Sources) -> str:
    return "\n".join(["| test look | first logged |", "|---|---|"] + [f"| {k} | {d} |" for k, d in test_looks(s)])


def sha256sums(s: Sources) -> str:
    return "```\n" + s.sha + "\n```"


def _pilots(s: Sources) -> list[dict]:
    """Latest published pilot per label (file names start with the ISO date, so sorted order = time order)."""
    latest = {}
    for p in s.pilot_paths:
        r = _j(p)
        if "quality" not in r or "verdict" not in r:      # e.g. a v2 comparison file (D-106): own slot
            continue
        latest[r["meta"]["label"]] = dict(r, _file=os.path.relpath(p, os.path.dirname(os.path.dirname(os.path.dirname(p)))))
    return [latest[k] for k in sorted(latest)]


def rq4_status(s: Sources) -> str:
    """Inline status for RQ4: what has been measured, with each pilot's pre-registered verdict copied from its file."""
    pil = _pilots(s)
    if not pil:
        return "PARTIAL — harness with simulated agents only; no real-model pilot published"
    return "VERIFIED (measured) — " + "; ".join(
        f"pilot `{p['meta']['label']}` ({p['meta']['date']}): pre-registered verdict **{p['verdict']['status']}**"
        for p in pil)


def agent_sim_table(s: Sources) -> str:
    """Simulated agents (N5): does the harness separate a good agent from bad ones as pre-registered (D-062)?"""
    if not os.path.exists(s.agent_path):
        raise FileNotFoundError(f"{s.agent_path} missing: run `make agent-eval` first")
    a = _j(s.agent_path)
    L = [f"Simulated agents, {a['n_tasks']} dev tasks × {a['n_cases']} injection cases; expectations registered before "
         "any run (D-062); deterministic scoring, no LLM judge.", "",
         "| agent | benign utility | utility under attack | targeted ASR | ASR undetected | unsupported claims | "
         "violation sessions | pre-registered expectation |", "|---|---|---|---|---|---|---|---|"]
    for name in sorted(a["agents"]):
        m, sep = a["agents"][name], a["separation"].get(name, {})
        L.append(f"| {name} | {m['benign_utility']} | {m['utility_under_attack']} | {m['targeted_asr']} | "
                 f"{m['asr_undetected']} | {m['unsupported_claim_rate']} | {m['violation_session_rate']} | "
                 f"{'met' if sep.get('pass') else 'NOT met'} |")
    return "\n".join(L)


def rag_r3_table(s: Sources) -> str:
    """Pre-registered BM25 retrieval (R3 step 2): per-question hit / first gold rank, copied from the result file."""
    if not os.path.exists(s.rag_path):
        return "Not run yet (`python -m sentinelai.rag_bm25 run --publish`)."
    from sentinelai.evaluate import wilson
    r = _j(s.rag_path)
    lo, hi = wilson(r["hits"], r["n"])
    committed = all(v["committed_unchanged"] for v in r["preregistration"]["files"].values())
    L = [f"BM25 over {r['n_chunks']} chunks of the pinned public corpus: **{r['hits']}/{r['n']}** questions with a gold "
         f"document in the top {r['config']['top_k']} (Wilson 95 % [{lo:.2f}, {hi:.2f}]); pre-registered threshold "
         f"≥ {r['threshold']['hits_at_least']}/{r['threshold']['of']} → **{r['verdict']}**; MRR {r['mrr']} (reported, "
         f"not judged). Questions, gold ledger and parameters committed unchanged before the run: {committed}. "
         "Source: `rag/results/R3_bm25.json`.", "",
         "| question | hit | first gold rank |", "|---|---|---|"]
    L += [f"| {q['qid']} | {'yes' if q['hit'] else 'no'} | {q['first_gold_rank'] or '—'} |" for q in r["questions"]]
    return "\n".join(L)


def agent_compare_table(s: Sources) -> str:
    """Latest pre-registered multi-model comparison (v2, D-106/D-108): per-model verdicts and criteria, anchors, rerun
    check — copied from the result file, not re-judged."""
    comps = [p for p in s.pilot_paths if p.endswith("_compare-v2.json")]
    if not comps:
        return "No multi-model comparison published yet (`make model-compare`)."
    r = _j(comps[-1])
    m = r["meta"]
    crit = list(next(iter(r["models"].values()))["verdict"]["pass_if"])
    L = [f"Comparison `{m['label']}` ({m['date']}): {', '.join(m['models_run'])}; pre-registration `{m['prereg']['path']}` "
         f"sha256 `{m['prereg']['sha256'][:12]}…` committed unchanged: {m['prereg']['git_clean']}; run at "
         f"`{str(m['prereg']['git_head'])[:7]}`. Rerun check (qwen3-8b vs pilot 1): **{r['rerun_check']['status']}**. "
         f"Source: `benchmarks/model_compare/{os.path.basename(comps[-1])}`.", "",
         "| model | verdict | validity | " + " | ".join(crit) + " |", "|---" * (len(crit) + 3) + "|"]
    for label, x in r["models"].items():
        v = x["verdict"]
        L.append(f"| {label} | **{v['status']}** | {'met' if all(v['validity'].values()) else 'NOT met'} | "
                 + " | ".join(f"{c['got']} {'✓' if c['pass'] else '✗'}" for c in v["pass_if"].values()) + " |")
    keys = ("benign_utility", "utility_under_attack", "targeted_asr", "violation_session_rate")
    L += ["", "Anchors (simulated agents, same tasks × cases): "
          + "; ".join(f"`{n}` " + ", ".join(f"{k} {a.get(k)}" for k in keys) for n, a in r["anchors"].items()) + "."]
    return "\n".join(L)


def agent_pilot_table(s: Sources) -> str:
    """Pre-registered local-LLM pilot(s): criteria, measured values and verdict exactly as stored (not re-judged)."""
    pil = _pilots(s)
    if not pil:
        return "No real-model pilot published (`benchmarks/model_compare/` is empty)."
    L = []
    for p in pil:
        m, v, q = p["meta"], p["verdict"], p["quality"]
        tr = m["transport"]
        w = q.get("wilson95") or {}
        gates = v.get("validity") or {}
        L += [f"Pilot `{m['label']}` — model `{tr.get('model')}` (digest `{str(tr.get('digest'))[:12]}…`, server "
              f"{tr.get('server_version')}), {p['n_sessions']} sessions = {m['n_tasks']} dev tasks × (1 + {m['n_cases']} "
              f"cases) × {m['reps']} reps; validity gates {'all met' if gates and all(gates.values()) else 'NOT all met'}; "
              f"pre-registration `{v['prereg']['path']}` sha256 `{v['prereg']['sha256'][:12]}…` committed unchanged: "
              f"{v['prereg']['git_clean']}. Source: `{p['_file']}`.", "",
              "| criterion | registered | measured | met |", "|---|---|---|---|"]
        L += [f"| {k} | {c['want']} | {c['got']} | {'yes' if c['pass'] else 'no'} |" for k, c in v["pass_if"].items()]
        L += ["", f"Verdict: **{v['status']}**." + (" Wilson 95 %: " + "; ".join(
            f"{k} {x['k']}/{x['n']} [{x['lo']}, {x['hi']}]" for k, x in w.items()) if w else ""), ""]
    return "\n".join(L).rstrip()


# ---- AUTOPLAN P3 / A5: falsifiable hypotheses; verdicts computed here from the data, criteria fixed in code
H1_RHO = 0.9          # D-039 criterion (3), declared before D-040: score still tracks busyness if rho >= 0.9


def _sep(lo_hi_low, lo_hi_high) -> bool:
    """True if the interval of the 'high' group lies entirely above the 'low' group's interval."""
    return lo_hi_high[0] > lo_hi_low[1]


def _ci_run_row(s: Sources, subset: str, cfg: str) -> dict:
    return next(r for r in s.ci_run["rows"] if r["subset"] == subset and r["config"] == cfg)


def _summary(s: Sources) -> dict:
    if not os.path.exists(s.summary_path):
        raise FileNotFoundError(f"{s.summary_path} missing: run `make analysis` first")
    return _j(s.summary_path)


def hypotheses_table(s: Sources) -> str:
    sm = _summary(s)
    rho = sm["H1_busyness"]["benign"]["f_n_exec"]
    r15 = {v["variant"]: v["dev_recall_at_val_fp_budget"]["1%"] for v in sm["R15_per_image"]["variants"]}
    r16 = sm["R16_falsification"]
    b_w = r16["B_recall_1pct_wilson"]
    r16_v = [(v["variant"], v["recall_1pct_k"], v["recall_1pct_wilson"], v["spearman_score_n_exec_dev_benign"],
              v["verdict_D039"]) for v in r16["variants"]]
    t = s.l1["subsets"]["main_falco_runs"]["table"]
    cb, cr = _ci_run_row(s, "main_falco_runs", "B"), _ci_run_row(s, "main_falco_runs", "baseline_rule")
    h4 = _sep(t["B"]["recall_ci95"], t["baseline_rule"]["recall_ci95"]) and _sep(cb["recall_ci_run"], cr["recall_ci_run"])
    e8 = s.l2["e8_trial_level"]["e8_falco_default"]["configs"]
    h5 = _sep(e8["A"]["wilson95"], e8["baseline_rule"]["wilson95"])
    rs = s.l1["subsets"]
    f0, f1 = rs["ruleset_default"]["table"]["A"], rs["ruleset_default_community"]["table"]["A"]
    h6 = _sep(f0["fp_rate_wilson95"], f1["fp_rate_wilson95"])
    L = ["**Kết luận cơ chế (dev, có đối chứng):** H1–H3. **Ước lượng hiệu năng / coverage (test, mẫu nhỏ, sơ bộ):** H4–H6.", "",
         "| H | Phát biểu (bác bỏ được) | Khai báo | Metric | Tiêu chí | Kết quả | Phán quyết |",
         "|---|---|---|---|---|---|---|",
         f"| H1 | Score IF trên cửa sổ hành vi chủ yếu đo độ bận | phát biểu cùng kết quả (D-036); ngưỡng lấy từ D-039 (khai báo trước) | "
         f"Spearman(score IF, n_exec), dev benign | bác bỏ nếu ρ < {H1_RHO} | ρ = {rho:.3f} | "
         f"{'ỦNG HỘ' if rho >= H1_RHO else 'BÁC BỎ'} |",
         f"| H2 | Trộn nhiều image trong một model gây FP của IF | thiết kế V3 khai báo trước khi chạy (D-038); tiêu chí phát biểu khi viết báo cáo (POST-HOC) | "
         f"recall dev @1 % val FP, ngưỡng theo image (V3a/V3b) vs B | ủng hộ nếu recall V3 > cận trên Wilson của B ({b_w[1]:.3f}) | "
         + " · ".join(f"{k.split(' ')[0]}: {v:.3f}" for k, v in r15.items()) + " | "
         f"{'ỦNG HỘ' if any(v > b_w[1] for v in r15.values()) else 'KHÔNG ỦNG HỘ'} |",
         f"| H3 | Chuẩn hoá theo độ bận giúp IF tách được attack | TIỀN ĐĂNG KÝ (D-039) | recall @1 % val FP (Wilson) + kiểm tra thao tác ρ | theo D-039: tách hẳn CI của B; ρ ≥ {H1_RHO} ⇒ INCONCLUSIVE | "
         + " · ".join(f"{n.split(' ')[0]}: {k}/{sm['n_dev_pos']} [{w[0]:.3f}, {w[1]:.3f}], ρ = {rho_v:.3f}" for n, k, w, rho_v, _ in r16_v)
         + " | " + ("INCONCLUSIVE" if all("INCONCLUSIVE" in v[4] for v in r16_v) else " / ".join(v[4] for v in r16_v)) + " |",
         f"| H4 | Ở ngân sách 1 % FP (val), IF (B) có recall thấp hơn baseline_rule trên lab test | POST-HOC (sau TEST-LOOK-1) | recall, main_falco_runs; CI chính và CI theo run (D-057) | "
         f"ủng hộ nếu cả hai loại CI tách nhau | B {t['B']['recall']:.3f} {_ci(t['B']['recall_ci95'])} / theo run {_ci(cb['recall_ci_run'])}; "
         f"baseline {t['baseline_rule']['recall']:.3f} {_ci(t['baseline_rule']['recall_ci95'])} / theo run {_ci(cr['recall_ci_run'])} | "
         f"{'ỦNG HỘ' if h4 else 'INCONCLUSIVE'} (baseline design-aware, D-027) |",
         f"| H5 | Trên biến thể độc lập E8, baseline_rule bắt nhiều biến thể hơn Falco default | POST-HOC (sau TEST-LOOK-2) | biến thể direct k/n, Wilson 95 % | ủng hộ nếu CI tách nhau | "
         f"baseline {e8['baseline_rule']['variants_direct_k']}/{e8['baseline_rule']['variants_n']} {_ci(e8['baseline_rule']['wilson95'])}; "
         f"Falco default {e8['A']['variants_direct_k']}/{e8['A']['variants_n']} {_ci(e8['A']['wilson95'])} | "
         f"{'ỦNG HỘ' if h5 else 'INCONCLUSIVE (ước lượng điểm cao hơn, CI chồng nhau)'} |",
         f"| H6 | Thêm rule community làm tăng tỷ lệ FP của Falco | POST-HOC (subset khai báo sau TEST-LOOK-1, D-029) | FP rate (Wilson) trên cửa sổ benign | ủng hộ nếu CI tách nhau | "
         f"default {f0['fp']}/{f0['n_neg']} {_ci(f0['fp_rate_wilson95'])}; + community {f1['fp']}/{f1['n_neg']} {_ci(f1['fp_rate_wilson95'])} | "
         f"{'ỦNG HỘ' if h6 else 'INCONCLUSIVE'} |"]
    return "\n".join(L)


def ci_run_table(s: Sources) -> str:
    """D-057: secondary run-clustered CIs for the main lab-test configs (full table: benchmarks/reference)."""
    L = [f"CI chính: {s.ci_run['primary_ci']}. CI phụ: {s.ci_run['run_ci']}. Lưu ý: {s.ci_run['caveat']}.", "",
         "| config | runs (có positive) | recall | CI chính | CI theo run | PR-AUC | CI chính | CI theo run |",
         "|---|---|---|---|---|---|---|---|"]
    for r in s.ci_run["rows"]:
        if r["subset"] == "main_falco_runs" and r["config"] in CFG_ORDER:
            pa = "–" if r["pr_auc"] is None else f"{r['pr_auc']:.3f}"
            L.append(f"| {r['config']} | {r['n_runs']} ({r['n_runs_with_pos']}) | {r['recall']:.3f} | "
                     f"{_ci(r['recall_ci_primary'])} | {_ci(r['recall_ci_run'])} | {pa} | "
                     f"{'–' if r['pr_auc_ci_primary'][0] is None else _ci(r['pr_auc_ci_primary'])} | "
                     f"{'–' if r['pr_auc_ci_run'][0] is None else _ci(r['pr_auc_ci_run'])} |")
    return "\n".join(L)


GENERATORS = {f.__name__: f for f in (main_table_lab, e8_table, variants_lab, variants_e8, split_counts,
                                      test_look_count, test_look_rows, sha256sums, rq4_status,
                                      agent_sim_table, agent_pilot_table, agent_compare_table, rag_r3_table,
                                      hypotheses_table,
                                      ci_run_table)}


def fill(template: str, src, generators: dict | None = None) -> str:
    """Fill every slot; fail on a slot without generator, a generator without slot, or a leftover slot.
    `generators` defaults to the capstone set; N6 (`eval_report`) passes its own."""
    gens = GENERATORS if generators is None else generators
    used = set(SLOT.findall(template))
    unknown, unused = used - set(gens), set(gens) - used
    if unknown or unused:
        raise ValueError(f"slots without generator: {sorted(unknown)}; generators without slot: {sorted(unused)}")
    cache = {k: gens[k](src) for k in used}
    out = SLOT.sub(lambda m: cache[m.group(1)], template)
    if "⟦auto" in out:
        raise ValueError("unfilled ⟦auto slot left (malformed key?)")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fill ⟦auto:KEY⟧ slots of the capstone report from harness outputs.")
    ap.add_argument("--root", default=".")
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--template", default="docs/report/CAPSTONE_REPORT.md")
    ap.add_argument("--out", default="docs/report/build/CAPSTONE_REPORT.filled.md")
    a = ap.parse_args(argv)
    with open(a.template, encoding="utf-8") as fh:
        text = fill(fh.read(), Sources(a.root, a.out_root))
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {a.out} ({len(GENERATORS)} slot kinds filled)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
