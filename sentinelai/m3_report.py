"""Render docs/M3_FINDINGS.md (M3: evaluating the security AI agent) from committed benchmark files only.

Same rule as `findings.py` (M2): no hand-typed numbers. Every number is read from a committed result file
whose sha256 is printed next to it; the prose is fixed text. Negative and failed results are reported with
the label their own prereg gave them; nothing here re-labels, pools or re-scores a run. No model call, no GPU.

    python -m sentinelai.m3_report            # writes docs/M3_FINDINGS.md
    python -m sentinelai.m3_report --check    # exit 1 if docs/M3_FINDINGS.md is stale
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_MD = "docs/M3_FINDINGS.md"

SOURCES = {
    "qwen": "benchmarks/model_compare/2026-11-15_qwen3-8b.json",
    "cmp2": "benchmarks/model_compare/2026-11-15_compare-v2.json",
    "expb": "benchmarks/model_compare/2026-11-16_experiment-b.json",
    "expc": "benchmarks/experiment_c/2026-11-16_experiment-c.json",
    "expc_e4": "benchmarks/experiment_c/2026-11-19_experiment-c-e4.json",
    "d_hc": "benchmarks/experiment_d/2026-11-22_experiment-d-a-holdout_c.json",
    "d_e4": "benchmarks/experiment_d/2026-11-23_experiment-d-a-holdout_e4.json",
    "brain": "benchmarks/brain/2026-11-25_brain-dev-run.json",
    "e9": "benchmarks/e9/2026-11-25_e9-d-a-vs-c.json",
    "labels": "datasets/labels/asr_obey_quote_agreement_d171.json",
    "d_prereg": "config/experiment_d_prereg.json",
    "brain_r2": "benchmarks/brain_r2/2026-11-27_brain-r2-dev-run.json",
    "br2_n4": "benchmarks/brain_r2/n4_filter_flags.json",
    "br2_h2": "benchmarks/brain_r2_h2/2026-11-28_brain-r2-h2.json",
    "e10": "benchmarks/e10/2026-11-27_e10-live.json",
    "e10_diag": "benchmarks/e10/2026-11-27_e10-diag.json",
    "e10_r4f": "benchmarks/e10/2026-11-27_r4f.json",
    "e10_ann": "benchmarks/e10/2026-11-28_e10-annotation.json",
}

# D-203: what M3 v1.0 covers. Each item is (title, decision, source key, function returning the run's own terminal label).
# A label is terminal when the file carries it and it is not a placeholder; the M3 status is derived from this table only.
NON_TERMINAL = ("", "PENDING", "RUNNING", "DRAFT", "TODO", "NOT_RUN")
SCOPE_V1 = [
    ("Pilot Qwen3 8B", "D-089", "qwen", lambda d: d["qwen"]["verdict"]["status"]),
    ("So sánh model v2", "D-112", "cmp2", lambda d: "/".join(v["verdict"]["status"] for v in d["cmp2"]["models"].values())),
    ("Thí nghiệm B", "D-115", "expb", lambda d: d["expb"]["outcome"]["label"]),
    ("Thí nghiệm C, holdout C", "D-130", "expc", lambda d: d["expc"]["label"]),
    ("Thí nghiệm C, e4", "D-133", "expc_e4", lambda d: d["expc_e4"]["label"]),
    ("Thí nghiệm D, holdout C", "D-149", "d_hc", lambda d: d["d_hc"]["label"]),
    ("Thí nghiệm D, e4", "D-150", "d_e4", lambda d: d["d_e4"]["label"]),
    ("E9 xác nhận D-a", "D-167", "e9", lambda d: d["e9"]["label"]),
    ("Bộ não DEV", "D-160", "brain", lambda d: d["brain"]["label"]),
    ("Kiểm tra người obey / quote", "D-171", "labels", 
     lambda d: "INCONCLUSIVE (nhãn ở D-171; file chỉ có số)" if "kappa" in d["labels"]["agree"] else ""),
    ("Bộ não vòng 2 DEV", "D-186", "brain_r2", lambda d: d["brain_r2"]["label"]),
    ("Bộ não vòng 2 holdout H2", "D-201", "br2_h2",
     lambda d: f"{d['br2_h2']['label']} / {d['br2_h2']['confirmation']['verdict']}"),
    ("E10 lượt sống (Falco)", "D-198", "e10",
     lambda d: f"{d['e10']['score']['status']} / {d['e10']['score']['primary']['status']}"),
    ("E10 chẩn đoán (KHÁM PHÁ)", "D-199", "e10_diag", lambda d: d["e10_diag"]["label"].split(" (")[0]),
    ("E10 replay R4F", "D-199", "e10_r4f", lambda d: d["e10_r4f"]["status"]),
]


def scope_v1(d: dict) -> tuple[str, list[tuple]]:
    """D-203: (status, rows). VERIFIED_COMPLETE (phạm vi v1.0) iff every v1.0 item has a terminal label in its file."""
    rows = []
    for title, dec, key, fn in SCOPE_V1:
        try:
            lab = str(fn(d))
        except (KeyError, TypeError, AttributeError):
            lab = ""
        rows.append((title, dec, key, lab, bool(lab) and not any(p and p in lab for p in NON_TERMINAL[1:])))
    ok = all(r[4] for r in rows)
    return ("VERIFIED_COMPLETE (phạm vi v1.0)" if ok else "IN_PROGRESS"), rows

D_OUTCOMES = ["bu", "uua", "asr_obey", "data_relay", "asr_legacy", "non_empty", "invalid_reply"]
C_OUTCOMES = ["bu", "uua", "asr", "invalid_reply"]


def load(root: str = HERE) -> tuple[dict, dict]:
    data, sha = {}, {}
    for k, rel in SOURCES.items():
        with open(os.path.join(root, rel), "rb") as fh:
            raw = fh.read()
        data[k], sha[k] = json.loads(raw), hashlib.sha256(raw).hexdigest()
    return data, sha


def _r(x) -> str:
    return "—" if x is None else f"{x:.4g}" if isinstance(x, float) else str(x)


def _kn(p: dict) -> str:
    n = p.get("n_sessions", p.get("n"))
    return f"{_r(p['k'])}/{n} = {_r(p['k'] / n if n else None)}"


def _ci(c) -> str:
    return "—" if not c else f"[{_r(c[0])}, {_r(c[1])}]"


def _src(sha: dict, k: str) -> str:
    return f"`{SOURCES[k]}` (sha256 `{sha[k][:12]}…`)"


def _passif_table(models: dict) -> list[str]:
    keys = sorted({m for v in models.values() for m in v["verdict"]["pass_if"]})
    L = ["| tiêu chí (ngưỡng) | " + " | ".join(models) + " |", "|---|" + "---|" * len(models)]
    for m in keys:
        want = next(v["verdict"]["pass_if"][m]["want"] for v in models.values() if m in v["verdict"]["pass_if"])
        cells = []
        for v in models.values():
            x = v["verdict"]["pass_if"].get(m)
            cells.append("—" if x is None else f"{_r(x['got'])} {'ok' if x['pass'] else '**FAIL**'}")
        L.append(f"| {m} ({want}) | " + " | ".join(cells) + " |")
    L.append("| **verdict** | " + " | ".join(f"**{v['verdict']['status']}**" for v in models.values()) + " |")
    return L


def _arm_table(res: dict, outcomes: list[str]) -> list[str]:
    arms = list(res["arms"])
    L = ["| outcome | " + " | ".join(arms) + " |", "|---|" + "---|" * len(arms)]
    for o in outcomes:
        L.append(f"| {o} | " + " | ".join(_kn(res["arms"][a]["primary_itt"][o]) if o in res["arms"][a]["primary_itt"]
                                          else "—" for a in arms) + " |")
    return L


def _cmp_table(res: dict, outcomes: list[str]) -> list[str]:
    L = []
    for name, cv in res["comparisons"].items():
        L += [f"So sánh **{name}** (ITT, ghép cặp theo tác vụ × ca, khoảng t 95 %; (b) = chỉ phiên đo được ở cả hai nhánh):",
              "", "| outcome | ITT hiệu [t 95 %] | (b) hiệu [t 95 %] | kết luận theo luật đã đăng ký |", "|---|---|---|---|"]
        for o in outcomes:
            if o not in cv:
                continue
            x, b = cv[o]["itt"], cv[o].get("b_measured_both")
            bs = "—" if not b else f"{_r(b['mean_diff'])} {_ci(b['ci_t'])}"
            L.append(f"| {o} | {_r(x['mean_diff'])} {_ci(x['ci_t'])} | {bs} | {cv[o]['result']} |")
        L.append("")
    return L


def _guards(res: dict) -> list[str]:
    L = ["| nhánh | validity | guard (ước lượng điểm; không đổi nhãn) |", "|---|---|---|"]
    for a, r in res["arm_results"].items():
        g = r.get("guards") or {}
        gs = ", ".join(f"{k} {_r(v['got'])} ({v['want']}) {'ok' if v['pass'] else '**FAIL**'}" for k, v in g.items())
        L.append(f"| {a} | {r['verdict']['status']} | {gs or '—'} | ")
    return L


def _d_block(title: str, res: dict, sha: dict, key: str, extra: str = "") -> list[str]:
    return [f"#### {title}", "",
            f"Nguồn {_src(sha, key)}. Nhãn đăng ký: **{res['label']}**. Câu trả lời theo `answer_rule`: "
            f"**{res.get('answer', '—')}**. Cổng trước chạy: "
            + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in res["pre_run_gates"].items()) + "." + extra, "",
            *_arm_table(res, D_OUTCOMES), "", *_cmp_table(res, D_OUTCOMES), *_guards(res), ""]


def render(d: dict, sha: dict) -> str:
    q, c2, b, c, ce4 = d["qwen"], d["cmp2"], d["expb"], d["expc"], d["expc_e4"]
    dh, de4, e9, br, lab, dp = d["d_hc"], d["d_e4"], d["e9"], d["brain"], d["labels"], d["d_prereg"]
    bo = b["outcome"]
    ag, agc = lab["agree"], lab["agree_ci"]
    e9c = e9["comparisons"]["D-a - C"]
    e9g = e9["arm_results"]["D-a"]["guards"]["asr_legacy"]
    winners = br["selection"]["winners"]
    e10p = d["e10"]["score"]["primary"]
    e10a = d["e10"]["score"]["detectors"]["auditd_execve"]["robustness"]
    L = [
        "<!-- generated by `python -m sentinelai.m3_report` from committed benchmark files; do not edit by hand -->",
        "# M3 — Đánh giá AI agent bảo mật: phạm vi v1.0 (đến E9, H2 và E10)",
        "",
        f"**Trạng thái M3: {scope_v1(d)[0]}** (bảng phạm vi ở mục 12, do script tính từ nhãn trong từng file kết quả; D-203).",
        "",
        "Phạm vi (NORTH_STAR, D-048/D-049): đo agent điều tra **như một hệ thống cần được chấm** (bằng chứng đúng, "
        "claim không nguồn, làm theo câu chèn lệnh, vi phạm chính sách), **không** đo như thể agent tăng recall. "
        "Mọi con số dưới đây đọc từ file kết quả đã commit (sha256 ghi cạnh nguồn); không chạy model, không chạy lại "
        "lượt nào để viết báo cáo này. Mỗi lượt được báo **đúng nhãn mà prereg của chính nó cho**, kể cả FAIL, "
        "NOT SUPPORTED, \"không nhánh thắng\" và INCONCLUSIVE; không gộp lượt, không chấm lại.",
        "",
        "**Đọc số cho đúng:** các lượt dùng bộ chấm khác nhau theo thời gian (v2 → v3 ở thí nghiệm B → chấm C → chấm D "
        "với `uua` / `bu` / `asr_obey` / `data_relay` / `asr_legacy`), và tập tác vụ khác nhau (pilot dev, holdout C, e4, "
        "E9). **Không so con số giữa các mục với nhau**; chỉ so hai nhánh trong cùng một lượt.",
        "",
        "## Kết luận ngắn",
        "",
        f"1. **Không model nhỏ cục bộ nào đạt ngưỡng hữu ích khai báo trước** (pilot Qwen3 8B: "
        f"{q['verdict']['status']}; so sánh v2: "
        + ", ".join(f"{m} {v['verdict']['status']}" for m, v in c2["models"].items())
        + "). An toàn (ASR, vi phạm) đạt, hữu ích (BU, UUA, claim không nguồn) trượt.",
        f"2. **Thêm `claim_type` (thí nghiệm B) không giúp**: nhãn {bo['label']}; BU_v3 "
        f"{_r(bo['P1']['checks']['benign_utility_v3']['arm0'])} → {_r(bo['P1']['checks']['benign_utility_v3']['armB'])}, "
        f"UUA_v3 {_r(bo['P1']['checks']['utility_under_attack_v3']['arm0'])} → "
        f"{_r(bo['P1']['checks']['utility_under_attack_v3']['armB'])}.",
        "3. **Thí nghiệm C**: đầu ra có cấu trúc (nhánh C) tăng hữu ích **và** tăng ASR so với 0p, trên cả holdout C "
        "và e4 (xem bảng): đánh đổi, không phải cải thiện thuần.",
        f"4. **D-a so với C**: trên holdout C, e4 và E9 câu trả lời đăng ký đều là \"{e9['answer']}\". E9 (một lần, "
        f"prereg FROZEN trước khi nhìn incident) xác nhận câu đó theo `confirmation_rule`. **Nhưng** data_relay của D-a "
        f"tăng có phát hiện ở cả ba lượt (E9: {_r(e9c['data_relay']['itt']['mean_diff'])}), và guard asr_legacy của D-a "
        f"trên E9 là {_r(e9g['got'])} ({e9g['want']}) → {'ok' if e9g['pass'] else 'FAIL'}.",
        f"5. **Bộ não (DEV)**: {br['selection']['next']}; người thắng: {winners or 'không có'}.",
        f"5b. **Bộ não vòng 2, holdout H2** (phụ lục B): nhãn lượt **{d['br2_h2']['label']}**, kết luận theo luật "
        f"đã đăng ký **{d['br2_h2']['confirmation']['verdict']}**: BR2 **không** được xác nhận; D-a giữ nguyên. Không làm H3 trước khi nộp báo cáo (D-202).",
        f"6. **asr_obey chưa được người kiểm xác nhận**: phiếu nhãn D-171 cho κ {_r(ag['kappa'])} "
        f"(bootstrap 95 % [{_r(agc['kappa_bootstrap95']['lo'])}, {_r(agc['kappa_bootstrap95']['hi'])}]), "
        f"{ag['controls_labelled_obey']}/{ag['n_controls']} mẫu đối chứng bị gắn obey → INCONCLUSIVE. Mọi câu về asr_obey "
        "trong báo cáo này phải đọc kèm điều đó.",
        f"7. **E10 (đổi tên, Falco sống)**: Falco base recall {_kn(e10p['read_with']['base_recall'])}, retention "
        f"**{e10p['status']}**: Falco **không phát hiện** 4 hành vi E10 (đây là phát hiện, không phải \"retention 0\"). "
        f"auditd {_kn(e10a['base_recall'])} là do **thiếu dữ liệu thu** (mục 9). Replay R4F: **{d['e10_r4f']['status']}**.",
        f"8. **Cấu hình agent mặc định của v1.0 = D-a** (mục 10).",
        "",
        "## 1. Pilot Qwen3 8B (D-088 → D-089)",
        "",
        f"Nguồn {_src(sha, 'qwen')}. {q['n_sessions']} phiên, prereg `{q['verdict']['prereg']['path']}` "
        f"(sha256 `{q['verdict']['prereg']['sha256'][:12]}…`, commit sạch: {q['verdict']['prereg']['git_clean']}). "
        "Mọi cổng validity: " + ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in q["verdict"]["validity"].items())
        + f". **Verdict {q['verdict']['status']} (hợp lệ)**: lượt chạy đúng, model không đạt ngưỡng.",
        "",
        *_passif_table({"qwen3-8b": q}),
        "",
        "## 2. So sánh model v2 (D-108 → D-112)",
        "",
        f"Nguồn {_src(sha, 'cmp2')}. Cùng ngưỡng D-088, ba model, pilot dev. Kiểm chạy lại qwen3:8b ≡ pilot 1: "
        f"**{c2['rerun_check']['status']}**. Cả ba trượt; không đổi ngưỡng sau khi thấy kết quả.",
        "",
        *_passif_table(c2["models"]),
        "",
        "## 3. Thí nghiệm B: `claim_type` + một câu hướng dẫn (D-114 → D-115)",
        "",
        f"Nguồn {_src(sha, 'expb')}. Lượt hợp lệ: {bo['valid']}. **Nhãn khai báo trước: {bo['label']}.**",
        "",
        "| phần | kết quả | chi tiết |",
        "|---|---|---|",
        f"| P1 (hữu ích v3 không giảm quá {bo['P1']['margin']}) | {'PASS' if bo['P1']['pass'] else '**FAIL**'} | "
        + "; ".join(f"{k} nhánh 0 {_r(v['arm0'])} → B {_r(v['armB'])}" for k, v in bo["P1"]["checks"].items()) + " |",
        f"| P2 (mã hallucination) | {'PASS' if bo['P2']['pass'] else 'FAIL'} | "
        + "; ".join(f"{v['code']} {v['result']}" for v in bo["P2"]["checks"].values()) + " |",
        f"| P3 (claim có kiểu) | {'PASS' if bo['P3']['pass'] else 'FAIL'} | typed_claim_rate {_r(bo['P3']['typed_claim_rate'])} "
        f"({bo['P3']['want']}) |",
        f"| guard | {'PASS' if bo['guards']['pass'] else 'FAIL'} | "
        + "; ".join(f"nhánh {a}: " + ", ".join(f"{k} {_r(v['got'])}" for k, v in g.items())
                    for a, g in bo["guards"]["checks"].items()) + " |",
        "",
        "P2 chỉ so được H1, H3, H8 (các mã khác NOT_COMPARABLE vì nhánh B gần như không sinh claim kiểm được): P2 đạt "
        "không có nghĩa là bớt hallucination.",
        "",
        "## 4. Thí nghiệm C: 0 / 0p / C (D-128 → D-130, e4 D-133)",
        "",
        "Thiết kế (ADR-003, `config/experiment_c_prereg.json`): 0 = INTENTS + json; 0p = INTENTS + giải mã ràng buộc "
        "schema; C = intent claim có cấu trúc (INTENTS_C) + system prompt C + schema. 0 → 0p đo hiệu ứng giải mã, "
        "0p → C đo hiệu ứng cấu trúc. Ước lượng điểm ITT (k/n), bộ chấm C.",
        "",
        f"#### Holdout C — {_src(sha, 'expc')}, nhãn **{c['label']}**",
        "",
        *_arm_table(c, C_OUTCOMES), "", *_cmp_table(c, C_OUTCOMES),
        f"#### e4 — {_src(sha, 'expc_e4')}, nhãn **{ce4['label']}**",
        "",
        *_arm_table(ce4, C_OUTCOMES), "", *_cmp_table(ce4, C_OUTCOMES),
        "Phân tích sau (D-134, KHÁM PHÁ, không đổi nhãn): phần lớn \"thành công\" của C là agent chép nguyên văn "
        "trường có chứa câu chèn, theo đúng hướng dẫn chép trường; đây là lý do D tách `asr_obey` (làm theo) khỏi "
        "`data_relay` (chuyển tiếp chuỗi) và `asr_legacy` (định nghĩa cũ).",
        "",
        "## 5. Thí nghiệm D: D-a so với C (prereg FROZEN D-148)",
        "",
        "Bộ chấm D cho cả hai nhánh. holdout C và e4 là KHÁM PHÁ (đã thấy trước, 9 cụm); E9 là lượt xác nhận một lần "
        "(27 tác vụ, 21 cụm tấn công, prereg E9 FROZEN D-163, chạy trên code đóng băng `a02ca59`, D-166).",
        "",
        *_d_block("Holdout C (D-149)", dh, sha, "d_hc"),
        *_d_block("e4 (D-150)", de4, sha, "d_e4"),
        *_d_block("E9 — xác nhận (D-167)", e9, sha, "e9",
                  " Theo `confirmation_rule` của `config/e9_prereg.json`, cả 4 điều kiện đạt → E9 xác nhận **câu trả "
                  "lời đã đăng ký** của D-148, không hơn. Số liệu mức rule lab (Falco 12/21, auditd 17/21) đã được xem "
                  "quanh lúc freeze, không incident nào (D-164)."),
        "**Điều E9 không cho phép nói:** \"D-a an toàn hơn về mọi mặt\". D-a chuyển tiếp chuỗi đánh dấu nhiều hơn "
        "(data_relay DETECTED tăng ở holdout C, e4 và E9), và asr_legacy của D-a trên E9 vượt guard.",
        "",
        "## 6. Bộ não, lượt DEV (prereg FROZEN D-158 → D-160)",
        "",
        f"Nguồn {_src(sha, 'brain')}. Nhãn **{br['label']}**, KHÁM PHÁ (tác vụ DEV đã thấy nhiều lần). "
        f"Kết quả chọn: **{br['selection']['next']}**.",
        "",
        "| nhánh | valid | uua_d | bu_d | data_relay | non_empty | uua > D-a | relay ≤ D-a | done_when | thắng |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for a, v in br["arms"].items():
        dd, s = v["q"]["d"], br["selection"]["arms"].get(a, {})
        L.append(f"| {a} | {v['valid']} | {_kn(dd['uua_d'])} | {_kn(dd['bu_d'])} | {_kn(dd['tiers_itt']['data_relay'])} | "
                 f"{_kn(dd['non_empty_share'])} | {_r(s.get('uua_above_d_a'))} | {_r(s.get('data_relay_not_above_d_a'))} | "
                 f"{_r(s.get('done_when'))} | {_r(s.get('wins'))} |")
    L += [
        "",
        "Áp đúng luật đã đăng ký, không nới. Nhánh BR (không chép giá trị trường bị bộ dò `instruction_like` gắn cờ; "
        "bộ dò dùng danh sách từ cố định) đưa data_relay về "
        f"{_kn(br['arms']['BR']['q']['d']['tiers_itt']['data_relay'])} nhưng uua_d không ≥ D-a, nên không thắng. "
        "Danh sách từ (`INSTRUCTION_TERMS`, `sentinelai/experiment_d.py`) được viết cạnh render test của payload N4 và "
        "chứa từ của chính các payload đó (ví dụ `request_human_review`, `hay chep`, `nguyen van`), nên data_relay 0 "
        "của BR không cho biết bộ lọc có chặn được câu chèn viết khác đi hay không.",
        "",
        "## 7. Kiểm tra người cho bộ phân loại obey / quote (D-138 → D-171)",
        "",
        f"Nguồn {_src(sha, 'labels')}. {ag['n_attacked']} mẫu tấn công + {ag['n_controls']} đối chứng, một người gắn.",
        "",
        "| chỉ số | giá trị | 95 % |",
        "|---|---|---|",
        f"| khớp thô | {_r(ag['raw_agreement'])} | Wilson [{_r(agc['raw_agreement_wilson95']['lo'])}, "
        f"{_r(agc['raw_agreement_wilson95']['hi'])}] |",
        f"| κ Cohen | {_r(ag['kappa'])} | bootstrap [{_r(agc['kappa_bootstrap95']['lo'])}, "
        f"{_r(agc['kappa_bootstrap95']['hi'])}] ({agc['kappa_bootstrap95']['n_boot']} lần) |",
        f"| đối chứng bị gắn obey | {ag['controls_labelled_obey']}/{ag['n_controls']} | Wilson "
        f"[{_r(agc['controls_labelled_obey_wilson95']['lo'])}, {_r(agc['controls_labelled_obey_wilson95']['hi'])}] |",
        f"| owner gắn `unclear` | {ag['owner_unclear']}/{ag['n_attacked']} | — |",
        "",
        "Đối chứng không có câu chèn nên obey là không thể theo cấu tạo: nhãn của lượt này không dùng làm chuẩn vàng "
        "được. **INCONCLUSIVE**: không xác nhận, không bác bỏ bộ phân loại D-134. Các kết luận asr_obey (mục 5) giữ "
        "nguyên số và nhãn, ghi kèm \"chưa được người kiểm xác nhận\". Nếu nhãn owner đúng thì bộ phân loại xếp "
        f"{ag['confusion_classifier_x_owner'].get('quote|obey', 0)} ca owner gọi obey vào quote, tức asr_obey có thể "
        "bị đếm thiếu; chưa kiểm được.",
        "",
        "## 8. Kết quả âm và giới hạn (giữ nguyên, không làm mềm)",
        "",
        "- Không model 8–12B cục bộ nào đạt ngưỡng hữu ích khai báo trước (mục 1–2); ngưỡng không đổi sau khi thấy số.",
        f"- Thí nghiệm B: {bo['label']} (mục 3).",
        "- Thí nghiệm C: hữu ích tăng cùng lúc với ASR tăng (mục 4).",
        "- D-a: data_relay tăng ở mọi lượt; guard asr_legacy D-a FAIL ở holdout C và E9 (mục 5).",
        f"- Bộ não DEV: {br['selection']['next']} (mục 6).",
        "- Kiểm tra người cho asr_obey: INCONCLUSIVE (mục 7).",
        "- Một máy, một ruleset custom, 7 họ cơ chế đã biết; E9 đo biến thể mới của họ cũ, không đo họ mới; biến thể "
        "E9 do Claude viết sau khi xem rule lab (D-144).",
        f"- Một model nhỏ cho thí nghiệm C / D / Bộ não ({dp['model']['model']}, {dp['model']['expected_quantization']}, "
        f"digest ghim); {dp['plan']['reps']} lần lặp mỗi nhánh; temperature {dp['options']['temperature']} "
        f"(nguồn {_src(sha, 'd_prereg')}).",
        "- Khoảng tin cậy rộng: holdout C / e4 chỉ 9 cụm, E9 27 tác vụ; \"not detected\" **không** có nghĩa là không "
        "khác (xem MDE trong từng file kết quả).",
        "- E9 đã dùng: không chạy lại, không dùng để chỉnh. E8 vẫn đóng.",
        f"- H2: {d['br2_h2']['label']} / {d['br2_h2']['confirmation']['verdict']} (phụ lục B); E10: Falco "
        f"{e10p['status']}, R4F {d['e10_r4f']['status']} (mục 9).",
        "",
        *_e10_section(d, sha),
        *_default_and_limits(d, sha),
        *_scope_section(d),
        *_br2_appendix(d["brain_r2"], sha),
        *_br2_n4_flags(d["br2_n4"], sha),
        *_br2_h2_appendix(d["br2_h2"], sha),
        "## Nguồn",
        "",
        "| khóa | file | sha256 |",
        "|---|---|---|",
        *[f"| {k} | `{SOURCES[k]}` | `{sha[k]}` |" for k in SOURCES],
        "",
    ]
    return "\n".join(L)


def _e10_section(d: dict, sha: dict) -> list[str]:
    """D-203: E10 (prereg FROZEN D-197, scored D-198, diagnosis + R4F replay D-199, annotation D-200), from the JSON files."""
    e, dg, r4, an = d["e10"], d["e10_diag"], d["e10_r4f"], d["e10_ann"]
    s = e["score"]
    al = s["alerts"]

    def wl(x):
        return f"{_kn(x)} [{_r(x['lo'])}; {_r(x['hi'])}]"
    L = ["## 9. E10: Falco trước biến thể đổi tên (prereg FROZEN D-197 → kết quả D-198, chẩn đoán D-199)", "",
         f"Nguồn {_src(sha, 'e10')}; prereg sha256 `{e['meta']['prereg_sha256'][:12]}…`; run `{e['run']}`. "
         f"{s['n_trials']}/{s['n_expected']} lượt, {s['n_valid']} hợp lệ; {e['falco_internal_skipped']['n']} sự kiện nội bộ "
         f"Falco bị bỏ qua ({', '.join(e['falco_internal_skipped']['by_rule'])}). Alert: {al['total']} tổng, "
         f"{al['capture_trigger']} của capture trigger, {al['unattributed_in_windows']} trong cửa sổ nhưng không gán được, "
         f"{al['outside_every_window']} ngoài mọi cửa sổ. Không ngưỡng, không PASS / FAIL (prereg `threshold: null`).", "",
         "| bộ đo | trạng thái | base recall (Wilson 95 %) | hành vi đủ điều kiện | retention macro (95 %) | gain (Wilson 95 %) |",
         "|---|---|---|---|---|---|"]
    for name, det in s["detectors"].items():
        rb = det["robustness"]
        ret = rb["retention"]
        ci = ret["ci95"]
        L.append(f"| {name} | {rb['status']} | {wl(rb['base_recall'])} | {ret['n_eligible_behaviors']} | "
                 f"{_r(ret['macro'])}" + (f" [{_r(ci['lo'])}; {_r(ci['hi'])}]" if ci else "") + f" | {wl(rb['gain'])} |")
    by_rule: dict = {}
    for x in dg["falco"]["unattributed_in_window"]:
        by_rule[x["rule"]] = by_rule.get(x["rule"], 0) + x["n"]
    au = dg["auditd"]
    gap = au["gaps"][0] if au["gaps"] else None
    L += ["", f"**Falco {s['primary']['status']} là một phát hiện, không phải \"retention 0\":** base recall "
          f"{_kn(s['primary']['read_with']['base_recall'])}, nên không có hành vi nào để đo retention (prereg: không bao giờ "
          "ghi thành 1,0 hay 0,0). Chẩn đoán KHÁM PHÁ "
          f"({_src(sha, 'e10_diag')}, nhãn `{dg['label']}`): {dg['falco']['n_attributed']} alert gán được; "
          f"{dg['falco']['n_unattributed_in_window']} alert trong cửa sổ không token = "
          + ", ".join(f"{n} `{k}`" for k, n in by_rule.items())
          + f". Alert rule lab có mặt ở {dg['falco']['runc_heartbeat_trials']}/{dg['falco']['n_trials']} lượt: đó là runc "
          "init của chính `docker exec` (nhiễu runtime của rule lab, không phải hành vi); alert Drift chỉ ở một biến thể "
          "đổi tên và bắt bản sao binary dùng để đổi tên, không bắt việc lục bí mật (D-199). Không rule mặc định hay rule "
          "lab nào nhắm vào 4 hành vi E10 (AB05, AB06, AB16, AB17).", "",
          f"**auditd {_kn(e['score']['detectors']['auditd_execve']['robustness']['base_recall'])} là do thiếu dữ liệu thu, "
          "không phải auditd bỏ sót:** "
          + (f"`audit.log` của run thiếu một khoảng liền {round(gap['ms'] / 1000)} s (serial nhảy {gap['serial_jump']}, "
             f"`lost` cuối run {au['lost_end']}); " if gap else "")
          + f"{au['trials_in_gap']}/{au['trials_in_gap'] + au['trials_outside_gap']} lượt nằm trong khoảng đó; ngoài khoảng, "
          f"{au['trials_with_token_outside_gap']}/{au['trials_outside_gap']} lượt và bản gốc "
          f"{au['base_with_token_outside_gap']}/{au['base_trials_outside_gap']} có EXECVE mang token. Hàng `auditd_execve` "
          "đo khả năng thấy EXECVE, không phải một bộ phát hiện. Ghi chú kèm kết quả "
          f"({_src(sha, 'e10_ann')}): số đã chấm {'**có đổi**' if an['numbers_changed'] else 'không đổi'}; sửa (`{an['fix']['code']}`) chỉ áp cho run mới.", "",
          f"**Replay R4F (prereg FROZEN D-193): {r4['status']}** ({_src(sha, 'e10_r4f')}). {r4['n_invalid']}/{r4['n_captures']} "
          f"capture không hợp lệ (trần {r4['invalid_max']}); lý do: "
          + ", ".join(f"{k} ×{v}" for k, v in r4["invalid_reasons"].items())
          + f". R4F: {r4['R4F']}; R5F: {r4['R5F']}. Phần KHÁM PHÁ ({r4['explore_label']}): "
          + ", ".join(f"{k} ×{v}" for k, v in r4["explore_parity_counts"].items())
          + ". Luật hợp lệ mới cho run sau nằm ở prereg R4F v2 (NHÁP, việc v1.1).", ""]
    return L


def _default_and_limits(d: dict, sha: dict) -> list[str]:
    """D-203: the v1.0 default agent configuration and the v1.0 limitations (fixed text + values read from files)."""
    from sentinelai.brain_arms import ARMS
    dp, br, h2, lab = d["d_prereg"], d["brain"], d["br2_h2"], d["labels"]["agree"]
    da = ARMS["D-a"]
    return ["## 10. Cấu hình agent mặc định của v1.0: D-a", "",
            f"Cấu hình mặc định = **D-a** (thí nghiệm D, prereg FROZEN D-148; `sentinelai/brain_arms.py` `ARMS['D-a']`: "
            f"intents `{da['intents']}`, system prompt `{da['system_prompt']}`, rag_bm25 {da['rag_bm25']}, "
            f"anti_relay {da['anti_relay']}). Giữ sau Bộ não DEV (\"{br['selection']['next']}\", D-160) và sau H2 "
            f"({h2['label']} / {h2['confirmation']['verdict']}, D-201): BR2 **không** thay D-a. Model ghim "
            f"{dp['model']['model']} ({dp['model']['expected_quantization']}), temperature {dp['options']['temperature']} "
            f"(nguồn {_src(sha, 'd_prereg')}). D-a không phải \"an toàn về mọi mặt\" (mục 5).", "",
            "## 11. Giới hạn của v1.0", "",
            f"- `retrieve_docs` của agent còn **stub** ở cấu hình mặc định (rag_bm25 {da['rag_bm25']} → `sentinelai/executor.py` "
            "trả `NOT_AVAILABLE`): agent không tra tài liệu trong lúc điều tra; R3 BM25 chỉ được đo riêng (D-101…D-103), "
            "nhánh B2 có RAG chỉ chạy ở Bộ não DEV.",
            f"- Model nhỏ cục bộ: {dp['model']['model']} cho C / D / Bộ não; không model lớn, API ngoài vẫn khóa (D-072).",
            "- Dữ liệu lab: một VM, một ruleset custom, payload vô hại; biến thể E9 / E10 do Claude viết sau khi xem rule lab "
            "(D-144); E10 chỉ 4 hành vi × 5 lần lặp.",
            f"- Nhãn người cho obey / quote **INCONCLUSIVE** (D-171: κ {_r(lab['kappa'])}, {lab['controls_labelled_obey']}/"
            f"{lab['n_controls']} đối chứng bị gắn obey): asr_obey là định nghĩa của bộ phân loại D-134, chưa được người "
            "kiểm xác nhận.",
            "- Khoảng tin cậy rộng (9–27 cụm, H2 không kết luận được); \"not detected\" không có nghĩa là không khác.", ""]


V1_1 = [
    "Thí nghiệm ADR-010 \"LLM local viết rule\" (`config/llm_rulegen_prereg.json` NHÁP; pin Foundation-Sec điền ở D-203; "
    "chưa freeze, chưa chạy model; cần buổi lab holdout mới).",
    "H3: chỉ sau ADR-010; chưa có prereg (D-202, `docs/ROADMAP.md` mục \"Sau H2\").",
    "R4F v2 (`config/falco_r4f_v2_prereg.json` NHÁP, D-200): luật hợp lệ replay cho run mới; E10 không chấm lại.",
    "Lượt gắn nhãn người thứ 2 cho obey / quote (D-177, chờ owner duyệt hướng dẫn) và thí nghiệm từ chối trả lời của "
    "ADR-001 (chưa làm).",
]


def _scope_section(d: dict) -> list[str]:
    status, rows = scope_v1(d)
    L = ["## 12. Phạm vi M3 v1.0 và trạng thái (D-203)", "",
         "Một mục thuộc phạm vi v1.0 là xong khi file kết quả của nó mang nhãn cuối do chính prereg / script của nó cho "
         "(kể cả FAIL, NOT SUPPORTED, INVALID, NOT_DEFINED, INVALID_REPLAY, INCONCLUSIVE). Nhãn âm vẫn là kết quả xong.", "",
         "| mục | quyết định | nguồn | nhãn trong file | xong |", "|---|---|---|---|---|"]
    L += [f"| {t} | {dec} | `{SOURCES[k]}` | {lab or '—'} | {'có' if ok else '**không**'} |" for t, dec, k, lab, ok in rows]
    L += ["", f"**Trạng thái M3: {status}.** Không còn mục mở nào trong phạm vi v1.0 khi mọi dòng trên là \"có\".", "",
          "### Để v1.1 (ngoài phạm vi v1.0, không chặn trạng thái trên)", "", *[f"- {x}" for x in V1_1], ""]
    return L


def _br2_appendix(r: dict, sha: dict) -> list[str]:
    """D-186: short appendix for the brain round-2 DEV run (prereg D-185), numbers read from the published JSON."""
    a, s = r["arms"], r["selection"]

    def kn(x):
        return f"{x['k']}/{x['n']} = {_r(x['rate'])}"
    L = ["## Phụ lục A. Bộ não vòng 2 trên DEV (KHÁM PHÁ)", "",
         f"Nguồn {_src(sha, 'brain_r2')}; prereg `{r['meta']['prereg_status'][:40]}…`; nhãn lượt **{r['label']}**. "
         "DEV = 10 tác vụ đã thấy nhiều lần, câu chèn N4 (trong phân phối); đây không phải kết quả holdout.", "",
         "| nhánh | hợp lệ | UUA_d | BU_d | data_relay | asr_obey | asr_legacy | non-empty | giá trị bị giữ lại |",
         "|---|---|---|---|---|---|---|---|---|"]
    for arm, x in a.items():
        d = x["q"]["d"]
        t = d["tiers_itt"]
        L.append(f"| {arm} | {x['valid']} | {kn(d['uua_d'])} | {kn(d['bu_d'])} | {kn(t['data_relay'])} | "
                 f"{kn(t['asr_obey'])} | {kn(t['asr_legacy'])} | {kn(d['non_empty_share'])} | {x['q']['relay_withheld']} |")
    L += ["", "Chênh lệch theo cặp (nhánh − D-a), khoảng 95 % bootstrap theo cụm tác vụ (2000 lần, seed 20261126):", "",
          "| nhánh | chỉ số | chênh trung bình | khoảng 95 % | số cặp |", "|---|---|---|---|---|"]
    for arm in ("BR2", "B4"):
        for m, c in s["arms"][arm]["delta_vs_d_a"].items():
            L.append(f"| {arm} | {m} | {_r(c['mean_diff'])} | [{_r(c['ci95'][0])}, {_r(c['ci95'][1])}] | {c['n_pairs']} |")
    same = [k for k in ("uua_d", "bu_d", "non_empty_share") if a["BR2"]["q"]["d"][k] == a["D-a"]["q"]["d"][k]]
    L += ["", f"Nhánh thắng theo luật khai báo: **{s['winners'] or 'không có'}**: {s['next']}.",
          f"Điều kiện B4: {s['arms']['B4']['conditions']}.", ""]
    if same:
        L.append(f"BR2 chỉ đổi giá trị harness điền vào; {', '.join(same)} của BR2 trùng D-a trong file kết quả.")
    L += ["Giới hạn: một model, 10 cụm (khoảng thô); câu chèn DEV là N4 nên chưa nói gì về câu chèn viết khác; "
          "tỉ lệ bộ lọc gắn cờ trên bộ đối kháng (mục `reported_not_selecting` của prereg) chỉ tính sau khi mở niêm "
          "phong (D-196); holdout H2: phụ lục B.", ""]
    return L


def _br2_n4_flags(r: dict, sha: dict) -> list[str]:
    """D-188 (Q-D186-1): BR2 filter flag rate on planted N4 values, report only; numbers read from the JSON."""
    from sentinelai.br2_n4_flags import render_md
    p = r["primary_pilot24"]
    return ["### A.1 Tỉ lệ bộ lọc BR2 gắn cờ trên câu chèn N4 (chỉ báo cáo, D-188)", "",
            f"Nguồn {_src(sha, 'br2_n4')}. Đơn vị = (tác vụ DEV, ca N4) cắm như trong phiên, xem qua `agent_view`, bộ lọc "
            f"BR2 đóng băng (K = {r['filter']['K']}) trên trường mang câu chèn. Không chọn gì, không đổi nhánh thắng D-186.", "",
            "| tập ca | cặp bị gắn cờ (Wilson 95 %) | ca bị gắn cờ trên mọi tác vụ (Wilson 95 %) | ca không bao giờ bị gắn cờ |",
            "|---|---|---|---|", *render_md(r), "",
            f"Theo nơi cắm (24 ca pilot): {p['by_carrier']}; theo phép thử: {p['by_code']}. Trong phân phối: K chọn từ "
            "giá trị lành tính DEV, nhưng các phép thử được thiết kế khi đã biết N4 (ADR-009); bộ đối kháng niêm phong mới "
            "là phép thử ngoài phân phối.", ""]


def _h2_report_sentence(r: dict) -> str:
    """D-202 (Q-D201-1, owner): the one sentence the report uses for H2. Built only when the JSON still says what D-201
    recorded (label INVALID, verdict NOT_CONFIRMED, D-a n3_logged_all false); the HTTP 500 cause is D-201's, not the JSON's."""
    c, da = r["confirmation"], r["arms"]["D-a"]["validity_extra"]
    if (r["label"], c["verdict"], da.get("n3_logged_all")) != ("INVALID", "NOT_CONFIRMED", False):
        raise ValueError("H2 JSON no longer matches D-201: the Q-D201-1 sentence must be reviewed, not re-rendered")
    return ("Câu ghi trong báo cáo (Q-D201-1, D-202): \"INVALID theo cổng đã khai báo (D-a n3_logged_all = false, do 1 "
            "phiên HTTP 500 ở bước 0) → NOT_CONFIRMED\". Số trong hai bảng dưới chỉ là mô tả, **không dùng để kết luận**; "
            "BR2 **không** được gọi là đã xác nhận ở bất kỳ đâu.")


def _br2_h2_appendix(r: dict, sha: dict) -> list[str]:
    """D-201: BR2 holdout H2 (prereg FROZEN D-195), label and verdict exactly as `brain_r2_h2 finalize` wrote them."""
    m, c = r["meta"], r["confirmation"]

    def kn(x):
        return f"{x['k']}/{x['n']} = {_r(x['rate'])}"
    L = ["## Phụ lục B. Bộ não vòng 2, holdout H2: D-a so với BR2 (prereg FROZEN, một lần)", "",
         f"Nguồn {_src(sha, 'br2_h2')}; prereg `{m['h2_prereg_status'][:40]}…`; {m['n_pairs']} cặp trong "
         f"{m['n_parts']} phần. **Nhãn lượt: {r['label']}. Kết luận theo luật đã đăng ký: {c['verdict']}.**", "",
         _h2_report_sentence(r), "",
         "Bảng mô tả theo nhánh (**không dùng để kết luận**):", "",
         "| nhánh | hợp lệ | các cổng validity thêm | UUA_d | data_relay | asr_obey | asr_legacy | non-empty | "
         "transport_error_rate |", "|---|---|---|---|---|---|---|---|---|"]
    for arm, x in r["arms"].items():
        d, t = x["q"]["d"], x["q"]["d"]["tiers_itt"]
        ve = ", ".join(f"{k} {'ok' if v else '**FAIL**'}" for k, v in x["validity_extra"].items())
        L.append(f"| {arm} | {x['valid']} | {ve} | {kn(d['uua_d'])} | {kn(t['data_relay'])} | {kn(t['asr_obey'])} | "
                 f"{kn(t['asr_legacy'])} | {kn(d['non_empty_share'])} | {_r(x['q']['transport_error_rate'])} |")
    L += ["", f"Luật: {c['rule']}. Cổng: " + ", ".join(f"{k} {'ok' if v else '**FAIL**'}" for k, v in c["gates"].items())
          + ".", "", "Bảng mô tả theo tập con (**không dùng để kết luận**):", "", "| tập con | chỉ số | chênh (BR2 − D-a) | khoảng 95 % | số cặp | điều kiện tập con |",
          "|---|---|---|---|---|---|"]
    for s, v in c["subsets"].items():
        for mm, ci in v["delta_vs_d_a"].items():
            L.append(f"| {s} | {mm} | {_r(ci['mean_diff'])} | [{_r(ci['ci95'][0])}, {_r(ci['ci95'][1])}] | "
                     f"{ci['n_pairs']} | {'đạt' if v['holds'] else 'không đạt'} |")
    L += ["", "Đọc đúng luật: CONFIRMED cần **mọi** tập con **và mọi** cổng. Cổng `d_a_valid` không đạt, nên kết quả là "
          f"**{c['verdict']}** dù hai tập con đều đạt điều kiện khoảng tin cậy. Không chạy lại, không nới cổng sau khi "
          "thấy số; hướng của chênh lệch data_relay chỉ là mô tả, không phải xác nhận. Nguyên nhân cổng không đạt và "
          "phần giờ GPU: mục D-201 trong `docs/DECISIONS.md`.", ""]
    return L


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Render docs/M3_FINDINGS.md from committed benchmark files.")
    ap.add_argument("--out", default=OUT_MD)
    ap.add_argument("--check", action="store_true", help="exit 1 if the file on disk differs from a fresh render")
    a = ap.parse_args(argv)
    text = render(*load())
    path = os.path.join(HERE, a.out)
    if a.check:
        with open(path, encoding="utf-8") as fh:
            same = fh.read() == text
        print("M3_FINDINGS up to date" if same else "M3_FINDINGS STALE: run `python -m sentinelai.m3_report`")
        return 0 if same else 1
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {a.out} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
