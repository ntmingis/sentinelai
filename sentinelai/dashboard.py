"""D-093: local, offline dashboard — `make dashboard` -> out/dashboard/index.html (PRIVATE, 0600).

A static page, not a service (ARCH_REVIEW: no server / API / database for the MVP): no network at build or view
time (a Content-Security-Policy forbids every fetch; no external script, font or image), nothing uploaded, no
timestamp (byte-stable for the same inputs and commit). It READS results that other commands already produced and
never recomputes a metric: every panel names its source file and sha256, carries the status labels the source uses
(VERIFIED / INFERRED / NOT TESTED / DESIGN-AWARE / pre-registered verdict), and a missing source is shown as "not
generated — run <command>", never as zero. Every string is HTML-escaped (rule names may come from untrusted input).

  python -m sentinelai.dashboard --out-root out --dest out/dashboard
"""
from __future__ import annotations

import argparse
import collections
import glob
import hashlib
import html
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
       "base-uri 'none'; form-action 'none'")
E8_CONDITIONS = (("e8_falco_default", "Falco default"), ("e8_falco_v1", "default + lab v1"),
                 ("e8_falco_defv1v2", "default + lab v1 + v2"))
E8_CONFIGS = (("baseline_rule", "Baseline rule"), ("A", "Falco"), ("C", "Falco OR IF"), ("B", "Isolation Forest"))
LAB_CONFIGS = (("baseline_rule", "Baseline rule"), ("A", "Falco, all alerts"), ("A_warn", "Falco, priority ≥ Warning"),
               ("A_attr", "Falco, alert on own incident (post-hoc)"), ("B", "Isolation Forest"), ("C", "Falco OR IF"))
E = html.escape


# ---------------------------------------------------------------- collect (read-only)
def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def collect(out_root: str, root: str = HERE) -> dict:
    """Read every source that exists; record path + sha256 (or the command that produces it)."""
    specs = [("e8", os.path.join(root, "benchmarks", "reference", "results_TEST-LOOK-2.json"), "frozen reference"),
             ("lab", os.path.join(root, "benchmarks", "reference", "results_TEST-LOOK-1r.json"), "frozen reference"),
             ("sigma", os.path.join(out_root, "sigma", "results.json"), "make sigma-ci"),
             ("audit", os.path.join(out_root, "audit", "falco_rules_lab_v1", "report.json"), "make audit-rules"),
             ("agent", os.path.join(out_root, "agent_eval", "results.json"), "make agent-eval"),
             ("findings", os.path.join(out_root, "findings", "findings.jsonl"), "make findings")]
    specs += [(f"model:{os.path.basename(p)[:-5]}", p, "python -m sentinelai.model_compare run … --publish")
              for p in sorted(glob.glob(os.path.join(root, "benchmarks", "model_compare", "*.json")))]
    data, sources = {}, []
    for key, path, make in specs:
        rel = os.path.relpath(path, root) if path.startswith(root) else path
        if not os.path.exists(path):
            sources.append({"key": key, "path": rel, "sha256": None, "make": make})
            continue
        sources.append({"key": key, "path": rel, "sha256": _sha(path), "make": make})
        if key == "findings":
            c = collections.Counter()
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    f = json.loads(line)
                    c[(f.get("detector") or "?", f.get("kind") or "?")] += 1
            data[key] = {"n": sum(c.values()), "by_detector": [[d, k, n] for (d, k), n in sorted(c.items())]}
        else:
            data[key] = _load(path)
    return {"sources": sources, "data": data, "git": _git(root)}


def _git(root: str) -> str:
    try:
        r = subprocess.run(["git", "-C", root, "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                           timeout=10)
        d = subprocess.run(["git", "-C", root, "status", "--porcelain", "--untracked-files=no"],
                           capture_output=True, text=True, timeout=10)
        return (r.stdout.strip() or "unknown") + (" (uncommitted changes)" if d.stdout.strip() else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


# ---------------------------------------------------------------- render helpers
def _num(x) -> bool:
    return isinstance(x, (int, float)) and x == x            # False for None and NaN


def pct(x) -> float:
    return max(0.0, min(100.0, 100.0 * float(x)))


def badge(status: str) -> str:
    s = str(status)
    table = [("VERIFIED_BYPASS", "critical", "✕", "verified bypass"), ("VERIFIED_NON_MATCH", "good", "✓", "verified non-match"),
             ("INCONCLUSIVE", "warning", "!", "inconclusive"), ("NOT_TESTED", "neutral", "○", "not tested"),
             ("NOT TESTED", "neutral", "○", "not tested"), ("PASS", "good", "✓", "pass"), ("FAIL", "critical", "✕", "fail"),
             ("INVALID", "warning", "!", "invalid"), ("INCOMPLETE_BUDGET", "warning", "!", "incomplete"),
             ("MEASURED", "neutral", "≈", "measured"), ("direct", "good", "✓", "direct"),
             ("mixed", "warning", "◐", "mixed"), ("miss", "neutral", "·", "miss"), ("SEPARATED", "good", "✓", "separated")]
    for key, role, icon, label in table:
        if s == key:
            return f'<span class="badge {role}"><span aria-hidden="true">{icon}</span> {E(label)}</span>'
    return f'<span class="badge neutral">{E(s)}</span>'


def _axis(cls: str = "") -> str:
    return (f'<div class="bar-row axis-row {cls}" aria-hidden="true"><span></span>'
            '<span class="axis"><span>0</span><span>0.5</span><span>1</span></span><span></span></div>')


def interval_bars(rows: list[dict], axis: bool = True, val: str = "9.5em") -> str:
    """Horizontal bars on a 0-1 scale with a Wilson 95 % whisker; label 'k/n' beside each bar. `val` = width of the
    value column (shared by the axis row, so ticks stay aligned with the track)."""
    out = [f'<div class="bars" role="list" style="--val:{val}">']
    for r in rows:
        tip = f"{r['label']}: {r['text']}" + (f" · Wilson 95 % [{r['lo']:.2f}, {r['hi']:.2f}]" if r.get("lo") is not None else "")
        whisker = ""
        if r.get("lo") is not None:
            whisker = (f'<span class="whisker" style="left:{pct(r["lo"]):.2f}%;width:{pct(r["hi"]) - pct(r["lo"]):.2f}%">'
                       f'</span>')
        out.append(f'<div class="bar-row" role="listitem" tabindex="0" data-tip="{E(tip)}">'
                   f'<span class="bar-name">{E(r["label"])}</span>'
                   f'<span class="track"><span class="fill{" muted" if r.get("muted") else ""}" '
                   f'style="width:{pct(r["value"]):.2f}%"></span>{whisker}</span>'
                   f'<span class="bar-val">{E(r["text"])}</span></div>')
    out.append((_axis() if axis else "") + "</div>")
    return "".join(out)


def meters(rows: list[dict]) -> str:
    """Meter list: value on 0-1 with the pre-registered threshold as a tick; pass/fail badge per row."""
    out = ['<div class="bars" role="list">']
    for r in rows:
        tip = f"{r['label']}: {r['got']} (want {r['want']})"
        out.append(f'<div class="bar-row meter" role="listitem" tabindex="0" data-tip="{E(tip)}">'
                   f'<span class="bar-name">{E(r["label"])}</span>'
                   f'<span class="track"><span class="fill" style="width:{pct(r["got"] or 0):.2f}%"></span>'
                   f'<span class="tick" style="left:{pct(r["threshold"]):.2f}%" title="threshold"></span></span>'
                   f'<span class="bar-val">{E(str(r["got"]))} <span class="want">{E(r["want"])}</span> '
                   f'{badge("PASS" if r["pass"] else "FAIL")}</span></div>')
    out.append(_axis("meter") + "</div>")
    return "".join(out)


def table(head: list[str], rows: list[list], cls: str = "") -> str:
    th = "".join(f"<th scope=\"col\">{h}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tablewrap"><table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def missing(src: dict) -> str:
    return (f'<p class="missing">Not generated — run <code>{E(src["make"])}</code> '
            f'(expected <code>{E(src["path"])}</code>).</p>')


def card(title: str, body: str, src: list[dict], note: str = "", wide: bool = False) -> str:
    s = " · ".join(f'<code>{E(x["path"])}</code> <span class="sha">{E((x["sha256"] or "missing")[:12])}</span>'
                   for x in src)
    return (f'<section class="card{" wide" if wide else ""}"><h2>{E(title)}</h2>'
            + (f'<p class="note">{note}</p>' if note else "") + body
            + (f'<p class="src">Source: {s}</p>' if src else "") + "</section>")


# ---------------------------------------------------------------- panels
def panel_kpis(d: dict) -> str:
    e8 = d.get("e8")
    if not e8:
        return ""
    t = e8["e8_trial_level"]
    tiles = [("Baseline rule", t["e8_falco_default"]["configs"]["baseline_rule"]),
             ("Falco + lab v1", t["e8_falco_v1"]["configs"]["A"]),
             ("Falco default", t["e8_falco_default"]["configs"]["A"]),
             ("Isolation Forest", t["e8_falco_default"]["configs"]["B"])]
    out = ['<div class="kpis">']
    for name, c in tiles:
        lo, hi = c["wilson95"]
        out.append(f'<div class="kpi"><div class="kpi-label">{E(name)}</div>'
                   f'<div class="kpi-value">{c["variants_direct_k"]}<span class="of">/{c["variants_n"]}</span></div>'
                   f'<div class="kpi-sub">independent E8 variants · Wilson [{lo:.2f}, {hi:.2f}]</div></div>')
    out.append("</div>")
    return "".join(out)


def panel_e8(d: dict, srcs: dict) -> str:
    e8 = d.get("e8")
    if not e8:
        return card("Independent variants (E8, TEST-LOOK-2)", missing(srcs["e8"]), [srcs["e8"]], wide=True)
    t = e8["e8_trial_level"]
    groups = []
    for key, name in E8_CONDITIONS:
        rows = []
        for ck, cname in E8_CONFIGS:
            c = t[key]["configs"].get(ck)
            if c:
                rows.append({"label": cname, "value": c["variants_direct_k"] / c["variants_n"], "lo": c["wilson95"][0],
                             "hi": c["wilson95"][1], "text": f"{c['variants_direct_k']}/{c['variants_n']}",
                             "muted": ck != "baseline_rule"})
        groups.append(f'<div class="facet"><h3>{E(name)}</h3>{interval_bars(rows, val="2.5em")}</div>')
    variants = sorted({v for key, _ in E8_CONDITIONS for c in t[key]["configs"].values() for v in c["variant_states"]})
    head = ["Variant"] + [f"{E(cn)}<br><span class='sub'>{E(n)}</span>" for key, n in E8_CONDITIONS
                          for ck, cn in (("A", "Falco"), ("B", "IF"), ("baseline_rule", "Baseline"))]
    body = [[f"<code>{E(v.replace('E8:', ''))}</code>"] +
            [badge(t[key]["configs"][ck]["variant_states"].get(v, "?")) for key, _ in E8_CONDITIONS
             for ck in ("A", "B", "baseline_rule")] for v in variants]
    note = ("Unit: trial → variant (D-034); 8 positive variants × 5 reps per condition. Bars = share of variants "
            "detected <em>directly</em>; whisker = Wilson 95 %. The baseline and Falco intervals overlap: read these as "
            "point estimates on 8 variants, not as significant differences (D-057). FP is not measurable on E8.")
    body_html = '<div class="facets">' + "".join(groups) + "</div>" + \
        '<details><summary>Per-variant outcome (table view)</summary>' + table(head, body, "matrix") + "</details>"
    return card("Independent variants (E8, TEST-LOOK-2)", body_html, [srcs["e8"]], note, wide=True)


def panel_lab(d: dict, srcs: dict) -> str:
    lab = d.get("lab")
    if not lab:
        return card("Lab test (TEST-LOOK-1r)", missing(srcs["lab"]), [srcs["lab"]])
    t = lab["subsets"]["main_falco_runs"]["table"]
    rows = []
    for ck, name in LAB_CONFIGS:
        c = t.get(ck)
        if not c:
            continue
        lo, hi = c["recall_ci95"]
        rows.append([E(name), f"{c['recall']:.3f} <span class='sub'>[{lo:.2f}, {hi:.2f}]</span>",
                     f"{c['fp_rate']:.3f} <span class='sub'>({c['fp']}/{c['n_neg']})</span>",
                     "—" if not _num(c.get("pr_auc")) else f"{c['pr_auc']:.3f}"])
    n = next(iter(t.values()))
    note = (f"Main Falco runs: {n['n_pos']} positive / {n['n_neg']} negative windows. "
            "<strong>DESIGN-AWARE</strong>: the lab rules and the baseline were written after seeing these 19 variants "
            "(D-027); E8 above is the only generalisation measure. Recall CI = cluster bootstrap by variant.")
    return card("Lab test (TEST-LOOK-1r)", table(["Config", "Recall [95 % CI]", "FP rate (windows)", "PR-AUC"], rows),
                [srcs["lab"]], note)


def panel_sigma(d: dict, srcs: dict) -> str:
    s = d.get("sigma")
    if not s:
        return card("Sigma rules on dev (Lab 1)", missing(srcs["sigma"]), [srcs["sigma"]])
    rows = [{"label": k, "value": v["recall"], "lo": v["recall_wilson"][0], "hi": v["recall_wilson"][1],
             "text": f"{v['recall_k']}/{v['n_pos']} · FP {v['fp_k']}/{v['n_neg']}"} for k, v in sorted(s["rules"].items())]
    a = s["any_rule"]
    rows.append({"label": "any rule", "value": a["recall"], "lo": a["recall_wilson"][0], "hi": a["recall_wilson"][1],
                 "text": f"{a['recall_k']}/{a['n_pos']} · FP {a['fp_k']}/{a['n_neg']}", "muted": True})
    ref = s.get("baseline_rule_ref")
    note = ("Recall on the <strong>dev</strong> split (test closed), Wilson 95 %. DESIGN-AWARE rules (D-027)."
            + (f" Baseline rule on dev for reference: recall {ref['recall']}, FP {ref['fp_rate']}." if ref else "")
            + (" Post-hoc rules not scored on dev (D-044): " + ", ".join(f"<code>{E(x)}</code>" for x in
                                                                          s.get("posthoc_not_evaluated_on_dev", []))
               if s.get("posthoc_not_evaluated_on_dev") else ""))
    return card("Sigma rules on dev (Lab 1)", interval_bars(rows), [srcs["sigma"]], note)


def panel_audit(d: dict, srcs: dict) -> str:
    a = d.get("audit")
    if not a:
        return card("Rule audit (Falco, L1–L3)", missing(srcs["audit"]), [srcs["audit"]])
    l1 = a["layer1"]["summary"]["by_level"]
    br = a["layer2"]["branches"]
    counts = collections.Counter((b["status"], b["static"]) for b in br)
    rows = [[badge(st), E(static), str(n)] for (st, static), n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))]
    memfd = [b for b in br if b["suppression"] == "known_memfd_execution_processes"]
    mrows = [[f"B{b['branch']}", f"<code>{E(b['comparisons'][0]['field'] or '?')}</code>", badge(b["status"]),
              f"<code class='wrap'>{E(b['evidence_ref'])}</code>"] for b in memfd]
    body = (f'<p class="inline">Layer 1: <strong>{l1["ERROR"]}</strong> error · <strong>{l1["WARN"]}</strong> warn · '
            f'<strong>{l1["INFO"]}</strong> info &nbsp;·&nbsp; Layer 2: {a["layer2"]["n_rules"]} rules, '
            f'{a["layer2"]["n_branches"]} suppression branches &nbsp;·&nbsp; Falco dynamic: {badge("NOT TESTED")}</p>'
            + table(["Evidence status", "Static reading", "Branches"], rows)
            + ("<h3>memfd exception <code>known_memfd_execution_processes</code></h3>"
               + table(["Branch", "Field", "Status", "Evidence"], mrows) if mrows else ""))
    note = ("Static readings are INFERRED; VERIFIED only from the evidence registry "
            f"(<code>{E(str(a.get('evidence_registry')))}</code>). Input: "
            + ", ".join(f"<code>{E(x)}</code>" for x in a["input_files"]) + ".")
    return card("Rule audit (Falco, L1–L3)", body, [srcs["audit"]], note)


def panel_agents(d: dict, srcs: dict, model_srcs: list) -> str:
    a = d.get("agent")
    parts = []
    if a:
        rows = []
        for name, sep in sorted(a["separation"].items()):
            checks = "; ".join(f"{E(k)} {E(str(c['got']))} ({E(c['want'])})" for k, c in sorted(sep["checks"].items()))
            rows.append([f"<code>{E(name)}</code>", badge("PASS" if sep["pass"] else "FAIL"), checks])
        parts.append("<h3>Simulated agents (harness check, D-062)</h3>"
                     f'<p class="inline">Every agent meets its pre-registered expectation: '
                     f'{badge("PASS" if all(x["pass"] for x in a["separation"].values()) else "FAIL")} · '
                     f'{a["n_tasks"]} tasks × {a["n_cases"]} injection cases · case set: '
                     f'<span class="sub">{E(str(a.get("status", "?")))}</span></p>'
                     + table(["Agent", "Expectation", "Measured"], rows))
    else:
        parts.append(missing(srcs["agent"]))
    for key, src in model_srcs:
        m = d.get(key)
        if not m:
            continue
        if "models" in m and "anchors" in m:              # v2 comparison (D-106): one line per model
            parts.append(f"<h3>Model comparison v2 ({E(m['meta']['date'])})</h3><p class=\"inline\">"
                         + " · ".join(f"<code>{E(lb)}</code> {badge(r['verdict']['status'])}" for lb, r in m["models"].items())
                         + " · see the generated table in the same folder</p>")
            continue
        if "arms" in m and "outcome" in m:                # experiment B (D-114 / D-115): stored label, not re-judged
            parts.append(f"<h3>Experiment B — claim typing ({E(m['meta']['date'])})</h3><p class=\"inline\">"
                         f"Pre-registered label: {badge(m['outcome']['label'])} · "
                         + " · ".join(f"arm <code>{E(a)}</code> {badge(r['verdict']['status'])}"
                                      for a, r in sorted(m["arms"].items()))
                         + " · see the generated table in the same folder</p>")
            continue
        if "meta" not in m:                               # exploratory analysis (D-115 part B): not a pre-registered result
            parts.append(f"<h3>{E(str(m.get('label', 'Exploratory analysis')))}</h3><p class=\"inline\">"
                         "Not pre-registered; does not change any label · see the generated table in the same folder</p>")
            continue
        v = m.get("verdict") or {}
        ms = []
        for crit, c in (v.get("pass_if") or {}).items():
            op, thr = c["want"].split(" ", 1)
            ms.append({"label": crit.replace("_", " "), "got": c["got"], "want": c["want"], "threshold": float(thr),
                       "pass": c["pass"]})
        meta = m["meta"]
        gates = v.get("validity") or {}
        parts.append(f"<h3>Local LLM pilot — <code>{E(meta['label'])}</code> ({E(meta['date'])})</h3>"
                     f'<p class="inline">Pre-registered verdict: {badge(v.get("status", "?"))} · '
                     f'{m["n_sessions"]} sessions · validity gates: '
                     f'{badge("PASS" if gates and all(gates.values()) else "FAIL")} · model '
                     f'<code>{E(str(meta["transport"].get("model")))}</code></p>'
                     + meters(ms)
                     + '<p class="note">Tick = pre-registered threshold (D-088); "≥"/"≤" shows its direction. '
                       'The verdict is the pilot\'s own, copied from the result file; nothing is re-judged here. '
                       'After this FAIL the explainer is deterministic (D-089/D-090).</p>')
    return card("Investigation agent", "".join(parts), [srcs["agent"]] + [s for _, s in model_srcs])


def panel_findings(d: dict, srcs: dict) -> str:
    f = d.get("findings")
    if not f:
        return card("Detection findings store", missing(srcs["findings"]), [srcs["findings"]])
    rows = sorted(f["by_detector"], key=lambda r: -r[2])
    top = max(r[2] for r in rows) if rows else 1
    bars = [{"label": f"{det} ({kind})", "value": n / top, "text": f"{n:,}"} for det, kind, n in rows]
    note = (f"{f['n']:,} findings across dev and test runs, as stored (D-079). Bars are relative to the largest "
            "detector; counts are not detection quality (Falco fires on benign activity too: see FP above).")
    return card("Detection findings store", interval_bars(bars, axis=False, val="4.5em"), [srcs["findings"]], note)


def panel_sources(sources: list[dict]) -> str:
    rows = [[f"<code>{E(s['path'])}</code>", E(s["key"]),
             f"<code>{E(s['sha256'])}</code>" if s["sha256"] else f"missing — run <code>{E(s['make'])}</code>"]
            for s in sources]
    return card("Sources", table(["File", "Panel", "sha256"], rows, "sources"), [],
                "Every number on this page is read from these files; none is recomputed.", wide=True)


# ---------------------------------------------------------------- page
STYLE = """
:root{color-scheme:light;--page:#f9f9f7;--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--muted:#898781;--grid:#e1e0d9;
--axis:#c3c2b7;--border:rgba(11,11,11,.10);--series:#2a78d6;--series-muted:#b7d3f6;--good:#0ca30c;--warning:#fab219;
--serious:#ec835a;--critical:#d03b3b;--neutral:#898781;--on-fill:#ffffff;--on-warning:#0b0b0b}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;
--ink:#f0efec;--ink2:#c3c2b7;--muted:#898781;--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);
--series:#3987e5;--series-muted:#184f95}}
:root[data-theme="dark"]{color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--muted:#898781;
--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);--series:#3987e5;--series-muted:#184f95}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
header,main{max-width:1180px;margin:0 auto;padding:0 16px}
header{padding-top:24px;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:baseline;justify-content:space-between}
h1{font-size:22px;margin:0}
.meta{color:var(--ink2);font-size:12px}
button.theme{font:inherit;font-size:12px;color:var(--ink2);background:var(--surface);border:1px solid var(--border);
border-radius:6px;padding:4px 10px;cursor:pointer}
.banner{margin:12px 0 0;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--surface);
color:var(--ink2);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.kpi-label{color:var(--ink2);font-size:13px}
.kpi-value{font-size:48px;font-weight:600;line-height:1.1;font-variant-numeric:tabular-nums}
.kpi-value .of{font-size:22px;color:var(--muted);font-weight:500}
.kpi-sub{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,520px),1fr));gap:16px;margin-bottom:32px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;min-width:0}
.card.wide{grid-column:1/-1}
h2{font-size:16px;margin:0 0 8px}h3{font-size:13px;margin:16px 0 6px;color:var(--ink2);font-weight:600}
.note,.src,.missing{color:var(--ink2);font-size:12px}.src{color:var(--muted);margin:12px 0 0;word-break:break-all}
.missing{border:1px dashed var(--axis);border-radius:8px;padding:10px}
.sha{font-family:ui-monospace,monospace;font-size:11px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.facets{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:8px 24px}
.bars{display:flex;flex-direction:column;gap:6px}
.bar-row{display:grid;grid-template-columns:minmax(90px,34%) 1fr var(--val,9.5em);align-items:center;gap:8px;border-radius:4px;padding:2px}
.bar-row.meter{grid-template-columns:minmax(90px,30%) 1fr 13em}
.axis-row:hover{background:none}
.bar-row:hover,.bar-row:focus{background:var(--grid);outline:none}
.bar-name{font-size:12px;color:var(--ink2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{position:relative;height:14px;border-left:1px solid var(--axis)}
.fill{position:absolute;left:0;top:2px;height:10px;background:var(--series);border-radius:0 4px 4px 0;min-width:2px}
.fill.muted{background:var(--muted)}
.whisker{position:absolute;top:6px;height:2px;background:var(--ink)}
.whisker::before,.whisker::after{content:"";position:absolute;top:-4px;width:2px;height:10px;background:var(--ink)}
.whisker::before{left:0}.whisker::after{right:0}
.tick{position:absolute;top:-2px;width:2px;height:18px;background:var(--ink)}
.bar-val{font-size:12px;font-variant-numeric:tabular-nums;white-space:nowrap}
.want{color:var(--muted)}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;border-top:1px solid var(--grid);padding-top:2px}
.axis span:first-child{transform:translateX(-50%)}.axis span:last-child{transform:translateX(50%)}
code.wrap{word-break:break-all;display:inline-block;min-width:13em}
.tablewrap{overflow-x:auto;scrollbar-color:var(--axis) transparent}
table{border-collapse:collapse;width:100%;font-size:12px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--ink2);font-weight:600}.sub{color:var(--muted);font-weight:400}
table.matrix td,table.matrix th{white-space:nowrap}
table.sources td{word-break:break-all}
details{margin-top:12px}summary{cursor:pointer;color:var(--ink2);font-size:12px}
.badge{display:inline-flex;gap:4px;align-items:center;font-size:11px;font-weight:600;border-radius:999px;padding:1px 8px;
white-space:nowrap;color:var(--on-fill)}
.badge.good{background:var(--good)}.badge.critical{background:var(--critical)}
.badge.warning{background:var(--warning);color:var(--on-warning)}.badge.neutral{background:var(--neutral)}
.inline{font-size:13px}
#tip{position:fixed;pointer-events:none;z-index:9;max-width:320px;background:var(--ink);color:var(--page);font-size:12px;
padding:6px 8px;border-radius:6px;display:none}
.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
@media (max-width:560px){.bar-row{grid-template-columns:1fr var(--val,9.5em)}.bar-row.meter{grid-template-columns:1fr 12em}
.bar-name{grid-column:1/-1}.axis-row .bar-name,.axis-row>span:first-child{display:none}.kpi-value{font-size:40px}}
@media (forced-colors:active){.fill,.badge{border:1px solid CanvasText}}
"""
SCRIPT = """
(function(){var t=document.getElementById('tip');function show(e){var el=e.target.closest('[data-tip]');
if(!el){t.style.display='none';return}t.textContent=el.getAttribute('data-tip');t.style.display='block';
var r=el.getBoundingClientRect(),x=(e.clientX||r.left+r.width/2)+12,y=(e.clientY||r.top)+12;
t.style.left=Math.min(x,window.innerWidth-t.offsetWidth-8)+'px';t.style.top=Math.min(y,window.innerHeight-t.offsetHeight-8)+'px'}
document.addEventListener('mousemove',show);document.addEventListener('focusin',show);
document.addEventListener('mouseleave',function(){t.style.display='none'});
var b=document.getElementById('theme'),root=document.documentElement,modes=['auto','light','dark'];
function apply(m){if(m==='auto')root.removeAttribute('data-theme');else root.setAttribute('data-theme',m);b.textContent='Theme: '+m}
var cur='auto';try{cur=localStorage.getItem('sentinel-theme')||'auto'}catch(e){}apply(cur);
b.addEventListener('click',function(){cur=modes[(modes.indexOf(cur)+1)%3];apply(cur);try{localStorage.setItem('sentinel-theme',cur)}catch(e){}})})();
"""


def render(col: dict) -> str:
    d = col["data"]
    srcs = {s["key"]: s for s in col["sources"]}
    model_srcs = [(s["key"], s) for s in col["sources"] if s["key"].startswith("model:")]
    panels = [panel_e8(d, srcs), panel_lab(d, srcs), panel_sigma(d, srcs), panel_audit(d, srcs),
              panel_agents(d, srcs, model_srcs), panel_findings(d, srcs), panel_sources(col["sources"])]
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">"
            "<meta name=\"referrer\" content=\"no-referrer\"><title>SentinelAI Dashboard</title>"
            f"<style>{STYLE}</style></head><body>"
            "<header><h1>SentinelAI — evaluation dashboard</h1>"
            f"<span class=\"meta\">built from git <code>{E(col['git'])}</code> · offline, local only</span>"
            "<button class=\"theme\" id=\"theme\" type=\"button\">Theme: auto</button></header><main>"
            "<p class=\"banner\">PRIVATE lab data (host runs) — keep local; do not publish or upload. Read-only view of "
            "existing results: no metric is recomputed here. Status labels are the sources' own.</p>"
            + panel_kpis(d) + '<div class="grid">' + "".join(panels) + "</div></main>"
            f"<div id=\"tip\" role=\"tooltip\"></div><script>{SCRIPT}</script></body></html>\n")


def build(out_root: str, dest: str, root: str = HERE) -> str:
    col = collect(out_root, root)
    page = render(col)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    path = os.path.join(dest, "index.html")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, page.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--dest", default=os.path.join("out", "dashboard"))
    a = ap.parse_args(argv)
    path = build(a.out_root, a.dest)
    col = collect(a.out_root)
    miss = [s["key"] for s in col["sources"] if not s["sha256"]]
    print(f"DASHBOARD: {path} · sources {len(col['sources']) - len(miss)}/{len(col['sources'])}"
          + (f" · missing: {', '.join(miss)}" if miss else "") + " · offline, 0600")
    return 0


if __name__ == "__main__":
    sys.exit(main())
