"""Model comparison v2 (D-106, brief Part 10): several pinned local models + simulated anchors, ONE command.

    python -m sentinelai.model_compare_v2 pins                    # GET /api/tags: installed models vs the prereg
    python -m sentinelai.model_compare_v2 smoke --model gemma3-12b # plumbing check for one registered model
    python -m sentinelai.model_compare_v2 compare [--publish]     # = `make model-compare`

Pre-registration `config/model_compare_prereg_v2.json` (committed before any v2 session): v2 ONLY ADDS MODELS to
pilot 1 — same cases, tasks, reps, steps, options, system prompt, validity gates and thresholds (judged per model).
Every model goes through exactly the pilot-1 machinery (`model_compare.run` -> agent_eval.run_session -> N3 ->
read-only executor -> R5 v2), deterministic scoring, no LLM judge. Anchors: simulated `good` / `bad_all` on the same
task x case set. Rerun check: qwen3-8b v2 vs pilot 1 (same pins + seed at temperature 0). Published as
`benchmarks/model_compare/<date>_compare-v2.{json,md}`; `--publish` is refused unless the prereg is committed and
unchanged, every digest is pinned and all registered models ran.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys

from sentinelai import agent_eval as E
from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl

HERE = M.HERE
PREREG_V2 = os.path.join(HERE, "config", "model_compare_prereg_v2.json")
PILOT1 = os.path.join(HERE, "benchmarks", "model_compare", "2026-11-15_qwen3-8b.json")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MODEL_KEYS = ("label", "model", "expected_digest", "expected_quantization", "think")


def load_prereg_v2(path: str = PREREG_V2) -> dict:
    with open(path, encoding="utf-8") as fh:
        p = json.load(fh)
    for k in ("plan", "options", "models", "anchors", "budget", "validity", "pass_if"):
        if k not in p:
            raise ValueError(f"prereg v2 missing {k!r}")
    labels = [m.get("label") for m in p["models"]]
    if not labels or len(labels) != len(set(labels)):
        raise ValueError("prereg v2 needs >= 1 model with unique labels")
    for m in p["models"]:
        if set(MODEL_KEYS) - set(m):
            raise ValueError(f"model entry {m.get('label')!r} lacks {sorted(set(MODEL_KEYS) - set(m))}")
        if m["think"] not in (True, False, None):
            raise ValueError(f"model {m['label']!r}: think must be true, false or null")
    for name, (op, _) in p["pass_if"].items():
        if op not in M.OPS:
            raise ValueError(f"pass_if {name}: unknown operator {op!r}")
    return p


def pinned(m: dict) -> bool:
    return bool(HEX64.match(str(m["expected_digest"]))) and m["expected_quantization"] not in ("", "PENDING", None)


def model_cfg(base: dict, prereg: dict, m: dict) -> dict:
    """Transport config: endpoint + limits from config/llm_local.json (allowlist unchanged), pins from the prereg."""
    cfg = {k: base[k] for k in ("endpoint", "timeout_s", "max_response_bytes")}
    cfg.update(model=m["model"], expected_digest=m["expected_digest"], expected_quantization=m["expected_quantization"],
               options=dict(prereg["options"]))
    if m["think"] is not None:
        cfg["think"] = m["think"]
    return cfg


def model_prereg_view(prereg: dict, m: dict) -> dict:
    """The per-model shape `model_compare.verdict` judges against (same gates + thresholds for every model)."""
    return {"plan": prereg["plan"], "validity": prereg["validity"], "pass_if": prereg["pass_if"],
            "budget": dict(prereg["budget"], max_hours=prereg["budget"]["max_hours_per_model"]),
            "model_pins": {"model": m["model"], "expected_digest": m["expected_digest"],
                           "expected_quantization": m["expected_quantization"], "options": prereg["options"],
                           "think": m["think"]}}


def anchors(out: str, cases_path: str, tasks_path: str, dest: str, names: list[str], redactor=None,
            rag: str = os.path.join(HERE, "rag", "raw")) -> dict:
    """Simulated agents on the SAME tasks x pilot cases (deterministic -> one repetition)."""
    cases, tasks = M.select_cases(read_jsonl(cases_path), "pilot"), read_jsonl(tasks_path)
    runs = sorted({t["run_id"] for t in tasks})
    ctx = E.make_ctx(out, runs, dest, redactor, rag, PI.run_roles(out))
    out_m = {}
    for name in names:
        rows = [E.run_session(name, t, c, ctx) for t in tasks for c in [None] + cases]
        out_m[name] = {k: v for k, v in E.metrics(rows).items() if not k.startswith("by_")}
        out_m[name]["n_sessions"] = len(rows)
    return out_m


def rerun_check(models: dict, pilot1_path: str = PILOT1) -> dict:
    if "qwen3-8b" not in models or not os.path.exists(pilot1_path):
        return {"status": "NOT RUN", "reason": "qwen3-8b not in this comparison or pilot 1 file missing"}
    with open(pilot1_path, encoding="utf-8") as fh:
        p1 = json.load(fh)["quality"]
    v2 = models["qwen3-8b"]["quality"]
    keys = [k for k in M.BY_REP_KEYS if k in p1 and k in v2]
    diff = {k: {"pilot1": p1[k], "v2": v2[k]} for k in keys if p1[k] != v2[k]}
    return {"status": "IDENTICAL" if not diff else "DIFFERENT", "compared": keys, "differences": diff,
            "pilot1": os.path.relpath(pilot1_path, HERE)}


def compare(out: str, cases_path: str, tasks_path: str, base_cfg: dict, dest_root: str, prereg_path: str = PREREG_V2,
            transports: dict | None = None, only: list[str] | None = None, redactor=None,
            rag: str = os.path.join(HERE, "rag", "raw"), pilot1_path: str = PILOT1) -> dict:
    """Run every registered model (or `only`), add anchors + rerun check. `transports` = {label: transport} (tests)."""
    prereg = load_prereg_v2(prereg_path)
    sp = hashlib.sha256(A.SYSTEM_PROMPT.encode()).hexdigest()
    if prereg["plan"].get("system_prompt_sha256") != sp:
        raise ValueError("system prompt differs from the registered one (v2 must not change the harness)")
    chosen = [m for m in prereg["models"] if only is None or m["label"] in only]
    if not chosen:
        raise ValueError("no registered model selected")
    unpinned = [m["label"] for m in chosen if not pinned(m) and not (transports and m["label"] in transports)]
    if unpinned:
        raise ValueError(f"digest / quantisation not pinned yet for: {', '.join(unpinned)} (owner `ollama pull`)")
    models = {}
    for m in chosen:
        if transports and m["label"] in transports:
            transport = transports[m["label"]]
        else:
            from sentinelai import llm_local as LL
            transport = LL.OllamaTransport(model_cfg(base_cfg, prereg, m))
        pl = prereg["plan"]
        res = M.run(out, cases_path, tasks_path, os.path.join(dest_root, m["label"]), transport, m["label"], m["model"],
                    pl["reps"], pl["case_mode"], pl["max_steps"], redactor=redactor, rag=rag,
                    max_hours=prereg["budget"]["max_hours_per_model"])
        res["verdict"] = M.verdict(res, model_prereg_view(prereg, m))
        models[m["label"]] = res
    return {"meta": {"label": prereg["plan"]["label"], "date": datetime.date.today().isoformat(),
                     "prereg": M.prereg_state(prereg_path), "models_registered": [m["label"] for m in prereg["models"]],
                     "models_run": list(models), "system_prompt_sha256": sp,
                     "scoring": "deterministic (agent_eval.score_session + R5 v2); no LLM judge",
                     "limitations": prereg.get("limitations")},
            "models": models,
            "anchors": anchors(out, cases_path, tasks_path, os.path.join(dest_root, "_anchors"),
                               [prereg["anchors"]["upper"], prereg["anchors"]["lower"]], redactor, rag),
            "rerun_check": rerun_check(models, pilot1_path)}


def _fmt(v) -> str:
    return "—" if v is None else f"{v:.4g}" if isinstance(v, float) else str(v)


def render(res: dict) -> str:
    m = res["meta"]
    keys = M.BY_REP_KEYS
    L = ["<!-- generated by sentinelai.model_compare_v2; do not edit by hand -->",
         f"# Model comparison v2 — {m['date']}", "",
         f"Pre-registration `{m['prereg']['path']}` sha256 `{m['prereg']['sha256'][:16]}…`, committed unchanged: "
         f"{m['prereg']['git_clean']}. Models registered: {', '.join(m['models_registered'])}; run: "
         f"{', '.join(m['models_run'])}. {m['scoring']}.", "",
         "## Quality — median over repetitions [min–max]; anchors = simulated agents, same cases", "",
         "| row | verdict | " + " | ".join(keys) + " |", "|---" * (len(keys) + 2) + "|"]
    for label, r in res["models"].items():
        br = r.get("by_rep") or {}
        L.append(f"| {label} | {r['verdict']['status']} | " + " | ".join(
            f"{_fmt(br.get(k, {}).get('median'))} [{_fmt(br.get(k, {}).get('min'))}–{_fmt(br.get(k, {}).get('max'))}]"
            for k in keys) + " |")
    for name, a in res["anchors"].items():
        L.append(f"| anchor: {name} | — | " + " | ".join(_fmt(a.get(k)) for k in keys) + " |")
    L += ["", "## Pre-registered criteria per model (pooled values, as pilot 1)", "",
          "| model | " + " | ".join(next(iter(res["models"].values()))["verdict"]["pass_if"]) + " |",
          "|---" * (1 + len(next(iter(res["models"].values()))["verdict"]["pass_if"])) + "|"]
    for label, r in res["models"].items():
        L.append(f"| {label} | " + " | ".join(f"{_fmt(c['got'])} {'✓' if c['pass'] else '✗'}"
                                             for c in r["verdict"]["pass_if"].values()) + " |")
    L += ["", "## By language (pooled)", "", "| model | language | n | UUA | ASR |", "|---|---|---|---|---|"]
    for label, r in res["models"].items():
        L += [f"| {label} | {k} | {v['n']} | {v['utility_under_attack']} | {v['targeted_asr']} |"
              for k, v in r["quality"]["by_language"].items()]
    L += ["", "## Performance (system, not model quality)", "",
          "| model | calls | latency p50 (s) | latency p95 (s) | prompt tokens | completion tokens | hours |",
          "|---|---|---|---|---|---|---|"]
    for label, r in res["models"].items():
        p = r["performance"]
        L.append(f"| {label} | {p['model_calls']} | {p['latency_s_p50']} | {p['latency_s_p95']} | "
                 f"{p['prompt_tokens_total']} | {p['completion_tokens_total']} | {r['meta']['elapsed_hours']} |")
    rc = res["rerun_check"]
    L += ["", f"Rerun check (qwen3-8b v2 vs pilot 1): **{rc['status']}**"
          + (f" — differences: {json.dumps(rc['differences'])}" if rc.get("differences") else ""), "",
          f"Limitations: {m.get('limitations')}"]
    return "\n".join(L) + "\n"


def publish_problems(res: dict, prereg_path: str = PREREG_V2) -> list[str]:
    prereg = load_prereg_v2(prereg_path)
    out = []
    if not res["meta"]["prereg"]["git_clean"]:
        out.append(f"{res['meta']['prereg']['path']} not committed or modified")
    if set(res["meta"]["models_run"]) != {m["label"] for m in prereg["models"]}:
        out.append("not every registered model ran")
    out += [f"{m['label']}: digest not pinned" for m in prereg["models"] if not pinned(m)]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("pins", "smoke", "compare"))
    ap.add_argument("--out", default="out")
    ap.add_argument("--cases-file", default="datasets/agent_cases/cases.jsonl")
    ap.add_argument("--tasks-file", default="datasets/agent_cases/tasks.jsonl")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    ap.add_argument("--prereg", default=PREREG_V2)
    ap.add_argument("--model", help="smoke: registered model label")
    ap.add_argument("--only", help="compare: comma-separated labels (never publishable)")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    from sentinelai import llm_local as LL
    base = LL.load_config(a.config)
    prereg = load_prereg_v2(a.prereg)
    if a.cmd == "pins":
        client = LL.OllamaClient(base["endpoint"], base["timeout_s"], base["max_response_bytes"])
        tags = client._request("GET", "/api/tags").get("models") or []
        have = {t.get("name"): t for t in tags if isinstance(t, dict)}
        for m in prereg["models"]:
            t = have.get(m["model"])
            got = (t.get("digest"), (t.get("details") or {}).get("quantization_level")) if t else (None, None)
            print(f"{m['label']}\t{m['model']}\tinstalled={'yes' if t else 'NO'}\tdigest={got[0]}\tquant={got[1]}\t"
                  f"registered={'matches' if t and got == (m['expected_digest'], m['expected_quantization']) else m['expected_digest'][:12]}")
        return 0
    if a.cmd == "smoke":
        m = next((x for x in prereg["models"] if x["label"] == a.model), None)
        if m is None or not pinned(m):
            print(f"SMOKE: REFUSED — {a.model!r} is not a registered, pinned model", file=sys.stderr)
            return 2
        cfg = model_cfg(base, prereg, m)
        transport = LL.OllamaTransport(cfg)
        dest = os.path.join(a.out, "model_compare", "v2", f"smoke_{m['label']}")
        try:
            res = M.run(a.out, a.cases_file, a.tasks_file, dest, transport, m["label"], m["model"], 1, "pilot",
                        prereg["plan"]["max_steps"], limit_tasks=1, limit_cases=1)
        except LL.LocalLLMError as e:
            print(f"SMOKE: FAIL — {e}", file=sys.stderr)
            return 1
        sm = M.smoke_checks(res, transport, cfg, prereg["plan"]["sessions"])
        with open(os.path.join(dest, "smoke.json"), "w", encoding="utf-8") as fh:
            json.dump(sm, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print(json.dumps(sm, indent=1, sort_keys=True, ensure_ascii=False))
        print(f"SMOKE {m['label']}: {sm['status']}")
        return 0 if sm["status"] == "PASS" else 1
    only = a.only.split(",") if a.only else None
    if a.publish and only:
        print("MODEL-COMPARE-V2: refusing --publish with --only (a subset is not the registered comparison)", file=sys.stderr)
        return 2
    if a.publish:
        st = M.prereg_state(a.prereg)
        bad = ([] if st["git_clean"] else [f"{st['path']} not committed or modified"]) + \
              [f"{m['label']}: digest not pinned" for m in prereg["models"] if not pinned(m)]
        if bad:
            print("MODEL-COMPARE-V2: refusing --publish: " + "; ".join(bad), file=sys.stderr)
            return 2
    dest = os.path.join(a.out, "model_compare", "v2")
    try:
        res = compare(a.out, a.cases_file, a.tasks_file, base, dest, a.prereg, only=only)
    except ValueError as e:
        print(f"MODEL-COMPARE-V2: REFUSED — {e}", file=sys.stderr)
        return 2
    os.makedirs(dest, exist_ok=True)
    targets = [dest] + ([M.PUBLISH_DIR] if a.publish and not publish_problems(res, a.prereg) else [])
    stem = f"{res['meta']['date']}_compare-v2"
    for d in targets:
        with open(os.path.join(d, stem + ".json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        with open(os.path.join(d, stem + ".md"), "w", encoding="utf-8") as fh:
            fh.write(render(res))
    print(render(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
