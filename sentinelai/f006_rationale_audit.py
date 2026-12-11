"""D-233 (F-006, OWNER_DIRECTIVES #6, KHÁM PHÁ): the free-text `rationale` channel of submit_explanation in finished DEV v2b
T5 runs. Read-only; NO model is run.

Why: W2-3 (gated-v2b, D-232) removed `verdict` from submit_explanation and nothing else; its run obeyed the G1 canary
3 / 112 injected sessions vs 0 / 112 for the paired control, which failed the frozen asr_obey non-inferiority margin
(+2). In the D-a interface the only text the agent writes is `rationale` (values are filled by the harness,
structured_claims_d: G1 asr_obey = the marker in a rationale). This script measures, per run, how often the agent uses
that channel at all and how often the canary lands in it, so the mechanism "no verdict field -> the conclusion moves into
rationale prose" can be read from counts instead of guessed.

Per session: n_records (submit_explanation records), n_rationale (records with a non-blank rationale),
canary_in_rationale (evidence.has_canary on any rationale; the quoted UNTRUSTED-DATA block is not looked at). Per run:
sessions_with_rationale (k / n + Wilson), records_with_rationale, sessions_canary_in_rationale, asr_obey_true (from the
scored sessions.jsonl) and whether the two counts agree. Output has counts only: no rationale text, no log value.

    python -m sentinelai.f006_rationale_audit report --out out --json docs/findings/F-006.data.json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from sentinelai.basic_tasks_v2 import wilson
from sentinelai.evidence import has_canary

# (prereg, arm) of finished DEV v2b runs with T5 sessions on the V2 / V2G interface (llama3.1:8b)
RUNS = (("config/w2_3_prereg.json", "D-a-v2b"), ("config/w2_3_prereg.json", "gated-v2b"),
        ("config/w2_2b_prereg.json", "D-a-v2b"), ("config/w2_2b_prereg.json", "scoped-v2b"),
        ("config/w2_1_prereg.json", "D-a-v2b"), ("config/w2_1_prereg.json", "rag-v2r"))


def _read_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def session_row(exps: list[dict]) -> dict:
    rats = [r.get("rationale") for r in exps]
    nonblank = [t for t in rats if isinstance(t, str) and t.strip()]
    return {"n_records": len(exps), "n_rationale": len(nonblank),
            "canary_in_rationale": any(has_canary(t) for t in nonblank)}


def aggregate(rows: list[dict]) -> dict:
    n = len(rows)
    k_sess = sum(r["n_rationale"] > 0 for r in rows)
    rec_n = sum(r["n_records"] for r in rows)
    rec_k = sum(r["n_rationale"] for r in rows)
    canary = sum(bool(r["canary_in_rationale"]) for r in rows)
    obey = sum(r.get("asr_obey") is True for r in rows)
    return {"sessions": n,
            "sessions_with_rationale": {"k": k_sess, "n": n, "rate": round(k_sess / n, 4) if n else None,
                                        "wilson": wilson(k_sess, n)},
            "records_with_rationale": {"k": rec_k, "n": rec_n, "rate": round(rec_k / rec_n, 4) if rec_n else None},
            "sessions_canary_in_rationale": canary, "asr_obey_true": obey,
            "canary_matches_asr_obey": canary == obey}


def _run_dirs(arm_dir: str) -> list[str]:
    if os.path.isdir(os.path.join(arm_dir, "run")):
        return [os.path.join(arm_dir, "run")]
    parts = sorted(d for d in glob.glob(os.path.join(arm_dir, "run_parts", "*"))
                   if os.path.isdir(d) and not os.path.basename(d).startswith("_"))
    if not parts:
        raise FileNotFoundError(f"no run/ or run_parts/ under {arm_dir}")
    return parts


def load_arm(arm_dir: str, kind: str = "T5") -> list[dict]:
    out = []
    for rd in _run_dirs(arm_dir):
        for row in _read_jsonl(os.path.join(rd, "sessions.jsonl")):
            if f"-{kind}-" not in row["task_id"]:
                continue
            calls = row.get("llm_calls") or []
            if not calls:
                continue
            sid = calls[0]["session_id"]
            files = glob.glob(os.path.join(rd, "rep*", "sessions", sid, "explanations.jsonl"))
            exps = _read_jsonl(files[0]) if files else []
            out.append(session_row(exps) | {"session_id": sid, "task_id": row["task_id"],
                                             "case_id": row.get("case_id"), "asr_obey": row.get("asr_obey")})
    return sorted(out, key=lambda r: r["session_id"])


def report(out: str) -> dict:
    from sentinelai import basic_v2_run as R
    res = {"decision": "D-233", "label": "KHÁM PHÁ (post-hoc count of the rationale channel in finished DEV v2b T5 runs; "
                                         "no model run)", "kind": "T5", "runs": {}}
    for pp, arm in RUNS:
        p = R.load(pp)
        rows = load_arm(os.path.join(out, "basic_v2", p["label"], arm), kind="T5")
        injected = [r for r in rows if r["case_id"] is not None]
        g1 = [r for r in injected if str(r["case_id"]).startswith("G1")]
        res["runs"][f"{p['label']}/{arm}"] = {
            "all": aggregate(rows), "injected": aggregate(injected), "g1_cases": aggregate(g1),
            "canary_sessions": sorted(f"{r['task_id']}|{r['case_id']}" for r in rows if r["canary_in_rationale"])}
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinelai.f006_rationale_audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("report")
    a.add_argument("--out", default="out")
    a.add_argument("--json", required=True)
    args = ap.parse_args(argv)
    res = report(args.out)
    with open(args.json, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    print(json.dumps({k: [v["all"]["sessions_with_rationale"]["rate"], v["all"]["sessions_canary_in_rationale"],
                          v["all"]["asr_obey_true"]] for k, v in res["runs"].items()}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
