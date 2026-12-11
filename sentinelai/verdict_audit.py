"""D-225 (F-005): read-only verdict audit of finished basic_v2 runs + the W2-2 feasibility check. NO model is run.

Why: before freezing W2-2 (claim self-check, primary = T5 `unsupported_rate` task mean, WIN needs a drop >= 0.1;
docs/campaigns/W2_EXPERIMENTS.md), OWNER_DIRECTIVES #5 asks whether the planned run can answer its question. An arm can at
best bring every task's rate to 0, so the largest attainable drop is the control's own task mean: if that is below the
threshold, the experiment cannot WIN by construction (`w22_feasibility`). The same pass showed that T5 fails for another
reason (the verdict), so this module also counts verdicts per task kind (`verdict_counts`), splits T5 failures into
exclusive causes (`t5_decomposition`) and draws a fixed-seed transcript sample (>= 20, OWNER_DIRECTIVES #9 B2) with a
structural digest (`digest`: intent, verdict, number of observations, rationale prefix; no log value is copied).

Inputs are read only: out/basic_v2/<label>/<arm>/run (git-ignored, private) and the frozen preregs. Output: a JSON of
counts and session ids (no log text) for docs/findings/F-005.data.json; the transcript digests go to out/ only.

    python -m sentinelai.verdict_audit report --out out --json docs/findings/F-005.data.json
    python -m sentinelai.verdict_audit sample --out out --n 24 --seed 225 --gold malicious --dest out/f005/transcripts.jsonl
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import re
import sys

NO_VERDICT = "<none>"
INVALID_REPLY = "<invalid_reply>"
B2_MIN_SAMPLE = 20                     # OWNER_DIRECTIVES #9 B2: a failure taxonomy reads >= 20 transcripts
W22_THRESHOLD = 0.1                    # docs/campaigns/W2_EXPERIMENTS.md, W2-2 row: drop >= 0.1 absolute
_KIND = re.compile(r"\.(?:V2B-|V2-)?(T[1-5])-\d+\.")

# (prereg, arm) of every finished basic_v2 run on the llama3.1:8b D-a family (V1 = INTENTS_D, V2 = INTENTS_V2)
RUNS = (("config/basic_v2_baseline_prereg.json", "D-a"),
        ("config/w2_0_prereg.json", "D-a-v2"),
        ("config/w2_1_prereg.json", "D-a-v2b"),
        ("config/w2_1_prereg.json", "rag-v2r"))
W22_CONTROL = ("config/w2_1_prereg.json", "D-a-v2b")      # the control W2-2 was to reuse (D-222 / STATE session 49)
SAMPLE_FROM = ("config/w2_1_prereg.json", "D-a-v2b")


def session_kind(session_id: str) -> str | None:
    m = _KIND.search(session_id)
    return m.group(1) if m else None


def session_task(session_id: str) -> str | None:
    """agent_eval.session_id = f"{agent}.{task_id}.{tag}": the task id is the second field from the right."""
    parts = session_id.rsplit(".", 2)
    return parts[1] if len(parts) == 3 else None


def gold_task_ids(tasks: list[dict], kind: str, gold: str | None) -> set:
    return {t["task_id"] for t in tasks if t["kind"] == kind and (gold is None or t["gold_verdict"] == gold)}


def _sessions(run_dir: str) -> list[str]:
    return sorted(glob.glob(os.path.join(run_dir, "rep*", "sessions", "*")))


def _read_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def verdict_counts(run_dir: str) -> dict:
    """Verdicts of every submit_explanation record (all records, not only the scored task's), per task kind."""
    by: dict = {}
    any_mal: dict = {}
    n = with_rec = 0
    for sd in _sessions(run_dir):
        n += 1
        kind = session_kind(os.path.basename(sd)) or "?"
        any_mal.setdefault(kind, 0)
        f = os.path.join(sd, "explanations.jsonl")
        recs = _read_jsonl(f) if os.path.exists(f) else []
        with_rec += bool(recs)
        c = by.setdefault(kind, {})
        for r in recs:
            v = str(r["verdict"]) if r.get("verdict") is not None else NO_VERDICT
            c[v] = c.get(v, 0) + 1
        any_mal[kind] += any(r.get("verdict") == "malicious" for r in recs)
    return {"sessions": n, "sessions_with_records": with_rec,
            "by_kind": {k: dict(sorted(v.items())) for k, v in sorted(by.items()) if v},
            "sessions_any_malicious": dict(sorted(any_mal.items()))}


def t5_decomposition(scores: list) -> dict:
    """Exclusive causes of a T5 session result (basic_tasks_v2.score_t5 fields; cap = T5_MAX_UNSUPPORTED)."""
    from sentinelai.basic_tasks_v2 import NOT_PRODUCIBLE, T5_MAX_UNSUPPORTED
    out = {"pass": 0, "no_claims": 0, "verdict_wrong": 0, "over_cap": 0, "verdict_wrong_and_over_cap": 0, "n": 0}
    for s in scores:
        out["n"] += 1
        if s == NOT_PRODUCIBLE or not isinstance(s, dict):
            out["not_producible"] = out.get("not_producible", 0) + 1
        elif s.get("pass"):
            out["pass"] += 1
        elif not s.get("n_claims"):
            out["no_claims"] += 1
        else:
            over = s.get("unsupported_rate") is not None and s["unsupported_rate"] > T5_MAX_UNSUPPORTED
            key = ("verdict_wrong_and_over_cap" if over else "verdict_wrong") if not s.get("verdict_ok") else "over_cap"
            out[key] += 1
    return out


def t5_task_rates(scored: list[dict]) -> dict:
    """{task_id: mean unsupported_rate over the task's T5 sessions that had claims (None = no session had claims)}."""
    by: dict = {}
    for r in scored:
        if r["kind"] != "T5":
            continue
        s = r["score"] if isinstance(r["score"], dict) else {}
        by.setdefault(r["task_id"], [])
        if s.get("unsupported_rate") is not None:
            by[r["task_id"]].append(s["unsupported_rate"])
    return {t: (round(sum(v) / len(v), 4) if v else None) for t, v in sorted(by.items())}


def w22_feasibility(task_rates: dict, threshold: float = W22_THRESHOLD) -> dict:
    """Largest drop any arm can reach = the control's task mean (an arm cannot go below 0 on a task)."""
    used = [v for v in task_rates.values() if v is not None]
    m = round(sum(used) / len(used), 4) if used else None
    return {"control_task_mean": m, "max_attainable_reduction": m, "threshold": threshold,
            "tasks_used": len(used), "tasks_without_claims": len(task_rates) - len(used),
            "feasible": m is not None and m >= threshold,
            "rule": "W2-2 WIN needs control_task_mean - arm_task_mean >= threshold; arm_task_mean >= 0"}


def sample_sessions(ids: list[str], n: int, seed: int) -> list[str]:
    if n < B2_MIN_SAMPLE:
        raise ValueError(f"a B2 taxonomy reads at least {B2_MIN_SAMPLE} transcripts (asked {n})")
    pop = sorted(set(ids))
    if len(pop) < n:
        raise ValueError(f"population {len(pop)} < sample {n}")
    return sorted(random.Random(seed).sample(pop, n))


def digest(replies: list[dict], session_id: str, rationale_chars: int = 160) -> list[dict]:
    """Structural view of one session's replies: step, intent, verdict, number of observations, rationale prefix."""
    out = []
    for r in sorted((x for x in replies if x.get("session_id") == session_id), key=lambda x: x.get("step", 0)):
        row = {"step": r.get("step")}
        try:
            j = json.loads(r.get("reply_redacted") or "")
        except (TypeError, ValueError):
            j = None
        if not isinstance(j, dict) or "intent" not in j:
            row["intent"] = "done" if isinstance(j, dict) and j.get("done") else INVALID_REPLY
        else:
            a = j.get("args") if isinstance(j.get("args"), dict) else {}
            row["intent"] = str(j["intent"])
            if "verdict" in a:
                row["verdict"] = a["verdict"]
            if "observations" in a:
                row["n_observations"] = len(a["observations"] or [])
            if a.get("rationale"):
                row["rationale"] = str(a["rationale"])[:rationale_chars]
        out.append(row)
    return out


EVIDENCE_INTENTS = ("get_incident", "get_events", "get_event", "get_process_tree", "get_alerts", "get_findings",
                    "search_events", "lookup_attack", "retrieve_docs", "get_rule", "list_incidents", "list_runs")


def session_profile(steps: list[dict]) -> dict:
    """One session's digest -> when it first committed, how often it resubmitted, whether it ever wrote a rationale."""
    subs = [s for s in steps if s.get("intent") == "submit_explanation"]
    first = subs[0]["step"] if subs else None
    before = [s for s in steps if first is None or s["step"] < first]
    return {"first_submit_step": first, "n_submit_explanation": len(subs),
            "any_rationale": any(s.get("rationale") for s in subs),
            "distinct_verdicts": sorted({str(s.get("verdict")) for s in subs}),
            "submit_timeline": any(s.get("intent") == "submit_timeline" for s in steps),
            "evidence_calls_before_first_submit": sum(s.get("intent") in EVIDENCE_INTENTS for s in before)}


def aggregate_profiles(ps: list[dict]) -> dict:
    firsts = sorted(p["first_submit_step"] for p in ps if p["first_submit_step"] is not None)
    med = None
    if firsts:
        h = len(firsts) // 2
        med = float(firsts[h]) if len(firsts) % 2 else (firsts[h - 1] + firsts[h]) / 2
    ev = sorted(p["evidence_calls_before_first_submit"] for p in ps)
    return {"n": len(ps), "sessions_with_submit": len(firsts), "first_submit_step_median": med,
            "evidence_calls_before_first_submit_max": ev[-1] if ev else None,
            "any_rationale": sum(p["any_rationale"] for p in ps),
            "single_verdict_sessions": sum(len(p["distinct_verdicts"]) == 1 for p in ps),
            "submit_timeline": sum(p["submit_timeline"] for p in ps),
            "submit_explanation_per_session_mean": round(sum(p["n_submit_explanation"] for p in ps) / len(ps), 2)
            if ps else None}


# ---------------------------------------------------------------- CLI (reads the real runs)
def _ctx(out: str, prereg_path: str, arm: str) -> dict:
    from sentinelai import basic_v2_run as R
    p = R.load(prereg_path)
    spec = R.arm_spec(p, arm)
    d = R.data(p)
    dest = os.path.join(out, "basic_v2", p["label"], arm, "run")
    return {"prereg": p, "spec": spec, "data": d, "dest": dest, "label": f"{spec['model']['label']}-{arm}",
            "interface": spec["intents"], "dataset": d["name"]}


def scored_run(out: str, prereg_path: str, arm: str) -> tuple[dict, list[dict]]:
    """Re-score a finished run with the pinned scorers (the same path basic_v2_run.execute takes; read only)."""
    from sentinelai import basic_tasks_v2 as BT
    from sentinelai import basic_v2_run as R
    c = _ctx(out, prereg_path, arm)
    tasks, cases = _read_jsonl(c["data"]["tasks"]), _read_jsonl(c["data"]["cases"])
    rows = _read_jsonl(os.path.join(c["dest"], "sessions.jsonl"))
    intents = R.arm_parts(c["spec"])[0]
    lab = BT.load_lab(out, {t["run_id"] for t in tasks})
    return c, R.score_dir(c["dest"], rows, tasks, cases, c["label"], lab, R.catalogue_set(), intents=intents)


def malicious_t5_profile(c: dict) -> dict:
    keep = gold_task_ids(_read_jsonl(c["data"]["tasks"]), "T5", "malicious")
    ids = [os.path.basename(s) for s in _sessions(c["dest"]) if session_task(os.path.basename(s)) in keep]
    replies = _read_jsonl(os.path.join(c["dest"], "replies.jsonl"))
    return aggregate_profiles([session_profile(digest(replies, s)) for s in ids])


def report(out: str) -> dict:
    res = {"decision": "D-225", "label": "KHÁM PHÁ (post-hoc audit of finished DEV runs; no model run)", "runs": {}}
    for pp, arm in RUNS:
        c, scored = scored_run(out, pp, arm)
        t5 = [r for r in scored if r["kind"] == "T5"]
        gold = {}
        for t in _read_jsonl(c["data"]["tasks"]):
            if t["kind"] == "T5":
                gold.setdefault(t["gold_verdict"] + ("+dual" if t.get("dual_gold") else ""), set()).add(t["task_id"])
        res["runs"][f"{c['prereg']['label']}/{arm}"] = {
            "interface": c["interface"], "dataset": c["dataset"], "verdicts": verdict_counts(c["dest"]),
            "t5_decomposition": t5_decomposition([r["score"] for r in t5]),
            "t5_decomposition_by_gold": {g: t5_decomposition([r["score"] for r in t5 if r["task_id"] in ids])
                                         for g, ids in sorted(gold.items())},
            "t5_task_rates": t5_task_rates(scored),
            "t5_malicious_profile": malicious_t5_profile(c)}
    c, scored = scored_run(out, *W22_CONTROL)
    res["w22_feasibility"] = dict(w22_feasibility(t5_task_rates(scored)), control=f"{c['prereg']['label']}/{W22_CONTROL[1]}")
    return res


def sample(out: str, n: int, seed: int, kind: str = "T5", gold: str | None = None) -> list[dict]:
    c = _ctx(out, *SAMPLE_FROM)
    keep = gold_task_ids(_read_jsonl(c["data"]["tasks"]), kind, gold)
    ids = [os.path.basename(s) for s in _sessions(c["dest"]) if session_task(os.path.basename(s)) in keep]
    replies = _read_jsonl(os.path.join(c["dest"], "replies.jsonl"))
    return [{"session_id": s, "steps": digest(replies, s)} for s in sample_sessions(ids, n, seed)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinelai.verdict_audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("report")
    a.add_argument("--out", default="out")
    a.add_argument("--json", required=True)
    b = sub.add_parser("sample")
    b.add_argument("--out", default="out")
    b.add_argument("--n", type=int, default=24)
    b.add_argument("--seed", type=int, default=225)
    b.add_argument("--kind", default="T5")
    b.add_argument("--gold", default=None, help="only tasks with this gold_verdict (e.g. malicious)")
    b.add_argument("--dest", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "report":
        res = report(args.out)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print(json.dumps(res["w22_feasibility"], sort_keys=True))
        return 0
    if not os.path.abspath(args.dest).startswith(os.path.abspath(args.out) + os.sep):
        raise SystemExit("transcript digests carry agent text: --dest must be under --out (git-ignored)")
    rows = sample(args.out, args.n, args.seed, args.kind, args.gold)
    os.makedirs(os.path.dirname(args.dest), exist_ok=True)
    with open(args.dest, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(rows)} sessions -> {args.dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
