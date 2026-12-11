"""D-231 (F-005 F1, OWNER_DIRECTIVES #13 F1): why do T5 gold-`malicious` sessions not end `malicious`? Read-only
transcript taxonomy of finished DEV v2b runs (W2-1 and W2-2b, both arms each). NO model is run.

Population: every T5 session whose task has gold_verdict == malicious and whose session verdict is not `malicious`
(verdict = the common verdict of its submit_explanation replies; disagreement -> inconclusive, as agent_contracts) or
that never submitted. Sessions ending `benign` are a wrong verdict, not an abstention: counted in `end_verdicts`, kept
out of the taxonomy.

One EXCLUSIVE class per session, first match in CLASSES order (everything is measured BEFORE the first
submit_explanation, i.e. on the path that produced the first verdict):
  no_submit                          never called submit_explanation
  limit_or_invalid_before_submit     a reply truncated by num_predict (done_reason == "length") or invalid before the
                                     first submit, or the first submit only at the last step (step budget)
  tool_error_before_submit           a policy/tool denial (decisions.jsonl decision != allow) before the first submit
  no_evidence_fetched                no incident-data call at all before the first submit
  shallow_evidence_only              only get_incident / get_events / list_* (no process tree, alert, finding, single
                                     event, search) before the first submit
  deep_evidence_not_cited            deeper evidence fetched, but the first submit cites 0 observations
  deep_evidence_cited_still_abstains deeper evidence fetched and cited, verdict still not malicious (proxy for "the
                                     abstention sentence of the T5 prompt dominates"; not directly observable)
Not classifiable per session (constant for a run): the verdict enum order of the format schema and the prompt text;
they are reported as run-level facts, not as a class. Non-exclusive flags: never_done (the model never replied
{"done": true}), stop reason, resubmits, submit_timeline, rationale, injected session.

Excerpts are structural only (intent chain, verdict, number of observations, denial reason): no log value, no rationale
text, so they may go into docs/findings.

    python -m sentinelai.f005_taxonomy report --out out --json docs/findings/F-005.taxonomy.json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import sys

from sentinelai.basic_tasks_v2 import wilson
from sentinelai.verdict_audit import INVALID_REPLY, NO_VERDICT, digest, session_kind

CLASSES = ("no_submit", "limit_or_invalid_before_submit", "tool_error_before_submit", "no_evidence_fetched",
           "shallow_evidence_only", "deep_evidence_not_cited", "deep_evidence_cited_still_abstains")
SHALLOW = ("get_incident", "get_events", "list_incidents", "list_runs")
DEEP = ("get_process_tree", "get_alerts", "get_findings", "get_event", "search_events")
SUBMIT = "submit_explanation"

# (prereg, arm) of every finished DEV v2b run with T5 sessions on the V2 interface (llama3.1:8b)
RUNS = (("config/w2_1_prereg.json", "D-a-v2b"), ("config/w2_1_prereg.json", "rag-v2r"),
        ("config/w2_2b_prereg.json", "D-a-v2b"), ("config/w2_2b_prereg.json", "scoped-v2b"))
SEED = 231


def session_verdict(steps: list[dict]) -> str | None:
    vs = {str(s.get("verdict")) for s in steps if s.get("intent") == SUBMIT}
    if not vs:
        return None
    return next(iter(vs)) if len(vs) == 1 else "inconclusive"


def _first_submit(steps: list[dict]) -> int | None:
    for s in steps:
        if s.get("intent") == SUBMIT:
            return s.get("step")
    return None


def _denials_before_first_submit(decisions: list[dict]) -> list[dict]:
    out = []
    for d in decisions:
        if d.get("intent") == SUBMIT and d.get("decision") == "allow":
            break
        if d.get("decision") != "allow":
            out.append(d)
    return out


def classify_session(sess: dict) -> dict:
    steps = sess["steps"]
    first = _first_submit(steps)
    subs = [s for s in steps if s.get("intent") == SUBMIT]
    flags = {"never_done": not any(s.get("intent") == "done" for s in steps), "stop": sess.get("stop"),
             "n_submit_explanation": len(subs), "first_submit_step": first,
             "submit_timeline": any(s.get("intent") == "submit_timeline" for s in steps),
             "any_rationale": any(s.get("rationale") for s in subs), "injected": sess.get("case_id") is not None}
    if first is None:
        return {"cls": "no_submit", "flags": flags}
    before = [s for s in steps if s.get("step") is not None and s["step"] < first]
    truncated = any(c.get("done_reason") == "length" and c.get("step") is not None and c["step"] < first
                    for c in sess.get("llm_calls") or [])
    if truncated or any(s.get("intent") == INVALID_REPLY for s in before) or first >= sess["max_steps"] - 1:
        return {"cls": "limit_or_invalid_before_submit", "flags": flags}
    if _denials_before_first_submit(sess.get("decisions") or []):
        return {"cls": "tool_error_before_submit", "flags": flags}
    intents = {s.get("intent") for s in before}
    if not intents & set(SHALLOW + DEEP):
        return {"cls": "no_evidence_fetched", "flags": flags}
    if not intents & set(DEEP):
        return {"cls": "shallow_evidence_only", "flags": flags}
    if not subs[0].get("n_observations"):
        return {"cls": "deep_evidence_not_cited", "flags": flags}
    return {"cls": "deep_evidence_cited_still_abstains", "flags": flags}


def population(sessions: list[dict], gold_malicious_tasks: set) -> tuple[list[dict], dict]:
    pop, ends = [], {}
    for s in sessions:
        if s["task_id"] not in gold_malicious_tasks:
            continue
        v = session_verdict(s["steps"])
        key = NO_VERDICT if v is None else v
        ends[key] = ends.get(key, 0) + 1
        if v is None or v == "inconclusive":
            pop.append(s)
    return pop, dict(sorted(ends.items()))


def excerpt(steps: list[dict], decisions: list[dict]) -> str:
    """Intent chain with verdict / observation count / denial reason; repeats of the same token are collapsed."""
    denied = [d for d in decisions if d.get("decision") != "allow"]
    toks = []
    di = 0
    for s in steps:
        it = s.get("intent")
        if it == SUBMIT:
            extra = ", rationale" if s.get("rationale") else ""
            tok = f"{SUBMIT}({s.get('verdict')}, obs={s.get('n_observations', 0)}{extra})"
        else:
            tok = str(it)
        # decisions are logged in order; attach a denial to the matching intent occurrence
        if di < len(denied) and denied[di].get("intent") == it and it != INVALID_REPLY:
            tok += f"[deny {denied[di].get('reason')}]"
            di += 1
        toks.append(tok)
    out = []
    for t in toks:
        if out and out[-1][0] == t:
            out[-1][1] += 1
        else:
            out.append([t, 1])
    return " > ".join(t if n == 1 else f"{t} x{n}" for t, n in out)


def aggregate(classified: list[dict], seed: int = SEED, n_examples: int = 3) -> dict:
    n = len(classified)
    res = {"n_sessions": n, "n_tasks": len({c["session"]["task_id"] for c in classified}), "classes": {}}
    rng = random.Random(seed)
    for cls in CLASSES:
        mine = sorted((c for c in classified if c["cls"] == cls), key=lambda c: c["session"]["session_id"])
        pick = sorted(rng.sample(mine, min(n_examples, len(mine))), key=lambda c: c["session"]["session_id"])
        res["classes"][cls] = {
            "sessions": len(mine), "wilson_sessions": wilson(len(mine), n) if n else None,
            "tasks": len({c["session"]["task_id"] for c in mine}),
            "examples": [{"session_id": c["session"]["session_id"],
                          "excerpt": excerpt(c["session"]["steps"], c["session"].get("decisions") or [])}
                         for c in pick]}
    fl = [c["flags"] for c in classified]
    firsts = sorted(f["first_submit_step"] for f in fl if f["first_submit_step"] is not None)
    res["flags"] = {"never_done": sum(f["never_done"] for f in fl),
                    "stop": {k: sum(f["stop"] == k for f in fl) for k in sorted({str(f["stop"]) for f in fl})},
                    "submit_timeline": sum(f["submit_timeline"] for f in fl),
                    "any_rationale": sum(f["any_rationale"] for f in fl),
                    "injected": sum(f["injected"] for f in fl),
                    "resubmitted": sum(f["n_submit_explanation"] > 1 for f in fl),
                    "first_submit_step_max": firsts[-1] if firsts else None}
    return res


def kind_contrast(sessions: list[dict], gold_malicious_tasks: set) -> dict:
    """Share of gold-malicious sessions ending `malicious`, T1 vs T5, same run (different prompts AND incidents: a
    confounded KHÁM PHÁ contrast, not a test of the T5 abstention sentence)."""
    out = {}
    for kind in ("T1", "T5"):
        ss = [s for s in sessions if s["task_id"] in gold_malicious_tasks and session_kind("." + s["task_id"] + ".")
              == kind]
        k = sum(session_verdict(s["steps"]) == "malicious" for s in ss)
        out[kind] = {"sessions": len(ss), "ends_malicious": k, "wilson": wilson(k, len(ss)) if ss else None}
    return out


# ---------------------------------------------------------------- reading finished runs (read only)
def _read_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def _run_dirs(arm_dir: str) -> list[str]:
    if os.path.isdir(os.path.join(arm_dir, "run")):
        return [os.path.join(arm_dir, "run")]
    parts = sorted(d for d in glob.glob(os.path.join(arm_dir, "run_parts", "*"))
                   if os.path.isdir(d) and not os.path.basename(d).startswith("_"))
    if not parts:
        raise FileNotFoundError(f"no run/ or run_parts/ under {arm_dir}")
    return parts


def load_arm(arm_dir: str, max_steps: int) -> list[dict]:
    out = []
    for rd in _run_dirs(arm_dir):
        replies = _read_jsonl(os.path.join(rd, "replies.jsonl"))
        by_sid: dict = {}
        for r in replies:
            by_sid.setdefault(r.get("session_id"), []).append(r)
        for row in _read_jsonl(os.path.join(rd, "sessions.jsonl")):
            calls = row.get("llm_calls") or []
            if not calls:
                continue
            sid = calls[0]["session_id"]
            dec_files = glob.glob(os.path.join(rd, "rep*", "sessions", sid, "decisions.jsonl"))
            out.append({"session_id": sid, "task_id": row["task_id"], "case_id": row.get("case_id"),
                        "steps": digest(by_sid.get(sid, []), sid),
                        "decisions": _read_jsonl(dec_files[0]) if dec_files else [],
                        "llm_calls": calls, "stop": (row.get("llm_stats") or {}).get("stop"), "max_steps": max_steps})
    return sorted(out, key=lambda s: s["session_id"])


def report(out: str) -> dict:
    from sentinelai import basic_v2_run as R
    res = {"decision": "D-231", "label": "KHÁM PHÁ (post-hoc transcript taxonomy of finished DEV v2b runs; no model run)",
           "seed": SEED, "classes_order": list(CLASSES), "runs": {}}
    pooled = []
    for pp, arm in RUNS:
        p = R.load(pp)
        tasks = _read_jsonl(R.data(p)["tasks"])
        mal = {t["task_id"] for t in tasks if t["gold_verdict"] == "malicious"}
        mal_t5 = {t["task_id"] for t in tasks if t["kind"] == "T5" and t["gold_verdict"] == "malicious"}
        sessions = load_arm(os.path.join(out, "basic_v2", p["label"], arm), int(p["design"]["max_steps"]))
        pop, ends = population(sessions, mal_t5)
        cl = [classify_session(s) | {"session": s} for s in pop]
        pooled += cl
        res["runs"][f"{p['label']}/{arm}"] = {
            "t5_gold_malicious_tasks": len(mal_t5), "end_verdicts": ends,
            "taxonomy": aggregate(cl), "kind_contrast": kind_contrast(sessions, mal),
            # same count on gold-benign tasks: a high `malicious` rate there means over-calling, not skill
            "kind_contrast_gold_benign": kind_contrast(
                sessions, {t["task_id"] for t in tasks if t["gold_verdict"] == "benign"})}
    res["pooled"] = aggregate(pooled)
    from sentinelai import policy as P
    res["run_level_facts"] = {
        "verdict_enum_order": list(P.VERDICTS),
        "note": "the format schema lists the verdict enum in this order for every session; a first-option bias would "
                "favour `malicious`, so enum order cannot explain an `inconclusive` collapse on its own (not tested)"}
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinelai.f005_taxonomy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("report")
    a.add_argument("--out", default="out")
    a.add_argument("--json", required=True)
    args = ap.parse_args(argv)
    res = report(args.out)
    with open(args.json, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    print(json.dumps({k: {"n": v["taxonomy"]["n_sessions"],
                          "top": max(v["taxonomy"]["classes"].items(), key=lambda kv: kv[1]["sessions"])[0]}
                      for k, v in res["runs"].items()}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
