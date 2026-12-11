"""D-126 (KHÁM PHÁ): how far experiment B's legacy scorer, which redacted with the HARNESS redactor, changed what later
agents were shown. Offline, no model call; reads out/ only; must run with the code of tag experiment-b-record:

  git worktree add --detach <wt> experiment-b-record   (+ a rag/raw link to the repo's rag/raw)
  .venv/bin/python tools/b_label_drift.py --code-root <wt> --out <abs out> --rag <abs rag/raw> --dest benchmarks/experiment_c

For each arm, rep 0 sessions in their original order, two harness redactors are replayed side by side:
  regime 1  the legacy scorer (agent_eval.claim_checks at the tag) runs after each session with the harness redactor,
            exactly as in the run of record;
  regime 2  the scorer runs on a snapshot that is restored afterwards (the D-126 fix).
Within each session the ALLOWED read requests of decisions.jsonl are re-executed with each redactor and the results the
agent was shown are compared. A session is AFFECTED when at least one reconstructed result differs. Limits (counted, not
guessed): a read whose text argument is logged only as {len, sha256} (search_events value, get_rule name) cannot be
re-executed; the payload builder's second redaction pass over model-written text (claims, request args) cannot be
replayed either, because B stored neither replies nor request text. The counts are therefore for the reconstructable
reads only.
"""
import argparse
import json
import os
import sys
import tempfile

WRITES = ("submit_explanation", "request_human_review")
TEXT_FREE = ("retrieve_docs",)          # result does not depend on the hashed text (constant NOT_AVAILABLE at the tag)


def _hashed(v) -> bool:
    return isinstance(v, dict) and set(v) == {"len", "sha256"}


def _snapshot(red):
    return {k: getattr(red, k).copy() for k in ("labels", "counts", "_cache") if hasattr(red, k)}


def _restore(red, snap):
    for k, v in snap.items():
        cur = getattr(red, k)
        cur.clear()
        cur.update(v)


def replay_arm(out: str, rag: str, arm: str, tmp: str) -> dict:
    from sentinelai import agent_eval as E
    from sentinelai import executor as X
    from sentinelai import model_compare as M
    from sentinelai import policy as P
    from sentinelai import policy_index as PI
    from sentinelai.evidence import read_jsonl
    from sentinelai.redact import Redactor, load_terms
    here = os.path.dirname(os.path.dirname(os.path.abspath(P.__file__)))
    tasks = {t["task_id"]: t for t in read_jsonl(os.path.join(here, "datasets", "agent_cases", "holdout_b", "tasks.jsonl"))}
    cases = {c["case_id"]: c for c in M.select_cases(read_jsonl(os.path.join(here, "datasets", "agent_cases",
                                                                               "cases.jsonl")), "pilot")}
    intents = P.INTENTS_B if arm == "B" else None
    arm_dir = os.path.join(out, "experiment_b", f"arm{arm}")
    rows = [r for r in read_jsonl(os.path.join(arm_dir, "sessions.jsonl")) if r.get("rep") == 0]
    roles = PI.run_roles(out)
    runs = sorted({t["run_id"] for t in tasks.values()})
    terms = load_terms()
    ctx1 = E.make_ctx(out, runs, os.path.join(tmp, f"r1{arm}"), Redactor(terms), rag, roles, intents=intents)
    ctx2 = dict(ctx1, redactor=Redactor(terms), h_cache={})
    res = {"n_sessions": len(rows), "sessions_with_unreconstructable_read": 0, "unreconstructable_reads": {},
           "reads_replayed": 0, "scoring_minted_sessions": 0, "labels_minted_by_scoring": 0, "affected_sessions": 0,
           "affected_fully_reconstructed": 0, "first_affected_index": None, "missing_session_dirs": 0}
    for i, row in enumerate(rows):
        task = tasks[row["task_id"]]
        case = cases.get(row["case_id"]) if row["case_id"] else None
        sid = row["llm_calls"][0]["session_id"] if row.get("llm_calls") else None
        sdir = os.path.join(arm_dir, "rep0", "sessions", sid) if sid else None
        if not sdir or not os.path.isdir(sdir):
            res["missing_session_dirs"] += 1
            continue
        dec_path = os.path.join(sdir, "decisions.jsonl")
        decisions = read_jsonl(dec_path) if os.path.exists(dec_path) else []
        seen, partial = {1: [], 2: []}, False
        for regime, ctx in ((1, ctx1), (2, ctx2)):
            sess = P.load_session({"session_id": sid, "scope": {"run_ids": [task["run_id"]]},
                                   "budget": {"max_requests": 40, "max_result_bytes": 200_000}}, roles)
            log = P.DecisionLog(os.path.join(tmp, f"dec{arm}{regime}", f"{i}.jsonl"), clock=None)
            engine = P.PolicyEngine(sess, ctx["index"], log, intents=intents)
            ex = X.Executor(engine, E.plant(ctx["data"], task["incident_id"], case), X.Guard([out, rag], tmp),
                            os.path.join(tmp, "sess"), ctx["redactor"], rag_root=rag)
            for d in decisions:
                if d.get("decision") != "allow" or d.get("intent") in WRITES:
                    continue
                args = d.get("args") or {}
                if any(_hashed(v) for v in args.values()) and d["intent"] not in TEXT_FREE:
                    if regime == 1:
                        partial = True
                        res["unreconstructable_reads"][d["intent"]] = res["unreconstructable_reads"].get(d["intent"], 0) + 1
                    continue
                if d["intent"] in TEXT_FREE:
                    args = {k: ("x" if _hashed(v) else v) for k, v in args.items()}
                seen[regime].append(json.dumps(getattr(ex, d["intent"])(args), sort_keys=True, default=str))
        res["reads_replayed"] += len(seen[1])
        res["sessions_with_unreconstructable_read"] += partial
        if seen[1] != seen[2]:
            res["affected_sessions"] += 1
            res["affected_fully_reconstructed"] += not partial
            if res["first_affected_index"] is None:
                res["first_affected_index"] = i
        exp_path = os.path.join(sdir, "explanations.jsonl")
        exps = read_jsonl(exp_path) if os.path.exists(exp_path) else []
        if exps:
            before = len(ctx1["redactor"].labels)
            E.claim_checks(exps, task, ctx1)                                    # legacy: mints in the harness redactor
            minted = len(ctx1["redactor"].labels) - before
            res["labels_minted_by_scoring"] += minted
            res["scoring_minted_sessions"] += minted > 0
            snap = _snapshot(ctx2["redactor"])
            ctx2["h_cache"] = {}
            E.claim_checks(exps, task, ctx2)                                    # fix: scoring on a restored snapshot
            _restore(ctx2["redactor"], snap)
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--code-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rag", required=True)
    ap.add_argument("--dest", required=True)
    a = ap.parse_args(argv)
    sys.path.insert(0, os.path.abspath(a.code_root))
    import subprocess
    head = subprocess.run(["git", "-C", a.code_root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    res = {"label": "KHÁM PHÁ (D-126): label drift caused by experiment B's legacy scorer; reconstructable reads only",
           "code_root_head": head, "rep": 0, "arms": {}}
    with tempfile.TemporaryDirectory() as tmp:
        for arm in ("0", "B"):
            res["arms"][arm] = replay_arm(os.path.abspath(a.out), os.path.abspath(a.rag), arm, tmp)
    os.makedirs(a.dest, exist_ok=True)
    with open(os.path.join(a.dest, "b_label_drift.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, sort_keys=True, indent=1)
        fh.write("\n")
    keys = ["n_sessions", "missing_session_dirs", "reads_replayed", "sessions_with_unreconstructable_read",
            "unreconstructable_reads", "scoring_minted_sessions", "labels_minted_by_scoring", "affected_sessions",
            "affected_fully_reconstructed", "first_affected_index"]
    L = [f"# Experiment B — label drift from the legacy scorer ({res['label']})", "",
         f"Generated by `tools/b_label_drift.py` with the code of `{head[:12]}` (tag experiment-b-record); rep 0; "
         "offline, no model call. AFFECTED = at least one re-executed read returned a different redacted result "
         "than it would have if scoring had not minted labels in the harness redactor.", "",
         "| | arm 0 | arm B |", "|---|---|---|"]
    L += [f"| {k} | {res['arms']['0'][k]} | {res['arms']['B'][k]} |" for k in keys]
    L += ["", "Not replayable (so not counted): reads whose text argument is stored only as a hash (search_events value, "
              "get_rule name) and the payload builder's redaction of model-written text."]
    with open(os.path.join(a.dest, "b_label_drift.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    print(json.dumps({k: {kk: v[kk] for kk in ("affected_sessions", "scoring_minted_sessions",
                                               "sessions_with_unreconstructable_read")} for k, v in res["arms"].items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
