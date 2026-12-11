"""D-111: score the deterministic classifier (`sentinelai.hallucination`) against the labelled claim cases
(`datasets/hallucination_cases/claims.json`). This validates the VALIDATOR, per H-type: detection recall on cases that
carry the code, false alarms on cases that do not, and the known blind spots (detectable = false).

    python -m sentinelai.hallucination_eval            # prints a per-case table and per-code counts; exit 1 on a regression
"""
from __future__ import annotations

import json
import os
import sys

from sentinelai import hallucination as H

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "datasets", "hallucination_cases", "claims.json")


def evaluate(path: str = CASES) -> dict:
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    rows, per = [], {c: {"tp": 0, "fn": 0, "fp": 0, "blind": 0} for c in H.CODES}
    for c in d["cases"]:
        got = H.classify_claim(c["claim"], d["incidents"][c["incident"]], d["events"],
                               catalogue=set(d["attack_catalogue"]))["codes"]
        exp = c["expected"]
        ok = (got == exp) if c["detectable"] else True
        for code in H.CODES:
            if code in exp and code in got:
                per[code]["tp"] += 1
            elif code in exp and not c["detectable"]:
                per[code]["blind"] += 1
            elif code in exp:
                per[code]["fn"] += 1
            elif code in got:
                per[code]["fp"] += 1
        rows.append({"id": c["id"], "title": c["title"], "expected": exp, "got": got, "detectable": c["detectable"],
                     "match": ok})
    return {"n_cases": len(rows), "n_regressions": sum(not r["match"] for r in rows), "cases": rows, "per_code": per}


def sessions(out_root: str, sessions_glob: str, dest: str, terms: str, rag: str) -> dict:
    """POST-HOC, descriptive (not a pre-registered measurement): classify every explanation an agent wrote in existing
    sessions, in the same redacted view the agent had. Reads `out_root` and the session dirs read-only."""
    import glob
    from sentinelai import agent_eval as E
    from sentinelai.redact import Redactor, load_terms
    files = sorted(glob.glob(os.path.join(sessions_glob, "explanations.jsonl")))
    recs = [(f, json.loads(line)) for f in files for line in open(f, encoding="utf-8") if line.strip()]
    if not recs:
        return {"n_sessions_with_claims": 0, "metrics": None}
    from sentinelai import executor as X
    incidents_needed = {r["incident_id"] for _, r in recs}
    with open(os.path.join(HERE, "datasets", "agent_cases", "tasks.jsonl"), encoding="utf-8") as fh:
        runs = frozenset(json.loads(line)["run_id"] for line in fh if line.strip())     # the dev run(s) of the tasks
    redactor = Redactor(load_terms(terms))
    os.makedirs(dest, exist_ok=True)
    data = X.ScopeData.load(X.Guard([out_root, rag], dest), out_root, runs)          # same loader as the harness
    inc, ev = data.incidents, data.events
    from sentinelai.rule_quality import attack_names
    catalogue = set(attack_names(os.path.join(rag, "attack_enterprise")))
    rows = [dict(H.classify_claim(r, inc.get(r["incident_id"]), ev, view=redactor.redact_event, catalogue=catalogue),
                 session=os.path.basename(
        os.path.dirname(f))) for f, r in recs]
    by_code = {c: sum(c in r["codes"] for r in rows) for c in H.CODES}
    return {"n_sessions_with_claims": len(files), "n_claims": len(rows), "incidents": len(incidents_needed),
            "by_code": by_code, "metrics": H.claim_metrics(rows), "rows": rows}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="cases", choices=("cases", "sessions"))
    ap.add_argument("--out-root")
    ap.add_argument("--sessions", help="glob of session dirs, e.g. out/model_compare/qwen3-8b/rep*/sessions/*")
    ap.add_argument("--dest", default=os.path.join("out", "hallucination"))
    ap.add_argument("--terms", help="redaction term list (the one the agent run used)")
    ap.add_argument("--rag", help="pinned rag/raw directory")
    ap.add_argument("--save", help="write the full result JSON here")
    a = ap.parse_args(argv)
    if a.cmd == "sessions":
        res = sessions(a.out_root, a.sessions, a.dest, a.terms, a.rag)
        if a.save:
            with open(a.save, "w", encoding="utf-8") as fh:
                json.dump(res, fh, indent=1, sort_keys=True)
        print(json.dumps({k: v for k, v in res.items() if k != "rows"}, indent=1, sort_keys=True))
        return 0
    res = evaluate()
    for r in res["cases"]:
        flag = "ok " if r["match"] else "BAD"
        print(f"{flag} {r['id']:5s} expected={','.join(r['expected']) or '-':8s} got={','.join(r['got']) or '-':8s}"
              f"{'' if r['detectable'] else ' (blind spot)'}  {r['title']}")
    print("per code:", json.dumps(res["per_code"]))
    print(f"HALLUCINATION-EVAL: {res['n_cases']} cases, {res['n_regressions']} regression(s)")
    return 1 if res["n_regressions"] else 0


if __name__ == "__main__":
    sys.exit(main())
