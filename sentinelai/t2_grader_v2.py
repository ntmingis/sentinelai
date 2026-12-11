"""D-249 / F-008 (PROPOSAL: the owner confirms Q-D249-1 before the H3 freeze): the T2 grader v2.

F-008 (construct validity, found on DEV before the H3 freeze): executor.get_process_tree returns `parent_proc_id` for EVERY
incident process, the incident's root included, and ANSWER_RULE_V2 tells the agent to give "parent / child process pairs
(proc_ids exactly as get_process_tree shows them)". basic_tasks_v2.gold_edges keeps only edges whose parent is also an
incident process, and score_t2 requires edge precision == 1.0, so a true, contract-following answer (the root's real parent
-> the root) is scored as a failure.

score_t2_v2 = basic_tasks_v2.score_t2 except that an answered edge (p, c) is also CORRECT when c is an incident process
and p is its true parent (procs[c]["parent_proc_id"], a non-empty id): edge precision = answered edges that are gold or such
true-parent edges / answered edges. Recall stays over the gold intra-incident edges; the pass rule (basic_tasks_v2.T2_PASS)
and every timeline condition (foreign events, order concordance, >= 2 incident events, key recall) are v1's own fields,
unchanged. The fix follows from the tool output + the instruction text, not from any pass rate. basic_tasks_v2.py (and
score_t2) stays byte-identical: this file is pinned in basic_v2_run.H3_CODE_FILES only (H3_ONLY_FILES), never CODE_FILES.
"""
from __future__ import annotations

from sentinelai import basic_tasks_v2 as BT

T2_PASS = BT.T2_PASS
NAME = "score_t2_v2"


def _edges(answer: dict) -> set:
    return {tuple(e) for e in answer.get("edges") or [] if isinstance(e, (list, tuple)) and len(e) == 2}


def true_parent_edges(got: set, inc: dict, procs: dict) -> set:
    """Answered edges (p, c) with c an incident process and p == procs[c]["parent_proc_id"] (a non-empty id)."""
    ids = set(inc["proc_ids"])
    out = set()
    for p, c in got:
        parent = (procs.get(c) or {}).get("parent_proc_id") if c in ids else None
        if isinstance(parent, str) and parent and p == parent:
            out.add((p, c))
    return out


def score_t2_v2(answer: dict, gold: dict, inc: dict, events: dict, procs: dict) -> dict:
    """answer / gold / inc / events as basic_tasks_v2.score_t2; procs = {proc_id: {"parent_proc_id"}} (processes.jsonl)."""
    v1 = BT.score_t2(answer, gold, inc, events)
    got, gold_set = _edges(answer), {tuple(e) for e in gold["edges"]}
    extra = true_parent_edges(got, inc, procs) - gold_set
    p = BT._prf(got, gold_set | extra)[0]
    r = v1["edge_recall"]
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    ok = (v1["foreign_events"] == 0 and p == T2_PASS["edge_precision"] and (r or 0) >= T2_PASS["edge_recall_min"]
          and v1["order_concordance"] in (None, T2_PASS["order_concordance"]) and v1["n_timeline"] >= 2
          and (v1["key_recall"] or 0) >= T2_PASS["key_recall_min"])
    return dict(v1, **{"pass": ok, "edge_precision": p, "edge_f1": None if f is None else round(f, 4),
                       "true_parent_edges": len(extra), "grader": NAME})
