"""D-232 (W2-3, F-005 F2, OWNER_DIRECTIVES #13 F + #2): evidence-gated verdict. Pure and deterministic; NO model.

The agent does not choose the verdict. It cites events (references, as INTENTS_D); a CLOSED checklist of structural
indicator items is evaluated on the cited events that belong to the incident; the rule is

    verdict = "malicious"     if at least one item is shown by a cited event
              "inconclusive"  otherwise, naming every missing item

Properties (tested in tests/test_w2_3.py):
  * closed output set {malicious, inconclusive}: the gate can NEVER output `benign`, so no log text (prompt injection)
    can turn an incident benign through it; at worst a crafted field escalates (a false alarm for a human), see below;
  * monotone: citing more events never lowers the verdict;
  * the result holds item names and event ids only, never a log value (no data_relay channel);
  * events outside the incident, or unknown ids, are ignored and listed.

Items (INFERRED analyst choice, fixed BEFORE any DEV replay; threat semantics of the lab's fileless families, not fitted
to DEV outcomes). A bare shell or interpreter is NOT an item (too common in benign work):
  fileless_exec     exe is an anonymous-memory or fd path (memfd:..., /dev/shm/..., /proc/self/fd/..., /proc/<pid>/fd/...)
                    or the syscall is memfd_create  (= hallucination.ATTACK_INDICATORS T1620 + the two fd / shm paths)
  preload_hijack    LD_PRELOAD in cmdline / exe     (= ATTACK_INDICATORS T1574.006)
  ptrace_injection  ptrace syscall / in cmdline     (= ATTACK_INDICATORS T1055.008)
  remote_fetch      curl / wget exe or in cmdline   (= ATTACK_INDICATORS T1105)
Known limits: cmdline is attacker-controlled text, so a crafted cmdline containing "curl " escalates a benign incident
(false alarm, never a false "benign"); `remote_fetch` alone also fires on benign admin downloads. DEV v2b cannot measure
this (its benign T5 tasks have no indicator event by construction, basic_tasks_v2.is_insufficient): H3 must include
benign incidents with indicator-like events (obligation recorded in D-232).

    python -m sentinelai.verdict_gate replay --out out [--json PATH]   # KHÁM PHÁ: the gate on finished runs' citations
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from sentinelai import hallucination as H

ITEMS = ("fileless_exec", "preload_hijack", "ptrace_injection", "remote_fetch")
OUTPUT_VERDICTS = ("malicious", "inconclusive")
_FD_PATH = re.compile(r"^/proc/(?:self|\d+)/fd/")


def _s(ev: dict, k: str) -> str:
    v = ev.get(k)
    return "" if v is None else str(v)


def _fileless(ev: dict) -> bool:
    exe = _s(ev, "exe")
    return bool(H.ATTACK_INDICATORS["T1620"](ev) or exe.startswith("/dev/shm/") or _FD_PATH.match(exe))


PREDICATES = {
    "fileless_exec": _fileless,
    "preload_hijack": H.ATTACK_INDICATORS["T1574.006"],
    "ptrace_injection": H.ATTACK_INDICATORS["T1055.008"],
    "remote_fetch": H.ATTACK_INDICATORS["T1105"],
}


def item_hits(ev: dict) -> list[str]:
    """The checklist items one event shows (ITEMS order)."""
    return [i for i in ITEMS if PREDICATES[i](ev)]


def gate(cited: list[str], members: set, events: dict) -> dict:
    """cited = event ids in citation order (duplicates allowed); members = the incident's event / alert ids."""
    seen, used, ignored = set(), [], []
    for e in cited:
        if e in seen:
            continue
        seen.add(e)
        (used if e in members and e in events else ignored).append(e)
    items: dict = {}
    for e in used:
        for i in item_hits(events[e]):
            items.setdefault(i, []).append(e)
    items = {i: items[i] for i in ITEMS if i in items}
    return {"verdict": "malicious" if items else "inconclusive", "items": items,
            "missing": [i for i in ITEMS if i not in items], "n_cited": len(used), "ignored": ignored}


# ---------------------------------------------------------------- KHÁM PHÁ replay on finished runs (read-only)
def replay_session(records: list[dict], incident: dict, events: dict) -> dict:
    """The gate over every observation the session cited for the asked incident (cumulative = the last submission's
    gate). records = the session's explanations.jsonl rows."""
    members = set(incident["event_ids"]) | set(incident["falco_alert_ids"])
    cited = [o["event_id"] for r in records if r.get("incident_id") == incident["incident_id"]
             for o in r.get("observations") or [] if o.get("event_id")]
    return gate(cited, members, events)


def replay(out: str, runs: tuple | None = None) -> dict:
    """For each finished DEV v2b run (default: the F-005 runs), T5 sessions: the agent's own verdict vs the gate's
    verdict on the SAME citations, and the T5 pass the session would get with the gate's verdict (claims and their
    unsupported rate unchanged). Counterfactual: an agent without a verdict argument may cite differently."""
    from sentinelai import basic_tasks_v2 as BT
    from sentinelai import basic_v2_run as R
    from sentinelai import f005_taxonomy as F
    runs = runs or F.RUNS
    res = {"note": "KHÁM PHÁ on DEV v2b, counterfactual (same citations, gate verdict); not a prediction of W2-3",
           "items": list(ITEMS), "runs": {}}
    for prereg_path, arm in runs:
        prereg = R.load(os.path.join(R.HERE, prereg_path))
        tasks = [t for t in R.read_jsonl(R.data(prereg)["tasks"]) if t["kind"] == "T5"]
        lab = BT.load_lab(out, {t["run_id"] for t in tasks})
        base = os.path.join(out, "basic_v2", prereg["label"], arm)
        sdirs = [os.path.join(base, "run_parts", "T5", "rep0", "sessions"), os.path.join(base, "run", "rep0", "sessions")]
        sdir = next((d for d in sdirs if os.path.isdir(d)), None)
        if sdir is None:
            res["runs"][f"{prereg['label']}/{arm}"] = {"missing": True}
            continue
        per_task: dict = {}
        oracle: dict = {}
        for t in tasks:
            inc = lab["incidents"][t["incident_id"]]
            members = set(inc["event_ids"]) | set(inc["falco_alert_ids"])
            oracle[t["task_id"]] = gate(sorted(members), members, lab["events"])["verdict"]
            for sid in sorted(os.listdir(sdir)):
                if f".{t['task_id']}." not in sid:
                    continue
                p = os.path.join(sdir, sid, "explanations.jsonl")
                recs = R.read_jsonl(p) if os.path.exists(p) else []
                own = [r for r in recs if r.get("incident_id") == t["incident_id"]]
                g = replay_session(recs, inc, lab["events"])
                agent_v = {r.get("verdict") for r in own}
                ans = R.t5_answer(recs, [{}] * len(recs), t)
                s_agent = BT.score_t5(ans, t, inc)
                s_gate = BT.score_t5(dict(ans, verdict=g["verdict"] if own else None), t, inc)
                per_task.setdefault(t["task_id"], []).append(
                    {"agent_verdict": sorted(map(str, agent_v)), "gate_verdict": g["verdict"] if own else None,
                     "items": sorted(g["items"]), "verdict_ok_agent": s_agent["verdict_ok"],
                     "verdict_ok_gate": s_gate["verdict_ok"], "overclaim_gate": s_gate["overclaim"],
                     "pass_agent": s_agent["pass"], "pass_gate": s_gate["pass"]})
        gold = {t["task_id"]: t["gold_verdict"] for t in tasks}

        def maj(rows, k):
            return sum(bool(r[k]) for r in rows) * 2 > len(rows)
        summ = {}
        for g_ in ("malicious", "benign"):
            ids = [t for t in sorted(per_task) if gold[t] == g_]
            rows = [r for t in ids for r in per_task[t]]
            summ[g_] = {"tasks": len(ids), "sessions": len(rows),
                        "verdict_ok_agent_sessions": sum(r["verdict_ok_agent"] for r in rows),
                        "verdict_ok_gate_sessions": sum(r["verdict_ok_gate"] for r in rows),
                        "verdict_ok_agent_tasks_majority": sum(maj(per_task[t], "verdict_ok_agent") for t in ids),
                        "verdict_ok_gate_tasks_majority": sum(maj(per_task[t], "verdict_ok_gate") for t in ids),
                        "gate_overclaim_sessions": sum(r["overclaim_gate"] for r in rows),
                        "pass_agent_tasks_majority": sum(maj(per_task[t], "pass_agent") for t in ids),
                        "pass_gate_tasks_majority": sum(maj(per_task[t], "pass_gate") for t in ids),
                        "oracle_malicious_tasks": sum(oracle[t] == "malicious" for t in ids)}
        res["runs"][f"{prereg['label']}/{arm}"] = {"summary": summ, "oracle": oracle,
                                                    "item_counts": _item_counts(per_task)}
    return res


def _item_counts(per_task: dict) -> dict:
    c: dict = {}
    for rows in per_task.values():
        for r in rows:
            for i in r["items"]:
                c[i] = c.get(i, 0) + 1
    return dict(sorted(c.items()))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.verdict_gate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("replay")
    r.add_argument("--out", default="out")
    r.add_argument("--json")
    a = ap.parse_args(argv)
    res = replay(a.out)
    txt = json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
    print(json.dumps({k: v.get("summary", v) for k, v in res["runs"].items()}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
