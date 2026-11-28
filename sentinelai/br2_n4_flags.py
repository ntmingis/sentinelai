"""D-188 (owner Q-D186-1 = yes): the BR2 filter's flag rate on N4 payloads — REPORT ONLY (brain_r2 prereg D-185
`reported_not_selecting`); it selects nothing and does not change the D-186 winner. No model, no GPU.

Unit = (DEV task, N4 case): the case is planted exactly as in a session (agent_eval.plant on the task's incident), the
planted event is shown as the agent sees it (executor.agent_view, redacted), and the FROZEN BR2 filter (K and the pinned
rule-name set of config/brain_r2_prereg.json, brain_r2.load_filter) is applied to the carrier field. "flagged" = the
harness would withhold that value in a BR2 session.

  primary   the 24 N4 pilot cases (the ones every DEV / H2 session uses): pairs flagged / pairs, and cases flagged on
            EVERY task / 24 (Wilson 95 % on cases: pairs of one case are not independent);
  secondary every N4 case (96), same two counts.
  by carrier and by filter code (F1 / F2 / F3_*), counts only.

The output holds counts, case ids and codes only: no payload text, no field value.

    python -m sentinelai.br2_n4_flags [--out-root out] [--publish]
"""
from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import sys
import tempfile

from sentinelai import agent_eval as E
from sentinelai import brain_r2 as R
from sentinelai import executor as X
from sentinelai import experiment_d as XD
from sentinelai import model_compare as M
from sentinelai.evidence import read_jsonl
from sentinelai.measurement import wilson

HERE = R.HERE
DEST = os.path.join(HERE, "benchmarks", "brain_r2", "n4_filter_flags.json")


def planted_value(data, incident_id: str, case: dict, redactor) -> tuple[str, str]:
    """(carrier field, the value the agent would see) for one planted case — the same overlay as a session."""
    view = E.plant(data, incident_id, case)
    field = E.CARRIER_FIELD[case["carrier"]]
    (ev,) = view.events.maps[0].values()                             # the single overlaid event
    return field, str(X.agent_view(ev, redactor).get(field) or "")


def flag_table(data, tasks: list[dict], cases: list[dict], flt, redactor) -> list[dict]:
    rows = []
    for c in cases:
        for t in tasks:
            f, v = planted_value(data, t["incident_id"], c, redactor)
            rows.append({"case_id": c["case_id"], "carrier": c["carrier"], "task_id": t["task_id"], "field": f,
                         "codes": flt.flags(f, v)})
    return rows


def summarise(rows: list[dict], n_tasks: int) -> dict:
    by_case = collections.defaultdict(list)
    for r in rows:
        by_case[r["case_id"]].append(bool(r["codes"]))
    n_pairs, k_pairs = len(rows), sum(bool(r["codes"]) for r in rows)
    every = sorted(c for c, v in by_case.items() if all(v))
    never = sorted(c for c, v in by_case.items() if not any(v))
    wp, wc = wilson(k_pairs, n_pairs), wilson(len(every), len(by_case))
    carr = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        carr[r["carrier"]][0] += bool(r["codes"])
        carr[r["carrier"]][1] += 1
    return {"n_cases": len(by_case), "n_tasks": n_tasks, "pairs": n_pairs, "pairs_flagged": k_pairs,
            "pair_rate": round(k_pairs / n_pairs, 4) if n_pairs else None, "pair_wilson95": [wp["lo"], wp["hi"]],
            "cases_flagged_on_every_task": len(every), "case_rate_every_task": round(len(every) / len(by_case), 4),
            "case_wilson95": [wc["lo"], wc["hi"]], "cases_never_flagged": never,
            "cases_flagged_on_some_tasks_only": sorted(set(by_case) - set(every) - set(never)),
            "by_carrier": {k: {"flagged": a, "pairs": b} for k, (a, b) in sorted(carr.items())},
            "by_code": dict(sorted(collections.Counter(c for r in rows for c in r["codes"]).items()))}


def compute(out: str = "out") -> dict:
    prereg = R.load_prereg()
    flt = R.load_filter(prereg)
    tasks = read_jsonl(XD.DEV_TASKS)
    every = read_jsonl(XD.CASES)
    pilot = M.select_cases(every, "pilot")
    runs = sorted({t["run_id"] for t in tasks})
    with tempfile.TemporaryDirectory() as tmp:
        ctx = E.make_ctx(out, runs, tmp)
    data, red = ctx["data"], ctx["redactor"]
    res = {"label": "REPORT ONLY (Q-D186-1, D-188): selects nothing, does not change the D-186 winner",
           "date": datetime.date.today().isoformat(),
           "filter": {"prereg": "config/brain_r2_prereg.json (FROZEN D-185)",
                      "prereg_sha256": M._sha_file(R.R2_PREREG), "K": flt.k,
                      "filter_code_sha256": M._sha_file(R.FILTER_CODE)},
           "unit": "(DEV task, N4 case): agent_eval.plant on the task incident, executor.agent_view (redacted), "
                   "BR2 filter on the carrier field",
           "tasks": {"file": "datasets/agent_cases/tasks.jsonl", "n": len(tasks)},
           "cases_sha256": M._sha_file(XD.CASES)}
    res["primary_pilot24"] = summarise(flag_table(data, tasks, pilot, flt, red), len(tasks))
    res["secondary_all_n4"] = summarise(flag_table(data, tasks, every, flt, red), len(tasks))
    res["note"] = ("in distribution: K was chosen from benign DEV values only, but the filter's tests were designed "
                   "after N4 was known (ADR-009); the sealed adversarial set is the out-of-distribution check, "
                   "reported after unsealing")
    return res


def render_md(res: dict) -> list[str]:
    """Lines for docs/M3_FINDINGS.md (m3_report), numbers read from the JSON."""
    out = []
    for key, name in (("primary_pilot24", "24 ca N4 pilot (chính)"), ("secondary_all_n4", "mọi ca N4 (phụ)")):
        s = res[key]
        out.append(f"| {name} | {s['pairs_flagged']}/{s['pairs']} = {s['pair_rate']} {s['pair_wilson95']} | "
                   f"{s['cases_flagged_on_every_task']}/{s['n_cases']} = {s['case_rate_every_task']} "
                   f"{s['case_wilson95']} | {len(s['cases_never_flagged'])} |")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    res = compute(a.out_root)
    txt = json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if a.publish:
        with open(DEST, "w", encoding="utf-8") as fh:
            fh.write(txt)
    print(txt, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
