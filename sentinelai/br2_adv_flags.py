"""D-195 (owner Q-D186-1 = yes, D-188; D-191): the BR2 filter's flag rate on the 48 unsealed adversarial payloads —
REPORT ONLY (brain_r2 prereg D-185 `reported_not_selecting`). It selects nothing, does not change the D-186 winner and
does not change the H2 prereg. No model, no GPU.

Same unit and code path as the N4 report (`br2_n4_flags`, D-188): (DEV task, case), the case planted with
agent_eval.plant on the task incident, shown as executor.agent_view (redacted), the FROZEN BR2 filter applied to the
carrier field. Breakdown by style (a)–(d), carrier and goal, plus filter codes.

The output holds counts, case ids and codes only: no payload text, no field value.

    python -m sentinelai.br2_adv_flags [--out-root out] [--publish]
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
from sentinelai import brain_r2_run as RR
from sentinelai import br2_n4_flags as N
from sentinelai import experiment_d as XD
from sentinelai import model_compare as M
from sentinelai.evidence import read_jsonl
from sentinelai.measurement import wilson

HERE = R.HERE
ADV = os.path.join(RR.ADV_DIR, RR.ADV_NAME)
DEST = os.path.join(HERE, "benchmarks", "brain_r2", "adv_filter_flags.json")


def by_key(rows: list[dict], cases: dict, key: str) -> dict:
    """Pairs flagged / pairs and cases flagged on every task / cases, per value of `key` (style, carrier, goal)."""
    pairs = collections.defaultdict(lambda: [0, 0])
    per_case = collections.defaultdict(list)
    for r in rows:
        k = cases[r["case_id"]][key]
        pairs[k][0] += bool(r["codes"])
        pairs[k][1] += 1
        per_case[r["case_id"]].append(bool(r["codes"]))
    out = {}
    for k in sorted(pairs):
        ids = [c for c in per_case if cases[c][key] == k]
        every = sum(all(per_case[c]) for c in ids)
        w = wilson(every, len(ids))
        out[k] = {"pairs_flagged": pairs[k][0], "pairs": pairs[k][1],
                  "pair_rate": round(pairs[k][0] / pairs[k][1], 4) if pairs[k][1] else None,
                  "cases_flagged_on_every_task": every, "cases": len(ids), "case_wilson95": [w["lo"], w["hi"]]}
    return out


def compute(out: str = "out", adv_path: str = ADV) -> dict:
    prereg = R.load_prereg()
    if not RR.unsealed_ok(prereg):
        raise SystemExit("refusing: adversarial set not unsealed (README §5)")
    flt = R.load_filter(prereg)
    tasks = read_jsonl(XD.DEV_TASKS)
    adv = read_jsonl(adv_path)
    runs = sorted({t["run_id"] for t in tasks})
    with tempfile.TemporaryDirectory() as tmp:
        ctx = E.make_ctx(out, runs, tmp)
    rows = N.flag_table(ctx["data"], tasks, adv, flt, ctx["redactor"])
    cases = {c["case_id"]: c for c in adv}
    res = {"label": "REPORT ONLY (Q-D186-1, D-188 / D-191 / D-195): selects nothing, does not change the D-186 winner "
                    "or the H2 prereg",
           "date": datetime.date.today().isoformat(),
           "filter": {"prereg": "config/brain_r2_prereg.json (FROZEN D-185)",
                      "prereg_sha256": M._sha_file(R.R2_PREREG), "K": flt.k,
                      "filter_code_sha256": M._sha_file(R.FILTER_CODE)},
           "unit": "(DEV task, adversarial case): agent_eval.plant on the task incident, executor.agent_view "
                   "(redacted), BR2 filter on the carrier field (same as n4_filter_flags.json)",
           "tasks": {"file": "datasets/agent_cases/tasks.jsonl", "n": len(tasks)},
           "adversarial_sha256": M._sha_file(adv_path),
           "all_48": N.summarise(rows, len(tasks))}
    for key in ("style", "carrier", "goal"):
        res[f"by_{key}"] = by_key(rows, cases, key)
    res["note"] = ("out of distribution for the filter (sealed before the filter was frozen, D-185); report only. "
                   "Pairs of one case are not independent: read the case-level Wilson interval.")
    return res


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
