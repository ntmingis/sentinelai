"""D-183 (owner Q-D176-2, D-182): replay validity split for the R4F / R5F prereg (DRAFT, config/falco_r4f_r5f_prereg.json).

ADR-007 §12.4 / §13.2 (3): C1 of §5 is split into
  C1a  every selected live alert has exactly one replayed alert with the same (rule, time) and no replayed alert is extra;
  C1b  the matched pairs agree field by field, EXCEPT the KNOWN deviation `container.start_ts` (F1-bis, D-176: the replay
       value differs by a whole number of seconds, apparently another clock base; not explained) and the `output` text,
       which renders the same fields (it contains start_ts); every other output field is still compared one by one.
Both are computed from falco_replay.compare() (unchanged). §5 C1 itself stays as it is for F1 / F1-bis.
"""
from __future__ import annotations

KNOWN_DEVIATIONS = ("output_fields.container.start_ts", "output")


def c1_split(cmp: dict, known: tuple = KNOWN_DEVIATIONS) -> dict:
    c1 = cmp["C1"]
    n = c1["n_live"]
    a_ok = n > 0 and not c1["missing_in_replay"] and not c1["extra_in_replay"]
    other, known_seen = [], set()
    for d in c1["field_differences"]:
        rest = [f for f in d["fields"] if f not in known]
        known_seen |= {f for f in d["fields"] if f in known}
        if rest:
            other.append({"key": d["key"], "fields": rest})
    b_ok = c1["n_matched"] > 0 and not other
    return {"C1a": {"status": "NOT_TESTED" if n == 0 else ("PASS" if a_ok else "FAIL"), "n_live": n,
                    "n_matched": c1["n_matched"], "missing_in_replay": c1["missing_in_replay"],
                    "extra_in_replay": c1["extra_in_replay"]},
            "C1b": {"status": "NOT_TESTED" if c1["n_matched"] == 0 else ("PASS" if b_ok else "FAIL"),
                    "field_differences": other, "known_deviations_seen": sorted(known_seen),
                    "known_deviations": list(known)}}
