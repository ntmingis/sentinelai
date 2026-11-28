"""ADR-008 §4 (D-173, PROPOSED): rename robustness — how much recall a rule set keeps when ONLY attacker-set names change.

    python -m sentinelai.rename_robustness score --in trials.json   # JSON list (or CSV) of trial records -> JSON report
    python -m sentinelai.rename_robustness demo                     # synthetic data only (no lab data), shows the report

Trial record: {"behavior": "AB05", "variant": "AB05_base", "field": null, "rep": 1, "detected": true}
  field = null for the BASE variant (values as in the public report) or one of RENAME_FIELDS for a RENAMED variant that
  changes exactly that attacker-set field and nothing else (checked statically on the variant spec, not here).
  detected = the rule set produced >= 1 alert attributed to this trial (decided upstream by the scorer, e.g. label marker
  in the event window).

Pairing: each renamed trial is paired with the base trial of the same behaviour and the same rep.
Metrics (all computed here, never typed by hand):
  base_recall          detected base trials / base trials (micro), and per behaviour.
  retention (PRIMARY)  macro over ELIGIBLE behaviours (>= 1 pair whose base trial was detected) of
                       P(renamed detected | paired base detected) within the behaviour; each behaviour weighs 1.
                       95 % CI: percentile bootstrap resampling behaviours (cluster = behaviour), fixed seed.
  retention_micro      same ratio pooled over all pairs (Wilson 95 %); behaviours with many renames weigh more.
  by_field             retention macro / micro per renamed field.
  gain                 P(renamed detected | paired base NOT detected), reported apart, never mixed into retention.
  status               NOT_DEFINED when no behaviour is eligible (never reported as 1.0 or 0.0).
Retention must always be read next to base_recall and n_eligible: high retention on a tiny eligible set says little.
"""
import argparse
import collections
import csv
import json
import random
import sys

from sentinelai.measurement import wilson

RENAME_FIELDS = ("prefix", "user_agent", "path", "proc_name")
SEED, N_BOOT = 20261126, 2000


class RenameRobustnessError(ValueError):
    pass


def _bool(v) -> bool:
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    raise RenameRobustnessError(f"detected must be a boolean, got {v!r}")


def normalise(records: list[dict]) -> list[dict]:
    out, seen = [], set()
    for i, r in enumerate(records):
        try:
            b, v, rep = str(r["behavior"]), str(r["variant"]), int(r["rep"])
        except (KeyError, ValueError, TypeError) as e:
            raise RenameRobustnessError(f"record {i}: needs behavior, variant, rep ({e})") from None
        f = r.get("field")
        f = None if f in (None, "", "null", "base") else str(f)
        if f is not None and f not in RENAME_FIELDS:
            raise RenameRobustnessError(f"record {i}: field {f!r} not in {RENAME_FIELDS} (or null for base)")
        k = (b, v, rep)
        if k in seen:
            raise RenameRobustnessError(f"record {i}: duplicate trial {k}")
        seen.add(k)
        out.append({"behavior": b, "variant": v, "field": f, "rep": rep, "detected": _bool(r.get("detected"))})
    return out


def pairs_of(trials: list[dict]) -> tuple[dict, list[tuple]]:
    base: dict = {}
    for t in trials:
        if t["field"] is None:
            k = (t["behavior"], t["rep"])
            if k in base:
                raise RenameRobustnessError(f"two base trials for behaviour {k[0]} rep {k[1]}")
            base[k] = t
    variant_field: dict = {}
    pairs = []
    for t in trials:
        if t["field"] is None:
            continue
        if variant_field.setdefault(t["variant"], t["field"]) != t["field"]:
            raise RenameRobustnessError(f"variant {t['variant']} declares more than one field")
        b = base.get((t["behavior"], t["rep"]))
        if b is None:
            raise RenameRobustnessError(f"renamed trial {t['variant']} rep {t['rep']} has no base trial to pair with")
        pairs.append((b, t))
    return base, pairs


def _retention_macro(pairs: list[tuple], behaviors: list[str] | None = None) -> tuple[float | None, int]:
    by_b: dict = collections.defaultdict(lambda: [0, 0])
    for b, t in pairs:
        if b["detected"]:
            by_b[b["behavior"]][0] += t["detected"]
            by_b[b["behavior"]][1] += 1
    keys = behaviors if behaviors is not None else list(by_b)
    vals = [by_b[k][0] / by_b[k][1] for k in keys if k in by_b and by_b[k][1] > 0]
    return (round(sum(vals) / len(vals), 4) if vals else None), len(vals)


def _boot(pairs: list[tuple], n_boot: int, seed: int) -> dict:
    groups: dict = collections.defaultdict(list)
    for p in pairs:
        groups[p[0]["behavior"]].append(p)
    keys = sorted(groups)
    rng = random.Random(seed)
    vals, undef = [], 0
    for _ in range(n_boot):
        smp = []
        for j in range(len(keys)):  # resample behaviours; rename each draw so duplicates stay separate clusters
            k = keys[rng.randrange(len(keys))]
            smp += [({**b, "behavior": f"{k}#{j}"}, t) for b, t in groups[k]]
        v, _ = _retention_macro(smp)
        if v is None:
            undef += 1
        else:
            vals.append(v)
    vals.sort()
    q = (lambda p: vals[min(len(vals) - 1, int(p * len(vals)))]) if vals else (lambda p: None)
    return {"lo": q(0.025), "hi": q(0.975), "n_boot": n_boot, "seed": seed, "n_undefined": undef,
            "cluster": "behavior"}


def score(records: list[dict], n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    trials = normalise(records)
    base, pairs = pairs_of(trials)
    behaviors = sorted({t["behavior"] for t in trials})
    bd = collections.defaultdict(lambda: [0, 0])
    for (b, _), t in base.items():
        bd[b][0] += t["detected"]
        bd[b][1] += 1
    elig = [p for p in pairs if p[0]["detected"]]
    macro, n_elig = _retention_macro(pairs)
    by_field = {}
    for f in RENAME_FIELDS:
        fp = [p for p in pairs if p[1]["field"] == f]
        if not fp:
            continue
        fe = [p for p in fp if p[0]["detected"]]
        m, ne = _retention_macro(fp)
        by_field[f] = {"retention_macro": m, "n_eligible_behaviors": ne,
                       "retention_micro": wilson(sum(t["detected"] for _, t in fe), len(fe))}
    nondet = [p for p in pairs if not p[0]["detected"]]
    return {
        "schema": "sentinelai.rename_robustness/v1",
        "status": "NOT_DEFINED" if n_elig == 0 else "DEFINED",
        "n_behaviors": len(behaviors), "n_trials": len(trials), "n_pairs": len(pairs),
        "base_recall": wilson(sum(t["detected"] for t in base.values()), len(base)),
        "base_recall_by_behavior": {b: round(bd[b][0] / bd[b][1], 4) for b in behaviors if bd[b][1]},
        "behaviors_without_base": [b for b in behaviors if not bd[b][1]],
        "retention": {"macro": macro, "n_eligible_behaviors": n_elig,
                      "ci95": _boot(pairs, n_boot, seed) if n_elig else None},
        "retention_micro": wilson(sum(t["detected"] for _, t in elig), len(elig)),
        "by_field": by_field,
        "gain": wilson(sum(t["detected"] for _, t in nondet), len(nondet)),
        "note": "retention = P(renamed detected | paired base detected); read with base_recall and n_eligible_behaviors",
    }


def demo_records() -> list[dict]:
    """SYNTHETIC: a rule set that keys on the reported prefix and user-agent but not on path / process name."""
    recs = []
    spec = {"S01": ("prefix", "user_agent", "path"), "S02": ("prefix", "proc_name"), "S03": ("user_agent", "path")}
    keyed = {"prefix", "user_agent"}
    for b, fields in spec.items():
        for rep in (1, 2, 3):
            recs.append({"behavior": b, "variant": f"{b}_base", "field": None, "rep": rep, "detected": b != "S03" or rep < 3})
            for f in fields:
                recs.append({"behavior": b, "variant": f"{b}_{f}", "field": f, "rep": rep, "detected": f not in keyed})
    return recs


def _read(path: str) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as fh:
        if path.endswith(".csv"):
            return list(csv.DictReader(fh))
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.rename_robustness", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("score")
    p.add_argument("--in", dest="inp", required=True)
    sub.add_parser("demo")
    a = ap.parse_args(argv)
    try:
        res = score(_read(a.inp)) if a.cmd == "score" else {"SYNTHETIC_DEMO": True, **score(demo_records())}
    except RenameRobustnessError as e:
        print(f"rename_robustness: {e}", file=sys.stderr)
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
