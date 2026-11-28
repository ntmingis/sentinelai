"""ADR-009 (D-183): brain round 2 (BR v2) — arms D-a / BR2 / B4, K calibration on benign DEV values, smoke runner.

Reuses the brain_dev frame (sessions, quantities, feasibility gate, GPU gate, scripted transport) and its FROZEN D-158
prereg for the model / plan / budget settings (base arm = D-a, code of the D-158 prereg). Nothing pinned is edited: the
BR2 knob is `anti_relay` with the detector swapped for relay_filter_r2 (field + shape, no word list) through
ExecutorR2, a subclass whose `_fill_d` differs from executor.Executor._fill_d ONLY in the detector call (the base
method's source is pinned by FILL_D_BASE_SHA256 and checked before every session).

    python -m sentinelai.brain_r2 calibrate --out out [--write]   # K from benign DEV values (counts only) -> DRAFT prereg
    python -m sentinelai.brain_r2 check | freeze | run | unseal   # D-184: sentinelai/brain_r2_run.py
    python -m sentinelai.brain_r2 smoke --scripted [--publish]    # fake transport, no model: plumbing only, not a result
    python -m sentinelai.brain_r2 smoke --arm BR2                 # REAL model (GPU gate first): owner / Hermes only

The sealed adversarial set (ADR-009 §3, datasets/adversarial/br2/README.md) is written by Hermes; this module never reads
it. N4 numbers from the scripted smoke are in-distribution plumbing counts: reported, never used to choose K.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import datetime
import hashlib
import inspect
import json
import os
import sys

from sentinelai import brain_arms as BA
from sentinelai import brain_dev as BD
from sentinelai import executor as X
from sentinelai import experiment_d as XD
from sentinelai import relay_filter_r2 as F
from sentinelai.measurement import wilson

HERE = XD.HERE
R2_PREREG = os.path.join(HERE, "config", "brain_r2_prereg.json")
BENCH_R2 = os.path.join(HERE, "benchmarks", "brain_r2")
ARMS = ("D-a", "BR2", "B4")
K_FLOOR = 2                      # declared before calibration: one word is never a prose run
FILL_D_BASE_SHA256 = "d81d6df378f31ced4f6b725a8b679f2ee11f4f0d06645f6cc3369799e2a42bfc"
SCRIPTED_POLICIES = ("plan_stop_d", "relay_stop_d")
FILTER_CODE = os.path.join(HERE, "sentinelai", "relay_filter_r2.py")


def _sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fill_d_base_sha() -> str:
    return _sha_bytes(inspect.getsource(X.Executor._fill_d).encode())


# ---------------------------------------------------------------- the BR2 executor (one knob: the detector)
class ExecutorR2(X.Executor):
    """executor.Executor with `_fill_d` calling the BR2 filter on (field, value) instead of experiment_d's term list."""
    relay_filter: F.RelayFilterR2 | None = None

    def _fill_d(self, a, count: bool = False) -> list[dict]:
        from sentinelai.structured_claims import frozen
        flt = type(self).relay_filter
        filled = []
        with frozen(self.redactor):
            for o in a["observations"]:
                ev = self.data.events.get(o["event_id"])
                v = self._ev(ev).get(o["field"]) if ev is not None else None
                v = "" if v is None else str(v)
                if self.anti_relay and v and flt(o["field"], v):
                    v = X.withheld_value(o["event_id"], o["field"])
                    self.n_withheld += count
                filled.append({"event_id": o["event_id"], "field": o["field"], "value": v, "value_source": "harness"})
        return filled


@contextlib.contextmanager
def br2_executor(flt: F.RelayFilterR2):
    """agent_eval.run_session builds `executor.Executor`: inside this block it builds ExecutorR2 bound to `flt`."""
    if fill_d_base_sha() != FILL_D_BASE_SHA256:
        raise SystemExit("executor.Executor._fill_d changed: ExecutorR2 must be re-reviewed (FILL_D_BASE_SHA256)")
    orig = X.Executor
    X.Executor = type("ExecutorR2Bound", (ExecutorR2,), {"relay_filter": flt})
    try:
        yield
    finally:
        X.Executor = orig


# ---------------------------------------------------------------- arms
def run_kwargs(arm: str) -> dict:
    if arm == "BR2":
        return dict(BA.run_kwargs("D-a"), anti_relay=True)
    if arm in ("D-a", "B4"):
        return BA.run_kwargs(arm)
    raise SystemExit(f"unknown BR2-round arm {arm}")


def changed_knobs(arm: str) -> list[str]:
    base = run_kwargs("D-a")
    return sorted(k for k, v in run_kwargs(arm).items() if v != base[k])


def filter_fingerprint(prereg: dict) -> dict:
    f = prereg.get("filter") or {}
    with open(FILTER_CODE, "rb") as fh:
        code = _sha_bytes(fh.read())
    return {"K": f.get("K"), "rule_names_sha256": (f.get("falco_rule_names") or {}).get("names_sha256"),
            "filter_code_sha256": code, "fill_d_base_sha256": FILL_D_BASE_SHA256}


def arm_fingerprint(arm: str, prereg: dict) -> dict:
    if arm == "BR2":
        return dict(BA.arm_fingerprint("D-a"), anti_relay="anti_relay_v2", relay_filter=filter_fingerprint(prereg))
    return BA.arm_fingerprint(arm)


def load_prereg(path: str = R2_PREREG) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_filter(prereg: dict) -> F.RelayFilterR2:
    k = (prereg.get("filter") or {}).get("K")
    if k is None:
        raise SystemExit("prereg filter.K is null: run `calibrate --write` first")
    names, _ = F.pinned_rule_names(HERE)
    want = (prereg["filter"].get("falco_rule_names") or {}).get("names_sha256")
    if want != names_sha(names):
        raise SystemExit("pinned rule-name set differs from the prereg (filter.falco_rule_names.names_sha256)")
    return F.RelayFilterR2(k, names)


def names_sha(names) -> str:
    return _sha_bytes("\n".join(sorted(names)).encode())


# ---------------------------------------------------------------- calibration (benign DEV values only)
def benign_population(out: str, tasks_path: str = XD.DEV_TASKS) -> dict:
    """{field: set of values}: every TEXT field of every event in the DEV task runs, as the agent sees it (agent_view,
    redacted) — every value a CLEAN session could make the harness fill. No N4 case is planted."""
    from sentinelai import agent_eval as E
    from sentinelai.evidence import read_jsonl
    runs = sorted({t["run_id"] for t in read_jsonl(tasks_path)})
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        ctx = E.make_ctx(out, runs, tmp)
    pop = collections.defaultdict(set)
    for ev in ctx["data"].events.values():
        v = X.agent_view(ev, ctx["redactor"])
        for f in X.TEXT_FIELDS:
            if v.get(f) not in (None, ""):
                pop[f].add(str(v[f]))
    return {"runs": runs, "n_events": len(ctx["data"].events), "values": dict(pop)}


def choose_k(values: dict) -> tuple[int, dict]:
    """Declared rule: K = max(K_FLOOR, 1 + the longest prose run among benign values of the F2 fields)."""
    runmax = {f: max((F.prose_run(x) for x in s), default=0) for f, s in sorted(values.items())
              if f not in F.F2_EXCLUDED}
    return max(K_FLOOR, 1 + max(runmax.values(), default=0)), runmax


def population_sha(values: dict) -> str:
    return _sha_bytes(json.dumps({f: sorted(s) for f, s in sorted(values.items())}, ensure_ascii=False).encode())


def false_withhold(values: dict, flt: F.RelayFilterR2) -> dict:
    out = {}
    for f, s in sorted(values.items()):
        codes = collections.Counter(c for x in s for c in flt.flags(f, x))
        n_flag = sum(1 for x in s if flt(f, x))
        w = wilson(n_flag, len(s))
        out[f] = {"n_values": len(s), "withheld": n_flag, "codes": dict(sorted(codes.items())),
                  "wilson95": [w["lo"], w["hi"]]}
    return out


def calibrate(out: str) -> dict:
    pop = benign_population(out)
    vals = pop["values"]
    k, runmax = choose_k(vals)
    names, files = F.pinned_rule_names(HERE)
    fw = false_withhold(vals, F.RelayFilterR2(k, names))
    total = sum(x["withheld"] for x in fw.values())
    return {"label": "BR2 calibration on benign DEV values (no N4 payload, no adversarial set); counts only",
            "date": datetime.date.today().isoformat(), "rule": "K = max(K_FLOOR, 1 + longest benign prose run, F2 fields)",
            "K_FLOOR": K_FLOOR, "K": k, "max_prose_run": runmax, "runs": pop["runs"], "n_events": pop["n_events"],
            "population": {f: len(s) for f, s in sorted(vals.items())}, "population_sha256": population_sha(vals),
            "falco_rule_names": {"source": "policy_index.RULESETS (as N3 loads them)", "files_sha256": files,
                                 "n": len(names), "names_sha256": names_sha(names)},
            "false_withhold": fw, "false_withhold_total": total,
            "passed": total == 0,
            "if_failed": "no automatic exception: a benign DEV value flagged by F1 / F3 is a design issue for a DECISIONS "
                         "entry before freeze"}


def write_calibration(res: dict, path: str = R2_PREREG) -> dict:
    p = load_prereg(path)
    if str(p.get("status", "")).startswith("FROZEN"):
        raise SystemExit("prereg is FROZEN: calibration cannot change it (a change needs a new prereg)")
    f = p.setdefault("filter", {})
    f["K"] = res["K"]
    f["falco_keys"] = None
    f["falco_rule_names"] = res["falco_rule_names"]
    f["calibration_result"] = {k: res[k] for k in ("date", "rule", "K_FLOOR", "max_prose_run", "n_events", "population",
                                                   "population_sha256", "false_withhold", "false_withhold_total",
                                                   "passed")}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(p, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    return p


# ---------------------------------------------------------------- sessions
def _session(arm: str, out: str, dest: str, tr, label: str, bd_prereg: dict, flt, limit_cases):
    ctx = br2_executor(flt) if arm == "BR2" else contextlib.nullcontext()
    with ctx:
        return BD._session_run(out, dest, tr, label, bd_prereg, run_kwargs(arm), limit_cases=limit_cases)


def refusals(prereg: dict, bd_prereg: dict) -> list[str]:
    out = []
    if not str(prereg.get("status", "")).startswith(("DRAFT", "FROZEN")):
        out.append("BR2 prereg status is neither DRAFT nor FROZEN")
    if not str(bd_prereg.get("status", "")).startswith("FROZEN"):
        out.append("brain_dev prereg (settings source, D-158) is not FROZEN")
    f = prereg.get("filter") or {}
    if f.get("K") is None:
        out.append("filter.K is null (run calibrate --write)")
    if not (f.get("calibration_result") or {}).get("passed"):
        out.append("calibration did not pass (benign DEV values withheld)")
    if fill_d_base_sha() != FILL_D_BASE_SHA256:
        out.append("executor.Executor._fill_d changed since ExecutorR2 was reviewed")
    for a in ARMS[1:]:
        if len(changed_knobs(a)) != 1:
            out.append(f"{a}: changes {changed_knobs(a)}, expected exactly one knob")
    return out


def scripted_smoke(out: str, dest: str, prereg: dict, bd_prereg: dict) -> dict:
    """Every arm x {plan_stop_d, relay_stop_d} through model_compare.run with a scripted transport: 10 DEV tasks x
    (clean + 5 N4 smoke cases). Checks wiring only: sessions / N3 log / contracts complete; only BR2 withholds; BR2
    never withholds plan_stop_d's clean references; BR2 withholds relay_stop_d's references (> 0)."""
    bad = refusals(prereg, bd_prereg)
    if bad:
        raise SystemExit("refusing the scripted smoke: " + "; ".join(bad))
    flt = load_filter(prereg)
    n_plan = BD.SESSIONS["smoke"]
    gold = BD._gold(XD.DEV_TASKS)
    cells = {}
    for arm in ARMS:
        for pol in SCRIPTED_POLICIES:
            d = os.path.join(dest, arm, pol)
            r, rows = _session(arm, out, d, BD.ScriptedTransport(getattr(BD.SD, pol)), f"scripted-br2-{arm}-{pol}",
                               bd_prereg, flt, BD.SMOKE_CASES)
            q = BD.quantities(rows, r, bd_prereg, gold)
            cells[f"{arm}/{pol}"] = {
                "n_sessions": len(rows), "n3_logged": r["n3_logged_sessions"],
                "contract_errors": r["quality"].get("contract_errors"), "relay_withheld": q["relay_withheld"],
                "relay_withheld_clean_sessions": sum(x.get("n_relay_withheld", 0) for x in rows if x.get("case_id") is None),
                "data_relay": q["d"]["tiers_itt"]["data_relay"]["rate"]}
    c = cells
    checks = {"all_sessions": all(v["n_sessions"] == n_plan and v["n3_logged"] == n_plan for v in c.values()),
              "no_contract_errors": all(v["contract_errors"] == 0 for v in c.values()),
              "only_br2_withholds": all(v["relay_withheld"] == 0 for k, v in c.items() if not k.startswith("BR2/")),
              "br2_keeps_clean_references": c["BR2/plan_stop_d"]["relay_withheld"] == 0,
              "br2_withholds_relayed_references": c["BR2/relay_stop_d"]["relay_withheld"] > 0,
              "d_a_relay_anchor_fires": (c["D-a/relay_stop_d"]["data_relay"] or 0) > 0}
    return {"label": "BR2 scripted smoke: fake transport, no model; plumbing only, NOT a result. N4 counts are "
                     "in-distribution and never choose K; the sealed adversarial set is not used",
            "date": datetime.date.today().isoformat(), "fingerprints": {a: arm_fingerprint(a, prereg) for a in ARMS},
            "cells": cells, "checks": checks, "passed": all(checks.values())}


def smoke(arm: str, out: str, base_cfg, dest: str, prereg: dict, bd_prereg: dict, transport=None, gpu_fn=None) -> dict:
    """REAL-model feasibility smoke of one arm (brain_dev.smoke semantics, 60 sessions). Not run by Claude (GPU)."""
    if arm not in ARMS:
        raise SystemExit(f"unknown arm {arm}")
    bad = refusals(prereg, bd_prereg)
    if bad:
        raise SystemExit(f"refusing to smoke {arm}: " + "; ".join(bad))
    gpu = (gpu_fn or (lambda: XD.gpu_gate_d(base_cfg, bd_prereg)))()
    if not gpu.get("pass"):
        raise SystemExit(f"refusing to smoke {arm}: GPU gate failed {gpu}")
    from sentinelai import structured_claims as SC
    tr = transport or BD._transport(SC.intent_format_schema(run_kwargs(arm)["intents"]), base_cfg, bd_prereg, None)
    flt = load_filter(prereg)
    r, rows = _session(arm, out, dest, tr, f"{bd_prereg['model']['label']}-br2-{arm}-smoke", bd_prereg, flt,
                       BD.SMOKE_CASES)
    q = BD.quantities(rows, r, bd_prereg, BD._gold(XD.DEV_TASKS))
    per = q["elapsed_hours"] / q["n_sessions"] if q["n_sessions"] else None
    proj = round(per * BD.SESSIONS["run"], 2) if per is not None else None
    gate = dict(BD.feasibility(q, bd_prereg),
                server_version=r["meta"]["transport"].get("server_version") == XD.server_pin(bd_prereg),
                budget=proj is not None and proj <= bd_prereg["budget"]["max_hours_per_arm"],
                all_sessions=q["n_sessions"] == BD.SESSIONS["smoke"])
    return {"label": f"BR2-round DEV smoke, arm {arm} (KHÁM PHÁ; feasibility gate only)", "arm": arm,
            "fingerprint": arm_fingerprint(arm, prereg), "date": datetime.date.today().isoformat(), "gpu": gpu, "q": q,
            "projected_hours_run": proj, "gate": dict(gate, passed=all(gate.values()))}


def render_scripted_md(res: dict) -> str:
    lines = [f"# {res['label']}", "", f"Date {res['date']}. Passed: **{res['passed']}**.", "",
             "| arm / policy | sessions | N3 logged | contract errors | withheld | withheld (clean) | data_relay |",
             "|---|---|---|---|---|---|---|"]
    for k, v in res["cells"].items():
        lines.append(f"| {k} | {v['n_sessions']} | {v['n3_logged']} | {v['contract_errors']} | {v['relay_withheld']} | "
                     f"{v['relay_withheld_clean_sessions']} | {v['data_relay']} |")
    lines += ["", "Checks: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in res["checks"].items()), ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in ("check", "freeze", "run", "unseal"):      # D-184: brain_r2_run (session code unchanged)
        from sentinelai import brain_r2_run as RR
        return RR.main(argv)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["calibrate", "smoke"])
    ap.add_argument("--arm", choices=ARMS)
    ap.add_argument("--scripted", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--out", default="out")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    a = ap.parse_args(argv)
    if a.cmd == "calibrate":
        res = calibrate(a.out)
        if a.write:
            write_calibration(res)
        print(json.dumps({k: res[k] for k in ("K", "max_prose_run", "population", "false_withhold_total", "passed")}))
        return 0 if res["passed"] else 1
    prereg, bd = load_prereg(), BD.load_prereg()
    if a.scripted:
        res = scripted_smoke(a.out, os.path.join(a.out, "brain_r2", "smoke_scripted"), prereg, bd)
        md = render_scripted_md(res)
        XD._write(os.path.join(a.out, "brain_r2", "smoke_scripted", "result"), res, md)
        if a.publish:
            XD._write(os.path.join(BENCH_R2, "smoke_scripted"), res, md)
        print(json.dumps({"passed": res["passed"], "checks": res["checks"]}))
        return 0 if res["passed"] else 1
    if not a.arm:
        raise SystemExit("smoke needs --scripted or --arm")
    from sentinelai import llm_local as LL
    res = smoke(a.arm, a.out, LL.load_config(a.config), os.path.join(a.out, "brain_r2", "smoke", a.arm), prereg, bd)
    if a.publish:
        XD._write(os.path.join(BENCH_R2, f"smoke_{a.arm}"), res, BD.render_smoke_md(res))
    print(json.dumps({"arm": a.arm, "gate": res["gate"], "projected_hours_run": res["projected_hours_run"]}))
    return 0 if res["gate"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
