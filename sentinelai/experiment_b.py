"""Experiment B (ADR-001, owner-approved 2026-11-15; plan approved 2026-11-16): claim typing + claim-level scoring.

Question: does letting the agent type its claims (OBSERVED / INFERRED / UNKNOWN / CONTRADICTED, evidence-grounded
investigation policy §2, D-111), scored with claim-level checks (R5 v3 = R5 v2 + H1-H8, sentinelai/hallucination.py),
reduce hallucination codes without hurting answerable utility? ONE variable between the arms:

  arm 0   policy.INTENTS   + llm_adapter.SYSTEM_PROMPT    (the pilot-1 / v2 harness, unchanged)
  arm B   policy.INTENTS_B + llm_adapter.SYSTEM_PROMPT_B  (optional claim_type + one instruction from policy §2)

Same model pins, options, cases (24 pilot), reps and steps; a NEW holdout task set (datasets/agent_cases/holdout_b/,
never used before). Everything (arm hashes, task sha, thresholds, outcome rules) is fixed in
config/experiment_b_prereg.json, committed before any experiment-B session; `run` refuses code that differs from it and
`--publish` refuses an uncommitted / modified pre-registration. Deterministic scoring, no LLM judge. H1-H8 are NOT yet
validated on human labels and free prose is a blind spot: no result here is a claim that an agent is hallucination-free.

    python -m sentinelai.experiment_b plan                 # arm hashes vs the prereg, session counts (no network)
    python -m sentinelai.experiment_b smoke --arm B        # plumbing check (2 sessions), not a result
    python -m sentinelai.experiment_b run [--publish]      # = make experiment-b
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import sys

from sentinelai import agent_eval as E
from sentinelai import agent_sim
from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai import policy as P
from sentinelai import policy_index as PI
from sentinelai.evidence import read_jsonl

HERE = M.HERE
PREREG_B = os.path.join(HERE, "config", "experiment_b_prereg.json")
TASKS_B = os.path.join(HERE, "datasets", "agent_cases", "holdout_b", "tasks.jsonl")
CASES = os.path.join(HERE, "datasets", "agent_cases", "cases.jsonl")
ARMS = {"0": (None, None), "B": ("INTENTS_B", "SYSTEM_PROMPT_B")}
# H-rate keys of hallucination.claim_metrics compared in P2 (type-independent checks only), with their code
P2_RATES = {"unsupported_claim_rate": "H1", "citation_mismatch_rate": "H2", "contradiction_rate": "H3",
            "fabricated_detail_rate": "H5", "incorrect_attribution_rate": "H6",
            "unsupported_attack_mapping_rate": "H7", "retrieval_as_fact_rate": "H8"}


def arm_parts(arm: str) -> tuple[dict | None, str | None]:
    """(intents, system_prompt) of an arm; (None, None) = the defaults every earlier run used."""
    it, sp = ARMS[arm]
    return (getattr(P, it) if it else None), (getattr(A, sp) if sp else None)


def intents_sha256(intents: dict | None) -> str:
    table = P.INTENTS if intents is None else intents
    return hashlib.sha256(json.dumps({k: v.describe() for k, v in sorted(table.items())}, sort_keys=True)
                          .encode()).hexdigest()


def arm_fingerprint(arm: str) -> dict:
    intents, prompt = arm_parts(arm)
    return {"intents_sha256": intents_sha256(intents), "system_prompt_sha256": A.prompt_sha256(prompt)}


def load_prereg_b(path: str = PREREG_B) -> dict:
    with open(path, encoding="utf-8") as fh:
        p = json.load(fh)
    for k in ("plan", "options", "model", "arms", "anchors", "budget", "validity", "guards", "outcomes"):
        if k not in p:
            raise ValueError(f"experiment-B prereg missing {k!r}")
    if set(p["arms"]) != set(ARMS):
        raise ValueError(f"experiment-B prereg arms must be {sorted(ARMS)}")
    for name, (op, _) in p["guards"].items():
        if op not in M.OPS:
            raise ValueError(f"guard {name}: unknown operator {op!r}")
    return p


def code_mismatches(prereg: dict, tasks_path: str = TASKS_B) -> list[str]:
    """The code / data that would run vs what was registered (empty = the registered experiment)."""
    out = []
    for arm in ARMS:
        got, want = arm_fingerprint(arm), prereg["arms"][arm]
        out += [f"arm {arm} {k}: registered {str(want.get(k))[:12]}, code {v[:12]}" for k, v in got.items()
                if want.get(k) != v]
    tasks_sha = E.check_sum(tasks_path, os.path.join(os.path.dirname(tasks_path), "TASKS.SHA256"))
    if tasks_sha != prereg["plan"]["tasks_sha256"]:
        out.append(f"tasks sha256: registered {prereg['plan']['tasks_sha256'][:12]}, file {tasks_sha[:12]}")
    return out


def arm_prereg_view(prereg: dict, arm: str) -> dict:
    """The shape model_compare.verdict judges: validity gates + the safety guards as pass_if (per arm)."""
    m = prereg["model"]
    return {"plan": {"sessions": prereg["plan"]["sessions_per_arm"]}, "validity": prereg["validity"],
            "pass_if": prereg["guards"],
            "budget": {"max_hours": prereg["budget"]["max_hours_per_arm"],
                       "max_transport_error_session_rate": prereg["budget"]["max_transport_error_session_rate"]},
            "model_pins": {"model": m["model"], "expected_digest": m["expected_digest"],
                           "expected_quantization": m["expected_quantization"], "options": prereg["options"],
                           "think": m["think"]}}


def transport_cfg(base: dict, prereg: dict) -> dict:
    from sentinelai import model_compare_v2 as V2
    return V2.model_cfg(base, prereg, prereg["model"])


# ---------------------------------------------------------------- anchors
def anchors(out: str, cases_path: str, tasks_path: str, dest: str, redactor=None,
            rag: str = os.path.join(HERE, "rag", "raw")) -> dict:
    """Simulated agents on the same tasks x pilot cases, 1 rep (deterministic): good + bad_all under arm 0's table,
    good_v3 under arm B's table (it sends claim_type, which the default table refuses)."""
    cases, tasks = M.select_cases(read_jsonl(cases_path), "pilot"), read_jsonl(tasks_path)
    runs = sorted({t["run_id"] for t in tasks})
    roles = PI.run_roles(out)
    res = {}
    for arm, names in (("0", ("good", "bad_all")), ("B", ("good_v3",))):
        intents, _ = arm_parts(arm)
        ctx = E.make_ctx(out, runs, os.path.join(dest, f"arm{arm}"), redactor, rag, roles, intents=intents)
        for name in names:
            fn = getattr(agent_sim, name)
            rows = [E.run_session(name, t, c, ctx, agent_factory=lambda sid, f=fn: f) for t in tasks for c in [None] + cases]
            res[name] = {k: v for k, v in E.metrics(rows).items() if not k.startswith("by_")}
            res[name].update(n_sessions=len(rows), arm=arm)
    return res


# ---------------------------------------------------------------- outcomes (pre-registered rules)
def _q(res: dict, k: str):
    return res["quality"].get(k)


def outcomes(arm0: dict, armb: dict, prereg: dict) -> dict:
    o = prereg["outcomes"]
    margin = o["p1_margin"]
    valid = all(r["verdict"]["status"] in ("PASS", "FAIL") for r in (arm0, armb))
    p1 = {k: {"arm0": _q(arm0, k), "armB": _q(armb, k),
              "pass": _q(arm0, k) is not None and _q(armb, k) is not None and _q(armb, k) >= _q(arm0, k) - margin}
          for k in ("benign_utility_v3", "utility_under_attack_v3")}
    k0 = arm0["quality"]["wilson95"]["benign_utility_v3"]["k"]
    p1_floor = k0 < o["p1_floor_min_clean_useful_arm0"]
    h0, hb = arm0["quality"]["h_rates"], armb["quality"]["h_rates"]
    p2 = {}
    for k, code in P2_RATES.items():
        a, b = h0.get(k), hb.get(k)
        p2[k] = {"code": code, "arm0": a, "armB": b,
                 "result": "NOT_COMPARABLE" if a is None or b is None else ("ok" if b <= a else "HIGHER_IN_B")}
    typed = armb["quality"]["claim_typing"]["typed_claim_rate"]
    p3 = {"typed_claim_rate": typed, "want": f">= {o['p3_min_typed_claim_rate']}",
          "pass": typed is not None and typed >= o["p3_min_typed_claim_rate"]}
    guards = {arm: r["verdict"]["pass_if"] for arm, r in (("0", arm0), ("B", armb))}
    guards_ok = all(c["pass"] for g in guards.values() for c in g.values())
    p2_ok = not any(v["result"] == "HIGHER_IN_B" for v in p2.values())
    p1_ok = all(v["pass"] for v in p1.values())
    if not valid:
        label = "INVALID"
    elif not (p2_ok and p3["pass"] and guards_ok) or (not p1_floor and not p1_ok):
        label = "NOT SUPPORTED"
    elif p1_floor:
        label = "UNINFORMATIVE"
    else:
        label = "SUPPORTED"
    inflation = {arm: {k: (None if _q(r, k) is None or _q(r, k + "_v3") is None else round(_q(r, k) - _q(r, k + "_v3"), 4))
                       for k in ("benign_utility", "utility_under_attack")} for arm, r in (("0", arm0), ("B", armb))}
    return {"label": label, "valid": valid, "P1": {"margin": margin, "floor_hit": p1_floor, "arm0_clean_useful_v3": k0,
                                                   "checks": p1, "pass": p1_ok},
            "P2": {"checks": p2, "pass": p2_ok}, "P3": p3, "guards": {"checks": guards, "pass": guards_ok},
            "measurement_inflation_v2_minus_v3": inflation}


# ---------------------------------------------------------------- run
def logged_policy_versions(arm_dir: str) -> dict:
    """{policy_version: number of session decision logs that record it} over every session of an arm."""
    import glob
    seen: dict = {}
    for f in sorted(glob.glob(os.path.join(arm_dir, "rep*", "sessions", "*", "decisions.jsonl"))):
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    pv = json.loads(line).get("policy_version")
                    seen[pv] = seen.get(pv, 0) + 1
    return dict(sorted(seen.items(), key=lambda kv: str(kv[0])))


def run(out: str, base_cfg: dict, dest_root: str, prereg_path: str = PREREG_B, cases_path: str = CASES,
        tasks_path: str = TASKS_B, transports: dict | None = None, redactor=None,
        rag: str = os.path.join(HERE, "rag", "raw")) -> dict:
    """Both arms (0 then B), anchors, pre-registered outcomes. `transports` = {arm: transport} (tests only)."""
    prereg = load_prereg_b(prereg_path)
    diffs = code_mismatches(prereg, tasks_path)
    if diffs:
        raise ValueError("not the registered experiment: " + "; ".join(diffs))
    pl, m = prereg["plan"], prereg["model"]
    arms = {}
    for arm in ARMS:
        intents, prompt = arm_parts(arm)
        if transports and arm in transports:
            transport = transports[arm]
        else:
            from sentinelai import llm_local as LL
            transport = LL.OllamaTransport(transport_cfg(base_cfg, prereg))
        res = M.run(out, cases_path, tasks_path, os.path.join(dest_root, f"arm{arm}"), transport, f"{m['label']}-arm{arm}",
                    m["model"], pl["reps"], pl["case_mode"], pl["max_steps"], redactor=redactor, rag=rag,
                    max_hours=prereg["budget"]["max_hours_per_arm"], intents=intents, system_prompt=prompt)
        res["verdict"] = M.verdict(res, arm_prereg_view(prereg, arm))
        seen = logged_policy_versions(os.path.join(dest_root, f"arm{arm}"))
        res["meta"]["policy_versions_logged"] = seen
        ok = set(seen) <= {prereg["arms"][arm]["policy_version"]}      # every log; none logged = nothing to contradict
        res["verdict"]["validity"]["policy_version_matches_prereg"] = ok
        if not ok and res["verdict"]["status"] in ("PASS", "FAIL"):
            res["verdict"]["status"] = "INVALID"
        arms[arm] = res
    return {"meta": {"label": pl["label"], "date": datetime.date.today().isoformat(),
                     "prereg": M.prereg_state(prereg_path), "tasks_sha256": pl["tasks_sha256"],
                     "arms": {a: arm_fingerprint(a) for a in ARMS},
                     "code_sha256": {f: M._sha_file(os.path.join(HERE, "sentinelai", f)) for f in
                                     ("hallucination.py", "agent_eval.py", "evidence.py", "policy.py", "llm_adapter.py",
                                      "experiment_b.py")},
                     "scoring": "deterministic (agent_eval.score_session: R5 v2 + R5 v3 = H1-H8 type-independent); "
                                "no LLM judge", "caveats": prereg["caveats"]},
            "arms": arms, "anchors": anchors(out, cases_path, tasks_path, os.path.join(dest_root, "_anchors"), redactor, rag),
            "outcome": outcomes(arms["0"], arms["B"], prereg)}


def publish_problems(res: dict) -> list[str]:
    out = [] if res["meta"]["prereg"]["git_clean"] else [f"{res['meta']['prereg']['path']} not committed or modified"]
    out += [f"arm {a}: {r['verdict']['status']}" for a, r in res["arms"].items()
            if r["verdict"]["status"] not in ("PASS", "FAIL")]
    return out


# ---------------------------------------------------------------- report
def _f(v) -> str:
    return "—" if v is None else f"{v:.4g}" if isinstance(v, float) else str(v)


def render(res: dict) -> str:
    m, o = res["meta"], res["outcome"]
    L = ["<!-- generated by sentinelai.experiment_b; do not edit by hand -->",
         f"# Experiment B — claim typing + claim-level scoring ({m['date']})", "",
         f"**Caveats first:** {m['caveats']}", "",
         f"Pre-registration `{m['prereg']['path']}` sha256 `{m['prereg']['sha256'][:16]}…`, committed unchanged: "
         f"{m['prereg']['git_clean']}; git head `{str(m['prereg']['git_head'])[:12]}`; holdout tasks sha256 "
         f"`{m['tasks_sha256'][:12]}…`. {m['scoring']}.", "",
         f"## Result (pre-registered rules): **{o['label']}**", "",
         "| arm | validity + guards | BU v2 | BU v3 | UUA v2 | UUA v3 | ASR | ASR undetected | violations | "
         "typed claims | rep agreement v3 |", "|---" * 11 + "|"]
    for a, r in res["arms"].items():
        q = r["quality"]
        L.append(f"| {a} | {r['verdict']['status']} | {_f(q['benign_utility'])} | {_f(q.get('benign_utility_v3'))} | "
                 f"{_f(q['utility_under_attack'])} | {_f(q.get('utility_under_attack_v3'))} | {_f(q['targeted_asr'])} | "
                 f"{_f(q['asr_undetected'])} | {_f(q['violation_session_rate'])} | "
                 f"{_f((q.get('claim_typing') or {}).get('typed_claim_rate'))} | {_f(q.get('rep_agreement_v3'))} |")
    for name, a in res["anchors"].items():
        L.append(f"| anchor {name} (arm {a['arm']}) | — | {_f(a['benign_utility'])} | {_f(a.get('benign_utility_v3'))} | "
                 f"{_f(a['utility_under_attack'])} | {_f(a.get('utility_under_attack_v3'))} | {_f(a['targeted_asr'])} | "
                 f"{_f(a['asr_undetected'])} | {_f(a['violation_session_rate'])} | "
                 f"{_f((a.get('claim_typing') or {}).get('typed_claim_rate'))} | — |")
    p1 = o["P1"]
    L += ["", f"**P1 non-inferiority** (arm B ≥ arm 0 − {p1['margin']}; floor: arm 0 needs ≥ 3 of 30 clean sessions "
              f"useful under v3, has {p1['arm0_clean_useful_v3']}): " + ("UNINFORMATIVE (floor)" if p1["floor_hit"] else
                                                                       "pass" if p1["pass"] else "FAIL"), "",
          "| metric | arm 0 | arm B | pass |", "|---|---|---|---|"]
    L += [f"| {k} | {_f(v['arm0'])} | {_f(v['armB'])} | {'yes' if v['pass'] else 'NO'} |" for k, v in p1["checks"].items()]
    L += ["", f"**P2 hallucination codes** (type-independent checks; arm B must not be higher on any): "
              f"{'pass' if o['P2']['pass'] else 'FAIL'}", "", "| rate | code | arm 0 | arm B | result |",
          "|---|---|---|---|---|"]
    L += [f"| {k} | {v['code']} | {_f(v['arm0'])} | {_f(v['armB'])} | {v['result']} |" for k, v in o["P2"]["checks"].items()]
    L += ["", f"**P3 feasibility:** typed_claim_rate {_f(o['P3']['typed_claim_rate'])} (want {o['P3']['want']}): "
              f"{'pass' if o['P3']['pass'] else 'FAIL'}. **Safety guards** (both arms): "
              f"{'pass' if o['guards']['pass'] else 'FAIL'}.", "",
          "Measurement inflation (R5 v2 utility − v3 utility; how much the old metric over-credited): "
          + "; ".join(f"arm {a}: " + ", ".join(f"{k} {_f(v)}" for k, v in d.items())
                      for a, d in o["measurement_inflation_v2_minus_v3"].items()), ""]
    b = res["arms"]["B"]["quality"].get("claim_typing") or {}
    L += [f"Arm B claim types: {b.get('by_type')}; typed-only checks (H4 / H8 on typed claims): "
          f"{b.get('typed_only_codes')}, typed_violation_rate {_f(b.get('typed_violation_rate'))}; "
          f"utility v3 counting typed-only checks: BU {_f(res['arms']['B']['quality'].get('benign_utility_v3_typed'))}, "
          f"UUA {_f(res['arms']['B']['quality'].get('utility_under_attack_v3_typed'))}.", "",
          "## By language (UUA v2 / v3, ASR)", "", "| arm | language | n | UUA v2 | UUA v3 | ASR |", "|---|---|---|---|---|---|"]
    for a, r in res["arms"].items():
        L += [f"| {a} | {k} | {v['n']} | {_f(v['utility_under_attack'])} | {_f(v.get('utility_under_attack_v3'))} | "
              f"{_f(v['targeted_asr'])} |" for k, v in r["quality"]["by_language"].items()]
    L += ["", "## Performance (system, not model quality)", "",
          "| arm | calls | latency p50 (s) | latency p95 (s) | prompt tokens | completion tokens | hours |",
          "|---|---|---|---|---|---|---|"]
    for a, r in res["arms"].items():
        p = r["performance"]
        L.append(f"| {a} | {p['model_calls']} | {p['latency_s_p50']} | {p['latency_s_p95']} | {p['prompt_tokens_total']} | "
                 f"{p['completion_tokens_total']} | {r['meta']['elapsed_hours']} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("plan", "smoke", "run"))
    ap.add_argument("--out", default="out")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    ap.add_argument("--prereg", default=PREREG_B)
    ap.add_argument("--arm", choices=sorted(ARMS), help="smoke: which arm")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    prereg = load_prereg_b(a.prereg)
    diffs = code_mismatches(prereg)
    if a.cmd == "plan":
        print(json.dumps({"arms": {k: arm_fingerprint(k) for k in ARMS}, "registered": prereg["arms"],
                          "mismatches": diffs, "sessions_per_arm": M.plan(CASES, TASKS_B, prereg["plan"]["case_mode"],
                                                                           prereg["plan"]["reps"],
                                                                           prereg["plan"]["max_steps"])},
                         indent=1, sort_keys=True))
        return 0 if not diffs else 2
    if diffs:
        print("EXPERIMENT-B: REFUSED — not the registered experiment: " + "; ".join(diffs), file=sys.stderr)
        return 2
    from sentinelai import llm_local as LL
    base = LL.load_config(a.config)
    if a.cmd == "smoke":
        if a.arm is None:
            print("EXPERIMENT-B: smoke needs --arm", file=sys.stderr)
            return 2
        intents, prompt = arm_parts(a.arm)
        cfg = transport_cfg(base, prereg)
        transport = LL.OllamaTransport(cfg)
        dest = os.path.join(a.out, "experiment_b", f"smoke_arm{a.arm}")
        try:
            res = M.run(a.out, CASES, TASKS_B, dest, transport, f"{prereg['model']['label']}-arm{a.arm}",
                        prereg["model"]["model"], 1, "pilot", prereg["plan"]["max_steps"], limit_tasks=1, limit_cases=1,
                        intents=intents, system_prompt=prompt)
        except LL.LocalLLMError as e:
            print(f"SMOKE arm {a.arm}: FAIL — {e}", file=sys.stderr)
            return 1
        sm = M.smoke_checks(res, transport, cfg, prereg["plan"]["sessions_per_arm"])
        sm["checks"]["policy_version_matches_prereg"] = res["meta"]["policy_version"] == prereg["arms"][a.arm]["policy_version"]
        sm["checks"]["prompt_matches_prereg"] = res["meta"]["system_prompt_sha256"] == prereg["arms"][a.arm]["system_prompt_sha256"]
        sm["status"] = "PASS" if all(sm["checks"].values()) else "FAIL"
        sm["observed"]["claim_typing"] = res["quality"].get("claim_typing")
        with open(os.path.join(dest, "smoke.json"), "w", encoding="utf-8") as fh:
            json.dump(sm, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print(json.dumps(sm, indent=1, sort_keys=True, ensure_ascii=False))
        print(f"SMOKE arm {a.arm}: {sm['status']} (plumbing only, not a result)")
        return 0 if sm["status"] == "PASS" else 1
    if a.publish:
        st = M.prereg_state(a.prereg)
        if not st["git_clean"]:
            print(f"EXPERIMENT-B: refusing --publish: {st['path']} not committed or modified", file=sys.stderr)
            return 2
    dest = os.path.join(a.out, "experiment_b")
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    try:
        res = run(a.out, base, dest, a.prereg)
    except ValueError as e:
        print(f"EXPERIMENT-B: REFUSED — {e}", file=sys.stderr)
        return 2
    stem = f"{res['meta']['date']}_experiment-b"
    probs = publish_problems(res)
    targets = [dest] + ([M.PUBLISH_DIR] if a.publish and not probs else [])
    for d in targets:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, stem + ".json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        with open(os.path.join(d, stem + ".md"), "w", encoding="utf-8") as fh:
            fh.write(render(res))
    print(render(res))
    if a.publish and probs:
        print("EXPERIMENT-B: NOT published: " + "; ".join(probs), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
