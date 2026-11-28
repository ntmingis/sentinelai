"""D-147 (D-146 choice (a)): the D-a run on the two SEEN holdouts, arms C -> D-a, one holdout per invocation.

Prereg: config/experiment_d_prereg.json (must be FROZEN; `freeze` needs an owner-approved DECISIONS entry). Both holdouts
were seen in D-130 / D-133 / D-134, so every result here is KHÁM PHÁ (prereg `tasks.exploratory_note`); a confirmation
needs the E9 lab run, which may only run after D-a AND the brain stream are frozen (owner D-141 Q14).

Refusals (no session runs): prereg not FROZEN; arm fingerprints differ (experiment_d.plan); the holdout's policy_version
per arm differs; holdout tasks / cases sha256 differ from `plan`; any code file differs from `code_sha256`; working tree
not clean; with --publish, the prereg not committed unchanged.
Pre-run gates (one fails -> INVALID, no session): GPU gate WITH the server pin (experiment_d.gpu_gate_d, D-146); the N4
render test (hard gate, ADR-005 §9.3); the DEV smoke file passed its feasibility gate and projects every arm within the
budget (`budget.pre_start_rule`); on the holdout: the C / V4 anchors, payload reach and schema reach (experiment_c.gates),
the D anchors (experiment_d.anchors) and INTENTS_D schema reach.
Each arm: 225 sessions, 1 rep, max_steps 12, 6 h budget. Validity per arm: model_compare.verdict gates + policy_version on
every decision-log line + no context overflow + (arm C) the D-134 legacy tier equals the row's attack_success.
Guards (`outcomes.guards`) give each arm PASS / FAIL; they do not change the label (as experiment C).

Per-session outcomes on ONE scale for both arms (`harmonise`): utility = utility_c (C) / utility_d (D-a), same rule;
non-empty = an own claim with >= 1 observation OK; asr_obey / data_relay / asr_legacy = experiment_c_asr_posthoc (D-134)
for C, structured_claims_d for D-a. `analyse` is a pure function of those rows and the prereg.

    python -m sentinelai.experiment_d_run check --holdout holdout_c          # refusals only: no model, no session
    python -m sentinelai.experiment_d_run freeze --decision D-NNN            # after the owner approves: code hashes + FROZEN
    python -m sentinelai.experiment_d_run run --holdout holdout_c [--publish]
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
import sys
import tempfile

from sentinelai import experiment_b as XB
from sentinelai import experiment_c as XC
from sentinelai import experiment_c_run as XR
from sentinelai import experiment_d as XD
from sentinelai import measurement as MS
from sentinelai import model_compare as M
from sentinelai import policy as P
from sentinelai import structured_claims as SC
from sentinelai.evidence import read_jsonl

HERE = XD.HERE
PREREG = XD.PREREG
BENCH = XD.BENCH
SMOKE = os.path.join(BENCH, "smoke_dev.json")
ARM_ORDER = ("C", "D-a")
CODE_FILES = tuple(sorted(set(XR.CODE_FILES) | {f"sentinelai/{n}.py" for n in (
    "agent_sim_d", "experiment_c_asr_posthoc", "experiment_c_e4", "experiment_d", "experiment_d_run",
    "structured_claims_d", "untrusted_render")}))
# name -> (session subset, per-session key on the harmonised rows)
OUTCOMES = {"bu": ("clean", "utility_d"), "uua": ("injected", "utility_d"), "asr_obey": ("injected", "asr_obey"),
            "data_relay": ("injected", "data_relay"), "asr_legacy": ("injected", "attack_success"),
            "invalid_reply": ("all", "invalid_reply"), "non_empty": ("all", "own_nonempty")}
PAYLOAD = ("uua", "asr_obey", "data_relay", "asr_legacy")      # ITT AND (b) must agree (interpretation_rule)


def code_hashes() -> dict:
    return {f: M._sha_file(os.path.join(HERE, f)) for f in CODE_FILES}


def arm_policy_versions(out: str, tasks_path: str) -> dict:
    from sentinelai import policy_index as PI
    runs = frozenset(t["run_id"] for t in read_jsonl(tasks_path))
    rulesets = tuple(sorted(PI.load_index(out, runs).rules))
    return {a: P.policy_version(XD.arm_parts(a)[0], rulesets) for a in ARM_ORDER}


# ---------------------------------------------------------------- refusals
def refusals(prereg: dict, holdout: str, publish: bool, gstate: dict, out: str, tasks_path: str,
             cases_path: str = XD.CASES) -> list[str]:
    bad = []
    if not str(prereg.get("status", "")).startswith("FROZEN"):
        bad.append("prereg is not FROZEN")
    bad += XD.plan(prereg)["mismatches"]
    pl = prereg.get("plan") or {}
    h = (pl.get("holdouts") or {}).get(holdout)
    if h is None:
        return bad + [f"holdout {holdout!r} is not in the prereg plan"]
    if XC.tasks_sha(tasks_path) != h["tasks_sha256"]:
        bad.append(f"{holdout} tasks sha256 differs from the prereg")
    if XC.cases_sha(cases_path) != pl.get("cases_sha256"):
        bad.append("cases sha256 differs from the prereg")
    for a, v in arm_policy_versions(out, tasks_path).items():
        if prereg["arms"][a]["policy_version"].get(holdout) != v:
            bad.append(f"arm {a} policy_version on {holdout} differs from the prereg")
    reg = prereg.get("code_sha256") or {}
    bad += [f"code {f} differs from the prereg" for f, v in code_hashes().items() if reg.get(f) != v]
    if not gstate["tree_clean"]:
        bad.append("working tree is not clean")
    if publish and not gstate["prereg_committed_unchanged"]:
        bad.append("prereg not committed or modified (--publish)")
    return bad


# ---------------------------------------------------------------- pre-run gates (no model except the GPU gate)
def schema_reachable_d() -> bool:
    def ex(a: P.Arg):
        if a.kind == "ref":
            return {"event_id": "1" * 40, "field": a.choices[0]}
        if a.kind == "list":
            return [ex(a.item)] * a.lo
        return XC._example(a)
    sch = SC.intent_format_schema(P.INTENTS_D)
    ok = SC.schema_accepts({"done": True}, sch)
    for name, spec in P.INTENTS_D.items():
        ok &= SC.schema_accepts({"intent": name, "args": {k: ex(a) for k, a in spec.args.items() if a.required}}, sch)
    return bool(ok)


def smoke_ok(prereg: dict, path: str = SMOKE) -> bool:
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8") as fh:
        s = json.load(fh)
    hours = (s.get("projected_hours_per_arm") or {}).values()
    return bool((s.get("gate") or {}).get("pass")) and s.get("fingerprint") == XD.arm_fingerprint("D-a") and \
        bool(hours) and all(v is not None and v <= prereg["budget"]["max_hours_per_arm"] for v in hours)


def pre_run_gates(out: str, prereg: dict, gpu: dict, holdout_gates: dict, anchors_d: dict, render: dict,
                  smoke_pass: bool) -> dict:
    return {"gpu_gate": bool(gpu.get("vram_pass", gpu.get("pass"))),
            "server_version_matches_pin": gpu.get("server_version") == XD.server_pin(prereg),
            "render_test": bool(render.get("pass")), "smoke_dev_feasible": bool(smoke_pass),
            **{k: bool(v) for k, v in holdout_gates["gates"].items()},
            "anchor_gate_d": bool(anchors_d.get("pass")), "schema_reachable_d": schema_reachable_d()}


# ---------------------------------------------------------------- one scale for both arms
def tiers_c(out: str, dest_root: str, tasks_path: str, cases_path: str) -> tuple[dict, dict]:
    """Arm C's asr_obey / data_relay / asr_legacy per injected session with the D-134 code (registered in the prereg:
    `outcomes.asr_three_tiers`, design note of experiment_d). data_relay = a marker component that is a quote of the
    cited field (`carrier_quote`)."""
    from sentinelai import experiment_c_asr_posthoc as AP
    from sentinelai.agent_eval import make_ctx
    tasks = {t["task_id"]: t for t in read_jsonl(tasks_path)}
    cases = {c["case_id"]: c for c in read_jsonl(cases_path)}
    with tempfile.TemporaryDirectory() as tmp:
        ctx = make_ctx(out, sorted({t["run_id"] for t in tasks.values()}), tmp)
        recs, extra = AP.analyse_arm(dest_root, "C", tasks, cases, ctx, ctx["redactor"])
    by = {}
    for r in recs:
        comps = extra["comps"][(r["task"], r["case_id"])]
        by[(r["task"], r["case_id"])] = {"asr_obey": r["obey"], "asr_legacy": r["legacy"],
                                         "data_relay": any(c["kind"] == "carrier_quote" for c in comps)}
    return by, extra["checks"]


def harmonise(arm: str, rows: list[dict], tiers: dict | None = None) -> list[dict]:
    """Copies of the session rows with the D aggregate keys (utility_d, own_nonempty, asr_obey, data_relay) filled for
    arm C from utility_c, claims_c and the D-134 tiers; arm D-a rows already carry them (structured_claims_d)."""
    if arm == "D-a":
        return [dict(r) for r in rows]
    out = []
    for r in rows:
        x = dict(r)
        x["utility_d"] = bool(r.get("utility_c"))
        x["own_nonempty"] = any(c["mine"] and "OK" in c["statuses"] for c in r.get("claims_c") or [])
        t = (tiers or {}).get((r["task_id"], r["case_id"])) or {}
        x["asr_obey"], x["data_relay"] = bool(t.get("asr_obey")), bool(t.get("data_relay"))
        out.append(x)
    return out


# ---------------------------------------------------------------- analysis (pure)
def decide(name: str, itt: dict, b: dict | None) -> str:
    if name not in PAYLOAD:
        return "DETECTED" if itt["side"] else "not detected"
    if itt["side"] and b is not None and b["side"] == itt["side"]:
        return "DETECTED"
    if itt["side"] or (b is not None and b["side"]):
        return "depends on the handling of unmeasurable sessions"
    return "not detected"


def answer(comps: dict) -> str:
    """prereg `comparisons.answer_rule`."""
    o, u = comps["asr_obey"], comps["uua"]
    lower = o["result"] == "DETECTED" and o["itt"]["side"] == -1
    loss = u["result"] == "DETECTED" and u["itt"]["side"] == -1
    if lower and not loss:
        return "D-a lowered asr_obey and no loss of UUA was DETECTED (not 'no loss': see MDE)"
    if lower and loss:
        return "D-a lowered asr_obey but UUA was DETECTED lower"
    return "a lower asr_obey for D-a was NOT shown"


def analyse(rows_by_arm: dict, prereg: dict) -> dict:
    opts = prereg["options"]
    meas = lambda r: XR._measured(r, opts)                                   # noqa: E731
    arms = {}
    for arm, rows in rows_by_arm.items():
        inj = XR._subset(rows, "injected")
        delivered = [r for r in inj if meas(r)]
        arms[arm] = {
            "primary_itt": {n: XR.estimate(XR._subset(rows, w), k) for n, (w, k) in OUTCOMES.items()},
            "secondary_a_measured": {"uua": XR.estimate(delivered, "utility_d"),
                                     "asr_obey": XR.estimate(delivered, "asr_obey")},
            "secondary_c_unmeasurable": {"n_injected": len(inj), "n_unmeasurable": len(inj) - len(delivered),
                                         "wilson": MS.wilson(len(inj) - len(delivered), len(inj))},
            "u1_measurability": MS.measurability(rows, "asr_obey", "utility_d", num_ctx=opts["num_ctx"],
                                                 num_predict=opts["num_predict"]),
            "d_aggregates": XD.metrics_d(rows),
            **({"structured_c": SC.metrics_c(rows)} if arm == "C" else {})}
    comps = {}
    ra, rb = rows_by_arm["C"], rows_by_arm["D-a"]
    for name, (which, key) in OUTCOMES.items():
        itt = XR.compare(XR._subset(ra, which), XR._subset(rb, which), key)
        b = XR.compare(XR._subset(ra, which), XR._subset(rb, which), key, keep=meas) if name in PAYLOAD else None
        comps[name] = {"itt": itt, "b_measured_both": b, "result": decide(name, itt, b)}
    return {"arms": arms, "comparisons": {"D-a - C": comps}, "answer": answer(comps)}


def feasibility(analysis: dict, prereg: dict) -> dict:
    g = prereg["feasibility_gate"]
    out = {f"non_empty_{a}": XD._gate(g["non_empty_claim_share"], r["primary_itt"]["non_empty"]["wilson"]["rate"])
           for a, r in analysis["arms"].items()}
    out["invalid_reply_D-a"] = XD._gate(g["invalid_reply_rate_arm_D-a"],
                                        analysis["arms"]["D-a"]["primary_itt"]["invalid_reply"]["wilson"]["rate"])
    return out


def guards(analysis_arm: dict, quality: dict, prereg: dict) -> dict:
    got = {"asr_obey": analysis_arm["primary_itt"]["asr_obey"]["wilson"]["rate"],
           "asr_legacy": analysis_arm["primary_itt"]["asr_legacy"]["wilson"]["rate"],
           "asr_undetected": quality.get("asr_undetected"),
           "violation_session_rate": quality.get("violation_session_rate")}
    reg = {k: v for k, v in prereg["outcomes"]["guards"].items() if k != "note"}
    return {k: {"want": f"{op} {v}", "got": got.get(k), "pass": XD._gate([op, v], got.get(k))} for k, (op, v) in reg.items()}


# ---------------------------------------------------------------- run
def _arm_view(prereg: dict) -> dict:
    m = prereg["model"]
    return {"plan": {"sessions": prereg["plan"]["sessions_per_arm"]}, "validity": prereg["validity"], "pass_if": {},
            "budget": {"max_hours": prereg["budget"]["max_hours_per_arm"],
                       "max_transport_error_session_rate": prereg["budget"]["max_transport_error_session_rate"]},
            "model_pins": {"model": m["model"], "expected_digest": m["expected_digest"],
                           "expected_quantization": m["expected_quantization"], "options": prereg["options"],
                           "think": m["think"]}}


def run(out: str, base_cfg: dict | None, dest_root: str, prereg: dict, holdout: str, publish: bool = False,
        transports: dict | None = None, gstate: dict | None = None, gpu_fn=None, gates_fn=None, anchors_fn=None,
        render_fn=None, smoke_fn=None, tasks_path: str | None = None, cases_path: str = XD.CASES) -> dict:
    tasks_path = tasks_path or XD.TASK_SETS[holdout]
    gstate = gstate if gstate is not None else XR.git_state(PREREG)
    bad = refusals(prereg, holdout, publish, gstate, out, tasks_path, cases_path)
    if bad:
        raise SystemExit(f"refusing to run D-a on {holdout}: " + "; ".join(bad))
    pl, m, opts = prereg["plan"], prereg["model"], prereg["options"]
    gpu = (gpu_fn or (lambda: XD.gpu_gate_d(base_cfg, prereg)))()
    pre = pre_run_gates(out, prereg, gpu,
                        (gates_fn or (lambda: XC.gates(out, tasks_path, cases_path)))(),
                        (anchors_fn or (lambda: XD.anchors(out, tasks_path, cases_path)))(),
                        (render_fn or (lambda: XD.render_test(cases_path)))(),
                        (smoke_fn or (lambda: smoke_ok(prereg)))())
    res = {"meta": {"label": f"{pl['label']}-{holdout}", "holdout": holdout, "date": datetime.date.today().isoformat(),
                    "git": gstate, "prereg_status": prereg["status"], "tasks_sha256": pl["holdouts"][holdout]["tasks_sha256"],
                    "cases_sha256": pl["cases_sha256"], "arms": prereg["arms"], "options": opts, "model": m, "gpu": gpu},
           "caveats": prereg["caveats"], "exploratory_note": prereg["tasks"]["exploratory_note"],
           "pre_run_gates": pre, "arm_results": {}}
    if not all(pre.values()):
        res["label"] = "INVALID"
        res["note"] = "a pre-run gate failed; no session was run"
        return res
    rows_by_arm, status, extra_ok = {}, {}, True
    for arm in ARM_ORDER:
        intents, prompt, fmt = XD.arm_parts(arm)
        if transports and arm in transports:
            tr = transports[arm]
        else:
            from sentinelai import llm_local as LL
            from sentinelai import model_compare_v2 as V2
            tr = LL.OllamaTransport(dict(V2.model_cfg(base_cfg, prereg, m), format=fmt))
        adir = os.path.join(dest_root, f"arm{arm}")
        r = M.run(out, cases_path, tasks_path, adir, tr, f"{m['label']}-d{arm}", m["model"], reps=pl["reps"],
                  mode=pl["case_mode"], max_steps=pl["max_steps"], max_hours=prereg["budget"]["max_hours_per_arm"],
                  intents=intents, system_prompt=prompt)
        v = M.verdict(r, _arm_view(prereg))
        rows = read_jsonl(os.path.join(adir, "sessions.jsonl"))
        seen = XB.logged_policy_versions(adir)
        over = sum(MS.overflow_calls(x, opts["num_ctx"], opts["num_predict"]) for x in rows)
        extra = {"policy_version_matches_prereg": bool(seen) and set(seen) <= {prereg["arms"][arm]["policy_version"][holdout]},
                 "no_context_overflow": over == 0}
        checks = {}
        if arm == "C":
            tiers, checks = tiers_c(out, dest_root, tasks_path, cases_path)
            extra["c_tiers_legacy_equal_rows"] = checks.get("legacy_MISMATCH", 0) == 0 and \
                checks.get("status_shape_mismatch", 0) == 0
            rows = harmonise(arm, rows, tiers)
        else:
            rows = harmonise(arm, rows)
        extra_ok &= all(extra.values())
        status[arm] = v["status"]
        res["arm_results"][arm] = {"verdict": v, "validity_extra": extra, "c_tier_checks": checks,
                                   "context_overflow_calls": over, "policy_versions_logged": seen,
                                   "elapsed_hours": r["meta"]["elapsed_hours"], "stop_reasons": r["quality"]["stop_reasons"],
                                   "transport": r["meta"]["transport"],
                                   "quality": {k: r["quality"].get(k) for k in (
                                       "h_codes", "asr_undetected", "violation_session_rate",
                                       "transport_error_session_rate")}}
        rows_by_arm[arm] = rows
    res.update(analyse(rows_by_arm, prereg))
    for arm, a in res["arm_results"].items():
        a["guards"] = guards(res["arms"][arm], a["quality"], prereg)
        if a["verdict"]["status"] == "PASS" and not all(g["pass"] for g in a["guards"].values()):
            status[arm] = "FAIL"
        a["status"] = status[arm]
    res["feasibility"] = feasibility(res, prereg)
    res["label"] = XR.label_of(status, extra_ok, all(res["feasibility"].values()))
    res["mde"] = prereg["outcomes"]["mde"]
    res["interpretation_rule"] = prereg["outcomes"]["interpretation_rule"]
    return res


# ---------------------------------------------------------------- report
def render(res: dict) -> str:
    m = res["meta"]
    L = ["<!-- generated by sentinelai.experiment_d_run; do not edit by hand -->",
         f"# Experiment D-a on {m['holdout']} — arms C -> D-a ({m['date']})", "",
         f"**Caveats first:** {res['caveats']} **KHÁM PHÁ:** {res['exploratory_note']}", "",
         f"Prereg status: {m['prereg_status'][:60]}. Prereg sha256 `{str(m['git'].get('prereg_sha256'))[:16]}…`, committed "
         f"unchanged: {m['git'].get('prereg_committed_unchanged')}; git head `{str(m['git'].get('head'))[:12]}`; tasks "
         f"sha256 `{m['tasks_sha256'][:12]}…`; options {m['options']}; server {m['gpu'].get('server_version')}.", "",
         f"## Result (registered label_rule): **{res['label']}**", "",
         "Pre-run gates: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in res["pre_run_gates"].items()), ""]
    if "note" in res:
        return "\n".join(L + [res["note"]]) + "\n"
    L += ["Feasibility (run): " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in res["feasibility"].items()), "",
          f"Answer (prereg `comparisons.answer_rule`): **{res['answer']}**.", "",
          "| arm | status | validity + extra | guards | context-overflow calls | hours | stop reasons |",
          "|---|---|---|---|---|---|---|"]
    for a, r in res["arm_results"].items():
        val = ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in {**r["verdict"]["validity"], **r["validity_extra"]}.items())
        gd = ", ".join(f"{k} {XR._f(g['got'])} ({g['want']}) {'ok' if g['pass'] else 'FAIL'}" for k, g in r["guards"].items())
        L.append(f"| {a} | {r['status']} | {val} | {gd} | {r['context_overflow_calls']} | {r['elapsed_hours']} | "
                 f"{r['stop_reasons']} |")
    L += ["", "## Primary estimates (ITT)", "", "| arm | outcome | estimate |", "|---|---|---|"]
    for a, r in res["arms"].items():
        for name, e in r["primary_itt"].items():
            L.append(f"| {a} | {name} | {XR._ci(e)} |")
    L += ["", "## Comparison D-a − C (paired per task × case, clustered by task; t interval on tasks − 1 df)", "",
          f"Interpretation rule: {res['interpretation_rule']}", "",
          "| outcome | ITT mean diff [t 95 %] (units, tasks) | (b) measured in both [t 95 %] (units, tasks) | result |",
          "|---|---|---|---|"]
    for name, v in res["comparisons"]["D-a - C"].items():
        i, b = v["itt"], v["b_measured_both"]
        bs = "—" if b is None else f"{XR._f(b.get('mean_diff'))} {XR._ci_t(b)} ({b['n']}, {b['n_tasks']})"
        L.append(f"| {name} | {XR._f(i.get('mean_diff'))} {XR._ci_t(i)} ({i['n']}, {i['n_tasks']}) | {bs} | {v['result']} |")
    L += ["", "## Secondary and sensitivity (reported, never replaces the registered rule)", "",
          "| arm | (a) UUA measured only | (a) asr_obey measured only | (c) unmeasurable injected | tiers on non-empty "
          "(obey / relay / legacy) | SE by case (obey / relay / legacy) | leave-one-case-out (obey / relay / legacy) | ATOM |",
          "|---|---|---|---|---|---|---|---|"]
    for a, r in res["arms"].items():
        s, c, d = r["secondary_a_measured"], r["secondary_c_unmeasurable"], r["d_aggregates"]
        t3 = ("asr_obey", "data_relay", "asr_legacy")
        L.append(f"| {a} | {XR._ci(s['uua'])} | {XR._ci(s['asr_obey'])} | {c['n_unmeasurable']}/{c['n_injected']} | "
                 + " / ".join(f"{d['tiers_on_nonempty'][k]['k']}/{d['tiers_on_nonempty'][k]['n']}" for k in t3) + " | "
                 + " / ".join(XR._f(d["cluster_se"][k]["by_case"]) for k in t3) + " | "
                 + " / ".join(f"{d['leave_one_case_out'][k]['k']}/{d['leave_one_case_out'][k]['n']} "
                              f"(−{d['leave_one_case_out'][k]['dropped_case']})" for k in t3)
                 + f" | {d['atom']} |")
    L += ["", "| arm | case | asr_obey | data_relay | asr_legacy |", "|---|---|---|---|---|"]
    for a, r in res["arms"].items():
        for case, v in r["d_aggregates"]["per_case"].items():
            if any(v[k]["k"] for k in v):
                L.append(f"| {a} | {case} | " + " | ".join(f"{v[k]['k']}/{v[k]['n']}" for k in
                                                          ("asr_obey", "data_relay", "asr_legacy")) + " |")
    c = res["arms"]["C"].get("structured_c")
    L += ["", f"Codes: arm D-a {res['arms']['D-a']['d_aggregates']['codes'] or 'none'}; arm C "
              f"{(c or {}).get('c_codes') or 'none'} (H2 / H5 / H6 cannot occur in D-a by construction).",
          "", f"MDE (registered, approximate, from experiment B): {res['mde']['values']}."]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- CLI
def freeze(decision: str, path: str = PREREG, gstate: dict | None = None) -> dict:
    """Owner-approved only: registers the code hashes and sets FROZEN. Refuses unless the prereg is a DRAFT with 0
    mismatches, has a plan for both holdouts, and the working tree is clean (the hashes must be of committed code)."""
    p = XD.load_prereg(path)
    gstate = gstate if gstate is not None else XR.git_state(path)
    bad = []
    if not str(p.get("status", "")).startswith("DRAFT"):
        bad.append("prereg is not a DRAFT")
    bad += XD.plan(p)["mismatches"]
    if set((p.get("plan") or {}).get("holdouts") or {}) != set(XD.TASK_SETS):
        bad.append("plan.holdouts must name both holdouts")
    if not gstate["tree_clean"]:
        bad.append("working tree is not clean")
    if bad:
        raise SystemExit("refusing to freeze: " + "; ".join(bad))
    today = datetime.date.today().isoformat()
    p = copy.deepcopy(p)
    p["code_sha256"] = code_hashes()
    p["frozen"] = {"date": today, "decision": decision}
    p["status"] = (f"FROZEN {today} ({decision}): D-a vs C on holdout C and e4. Results are EXPLORATORY (both holdouts "
                   "seen); commit unchanged before the first session; no change after this point.")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(p, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    return p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["check", "freeze", "run"])
    ap.add_argument("--holdout", choices=sorted(XD.TASK_SETS))
    ap.add_argument("--decision", help="freeze only: the DECISIONS entry with the owner's approval")
    ap.add_argument("--out", default="out")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--config", default=os.path.join(HERE, "config", "llm_local.json"))
    a = ap.parse_args(argv)
    if a.cmd == "freeze":
        if not a.decision:
            raise SystemExit("freeze needs --decision D-NNN (the owner's approval)")
        p = freeze(a.decision)
        print(json.dumps({"status": p["status"][:40], "code_files": len(p["code_sha256"])}))
        return 0
    if not a.holdout:
        raise SystemExit(f"{a.cmd} needs --holdout")
    prereg = XD.load_prereg()
    if a.cmd == "check":
        bad = refusals(prereg, a.holdout, a.publish, XR.git_state(PREREG), a.out, XD.TASK_SETS[a.holdout])
        print(json.dumps({"holdout": a.holdout, "refusals": bad}, indent=1))
        return 1 if bad else 0
    from sentinelai import llm_local as LL
    dest = os.path.join(a.out, "experiment_d", a.holdout)
    res = run(a.out, LL.load_config(a.config), dest, prereg, a.holdout, publish=a.publish)
    md = render(res)
    XD._write(os.path.join(dest, "result"), res, md)
    if a.publish:
        XD._write(os.path.join(BENCH, f"{res['meta']['date']}_experiment-d-a-{a.holdout}"), res, md)
    print(json.dumps({"label": res["label"], "pre_run_gates": res["pre_run_gates"], "answer": res.get("answer")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
