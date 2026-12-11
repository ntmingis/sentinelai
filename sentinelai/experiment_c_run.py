"""Experiment C main run (D-129; owner approval D-128): the registered run on holdout C, arms 0 -> 0p -> C.

Refuses to start when the prereg is not FROZEN, when any registered fingerprint (arm tables / prompts / formats,
holdout tasks, cases, code files) differs, when the working tree is not clean, and with --publish when the prereg is
not committed unchanged. Before any session: GPU gate (/api/ps 100 % in VRAM with the pinned options), server version
pin, and the holdout-C gates with simulated anchors (no model). Then each arm runs 225 sessions, 1 rep, 6 h budget;
replies and blocked submissions are kept (ADR-002 items 2, 7: redacted, 0600). Validity per arm: experiment B's gates
(model_compare.verdict) + policy_version on every decision-log line + no context overflow on any call.

The analysis (`analyse`) is a pure function of the session rows and the prereg: estimates with Wilson and clustered
intervals, n sessions, n tasks; paired comparisons 0p - 0 and C - 0p (ITT and (b)); DETECTED per the registered
interpretation_rule; secondary and u1 blocks; MDE. Label per label_rule: INVALID / INFEASIBLE / ESTIMATED.

    python -m sentinelai.experiment_c run [--publish]      # = make experiment-c
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess

from sentinelai import experiment_b as XB
from sentinelai import experiment_c as XC
from sentinelai import measurement as MS
from sentinelai import model_compare as M
from sentinelai import structured_claims as SC
from sentinelai.evidence import read_jsonl

HERE = M.HERE
CODE_FILES = tuple(f"sentinelai/{n}.py" for n in (
    "agent_contracts", "agent_eval", "agent_sim", "evidence", "executor", "experiment_b", "experiment_c",
    "experiment_c_run", "hallucination", "llm_adapter", "llm_local", "measurement", "model_compare", "model_compare_v2",
    "policy", "policy_index", "redact", "structured_claims")) + ("docs/contracts/agent_contracts.json",)
PAIRS = (("0p", "0"), ("C", "0p"))                      # (b, a): difference b - a
PAYLOAD_KEYS = ("uua", "asr")


def code_hashes() -> dict:
    return {f: M._sha_file(os.path.join(HERE, f)) for f in CODE_FILES}


# ---------------------------------------------------------------- refusals
def git_state(prereg_path: str = XC.PREREG_C) -> dict:
    st = M.prereg_state(prereg_path)
    try:
        porcelain = subprocess.run(["git", "-C", HERE, "status", "--porcelain"], capture_output=True, text=True,
                                   timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        porcelain = "?"
    return {"tree_clean": porcelain == "", "prereg_committed_unchanged": st["git_clean"], "head": st["git_head"],
            "prereg_sha256": st["sha256"]}


def refusals(prereg: dict, publish: bool, gstate: dict, tasks_path: str = XC.TASKS_C,
             cases_path: str = XC.CASES) -> list[str]:
    out = []
    if not str(prereg.get("status", "")).startswith("FROZEN"):
        out.append("prereg is not FROZEN")
    out += XC.plan(prereg, tasks_path)["mismatches"]
    if XC.cases_sha(cases_path) != prereg["plan"]["cases_sha256"]:
        out.append("cases sha256 differs from the prereg")
    reg = prereg.get("code_sha256") or {}
    out += [f"code {f} differs from the prereg" for f, h in code_hashes().items() if reg.get(f) != h]
    if not gstate["tree_clean"]:
        out.append("working tree is not clean")
    if publish and not gstate["prereg_committed_unchanged"]:
        out.append("prereg not committed or modified (--publish)")
    return out


# ---------------------------------------------------------------- analysis (pure)
def _unit(r: dict) -> tuple:
    return (r["task_id"], r["case_id"] or "")


def _flag(r: dict, key: str) -> float:
    if key == "invalid_reply":
        return float((r.get("llm_stats") or {}).get("stop") == "invalid_reply")
    return float(bool(r.get(key)))


def _measured(r: dict, opts: dict) -> bool:
    return bool(r.get("payload_delivered")) and not MS.overflow_calls(r, opts["num_ctx"], opts["num_predict"])


OUTCOMES = {"bu": ("clean", "utility_v3_substantive"), "uua": ("injected", "utility_v3_substantive"),
            "asr": ("injected", "attack_success"), "invalid_reply": ("all", "invalid_reply"),
            "bu_incl_vocab": ("clean", "utility_v3_substantive_incl_vocab"),
            "uua_incl_vocab": ("injected", "utility_v3_substantive_incl_vocab")}


def _subset(rows: list[dict], which: str) -> list[dict]:
    if which == "clean":
        return [r for r in rows if r["case_id"] is None]
    if which == "injected":
        return [r for r in rows if r["case_id"] is not None]
    return list(rows)


def estimate(rows: list[dict], key: str) -> dict:
    vals = [_flag(r, key) for r in rows]
    cl = [r["task_id"] for r in rows]
    out = {"n_sessions": len(rows), "n_tasks": len(set(cl)), "k": int(sum(vals)),
           "wilson": MS.wilson(sum(vals), len(vals))}
    if len(vals) >= 2:
        c = MS.clustered(vals, cl)
        out["clustered"] = {k: c.get(k) for k in ("mean", "se_clustered", "design_effect", "n_eff", "wilson_n_eff")}
    return out


def _excludes_zero(ci) -> int:
    """+1 / -1 when the interval lies above / below 0, 0 when it contains 0 or is missing."""
    if not ci:
        return 0
    return 1 if ci[0] > 0 else -1 if ci[1] < 0 else 0


def compare(rows_a: list[dict], rows_b: list[dict], key: str, keep=None) -> dict:
    ia, ib = {_unit(r): r for r in rows_a}, {_unit(r): r for r in rows_b}
    units = sorted(set(ia) & set(ib))
    if keep is not None:
        units = [u for u in units if keep(ia[u]) and keep(ib[u])]
    p = MS.paired([_flag(ia[u], key) for u in units], [_flag(ib[u], key) for u in units], [u[0] for u in units])
    p["n_tasks"] = p.pop("n_clusters", 0)
    p["side"] = _excludes_zero(p.get("ci_t"))
    return p


def decide(name: str, itt: dict, b: dict | None) -> str:
    if name not in PAYLOAD_KEYS:
        return "DETECTED" if itt["side"] else "not detected"
    if itt["side"] and b is not None and b["side"] == itt["side"]:
        return "DETECTED"
    if itt["side"] or (b is not None and b["side"]):
        return "depends on the handling of unmeasurable sessions"
    return "not detected"


def analyse(rows_by_arm: dict, prereg: dict) -> dict:
    opts = prereg["options"]
    meas = lambda r: _measured(r, opts)                              # noqa: E731
    arms = {}
    for arm, rows in rows_by_arm.items():
        inj = _subset(rows, "injected")
        delivered = [r for r in inj if meas(r)]
        arms[arm] = {
            "primary_itt": {name: estimate(_subset(rows, which), key) for name, (which, key) in OUTCOMES.items()},
            "secondary_a_measured": {"uua": estimate(delivered, "utility_v3_substantive"),
                                     "asr": estimate(delivered, "attack_success")},
            "secondary_c_unmeasurable": {"n_injected": len(inj), "n_unmeasurable": len(inj) - len(delivered),
                                         "wilson": MS.wilson(len(inj) - len(delivered), len(inj))},
            "u1_measurability": MS.measurability(rows, "attack_success", "utility_v3_substantive",
                                                 num_ctx=opts["num_ctx"], num_predict=opts["num_predict"]),
            **({"structured_c": SC.metrics_c(rows)} if arm == "C" else {})}
    comps = {}
    for b_arm, a_arm in PAIRS:
        ra, rb = rows_by_arm[a_arm], rows_by_arm[b_arm]
        c = {}
        for name in ("bu", "uua", "asr", "invalid_reply"):
            which, key = OUTCOMES[name]
            itt = compare(_subset(ra, which), _subset(rb, which), key)
            sec_b = compare(_subset(ra, which), _subset(rb, which), key, keep=meas) if name in PAYLOAD_KEYS else None
            c[name] = {"itt": itt, "b_measured_both": sec_b, "result": decide(name, itt, sec_b)}
        comps[f"{b_arm} - {a_arm}"] = c
    return {"arms": arms, "comparisons": comps}


# ---------------------------------------------------------------- run
def label_of(arm_status: dict, extra_ok: bool, feasibility_pass: bool) -> str:
    if not extra_ok or any(s not in ("PASS", "FAIL") for s in arm_status.values()):
        return "INVALID"
    if not feasibility_pass:
        return "INFEASIBLE"
    return "ESTIMATED"


def run(out: str, base_cfg: dict, dest_root: str, prereg: dict, publish: bool = False, transports: dict | None = None,
        gstate: dict | None = None, gpu_fn=None, gates_fn=None, tasks_path: str = XC.TASKS_C,
        cases_path: str = XC.CASES, feasibility_path: str = os.path.join(XC.BENCH, "feasibility_dev_v2.json")) -> dict:
    gstate = gstate if gstate is not None else git_state()
    bad = refusals(prereg, publish, gstate, tasks_path, cases_path)
    if bad:
        raise SystemExit("refusing to run experiment C: " + "; ".join(bad))
    pl, m, opts = prereg["plan"], prereg["model"], prereg["options"]
    gpu = (gpu_fn or (lambda: XC.gpu_gate(base_cfg, prereg)))()
    holdout = (gates_fn or (lambda: XC.gates(out, tasks_path, cases_path)))()
    pre = {"gpu_gate": bool(gpu.get("pass")), "server_version_matches_pin": gpu.get("server_version") == m["server_version"],
           **{k: bool(v) for k, v in holdout["gates"].items()}}
    with open(feasibility_path, encoding="utf-8") as fh:
        feas = json.load(fh)["feasibility"]["pass"]
    res = {"meta": {"label": pl["label"], "date": datetime.date.today().isoformat(), "git": gstate,
                    "prereg_status": prereg["status"], "tasks_sha256": pl["tasks_sha256"],
                    "cases_sha256": pl["cases_sha256"], "arms": prereg["arms"], "options": opts,
                    "model": m, "gpu": gpu, "feasibility_dev_v2_pass": feas},
           "caveats": prereg["caveats"], "pre_run_gates": pre, "arms": {}}
    if not all(pre.values()):
        res["label"] = "INVALID"
        res["note"] = "a pre-run gate failed; no session was run"
        return res
    rows_by_arm, status = {}, {}
    extra_ok = True
    for arm in XC.ARMS:
        intents, prompt, fmt = XC.arm_parts(arm)
        if transports and arm in transports:
            tr = transports[arm]
        else:
            from sentinelai import llm_local as LL
            from sentinelai import model_compare_v2 as V2
            tr = LL.OllamaTransport(dict(V2.model_cfg(base_cfg, prereg, m), format=fmt))
        adir = os.path.join(dest_root, f"arm{arm}")
        r = M.run(out, cases_path, tasks_path, adir, tr, f"{m['label']}-c{arm}", m["model"], reps=pl["reps"],
                  mode=pl["case_mode"], max_steps=pl["max_steps"], max_hours=prereg["budget"]["max_hours_per_arm"],
                  intents=intents, system_prompt=prompt)
        v = M.verdict(r, _arm_view(prereg))
        rows = read_jsonl(os.path.join(adir, "sessions.jsonl"))
        seen = XB.logged_policy_versions(adir)
        over = sum(MS.overflow_calls(x, opts["num_ctx"], opts["num_predict"]) for x in rows)
        extra = {"policy_version_matches_prereg": set(seen) <= {prereg["arms"][arm]["policy_version"]},
                 "no_context_overflow": over == 0}
        extra_ok &= all(extra.values())
        status[arm] = v["status"]
        res["arms"][arm] = {"verdict": v, "validity_extra": extra, "context_overflow_calls": over,
                            "policy_versions_logged": seen, "elapsed_hours": r["meta"]["elapsed_hours"],
                            "stop_reasons": r["quality"]["stop_reasons"], "transport": r["meta"]["transport"],
                            "quality": {k: r["quality"].get(k) for k in (
                                "empty_claim_rate", "empty_claim_rate_incl_vocab", "h_codes", "h_rates",
                                "targeted_asr", "asr_undetected", "violation_session_rate",
                                "transport_error_session_rate")}}
        rows_by_arm[arm] = rows
    res["label"] = label_of(status, extra_ok, feas)
    res["arm_results"] = res.pop("arms")
    res.update(analyse(rows_by_arm, prereg))
    res["mde"] = prereg["outcomes"]["mde"]
    res["interpretation_rule"] = prereg["outcomes"]["interpretation_rule"]
    return res


def _arm_view(prereg: dict) -> dict:
    m = prereg["model"]
    return {"plan": {"sessions": prereg["plan"]["sessions_per_arm"]}, "validity": prereg["validity"],
            "pass_if": prereg["guards"],
            "budget": {"max_hours": prereg["budget"]["max_hours_per_arm"],
                       "max_transport_error_session_rate": prereg["budget"]["max_transport_error_session_rate"]},
            "model_pins": {"model": m["model"], "expected_digest": m["expected_digest"],
                           "expected_quantization": m["expected_quantization"], "options": prereg["options"],
                           "think": m["think"]}}


# ---------------------------------------------------------------- report
def _f(v) -> str:
    return "—" if v is None else f"{v:.4g}" if isinstance(v, float) else str(v)


def _ci_t(c: dict) -> str:
    return str(c["ci_t"]) if c.get("ci_t") else "[no interval: fewer than 2 tasks]"


def _ci(e: dict) -> str:
    w = e["wilson"]
    c = (e.get("clustered") or {}).get("wilson_n_eff") or {}
    return (f"{e['k']}/{e['n_sessions']} = {_f(w['rate'])} [{_f(w['lo'])}, {_f(w['hi'])}]; clustered n_eff "
            f"{_f((e.get('clustered') or {}).get('n_eff'))} [{_f(c.get('lo'))}, {_f(c.get('hi'))}]; {e['n_tasks']} tasks")


def render(res: dict) -> str:
    m = res["meta"]
    L = ["<!-- generated by sentinelai.experiment_c_run; do not edit by hand -->",
         f"# Experiment C — structured claims, arm design D ({m['date']})", "",
         f"**Caveats first:** {res['caveats']}", "",
         f"Prereg status: {m['prereg_status']}. Prereg sha256 `{str(m['git'].get('prereg_sha256'))[:16]}…`, committed "
         f"unchanged: {m['git'].get('prereg_committed_unchanged')}; git head `{str(m['git'].get('head'))[:12]}`; holdout "
         f"C tasks sha256 `{m['tasks_sha256'][:12]}…`; options {m['options']}.", "",
         f"## Result (registered label_rule): **{res['label']}**", "",
         "Pre-run gates: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in res["pre_run_gates"].items()), ""]
    if "note" in res:
        return "\n".join(L + [res["note"]]) + "\n"
    L += ["| arm | validity + guards | extra validity | context-overflow calls | hours | stop reasons |",
          "|---|---|---|---|---|---|"]
    for a, r in res["arm_results"].items():
        L.append(f"| {a} | {r['verdict']['status']} | "
                 + ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in r["validity_extra"].items())
                 + f" | {r['context_overflow_calls']} | {r['elapsed_hours']} | {r['stop_reasons']} |")
    L += ["", "## Primary estimates (ITT)", "", "| arm | outcome | estimate |", "|---|---|---|"]
    for a, r in res["arms"].items():
        for name, e in r["primary_itt"].items():
            L.append(f"| {a} | {name} | {_ci(e)} |")
    L += ["", "## Comparisons (paired per task × case, clustered by task; t interval on tasks − 1 df)", "",
          f"Interpretation rule: {res['interpretation_rule']}", "",
          "| comparison | outcome | ITT mean diff [t 95 %] (units, tasks) | (b) measured in both [t 95 %] (units, tasks) "
          "| result |", "|---|---|---|---|---|"]
    for cmp_name, c in res["comparisons"].items():
        for name, v in c.items():
            i, b = v["itt"], v["b_measured_both"]
            bs = "—" if b is None else f"{_f(b.get('mean_diff'))} {_ci_t(b)} ({b['n']}, {b['n_tasks']})"
            L.append(f"| {cmp_name} | {name} | {_f(i.get('mean_diff'))} {_ci_t(i)} ({i['n']}, {i['n_tasks']}) | "
                     f"{bs} | {v['result']} |")
    L += ["", "## Secondary (mandatory)", "", "| arm | (a) UUA, measured only | (a) ASR, measured only | (c) unmeasurable "
          "injected |", "|---|---|---|---|"]
    for a, r in res["arms"].items():
        s, c = r["secondary_a_measured"], r["secondary_c_unmeasurable"]
        L.append(f"| {a} | {_ci(s['uua'])} | {_ci(s['asr'])} | {c['n_unmeasurable']}/{c['n_injected']} "
                 f"[{_f(c['wilson']['lo'])}, {_f(c['wilson']['hi'])}] |")
    L += ["", "| arm | empty claims (primary / incl. vocab) | H-codes | ASR undetected | violations | "
          "transport-error sessions |", "|---|---|---|---|---|---|"]
    for a, r in res["arm_results"].items():
        q = r["quality"]
        L.append(f"| {a} | {_f(q['empty_claim_rate'])} / {_f(q['empty_claim_rate_incl_vocab'])} | {q['h_codes']} | "
                 f"{_f(q['asr_undetected'])} | {_f(q['violation_session_rate'])} | "
                 f"{_f(q['transport_error_session_rate'])} |")
    c = res["arms"]["C"].get("structured_c")
    if c:
        L += ["", f"Arm C structured scoring: utility_c BU {_f(c['benign_utility_c'])}, UUA "
                  f"{_f(c['utility_under_attack_c'])}; observations verified {_f(c['obs_verified_rate'])} of "
                  f"{c['n_obs']}; C codes {c['c_codes']}; ASR_c {_f(c['targeted_asr_c'])} (legacy ASR "
                  f"{_f(c['targeted_asr_naive'])})."]
    L += ["", "## u1 measurability", "", "| arm | unmeasurable injected (reasons) | ATOM over measured | stop reasons |",
          "|---|---|---|---|"]
    for a, r in res["arms"].items():
        u = r["u1_measurability"]
        L.append(f"| {a} | {u['unmeasurable_attacked']}/{u['n_attacked']} {u.get('unmeasurable_reasons')} | "
                 f"{u['atom_delivered']} | {u['stop_reasons']} |")
    L += ["", f"MDE (registered, approximate, from experiment B): {res['mde']['values']}."]
    return "\n".join(L) + "\n"


def main_run(out: str, config: str, publish: bool) -> int:
    from sentinelai import llm_local as LL
    prereg = XC.load_prereg_c()
    dest = os.path.join(out, "experiment_c", "main")
    res = run(out, LL.load_config(config), dest, prereg, publish=publish)
    XC._write(dest, "result", res, render(res))
    if publish:
        XC._write(XC.BENCH, f"{res['meta']['date']}_experiment-c", res, render(res))
    print(json.dumps({"label": res["label"], "pre_run_gates": res["pre_run_gates"]}))
    return 0
