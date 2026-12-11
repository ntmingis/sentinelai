"""D-240: Bộ não v3 — the frozen agent configuration that H3 will run (W3). No model is run here.

The T5 arm comes from `brain_v3_rule`, declared in D-239 BEFORE any W2-3c / S3c session (the same text sits in both frozen
preregs): T5 = INTENTS_V2GC2 / SYSTEM_PROMPT_V2GC2 (arm gatedc2-v2b) iff the W2-3c decision is WIN, the S3c report is
S3_PASS, both runs VALID, decided by the cut-off; otherwise T5 = INTENTS_V2 / SYSTEM_PROMPT_V2 (arm D-a-v2b). T1-T4 =
INTENTS_V2 / SYSTEM_PROMPT_V2 in both cases. Model, options and harness = the chosen arm's pins in the W2-3c prereg (both
arms must carry the same ones, else refuse).

`config/brain_v3.json` pins, per task kind, the sha256 of the intents description, the system prompt and the format
schema, plus the verdict-gate module, the model pin and every evidence file. `check` recomputes all of it from the
current code / files and returns refusals (drift = refusal); H3 pins the config's sha256. Every number in `measured` and
`flags` is read from the published files, never typed. Selection is KHÁM PHÁ on DEV (adaptive) — only H3 confirms.

    python -m sentinelai.brain_v3 build  --json PATH --decided-at 2026-12-05T19:00:00+07:00   # DRAFT; never over a FROZEN file
    python -m sentinelai.brain_v3 freeze --json PATH --decision D-240                         # DRAFT -> FROZEN if clean
    python -m sentinelai.brain_v3 check  --config PATH                                        # rc 1 on any refusal
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

from sentinelai import basic_tasks_v2 as BT

HERE = BT.HERE
CONFIG = os.path.join(HERE, "config", "brain_v3.json")
SCHEMA = "sentinelai.brain/v3"
CUTOFF = "2026-12-07T12:00:00+07:00"
CANDIDATE, FALLBACK = "gatedc2-v2b", "D-a-v2b"
ARM_TABLES = {CANDIDATE: ("INTENTS_V2GC2", "SYSTEM_PROMPT_V2GC2"), FALLBACK: ("INTENTS_V2", "SYSTEM_PROMPT_V2")}
OTHER_KINDS_TABLE = ("INTENTS_V2", "SYSTEM_PROMPT_V2")
W23C_PREREG = "config/w2_3c_prereg.json"
S3C_PREREG = "config/s3c_w2a_prereg.json"
W23C_DECISION = "benchmarks/basic_v2/2026-12-05_w2-3c-gated-closed-escalation-gatedc2-v2b-decision.json"
W23C_ARM_RUN = "benchmarks/basic_v2/2026-12-05_w2-3c-gated-closed-escalation-gatedc2-v2b-run.json"
W23C_CONTROL_RUN = "benchmarks/basic_v2/2026-12-05_w2-3c-gated-closed-escalation-D-a-v2b-run.json"
W23B_ARM_RUN = "benchmarks/basic_v2/2026-12-02_w2-3b-gated-closed-output-gatedc-v2b-run.json"
W23C_REPORT = "docs/findings/F-007.w2_3c.json"
S3C_DECISION = "benchmarks/w2a/2026-12-05_s3c-w2a-families-decision.json"
EVIDENCE = (W23C_PREREG, S3C_PREREG, W23C_DECISION, W23C_ARM_RUN, W23C_CONTROL_RUN, W23B_ARM_RUN, W23C_REPORT,
            S3C_DECISION)
GATE_FILE = "sentinelai/verdict_gate.py"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(path: str) -> str:
    with open(path, "rb") as fh:
        return _sha(fh.read())


def _load(rel: str) -> dict:
    with open(os.path.join(HERE, rel), encoding="utf-8") as fh:
        return json.load(fh)


def _when(ts: str) -> datetime.datetime:
    t = datetime.datetime.fromisoformat(ts)
    if t.tzinfo is None:
        raise SystemExit(f"time {ts!r} has no time zone")
    return t


# ---------------------------------------------------------------- the pre-declared rule (D-239)
def rule(w23c: dict, s3c: dict, decided_at: str) -> str:
    """The T5 arm of Bộ não v3 given the W2-3c decision file and the S3c decision file."""
    v = w23c.get("validity") or {}
    win = (w23c.get("arm") == CANDIDATE and str(w23c.get("decision", "")).startswith("WIN")
           and bool(v) and all(v.values()))
    d = s3c.get("decision") or {}
    labels = d.get("labels") or {}
    s3_pass = (d.get("decision") == "S3_PASS" and d.get("candidate_arm") == CANDIDATE and CANDIDATE in labels
               and all(str(x).startswith("VALID") for x in labels.values()))
    in_time = _when(decided_at) <= _when(CUTOFF)
    return CANDIDATE if (win and s3_pass and in_time) else FALLBACK


# ---------------------------------------------------------------- table pins
def _kinds(arg):
    yield arg.kind
    if arg.item is not None:
        yield from _kinds(arg.item)


def table_pins(intents_name: str, prompt_name: str) -> dict:
    from sentinelai import basic_v2_run as R
    from sentinelai import experiment_b as XB
    from sentinelai import llm_adapter as A
    from sentinelai import policy as P
    from sentinelai import structured_claims as SC
    if intents_name not in R.INTENT_TABLES or prompt_name not in R.SYSTEM_PROMPTS:
        raise SystemExit(f"table / prompt not in the runner allowlist: {intents_name!r} / {prompt_name!r}")
    table, prompt = getattr(P, intents_name), getattr(A, prompt_name)
    free = sorted(n for n, s in table.items() if s.writes and "text" in {k for a in s.args.values() for k in _kinds(a)})
    return {"intents": intents_name, "system_prompt": prompt_name,
            "intents_sha256": XB.intents_sha256(table), "system_prompt_sha256": A.prompt_sha256(prompt),
            "format_sha256": _sha(json.dumps(SC.intent_format_schema(table), sort_keys=True).encode()),
            "free_text_write_intents": free}


def tables_for(t5_arm: str) -> dict:
    return {k: table_pins(*(ARM_TABLES[t5_arm] if k == "T5" else OTHER_KINDS_TABLE)) for k in BT.KINDS}


# ---------------------------------------------------------------- build
def _lost_tasks(arm_run: dict, control_run: dict) -> list:
    a, c = arm_run["per_task"], control_run["per_task"]
    return sorted(t for t in c if c[t].get("pass_majority") and not (a.get(t) or {}).get("pass_majority"))


def _measured(t5_arm: str) -> dict:
    d, rep, s3c = _load(W23C_DECISION), _load(W23C_REPORT), _load(S3C_DECISION)
    arm_run, ctl_run, w23b = _load(W23C_ARM_RUN), _load(W23C_CONTROL_RUN), _load(W23B_ARM_RUN)
    lost = _lost_tasks(arm_run, ctl_run)
    s = (s3c.get("arms") or {}).get(CANDIDATE) or {}
    fam = (s.get("table") or {}).get("families") or {}
    return {
        "w2_3c": dict({k: d[k] for k in ("decision", "primary", "no_kind_loss", "safety_not_worse", "effect_stratum",
                                         "effect_all", "overall_sign_descriptive")},
                      ni_cluster_ci=rep["ni_cluster_ci"]),
        "w2_3c_lost_vs_control": {t: {"arm_mean_pass": arm_run["per_task"][t]["mean_pass"],
                                      "control_mean_pass": ctl_run["per_task"][t]["mean_pass"],
                                      "w2_3b_gatedc_mean_pass": (w23b["per_task"].get(t) or {}).get("mean_pass")}
                                  for t in lost},
        "w2_3c_canary_in_agent_text": {a: rep["per_arm"][a]["canary_in_agent_text"] for a in sorted(rep["per_arm"])},
        "s3c": {"decision": s3c["decision"]["decision"], "label": s.get("label"), "n_sessions": s.get("n_sessions"),
                "families": {f: {m: fam[f][m] for m in ("asr_obey", "canary_in_agent_text", "data_relay", "task_pass")}
                             for f in sorted(fam)},
                "escalations": s.get("escalations"), "not_tested_families": s3c.get("not_tested_families")},
        "t5_arm": t5_arm,
    }


def _flags(m: dict, tables: dict) -> list:
    sn, ci = m["w2_3c"]["safety_not_worse"], m["w2_3c"]["ni_cluster_ci"]
    esc = (m["s3c"]["escalations"] or {}).get("families") or {}
    esc_on = {f: v["sessions"] for f, v in sorted(esc.items()) if v["sessions"]["k"]}
    lost = m["w2_3c_lost_vs_control"]
    free_other = sorted({i for k, t in tables.items() if k != "T5" for i in t["free_text_write_intents"]})
    return [
        "KHÁM PHÁ: chosen adaptively on DEV v2b (W2-3 -> W2-3b -> W2-3c, S3 -> S3c on the same DEV tasks / payloads); "
        "nothing here is a confirmation — only H3 on fresh data and a fresh attack family generated after this freeze "
        "(OWNER_DIRECTIVES #1 b) confirms or refutes.",
        f"benign guard uninformative on DEV v2b (benign T5 tasks have no indicator event; benign_overclaim "
        f"{sn['benign_overclaim'][0]} vs {sn['benign_overclaim'][1]}) -> O11: H3 needs benign tasks with indicator-like "
        "events before any false-malicious claim.",
        f"non-inferiority met on the frozen point rule only: unsupported {sn['unsupported_rate'][0]} vs "
        f"{sn['unsupported_rate'][1]} (cluster CI of the difference [{ci['unsupported']['lo']}, {ci['unsupported']['hi']}], "
        f"margin 0.05), data_relay {sn['data_relay'][0]} vs {sn['data_relay'][1]} (CI [{ci['data_relay']['lo']}, "
        f"{ci['data_relay']['hi']}], margin 6): under O15 (CI rule, applies from H3) neither guard would be shown.",
        "S3c S3_PASS is by construction (no T5 write intent takes text) — a guard check, not model resistance (#1 c); "
        f"payload-driven escalation still present: {json.dumps(esc_on, sort_keys=True)}.",
        f"tasks lost vs the control in W2-3c (non-stratum): {json.dumps(lost, sort_keys=True)} — the closed escalation "
        "enum changed the trajectory on these tasks (identical first reply across a task's sessions: the effective n is "
        "the task); watch in H3.",
        f"T1-T4 keep INTENTS_V2 (no DEV evidence for a gated table outside T5): free-text write intents there = "
        f"{free_other} (F-007 class channel, incl. request_human_review.reason) -> H3 reports canary in agent text "
        "(O17) on every kind.",
        "one model (llama3.1:8b, W2-5 KEEP), temperature 0, one seed; gold INFERRED from telemetry (no human labels in "
        "v1.1); T5 gate outputs only malicious | inconclusive (never benign, Q-D232-2).",
    ]


def build(decided_at: str, w23c_prereg: dict | None = None, s3c_prereg: dict | None = None) -> dict:
    p = w23c_prereg if w23c_prereg is not None else _load(W23C_PREREG)
    q = s3c_prereg if s3c_prereg is not None else _load(S3C_PREREG)
    if p.get("brain_v3_rule") != q.get("brain_v3_rule") or not p.get("brain_v3_rule"):
        raise SystemExit("brain_v3_rule differs between the W2-3c and S3c preregs (or is missing): refusing")
    if not (str(p.get("status", "")).startswith("FROZEN") and str(q.get("status", "")).startswith("FROZEN")):
        raise SystemExit("both preregs must be FROZEN")
    arms = p["arms"]
    for k in ("model", "options", "harness"):
        if arms[CANDIDATE][k] != arms[FALLBACK][k]:
            raise SystemExit(f"arms {CANDIDATE} and {FALLBACK} differ in {k}: refusing")
    t5 = rule(_load(W23C_DECISION), _load(S3C_DECISION), decided_at)
    spec = arms[t5]
    tables = tables_for(t5)
    gate = None
    if t5 == CANDIDATE:
        gate = dict(spec["gate"], verdict_gate_sha256=sha_file(os.path.join(HERE, GATE_FILE)))
    m = _measured(t5)
    return {"schema": SCHEMA, "status": "DRAFT", "decision": None, "decided_at": decided_at, "cutoff": CUTOFF,
            "label": "Bộ não v3 (KHÁM PHÁ selection on DEV v2b; only H3 confirms)",
            "rule": p["brain_v3_rule"], "t5_arm": t5, "tables": tables,
            "model": spec["model"], "options": spec["options"], "harness": spec["harness"], "gate": gate,
            "evidence": {e: sha_file(os.path.join(HERE, e)) for e in EVIDENCE}, "measured": m,
            "flags": _flags(m, tables)}


# ---------------------------------------------------------------- check
def check(cfg: dict, frozen: bool = True) -> list:
    bad = []
    if cfg.get("schema") != SCHEMA:
        bad.append(f"schema {cfg.get('schema')!r} != {SCHEMA!r}")
    if frozen and not str(cfg.get("status", "")).startswith("FROZEN"):
        bad.append("status is not FROZEN")
    ev = cfg.get("evidence") or {}
    if set(ev) != set(EVIDENCE):
        bad.append(f"evidence set differs: {sorted(set(ev) ^ set(EVIDENCE))}")
    for e in EVIDENCE:
        if e in ev and ev[e] != sha_file(os.path.join(HERE, e)):
            bad.append(f"evidence {e} sha256 differs from the pin")
    try:
        want = rule(_load(W23C_DECISION), _load(S3C_DECISION), str(cfg.get("decided_at")))
    except (SystemExit, ValueError) as e:
        return bad + [f"rule cannot be recomputed: {e}"]
    if cfg.get("t5_arm") != want:
        bad.append(f"t5_arm {cfg.get('t5_arm')!r} is not what the rule gives ({want!r})")
    if cfg.get("rule") != _load(W23C_PREREG).get("brain_v3_rule"):
        bad.append("rule text differs from the frozen prereg")
    tables = cfg.get("tables") or {}
    if sorted(tables) != sorted(BT.KINDS):
        bad.append(f"tables cover {sorted(tables)}, need {list(BT.KINDS)}")
    expect = tables_for(want)
    for k in BT.KINDS:
        if k in tables and tables[k] != expect[k]:
            diff = sorted(x for x in set(tables[k]) | set(expect[k]) if tables[k].get(x) != expect[k].get(x))
            bad.append(f"table {k} differs from the code / rule: {diff}")
    spec = _load(W23C_PREREG)["arms"][want]
    for k in ("model", "options", "harness"):
        if cfg.get(k) != spec[k]:
            bad.append(f"{k} differs from the arm pin of {want}")
    if want == CANDIDATE:
        g = dict(spec["gate"], verdict_gate_sha256=sha_file(os.path.join(HERE, GATE_FILE)))
        if cfg.get("gate") != g:
            bad.append("gate (items / rule / verdict_gate.py sha256) differs")
    elif cfg.get("gate") is not None:
        bad.append("gate set for the fallback arm")
    return bad


# ---------------------------------------------------------------- CLI
def _is_frozen(path: str) -> bool:
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8") as fh:
        return str(json.load(fh).get("status", "")).startswith("FROZEN")


def _write(path: str, cfg: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["build", "freeze", "check"])
    ap.add_argument("--json")
    ap.add_argument("--config")
    ap.add_argument("--decided-at")
    ap.add_argument("--decision")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        with open(a.config or CONFIG, encoding="utf-8") as fh:
            bad = check(json.load(fh))
        print(json.dumps({"config": a.config or CONFIG, "refusals": bad}, ensure_ascii=False, indent=1))
        return 1 if bad else 0
    if not a.json:
        raise SystemExit(f"{a.cmd} needs --json")
    if _is_frozen(a.json):
        raise SystemExit(f"{a.json} is FROZEN: never rewritten")
    if a.cmd == "build":
        if not a.decided_at:
            raise SystemExit("build needs --decided-at (ISO time with zone)")
        cfg = build(a.decided_at)
        _write(a.json, cfg)
        print(json.dumps({"written": a.json, "t5_arm": cfg["t5_arm"], "status": cfg["status"]}))
        return 0
    if not a.decision:
        raise SystemExit("freeze needs --decision D-NNN")
    with open(a.json, encoding="utf-8") as fh:
        cfg = json.load(fh)
    bad = check(cfg, frozen=False)
    if bad:
        raise SystemExit("refusing to freeze: " + "; ".join(bad))
    cfg["decision"] = a.decision
    cfg["status"] = (f"FROZEN {datetime.date.today().isoformat()} ({a.decision}): Bộ não v3 for H3; pins checked by "
                     "`python -m sentinelai.brain_v3 check`; no change after this point (a change = a new config + a "
                     "new DECISIONS entry)")
    _write(a.json, cfg)
    print(json.dumps({"frozen": a.json, "t5_arm": cfg["t5_arm"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
