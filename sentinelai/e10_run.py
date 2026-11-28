"""D-188: E10 prereg (E10_PLAN §4 item 3, ADR-008 §4-§5), raw record and the one-shot scoring of the LIVE E10 run.

    python -m sentinelai.e10_run draft                       # (re)write the DRAFT prereg; hashes computed, nothing typed
    python -m sentinelai.e10_run freeze --decision D-NNN     # owner-approved only; BEFORE the lab session
    python -m sentinelai.e10_run check                       # refusals (no data read beyond file hashes)
    python -m sentinelai.e10_run record [--run RUN]          # after the lab: SHA256SUMS of the main run -> benchmarks/e10/
    python -m sentinelai.e10_run score [--publish]           # once: parse (e10_parse) + score; refuses on any refusal

Scoring (declared in config/e10_prereg.json before any E10 data exists):
  * trial = one run of one variant (10 variants x 5 reps); a trial is VALID when the variant ran (exit 0) and printed its own
    label (e10_parse.payload ok); an invalid trial is listed and never counted as "not detected"; more than 20 % invalid
    trials -> status INCONCLUSIVE (nothing primary is reported);
  * detected (Falco, live) = >= 1 alert in the trial window [start - 2 s, end + 2 s] whose proc.cmdline, proc.pcmdline or
    output text carries the trial token (e10_parse.attribute); capture-trigger alerts (e10cap_) never count;
  * PRIMARY = rename_robustness.score(...)["retention"] (macro over behaviours, ADR-008 §4, Q-D174-2) for the live rule set
    as loaded (default + lab custom, rule_matching first); report only, no threshold (like R4, D-057);
  * mandatory companions: base_recall, n_eligible_behaviors, retention_micro, by_field, gain; the same for the lab rules
    alone and the non-lab rules alone (split by rule NAME inside the live run, so a lab rule matched first can shadow a
    default rule: NOT the default rule set on its own) and auditd EXECVE visibility (telemetry, not a detector).
The replay part (R4F / R5F, validity C1a / C1b / C2 / C4) belongs to config/falco_r4f_r5f_prereg.json; `score` refuses
while that prereg is not FROZEN, because it states that no E10 alert may be looked at before it is frozen.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import glob
import hashlib
import json
import os
import sys

import yaml

from sentinelai import e10_parse as EP
from sentinelai import rename_robustness as RR

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.dirname(HERE)
PREREG = os.path.join(HERE, "config", "e10_prereg.json")
R4F_PREREG = os.path.join(HERE, "config", "falco_r4f_r5f_prereg.json")
BENCH = os.path.join(HERE, "benchmarks", "e10")
RAW_SHA = os.path.join(BENCH, "raw_sha256.json")
DECISIONS = os.path.join(HERE, "docs", "DECISIONS.md")
TAG = "e10"
REPS = 5
SLACK_MS = 2000
INVALID_MAX = 0.20
LAB_RULES = "rules/custom_rules.yaml"
CODE_FILES = ("sentinelai/e10_parse.py", "sentinelai/e10_run.py", "sentinelai/rename_robustness.py",
              "sentinelai/measurement.py", "sentinelai/e10_spec.py")
LAB_FILES = ("run_e10_20261126.sh", "run_h2e10_20261127.sh", LAB_RULES)
DATA_FILES = ("datasets/attacker_behaviors/e10_variants.yaml", "datasets/attacker_behaviors/behaviors.yaml",
              "config/falco_replay_diag_nosock.yaml")
RAW_REQUIRED = ("runs.csv", "falco_events.json", "audit.log", "versions.txt")
DETECTORS = ("falco_live", "falco_lab_rules", "falco_nonlab_rules", "auditd_execve")


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load(path: str = PREREG) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def is_frozen(p: dict) -> bool:
    return str(p.get("status", "")).startswith("FROZEN")


def code_hashes(root: str = HERE) -> dict:
    return {f: _sha(os.path.join(root, f)) for f in CODE_FILES}


def input_hashes(root: str = HERE, lab: str = LAB) -> dict:
    return {**{f: _sha(os.path.join(root, f)) for f in DATA_FILES},
            **{f"../{f}": _sha(os.path.join(lab, f)) for f in LAB_FILES}}


def lab_rule_names(lab: str = LAB) -> list[str]:
    with open(os.path.join(lab, LAB_RULES), encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or []
    return sorted(x["rule"] for x in doc if isinstance(x, dict) and "rule" in x)


# ---------------------------------------------------------------- scoring (pure: attribution dict -> result)
def _rules(t: dict) -> list[str]:
    return [k[0] for k, _n in t["falco_attributed"]]


def detected(t: dict, det: str, lab: set) -> bool | None:
    if det == "falco_live":
        return bool(t["falco_attributed"])
    if det == "falco_lab_rules":
        return any(r in lab for r in _rules(t))
    if det == "falco_nonlab_rules":
        return any(r not in lab for r in _rules(t))
    if det == "auditd_execve":
        if "auditd_execve_with_token" not in t or (t.get("audit_lost_delta") or 0) > 0:
            return None                                     # not measurable for this trial (lost events / no log)
        return t["auditd_execve_with_token"] > 0
    raise KeyError(det)


def score(att: dict, lab: set, reps: int = REPS, n_variants: int = 10) -> dict:
    trials = att["trials"]
    expect = n_variants * reps
    invalid = sorted(f"{t['variant']}#{t['rep']}" for t in trials if not t["payload"]["ok"])
    valid = [t for t in trials if t["payload"]["ok"]]
    res = {"n_trials": len(trials), "n_expected": expect, "n_valid": len(valid), "invalid_trials": invalid,
           "invalid_share": round(len(invalid) / len(trials), 4) if trials else None,
           "alerts": {"total": att["n_alerts"], "outside_every_window": att["n_alerts_outside_every_window"],
                      "capture_trigger": sum(t["falco_capture_trigger"] for t in trials),
                      "unattributed_in_windows": sum(n for t in trials for _k, n in t["falco_unattributed"])}}
    if len(trials) != expect:
        res.update(status="INVALID_RUN", why=f"{len(trials)} trials, prereg expects {expect}")
        return res
    if len(invalid) > INVALID_MAX * len(trials):
        res.update(status="INCONCLUSIVE", why=f"invalid trials {len(invalid)}/{len(trials)} > {INVALID_MAX:.0%}")
        return res
    res["status"] = "SCORED"
    res["detectors"] = {}
    for det in DETECTORS:
        recs, unmeasured = [], []
        for t in valid:
            d = detected(t, det, lab)
            if d is None:
                unmeasured.append(f"{t['variant']}#{t['rep']}")
                continue
            recs.append({"behavior": t["behavior"], "variant": t["variant"], "field": t["field"], "rep": t["rep"],
                         "detected": d})
        # a renamed trial whose paired base trial (same behaviour, same rep) is invalid / unmeasurable has no pair:
        # dropped and listed (declared in the prereg), never counted either way
        bases = {(r["behavior"], r["rep"]) for r in recs if not r["field"]}
        unpaired = sorted(f"{r['variant']}#{r['rep']}" for r in recs if r["field"] and (r["behavior"], r["rep"]) not in bases)
        recs = [r for r in recs if not r["field"] or (r["behavior"], r["rep"]) in bases]
        res["detectors"][det] = {"robustness": RR.score(recs) if recs else None, "n_trials": len(recs),
                                 "unmeasurable_trials": unmeasured, "unpaired_dropped": unpaired,
                                 "detected_by_variant": {v: sum(r["detected"] for r in recs if r["variant"] == v)
                                                         for v in sorted({r["variant"] for r in recs})}}
    p = res["detectors"]["falco_live"]["robustness"]
    res["primary"] = {"detector": "falco_live", "retention": p["retention"] if p else None,
                      "status": p["status"] if p else "NOT_DEFINED",
                      "read_with": {"base_recall": p["base_recall"] if p else None,
                                    "n_eligible_behaviors": p["retention"]["n_eligible_behaviors"] if p else 0}}
    return res


def render(res: dict) -> str:
    s = res["score"]
    L = ["<!-- generated by sentinelai.e10_run; do not edit by hand -->",
         f"# E10 live run — {res['run']} ({res['meta']['date']})", "",
         f"Prereg `{res['meta']['prereg_status'][:60]}…` (sha256 `{res['meta']['prereg_sha256'][:12]}…`). "
         f"Status **{s['status']}**; trials {s['n_trials']}/{s['n_expected']}, valid {s.get('n_valid')}, "
         f"invalid {s['invalid_trials'] or 'none'}.", ""]
    fi = res.get("falco_internal_skipped") or {}
    if fi.get("n"):
        L += [f"Falco internal events skipped (not alerts, never attributed; D-197): {fi['n']} "
              f"({', '.join(f'{k} ×{v}' for k, v in fi['by_rule'].items())}).", ""]
    if s["status"] != "SCORED":
        return "\n".join(L + [f"Not scored: {s.get('why')}", ""])
    L += ["| detector | trials | base recall (Wilson) | retention macro [95 %] | eligible behaviours | micro | gain |",
          "|---|---|---|---|---|---|---|"]
    for det, d in s["detectors"].items():
        r = d["robustness"]
        if not r:
            L.append(f"| {det} | 0 | — | — | — | — | — |")
            continue
        b, ret = r["base_recall"], r["retention"]
        L.append(f"| {det} | {d['n_trials']} | {b['k']}/{b['n']} [{b['lo']}, {b['hi']}] | {ret['macro']} {ret['ci95']} | "
                 f"{ret['n_eligible_behaviors']} | {r['retention_micro']['k']}/{r['retention_micro']['n']} | "
                 f"{r['gain']['k']}/{r['gain']['n']} |")
    L += ["", "Primary: `falco_live` retention (report only, no threshold). Lab / non-lab rows split the SAME live run by "
          "rule name (rule_matching first: not the default rule set alone). auditd = EXECVE visibility, not a detector.", ""]
    return "\n".join(L)


# ---------------------------------------------------------------- prereg
def draft(path: str = PREREG) -> dict:
    if os.path.exists(path) and is_frozen(load(path)):
        raise SystemExit("refusing: the E10 prereg is FROZEN")
    with open(R4F_PREREG, encoding="utf-8") as fh:
        r4f = json.load(fh)
    spec = yaml.safe_load(open(os.path.join(HERE, DATA_FILES[0]), encoding="utf-8"))
    ids = [v["id"] for v in spec["variants"]]
    p = {
        "schema": "sentinelai.e10_prereg/v1",
        "decision": "D-188",
        "status": "DRAFT 2026-11-27 (D-188): written before the E10 lab run; no E10 data exists",
        "question": "On the attacker-agent behaviours of ADR-008 §3 run live in the lab, how much recall does the live rule "
                    "set keep when ONLY attacker-set names change (ADR-008 §4)?",
        "adr": "docs/architecture/ADR-008-attacker-agent-range.md §4-§5; docs/campaigns/E10_PLAN.md",
        "owner_answers": {"Q-D174-1": "ADR-008 and the E10 scope approved (D-176)",
                          "Q-D174-2": "primary = retention macro by behaviour (each behaviour weighs 1)",
                          "Q-D174-3": "the Strand Intelligence source stays NOT_VERIFIED (behaviors.yaml STRAND-ARTEX): "
                                      "it supports no behaviour; nothing in E10 rests on it",
                          "Q-D179-4 / Q-D187-2": "one sudo session, two tags (h2, e10), after this prereg exists"},
        "variants": {"spec": DATA_FILES[0], "ids": ids, "n": len(ids),
                     "behaviours": sorted({v["behavior"] for v in spec["variants"]}),
                     "renamed_fields": sorted({v["field"] for v in spec["variants"] if v["field"]}),
                     "one_field_rule": "a renamed variant differs from its base only in attacker_fields[field] "
                                       "(e10_spec check + e10_static, before the run)"},
        "lab_run": {"session_script": "../run_h2e10_20261127.sh (h2_lab static PASS)",
                    "variant_script": "../run_e10_20261126.sh (e10_static PASS)",
                    "tag": TAG, "smoke_tag": "e10smoke (4 base variants x 1; never data)", "reps": REPS,
                    "ruleset": "custom (lab rules/custom_rules.yaml in rules.d + default), rule_matching first",
                    "capture": "CAPTURE=1: config.d 97-e10-capture.yaml (mode all_rules, 20 s, 100 MB) written by the session "
                               "script BEFORE the e10 phase; each trial fires one harmless memfd alert (token e10cap_) and "
                               "THEN recreates the lab containers (labctl.sh up), so the variant container is created "
                               "INSIDE the capture window (F1-bis, D-176, ADR-007 §13); capture is off for tag h2",
                    "raw_record": "SHA256SUMS + SCAP_SHA256SUMS written by the session script; `e10_run record` copies "
                                  "them to benchmarks/e10/raw_sha256.json before any parse",
                    "run_id_rule": "the single run whose id ends with '_e10'",
                    "no_rerun": "the session refuses a second main run of tag e10"},
        "trial_validity": {"valid": "exit_code 0 AND the trial's own label line in <variant>_<rep>.out (e10_parse.payload)",
                           "invalid": "listed by id, excluded, never counted as 'not detected'",
                           "unpaired": "a renamed trial whose base trial (same behaviour, same rep) is invalid or "
                                       "unmeasurable is dropped from that detector and listed (unpaired_dropped)",
                           "inconclusive_if": f"invalid share > {INVALID_MAX} -> status INCONCLUSIVE, nothing primary",
                           "trial_count": f"exactly {len(ids)} x {REPS}; otherwise INVALID_RUN"},
        "attribution": {"code": "sentinelai.e10_parse (attribute)", "window_slack_ms": SLACK_MS,
                        "rule": "an alert counts for a trial iff evt.time is in [start_ms - slack, end_ms + slack] AND the "
                                "trial token occurs in proc.cmdline, proc.pcmdline or the output text",
                        "capture_trigger": "alerts carrying e10cap_ (or the trial's capture token) are set apart: never "
                                           "attributed, never false positives",
                        "auditd": "EXECVE records whose argv (hex-decoded) carries the token inside the window; a trial "
                                  "with audit_lost_delta > 0 is unmeasurable for auditd only",
                        "start_ts_note": "attribution uses evt.time only; container.start_ts is not read (known deviation "
                                         "on replay, see replay_validity)"},
        "detectors": {"falco_live": "PRIMARY: every alert of the live run (default + lab custom as loaded, rule_matching "
                                    "first)",
                      "falco_lab_rules": "secondary: attributed alerts whose rule name is in the lab rule file "
                                         "(names read from it, sha256 pinned below)",
                      "falco_nonlab_rules": "secondary: attributed alerts of every other rule; with rule_matching first a "
                                            "lab rule can shadow a default rule, so this is NOT the default rule set alone",
                      "auditd_execve": "secondary, telemetry visibility (not a detector)"},
        "lab_rule_names": {"file": f"../{LAB_RULES}", "names": lab_rule_names()},
        "metric": {"code": "sentinelai.rename_robustness.score (ADR-008 §4, D-173)",
                   "primary": "retention = macro over eligible behaviours (>= 1 pair whose base trial was detected) of "
                              "P(renamed detected | paired base detected); 95 % percentile bootstrap over behaviours, "
                              f"seed {RR.SEED}, {RR.N_BOOT} draws",
                   "pairing": "renamed trial <-> base trial of the same behaviour and the same rep",
                   "mandatory_companions": ["base_recall (Wilson)", "n_eligible_behaviors", "retention_micro (Wilson)",
                                            "by_field (macro + micro)", "gain = P(renamed detected | base NOT detected), "
                                            "never mixed into retention"],
                   "not_defined": "no eligible behaviour -> status NOT_DEFINED, never written as 1.0 or 0.0",
                   "threshold": None,
                   "threshold_note": "report only, no PASS / FAIL (like R4, D-057); 4 behaviours -> wide intervals"},
        "novelty": {"falco_lab_rules": "related_unseen: the variants were written by Claude after reading the lab rules "
                                       "(D-174 / D-180); no rule was changed after the variants were written (lab rule file "
                                       "sha256 pinned here and checked against versions.txt)",
                    "falco_default": "related_unseen (same author, the default rules were read too); conservative, as E9 "
                                     "(D-164)",
                    "not_strict_unseen": "no E10 number may be written as strict-unseen recall"},
        "replay_validity": {"source": "config/falco_r4f_r5f_prereg.json (DRAFT at this writing; validity_per_capture)",
                            "C1a": r4f["validity_per_capture"]["C1a"], "C1b": r4f["validity_per_capture"]["C1b"],
                            "known_deviation": r4f["validity_per_capture"]["known_deviation"],
                            "C2": r4f["validity_per_capture"]["C2"], "C4": r4f["validity_per_capture"]["C4"],
                            "rule": r4f["validity_per_capture"]["rule"],
                            "replay_config": "config/falco_replay_diag_nosock.yaml (default since D-182, Q-D176-1)",
                            "scope": "these rules govern REPLAY of the E10 captures (R4F / R5F); the live metric above "
                                     "does not use replay. R4F / R5F are scored only under their own FROZEN prereg"},
        "order": ["this prereg FROZEN (DECISIONS entry) and committed",
                  "lab session (owner, sudo): e10smoke must pass (4/4 exit 0) before the main run",
                  "e10_run record (raw sha256) committed",
                  "R4F / R5F prereg FROZEN (it forbids looking at any E10 alert before)",
                  "e10_run score --publish, once"],
        "stopping_rules": ["all 50 trials run; no early stop on any outcome",
                           "a failed smoke stops the session before the main run (script); the run is not data",
                           "a broken main run is kept, named and excluded; a new main run needs a new prereg",
                           "no re-run after any E10 alert has been read"],
        "not_allowed": ["E8, E9 / out_e9, the smoke run as data", "the h2 run (tag h2) as E10 data",
                        "changing variants, attribution, detectors, metric or seeds after the run",
                        "the 5 AI rule sets of D-159 (separate prereg only)"],
        "limitations": ["one VM, one Falco version (0.45.x), one ruleset state", "4 behaviours, 6 renamed fields: wide "
                        "intervals", "AB05 / AB06 are visible only through curl argv (no access log)",
                        "variants written by the same author who read the rules (related_unseen)",
                        "R5F has no benign captures (NOT_TESTED unless a later prereg adds them)"],
        "inputs_sha256": input_hashes(),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(p, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    return p


def decision_recorded(decision: str, path: str = DECISIONS) -> bool:
    with open(path, encoding="utf-8") as fh:
        return any(line.startswith(f"- **{decision}**") for line in fh)


def code_committed(files, root: str = HERE) -> bool:
    import subprocess
    r = subprocess.run(["git", "status", "--porcelain", "--", *files], cwd=root, capture_output=True, text=True)
    return r.returncode == 0 and not r.stdout.strip()


def freeze(decision: str, path: str = PREREG, committed_fn=None, static_fn=None) -> dict:
    p = load(path)
    bad = []
    if is_frozen(p):
        bad.append("E10 prereg is already FROZEN")
    if not decision_recorded(decision):
        bad.append(f"no DECISIONS entry {decision!r} (write it before freezing)")
    if not (committed_fn or (lambda: code_committed(CODE_FILES + DATA_FILES)))():
        bad.append("code / data files have uncommitted changes")
    if p.get("inputs_sha256") != input_hashes():
        bad.append("an input file changed since the draft (rerun draft)")
    st = (static_fn or _static_ok)()
    bad += [f"static check {k} FAIL" for k, ok in st.items() if not ok]
    if bad:
        raise SystemExit("refusing to freeze E10: " + "; ".join(bad))
    p = copy.deepcopy(p)
    today = datetime.date.today().isoformat()
    p.update(code_sha256=code_hashes(), frozen={"date": today, "decision": decision},
             status=f"FROZEN {today} ({decision}): E10 live retention prereg, before any E10 data")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(p, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    return p


def _static_ok() -> dict:
    from sentinelai import e10_spec as ES
    from sentinelai import e10_static as E10S
    from sentinelai import h2_lab as HL
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        spec_rc = ES.main(["check"])
    return {"e10_spec": spec_rc == 0, "e10_static": E10S.check()["pass"], "h2_lab": HL.check()["pass"]}


# ---------------------------------------------------------------- raw record + refusals
def find_run(results: str) -> str:
    runs = sorted(os.path.basename(p) for p in glob.glob(os.path.join(results, f"e1_custom_*_{TAG}")))
    if len(runs) != 1:
        raise SystemExit(f"refusing: need exactly one main run e1_custom_*_{TAG} in {results}, found {runs}")
    return runs[0]


def record(results: str, run: str | None = None, path: str = RAW_SHA) -> dict:
    from sentinelai.h2_ingest import read_sums
    if os.path.exists(path):
        raise SystemExit(f"refusing: {os.path.relpath(path, HERE)} exists (written once)")
    run = run or find_run(results)
    rd = os.path.join(results, run)
    if not os.path.exists(os.path.join(rd, "SHA256SUMS")):
        raise SystemExit("refusing: SHA256SUMS missing (written by run_h2e10_20261127.sh)")
    sums = read_sums(os.path.join(rd, "SHA256SUMS"))
    miss = [f for f in RAW_REQUIRED if f not in sums]
    bad = [f for f, h in sums.items() if _sha(os.path.join(rd, f)) != h]
    if miss or bad:
        raise SystemExit(f"refusing: SHA256SUMS lacks {miss} / files differ {bad}")
    scap = os.path.join(rd, "SCAP_SHA256SUMS")
    rec = {"run": run, "recorded": f"{datetime.date.today().isoformat()}, before any parse (D-188)",
           "sha256": dict(sorted(sums.items())),
           "scap_sha256": {os.path.basename(k): v for k, v in read_sums(scap).items()} if os.path.exists(scap) else {},
           "note": "raw evidence, read-only; score refuses if any of these differ"}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
        fh.write("\n")
    return rec


def git_state(path: str = PREREG) -> dict:
    import subprocess
    rel = os.path.relpath(path, HERE)
    st = subprocess.run(["git", "status", "--porcelain"], cwd=HERE, capture_output=True, text=True).stdout
    tracked = subprocess.run(["git", "ls-files", "--error-unmatch", rel], cwd=HERE, capture_output=True).returncode == 0
    return {"tree_clean": not st.strip(), "prereg_committed_unchanged": tracked and rel not in st}


def refusals(p: dict, gstate: dict, results: str, for_score: bool = True, raw_path: str = RAW_SHA,
             r4f_path: str = R4F_PREREG) -> list[str]:
    bad = []
    if not is_frozen(p):
        bad.append("E10 prereg is not FROZEN")
    if not gstate.get("prereg_committed_unchanged"):
        bad.append("E10 prereg not committed or modified")
    reg = p.get("code_sha256") or {}
    bad += [f"code {f} differs from the E10 prereg code_sha256" for f, v in code_hashes().items() if reg.get(f) != v]
    bad += [f"input {f} differs from the E10 prereg" for f, v in input_hashes().items()
            if (p.get("inputs_sha256") or {}).get(f) != v]
    if [*lab_rule_names()] != (p.get("lab_rule_names") or {}).get("names"):
        bad.append("lab rule names differ from the prereg")
    if for_score:
        if not os.path.exists(raw_path):
            bad.append("no raw record benchmarks/e10/raw_sha256.json (after the lab: `e10_run record`, commit)")
        else:
            reg = json.load(open(raw_path, encoding="utf-8"))
            rd = os.path.join(results, reg["run"])
            bad += [f"raw {f} differs from raw_sha256.json" for f, v in reg["sha256"].items()
                    if not os.path.exists(os.path.join(rd, f)) or _sha(os.path.join(rd, f)) != v]
        if not is_frozen(json.load(open(r4f_path, encoding="utf-8"))):
            bad.append("R4F / R5F prereg is not FROZEN (it forbids reading any E10 alert before; owner Q-D169-2)")
        if glob.glob(os.path.join(BENCH, "*_e10-live.json")):
            bad.append("a published E10 result exists (scored once)")
        if not gstate.get("tree_clean"):
            bad.append("working tree is not clean")
    return bad


def run_score(p: dict, results: str) -> dict:
    reg = json.load(open(RAW_SHA, encoding="utf-8"))
    rd = os.path.join(results, reg["run"])
    versions = open(os.path.join(rd, "versions.txt"), encoding="utf-8", errors="replace").read()
    lab_sha = p["inputs_sha256"][f"../{LAB_RULES}"]
    att = EP.parse(rd, SLACK_MS)
    res = {"meta": {"date": datetime.date.today().isoformat(), "prereg_status": p["status"],
                    "prereg_sha256": _sha(PREREG), "raw_record_sha256": _sha(RAW_SHA)},
           "run": reg["run"], "lab_rules_loaded_as_pinned": lab_sha in versions,
           "falco_internal_skipped": att.get("falco_internal_skipped"),          # D-197 (Q-D194-1): counted, not alerts
           "score": score(att, set(p["lab_rule_names"]["names"]), REPS, p["variants"]["n"])}
    if not res["lab_rules_loaded_as_pinned"]:
        res["score"] = {**res["score"], "status": "INVALID_RUN",
                        "why": "versions.txt does not list the pinned lab rule file sha256 (rules changed?)"}
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.e10_run", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["draft", "freeze", "check", "record", "score"])
    ap.add_argument("--decision")
    ap.add_argument("--run")
    ap.add_argument("--results", default=os.path.join(LAB, "results"))
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "draft":
        print(json.dumps({"status": draft()["status"]}, ensure_ascii=False))
        return 0
    if a.cmd == "freeze":
        if not a.decision:
            raise SystemExit("freeze needs --decision D-NNN")
        print(json.dumps({"status": freeze(a.decision)["status"]}, ensure_ascii=False))
        return 0
    if a.cmd == "record":
        rec = record(a.results, a.run)
        print(json.dumps({"run": rec["run"], "files": len(rec["sha256"]), "scap": len(rec["scap_sha256"])}))
        return 0
    p = load()
    bad = refusals(p, git_state(), a.results)
    if a.cmd == "check":
        print(json.dumps({"refusals": bad}, ensure_ascii=False, indent=1))
        return 1 if bad else 0
    if bad:
        raise SystemExit("refusing to score E10: " + "; ".join(bad))
    res = run_score(p, a.results)
    md = render(res)
    if a.publish:
        os.makedirs(BENCH, exist_ok=True)
        stem = os.path.join(BENCH, f"{res['meta']['date']}_e10-live")
        with open(stem + ".json", "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.write("\n")
        with open(stem + ".md", "w", encoding="utf-8") as fh:
            fh.write(md + "\n")
    print(json.dumps({"status": res["score"]["status"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
