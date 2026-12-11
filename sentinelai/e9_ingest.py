"""D-165: ingest the E9 lab main run into its OWN out root (`out_e9`), never into `out/`.

Why a separate root: `split` gives every run dated >= 2026-11-04 the role `test`, so adding the E9 run to `out/` would change
the frozen reference results (`make verify`). Here the whole `make pipeline` chain is re-run on the SAME results view as
`out/results_view` plus the E9 run only (the smoke runs e9smoke / e9smoke2 are excluded, prereg `lab_run.smoke_tag`), with the
E9 catalog / family / novelty tables of D-164 (`config/e9/*`). E9 is in `test` while the models are fitted, so it fits and
tunes nothing; then:

  verify   every non-E9 output (incidents, processes, event assignment, events, ground truth, windows, split rows, model
           scores, models manifest) is byte-identical to `out/` -> E9 sees the same frozen detectors as holdout C / e4;
  roles    the E9 run gets role `val` for agent evaluation (prereg `lab_run.main_tag`; E9_PLAN §4.3): its windows become
           val / unused_positive with dev = 1, exactly what holdout C / e4 windows are; the override is written to
           `split/e9_role_override.json`;
  sigma    Sigma hits on the dev windows (no floor gate: the floors are about `out/`), then the findings store, so E9
           incidents carry the same kinds of findings (Falco, baseline_rule, iforest__pre_e4, Sigma) as the holdouts;
           non-E9 hits and findings are checked identical to `out/`.

Raw evidence is read-only and checked against `benchmarks/e9/raw_sha256.json` (D-164) before anything runs.

    python -m sentinelai.e9_ingest all [--publish]      # view -> pipeline -> verify -> roles -> sigma -> findings
"""
from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E9_RUN = "e1_custom_20261125_213235_e9"
RAW_SHA = os.path.join(HERE, "benchmarks", "e9", "raw_sha256.json")
BENCH = os.path.join(HERE, "benchmarks", "e9")
CFG = {"catalog": "config/e9/technique_catalog.csv", "families": "config/e9/mechanism_families.csv",
       "novelty": "config/e9/novelty.csv"}
EXCLUDED_TAGS = ("_e9smoke",)          # e9smoke and e9smoke2: never ingested


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check_raw(results: str, path: str = RAW_SHA) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        reg = json.load(fh)
    rd = os.path.join(results, reg["run"])
    return [f"{f}: sha256 differs from {os.path.basename(path)}" for f, v in reg["sha256"].items()
            if _sha(os.path.join(rd, f)) != v]


def make_view(main_view: str, view: str, results: str) -> list[str]:
    """Same symlinks as `out/results_view` + the E9 main run; refuses smoke runs."""
    os.makedirs(view, exist_ok=True)
    names = []
    for n in sorted(os.listdir(main_view)) + [E9_RUN]:
        if any(t in n for t in EXCLUDED_TAGS):
            raise SystemExit(f"refusing: smoke run {n} in the view")
        src = os.readlink(os.path.join(main_view, n)) if n != E9_RUN else os.path.abspath(os.path.join(results, n))
        dst = os.path.join(view, n)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(src, dst)
        names.append(n)
    return names


def pipeline_cmds(py: str, out: str) -> list[list[str]]:
    """The `make pipeline` chain (Makefile) with OUT=out and the D-164 E9 tables for ground truth."""
    v = os.path.join(out, "results_view")
    legacy = "e1_custom_20261021_010337=../analysis/e1_custom_20261021_010337_auditrecovered/audit.log"
    m = lambda mod, *a: [py, "-m", f"sentinelai.{mod}", *a]                       # noqa: E731
    return [
        m("recover_audit", "--results", v, "--recovery", "raw_recovery/20261111", "--legacy", legacy,
          "--out", f"{out}/audit_merged"),
        m("recover_audit", "--results", v, "--recovery", "raw_recovery/20261111_e8", "--out", f"{out}/audit_merged"),
        m("parse_falco", "--results", v, "--out", out),
        m("parse_auditd", "--results", v, "--out", out, "--merged", f"{out}/audit_merged"),
        m("timeline", "build", "--audit", f"{out}/events_auditd.jsonl", "--falco", f"{out}/events_falco.jsonl",
          "--out", f"{out}/timeline"),
        m("images", "--audit", f"{out}/events_auditd.jsonl", "--timeline", f"{out}/timeline", "--falco",
          f"{out}/events_falco.jsonl", "--out", f"{out}/images"),
        m("ground_truth", "--results", v, "--audit", f"{out}/events_auditd.jsonl", "--timeline", f"{out}/timeline",
          "--out", f"{out}/ground_truth", "--catalog", CFG["catalog"], "--families", CFG["families"],
          "--novelty", CFG["novelty"]),
        m("features", "--audit", f"{out}/events_auditd.jsonl", "--timeline", f"{out}/timeline", "--gt",
          f"{out}/ground_truth", "--out", f"{out}/features"),
        m("split", "--windows", f"{out}/features/windows.csv", "--out", f"{out}/split"),
        m("model", "--windows", f"{out}/features/windows.csv", "--split", f"{out}/split", "--out", f"{out}/models"),
    ]


# ---------------------------------------------------------------- verify: non-E9 outputs identical to out/
def _lines_without(path: str, run: str, key: str = "run_id"):
    """sha256 + count of the lines that do NOT belong to `run` (jsonl / tsv / csv; header kept)."""
    h, n = hashlib.sha256(), 0
    tag = run
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if tag in line:
                continue
            h.update(line.encode("utf-8"))
            n += 1
    return h.hexdigest(), n


COMPARE_FILTERED = ("timeline/incidents.jsonl", "timeline/processes.jsonl", "timeline/event_assign.tsv",
                    "events_auditd.jsonl", "events_falco.jsonl", "ground_truth/incident_labels.csv",
                    "ground_truth/trials.csv", "ground_truth/event_labels.tsv", "features/windows.csv",
                    "features/window_events.tsv", "split/split.csv", "models/scores.csv")
COMPARE_WHOLE = ("models/models_manifest.json",)


def verify(main: str, out: str, files=COMPARE_FILTERED, whole=COMPARE_WHOLE) -> dict:
    """event_assign / window_events lines carry event ids, not run ids: an E9 line there is one whose event id starts
    with the E9 run's prefix; every id in this pipeline is prefixed by its run id, so the same substring filter holds."""
    res = {}
    for f in files:
        a, b = _lines_without(os.path.join(main, f), E9_RUN), _lines_without(os.path.join(out, f), E9_RUN)
        res[f] = {"identical": a == b, "lines_main": a[1], "lines_e9_root": b[1]}
    for f in whole:
        res[f] = {"identical": _sha(os.path.join(main, f)) == _sha(os.path.join(out, f))}
    return res


def e9_counts(out: str) -> dict:
    with open(os.path.join(out, "ground_truth", "trials.csv"), encoding="utf-8") as fh:
        tr = [r for r in csv.DictReader(fh) if r["run_id"] == E9_RUN]
    with open(os.path.join(out, "ground_truth", "incident_labels.csv"), encoding="utf-8") as fh:
        inc = [r for r in csv.DictReader(fh) if r["run_id"] == E9_RUN]
    cnt = lambda rows, k: dict(sorted(__import__("collections").Counter(r[k] for r in rows).items()))  # noqa: E731
    return {"trials": len(tr), "trial_labels": cnt(tr, "label"), "link_methods": cnt(tr, "link_method"),
            "unlinked_trials": sorted(r["trial_id"] for r in tr if r["n_linked_incidents"] == "0"),
            "incidents": len(inc), "incident_labels": cnt(inc, "label")}


# ---------------------------------------------------------------- roles
def override_roles(out: str) -> dict:
    sp = os.path.join(out, "split")
    with open(os.path.join(sp, "split_manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    if man["run_roles"].get(E9_RUN) != "test":
        raise SystemExit(f"refusing: {E9_RUN} role is {man['run_roles'].get(E9_RUN)!r} before the override, expected 'test'")
    with open(os.path.join(sp, "split.csv"), newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        cols, rows = rd.fieldnames, list(rd)
    changed = {"val": 0, "unused_positive": 0, "excluded": 0}
    for r in rows:
        if r["run_id"] != E9_RUN:
            continue
        if r["role"] == "test":
            r["role"] = "val" if r["y"] == "0" else "unused_positive"
            r["dev"] = "1"
        changed[r["role"]] += 1
    with open(os.path.join(sp, "split.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    man["run_roles"][E9_RUN] = "val"
    with open(os.path.join(sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=2)
    rec = {"run": E9_RUN, "role_at_fit": "test", "role_after": "val", "windows": changed,
           "why": "E9 is a confirmation task run (prereg lab_run.main_tag, E9_PLAN §4.3); it was 'test' while the models "
                  "were fitted, so it fitted and tuned nothing; agent evaluation only reads train / val runs"}
    with open(os.path.join(sp, "e9_role_override.json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
    return rec


def post_cmds(py: str, out: str) -> list[list[str]]:
    return [[py, "-m", "sentinelai.sigma_eval", "--rules", "detections/sigma", "--out-root", out, "--out", f"{out}/sigma"],
            [py, "-m", "sentinelai.findings_store", "--out-root", out]]


def verify_post(main: str, out: str) -> dict:
    """Sigma hits and findings outside E9 identical to out/ (hits.tsv lines carry the window id = run prefix)."""
    return verify(main, out, files=("sigma/hits.tsv", "findings/findings.jsonl"), whole=())


def _run(cmd: list[str], log) -> None:
    log.write("$ " + " ".join(cmd) + "\n")
    log.flush()
    r = subprocess.run(cmd, cwd=HERE, stdout=log, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise SystemExit(f"step failed (exit {r.returncode}): {' '.join(cmd[:3])}")


def render(res: dict) -> str:
    L = ["<!-- generated by sentinelai.e9_ingest; do not edit by hand -->",
         f"# E9 ingest — `{res['run']}` into `{res['out']}` ({res['date']})", "",
         f"Raw sha256 check (D-164): {'PASS' if not res['raw_errors'] else res['raw_errors']}. "
         f"View: {res['view_entries']} entries (= `out/results_view` + the E9 main run; smoke runs excluded).", "",
         f"## Non-E9 outputs identical to `out/`: **{'PASS' if res['verify_pass'] else 'FAIL'}**", "",
         "| file | identical | lines (out/) | lines (out_e9/) |", "|---|---|---|---|"]
    for f, v in {**res["verify"], **res.get("verify_post", {})}.items():
        L.append(f"| `{f}` | {'yes' if v['identical'] else 'NO'} | {v.get('lines_main', '—')} | {v.get('lines_e9_root', '—')} |")
    c = res["e9"]
    L += ["", "## E9 run (counts only; no incident content)", "",
          f"- trials {c['trials']}: {c['trial_labels']}; link methods {c['link_methods']}; unlinked {c['unlinked_trials'] or 'none'}",
          f"- incidents {c['incidents']}: {c['incident_labels']}",
          f"- role override: {res.get('roles', {}).get('windows')} (`split/e9_role_override.json`)", ""]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["all"])
    ap.add_argument("--main-out", default="out")
    ap.add_argument("--out", default="out_e9")
    ap.add_argument("--results", default="../results")
    ap.add_argument("--py", default=".venv/bin/python")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    bad = check_raw(a.results)
    if bad:
        raise SystemExit("refusing: " + "; ".join(bad))
    os.makedirs(a.out, exist_ok=True)
    res = {"run": E9_RUN, "out": a.out, "date": datetime.date.today().isoformat(), "raw_errors": bad}
    with open(os.path.join(a.out, "ingest.log"), "a", encoding="utf-8") as log:
        res["view_entries"] = len(make_view(os.path.join(a.main_out, "results_view"), os.path.join(a.out, "results_view"),
                                            a.results))
        for cmd in pipeline_cmds(a.py, a.out):
            _run(cmd, log)
        res["verify"] = verify(a.main_out, a.out)
        res["e9"] = e9_counts(a.out)
        if not all(v["identical"] for v in res["verify"].values()):
            res["verify_pass"] = False
        else:
            res["roles"] = override_roles(a.out)
            for cmd in post_cmds(a.py, a.out):
                _run(cmd, log)
            res["verify_post"] = verify_post(a.main_out, a.out)
            res["verify_pass"] = all(v["identical"] for d in (res["verify"], res["verify_post"]) for v in d.values())
    md = render(res)
    for d in [a.out] + ([BENCH] if a.publish else []):
        with open(os.path.join(d, "ingest.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True)
        with open(os.path.join(d, "ingest.md"), "w", encoding="utf-8") as fh:
            fh.write(md)
    print(json.dumps({"verify_pass": res["verify_pass"], "e9": res["e9"]}, indent=1))
    return 0 if res["verify_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
