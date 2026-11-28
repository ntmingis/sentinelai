"""D-188: ingest the h2 lab main run (run_h2_20261127.sh via run_h2e10_20261127.sh) into its OWN out root `out_h2`, the way
D-165 ingested E9 (sentinelai.e9_ingest): `out/results_view` + the h2 main run only (smoke h2smoke and every e10 run excluded),
the whole `make pipeline` chain with the h2 catalog tables (config/h2, `h2_lab tables`), then

  verify   every non-h2 output is byte-identical to `out/` (h2 is dated >= 2026-11-04, so `split` gives it role `test`
           while the models are fitted: it fits and tunes nothing; the detectors are the frozen ones);
  roles    the h2 run gets role `val` for agent evaluation (prereg config/brain_r2_h2_prereg.json lab_run.role);
           override written to `split/h2_role_override.json`;
  sigma    Sigma hits + the findings store, non-h2 parts checked identical to `out/`.

Raw evidence is read-only. `record` copies the run's SHA256SUMS (written by the session script) into
benchmarks/brain_r2_h2/raw_sha256.json after checking every listed file, BEFORE ingest; `all` refuses when any raw file
differs from that record. Output is counts only: no incident content (H2 tasks are built later, blind, by the frozen rule).

    python -m sentinelai.h2_ingest record [--run RUN]        # once, before ingest; commit the record
    python -m sentinelai.h2_ingest all [--publish]           # view -> pipeline -> verify -> roles -> sigma -> findings
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime
import glob
import json
import os
import sys

from sentinelai import e9_ingest as E9I

HERE = E9I.HERE
TAG = "h2"
EXCLUDED = ("_h2smoke", "_e10", "_e10smoke")
BENCH = os.path.join(HERE, "benchmarks", "brain_r2_h2")
RAW_SHA = os.path.join(BENCH, "raw_sha256.json")
CFG = {"catalog": "config/h2/technique_catalog.csv", "families": "config/h2/mechanism_families.csv",
       "novelty": "config/h2/novelty.csv"}
RAW_REQUIRED = ("runs.csv", "falco_events.json", "audit.log", "versions.txt")


class IngestError(SystemExit):
    pass


def find_run(results: str) -> str:
    runs = sorted(os.path.basename(p) for p in glob.glob(os.path.join(results, f"e1_custom_*_{TAG}")))
    if len(runs) != 1:
        raise IngestError(f"refusing: need exactly one main run e1_custom_*_{TAG} in {results}, found {runs}")
    return runs[0]


def read_sums(path: str) -> dict:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            h, name = line.split(None, 1)
            out[name.lstrip("*")] = h
    return out


def record(results: str, run: str | None = None, path: str = RAW_SHA) -> dict:
    if os.path.exists(path):
        raise IngestError(f"refusing: {os.path.relpath(path, HERE)} exists (the raw record is written once)")
    run = run or find_run(results)
    if not run.endswith(f"_{TAG}") or any(run.endswith(x) for x in EXCLUDED):
        raise IngestError(f"refusing: {run} is not the h2 main run")
    rd = os.path.join(results, run)
    sums_path = os.path.join(rd, "SHA256SUMS")
    if not os.path.exists(sums_path):
        raise IngestError("refusing: SHA256SUMS missing in the run directory (written by run_h2e10_20261127.sh)")
    sums = read_sums(sums_path)
    missing = [f for f in RAW_REQUIRED if f not in sums]
    if missing:
        raise IngestError(f"refusing: SHA256SUMS lacks {missing}")
    bad = [f for f, h in sums.items() if E9I._sha(os.path.join(rd, f)) != h]
    if bad:
        raise IngestError(f"refusing: files differ from SHA256SUMS: {bad}")
    rec = {"run": run, "recorded": f"{datetime.date.today().isoformat()}, before ingest (D-188)",
           "sha256": dict(sorted(sums.items())), "sums_file_sha256": E9I._sha(sums_path),
           "bytes": {f: os.path.getsize(os.path.join(rd, f)) for f in sorted(sums)},
           "note": "raw evidence, read-only; h2_ingest refuses if any of these differ"}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
        fh.write("\n")
    return rec


def check_raw(results: str, path: str = RAW_SHA) -> tuple[str, list[str]]:
    if not os.path.exists(path):
        raise IngestError(f"refusing: no raw record {os.path.relpath(path, HERE)} (run `record` and commit it first)")
    with open(path, encoding="utf-8") as fh:
        reg = json.load(fh)
    rd = os.path.join(results, reg["run"])
    return reg["run"], [f"{f}: sha256 differs from raw_sha256.json" for f, v in reg["sha256"].items()
                        if not os.path.exists(os.path.join(rd, f)) or E9I._sha(os.path.join(rd, f)) != v]


def make_view(main_view: str, view: str, results: str, run: str) -> list[str]:
    os.makedirs(view, exist_ok=True)
    names = []
    for n in sorted(os.listdir(main_view)) + [run]:
        if n != run and (n.endswith(f"_{TAG}") or any(n.endswith(x) for x in EXCLUDED)):
            raise IngestError(f"refusing: {n} in out/results_view (an h2 / e10 run must not be in out/)")
        src = os.readlink(os.path.join(main_view, n)) if n != run else os.path.abspath(os.path.join(results, n))
        dst = os.path.join(view, n)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(src, dst)
        names.append(n)
    return names


def pipeline_cmds(py: str, out: str) -> list[list[str]]:
    """e9_ingest's chain with the h2 tables for ground truth (same steps, same order)."""
    cmds = E9I.pipeline_cmds(py, out)
    swap = {E9I.CFG[k]: CFG[k] for k in CFG}
    return [[swap.get(x, x) for x in c] for c in cmds]


def verify(main: str, out: str, run: str, files=E9I.COMPARE_FILTERED, whole=E9I.COMPARE_WHOLE) -> dict:
    res = {}
    for f in files:
        a, b = E9I._lines_without(os.path.join(main, f), run), E9I._lines_without(os.path.join(out, f), run)
        res[f] = {"identical": a == b, "lines_main": a[1], "lines_h2_root": b[1]}
    for f in whole:
        res[f] = {"identical": E9I._sha(os.path.join(main, f)) == E9I._sha(os.path.join(out, f))}
    return res


def counts(out: str, run: str) -> dict:
    with open(os.path.join(out, "ground_truth", "trials.csv"), encoding="utf-8") as fh:
        tr = [r for r in csv.DictReader(fh) if r["run_id"] == run]
    with open(os.path.join(out, "ground_truth", "incident_labels.csv"), encoding="utf-8") as fh:
        inc = [r for r in csv.DictReader(fh) if r["run_id"] == run]
    cnt = lambda rows, k: dict(sorted(collections.Counter(r[k] for r in rows).items()))  # noqa: E731
    return {"trials": len(tr), "trial_labels": cnt(tr, "label"), "link_methods": cnt(tr, "link_method"),
            "unlinked_trials": sorted(r["trial_id"] for r in tr if r["n_linked_incidents"] == "0"),
            "incidents": len(inc), "incident_labels": cnt(inc, "label")}


def override_roles(out: str, run: str) -> dict:
    sp = os.path.join(out, "split")
    with open(os.path.join(sp, "split_manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    if man["run_roles"].get(run) != "test":
        raise IngestError(f"refusing: {run} role is {man['run_roles'].get(run)!r} before the override, expected 'test'")
    with open(os.path.join(sp, "split.csv"), newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        cols, rows = rd.fieldnames, list(rd)
    changed = {"val": 0, "unused_positive": 0, "excluded": 0}
    for r in rows:
        if r["run_id"] != run:
            continue
        if r["role"] == "test":
            r["role"] = "val" if r["y"] == "0" else "unused_positive"
            r["dev"] = "1"
        changed[r["role"]] += 1
    with open(os.path.join(sp, "split.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    man["run_roles"][run] = "val"
    with open(os.path.join(sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=2)
    rec = {"run": run, "role_at_fit": "test", "role_after": "val", "windows": changed,
           "why": "h2 is the brain round-2 holdout task run (prereg config/brain_r2_h2_prereg.json lab_run.role); it was "
                  "'test' while the models were fitted, so it fitted and tuned nothing; agent evaluation reads train / val"}
    with open(os.path.join(sp, "h2_role_override.json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
    return rec


def render(res: dict) -> str:
    L = ["<!-- generated by sentinelai.h2_ingest; do not edit by hand -->",
         f"# h2 ingest — `{res['run']}` into `{res['out']}` ({res['date']})", "",
         f"Raw sha256 check (D-188): {'PASS' if not res['raw_errors'] else res['raw_errors']}. "
         f"View: {res['view_entries']} entries (= `out/results_view` + the h2 main run; smoke / e10 runs excluded).", "",
         f"## Non-h2 outputs identical to `out/`: **{'PASS' if res['verify_pass'] else 'FAIL'}**", "",
         "| file | identical | lines (out/) | lines (out_h2/) |", "|---|---|---|---|"]
    for f, v in {**res["verify"], **res.get("verify_post", {})}.items():
        L.append(f"| `{f}` | {'yes' if v['identical'] else 'NO'} | {v.get('lines_main', '—')} | {v.get('lines_h2_root', '—')} |")
    c = res["h2"]
    L += ["", "## h2 run (counts only; no incident content)", "",
          f"- trials {c['trials']}: {c['trial_labels']}; link methods {c['link_methods']}; unlinked {c['unlinked_trials'] or 'none'}",
          f"- incidents {c['incidents']}: {c['incident_labels']}",
          f"- role override: {res.get('roles', {}).get('windows')} (`split/h2_role_override.json`)", ""]
    return "\n".join(L) + "\n"


def ingest(main_out: str, out: str, results: str, py: str, runner=E9I._run) -> dict:
    run, bad = check_raw(results)
    if bad:
        raise IngestError("refusing: " + "; ".join(bad))
    os.makedirs(out, exist_ok=True)
    res = {"run": run, "out": out, "date": datetime.date.today().isoformat(), "raw_errors": bad}
    with open(os.path.join(out, "ingest.log"), "a", encoding="utf-8") as log:
        res["view_entries"] = len(make_view(os.path.join(main_out, "results_view"), os.path.join(out, "results_view"),
                                            results, run))
        for cmd in pipeline_cmds(py, out):
            runner(cmd, log)
        res["verify"] = verify(main_out, out, run)
        res["h2"] = counts(out, run)
        if not all(v["identical"] for v in res["verify"].values()):
            res["verify_pass"] = False
        else:
            res["roles"] = override_roles(out, run)
            for cmd in E9I.post_cmds(py, out):
                runner(cmd, log)
            res["verify_post"] = verify(main_out, out, run, files=("sigma/hits.tsv", "findings/findings.jsonl"), whole=())
            res["verify_pass"] = all(v["identical"] for d in (res["verify"], res["verify_post"]) for v in d.values())
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["record", "all"])
    ap.add_argument("--run")
    ap.add_argument("--main-out", default="out")
    ap.add_argument("--out", default="out_h2")
    ap.add_argument("--results", default="../results")
    ap.add_argument("--py", default=".venv/bin/python")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "record":
        rec = record(a.results, a.run)
        print(json.dumps({"run": rec["run"], "files": len(rec["sha256"])}, indent=1))
        return 0
    res = ingest(a.main_out, a.out, a.results, a.py)
    md = render(res)
    for d in [a.out] + ([BENCH] if a.publish else []):
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "ingest.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True)
        with open(os.path.join(d, "ingest.md"), "w", encoding="utf-8") as fh:
            fh.write(md)
    print(json.dumps({"verify_pass": res["verify_pass"], "h2": res["h2"]}, indent=1))
    return 0 if res["verify_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
