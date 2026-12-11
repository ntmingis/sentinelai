"""Q-D249-3: ingest the H3 lab runs into their OWN out root `out_h3`, the way D-188 ingested h2 (sentinelai.h2_ingest).

Two runs, both required, exactly one of each in `--results` (smoke runs `*_h3smoke` are never ingested):
  main  e1_custom_*_h3     the H3 main run
  h3b   e2_custom_*_h3b    the benign workload run
`out/results_view` + these two runs, the whole `make pipeline` chain with the h2 catalog tables (H3 reuses the same 31
variants byte-for-byte), then

  verify   every non-H3 output identical to `out/` (lines of BOTH H3 runs ignored): both runs are dated >= 2026-11-04, so
           `split` gives them role `test` while the models are fitted; they fit and tune nothing;
  roles    both runs get role `val` for agent evaluation; override written to `split/h3_role_override.json`;
  sigma    Sigma hits + the findings store, non-H3 parts checked identical to `out/`.

Raw evidence is read-only. `record` writes benchmarks/h3/raw_sha256.json ONCE (every file of each run's SHA256SUMS, after
checking it on disk), BEFORE ingest; `all` refuses when any raw file of either run differs. Output is counts only.

    python -m sentinelai.h3_ingest record
    python -m sentinelai.h3_ingest all [--publish]
"""
from __future__ import annotations

import argparse
import csv
import datetime
import glob
import hashlib
import json
import os
import sys

from sentinelai import e9_ingest as E9I
from sentinelai import h2_ingest as H2I

HERE = E9I.HERE
PATTERNS = {"h3": "e1_custom_*_h3", "h3b": "e2_custom_*_h3b"}
EXCLUDED = ("_h3smoke",)
BENCH = os.path.join(HERE, "benchmarks", "h3")
RAW_SHA = os.path.join(BENCH, "raw_sha256.json")
INGEST_MD = os.path.join(BENCH, "INGEST.md")
RAW_REQUIRED = H2I.RAW_REQUIRED
RAW_REQUIRED_H3B = ("e2_runs.csv", "falco_events.json", "audit.log", "versions.txt")  # D-252: run_e2.sh layout
CFG = H2I.CFG


class IngestError(SystemExit):
    pass


def find_runs(results: str) -> dict:
    """{'h3': main run, 'h3b': benign workload run}; exactly one of each, smoke runs never match."""
    out = {}
    for key, pat in PATTERNS.items():
        runs = sorted(os.path.basename(p) for p in glob.glob(os.path.join(results, pat))
                      if not any(p.endswith(x) for x in EXCLUDED))
        if len(runs) != 1:
            raise IngestError(f"refusing: need exactly one {key} run {pat} in {results}, found {runs}")
        out[key] = runs[0]
    return out


def _required(key: str) -> tuple:
    return RAW_REQUIRED if key == "h3" else RAW_REQUIRED_H3B


def _safe(name: str) -> bool:
    return bool(name) and not os.path.isabs(name) and ".." not in name.split("/")


def _run_record(results: str, key: str, run: str) -> dict:
    rd = os.path.join(results, run)
    sums_path = os.path.join(rd, "SHA256SUMS")
    if not os.path.exists(sums_path):
        raise IngestError(f"refusing: SHA256SUMS missing in {run} (written by the session script)")
    sums = H2I.read_sums(sums_path)
    unsafe = [f for f in sums if not _safe(f)]
    if unsafe:
        raise IngestError(f"refusing: {run} SHA256SUMS lists paths outside the run directory: {unsafe}")
    missing = [f for f in _required(key) if f not in sums]
    if missing:
        raise IngestError(f"refusing: {run} SHA256SUMS lacks {missing}")
    bad = [f for f, h in sums.items()
           if not os.path.isfile(os.path.join(rd, f)) or E9I._sha(os.path.join(rd, f)) != h]
    if bad:
        raise IngestError(f"refusing: {run} files missing or differ from SHA256SUMS: {bad}")
    return {"run": run, "sha256": dict(sorted(sums.items())), "sums_file_sha256": E9I._sha(sums_path),
            "bytes": {f: os.path.getsize(os.path.join(rd, f)) for f in sorted(sums)}}


def record(results: str, path: str | None = None) -> dict:
    path = path or RAW_SHA
    if os.path.exists(path):
        raise IngestError(f"refusing: {os.path.relpath(path, HERE)} exists (the raw record is written once)")
    runs = find_runs(results)
    rec = {"recorded": f"{datetime.date.today().isoformat()}, before ingest (Q-D249-3)",
           "runs": {k: _run_record(results, k, r) for k, r in runs.items()},     # both validated before any write
           "note": "raw evidence, read-only; h3_ingest refuses if any of these differ"}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
        fh.write("\n")
    return rec


def check_raw(results: str, path: str | None = None) -> tuple[dict, list[str]]:
    """(recorded runs, problems): every recorded file of BOTH runs (and each SHA256SUMS) present with the recorded sha256."""
    path = path or RAW_SHA
    if not os.path.exists(path):
        raise IngestError(f"refusing: no raw record {os.path.relpath(path, HERE)} (run `record` and commit it first)")
    with open(path, encoding="utf-8") as fh:
        reg = json.load(fh)
    found = find_runs(results)                              # refuses on a missing / duplicated run
    runs, bad = {}, []
    for key, r in reg["runs"].items():
        runs[key] = r["run"]
        if found.get(key) != r["run"]:
            bad.append(f"{found.get(key)}: not the recorded run {r['run']}")
            continue
        rd = os.path.join(results, r["run"])
        pinned = {**r["sha256"], "SHA256SUMS": r["sums_file_sha256"]}
        for f, v in pinned.items():
            p = os.path.join(rd, f)
            if not os.path.isfile(p):
                bad.append(f"{r['run']}/{f}: missing (recorded in raw_sha256.json)")
            elif E9I._sha(p) != v:
                bad.append(f"{r['run']}/{f}: sha256 differs from raw_sha256.json")
    return runs, bad


def make_view(main_view: str, view: str, results: str, runs: dict) -> list[str]:
    """`out/results_view` symlinks + both H3 runs; refuses when the main view already holds any H3 / H3b / smoke entry."""
    base = sorted(os.listdir(main_view))
    bad = [n for n in base if n.endswith(("_h3", "_h3b", "_h3smoke"))]
    if bad:
        raise IngestError(f"refusing: {bad} in out/results_view (an H3 run must not be in out/)")
    os.makedirs(view, exist_ok=True)
    names = []
    for n in base + [runs["h3"], runs["h3b"]]:
        src = os.path.abspath(os.path.join(results, n)) if n in runs.values() else os.readlink(os.path.join(main_view, n))
        dst = os.path.join(view, n)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(src, dst)
        names.append(n)
    return names


def pipeline_cmds(py: str, out: str) -> list[list[str]]:
    """The h2 chain (same steps, same order, h2 catalog tables) with OUT=out."""
    return H2I.pipeline_cmds(py, out)


def lines_without(path: str, runs) -> tuple[str, int]:
    """sha256 + count of the lines that mention NONE of the given run ids (header kept)."""
    h, n = hashlib.sha256(), 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if any(r in line for r in runs):
                continue
            h.update(line.encode("utf-8"))
            n += 1
    return h.hexdigest(), n


def verify(main: str, out: str, runs, files=E9I.COMPARE_FILTERED, whole=E9I.COMPARE_WHOLE) -> dict:
    runs = set(runs)
    res = {}
    for f in files:
        a, b = lines_without(os.path.join(main, f), runs), lines_without(os.path.join(out, f), runs)
        res[f] = {"identical": a == b, "lines_main": a[1], "lines_h3_root": b[1]}
    for f in whole:
        res[f] = {"identical": E9I._sha(os.path.join(main, f)) == E9I._sha(os.path.join(out, f))}
    return res


def override_roles(out: str, runs: dict) -> dict:
    """Both H3 runs: role `test` (while the models were fitted) -> `val`; refuses, changing nothing, unless both were `test`."""
    sp = os.path.join(out, "split")
    ids = [runs["h3"], runs["h3b"]]
    with open(os.path.join(sp, "split_manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    for r in ids:
        if man["run_roles"].get(r) != "test":
            raise IngestError(f"refusing: {r} role is {man['run_roles'].get(r)!r} before the override, expected 'test'")
    with open(os.path.join(sp, "split.csv"), newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        cols, rows = rd.fieldnames, list(rd)
    changed = {r: {"val": 0, "unused_positive": 0, "excluded": 0} for r in ids}
    for row in rows:
        if row["run_id"] not in changed:
            continue
        if row["role"] == "test":
            row["role"] = "val" if row["y"] == "0" else "unused_positive"
            row["dev"] = "1"
        changed[row["run_id"]][row["role"]] += 1
    with open(os.path.join(sp, "split.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    for r in ids:
        man["run_roles"][r] = "val"
    with open(os.path.join(sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=2)
    rec = {"runs": ids, "role_at_fit": "test", "role_after": "val", "windows": changed,
           "why": "the H3 main run and the benign workload run are lab runs for agent evaluation (H3 prereg); they were "
                  "'test' while the models were fitted, so they fitted and tuned nothing; agent evaluation reads train / val"}
    with open(os.path.join(sp, "h3_role_override.json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
    return rec


def counts(out: str, runs: dict) -> dict:
    return {k: H2I.counts(out, runs[k]) for k in ("h3", "h3b")}


def render(res: dict) -> str:
    L = ["<!-- generated by sentinelai.h3_ingest; do not edit by hand -->",
         f"# h3 ingest — `{res['runs']['h3']}` + `{res['runs']['h3b']}` into `{res['out']}` ({res['date']})", "",
         f"Raw sha256 check (Q-D249-3): {'PASS' if not res['raw_errors'] else res['raw_errors']}. "
         f"View: {res['view_entries']} entries (= `out/results_view` + the two H3 runs; smoke runs excluded).", "",
         f"## Non-H3 outputs identical to `out/`: **{'PASS' if res['verify_pass'] else 'FAIL'}**", "",
         "| file | identical | lines (out/) | lines (out_h3/) |", "|---|---|---|---|"]
    for f, v in {**res["verify"], **res.get("verify_post", {})}.items():
        L.append(f"| `{f}` | {'yes' if v['identical'] else 'NO'} | {v.get('lines_main', '—')} | {v.get('lines_h3_root', '—')} |")
    for key, title in (("h3", "H3 main run"), ("h3b", "H3b benign workload run")):
        c = res[key]
        L += ["", f"## {title} (counts only; no incident content)", "",
              f"- trials {c['trials']}: {c['trial_labels']}; link methods {c['link_methods']}; unlinked {c['unlinked_trials'] or 'none'}",
              f"- incidents {c['incidents']}: {c['incident_labels']}"]
    L += ["", f"- role override: {res.get('roles', {}).get('windows')} (`split/h3_role_override.json`)", ""]
    return "\n".join(L) + "\n"


def ingest(main_out: str, out: str, results: str, py: str, runner=E9I._run, raw_path: str | None = None) -> dict:
    runs, bad = check_raw(results, raw_path)
    if bad:
        raise IngestError("refusing: " + "; ".join(bad))
    os.makedirs(out, exist_ok=True)
    res = {"runs": runs, "out": out, "date": datetime.date.today().isoformat(), "raw_errors": bad}
    ids = set(runs.values())
    with open(os.path.join(out, "ingest.log"), "a", encoding="utf-8") as log:
        res["view_entries"] = len(make_view(os.path.join(main_out, "results_view"), os.path.join(out, "results_view"),
                                            results, runs))
        for cmd in pipeline_cmds(py, out):
            runner(cmd, log)
        res["verify"] = verify(main_out, out, ids)
        res.update(counts(out, runs))
        if not all(v["identical"] for v in res["verify"].values()):
            res["verify_pass"] = False
        else:
            res["roles"] = override_roles(out, runs)
            for cmd in E9I.post_cmds(py, out):
                runner(cmd, log)
            res["verify_post"] = verify(main_out, out, ids, files=("sigma/hits.tsv", "findings/findings.jsonl"), whole=())
            res["verify_pass"] = all(v["identical"] for d in (res["verify"], res["verify_post"]) for v in d.values())
    return res


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["record", "all"])
    ap.add_argument("--main-out", default="out")
    ap.add_argument("--out", default="out_h3")
    ap.add_argument("--results", default="../results")
    ap.add_argument("--py", default=".venv/bin/python")
    ap.add_argument("--publish", action="store_true")
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd == "record":
        rec = record(a.results)
        print(json.dumps({"runs": {k: v["run"] for k, v in rec["runs"].items()},
                          "files": {k: len(v["sha256"]) for k, v in rec["runs"].items()}}, indent=1))
        return 0
    res = ingest(a.main_out, a.out, a.results, a.py)
    md = render(res)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "ingest.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    with open(os.path.join(a.out, "ingest.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    if a.publish:
        os.makedirs(os.path.dirname(INGEST_MD), exist_ok=True)
        with open(INGEST_MD, "w", encoding="utf-8") as fh:
            fh.write(md)
    print(json.dumps({"verify_pass": res["verify_pass"], "h3": res["h3"], "h3b": res["h3b"]}, indent=1))
    return 0 if res["verify_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
