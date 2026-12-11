"""Data contracts check (D-055, ARCH_REVIEW Q3): validate pipeline artefacts in $(OUT) against
docs/contracts/contracts.json WITHOUT changing them (so `make verify` keeps byte-comparing with the references).

Checks per artefact: JSONL -> the first `sample` records are objects with every required key, id patterns and
constants hold; CSV/TSV -> header contains every required column (FeatureVector: plus every feature named in
feature_list.json); JSON -> required top-level keys. Missing file = FAIL (run the pipeline first).

  python -m sentinelai.contracts check --out out [--sample 2000]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACTS = os.path.join(HERE, "docs", "contracts", "contracts.json")


def load_contracts(path: str = CONTRACTS) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _check_jsonl(path: str, c: dict, sample: int) -> list[str]:
    errs, pats = [], {k: re.compile(v) for k, v in c.get("patterns", {}).items()}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if n > sample:
                break
            try:
                rec = json.loads(line)
            except ValueError:
                errs.append(f"line {n}: not JSON")
                continue
            if not isinstance(rec, dict):
                errs.append(f"line {n}: not an object")
                continue
            miss = [k for k in c["required"] if k not in rec]
            if miss:
                errs.append(f"line {n}: missing {miss[:5]}")
            for k, rx in pats.items():
                if k in rec and not (isinstance(rec[k], str) and rx.fullmatch(rec[k])):
                    errs.append(f"line {n}: {k} does not match {rx.pattern}")
            for k, v in c.get("constants", {}).items():
                if k in rec and rec[k] != v:
                    errs.append(f"line {n}: {k} != {v!r}")
            if len(errs) >= 10:
                break
    return errs


def _check_table(path: str, c: dict, out: str) -> list[str]:
    with open(path, encoding="utf-8", newline="") as fh:
        header = next(csv.reader(fh, delimiter="\t" if c["format"] == "tsv" else ","), [])
    need = list(c["required"])
    if c.get("feature_columns_from"):
        with open(os.path.join(out, c["feature_columns_from"]), encoding="utf-8") as fh:
            need += list(json.load(fh)["features"])
    miss = [k for k in need if k not in header]
    return [f"header missing {miss[:8]}"] if miss else []


def _check_json(path: str, c: dict) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        obj = json.load(fh)
    if not isinstance(obj, dict):
        return ["top level is not an object"]
    miss = [k for k in c["required"] if k not in obj]
    return [f"missing keys {miss}"] if miss else []


def check(out: str, contracts: dict, sample: int = 2000) -> dict:
    """{name: {path: [errors]}}; an empty list means the artefact satisfies its contract."""
    res = {}
    for name, c in contracts["artefacts"].items():
        res[name] = {}
        for rel in c["paths"]:
            path = os.path.join(out, rel)
            if not os.path.exists(path):
                res[name][rel] = ["missing file"]
            elif c["format"] == "jsonl":
                res[name][rel] = _check_jsonl(path, c, sample)
            elif c["format"] in ("csv", "tsv"):
                res[name][rel] = _check_table(path, c, out)
            else:
                res[name][rel] = _check_json(path, c)
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--out", default="out")
    c.add_argument("--contracts", default=CONTRACTS)
    c.add_argument("--sample", type=int, default=2000)
    a = ap.parse_args(argv)
    res = check(a.out, load_contracts(a.contracts), a.sample)
    bad = 0
    for name, paths in res.items():
        for rel, errs in paths.items():
            print(f"{'OK  ' if not errs else 'FAIL'} {name:18s} {rel}" + ("" if not errs else f"  {errs[0]}"))
            bad += bool(errs)
    print(f"CONTRACTS: {'PASS' if not bad else f'FAIL ({bad})'}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
