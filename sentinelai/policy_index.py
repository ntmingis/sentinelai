"""N3 support: build the policy's `ScopeIndex` from out/ + pinned rulesets, and a small CLI.

Kept apart from `policy.py` so the policy stays pure (no file layout knowledge) and fully branch-covered.
Reads only: out/split/split_manifest.json (run roles), out/timeline/incidents.jsonl, out/timeline/event_assign.tsv,
out/events_falco.jsonl (falco event ids), rag/raw/<pinned ruleset files>. Never reads ground truth or eval.

  python -m sentinelai.policy_index check-session --session cfg.json [--out out]
  python -m sentinelai.policy_index verify-log out/agent_runs/<sid>/decisions.jsonl
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from sentinelai.policy import PolicyConfigError, ScopeIndex, load_session, verify_log

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# pinned copies from R3 step 1 (D-042, rag/sources_manifest.tsv + SHA-256 ledger)
RULESETS = {"falco_rules": "rag/raw/rules_falco_rules", "falco_incubating": "rag/raw/rules_falco_incubating_rules",
            "falco_sandbox": "rag/raw/rules_falco_sandbox_rules", "lab_v1": "rag/raw/lab_custom_rules_v1"}
RULE_NAME_RX = re.compile(r"^- (?:rule|macro|list):\s*(.+?)\s*$")


def rule_names(text: str) -> frozenset:
    names = set()
    for line in text.splitlines():
        m = RULE_NAME_RX.match(line)
        if m:
            names.add(m.group(1).strip("'\""))
    return frozenset(names)


def run_roles(out: str) -> dict:
    with open(os.path.join(out, "split", "split_manifest.json"), encoding="utf-8") as fh:
        return json.load(fh)["run_roles"]


def load_index(out: str, run_ids: frozenset, root: str = HERE) -> ScopeIndex:
    inc_run = {}
    with open(os.path.join(out, "timeline", "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec["run_id"] in run_ids:
                inc_run[rec["incident_id"]] = rec["run_id"]
    ev_run = {}
    with open(os.path.join(out, "timeline", "event_assign.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, _proc, inc, _scope = line.rstrip("\n").split("\t")
            if inc in inc_run:
                ev_run[eid] = inc_run[inc]
    keys = [f'"run_id": "{r}"' for r in run_ids]
    with open(os.path.join(out, "events_falco.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if any(k in line for k in keys):
                rec = json.loads(line)
                if rec["run_id"] in run_ids:
                    ev_run[rec["event_id"]] = rec["run_id"]
    rules = {}
    for name, rel in RULESETS.items():
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            rules[name] = rule_names(fh.read())
    return ScopeIndex(frozenset(run_ids), inc_run, ev_run, rules)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check-session")
    c.add_argument("--session", required=True)
    c.add_argument("--out", default="out")
    v = sub.add_parser("verify-log")
    v.add_argument("log")
    a = ap.parse_args(argv)
    if a.cmd == "verify-log":
        ok, n, bad = verify_log(a.log)
        print(f"POLICY-LOG: {'OK' if ok else 'TAMPERED'} lines={n}" + ("" if ok else f" first_bad_seq={bad}"))
        return 0 if ok else 1
    with open(a.session, encoding="utf-8") as fh:
        cfg = json.load(fh)
    try:
        s = load_session(cfg, run_roles(a.out))
    except PolicyConfigError as e:
        print(f"SESSION: REFUSED ({e})")
        return 2
    idx = load_index(a.out, s.run_ids)
    print(f"SESSION: OK {s.session_id} runs={len(s.run_ids)} incidents={len(idx.incident_run)} "
          f"events={len(idx.event_run)} rules={ {k: len(v) for k, v in idx.rules.items()} } "
          f"test_look={s.test_look}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
