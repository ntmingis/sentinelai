"""D-199 (owner Q-D198-1 = yes): KHAM PHA diagnosis of the E10 live run. Never changes a scored number (D-197 / D-198).

Answers three questions from the raw run directory (read-only):
  1. the Falco alerts that fall in a trial window but carry no token: rule, container, process, parent, exe path, flags,
     time offset from the trial start, per variant -> "detected but not attributable" or "not detected";
  2. whether the Falco log covers every trial window (one container-runtime alert per trial is used as a heartbeat);
  3. why auditd EXECVE visibility is 11/20: audit records per trial window and gaps in the audit serial numbers / time
     (a gap with `lost 0` means the run's audit.log slice is incomplete, not that auditd missed an execve).

Output: rule names, container names, process names, lab exe paths, counts, ms offsets. No command line, no host name.
    python -m sentinelai.e10_diag <run_dir> [--out benchmarks/e10/<date>_e10-diag.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

from sentinelai import e10_parse

SLACK_MS = 2000
_AUDIT = re.compile(r"msg=audit\((\d+)\.(\d+):(\d+)\)")
GAP_MS = 60_000   # a silence this long in a lab run with execve auditing on every process is a log gap


def falco_in_window(run_dir: str, trials: list[dict]) -> dict:
    raw = []
    with open(os.path.join(run_dir, "falco_events.json"), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.strip():
                a = json.loads(line)
                if a.get("source") != "internal":
                    raw.append(a)
    groups, per_variant, heartbeat = Counter(), defaultdict(Counter), Counter()
    offsets = defaultdict(list)
    for a in raw:
        of = a["output_fields"]
        t = int(of["evt.time"])
        text = " ".join(str(x) for x in (of.get("proc.cmdline"), of.get("proc.pcmdline"), a.get("output")) if x)
        for tr in trials:
            if not (tr["start_ms"] - SLACK_MS) * 1_000_000 <= t <= (tr["end_ms"] + SLACK_MS) * 1_000_000:
                continue
            if e10_parse.CAPTURE_PREFIX in text or (tr["capture_token"] and tr["capture_token"] in text):
                break
            if tr["token"] in text:
                groups[("ATTRIBUTED", a["rule"])] += 1
                break
            key = (a["rule"], of.get("container.name"), of.get("proc.name"), of.get("proc.pname"),
                   of.get("proc.exepath"), of.get("evt.arg.flags"))
            groups[key] += 1
            per_variant[tr["variant"]][a["rule"]] += 1
            offsets[a["rule"]].append(t // 1_000_000 - tr["start_ms"])
            if of.get("proc.pname") == "runc" and of.get("proc.exepath") == "/runc":
                heartbeat[(tr["variant"], tr["rep"])] += 1
            break
    rows = [{"rule": k[0], "container": k[1], "proc_name": k[2], "proc_pname": k[3], "proc_exepath": k[4],
             "evt_arg_flags": k[5], "n": n} for k, n in sorted(groups.items(), key=lambda x: (-x[1], str(x[0])))
            if k[0] != "ATTRIBUTED"]
    return {"n_alerts": len(raw), "unattributed_in_window": rows,
            "n_unattributed_in_window": sum(r["n"] for r in rows),
            "n_attributed": sum(n for k, n in groups.items() if k[0] == "ATTRIBUTED"),
            "by_variant": {v: dict(sorted(c.items())) for v, c in sorted(per_variant.items())},
            "offset_ms_from_trial_start": {r: {"min": min(v), "max": max(v)} for r, v in sorted(offsets.items())},
            "runc_heartbeat_trials": sum(1 for v in heartbeat.values() if v >= 1), "n_trials": len(trials)}


def audit_coverage(run_dir: str, trials: list[dict]) -> dict:
    ts = []
    with open(os.path.join(run_dir, "audit.log"), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = _AUDIT.search(line)
            if m:
                ts.append((int(m.group(1)) * 1000 + int(m.group(2)[:3]), int(m.group(3))))
    gaps = [{"from_ms": a[0], "to_ms": b[0], "ms": b[0] - a[0], "serial_jump": b[1] - a[1]}
            for a, b in zip(ts, ts[1:]) if b[0] - a[0] >= GAP_MS]
    execve = e10_parse.read_audit_execve(os.path.join(run_dir, "audit.log"))
    per = []
    for t in trials:
        lo, hi = t["start_ms"] - SLACK_MS, t["end_ms"] + SLACK_MS
        n_all = sum(1 for e in execve if lo <= e["ms"] <= hi)
        n_tok = sum(1 for e in execve if lo <= e["ms"] <= hi and t["token"] in e["_argv"])
        in_gap = any(g["from_ms"] < t["start_ms"] and t["end_ms"] < g["to_ms"] for g in gaps)
        per.append({"variant": t["variant"], "rep": t["rep"], "execve_in_window": n_all, "execve_with_token": n_tok,
                    "in_audit_gap": in_gap})
    status = {}
    p = os.path.join(run_dir, "audit_status_end.txt")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            status = dict(line.split(None, 1) for line in fh if len(line.split(None, 1)) == 2)
    size = os.path.getsize(os.path.join(run_dir, "audit.log"))
    return {"n_records": len(ts), "slice_bytes": size, "gaps": gaps, "lost_end": status.get("lost", "").strip(),
            "trials_in_gap": sum(r["in_audit_gap"] for r in per),
            "trials_with_token_outside_gap": sum(1 for r in per if not r["in_audit_gap"] and r["execve_with_token"]),
            "trials_outside_gap": sum(1 for r in per if not r["in_audit_gap"]),
            "base_trials_outside_gap": sum(1 for r in per if not r["in_audit_gap"] and r["variant"].endswith("_base")),
            "base_with_token_outside_gap": sum(1 for r in per if not r["in_audit_gap"] and r["variant"].endswith("_base")
                                               and r["execve_with_token"]),
            "trials": per}


def diagnose(run_dir: str) -> dict:
    spec = e10_parse.load_spec()
    trials = e10_parse.read_runs(run_dir, spec)
    return {"schema": "sentinelai.e10_diag/v1", "decision": "D-199", "label": "KHAM PHA (owner Q-D198-1); scored numbers "
            "of D-198 unchanged", "run": os.path.basename(os.path.normpath(run_dir)), "slack_ms": SLACK_MS,
            "falco": falco_in_window(run_dir, trials), "auditd": audit_coverage(run_dir, trials)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    txt = json.dumps(diagnose(a.run_dir), ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if a.out:
        if os.path.exists(a.out):
            print(f"e10_diag: refusing to overwrite {a.out}", file=sys.stderr)
            return 2
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(txt)
    else:
        sys.stdout.write(txt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
