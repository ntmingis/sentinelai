"""Module (f): behaviour windows + feature engineering (Auditd only).

Owner decisions (2026-11-11):
- window = one container x 15 s tumbling bucket aligned to the epoch
  (key: run_id, scope "container:<cid12>" | "container:?", ts // 15 s);
- container scope only (host = harness + shm_host, out of ML scope);
- features = behaviour counts + generic path/argv classes; no raw text,
  trial tokens masked, never run/container ids or absolute time.

Separation of concerns (leakage guard):
- window_features(events, ctx)  sees telemetry only (no labels, no manifest);
- window_label(event_labels)    sees labels only (no features);
- Falco alert counts are written as meta_ columns for configs A/C, NOT as f_ features.
A window is positive if it holds any attack event; windows holding
attempted_blocked or unlabeled events are kept but marked excluded.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from typing import Optional

from .ground_truth import mask_tokens
from .timeline import iter_runs, norm_exe

WINDOW_S = 15
STD_DIRS = ("usr/bin/", "bin/", "usr/sbin/", "sbin/", "usr/local/bin/", "usr/lib/", "usr/libexec/",
            "usr/local/sbin/")
INTERPRETERS = re.compile(r"^(python[0-9.]*|perl|ruby|node|php[0-9.]*|bash|sh|dash|ash|zsh|busybox)$")
PRIORITY_RANK = {"Emergency": 7, "Alert": 6, "Critical": 5, "Error": 4, "Warning": 3,
                 "Notice": 2, "Informational": 1, "Debug": 0}

# name -> description; order = column order. Every feature is computable from telemetry alone.
FEATURES = {
    "n_events": "audit events in window",
    "n_procs": "distinct process instances",
    "n_incidents": "distinct lineage incidents",
    "n_exec": "execve + execveat",
    "n_execveat": "execveat (exec by fd)",
    "n_memfd_create": "memfd_create",
    "n_ptrace": "ptrace",
    "n_other_syscall": "other audited syscalls",
    "n_failed": "events with success=no",
    "n_key_fileless_exec": "audit key fileless_exec",
    "n_key_fileless_memfd": "audit key fileless_memfd",
    "n_key_fileless_ptrace": "audit key fileless_ptrace",
    "n_key_none": "events without audit key",
    "n_distinct_exe": "distinct executables",
    "n_multi_exec_procs": "processes that exec'd more than once (exec chains)",
    "max_lineage_depth": "max hops from incident root",
    "max_fanout": "max children of one process in window",
    # NOT the whole-window span: that measured the gap to unrelated background activity
    # sharing the bucket (median 6.2 s in mixed vs 0.005 s in pure attack windows) = confound
    "max_incident_span_s": "longest first-to-last span of one lineage incident in the window (s)",
    "exec_per_proc": "n_exec / n_procs",
    "exe_memfd": "events whose exe is a memfd",
    "exe_deleted": "events whose exe is '(deleted)'",
    "exe_devshm": "exe under /dev/shm",
    "exe_procfd": "exe path or argv0 is /proc/<pid|self>/fd/N",
    "exe_tmp": "exe under /tmp or /var/tmp",
    "exe_nonstd": "exe outside standard binary dirs",
    "argv0_mismatch": "exec whose argv0 basename differs from exe basename (masquerade)",
    "interp_inline": "interpreter with -c/-e inline code",
    "interp_stdin": "interpreter reading code from stdin ('-' or -s)",
    "cmd_pipe": "cmdline contains a pipe",
    "cmd_pipe_to_shell": "cmdline pipes into a shell",
    "cmd_url": "cmdline contains an http(s) URL",
    "cmd_ld_preload": "cmdline sets LD_PRELOAD",
}

_PROCFD = re.compile(r"^/?proc/(self|\d+)/fd/\d+")
_PIPE_SHELL = re.compile(r"\|\s*(?:/\S*/)?(?:ba|da|z)?sh\b")


def _base(path: Optional[str]) -> str:
    return (path or "").rstrip("/").rsplit("/", 1)[-1]


def event_flags(ev) -> dict[str, int]:
    """Per-event generic classes. Uses token-masked text only."""
    exe = ev.exe or ""
    n = norm_exe(exe) or ""
    argv = [mask_tokens(a) for a in ((ev.extra or {}).get("execve_argv") or [])]
    cmd = mask_tokens(ev.cmdline) or ""
    is_exec = ev.syscall in ("execve", "execveat")
    argv0 = argv[0] if argv else ""
    interp = bool(INTERPRETERS.match(_base(n))) and is_exec
    return {
        "exe_memfd": int(n.startswith("memfd:")),
        "exe_deleted": int(exe.endswith(" (deleted)")),
        "exe_devshm": int(n.startswith("dev/shm/")),
        # exec via /proc/<pid>/fd/N: audit resolves exe to the real file, the fd path only
        # survives in argv0 or in the PATH records
        "exe_procfd": int(bool(_PROCFD.match(n)) or bool(_PROCFD.match(argv0.lstrip("/")))
                          or any(_PROCFD.match((pp.get("name") or "").lstrip("/"))
                                 for pp in (ev.extra or {}).get("paths") or [])),
        "exe_tmp": int(n.startswith(("tmp/", "var/tmp/"))),
        "exe_nonstd": int(bool(n) and not n.startswith(STD_DIRS) and not n.startswith("memfd:")),
        "argv0_mismatch": int(is_exec and bool(argv0) and bool(n) and _base(argv0) != _base(n)),
        "interp_inline": int(interp and any(a in ("-c", "-e") for a in argv[1:3])),
        "interp_stdin": int(interp and any(a in ("-", "-s") for a in argv[1:3])),
        "cmd_pipe": int("|" in cmd),
        "cmd_pipe_to_shell": int(bool(_PIPE_SHELL.search(cmd))),
        "cmd_url": int("http://" in cmd or "https://" in cmd),
        "cmd_ld_preload": int("LD_PRELOAD=" in cmd),
    }


def window_features(events: list, proc_of: dict, inc_of: dict, depth_of: dict, parent_of: dict,
                    images_of: dict) -> dict[str, float]:
    """Telemetry-only features for the events of one window (never sees labels)."""
    f = Counter()
    procs, incs, exes = set(), set(), set()
    kids = Counter()
    for ev in events:
        pid_ = proc_of[ev.event_id]
        procs.add(pid_)
        incs.add(inc_of[ev.event_id])
        if ev.exe:
            exes.add(norm_exe(ev.exe))
        sc = ev.syscall or "?"
        if sc in ("execve", "execveat"):
            f["n_exec"] += 1
        if sc in ("execveat", "memfd_create", "ptrace"):
            f[f"n_{sc}"] += 1
        elif sc != "execve":
            f["n_other_syscall"] += 1
        if ev.success is False:
            f["n_failed"] += 1
        key = ev.audit_key or "none"
        f[f"n_key_{key}" if key in ("fileless_exec", "fileless_memfd", "fileless_ptrace") else "n_key_none"] += 1
        f.update(event_flags(ev))
    for p in procs:
        par = parent_of.get(p)
        if par in procs:
            kids[par] += 1
    inc_ts = defaultdict(list)
    for ev in events:
        inc_ts[inc_of[ev.event_id]].append(ev.ts_ns)
    f["n_events"] = len(events)
    f["n_procs"] = len(procs)
    f["n_incidents"] = len(incs)
    f["n_distinct_exe"] = len(exes)
    f["n_multi_exec_procs"] = sum(1 for p in procs if images_of.get(p, 0) > 1)
    f["max_lineage_depth"] = max((depth_of.get(p, 0) for p in procs), default=0)
    f["max_fanout"] = max(kids.values(), default=0)
    f["max_incident_span_s"] = round(max(((max(v) - min(v)) for v in inc_ts.values()), default=0) / 1e9, 3)
    f["exec_per_proc"] = round(f["n_exec"] / len(procs), 4) if procs else 0.0
    return {k: f.get(k, 0) for k in FEATURES}


def window_label(labels: list[tuple[str, str, str]], trial_meta: dict) -> dict:
    """labels = [(label, trial_id, negative_source)] of a window's events (never sees features)."""
    kinds = Counter(l for l, _, _ in labels)
    atk_trials = sorted({t for l, t, _ in labels if l == "attack" and t})
    if kinds["attack"]:
        label = "attack"
    elif kinds["attempted_blocked"]:
        label = "attempted_blocked"
    elif set(kinds) - {"benign"}:
        # unlabeled / conflict / out_of_family (E8) / attempted_failed: never a negative
        label = "out_of_family" if kinds["out_of_family"] else "unlabeled"
    else:
        label = "benign"
    metas = [trial_meta[t] for t in atk_trials if t in trial_meta]
    return {
        "label": label,
        "y": 1 if label == "attack" else 0,
        "eval_include": label in ("attack", "benign"),
        "attack_fraction": round(kinds["attack"] / len(labels), 4) if labels else 0.0,
        "trial_ids": ";".join(atk_trials),
        "tech_ids": ";".join(sorted({m["tech_id"] for m in metas})),
        "families": ";".join(sorted({m["family"] for m in metas})),
        "novelty": ";".join(sorted({m["novelty"] for m in metas})),
        "negative_sources": ";".join(sorted({n for l, _, n in labels if l == "benign" and n})),
        "benign_trial_ids": ";".join(sorted({t for l, t, _ in labels if l == "benign" and t})),
    }


def build(audit_path, timeline_dir, gt_dir, out_dir, window_s: int = WINDOW_S) -> dict:
    wns = window_s * 1_000_000_000
    ev_proc, ev_inc, ev_scope = {}, {}, {}
    with open(os.path.join(timeline_dir, "event_assign.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, pid_, iid, scope = line.rstrip("\n").split("\t")
            if scope.startswith("container"):
                ev_proc[eid], ev_inc[eid], ev_scope[eid] = pid_, iid, scope
    parent_of, images_of = {}, {}
    with open(os.path.join(timeline_dir, "processes.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            parent_of[d["proc_id"]] = d["parent_proc_id"]
            images_of[d["proc_id"]] = sum(1 for im in d["images"] if im["syscall"] in ("execve", "execveat"))
    root_of = {}
    with open(os.path.join(timeline_dir, "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            if d["scope"].startswith("container"):
                for p in d["proc_ids"]:
                    root_of[(d["incident_id"], p)] = d["root_proc_id"]

    def depth(p, iid):
        root, n = root_of.get((iid, p)), 0
        while p and p != root and n < 64:
            p, n = parent_of.get(p), n + 1
        return n

    ev_label = {}
    with open(os.path.join(gt_dir, "event_labels.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, _, lab, tid, neg = line.rstrip("\n").split("\t")
            if eid in ev_scope:
                ev_label[eid] = (lab, tid, neg)
    trial_meta = {}
    with open(os.path.join(gt_dir, "trials.csv"), newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            trial_meta[r["trial_id"]] = r

    falco = defaultdict(list)
    with open(os.path.join(timeline_dir, "falco_anchors.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            a = json.loads(line)
            if a["scope"] and a["scope"].startswith("container"):
                falco[(a["run_id"], a["scope"], a["ts_ns"] // wns)].append(a)

    os.makedirs(out_dir, exist_ok=True)
    meta_cols = ["window_id", "run_id", "experiment", "ruleset", "run_tag", "scope", "t_start_ns",
                 "label", "y", "eval_include", "attack_fraction", "trial_ids", "tech_ids", "families",
                 "novelty", "negative_sources", "benign_trial_ids", "meta_falco_alerts",
                 "meta_falco_max_priority", "meta_falco_rules"]
    feat_cols = [f"f_{k}" for k in FEATURES]
    counts = Counter()
    with open(os.path.join(out_dir, "windows.csv"), "w", newline="", encoding="utf-8") as fw, \
         open(os.path.join(out_dir, "window_events.tsv"), "w", encoding="utf-8") as fe:
        w = csv.DictWriter(fw, fieldnames=meta_cols + feat_cols)
        w.writeheader()
        fe.write("window_id\tevent_id\n")
        for run, audit in iter_runs(audit_path):
            parts = run.split("_")
            exp, rs, run_tag = parts[0], parts[1], "_".join(parts[4:]) or "main"
            buckets = defaultdict(list)
            for ev in audit:
                if ev.event_id in ev_scope:
                    buckets[(ev_scope[ev.event_id], ev.ts_ns // wns)].append(ev)
            for (scope, b) in sorted(buckets):
                evs = buckets[(scope, b)]
                d = {p: depth(p, ev_inc[e.event_id]) for e in evs for p in [ev_proc[e.event_id]]}
                feats = window_features(evs, ev_proc, ev_inc, d, parent_of, images_of)
                lab = window_label([ev_label.get(e.event_id, ("unlabeled", "", "")) for e in evs], trial_meta)
                fa = falco.get((run, scope, b), [])
                wid = f"{run}/{scope}/{b}"
                row = {"window_id": wid, "run_id": run, "experiment": exp, "ruleset": rs, "run_tag": run_tag,
                       "scope": scope, "t_start_ns": b * wns, **lab,
                       "meta_falco_alerts": len(fa),
                       "meta_falco_max_priority": max((PRIORITY_RANK.get(a["priority"], 0) for a in fa), default=-1),
                       "meta_falco_rules": ";".join(sorted({a["rule"] for a in fa})),
                       **{f"f_{k}": v for k, v in feats.items()}}
                w.writerow(row)
                for e in evs:
                    fe.write(f"{wid}\t{e.event_id}\n")
                counts[lab["label"]] += 1
                counts[f"{exp}:{lab['label']}"] += 1
    with open(os.path.join(out_dir, "feature_list.json"), "w", encoding="utf-8") as fh:
        json.dump({"window_s": window_s, "features": {f"f_{k}": v for k, v in FEATURES.items()}}, fh, indent=2)
    summary = {"window_s": window_s, "windows": dict(sorted(counts.items()))}
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Container x 15 s behaviour windows + features.")
    ap.add_argument("--audit", required=True, help="out/events_auditd.jsonl")
    ap.add_argument("--timeline", required=True, help="out/timeline")
    ap.add_argument("--gt", required=True, help="out/ground_truth")
    ap.add_argument("--out", required=True, help="e.g. out/features")
    ap.add_argument("--window", type=int, default=WINDOW_S)
    a = ap.parse_args(argv)
    s = build(a.audit, a.timeline, a.gt, a.out, a.window)
    print(json.dumps(s, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
