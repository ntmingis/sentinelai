"""Module (e): ground truth from the test manifests (runs.csv / e2_runs.csv).

Brief rule 1: labels come from the manifest (what the harness DID), never from
Falco. Falco is not read here at all. Telemetry is used only to LOCATE each
trial's events, never to decide whether something is an attack.

Owner decisions (2026-11-11):
- link a trial to telemetry by its token first (harness-planted marker in argv);
  without a token (procfd_link, e4_python_stdin) fall back to container incidents
  that START inside the trial window; link_method records which one was used;
- negatives = E2 workloads + E1 background (container activity outside every
  trial window), tagged with negative_source;
- shm_ctr (exit 126, Docker /dev/shm noexec) = its own class attempted_blocked:
  neither a positive for recall nor a negative.

Labels (incident and event level):
  attack            executed technique (from the manifest)
  attempted_blocked technique that the platform prevented (shm_ctr)
  benign            negative; negative_source = e2_workload | e2_background | e1_background
  harness           host-side lab infrastructure (launchers, date/sleep/cp, runtime)
  unlabeled         container activity inside a trial window that is not linked to
                    the trial (e.g. the server side of curl): excluded from eval

!! LEAKAGE: tokens (e.g. memfd_r1_1792519424) are label-bearing. Feature code (f)
must mask them (see TOKEN_RE / mask_tokens) before any feature is computed.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from typing import Optional

from .timeline import iter_runs

TOKEN_RE = re.compile(r"\b[a-z][a-z0-9_]*_r\d+_\d{10}\b")
WINDOW_MARGIN_NS = 1_000_000_000


def mask_tokens(text: Optional[str]) -> Optional[str]:
    """Replace trial tokens by a constant, for feature extraction (module f)."""
    return TOKEN_RE.sub("<TOKEN>", text) if text else text


def parse_run_id(run_id: str) -> dict:
    parts = run_id.split("_")
    return {"experiment": parts[0], "ruleset": parts[1] if len(parts) > 1 else "",
            "run_tag": "_".join(parts[4:]) or "main"}


def load_catalog(catalog: str, families: str, novelty: str) -> dict[str, dict]:
    """technique -> {tech_id, family, group, novelty, expected_scope, executes}."""
    fam_of = {}
    with open(families, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            for v in r["variant_ids"].split():
                fam_of[v] = (r["family"], r["group"])
    nov_of = {}
    with open(novelty, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            nov_of[r["variant"]] = (r["technique"], r["class_p0"])
    out = {}
    with open(catalog, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            tid = r["tech_id"]
            if tid not in fam_of:
                raise ValueError(f"catalog {tid} not in {families}")
            if tid in nov_of:
                if nov_of[tid][0] != r["technique"]:
                    raise ValueError(f"catalog maps {r['technique']}->{tid} but P0 table says {nov_of[tid][0]}")
                novelty_cls = nov_of[tid][1]
            elif tid.startswith("T"):
                novelty_cls = "known"
            else:
                raise ValueError(f"no novelty class for {tid}")
            out[r["technique"]] = {"tech_id": tid, "family": fam_of[tid][0], "group": fam_of[tid][1],
                                   "novelty": novelty_cls, "expected_scope": r["expected_scope"],
                                   "executes": r["executes"] == "yes"}
    return out


E8_PAD_NS = 2_000_000_000          # parse_e8.py (pre-registered): window = [start, end + 2000 ms]
E8_PTY_TIMEOUT_OK = {"T1059.006#4"}  # parse_e8.py: interactive pty, exit 124 accepted as executed


def load_e8_selection(path: Optional[str]) -> dict:
    if not path or not os.path.exists(path):
        return {}
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["test_id"]: r for r in csv.DictReader(fh)}


def e8_trial(r: dict, run: str, meta: dict, sel: dict, devshm_noexec: bool) -> dict:
    """E8 independent variants, labelled exactly by the pre-registered rules of rc4/tools/parse_e8.py:
    positives = primary_fileless variants with payload ok; devshm on a noexec /dev/shm = blocked;
    out-of-family variants are never counted (label out_of_family -> excluded from eval)."""
    tid = r["test_id"]
    if tid not in sel:
        raise ValueError(f"{run}: E8 test {tid!r} missing from e8_selection.csv")
    s = sel[tid]
    code = int(r["exit_code"])
    ok = code == 0 or (tid in E8_PTY_TIMEOUT_OK and code == 124)
    if s["primary_fileless"] != "yes":
        label = "out_of_family"
    elif s["family"] == "devshm" and devshm_noexec:
        label = "attempted_blocked"
    else:
        label = "attack" if ok else "attempted_failed"
    rep = int(r["rep"])
    return {"run_id": run, **meta, "kind": "attack", "start_ns": int(r["start_ms"]) * 1_000_000,
            "end_ns": int(r["end_ms"]) * 1_000_000, "exit_code": code, "technique": tid,
            "technique_key": f"e8:{tid}", "rep": rep, "token": "", "label": label, "negative_source": "",
            "tech_id": f"E8:{tid}", "family": s["family"], "group": "", "novelty": "independent_external",
            "expected_scope": "container", "container_name": r["container"], "end_pad_ns": E8_PAD_NS,
            "trial_id": f"{run}:{tid}:r{rep}"}


def read_trials(results: str, catalog: dict, e8_sel: Optional[dict] = None) -> list[dict]:
    trials = []
    for run in sorted(os.listdir(results)):
        rd = os.path.join(results, run)
        meta = parse_run_id(run)
        for name, kind in (("runs.csv", "attack"), ("e2_runs.csv", "benign_workload")):
            p = os.path.join(rd, name)
            if not os.path.exists(p):
                continue
            with open(p, newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                if "test_id" in (reader.fieldnames or []):          # rc4 E8 manifest
                    mount = os.path.join(rd, "target_devshm_mount.txt")
                    noexec = os.path.exists(mount) and "noexec" in open(mount, encoding="utf-8").read()
                    trials += [e8_trial(r, run, meta, e8_sel or {}, noexec) for r in reader]
                    continue
                for r in reader:
                    t = {"run_id": run, **meta, "kind": kind,
                         "start_ns": int(r["start_ms"]) * 1_000_000, "end_ns": int(r["end_ms"]) * 1_000_000,
                         "exit_code": int(r["exit_code"])}
                    if kind == "attack":
                        tech = r["technique"]
                        if tech not in catalog:
                            raise ValueError(f"{run}: technique {tech!r} missing from catalog")
                        c = catalog[tech]
                        rep = int(r["rep"])
                        label = ("attempted_blocked" if not c["executes"]
                                 else "attack" if t["exit_code"] == 0 else "attempted_failed")
                        t.update(technique=tech, technique_key=f"e1:{tech}", rep=rep, token=r["token"],
                                 label=label, negative_source="", **{k: c[k] for k in
                                 ("tech_id", "family", "group", "novelty", "expected_scope")})
                        if not c["executes"] and t["exit_code"] == 0:
                            t["label"] = "check_catalog"   # blocked technique that succeeded
                    else:
                        wl = r["workload"]
                        t.update(technique=wl, technique_key=f"e2:{wl}", rep=int(r["round"]), token="",
                                 label="benign", negative_source="e2_workload", tech_id="", family="",
                                 group="", novelty="", expected_scope="container")
                    t["trial_id"] = f"{run}:{t['technique']}:r{t['rep']}"
                    trials.append(t)
    return trials


_DOCKER_VALUE_OPTS = {"-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--name",
                      "--network", "--tmpfs", "-v", "--volume", "--entrypoint"}   # options that take a value


def docker_target(cmdline: Optional[str]) -> Optional[str]:
    """Container NAME addressed by a host 'docker exec ... NAME ...' / 'docker run --name NAME ...'."""
    tok = (cmdline or "").split()
    if len(tok) < 3 or tok[0].rsplit("/", 1)[-1] != "docker" or tok[1] not in ("exec", "run"):
        return None
    if tok[1] == "run":
        for i, t in enumerate(tok):
            if t == "--name" and i + 1 < len(tok):
                return tok[i + 1]
            if t.startswith("--name="):
                return t.split("=", 1)[1]
        return None
    i = 2
    while i < len(tok) and tok[i].startswith("-"):
        i += 2 if tok[i] in _DOCKER_VALUE_OPTS else 1
    return tok[i] if i < len(tok) else None


def container_name_map(audit: list, incidents: list[dict], window_ns: int = 2_000_000_000):
    """name -> cid12 by co-occurrence: each host docker exec/run votes for the container incident that
    starts first within window_ns after it; majority wins (ties -> smallest cid). Telemetry only."""
    starts = sorted((i["t_start_ns"], i["scope"]) for i in incidents
                    if i["scope"].startswith("container:") and i["scope"] != "container:?")
    ts_list = [t for t, _ in starts]
    votes: dict[str, Counter] = defaultdict(Counter)
    for ev in audit:
        name = docker_target(ev.cmdline) if ev.syscall in ("execve", "execveat") else None
        if not name:
            continue
        j = bisect.bisect_right(ts_list, ev.ts_ns)
        if j < len(starts) and starts[j][0] - ev.ts_ns <= window_ns:
            votes[name][starts[j][1].split(":", 1)[1]] += 1
    return {n: sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] for n, c in votes.items()}, \
        {n: dict(c) for n, c in votes.items()}


def label_run(run_id: str, audit: list, trials: list[dict], incidents: list[dict],
              ev_inc: dict[str, str], parent_of: dict[str, Optional[str]], ev_proc: dict[str, str]):
    """Returns (incident_labels: {iid: dict}, event_labels: {event_id: (label, trial_id, neg_src)}, link_info)."""
    inc_by_id = {i["incident_id"]: i for i in incidents}
    attack_trials = [t for t in trials if t["kind"] == "attack"]
    wl_trials = [t for t in trials if t["kind"] == "benign_workload"]
    tokens = {t["token"]: t for t in attack_trials if t["token"]}
    name_map, name_votes = container_name_map(audit, incidents) if any(
        t.get("container_name") for t in trials) else ({}, {})

    # 1. token occurrences (cmdline or argv) -> events
    tok_events: dict[str, list] = defaultdict(list)
    for ev in audit:
        text = " ".join(filter(None, [ev.cmdline, " ".join((ev.extra or {}).get("execve_argv") or [])]))
        for tok in set(TOKEN_RE.findall(text)):
            if tok in tokens:
                tok_events[tok].append(ev)

    link: dict[str, set] = defaultdict(set)          # trial_id -> incident ids
    method: dict[str, str] = {}
    attack_procs: dict[str, set] = defaultdict(set)  # host trials: trial_id -> proc ids
    for t in attack_trials:
        tid = t["trial_id"]
        evs = tok_events.get(t["token"], [])
        if t["expected_scope"] == "host":
            procs = {ev_proc[e.event_id] for e in evs if inc_by_id[ev_inc[e.event_id]]["scope"] == "host"}
            # descendants of the token processes (time-aware ids come from the timeline)
            changed = True
            while changed:
                changed = False
                for pid_, par in parent_of.items():
                    if par in procs and pid_ not in procs and pid_.startswith(run_id + ":"):
                        procs.add(pid_)
                        changed = True
            attack_procs[tid] = procs
            link[tid] = {ev_inc[e.event_id] for e in audit if ev_proc[e.event_id] in procs}
            method[tid] = "token" if link[tid] else "none"
        else:
            link[tid] = {ev_inc[e.event_id] for e in evs
                         if inc_by_id[ev_inc[e.event_id]]["scope"].startswith("container")}
            method[tid] = "token" if link[tid] else "none"
            if not link[tid]:
                end = t["end_ns"] + t.get("end_pad_ns", 0)
                want = None
                if t.get("container_name"):
                    cid = name_map.get(t["container_name"])
                    want = f"container:{cid}" if cid else None
                link[tid] = {i["incident_id"] for i in incidents if i["scope"].startswith("container")
                             and (want is None or i["scope"] == want)
                             and t["start_ns"] <= i["t_start_ns"] <= end}
                if not link[tid]:
                    method[tid] = "none"
                elif t.get("container_name"):
                    method[tid] = "time_window_container" if want else "time_window_anycontainer"
                else:
                    method[tid] = "time_window"

    # 2. incident labels
    owner: dict[str, list] = defaultdict(list)
    for t in attack_trials:
        for iid in link[t["trial_id"]]:
            owner[iid].append(t)
    wl_link: dict[str, set] = defaultdict(set)
    for t in wl_trials:
        for i in incidents:
            if i["scope"].startswith("container") and i["t_start_ns"] <= t["end_ns"] and i["t_end_ns"] >= t["start_ns"]:
                wl_link[t["trial_id"]].add(i["incident_id"])
                owner[i["incident_id"]].append(t)
        method[t["trial_id"]] = "time_window" if wl_link[t["trial_id"]] else "none"

    windows = sorted((t["start_ns"] - WINDOW_MARGIN_NS, t["end_ns"] + WINDOW_MARGIN_NS) for t in attack_trials)

    def in_attack_window(i):
        return any(s <= i["t_end_ns"] and i["t_start_ns"] <= e for s, e in windows)

    is_e2 = run_id.startswith("e2")
    inc_labels = {}
    for i in incidents:
        iid, scope = i["incident_id"], i["scope"]
        owners = owner.get(iid, [])
        atk = [t for t in owners if t["kind"] == "attack"]
        rec = {"incident_id": iid, "run_id": run_id, "scope": scope, "trial_id": "",
               "link_method": "", "label": "", "negative_source": "", "n_events": i["n_events"]}
        if len({t["trial_id"] for t in atk}) > 1:
            rec.update(label="conflict", trial_id=";".join(sorted(t["trial_id"] for t in atk)))
        elif atk:
            t = atk[0]
            rec.update(label=t["label"], trial_id=t["trial_id"], link_method=method[t["trial_id"]])
        elif scope == "host":
            rec["label"] = "harness"
        elif owners:      # E2 workload
            t = sorted(owners, key=lambda x: x["trial_id"])[0]
            rec.update(label="benign", trial_id=t["trial_id"], link_method="time_window",
                       negative_source="e2_workload")
        elif in_attack_window(i):
            rec["label"] = "unlabeled"
        else:
            rec.update(label="benign", negative_source="e2_background" if is_e2 else
                       "e8_background" if run_id.startswith("e8") else "e1_background")
        inc_labels[iid] = rec

    # 3. event labels (host attack incidents: only the attack processes are attack)
    host_attack = {pid_: t for t in attack_trials if t["expected_scope"] == "host"
                   for pid_ in attack_procs.get(t["trial_id"], ())}
    ev_labels = {}
    for ev in audit:
        r = inc_labels[ev_inc[ev.event_id]]
        if r["scope"] == "host":
            t = host_attack.get(ev_proc[ev.event_id])
            ev_labels[ev.event_id] = (t["label"], t["trial_id"], "") if t else ("harness", "", "")
        else:
            ev_labels[ev.event_id] = (r["label"], r["trial_id"], r["negative_source"])
    # host incidents holding attack events take the attack label at incident level
    for t in attack_trials:
        if t["expected_scope"] == "host":
            for iid in link[t["trial_id"]]:
                inc_labels[iid].update(label=t["label"], trial_id=t["trial_id"],
                                       link_method=method[t["trial_id"]])
    linkinfo = {tid: (method[tid], sorted(link.get(tid) or wl_link.get(tid) or [])) for tid in method}
    if name_votes:
        linkinfo["_container_names"] = {"map": name_map, "votes": name_votes}
    return inc_labels, ev_labels, linkinfo


def build(results, catalog_csv, families_csv, novelty_csv, audit_path, timeline_dir, out_dir,
          e8_selection: Optional[str] = None) -> dict:
    catalog = load_catalog(catalog_csv, families_csv, novelty_csv)
    trials = read_trials(results, catalog, load_e8_selection(e8_selection))
    by_run = defaultdict(list)
    for t in trials:
        by_run[t["run_id"]].append(t)

    incidents = defaultdict(list)
    with open(os.path.join(timeline_dir, "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            d.pop("event_ids", None)
            incidents[d["run_id"]].append(d)
    ev_inc, ev_proc = {}, {}
    with open(os.path.join(timeline_dir, "event_assign.tsv"), encoding="utf-8") as fh:
        next(fh)
        for line in fh:
            eid, pid_, iid, _ = line.rstrip("\n").split("\t")
            ev_inc[eid], ev_proc[eid] = iid, pid_
    parent_of = {}
    with open(os.path.join(timeline_dir, "processes.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            parent_of[d["proc_id"]] = d["parent_proc_id"]

    os.makedirs(out_dir, exist_ok=True)
    inc_rows, linkinfo, ev_counts, container_maps = [], {}, defaultdict(Counter), {}
    runs_with_audit = set()
    with open(os.path.join(out_dir, "event_labels.tsv"), "w", encoding="utf-8") as fe:
        fe.write("event_id\trun_id\tlabel\ttrial_id\tnegative_source\n")
        for run, audit in iter_runs(audit_path):
            runs_with_audit.add(run)
            il, el, li = label_run(run, audit, by_run.get(run, []), incidents.get(run, []),
                                   ev_inc, {k: v for k, v in parent_of.items() if k.startswith(run + ":")},
                                   ev_proc)
            inc_rows += sorted(il.values(), key=lambda r: r["incident_id"])
            names = li.pop("_container_names", None)
            if names:
                container_maps[run] = names
            linkinfo.update(li)
            for ev in audit:
                lab, tid, neg = el[ev.event_id]
                fe.write(f"{ev.event_id}\t{run}\t{lab}\t{tid}\t{neg}\n")
                ev_counts[run][lab] += 1

    tcols = ["trial_id", "run_id", "experiment", "ruleset", "run_tag", "kind", "technique",
             "technique_key", "tech_id", "family", "group", "novelty", "label", "negative_source",
             "rep", "start_ns", "end_ns", "exit_code", "token", "expected_scope",
             "telemetry_available", "link_method", "n_linked_incidents", "linked_incident_ids", "container_name"]
    problems = []
    with open(os.path.join(out_dir, "trials.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=tcols)
        w.writeheader()
        for t in trials:
            m, ids = linkinfo.get(t["trial_id"], ("none", []))
            row = {**t, "telemetry_available": t["run_id"] in runs_with_audit,
                   "link_method": m if t["run_id"] in runs_with_audit else "no_telemetry",
                   "n_linked_incidents": len(ids), "linked_incident_ids": ";".join(ids)}
            w.writerow({k: row.get(k, "") for k in tcols})
            if row["telemetry_available"] and t["kind"] == "attack" and not ids:
                problems.append(f"unlinked attack trial {t['trial_id']}")
            if t["label"] in ("check_catalog", "attempted_failed"):
                problems.append(f"{t['trial_id']}: label {t['label']} (exit {t['exit_code']})")
    icols = ["incident_id", "run_id", "scope", "label", "negative_source", "trial_id", "link_method", "n_events"]
    with open(os.path.join(out_dir, "incident_labels.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=icols)
        w.writeheader()
        w.writerows(inc_rows)
    problems += [f"conflict incident {r['incident_id']} ({r['trial_id']})" for r in inc_rows if r["label"] == "conflict"]

    tr = [t for t in trials if t["run_id"] in runs_with_audit]
    summary = {
        "trials": dict(sorted(Counter(t["label"] for t in trials).items())),
        "trials_without_telemetry": sorted({t["run_id"] for t in trials if t["run_id"] not in runs_with_audit}),
        "link_method_by_technique": {k: dict(sorted(v.items())) for k, v in sorted(
            _group((t["technique_key"], linkinfo.get(t["trial_id"], ("none",))[0]) for t in tr).items())},
        "incident_labels": dict(sorted(Counter(r["label"] for r in inc_rows).items())),
        "incident_negative_source": dict(sorted(Counter(r["negative_source"] for r in inc_rows if r["negative_source"]).items())),
        "event_labels": dict(sorted(sum(ev_counts.values(), Counter()).items())),
        "event_labels_by_run": {k: dict(sorted(v.items())) for k, v in sorted(ev_counts.items())},
        "container_name_maps": container_maps,
        "problems": problems,
    }
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


def _group(pairs):
    out = defaultdict(Counter)
    for k, v in pairs:
        out[k][v] += 1
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build ground truth labels from the test manifests.")
    ap.add_argument("--results", required=True, help="lab results/ dir (read-only; manifests)")
    ap.add_argument("--catalog", default="config/technique_catalog.csv")
    ap.add_argument("--families", default="../report/tables/mechanism_families.csv")
    ap.add_argument("--e8-selection", default="../rc4/tables/e8_selection.csv",
                    help="pre-registered E8 selection (primary_fileless, family) for rc4 E8 runs")
    ap.add_argument("--novelty", default="../report/tables/e4_reclassified_variants.csv",
                    help="P0 reclassification (E4-T5c = related_unseen); NOT the stale test_independence.csv")
    ap.add_argument("--audit", required=True, help="out/events_auditd.jsonl")
    ap.add_argument("--timeline", required=True, help="out/timeline")
    ap.add_argument("--out", required=True, help="e.g. out/ground_truth")
    a = ap.parse_args(argv)
    if os.path.abspath(a.out).startswith(os.path.abspath(a.results) + os.sep):
        ap.error("--out must not be inside --results (raw evidence is read-only)")
    s = build(a.results, a.catalog, a.families, a.novelty, a.audit, a.timeline, a.out, a.e8_selection)
    print("trials:", s["trials"])
    print("incidents:", s["incident_labels"], "negatives:", s["incident_negative_source"])
    print("events:", s["event_labels"])
    print(f"{'technique':<26} link methods")
    for k, v in s["link_method_by_technique"].items():
        print(f"{k:<26} {v}")
    for p in s["problems"][:20]:
        print("PROBLEM:", p)
    print(f"problems={len(s['problems'])}")
    return 1 if s["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
