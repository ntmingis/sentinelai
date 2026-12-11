"""Module (d): deterministic incident timeline from process lineage.

Input : out/events_auditd.jsonl (parse_auditd --merged), out/events_falco.jsonl
        (both sorted by run_id, ts_ns - as written by the parsers).
Output: out/timeline/
  processes.jsonl     one process instance per line (pid lifetime, images, scope, parent)
  incidents.jsonl     one incident per line (lineage root + idle-gap segment)
  event_assign.tsv    audit event_id -> proc_id, incident_id, scope
  falco_anchors.jsonl Falco alert -> anchored | unanchored | orphan
  summary.json

Owner decisions (2026-11-11): incident = lineage subtree split by idle gap (default
5 s); Falco anchored to an audit process (same scope, same cmdline or exe, |dt|<=1 s,
nearest); otherwise attached to the same-scope incident by time ("unanchored").
NO ground truth / manifest is read here: incidents are built from telemetry only.

Algorithm (single sweep per run, events ordered by (ts_ns, audit serial)):
1. Process instance. Audit has no fork/exit records, so an instance of pid P starts
   at the first event of P. A ppid change to a runtime subreaper (containerd-shim) or
   init within idle_s is REPARENTING (same instance, logged in `reparents`); any other
   ppid change starts a NEW instance (pid reuse). The parent is the instance of ppid
   current at that moment (time-aware); unseen ppids become inferred "ghost" parents.
2. Scope per event: "host" | "container:<cid12>" | "container:?".
   - runtime binaries (runc, containerd-shim*, memfd:runc_cloned) are host
     infrastructure; their cmdline gives the container id (`-id <64hex>` or
     `/moby/<64hex>/`), passed down only to their children;
   - a non-runtime image whose instance was runtime, or was born from a runtime
     parent, ENTERS the container (lineage);
   - otherwise the scope is inherited from the parent at birth (lineage);
   - no known parent: AppArmor label fallback (docker-default -> "container:?",
     else host), recorded as container_source="apparmor_fallback".
3. Root: a process joins its parent's root when the parent currently has the same
   scope; otherwise (scope boundary or unknown parent) it is its own root.
4. Incident: events of one (root, scope) in time order; a gap > idle_s starts a new one.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from typing import Iterator, Optional

from .schema import Event

RUNTIME_RE = re.compile(r"^(runc|containerd-shim(?:-runc-v2)?)$")
CID_RES = (re.compile(r"(?:^|\s)-id\s+([0-9a-f]{64})(?=\s|$)"),
           re.compile(r"/moby/([0-9a-f]{64})(?=/|\s|$)"))
SERIAL_RE = re.compile(r":(\d+)\)$")
ANCHOR_WINDOW_NS = 1_000_000_000


def norm_exe(exe: Optional[str]) -> Optional[str]:
    """'/memfd:x (deleted)' and 'memfd:x' compare equal."""
    if not exe:
        return None
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]
    return exe.lstrip("/") or None


def is_runtime(exe: Optional[str]) -> bool:
    n = norm_exe(exe)
    if not n:
        return False
    if n.startswith("memfd:runc_cloned"):      # runc's self-clone, e.g. memfd:runc_cloned:/proc/self/exe
        return True
    return bool(RUNTIME_RE.match(n.rsplit("/", 1)[-1]))


def cid_from_cmdline(cmd: Optional[str]) -> Optional[str]:
    for r in CID_RES:
        m = r.search(cmd or "")
        if m:
            return m.group(1)
    return None


def serial_of(raw_ref: str) -> int:
    m = SERIAL_RE.search(raw_ref)
    return int(m.group(1)) if m else 0


def _h(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:16]


class Proc:
    __slots__ = ("proc_id", "run_id", "pid", "ppid", "parent", "first_ts", "last_ts",
                 "images", "n_events", "syscalls", "runtime_now", "born_from_runtime",
                 "cid_hint", "parent_scope", "scope", "container_source", "root", "scopes_seen",
                 "ghost", "reparents")

    def __init__(self, run_id, pid, ppid, ts, parent, ghost=False):
        # ghost = parent pid never seen in audit (audit logs execve, not fork): an inferred
        # node that groups siblings; it never supplies a scope to its children.
        self.ghost = ghost
        self.reparents: list[dict] = []
        self.proc_id = f"{run_id}:{pid}@{ts}" + ("~ghost" if ghost else "")
        self.run_id, self.pid, self.ppid, self.parent = run_id, pid, ppid, parent
        self.first_ts = self.last_ts = ts
        self.images: list[dict] = []
        self.n_events = 0
        self.syscalls: Counter = Counter()
        self.runtime_now = False
        self.born_from_runtime = parent is not None and parent.runtime_now
        self.cid_hint = parent.cid_hint if self.born_from_runtime else None
        self.parent_scope = parent.scope if parent is not None else None
        self.scope: Optional[str] = None
        self.container_source: Optional[str] = None
        self.root: Optional["Proc"] = None
        self.scopes_seen: list[str] = []

    def to_dict(self) -> dict:
        return {"proc_id": self.proc_id, "run_id": self.run_id, "ghost": self.ghost,
                "pid": self.pid, "ppid": self.ppid,
                "parent_proc_id": self.parent.proc_id if self.parent else None,
                "first_ts_ns": self.first_ts, "last_ts_ns": self.last_ts,
                "scopes": self.scopes_seen, "container_source": self.container_source,
                "n_events": self.n_events, "syscalls": dict(sorted(self.syscalls.items())),
                "reparents": self.reparents,
                "images": self.images}


def _container_scope(cid: Optional[str]) -> str:
    return f"container:{cid[:12]}" if cid else "container:?"


def build_run(run_id: str, audit: list[Event], falco: list[Event], idle_s: float = 5.0):
    """Core algorithm for one run. Returns (procs, incidents, assign, anchors, stats)."""
    audit = sorted(audit, key=lambda e: (e.ts_ns, serial_of(e.raw_ref), e.event_id))
    cur: dict[int, Proc] = {}
    procs: list[Proc] = []
    assign: list[tuple[Event, Proc, Proc, str]] = []   # (event, proc, root, scope)
    stats = Counter()

    idle_ns = int(idle_s * 1e9)
    for ev in audit:
        p = cur.get(ev.pid)
        if p is not None and p.ghost and ev.ts_ns - p.last_ts <= idle_ns:
            # the inferred parent shows up itself (e.g. bash exec'ing its last command): adopt
            p.ghost, p.ppid, p.parent = False, ev.ppid, cur.get(ev.ppid)
            # its scope was only borrowed from its first child: recompute from its own event.
            # It stays a root (p.root is already p), so its children keep their incident.
            p.scope, p.container_source = None, None
            p.parent_scope = p.parent.scope if p.parent is not None else None
            stats["ghost_adopted"] += 1
        elif (p is not None and ev.ppid is not None and ev.ppid != p.ppid
              and ev.ts_ns - p.last_ts <= idle_ns
              and (ev.ppid in (0, 1) or (ev.ppid in cur and cur[ev.ppid].runtime_now))):
            # reparenting, not pid reuse: the parent (e.g. runc) exited and the process was
            # adopted by a subreaper (containerd-shim) or init. Same process, same root.
            # Verified 2026-11-11: all 389 ppid changes in the lab data are of this kind.
            p.reparents.append({"ts_ns": ev.ts_ns, "from_ppid": p.ppid, "to_ppid": ev.ppid})
            p.ppid = ev.ppid
            stats["reparented"] += 1
        elif p is None or p.ghost or (ev.ppid is not None and ev.ppid != p.ppid):
            if p is not None and not p.ghost:
                stats["ppid_change_new_instance"] += 1
            parent = cur.get(ev.ppid)
            if parent is None and ev.ppid is not None:
                parent = Proc(run_id, ev.ppid, None, ev.ts_ns, None, ghost=True)
                cur[ev.ppid] = parent
                procs.append(parent)
                stats["ghost_parents"] += 1
            p = Proc(run_id, ev.pid, ev.ppid, ev.ts_ns, parent)
            cur[ev.pid] = p
            procs.append(p)
            if parent is not None and parent.ghost:
                parent.last_ts = ev.ts_ns

        prev_scope = p.scope
        if is_runtime(ev.exe):
            p.runtime_now = True
            p.cid_hint = cid_from_cmdline(ev.cmdline) or p.cid_hint
            p.scope, p.container_source = "host", "runtime"
            par = p.parent
            if par is not None and par.ghost and p.cid_hint and not par.runtime_now:
                # a ghost that spawns runc for container X is X's containerd-shim (its own exec happened
                # outside this run's audit, e.g. the container was started during the previous run):
                # later children of the ghost enter container X instead of the AppArmor fallback (D-031)
                par.runtime_now, par.cid_hint = True, p.cid_hint
                stats["ghost_inferred_runtime"] += 1
        elif p.scope is None or p.runtime_now:
            if p.runtime_now or p.born_from_runtime:
                p.scope, p.container_source = _container_scope(p.cid_hint), "lineage"
            elif p.parent is not None and not p.parent.ghost and p.parent_scope is not None:
                p.scope, p.container_source = p.parent_scope, "lineage"
            else:
                label = (ev.extra or {}).get("apparmor_label")
                p.scope = "container:?" if label == "docker-default" else "host"
                p.container_source = "apparmor_fallback"
            p.runtime_now = False

        par = p.parent
        if par is not None and par.ghost and par.scope is None:
            par.scope, par.root, par.scopes_seen = p.scope, par, [p.scope]
            par.container_source = "ghost"
        if p.scope != prev_scope or p.root is None:
            same = par is not None and par.scope == p.scope and par.root is not None
            # a process that just left the runtime starts its own container root
            p.root = par.root if same and prev_scope is None and p.root is None else p
            if p.scope not in p.scopes_seen:
                p.scopes_seen.append(p.scope)

        p.last_ts = ev.ts_ns
        p.n_events += 1
        p.syscalls[ev.syscall or "?"] += 1
        if ev.syscall in ("execve", "execveat") or not p.images:
            p.images.append({"ts_ns": ev.ts_ns, "event_id": ev.event_id, "syscall": ev.syscall,
                             "exe": ev.exe, "comm": ev.comm, "cmdline": ev.cmdline,
                             "scope": p.scope, "raw_ref": ev.raw_ref})
        stats[f"source:{p.container_source}"] += 1
        assign.append((ev, p, p.root, p.scope))

    # incidents: (root, scope) streams split by idle gap
    streams: dict[tuple[str, str], list] = defaultdict(list)
    for ev, p, root, scope in assign:
        streams[(root.proc_id, scope)].append((ev, p))
    incidents: list[dict] = []
    ev_incident: dict[str, str] = {}
    for (root_id, scope), items in streams.items():
        seg: list = []
        for ev, p in items + [(None, None)]:
            if ev is None or (seg and ev.ts_ns - seg[-1][0].ts_ns > idle_ns):
                first = seg[0][0]
                iid = _h(run_id, root_id, scope, first.event_id)
                incidents.append({
                    "incident_id": iid, "run_id": run_id, "scope": scope,
                    "root_proc_id": root_id, "t_start_ns": first.ts_ns, "t_end_ns": seg[-1][0].ts_ns,
                    "n_events": len(seg), "proc_ids": sorted({q.proc_id for _, q in seg}),
                    "syscalls": dict(sorted(Counter(e.syscall or "?" for e, _ in seg).items())),
                    "audit_keys": dict(sorted(Counter(e.audit_key or "(none)" for e, _ in seg).items())),
                    "event_ids": [e.event_id for e, _ in seg], "falco_alert_ids": []})
                for e, _ in seg:
                    ev_incident[e.event_id] = iid
                seg = []
            if ev is not None:
                seg.append((ev, p))
    incidents.sort(key=lambda i: (i["t_start_ns"], i["incident_id"]))

    anchors = anchor_falco(falco, assign, incidents, ev_incident)
    by_id = {i["incident_id"]: i for i in incidents}
    for a in anchors:
        if a["incident_id"]:
            by_id[a["incident_id"]]["falco_alert_ids"].append(a["falco_event_id"])
    rows = [(ev.event_id, p.proc_id, ev_incident[ev.event_id], scope) for ev, p, _, scope in assign]
    return procs, incidents, rows, anchors, stats


def anchor_falco(falco: list[Event], assign, incidents, ev_incident) -> list[dict]:
    idx = sorted(((ev.ts_ns, serial_of(ev.raw_ref), ev, p, scope) for ev, p, _, scope in assign),
                 key=lambda t: (t[0], t[1]))
    ts_list = [t[0] for t in idx]
    inc_by_scope: dict[str, list] = defaultdict(list)
    for i in incidents:
        inc_by_scope[i["scope"]].append(i)

    out = []
    for f in sorted(falco, key=lambda e: (e.ts_ns, e.raw_ref)):
        if f.in_container and f.container_id:
            fscope = f"container:{f.container_id[:12]}"
        elif f.in_container is False:
            fscope = "host"
        else:
            fscope = None
        best = None
        lo = bisect.bisect_left(ts_list, f.ts_ns - ANCHOR_WINDOW_NS)
        hi = bisect.bisect_right(ts_list, f.ts_ns + ANCHOR_WINDOW_NS)
        for ts, serial, ev, p, scope in idx[lo:hi]:
            if fscope is None or scope == fscope:
                quality = 0
            elif fscope.startswith("container:") and scope == "container:?":
                quality = 1
            else:
                continue
            if f.cmdline and ev.cmdline == f.cmdline:
                match_on = "cmdline"
            elif norm_exe(f.exe) and norm_exe(ev.exe) == norm_exe(f.exe):
                match_on = "exe"
            else:
                continue
            key = (quality, abs(ts - f.ts_ns), serial)
            if best is None or key < best[0]:
                best = (key, ev, p, match_on)
        rec = {"falco_event_id": f.event_id, "run_id": f.run_id, "ts_ns": f.ts_ns,
               "rule": f.falco_rule, "priority": f.falco_priority, "scope": fscope,
               "status": "orphan", "incident_id": None, "proc_id": None,
               "audit_event_id": None, "dt_ms": None, "match_on": None, "scope_match": None}
        if best:
            (quality, dt, _), ev, p, match_on = best
            rec.update(status="anchored", incident_id=ev_incident[ev.event_id], proc_id=p.proc_id,
                       audit_event_id=ev.event_id, dt_ms=round((ev.ts_ns - f.ts_ns) / 1e6, 3),
                       match_on=match_on, scope_match="exact" if quality == 0 else "container_unknown")
        elif fscope is not None:
            cands = []
            for i in inc_by_scope.get(fscope, []):
                if i["t_start_ns"] - ANCHOR_WINDOW_NS <= f.ts_ns <= i["t_end_ns"] + ANCHOR_WINDOW_NS:
                    dist = max(0, i["t_start_ns"] - f.ts_ns, f.ts_ns - i["t_end_ns"])
                    cands.append((dist, i["incident_id"]))
            if cands:
                rec.update(status="unanchored", incident_id=min(cands)[1])
        out.append(rec)
    return out


def iter_runs(path: str) -> Iterator[tuple[str, list[Event]]]:
    """Stream a run_id-sorted events JSONL, one run at a time (bounded memory)."""
    run, buf, seen = None, [], set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            ev = Event.from_dict(json.loads(line))
            if ev.run_id != run:
                if run is not None:
                    yield run, buf
                if ev.run_id in seen:
                    raise ValueError(f"{path} is not grouped by run_id ({ev.run_id} reappears)")
                seen.add(ev.run_id)
                run, buf = ev.run_id, []
            buf.append(ev)
    if run is not None:
        yield run, buf


def _pct(xs: list[int], q: float) -> int:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0


def build(audit_path: str, falco_path: str, out_dir: str, idle_s: float) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    falco_by_run = {}
    if falco_path:
        for run, evs in iter_runs(falco_path):
            falco_by_run[run] = evs   # Falco is small enough per file; keeps the join simple
    files = {n: open(os.path.join(out_dir, n), "w", encoding="utf-8") for n in
             ("processes.jsonl", "incidents.jsonl", "event_assign.tsv", "falco_anchors.jsonl")}
    files["event_assign.tsv"].write("event_id\tproc_id\tincident_id\tscope\n")
    summary = {"idle_s": idle_s, "runs": []}
    try:
        for run, audit in iter_runs(audit_path):
            procs, incs, rows, anchors, st = build_run(run, audit, falco_by_run.pop(run, []), idle_s)
            for p in procs:
                files["processes.jsonl"].write(json.dumps(p.to_dict(), ensure_ascii=False) + "\n")
            for i in incs:
                files["incidents.jsonl"].write(json.dumps(i, ensure_ascii=False) + "\n")
            for r in rows:
                files["event_assign.tsv"].write("\t".join(r) + "\n")
            for a in anchors:
                files["falco_anchors.jsonl"].write(json.dumps(a, ensure_ascii=False) + "\n")
            sizes = [i["n_events"] for i in incs]
            summary["runs"].append({
                "run_id": run, "audit_events": len(rows), "processes": len(procs),
                "incidents": len(incs),
                "incidents_by_scope_kind": dict(sorted(Counter(i["scope"].split(":")[0] if i["scope"] != "container:?" else "container:?" for i in incs).items())),
                "incident_size_p50_p95_max": [_pct(sizes, .5), _pct(sizes, .95), max(sizes, default=0)],
                "event_scope_source": dict(sorted((k[7:], v) for k, v in st.items() if k.startswith("source:"))),
                "ppid_change_new_instance": st["ppid_change_new_instance"], "reparented": st["reparented"],
                "ghost_parents": st["ghost_parents"], "ghost_adopted": st["ghost_adopted"],
                "ghost_inferred_runtime": st["ghost_inferred_runtime"],
                "falco": dict(sorted(Counter(a["status"] for a in anchors).items()))})
        for run, evs in sorted(falco_by_run.items()):   # Falco runs without audit
            anchors = anchor_falco(evs, [], [], {})
            for a in anchors:
                files["falco_anchors.jsonl"].write(json.dumps(a, ensure_ascii=False) + "\n")
            summary["runs"].append({"run_id": run, "audit_events": 0, "falco": {"orphan": len(anchors)}})
    finally:
        for fh in files.values():
            fh.close()
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


def show(timeline_dir: str, incident_id: str, width: int = 110) -> str:
    """Human-readable process tree of one incident (cmdline is UNTRUSTED text)."""
    inc = None
    with open(os.path.join(timeline_dir, "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if f'"incident_id": "{incident_id}"' in line:
                inc = json.loads(line)
                break
    if inc is None:
        raise SystemExit(f"incident {incident_id} not found")
    want = set(inc["proc_ids"]) | {inc["root_proc_id"]}
    procs = {}
    with open(os.path.join(timeline_dir, "processes.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if inc["run_id"] in line:
                d = json.loads(line)
                if d["proc_id"] in want:
                    procs[d["proc_id"]] = d
    alerts = defaultdict(list)
    with open(os.path.join(timeline_dir, "falco_anchors.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if incident_id in line:
                a = json.loads(line)
                if a["incident_id"] == incident_id:
                    alerts[a["proc_id"]].append(a)
    t0 = inc["t_start_ns"]
    out = [f"incident {incident_id}  run={inc['run_id']}  scope={inc['scope']}  "
           f"events={inc['n_events']}  span={(inc['t_end_ns'] - t0) / 1e9:.3f}s",
           "  (cmdline = UNTRUSTED log text)"]
    kids = defaultdict(list)
    for pid_, d in procs.items():
        par = d["parent_proc_id"] if d["parent_proc_id"] in procs else None
        kids[par].append(pid_)

    def walk(pid_, depth):
        d = procs[pid_]
        if d.get("ghost"):
            out.append(f"{'  ' * depth}- pid {d['pid']} [inferred parent: never exec'd inside the audit window]")
        else:
            out.append(f"{'  ' * depth}- pid {d['pid']} (ppid {d['ppid']}) {d['syscalls']}")
        for im in d["images"]:
            out.append(f"{'  ' * depth}    +{(im['ts_ns'] - t0) / 1e9:7.3f}s {im['syscall']:<12} "
                       f"{(im['exe'] or '?')} | {(im['cmdline'] or '')}"[:width])
        for a in alerts.get(pid_, []):
            out.append(f"{'  ' * depth}    !FALCO {a['rule']} ({a['priority']}, dt={a['dt_ms']}ms, {a['match_on']})")
        for k in sorted(kids[pid_], key=lambda x: procs[x]["first_ts_ns"]):
            walk(k, depth + 1)

    for r in sorted(kids[None], key=lambda x: procs[x]["first_ts_ns"]):
        walk(r, 0)
    for a in alerts.get(None, []):
        out.append(f"!FALCO (unanchored) {a['rule']} ({a['priority']}) at +{(a['ts_ns'] - t0) / 1e9:.3f}s")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build / show the lineage incident timeline.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--audit", required=True, help="out/events_auditd.jsonl (parsed with --merged)")
    b.add_argument("--falco", required=True, help="out/events_falco.jsonl")
    b.add_argument("--out", required=True, help="output dir, e.g. out/timeline")
    b.add_argument("--idle", type=float, default=5.0, help="idle gap (s) that splits an incident")
    s = sub.add_parser("show")
    s.add_argument("--timeline", required=True)
    s.add_argument("--incident", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "show":
        print(show(a.timeline, a.incident))
        return 0
    summ = build(a.audit, a.falco, a.out, a.idle)
    print(f"{'run_id':<48} {'events':>7} {'procs':>6} {'incid':>6} {'host':>5} {'ctr':>5} {'ctr?':>5} {'anch':>6} {'unanch':>6} {'orph':>5}")
    for r in summ["runs"]:
        k, f = r.get("incidents_by_scope_kind", {}), r["falco"]
        print(f"{r['run_id']:<48} {r['audit_events']:>7} {r.get('processes', 0):>6} {r.get('incidents', 0):>6} "
              f"{k.get('host', 0):>5} {k.get('container', 0):>5} {k.get('container:?', 0):>5} "
              f"{f.get('anchored', 0):>6} {f.get('unanchored', 0):>6} {f.get('orphan', 0):>5}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
