"""Container image per (run, container) from telemetry only (needed by R15 per-image baselines).

Sources, in order:
1. docker_run: a host `docker run [opts] IMAGE[:tag] ...` exec in audit votes for the container
   incident that starts first within 2 s after it (majority per container; same co-occurrence idea
   as ground_truth.container_name_map). Covers ~99 % of windows.
2. falco: `container.image.repository` of Falco alerts on that container (fallback).
3. unknown.
On 2026-11-11 the two sources agreed on 2070/2070 windows where both existed.
Output: out/images/container_images.csv (run_id, container, image, source, votes)
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import os
import sys
from collections import Counter, defaultdict
from typing import Optional

from .timeline import iter_runs

# docker run options that take a separate value (anything else starting with '-' is a flag)
_RUN_VALUE_OPTS = {"-e", "--env", "--name", "--network", "--tmpfs", "-v", "--volume", "--entrypoint", "-u",
                   "--user", "-w", "--workdir", "-p", "--publish", "--label", "-l", "--cap-add", "--cap-drop",
                   "--security-opt", "--mount", "--hostname", "-h", "--restart", "--env-file", "--memory", "-m",
                   "--cpus", "--pid", "--ipc", "--runtime", "--platform", "--add-host", "--dns"}


def docker_run_image(cmdline: Optional[str]) -> Optional[str]:
    """'docker run -d --name x --tmpfs /dev/shm:rw falco-lab-target:latest sh' -> 'falco-lab-target'."""
    tok = (cmdline or "").split()
    if len(tok) < 3 or tok[0].rsplit("/", 1)[-1] != "docker" or tok[1] != "run":
        return None
    i = 2
    while i < len(tok) and tok[i].startswith("-"):
        i += 1 if ("=" in tok[i] or tok[i] not in _RUN_VALUE_OPTS) else 2
    if i >= len(tok):
        return None
    img = tok[i].rsplit("/", 1)[-1]
    return img.split("@", 1)[0].split(":", 1)[0] or None


def map_images(audit_path: str, timeline_dir: str, falco_path: Optional[str], window_ns: int = 2_000_000_000):
    starts = defaultdict(list)
    with open(os.path.join(timeline_dir, "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            if d["scope"].startswith("container:") and d["scope"] != "container:?":
                starts[d["run_id"]].append((d["t_start_ns"], d["scope"].split(":", 1)[1]))
    for v in starts.values():
        v.sort()
    votes = defaultdict(Counter)
    for run, evs in iter_runs(audit_path):
        st = starts.get(run, [])
        ts = [t for t, _ in st]
        for ev in evs:
            img = docker_run_image(ev.cmdline) if ev.syscall == "execve" else None
            if not img:
                continue
            j = bisect.bisect_right(ts, ev.ts_ns)
            if j < len(st) and st[j][0] - ev.ts_ns <= window_ns:
                votes[(run, st[j][1])][img] += 1
    falco = defaultdict(Counter)
    if falco_path and os.path.exists(falco_path):
        with open(falco_path, encoding="utf-8") as fh:
            for line in fh:
                e = json.loads(line)
                repo = (e.get("extra") or {}).get("container.image.repository")
                if e.get("container_id") and repo:
                    falco[(e["run_id"], e["container_id"][:12])][repo.rsplit("/", 1)[-1]] += 1
    out = {}
    for key in set(votes) | set(falco):
        if key in votes:
            img = sorted(votes[key].items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            out[key] = (img, "docker_run", dict(votes[key]))
        else:
            img = sorted(falco[key].items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            out[key] = (img, "falco", dict(falco[key]))
    return out


def load_images(path: str) -> dict:
    with open(path, newline="", encoding="utf-8") as fh:
        return {(r["run_id"], r["container"]): r["image"] for r in csv.DictReader(fh)}


def image_of_window(images: dict, run_id: str, scope: str) -> str:
    cid = scope.split(":", 1)[1] if scope.startswith("container:") else "?"
    return images.get((run_id, cid), "unknown")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Map (run, container) -> image from audit (+ Falco fallback).")
    ap.add_argument("--audit", required=True)
    ap.add_argument("--timeline", required=True)
    ap.add_argument("--falco")
    ap.add_argument("--out", required=True, help="e.g. out/images")
    a = ap.parse_args(argv)
    m = map_images(a.audit, a.timeline, a.falco)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "container_images.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["run_id", "container", "image", "source", "votes"])
        for (run, cid), (img, src, v) in sorted(m.items()):
            w.writerow([run, cid, img, src, json.dumps(v, sort_keys=True)])
    print(json.dumps({"containers": len(m), "by_source": dict(Counter(v[1] for v in m.values())),
                      "by_image": dict(Counter(v[0] for v in m.values()).most_common())}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
