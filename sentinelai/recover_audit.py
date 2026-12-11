"""Module (c2): fill mid-run gaps in results/<run>/audit.log from frozen copies.

Sources, in priority order (an audit event = all records sharing one serial):
  1. snapshot  results/<run>/audit.log                 (original; ENRICHED)
  2. rotated   raw_recovery/<date>/rotated/audit.log.N (raw auditd files; ENRICHED)
  3. journal   raw_recovery/<date>/journal/<run>.audit_journal.json.gz (no enrichment)
  4. legacy    a previously merged file (e.g. analysis/..._auditrecovered/audit.log)
Per serial the candidate with the MOST records wins (an event cut in half at a
rotation boundary is replaced by a complete copy); ties go to the higher priority.
The serial is the event identity: candidates whose timestamps disagree by more
than 1 s are reported as conflicts and the higher-priority one is kept.

Never writes inside results/ or raw_recovery/. Output per run:
  out/<run>/audit.log            merged, sorted by serial
  out/<run>/origin.tsv           serial <TAB> source label <TAB> source path
  out/<run>/recovery_report.json counts, overlap agreement, serial continuity,
                                  per-trial coverage before/after (manifest used for QA only)
"""
from __future__ import annotations

import argparse
import csv
import glob
import gzip
import json
import os
import re
import sys
from typing import Iterable, Optional

A_RE = re.compile(r"msg=audit\((\d+)\.(\d+):(\d+)\)")
PRIORITY = ("snapshot", "rotated", "journal", "legacy")

# serial -> (ts_ms, [lines])
Records = dict[int, tuple[int, list[str]]]


def load_auditlog(lines: Iterable[str], window: Optional[tuple[int, int]] = None) -> Records:
    """Group raw audit.log lines by serial; optional [s, e] epoch-second window."""
    out: Records = {}
    for line in lines:
        m = A_RE.search(line)
        if not m:
            continue
        sec, ms, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if window and not (window[0] <= sec <= window[1]):
            continue
        line = line if line.endswith("\n") else line + "\n"
        ts_ms = sec * 1000 + ms
        if serial in out:
            out[serial][1].append(line)
        else:
            out[serial] = (ts_ms, [line])
    return out


def journal_to_line(j: dict) -> Optional[tuple[int, int, str]]:
    """journald JSON record -> (serial, ts_ms, 'type=X msg=audit(s.ms:id): body')."""
    msg, aid, ts = j.get("MESSAGE"), j.get("_AUDIT_ID"), j.get("_SOURCE_REALTIME_TIMESTAMP")
    if isinstance(msg, list):
        msg = bytes(msg).decode("utf-8", errors="replace")
    if not (msg and aid and ts):
        return None
    typ, _, body = msg.partition(" ")
    tname = j.get("_AUDIT_TYPE_NAME") or typ
    us = int(ts)
    sec, ms = us // 1_000_000, (us // 1000) % 1000
    return int(aid), sec * 1000 + ms, f"type={tname} msg=audit({sec}.{ms:03d}:{aid}): {body}\n"


def load_journal(lines: Iterable[str]) -> tuple[Records, int]:
    out: Records = {}
    bad = 0
    for raw in lines:
        try:
            r = journal_to_line(json.loads(raw))
        except (ValueError, TypeError):
            r = None
        if r is None:
            bad += 1
            continue
        serial, ts_ms, line = r
        if serial in out:
            out[serial][1].append(line)
        else:
            out[serial] = (ts_ms, [line])
    return out, bad


def _norm(line: str) -> str:
    """Content of a record without type/msg header and ENRICHED tail (for agreement checks)."""
    line = line.split("\x1d")[0].rstrip("\n")
    return line.split("): ", 1)[-1].strip()


def merge(sources: list[tuple[str, str, Records]]):
    """sources = [(label, path, records)] in priority order -> (merged, origin, stats)."""
    merged: dict[int, tuple[int, list[str]]] = {}
    origin: dict[int, tuple[str, str]] = {}
    stats = {"per_source_events": {lab: len(rec) for lab, _, rec in sources},
             "chosen_from": {}, "replaced_incomplete": [], "ts_conflicts": [],
             "overlap_events": 0, "overlap_identical": 0, "overlap_differing": []}
    serials = sorted(set().union(*(rec.keys() for _, _, rec in sources)))
    for s in serials:
        cands = [(lab, path, rec[s]) for lab, path, rec in sources if s in rec]
        top_lab, top_path, (top_ts, top_lines) = cands[0]
        best = cands[0]
        for c in cands[1:]:
            if abs(c[2][0] - top_ts) > 1000:
                stats["ts_conflicts"].append(s)
                continue
            if len(c[2][1]) > len(best[2][1]):
                best = c
        if len(cands) > 1:
            stats["overlap_events"] += 1
            normed = [sorted(_norm(l) for l in c[2][1]) for c in cands
                      if abs(c[2][0] - top_ts) <= 1000]
            if all(n == normed[0] for n in normed):
                stats["overlap_identical"] += 1
            else:
                stats["overlap_differing"].append(s)
        if best is not cands[0]:
            stats["replaced_incomplete"].append(s)
        merged[s] = best[2]
        origin[s] = (best[0], best[1])
        stats["chosen_from"][best[0]] = stats["chosen_from"].get(best[0], 0) + 1
    if serials:
        present = set(serials)
        stats["serial_range"] = [serials[0], serials[-1]]
        stats["serials_missing_everywhere"] = (serials[-1] - serials[0] + 1) - len(present)
    stats["ts_conflicts"] = sorted(set(stats["ts_conflicts"]))
    return merged, origin, stats


def trial_coverage(manifest_rows: list[dict], ts_list: list[int]) -> tuple[int, int]:
    """(#trials having >=1 audit event within [start_ms, end_ms], #trials). QA only."""
    import bisect
    ts_list = sorted(ts_list)
    hit = 0
    for r in manifest_rows:
        s, e = int(r["start_ms"]), int(r["end_ms"])
        i = bisect.bisect_left(ts_list, s)
        hit += i < len(ts_list) and ts_list[i] <= e
    return hit, len(manifest_rows)


def read_manifest(run_dir: str) -> list[dict]:
    for name in ("runs.csv", "e2_runs.csv"):
        p = os.path.join(run_dir, name)
        if os.path.exists(p):
            with open(p, newline="") as fh:
                return list(csv.DictReader(fh))
    return []


def recover_run(run: str, results: str, recovery: Optional[str], window: Optional[tuple[int, int]],
                legacy: Optional[str], out_dir: str) -> dict:
    run_dir = os.path.join(results, run)
    snap_path = os.path.join(run_dir, "audit.log")
    snap: Records = {}
    sources = []
    if os.path.exists(snap_path):        # E8 runs captured no audit.log: journal only (D-026)
        with open(snap_path, encoding="utf-8", errors="replace", newline="\n") as fh:
            snap = load_auditlog(fh)
        sources.append(("snapshot", snap_path, snap))
    journal_bad = 0
    if recovery:
        for rp in sorted(glob.glob(os.path.join(recovery, "rotated", "audit.log*"))):
            with open(rp, encoding="utf-8", errors="replace", newline="\n") as fh:
                rec = load_auditlog(fh, window)
            if rec:
                sources.append(("rotated", rp, rec))
        jp = os.path.join(recovery, "journal", f"{run}.audit_journal.json.gz")
        if os.path.exists(jp):
            with gzip.open(jp, "rt", encoding="utf-8", errors="replace") as fh:
                rec, journal_bad = load_journal(fh)
            sources.append(("journal", jp, rec))
    if legacy:
        with open(legacy, encoding="utf-8", errors="replace", newline="\n") as fh:
            sources.append(("legacy", legacy, load_auditlog(fh)))

    # same label may appear several times (rotated .2/.3/.4): order stays by PRIORITY
    sources.sort(key=lambda s: PRIORITY.index(s[0]))
    merged, origin, stats = merge(sources)

    od = os.path.join(out_dir, run)
    os.makedirs(od, exist_ok=True)
    with open(os.path.join(od, "audit.log"), "w", encoding="utf-8", newline="\n") as fh:
        for s in sorted(merged):
            fh.writelines(merged[s][1])
    with open(os.path.join(od, "origin.tsv"), "w", encoding="utf-8") as fh:
        fh.write("serial\tsource\tpath\n")
        for s in sorted(origin):
            fh.write(f"{s}\t{origin[s][0]}\t{origin[s][1]}\n")

    rows = read_manifest(run_dir)
    before = trial_coverage(rows, [t for t, _ in snap.values()])
    after = trial_coverage(rows, [t for t, _ in merged.values()])
    report = {"run_id": run, "window_epoch_s": list(window) if window else None,
              "journal_unparsed": journal_bad, "merged_events": len(merged),
              "trial_coverage_before": before, "trial_coverage_after": after, **stats}
    report["overlap_differing"] = report["overlap_differing"][:50]  # keep report small
    report["replaced_incomplete"] = report["replaced_incomplete"][:50]
    with open(os.path.join(od, "recovery_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return report


def read_windows(recovery: str) -> dict[str, tuple[int, int]]:
    w = {}
    with open(os.path.join(recovery, "windows.tsv"), encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                run, s, e = line.rstrip("\n").split("\t")
                w[run] = (int(s), int(e))
    return w


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fill audit.log gaps from frozen recovery sources.")
    ap.add_argument("--results", required=True, help="lab results/ dir (read-only)")
    ap.add_argument("--recovery", help="raw_recovery/<date> dir with windows.tsv, journal/, rotated/")
    ap.add_argument("--legacy", action="append", default=[], metavar="RUN=PATH",
                    help="previously merged audit.log for RUN (repeatable)")
    ap.add_argument("--out", required=True, help="output dir, e.g. out/audit_merged")
    a = ap.parse_args(argv)

    out_abs = os.path.abspath(a.out)
    for guarded in [a.results] + ([a.recovery] if a.recovery else []):
        g = os.path.abspath(guarded)
        if out_abs == g or out_abs.startswith(g + os.sep):
            ap.error(f"--out must not be inside {guarded} (raw evidence is read-only)")

    windows = read_windows(a.recovery) if a.recovery else {}
    legacy = dict(x.split("=", 1) for x in a.legacy)
    runs = sorted(set(windows) | set(legacy))
    if not runs:
        ap.error("nothing to recover (no windows.tsv entries and no --legacy)")

    print(f"{'run_id':<48} {'cov_before':>10} {'cov_after':>10} {'filled':>7} {'conflict':>8} {'missing':>7}")
    worst = 0
    for run in runs:
        r = recover_run(run, a.results, a.recovery if run in windows else None,
                        windows.get(run), legacy.get(run), a.out)
        filled = sum(v for k, v in r["chosen_from"].items() if k != "snapshot")
        b, af = r["trial_coverage_before"], r["trial_coverage_after"]
        print(f"{run:<48} {b[0]:>4}/{b[1]:<5} {af[0]:>4}/{af[1]:<5} {filled:>7} "
              f"{len(r['ts_conflicts']):>8} {r.get('serials_missing_everywhere', 0):>7}")
        if af[0] < af[1] or r["ts_conflicts"]:
            worst = 1
    return worst


if __name__ == "__main__":
    sys.exit(main())
