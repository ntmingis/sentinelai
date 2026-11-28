"""Module (b): Falco JSON alerts -> common Event schema (JSONL).

Input : results/<run_id>/falco_events.json  (one Falco alert JSON per line)
Output: one Event per alert; malformed lines are reported, never silently dropped.

Field mapping notes (verified against all 62,661 alerts in results/, 2026-11-11):
- output_fields has NO proc.pid / proc.ppid -> pid/ppid stay None.
- exe  <- proc.exepath (real path). proc.exe is argv0 (spoofable) and is kept
  only in extra["proc.exe"], never mapped to exe.
- user.loginuid == -1 means "unset" -> auid None.
- container.id == "host" (or empty) -> container_id None, in_container False.
- evt.res is present in very few rules -> success None when absent.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Iterable, Optional

from .schema import Event, make_event_id, validate, write_jsonl

FALCO_FILE = "falco_events.json"
RX_FILE = "falco_rx.log"   # "<host receipt ms>\t<alert json>" per line + Falco's own log lines (E8 runs)

_MAPPED = {
    "evt.time", "proc.exepath", "proc.name", "proc.cmdline", "proc.pname",
    "proc.pexepath", "user.uid", "user.loginuid", "evt.type", "evt.res",
    "container.id",
}

_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$")


class FalcoParseError(ValueError):
    pass


def iso_to_ns(s: str) -> int:
    """'2026-10-20T18:03:44.356362021Z' -> epoch ns, keeping full ns precision."""
    m = _ISO_RE.match(s or "")
    if not m:
        raise FalcoParseError(f"bad time string: {s!r}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    frac = (m.group(2) or "").ljust(9, "0")
    return int(base.timestamp()) * 1_000_000_000 + int(frac or 0)


def _int_or_none(v) -> Optional[int]:
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def parse_alert(obj: dict, run_id: str, raw_ref: str) -> Event:
    if not isinstance(obj, dict) or "rule" not in obj:
        raise FalcoParseError("not a Falco alert object (missing 'rule')")
    of = obj.get("output_fields") or {}
    if not isinstance(of, dict):
        raise FalcoParseError("output_fields is not an object")

    ts = _int_or_none(of.get("evt.time"))
    if ts is None:
        ts = iso_to_ns(obj.get("time", ""))

    cid = of.get("container.id")
    in_ctr: Optional[bool]
    if cid in (None, "", "host"):
        in_ctr = False if cid == "host" else None
        cid = None
    else:
        in_ctr = True

    auid = _int_or_none(of.get("user.loginuid"))
    if auid is not None and auid < 0:
        auid = None

    res = of.get("evt.res")
    success = None if res is None else (res == "SUCCESS")

    extra = {k: v for k, v in of.items() if k not in _MAPPED}
    extra["falco_output"] = obj.get("output")  # UNTRUSTED human-readable string
    extra["falco_source"] = obj.get("source")

    source = "falco"
    return Event(
        event_id=make_event_id(source, run_id, raw_ref),
        run_id=run_id,
        source=source,
        ts_ns=ts,
        raw_ref=raw_ref,
        host=obj.get("hostname"),
        exe=of.get("proc.exepath"),
        comm=of.get("proc.name"),
        cmdline=of.get("proc.cmdline"),
        pname=of.get("proc.pname"),
        pexe=of.get("proc.pexepath"),
        uid=_int_or_none(of.get("user.uid")),
        auid=auid,
        syscall=of.get("evt.type"),
        success=success,
        falco_rule=obj.get("rule"),
        falco_priority=obj.get("priority"),
        tags=tuple(obj.get("tags") or ()),
        container_id=cid,
        in_container=in_ctr,
        extra=extra,
    )


def parse_lines(lines: Iterable[str], run_id: str, fname: str = FALCO_FILE):
    """Yield ("ok", Event), ("error", {raw_ref, error}) or ("skip", raw_ref) per non-blank line.
    In falco_rx.log a line is '<ms>\t<payload>'; payloads that are not JSON objects are
    Falco's own log messages (skipped and counted, not errors)."""
    rx = fname == RX_FILE
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        raw_ref = f"{run_id}/{fname}:line={lineno}"
        payload = line
        if rx:
            payload = line.partition("\t")[2]
            if not payload.lstrip().startswith("{"):
                yield "skip", raw_ref
                continue
        try:
            ev = parse_alert(json.loads(payload), run_id, raw_ref)
            problems = validate(ev)
            if problems:
                raise FalcoParseError("; ".join(problems))
            yield "ok", ev
        except (json.JSONDecodeError, FalcoParseError, TypeError) as e:
            yield "error", {"raw_ref": raw_ref, "error": str(e)}


def parse_file(path: str, run_id: Optional[str] = None):
    run_id = run_id or os.path.basename(os.path.dirname(os.path.abspath(path)))
    events, errors = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for kind, item in parse_lines(fh, run_id, os.path.basename(path)):
            if kind == "ok":
                events.append(item)
            elif kind == "error":
                errors.append(item)
    return events, errors


def alert_file(results_dir: str, run: str) -> Optional[str]:
    """falco_events.json when present (lab runs), else falco_rx.log (rc4 E8 runs)."""
    for name in (FALCO_FILE, RX_FILE):
        p = os.path.join(results_dir, run, name)
        if os.path.isfile(p):
            return p
    return None


def find_runs(results_dir: str) -> list[str]:
    return sorted(d for d in os.listdir(results_dir) if alert_file(results_dir, d))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Parse Falco alerts into SentinelAI events (JSONL).")
    ap.add_argument("--results", required=True, help="lab results/ dir (read-only)")
    ap.add_argument("--out", required=True, help="output dir, e.g. sentinel/out")
    a = ap.parse_args(argv)

    if os.path.abspath(a.out).startswith(os.path.abspath(a.results) + os.sep):
        ap.error("--out must not be inside --results (raw evidence is read-only)")
    os.makedirs(a.out, exist_ok=True)

    all_events, all_errors, summary = [], [], []
    for run in find_runs(a.results):
        evs, errs = parse_file(alert_file(a.results, run), run)
        all_events += evs
        all_errors += errs
        summary.append({"run_id": run, "events": len(evs), "errors": len(errs)})
    all_events.sort(key=lambda e: (e.run_id, e.ts_ns, e.raw_ref))

    write_jsonl(os.path.join(a.out, "events_falco.jsonl"), all_events)
    with open(os.path.join(a.out, "events_falco.errors.jsonl"), "w", encoding="utf-8") as fh:
        for e in all_errors:
            fh.write(json.dumps(e) + "\n")
    with open(os.path.join(a.out, "events_falco.summary.json"), "w", encoding="utf-8") as fh:
        json.dump({"runs": summary, "total_events": len(all_events),
                   "total_errors": len(all_errors)}, fh, indent=2)

    print(f"{'run_id':<48} {'events':>7} {'errors':>6}")
    for s in summary:
        print(f"{s['run_id']:<48} {s['events']:>7} {s['errors']:>6}")
    print(f"TOTAL runs={len(summary)} events={len(all_events)} errors={len(all_errors)}")
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main())
