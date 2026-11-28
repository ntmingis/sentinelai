"""Module (c): Auditd audit.log -> common Event schema (JSONL).

Input : results/<run_id>/audit.log (ENRICHED format: raw fields, then \\x1d, then
        resolved names such as SYSCALL=execve AUID="unset").
Output: one Event per audit event that contains a SYSCALL record. All records of
        one event share msg=audit(<ts>:<serial>) and are merged into one Event.

Decisions (owner-confirmed 2026-11-11):
- Keep EVERY SYSCALL event, keyed (fileless_*) or not (audit_key=None). Events
  with no SYSCALL record (BPF, USER_*, SERVICE_*, ...) are not emitted; they are
  counted per record type in the summary so nothing disappears silently.
- in_container / container_id stay None: module (d) derives them from lineage.
  The AppArmor label (subj=) is kept in extra["apparmor_label"] as a hint only.
- cmdline = argv from EXECVE records (execve/execveat); otherwise PROCTITLE
  (kernel truncates it to 128 bytes). Both kept verbatim in extra.

Encoding rules (auditd): a value is either "quoted", (null)/(none), or - for
string-capable fields - an unquoted hex string (used when the text contains
spaces/control chars). Long argv items are split into aN[0], aN[1], ...
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter
from typing import Iterable, Optional

from .schema import Event, make_event_id, validate, write_jsonl

AUDIT_FILE = "audit.log"
UNSET_ID = 4294967295  # (uint32)-1 = "unset" auid/ses

_HDR_RE = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>\S+) msg=audit\((?P<ts>\d+\.\d+):(?P<serial>\d+)\):\s?(?P<body>.*)$")
_KV_RE = re.compile(r'([A-Za-z0-9_\[\]]+)=("[^"]*"|\S+)')
_HEX_RE = re.compile(r"^(?:[0-9A-F]{2})+$")
_ARG_RE = re.compile(r"^a(\d+)(?:\[(\d+)\])?$")

# Fields that auditd may hex-encode when unquoted.
_STRING_FIELDS = {"exe", "comm", "proctitle", "cwd", "name", "key", "subj"}

# Fallback only (the ENRICHED SYSCALL= name is preferred). x86_64 numbers.
_SYSCALL_NR = {"59": "execve", "322": "execveat", "319": "memfd_create",
               "101": "ptrace", "321": "bpf", "46": "sendmsg", "44": "sendto",
               "3": "close", "1": "write", "54": "setsockopt"}


class AuditParseError(ValueError):
    pass


def decode_value(field: str, raw: str) -> Optional[str]:
    """Decode one auditd value. Hex is decoded only for string-capable fields."""
    if raw in ("(null)", "(none)", "?"):
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    is_string_field = field in _STRING_FIELDS or _ARG_RE.match(field)
    if is_string_field and _HEX_RE.match(raw):
        b = bytes.fromhex(raw)
        if field == "proctitle":
            b = b.rstrip(b"\x00").replace(b"\x00", b" ")
        return b.decode("utf-8", errors="replace")
    return raw


def parse_kv(body: str) -> dict[str, str]:
    """Raw key=value pairs of the part before the \\x1d enrichment separator."""
    return {k: v for k, v in _KV_RE.findall(body)}


def ts_to_ns(ts: str) -> int:
    """'1792519424.361' -> epoch ns (exact; audit has ms resolution)."""
    sec, frac = ts.split(".")
    return int(sec) * 1_000_000_000 + int(frac.ljust(9, "0")[:9])


def _int(v: Optional[str]) -> Optional[int]:
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def _id_or_none(v: Optional[str]) -> Optional[int]:
    i = _int(v)
    return None if i is None or i == UNSET_ID or i < 0 else i


def execve_argv(execve_records: list[dict[str, str]]) -> list[str]:
    """Rebuild argv from one or more EXECVE records (handles aN[i] chunks)."""
    merged: dict[str, str] = {}
    for r in execve_records:
        merged.update(r)
    argc = _int(merged.get("argc"))
    pieces: dict[int, dict[int, str]] = {}
    for k, v in merged.items():
        m = _ARG_RE.match(k)
        if not m:
            continue
        idx, chunk = int(m.group(1)), int(m.group(2) or 0)
        pieces.setdefault(idx, {})[chunk] = v
    n = argc if argc is not None else (max(pieces) + 1 if pieces else 0)
    argv = []
    for i in range(n):
        chunks = pieces.get(i, {})
        if not chunks:
            raise AuditParseError(f"EXECVE missing a{i} (argc={argc})")
        if len(chunks) == 1 and 0 in chunks and f"a{i}[0]" not in merged:
            argv.append(decode_value(f"a{i}", chunks[0]) or "")
        else:  # chunked: each chunk is hex (or quoted); concatenate raw bytes
            buf = b""
            for j in sorted(chunks):
                c = chunks[j]
                buf += c[1:-1].encode() if c.startswith('"') else bytes.fromhex(c)
            argv.append(buf.decode("utf-8", errors="replace"))
    return argv


def build_event(records: list[tuple[str, dict, dict]], run_id: str, raw_ref: str,
                ts: str, first_line: int, origin: str = "snapshot") -> Event:
    """records = [(type, raw_kv, enriched_kv), ...] of one audit event."""
    by_type: dict[str, list] = {}
    for t, kv, enr in records:
        by_type.setdefault(t, []).append((kv, enr))
    sc_kv, sc_enr = by_type["SYSCALL"][0]

    syscall = sc_enr.get("SYSCALL") or _SYSCALL_NR.get(sc_kv.get("syscall", ""), f"nr:{sc_kv.get('syscall')}")
    success = {"yes": True, "no": False}.get(sc_kv.get("success"))

    argv, execve_incomplete = None, False
    if "EXECVE" in by_type:
        try:
            argv = execve_argv([kv for kv, _ in by_type["EXECVE"]])
        except AuditParseError:
            # e.g. journald dropped part of a huge EXECVE: the SYSCALL (a real exec, a lineage
            # node) is intact, so keep the event, flag it and fall back to PROCTITLE.
            execve_incomplete = True
    proctitle = None
    if "PROCTITLE" in by_type:
        proctitle = decode_value("proctitle", by_type["PROCTITLE"][0][0].get("proctitle", "(null)"))
    cmdline = " ".join(argv) if argv is not None else proctitle

    paths = [{"item": _int(kv.get("item")), "name": decode_value("name", kv.get("name", "(null)")),
              "nametype": kv.get("nametype"), "inode": _int(kv.get("inode")), "mode": kv.get("mode")}
             for kv, _ in by_type.get("PATH", [])]
    cwd = decode_value("cwd", by_type["CWD"][0][0].get("cwd", "(null)")) if "CWD" in by_type else None

    extra = {
        "record_types": sorted(by_type),
        "first_line": first_line,
        "origin": origin,            # snapshot | rotated | journal | legacy (module c2)
        "exit": sc_kv.get("exit"),
        "euid": _int(sc_kv.get("euid")),
        "ses": _id_or_none(sc_kv.get("ses")),
        "tty": decode_value("tty", sc_kv.get("tty", "(none)")),
        "apparmor_label": decode_value("subj", sc_kv.get("subj", "(null)")),
        "execve_argv": argv,
        "execve_incomplete": execve_incomplete,
        "proctitle": proctitle,
        "cwd": cwd,
        "paths": paths,
    }
    if "SOCKADDR" in by_type:
        extra["saddr"] = by_type["SOCKADDR"][0][0].get("saddr")

    source = "auditd"
    return Event(
        event_id=make_event_id(source, run_id, raw_ref),
        run_id=run_id,
        source=source,
        ts_ns=ts_to_ns(ts),
        raw_ref=raw_ref,
        pid=_int(sc_kv.get("pid")),
        ppid=_int(sc_kv.get("ppid")),
        exe=decode_value("exe", sc_kv.get("exe", "(null)")),
        comm=decode_value("comm", sc_kv.get("comm", "(null)")),
        cmdline=cmdline,
        uid=_int(sc_kv.get("uid")),
        auid=_id_or_none(sc_kv.get("auid")),
        syscall=syscall,
        success=success,
        audit_key=decode_value("key", sc_kv.get("key", "(null)")),
        extra=extra,
    )


def parse_lines(lines: Iterable[str], run_id: str, fname: str = AUDIT_FILE,
                origins: Optional[dict[int, str]] = None):
    """Yield ("ok", Event) | ("error", {...}) | ("skipped", record_type_tuple).

    Groups records by msg id; order of output = order of first appearance.
    """
    groups: dict[tuple[str, str], dict] = {}
    for lineno, line in enumerate(lines, start=1):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        m = _HDR_RE.match(line)
        if not m:
            yield "error", {"raw_ref": f"{run_id}/{fname}:line={lineno}", "error": "unrecognised audit line"}
            continue
        body, _, enriched = m.group("body").partition("\x1d")
        key = (m.group("ts"), m.group("serial"))
        g = groups.setdefault(key, {"first_line": lineno, "records": []})
        g["records"].append((m.group("type"), parse_kv(body), parse_kv(enriched)))

    for (ts, serial), g in groups.items():
        types = tuple(sorted({t for t, _, _ in g["records"]}))
        if "SYSCALL" not in types:
            yield "skipped", types
            continue
        raw_ref = f"{run_id}/{fname}:audit({ts}:{serial})"
        try:
            origin = (origins or {}).get(int(serial), "snapshot")
            ev = build_event(g["records"], run_id, raw_ref, ts, g["first_line"], origin)
            problems = validate(ev)
            if problems:
                raise AuditParseError("; ".join(problems))
            yield "ok", ev
        except (AuditParseError, ValueError, KeyError) as e:
            yield "error", {"raw_ref": raw_ref, "error": f"{type(e).__name__}: {e}"}


def read_origins(path: str) -> dict[int, str]:
    """origin.tsv written by recover_audit: serial -> source label."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        next(fh, None)
        for line in fh:
            serial, label, _ = line.rstrip("\n").split("\t", 2)
            out[int(serial)] = label
    return out


def parse_file(path: str, run_id: Optional[str] = None, origins: Optional[dict[int, str]] = None):
    run_id = run_id or os.path.basename(os.path.dirname(os.path.abspath(path)))
    events, errors, skipped = [], [], Counter()
    with open(path, encoding="utf-8", errors="replace") as fh:
        # raw_ref always names the run's audit.log: the audit msg id is the event identity,
        # whichever copy it was recovered from (see extra["origin"]).
        for kind, item in parse_lines(fh, run_id, AUDIT_FILE, origins):
            if kind == "ok":
                events.append(item)
            elif kind == "error":
                errors.append(item)
            else:
                skipped["+".join(item)] += 1
    return events, errors, skipped


def manifest_spans(results_dir: str) -> dict[str, tuple[int, int]]:
    """run_id -> (first start, last end) in ns, from runs.csv / e2_runs.csv."""
    spans = {}
    for run in sorted(os.listdir(results_dir)):
        for name in ("runs.csv", "e2_runs.csv"):
            p = os.path.join(results_dir, run, name)
            if os.path.exists(p):
                with open(p, newline="", encoding="utf-8") as fh:
                    rows = list(csv.DictReader(fh))
                if rows:
                    spans[run] = (min(int(r["start_ms"]) for r in rows) * 1_000_000,
                                  max(int(r["end_ms"]) for r in rows) * 1_000_000)
    return spans


def owner_run(ts_ns: int, candidates: list[str], spans: dict[str, tuple[int, int]]) -> str:
    """Run that owns an audit event seen in several runs' logs: the run whose manifest span
    contains it, else the nearest span; ties -> earliest span start, then run id."""
    def key(run):
        s, e = spans.get(run, (None, None))
        if s is None:
            return (2, 0, 0, run)
        dist = 0 if s <= ts_ns <= e else min(abs(ts_ns - s), abs(ts_ns - e))
        return (0 if dist == 0 else 1, dist, s, run)
    return min(candidates, key=key)


def dedupe_across_runs(events: list[Event], spans) -> tuple[list[Event], Counter]:
    """Adjacent runs' logs can overlap (rc4 runs were ~8 s apart; snapshot tails and the +-60 s
    recovery margins pulled the neighbour's events in: 9287 duplicated msgs on 2026-11-11).
    The audit msg id (ts:serial) identifies one kernel event: keep it in its owner run only."""
    runs_of: dict[str, set] = {}
    for ev in events:
        runs_of.setdefault(ev.raw_ref.split(":audit(", 1)[1], set()).add(ev.run_id)
    kept, dropped = [], Counter()
    for ev in events:
        cands = runs_of[ev.raw_ref.split(":audit(", 1)[1]]
        if len(cands) == 1 or owner_run(ev.ts_ns, sorted(cands), spans) == ev.run_id:
            kept.append(ev)
        else:
            dropped[ev.run_id] += 1
    return kept, dropped


def find_runs(results_dir: str) -> list[str]:
    return sorted(d for d in os.listdir(results_dir)
                  if os.path.isfile(os.path.join(results_dir, d, AUDIT_FILE)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Parse Auditd logs into SentinelAI events (JSONL).")
    ap.add_argument("--results", required=True, help="lab results/ dir (read-only)")
    ap.add_argument("--out", required=True, help="output dir, e.g. sentinel/out")
    ap.add_argument("--merged", help="dir from recover_audit (out/audit_merged); used instead of "
                                     "results/<run>/audit.log when <run>/audit.log exists there")
    a = ap.parse_args(argv)

    if os.path.abspath(a.out).startswith(os.path.abspath(a.results) + os.sep):
        ap.error("--out must not be inside --results (raw evidence is read-only)")
    os.makedirs(a.out, exist_ok=True)

    all_events, all_errors, summary = [], [], []
    runs = set(find_runs(a.results))
    if a.merged and os.path.isdir(a.merged):   # journal-only runs (E8) exist only in the merged dir
        runs |= {d for d in os.listdir(a.merged) if os.path.isfile(os.path.join(a.merged, d, AUDIT_FILE))}
    for run in sorted(runs):
        mp = os.path.join(a.merged, run, AUDIT_FILE) if a.merged else None
        if mp and os.path.exists(mp):
            src = "merged"
            evs, errs, skipped = parse_file(mp, run, read_origins(os.path.join(a.merged, run, "origin.tsv")))
        else:
            src = "snapshot"
            evs, errs, skipped = parse_file(os.path.join(a.results, run, AUDIT_FILE), run)
        all_events += evs
        all_errors += errs
        keyed = Counter(e.audit_key or "(none)" for e in evs)
        summary.append({"run_id": run, "audit_source": src, "events": len(evs), "errors": len(errs),
                        "by_origin": dict(sorted(Counter(e.extra["origin"] for e in evs).items())),
                        "by_key": dict(sorted(keyed.items())),
                        "skipped_non_syscall": dict(sorted(skipped.items()))})
    all_events, dropped = dedupe_across_runs(all_events, manifest_spans(a.results))
    kept_by_run: dict[str, list] = {}
    for e in all_events:
        kept_by_run.setdefault(e.run_id, []).append(e)
    for s in summary:   # counts describe what is written, after the ownership dedupe
        kept = kept_by_run.get(s["run_id"], [])
        s["dropped_owned_by_other_run"] = dropped.get(s["run_id"], 0)
        s["events"] = len(kept)
        s["by_origin"] = dict(sorted(Counter(e.extra["origin"] for e in kept).items()))
        s["by_key"] = dict(sorted(Counter(e.audit_key or "(none)" for e in kept).items()))
    all_events.sort(key=lambda e: (e.run_id, e.ts_ns, e.raw_ref))

    write_jsonl(os.path.join(a.out, "events_auditd.jsonl"), all_events)
    with open(os.path.join(a.out, "events_auditd.errors.jsonl"), "w", encoding="utf-8") as fh:
        for e in all_errors:
            fh.write(json.dumps(e) + "\n")
    with open(os.path.join(a.out, "events_auditd.summary.json"), "w", encoding="utf-8") as fh:
        json.dump({"runs": summary, "total_events": len(all_events),
                   "total_errors": len(all_errors),
                   "total_skipped_non_syscall": sum(sum(s["skipped_non_syscall"].values()) for s in summary)},
                  fh, indent=2)

    print(f"{'run_id':<48} {'events':>7} {'keyed':>7} {'skip':>5} {'err':>4}")
    for s in summary:
        k = sum(v for kk, v in s["by_key"].items() if kk != "(none)")
        print(f"{s['run_id']:<48} {s['events']:>7} {k:>7} {sum(s['skipped_non_syscall'].values()):>5} {s['errors']:>4}")
    print(f"TOTAL runs={len(summary)} events={len(all_events)} errors={len(all_errors)}")
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main())
