"""v1.3 Sprint 2: Falco JSON-lines alerts -> canonical event_v1 + evidence ledger.

Wraps ``parse_falco.parse_lines`` (unchanged). Added here: a top-level unknown-field check (the existing parser keeps
unknown ``output_fields`` in ``extra`` but silently ignores unknown top-level keys, which we must not do), the closed
kind / source maps, and the ledger commit. Input record = one non-blank line. Each line is parsed in isolation (D-300, as
the auditd adapter does): a hostile line is quarantined and counted, it never aborts the file.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import parse_falco as PF
from . import v13_ingest_common as C
from . import v13_ledger as L

ADAPTER = "falco"
PARSER_VERSION = "falco-ingest/1"
CONTENT_TYPE = "application/x-falco-alerts+jsonl"
KNOWN_TOP_LEVEL = frozenset({"hostname", "output", "output_fields", "priority", "rule", "source", "tags", "time"})
SOURCE_TYPE = {"syscall": "falco.syscall"}  # anything else -> falco.other
MAX_DEPTH = 64  # containers inside one record; a fixed limit, so the result does not depend on the interpreter's stack
_DROP = {"event_id", "run_id", "source", "ts_ns", "raw_ref", "schema_version", "untrusted_text"}


def _no_duplicate_keys(pairs: list) -> dict:
    """Two readers could pick different values of a repeated key, so the record is refused (D-305), as the OTel adapter does."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _too_deep(obj: object) -> bool:
    level = [obj]
    for _ in range(MAX_DEPTH):
        level = [c for o in level if isinstance(o, (dict, list)) for c in (o.values() if isinstance(o, dict) else o)]
        if not level:
            return False
    return any(isinstance(o, (dict, list)) for o in level)


def _unknown_fields(lines: list[str]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for n, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            continue  # the parser reports it as parse_error
        if isinstance(obj, dict):
            unknown = sorted(k for k in obj if k not in KNOWN_TOP_LEVEL)
            if unknown:
                out[n] = unknown
    return out


def build_plan(raw: bytes, artifact_sha256: str) -> C.Plan:
    plan = C.Plan(ADAPTER, PARSER_VERSION, artifact_sha256, sensitivity="internal")
    lines = raw.decode("utf-8", errors="replace").split("\n")
    nonblank = [n for n, line in enumerate(lines, start=1) if line.strip()]
    plan.input_records = len(nonblank)
    unknown = _unknown_fields(lines)
    run_id = "r-" + artifact_sha256[:16]
    for n in nonblank:
        loc = f"line:{n}"
        if n in unknown:
            plan.reject(loc, "unknown_field", C.name_digest_detail(unknown[n][0]))  # R8: digest, never the name
            continue
        try:
            if _too_deep(json.loads(lines[n - 1], object_pairs_hook=_no_duplicate_keys)):
                raise ValueError("nesting")
            ev = next(item for kind, item in PF.parse_lines([lines[n - 1]], run_id) if kind == "ok")
            attrs = {k: v for k, v in ev.to_dict().items() if k not in _DROP}
            event_kind = C.SYSCALL_KIND.get(ev.syscall or "", "other")
            source_type = SOURCE_TYPE.get((ev.extra or {}).get("falco_source"), "falco.other")
            if not isinstance(ev.host, str) or not ev.host:     # D-310: nothing downstream can place such an event, so it is counted here
                plan.reject(loc, "missing_required" if ev.host in (None, "") else "schema_invalid", "hostname")
                continue
            if not isinstance(ev.container_id, (str, type(None))):  # D-311: a list cannot be looked up anywhere downstream
                plan.reject(loc, "schema_invalid", "container_id")
                continue
        except Exception:  # hostile input must never abort the ingest; the line is quarantined instead
            plan.reject(loc, "parse_error")
            continue
        C.make_event(plan, source="falco", raw_ref=loc, ts_ns=ev.ts_ns, kind=event_kind, attrs=attrs, host=ev.host,
                     source_type=source_type)
    return plan


def ingest_file(led: L.Ledger, path: "str | Path", *, sensitivity: str = "internal") -> C.IngestResult:
    raw = C.read_input(path)
    plan = build_plan(raw, hashlib.sha256(raw).hexdigest())
    plan.sensitivity = sensitivity
    return C.commit(led, plan, raw, content_type=CONTENT_TYPE)
