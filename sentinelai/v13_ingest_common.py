"""v1.3 Sprint 2: shared ingestion machinery (standard library only).

Rules every adapter obeys (tests: ``tests/test_v13_ingest.py``):

* every input record ends as exactly one of {accepted event row, quarantine row with a closed reason code};
  ``accepted + quarantined == input_records`` is checked here, by the ledger CHECK and by a database recount;
* ids are generated (``evt-<sha256>``, ``obs-<sha256>``), never copied from the input;
* ``source_type`` / ``event_type`` come from closed per-adapter maps (unknown -> ``other``, counted ``unmapped_type``);
* the host name from a log is untrusted: the ledger column gets ``h-<sha256[:32]>``, the raw value stays in the
  canonical JSONL artifact only;
* quarantine reasons are closed; the optional detail is a short lowercase token or ``h-<sha256[:16]>`` of the text;
* the whole ingest of one file is ONE ledger transaction (all or nothing) and idempotent per (artifact, adapter).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional
import re

from . import v13_event as E
from . import v13_ledger as L

MAX_INPUT_BYTES = 256 * 1024 * 1024  # a larger file is refused outright (not an "input record")
JSONL_CONTENT_TYPE = "application/x-sentinel-event-v1+jsonl"

# Closed syscall -> kind map shared by the Falco (evt.type) and auditd (SYSCALL=) adapters. Unknown -> "other".
SYSCALL_KIND = {
    "execve": "process_exec", "execveat": "process_exec",
    "memfd_create": "memfd_create", "ptrace": "ptrace", "bpf": "bpf",
    "open": "file_open", "openat": "file_open", "openat2": "file_open", "creat": "file_open",
    "write": "file_write", "pwrite64": "file_write", "writev": "file_write",
    "connect": "network_connect", "sendto": "network_send", "sendmsg": "network_send",
    "sendmmsg": "network_send",
}

_DETAIL_OK = re.compile(r"[a-z0-9][a-z0-9_.]{0,47}")      # never wider than the ledger's own check (D-310)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class IngestError(L.LedgerError):
    """The input cannot be ingested at all (too large, unreadable). Nothing is written."""


@dataclass(frozen=True)
class Rejection:
    locator: str
    reason: str
    detail: Optional[str] = None


@dataclass
class Plan:
    """Pure result of parsing one raw file: no ledger access, deterministic for (raw bytes, parser_version)."""
    adapter: str
    parser_version: str
    artifact_sha256: str
    input_records: int = 0
    events: list = field(default_factory=list)        # canonical event_v1 objects (validated)
    ledger_events: list = field(default_factory=list)  # kwargs for Ledger.add_event, same order as events
    rejections: list = field(default_factory=list)
    counters: dict = field(default_factory=dict)
    sensitivity: str = "internal"
    extra: Any = None                                  # adapter-private payload (OTel observed rows)

    def bump(self, counter: str, n: int = 1) -> None:
        self.counters[counter] = self.counters.get(counter, 0) + n

    def reject(self, locator: str, reason: str, detail: Optional[str] = None) -> None:
        self.rejections.append(Rejection(locator, reason, detail))

    def canonical_jsonl(self) -> bytes:
        return b"".join(E.canonical_json(ev) + b"\n" for ev in self.events)


@dataclass(frozen=True)
class IngestResult:
    adapter: str
    artifact_sha256: str
    canonical_sha256: str
    input_records: int
    accepted: int
    quarantined: int
    counters: dict
    already_ingested: bool


def safe_detail(value: Any) -> str:
    """A reason detail that came from the input: kept only if it is a short lowercase token, else its digest."""
    if isinstance(value, str) and _DETAIL_OK.fullmatch(value):
        return value
    text = value if isinstance(value, str) else repr(value)
    return "h-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def name_digest_detail(name: Any) -> str:
    """R8: an attacker-chosen FIELD NAME is never stored as text, whatever its shape: ``h-<sha256[:16]>`` always."""
    text = name if isinstance(name, str) else repr(name)
    return "h-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def host_id(host: Optional[str]) -> str:
    return "h-" + hashlib.sha256((host or "").encode("utf-8", "surrogatepass")).hexdigest()[:32]


def iso_from_ns(ts_ns: int) -> str:
    """UTC timestamp with microsecond precision for the ledger column (the nanosecond value stays in the event)."""
    sec, ns = divmod(ts_ns, 1_000_000_000)
    dt = _EPOCH + timedelta(seconds=sec, microseconds=ns // 1000)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_event(plan: Plan, *, source: str, raw_ref: str, ts_ns: Any, kind: str, attrs: dict, host: Optional[str],
               source_type: str) -> bool:
    """Build, validate and append one canonical event. On any problem record a rejection and return False."""
    ev = {"schema_version": E.SCHEMA_VERSION, "event_id": E.make_event_id(source, plan.artifact_sha256, raw_ref),
          "source": source, "ts_ns": ts_ns, "trust_class": "U", "artifact_sha256": plan.artifact_sha256,
          "raw_ref": raw_ref, "kind": kind, "attrs": attrs}
    try:
        problems = E.validate_event(ev)
        if not problems:
            E.canonical_json(ev)
            observed_at = iso_from_ns(ts_ns)
    except (ValueError, OverflowError, RecursionError):      # D-300: decided before anything is appended to the plan
        problems = ["attrs: not canonicalisable"]
    if problems:
        plan.reject(raw_ref, "schema_invalid", E.error_path(problems[0]))
        return False
    plan.events.append(ev)
    plan.ledger_events.append(dict(
        event_id=ev["event_id"], artifact_id=plan.artifact_sha256, observed_at=observed_at,
        source_type=source_type, host_id=host_id(host), event_type=kind, payload_ref=raw_ref))
    if kind == "other" or source_type.endswith(".other"):
        plan.bump("unmapped_type")
    return True


def read_input(path: "str | Path") -> bytes:
    p = Path(path)
    try:
        size = p.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise IngestError("input file is larger than the ingest limit")
        data = p.read_bytes()
    except OSError as e:
        raise IngestError(f"cannot read input: {type(e).__name__}") from None
    if len(data) > MAX_INPUT_BYTES:
        raise IngestError("input file is larger than the ingest limit")
    return data


def commit(led: L.Ledger, plan: Plan, raw: bytes, *, content_type: str,
           write_extra: Optional[Callable[[L.Ledger, Plan], None]] = None) -> IngestResult:
    """Write ``plan`` to the ledger in one transaction. A second call for the same file changes nothing."""
    sha = plan.artifact_sha256
    source_id = f"src-{plan.adapter}-{sha[:16]}"
    canonical = plan.canonical_jsonl()
    with led.batch():
        done = led.get_ingest_report(sha, plan.adapter) if led.conn.execute(
            "SELECT 1 FROM artifact WHERE artifact_id=?", (sha,)).fetchone() else None
        if done is not None:
            if done["parser_version"] != plan.parser_version:
                raise IngestError("file already ingested with a different parser_version; refusing to mix them")
            return IngestResult(plan.adapter, sha, done["canonical_artifact_id"], done["input_records"],
                                done["accepted"], done["quarantined"], done["counters"], True)
        led.put_artifact(raw, source_id=source_id, content_type=content_type, sensitivity=plan.sensitivity,
                         parser_version=plan.parser_version)
        canon_sha = led.put_artifact(canonical, source_id=f"src-{plan.adapter}-canon-{sha[:12]}",
                                     content_type=JSONL_CONTENT_TYPE, sensitivity=plan.sensitivity,
                                     parser_version=plan.parser_version)
        for kw in plan.ledger_events:
            led.add_event(**kw)
        if write_extra is not None:
            write_extra(led, plan)
        for r in plan.rejections:
            led.add_quarantine(artifact_id=sha, adapter=plan.adapter, locator=r.locator, reason=r.reason,
                               detail=r.detail)
        accepted, quarantined = len(plan.events), len(plan.rejections)
        if accepted + quarantined != plan.input_records:  # adapter bug: refuse rather than lose a record
            raise IngestError(f"records do not reconcile: {accepted} + {quarantined} != {plan.input_records}")
        led.add_ingest_report(artifact_id=sha, adapter=plan.adapter, parser_version=plan.parser_version,
                              canonical_artifact_id=canon_sha, input_records=plan.input_records, accepted=accepted,
                              quarantined=quarantined, counters=dict(plan.counters))
    return IngestResult(plan.adapter, sha, canon_sha, plan.input_records, accepted, quarantined,
                        dict(plan.counters), False)
