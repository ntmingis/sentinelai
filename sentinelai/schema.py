"""Module (a): common event schema shared by every telemetry parser.

One Event = one normalised telemetry record (a Falco alert, or one Auditd event
grouped by audit serial). Deliberately has NO label field: ground truth lives in
a separate table (module e) and is joined later, so telemetry is never
contaminated by labels.

Free-text fields (cmdline, extra["falco_output"], ...) are attacker-controllable
and must be treated as untrusted data (prompt-injection surface for module k).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Optional

SCHEMA_VERSION = "1.0"
SOURCES = ("falco", "auditd")


def make_event_id(source: str, run_id: str, raw_ref: str) -> str:
    """Deterministic id: same raw record -> same id on every re-parse."""
    return hashlib.sha1(f"{source}|{run_id}|{raw_ref}".encode()).hexdigest()


@dataclass(frozen=True)
class Event:
    event_id: str
    run_id: str
    source: str                      # "falco" | "auditd"
    ts_ns: int                       # epoch nanoseconds
    raw_ref: str                     # "<file>:line=N" | "<file>:serial=N" -> back to raw evidence
    host: Optional[str] = None
    # process
    pid: Optional[int] = None
    ppid: Optional[int] = None
    exe: Optional[str] = None        # real executable path (Falco proc.exepath, audit exe=). NOT argv0.
    comm: Optional[str] = None       # Falco proc.name / audit comm=
    cmdline: Optional[str] = None    # UNTRUSTED text
    pname: Optional[str] = None
    pexe: Optional[str] = None
    uid: Optional[int] = None
    auid: Optional[int] = None       # login uid; None when unset (-1 / 4294967295)
    # action
    syscall: Optional[str] = None
    success: Optional[bool] = None
    audit_key: Optional[str] = None
    falco_rule: Optional[str] = None
    falco_priority: Optional[str] = None
    tags: tuple = ()
    # context (audit container_id is filled later by module d)
    container_id: Optional[str] = None
    in_container: Optional[bool] = None
    # provenance / safety
    untrusted_text: bool = True
    schema_version: str = SCHEMA_VERSION
    extra: dict = field(default_factory=dict)  # unmapped source fields, kept verbatim

    def to_dict(self) -> dict:
        d = asdict(self)
        d["tags"] = list(self.tags)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        known = {f.name for f in fields(cls)}
        unknown = set(d) - known
        if unknown:
            raise ValueError(f"unknown fields: {sorted(unknown)}")
        d = dict(d)
        d["tags"] = tuple(d.get("tags") or ())
        return cls(**d)


_INT_FIELDS = ("ts_ns", "pid", "ppid", "uid", "auid")


def validate(ev: Event) -> list[str]:
    """Return a list of problems (empty list = valid)."""
    errs: list[str] = []
    if ev.source not in SOURCES:
        errs.append(f"source must be one of {SOURCES}, got {ev.source!r}")
    if not ev.run_id:
        errs.append("run_id is empty")
    if not ev.raw_ref:
        errs.append("raw_ref is empty (every event must point back to raw evidence)")
    for name in _INT_FIELDS:
        v = getattr(ev, name)
        if v is not None and (not isinstance(v, int) or isinstance(v, bool)):
            errs.append(f"{name} must be int or None, got {type(v).__name__}")
    if isinstance(ev.ts_ns, int) and not isinstance(ev.ts_ns, bool) and ev.ts_ns <= 0:
        errs.append("ts_ns must be > 0")
    if ev.success is not None and not isinstance(ev.success, bool):
        errs.append("success must be bool or None")
    if ev.event_id != make_event_id(ev.source, ev.run_id, ev.raw_ref):
        errs.append("event_id does not match make_event_id(source, run_id, raw_ref)")
    if ev.source == "falco" and not ev.falco_rule:
        errs.append("falco event without falco_rule")
    if ev.schema_version != SCHEMA_VERSION:
        errs.append(f"schema_version {ev.schema_version!r} != {SCHEMA_VERSION!r}")
    return errs


def read_jsonl(path: str) -> list[Event]:
    with open(path, encoding="utf-8") as fh:
        return [Event.from_dict(json.loads(line)) for line in fh if line.strip()]


def write_jsonl(path: str, events: list[Event]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(ev.to_json() + "\n")


__all__ = ["Event", "SCHEMA_VERSION", "SOURCES", "make_event_id", "validate",
           "read_jsonl", "write_jsonl"]

if __name__ == "__main__":  # pragma: no cover
    print(json.dumps({f.name: str(f.type) for f in fields(Event)}, indent=2))
