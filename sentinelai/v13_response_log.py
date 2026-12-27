"""Response Safety Gate v1: ledger records and replay (DRY-RUN ONLY; see ``v13_response_gate``).

``decide`` stores every input of one gate call as an artifact, evaluates the gate and appends ``proposed``, ``decided`` and,
for ALLOW, ``would_execute`` to the hash-chained audit log, all in ONE transaction. Nothing is executed: ``would_execute``
is the last record of v1. No migration: a record is an artifact, bound by the ``after_digest`` of its audit row.

A ``would_execute`` counts as a real block until its TTL ends, so the limits are exercised in dry-run. The counts are read
inside the same write transaction, so two callers cannot both take the last slot.

``replay`` runs the gate again on the stored inputs and rebuilds the records; any difference is reported.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from . import v13_event as E
from . import v13_ledger as L
from . import v13_response_gate as G
from .v13_ingest_common import iso_from_ns

RECORD_SCHEMA = "response_record_v1"
INPUT_CONTENT_TYPE = "application/x-sentinel-response-input-v1"
_SOURCE = re.compile(r"rule|llm|human|vendor:[a-z0-9][a-z0-9_-]{0,31}")


def _put(led: L.Ledger, data: bytes, content_type: str) -> str:
    return led.put_artifact(data, source_id="src-response-gate", content_type=content_type, sensitivity="internal",
                            parser_version=G.GATE_VERSION)


def _load(led: L.Ledger, digest: str) -> Any:
    return json.loads(led.get_artifact(digest))


def _evidence(led: L.Ledger, evidence_id: str) -> dict:
    """The evidence row with its canonical event files. Anything missing, unknown or altered leaves no artifacts, which the
    gate refuses as EVIDENCE_NOT_ESTABLISHED."""
    row = led.conn.execute("SELECT event_ids, artifact_refs FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
    events, cited = (json.loads(row[0]), json.loads(row[1])) if row else ([], [])
    artifacts = []
    try:
        for sha in cited:
            # the count of refused input records comes from the ingest report itself: no exit code shows it (D-300)
            rejected = led.conn.execute("SELECT sum(quarantined) FROM ingest_report WHERE canonical_artifact_id=?", (sha,)).fetchone()[0]
            if rejected is None:
                raise L.IntegrityError("not a canonical event file")
            artifacts.append({"sha256": sha, "data": led.get_artifact(sha), "rejected": rejected})
    except L.IntegrityError:
        artifacts = []
    return {"evidence_id": evidence_id, "event_ids": events, "artifacts": artifacts}


def block_counts(led: L.Ledger, host: str, at_ns: int, before_audit_id: Optional[int] = None) -> dict:
    """Dry-run blocks of ``host`` that are active at ``at_ns``, and how many were granted in the hour before. Blocks stamped
    after ``at_ns`` count too, so setting the clock back does not free a slot."""
    active, recent = set(), 0
    for (digest,) in led.conn.execute("SELECT after_digest FROM audit_event WHERE action='response.would_execute' "
                                      "AND (? IS NULL OR audit_id < ?) ORDER BY audit_id",
                                      (before_audit_id, before_audit_id)).fetchall():
        r = _load(led, digest)
        if r["host"] != host:
            continue
        if r["expires_at_ns"] > at_ns:
            active.add(r["container_id"])
        if r["at_ns"] >= at_ns - G.HOUR_NS:
            recent += 1
    return {"active_containers": sorted(active), "blocks_last_hour": recent}


def _records(record_id: str, seq: int, source: str, evidence: dict, digests: dict, policy: Any, at_ns: int,
             d: G.Decision) -> dict:
    """The records of one gate call, ``{stage: record}`` in order. Pure, so that replay can rebuild them exactly."""
    site = policy.get("site_id") if isinstance(policy, dict) else None
    common = {"record_schema": RECORD_SCHEMA, "record_id": record_id, "seq": seq, "at_ns": at_ns, "source": source,
              "site_id": site, "zone_id": d.zone_id, "asset_id": d.asset_id, "policy_sha256": digests["policy"],
              "request_sha256": digests["request"], "evidence_id": evidence["evidence_id"], "dry_run": True}
    out = {"proposed": dict(common), "decided": {
        **common, "gate_version": G.GATE_VERSION, "correlation_version": G.CORRELATION_VERSION, "verdict": d.verdict,
        "reasons": list(d.reasons), "flags": list(d.flags), "incident_id": d.incident_id, "host": d.host,
        "container_id": d.container_id, "ttl_seconds": d.ttl_seconds,
        "evidence_sha256": [a["sha256"] for a in evidence["artifacts"]],
        "evidence_rejected": [a["rejected"] for a in evidence["artifacts"]],
        "allowlist_sha256": digests["allowlist"], "assets_sha256": digests["assets"], "state_sha256": digests["state"],
        # approval_contacts is empty in v1: a refusal is an escalation that nobody receives, and the record says so
        "escalation": None if d.verdict == G.ALLOW else {"code": "ESCALATION_UNROUTED", "recipient": None, "deadline_ns": None}}}
    if d.verdict == G.ALLOW:
        out["would_execute"] = {
            **common, "action": G.ACTIONS[0], "host": d.host, "container_id": d.container_id,
            "expires_at_ns": at_ns + d.ttl_seconds * G.NS,
            "plan": {"method": "nftables_set_element", "table": "inet sentinel", "timeout_seconds": d.ttl_seconds,
                     "set_size": policy["limits"]["max_active_blocks"]}}
    return {stage: {**r, "stage": stage} for stage, r in out.items()}


def decide(led: L.Ledger, *, request: bytes, source: str, evidence_id: str, policy: Any, allowlist: Any, assets: Any,
           runtime: Any, at_ns: int) -> dict:
    """Run the gate once in dry-run and record it. ``runtime`` is the caller's container snapshot
    ``{"host", "observed_at_ns", "containers"}``; the block counts come from the ledger, never from the caller.
    Returns ``{"record_id", "verdict", "reasons"}``. Raises ``LedgerError`` when nothing could be recorded."""
    if not isinstance(source, str) or _SOURCE.fullmatch(source) is None:
        raise L.LedgerError("invalid source")
    if not isinstance(request, bytes):
        raise L.LedgerError("request must be bytes")
    if not isinstance(at_ns, int) or isinstance(at_ns, bool) or not 1 <= at_ns < 2 ** 63:
        raise L.LedgerError("invalid at_ns")
    request = request[:G.REQUEST_MAX_BYTES + 1]          # one byte over the limit is enough to replay the refusal
    with led.batch():
        evidence = _evidence(led, evidence_id)
        state = None                                     # an unusable snapshot is recorded as null: GATE_ERROR
        if isinstance(runtime, dict) and isinstance(runtime.get("host"), str):
            state = {**runtime, "schema": "response_state_v1", **block_counts(led, runtime["host"], at_ns)}
        digests = {"request": _put(led, request, INPUT_CONTENT_TYPE)}
        for name, doc in (("policy", policy), ("allowlist", allowlist), ("assets", assets), ("state", state)):
            try:
                digests[name] = _put(led, E.canonical_json(doc), INPUT_CONTENT_TYPE)
            except (ValueError, RecursionError):
                raise L.LedgerError(f"{name} is not canonical JSON") from None
        seq = led.conn.execute("SELECT count(*) FROM audit_event WHERE action='response.proposed'").fetchone()[0] + 1
        record_id = "rsp-" + E.digest([seq, source, evidence_id, digests, at_ns])
        d = G.evaluate(request, evidence, policy, allowlist, assets, state, at_ns)
        for stage, rec in _records(record_id, seq, source, evidence, digests, policy, at_ns, d).items():
            led.add_response_record(record_id=record_id, stage=stage, policy_digest=digests["policy"],
                                    record_digest=_put(led, E.canonical_json(rec), L.RESPONSE_CONTENT_TYPE),
                                    timestamp=iso_from_ns(at_ns))
    return {"record_id": record_id, "verdict": d.verdict, "reasons": list(d.reasons)}


def replay(led: L.Ledger, record_id: str) -> list:
    """Recompute one recorded decision. Returns the names of what differs; an empty list means it replays."""
    rows = {a[len("response."):]: (i, _load(led, digest)) for i, a, digest in led.conn.execute(
        "SELECT audit_id, action, after_digest FROM audit_event WHERE object_id=? AND action GLOB 'response.*' "
        "ORDER BY audit_id", (record_id,)).fetchall()}
    if not {"proposed", "decided"} <= set(rows):
        raise L.LedgerError("no recorded decision with this id")
    first, dec = rows["proposed"][0], rows["decided"][1]
    digests = {n: dec[n + "_sha256"] for n in ("request", "policy", "allowlist", "assets", "state")}
    policy, allowlist, assets, state = (_load(led, digests[n]) for n in ("policy", "allowlist", "assets", "state"))
    evidence, bad = _evidence(led, dec["evidence_id"]), []
    if state is not None:
        counts = block_counts(led, state["host"], dec["at_ns"], first)
        if counts != {k: state[k] for k in counts}:
            bad.append("state")
    d = G.evaluate(led.get_artifact(digests["request"]), evidence, policy, allowlist, assets, state, dec["at_ns"])
    again = _records(record_id, dec["seq"], dec["source"], evidence, digests, policy, dec["at_ns"], d)
    if d.verdict != dec["verdict"]:
        bad.append("verdict")
    if list(d.reasons) != dec["reasons"]:
        bad.append("reasons")
    return bad + [s for s in L.RESPONSE_STAGES if again.get(s) != (rows[s][1] if s in rows else None)]
