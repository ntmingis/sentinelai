"""Change assurance: grants, revocations and evaluations in the hash-chained ledger, and replay.

A grant counts from the moment it is IN THE LEDGER, by the ledger's clock, not from the date somebody wrote into it. Every input
of an evaluation is stored as an artifact, so ``replay`` verifies the signatures again and recomputes the report.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from . import v13_access as A
from . import v13_access_sign as S
from . import v13_event as E
from . import v13_ledger as L
from .parse_falco import iso_to_ns

INPUT_CONTENT_TYPE = "application/x-sentinel-access-input-v1"
SNAPSHOT_MAX_AGE_SECONDS = 300
HEAD = re.compile(r"([0-9]{1,18}):([0-9a-f]{64})")
_KIND = {"grant": S.NS_GRANT, "revoke": S.NS_REVOKE}


class Changed(L.IntegrityError):
    """The rows of the ledger do not follow each other, or it is not the one, grown, that was read before."""


class Unchecked(L.LedgerError):
    """``ssh-keygen`` gave no answer about a signature: a revocation may be there and not count (D-321)."""


def _put(led: L.Ledger, doc: Any, content_type: str = INPUT_CONTENT_TYPE) -> str:
    try:
        data = E.canonical_json(doc)
    except (ValueError, RecursionError):
        raise L.LedgerError("input is not canonical JSON") from None
    return led.put_artifact(data, source_id="src-access", content_type=content_type, sensitivity="internal",
                            parser_version=A.EVALUATOR_VERSION)


def record(led: L.Ledger, kind: str, payload: str, signature: str) -> str:
    """Store one signed grant. It is stored even when its signature turns out to be bad: the evaluation says so, and the attempt stays
    visible. A revocation goes through ``revoke``."""
    if kind != "grant" or not all(isinstance(x, str) and len(x) <= S.MAX_BYTES for x in (payload, signature)):
        raise L.LedgerError("invalid access document")
    with led.batch():
        digest = _put(led, {"kind": kind, "payload": payload, "signature": signature}, L.ACCESS_CONTENT_TYPE)
        led.add_access_record("access." + kind, digest)
    return digest


def _intact(led: L.Ledger, expect_head: Optional[str] = None) -> None:
    """The rows decide which documents count, so a renamed or removed one must be seen before any answer (D-315). Rows cut from the end can
    only be seen with a head that somebody noted elsewhere."""
    anchor = None
    if expect_head is not None:
        m = HEAD.fullmatch(expect_head)
        if m is None:
            raise L.LedgerError("a head is COUNT:HASH, as printed by check")
        anchor = L.Anchor(int(m[1]), m[2])
    r = led.verify_chain(anchor, allow_growth=True)
    if not r.ok:
        raise Changed("the ledger was changed: its rows do not follow each other" if anchor is None else f"the ledger was changed: {r.reason}")


def head(led: L.Ledger) -> str:
    """To be noted outside this machine, for ``expect_head`` of a later check."""
    n, last = led.conn.execute("SELECT count(*), (SELECT entry_hash FROM audit_event ORDER BY audit_id DESC LIMIT 1) FROM audit_event").fetchone()
    return f"{n}:{last or L.GENESIS_HASH}"


def revoke(led: L.Ledger, *, payload: str, signature: str, roster: Any, root_key: Any) -> tuple:
    """``(id, is it in force?)``. Refused when nobody in the roster signed it, so its author knows at once. What is accepted is stored with the
    signed roster it was accepted with, and stays in force when its signer leaves the roster later (D-315). One that is signed but names no
    approval, or one its signer has no say in, is stored as well: somebody wanted something gone."""
    if not all(isinstance(x, str) and len(x) <= S.MAX_BYTES for x in (payload, signature)):
        raise L.LedgerError("invalid access document")
    try:
        people = S.load_roster(roster, root_key)
        A.check_roster(people)
        new = {"payload": payload, "signature": signature, "recorded_at_ns": 1, "roster": people}
        with led.batch():
            _intact(led)
            grants = S.verify_all(_signed(led, "grant", None, root_key), people, S.NS_GRANT)
            seen = S.verify_all([new], people, S.NS_REVOKE)
            if seen[0]["signer"] is None:
                raise L.LedgerError("nobody in the roster signed this. NOT revoked, nothing was stored")
            known = A._load_grants(grants, A.check_roster(people))[0]
            in_force = bool(A._revoked(seen, known, {}, 2)[0])
            digest = _put(led, {"kind": "revoke", "payload": payload, "signature": signature, "roster": roster}, L.ACCESS_CONTENT_TYPE)
            led.add_access_record("access.revoke", digest)
    except A._Unknown:
        raise L.LedgerError("the roster cannot be used or is not signed by this root key. NOT revoked") from None
    except S.CheckNotRun as e:
        raise L.LedgerError(f"a signature could not be checked: {e}. NOT revoked") from None
    return digest, in_force


def _signed(led: L.Ledger, kind: str, before: Optional[int], root_key: Any) -> list:
    out = []
    for digest, ts in led.conn.execute("SELECT after_digest, timestamp FROM audit_event WHERE action=? AND (? IS NULL OR audit_id < ?) "
                                       "ORDER BY audit_id", ("access." + kind, before, before)).fetchall():
        doc = json.loads(led.get_artifact(digest))
        # the ledger clock has whole seconds: the END of that second is used, so a late grant is never taken for an early one
        out.append({"payload": doc["payload"], "signature": doc["signature"], "recorded_at_ns": iso_to_ns(ts) + A.NS - 1,
                    # the root of today vouches for it: whoever can write to the ledger cannot bring a roster of his own
                    **({"roster": S.load_roster(doc["roster"], root_key)} if "roster" in doc and kind == "revoke" else {})})
    return out


def _compute(led: L.Ledger, inputs: dict, before: Optional[int]) -> dict:
    try:
        roster = S.load_roster(inputs["roster"], inputs["root_key"])
        grants, revs = (S.verify_all(_signed(led, k, before, inputs["root_key"]), roster, ns) for k, ns in _KIND.items())
    except S.CheckNotRun as e:                      # no report is better than one made without some of the signatures
        raise Unchecked(f"a signature could not be checked: {e}") from None
    return A.evaluate(grants, revs, roster, inputs["assets"], inputs["snapshot"], inputs["at_ns"], inputs["max_age_seconds"])


def evaluate(led: L.Ledger, *, roster: Any, root_key: Any, assets: Any, snapshot: Any, expect_head: Optional[str] = None) -> tuple:
    """``(evaluation id, report)``. The time is the ledger's clock, never an argument."""
    with led.batch():
        _intact(led, expect_head)
        now = led.now()
        inputs = {"schema": "access_inputs_v1", "roster": roster, "root_key": root_key, "assets": assets, "snapshot": snapshot,
                  "at_ns": iso_to_ns(now) + A.NS - 1, "max_age_seconds": SNAPSHOT_MAX_AGE_SECONDS}
        report = _compute(led, inputs, None)
        digest = _put(led, {"kind": "evaluate", "inputs_sha256": _put(led, inputs), "report": report}, L.ACCESS_CONTENT_TYPE)
        led.add_access_record("access.evaluate", digest, timestamp=now)
    return digest, report


def look(led: L.Ledger, *, roster: Any, root_key: Any, assets: Any, snapshot: Any, expect_head: Optional[str] = None) -> tuple:
    """``(report, head)``: the same report without writing anything down, for a program that asks every few seconds (D-318). With the head of its last
    look it sees a ledger that was cut at its end or put back from an old copy: ``Changed`` (D-320). All is read in one state of the file."""
    led.conn.execute("BEGIN")
    try:
        _intact(led, expect_head)
        report = _compute(led, {"roster": roster, "root_key": root_key, "assets": assets, "snapshot": snapshot, "at_ns": iso_to_ns(led.now()) + A.NS - 1,
                                "max_age_seconds": SNAPSHOT_MAX_AGE_SECONDS}, None)
        return report, head(led)
    finally:
        led.conn.execute("ROLLBACK")


def load(led: L.Ledger, digest: str) -> tuple:
    row = led.conn.execute("SELECT audit_id FROM audit_event WHERE action='access.evaluate' AND after_digest=? ORDER BY audit_id",
                           (digest,)).fetchone()
    if row is None:
        raise L.LedgerError("no recorded evaluation with this id")
    return row[0], json.loads(led.get_artifact(digest))


def replay(led: L.Ledger, digest: str) -> bool:
    """Does the stored evaluation come out the same from its stored inputs?"""
    _intact(led)
    audit_id, doc = load(led, digest)
    return _compute(led, json.loads(led.get_artifact(doc["inputs_sha256"])), audit_id) == doc["report"]
