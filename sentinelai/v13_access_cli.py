"""``python -m sentinelai.v13_access_cli``: change assurance for container egress. Reads and records; never changes a firewall.

  add-grant  --ledger DIR FILE      store FILE and FILE.sig (``ssh-keygen -Y sign -f KEY -n sentinel-grant FILE``)
  add-revoke --ledger DIR --roster FILE --root-key FILE FILE      a revocation (namespace ``sentinel-revoke``), checked at once
  snapshot   --gateway NAME --out FILE
  check      --ledger DIR --snapshot FILE --roster FILE --root-key FILE --assets FILE [--expect-head HEAD]
  replay     --ledger DIR ID

Exit codes: 0 every open path is approved, 1 findings, or a revocation that is stored without effect, 2 usage, unreadable input or a
revocation that is refused, 3 UNKNOWN (never "passed"), 4 REVIEW: every path is approved, but a person must look at a revocation that does not
count, 5 replay differs or the ledger was changed.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any, Optional

from . import v13_access_log as LOG
from . import v13_access_snapshot as SNAP
from . import v13_ledger as L
from .v13_response_gate import no_duplicate_keys

EXIT = {"pass": 0, "findings": 1, "unknown": 3, "review": 4}
MAX_FILE = 16 << 20


class InputError(Exception):
    pass


def _read(path: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise InputError(f"{path}: not a regular file")
            data = f.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise InputError(f"{path}: too large")
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise InputError(f"{path}: {type(e).__name__}") from None


def _json(path: str) -> Any:
    try:
        return json.loads(_read(path), object_pairs_hook=no_duplicate_keys)
    except (ValueError, RecursionError):
        raise InputError(f"{path}: not JSON") from None


def text_report(r: dict) -> str:
    """A few plain lines. Names come from the asset registry and grant ids, both restricted to safe characters."""
    c = r["counts"]
    out = [f"RESULT: {r['status'].upper()}   approved {c['MATCH']} (emergency {c['MATCH_EMERGENCY']}), unapproved {c['UNAPPROVED']}, "
           f"wider than approved {c['WIDER']}, expired {c['EXPIRED']}"]
    out += [f"  UNKNOWN    {u}" for u in r["unknown"]]
    out += [f"  UNKNOWN    container {b['container_id']} ({b['asset_id'] or 'not registered'}): {', '.join(b['reasons'])}"
            for b in r["containers"] if b["state"] == "UNKNOWN"]
    for p in sorted(r["paths"], key=lambda p: p["verdict"] == "MATCH"):
        lo, hi = p["port"]
        out.append(f"  {p['verdict']:<10} {p['asset_id'] or p['container_id'] or p['src']} -> {p['dst']} {p['proto']}/"
                   f"{lo if lo == hi else f'{lo}-{hi}'}  {p['grant_id'] or '-'}  {', '.join(p['reasons'])}".rstrip())
    out += [f"  not open   {g}" for g in r["not_open"]]
    if r["malformed_grants"] or r["ignored_revocations"]:
        out.append(f"  ignored    {r['malformed_grants']} malformed grants, {r['ignored_revocations']} revocations without effect")
    if r["unsigned_revocations"]:
        out.append(f"  WARNING    {r['unsigned_revocations']} revocations were not signed by anybody in the roster and changed nothing: ask who wrote them")
    if r["review"]:
        out.append(f"  REVIEW     a revocation that does not count names: {', '.join(r['review'][:20])}{' ...' if len(r['review']) > 20 else ''}")
    return "\n".join(out + ["  Valid for the moment of the snapshot only. Approved does not mean safe."]) + "\n"


def _run(a: argparse.Namespace) -> int:
    if a.cmd == "snapshot":
        snap = SNAP.take(a.gateway)
        Path(a.out).write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0
    if a.cmd == "check":                       # every input is read before the ledger is opened
        kw = {"roster": {"payload": _read(a.roster), "signature": _read(a.roster + ".sig")}, "assets": _json(a.assets),
              "root_key": " ".join(_read(a.root_key).split()[:2]), "snapshot": _json(a.snapshot)}
        kw["expect_head"] = a.expect_head
    elif a.cmd != "replay":
        kw = {"payload": _read(a.file), "signature": _read(a.file + ".sig")}
    if a.cmd == "add-revoke":
        kw.update(roster={"payload": _read(a.roster), "signature": _read(a.roster + ".sig")}, root_key=" ".join(_read(a.root_key).split()[:2]))
    led = L.Ledger(a.ledger, create=a.cmd == "add-grant")          # only the first approval may begin a ledger (D-324)
    try:
        if a.cmd == "add-revoke":
            digest, in_force = LOG.revoke(led, **kw)
            a.stored = True
            print(digest)
            print("access: signed and in force from now on" if in_force else "access: stored, but it has NO EFFECT: there is no such approval, "
                  "or its signer has no say in it. Nothing is revoked", file=sys.stderr)
            return 0 if in_force else 1
        if a.cmd == "replay":
            same = LOG.replay(led, a.id)
            print("REPLAY: same result" if same else "REPLAY: DIFFERENT")
            return 0 if same else 5
        if a.cmd == "check":
            digest, report = LOG.evaluate(led, **kw)
            print(json.dumps(report, indent=1, sort_keys=True) if a.json else text_report(report), end="" if not a.json else "\n")
            print(f"id {digest}", file=sys.stderr)
            print(f"head {LOG.head(led)}   note it on another machine: --expect-head shows a ledger that was cut", file=sys.stderr)
            return EXIT[report["status"]]
        print(LOG.record(led, a.cmd[len("add-"):], **kw))
        print("access: stored; the signature is not checked here. Run check to see whether it counts.", file=sys.stderr)
        return 0
    finally:
        led.close()


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.v13_access_cli", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("add-grant", "add-revoke", "check", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--ledger", required=True)
        if name == "check":
            for opt in ("--snapshot", "--roster", "--root-key", "--assets"):
                p.add_argument(opt, required=True)
            p.add_argument("--json", action="store_true")
            p.add_argument("--expect-head")
        else:
            for opt in ("--roster", "--root-key") if name == "add-revoke" else ():
                p.add_argument(opt, required=True)
            p.add_argument("id" if name == "replay" else "file")
    p = sub.add_parser("snapshot")
    p.add_argument("--gateway", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    a.stored = False

    def told(e: Exception) -> str:                  # who revokes must not have to guess (D-322). Once more does no harm, should it be in there after all
        return str(e) + (". NOT revoked: repair this and run it again" if a.cmd == "add-revoke" and not a.stored and "NOT revoked" not in str(e) else "")
    try:
        return _run(a)
    except L.IntegrityError as e:
        print(f"access: integrity: {told(e)}", file=sys.stderr)
        return 5
    except (InputError, SNAP.SnapshotError, L.LedgerError, sqlite3.Error, OSError) as e:
        print(f"access: {told(e)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
