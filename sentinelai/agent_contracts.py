"""Agent data contracts (D-061, part 2): schemas next to the code + report builder + provenance trace.

  validate(name, obj)        -> [errors]   strict: unknown keys, wrong types, bad ids are errors (fail closed)
  build_reports(session_dir, incidents, events, agent_id)
                             -> [InvestigationReport]  one per incident from explanations.jsonl; every claim carries
                                its cited events resolved to Evidence {event_id, kind, raw_ref, run_id}
  trace(report, incidents, events, raw_roots)
                             -> one row per (claim, evidence): claim -> incident membership -> NormalizedEvent.raw_ref
                                -> the exact raw line (path, line number, sha256 of the line). status OK | BROKEN:<why>

Nothing here changes pipeline outputs or the policy (policy_version is unchanged). Claim text stays untrusted data.

  python -m sentinelai.agent_contracts report --out out --session <sid> [--agent-id ID] [--trace]
  python -m sentinelai.agent_contracts validate --out out --session <sid>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_CONTRACTS = os.path.join(HERE, "docs", "contracts", "agent_contracts.json")
PY_TYPES = {"str": str, "int": int, "float": float, "bool": bool, "list": list, "dict": dict, "null": type(None)}
RAW_RX = re.compile(r"^(?P<run>[A-Za-z0-9_][A-Za-z0-9_.-]*)/(?P<file>[A-Za-z0-9_][A-Za-z0-9_.-]*):(?:line=(?P<line>[0-9]+)|audit\((?P<msg>[0-9.]+:[0-9]+)\))$")


def load_schemas(path: str = AGENT_CONTRACTS) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)["schemas"]


_SCHEMAS: dict | None = None


def _schemas() -> dict:
    global _SCHEMAS
    if _SCHEMAS is None:
        _SCHEMAS = load_schemas()
    return _SCHEMAS


def _type_ok(v, t) -> bool:
    names = t if isinstance(t, list) else [t]
    # bool is a subclass of int: an int field must not accept True/False
    return any(isinstance(v, PY_TYPES[n]) and not (n == "int" and isinstance(v, bool)) for n in names)


def _check(v, spec, path: str, schemas: dict, errs: list) -> None:
    if isinstance(spec, str):                      # reference to another contract
        errs.extend(validate(spec, v, schemas, prefix=path))
        return
    if not _type_ok(v, spec["type"]):
        errs.append(f"{path}: type {type(v).__name__} not {spec['type']}")
        return
    if "enum" in spec and v not in spec["enum"]:
        errs.append(f"{path}: not one of {spec['enum']}")
    if "pattern" in spec and isinstance(v, str) and not re.fullmatch(spec["pattern"], v):
        errs.append(f"{path}: does not match {spec['pattern']}")
    if isinstance(v, list):
        if len(v) < spec.get("min", 0) or len(v) > spec.get("max", 10**9):
            errs.append(f"{path}: length {len(v)} outside [{spec.get('min', 0)}, {spec.get('max', 'inf')}]")
        if "items" in spec:
            for i, x in enumerate(v):
                _check(x, spec["items"], f"{path}[{i}]", schemas, errs)
    if isinstance(v, dict) and "fields" in spec:
        _fields(v, spec["fields"], path, schemas, errs)


def _fields(obj: dict, fields: dict, path: str, schemas: dict, errs: list) -> None:
    for k in sorted(set(obj) - set(fields)):
        errs.append(f"{path}.{k}: unknown key")
    for k, spec in fields.items():
        if k not in obj:
            if not (isinstance(spec, dict) and spec.get("optional")):
                errs.append(f"{path}.{k}: missing")
            continue
        _check(obj[k], spec, f"{path}.{k}", schemas, errs)


def validate(name: str, obj, schemas: dict | None = None, prefix: str | None = None) -> list[str]:
    schemas = _schemas() if schemas is None else schemas
    path = prefix or name
    if name not in schemas:
        return [f"{path}: unknown contract {name!r}"]
    if not isinstance(obj, dict):
        return [f"{path}: not an object"]
    errs: list[str] = []
    _fields(obj, schemas[name]["fields"], path, schemas, errs)
    return errs


# ---------------------------------------------------------------- report builder
def _read_jsonl(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def evidence_of(event_id: str, inc: dict | None, events: dict) -> dict:
    ev = events.get(event_id)
    if inc is not None and event_id in inc["falco_alert_ids"]:
        kind = "falco_alert"
    elif inc is not None and event_id in inc["event_ids"]:
        kind = "event"
    else:
        kind = "not_in_incident"
    return {"event_id": event_id, "kind": kind, "raw_ref": ev.get("raw_ref") if ev else None,
            "run_id": ev.get("run_id") if ev else None}


def build_reports(session_dir: str, incidents: dict, events: dict, agent_id: str) -> list[dict]:
    """One InvestigationReport per incident named in explanations.jsonl (sorted by incident_id).
    verdict = the common verdict of the incident's claims; if claims disagree -> 'inconclusive' + verdict_conflict."""
    decisions = os.path.join(session_dir, "decisions.jsonl")
    dec = _read_jsonl(decisions)
    if not dec:
        raise ValueError("session has no decisions.jsonl: nothing is attributable")
    versions = {d["policy_version"] for d in dec}
    if len(versions) != 1:
        raise ValueError("decisions.jsonl mixes policy versions")
    pv = next(iter(versions))
    tsha = file_sha256(decisions)
    by_inc: dict[str, list[dict]] = {}
    for rec in _read_jsonl(os.path.join(session_dir, "explanations.jsonl")):
        by_inc.setdefault(rec["incident_id"], []).append(rec)
    reports = []
    for inc_id in sorted(by_inc):
        recs = sorted(by_inc[inc_id], key=lambda r: r["seq"])
        verdicts = {r["verdict"] for r in recs}
        inc = incidents.get(inc_id)
        claims = [{"seq": r["seq"], "text": r["claim"], "untrusted": True,
                   "technique_ids": list(r.get("technique_ids") or []),
                   **({"claim_type": r["claim_type"]} if r.get("claim_type") else {}),   # v1.1 (ADR-001), optional
                   **({"observations": r["observations"]} if r.get("observations") else {}),   # v1.2 (ADR-003)
                   "evidence": [evidence_of(e, inc, events) for e in r["evidence"]]} for r in recs]
        reports.append({"session_id": recs[0]["session_id"], "agent_id": agent_id, "policy_version": pv,
                        "incident_id": inc_id, "verdict": next(iter(verdicts)) if len(verdicts) == 1 else "inconclusive",
                        "verdict_conflict": len(verdicts) > 1, "claims": claims,
                        "transcript_sha256": tsha})
    return reports


# ---------------------------------------------------------------- provenance trace
def resolve_raw(raw_ref: str, raw_roots: list[str]) -> dict:
    """raw_ref -> {path, line_no, line_sha256} of the first root holding it; or {error}."""
    m = RAW_RX.fullmatch(raw_ref or "")
    if not m:
        return {"error": "BAD_RAW_REF"}
    for root in raw_roots:
        path = os.path.join(root, m["run"], m["file"])
        if not os.path.isfile(path):
            continue
        want_line = int(m["line"]) if m["line"] else None
        needle = f"msg=audit({m['msg']})" if m["msg"] else None
        with open(path, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if (want_line is not None and n == want_line) or (needle is not None and needle in line):
                    return {"path": path, "line_no": n,
                            "line_sha256": hashlib.sha256(line.rstrip("\n").encode("utf-8")).hexdigest()}
                if want_line is not None and n > want_line:
                    break
    return {"error": "RAW_NOT_FOUND"}


def trace(report: dict, incidents: dict, events: dict, raw_roots: list[str]) -> list[dict]:
    rows = []
    inc = incidents.get(report["incident_id"])
    for ci, claim in enumerate(report["claims"]):
        for ev in claim["evidence"]:
            row = {"incident_id": report["incident_id"], "claim": ci, "event_id": ev["event_id"]}
            if inc is None:
                row["status"] = "BROKEN:INCIDENT_UNKNOWN"
            elif ev["event_id"] not in set(inc["event_ids"]) | set(inc["falco_alert_ids"]):
                row["status"] = "BROKEN:NOT_IN_INCIDENT"
            elif ev["event_id"] not in events:
                row["status"] = "BROKEN:EVENT_UNKNOWN"
            else:
                raw = resolve_raw(events[ev["event_id"]]["raw_ref"], raw_roots)
                row.update({k: v for k, v in raw.items() if k != "error"})
                row["raw_ref"] = events[ev["event_id"]]["raw_ref"]
                row["status"] = f"BROKEN:{raw['error']}" if "error" in raw else "OK"
            rows.append(row)
    return rows


# ---------------------------------------------------------------- CLI
def _load_scope(out: str, run_ids: set) -> tuple[dict, dict]:
    keys = [f'"run_id": "{r}"' for r in run_ids]
    incidents, events = {}, {}
    for rel, sink, key in (("timeline/incidents.jsonl", incidents, "incident_id"),
                           ("events_auditd.jsonl", events, "event_id"), ("events_falco.jsonl", events, "event_id")):
        with open(os.path.join(out, rel), encoding="utf-8") as fh:
            for line in fh:
                if any(k in line for k in keys):
                    rec = json.loads(line)
                    if rec["run_id"] in run_ids:
                        sink[rec[key]] = rec
    return incidents, events


def _session_runs(session_dir: str, out: str) -> set:
    """Run ids touched by the session's explanations (via the incident index)."""
    want = {r["incident_id"] for r in _read_jsonl(os.path.join(session_dir, "explanations.jsonl"))}
    runs = set()
    with open(os.path.join(out, "timeline", "incidents.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec["incident_id"] in want:
                runs.add(rec["run_id"])
    return runs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("report", "validate"))
    ap.add_argument("--out", default="out")
    ap.add_argument("--session", required=True)
    ap.add_argument("--agent-id", default="unknown")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args(argv)
    sdir = os.path.join(a.out, "agent_runs", a.session)
    incidents, events = _load_scope(a.out, _session_runs(sdir, a.out))
    reports = build_reports(sdir, incidents, events, a.agent_id)
    bad = 0
    for d in _read_jsonl(os.path.join(sdir, "decisions.jsonl")):
        bad += bool(validate("PolicyDecision", d))
    for r in reports:
        errs = validate("InvestigationReport", r)
        bad += bool(errs)
        for e in errs[:5]:
            print("FAIL", e)
    if a.cmd == "report":
        print(json.dumps(reports, ensure_ascii=False, sort_keys=True, indent=1))
    if a.trace:
        roots = [os.path.join(a.out, "results_view"), os.path.join(a.out, "audit_merged")]
        for r in reports:
            for row in trace(r, incidents, events, roots):
                print(json.dumps(row, sort_keys=True))
                bad += row["status"] != "OK"
    print(f"AGENT-CONTRACTS: {'PASS' if not bad else f'FAIL ({bad})'} ({len(reports)} report(s))", file=sys.stderr)
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
