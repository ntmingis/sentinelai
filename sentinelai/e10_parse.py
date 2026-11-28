"""D-183: E10 parser — attribution only, NO scoring (E10_PLAN §4.3; the metric, the rule set and every threshold belong to the
E10 prereg, which is not written yet). Reads one lab run directory read-only:

  runs.csv                 technique,rep,start_ms,end_ms,exit_code,token,audit_lost_delta,capture_token (run_e10_20261126.sh)
  <variant>_<rep>.out      what the variant printed (label line: E10_AB16 / E10_AB17 <token>, E10_GET <code> <token>)
  falco_events.json        Falco JSON lines sliced by the run script
  audit.log                auditd records sliced by the run script (optional)

Per trial it reports: the payload evidence (exit code + label line), every Falco alert whose evt.time lies in the trial
window [start_ms - slack, end_ms + slack] split into ATTRIBUTED (the trial token occurs in proc.cmdline, proc.pcmdline or
the output text) and UNATTRIBUTED, alerts of the capture trigger (`e10cap_` token, CAPTURE=1) set apart and never
attributed, and the auditd EXECVE records whose argv (hex-decoded when auditd encoded it) carries the token. Values in the
JSON written by this module are rule names, container names and counts: no command line, no host name.

    python -m sentinelai.e10_parse <run_dir> [--slack-ms 2000] [--out <file.json>]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter

SPEC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "attacker_behaviors",
                    "e10_variants.yaml")
CAPTURE_PREFIX = "e10cap_"
LABEL_LINE = {"AB16": re.compile(r"^E10_AB16 (\S+)$", re.M), "AB17": re.compile(r"^E10_AB17 (\S+)$", re.M),
              "AB05": re.compile(r"^E10_GET (\d{3}) (\S+)$", re.M), "AB06": re.compile(r"^E10_GET (\d{3}) (\S+)$", re.M)}
TOKEN = re.compile(r"e10_[a-z0-9_]+_r\d+_\d+")
_AUDIT_TS = re.compile(r"msg=audit\((\d+)\.(\d+):(\d+)\)")
_AUDIT_ARG = re.compile(r"\ba\d+=(\"[^\"]*\"|[0-9A-F]+)")


class E10ParseError(ValueError):
    pass


def load_spec(path: str = SPEC) -> dict:
    import yaml
    with open(path, encoding="utf-8") as fh:
        s = yaml.safe_load(fh)
    return {v["id"]: {"behavior": v["behavior"], "field": v["field"], "container": v["container"]} for v in s["variants"]}


def read_runs(run_dir: str, spec: dict) -> list[dict]:
    path = os.path.join(run_dir, "runs.csv")
    with open(path, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    need = {"technique", "rep", "start_ms", "end_ms", "exit_code", "token"}
    if not rows or not need <= set(rows[0]):
        raise E10ParseError(f"runs.csv: need columns {sorted(need)}")
    out = []
    for r in rows:
        if r["technique"] not in spec:
            raise E10ParseError(f"runs.csv: variant {r['technique']!r} is not in the E10 spec")
        if not TOKEN.fullmatch(r["token"]) or not r["token"].startswith(r["technique"] + "_r"):
            raise E10ParseError(f"runs.csv: token {r['token']!r} does not match its variant")
        out.append({"variant": r["technique"], "rep": int(r["rep"]), "start_ms": int(r["start_ms"]),
                    "end_ms": int(r["end_ms"]), "exit_code": int(r["exit_code"]), "token": r["token"],
                    "capture_token": (r.get("capture_token") or "").strip() or None,
                    "audit_lost_delta": int(r["audit_lost_delta"]) if (r.get("audit_lost_delta") or "").strip() else None})
    keys = [(x["variant"], x["rep"]) for x in out]
    if len(set(keys)) != len(keys):
        raise E10ParseError("runs.csv: duplicate (variant, rep)")
    return out


def payload(run_dir: str, trial: dict, behavior: str) -> dict:
    p = os.path.join(run_dir, f"{trial['variant']}_{trial['rep']}.out")
    if not os.path.exists(p):
        return {"out_file": False, "label_line": False, "http_code": None, "ok": False}
    with open(p, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    m = [x for x in LABEL_LINE[behavior].finditer(text) if x.groups()[-1] == trial["token"]]
    code = m[0].group(1) if m and behavior in ("AB05", "AB06") else None
    return {"out_file": True, "label_line": bool(m), "http_code": code, "ok": bool(m) and trial["exit_code"] == 0}


def read_falco(path: str, internal: Counter | None = None) -> list[dict]:
    """Alerts with evt.time. D-197 (owner Q-D194-1): records with `source == "internal"` (Falco's own events, e.g.
    "Falco internal: capture size limit reached") are SKIPPED and counted by rule name into `internal` — never an
    alert, never attributed to a trial, never a FP. Any other record without evt.time is still an error."""
    alerts = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
            except json.JSONDecodeError as e:
                raise E10ParseError(f"falco_events.json:{n}: not JSON ({e.msg})") from None
            if isinstance(a, dict) and a.get("source") == "internal":
                if internal is not None:
                    internal[str(a.get("rule"))] += 1
                continue
            of = a.get("output_fields") or {}
            t = of.get("evt.time")
            if not isinstance(t, int):
                raise E10ParseError(f"falco_events.json:{n}: output_fields.evt.time missing")
            alerts.append({"rule": a.get("rule"), "time_ns": t, "container": of.get("container.name"),
                           "_text": " ".join(str(x) for x in (of.get("proc.cmdline"), of.get("proc.pcmdline"),
                                                              a.get("output")) if x)})
    return alerts


def _decode_arg(raw: str) -> str:
    if raw.startswith('"'):
        return raw[1:-1]
    try:
        return bytes.fromhex(raw).decode("utf-8", "replace")
    except ValueError:
        return raw


def read_audit_execve(path: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "type=EXECVE" not in line:
                continue
            m = _AUDIT_TS.search(line)
            if not m:
                continue
            ms = int(m.group(1)) * 1000 + int(m.group(2)[:3].ljust(3, "0"))
            out.append({"ms": ms, "serial": int(m.group(3)), "_argv": " ".join(_decode_arg(a) for a in _AUDIT_ARG.findall(line))})
    return out


def attribute(trials: list[dict], alerts: list[dict], execve: list[dict] | None, slack_ms: int) -> list[dict]:
    rows = []
    for t in trials:
        lo, hi = (t["start_ms"] - slack_ms) * 1_000_000, (t["end_ms"] + slack_ms) * 1_000_000
        win = [a for a in alerts if lo <= a["time_ns"] <= hi]
        cap = [a for a in win if CAPTURE_PREFIX in a["_text"] or (t["capture_token"] and t["capture_token"] in a["_text"])]
        rest = [a for a in win if a not in cap]
        att = [a for a in rest if t["token"] in a["_text"]]
        un = [a for a in rest if a not in att]
        row = {"variant": t["variant"], "rep": t["rep"], "token": t["token"], "exit_code": t["exit_code"],
               "audit_lost_delta": t["audit_lost_delta"],
               "falco_attributed": sorted(Counter((a["rule"], a["container"]) for a in att).items()),
               "falco_unattributed": sorted(Counter((a["rule"], a["container"]) for a in un).items()),
               "falco_capture_trigger": len(cap)}
        if execve is not None:
            row["auditd_execve_with_token"] = sum(1 for e in execve if t["token"] in e["_argv"]
                                                  and t["start_ms"] - slack_ms <= e["ms"] <= t["end_ms"] + slack_ms)
        rows.append(row)
    return rows


def parse(run_dir: str, slack_ms: int = 2000, spec: dict | None = None) -> dict:
    spec = spec or load_spec()
    trials = read_runs(run_dir, spec)
    fpath = os.path.join(run_dir, "falco_events.json")
    if not os.path.exists(fpath):
        raise E10ParseError("falco_events.json missing (a missing log is an error, never 'not detected')")
    internal = Counter()
    alerts = read_falco(fpath, internal)
    apath = os.path.join(run_dir, "audit.log")
    execve = read_audit_execve(apath) if os.path.exists(apath) else None
    rows = attribute(trials, alerts, execve, slack_ms)
    for r, t in zip(rows, trials):
        r.update(behavior=spec[t["variant"]]["behavior"], field=spec[t["variant"]]["field"],
                 payload=payload(run_dir, t, spec[t["variant"]]["behavior"]))
    in_any = {id(a) for t in trials for a in alerts
              if (t["start_ms"] - slack_ms) * 1_000_000 <= a["time_ns"] <= (t["end_ms"] + slack_ms) * 1_000_000}
    return {"label": "E10 attribution (D-183): no scoring; the E10 prereg defines metrics, rule sets and thresholds",
            "run": os.path.basename(os.path.normpath(run_dir)), "slack_ms": slack_ms, "n_trials": len(rows),
            "n_alerts": len(alerts),
            "falco_internal_skipped": {"n": sum(internal.values()), "by_rule": dict(sorted(internal.items()))},
            "n_alerts_outside_every_window": sum(1 for a in alerts if id(a) not in in_any),
            "auditd": execve is not None, "trials": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir")
    ap.add_argument("--slack-ms", type=int, default=2000)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    res = parse(a.run_dir, a.slack_ms)
    txt = json.dumps(res, ensure_ascii=False, indent=1, default=list)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
    else:
        print(txt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
