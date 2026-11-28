"""D-199 (owner Q-D198-2 = yes): R4F replay of the E10 captures under the FROZEN prereg `config/falco_r4f_r5f_prereg.json`
(D-193). New file: nothing in the H2 / E10 / R4F prereg `code_sha256` lists is touched.

What the prereg fixes (and this module only applies):
  * rule set = live set: /etc/falco/falco_rules.yaml + /etc/falco/falco_rules.local.yaml (sha from the run's versions.txt)
    + ../rules/custom_rules.yaml (sha pinned in the prereg), in the live order, rule_matching first (replay config);
  * replay config = config/falco_replay_diag_nosock.yaml (sha pinned), non-root, 2 replays per capture file;
  * attribution = the E10 rule (sentinelai.e10_parse: window [start - 2000 ms, end + 2000 ms] AND trial token in
    proc.cmdline / proc.pcmdline / output text); alerts of the capture trigger (`e10cap_`) are excluded;
  * per positive capture (one capture window per trial): C1a, C1b (falco_r4f.c1_split), C2 (4 container fields), C4;
    a capture enters R4F only if all four PASS; otherwise INVALID with its reason; > 20 % INVALID -> INVALID_REPLAY and
    R4F is NOT reported.

Reading applied (written before the replay output was scored, recorded in D-199): a criterion that is NOT_TESTED did
not PASS (prereg: "only if C1a, C1b, C2 and C4 pass"). The physical captures are 3 rotated files (capture.mode
all_rules, max_file_size_mb 100), not one file per trial: a trial is mapped to the last file that started before its
window; C4 of that file is the trial's C4.

Separate, labelled KHAM PHA (never changes the status): `parity_all_in_window` repeats C1a / C1b / C2 on ALL live alerts
in the trial window (not only attributed ones) to show whether the replay reproduces the live sensor per window.

Output (no command line, no host name): rule names, container names, counts, times as ns integers.
    python -m sentinelai.e10_r4f run --run-dir ../results/<e10 run> --scap-dir out/falco_replay/e10 \
        --dest out/falco_replay/e10_r4f [--publish benchmarks/e10/<date>_r4f.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter

from sentinelai import e10_parse, falco_r4f, falco_replay

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREREG = os.path.join(HERE, "config", "falco_r4f_r5f_prereg.json")
SLACK_MS = 2000
INVALID_MAX = 0.20
C2_FIELDS = ("container.id", "container.name", "container.image.repository", "container.image.tag")
DEFAULT_RULES = ("/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml")
_SCAP_NAME = re.compile(r"^e10_(\d{20})_(\d{20})\.scap$")


class R4FError(RuntimeError):
    pass


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_prereg(path: str = PREREG) -> dict:
    with open(path, encoding="utf-8") as fh:
        p = json.load(fh)
    if not str(p.get("status", "")).startswith("FROZEN"):
        raise R4FError("R4F prereg is not FROZEN")
    return p


def versions_sha(run_dir: str) -> dict:
    out = {}
    with open(os.path.join(run_dir, "versions.txt"), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = re.match(r"^([0-9a-f]{64})\s+(\S+)$", line.strip())
            if m:
                out[m.group(2)] = m.group(1)
    return out


def rule_files(p: dict, run_dir: str, lab_rules: str) -> list[str]:
    """Live order: falco.yaml rules_files = default, local, rules.d (the lab file). Every sha must match the record."""
    vs = versions_sha(run_dir)
    files = []
    for f in DEFAULT_RULES:
        if f not in vs:
            raise R4FError(f"{f}: no sha in versions.txt")
        if sha256(f) != vs[f]:
            raise R4FError(f"{f}: sha differs from the live run's versions.txt")
        files.append(f)
    want = p["rule_sets"]["chosen"]["lab_rules_sha256"]
    if sha256(lab_rules) != want:
        raise R4FError("lab rules sha differs from the prereg")
    files.append(os.path.abspath(lab_rules))
    return files


def scap_files(scap_dir: str) -> list[dict]:
    sums = {}
    with open(os.path.join(scap_dir, "SCAP_SHA256SUMS"), encoding="utf-8") as fh:
        for line in fh:
            h, path = line.split()
            sums[os.path.basename(path)] = h
    out = []
    for name, h in sorted(sums.items()):
        m = _SCAP_NAME.match(name)
        if not m:
            raise R4FError(f"unexpected capture name {name!r}")
        out.append({"name": name, "path": os.path.join(os.path.abspath(scap_dir), name), "sha256": h,
                    "start_ns": int(m.group(1))})
    return sorted(out, key=lambda x: x["start_ns"])


def _text(a: dict) -> str:
    of = a.get("output_fields") or {}
    return " ".join(str(x) for x in (of.get("proc.cmdline"), of.get("proc.pcmdline"), a.get("output")) if x)


def _t(a: dict) -> int:
    return int(a["output_fields"]["evt.time"])


def read_live(path: str) -> tuple[list[dict], int]:
    alerts, internal = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            a = json.loads(line)
            if a.get("source") == "internal":
                internal += 1
                continue
            alerts.append(a)
    return alerts, internal


def window(alerts: list[dict], trial: dict, slack_ms: int = SLACK_MS) -> list[dict]:
    lo, hi = (trial["start_ms"] - slack_ms) * 1_000_000, (trial["end_ms"] + slack_ms) * 1_000_000
    cap = trial.get("capture_token")
    return [a for a in alerts if lo <= _t(a) <= hi and e10_parse.CAPTURE_PREFIX not in _text(a)
            and not (cap and cap in _text(a))]


def c2_check(live: list[dict], rep: list[dict]) -> dict:
    """C2 of the prereg on (rule, time) matched pairs: 4 container fields non-empty and equal to live."""
    by = {}
    for b in rep:
        by.setdefault((b["rule"], b["time"]), []).append(b)
    used, bad, n = Counter(), [], 0
    for a in live:
        k = (a["rule"], a["time"])
        if used[k] >= len(by.get(k, [])):
            continue
        b = by[k][used[k]]
        used[k] += 1
        n += 1
        for f in C2_FIELDS:
            v = b["output_fields"].get(f)
            if v in falco_replay.NA or v != a["output_fields"].get(f):
                bad.append({"rule": a["rule"], "field": f})
    return {"status": "NOT_TESTED" if n == 0 else ("FAIL" if bad else "PASS"), "n_checked": n, "failures": bad}


def judge(live: list[dict], rep: list[dict], c4: str) -> dict:
    cmp = falco_replay.compare(live, rep)
    split = falco_r4f.c1_split(cmp)
    c2 = c2_check(live, rep)
    crit = {"C1a": split["C1a"]["status"], "C1b": split["C1b"]["status"], "C2": c2["status"], "C4": c4}
    reasons = [f"{k} {v}" for k, v in crit.items() if v != "PASS"]
    return {"criteria": crit, "valid": not reasons, "reasons": reasons,
            "n_live": split["C1a"]["n_live"], "n_matched": split["C1a"]["n_matched"],
            "n_missing_in_replay": len(split["C1a"]["missing_in_replay"]),
            "n_extra_in_replay": sum(n for _, n in split["C1a"]["extra_in_replay"]),
            "c1b_other_fields": sorted({f for d in split["C1b"]["field_differences"] for f in d["fields"]}),
            "known_deviations_seen": split["C1b"]["known_deviations_seen"]}


def assign_file(trial: dict, files: list[dict]) -> str | None:
    lo = (trial["start_ms"] - SLACK_MS) * 1_000_000
    cands = [f for f in files if f["start_ns"] <= lo]
    return cands[-1]["name"] if cands else None


def evaluate(trials: list[dict], live: list[dict], replays: dict, c4: dict, files: list[dict]) -> dict:
    """replays: file name -> alerts of replay 1; c4: file name -> PASS / FAIL."""
    rep_all = [a for name in sorted(replays) for a in replays[name]]
    rows = []
    for t in trials:
        f = assign_file(t, files)
        lw, rw = window(live, t), window(rep_all, t)
        latt = [a for a in lw if t["token"] in _text(a)]
        ratt = [a for a in rw if t["token"] in _text(a)]
        c4s = c4.get(f, "NOT_TESTED") if f else "NOT_TESTED"
        strict = judge(latt, ratt, c4s)
        explore = judge(lw, rw, c4s)
        rows.append({"variant": t["variant"], "rep": t["rep"], "capture_file": f, "prereg": strict,
                     "parity_all_in_window": {k: explore[k] for k in ("criteria", "n_live", "n_matched",
                                                                      "n_missing_in_replay", "n_extra_in_replay",
                                                                      "c1b_other_fields", "known_deviations_seen")},
                     "live_rules_in_window": sorted(Counter((a["rule"], a["output_fields"].get("container.name"))
                                                            for a in lw).items()),
                     "replay_rules_in_window": sorted(Counter((a["rule"], a["output_fields"].get("container.name"))
                                                              for a in rw).items())})
    n = len(rows)
    n_inv = sum(not r["prereg"]["valid"] for r in rows)
    share = n_inv / n if n else 1.0
    status = "INVALID_REPLAY" if share > INVALID_MAX else "VALID"
    reasons = Counter(x for r in rows for x in r["prereg"]["reasons"])
    explore_pass = Counter((r["parity_all_in_window"]["criteria"]["C1a"], r["parity_all_in_window"]["criteria"]["C1b"],
                            r["parity_all_in_window"]["criteria"]["C2"]) for r in rows)
    return {"status": status, "n_captures": n, "n_invalid": n_inv, "invalid_share": round(share, 4),
            "invalid_max": INVALID_MAX, "invalid_reasons": dict(sorted(reasons.items())),
            "R4F": ("NOT_REPORTED (INVALID_REPLAY: prereg validity rule)" if status == "INVALID_REPLAY"
                    else "computed only by a later, separate step"),
            "R5F": "NOT_TESTED (no benign capture; prereg D-193)",
            "explore_label": "KHAM PHA: parity_all_in_window never changes status",
            "explore_parity_counts": {" / ".join(k): v for k, v in sorted(explore_pass.items())},
            "trials": rows}


def run(run_dir: str, scap_dir: str, dest: str, lab_rules: str, config: str = str(falco_replay.DEFAULT_CONFIG),
        replay_fn=falco_replay.replay) -> dict:
    p = load_prereg()
    if sha256(config) != p["replay"]["config_sha256"]:
        raise R4FError("replay config sha differs from the prereg")
    rules = rule_files(p, run_dir, lab_rules)
    files = scap_files(scap_dir)
    os.makedirs(dest, exist_ok=True)
    replays, c4, per_file = {}, {}, []
    for f in files:
        texts = []
        for i in (1, 2):
            al = replay_fn(rules, f["path"], config=config, expected_sha256=f["sha256"])
            txt = falco_replay.canonical(al)
            with open(os.path.join(dest, f"{f['name']}.run{i}.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(txt)
            texts.append(txt)
            if i == 1:
                replays[f["name"]] = al
        c4[f["name"]] = "PASS" if texts[0] == texts[1] else "FAIL"
        per_file.append({"name": f["name"], "sha256": f["sha256"], "start_ns": f["start_ns"],
                         "n_replayed_alerts": len(replays[f["name"]]), "C4": c4[f["name"]],
                         "replay_sha256": hashlib.sha256(texts[0].encode()).hexdigest()})
    spec = e10_parse.load_spec()
    trials = e10_parse.read_runs(run_dir, spec)
    live, internal = read_live(os.path.join(run_dir, "falco_events.json"))
    res = evaluate(trials, live, replays, c4, files)
    with open(PREREG, "rb") as fh:
        prereg_sha = hashlib.sha256(fh.read()).hexdigest()
    res.update(schema="sentinelai.e10_r4f/v1", decision="D-199", prereg_sha256=prereg_sha,
               run=os.path.basename(os.path.normpath(run_dir)), files=per_file, falco_internal_skipped=internal,
               rule_files=[os.path.basename(r) for r in rules], config=os.path.basename(config),
               reading="NOT_TESTED is not PASS; trial -> last capture file started before its window; C4 per file")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.e10_r4f", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--run-dir", required=True)
    r.add_argument("--scap-dir", required=True)
    r.add_argument("--dest", required=True)
    r.add_argument("--lab-rules", default=os.path.join(HERE, "..", "rules", "custom_rules.yaml"))
    r.add_argument("--publish")
    a = ap.parse_args(argv)
    try:
        res = run(a.run_dir, a.scap_dir, a.dest, a.lab_rules)
    except (R4FError, falco_replay.FalcoReplayError, e10_parse.E10ParseError) as e:
        print(f"e10_r4f: {e}", file=sys.stderr)
        return 2
    txt = json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True, default=list) + "\n"
    if a.publish:
        if os.path.exists(a.publish):
            print(f"e10_r4f: refusing to overwrite {a.publish}", file=sys.stderr)
            return 2
        with open(a.publish, "w", encoding="utf-8") as fh:
            fh.write(txt)
    print(json.dumps({k: res[k] for k in ("status", "n_captures", "n_invalid", "invalid_share", "invalid_reasons",
                                          "R4F", "R5F", "explore_parity_counts")}, ensure_ascii=False, indent=1))
    print("files:", json.dumps([{k: f[k] for k in ("name", "n_replayed_alerts", "C4")} for f in res["files"]]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
