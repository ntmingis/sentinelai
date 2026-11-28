"""D-171 — F1 spike re-measurement (ADR-007 §5) on the E9 SMOKE captures only, never e9main.

Re-runs the measurement Hermes made by hand on 2026-11-26 (~/f1_spike_results_2026-11-26.md) with `falco_replay`, so every
number in ADR-007 §F1 comes from this script:

    python -m sentinelai.falco_f1_spike run      # replay 40 smoke .scap: pass1, pass2 (C4), probe; writes summary.json

Inputs (read-only): out/falco_capture/e9smoke/*.scap + SHA256SUMS, the live alerts of the two smoke runs in ../results/,
the rule files the live runs used (sha256 checked against versions.txt). Output: out/falco_replay/f1_rerun/ (PRIVATE).
No root, no docker, no network: `falco` runs with config/falco_replay.yaml (every container engine off, stdout only).
"""
import argparse
import hashlib
import collections
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from sentinelai import falco_replay as FR

HERE = FR.HERE
LAB = HERE.parent
SMOKE_DIR = HERE / "out" / "falco_capture" / "e9smoke"
SUMS = HERE / "out" / "falco_capture" / "SHA256SUMS"
LIVE_RUNS = ("e1_custom_20261125_195010_e9smoke", "e1_custom_20261125_210042_e9smoke2")
RULES = (Path("/etc/falco/falco_rules.yaml"), Path("/etc/falco/falco_rules.local.yaml"),
         (LAB / "rules" / "custom_rules.yaml").resolve())
PROBE = HERE / "config" / "falco_f1_probe.yaml"
DIAG_RULES = HERE / "config" / "falco_f1_diag.yaml"
DIAG_CONFIG = HERE / "config" / "falco_replay_diag_nosock.yaml"  # docker engine on, socket cannot exist
DEST = HERE / "out" / "falco_replay" / "f1_rerun"
NUMERIC = re.compile(r"^[0-9]+$")


def load_sums(path=SUMS, sub="e9smoke/") -> dict:
    out = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        h, name = line.split(None, 1)
        if name.startswith(sub):
            out[name[len(sub):]] = h
    return out


def live_alerts(runs=LIVE_RUNS, results=LAB / "results") -> list[dict]:
    out = []
    for r in runs:
        out += FR.parse_alerts((results / r / "falco_events.json").read_text(encoding="utf-8"))
    return out


def rules_in(path: Path) -> set:
    return set(re.findall(r"^- rule:\s*(.+?)\s*$", path.read_text(encoding="utf-8"), re.M))


def category(rule: str, default_names: set) -> str:
    if rule.startswith("F1 "):
        return "probe"
    if rule.startswith("LAB "):
        return "lab"
    return "default" if rule in default_names else "other"


def tally(alerts: list[dict], default_names: set) -> dict:
    """Counts only (no field values except the container.id class): safe to copy into tracked docs."""
    by_rule = collections.Counter(a["rule"] for a in alerts)
    cid = collections.Counter()
    img_set = pname_num = 0
    for a in alerts:
        of = a["output_fields"]
        c = of.get("container.id")
        cid["host" if c == "host" else ("NA" if c in FR.NA else "container")] += 1
        img_set += of.get("container.image.repository") not in FR.NA
        pname_num += bool(NUMERIC.match(str(of.get("proc.name") or "")))
    cats = collections.Counter(category(a["rule"], default_names) for a in alerts)
    return {"n": len(alerts), "by_category": dict(sorted(cats.items())), "by_rule": dict(sorted(by_rule.items())),
            "container_id_class": dict(sorted(cid.items())), "image_repository_set": img_set,
            "proc_name_numeric": pname_num}


def per_rule_recovery(live: list[dict], rep: list[dict], default_names: set) -> list[dict]:
    """For each rule that fired live: live count vs replay count of the same rule (any time) vs exact (rule, time) hits."""
    rk = collections.Counter((a["rule"], a["time"]) for a in rep)
    rc = collections.Counter(a["rule"] for a in rep)
    lc = collections.Counter(a["rule"] for a in live)
    same_time = collections.Counter()
    for a in live:
        if rk[(a["rule"], a["time"])] > 0:
            same_time[a["rule"]] += 1
    return [{"rule": r, "category": category(r, default_names), "live": n, "replay_same_rule": rc.get(r, 0),
             "replay_same_rule_and_time": same_time.get(r, 0)} for r, n in sorted(lc.items())]


def run(dest=DEST, falco_bin="falco") -> dict:
    sums = load_sums()
    scaps = sorted(p for p in SMOKE_DIR.glob("*.scap"))
    if len(scaps) != len(sums) or {p.name for p in scaps} != set(sums):
        raise SystemExit(f"smoke .scap set differs from SHA256SUMS ({len(scaps)} files vs {len(sums)})")
    vers = "\n".join((LAB / "results" / r / "versions.txt").read_text(encoding="utf-8") for r in LIVE_RUNS)
    rules_sha = {str(p): FR.sha256_file(p) for p in RULES}
    rules_sha_in_live = {p: (h in vers) for p, h in rules_sha.items()}
    default_names = rules_in(RULES[0]) | rules_in(RULES[1])
    D = FR.V7_CONFIG
    passes = {"pass1": (list(RULES), D), "pass2": (list(RULES), D), "probe": (list(RULES) + [PROBE], D),
              "diag_async": ([DIAG_RULES], D), "nosock": (list(RULES), DIAG_CONFIG), "nosock2": (list(RULES), DIAG_CONFIG)}
    got: dict = {k: [] for k in passes}
    per_file, errors = [], []
    for p in scaps:
        row = {"scap": p.name, "bytes": p.stat().st_size}
        for name, (rules, cfg) in passes.items():
            try:
                al = FR.replay(rules, p, falco_bin=falco_bin, config=cfg, expected_sha256=sums[p.name])
            except FR.FalcoReplayError as e:
                errors.append({"scap": p.name, "pass": name, "error": str(e)[-300:]})
                continue
            text = FR.canonical(al)
            out = dest / name / (p.stem + ".jsonl")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            row[name] = {"alerts": len(al), "canonical_sha256": hashlib.sha256(text.encode()).hexdigest()}
            got[name] += al
        row["C4_identical"] = ("pass1" in row and "pass2" in row
                               and row["pass1"]["canonical_sha256"] == row["pass2"]["canonical_sha256"])
        row["C4_identical_nosock"] = ("nosock" in row and "nosock2" in row
                                      and row["nosock"]["canonical_sha256"] == row["nosock2"]["canonical_sha256"])
        per_file.append(row)
    live = live_alerts()
    cmp = FR.compare(live, got["pass1"])
    cmp_ns = FR.compare(live, got["nosock"])
    asyncs = collections.Counter(a["output_fields"].get("evt.asynctype") for a in got["diag_async"]
                                 if a["rule"] == "F1 async event")
    cg = [a for a in got["diag_async"] if a["rule"] == "F1 thread cgroups"]
    fv = subprocess.run([falco_bin, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    summary = {
        "decision": "D-171", "schema": "sentinelai.falco_f1_spike/v1", "euid": os.geteuid(),
        "falco_version": fv.splitlines()[0] if fv else None,
        "config_sha256": FR.sha256_file(FR.V7_CONFIG), "probe_sha256": FR.sha256_file(PROBE),
        "rules_sha256": rules_sha, "rules_sha256_listed_in_live_versions_txt": rules_sha_in_live,
        "live_runs": list(LIVE_RUNS), "n_scap": len(scaps), "scap_bytes_total": sum(r["bytes"] for r in per_file),
        "replay_errors": errors, "n_replays_ok": sum(1 for r in per_file for k in passes if k in r),
        "n_replays_expected": len(scaps) * len(passes),
        "live": tally(live, default_names),
        "replay_pass1": tally(got["pass1"], default_names),
        "replay_probe": tally(got["probe"], default_names),
        "per_rule_live_vs_replay": per_rule_recovery(live, got["pass1"], default_names),
        "C1": {k: (v if k != "field_differences" else len(v)) for k, v in cmp["C1"].items()
               if k not in ("missing_in_replay", "extra_in_replay")}
        | {"n_missing_in_replay": len(cmp["C1"]["missing_in_replay"]), "n_extra_in_replay": len(cmp["C1"]["extra_in_replay"]),
           "field_difference_names": dict(collections.Counter(f for d in cmp["C1"]["field_differences"] for f in d["fields"]))},
        "C2": {"status": cmp["C2"]["status"], "n_checked": cmp["C2"]["n_checked"],
               "n_failures": len(cmp["C2"]["failures"]),
               "replay_container_id_class_all_alerts": tally(got["probe"], default_names)["container_id_class"]},
        "C4": {"status": "PASS" if per_file and all(r["C4_identical"] for r in per_file) else "FAIL",
               "n_files_identical": sum(r["C4_identical"] for r in per_file), "n_files": len(per_file)},
        "diag_async_events_in_capture": dict(sorted(asyncs.items())),
        "diag_exec_with_docker_cgroup": {"n": len(cg), "container_id_host": sum(a["output_fields"].get("container.id") == "host" for a in cg)},
        "diag_nosock": {"config": str(DIAG_CONFIG.relative_to(HERE)), "config_sha256": FR.sha256_file(DIAG_CONFIG),
                        "note": "DIAGNOSTIC: docker engine on with a socket under /nonexistent (cannot exist without root); not the ADR-007 config",
                        "replay": tally(got["nosock"], default_names),
                        "per_rule_live_vs_replay": per_rule_recovery(live, got["nosock"], default_names),
                        "C1": {"status": cmp_ns["C1"]["status"], "n_live": cmp_ns["C1"]["n_live"], "n_matched": cmp_ns["C1"]["n_matched"],
                               "n_missing_in_replay": len(cmp_ns["C1"]["missing_in_replay"]),
                               "n_extra_in_replay": len(cmp_ns["C1"]["extra_in_replay"]),
                               "n_field_differences": len(cmp_ns["C1"]["field_differences"]),
                               "field_difference_names": dict(collections.Counter(f for d in cmp_ns["C1"]["field_differences"] for f in d["fields"]))},
                        "C2": {"status": cmp_ns["C2"]["status"], "n_checked": cmp_ns["C2"]["n_checked"],
                               "failures_by_field": dict(collections.Counter(x["field"] for x in cmp_ns["C2"]["failures"]))},
                        "C4": {"n_files_identical": sum(r["C4_identical_nosock"] for r in per_file), "n_files": len(per_file)}},
        "per_file": per_file,
    }
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                                       encoding="utf-8")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.falco_f1_spike", description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    s = run()
    print(json.dumps({k: s[k] for k in ("euid", "n_scap", "n_replays_ok", "n_replays_expected", "C1", "C2", "C4",
                                        "diag_async_events_in_capture", "diag_exec_with_docker_cgroup")}
                     | {"diag_nosock": {k: v for k, v in s["diag_nosock"].items() if k not in ("per_rule_live_vs_replay",)}},
                     indent=1, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
