"""D-176 — F1-bis measurement (ADR-007 §13): replay the owner's F1-bis capture with both replay configs and score it.

    python -m sentinelai.falco_f1bis run     # writes out/falco_replay/f1b/rerun/{default,diag}_{1,2}.jsonl + summary.json

Inputs (read-only, owner run 2026-11-26 19:27): out/falco_replay/f1b/*.scap + live_alerts.jsonl, both checked against the
owner's SHA256SUMS first. Two markers: F1B_TRIGGER (memfd in the container that existed before the capture window) and
F1B_NEWCTR (memfd in a container created ~3 s after the capture opened). Each config is replayed twice (C4).
C1 / C2 are scored exactly as ADR-007 §5 (falco_replay.compare); C2x adds container.name and container.image.tag
(enrichment fields, reported apart from §5). No root, no docker; every replay passes the D-176 config guard first.
Hermes's own replay files in f1b/ (replay_*.jsonl) are compared byte-for-byte as a cross-check, never used as results.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from sentinelai import falco_replay as FR
from sentinelai.falco_f1_spike import LAB, LIVE_RUNS, RULES

HERE = FR.HERE
SRC = HERE / "out" / "falco_replay" / "f1b"
DEST = SRC / "rerun"
CONFIGS = {"default": FR.V7_CONFIG, "diag": HERE / "config" / "falco_replay_diag_nosock.yaml"}
HERMES = {"default": "replay_falco_replay_{}.jsonl", "diag": "replay_falco_replay_diag_nosock_{}.jsonl"}
MARKERS = ("F1B_TRIGGER", "F1B_NEWCTR")
ENRICH = ("container.name", "container.image.repository", "container.image.tag")
# The live sensor ran the DEFAULT ruleset: /etc/falco/rules.d (where ruleset.sh installs the lab rules) was empty, its
# mtime 2026-11-25 21:43 is before the capture (2026-11-26 19:27), and no live alert is a LAB rule. Scored replays use the
# same two files; the lab rules are added only in one EXPLORATORY pass (diag config), never scored against live.
DEFAULT_RULES = list(RULES[:2])
RULES_D = Path("/etc/falco/rules.d")


def load_sums(src=SRC) -> dict:
    out = {}
    for line in (src / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        h, name = line.split(None, 1)
        out[name.lstrip("*")] = h
    return out


def verify_inputs(src=SRC) -> tuple[Path, dict]:
    sums = load_sums(src)
    scaps = sorted(src.glob("*.scap"))
    if len(scaps) != 1 or scaps[0].name not in sums or "live_alerts.jsonl" not in sums:
        raise SystemExit(f"F1-bis inputs differ from SHA256SUMS: {[p.name for p in scaps]} vs {sorted(sums)}")
    for name, h in sums.items():
        if FR.sha256_file(src / name) != h:
            raise SystemExit(f"sha256 mismatch: {name}")
    return scaps[0], sums


def enrichment(live: list[dict], rep: list[dict], marker: str) -> dict:
    """Per enrichment field: live value present? replay value present and equal? (pairs by (rule, time))."""
    sel = [a for a in live if marker in str(a["output_fields"].get("proc.cmdline", ""))]
    by = {FR._key(a): a for a in rep if marker in str(a["output_fields"].get("proc.cmdline", ""))}
    out = {}
    for f in ("container.id",) + ENRICH:
        rows = []
        for a in sel:
            b = by.get(FR._key(a))
            lv = a["output_fields"].get(f)
            rv = None if b is None else b["output_fields"].get(f)
            rows.append({"live_set": lv not in FR.NA, "replay_set": rv not in FR.NA and rv != "host",
                         "equal": b is not None and rv == lv})
        out[f] = {"n": len(rows), "replay_set": sum(r["replay_set"] for r in rows), "equal": sum(r["equal"] for r in rows)}
    return out


def score(live: list[dict], rep: list[dict]) -> dict:
    res = {}
    for m in MARKERS + (None,):
        c = FR.compare(live, rep, m)
        res[m or "ALL"] = {
            "C1": c["C1"]["status"], "n_live": c["C1"]["n_live"], "n_matched": c["C1"]["n_matched"],
            "n_missing": len(c["C1"]["missing_in_replay"]), "n_extra": len(c["C1"]["extra_in_replay"]),
            "field_differences": sorted({f for d in c["C1"]["field_differences"] for f in d["fields"]}),
            "C2": c["C2"]["status"], "C2_failed_fields": sorted({x["field"] for x in c["C2"]["failures"]}),
            "C2x_enrichment": enrichment(live, rep, m) if m else None}
    return res


def run(src=SRC, dest=DEST, falco_bin="falco") -> dict:
    scap, sums = verify_inputs(src)
    live = FR.parse_alerts((src / "live_alerts.jsonl").read_text(encoding="utf-8"))
    vers = "\n".join((LAB / "results" / r / "versions.txt").read_text(encoding="utf-8") for r in LIVE_RUNS)
    rules_sha = {str(p): FR.sha256_file(p) for p in RULES}
    out = {"decision": "D-176", "schema": "sentinelai.falco_f1bis/v1", "euid": os.geteuid(),
           "falco_version": (subprocess.run([falco_bin, "--version"], capture_output=True, text=True,
                                            check=False).stdout.strip().splitlines() or [None])[0],
           "scap": {"name": scap.name, "bytes": scap.stat().st_size, "sha256": sums[scap.name]},
           "live_alerts_sha256": sums["live_alerts.jsonl"], "n_live": len(live),
           "live_markers": {m: sum(m in str(a["output_fields"].get("proc.cmdline", "")) for a in live) for m in MARKERS},
           "rules_sha256": rules_sha, "scored_rules": [str(p) for p in DEFAULT_RULES],
           "rules_d_at_measure": {"entries": sorted(os.listdir(RULES_D)), "mtime_epoch": int(RULES_D.stat().st_mtime)},
           "live_lab_rule_alerts": sum(a["rule"].startswith("LAB ") for a in live),
           "rules_sha256_same_as_e9smoke_versions_txt": {p: h in vers for p, h in rules_sha.items()},
           "configs": {}}
    dest.mkdir(parents=True, exist_ok=True)
    for name, cfg in CONFIGS.items():
        texts = []
        for i in (1, 2):
            al = FR.replay(DEFAULT_RULES, scap, falco_bin=falco_bin, config=cfg, expected_sha256=sums[scap.name])
            t = FR.canonical(al)
            (dest / f"{name}_{i}.jsonl").write_text(t, encoding="utf-8")
            texts.append((t, al))
        h = [hashlib.sha256(t.encode()).hexdigest() for t, _ in texts]
        hermes = [src / HERMES[name].format(i) for i in (1, 2)]
        out["configs"][name] = {
            "config": str(cfg.relative_to(HERE)), "config_sha256": FR.sha256_file(cfg),
            "guard_violations": FR.check_config(cfg), "n_replayed": len(texts[0][1]),
            "C4": "PASS" if h[0] == h[1] else "FAIL", "canonical_sha256": h,
            # Hermes wrote raw Falco lines: compare after canonical() (same alerts, same fields), not raw bytes
            "same_alerts_as_hermes_replay": [p.is_file() and FR.canonical(FR.parse_alerts(p.read_text(encoding="utf-8")))
                                             == texts[i][0] for i, p in enumerate(hermes)],
            "score": score(live, texts[0][1])}
    lab = FR.replay(list(RULES), scap, falco_bin=falco_bin, config=CONFIGS["diag"], expected_sha256=sums[scap.name])
    (dest / "explore_diag_lab_rules.jsonl").write_text(FR.canonical(lab), encoding="utf-8")
    out["explore_diag_lab_rules"] = {
        "note": "EXPLORATORY: lab rules were NOT loaded live, so these alerts have no live counterpart and are not scored",
        "rules": [str(p) for p in RULES],
        "alerts": [{"rule": a["rule"], "marker": next((m for m in MARKERS if m in str(a["output_fields"].get("proc.cmdline", ""))), None),
                    "container_id_set": a["output_fields"].get("container.id") not in FR.NA + ("host",),
                    "container_name_set": a["output_fields"].get("container.name") not in FR.NA + ("host",)}
                   for a in sorted(lab, key=lambda a: a["time"])]}
    (dest / "summary.json").write_text(json.dumps(out, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                                       encoding="utf-8")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.falco_f1bis", description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    print(json.dumps(run(), indent=1, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
