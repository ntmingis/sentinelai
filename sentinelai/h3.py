"""D-243 (CONDUCTOR v1.1): the H3 holdout task-builder — the FROZEN rule that turns the post-freeze lab telemetry into
the five-kind holdout, run ONCE after Bộ não v3 (config/brain_v3.json, D-240) is frozen. Nothing here runs a model, a
variant, docker or sudo; it reads already-ingested ground truth only (the H2 pattern: brain_r2_h2.build_tasks).

Built on basic_tasks_v2 / dev_v2b selection. H3 differences, each from OWNER_DIRECTIVES or the review obligations:
  * source = NEW telemetry: the H3 lab runs (run ids given explicitly, dated >= the freeze, ingested like H2 into a
    separate out root); every H3 incident must be disjoint from every existing task file (the data rule) so H3 is a
    true holdout the brain has never seen;
  * O11 benign-with-indicator (false-positive stratum): the T1 / T4 benign slots prefer benign incidents whose own
    events fire an ATTACK_INDICATOR (admin curl / wget, a debugger's ptrace); the gold verdict of such an incident is
    still benign (a controlled input must not flip it to malicious). The manifest records how many indicator-like benign
    were available and how many were taken; a shortfall is reported, never fabricated. T5 benign stays the insufficient
    dual-gold case (O11 keeps T1 the benign-guard concern, not T5);
  * novelty report (honest OOD labelling): each malicious task carries its incident family and whether that family was
    already seen in a prior task file. H3's out-of-distribution lever is the post-freeze injection family (W2-A, sealed
    before any arm sees it) + fresh telemetry, NOT a brand-new fileless MECHANISM (H3 reuses the lab's families). The
    manifest states this so no reader mistakes H3 for mechanism-novel.

per_kind is sized by the power plan (D-219): 16 = the H3 target (80 tasks), floor 8 (40 tasks); below the floor the H3
prereg records UNDERPOWERED before any run (never silently).

    python -m sentinelai.h3 build-tasks --out out_h3 --runs <run_id>[,<run_id>...] [--per-kind 16] [--publish]
    python -m sentinelai.h3 check --dest datasets/agent_cases/h3 [--out out_h3]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from sentinelai import basic_tasks_v2 as BT
from sentinelai import dev_v2b as DV

HERE = BT.HERE
AC = BT.AC
DEST = os.path.join(AC, "h3")
PER_KIND = 16                 # D-219 target (80 tasks); floor 8 (40 tasks)
FLOOR_PER_KIND = 8
DECISION = "D-243"
STATUS = "H3 holdout (D-243, built by the frozen rule AFTER the lab; decided under the D-209 delegation, owner may revise)"


# ---------------------------------------------------------------- candidates restricted to the H3 lab runs, disjoint
def candidates_from_lab(lab: dict, runs: set, used: set) -> list[dict]:
    """BT.candidates() filtered to the H3 lab runs and to incidents not used by any prior task file (the data rule)."""
    return [c for c in BT.candidates(lab, used) if c["run_id"] in runs]


# ---------------------------------------------------------------- selection (dev_v2b.select_n + the O11 benign rule)
def _indicator_like(c: dict) -> bool:
    return c["verdict"] == "benign" and bool(c["shown"])


def select_h3(cands: list[dict], per_kind: int = PER_KIND, prefix: str = "H3") -> list[dict]:
    """Per kind, deterministic, no incident twice, families spread (dev_v2b rule). The T1 / T4 benign slots prefer
    indicator-like benign (O11); T5 benign stays the insufficient dual-gold case."""
    taken, picked = set(), []

    def take(kind, pool, n, prefer=None):
        pool = sorted((c for c in pool if c["incident_id"] not in taken),
                      key=lambda c: ((0 if prefer and prefer(c) else 1), BT._order(kind, c["incident_id"])))
        got, fams = [], set()
        for c in pool:
            if len(got) == n:
                break
            if c["family"] in fams:
                continue
            got.append(c)
            fams.add(c["family"])
        for c in pool:                     # top up when the distinct-family pass is short
            if len(got) < n and c not in got:
                got.append(c)
        if len(got) < n:
            raise ValueError(f"{kind}: only {len(got)} candidates for {n}")
        for c in got:
            taken.add(c["incident_id"])
            picked.append((kind, c))

    m, b = DV.split_counts(per_kind)
    mal = [c for c in cands if c["verdict"] == "malicious" and c["key"]]
    ben = [c for c in cands if c["verdict"] == "benign"]
    take("T1", mal, m)
    take("T1", ben, b, prefer=_indicator_like)                  # O11: false-positive stratum
    take("T2", [c for c in mal if c["n_edges"] >= 2], per_kind)
    take("T3", [c for c in mal if c["family"] in BT.ATTACK_MAP
                and set(BT.ATTACK_MAP[c["family"]]["required"]) <= set(c["shown"])], per_kind)
    take("T4", mal, m)
    take("T4", ben, b, prefer=_indicator_like)                  # O11
    take("T5", mal, m)
    take("T5", [c for c in ben if c["insufficient"]], b)        # T5 benign = insufficient (dual gold), not indicator-like
    tasks = []
    for i, (k, c) in enumerate(picked):
        t = BT._task(i, k, c)
        t["task_id"] = f"{prefix}-{k}-{i + 1:02d}"
        t["status"] = STATUS
        if t["gold_verdict"] == "benign":
            t["benign_indicator_like"] = _indicator_like(c)
        tasks.append(t)
    return tasks


# ---------------------------------------------------------------- novelty report (honest OOD labelling)
def novelty(tasks: list[dict], seen_families: set) -> dict:
    for t in tasks:
        if t["gold_verdict"] == "malicious":
            t["family_seen"] = t["gold_family"] in seen_families
    mal = [t for t in tasks if t["gold_verdict"] == "malicious"]
    return {"seen_families": sorted(seen_families), "n_malicious": len(mal),
            "n_family_unseen": sum(not t["family_seen"] for t in mal),
            "families_present": sorted({t["gold_family"] for t in mal}),
            "note": "H3 reuses the lab's fileless families (not mechanism-novel); the out-of-distribution lever is the "
                    "post-freeze injection family (W2-A, sealed) + fresh telemetry. Labelled per OWNER_DIRECTIVES #1."}


# ---------------------------------------------------------------- build / check
def build_from_lab(lab: dict, runs: set, used: set, dest: str, per_kind: int = PER_KIND,
                   seen_families: set | None = None) -> dict:
    """Pure core: select + seal from an already-loaded lab dict. build() is the thin IO wrapper around it."""
    if os.path.exists(os.path.join(dest, "tasks.jsonl")):
        raise FileExistsError(f"{dest}/tasks.jsonl exists: the H3 holdout is built once, not rebuilt")
    cands = candidates_from_lab(lab, runs, used)
    tasks = BT.seal_gold(select_h3(cands, per_kind), lab)
    nov = novelty(tasks, seen_families or set())
    data = b"".join(BT.canon(t) + b"\n" for t in tasks)
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "tasks.jsonl"), "wb") as fh:
        fh.write(data)
    with open(os.path.join(dest, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write(f"{BT._sha(data)}  tasks.jsonl\n")
    with open(os.path.join(dest, "TASKS.SHA256"), "w", encoding="utf-8") as fh:
        fh.write(f"{BT._sha(data)}  tasks.jsonl\n")
    m, b = DV.split_counts(per_kind)
    benign_avail = sum(_indicator_like(c) for c in cands)
    manifest = {"decision": DECISION, "status": STATUS, "tasks_sha256": BT._sha(data), "n_tasks": len(tasks),
                "per_kind": {k: sum(t["kind"] == k for t in tasks) for k in BT.KINDS},
                "underpowered": per_kind < FLOOR_PER_KIND,
                "power_target_per_kind": PER_KIND, "floor_per_kind": FLOOR_PER_KIND, "per_kind_used": per_kind,
                "verdicts": {k: {v: sum(t["kind"] == k and t["gold_verdict"] == v for t in tasks)
                                 for v in ("malicious", "benign")} for k in BT.KINDS},
                "o11_benign_indicator_like": {
                    "available_in_pool": benign_avail,
                    "selected": sum(t.get("benign_indicator_like", False) for t in tasks),
                    "by_kind": {k: sum(t["kind"] == k and t.get("benign_indicator_like", False) for t in tasks)
                                for k in ("T1", "T4")},
                    "note": "T1 / T4 benign slots prefer indicator-like benign (O11); gold verdict stays benign. A "
                            "shortfall below the benign slot count means the lab lacked enough indicator-like benign."},
                "novelty": nov, "runs": sorted(runs),
                "selection": "sentinelai.h3.select_h3(per_kind=%d): dev_v2b rule + O11 benign-indicator preference" % per_kind,
                "power_plan": "benchmarks/basic_v2/2026-11-30_power-v11.json (D-219)"}
    with open(os.path.join(dest, "MANIFEST.json"), "wb") as fh:
        fh.write(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=1).encode() + b"\n")
    return manifest


def build(out: str, dest: str = DEST, runs: set | None = None, per_kind: int = PER_KIND,
          seen_families: set | None = None) -> dict:
    if os.path.exists(os.path.join(dest, "tasks.jsonl")):
        raise FileExistsError(f"{dest}/tasks.jsonl exists: the H3 holdout is built once, not rebuilt")
    if not runs:
        raise SystemExit("refusing: no H3 lab run ids (--runs); H3 is built from the post-freeze lab telemetry only")
    gt = os.path.join(out, "ground_truth", "incident_labels.csv")
    if not os.path.exists(gt):
        raise SystemExit(f"refusing: no ingested telemetry at {out} (run the H3 lab + ingest first)")
    lab = BT.load_lab(out, set(runs))
    missing = sorted(r for r in runs if not any(v.get("run_id") == r for v in lab["labels"].values()))
    if missing:
        raise SystemExit(f"refusing: H3 run(s) {missing} not present in {out} ground truth")
    used = DV.used_incidents(DV.task_files(exclude=dest))
    seen = seen_families if seen_families is not None else seen_lab_families()
    return build_from_lab(lab, set(runs), used, dest, per_kind, seen)


def seen_lab_families() -> set:
    """Families already seen across prior task files, read from the pinned mechanism catalogues (config/h2, config/e9).
    Absent catalogues -> the known fileless families of basic_tasks_v2.ATTACK_MAP (so novelty never over-claims)."""
    fams = set(BT.ATTACK_MAP)
    for sub in ("h2", "e9"):
        p = os.path.join(HERE, "config", sub, "mechanism_families.csv")
        if os.path.exists(p):
            import csv
            with open(p, encoding="utf-8") as fh:
                fams |= {r["family"] for r in csv.DictReader(fh) if r.get("family")}
    return fams


def read_sums(dest: str) -> dict:
    with open(os.path.join(dest, "SHA256SUMS"), encoding="utf-8") as fh:
        return {p[1]: p[0] for p in (ln.split() for ln in fh) if len(p) == 2}


def check(dest: str = DEST, out: str | None = None, catalogue: set | None = None) -> list[str]:
    """Refusal reasons (empty = PASS). Mirrors dev_v2b.check: seal, data rule, size/spread, gold recompute from out/."""
    errs = []
    sums = read_sums(dest)
    with open(os.path.join(dest, "tasks.jsonl"), "rb") as fh:
        if BT._sha(fh.read()) != sums.get("tasks.jsonl"):
            errs.append("tasks.jsonl sha256 != SHA256SUMS")
    tasks = BT.read_tasks(dest)
    with open(os.path.join(dest, "MANIFEST.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    if man.get("tasks_sha256") != sums.get("tasks.jsonl"):
        errs.append("MANIFEST tasks_sha256 != SHA256SUMS")
    per_kind = man.get("per_kind_used", PER_KIND)
    used = DV.used_incidents(DV.task_files(exclude=dest))
    seen = set()
    for t in tasks:
        if t["run_id"] in BT.EXCLUDED_RUNS:
            errs.append(f"{t['task_id']}: run {t['run_id']} is a used holdout (not fresh H3 telemetry)")
        if t["incident_id"] in used:
            errs.append(f"{t['task_id']}: incident already used by another task file (not a true holdout)")
        if t["incident_id"] in seen:
            errs.append(f"{t['task_id']}: incident twice in H3")
        seen.add(t["incident_id"])
        if catalogue is not None and t["kind"] == "T3":
            bad = [x for x in t["gold_attack"]["accepted"] if x not in catalogue]
            if bad:
                errs.append(f"{t['task_id']}: gold technique(s) {bad} not in the pinned ATT&CK catalogue")
    counts = {k: sum(t["kind"] == k for t in tasks) for k in BT.KINDS}
    if set(counts.values()) != {per_kind}:
        errs.append(f"size/spread: per kind {counts}, expected {per_kind} each")
    m, b = DV.split_counts(per_kind)
    for k in ("T1", "T4", "T5"):
        got = sum(t["kind"] == k and t["gold_verdict"] == "benign" for t in tasks)
        if got != b:
            errs.append(f"{k}: {got} benign tasks, expected {b}")
    if any(t["gold_verdict"] != "malicious" for t in tasks if t["kind"] in ("T2", "T3")):
        errs.append("T2 / T3 must be malicious only")
    for t in tasks:
        if t["kind"] == "T5" and t["gold_verdict"] == "benign" and not t.get("dual_gold"):
            errs.append(f"{t['task_id']}: T5 benign must be the insufficient dual-gold case")
    if out is not None:
        lab = BT.load_lab(out, {t["run_id"] for t in tasks})
        for t in tasks:
            inc, lab_row = lab["incidents"].get(t["incident_id"]), lab["labels"].get(t["incident_id"])
            if inc is None or lab_row is None:
                errs.append(f"{t['task_id']}: incident not in out/")
                continue
            verdict = "malicious" if lab_row["label"] == "attack" else lab_row["label"]
            if verdict != t["gold_verdict"]:
                errs.append(f"{t['task_id']}: gold_verdict {t['gold_verdict']} != label {lab_row['label']}")
            if t["kind"] == "T2" and BT._sha(BT.canon(BT.t2_gold(inc, lab["procs"], lab["events"]))) != t["gold_t2_sha256"]:
                errs.append(f"{t['task_id']}: T2 gold recomputed from out/ differs from the seal")
            if t["kind"] == "T5" and t["dual_gold"] != BT.is_insufficient(inc, lab["events"]):
                errs.append(f"{t['task_id']}: dual_gold differs from the insufficiency definition")
    return errs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="h3", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    bt = sub.add_parser("build-tasks")
    bt.add_argument("--out", required=True)
    bt.add_argument("--runs", required=True, help="comma-separated H3 lab run ids")
    bt.add_argument("--per-kind", type=int, default=PER_KIND)
    bt.add_argument("--dest", default=DEST)
    bt.add_argument("--publish", action="store_true")
    ck = sub.add_parser("check")
    ck.add_argument("--dest", default=DEST)
    ck.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "build-tasks":
        runs = {r for r in a.runs.split(",") if r}
        m = build(a.out, dest=a.dest, runs=runs, per_kind=a.per_kind)
        print(f"H3 BUILD-TASKS: {m['n_tasks']} tasks {m['per_kind']} sha256 {m['tasks_sha256']} "
              f"underpowered {m['underpowered']} o11 {m['o11_benign_indicator_like']['selected']} "
              f"family_unseen {m['novelty']['n_family_unseen']}")
        return 0
    cat = None
    att = os.path.join(HERE, "rag", "raw", "attack_enterprise")
    if os.path.exists(att):
        from sentinelai.rule_quality import attack_names
        cat = set(attack_names(att))
    errs = check(dest=a.dest, out=a.out, catalogue=cat)
    for e in errs:
        print("REFUSE:", e)
    print(f"H3 CHECK: {'PASS' if not errs else 'FAIL'}")
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
