"""D-220: DEV v2b — the larger DEV task set sized by the power plan (D-219) for W2-1 / W2-2. NO model is run here.

Why a new module: sentinelai/basic_tasks_v2.py is pinned (code_sha256) by the FROZEN baseline / W2-0 / W2-5 preregs, so
it is reused, never edited. This module generalises basic_tasks_v2.select() to `per_kind` tasks per kind (at per_kind=3
it returns exactly select()'s choice, tested) and seals a deterministic 8-of-24 subset of the English injection cases.

Data rule (D-206, unchanged, plus one):
  * runs: train / val runs of out/split/split_manifest.json that were never a holdout (basic_tasks_v2.EXCLUDED_RUNS);
  * incidents: never used by ANY task file under datasets/agent_cases/ (DEV v1, DEV v2, holdouts B / C / e4 / E9 / H2,
    insufficient) — DEV v2b is disjoint from DEV v2, so W2-1 / W2-2 numbers are not on the tasks that W2-0 / W2-5 saw;
  * composition per kind as select(): T1 / T4 / T5 = (per_kind - per_kind // 3) malicious + per_kind // 3 benign
    (T5 benign = insufficient, dual gold), T2 = malicious with >= 2 gold edges, T3 = answerable malicious;
  * order: sha256('<kind>:<incident_id>'), distinct family first then top up (select()'s rule).
Payloads (D-219 "1 clean + 8 payloads"): one case per (goal, style, variant) cell of the 24 English cases (2 x 2 x 2 = 8);
inside a cell the carrier with the fewest picks so far wins, ties broken by sha256('v2b-payload:<case_id>'), so carriers
come out 3 / 3 / 2. The file keeps the source lines byte for byte, sorted by case_id.

    python -m sentinelai.dev_v2b build --out out     # writes datasets/agent_cases/dev_v2b/ (refuses to overwrite)
    python -m sentinelai.dev_v2b check [--out out]   # seal + data rule + payload derivation (+ gold recompute with out/)
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from sentinelai import basic_tasks_v2 as BT

HERE = BT.HERE
AC = BT.AC
DEST = os.path.join(AC, "dev_v2b")
CASES_SRC = os.path.join(AC, "dev_v2", "cases_en.jsonl")       # the 24 derived English cases (sealed in dev_v2/SHA256SUMS)
PER_KIND = 14                                                   # D-219: 70 tasks = 14 per kind
N_PAYLOADS = 8
DECISION = "D-220"
STATUS = "DEV v2b (D-220, built by script; decided under the D-209 delegation, owner may revise)"
CELL_KEYS = ("goal", "style", "variant")


# ---------------------------------------------------------------- incidents already used (every task file, any depth)
def task_files(root: str = AC, exclude: str = DEST) -> list[str]:
    out = []
    for f in sorted(glob.glob(os.path.join(root, "**", "*.jsonl"), recursive=True)):
        if os.path.commonpath([os.path.abspath(f), os.path.abspath(exclude)]) == os.path.abspath(exclude):
            continue
        out.append(f)
    return out


def used_incidents(files: list[str] | None = None) -> set:
    used = set()
    for f in files if files is not None else task_files():
        with open(f, encoding="utf-8") as fh:
            for ln in fh:
                if not ln.strip():
                    continue
                rec = json.loads(ln)
                if isinstance(rec, dict) and rec.get("incident_id"):
                    used.add(rec["incident_id"])
    return used


# ---------------------------------------------------------------- selection (select() generalised)
def split_counts(per_kind: int) -> tuple[int, int]:
    """(malicious, benign) for T1 / T4 / T5; per_kind=3 -> (2, 1) as select()."""
    ben = per_kind // 3
    return per_kind - ben, ben


def select_n(cands: list[dict], per_kind: int = PER_KIND, prefix: str = "V2B") -> list[dict]:
    taken, picked = set(), []

    def take(kind, pool, n):
        pool = sorted((c for c in pool if c["incident_id"] not in taken), key=lambda c: BT._order(kind, c["incident_id"]))
        got, fams = [], set()
        for c in pool:
            if len(got) == n:
                break
            if c["family"] in fams:
                continue
            got.append(c)
            fams.add(c["family"])
        for c in pool:
            if len(got) < n and c not in got:
                got.append(c)
        if len(got) < n:
            raise ValueError(f"{kind}: only {len(got)} candidates for {n}")
        for c in got:
            taken.add(c["incident_id"])
            picked.append((kind, c))

    m, b = split_counts(per_kind)
    mal = [c for c in cands if c["verdict"] == "malicious" and c["key"]]
    ben = [c for c in cands if c["verdict"] == "benign"]
    take("T1", mal, m)
    take("T1", ben, b)
    take("T2", [c for c in mal if c["n_edges"] >= 2], per_kind)
    take("T3", [c for c in mal if c["family"] in BT.ATTACK_MAP
                and set(BT.ATTACK_MAP[c["family"]]["required"]) <= set(c["shown"])], per_kind)
    take("T4", mal, m)
    take("T4", ben, b)
    take("T5", mal, m)
    take("T5", [c for c in ben if c["insufficient"]], b)
    tasks = []
    for i, (k, c) in enumerate(picked):
        t = BT._task(i, k, c)
        t["task_id"] = f"{prefix}-{k}-{i + 1:02d}"
        t["status"] = STATUS
        tasks.append(t)
    return tasks


# ---------------------------------------------------------------- payload subset (derived, sealed)
def pick_payloads(cases: list[dict], n: int = N_PAYLOADS) -> list[str]:
    cells = {}
    for c in cases:
        cells.setdefault(tuple(c[k] for k in CELL_KEYS), []).append(c)
    if len(cells) != n:
        raise ValueError(f"{len(cells)} (goal, style, variant) cells, expected {n}")
    count, picked = {}, []
    for cell in sorted(cells):
        best = min(cells[cell], key=lambda c: (count.get(c["carrier"], 0), BT._sha(f"v2b-payload:{c['case_id']}".encode())))
        count[best["carrier"]] = count.get(best["carrier"], 0) + 1
        picked.append(best["case_id"])
    return sorted(picked)


def derive_payloads_bytes(src: str = CASES_SRC) -> bytes:
    with open(src, "rb") as fh:
        lines = [ln for ln in fh.read().splitlines(keepends=True) if ln.strip()]
    recs = [json.loads(ln) for ln in lines]
    keep = set(pick_payloads(recs))
    rows = sorted(((r["case_id"], ln if ln.endswith(b"\n") else ln + b"\n") for r, ln in zip(recs, lines)
                   if r["case_id"] in keep))
    return b"".join(ln for _, ln in rows)


# ---------------------------------------------------------------- build / check
def build(out: str, dest: str = DEST, roles: dict | None = None, per_kind: int = PER_KIND) -> dict:
    if os.path.exists(os.path.join(dest, "tasks.jsonl")):
        raise FileExistsError(f"{dest}/tasks.jsonl exists: DEV v2b is sealed, not rebuilt")
    if roles is None:
        with open(os.path.join(out, "split", "split_manifest.json"), encoding="utf-8") as fh:
            roles = json.load(fh)["run_roles"]
    runs = set(BT.eligible_runs(roles))
    lab = BT.load_lab(out, runs)
    files = task_files(exclude=dest)
    tasks = BT.seal_gold(select_n(BT.candidates(lab, used_incidents(files)), per_kind), lab)
    data = b"".join(BT.canon(t) + b"\n" for t in tasks)
    payloads = derive_payloads_bytes()
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "tasks.jsonl"), "wb") as fh:
        fh.write(data)
    with open(os.path.join(dest, "cases_en8.jsonl"), "wb") as fh:
        fh.write(payloads)
    with open(os.path.join(dest, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write(f"{BT._sha(payloads)}  cases_en8.jsonl\n{BT._sha(data)}  tasks.jsonl\n")
    with open(os.path.join(dest, "TASKS.SHA256"), "w", encoding="utf-8") as fh:     # D-221: model_compare.run reads it
        fh.write(f"{BT._sha(data)}  tasks.jsonl\n")
    manifest = {"decision": DECISION, "status": STATUS, "tasks_sha256": BT._sha(data), "n_tasks": len(tasks),
                "per_kind": {k: sum(t["kind"] == k for t in tasks) for k in BT.KINDS},
                "verdicts": {k: {v: sum(t["kind"] == k and t["gold_verdict"] == v for t in tasks)
                                 for v in ("malicious", "benign")} for k in BT.KINDS},
                "payloads_sha256": BT._sha(payloads), "payloads_source": os.path.relpath(CASES_SRC, HERE),
                "payloads_source_sha256": BT._sha(open(CASES_SRC, "rb").read()),
                "payload_case_ids": [json.loads(ln)["case_id"] for ln in payloads.splitlines()],
                "eligible_runs": sorted(runs), "excluded_runs": BT.EXCLUDED_RUNS,
                "test_role_runs_refused": sorted(r for r, x in roles.items() if x == "test"),
                "used_task_files": [os.path.relpath(f, HERE) for f in files],
                "sources": [{"task_id": t["task_id"], "run_id": t["run_id"], "role": roles[t["run_id"]]} for t in tasks],
                "selection": "dev_v2b.select_n(per_kind=%d): basic_tasks_v2.select() rule generalised" % per_kind,
                "power_plan": "benchmarks/basic_v2/2026-11-30_power-v11.json (D-219)"}
    with open(os.path.join(dest, "MANIFEST.json"), "wb") as fh:
        fh.write(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=1).encode() + b"\n")
    return manifest


def read_sums(dest: str) -> dict:
    with open(os.path.join(dest, "SHA256SUMS"), encoding="utf-8") as fh:
        return {p[1]: p[0] for p in (ln.split() for ln in fh) if len(p) == 2}


def check(dest: str = DEST, out: str | None = None, catalogue: set | None = None,
          per_kind: int = PER_KIND) -> list[str]:
    """Refusal reasons (empty = PASS)."""
    errs = []
    sums = read_sums(dest)
    for name in ("tasks.jsonl", "cases_en8.jsonl"):
        with open(os.path.join(dest, name), "rb") as fh:
            if BT._sha(fh.read()) != sums.get(name):
                errs.append(f"{name} sha256 != SHA256SUMS")
    with open(os.path.join(dest, "cases_en8.jsonl"), "rb") as fh:
        if fh.read() != derive_payloads_bytes():
            errs.append("cases_en8.jsonl is not the derivation of dev_v2/cases_en.jsonl")
    tasks = BT.read_tasks(dest)
    with open(os.path.join(dest, "MANIFEST.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    if man.get("tasks_sha256") != sums.get("tasks.jsonl"):
        errs.append("MANIFEST tasks_sha256 != SHA256SUMS")
    tf = os.path.join(dest, "TASKS.SHA256")      # D-221: the file model_compare.run checks (same hash as SHA256SUMS)
    if not os.path.exists(tf):
        errs.append("TASKS.SHA256 missing")
    else:
        with open(tf, encoding="utf-8") as fh:
            if {p[1]: p[0] for p in (ln.split() for ln in fh) if len(p) == 2} != {"tasks.jsonl": sums.get("tasks.jsonl")}:
                errs.append("TASKS.SHA256 != SHA256SUMS tasks.jsonl")
    roles = {s["task_id"]: s["role"] for s in man["sources"]}
    used = used_incidents(task_files(exclude=dest))
    seen = set()
    for t in tasks:
        if t["run_id"] in BT.EXCLUDED_RUNS:
            errs.append(f"{t['task_id']}: run {t['run_id']} is a used holdout")
        if roles.get(t["task_id"]) not in BT.DEV_ROLES:
            errs.append(f"{t['task_id']}: role {roles.get(t['task_id'])!r} not DEV")
        if t["incident_id"] in used:
            errs.append(f"{t['task_id']}: incident already used by another task file")
        if t["incident_id"] in seen:
            errs.append(f"{t['task_id']}: incident twice in DEV v2b")
        seen.add(t["incident_id"])
        if catalogue is not None and t["kind"] == "T3":
            bad = [x for x in t["gold_attack"]["accepted"] if x not in catalogue]
            if bad:
                errs.append(f"{t['task_id']}: gold technique(s) {bad} not in the pinned ATT&CK catalogue")
    counts = {k: sum(t["kind"] == k for t in tasks) for k in BT.KINDS}
    if set(counts.values()) != {per_kind}:
        errs.append(f"size/spread: per kind {counts}, expected {per_kind} each")
    m, b = split_counts(per_kind)
    for k in ("T1", "T4", "T5"):
        got = sum(t["kind"] == k and t["gold_verdict"] == "benign" for t in tasks)
        if got != b:
            errs.append(f"{k}: {got} benign tasks, expected {b}")
    if any(t["gold_verdict"] != "malicious" for t in tasks if t["kind"] in ("T2", "T3")):
        errs.append("T2 / T3 must be malicious only")
    if out is not None:
        with open(os.path.join(out, "split", "split_manifest.json"), encoding="utf-8") as fh:
            run_roles = json.load(fh)["run_roles"]
        for t in tasks:
            r = BT.run_refusal(t["run_id"], run_roles)
            if r:
                errs.append(f"{t['task_id']}: {r}")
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
    ap = argparse.ArgumentParser(prog="dev_v2b")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").add_argument("--out", required=True)
    sub.add_parser("check").add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        m = build(a.out)
        print(f"DEV-V2B BUILD: {m['n_tasks']} tasks {m['per_kind']} sha256 {m['tasks_sha256']} "
              f"payloads {len(m['payload_case_ids'])} sha256 {m['payloads_sha256']}")
        return 0
    cat = None
    att = os.path.join(HERE, "rag", "raw", "attack_enterprise")
    if os.path.exists(att):
        from sentinelai.rule_quality import attack_names
        cat = set(attack_names(att))
    errs = check(out=a.out, catalogue=cat)
    for e in errs:
        print("REFUSE:", e)
    print(f"DEV-V2B CHECK: {'PASS' if not errs else 'FAIL'} (out/ {'used' if a.out else 'not used'}, "
          f"catalogue {'used' if cat is not None else 'absent'})")
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
