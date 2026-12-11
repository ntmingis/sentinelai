"""M4-a: build + scan the release data package — the minimal DERIVED data a stranger needs to recompute every
reported number with `make reproduce-sample`, without any raw telemetry.

    python -m sentinelai.release_pkg build --out-root out --dest release/data
    python -m sentinelai.release_pkg scan  --dest release/data

What goes in (only the columns `model` + `evaluate` read; see docs/release/RELEASE_DATA.md):
  features/windows.csv        all behaviour windows: features + labels (container id -> C0001…)
  split/split.csv, split/split_manifest.json
  timeline/falco_anchors.jsonl  run_id, ts_ns, priority, scope, incident_id of each Falco alert (no rule output text)
  ground_truth/incident_labels.csv  incident_id, run_id, label
  ground_truth/trials.csv     attack/benign trials without token / container name / scope
  ground_truth/event_labels.tsv, features/window_events.tsv   ATTACK events only (ids are content hashes)
  events_auditd.jsonl         ATTACK events only, reduced to {"event_id", "ts_ns"} (latency + E8 linkage)
  LICENSE-DATA, NOTICE-DATA.md, LICENSES/ATTACK_MITRE_LICENSE.txt   CC-BY-4.0 (owner, D-099) + MITRE ATT&CK terms
                              (the labels carry ATT&CK technique ids; MITRE requires its copyright line + licence)
  MANIFEST.json               sha256 + rows per file, version, source split sha256
Container ids are replaced by labels assigned in sorted order of the original id, so every sort order the
evaluation relies on is preserved. The id -> label map is written ONLY under <out-root>/release/ (0600, PRIVATE).
`scan` fails unless: 0 redaction residuals (redact.residual over every line), 0 original container ids,
0 `container:<12 hex>` patterns, and 0 hits of the private identity terms.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys

from . import __version__

CID = re.compile(r"container:([0-9a-f]{12})")
TRIAL_KEEP = ["trial_id", "run_id", "experiment", "ruleset", "run_tag", "kind", "technique", "technique_key",
              "tech_id", "family", "group", "novelty", "label", "negative_source", "rep", "start_ns", "end_ns",
              "exit_code", "telemetry_available", "link_method", "n_linked_incidents", "linked_incident_ids"]
ANCHOR_KEEP = ["run_id", "ts_ns", "priority", "scope", "incident_id"]
INCIDENT_KEEP = ["incident_id", "run_id", "label"]


def _csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        r = csv.DictReader(fh)
        return r.fieldnames, list(r)


def _write_csv(path, fields, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def cid_mapping(windows: list[dict]) -> dict[str, str]:
    ids = sorted({m.group(1) for w in windows for m in CID.finditer(w["scope"])})
    width = max(4, len(str(len(ids))))
    return {c: f"C{i:0{width}d}" for i, c in enumerate(ids, 1)}


def relabel(s: str, cmap: dict[str, str]) -> str:
    def f(m):
        if m.group(1) not in cmap:
            raise ValueError(f"container id outside the window set: {m.group(0)}")
        return "container:" + cmap[m.group(1)]
    return CID.sub(f, s)


def relabel_anchor_scope(scope: str | None, cmap: dict[str, str]) -> str | None:
    """An alert in a container that has no window can never match a window: keep that it was a container,
    drop which one (its id is not in the map and must not leak)."""
    m = CID.search(scope or "")
    if not m:
        return scope
    return relabel(scope, cmap) if m.group(1) in cmap else "container:outside-windows"


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOTICE_DATA = """# Data package notice

The derived data in this package (behaviour windows, labels, split, Falco alert anchors, attack event ids) is licensed
under the Creative Commons Attribution 4.0 International licence (CC-BY-4.0, full text in `LICENSE-DATA`; owner
decision D-099). The code that produces and evaluates it is licensed separately under Apache-2.0 (`LICENSE` in the
repository). Attribution: Minh Nguyen (`CITATION.cff` in the repository; D-105, D-266).

The labels contain MITRE ATT&CK(R) technique identifiers. ATT&CK is used under MITRE's terms, reproduced verbatim in
`LICENSES/ATTACK_MITRE_LICENSE.txt`:

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

No raw telemetry is included; container ids are relabelled (see docs/release/RELEASE_DATA.md and DATA_CARD.md).
"""


def add_licences(dest: str, root: str = _ROOT) -> None:
    """Copy the data licence + MITRE terms verbatim into the package and write the notice (D-099)."""
    import shutil
    shutil.copyfile(os.path.join(root, "LICENSE-DATA"), _mk(os.path.join(dest, "LICENSE-DATA")))
    shutil.copyfile(os.path.join(root, "release", "third_party_licenses", "mitre-cti_ATTACK-v20.1_LICENSE.txt"),
                    _mk(os.path.join(dest, "LICENSES", "ATTACK_MITRE_LICENSE.txt")))
    with open(os.path.join(dest, "NOTICE-DATA.md"), "w", encoding="utf-8") as fh:
        fh.write(NOTICE_DATA)


def build(out_root: str, dest: str, private_dir: str) -> dict:
    j = lambda *p: os.path.join(out_root, *p)  # noqa: E731
    d = lambda *p: os.path.join(dest, *p)  # noqa: E731
    wf, windows = _csv(j("features", "windows.csv"))
    cmap = cid_mapping(windows)
    for w in windows:
        w["scope"] = relabel(w["scope"], cmap)
        w["window_id"] = relabel(w["window_id"], cmap)
    _write_csv(d("features", "windows.csv"), wf, windows)

    sf, split = _csv(j("split", "split.csv"))
    for r in split:
        r["window_id"] = relabel(r["window_id"], cmap)
    _write_csv(d("split", "split.csv"), sf, split)
    with open(j("split", "split_manifest.json"), encoding="utf-8") as fh:
        sm = fh.read()
    if CID.search(sm):
        raise ValueError("split_manifest.json holds container ids")
    os.makedirs(d("split"), exist_ok=True)
    with open(d("split", "split_manifest.json"), "w", encoding="utf-8") as fh:
        fh.write(sm)

    # attack events: the only events evaluate needs (latency, E8 trial -> window linkage)
    atk = {}
    with open(j("ground_truth", "event_labels.tsv"), encoding="utf-8") as fh, \
            open(_mk(d("ground_truth", "event_labels.tsv")), "w", encoding="utf-8") as out:
        out.write(next(fh))
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if parts[2] == "attack":
                atk[parts[0]] = True
                out.write(line)
    with open(j("features", "window_events.tsv"), encoding="utf-8") as fh, \
            open(_mk(d("features", "window_events.tsv")), "w", encoding="utf-8") as out:
        out.write(next(fh))
        for line in fh:
            wid, eid = line.rstrip("\n").split("\t")
            if eid in atk:
                out.write(f"{relabel(wid, cmap)}\t{eid}\n")
    n_ev = 0
    with open(j("events_auditd.jsonl"), encoding="utf-8") as fh, \
            open(d("events_auditd.jsonl"), "w", encoding="utf-8") as out:
        for line in fh:
            i = line.find('"event_id": "')
            if line[i + 13:i + 53] in atk:
                ev = json.loads(line)
                out.write(json.dumps({"event_id": ev["event_id"], "ts_ns": ev["ts_ns"]}) + "\n")
                n_ev += 1
    if n_ev != len(atk):
        raise ValueError(f"attack events: {len(atk)} labelled, {n_ev} found in events_auditd.jsonl")

    with open(j("timeline", "falco_anchors.jsonl"), encoding="utf-8") as fh, \
            open(_mk(d("timeline", "falco_anchors.jsonl")), "w", encoding="utf-8") as out:
        for line in fh:
            a = json.loads(line)
            r = {k: a[k] for k in ANCHOR_KEEP}
            r["scope"] = relabel_anchor_scope(r["scope"], cmap)
            out.write(json.dumps(r) + "\n")

    _, inc = _csv(j("ground_truth", "incident_labels.csv"))
    _write_csv(d("ground_truth", "incident_labels.csv"), INCIDENT_KEEP, [{k: r[k] for k in INCIDENT_KEEP} for r in inc])
    _, tr = _csv(j("ground_truth", "trials.csv"))
    _write_csv(d("ground_truth", "trials.csv"), TRIAL_KEEP, [{k: r[k] for k in TRIAL_KEEP} for r in tr])

    os.makedirs(private_dir, exist_ok=True)
    mp = os.path.join(private_dir, "cid_mapping.PRIVATE.json")
    fd = os.open(mp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cmap, fh, indent=1, sort_keys=True)
    add_licences(dest)
    return write_manifest(dest, _sha(j("split", "split.csv")))


def _mk(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


def package_files(dest: str) -> list[str]:
    return sorted(os.path.relpath(os.path.join(r, f), dest) for r, _, fs in os.walk(dest) for f in fs
                  if f != "MANIFEST.json")


def write_manifest(dest: str, source_split_sha: str) -> dict:
    files = {}
    for rel in package_files(dest):
        p = os.path.join(dest, rel)
        with open(p, "rb") as fh:
            rows = sum(1 for _ in fh)
        files[rel] = {"sha256": _sha(p), "lines": rows, "bytes": os.path.getsize(p)}
    m = {"package": "sentinelai-release-data", "sentinelai_version": __version__,
         "source_split_csv_sha256": source_split_sha, "files": files,
         "contents_note": "derived windows + labels only; no raw telemetry; container ids relabelled (C0001...)"}
    with open(os.path.join(dest, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return m


def scan(dest: str, terms_file: str, mapping_path: str | None) -> dict:
    from .redact import Redactor, load_terms, residual
    red = Redactor(load_terms(terms_file))
    originals = set()
    if mapping_path and os.path.exists(mapping_path):
        with open(mapping_path, encoding="utf-8") as fh:
            originals = set(json.load(fh))
    res, raw_cid, orig_hits, lines = {}, 0, 0, 0
    files = package_files(dest) + ["MANIFEST.json"]
    for rel in files:
        with open(os.path.join(dest, rel), encoding="utf-8") as fh:
            for line in fh:
                lines += 1
                # The public author is also the VM login; allow only the exact generated CC-BY attribution.
                # Do not exempt the name elsewhere in the package or arbitrary username occurrences.
                scan_line = line.replace("Attribution: Minh Nguyen (`CITATION.cff`",
                                         "Attribution: <PUBLIC_AUTHOR> (`CITATION.cff`", 1) if rel == "NOTICE-DATA.md" else line
                for k, v in residual(red, scan_line).items():
                    res[k] = res.get(k, 0) + v
                raw_cid += len(CID.findall(line))
                if originals:
                    orig_hits += sum(1 for c in originals if c in line)
    out = {"files": len(files), "lines": lines, "n_terms": len(red.terms),
           "original_cid_map_checked": bool(originals), "residual": dict(sorted(res.items())),
           "raw_container_id_patterns": raw_cid, "original_container_id_hits": orig_hits}
    out["clean"] = not res and raw_cid == 0 and orig_hits == 0 and bool(originals)
    return out


def verify_manifest(dest: str) -> list[str]:
    with open(os.path.join(dest, "MANIFEST.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    bad = [f"{rel}: missing" for rel in m["files"] if not os.path.exists(os.path.join(dest, rel))]
    bad += [f"{rel}: sha256 differs" for rel, v in m["files"].items()
            if os.path.exists(os.path.join(dest, rel)) and _sha(os.path.join(dest, rel)) != v["sha256"]]
    bad += [f"{rel}: not in MANIFEST" for rel in package_files(dest) if rel not in m["files"]]
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build / scan / check the release data package.")
    ap.add_argument("cmd", choices=["build", "scan", "check"])
    ap.add_argument("--out-root", default="out")
    ap.add_argument("--dest", default="release/data")
    ap.add_argument("--terms", default="../config/anonymization_terms.PRIVATE.txt")
    a = ap.parse_args(argv)
    private = os.path.join(a.out_root, "release")
    if a.cmd == "build":
        m = build(a.out_root, a.dest, private)
        print(f"built {a.dest}: {len(m['files'])} files, {sum(v['bytes'] for v in m['files'].values())} bytes")
        return 0
    if a.cmd == "check":
        bad = verify_manifest(a.dest)
        print("RELEASE-DATA MANIFEST: OK" if not bad else "RELEASE-DATA MANIFEST: FAIL\n" + "\n".join(bad))
        return 1 if bad else 0
    r = scan(a.dest, a.terms, os.path.join(private, "cid_mapping.PRIVATE.json"))
    with open(_mk(os.path.join(private, "scan.json")), "w", encoding="utf-8") as fh:
        json.dump(r, fh, indent=1)
    print(json.dumps(r))
    print("RELEASE-DATA SCAN: CLEAN" if r["clean"] else "RELEASE-DATA SCAN: NOT CLEAN")
    return 0 if r["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
