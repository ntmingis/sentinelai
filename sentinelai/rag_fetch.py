"""R3 (j), step 1: fetch the pinned RAG sources and record a SHA-256 ledger (owner decision D-042).

rag/sources_manifest.tsv (tracked) pins every source to a full commit SHA; this module downloads
raw.githubusercontent.com/<repo>/<commit>/<path> into rag/raw/<id> (git-ignored) and writes
rag/sources_ledger.tsv (tracked): id, url, commit, bytes, sha256, fetched_at, license.
`verify` recomputes the hashes of rag/raw/ against rag/sources_ledger.tsv (no network).

Only public documents are downloaded; nothing from the lab is uploaded. Local sources (the lab's own
rule file) are copied read-only from the lab root and must match the pinned hash prefix.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import os
import shutil
import sys
import urllib.request

LEDGER_COLS = ["id", "url", "commit", "bytes", "sha256", "fetched_at", "license"]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_tsv(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def source_url(row: dict, lab_root: str) -> str:
    if row["kind"] == "remote":
        if len(row["commit"]) != 40:
            raise ValueError(f"{row['id']}: remote source must pin a full 40-char commit SHA")
        return f"https://raw.githubusercontent.com/{row['repo']}/{row['commit']}/{row['path']}"
    if row["kind"] == "local":
        return "file://" + os.path.join(os.path.abspath(lab_root), row["path"])
    raise ValueError(f"{row['id']}: unknown kind {row['kind']!r}")


def _download(url: str, dest: str) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "sentinelai-rag-fetch"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest + ".part", "wb") as fh:
        shutil.copyfileobj(r, fh)
    os.replace(dest + ".part", dest)


def fetch(manifest: str, raw_dir: str, ledger: str, lab_root: str, download=_download, now=None) -> list[dict]:
    rows = read_tsv(manifest)
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate source id in manifest")
    os.makedirs(raw_dir, exist_ok=True)
    stamp = now or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    for r in rows:
        url, dest = source_url(r, lab_root), os.path.join(raw_dir, r["id"])
        if r["kind"] == "local":
            shutil.copyfile(url[len("file://"):], dest)
        else:
            download(url, dest)
        digest = sha256_file(dest)
        if r["kind"] == "local" and not digest.startswith(r["commit"]):
            raise ValueError(f"{r['id']}: local file hash {digest[:8]} != pinned {r['commit']}")
        out.append({"id": r["id"], "url": url if r["kind"] == "remote" else f"lab:{r['path']}",
                    "commit": r["commit"], "bytes": os.path.getsize(dest), "sha256": digest,
                    "fetched_at": stamp, "license": r["license"]})
    with open(ledger, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, LEDGER_COLS, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(out)
    return out


def verify(raw_dir: str, ledger: str) -> list[str]:
    """Return a list of problems (empty = every file present and identical to the ledger)."""
    bad = []
    for r in read_tsv(ledger):
        p = os.path.join(raw_dir, r["id"])
        if not os.path.exists(p):
            bad.append(f"{r['id']}: missing")
        elif sha256_file(p) != r["sha256"]:
            bad.append(f"{r['id']}: sha256 mismatch")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fetch / verify pinned RAG sources.")
    ap.add_argument("cmd", choices=["fetch", "verify"])
    ap.add_argument("--manifest", default="rag/sources_manifest.tsv")
    ap.add_argument("--raw", default="rag/raw")
    ap.add_argument("--ledger", default="rag/sources_ledger.tsv")
    ap.add_argument("--lab-root", default="..")
    a = ap.parse_args(argv)
    if a.cmd == "fetch":
        for r in fetch(a.manifest, a.raw, a.ledger, a.lab_root):
            print(f"{r['id']}\t{r['bytes']}\t{r['sha256'][:16]}")
        return 0
    bad = verify(a.raw, a.ledger)
    print("VERIFY: OK all sources match sources_ledger.tsv" if not bad else "VERIFY: FAIL\n" + "\n".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
