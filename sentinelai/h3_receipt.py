"""D-245 (decided under the D-209 delegation, owner may revise): the H3 build receipt.

An H3 prereg is frozen BEFORE its data exists, so it cannot pin tasks.sha256. After the sealed lab and the one-shot
sentinelai.h3 build, a deterministic, immutable receipt is written next to the seal (datasets/agent_cases/h3/BUILD_RECEIPT.json)
and binds the holdout to that frozen prereg. sentinelai.basic_v2_run verifies it fail-closed before any H3 check / smoke /
run, and an H3 arm fingerprint hashes it (so a result can only be merged / decided / published against the same receipt).

Schema "sentinelai.h3_receipt/v1" (closed: exactly these keys; canonical bytes = dumps(); no timestamp, so the same inputs
give the same bytes):
  schema   "sentinelai.h3_receipt/v1"
  prereg   {"path": "config/<name>.json", "sha256": prereg_sha256(the frozen prereg),
            "frozen_commit": the 40-hex commit that holds that prereg (checked with git show)}
  code     the H3 code pins the build ran with (= the prereg's code_sha256 = the code on disk: builder + receipt + runner)
  family   {"id": ..., "manifest_sha256": ...} of the sealed post-freeze injection family (= the prereg's cases.family)
  source   {"run_ids": [sorted, unique lab run ids]} (= MANIFEST.json "runs", which sentinelai.h3 writes from --runs)
  files    {"MANIFEST.json": sha256, "SHA256SUMS": sha256, "tasks.jsonl": sha256} of the sealed holdout

make() refuses before the seal exists and refuses any receipt it could not verify itself; write() creates the file
exclusively (never overwrites). Not here (later, owner-gated steps): the H3 freeze, the lab wrapper, the command that calls
make() / write() after the lab, the commit / publication of the receipt, and any check that the freeze commit predates the
lab runs. Nothing here runs a model, a lab, docker or sudo; this module only hashes and compares files that already exist
(and asks git, read-only, for the prereg at a validated commit).
"""
from __future__ import annotations

import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = "sentinelai.h3_receipt/v1"
CONFIG_PATH = re.compile(r"config/[A-Za-z0-9_.-]+\.json")
COMMIT_ID = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME = "BUILD_RECEIPT.json"
SEAL_FILES = ("MANIFEST.json", "SHA256SUMS", "tasks.jsonl")
KEYS = ("code", "family", "files", "prereg", "schema", "source")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha_file(path: str) -> str:
    with open(path, "rb") as fh:
        return _sha(fh.read())


def prereg_sha256(prereg: dict) -> str:
    """Canonical content hash of a prereg (key order / whitespace do not matter, every value does)."""
    return _sha(json.dumps(prereg, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def dumps(rec: dict) -> bytes:
    """The one canonical byte form of a receipt."""
    return json.dumps(rec, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8") + b"\n"


def make(prereg: dict, prereg_path: str, frozen_commit: str, code: dict, family: dict, run_ids: list, seal_dir: str,
         prereg_at=None) -> dict:
    """The receipt of a sealed holdout (post-build step; `code` = the code pins on disk now). Refuses (SystemExit) before
    the seal exists and whenever its own receipt would not verify: a receipt is never made to be fixed later."""
    missing = [f for f in SEAL_FILES if not os.path.isfile(os.path.join(seal_dir, f))]
    if missing:
        raise SystemExit(f"refusing to make an H3 receipt: holdout not sealed ({', '.join(missing)} missing)")
    rec = {"schema": SCHEMA,
           "prereg": {"path": prereg_path, "sha256": prereg_sha256(prereg), "frozen_commit": frozen_commit},
           "code": dict(sorted(code.items())), "family": dict(family), "source": {"run_ids": sorted(run_ids)},
           "files": {f: _sha_file(os.path.join(seal_dir, f)) for f in SEAL_FILES}}
    bad = refusals(dumps(rec), prereg, seal_dir, code, prereg_at=prereg_at)
    if bad:
        raise SystemExit("refusing to make an H3 receipt: " + "; ".join(bad))
    return rec


def write(rec: dict, seal_dir: str) -> str:
    """Exclusive create: a receipt is written once and never overwritten (FileExistsError)."""
    path = os.path.join(seal_dir, NAME)
    with open(path, "xb") as fh:
        fh.write(dumps(rec))
    return path


def refusals(raw: bytes | None, prereg: dict, seal_dir: str, code_now: dict, prereg_at=None) -> list[str]:
    """Refusal reasons (empty = the receipt binds this holdout to this prereg). Never raises on a malformed receipt."""
    if raw is None:
        return [f"no H3 build receipt ({NAME}): written once after the sealed lab + build, it binds the holdout to the "
                "prereg frozen before the lab"]
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        return [f"receipt is not JSON: {type(e).__name__}"]
    if not isinstance(rec, dict) or tuple(sorted(rec)) != KEYS or rec.get("schema") != SCHEMA:
        return [f"receipt schema: expected exactly the keys {list(KEYS)} with schema {SCHEMA!r}"]
    bad = []
    if raw != dumps(rec):
        bad.append("receipt bytes are not the canonical form (sentinelai.h3_receipt.dumps)")
    bad += _prereg_refusals(rec["prereg"], prereg, prereg_at or git_prereg_at)
    bad += _code_refusals(rec["code"], prereg, code_now)
    bad += _family_refusals(rec["family"], prereg)
    bad += _source_refusals(rec["source"], seal_dir)
    bad += _files_refusals(rec["files"], seal_dir)
    return bad


def _source_refusals(rs, seal_dir: str) -> list[str]:
    ids = rs.get("run_ids") if isinstance(rs, dict) and set(rs) == {"run_ids"} else None
    if not (isinstance(ids, list) and ids and all(isinstance(r, str) and r for r in ids) and ids == sorted(set(ids))):
        return ["receipt source: expected {run_ids: sorted, unique, non-empty run ids}"]
    try:
        with open(os.path.join(seal_dir, "MANIFEST.json"), encoding="utf-8") as fh:
            runs = json.load(fh).get("runs")
    except (OSError, ValueError, AttributeError) as e:
        return [f"receipt source: MANIFEST.json runs unreadable ({type(e).__name__})"]
    return [] if runs == ids else ["receipt source run_ids differ from MANIFEST.json runs"]


def _files_refusals(rf, seal_dir: str) -> list[str]:
    if not isinstance(rf, dict) or tuple(sorted(rf)) != SEAL_FILES or not all(_hex64(v) for v in rf.values()):
        return ["receipt files: expected exactly MANIFEST.json, SHA256SUMS, tasks.jsonl -> sha256"]
    bad = []
    for f in SEAL_FILES:
        path = os.path.join(seal_dir, f)
        if not os.path.isfile(path):
            bad.append(f"receipt files: {f} missing from the seal")
        elif _sha_file(path) != rf[f]:
            bad.append(f"receipt files: {f} sha256 differs from the sealed holdout")
    return bad


def _family_ok(f) -> bool:
    return isinstance(f, dict) and set(f) == {"id", "manifest_sha256"} and isinstance(f["id"], str) and bool(f["id"]) \
        and _hex64(f["manifest_sha256"])


def _family_refusals(rf, prereg: dict) -> list[str]:
    if not _family_ok(rf):
        return ["receipt family: expected exactly a non-empty id + manifest_sha256"]
    pin = (prereg.get("cases") or {}).get("family")
    if not _family_ok(pin):
        return ["H3 prereg does not pin the sealed family (cases.family: id + manifest_sha256)"]
    return [] if rf == pin else ["receipt family differs from the prereg's sealed family (cases.family)"]


def _hex64(x) -> bool:
    return isinstance(x, str) and bool(SHA256.fullmatch(x))


def _diff(a: dict, b: dict) -> list[str]:
    return sorted(f for f in set(a) | set(b) if a.get(f) != b.get(f))


def _code_refusals(rc, prereg: dict, code_now: dict) -> list[str]:
    if not isinstance(rc, dict) or not rc or not all(isinstance(k, str) and _hex64(v) for k, v in rc.items()):
        return ["receipt code: expected a non-empty {repo file: sha256} map"]
    bad = []
    d = _diff(rc, prereg.get("code_sha256") or {})
    if d:
        bad.append("receipt code differs from the prereg code_sha256 (not built by the frozen pins): " + ", ".join(d))
    d = _diff(rc, code_now)
    if d:
        bad.append("receipt code differs from the code on disk: " + ", ".join(d))
    return bad


def git_prereg_at(commit: str, path: str) -> dict | None:
    """The prereg as committed at `commit` (git show, read-only); None when git does not hold it. Callers pass only a
    validated 40-hex commit and a config/<name>.json path."""
    import subprocess
    try:
        b = subprocess.run(["git", "-C", HERE, "show", f"{commit}:{path}"], capture_output=True, check=True,
                           timeout=60).stdout
        p = json.loads(b.decode("utf-8"))
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError):
        return None
    return p if isinstance(p, dict) else None


def _prereg_refusals(rp, prereg: dict, prereg_at) -> list[str]:
    if not isinstance(rp, dict) or set(rp) != {"path", "sha256", "frozen_commit"}:
        return ["receipt prereg: expected exactly path, sha256, frozen_commit"]
    bad = []
    if rp["sha256"] != prereg_sha256(prereg):
        bad.append("receipt prereg sha256 differs from this prereg (built for another prereg version)")
    ok_path = isinstance(rp["path"], str) and bool(CONFIG_PATH.fullmatch(rp["path"]))
    ok_commit = isinstance(rp["frozen_commit"], str) and bool(COMMIT_ID.fullmatch(rp["frozen_commit"]))
    if not ok_path:
        bad.append("receipt prereg.path is not a config/<name>.json path")
    if not ok_commit:
        bad.append("receipt prereg.frozen_commit is not a 40-hex commit id")
    if ok_path and ok_commit:                 # git is asked only about validated values
        held = prereg_at(rp["frozen_commit"], rp["path"])
        if not isinstance(held, dict) or prereg_sha256(held) != rp["sha256"]:
            bad.append(f"receipt frozen_commit {rp['frozen_commit'][:12]} does not hold this prereg at {rp['path']}")
    return bad
