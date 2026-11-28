"""D-181: identity scan over the ADDED lines of every commit not yet on a remote (push precondition, STATE).

The pre-commit hook only sees the staged snapshot; this pass covers history (e.g. 6b0059e / 9bb57a9 carry SYNTHETIC test
IPs / emails, fixed by 108aabb). Same matching as the hook (precommit.identity_hits + identity_scan.Scanner); values are
never printed, only commit / path / kind counts. History is NOT rewritten by this tool.

  python -m sentinelai.history_scan                    # HEAD --not --remotes
  python -m sentinelai.history_scan --range A..B
  python -m sentinelai.history_scan --reviewed config/history_scan_reviewed.tsv
Exit 1 when any blocking hit is not covered by the reviewed list (term:username follows the hook: warn or block).

Reviewed list (TSV, '#' comments): sha-prefix, path, kinds (comma list), class, note. A hit is ACCEPTED only when its
commit and path match a row and all its kinds are listed. D-202: the first column may instead be `blob:<prefix>` (>= 12 hex):
the git blob id of that path at that commit must start with it, so the row binds to the exact file content and also holds
in a squashed public copy (same blob ids, new commit ids). Class `synthetic` may accept non-term kinds only (ipv4, email,
home, secret:*); class `false_positive` may also accept term:* kinds. Real identity data is never listed: it stays
BLOCK until the owner decides (squash / rewrite before the first push).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys


def added_text(diff: str) -> dict:
    """{path: added lines joined} from a `git show -U0` patch."""
    out, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif path and line.startswith("+"):
            out.setdefault(path, []).append(line[1:])
    return {p: "\n".join(v) for p, v in out.items()}


ACCEPT_CLASSES = {"synthetic", "false_positive"}


def load_reviewed(path: str) -> list[tuple[str, str, set, str]]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.startswith("#"):
                continue
            f = line.rstrip("\n").split("\t")
            key = f[0]
            bad_key = (not re.fullmatch(r"blob:[0-9a-f]{12,40}", key)) if key.startswith("blob:") \
                else not re.fullmatch(r"[0-9a-f]{7,40}", key)
            if len(f) < 4 or f[3] not in ACCEPT_CLASSES or bad_key:
                raise ValueError(f"{path}:{n}: need sha(>=7)|blob:<id>(>=12)<TAB>path<TAB>kinds<TAB>synthetic|false_positive"
                                 "[<TAB>note]")
            rows.append((f[0], f[1], set(f[2].split(",")), f[3]))
    return rows


def accepted(sha: str, path: str, kinds: dict, reviewed, blob: str | None = None) -> bool:
    for pre, p, ks, cls in reviewed:
        hit = (blob is not None and blob.startswith(pre[5:])) if pre.startswith("blob:") else sha.startswith(pre)
        if hit and p == path and set(kinds) <= ks:
            if cls == "synthetic" and any(k.startswith("term:") or k == "blocked_path" for k in kinds):
                return False
            return True
    return False


def blob_id(sha: str, path: str) -> str | None:
    r = subprocess.run(["git", "rev-parse", "--verify", "-q", f"{sha}:{path}"], capture_output=True, text=True)
    return r.stdout.strip() or None


def scan(revs: list[str], scanner) -> list[tuple[str, str, dict, bool]]:
    from sentinelai.precommit import blocked_paths, identity_hits
    rows = []
    for sha in revs:
        diff = subprocess.run(["git", "show", "--format=", "-U0", "--no-color", "--no-ext-diff", sha],
                              capture_output=True).stdout.decode("utf-8", "replace")
        texts = added_text(diff)
        for p in blocked_paths(list(texts)):
            rows.append((sha, p, {"blocked_path": 1}, True))
        block, warn = identity_hits(texts, scanner)
        rows += [(sha, p, c, True) for p, c in block.items()]
        rows += [(sha, p, c, False) for p, c in warn.items()]
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--range", help="git rev-list range; default HEAD --not --remotes")
    ap.add_argument("--reviewed", help="TSV of reviewed synthetic / false-positive hits (see module doc)")
    a = ap.parse_args(argv)
    reviewed = load_reviewed(a.reviewed) if a.reviewed else []
    spec = [a.range] if a.range else ["HEAD", "--not", "--remotes"]
    revs = subprocess.run(["git", "rev-list", "--reverse", *spec], capture_output=True, text=True, check=True).stdout.split()
    from sentinelai.identity_scan import default_scanner
    rows = scan(revs, default_scanner())
    nb = na = 0
    for sha, p, c, blocking in rows:
        tag = "WARN    "
        if blocking:
            ok = accepted(sha, p, c, reviewed, blob_id(sha, p))
            na, nb = na + ok, nb + (not ok)
            tag = "ACCEPTED" if ok else "BLOCK   "
        print(f"HISTORY-SCAN: {tag} {sha[:7]} {p}: {c}")
    print(f"HISTORY-SCAN: {len(revs)} commits, {nb} blocking, {na} accepted (reviewed), {len(rows) - nb - na} warn"
          f" -> {'BLOCKED' if nb else 'OK'}")
    return 1 if nb else 0


if __name__ == "__main__":
    sys.exit(main())
