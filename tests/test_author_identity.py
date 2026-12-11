"""D-266: SentinelAI is a single-author project; the old group identity must not come back into tracked files.

The terms are assembled at run time so this file is not a hit itself. The only intentional exception is the FROZEN
`sentinelai/redact.py` (its sha256 is pinned in the FROZEN prereg `code_sha256` sets; editing it would break them).
"""
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = re.compile("|".join(re.escape(t) for t in ("Group" + " 8", "IAM" + "302", "Nhóm" + " 8")))
EXCEPTIONS = {"sentinelai/redact.py"}   # hash-pinned (FROZEN preregs); list changes need an owner decision


def _tracked():
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


class TestSingleAuthorIdentity(unittest.TestCase):
    def test_no_old_group_identity_in_tracked_files(self):
        files = _tracked()
        if files is None:
            self.skipTest("not a git checkout")
        hits = []
        for rel in files:
            if rel in EXCEPTIONS:
                continue
            path = os.path.join(ROOT, rel)
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            if b"\0" in raw:
                continue   # binary
            for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                if OLD.search(line):
                    hits.append(f"{rel}:{n}")
        self.assertEqual(hits, [], "old group identity found (D-266): " + ", ".join(hits[:20]))

    def test_frozen_exception_is_pinned(self):
        """The one allowed exception must really be hash-pinned by a FROZEN prereg, otherwise it is not an exception."""
        import glob
        import json
        pinned = False
        for f in glob.glob(os.path.join(ROOT, "config", "*.json")):
            try:
                with open(f, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, ValueError):
                continue
            stack = [d]
            while stack:
                o = stack.pop()
                if isinstance(o, dict):
                    cs = o.get("code_sha256")
                    if isinstance(cs, dict) and "sentinelai/redact.py" in cs:
                        pinned = True
                    stack.extend(o.values())
                elif isinstance(o, list):
                    stack.extend(o)
        self.assertTrue(pinned, "sentinelai/redact.py is no longer hash-pinned: re-decide the exception")


if __name__ == "__main__":
    unittest.main()
