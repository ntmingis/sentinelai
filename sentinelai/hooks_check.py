"""D-181: check that the tracked pre-commit hook is really active.

Session 17: commit 9bb57a9 went in while the identity scan printed BLOCKED, because `core.hooksPath` was empty (the hook
had never been enabled) and the manual scan was piped into `tail -1`, losing its exit code. `make check-hooks` runs this
at session start; exit 1 means `make install-hooks` must be run before any commit.

  python -m sentinelai.hooks_check
"""
from __future__ import annotations

import os
import subprocess
import sys

EXPECTED = "tools/git-hooks"
HOOK = "pre-commit"
GATES = ("sentinelai.precommit", "unittest")


def problems(hooks_path: str, root: str) -> list[str]:
    """List of problems (empty = OK) for a configured core.hooksPath and the repo root."""
    out = []
    if hooks_path.strip() != EXPECTED:
        out.append(f"core.hooksPath is {hooks_path.strip()!r}, expected {EXPECTED!r} (run `make install-hooks`)")
    hook = os.path.join(root, EXPECTED, HOOK)
    if not os.path.isfile(hook):
        out.append(f"{EXPECTED}/{HOOK} missing")
        return out
    if not os.access(hook, os.X_OK):
        out.append(f"{EXPECTED}/{HOOK} is not executable")
    with open(hook, encoding="utf-8") as f:
        text = f.read()
    if "set -e" not in text:
        out.append(f"{EXPECTED}/{HOOK} lacks `set -e` (a failing gate would not stop the commit)")
    for g in GATES:
        if g not in text:
            out.append(f"{EXPECTED}/{HOOK} does not run {g}")
    if "--local-env-vars" not in text:
        out.append(f"{EXPECTED}/{HOOK} does not unset git's local env vars before the tests (GIT_INDEX_FILE leaks)")
    if "|" in text.replace("||", ""):
        out.append(f"{EXPECTED}/{HOOK} contains a pipe (may drop a gate's exit code)")
    return out


def main() -> int:
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
    hp = subprocess.run(["git", "config", "core.hooksPath"], capture_output=True, text=True).stdout
    errs = problems(hp, root)
    for e in errs:
        print(f"CHECK-HOOKS: {e}")
    print(f"CHECK-HOOKS: {'FAIL' if errs else 'OK'}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
