"""D-142 helper (not a test module): registered code of a FINISHED, frozen experiment must stay recoverable.

After experiment D-a changed shared files (policy.py, executor.py, ...), `experiment_c.plan` on the C / e4 preregs reports
code-hash drift for those files. That drift is expected for runs that already finished; what must hold instead:
  - no mismatch other than code hashes (arm fingerprints, policy versions, tasks are unchanged), and
  - every registered code hash equals the file at the commit that froze the prereg (so the registered run is reproducible
    from git).
"""
import hashlib
import os
import subprocess

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def file_at(commit: str, path: str) -> bytes | None:
    try:
        return subprocess.run(["git", "-C", HERE, "show", f"{commit}:{path}"], capture_output=True, check=True,
                              timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def unrecoverable(code_sha256: dict, commit: str) -> list[str]:
    bad = []
    for f, want in sorted(code_sha256.items()):
        b = file_at(commit, f)
        if b is None or hashlib.sha256(b).hexdigest() != want:
            bad.append(f)
    return bad


def non_code(mismatches: list[str]) -> list[str]:
    return [m for m in mismatches if not m.startswith("code ")]
