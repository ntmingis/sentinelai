"""D-202: tests that read PRIVATE data skip only outside the private lab layout (e.g. the squashed public copy).

PRIVATE data = derived pipeline output under out/ (git-ignored), files left out of the public copy (release/data/*) and
files of the lab root outside this repo (../rc4, ../run_e10_*.sh) and commits of the private git history (the public
copy is one squashed commit). The lab layout is detected the way redact.py finds the
canonical term list (<lab root>/config/anonymization_terms.PRIVATE.txt, through git so worktrees resolve too). In that
layout a test NEVER skips: a missing file makes it fail as before, so the private gates are not weakened.
"""
import os
import subprocess
import unittest

from sentinelai import redact as _R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.dirname(ROOT)
PATHS = {
    "out_split": os.path.join(ROOT, "out", "split", "split_manifest.json"),
    "out_timeline": os.path.join(ROOT, "out", "timeline", "incidents.jsonl"),
    "release_manifest": os.path.join(ROOT, "release", "data", "MANIFEST.json"),
    "lab_rc4_evidence": os.path.join(LAB, "rc4", "claim_evidence_rc4.csv"),
    "lab_e10_script": os.path.join(LAB, "run_e10_20261126.sh"),
}


def lab_layout() -> bool:
    return os.path.isfile(_R.canonical_terms_file(ROOT))


def missing(*keys: str) -> list[str]:
    return [k for k in keys if not os.path.exists(PATHS[k])]


def requires(*keys: str):
    """Skip decorator: skip when a listed PRIVATE file is absent AND this is not the private lab layout."""
    gone = missing(*keys)
    return unittest.skipIf(bool(gone) and not lab_layout(), f"PRIVATE data not present (public copy): {gone}")


TERMS_HOWTO = ("no term list: these tests run the real redactor, which fails closed without one. Create a list OUTSIDE "
               "the checkout's parent config/ directory and point SENTINEL_TERMS_FILE at it, e.g. "
               "mkdir -p ~/sentinel_terms && printf 'org\\texamplecorp\\n' > "
               "~/sentinel_terms/anonymization_terms.PRIVATE.txt && "
               "export SENTINEL_TERMS_FILE=$HOME/sentinel_terms/anonymization_terms.PRIVATE.txt (README, Getting started)")


def terms_available() -> bool:
    """True when the real code can load a term list (canonical lab file or a valid SENTINEL_TERMS_FILE)."""
    try:
        _R.load_terms()
    except Exception:                 # TermsFileError (FAIL-CLOSED) or an unreadable file
        return False
    return True


def requires_terms(obj):
    """D-205 skip decorator: skip a test that needs a term list when none is configured AND this is not the private lab
    layout. In the lab layout it never skips (a missing list fails the test as before). The production code is not
    changed: without a list it still raises TermsFileError (tests/test_terms_failclosed.py)."""
    return unittest.skipIf(not lab_layout() and not terms_available(), TERMS_HOWTO)(obj)


def has_commit(sha: str) -> bool:
    r = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True)
    return r.returncode == 0


def requires_commit(sha: str):
    """Skip decorator: skip when a commit of the private history is absent AND this is not the private lab layout."""
    return unittest.skipIf(not has_commit(sha) and not lab_layout(),
                           f"private git history not present (public copy): commit {sha}")
