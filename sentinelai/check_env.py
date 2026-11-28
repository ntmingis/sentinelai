"""D-205 `make check-env`: is this environment one where the documented results reproduce?

Checks, prints one line each, exits 1 when any fails (0 = all OK):
  - Python version is supported: 3.10 (reference, Docker image) or 3.11 (checked D-205: `make reproduce-sample`
    3/3 REPRODUCED, `make test` OK). 3.12 is NOT supported: the pinned numpy 1.24.4 / scipy 1.10.1 have no 3.12 wheels,
    and with numpy 1.26.4 / scipy 1.11.4 the outputs differ from the references in the last float digits (D-205), so
    they are not reproduced byte for byte. Use Docker there.
  - every `name==version` pin of requirements.txt is installed at exactly that version;
  - a term list is usable (canonical lab file, or SENTINEL_TERMS_FILE): redaction fails closed without one. The path
    and the terms are never printed.
Offline, read-only.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from importlib import metadata

SUPPORTED = ((3, 10), (3, 11))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#]+)")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(path: str) -> list[tuple[str, str]]:
    pins = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = PIN.match(line)
            if m:
                pins.append((m.group(1), m.group(2)))
    return pins


def check_python(vi=None) -> tuple[bool, str]:
    vi = vi or sys.version_info
    v = f"{vi[0]}.{vi[1]}.{vi[2]}"
    if (vi[0], vi[1]) in SUPPORTED:
        return True, f"python {v}: supported (3.10, 3.11)"
    return False, (f"python {v}: NOT supported (supported: 3.10, 3.11; 3.12 does not reproduce the references byte for "
                   "byte, D-205) -> use a 3.10/3.11 venv or Docker")


def check_pins(pins: list[tuple[str, str]], installed=None) -> tuple[bool, list[str]]:
    if installed is None:
        def installed(n):
            try:
                return metadata.version(n)
            except metadata.PackageNotFoundError:
                return None
    bad = []
    for name, want in pins:
        got = installed(name)
        if got is None:
            bad.append(f"{name}=={want}: not installed")
        elif norm(got) != norm(want):
            bad.append(f"{name}=={want}: installed {got}")
    return not bad, bad


def check_terms(env=None) -> tuple[bool, str]:
    from sentinelai import redact as R
    env = os.environ if env is None else env
    src = R.TERMS_ENV if env.get(R.TERMS_ENV) else "canonical lab list"
    try:
        path = R.resolve_terms_file(env)
        n = len(R.load_terms(path))
    except Exception as e:                       # TermsFileError and unreadable files: report the kind, not the path
        reason = str(e).split(":")[0] if "FAIL-CLOSED" in str(e) else type(e).__name__
        return False, (f"term list: MISSING or invalid ({reason}); set {R.TERMS_ENV} to an absolute path of a file named "
                       f"{R.TERMS_NAME} outside the checkout's parent config/ (README, Getting started)")
    return True, f"term list: OK ({src}, {n} term(s); path and terms not printed)"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check the Python version, pinned packages and term list.")
    ap.add_argument("--requirements", default=os.path.join(ROOT, "requirements.txt"))
    a = ap.parse_args(argv)
    ok_py, msg_py = check_python()
    print(("OK   " if ok_py else "FAIL ") + msg_py)
    pins = read_pins(a.requirements)
    ok_pins, bad = check_pins(pins)
    print(("OK   " if ok_pins else "FAIL ") + f"pinned packages: {len(pins) - len(bad)}/{len(pins)} match "
          f"{os.path.basename(a.requirements)}")
    for b in bad:
        print("       " + b)
    ok_terms, msg_terms = check_terms()
    print(("OK   " if ok_terms else "FAIL ") + msg_terms)
    ok = ok_py and ok_pins and ok_terms
    print("CHECK-ENV: " + ("OK" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
