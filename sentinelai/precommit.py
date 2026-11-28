"""AUTOPLAN A1 / D-056 (c): pre-commit checks without the `pre-commit` package (tracked hook tools/git-hooks/pre-commit,
enable with `make install-hooks`).

  1. blocked paths: nothing staged under out/, raw_recovery/, rag/raw/, docs/report/build/, release/data/ (except its
     MANIFEST), and no *.PRIVATE.* / anonymization-term / secret-looking file name;
  2. identity scan (identity_scan.Scanner, D-178): staged text must not contain a term from the owner's private term list
     (kinds only are printed); since D-182 every kind blocks, including term:username (was a warning, D-065);
     only the D-077 host-only design addresses (192.168.56.0, 192.168.56.1), 0.0.0.0 and the /24 netmask are exempt;
  3. if any detections/sigma file is staged: `rule_quality check` (fixtures + metadata + ATT&CK tags).
The full `make test` runs afterwards in the hook script.

  python -m sentinelai.precommit            # reads `git diff --cached --name-only`
"""
from __future__ import annotations

import re
import subprocess
import sys

BLOCKED = re.compile(r"^(out/|raw_recovery/|rag/raw/|docs/report/build/|release/data/(?!MANIFEST\.json$))")
PRIVATE = re.compile(r"(\.PRIVATE\.|anonymization_terms|\.env$|id_rsa|\.pem$|\.key$)", re.I)


def blocked_paths(paths: list[str]) -> list[str]:
    return [p for p in paths if BLOCKED.match(p) or PRIVATE.search(p)]


ALLOWED_IPV4 = re.compile(r"\b(?:192\.168\.56\.(?:0|1)|0\.0\.0\.0|255\.255\.255\.0)\b")   # D-077 constants + /24 netmask only
WARN_ONLY: tuple = ()   # D-182 (Q-D178-1): term:username now BLOCKS; D-065 warned only, D-178 scanner brought false hits to 0


def identity_hits(texts: dict, redactor) -> tuple[dict, dict]:
    """({path: {kind: n}} blocking, {path: {kind: n}} warnings) for staged texts; values are never returned.
    D-178: terms are matched by identity_scan.Scanner (login / host name with diacritics kept, optional private phrase
    exemptions); a bare Redactor is wrapped without phrases."""
    from sentinelai.identity_scan import Scanner
    sc = redactor if isinstance(redactor, Scanner) else Scanner(redactor)
    block, warn = {}, {}
    for p, t in texts.items():
        c = sc.residual(ALLOWED_IPV4.sub("<allowed-ip>", t))
        w = {k: c.pop(k) for k in WARN_ONLY if k in c}
        if c:
            block[p] = dict(c)
        if w:
            warn[p] = w
    return block, warn


def main() -> int:
    staged = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], capture_output=True,
                            text=True, check=True).stdout.split()
    bad = blocked_paths(staged)
    for p in bad:
        print(f"PRE-COMMIT: blocked path staged: {p}")
    from sentinelai.identity_scan import default_scanner
    texts = {}
    for p in staged:
        if p not in bad:
            blob = subprocess.run(["git", "show", f":{p}"], capture_output=True).stdout
            try:
                texts[p] = blob.decode("utf-8")
            except UnicodeDecodeError:
                continue
    hits, warns = identity_hits(texts, default_scanner())
    for p, c in hits.items():
        print(f"PRE-COMMIT: identity/secret pattern in {p}: {c}")
    for p, c in warns.items():
        print(f"PRE-COMMIT: WARN (check by eye, may be a common word) {p}: {c}")
    rc = 0
    if any(p.startswith("detections/sigma/") for p in staged):
        from sentinelai.rule_quality import check
        errs, _ = check("detections/sigma")
        for e in errs:
            print(f"PRE-COMMIT: rule quality: {e}")
        rc = bool(errs)
    ok = not bad and not hits and not rc
    print(f"PRE-COMMIT: {'OK' if ok else 'BLOCKED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
