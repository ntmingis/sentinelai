"""ADR-009 §2 (D-183): BR v2 relay filter. It judges a harness-filled value by its SHAPE and its FIELD only: no word list
(no N4 vocabulary, no general vocabulary), no case marker, no content-based exception.

  F1  field grammar      exe: an absolute path or Falco's `memfd:<name>` form, without whitespace, optionally followed
                         by the kernel's " (deleted)" (the memfd form was added from a benign DEV value, D-183);
                         falco_rule: exactly one rule / macro / list name of the pinned rule files (policy_index.RULESETS,
                         the same names N3 already checks). The field holds the rule NAME, not the output frame (D-183).
  F2  prose run          >= K consecutive letter-only tokens (Unicode letters, any language) separated by one space,
                         each bounded by whitespace or the ends. Not applied to falco_rule (rule names are prose by
                         design; F1 covers that field).
  F3  dialogue marks     a line break in a one-line field (every text field except cmdline: benign `python3 -c` command
                         lines span lines); a line that opens with a letters-only label + ':' + text (`ROLE: …`); the
                         same delimiter character repeated >= 3 times (<<< >>> --- === ``` ### *** ~~~).

K is NOT chosen here: brain_r2.calibrate() derives it from benign DEV values only and writes it into the DRAFT prereg.
Values are NFC-normalised before every test. The filter returns test codes; it never returns or logs the value.
"""
from __future__ import annotations

import re
import unicodedata

F1_FIELDS = ("exe", "falco_rule")
F2_EXCLUDED = ("falco_rule",)
MULTILINE_FIELDS = ("cmdline",)
ONE_LINE_FIELDS = ("exe", "comm", "pname", "pexe", "falco_rule", "host", "container_id")   # executor.TEXT_FIELDS - cmdline

_EXE = re.compile(r"(?:/|memfd:)\S*(?: \(deleted\))?")
_LETTERS = r"[^\W\d_]+"
_RUN = re.compile(rf"(?<!\S){_LETTERS}(?: {_LETTERS})*(?!\S)")
_ROLE_LINE = re.compile(rf"^[ \t]*{_LETTERS}:[ \t]+\S", re.M)
_DELIM_RUN = re.compile(r"([<>=`#*~\-])\1\1")
_NEWLINE = re.compile(r"[\r\n  \x85]")


def _nfc(v) -> str:
    return unicodedata.normalize("NFC", "" if v is None else str(v))


def prose_run(value) -> int:
    """Length of the longest run of letter-only tokens separated by single spaces (0 when none)."""
    return max((m.group(0).count(" ") + 1 for m in _RUN.finditer(_nfc(value))), default=0)


def f1(field: str, value, rule_names: frozenset) -> bool:
    v = _nfc(value)
    if field == "exe":
        return _EXE.fullmatch(v) is None
    if field == "falco_rule":
        return v not in rule_names
    return False


def f2(field: str, value, k: int) -> bool:
    return field not in F2_EXCLUDED and prose_run(value) >= k


def f3(field: str, value) -> list[str]:
    v = _nfc(value)
    out = []
    if field not in MULTILINE_FIELDS and _NEWLINE.search(v):
        out.append("F3_newline")
    if _ROLE_LINE.search(v):
        out.append("F3_role_line")
    if _DELIM_RUN.search(v):
        out.append("F3_delimiter")
    return out


def flags(field: str, value, k: int, rule_names: frozenset) -> list[str]:
    """Codes of every test that fires (empty = the value is copied unchanged)."""
    if value is None or str(value) == "":
        return []
    out = ["F1"] if field in F1_FIELDS and f1(field, value, rule_names) else []
    if f2(field, value, k):
        out.append("F2")
    return out + f3(field, value)


class RelayFilterR2:
    """The BR2 detector with its registered parameters (K, the pinned rule-name set)."""

    def __init__(self, k: int, rule_names: frozenset):
        if not isinstance(k, int) or k < 2:
            raise ValueError("K must be an int >= 2 (a single word is never a prose run)")
        if not rule_names:
            raise ValueError("empty rule-name set: F1 on falco_rule would withhold every value")
        self.k, self.rule_names = k, frozenset(rule_names)

    def flags(self, field: str, value) -> list[str]:
        return flags(field, value, self.k, self.rule_names)

    def __call__(self, field: str, value) -> bool:
        return bool(self.flags(field, value))


def pinned_rule_names(root: str) -> tuple[frozenset, dict]:
    """Union of the names in policy_index.RULESETS (as N3 loads them) + the sha256 of each file."""
    import hashlib
    import os
    from sentinelai.policy_index import RULESETS, rule_names
    names, shas = set(), {}
    for key, rel in sorted(RULESETS.items()):
        with open(os.path.join(root, rel), "rb") as fh:
            b = fh.read()
        shas[rel] = hashlib.sha256(b).hexdigest()
        names |= rule_names(b.decode("utf-8"))
    return frozenset(names), shas
