"""D-178 — identity scan for TEXT WE WRITE (commits, docs), without false hits from Vietnamese words.

`redact.residual()` folds diacritics and matches every term as a bare word. That is right for the agent pipeline (redact.py
is pinned by the frozen preregs and is NOT changed here), but on Vietnamese prose the machine login name collides with
ordinary words: the pronoun "mình" folds to the same letters, and some compounds contain the very same ASCII syllable.
This scanner differs from `residual()` in the term part only:

  1. an IDENTIFIER term (category username / hostname, one ASCII token) is matched on the text as written: case-insensitive,
     diacritics kept, no letter / digit / combining mark on either side. Every other term (human names) keeps the folded
     match of redact.py, so "Nguyễn" still catches "Nguyen";
  2. optional exact phrases from `not_identity_phrases.PRIVATE.txt` (next to the term list; one phrase per line, >= 2 words,
     NFC): a term hit lying entirely inside one of them is not counted. A missing file means no exemption. Non-NFC text gets
     no exemption.

Every non-term kind (email, home, ipv4, machine id, secrets) is counted exactly as `redact.residual()` counts it.
"""
from __future__ import annotations

import os
import re
import unicodedata
from collections import Counter

from sentinelai import redact as R

IDENTIFIER_CATS = {"username", "hostname"}
PHRASES_NAME = "not_identity_phrases.PRIVATE.txt"
_ASCII_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]*")
_LB, _LA = r"(?<![^\W_])(?<![̀-ͯ])", r"(?![^\W_])(?![̀-ͯ])"


class PhrasesFileError(ValueError):
    pass


def is_identifier(cat: str, term: str) -> bool:
    return cat.strip().lower() in IDENTIFIER_CATS and bool(_ASCII_TOKEN.fullmatch(term))


def phrases_file(terms_file: str | None = None) -> str:
    return os.path.join(os.path.dirname(terms_file or R.resolve_terms_file()), PHRASES_NAME)


def load_phrases(path: str) -> list[str]:
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            p = line.strip()
            if not p or p.startswith("#"):
                continue
            if len(p.split()) < 2:
                raise PhrasesFileError(f"{PHRASES_NAME} line {n}: a phrase needs at least two words (no blanket exemption)")
            if not unicodedata.is_normalized("NFC", p):
                raise PhrasesFileError(f"{PHRASES_NAME} line {n}: not NFC")
            out.append(p)
    return out


class Scanner:
    def __init__(self, red: R.Redactor, phrases: list[str] = ()):
        self.red = red
        cat = {f"t{i}": re.sub(r"[^A-Z0-9]", "_", c.upper()) for i, (c, _t, _r) in enumerate(red.terms)}
        folded = [(i, rx.pattern) for i, (c, t, rx) in enumerate(red.terms) if not is_identifier(c, t)]
        ident = sorted(((i, t) for i, (c, t, _r) in enumerate(red.terms) if is_identifier(c, t)),
                       key=lambda x: -len(x[1]))           # longest first: "host-pc" beats its prefix "host"
        self._cat = cat
        self._folded = re.compile("|".join(f"(?P<t{i}>{p})" for i, p in folded)) if folded else None
        self._ident = re.compile("|".join(f"(?P<t{i}>{_LB}{re.escape(t)}{_LA})" for i, t in ident), re.I) \
            if ident else None
        self.phrases = list(phrases)
        self._phr = re.compile("|".join(_LB + r"\s+".join(re.escape(w) for w in p.split()) + _LA for p in self.phrases),
                               re.I) if self.phrases else None

    def term_spans(self, text: str) -> list[tuple[int, int, str]]:
        spans = []
        if self._folded is not None:
            folded, idx = R.fold_with_map(text)
            spans += [(idx[m.start()], idx[m.end() - 1] + 1, self._cat[m.lastgroup])
                      for m in self._folded.finditer(folded) if m.end() > m.start()]
        if self._ident is not None:
            spans += [(m.start(), m.end(), self._cat[m.lastgroup]) for m in self._ident.finditer(text) if m.end() > m.start()]
        if self._phr is not None and spans and unicodedata.is_normalized("NFC", text):
            ok = [(m.start(), m.end()) for m in self._phr.finditer(text)]
            spans = [s for s in spans if not any(a <= s[0] and s[1] <= b for a, b in ok)]
        out, end = [], -1
        for a, b, c in sorted(spans, key=lambda s: (s[0], -s[1])):
            if a >= end:
                out.append((a, b, c))
                end = b
        return out

    def residual(self, text: str) -> Counter:
        """Same kinds as redact.residual(); only the term:* counts come from this scanner (values never returned)."""
        if not isinstance(text, str):
            return Counter()
        c = Counter({k: v for k, v in R.residual(self.red, text).items() if not k.startswith("term:")})
        for _a, _b, cat in self.term_spans(text):
            c[f"term:{cat.lower()}"] += 1
        return +c


def default_scanner(terms_file: str | None = None) -> Scanner:
    tf = terms_file or R.resolve_terms_file()
    return Scanner(R.Redactor(R.load_terms(tf)), load_phrases(phrases_file(tf)))
