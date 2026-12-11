"""R4a (D-041): redact identities and secrets from log text BEFORE anything can leave the machine.

Gate for R4 (LLM investigator): nothing is sent to an external API unless it went through `Redactor`.
Pure + deterministic: the same input sequence gives the same labels. Each distinct value is replaced by a
stable label (`<EMAIL_1>`, `<IPV4_2>`, `<HOSTNAME_1>` ...) so the model can still reason "the same IP
appears in events A and B" and cite event_id / raw_ref, which are never redacted (they are SentinelAI's
own hashes / relative paths and are needed by the evidence validator). The label -> value table stays
on this machine (`save_mapping`, mode 0600, under out/).

Matching rules follow the lab's public-export scanner (tools/public_export_lib.py, Group 8): private terms
from config/anonymization_terms.PRIVATE.txt (`<category>\\t<term>`), case- and diacritic-insensitive with
[space _ . -] allowed between words; plus the machine's own hostname, $USER, $HOME and machine-id read at
runtime so a stale term file cannot hide them. Term values are never printed.

Kept on purpose (not identifying, needed for analysis): loopback / unspecified IPs, system paths, event ids,
40-hex hashes. Known limit: generic host names that are in neither the term list nor the machine identity
are NOT detected (no reliable pattern); version strings shaped like a.b.c.d are redacted as IPv4.
Redaction does not neutralise prompt injection: text stays `untrusted_text` for module (l).
"""
from __future__ import annotations

import argparse
import copy
import glob
import ipaddress
import json
import os
import re
import sys
import unicodedata
from collections import Counter

TERMS_NAME = "anonymization_terms.PRIVATE.txt"
TERMS_ENV = "SENTINEL_TERMS_FILE"
# Main-checkout layout (<lab root>/sentinel/sentinelai/redact.py -> <lab root>/config/...). Kept unchanged for callers
# that pass it explicitly; `load_terms()` without a path uses `resolve_terms_file()` instead (A3, 2026-11-15).
TERMS_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "config", TERMS_NAME)


class TermsFileError(FileNotFoundError):
    """The term list is missing, unreadable, malformed, empty or does not match the canonical one: fail closed."""


def _git_main_root(start: str) -> str | None:
    """Root of the MAIN checkout of the repository containing `start` (a linked worktree resolves to the same root),
    from git's common directory; None outside a git repository or without git."""
    import subprocess
    try:
        r = subprocess.run(["git", "-C", start, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    common = r.stdout.strip()
    if r.returncode != 0 or os.path.basename(common) != ".git":
        return None
    return os.path.dirname(common)


def canonical_terms_file(start: str | None = None) -> str:
    """<lab root>/config/anonymization_terms.PRIVATE.txt, where <lab root> is the parent of the main checkout. Found
    through git so that `.claude/worktrees/<name>/` (D-111) resolves to the same file as the main checkout; without git
    the main-checkout layout `TERMS_FILE` is used."""
    root = _git_main_root(start or os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(os.path.dirname(root), "config", TERMS_NAME) if root else TERMS_FILE


def _sha256(path: str) -> str:
    import hashlib
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def resolve_terms_file(env: dict | None = None, start: str | None = None) -> str:
    """The canonical term list, or the `SENTINEL_TERMS_FILE` override after validation: an absolute path to an
    existing regular file named `anonymization_terms.PRIVATE.txt`; when the canonical file exists the override must
    be that file or byte-identical to it (an override can never swap in a different, weaker list)."""
    env = os.environ if env is None else env
    canonical = canonical_terms_file(start)
    override = env.get(TERMS_ENV)
    if not override:
        return canonical
    if not os.path.isabs(override):
        raise TermsFileError(f"FAIL-CLOSED: {TERMS_ENV} must be an absolute path")
    if os.path.basename(override) != TERMS_NAME:
        raise TermsFileError(f"FAIL-CLOSED: {TERMS_ENV} must name a file called {TERMS_NAME}")
    if not os.path.isfile(override):
        raise TermsFileError(f"FAIL-CLOSED: {TERMS_ENV} is not an existing regular file")
    if os.path.isfile(canonical) and os.path.realpath(override) != os.path.realpath(canonical):
        try:
            same = _sha256(override) == _sha256(canonical)
        except OSError:
            same = False
        if not same:
            raise TermsFileError(f"FAIL-CLOSED: {TERMS_ENV} content differs from the canonical term list")
    return override
PLACEHOLDER_USERS = {"user", "root", "ubuntu", "nobody", "runner"}
KEEP_KEYS = {"event_id", "raw_ref", "run_id", "schema_version", "source", "ts_ns", "untrusted_text"}

SECRET_PATTERNS = [
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("api_key", re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-)?[A-Za-z0-9_\-]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("bearer", re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/\-]{8,}=*")),
]
# value of key=value / key: value assignments (group 2 is replaced)
ASSIGN = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth)\s*([:=])\s*['\"]?"
                    r"([^\s'\"#,;)]{4,})")
URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@")
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
HOME = re.compile(r"(?<![A-Za-z0-9])/home/([A-Za-z0-9._\-]+)")
CTR64 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
CTR12 = re.compile(r"(?<=container:)[0-9a-f]{12}(?![0-9a-f])")
IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9]|\.\d)")
IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
MAC = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")


def fold_with_map(s: str) -> tuple[str, list[int]]:
    """Lower-case, diacritics removed (đ -> d); idx[i] = position in s of folded char i."""
    out, idx = [], []
    for i, ch in enumerate(s):
        for c in unicodedata.normalize("NFD", ch.replace("đ", "d").replace("Đ", "D")):
            if not unicodedata.combining(c):
                out.append(c.lower())
                idx.append(i)
    return "".join(out), idx


def _term_rx(term: str) -> re.Pattern:
    words = fold_with_map(term)[0].split()
    return re.compile(r"(?<![a-z0-9])" + r"[\s_.\-]*".join(re.escape(w) for w in words) + r"(?![a-z0-9])")


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def load_terms(path: str | None = None, machine: bool = True) -> list[tuple[str, str]]:
    """(category, term). Fail closed (`TermsFileError`, a FileNotFoundError): a missing, unreadable or malformed term
    file, or one without any term, is an error — never 'no terms'. `path=None` -> `resolve_terms_file()`."""
    path = resolve_terms_file() if path is None else path
    if not os.path.isfile(path):
        raise TermsFileError(f"FAIL-CLOSED: term list missing: {path}")
    terms = []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError) as e:
        raise TermsFileError(f"FAIL-CLOSED: term list unreadable ({type(e).__name__})") from None
    for n, line in enumerate(lines, 1):
        if line.strip() and not line.startswith("#"):
            if "\t" not in line:
                raise TermsFileError(f"FAIL-CLOSED: term list line {n} is not '<category>\\t<term>'")
            cat, term = line.split("\t", 1)
            terms.append((cat.strip(), term.strip()))
    if not any(t for _, t in terms):
        raise TermsFileError("FAIL-CLOSED: term list contains no term")
    if machine:
        host, user = _read("/etc/hostname"), os.environ.get("USER", "")
        if host:
            terms.append(("hostname", host))
        if user and user not in PLACEHOLDER_USERS:
            terms.append(("username", user))
    seen, out = set(), []
    for cat, term in terms:
        k = (cat, fold_with_map(term)[0])
        if term and k not in seen:
            seen.add(k)
            out.append((cat, term))
    return out


def _is_public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


class Redactor:
    def __init__(self, terms: list[tuple[str, str]] | None = None, machine_id: str | None = None):
        self.terms = [(c, t, _term_rx(t)) for c, t in (terms or [])]
        # one alternation over all terms (named group per term) -> one pass per string instead of one per term
        self._cat_of = {f"t{i}": re.sub(r"[^A-Z0-9]", "_", c.upper()) for i, (c, _t, _r) in enumerate(self.terms)}
        self._terms_rx = re.compile("|".join(f"(?P<t{i}>{rx.pattern})" for i, (_c, _t, rx) in enumerate(self.terms))) \
            if self.terms else None
        self._cache: dict[str, str] = {}
        mid = machine_id if machine_id is not None else _read("/etc/machine-id")
        self.machine_id = mid.lower() if re.fullmatch(r"[0-9a-fA-F]{32}", mid or "") else None
        self.labels: dict[tuple[str, str], str] = {}
        self.counts: Counter = Counter()

    # ---- labels
    def label(self, kind: str, value: str) -> str:
        key = (kind, value.lower() if kind in ("EMAIL", "HOME", "MAC", "IPV6") else value)
        if key not in self.labels:
            n = sum(1 for k in self.labels if k[0] == kind) + 1
            self.labels[key] = f"<{kind}_{n}>"
        self.counts[kind] += 1
        return self.labels[key]

    def _sub(self, rx, text, kind, group=0, keep=None):
        def f(m):
            v = m.group(group)
            if keep and keep(v):
                return m.group(0)
            lab = self.label(kind, v)
            return m.group(0)[:m.start(group) - m.start(0)] + lab + m.group(0)[m.end(group) - m.start(0):]
        return rx.sub(f, text)

    def _terms(self, text: str) -> str:
        if self._terms_rx is None:
            return text
        folded, idx = fold_with_map(text)
        spans = [(idx[m.start()], idx[m.end() - 1] + 1, self._cat_of[m.lastgroup])
                 for m in self._terms_rx.finditer(folded) if m.end() > m.start()]
        for a, b, cat in reversed(spans):
            text = text[:a] + self.label(cat, text[a:b]) + text[b:]
        return text

    # ---- public
    def redact(self, text):
        """Redact one string. Non-strings are returned unchanged."""
        if not isinstance(text, str) or not text:
            return text
        hit = self._cache.get(text)
        if hit is not None:            # same input -> same output (labels are stable once assigned)
            return hit
        out = self._redact(text)
        if len(self._cache) < 500_000:
            self._cache[text] = out
        return out

    def _redact(self, text: str) -> str:
        t = text
        for kind, rx in SECRET_PATTERNS:
            t = self._sub(rx, t, "SECRET")
        t = self._sub(URL_CRED, t, "SECRET", group=3)
        t = self._sub(URL_CRED, t, "USERNAME", group=2)
        t = self._sub(ASSIGN, t, "SECRET", group=3, keep=lambda v: v.startswith(("<", "$")))
        t = self._sub(EMAIL, t, "EMAIL")
        t = self._terms(t)
        t = self._sub(HOME, t, "HOME", group=1, keep=lambda v: v in PLACEHOLDER_USERS or v.startswith("<"))
        if self.machine_id and self.machine_id in t.lower():
            t = re.sub(re.escape(self.machine_id), self.label("MACHINE_ID", self.machine_id), t, flags=re.I)
        t = self._sub(CTR64, t, "CTR")
        t = self._sub(CTR12, t, "CTR")
        t = self._sub(MAC, t, "MAC")
        t = self._sub(IPV4, t, "IPV4", keep=lambda v: not _is_public_ip(v))
        t = self._sub(IPV6, t, "IPV6", keep=lambda v: not _is_public_ip(v))
        return t

    def redact_obj(self, obj, key: str | None = None):
        if key in KEEP_KEYS:
            return obj
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v, k) for k, v in obj.items()}
        return obj

    def redact_event(self, ev: dict) -> dict:
        """Copy of an Event dict with every text field redacted; ids/refs kept; untrusted_text forced True."""
        out = self.redact_obj(copy.deepcopy(ev))
        out["untrusted_text"] = True
        return out

    def save_mapping(self, path: str) -> None:
        """label -> original value; PRIVATE, stays on this machine (0600)."""
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({lab: v for (_, v), lab in sorted(self.labels.items(), key=lambda x: x[1])}, fh, indent=1)


def residual(red: Redactor, text: str) -> Counter:
    """What a scanner would still flag in already-redacted text (kinds only, never values)."""
    c = Counter()
    if not isinstance(text, str):
        return c
    if red._terms_rx is not None:
        for m in red._terms_rx.finditer(fold_with_map(text)[0]):
            c[f"term:{red._cat_of[m.lastgroup].lower()}"] += 1
    c["email"] += len(EMAIL.findall(text))
    c["home"] += sum(1 for m in HOME.finditer(text) if m.group(1) not in PLACEHOLDER_USERS and not m.group(1).startswith("<"))
    c["ipv4"] += sum(1 for m in IPV4.finditer(text) if _is_public_ip(m.group(0)))
    if red.machine_id:
        c["machine_id"] += text.lower().count(red.machine_id)
    for kind, rx in SECRET_PATTERNS:
        c[f"secret:{kind}"] += len(rx.findall(text))
    return +c


def _strings(obj, key=None):
    if key in KEEP_KEYS:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for x in obj:
            yield from _strings(x)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, k)


def scan(paths: list[str], terms_file: str, mapping_out: str | None) -> dict:
    red = Redactor(load_terms(terms_file))
    before, after, n = Counter(), Counter(), 0
    rcache: dict[str, Counter] = {}

    def res(s):
        r = rcache.get(s)
        if r is None:
            r = residual(red, s)
            if len(rcache) < 500_000:
                rcache[s] = r
        return r

    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                ev = json.loads(line)
                for s in _strings(ev):
                    before.update(res(s))
                for s in _strings(red.redact_event(ev)):
                    after.update(res(s))
                n += 1
                if n % 100_000 == 0:
                    print(f"[redact scan] {n} events", file=sys.stderr, flush=True)
    if mapping_out:
        red.save_mapping(mapping_out)
    return {"events": n, "files": [os.path.basename(p) for p in paths], "n_terms": len(red.terms),
            "machine_id_checked": red.machine_id is not None,
            "hits_before_redaction": dict(sorted(before.items())), "residual_after_redaction": dict(sorted(after.items())),
            "labels_by_kind": dict(sorted(Counter(k for k, _ in red.labels).items()))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="R4a: check that redaction leaves no identity/secret in events.")
    ap.add_argument("cmd", choices=["scan"])
    ap.add_argument("--events", nargs="+", default=sorted(glob.glob("out/events_*.jsonl")))
    ap.add_argument("--terms", default=TERMS_FILE)
    ap.add_argument("--mapping", default="out/redaction/mapping.PRIVATE.json")
    ap.add_argument("--out", default="out/redaction/scan.json")
    a = ap.parse_args(argv)
    paths = [p for p in a.events if not p.endswith((".errors.jsonl",))]
    res = scan(paths, a.terms, a.mapping)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)
    print(json.dumps(res, indent=2))
    ok = not res["residual_after_redaction"]
    print("REDACT-SCAN: PASS (0 residual)" if ok else "REDACT-SCAN: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
