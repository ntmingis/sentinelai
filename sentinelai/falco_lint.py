"""D-073 Layer 1: static checks of Falco rule files (UNTRUSTED input). Nothing is executed; no condition text or value
is copied into findings (only item names, file names and codes), so a report can be shared without disclosing rules.

Required rule keys and priorities come from the PINNED Falco docs (`falcodoc_rules_basic_elements`, R3/D-042):
rule, condition, desc, output, priority; priority in emergency, alert, critical, error, warning, notice,
informational, debug (case-insensitive). `info` is accepted as an alias because the pinned upstream rules themselves
use it (6 rules in falco-rules 5.2.0) — reported as INFO, not as an error.

Codes (level):
  E_TOP_LEVEL     file is not a list of items                                   (ERROR)
  E_ITEM          item with several rule/macro/list names or a non-string name  (ERROR)
  W_UNKNOWN_ITEM  item with no rule/macro/list and an unknown top-level key     (WARN)
  E_MISSING_KEY   rule without a required key (not for append/override items)   (ERROR)
  E_PRIORITY      priority not in the documented set                            (ERROR)
  E_PARSE         condition does not parse (or exceeds parser limits)           (ERROR)
  E_APPEND_UNDEFINED  append/override of a name not defined earlier             (ERROR)
  W_DUPLICATE     same name defined twice in one file without append/override   (WARN)
  W_UNDEFINED_REF bare identifier in a condition that is no defined macro       (WARN; may be a boolean field)
  W_UNKNOWN_TECHNIQUE  ATT&CK tag Tnnnn not in the pinned ATT&CK                (WARN)
  W_DUPLICATE_CONDITION  two enabled rules with the same normalised condition   (WARN, INFERRED; not a shadow proof)
  W_SUBSUMED      every match of this rule is also a match of another enabled rule (macros expanded, DNF branch
                  inclusion; INFERRED and sound only syntactically: semantic implications such as `startswith /a/b`
                  implying `startswith /a` are not recognised). Falco evaluates every rule, so this means duplicate
                  alerts, not a rule that never fires                                            (WARN)
  I_REDEFINED     name redefined in a later file without append/override (replaces the earlier one)  (INFO)
  I_NO_TECHNIQUE  rule without any ATT&CK technique tag                         (INFO)
  I_PRIORITY_ALIAS  priority `info`                                             (INFO)
  I_SUBSUMPTION_INCOMPLETE  the subsumption check stopped at its work budget: overlaps among the remaining rules were
                  NOT checked (absence of W_SUBSUMED proves nothing for them)                    (INFO)
Limitation: subsumption is syntactic (literal inclusion after macro expansion); rules whose DNF exceeds the branch cap
are skipped and counted in I_SUBSUMPTION_SKIPPED. D-095: the check uses an inverted literal index (same answers as the
pairwise definition) and a work budget, because untrusted input may hold tens of thousands of rules.
"""
from __future__ import annotations

import collections
import json
import re

from sentinelai.exception_audit import MAX_BRANCHES, ParseError, dnf, load_rules_from_docs, parse_condition, tokenize

REQUIRED_RULE_KEYS = ("condition", "desc", "output", "priority")
MAX_SUBSUMPTION_WORK = 20_000_000     # D-095: index postings visited by the subsumption check (all rules together)
MAX_NAMES_IN_DETAIL = 100             # D-095: >= 100 names always exceed the 200-char detail (each takes >= 3 chars
                                      # with its ", " separator; at most one name is empty), so the text is unchanged
PRIORITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")
PRIORITY_ALIASES = ("info",)
META_KEYS = ("required_engine_version", "required_plugin_versions")   # documented non-rule items
TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def safe_reason(e: Exception) -> str:
    """Error class only: drop anything after ':' or ',' (the tokenizer/parser quote rule text there)."""
    return re.split(r"[:,]", str(e), maxsplit=1)[0].strip()[:80] or type(e).__name__


def _refs(node, out: set) -> None:
    kind = node[0]
    if kind in ("and", "or"):
        for p in node[1]:
            _refs(p, out)
    elif kind == "not":
        _refs(node[1], out)
    elif kind == "ref":
        out.add(node[1])


def _norm(cond: str) -> str:
    try:
        return " ".join(f"{k}:{v}" for k, v in tokenize(cond))
    except ParseError:
        return cond


def lint(named_docs: list, attack: dict | None = None, spans: dict | None = None) -> list[dict]:
    """named_docs = [(source, parsed docs)] in load order. Returns findings sorted by (source, item, code).
    `spans` (D-106, optional): {source: [(first, last) line of each top-level item]}; when given every finding tied
    to an item gets `line` = "source:first-last" (findings without an item get None). Without it the output is
    unchanged."""
    out = []
    where: dict = {}                                   # (source, item name) -> "source:first-last"
    cur: dict = {}

    def loc(source, n):
        sp = (spans or {}).get(source)
        return f"{source}:{sp[n][0]}-{sp[n][1]}" if sp and n < len(sp) else None

    def add(level, code, source, item=None, detail=""):
        f = {"level": level, "code": code, "source": source, "item": item, "detail": detail}
        if spans is not None:
            f["line"] = cur.get("line") if cur.get("key") == (source, item) else where.get((source, item))
        out.append(f)

    defined: dict[str, dict[str, str]] = {"rule": {}, "macro": {}, "list": {}}
    rules = []                                     # (source, name, condition) of final definitions
    for source, docs in named_docs:
        if not isinstance(docs, list):
            add("ERROR", "E_TOP_LEVEL", source, None, "top level must be a list of rule/macro/list items")
            continue
        seen_here: dict[tuple, int] = {}
        for n, it in enumerate(docs):
            if not isinstance(it, dict):
                continue
            kinds = [k for k in ("rule", "macro", "list") if k in it]
            cur.update(key=(source, f"#{n}"), line=loc(source, n))
            if not kinds:
                unknown = sorted(str(k) for k in it if k not in META_KEYS)
                if unknown:
                    add("WARN", "W_UNKNOWN_ITEM", source, f"#{n}", "unknown top-level item key(s)")
                continue
            if len(kinds) != 1 or not isinstance(it[kinds[0]], str):
                add("ERROR", "E_ITEM", source, f"#{n}", "needs exactly one string rule/macro/list name")
                continue
            kind, name = kinds[0], it[kinds[0]]
            cur.update(key=(source, name), line=loc(source, n))
            if not (bool(it.get("append")) or isinstance(it.get("override"), dict)):
                where.setdefault((source, name), loc(source, n))
            appending = bool(it.get("append")) or isinstance(it.get("override"), dict)
            if appending:
                if name not in defined[kind]:
                    add("ERROR", "E_APPEND_UNDEFINED", source, name, f"append/override of undefined {kind}")
            else:
                if (kind, name) in seen_here:
                    add("WARN", "W_DUPLICATE", source, name, f"{kind} defined twice in this file")
                elif name in defined[kind]:
                    add("INFO", "I_REDEFINED", source, name, f"{kind} first defined in {defined[kind][name]}")
                seen_here[(kind, name)] = n
                defined[kind][name] = source
            if kind in ("rule", "macro") and "condition" in it:
                try:
                    parse_condition(str(it["condition"]))
                except ParseError as e:
                    add("ERROR", "E_PARSE", source, name, safe_reason(e))
            if kind != "rule" or appending:
                continue
            for k in REQUIRED_RULE_KEYS:
                if k not in it:
                    add("ERROR", "E_MISSING_KEY", source, name, f"missing `{k}`")
            pr = str(it.get("priority", "")).strip().lower()
            if "priority" in it and pr not in PRIORITIES:
                if pr in PRIORITY_ALIASES:
                    add("INFO", "I_PRIORITY_ALIAS", source, name, f"priority `{pr}` (alias; docs list `informational`)")
                else:
                    add("ERROR", "E_PRIORITY", source, name, "priority not in the documented set")
            tags = it.get("tags") if isinstance(it.get("tags"), list) else []
            techs = [str(t) for t in tags if TECH.match(str(t))]
            if not techs:
                add("INFO", "I_NO_TECHNIQUE", source, name, "no ATT&CK technique tag")
            elif attack is not None:
                for t in techs:
                    if t not in attack:
                        add("WARN", "W_UNKNOWN_TECHNIQUE", source, name, f"{t} not in pinned ATT&CK")
            if it.get("enabled", True) is not False and "condition" in it:
                rules.append((source, name, str(it["condition"])))
    cur.clear()
    # cross-file checks on final definitions
    macros = set(defined["macro"])
    for source, name, cond in rules:
        try:
            ast = parse_condition(cond)
        except ParseError:
            continue
        refs = set()
        _refs(ast, refs)
        for r in sorted(refs - macros):
            add("WARN", "W_UNDEFINED_REF", source, name, f"`{r}` is not a defined macro (or is a bare boolean field)")
    by_cond: dict[str, list] = {}
    for source, name, cond in rules:
        by_cond.setdefault(_norm(cond), []).append((source, name))
    for group in by_cond.values():
        if len({n for _, n in group}) > 1:
            names = sorted({n for _, n in group})
            for source, name in group:
                # D-095: only the first names reach the 200-char detail (a group can hold 10^4 rules)
                others = [x for x in names[:MAX_NAMES_IN_DETAIL + 1] if x != name][:MAX_NAMES_IN_DETAIL]
                add("WARN", "W_DUPLICATE_CONDITION", source, name, "same condition as: " + ", ".join(others)[:200])
    _subsumption(named_docs, rules, add)
    return sorted(out, key=lambda f: (f["source"], str(f["item"]), f["code"], f["detail"]))


def _branches(cond: str, rs: dict):
    """DNF of a rule condition with macros expanded, as a list of frozensets of literal keys; None if not analysable."""
    try:
        br = dnf(parse_condition(cond), rs)
    except (ParseError, RecursionError):
        return None
    if len(br) > MAX_BRANCHES:
        return None
    return [frozenset(json.dumps(lit, sort_keys=True, default=str) for lit in b) for b in br]


def _subsumption(named_docs: list, rules: list, add, budget: int | None = None) -> None:
    """W_SUBSUMED: rule A implies rule B when every DNF branch of A contains all literals of some branch of B.

    D-095: the pairwise loop was O(rules^2) and re-tokenised both conditions for every pair (2 000 rules: 25-80 s;
    the 2 MB/file input limit holds ~18 000). Same definition, computed with an inverted index literal -> (rule,
    branch): for a branch x of A, every branch y of B with y <= x is found through the postings of x's literals in a
    rarest-literal index (see below). Candidates are intersected over A's branches. A work budget (postings visited)
    bounds the worst case (many branches whose rarest literal is the same, e.g. thousands of identical
    conditions); past it the check stops and says so
    (I_SUBSUMPTION_INCOMPLETE) instead of implying "no overlap"."""
    budget = MAX_SUBSUMPTION_WORK if budget is None else budget
    rs = load_rules_from_docs(named_docs)
    analysed, skipped = [], 0
    for source, name, cond in rules:
        b = _branches(cond, rs)
        if b is None:
            skipped += 1
        else:
            analysed.append((source, name, _norm(cond), b))
    # each branch y is indexed under its RAREST literal only (ties: by text): y <= x implies that literal is in x, so
    # no subset is missed, and literals shared by almost every rule (evt.type = execve) are almost never keys
    freq = collections.Counter(lit for _, _, _, bb in analysed for y in bb for lit in y)
    index: dict = collections.defaultdict(list)
    always = set()                                   # rules with an EMPTY branch: it is a subset of every branch
    for k, (_, _, _, bb) in enumerate(analysed):
        for y in bb:
            if not y:
                always.add(k)
            else:
                index[min(y, key=lambda lit: (freq[lit], lit))].append((k, y))
    work, done = 0, 0
    for sa, na, norm_a, ba in analysed:
        cand = None
        for x in ba:
            ok = set(always)
            for lit in x:
                for k, y in index.get(lit, ()):
                    work += 1 + len(y)
                    if k not in ok and y <= x:
                        ok.add(k)
            cand = ok if cand is None else cand & ok
            if not cand or work > budget:
                break
        if work > budget:
            break
        done += 1
        cand = set(range(len(analysed))) if cand is None else cand
        over = sorted(analysed[k][1] for k in cand if analysed[k][1] != na and analysed[k][2] != norm_a)
        if over:
            add("WARN", "W_SUBSUMED", sa, na, "every match also matches: " + ", ".join(over)[:200])
    if done < len(analysed):
        add("INFO", "I_SUBSUMPTION_INCOMPLETE", "(all)", None,
            f"work budget reached: {len(analysed) - done} of {len(analysed)} rule(s) not checked for subsumption")
    if skipped:
        add("INFO", "I_SUBSUMPTION_SKIPPED", "(all)", None, f"{skipped} rule(s) too large or unparsable for subsumption")


def summary(findings: list[dict]) -> dict:
    s = {"ERROR": 0, "WARN": 0, "INFO": 0}
    by_code: dict[str, int] = {}
    for f in findings:
        s[f["level"]] += 1
        by_code[f["code"]] = by_code.get(f["code"], 0) + 1
    return {"by_level": s, "by_code": dict(sorted(by_code.items()))}
