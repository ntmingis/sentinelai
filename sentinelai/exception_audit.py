"""N2 (D-049, AUTOPLAN P4): static audit of Falco exceptions / allowlists (package 2).

For every rule, each negated part of its condition (`... and not <macro|expr>`) and each structured `exceptions:`
entry is a SUPPRESSION: when it matches, the rule stays silent. This module splits each suppression into its
OR-branches (DNF), and for every comparison in a branch reports the field, operator and values, and whether an
attacker who already runs code in a container can set that field (`FIELD_CONTROL`, an analyst table with a rationale
and the field description quoted from the PINNED Falco docs, R3/D-042).

Status discipline (D-049): static analysis yields at most `POTENTIAL_BYPASS (INFERRED)`. A branch is VERIFIED only
through `config/exception_evidence.csv`, whose rows must cite an existing evidence file and match the parsed branch
(field at that branch index); otherwise loading fails. Dynamic replay on a sensor = NOT TESTED (out of scope).

  python -m sentinelai.exception_audit --rules rag/raw/rules_falco_rules ../rules/custom_rules.yaml \
      --out out/exception_audit [--focus known_memfd_execution_processes]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.dirname(HERE)
FIELD_DOC = os.path.join(HERE, "rag", "raw", "falcodoc_supported_fields")
EVIDENCE = os.path.join(HERE, "config", "exception_evidence.csv")
EVIDENCE_STATUSES = ("VERIFIED_BYPASS", "VERIFIED_NON_MATCH", "INCONCLUSIVE", "NOT_TESTED")
MAX_BRANCHES = 64
MAX_CONDITION_CHARS = 16_000     # D-073: parser resource limits for UNTRUSTED rule files
MAX_NESTING = 64                 # parentheses + `not` depth inside one condition
MAX_MACRO_DEPTH = 32             # macro-inside-macro expansion depth
MAX_DNF_WORK = 2_000_000         # D-092: literals materialised while expanding ONE condition (all macros included)
MAX_LIST_DEPTH = 32              # D-092: list-inside-list expansion depth
MAX_LIST_STEPS = 100_000         # D-092: list items visited while resolving ONE value list (empty-list bombs too)

# ---------------------------------------------------------------- field control (analyst table, INFERRED)
SETTABLE, INFLUENCED, NOT_SETTABLE = "ATTACKER_SETTABLE", "ATTACKER_INFLUENCED", "NOT_ATTACKER_SETTABLE"
FIELD_CONTROL = {
    "proc.name": (SETTABLE, "task->comm: a process can rename itself (prctl PR_SET_NAME) or pick its executable name"),
    "proc.pname": (SETTABLE, "comm of the parent: the attacker controls the parents it spawns and their names"),
    "proc.aname": (SETTABLE, "comm of an ancestor: same as proc.pname for ancestors the attacker starts"),
    "proc.exe": (SETTABLE, "argv[0]: a free string chosen by the caller of execve"),
    "proc.pexe": (SETTABLE, "argv[0] of the parent"),
    "proc.aexe": (SETTABLE, "argv[0] of an ancestor"),
    "proc.cmdline": (SETTABLE, "argv: chosen by the caller of execve"),
    "proc.args": (SETTABLE, "argv: chosen by the caller of execve"),
    "proc.exepath": (INFLUENCED, "kernel-resolved path, but the attacker chooses where it writes / names a memfd "
                                 "(memfd_create name appears in the path)"),
    "proc.pexepath": (INFLUENCED, "exepath of the parent: attacker-chosen when the attacker starts the parent"),
    "proc.aexepath": (INFLUENCED, "exepath of an ancestor"),
    "proc.cwd": (SETTABLE, "chdir() by the process"),
    "proc.env": (SETTABLE, "environment passed to execve"),
    "fd.name": (INFLUENCED, "path of a file the process opens or creates"),
    "fd.directory": (INFLUENCED, "directory of a file the process opens or creates"),
    "fd.filename": (INFLUENCED, "base name of a file the process opens or creates"),
    "user.name": (INFLUENCED, "a root process in the container can change uid"),
    "user.uid": (INFLUENCED, "a root process in the container can change uid"),
    "proc.is_exe_from_memfd": (NOT_SETTABLE, "set by the kernel/driver from the executable's file type"),
    "evt.type": (NOT_SETTABLE, "the syscall itself"),
    "evt.dir": (NOT_SETTABLE, "event direction"),
    "container.id": (NOT_SETTABLE, "container runtime metadata, outside the container"),
    "container.image.repository": (NOT_SETTABLE, "chosen by the deployer, not by code running in the container "
                                                 "(post-exploitation threat model)"),
    "container.image": (NOT_SETTABLE, "chosen by the deployer"),
    "container.privileged": (NOT_SETTABLE, "runtime configuration"),
    "k8s.ns.name": (NOT_SETTABLE, "orchestrator metadata"),
}
VALUE_OPS = {"=", "==", "in", "intersects", "pmatch", "startswith", "endswith", "contains", "icontains", "glob",
             "bcontains", "bstartswith", "iglob"}


def field_control(field: str) -> tuple[str, str]:
    base = re.sub(r"\[.*\]$", "", field)
    return FIELD_CONTROL.get(base, ("UNKNOWN", "field not in the analyst table"))


def load_field_docs(path: str = FIELD_DOC) -> dict:
    """`field` -> description, from the pinned Falco 'supported fields' page (lines '`f` | TYPE | text')."""
    docs = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"^`([\w.]+)`\s*\|\s*\w+\s*\|\s*(.+)$", line.strip())
                if m and m.group(1) not in docs:
                    docs[m.group(1)] = m.group(2).strip()
    return docs


# ---------------------------------------------------------------- condition parser
TOKEN = re.compile(r"""\s*(?:("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(!=|<=|>=|==|=|<|>)|([(),])|([^\s(),=<>!]+))""")
WORD_OPS = {"in", "intersects", "pmatch", "contains", "icontains", "startswith", "endswith", "glob", "iglob",
            "bcontains", "bstartswith", "exists", "regex"}


class ParseError(ValueError):
    pass


def tokenize(text: str) -> list[tuple[str, str]]:
    toks, pos, text = [], 0, text.strip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ParseError(f"cannot tokenize at {pos}: {text[pos:pos + 20]!r}")
        pos = m.end()
        s, op, p, w = m.groups()
        if s is not None:
            toks.append(("str", s[1:-1]))
        elif op:
            toks.append(("op", op))
        elif p:
            toks.append((p, p))
        elif w:
            lw = w.lower()
            toks.append(("kw", lw) if lw in ("and", "or", "not") else ("op", lw) if lw in WORD_OPS else ("word", w))
    return toks


class Parser:
    def __init__(self, text: str):
        if len(text) > MAX_CONDITION_CHARS:
            raise ParseError(f"condition longer than {MAX_CONDITION_CHARS} characters")
        self.t, self.i, self.depth = tokenize(text), 0, 0

    def peek(self, k: int = 0):
        j = self.i + k
        return self.t[j] if j < len(self.t) else ("eof", "")

    def take(self, kind=None, val=None):
        tok = self.peek()
        if (kind and tok[0] != kind) or (val and tok[1] != val):
            raise ParseError(f"expected {kind or ''} {val or ''}, got {tok}")
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.peek()[0] != "eof":
            raise ParseError(f"trailing tokens: {self.peek()}")
        return node

    def expr(self):
        parts = [self.conj()]
        while self.peek() == ("kw", "or"):
            self.take()
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self):
        parts = [self.unary()]
        while self.peek() == ("kw", "and"):
            self.take()
            parts.append(self.unary())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def _enter(self):
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise ParseError(f"condition nested deeper than {MAX_NESTING}")

    def unary(self):
        if self.peek() == ("kw", "not"):
            self.take()
            self._enter()
            node = ("not", self.unary())
            self.depth -= 1
            return node
        if self.peek()[0] == "(":
            self.take("(")
            self._enter()
            node = self.expr()
            self.take(")")
            self.depth -= 1
            return node
        name = self.take("word")[1]
        nxt = self.peek()
        if nxt[0] != "op":
            return ("ref", name)
        op = self.take("op")[1]
        if op == "exists":
            return ("cmp", name, "exists", [])
        return ("cmp", name, op, self.values())

    def values(self):
        if self.peek()[0] == "(":
            self.take("(")
            vals = []
            while self.peek()[0] != ")":
                vals.append(self.value())
                if self.peek()[0] == ",":
                    self.take(",")
            self.take(")")
            return vals
        return [self.value()]

    def value(self):
        kind, v = self.peek()
        if kind not in ("word", "str"):
            raise ParseError(f"expected a value, got {(kind, v)}")
        self.i += 1
        if kind == "word" and self.peek()[0] == "(" and v in ("val",):    # val(field) comparisons
            self.take("(")
            inner = self.take("word")[1]
            self.take(")")
            return f"val({inner})"
        return ("lit", v) if kind == "str" else v


def parse_condition(text: str):
    if not isinstance(text, str):
        raise ParseError("condition is not a string")
    try:
        return Parser(text).parse()
    except RecursionError:
        raise ParseError("condition too deeply nested") from None


# ---------------------------------------------------------------- rule files
from sentinelai.rule_input import _FalcoLoader, load_yaml  # noqa: E402  (SafeLoader + bare `=`; no aliases, bounded)


def _items(spec) -> list:
    return list(spec) if isinstance(spec, list) else []


def load_rules(paths: list[str]) -> dict:
    """Merge rule files in order (trusted, pinned paths). Same safe loader as untrusted input (no aliases)."""
    named = []
    for path in paths:
        with open(path, "rb") as fh:
            named.append((os.path.basename(path), load_yaml(fh.read())))
    return load_rules_from_docs(named)


def load_rules_from_docs(named_docs: list) -> dict:
    """Merge parsed rule files [(source name, docs)] in order: lists / macros / rules, honouring `append: true` and
    `override: {x: append|replace}`. Malformed items (non-string names, wrong types) are skipped and listed in
    `load_errors` instead of crashing (untrusted input, D-073)."""
    lists, macros, rules, load_errors = {}, {}, {}, []
    for source, docs in named_docs:
        if not isinstance(docs, list):
            load_errors.append({"source": source, "error": "top level is not a list"} if docs is not None else
                               {"source": source, "error": "empty file"})
            continue
        for n, it in enumerate(docs):
            if not isinstance(it, dict):
                continue
            kinds = [k for k in ("list", "macro", "rule") if k in it]
            if not kinds:                      # e.g. required_engine_version: not part of the rule set
                continue
            if len(kinds) != 1 or not isinstance(it[kinds[0]], str):
                load_errors.append({"source": source, "item": n, "error": "item needs exactly one string list/macro/rule name"})
                continue
            ov = it.get("override") if isinstance(it.get("override"), dict) else {}
            ov = it.get("override") or {}
            app = bool(it.get("append"))
            if "list" in it:
                name = it["list"]
                if (app or ov.get("items") == "append") and name in lists:
                    lists[name]["items"] += _items(it.get("items"))
                else:
                    lists[name] = {"items": _items(it.get("items")), "source": source}
            elif "macro" in it:
                name, cond = it["macro"], str(it.get("condition", "")).strip()
                if (app or ov.get("condition") == "append") and name in macros:
                    macros[name]["condition"] += " " + cond
                else:
                    macros[name] = {"condition": cond, "source": source}
            elif "rule" in it:
                name = it["rule"]
                prev = rules.get(name)
                if prev and (app or ov):
                    if "condition" in it:
                        prev["condition"] += " " + str(it["condition"]).strip()
                    prev["exceptions"] += list(it.get("exceptions") or [])
                else:
                    rules[name] = {"condition": str(it.get("condition", "")).strip(),
                                   "exceptions": list(it.get("exceptions") or []) if isinstance(
                                       it.get("exceptions") or [], list) else [],
                                   "enabled": it.get("enabled", True), "source": source,
                                   "tags": list(it.get("tags") or []) if isinstance(it.get("tags") or [], list) else []}
    return {"lists": lists, "macros": macros, "rules": rules, "load_errors": load_errors}


def resolve_values(vals: list, lists: dict, seen=None, limit: int | None = None) -> list[str]:
    """Expand list names inside value lists (recursively, depth-first, in order); literals stay as they are.
    D-092: a list may name the same list many times (`l_k: [l_{k-1}, l_{k-1}]`), so a small file can stand for 2^k
    values: stop once `limit` values are collected (callers display a prefix), refuse (ParseError) beyond
    MAX_LIST_DEPTH nesting or MAX_LIST_STEPS visited items (this also catches chains of EMPTY lists)."""
    out, steps = [], [0]

    def walk(vs, seen, depth):
        if depth > MAX_LIST_DEPTH:
            raise ParseError(f"list expansion deeper than {MAX_LIST_DEPTH}")
        for v in vs:
            if limit is not None and len(out) >= limit:
                return
            steps[0] += 1
            if steps[0] > MAX_LIST_STEPS:
                raise ParseError(f"list expansion visits more than {MAX_LIST_STEPS} items")
            if isinstance(v, tuple):
                out.append(v[1])
            elif v in lists and v not in seen:
                walk(lists[v]["items"], seen | {v}, depth + 1)
            else:
                out.append(v)

    walk(vals, frozenset(seen or ()), 0)
    return out


def dnf(node, rs: dict, stack=(), memo: dict | None = None) -> list[list]:
    """Disjunctive normal form: list of branches, each a list of literals (cmp / not-node / unknown ref).

    D-092: each macro is expanded ONCE per top-level call (`memo`) — before, `m_k: m_{k-1} or m_{k-1}` re-expanded
    2^k times (a 1 KB file at depth 32 ~ hours). The depth limit keeps its exact meaning: the memo stores, per
    macro, the deepest stack length checked inside it relative to where it was entered, and a later use at another
    depth raises iff the original walk would have. Results whose SIZE is exponential (`m_k: m_{k-1} and m_{k-1}`
    doubles every branch) are stopped by a work budget: ParseError past MAX_DNF_WORK materialised literals."""
    if memo is None:
        memo = {"macros": {}, "work": 0, "peak": 0}
    kind = node[0]
    if kind == "or":
        res = []
        for p in node[1]:
            res += dnf(p, rs, stack, memo)
        res = res[:MAX_BRANCHES + 1]
        _spend(memo, res)
        return res
    if kind == "and":
        res = [[]]
        for p in node[1]:
            sub = dnf(p, rs, stack, memo)
            res = [a + b for a in res[:MAX_BRANCHES + 1] for b in sub[:MAX_BRANCHES + 1]][:MAX_BRANCHES + 1]
            _spend(memo, res)
        return res
    if kind == "ref":
        name = node[1]
        memo["peak"] = max(memo["peak"], len(stack))
        if len(stack) >= MAX_MACRO_DEPTH:
            raise ParseError(f"macro expansion deeper than {MAX_MACRO_DEPTH}")
        if name in stack:
            raise ParseError(f"macro cycle: {' -> '.join(stack + (name,))}")
        if name in rs["macros"]:
            if name in memo["macros"]:
                res, rel = memo["macros"][name]
                memo["peak"] = max(memo["peak"], len(stack) + rel)
                if len(stack) + rel >= MAX_MACRO_DEPTH:
                    raise ParseError(f"macro expansion deeper than {MAX_MACRO_DEPTH}")
                return list(res)
            outer, memo["peak"] = memo["peak"], len(stack)
            res = dnf(parse_condition(rs["macros"][name]["condition"]), rs, stack + (name,), memo)
            memo["macros"][name] = (res, memo["peak"] - len(stack))
            memo["peak"] = max(outer, memo["peak"])
            return list(res)
        return [[node]]
    return [[node]]


def _spend(memo: dict, branches: list) -> None:
    memo["work"] += sum(len(b) for b in branches) + 1
    if memo["work"] > MAX_DNF_WORK:
        raise ParseError(f"condition expands beyond {MAX_DNF_WORK} literals (exponential macro nesting?)")


def suppressions(rule: dict, rs: dict) -> list[dict]:
    """Negated parts of the rule's top-level conjunction + structured exceptions."""
    out = []
    ast = parse_condition(rule["condition"])
    top = ast[1] if ast[0] == "and" else [ast]
    for part in top:
        if part[0] == "not":
            label = part[1][1] if part[1][0] == "ref" else "(inline expression)"
            out.append({"kind": "negated", "name": label, "branches": dnf(part[1], rs)})
    for ex in rule["exceptions"]:
        if not isinstance(ex, dict):
            raise ParseError("structured exception is not a mapping")
        f_raw, c_raw = ex.get("fields"), ex.get("comps")
        if not (isinstance(f_raw, str) or (isinstance(f_raw, list) and f_raw and all(isinstance(f, str) for f in f_raw))):
            raise ParseError("structured exception: `fields` must be a string or a list of strings")
        if c_raw is not None and not (isinstance(c_raw, str) or (isinstance(c_raw, list) and all(isinstance(c, str) for c in c_raw))):
            raise ParseError("structured exception: `comps` must be a string or a list of strings")
        if ex.get("values") is not None and not isinstance(ex.get("values"), list):
            raise ParseError("structured exception: `values` must be a list")
        fields = ex.get("fields") if isinstance(ex.get("fields"), list) else [ex.get("fields")]
        comps = ex.get("comps") or ["in" if isinstance(ex.get("fields"), str) else "="] * len(fields)
        comps = comps if isinstance(comps, list) else [comps] * len(fields)
        branches = []
        for tup in ex.get("values") or []:
            tup = tup if isinstance(fields, list) and len(fields) > 1 else [tup]
            branches.append([("cmp", f, c, list(v) if isinstance(v, list) else [v])
                             for f, c, v in zip(fields, comps, tup)])
        out.append({"kind": "structured_exception", "name": ex.get("name", "?"), "branches": branches})
    return out


def assess_branch(branch: list, rs: dict, docs: dict) -> dict:
    comps, settable = [], True
    for lit in branch:
        if lit[0] == "cmp":
            _, field, op, vals = lit
            ctl, why = field_control(field)
            comps.append({"field": field, "op": op, "values": resolve_values(vals, rs["lists"], limit=20),
                          "control": ctl, "rationale": why,
                          "doc": docs.get(re.sub(r"\[.*\]$", "", field), "")[:240]})
            settable &= ctl in (SETTABLE, INFLUENCED) and op in VALUE_OPS
        else:
            comps.append({"field": None, "op": lit[0], "values": [], "control": "UNKNOWN",
                          "rationale": "negation or unresolved reference inside the suppression", "doc": ""})
            settable = False
    return {"comparisons": comps,
            "static": "POTENTIAL_BYPASS (INFERRED)" if comps and settable else "NO_SETTABLE_PATH (INFERRED)"}


# ---------------------------------------------------------------- evidence (the ONLY source of VERIFIED)
def load_evidence(path: str = EVIDENCE, lab_root: str = LAB) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8", newline="") as fh:
        for n, r in enumerate(csv.DictReader(fh), 2):
            if r["status"] not in EVIDENCE_STATUSES:
                raise ValueError(f"{path}:{n}: status {r['status']!r} not in {EVIDENCE_STATUSES}")
            ref = r["evidence_ref"].strip()
            if not ref:
                raise ValueError(f"{path}:{n}: empty evidence_ref (a status needs evidence)")
            f = ref.split()[0].split(":")[0]
            if not os.path.exists(os.path.join(lab_root, f)):
                raise ValueError(f"{path}:{n}: evidence file {f!r} does not exist under the lab root")
            rows.append(dict(r, branch=int(r["branch"])))
    return rows


def audit(rs: dict, docs: dict, evidence: list[dict]) -> dict:
    ev = {(e["macro"], e["branch"]): e for e in evidence}
    used, out, errors = set(), [], []
    for rname, rule in sorted(rs["rules"].items()):
        try:
            sups = suppressions(rule, rs)
        except ParseError as e:
            errors.append({"rule": rname, "error": str(e)})
            continue
        except (TypeError, AttributeError, KeyError, RecursionError) as e:   # malformed untrusted exception blocks
            errors.append({"rule": rname, "error": f"malformed rule ({type(e).__name__})"})
            continue
        try:
            assessed = [[assess_branch(br, rs, docs) for br in s["branches"][:MAX_BRANCHES]] for s in sups]
        except ParseError as e:                                 # D-092: list expansion over its limits
            errors.append({"rule": rname, "error": str(e)})
            continue
        except (TypeError, AttributeError, ValueError) as e:   # malformed literal inside an untrusted rule
            errors.append({"rule": rname, "error": f"malformed suppression ({type(e).__name__})"})
            continue
        for s, al in zip(sups, assessed):
            too_many = len(s["branches"]) > MAX_BRANCHES
            for i, (br, a) in enumerate(zip(s["branches"][:MAX_BRANCHES], al), 1):
                e = ev.get((s["name"], i))
                if e:
                    first = next((c["field"] for c in a["comparisons"] if c["field"]), None)
                    if first != e["field"]:
                        raise ValueError(f"evidence {s['name']} B{i}: field {e['field']!r} != parsed {first!r}")
                    used.add((s["name"], i))
                status = e["status"] if e else "NOT_TESTED"
                out.append({"rule": rname, "rule_source": rule["source"], "enabled": rule["enabled"],
                            "suppression": s["name"], "kind": s["kind"], "branch": i, "static": a["static"],
                            "status": status, "evidence_ref": e["evidence_ref"] if e else "",
                            "comparisons": a["comparisons"], "truncated": too_many})
    unused = sorted(set(ev) - used)
    if unused:
        raise ValueError(f"evidence rows match no parsed branch: {unused}")
    n_pot = sum(1 for r in out if r["static"].startswith("POTENTIAL"))
    return {"n_rules": len(rs["rules"]), "n_branches": len(out), "n_potential_bypass_inferred": n_pot,
            "n_verified": sum(1 for r in out if r["status"].startswith("VERIFIED")),
            "parse_errors": errors, "branches": out}


def render(res: dict, focus: str | None) -> str:
    L = ["# Exception / allowlist audit (static, N2)", "",
         "Static verdicts are INFERRED. VERIFIED appears only from `config/exception_evidence.csv` (lab evidence). "
         "Dynamic replay on a sensor: NOT TESTED.", "",
         f"Rules: {res['n_rules']} · suppression branches: {res['n_branches']} · "
         f"POTENTIAL_BYPASS (INFERRED): {res['n_potential_bypass_inferred']} · VERIFIED by evidence: {res['n_verified']} · "
         f"parse errors: {len(res['parse_errors'])}", ""]
    if focus:
        rows = [r for r in res["branches"] if r["suppression"] == focus]
        seen = set()
        L += [f"## Focus: `{focus}`", "",
              "| branch | field | op | values | attacker control (INFERRED) | static | status (evidence) | evidence |",
              "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            if r["branch"] in seen:
                continue
            seen.add(r["branch"])
            c = r["comparisons"][0]
            L.append(f"| B{r['branch']} | `{c['field']}` | {c['op']} | {', '.join(map(str, c['values']))} | "
                     f"{c['control']} | {r['static']} | **{r['status']}** | {r['evidence_ref'] or '–'} |")
        L += ["", "Rules using it: " + ", ".join(sorted({f"`{r['rule']}`" for r in rows})), ""]
        docs = {}
        for r in rows:
            for c in r["comparisons"]:
                if c["field"] and c["doc"]:
                    docs[c["field"]] = c["doc"]
        L += ["Field descriptions (pinned Falco docs, R3):", ""] + [f"- `{k}`: {v}" for k, v in sorted(docs.items())] + [""]
    pot = [r for r in res["branches"] if r["static"].startswith("POTENTIAL")]
    L += ["## All POTENTIAL_BYPASS branches (INFERRED, first 40)", "",
          "| rule | suppression | branch | fields | status |", "|---|---|---|---|---|"]
    for r in pot[:40]:
        f = ", ".join(f"`{c['field']}` {c['op']}" for c in r["comparisons"])
        L.append(f"| {r['rule']} | `{r['suppression']}` | B{r['branch']} | {f} | {r['status']} |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules", nargs="+", required=True, help="Falco rule files, in load order")
    ap.add_argument("--evidence", default=EVIDENCE)
    ap.add_argument("--out", default="out/exception_audit")
    ap.add_argument("--focus", default="known_memfd_execution_processes")
    a = ap.parse_args(argv)
    res = audit(load_rules(a.rules), load_field_docs(), load_evidence(a.evidence))
    res["rule_files"] = [os.path.relpath(p, HERE) for p in a.rules]
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "audit.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(a.out, "audit.md"), "w", encoding="utf-8") as fh:
        fh.write(render(res, a.focus))
    print(f"EXCEPTION-AUDIT: rules={res['n_rules']} branches={res['n_branches']} "
          f"potential_bypass_inferred={res['n_potential_bypass_inferred']} verified={res['n_verified']} "
          f"parse_errors={len(res['parse_errors'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
