"""D-092: macro / list expansion on UNTRUSTED rules is bounded, and the bounded code gives the SAME answers as the
pre-D-092 code wherever that code finished (checked against a verbatim copy of it on seeded random inputs)."""
import random
import time
import unittest

from sentinelai import exception_audit as XA
from sentinelai.exception_audit import MAX_BRANCHES, MAX_MACRO_DEPTH, ParseError, parse_condition


# ---------------------------------------------------------------- verbatim pre-D-092 reference
def ref_resolve_values(vals, lists, seen=None):
    out, seen = [], set(seen or ())
    for v in vals:
        if isinstance(v, tuple):
            out.append(v[1])
        elif v in lists and v not in seen:
            out += ref_resolve_values(lists[v]["items"], lists, seen | {v})
        else:
            out.append(v)
    return out


def ref_dnf(node, rs, stack=()):
    kind = node[0]
    if kind == "or":
        res = []
        for p in node[1]:
            res += ref_dnf(p, rs, stack)
        return res[:MAX_BRANCHES + 1]
    if kind == "and":
        res = [[]]
        for p in node[1]:
            sub = ref_dnf(p, rs, stack)
            res = [a + b for a in res for b in sub][:MAX_BRANCHES + 1]
        return res
    if kind == "ref":
        name = node[1]
        if len(stack) >= MAX_MACRO_DEPTH:
            raise ParseError(f"macro expansion deeper than {MAX_MACRO_DEPTH}")
        if name in stack:
            raise ParseError(f"macro cycle: {' -> '.join(stack + (name,))}")
        if name in rs["macros"]:
            return ref_dnf(parse_condition(rs["macros"][name]["condition"]), rs, stack + (name,))
        return [[node]]
    return [[node]]


def outcome(fn, *a):
    try:
        return ("ok", fn(*a))
    except ParseError as e:
        return ("err", str(e))


def linear(k):
    """m_i = (m_{i-1} or leaf_i): depth k, polynomial for the reference too."""
    m = {"m0": {"condition": "proc.name = a"}}
    m.update({f"m{i}": {"condition": f"(m{i - 1} or proc.name = x{i})"} for i in range(1, k + 1)})
    return {"macros": m, "lists": {}}


def chain(k, op):
    m = {"m0": {"condition": "proc.name = a"}}
    m.update({f"m{i}": {"condition": f"(m{i - 1} {op} m{i - 1})"} for i in range(1, k + 1)})
    return {"macros": m, "lists": {}}


class TestEquivalence(unittest.TestCase):
    def test_random_macro_graphs_match_reference(self):
        rnd = random.Random(20261115)
        leaves = ["proc.name = a", "proc.name in (l1)", "fd.name startswith /tmp", "unknown_macro", "evt.type = execve"]
        checked = errors = 0
        for trial in range(400):
            n = rnd.randint(1, 12)
            macros = {}
            for i in range(n):
                parts = []
                for _ in range(rnd.randint(1, 3)):
                    # mostly refer to LOWER-numbered macros (DAG, shared sub-macros); sometimes upward (cycles)
                    if i and rnd.random() < 0.6:
                        j = rnd.randrange(i) if rnd.random() < 0.95 else rnd.randrange(n)
                        parts.append(("not " if rnd.random() < 0.15 else "") + f"m{j}")
                    else:
                        parts.append(rnd.choice(leaves))
                macros[f"m{i}"] = {"condition": "(" + f" {rnd.choice(['and', 'or'])} ".join(parts) + ")"}
            rs = {"macros": macros, "lists": {}}
            top = parse_condition(f"evt.type = execve and m{n - 1}" if rnd.random() < 0.5 else f"m{n - 1} or m0")
            want, got = outcome(ref_dnf, top, rs), outcome(XA.dnf, top, rs)
            self.assertEqual(got, want, trial)
            checked += 1
            errors += want[0] == "err"
        self.assertGreater(errors, 5)                    # cycles really occurred
        self.assertGreater(checked - errors, 300)

    def test_depth_limit_keeps_exact_meaning_with_memo(self):
        # the reference is exponential on shared macros, so it is only run on LINEAR chains (same depth semantics)
        for k in (MAX_MACRO_DEPTH - 2, MAX_MACRO_DEPTH - 1, MAX_MACRO_DEPTH):
            rs = linear(k)
            top = parse_condition(f"m{k}")
            self.assertEqual(outcome(XA.dnf, top, rs), outcome(ref_dnf, top, rs), k)
        # a macro first expanded shallow, then reused deep (memo hit): must raise exactly when the old walk would
        rs = linear(20)
        rs["macros"].update({f"d{i}": {"condition": f"d{i - 1}"} for i in range(1, 14)})
        rs["macros"]["d0"] = {"condition": "m20"}
        for cond in ("m20 or d13", "d13 or m20", "m5 and d10", "d11 or m20", "m20 or d10", "m20 or d11"):
            top = parse_condition(cond)
            self.assertEqual(outcome(XA.dnf, top, rs), outcome(ref_dnf, top, rs), cond)

    def test_resolve_values_prefix_matches_reference(self):
        rnd = random.Random(7)
        for _ in range(300):
            lists = {}
            for i in range(rnd.randint(1, 8)):
                lists[f"l{i}"] = {"items": [rnd.choice([f"l{rnd.randrange(8)}", f"v{rnd.randrange(5)}", ("lit", "q")])
                                            for _ in range(rnd.randint(0, 3))]}
            vals = [rnd.choice(list(lists)), "x"]
            full = ref_resolve_values(vals, lists)
            self.assertEqual(XA.resolve_values(vals, lists), full)
            self.assertEqual(XA.resolve_values(vals, lists, limit=20), full[:20])


class TestBombs(unittest.TestCase):
    def fast(self, fn, *a):
        t = time.perf_counter()
        r = outcome(fn, *a)
        self.assertLess(time.perf_counter() - t, 2.0)
        return r

    def test_or_chain_is_linear_now(self):
        st, res = self.fast(XA.dnf, parse_condition("m31"), chain(31, "or"))
        self.assertEqual((st, len(res)), ("ok", MAX_BRANCHES + 1))      # truncated, as before
        self.assertEqual(self.fast(XA.dnf, parse_condition("m32"), chain(32, "or")),
                         ("err", f"macro expansion deeper than {MAX_MACRO_DEPTH}"))

    def test_and_chain_hits_the_work_budget(self):
        st, msg = self.fast(XA.dnf, parse_condition("m30"), chain(30, "and"))
        self.assertEqual(st, "err")
        self.assertIn("literals", msg)

    def test_list_bombs(self):
        def lists(k, leaf):
            d = {"l0": {"items": leaf}}
            d.update({f"l{i}": {"items": [f"l{i - 1}", f"l{i - 1}"]} for i in range(1, k + 1)})
            return d
        self.assertEqual(self.fast(XA.resolve_values, ["l30"], lists(30, ["a"]), None, 20), ("ok", ["a"] * 20))
        self.assertIn("deeper", self.fast(XA.resolve_values, ["l40"], lists(40, ["a"]))[1])
        self.assertIn("visits more", self.fast(XA.resolve_values, ["l30"], lists(30, []))[1])

    def test_audit_reports_bombs_per_rule_and_keeps_good_rules(self):
        items = [{"macro": "m0", "condition": "proc.name = a"}]
        items += [{"macro": f"m{i}", "condition": f"(m{i - 1} and m{i - 1})"} for i in range(1, 31)]
        items += [{"list": "e0", "items": []}] + [{"list": f"e{i}", "items": [f"e{i - 1}", f"e{i - 1}"]} for i in range(1, 26)]
        items += [{"rule": "bad_and", "desc": "d", "condition": "evt.type = execve and not m30", "output": "o",
                   "priority": "WARNING"},
                  {"rule": "bad_list", "desc": "d", "condition": "evt.type = execve and not proc.name in (e25)",
                   "output": "o", "priority": "WARNING"},
                  {"rule": "good", "desc": "d", "condition": "evt.type = execve and not proc.name = runc", "output": "o",
                   "priority": "WARNING"}]
        t = time.perf_counter()
        a = XA.audit(XA.load_rules_from_docs([("01.yaml", items)]), {}, [])
        self.assertLess(time.perf_counter() - t, 3.0)
        self.assertEqual(sorted(e["rule"] for e in a["parse_errors"]), ["bad_and", "bad_list"])
        self.assertEqual([b["rule"] for b in a["branches"]], ["good"])


if __name__ == "__main__":
    unittest.main()
