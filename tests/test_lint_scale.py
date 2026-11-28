"""D-095: the L1 subsumption / duplicate checks scale to the input limits and give the SAME findings as the
pre-D-095 pairwise code (verbatim copy below) on seeded random rule sets where overlaps are frequent."""
import random
import time
import unittest
from unittest import mock

from sentinelai import falco_lint as FL
from sentinelai.exception_audit import load_rules_from_docs


def ref_subsumption(named_docs, rules, add):                       # verbatim pre-D-095
    rs = load_rules_from_docs(named_docs)
    analysed, skipped = [], 0
    for source, name, cond in rules:
        b = FL._branches(cond, rs)
        if b is None:
            skipped += 1
        else:
            analysed.append((source, name, cond, b))
    for sa, na, ca, ba in analysed:
        over = sorted(nb for sb, nb, cb, bb in analysed
                      if nb != na and FL._norm(cb) != FL._norm(ca) and all(any(y <= x for y in bb) for x in ba))
        if over:
            add("WARN", "W_SUBSUMED", sa, na, "every match also matches: " + ", ".join(over)[:200])
    if skipped:
        add("INFO", "I_SUBSUMPTION_SKIPPED", "(all)", None, f"{skipped} rule(s) too large or unparsable for subsumption")


def rule(name, cond):
    return {"rule": name, "desc": "d", "condition": cond, "output": "o", "priority": "WARNING", "tags": ["T1059"]}


def random_docs(rnd):
    lits = ["proc.name = a", "proc.name = b", "evt.type = execve", "fd.name startswith /tmp", "user.uid = 0"]
    macros = [f"m{i}" for i in range(rnd.randint(0, 3))]

    def expr(depth):
        if depth == 0 or rnd.random() < 0.4:
            atom = rnd.choice(lits + macros) if macros and rnd.random() < 0.3 else rnd.choice(lits)
            return ("not " + atom) if rnd.random() < 0.1 else atom
        op = rnd.choice([" and ", " or "])
        return "(" + op.join(expr(depth - 1) for _ in range(rnd.randint(2, 3))) + ")"
    items = [{"macro": m, "condition": expr(1)} for m in macros]
    for i in range(rnd.randint(2, 25)):
        cond = expr(rnd.randint(0, 3))
        if items and rnd.random() < 0.15:                              # identical condition (W_DUPLICATE_CONDITION)
            prev = [it for it in items if "rule" in it]
            cond = prev[-1]["condition"] if prev else cond
        items.append(rule(rnd.choice(["r", "rule_", "x"]) + str(i), cond))
    return [("01.yaml", items)]


class TestSameAnswers(unittest.TestCase):
    def test_random_rule_sets_match_pairwise_reference(self):
        rnd = random.Random(20261115)
        n_sub = n_dup = 0
        for trial in range(400):
            docs = random_docs(rnd)
            new = FL.lint(docs)
            with mock.patch.object(FL, "_subsumption", ref_subsumption):
                old = FL.lint(docs)
            self.assertEqual(new, old, trial)
            n_sub += sum(f["code"] == "W_SUBSUMED" for f in new)
            n_dup += sum(f["code"] == "W_DUPLICATE_CONDITION" for f in new)
        self.assertGreater(n_sub, 200)                                  # overlaps really occurred
        self.assertGreater(n_dup, 20)

    def test_duplicate_detail_unchanged_for_short_names(self):
        items = [rule(f"r{i}", "evt.type = execve and proc.name = same") for i in range(150)]
        details = {f["item"]: f["detail"] for f in FL.lint([("01.yaml", items)]) if f["code"] == "W_DUPLICATE_CONDITION"}
        names = sorted(f"r{i}" for i in range(150))
        for name in names:
            self.assertEqual(details[name], "same condition as: " + ", ".join(x for x in names if x != name)[:200])


class TestScale(unittest.TestCase):
    def test_budget_reports_incomplete_and_keeps_true_findings(self):
        items = [rule("base", "evt.type = execve")] + \
            [rule(f"r{i:03d}", f"evt.type = execve and proc.name = p{i}") for i in range(200)]
        full = [f for f in FL.lint([("01.yaml", items)]) if f["code"] == "W_SUBSUMED"]
        self.assertEqual(len(full), 200)                                # every r_i implies base
        found = []
        FL._subsumption([("01.yaml", items)], [("01.yaml", it["rule"], it["condition"]) for it in items],
                        lambda *a: found.append(a), budget=500)
        codes = [a[1] for a in found]
        self.assertIn("I_SUBSUMPTION_INCOMPLETE", codes)
        self.assertLess(codes.count("W_SUBSUMED"), 200)                 # partial ...
        full_items = {f["item"] for f in full}
        self.assertTrue(all(a[3] in full_items for a in found if a[1] == "W_SUBSUMED"))   # ... but all true

    def test_many_rules_are_fast(self):
        items = [rule(f"r{i}", f"evt.type = execve and proc.name = p{i}") for i in range(4000)]
        t = time.perf_counter()
        FL.lint([("01.yaml", items)])
        self.assertLess(time.perf_counter() - t, 15)                   # was ~100 s before D-095
        same = [rule(f"s{i}", "evt.type = execve and proc.name = same") for i in range(3000)]
        t = time.perf_counter()
        FL.lint([("01.yaml", same)])
        self.assertLess(time.perf_counter() - t, 15)                   # was minutes before D-095


if __name__ == "__main__":
    unittest.main()
