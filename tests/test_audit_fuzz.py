"""D-073 robustness: 1000 seeded random rule files / conditions through the untrusted-input path never crash —
they either load, or are refused with YamlRejected / ParseError / an entry in load_errors / a lint finding."""
import json
import random
import unittest

from sentinelai import exception_audit as XA
from sentinelai import falco_lint as FL
from sentinelai import rule_input as RI

TOKENS = ["and", "or", "not", "(", ")", "proc.name", "evt.type", "=", "!=", "in", "startswith", "exists", "pmatch",
          "\"x y\"", "'q'", "a", "b", ",", "val(", "container", "macro_x", "\\", "\"", "<=", "glob", "%", "\u0000", "é"]
KEYS = ["rule", "macro", "list", "condition", "desc", "output", "priority", "items", "append", "override", "exceptions",
        "tags", "enabled", "required_engine_version", "fields", "values", "comps", "name"]


def rand_value(rng, depth=0):
    k = rng.randrange(7 if depth < 3 else 4)
    if k == 0:
        return " ".join(rng.choice(TOKENS) for _ in range(rng.randrange(1, 12)))
    if k == 1:
        return rng.randrange(-5, 99)
    if k == 2:
        return rng.choice([True, False, None, 1.5])
    if k == 3:
        return rng.choice(["=", "in", "INFO", "warning", "urgent", "T1059", "mitre_x"])
    if k == 4:
        return [rand_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    if k == 5:
        return {rng.choice(KEYS): rand_value(rng, depth + 1) for _ in range(rng.randrange(4))}
    return {"rule": rand_value(rng, depth + 1), "condition": rand_value(rng, depth + 1),
            "exceptions": [{"name": "e", "fields": rand_value(rng, depth + 1), "values": rand_value(rng, depth + 1)}]}


class TestFuzz(unittest.TestCase):
    def test_random_rule_documents_never_crash(self):
        rng = random.Random(20261115)
        for i in range(500):
            docs = [rand_value(rng) for _ in range(rng.randrange(1, 6))]
            data = json.dumps(docs).encode()           # JSON is valid YAML flow syntax
            if rng.random() < 0.2:
                data = data[: rng.randrange(len(data) + 1)]   # truncated / broken files
            try:
                parsed = RI.load_yaml(data)
            except RI.YamlRejected:
                continue
            named = [(f"f{i}.yaml", parsed)]
            FL.lint(named, attack={"T1059": "x"})
            res = XA.audit(XA.load_rules_from_docs(named), {}, [])
            self.assertIsInstance(res["branches"], list)

    def test_random_conditions_parse_or_raise_parse_error(self):
        rng = random.Random(1115)
        for _ in range(500):
            cond = " ".join(rng.choice(TOKENS) for _ in range(rng.randrange(0, 40)))
            try:
                XA.parse_condition(cond)
            except XA.ParseError:
                pass


if __name__ == "__main__":
    unittest.main()
