"""D-073 Layer 3 (Sigma on untrusted input) + deterministic --explain (D-090)."""
import json
import os
import sqlite3
import unittest
from unittest import mock

from sentinelai import audit_l3 as L3
from sentinelai import audit_rules as AR
from sentinelai import explain as EX
from tests.test_audit_rules import GOOD, Base

SIGMA = """title: Memfd exec
id: 11111111-2222-3333-4444-555555555555
status: experimental
description: test rule
author: tester
date: 2026-11-15
tags: [attack.t1620]
logsource: {product: linux, service: auditd}
detection:
  selection:
    exe|startswith: ['memfd:']
  condition: selection
falsepositives: [none]
level: high
"""
FIX = {"match": [{"syscall": "execve", "exe": "memfd:x (deleted)"}],
       "no_match": [{"syscall": "execve", "exe": "/usr/bin/memfd_tool"}]}


def sigma(**detection):
    doc = {"title": "t", "id": "11111111-2222-3333-4444-555555555555", "status": "test", "description": "d", "author": "a", "date": "2026-11-15",
           "tags": ["attack.t1620"], "logsource": {"product": "linux"}, "level": "high",
           "detection": dict(detection, condition="selection")}
    return doc


class TestGuardedDB(unittest.TestCase):
    def setUp(self):
        self.g = L3.guarded_db([{"event_id": f"e{i}", "window_id": f"w{i}", "exe": "/bin/sh", "cmdline": "sh"}
                                for i in range(300)])

    def test_select_allowed(self):
        self.assertEqual(len(L3.run_query(self.g, "SELECT DISTINCT window_id FROM logs WHERE exe LIKE '/bin/%'")), 300)

    def test_everything_else_refused(self):
        for sql in ("DELETE FROM logs", "INSERT INTO logs (exe) VALUES ('x')", "DROP TABLE logs",
                    "ATTACH DATABASE '/tmp/x.db' AS x", "PRAGMA table_info(logs)",
                    "SELECT window_id FROM logs WHERE load_extension('x') IS NULL",
                    "SELECT window_id FROM sqlite_master",
                    "SELECT window_id FROM logs WHERE REGEXP('a', cmdline)",
                    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c"):
            with self.assertRaises(L3.QueryRefused, msg=sql):
                L3.run_query(self.g, sql)
        self.assertEqual(len(L3.run_query(self.g, "SELECT window_id FROM logs")), 300)   # table intact

    def test_step_budget_interrupts_heavy_query(self):
        with mock.patch.object(L3, "MAX_VM_STEPS", 50_000):
            g = L3.guarded_db([{"event_id": f"e{i}", "window_id": f"w{i}"} for i in range(300)])
            with self.assertRaises(L3.QueryRefused) as e:
                L3.run_query(g, "SELECT a.window_id FROM logs a, logs b, logs c")
            self.assertIn("budget", str(e.exception))


class TestSigmaRule(unittest.TestCase):
    def test_fields_keywords_modifiers(self):
        f, kw, mods = L3.detection_fields({"sel": [{"exe|endswith": "x", "cmdline|re": "a"}, "kw"], "condition": "sel"})
        self.assertEqual((f, kw, mods), ({"exe", "cmdline"}, True, {"endswith", "re"}))
        self.assertEqual(L3.detection_fields("junk"), (set(), False, set()))

    def test_fixtures_pass_and_fail(self):
        doc = sigma(selection={"exe|startswith": ["memfd:"]})
        r = L3.sigma_rule("r", doc, None, json.dumps(FIX).encode(), None)
        self.assertTrue(r["executable"])
        self.assertEqual((r["fixtures"]["status"], r["fixtures"]["match"], r["fixtures"]["no_match"]),
                         ("PASS", "1/1", "1/1"))
        self.assertEqual(r["dev"]["status"], "NOT_TESTED")
        self.assertIn("not checked", r["metadata"]["note"])
        bad = dict(FIX, no_match=[{"exe": "memfd:y"}])
        self.assertEqual(L3.sigma_rule("r", doc, None, json.dumps(bad).encode(), None)["fixtures"]["status"], "FAIL")
        r = L3.sigma_rule("r", doc, None, None, None)
        self.assertEqual(r["fixtures"]["status"], "NOT_TESTED")

    def test_untrusted_fixtures_are_bounded(self):
        doc = sigma(selection={"exe": "x"})
        for raw in (b"\xff\xfe", b"[1,2]", json.dumps({"match": [{"evil_field": "x"}], "no_match": [{"exe": 1}]}).encode(),
                    json.dumps({"match": [{"exe": "x"}] * (L3.MAX_FIXTURES + 1), "no_match": []}).encode()):
            fx = L3.sigma_rule("r", doc, None, raw, None)["fixtures"]
            self.assertEqual(fx["status"], "FAIL", raw[:40])
            self.assertTrue(fx["errors"])

    def test_not_executable_cases_are_not_tested_not_pass(self):
        cases = {"unmapped": sigma(selection={"TargetFilename": "x"}),
                 "regex": sigma(selection={"cmdline|re": "(a+)+$"}),
                 "keywords": sigma(selection=["evil"])}
        for name, doc in cases.items():
            r = L3.sigma_rule("r", doc, None, json.dumps(FIX).encode(), None)
            self.assertFalse(r["executable"], name)
            self.assertEqual((r["fixtures"]["status"], r["dev"]["status"]), ("NOT_TESTED", "NOT_TESTED"), name)
        self.assertIn("ReDoS", L3.sigma_rule("r", cases["regex"], None, None, None)["not_executable_reason"])

    def test_malformed_rule_is_a_fail_not_a_crash(self):
        for det in ({"condition": "nope and"}, {"selection": {"exe|nosuchmod": "x"}, "condition": "selection"}):
            doc = sigma()
            doc["detection"] = det
            r = L3.sigma_rule("r", doc, None, None, None)
            self.assertEqual(r["conversion"]["status"], "FAIL")
            self.assertFalse(r["executable"])
        r = L3.sigma_rule("r", {"logsource": {}, "detection": {}}, {"T1620": "x"}, None, None)
        self.assertEqual(r["metadata"]["status"], "FAIL")

    def test_dev_scoring_uses_given_split(self):
        doc = sigma(selection={"exe|startswith": "memfd:"})
        rows = [{"event_id": "a", "window_id": "w1", "exe": "memfd:x"}, {"event_id": "b", "window_id": "w2", "exe": "/bin/ls"},
                {"event_id": "c", "window_id": "w3", "exe": "memfd:y"}]
        dev = ({"w1": {"y": "1"}, "w2": {"y": "1"}, "w3": {"y": "0"}}, {"w1": "memfd", "w2": "shm"}, L3.guarded_db(rows))
        d = L3.sigma_rule("r", doc, None, None, dev)["dev"]
        self.assertEqual((d["status"], d["recall_k"], d["n_pos"], d["fp_k"], d["n_neg"]), ("MEASURED", 1, 2, 1, 1))
        self.assertIn("not the customer", d["label"])


class TestAuditRulesL3(Base):
    def test_mixed_input_sigma_routed_to_l3_and_explained(self):
        self.put("01.yaml", GOOD)
        self.put("10_memfd.yml", SIGMA)
        self.put("fixtures/10_memfd.json", json.dumps(FIX))
        rc, out, _ = self.cli("--explain")
        self.assertEqual(rc, 0, out)
        res = json.load(open(os.path.join(self.out, "report.json")))
        self.assertEqual(res["sigma_files"], ["10_memfd.yml"])
        self.assertFalse([f for f in res["layer1"]["findings"] if f["code"] == "E_TOP_LEVEL"])   # not linted as Falco
        r = res["layer3"]["sigma"]["rules"][0]
        self.assertEqual((r["fixtures"]["status"], r["dev"]["status"]), ("PASS", "NOT_TESTED"))
        self.assertIn("NOT TESTED", res["layer3"]["falco"]["dynamic"])
        exps = json.load(open(os.path.join(self.out, "explain.json")))
        self.assertEqual(EX.validate(res, exps), [])
        self.assertEqual(len(exps), len(res["layer1"]["findings"]) + len(res["layer2"]["branches"]) + 5)
        self.assertEqual(oct(os.stat(os.path.join(self.out, "explain.md")).st_mode & 0o777), "0o600")
        self.assertIn("explanations=", out)
        self.assertNotIn("memfd:", out)                                         # stdout: counts only

    def test_failing_fixture_makes_exit_nonzero(self):
        self.put("10_memfd.yml", SIGMA)
        self.put("fixtures/10_memfd.json", json.dumps(dict(FIX, no_match=[{"exe": "memfd:z"}])))
        rc, _, _ = self.cli()
        self.assertEqual(rc, 1)

    def test_symlinked_fixture_refuses_the_run(self):
        self.put("10_memfd.yml", SIGMA)
        os.makedirs(os.path.join(self.inp, "fixtures"))
        os.symlink("/etc/passwd", os.path.join(self.inp, "fixtures", "10_memfd.json"))
        rc, _, err = self.cli()
        self.assertEqual(rc, 2)
        self.assertIn("symlink", err)


class TestExplainValidator(Base):
    def setUp(self):
        super().setUp()
        self.put("01.yaml", GOOD)
        self.put("10_memfd.yml", SIGMA)
        self.res = AR.run(self.inp, self.out)
        self.exps = EX.explain(self.res)

    def test_exact_one_to_one(self):
        self.assertEqual(EX.validate(self.res, self.exps), [])
        self.assertEqual(set(EX.sources(self.res)), {e["ref"] for e in self.exps})

    def test_drift_is_caught(self):
        e = [dict(x) for x in self.exps]
        e[0]["status"] = "VERIFIED_BYPASS"
        self.assertTrue(any("status changed" in m for m in EX.validate(self.res, e)))
        self.assertTrue(any("no existing finding" in m for m in
                            EX.validate(self.res, self.exps + [{"ref": "L1:999", "status": "ERROR"}])))
        self.assertTrue(any("not explained" in m for m in EX.validate(self.res, self.exps[1:])))
        self.assertTrue(any("twice" in m for m in EX.validate(self.res, self.exps + self.exps[:1])))

    def test_explain_refuses_to_write_on_drift(self):
        with mock.patch.object(EX, "explain", lambda res, texts=None: []):
            if self.res["layer2"]["branches"] or self.res["layer1"]["findings"]:
                with self.assertRaises(RuntimeError):
                    AR.run(self.inp, os.path.join(self.tmp, "out2"), explain=True)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "out2", "explain.json")))

    def test_every_lint_code_has_a_template(self):
        import re
        src = open(os.path.join(os.path.dirname(L3.__file__), "falco_lint.py")).read()
        codes = set(re.findall(r'"([EWI]_[A-Z_]+)"', src))
        self.assertTrue(codes)
        self.assertEqual(codes - set(EX.L1_TEMPLATES), set())

    def test_l2_text_carries_status_and_no_llm(self):
        for e in self.exps:
            if e["ref"].startswith("L2:"):
                self.assertIn("Evidence status", e["text"])
        self.assertIn("no LLM", EX.render(self.exps))


class TestResourceBounds(unittest.TestCase):
    """D-096: measured limits of the Sigma path; every refusal is reported, nothing crashes or hangs."""

    def timed(self, doc, fx=None, dev=None, limit=3.0):
        import time
        t = time.perf_counter()
        r = L3.sigma_rule("r", doc, None, fx, dev)
        self.assertLess(time.perf_counter() - t, limit)
        return r

    def test_overlong_condition_is_not_converted(self):
        doc = sigma(selection={"exe": "x"})
        doc["detection"]["condition"] = " or ".join(["selection"] * 3000)          # ~38 000 chars
        r = self.timed(doc, json.dumps(FIX).encode())
        self.assertEqual(r["conversion"]["status"], "NOT_TESTED")
        self.assertIn("resource limit", r["conversion"]["error"])
        self.assertEqual((r["fixtures"]["status"], r["dev"]["status"]), ("NOT_TESTED", "NOT_TESTED"))
        self.assertIn("Not converted", EX._l3(dict(r, source="r.yml"), "conversion")["text"])
        doc["detection"]["condition"] = ["selection"] * 2000                           # list form counts too
        self.assertEqual(self.timed(doc)["conversion"]["status"], "NOT_TESTED")

    def test_deep_recursion_in_pysigma_is_a_fail_not_a_crash(self):
        doc = sigma(selection={"exe": "x"})
        doc["detection"]["condition"] = "not " * 3000 + "selection"                   # < 16 000 chars
        r = self.timed(doc)
        self.assertEqual(r["conversion"]["status"], "FAIL")
        self.assertFalse(r["executable"])

    def test_engine_refusal_on_fixtures_is_not_tested(self):
        doc = sigma(selection={"exe|startswith": ["memfd:"]})
        with mock.patch.object(L3, "run_query", side_effect=L3.QueryRefused("query refused by the authorizer")):
            fx = self.timed(doc, json.dumps(FIX).encode())["fixtures"]
            self.assertEqual(fx["status"], "NOT_TESTED")
            self.assertIn("authorizer", fx["reason"])
            bad = json.dumps(dict(FIX, no_match=[{"evil": "x"}])).encode()           # content errors still FAIL
            self.assertEqual(self.timed(doc, bad)["fixtures"]["status"], "FAIL")

    def test_overlong_like_pattern_is_refused_by_sqlite(self):
        doc = sigma(selection={"exe|contains": "a" * 60_000})                         # > SQLITE_LIMIT_LIKE_PATTERN_LENGTH
        fx = json.dumps({"match": [{"exe": "a" * 60_000}], "no_match": [{"exe": "b"}]}).encode()
        r = self.timed(doc, fx)
        self.assertEqual(r["fixtures"]["status"], "NOT_TESTED")
        self.assertIn("query", r["fixtures"]["reason"])

    def test_large_value_lists_stay_linear(self):
        doc = sigma(selection={"cmdline|contains": [f"tool{i}" for i in range(5000)]})
        dev = ({"w0": {"y": "1"}, "w1": {"y": "0"}}, {}, L3.guarded_db([{"event_id": "e0", "window_id": "w0", "cmdline": "tool42 x"},
                                                                         {"event_id": "e1", "window_id": "w1", "cmdline": "ls"}]))
        d = self.timed(doc, dev=dev, limit=5.0)["dev"]
        self.assertEqual((d["status"], d["recall_k"], d["fp_k"]), ("MEASURED", 1, 0))


class TestCrosscheck(Base):
    def test_agree_disagree_and_nothing_measured(self):
        dev = {"status": "MEASURED", "recall_k": 2, "n_pos": 5, "fp_k": 0, "n_neg": 9}
        a = os.path.join(self.tmp, "a.json")
        ref = os.path.join(self.tmp, "r.json")
        put = lambda p, o: open(p, "w").write(json.dumps(o))
        put(a, {"layer3": {"sigma": {"rules": [{"rule": "r1", "dev": dev}]}}})
        put(ref, {"rules": {"r1": {"recall_k": 2, "n_pos": 5, "fp_k": 0, "n_neg": 9}}})
        self.assertEqual(L3.crosscheck(a, ref), [])
        put(ref, {"rules": {"r1": {"recall_k": 3, "n_pos": 5, "fp_k": 0, "n_neg": 9}}})
        self.assertTrue(L3.crosscheck(a, ref))
        put(a, {"layer3": {"sigma": {"rules": [{"rule": "r1", "dev": {"status": "NOT_TESTED"}}]}}})
        self.assertIn("nothing was cross-checked", L3.crosscheck(a, ref)[0])


class TestSigmaFuzz(unittest.TestCase):
    def test_random_sigma_documents_never_crash(self):
        import random
        rnd = random.Random(20261115)
        keys = ["exe", "cmdline", "comm", "paths", "TargetFilename", "Image", "", "a|b|c"]
        mods = ["", "|startswith", "|endswith", "|contains", "|re", "|all", "|base64", "|cidr", "|nosuch", "|contains|all"]
        vals = ["x", "", "%", "_", "'", "\\", "*", "?", "memfd:", None, 1, [], ["a", "b"], {"k": "v"}, "a" * 300]
        conds = ["selection", "selection and not filter", "1 of sel*", "all of them", "nope and", "", None, 42]
        statuses = {"PASS", "FAIL", "NOT_TESTED", "MEASURED"}
        dev = ({"w0": {"y": "1"}, "w1": {"y": "0"}}, {}, L3.guarded_db([{"event_id": "e0", "window_id": "w0", "exe": "memfd:x"},
                                                                         {"event_id": "e1", "window_id": "w1", "cmdline": "ls"}]))
        inject = ["' OR 1=1 --", "'); DROP TABLE logs; --", "%", "_", "\\", "memfd:", "x' UNION SELECT name FROM sqlite_master --",
                  "*evil*", "a?b", "\u0000", "é" * 50]
        executed = 0
        for i in range(300):
            if i % 2 == 0:                                   # well-formed: reaches SQL execution
                sel = {rnd.choice(["exe", "cmdline", "comm", "paths", "argv0"]) +
                       rnd.choice(["", "|startswith", "|endswith", "|contains", "|contains|all"]):
                       rnd.choice([rnd.choice(inject), rnd.sample(inject, 2)]) for _ in range(rnd.randint(1, 3))}
                doc = sigma(selection=sel)
                if rnd.random() < 0.5:
                    doc["detection"]["filter"] = {"comm": rnd.choice(inject)}
                    doc["detection"]["condition"] = "selection and not filter"
                r = L3.sigma_rule(f"f{i}", doc, None, None, dev)
                executed += r["executable"]
                self.assertEqual(L3.run_query(dev[2], "SELECT window_id FROM logs"), {"w0", "w1"})   # table intact
                continue
            det = {}
            for name in rnd.sample(["selection", "filter", "sel1", "sel2"], rnd.randint(0, 3)):
                det[name] = {rnd.choice(keys) + rnd.choice(mods): rnd.choice(vals) for _ in range(rnd.randint(0, 3))} \
                    if rnd.random() < 0.8 else [rnd.choice(vals)]
            det["condition"] = rnd.choice(conds)
            doc = sigma()
            doc["detection"] = det if rnd.random() < 0.95 else rnd.choice([[], "x", None])
            if rnd.random() < 0.2:
                doc.pop(rnd.choice(list(doc)))
            fx = json.dumps({"match": [{"exe": "memfd:x"}], "no_match": [{"cmdline": "ls"}]}).encode()
            r = L3.sigma_rule(f"f{i}", doc, None, fx if rnd.random() < 0.5 else None, dev)
            for k in EX.L3_CHECKS:
                self.assertIn(r[k]["status"], statuses, (i, k))
            if not r["executable"]:
                self.assertEqual((r["fixtures"]["status"], r["dev"]["status"]), ("NOT_TESTED", "NOT_TESTED"), i)
        self.assertGreater(executed, 100)                     # the generator really reaches execution


if __name__ == "__main__":
    unittest.main()
