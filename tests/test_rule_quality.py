"""N1 / AUTOPLAN P8: CI fails on a missing fixture or tag; Navigator layer is deterministic and well-formed;
scorecard is byte-stable; pre-commit blocks private paths. Uses the pinned ATT&CK when present, else a stub."""
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import precommit as PC
from sentinelai import rule_quality as Q

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "detections", "sigma")


def stub_attack(path):
    objs = [{"type": "attack-pattern", "name": n, "external_references": [{"source_name": "mitre-attack", "external_id": t}]}
            for t, n in (("T1620", "Reflective Code Loading"), ("T1027", "Obfuscated Files or Information"),
                         ("T1027.011", "Fileless Storage"), ("T1059", "Command and Scripting Interpreter"),
                         ("T1059.004", "Unix Shell"), ("T1105", "Ingress Tool Transfer"),
                         ("T1574", "Hijack Execution Flow"), ("T1574.006", "Dynamic Linker Hijacking"))]
    objs.append({"type": "attack-pattern", "name": "Old", "revoked": True,
                 "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]})
    with open(path, "w") as fh:
        json.dump({"objects": objs}, fh)


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name
        self.attack = os.path.join(t.name, "attack.json")
        stub_attack(self.attack)
        self.rules = os.path.join(t.name, "sigma")
        shutil.copytree(RULES, self.rules)

    def edit(self, rel, old, new):
        p = os.path.join(self.rules, rel)
        with open(p) as fh:
            s = fh.read()
        self.assertIn(old, s)
        with open(p, "w") as fh:
            fh.write(s.replace(old, new))


class TestCheck(Base):
    def test_repo_rules_pass(self):
        errs, per = Q.check(self.rules, self.attack)
        self.assertEqual(errs, [])
        self.assertEqual(set(per), {"memfd_exec", "memfd_exec_v2", "download_pipe_shell", "ld_preload_cmdline"})
        self.assertTrue(per["memfd_exec_v2"]["posthoc"])

    def test_missing_fixture_fails(self):
        os.remove(os.path.join(self.rules, "fixtures", "ld_preload_cmdline.json"))
        self.assertTrue(any("fixture file missing" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_missing_negative_fixture_fails(self):
        p = os.path.join(self.rules, "fixtures", "memfd_exec.json")
        with open(p) as fh:
            fx = json.load(fh)
        fx["no_match"] = []
        with open(p, "w") as fh:
            json.dump(fx, fh)
        self.assertTrue(any("no_match" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_wrong_fixture_expectation_fails(self):
        self.edit("fixtures/memfd_exec.json", '"/usr/bin/memfd_tool"', '"memfd:oops"')
        self.assertTrue(any("no_match[0] matched" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_unknown_fixture_field_fails(self):
        self.edit("fixtures/memfd_exec.json", '"comm": "3"', '"process": "3"')
        self.assertTrue(any("unknown fields" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_missing_attack_tag_fails(self):
        self.edit("ld_preload_cmdline.yml", "  - attack.t1574.006\n", "")
        self.assertTrue(any("no ATT&CK technique tag" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_unknown_or_revoked_technique_fails(self):
        self.edit("ld_preload_cmdline.yml", "attack.t1574.006", "attack.t9999")
        self.assertTrue(any("not in pinned ATT&CK" in e for e in Q.check(self.rules, self.attack)[0]))

    def test_design_flag_and_required_keys(self):
        self.edit("memfd_exec.yml", "DESIGN-AWARE (D-027)", "see D-027")
        self.edit("memfd_exec.yml", "level: high", "")
        errs = Q.check(self.rules, self.attack)[0]
        self.assertTrue(any("DESIGN-AWARE or POST-HOC" in e for e in errs))
        self.assertTrue(any("missing key 'level'" in e for e in errs))

    def test_cli_exit_codes(self):
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            self.assertEqual(Q.main(["check", "--rules", self.rules, "--attack", self.attack]), 0)
            os.remove(os.path.join(self.rules, "fixtures", "memfd_exec.json"))
            self.assertEqual(Q.main(["check", "--rules", self.rules, "--attack", self.attack]), 1)


class TestLayer(Base):
    def test_layer_spec_fields_and_determinism(self):
        a, b = Q.dump(Q.layer(self.rules, self.attack)), Q.dump(Q.layer(self.rules, self.attack))
        self.assertEqual(a, b)
        lay = json.loads(a)
        self.assertEqual((lay["domain"], lay["versions"]["layer"]), ("enterprise-attack", "4.5"))
        self.assertTrue(lay["name"])
        t = {x["techniqueID"]: x for x in lay["techniques"]}
        self.assertEqual(t["T1620"]["score"], 2)                  # memfd_exec + v2
        self.assertIn("post-hoc", t["T1620"]["comment"])
        self.assertEqual(list(t), sorted(t))
        self.assertTrue(all(isinstance(x["score"], int) for x in lay["techniques"]))
        self.assertEqual(t["T1574.006"]["metadata"][0]["value"], "Hijack Execution Flow: Dynamic Linker Hijacking")

    def test_tracked_layer_is_current(self):
        if not os.path.exists(Q.ATTACK):
            self.skipTest("pinned ATT&CK not fetched")
        with open(os.path.join(ROOT, "docs", "lab1", "attack_layer.json"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), Q.dump(Q.layer(RULES)))


class TestScorecard(Base):
    def test_scorecard_stable_and_complete(self):
        out = os.path.join(self.tmp, "out")
        os.makedirs(os.path.join(out, "sigma"))
        r = lambda k: {"recall": k / 10, "recall_k": k, "n_pos": 10, "recall_wilson": [0.0, 0.5], "fp_rate": 0.0,
                       "fp_k": 0, "n_neg": 20, "recall_by_family": {"memfd": f"{k}/2", "ptrace": "0/2"}}
        with open(os.path.join(out, "sigma", "results.json"), "w") as fh:
            json.dump({"rules": {"memfd_exec": r(1), "download_pipe_shell": r(2), "ld_preload_cmdline": r(0)},
                       "any_rule": r(3)}, fh)
        a = Q.scorecard(self.rules, out, self.attack)
        self.assertEqual(a, Q.scorecard(self.rules, out, self.attack))
        self.assertIn("**PASS**", a)
        self.assertIn("not scored (post-hoc, D-044)", a)
        self.assertIn("+ community + lab v1 (A') |", a)
        self.assertIn("memfd 1/2", a)
        self.assertNotIn("ptrace 0/2", a)
        with self.assertRaises(FileNotFoundError):
            Q.scorecard(self.rules, os.path.join(self.tmp, "none"), self.attack)


class TestPrecommit(unittest.TestCase):
    def test_blocked_paths(self):
        bad = ["out/x.json", "raw_recovery/a", "rag/raw/attack_enterprise", "docs/report/build/r.docx",
               "release/data/w.csv", "docs/report/author.PRIVATE.json", "config/anonymization_terms.txt", "k.pem"]
        ok = ["release/data/MANIFEST.json", "sentinelai/x.py", "docs/lab1/SCORECARD.md", "outline.md"]
        self.assertEqual(PC.blocked_paths(bad + ok), bad)

    def test_identity_hits_block_username_too(self):
        # D-182 (Q-D178-1): term:username was WARN only (D-065); it now blocks like every other kind
        from sentinelai.redact import Redactor
        red = Redactor([("person", "Nguyen Van Teo"), ("username", "teo")])
        block, warn = PC.identity_hits({"a.md": "by Nguyen Van Teo", "b.md": "teo", "c.md": "clean"}, red)
        self.assertEqual(set(block), {"a.md", "b.md"})
        self.assertEqual(block["b.md"], {"term:username": 1})
        self.assertEqual(warn, {})
        self.assertEqual(PC.WARN_ONLY, ())

    def test_only_d077_host_only_ips_are_exempt(self):
        from sentinelai.redact import Redactor
        red = Redactor([])
        ip = lambda *o: ".".join(map(str, o))          # built at run time: no IP literal in this file
        block, _ = PC.identity_hits({"a.md": "endpoint http://192.168.56.1:11434, subnet 192.168.56.0/24 (255.255.255.0), not 0.0.0.0",
                                     "b.md": f"vm at {ip(203, 0, 113, 7)}", "c.md": f"wifi {ip(198, 51, 100, 4)}"}, red)
        self.assertEqual(set(block), {"b.md", "c.md"})

    def test_hook_script_is_tracked_and_executable(self):
        p = os.path.join(ROOT, "tools", "git-hooks", "pre-commit")
        self.assertTrue(os.access(p, os.X_OK))
        with open(p) as fh:
            self.assertIn("sentinelai.precommit", fh.read())


if __name__ == "__main__":
    unittest.main()
