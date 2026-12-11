"""N3 support: index builder + CLI on a synthetic out/ tree."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from sentinelai import policy as P
from sentinelai import policy_index as PI

RULES_TXT = "- macro: never_true\n  condition: (evt.num=0)\n- list: 'shell_binaries'\n  items: [sh]\n" \
            "- rule: Fileless execution via memfd_create\n  desc: x\n  # - rule: commented\n"


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class TestPolicyIndex(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root, self.out = t.name, os.path.join(t.name, "out")
        w(os.path.join(self.out, "split", "split_manifest.json"),
          json.dumps({"run_roles": {"r_dev": "val", "r_other": "train", "r_test": "test"}}))
        w(os.path.join(self.out, "timeline", "incidents.jsonl"),
          "".join(json.dumps({"incident_id": i, "run_id": r}) + "\n"
                  for i, r in (("a" * 16, "r_dev"), ("b" * 16, "r_other"))))
        w(os.path.join(self.out, "timeline", "event_assign.tsv"),
          "event_id\tproc_id\tincident_id\tscope\n" + f"{'1' * 40}\tp\t{'a' * 16}\thost\n"
          + f"{'2' * 40}\tp\t{'b' * 16}\thost\n")
        w(os.path.join(self.out, "events_falco.jsonl"),
          json.dumps({"event_id": "3" * 40, "run_id": "r_dev"}) + "\n"
          + json.dumps({"event_id": "4" * 40, "run_id": "r_other"}) + "\n"
          + json.dumps({"event_id": "5" * 40, "run_id": "r_dev_x", "note": '"run_id": "r_dev"'}) + "\n")
        for rel in PI.RULESETS.values():
            w(os.path.join(self.root, rel), RULES_TXT)

    def test_rule_names(self):
        self.assertEqual(PI.rule_names(RULES_TXT),
                         {"never_true", "shell_binaries", "Fileless execution via memfd_create"})

    def test_load_index_only_scope(self):
        idx = PI.load_index(self.out, frozenset({"r_dev"}), root=self.root)
        self.assertEqual(idx.incident_run, {"a" * 16: "r_dev"})
        self.assertEqual(idx.event_run, {"1" * 40: "r_dev", "3" * 40: "r_dev"})
        self.assertEqual(set(idx.rules), set(PI.RULESETS))
        sess = P.load_session({"session_id": "s", "scope": {"run_ids": ["r_dev"]}}, PI.run_roles(self.out))
        eng = P.PolicyEngine(sess, idx, P.DecisionLog(os.path.join(self.root, "log", "d.jsonl")))
        self.assertTrue(eng.decide({"intent": "get_event", "args": {"event_id": "3" * 40}}).allow)
        self.assertEqual(eng.decide({"intent": "get_event", "args": {"event_id": "4" * 40}}).reason,
                         "OUT_OF_SCOPE")

    def _cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = PI.main(list(argv))
        return rc, buf.getvalue()

    def test_cli_check_session_refuses_test_runs(self):
        cfg = os.path.join(self.root, "s.json")
        w(cfg, json.dumps({"session_id": "s", "scope": {"run_ids": ["r_test"]}}))
        rc, out = self._cli("check-session", "--session", cfg, "--out", self.out)
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED", out)

    def test_cli_verify_log(self):
        sess = P.load_session({"session_id": "s", "scope": {"run_ids": ["r_dev"]}}, PI.run_roles(self.out))
        idx = P.ScopeIndex(frozenset({"r_dev"}))
        path = os.path.join(self.root, "log", "d.jsonl")
        eng = P.PolicyEngine(sess, idx, P.DecisionLog(path))
        eng.decide({"intent": "list_runs", "args": {}})
        self.assertEqual(self._cli("verify-log", path), (0, "POLICY-LOG: OK lines=1\n"))
        w(path, "x\n")
        self.assertEqual(self._cli("verify-log", path)[0], 1)


if __name__ == "__main__":
    unittest.main()
