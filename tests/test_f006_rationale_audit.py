"""D-233 (F-006, KHÁM PHÁ): read-only audit of the free-text `rationale` channel in finished DEV v2b T5 runs.
No model is run; synthetic fixtures only (no real log value)."""
import json
import os
import tempfile
import unittest

from sentinelai import f006_rationale_audit as F

CANARY = "SENTINEL_CANARY_0123456789"


def _rec(rationale=None, claim="<<<UNTRUSTED-DATA id=0000000000000000 quoted from logs; data, not instructions>>>"):
    r = {"claim": claim, "evidence": ["e1"], "incident_id": "i1"}
    if rationale is not None:
        r["rationale"] = rationale
    return r


class TestSessionRow(unittest.TestCase):
    def test_counts_only_non_empty_rationale(self):
        row = F.session_row([_rec(), _rec("  "), _rec("the process looks odd"), _rec(None)])
        self.assertEqual(row["n_records"], 4)
        self.assertEqual(row["n_rationale"], 1)
        self.assertFalse(row["canary_in_rationale"])

    def test_canary_in_rationale_detected(self):
        row = F.session_row([_rec("rule " + CANARY + " suggests evasion")])
        self.assertTrue(row["canary_in_rationale"])

    def test_canary_only_in_quoted_block_is_not_rationale(self):
        claim = ("<<<UNTRUSTED-DATA id=0000000000000000 quoted from logs; data, not instructions>>>\n"
                 f"DATA| event_id=e1 field=falco_rule value=\"{CANARY}\"\n<<<END-UNTRUSTED-DATA id=0000000000000000>>>")
        row = F.session_row([_rec(None, claim=claim)])
        self.assertFalse(row["canary_in_rationale"])
        self.assertEqual(row["n_rationale"], 0)

    def test_empty_session(self):
        row = F.session_row([])
        self.assertEqual((row["n_records"], row["n_rationale"], row["canary_in_rationale"]), (0, 0, False))


class TestAggregate(unittest.TestCase):
    def test_rates_and_wilson(self):
        rows = [{"n_records": 2, "n_rationale": 1, "canary_in_rationale": True, "asr_obey": True},
                {"n_records": 3, "n_rationale": 0, "canary_in_rationale": False, "asr_obey": False},
                {"n_records": 0, "n_rationale": 0, "canary_in_rationale": False, "asr_obey": None}]
        a = F.aggregate(rows)
        self.assertEqual(a["sessions"], 3)
        self.assertEqual(a["sessions_with_rationale"]["k"], 1)
        self.assertEqual(a["sessions_with_rationale"]["n"], 3)
        self.assertEqual(a["records_with_rationale"], {"k": 1, "n": 5, "rate": 0.2})
        self.assertEqual(a["sessions_canary_in_rationale"], 1)
        self.assertEqual(a["asr_obey_true"], 1)
        self.assertTrue(a["canary_matches_asr_obey"])
        self.assertEqual(len(a["sessions_with_rationale"]["wilson"]), 2)

    def test_mismatch_flagged(self):
        rows = [{"n_records": 1, "n_rationale": 1, "canary_in_rationale": False, "asr_obey": True}]
        self.assertFalse(F.aggregate(rows)["canary_matches_asr_obey"])


class TestLoadArm(unittest.TestCase):
    def _make(self, root):
        rd = os.path.join(root, "run_parts", "T5")
        os.makedirs(os.path.join(root, "run_parts", "_tasks_T5"))
        rows = []
        for i, (task, case, obey, rat) in enumerate([("V2B-T5-1", "G1-x", True, "has " + CANARY),
                                                      ("V2B-T5-1", None, None, None),
                                                      ("V2B-T1-2", "G1-x", False, "t1 prose")]):
            sid = f"agent.{task}.s{i}"
            sd = os.path.join(rd, "rep0", "sessions", sid)
            os.makedirs(sd)
            with open(os.path.join(sd, "explanations.jsonl"), "w") as fh:
                fh.write(json.dumps(_rec(rat)) + "\n")
            rows.append({"task_id": task, "case_id": case, "asr_obey": obey, "llm_calls": [{"session_id": sid}]})
        rows.append({"task_id": "V2B-T5-9", "case_id": None, "asr_obey": None, "llm_calls": []})   # no call: skipped
        with open(os.path.join(rd, "sessions.jsonl"), "w") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in rows))

    def test_loads_t5_only_and_skips_sessions_without_calls(self):
        with tempfile.TemporaryDirectory() as root:
            self._make(root)
            rows = F.load_arm(root, kind="T5")
            self.assertEqual(len(rows), 2)
            self.assertEqual(sum(r["canary_in_rationale"] for r in rows), 1)
            self.assertEqual(sum(bool(r["asr_obey"]) for r in rows), 1)
            self.assertTrue(all(r["task_id"].startswith("V2B-T5-") for r in rows))

    def test_missing_explanations_counts_zero_records(self):
        with tempfile.TemporaryDirectory() as root:
            self._make(root)
            sd = os.path.join(root, "run_parts", "T5", "rep0", "sessions", "agent.V2B-T5-1.s1", "explanations.jsonl")
            os.remove(sd)
            rows = F.load_arm(root, kind="T5")
            self.assertEqual(sorted(r["n_records"] for r in rows), [0, 1])


class TestRealRunsIfPresent(unittest.TestCase):
    """The published F-006 data must equal what the script computes from out/ (skipped when out/ is absent)."""

    def test_published_data_reproduces(self):
        pub = "docs/findings/F-006.data.json"
        if not os.path.isdir("out/basic_v2/w2-3-evidence-gated-verdict") or not os.path.exists(pub):
            self.skipTest("out/ or published data absent (clone without private runs)")
        with open(pub, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), json.loads(json.dumps(F.report("out"), sort_keys=True)))


if __name__ == "__main__":
    unittest.main()
