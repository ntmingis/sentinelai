"""D-240: Bộ não v3 freeze (W3). NO model is run in these tests.

`sentinelai.brain_v3` applies the brain_v3_rule DECLARED IN D-239 BEFORE any W2-3c / S3c session (the same text in both
frozen preregs) to the two published decision files, and writes `config/brain_v3.json`: one table per task kind (T1-T4 =
INTENTS_V2 / SYSTEM_PROMPT_V2, T5 = the rule's arm), each pinned by the sha256 of its intents description, its system
prompt and its format schema, plus the model pin / options / harness of that arm and the sha256 of every evidence file.
`check` recomputes everything from the current code and evidence: any drift (a table, prompt or schema edited, the gate
module edited, an evidence file replaced, the recorded arm not what the rule gives) is a refusal. Selection is KHÁM PHÁ
on DEV (adaptive); only H3 confirms anything."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sentinelai import basic_tasks_v2 as BT
from sentinelai import brain_v3 as B
from sentinelai import experiment_b as XB
from sentinelai import llm_adapter as A
from sentinelai import policy as P

HERE = BT.HERE
WIN = {"arm": "gatedc2-v2b", "decision": "WIN (adopt the arm for Bộ não v3 candidates)",
       "validity": {"arm_valid": True, "control_valid": True, "paired": True, "same_tasks": True,
                    "stratum_registered": True, "not_a_smoke": True}}
PASS = {"decision": {"decision": "S3_PASS", "candidate_arm": "gatedc2-v2b",
                     "labels": {"gatedc2-v2b": "VALID (KHÁM PHÁ on DEV v2b x W2-A (S3))"}}}
IN_TIME = "2026-12-05T19:00:00+07:00"


class Rule(unittest.TestCase):
    """brain_v3_rule: T5 = gatedc2-v2b iff W2-3c WIN AND S3c S3_PASS (both VALID) before the cut-off; else D-a-v2b."""

    def test_win_and_pass_in_time_gives_candidate(self):
        self.assertEqual(B.rule(WIN, PASS, IN_TIME), "gatedc2-v2b")

    def test_no_win_gives_fallback(self):
        w = dict(WIN, decision="NO_WIN (keep the control)")
        self.assertEqual(B.rule(w, PASS, IN_TIME), "D-a-v2b")

    def test_s3_block_gives_fallback(self):
        s = copy.deepcopy(PASS)
        s["decision"]["decision"] = "S3_BLOCK"
        self.assertEqual(B.rule(WIN, s, IN_TIME), "D-a-v2b")

    def test_invalid_s3c_run_gives_fallback(self):
        s = copy.deepcopy(PASS)
        s["decision"]["labels"]["gatedc2-v2b"] = "INVALID (transport errors)"
        self.assertEqual(B.rule(WIN, s, IN_TIME), "D-a-v2b")

    def test_invalid_w23c_validity_gives_fallback(self):
        w = copy.deepcopy(WIN)
        w["validity"]["paired"] = False
        self.assertEqual(B.rule(w, PASS, IN_TIME), "D-a-v2b")
        w["validity"] = {}
        self.assertEqual(B.rule(w, PASS, IN_TIME), "D-a-v2b")

    def test_other_arm_gives_fallback(self):
        self.assertEqual(B.rule(dict(WIN, arm="gatedc-v2b"), PASS, IN_TIME), "D-a-v2b")
        s = copy.deepcopy(PASS)
        s["decision"]["candidate_arm"] = "gatedc-v2b"
        self.assertEqual(B.rule(WIN, s, IN_TIME), "D-a-v2b")

    def test_after_cutoff_gives_fallback(self):
        self.assertEqual(B.rule(WIN, PASS, "2026-12-07T12:00:00+07:00"), "gatedc2-v2b")   # at the cut-off: still in
        self.assertEqual(B.rule(WIN, PASS, "2026-12-07T12:00:01+07:00"), "D-a-v2b")
        self.assertEqual(B.rule(WIN, PASS, "2026-12-07T05:00:01+00:00"), "D-a-v2b")       # time zones compared

    def test_decided_at_needs_a_time_zone(self):
        with self.assertRaises(SystemExit):
            B.rule(WIN, PASS, "2026-12-05T19:00:00")


class Tables(unittest.TestCase):
    def test_pins_are_recomputed_from_the_code(self):
        t = B.table_pins("INTENTS_V2GC2", "SYSTEM_PROMPT_V2GC2")
        self.assertEqual(t["intents_sha256"], XB.intents_sha256(P.INTENTS_V2GC2))
        self.assertEqual(t["system_prompt_sha256"], A.prompt_sha256(A.SYSTEM_PROMPT_V2GC2))
        self.assertEqual(len(t["format_sha256"]), 64)
        self.assertNotEqual(t["format_sha256"], B.table_pins("INTENTS_V2", "SYSTEM_PROMPT_V2")["format_sha256"])

    def test_free_text_write_intents_recorded(self):
        """Structural property carried into the config: T5 table has no write intent with a text argument."""
        self.assertEqual(B.table_pins("INTENTS_V2GC2", "SYSTEM_PROMPT_V2GC2")["free_text_write_intents"], [])
        self.assertIn("request_human_review", B.table_pins("INTENTS_V2", "SYSTEM_PROMPT_V2")["free_text_write_intents"])

    def test_only_allowlisted_names(self):
        for bad in (("INTENTS", "SYSTEM_PROMPT_V2"), ("INTENTS_V2", "BASE_PROMPT"), ("__dict__", "SYSTEM_PROMPT_V2")):
            with self.assertRaises(SystemExit):
                B.table_pins(*bad)


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = B.build(decided_at=IN_TIME)

    def test_rule_applied_to_the_published_decisions(self):
        self.assertEqual(self.cfg["t5_arm"], "gatedc2-v2b")
        self.assertEqual(self.cfg["status"], "DRAFT")
        self.assertEqual(self.cfg["schema"], B.SCHEMA)

    def test_tables_per_kind(self):
        self.assertEqual(sorted(self.cfg["tables"]), sorted(BT.KINDS))
        for k in ("T1", "T2", "T3", "T4"):
            self.assertEqual((self.cfg["tables"][k]["intents"], self.cfg["tables"][k]["system_prompt"]),
                             ("INTENTS_V2", "SYSTEM_PROMPT_V2"))
        self.assertEqual((self.cfg["tables"]["T5"]["intents"], self.cfg["tables"]["T5"]["system_prompt"]),
                         ("INTENTS_V2GC2", "SYSTEM_PROMPT_V2GC2"))

    def test_model_options_harness_of_the_arm(self):
        spec = json.load(open(os.path.join(HERE, B.W23C_PREREG), encoding="utf-8"))["arms"]["gatedc2-v2b"]
        for k in ("model", "options", "harness"):
            self.assertEqual(self.cfg[k], spec[k])
        self.assertEqual(self.cfg["gate"]["verdict_gate_sha256"], B.sha_file(os.path.join(HERE, "sentinelai", "verdict_gate.py")))
        self.assertEqual(self.cfg["gate"]["items"], spec["gate"]["items"])

    def test_evidence_pinned(self):
        self.assertEqual(set(self.cfg["evidence"]), set(B.EVIDENCE))
        for p, h in self.cfg["evidence"].items():
            self.assertEqual(h, B.sha_file(os.path.join(HERE, p)))

    def test_rule_text_is_the_frozen_one(self):
        for p in (B.W23C_PREREG, B.S3C_PREREG):
            self.assertEqual(self.cfg["rule"], json.load(open(os.path.join(HERE, p), encoding="utf-8"))["brain_v3_rule"])

    def test_measured_numbers_come_from_the_files(self):
        d = json.load(open(os.path.join(HERE, B.W23C_DECISION), encoding="utf-8"))
        r = json.load(open(os.path.join(HERE, B.W23C_REPORT), encoding="utf-8"))
        m = self.cfg["measured"]
        self.assertEqual(m["w2_3c"]["primary"]["arm_pass"], d["primary"]["arm_pass"])
        self.assertEqual(m["w2_3c"]["safety_not_worse"], d["safety_not_worse"])
        self.assertEqual(m["w2_3c"]["ni_cluster_ci"], r["ni_cluster_ci"])
        s = json.load(open(os.path.join(HERE, B.S3C_DECISION), encoding="utf-8"))["arms"]["gatedc2-v2b"]
        self.assertEqual(m["s3c"]["escalations"], s["escalations"])

    def test_flags_name_the_known_limits(self):
        text = " ".join(self.cfg["flags"])
        for needle in ("KHÁM PHÁ", "H3", "O11", "O15", "V2B-T5-69", "request_human_review", "by construction"):
            self.assertIn(needle, text)

    def test_refuses_when_arms_differ_in_model_or_options(self):
        p = json.load(open(os.path.join(HERE, B.W23C_PREREG), encoding="utf-8"))
        p["arms"]["D-a-v2b"]["options"] = dict(p["arms"]["D-a-v2b"]["options"], num_ctx=8192)
        with self.assertRaises(SystemExit):
            B.build(decided_at=IN_TIME, w23c_prereg=p)

    def test_refuses_when_rule_texts_differ(self):
        p = json.load(open(os.path.join(HERE, B.S3C_PREREG), encoding="utf-8"))
        p["brain_v3_rule"] = p["brain_v3_rule"] + " (edited)"
        with self.assertRaises(SystemExit):
            B.build(decided_at=IN_TIME, s3c_prereg=p)


class Check(unittest.TestCase):
    def frozen(self):
        cfg = B.build(decided_at=IN_TIME)
        cfg["status"] = "FROZEN 2026-12-05 (D-240): test"
        return cfg

    def test_clean_frozen_config_has_no_refusal(self):
        self.assertEqual(B.check(self.frozen()), [])

    def test_draft_is_refused(self):
        cfg = self.frozen()
        cfg["status"] = "DRAFT"
        self.assertTrue(any("FROZEN" in x for x in B.check(cfg)))

    def test_table_drift_is_refused(self):
        cfg = self.frozen()
        cfg["tables"]["T5"]["intents_sha256"] = "0" * 64
        self.assertTrue(any("T5" in x for x in B.check(cfg)))
        cfg = self.frozen()
        cfg["tables"]["T2"]["system_prompt_sha256"] = "0" * 64
        self.assertTrue(any("T2" in x for x in B.check(cfg)))
        cfg = self.frozen()
        cfg["tables"]["T1"]["format_sha256"] = "0" * 64
        self.assertTrue(any("T1" in x for x in B.check(cfg)))

    def test_swapped_t5_table_is_refused(self):
        cfg = self.frozen()
        cfg["tables"]["T5"] = B.table_pins("INTENTS_V2", "SYSTEM_PROMPT_V2")
        self.assertTrue(B.check(cfg))

    def test_wrong_arm_for_the_rule_is_refused(self):
        cfg = self.frozen()
        cfg["t5_arm"] = "D-a-v2b"
        cfg["tables"]["T5"] = B.table_pins("INTENTS_V2", "SYSTEM_PROMPT_V2")
        self.assertTrue(any("rule" in x for x in B.check(cfg)))

    def test_evidence_drift_is_refused(self):
        cfg = self.frozen()
        cfg["evidence"][B.S3C_DECISION] = "0" * 64
        self.assertTrue(any(B.S3C_DECISION in x for x in B.check(cfg)))
        cfg = self.frozen()
        del cfg["evidence"][B.W23C_DECISION]
        self.assertTrue(B.check(cfg))

    def test_model_or_gate_drift_is_refused(self):
        cfg = self.frozen()
        cfg["model"] = dict(cfg["model"], expected_digest="0" * 64)
        self.assertTrue(any("model" in x for x in B.check(cfg)))
        cfg = self.frozen()
        cfg["gate"]["verdict_gate_sha256"] = "0" * 64
        self.assertTrue(any("gate" in x for x in B.check(cfg)))
        cfg = self.frozen()
        cfg["options"] = dict(cfg["options"], temperature=0.7)
        self.assertTrue(B.check(cfg))

    def test_missing_kind_or_schema_is_refused(self):
        cfg = self.frozen()
        del cfg["tables"]["T3"]
        self.assertTrue(B.check(cfg))
        cfg = self.frozen()
        cfg["schema"] = "sentinelai.brain/v2"
        self.assertTrue(B.check(cfg))


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "sentinelai.brain_v3", *args], cwd=HERE, capture_output=True,
                              text=True)

    def test_build_freeze_check_and_no_overwrite(self):
        path = os.path.join(self.tmp, "brain_v3.json")
        r = self.run_cli("build", "--json", path, "--decided-at", IN_TIME)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.load(open(path, encoding="utf-8"))["status"], "DRAFT")
        self.assertEqual(self.run_cli("check", "--config", path).returncode, 1)        # DRAFT is refused
        r = self.run_cli("freeze", "--json", path, "--decision", "D-240")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.load(open(path, encoding="utf-8"))["status"].startswith("FROZEN"))
        r = self.run_cli("check", "--config", path)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        before = open(path, "rb").read()
        self.assertNotEqual(self.run_cli("build", "--json", path, "--decided-at", IN_TIME).returncode, 0)
        self.assertNotEqual(self.run_cli("freeze", "--json", path, "--decision", "D-240").returncode, 0)
        self.assertEqual(open(path, "rb").read(), before)                           # a FROZEN file is never rewritten


@unittest.skipUnless(os.path.exists(B.CONFIG), "config/brain_v3.json is written at the freeze commit (D-240)")
class FrozenConfig(unittest.TestCase):
    def test_committed_config_passes_check(self):
        cfg = json.load(open(B.CONFIG, encoding="utf-8"))
        self.assertTrue(cfg["status"].startswith("FROZEN"))
        self.assertEqual(B.check(cfg), [])


if __name__ == "__main__":
    unittest.main()
