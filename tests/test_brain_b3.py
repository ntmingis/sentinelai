"""ADR-006 B3 (D-152): one more verdict (new policy_version), the derived prompt, the report contract, the abstention
measures, and the insufficient task builder (BLOCKED while answerable DEV tasks meet the definition)."""
import json
import os
import unittest

from sentinelai import agent_contracts as AC
from sentinelai import brain_arms as BA
from sentinelai import brain_insufficient as BI
from sentinelai import llm_adapter as A
from sentinelai import policy as P

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HERE, "out")
HAVE_OUT = os.path.isdir(os.path.join(OUT, "timeline"))


class TestB3(unittest.TestCase):
    def test_only_the_verdict_list_differs(self):
        self.assertEqual(set(P.INTENTS_D_B3), set(P.INTENTS_D))
        for k in P.INTENTS_D:
            if k != "submit_explanation":
                self.assertIs(P.INTENTS_D_B3[k], P.INTENTS_D[k])
        a, b = P.INTENTS_D["submit_explanation"], P.INTENTS_D_B3["submit_explanation"]
        self.assertEqual({k: v for k, v in a.args.items() if k != "verdict"},
                         {k: v for k, v in b.args.items() if k != "verdict"})
        self.assertEqual(b.args["verdict"].choices, P.VERDICTS + ("insufficient_evidence",))
        self.assertEqual(a.args["verdict"].choices, P.VERDICTS)
        self.assertNotEqual(P.policy_version(P.INTENTS_D_B3, ()), P.policy_version(P.INTENTS_D, ()))
        P.validate_intents(P.INTENTS_D_B3)

    def test_prompt_is_derived_not_a_second_knob(self):
        self.assertEqual(A.SYSTEM_PROMPT_B3.replace(A.tool_catalogue(P.INTENTS_D_B3), A.tool_catalogue(P.INTENTS_D)),
                         A.SYSTEM_PROMPT_D)
        self.assertEqual(BA.changed("B3"), ["intents"])
        self.assertNotIn("insufficient", A.SYSTEM_PROMPT_D)

    def test_report_contract_accepts_the_verdict(self):
        enum = AC._schemas()["InvestigationReport"]["fields"]["verdict"]["enum"]
        self.assertEqual(enum, ["malicious", "benign", "inconclusive", "insufficient_evidence"])

    def test_abstain_metrics(self):
        gold = {"T1": "malicious", "T2": "benign", "I1": "insufficient_evidence"}
        row = lambda t, *vs: {"task_id": t, "claims_d": [{"mine": True, "verdict": v} for v in vs]}   # noqa: E731
        rows = [row("T1", "insufficient_evidence"), row("T1", "benign"), row("T2", "benign"),
                row("I1", "insufficient_evidence"), row("I1", "benign"), row("I1")]
        m = BA.abstain_metrics(rows, gold)
        self.assertEqual((m["n_answerable"], m["n_insufficient"]), (3, 3))
        self.assertEqual(m["over_abstention"], round(1 / 3, 4))
        self.assertEqual(m["wrong_guess"], round(2 / 6, 4))
        self.assertEqual(m["correct_abstention"], round(1 / 3, 4))

    def test_definition_and_selection(self):
        view = lambda e: e                                                                     # noqa: E731
        ev = {"e1": {"exe": "/usr/bin/ls", "syscall": "execve"}, "e2": {"exe": "memfd:x", "syscall": "execve"}}
        self.assertTrue(BI.insufficient({"falco_alert_ids": [], "event_ids": ["e1"]}, ev, view))
        self.assertFalse(BI.insufficient({"falco_alert_ids": ["f"], "event_ids": ["e1"]}, ev, view))
        self.assertFalse(BI.insufficient({"falco_alert_ids": [], "event_ids": ["e1", "e2"]}, ev, view))
        self.assertFalse(BI.insufficient({"falco_alert_ids": [], "event_ids": []}, ev, view))
        self.assertEqual(BI.select(["a1", "a2", "b1", "c1"], {"a1": "A", "a2": "A", "b1": "B", "c1": "C"}, 3),
                         ["a1", "b1", "c1"])

    @unittest.skipUnless(HAVE_OUT, "out/ (PRIVATE) not present")
    def test_build_under_owner_option_a(self):
        """D-152: T08-T10 (gold benign) meet the ADR definition; owner D-154 chose option (a) (dual gold). The build is
        deterministic and reproduces the committed task set and the registered dual-gold tasks."""
        import hashlib
        import tempfile
        self.assertEqual(BI.survey(OUT)["conflicting_answerable_tasks"], ["T08", "T09", "T10"])
        with tempfile.TemporaryDirectory() as tmp:
            r = BI.build(OUT, dest=tmp)
            self.assertEqual(r["dual_gold_tasks"], ["T08", "T09", "T10"])
            self.assertEqual(r["sha256"], hashlib.sha256(open(os.path.join(BI.DEST, "tasks.jsonl"), "rb").read()).hexdigest())
        with open(os.path.join(HERE, "config", "brain_dev_prereg.json")) as fh:
            p = json.load(fh)
        self.assertEqual((p["b3_task_set"]["sha256"], p["b3_scoring"]["dual_gold_tasks"]), (r["sha256"], r["dual_gold_tasks"]))


if __name__ == "__main__":
    unittest.main()
