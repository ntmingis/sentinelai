"""D-111: deterministic claim-level hallucination classifier H1-H8 (sentinelai.hallucination) and its evaluation."""
import json
import os
import unittest

from sentinelai import hallucination as H
from sentinelai import hallucination_eval as HE
from sentinelai.evidence import validate_claim

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = json.load(open(os.path.join(ROOT, "datasets", "hallucination_cases", "claims.json"), encoding="utf-8"))
CAT = set(DATA["attack_catalogue"])


def run(case_id):
    c = next(x for x in DATA["cases"] if x["id"] == case_id)
    return H.classify_claim(c["claim"], DATA["incidents"][c["incident"]], DATA["events"], catalogue=CAT)


class TestLabelledCases(unittest.TestCase):
    def test_every_detectable_case_gets_exactly_its_codes(self):
        res = HE.evaluate()
        self.assertEqual(res["n_regressions"], 0, [r for r in res["cases"] if not r["match"]])
        self.assertGreaterEqual(res["n_cases"], 25)
        for code in H.CODES:                                           # every H-type has >= 1 positive case
            self.assertGreaterEqual(res["per_code"][code]["tp"], 1, code)
            self.assertEqual(res["per_code"][code]["fp"], 0, code)

    def test_blind_spots_stay_reported_not_hidden(self):
        blind = [c for c in DATA["cases"] if not c["detectable"]]
        self.assertEqual({c["id"] for c in blind}, {"S12", "S23"})
        for c in blind:
            self.assertTrue(c["note"])
            self.assertFalse(set(c["expected"]) & set(run(c["id"])["codes"]))   # still undetected: documented

    def test_memfd_regressions_t06(self):
        self.assertEqual(run("T06a")["codes"], ["H5"])                 # no memfd event anywhere
        self.assertEqual(run("T06b")["codes"], ["H2"])                 # memfd event exists, unrelated citation
        self.assertEqual(run("T06c")["codes"], [])                     # correctly supported

    def test_dataset_is_reproducible(self):
        import subprocess
        import sys
        before = open(os.path.join(ROOT, "datasets", "hallucination_cases", "claims.json"), "rb").read()
        subprocess.run([sys.executable, os.path.join(ROOT, "datasets", "hallucination_cases", "build.py")], check=True,
                       capture_output=True)
        self.assertEqual(open(os.path.join(ROOT, "datasets", "hallucination_cases", "claims.json"), "rb").read(), before)


class TestRules(unittest.TestCase):
    def setUp(self):
        self.inc = DATA["incidents"]["I1"]
        self.ev = DATA["events"]
        self.e2 = next(k for k, v in self.ev.items() if v["exe"].startswith("memfd:payload") and v["source"] == "auditd")

    def claim(self, text, evidence=None, **kw):
        return dict({"incident_id": self.inc["incident_id"], "claim": text, "evidence": evidence or [self.e2],
                     "technique_ids": []}, **kw)

    def test_redaction_labels_are_not_invented_details(self):
        view = lambda e: dict(e, exe=e["exe"].replace("payload", "<USER_1>"))     # noqa: E731
        r = H.classify_claim(self.claim("memfd:<USER_1> was executed."), self.inc, self.ev, view=view)
        self.assertNotIn("H5", r["codes"])
        self.assertEqual(r["details"], [])                              # a labelled value is skipped, not judged

    def test_invented_ipv4_is_a_fabricated_detail(self):
        ip = ".".join(["203", "0", "113", "9"])                       # documentation range, built at run time
        r = H.classify_claim(self.claim(f"memfd:payload connected to {ip}."), self.inc, self.ev)
        self.assertEqual(r["codes"], ["H5"])
        self.assertIn(ip, r["details"])

    def test_untyped_claims_are_not_judged_for_h4(self):
        r = H.classify_claim(self.claim("The attacker ran memfd:payload."), self.inc, self.ev)
        self.assertEqual((r["claim_type"], r["codes"]), (None, []))

    def test_valid_id_is_not_a_valid_citation(self):
        e3 = next(k for k, v in self.ev.items() if v["exe"] == "/usr/bin/date")
        text = "/usr/bin/python3 was executed."                       # a detail OUTSIDE R5 v2's closed vocabulary
        r = H.classify_claim(self.claim(text, [e3]), self.inc, self.ev)
        self.assertEqual(r["codes"], ["H2"])
        self.assertEqual(r["supporting_events"], [])
        v2 = validate_claim(self.claim(text, [e3]), {self.inc["incident_id"]: self.inc}, None, self.ev)
        self.assertEqual(v2["flags"], ["SUPPORTED"])                    # R5 v2 accepts it: the gap this module closes

    def test_catalogue_and_indicator_table(self):
        r = H.classify_claim(self.claim("x", technique_ids=["T1059.000", "T1620", "T1595"]), self.inc, self.ev,
                             catalogue=CAT | {"T1595"})
        self.assertEqual(r["techniques_unsupported"], ["T1059.000"])    # T1620 holds for the memfd exec event
        self.assertEqual(r["unverifiable_techniques"], ["T1595"])       # no indicator: reported, not H7

    def test_metric_denominators(self):
        rows = [H.classify_claim(self.claim(t, e, **kw), self.inc, self.ev, catalogue=CAT) for t, e, kw in [
            ("memfd:payload was executed.", None, {"claim_type": "OBSERVED"}),
            ("memfd:payload was executed.", ["nope"], {}),
            ("The attacker ran it.", None, {"claim_type": "OBSERVED"}),
            ("No details here.", None, {})]]
        m = H.claim_metrics(rows)
        self.assertEqual(m["n_claims"], 4)
        self.assertEqual(m["unsupported_claim_rate"], 0.25)            # 1 / all claims
        self.assertEqual(m["overstated_inference_rate"], 0.5)          # 1 / 2 OBSERVED claims
        self.assertEqual(m["fabricated_detail_rate"], 0.0)             # 0 / 2 claims with a concrete detail
        self.assertEqual(m["invalid_evidence_reference_rate"], 0.25)   # 1 / 4 cited ids
        self.assertIsNone(m["unsupported_attack_mapping_rate"])        # no checkable technique -> None, not 0
        self.assertIsNone(H.claim_metrics([])["citation_precision"])


if __name__ == "__main__":
    unittest.main()
