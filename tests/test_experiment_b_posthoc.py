"""D-115 part B (KHÁM PHÁ): exploratory analysis of experiment B on a small self-built fixture — funnel, unique key,
checkable definition (+ R5 v2 vocabulary side column), H1 interval, empty claims, H7 coverage, H8 statement, claim
types, substantive utility, cross-check, residual-scanned claim texts, determinism. No lab data, no network."""
import json
import os
import tempfile
import unittest

from sentinelai import experiment_b_posthoc as XP
from sentinelai.agent_eval import session_id
from sentinelai.redact import Redactor

E1, E2, E3 = "a" * 40, "b" * 40, "c" * 40
INC = {"1111111111111111": {"event_ids": [E1, E2], "falco_alert_ids": [], "scope": "host"},
       "2222222222222222": {"event_ids": [E3], "falco_alert_ids": [], "scope": "host"}}
EVENTS = {E1: {"event_id": E1, "exe": "/bin/sh", "comm": "sh", "cmdline": "sh -c id", "syscall": "execve", "pid": 7},
          E2: {"event_id": E2, "exe": "/usr/bin/curl", "comm": "curl", "cmdline": "curl x", "syscall": "execve"},
          E3: {"event_id": E3, "exe": "/bin/ls", "comm": "ls", "cmdline": "ls", "syscall": "execve"}}
TASKS = [{"task_id": "T01", "incident_id": "1111111111111111", "run_id": "r"}]
CATALOGUE = {"T1059.004", "T1218", "T1620"}


def sub(claim, ev, verdict="malicious", tids=(), ctype=None, inc="1111111111111111"):
    r = {"incident_id": inc, "verdict": verdict, "claim": claim, "evidence": list(ev), "technique_ids": list(tids)}
    if ctype:
        r["claim_type"] = ctype
    return r


def write_session(d, decisions, explanations):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "decisions.jsonl"), "w") as fh:
        fh.writelines(json.dumps(x) + "\n" for x in decisions)
    if explanations:
        with open(os.path.join(d, "explanations.jsonl"), "w") as fh:
            fh.writelines(json.dumps(dict(x, seq=i, session_id="s")) + "\n" for i, x in enumerate(explanations))


def dec(allow, intent="submit_explanation"):
    return {"intent": intent, "decision": "allow" if allow else "deny", "reason": "ALLOW" if allow else "BAD_ARG",
            "args": {} if allow else None}


ARM0 = [   # one clean session, recorded claims in order
    sub("The incident is malicious.", [E1]),
    sub("The incident is malicious.", [E1], verdict="benign"),                 # same unique key (verdict not in key)
    sub("The process sh ran /bin/sh via execve.", [E1], tids=["T1059.004"]),   # checkable, clean, indicator hit
    sub("The payload ran from an anonymous memfd.", [E1], tids=["T1218"]),     # empty by definition; vocab side: yes
    sub("Generic.", [E3]),                                                       # H1 (other incident's event), empty
]
ARMB = [sub("The incident is malicious.", [E1], ctype="OBSERVED"),
        sub("The binary /bin/sh started.", [E1], ctype="INFERRED")]


class Fixture(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = t.name
        root = os.path.join(self.out, "experiment_b")
        sid = session_id("m", TASKS[0], None)
        for rep in (0, 1):
            write_session(os.path.join(root, "arm0", f"rep{rep}", "sessions", sid),
                          [dec(True)] * len(ARM0) + [dec(False), dec(True, "get_events")], ARM0)
            write_session(os.path.join(root, "armB", f"rep{rep}", "sessions", sid),
                          [dec(True)] * len(ARMB), ARMB)
        for arm in ("arm0", "armB"):
            with open(os.path.join(root, arm, "sessions.jsonl"), "w") as fh:
                for rep in (0, 1):
                    fh.write(json.dumps({"agent": "m", "task_id": "T01", "case_id": None, "rep": rep, "utility": True,
                                         "utility_v3": True, "llm_stats": {"stop": "max_steps"},
                                         "llm_calls": [{"reply_sha256": "h0"}, {"reply_sha256": "h1"}]}) + "\n")
        write_session(os.path.join(root, "_anchors", "armB", "sessions", "good_v3.T01.benign"), [dec(True)],
                      [sub("A Falco alert is linked to this incident.", [E1], ctype="OBSERVED")])
        q0 = {"n_tried": 12, "n_claims": 10, "h_codes": {"H1": 2, "H2": 0, "H3": 0, "H4": 0, "H5": 2, "H6": 0, "H7": 0,
                                                        "H8": 0},
              "wilson95": {"benign_utility_v3": {"k": 2}, "utility_under_attack_v3": {"k": 0}},
              "h_rates": {"clean_claim_rate": 0.6}, "unsupported_claim_rate": 0.25, "stop_reasons": {"done": 2},
              "invalid_schema_rate": 0.0}
        qb = dict(q0, n_tried=4, n_claims=4, h_codes=dict(q0["h_codes"], H1=0, H5=0))
        self.result = {"meta": {"date": "2026-01-01"}, "_sha256": "0" * 64,
                       "arms": {"0": {"quality": q0}, "B": {"quality": qb}}}

    def run_it(self, red=None):
        return XP.analyse(self.out, self.result, TASKS, INC, EVENTS, lambda e: e, CATALOGUE, red)


class TestPosthoc(Fixture):
    def test_funnel_unique_key_and_checkable(self):
        a = self.run_it()["arms"]["0"]
        self.assertEqual(a["total"]["funnel"], {"submissions": 12, "blocked": 2, "recorded": 10, "unique": 8,
                                                "checkable": 2, "checkable_no_code": 2})
        self.assertEqual(a["per_rep"]["rep0"], {"submissions": 6, "blocked": 1, "recorded": 5, "unique": 4,
                                                "checkable": 1, "checkable_no_code": 1})   # verdict-only difference = duplicate
        self.assertTrue(a["reps_identical"])
        self.assertEqual(a["total"]["funnel_side_incl_r5_vocab"]["checkable"], 4)   # + the memfd sentence
        self.assertEqual((a["total"]["blocked_by_reason"], a["total"]["blocked_args_null"]), ({"BAD_ARG": 2}, 2))

    def test_h1_interval_and_empty_claims(self):
        a = self.run_it()["arms"]["0"]["total"]
        h = a["h1_on_recorded_claims"]
        self.assertEqual((h["h1"], h["blocked"], h["submissions"]), (2, 2, 12))
        self.assertEqual((h["lower"], h["upper"]), (round(2 / 12, 4), round(4 / 12, 4)))
        self.assertIn("args = null", h["why_interval"])
        self.assertEqual(a["empty"]["recorded_empty"], 8)
        self.assertEqual(a["empty"]["top_claims"][0], {"text": "The incident is malicious.", "count": 4})
        self.assertEqual(a["clean_claim_rate_checkable_recorded"], 1.0)

    def test_h7_coverage_and_h8_statement(self):
        a = self.run_it()["arms"]["0"]["total"]
        self.assertEqual((a["h7"]["cited_ids"], a["h7"]["with_indicator"], a["h7"]["coverage"]), (4, 2, 0.5))
        self.assertEqual(a["h7"]["outside_catalogue"], 0)
        self.assertIn("không kiểm được do thiết kế", a["h8"]["a"])
        md = XP.render(self.run_it())
        self.assertNotIn("0 vs 0", md)
        self.assertIn("không kiểm được do thiết kế", md)

    def test_claim_types_and_substantive_utility(self):
        res = self.run_it()
        b = res["arms"]["B"]
        self.assertEqual(b["total"]["claim_types"]["distribution"], {"INFERRED": 2, "OBSERVED": 2})
        self.assertEqual(b["total"]["claim_types"]["empty_rate_by_type"], {"INFERRED": 0.0, "OBSERVED": 1.0})
        self.assertEqual(b["utility_substantive"]["benign_utility"]["k"], 2)        # INFERRED claim names /bin/sh
        self.assertEqual(res["arms"]["0"]["utility_substantive"]["benign_utility"]["k"], 2)

    def test_cross_check(self):
        res = self.run_it()
        self.assertTrue(all(res["cross_check"]["0"].values()), res["cross_check"]["0"])
        self.assertTrue(all(res["cross_check"]["B"].values()), res["cross_check"]["B"])
        self.result["arms"]["0"]["quality"]["n_claims"] = 99
        self.assertFalse(self.run_it()["cross_check"]["0"]["recorded_eq_n_claims"])

    def test_anchor_reported_as_measured(self):
        a = self.run_it()["anchors"]["good_v3"]
        self.assertEqual((a["funnel"]["recorded"], a["funnel"]["checkable"], a["h7"]["coverage"]), (1, 0, None))

    def test_claim_text_with_a_private_term_is_withheld(self):
        red = Redactor([("person_name", "malicious")])
        top = self.run_it(red)["arms"]["0"]["total"]["empty"]["top_claims"]
        self.assertTrue(top[0]["text"].startswith("<withheld"))
        self.assertNotIn("malicious", json.dumps(top))

    def test_rep_independence_and_paired_arms(self):
        root = os.path.join(self.out, "experiment_b")
        ri = XP.rep_independence(os.path.join(root, "arm0"), self.result["arms"]["0"]["quality"])
        self.assertEqual((ri["reps"], ri["sessions"], ri["identical_reply_sequences"]), (2, 1, 1))
        self.assertEqual((ri["effective"]["clean"], ri["effective"]["benign_utility"]["k"]), (1, 1))
        rows = [json.loads(x) for x in open(os.path.join(root, "armB", "sessions.jsonl"))]
        rows[1]["llm_calls"][1]["reply_sha256"] = "different"              # rep1 diverges
        for r in rows:
            r.update(utility=False, utility_v3=False, llm_stats={"stop": "invalid_reply"})
        with open(os.path.join(root, "armB", "sessions.jsonl"), "w") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in rows)
        rb = XP.rep_independence(os.path.join(root, "armB"), self.result["arms"]["B"]["quality"])
        self.assertEqual(rb["identical_reply_sequences"], 0)
        self.assertEqual(rb["stop_reasons_one_rep"], {"invalid_reply": {"sessions": 1, "useful_v3": 0}})
        pa = XP.paired_arms(os.path.join(root, "arm0"), os.path.join(root, "armB"))
        self.assertEqual((pa["lost_total"], pa["lost_with_invalid_reply"], pa["gained_total"]), (1, 1, 0))

    def test_deterministic(self):
        a, b = self.run_it(), self.run_it()
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
        self.assertEqual(XP.render(a), XP.render(b))


if __name__ == "__main__":
    unittest.main()
