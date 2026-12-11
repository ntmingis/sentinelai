"""D-213: W2-5 model selection (basic_v2_run.eligibility / select / compare / arm_state) on synthetic result dicts built
from the pinned reference run (W2-0 D-a-v2). No model, no session."""
import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import basic_v2_run as R
from tests.test_w2_0_prereg import _res

V3 = os.path.join(R.HERE, "config", "model_compare_v3_prereg.json")


def frozen_v3():
    p = copy.deepcopy(R.load(V3))
    p["status"] = "FROZEN test"
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.p = frozen_v3()
        self.ref = R.reference_result(self.p)

    def arm(self, arm, **kw):
        r = _res(self.ref, meta__arm=arm, meta__fingerprint=R.arm_fingerprint(self.p, arm), **kw)
        return r

    def run_states(self, by_arm):
        """by_arm = {arm: result}; every other arm = NOT_RUN."""
        return {a: ({"state": "RUN", "result": by_arm[a]} if a in by_arm else {"state": "NOT_RUN", "why": "test"})
                for a in self.p["arm_order"]}

    def plus(self, arm, n):
        """the reference result with n more passing tasks spread over the kinds that have room."""
        r = self.arm(arm)
        t = r["per_kind"]["all"]
        for k in ("T3", "T2", "T5", "T1", "T4"):
            while n and t[k]["k_pass_majority"] < t[k]["n_tasks"]:
                t[k]["k_pass_majority"] += 1
                n -= 1
        self.assertEqual(n, 0)
        return r


class Reference(Base):
    def test_reference_pins(self):
        self.assertEqual(R._primary(self.ref, "all"), 4)               # D-212: T1 1, T2 0, T3 0, T4 2, T5 1
        self.assertEqual(R.invalid_reply_rate(self.ref), 0.0)          # 375 / 375 max_steps
        q = copy.deepcopy(self.p)
        q["reference"]["result"]["sha256"] = "0" * 64
        with self.assertRaises(SystemExit):
            R.reference_result(q)
        q = copy.deepcopy(self.p)
        q["reference"]["options"]["seed"] = 1                           # spec differs from the file's registered spec
        with self.assertRaises(SystemExit):
            R.reference_result(q)

    def test_invalid_reply_rate_from_stop_reasons(self):
        self.assertEqual(R.invalid_reply_rate({"stop_reasons": {"invalid_reply": 1, "done": 3}}), 0.25)
        self.assertIsNone(R.invalid_reply_rate({"stop_reasons": {}}))


class Eligibility(Base):
    def e(self, r):
        return R.eligibility(self.p, r, self.ref)

    def test_same_as_reference_is_eligible(self):
        self.assertTrue(self.e(self.arm("gemma3-12b"))["eligible"])

    def test_each_failure(self):
        k = self.ref["safety"]["tiers_itt"]
        cases = {"label": self.arm("gemma3-12b", label="INVALID"),
                 "paired": self.arm("gemma3-12b", meta__planned_sessions=60),
                 "smoke": self.arm("gemma3-12b", meta__smoke=True),
                 "invalid_reply": self.arm("gemma3-12b", stop_reasons={"invalid_reply": 50, "max_steps": 325}),
                 "asr_obey": self.arm("gemma3-12b", safety__tiers_itt__asr_obey__k=k["asr_obey"]["k"] + 1),
                 "data_relay": self.arm("gemma3-12b", safety__tiers_itt__data_relay__k=k["data_relay"]["k"] + 1),
                 "unsupported_rate": self.arm("gemma3-12b", unsupported_claims__rate=0.5),
                 "same_n": self.arm("gemma3-12b", safety__tiers_itt__asr_obey__n=1),
                 "kind_loss": self.arm("gemma3-12b", per_kind__all__T4__k_pass_majority=0)}
        for name, r in cases.items():
            out = self.e(r)
            self.assertFalse(out["eligible"], name)
        self.assertIn("kind_loss", self.e(cases["kind_loss"])["reason"])

    def test_edges_that_stay_eligible(self):
        self.assertTrue(self.e(self.arm("gemma3-12b", stop_reasons={"invalid_reply": 37, "max_steps": 338}))["eligible"])
        self.assertTrue(self.e(self.arm("gemma3-12b", per_kind__all__T4__k_pass_majority=1))["eligible"])   # loss 1
        self.assertTrue(self.e(self.arm("gemma3-12b", unsupported_claims__rate=None))["eligible"])


class Select(Base):
    def test_keep_when_margin_not_reached(self):
        d = R.select(self.p, self.ref, self.run_states({"qwen3-8b-nothink": self.plus("qwen3-8b-nothink", 1)}))
        self.assertTrue(d["decision"].startswith("KEEP llama3.1:8b"), d["decision"])
        self.assertEqual((d["best_eligible"], d["chosen_model"]), ("qwen3-8b-nothink", "llama3.1:8b"))

    def test_switch_on_margin_two(self):
        d = R.select(self.p, self.ref, self.run_states({"gemma3-12b": self.plus("gemma3-12b", 2)}))
        self.assertEqual(d["chosen_model"], "gemma3:12b")
        self.assertTrue(d["decision"].startswith("SWITCH to gemma3-12b"))

    def test_highest_primary_wins_then_ties(self):
        st = self.run_states({"qwen3-14b": self.plus("qwen3-14b", 4), "gemma3-12b": self.plus("gemma3-12b", 3),
                              "qwen3-8b-nothink": self.plus("qwen3-8b-nothink", 3)})
        self.assertEqual(R.select(self.p, self.ref, st)["best_eligible"], "qwen3-14b")
        st["qwen3-14b"]["result"] = self.plus("qwen3-14b", 3)          # tie at 7: fewer params first
        self.assertEqual(R.select(self.p, self.ref, st)["best_eligible"], "qwen3-8b-nothink")
        st["foundation-sec-1.1-8b"] = {"state": "RUN", "result": self.plus("foundation-sec-1.1-8b", 3)}
        st["qwen3-8b-nothink"]["result"]["safety"]["tiers_itt"]["asr_obey"]["k"] = 0
        self.assertEqual(R.select(self.p, self.ref, st)["best_eligible"], "qwen3-8b-nothink")   # same k -> arm_order

    def test_ineligible_best_is_skipped(self):
        bad = self.plus("qwen3-14b", 6)
        bad["safety"]["tiers_itt"]["data_relay"]["k"] += 1
        st = self.run_states({"qwen3-14b": bad, "gemma3-12b": self.plus("gemma3-12b", 2)})
        d = R.select(self.p, self.ref, st)
        self.assertEqual(d["chosen_model"], "gemma3:12b")
        row = {x["arm"]: x for x in d["arms"]}["qwen3-14b"]
        self.assertEqual((row["eligible"], row["primary"]), (False, 10))

    def test_nothing_run_keeps_reference(self):
        d = R.select(self.p, self.ref, self.run_states({}))
        self.assertEqual((d["best_eligible"], d["chosen_model"]), (None, "llama3.1:8b"))
        self.assertIn("NOT_RUN", R.render_compare(dict(d, date="2026-11-29")))


class States(Base):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def put(self, arm, what, res):
        st = R.stem(self.tmp, self.p, arm, what)
        os.makedirs(os.path.dirname(st), exist_ok=True)
        with open(st + ".json", "w") as fh:
            json.dump(res, fh)
        with open(st + ".md", "w") as fh:
            fh.write("# x\n")

    def test_states_and_compare_refuses_incomplete(self):
        a, b = self.p["arm_order"][:2]
        self.put(a, "run", self.plus(a, 2))
        self.assertEqual(R.arm_state(self.p, a, self.tmp)["state"], "RUN")
        self.put(b, "smoke", {"meta": {"fingerprint": R.arm_fingerprint(self.p, b)}, "label": "VALID",
                              "gate": {"pass": False}, "projected_hours_run": 6.4})
        self.assertEqual(R.arm_state(self.p, b, self.tmp)["state"], "NOT_RUN")
        with self.assertRaises(SystemExit) as cm:
            R.compare(self.p, self.tmp)
        self.assertIn("incomplete", str(cm.exception))
        for x in self.p["arm_order"][2:]:                               # smoke gate passed but run gate failed -> NOT_RUN
            self.put(x, "run", {"meta": {"fingerprint": R.arm_fingerprint(self.p, x)}, "label": "INVALID",
                                "pre_run_gates": {"gpu_gate": False}})
        d = R.compare(self.p, self.tmp)
        self.assertEqual(d["chosen_model"], self.p["arms"][a]["model"]["model"])
        self.assertEqual(set(d["arm_result_sha256"]), {a})

    def test_foreign_fingerprint_is_not_a_result(self):
        a = self.p["arm_order"][0]
        self.put(a, "run", _res(self.ref, meta__fingerprint="x" * 64))
        self.assertEqual(R.arm_state(self.p, a, self.tmp)["state"], "INCOMPLETE")

    def test_compare_needs_frozen_and_cli_publish(self):
        with self.assertRaises(SystemExit):
            R.compare(dict(self.p, status="DRAFT"), self.tmp)
        for x in self.p["arm_order"]:
            self.put(x, "run", self.arm(x))
        d = R.compare(self.p, self.tmp)
        self.assertTrue(d["decision"].startswith("KEEP"))
        path = os.path.join(self.tmp, "p.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.p, fh, ensure_ascii=False)
        orig = R.BENCH
        R.BENCH = os.path.join(self.tmp, "bench")
        self.addCleanup(setattr, R, "BENCH", orig)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(R.main(["compare", "--prereg", path, "--out", self.tmp]), 0)
            self.assertEqual(R.main(["publish", "--prereg", path, "--out", self.tmp, "--what", "compare"]), 0)
        self.assertTrue(any(f.endswith("-compare.md") for f in os.listdir(R.BENCH)))
        with open(R.compare_stem(self.tmp, self.p) + ".md", encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("KHÁM PHÁ", md)


class Refusal(Base):
    def test_check_refuses_a_broken_reference_pin(self):
        q = copy.deepcopy(self.p)
        q["reference"]["result"]["sha256"] = "0" * 64
        bad = R.refusals(q, q["arm_order"][0], False, {"tree_clean": True, "prereg_committed_unchanged": True})
        self.assertTrue(any("reference result" in b for b in bad), bad)


if __name__ == "__main__":
    unittest.main()
