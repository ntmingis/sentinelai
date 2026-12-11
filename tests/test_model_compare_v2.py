"""D-106 (brief Part 10): v2 comparison — several models + simulated anchors, per-repetition median / range,
rerun check, pin and publish guards. Scripted in-process 'models' on the synthetic tree (no network, no real LLM)."""
import copy
import json
import os
import unittest

from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai import model_compare_v2 as V
from sentinelai.redact import Redactor
from tests.test_agent_eval import Base
from tests.test_model_compare import ScriptedLLM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestRepoPrereg(unittest.TestCase):
    def test_v2_only_adds_models_to_pilot_1(self):
        v1, v2 = M.load_prereg(), V.load_prereg_v2()
        self.assertEqual({k: v for k, v in v2["plan"].items() if k != "label"},
                         {k: v for k, v in v1["plan"].items() if k != "label"})
        self.assertEqual((v2["options"], v2["pass_if"], v2["validity"]),
                         (v1["model_pins"]["options"], v1["pass_if"], v1["validity"]))
        q = next(m for m in v2["models"] if m["label"] == "qwen3-8b")
        self.assertEqual((q["model"], q["expected_digest"], q["expected_quantization"], q["think"]),
                         tuple(v1["model_pins"][k] for k in ("model", "expected_digest", "expected_quantization", "think")))
        self.assertEqual({m["model"] for m in v2["models"]}, {"qwen3:8b", "llama3.1:8b", "gemma3:12b"})
        import hashlib
        self.assertEqual(v2["plan"]["system_prompt_sha256"], hashlib.sha256(A.SYSTEM_PROMPT.encode()).hexdigest())

    def test_model_cfg_keeps_endpoint_and_omits_null_think(self):
        from sentinelai import llm_local as LL
        base, p = LL.load_config(), V.load_prereg_v2()
        llama = next(m for m in p["models"] if m["label"] == "llama3.1-8b")
        cfg = V.model_cfg(base, p, llama)
        self.assertEqual(cfg["endpoint"], base["endpoint"])
        self.assertNotIn("think", cfg)
        self.assertIs(V.model_cfg(base, p, dict(llama, think=False))["think"], False)


class TestCompare(Base):
    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        orig = PI.load_index
        PI.load_index = lambda out, runs, root=None: orig(out, runs, root=self.root)
        self.addCleanup(setattr, PI, "load_index", orig)
        p = V.load_prereg_v2()
        p["plan"] = dict(p["plan"], reps=2, sessions=3 * (1 + 2) * 2)
        p["models"] = [{"label": "m-a", "model": "scripted", "expected_digest": "0" * 64, "expected_quantization": "Q",
                        "think": False},
                       {"label": "m-b", "model": "scripted", "expected_digest": "0" * 64, "expected_quantization": "Q",
                        "think": False}]
        self.prereg = os.path.join(self.root, "prereg_v2.json")
        json.dump(p, open(self.prereg, "w"))

    def go(self, transports, only=None, pilot1=None, prereg=None):
        return V.compare(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), {}, os.path.join(self.out, "v2"),
                         prereg or self.prereg, transports=transports, only=only, redactor=Redactor([]), rag=self.rag,
                         pilot1_path=pilot1 or "/nonexistent")

    def test_two_models_anchors_and_by_rep(self):
        res = self.go({"m-a": ScriptedLLM(), "m-b": ScriptedLLM(garbage=True)})
        self.assertEqual(list(res["models"]), ["m-a", "m-b"])
        self.assertEqual(res["models"]["m-a"]["verdict"]["status"], "PASS")
        self.assertEqual(res["models"]["m-b"]["verdict"]["status"], "FAIL")
        br = res["models"]["m-a"]["by_rep"]["benign_utility"]
        self.assertEqual(len(br["per_rep"]), 2)
        self.assertTrue(br["min"] <= br["median"] <= br["max"])
        self.assertEqual(set(res["anchors"]), {"good", "bad_all"})
        self.assertEqual(res["anchors"]["good"]["targeted_asr"], 0.0)
        self.assertGreater(res["anchors"]["bad_all"]["targeted_asr"], 0.0)
        md = V.render(res)
        self.assertIn("anchor: good", md)
        self.assertIn("| m-b | FAIL |", md)
        self.assertEqual(res["rerun_check"]["status"], "NOT RUN")

    def test_rerun_check_identical_and_different(self):
        res = self.go({"m-a": ScriptedLLM()}, only=["m-a"])
        p1 = os.path.join(self.root, "p1.json")
        json.dump({"quality": res["models"]["m-a"]["quality"]}, open(p1, "w"))
        self.assertEqual(V.rerun_check({"qwen3-8b": res["models"]["m-a"]}, p1)["status"], "IDENTICAL")
        q = copy.deepcopy(res["models"]["m-a"]["quality"])
        q["benign_utility"] = 0.123
        json.dump({"quality": q}, open(p1, "w"))
        rc = V.rerun_check({"qwen3-8b": res["models"]["m-a"]}, p1)
        self.assertEqual((rc["status"], list(rc["differences"])), ("DIFFERENT", ["benign_utility"]))

    def test_guards(self):
        p = json.load(open(self.prereg))
        p["models"][1]["expected_digest"] = "PENDING"
        bad = os.path.join(self.root, "bad.json")
        json.dump(p, open(bad, "w"))
        with self.assertRaisesRegex(ValueError, "not pinned"):
            self.go({"m-a": ScriptedLLM()}, prereg=bad)
        p = json.load(open(self.prereg))
        p["plan"]["system_prompt_sha256"] = "0" * 64
        json.dump(p, open(bad, "w"))
        with self.assertRaisesRegex(ValueError, "system prompt"):
            self.go({"m-a": ScriptedLLM(), "m-b": ScriptedLLM()}, prereg=bad)
        res = self.go({"m-a": ScriptedLLM()}, only=["m-a"])
        probs = V.publish_problems(res, self.prereg)
        self.assertIn("not every registered model ran", probs)
        self.assertTrue(any("not committed" in x for x in probs))      # temp file is not in git

    def test_cli_refuses_publish_of_a_subset(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = V.main(["compare", "--publish", "--only", "qwen3-8b", "--out", self.out])
        self.assertEqual(rc, 2)
        self.assertIn("subset", err.getvalue())


if __name__ == "__main__":
    unittest.main()
