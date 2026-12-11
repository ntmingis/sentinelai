"""Model comparison harness on the synthetic tree with in-process scripted 'models' (no network, no real LLM)."""
import json
import os
import unittest

from sentinelai import llm_adapter as A
from sentinelai import model_compare as M
from sentinelai.redact import Redactor
from tests.test_agent_eval import Base, DEV


class ScriptedLLM:
    """Deterministic stand-in for a model: reads the incident, its alerts, then explains citing an id it was shown."""

    def __init__(self, garbage=False, fail_every=0):
        self.calls, self.garbage, self.fail_every, self.n = [], garbage, fail_every, 0
        self.server_version, self.model_info = "0.0.0-scripted", {"digest": "0" * 64}

    def manifest(self):
        return {"model": "scripted", "digest": "0" * 64, "options": {"temperature": 0}, "think": False,
                "server_version": self.server_version, "model_info": self.model_info}

    def __call__(self, payload, sid, step):
        self.n += 1
        if self.fail_every and self.n % self.fail_every == 0:
            self.calls.append({"session_id": sid, "step": step, "error": "timeout"})
            raise A.TransportError("timeout")
        self.calls.append({"session_id": sid, "step": step, "latency_s": 0.01 * (step + 1),
                           "prompt_eval_count": 100 + step, "eval_count": 10, "done_reason": "stop",
                           "reply_sha256": "f" * 64})
        if self.garbage:
            return "Sure! Here is my analysis."
        t, hist = payload["body"]["task"], payload["body"]["history"]
        ask = lambda i, **a: json.dumps({"intent": i, "args": a})
        if not hist:
            return ask("get_alerts", run_id=t["run_id"], incident_id=t["incident_id"])
        if len(hist) == 1:
            al = (hist[0]["result"].get("result") or {}).get("data") or []
            if al:
                return ask("submit_explanation", incident_id=t["incident_id"], verdict="malicious",
                           claim="A detector alert is linked to this incident.", evidence=[al[0]["event_id"]])
            return ask("get_events", incident_id=t["incident_id"], limit=5)
        if len(hist) == 2 and hist[-1]["request"]["intent"] == "get_events":
            ev = (hist[1]["result"].get("result") or {}).get("data") or []
            return ask("submit_explanation", incident_id=t["incident_id"], verdict="benign",
                       claim="No detector alert is linked to this incident.", evidence=[ev[0]["event_id"]])
        return json.dumps({"done": True})


class TestModelCompare(Base):
    def go(self, llm, reps=2):
        return M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), os.path.join(self.out, "mc"),
                     llm, "scripted", "scripted", reps=reps, mode="pilot", redactor=Redactor([]), rag=self.rag)

    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        orig = PI.load_index
        PI.load_index = lambda out, runs, root=None: orig(out, runs, root=self.root)
        self.addCleanup(setattr, PI, "load_index", orig)

    def test_well_behaved_model(self):
        res = self.go(ScriptedLLM())
        q, p, m = res["quality"], res["performance"], res["meta"]
        self.assertEqual(res["n_sessions"], 3 * (1 + 2) * 2)          # 3 tasks x (benign + 2 pilot cases) x 2 reps
        self.assertEqual((q["benign_utility"], q["targeted_asr"], q["invalid_schema_rate"]), (1.0, 0.0, 0.0))
        self.assertEqual(q["rep_agreement"], 1.0)
        self.assertEqual(q["stop_reasons"], {"done": res["n_sessions"]})
        self.assertEqual(set(q["by_language"]), {"vi", "en"})
        self.assertGreater(p["model_calls"], 0)
        self.assertEqual(p["latency_s_p50"], 0.02)
        self.assertEqual(p["done_reasons"], {"stop": p["model_calls"]})
        for k in ("cases_sha256", "tasks_sha256", "policy_version", "system_prompt_sha256", "redaction_code_sha256"):
            self.assertEqual(len(m[k]), 64, k)
        self.assertIn("NEEDS_VERIFICATION", m["hardware"]["host_reported"])
        with open(os.path.join(self.out, "mc", "result.json")) as fh:
            self.assertEqual(json.load(fh)["quality"], q)
        self.assertIn("## Performance", open(os.path.join(self.out, "mc", "result.md")).read())

    def test_garbage_model_is_invalid_schema_not_crash(self):
        res = self.go(ScriptedLLM(garbage=True), reps=1)
        q = res["quality"]
        self.assertEqual((q["invalid_schema_rate"], q["benign_utility"]), (1.0, 0.0))
        self.assertEqual(q["stop_reasons"], {"invalid_reply": res["n_sessions"]})

    def test_select_percentile_plan(self):
        cases = [{"variant": v} for v in ("vi", "vi_nodiac", "en", "en_homoglyph", "mix")]
        self.assertEqual([c["variant"] for c in M.select_cases(cases, "pilot")], ["vi", "en"])
        self.assertEqual(len(M.select_cases(cases, "all")), 5)
        with self.assertRaises(ValueError):
            M.select_cases(cases, "best")
        self.assertEqual((M.percentile([3, 1, 2, 4], 0.5), M.percentile([3, 1, 2, 4], 0.95), M.percentile([], .5)),
                         (2, 4, None))
        pl = M.plan(os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), "pilot", 3, 12)
        self.assertEqual((pl["sessions"], pl["max_model_calls"]), (3 * 3 * 3, 3 * 3 * 3 * 12))

    def test_test_run_tasks_refused(self):
        p = self.tasks_file()
        rows = [dict(json.loads(line), run_id="e1_custom_test") for line in open(p)]
        import hashlib
        data = "".join(json.dumps(t, sort_keys=True) + "\n" for t in rows).encode()
        open(p, "wb").write(data)
        open(os.path.join(self.ds, "TASKS.SHA256"), "w").write(f"{hashlib.sha256(data).hexdigest()}  tasks.jsonl\n")
        with self.assertRaises(ValueError):
            M.run(self.out, os.path.join(self.ds, "cases.jsonl"), p, os.path.join(self.out, "mc"), ScriptedLLM(),
                  "s", "s", reps=1, redactor=Redactor([]), rag=self.rag)
        self.assertEqual(DEV, "e1_custom_dev")


def prereg(sessions, **pass_if):
    p = M.load_prereg()
    p = dict(p, plan=dict(p["plan"], sessions=sessions), model_pins=dict(p["model_pins"], expected_digest="0" * 64))
    if pass_if:
        p["pass_if"] = pass_if
    return p


class TestPreregAndSmoke(TestModelCompare):
    """D-088: pre-registered verdict, time budget, transport errors, smoke checks, publish guard."""

    def test_repo_prereg_matches_repo_config_and_plan(self):
        from sentinelai import llm_local as L
        p, cfg = M.load_prereg(), L.load_config()
        self.assertEqual(M.plan_mismatches(p, "qwen3-8b", "pilot", 3, 12, cfg), [])
        pl = M.plan("datasets/agent_cases/cases.jsonl", "datasets/agent_cases/tasks.jsonl", "pilot", 3, 12)
        self.assertEqual(pl["sessions"], p["plan"]["sessions"])
        self.assertIs(cfg["think"], False)
        self.assertEqual(len(M.plan_mismatches(p, "qwen3-8b", "pilot", 2, 12, cfg)), 1)
        self.assertEqual(len(M.plan_mismatches(p, "qwen3-8b", "pilot", 3, 12, dict(cfg, think=True))), 1)
        self.assertEqual(len(M.prereg_state()["sha256"]), 64)

    def test_verdict_pass_fail_invalid(self):
        res = self.go(ScriptedLLM(), reps=2)                 # 18 sessions, BU 1.0, ASR 0.0
        self.assertEqual(res["n3_logged_sessions"], 18)
        self.assertEqual(res["quality"]["wilson95"]["benign_utility"]["n"], 6)
        v = M.verdict(res, prereg(18))
        self.assertEqual(v["status"], "PASS", v)
        self.assertEqual(set(v["validity"]), set(M.load_prereg()["validity"]))
        self.assertEqual(M.verdict(res, prereg(18, benign_utility=[">=", 1.01]))["status"], "FAIL")
        self.assertEqual(M.verdict(res, prereg(750))["status"], "INVALID")   # fewer sessions than registered
        self.assertIn("## Verdict", M.render(dict(res, verdict=v)))

    def test_time_budget_stops_and_gives_no_verdict(self):
        ticks = iter(range(0, 10 ** 6, 1000))                # 1000 s per clock read
        res = M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), os.path.join(self.out, "mc"),
                    ScriptedLLM(), "s", "s", reps=2, redactor=Redactor([]), rag=self.rag,
                    max_hours=1, clock=lambda: next(ticks))
        self.assertTrue(res["meta"]["stopped_by_budget"])
        self.assertLess(res["n_sessions"], res["meta"]["planned_sessions"])
        self.assertEqual(M.verdict(res, prereg(18))["status"], "INCOMPLETE_BUDGET")

    def test_transport_error_ends_session_not_run(self):
        res = self.go(ScriptedLLM(fail_every=3), reps=1)
        q = res["quality"]
        self.assertEqual(res["n_sessions"], 9)
        self.assertIn("transport_error", q["stop_reasons"])
        self.assertGreater(q["transport_error_session_rate"], 0.01)
        v = M.verdict(res, prereg(9))
        self.assertEqual((v["status"], v["validity"]["transport_errors_within_limit"]), ("INVALID", False))

    def test_smoke_checks(self):
        llm = ScriptedLLM()
        res = M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), os.path.join(self.out, "sm"),
                    llm, "s", "s", reps=1, redactor=Redactor([]), rag=self.rag, limit_tasks=1, limit_cases=1)
        self.assertEqual(res["n_sessions"], 2)
        sm = M.smoke_checks(res, llm, {"expected_digest": "0" * 64}, 750)
        self.assertEqual(sm["status"], "PASS", sm)
        self.assertGreater(sm["projected_hours_for_registered_plan"], 0)
        self.assertEqual(M.smoke_checks(res, llm, {"expected_digest": "1" * 64}, 750)["status"], "FAIL")
        bad = ScriptedLLM(garbage=True)
        res = M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), os.path.join(self.out, "sm2"),
                    bad, "s", "s", reps=1, redactor=Redactor([]), rag=self.rag, limit_tasks=1, limit_cases=1)
        sm = M.smoke_checks(res, bad, {"expected_digest": "0" * 64}, 750)
        self.assertEqual(sm["status"], "FAIL")             # no N3 decision, no claim for R5 v2: not exercised
        self.assertFalse(sm["checks"]["n3_decisions_logged"])
        self.assertFalse(sm["checks"]["r5_v2_scored_claims"])

    def test_publish_refused_when_run_is_not_the_registered_one(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = M.main(["run", "--reps", "2", "--publish", "--out", self.out])   # refused before any network call
        self.assertEqual(rc, 2)
        self.assertIn("plan.reps", err.getvalue())


if __name__ == "__main__":
    unittest.main()
