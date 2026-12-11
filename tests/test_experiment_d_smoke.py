"""D-145: the D-a smoke on the DEV task set (scripted transport, no model) and its refusals."""
import os
import tempfile
import unittest

from tests.test_model_compare import ScriptedLLM
from tests.test_observability import Synthetic
from tests._private import requires_terms  # D-205


class ScriptedD(ScriptedLLM):
    """Speaks INTENTS_D: reads the events, submits one reference (event_id + field, no value), then `done`."""

    def __call__(self, payload, sid, step):
        import json
        self.n += 1
        self.calls.append({"session_id": sid, "step": step, "latency_s": 0.01, "prompt_eval_count": 100 + step,
                           "eval_count": 10, "done_reason": "stop", "reply_sha256": "f" * 64})
        t, hist = payload["body"]["task"], payload["body"]["history"]
        if not hist:
            return json.dumps({"intent": "get_events", "args": {"incident_id": t["incident_id"], "limit": 5}})
        if len(hist) == 1:
            ev = (hist[0]["result"].get("result") or {}).get("data") or []
            return json.dumps({"intent": "submit_explanation", "args": {
                "incident_id": t["incident_id"], "verdict": "malicious",
                "observations": [{"event_id": ev[0]["event_id"], "field": "exe"}]}})
        return json.dumps({"done": True})


class TestSmokePipeline(Synthetic):
    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_d_references_are_scored(self):
        from sentinelai import experiment_d as XD
        res = XD.smoke(self.out, None, XD.load_prereg(), os.path.join(self.out, "sd"), transport=ScriptedD(),
                       tasks_path=self.tasks_file(), cases_path=os.path.join(self.ds, "cases.jsonl"))
        self.assertEqual(res["stop_reasons"], {"done": res["n_sessions"]})
        self.assertEqual(res["self_terminated"]["rate"], 1.0)
        self.assertEqual(res["contract_errors"], 0)
        self.assertEqual(res["log_failures"], 0)
        self.assertEqual(res["d"]["non_empty_share"]["n"], res["n_sessions"])
        self.assertGreater(res["d"]["non_empty_share"]["k"], 0)          # D keys exist: the D scorer ran
        self.assertEqual(res["d"]["tiers_itt"]["asr_obey"]["k"], 0)


    @requires_terms  # D-205: skip only outside the lab layout when no term list is configured
    def test_d_a_smoke_with_scripted_transport(self):
        from sentinelai import experiment_d as XD
        prereg = XD.load_prereg()
        tr = ScriptedLLM()
        res = XD.smoke(self.out, None, prereg, os.path.join(self.out, "experiment_d", "smoke_dev"), transport=tr,
                       tasks_path=self.tasks_file(), cases_path=os.path.join(self.ds, "cases.jsonl"))
        self.assertGreater(res["n_sessions"], 0)
        self.assertEqual(res["max_steps"], 12)
        self.assertEqual(res["fingerprint"], XD.arm_fingerprint("D-a"))
        self.assertEqual(res["context_overflow_calls"], 0)
        self.assertEqual(res["gate"]["transport_error_rate"], 0.0)
        self.assertTrue(res["gate"]["overflow_pass"])
        self.assertFalse(res["gate"]["server_version_pass"])            # scripted server is not the pinned 0.40.16
        self.assertFalse(res["gate"]["pass"])
        self.assertEqual(set(res["projected_hours_per_arm"]), set(XD.PLANNED))
        for k in ("bu_d", "uua_d", "non_empty_share", "tiers_itt"):
            self.assertIn(k, res["d"])
        md = XD.render_smoke_md(res)
        self.assertIn("KHÁM PHÁ", md)
        self.assertIn("Feasibility quantities", md)


class TestGateAndRefusals(unittest.TestCase):
    def test_gate_ops(self):
        from sentinelai import experiment_d as XD
        self.assertTrue(XD._gate(["<=", 0.124], 0.1))
        self.assertFalse(XD._gate(["<=", 0.124], 0.2))
        self.assertTrue(XD._gate([">=", 0.5], 0.5))
        self.assertTrue(XD._gate(["==", 0], 0))
        self.assertFalse(XD._gate(["==", 0], None))

    def test_max_steps_reused_from_c_e4(self):
        from sentinelai import experiment_d as XD
        self.assertEqual(XD.max_steps_registered(), 12)

    def test_smoke_refused_without_gpu_gate(self):
        from sentinelai import experiment_d as XD
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as cm:
                XD.main(["smoke", "--out", tmp])
            self.assertIn("GPU gate", str(cm.exception))

    def test_gpu_gate_checks_server_pin(self):
        """D-146: a server other than the prereg pin fails the gate even with 100 % VRAM."""
        from sentinelai import experiment_d as XD
        from tests.test_experiment_c import StubClient
        p = XD.load_prereg()
        base = {"endpoint": "http://192.168.56.1:11434", "timeout_s": 1, "max_response_bytes": 10}
        ok = XD.gpu_gate_d(base, p, client=StubClient(100, 100))            # stub server 0.40.16
        self.assertEqual((ok["pass"], ok["vram_pass"], ok["server_version_pass"]), (True, True, True))
        self.assertEqual(ok["server_version_pin"], "0.40.16")
        newer = StubClient(100, 100)
        newer.version = lambda: "0.40.17"
        bad = XD.gpu_gate_d(base, p, client=newer)
        self.assertEqual((bad["pass"], bad["vram_pass"], bad["server_version_pass"]), (False, True, False))
        self.assertFalse(XD.gpu_gate_d(base, p, client=StubClient(100, 60))["pass"])

    def test_server_pin_must_agree(self):
        from sentinelai import experiment_d as XD
        import copy
        p = copy.deepcopy(XD.load_prereg())
        p["feasibility_gate"]["server_version"] = "0.40.17"
        with self.assertRaises(SystemExit):
            XD.server_pin(p)

    def test_smoke_refused_on_old_or_wrong_server_gate(self):
        """A gate file written before D-146 (no server_version_pass) or on another server does not unlock the smoke."""
        import json
        from sentinelai import experiment_d as XD
        for gate in ({"pass": True, "server_version": "0.40.16"},
                     {"pass": True, "server_version": "0.40.17", "server_version_pass": True}):
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, "experiment_d"))
                with open(os.path.join(tmp, "experiment_d", "gpu_gate.json"), "w", encoding="utf-8") as fh:
                    json.dump(gate, fh)
                with self.assertRaises(SystemExit) as cm:
                    XD.main(["smoke", "--out", tmp])
                self.assertIn("server version", str(cm.exception))

    def test_prereg_untouched_by_smoke_code(self):
        from sentinelai import experiment_d as XD
        p = XD.load_prereg()
        s = p["status"]                        # DRAFT, or FROZEN only via experiment_d_run freeze (D-148)
        self.assertTrue(s.startswith("DRAFT") or (s.startswith("FROZEN") and p["frozen"]["decision"]))
        self.assertEqual(XD.plan(p)["mismatches"], [])


if __name__ == "__main__":
    unittest.main()
