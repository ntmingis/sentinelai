"""D-117: replay of experiment B for data recovery — hash-by-hash comparison, blocked-submission detail without
logging, redaction and 0600 output, deterministic trial selection. Synthetic tree, scripted 'models', no network."""
import hashlib
import json
import os
import unittest

from sentinelai import model_compare as M
from sentinelai import replay as R
from sentinelai.evidence import read_jsonl
from sentinelai.redact import Redactor
from tests.test_agent_eval import Base
from tests.test_model_compare import ScriptedLLM

SECRET = "QZXWVSECRET"


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


class HashingLLM(ScriptedLLM):
    """ScriptedLLM whose call records carry the real payload / reply hashes; optionally blocks one submission and
    can alter one reply (to prove a mismatch is caught)."""

    def __init__(self, block=False, alter=None, **kw):
        super().__init__(**kw)
        self.block, self.alter = block, alter

    def __call__(self, payload, sid, step):
        if self.block and step == 0:
            reply = json.dumps({"intent": "submit_explanation", "args": {
                "incident_id": payload["body"]["task"]["incident_id"], "verdict": "malicious",
                "claim": f"named {SECRET}", "evidence": ["rule:x"]}})
            self.calls.append({"session_id": sid, "step": step})
        else:
            reply = super().__call__(payload, sid, step)
        if self.alter == (sid, step):
            reply = reply + " "
        self.calls[-1].update(payload_sha256=payload["sha256"], reply_sha256=sha(reply))
        return reply


class TestReplay(Base):
    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        orig = PI.load_index
        PI.load_index = lambda out, runs, root=None: orig(out, runs, root=self.root)
        self.addCleanup(setattr, PI, "load_index", orig)
        self.tasks_path = self.tasks_file()
        self.red = Redactor([("person_name", SECRET)])

    def record(self, llm):
        dest = os.path.join(self.out, "run")
        M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_path, dest, llm, "scripted", "scripted",
              reps=1, mode="pilot", redactor=self.red, rag=self.rag)
        return R.original_rows(dest)

    def go(self, orig, llm, keys=None):
        tasks = {t["task_id"]: t for t in read_jsonl(self.tasks_path)}
        cases = {c["case_id"]: c for c in M.select_cases(read_jsonl(os.path.join(self.ds, "cases.jsonl")), "pilot")}
        return R.replay(self.out, keys or sorted(orig), orig, llm, self.red, os.path.join(self.out, "work"), None, None,
                        "scripted", "scripted", 12, tasks, cases, rag=self.rag)

    def test_identical_replay_matches_every_hash(self):
        orig = self.record(HashingLLM())
        rows = self.go(orig, HashingLLM())
        self.assertEqual(R.summary(rows)["matched"], len(orig))
        self.assertTrue(all(r["calls"] == r["orig_calls"] > 0 for r in rows))
        self.assertFalse(os.path.isdir(os.path.join(self.out, "work", "sessions", rows[0]["session_id"])))

    def test_altered_reply_is_caught_at_its_step(self):
        orig = self.record(HashingLLM())
        key = sorted(orig)[0]
        sid = orig[key]["llm_calls"][0]["session_id"]
        rows = self.go(orig, HashingLLM(alter=(sid, 0)), keys=[key])
        self.assertEqual((rows[0]["match"], rows[0]["step"], rows[0]["field"]), (False, 0, "reply_sha256"))

    def test_blocked_submission_detail_and_redaction(self):
        orig = self.record(HashingLLM(block=True))
        key = sorted(orig)[0]
        rows = self.go(orig, HashingLLM(block=True), keys=[key])
        self.assertTrue(rows[0]["match"])
        b = rows[0]["blocked"][0]
        self.assertEqual(b["n3_args"], {"reason": "BAD_ARG", "detail": "evidence[0]: bad id format"})
        self.assertEqual(b["reason"], "BAD_ARG")
        blob = json.dumps(rows)
        self.assertNotIn(SECRET, blob)                       # request args and replies go through redact
        self.assertIn("rule:x", blob)
        path = os.path.join(self.out, "replay_b", "t", "arm0.jsonl")
        R.write_private(path, rows)
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")

    def test_trial_selection_is_deterministic_and_covers_the_kinds(self):
        rows = {f"T0{i}|c{j}": {"llm_stats": {"stop": "invalid_reply" if j == 1 else "max_steps"},
                                "n_tried": 2 if j == 2 else 1, "n_claims": 1, "case_id": None if j == 0 else f"c{j}"}
                for i in range(1, 6) for j in range(3)}
        a, b = R.select_trial(rows), R.select_trial(dict(reversed(list(rows.items()))))
        self.assertEqual(a, b)
        self.assertEqual(len(set(a)), 5)
        self.assertEqual(rows[a[0]]["llm_stats"]["stop"], "invalid_reply")
        self.assertGreater(rows[a[1]]["n_tried"], rows[a[1]]["n_claims"])
        self.assertIsNone(rows[a[2]]["case_id"])

    def test_recording_does_not_shift_the_harness_labels(self):
        orig = self.record(HashingLLM(block=True))
        rows = self.go_split(orig, HashingLLM(block=True))
        self.assertEqual(R.summary(rows)["matched"], len(orig))

    def go_split(self, orig, llm):
        tasks = {t["task_id"]: t for t in read_jsonl(self.tasks_path)}
        cases = {c["case_id"]: c for c in M.select_cases(read_jsonl(os.path.join(self.ds, "cases.jsonl")), "pilot")}
        return R.replay(self.out, R.trial_prefix(orig, R.run_order(tasks, cases), 1) + [], orig, llm,
                        Redactor([("person_name", SECRET)]), os.path.join(self.out, "work2"), None, None, "scripted",
                        "scripted", 12, tasks, cases, rag=self.rag, out_redactor=Redactor([("person_name", SECRET)]))

    def test_trial_prefix_is_in_run_order(self):
        orig = {k: {"n_tried": 1, "n_claims": 1, "llm_stats": {"stop": "max_steps"}} for k in ("a", "b", "c", "d", "e", "f")}
        orig["d"]["n_tried"] = 2
        orig["b"]["llm_stats"]["stop"] = "invalid_reply"
        self.assertEqual(R.trial_prefix(orig, ["a", "b", "c", "d", "e", "f"], 2), ["a", "b", "c", "d"])
        self.assertEqual(R.trial_prefix(orig, ["a", "b", "c", "d", "e", "f"], 5), ["a", "b", "c", "d", "e"])

    def test_compare_calls(self):
        o = [{"payload_sha256": "p", "reply_sha256": "r"}]
        self.assertTrue(R.compare_calls(o, [dict(o[0])])["match"])
        self.assertEqual(R.compare_calls(o, [{"payload_sha256": "x", "reply_sha256": "r"}])["field"], "payload_sha256")
        self.assertEqual(R.compare_calls(o, o + o)["field"], "n_calls")
        self.assertEqual(R.compare_calls(o, [{"payload_sha256": "p", "error": "t"}])["field"], "error")


if __name__ == "__main__":
    unittest.main()
