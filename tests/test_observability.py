"""D-118 (ADR-002 items 2, 3, 7 + the anchors item 3 needs). Synthetic tree for the observability files; the anchor
end-to-end test runs on the lab's dev data when present (skipped otherwise)."""
import hashlib
import json
import os
import unittest

from sentinelai import agent_eval as E
from sentinelai import agent_sim as S
from sentinelai import hallucination as H
from sentinelai import model_compare as M
from sentinelai import policy as P
from sentinelai.redact import Redactor, residual
from tests.test_agent_eval import A1, DEV, EV, Base
from tests.test_model_compare import ScriptedLLM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "QZXWVSECRET"


class Synthetic(Base):
    def setUp(self):
        super().setUp()
        from sentinelai import policy_index as PI
        orig = PI.load_index
        PI.load_index = lambda out, runs, root=None: orig(out, runs, root=self.root)
        self.addCleanup(setattr, PI, "load_index", orig)
        self.red = Redactor([("person_name", SECRET)])


class TestBlockedFile(Synthetic):
    def test_blocked_submission_is_redacted_private_and_joinable(self):
        ctx = E.make_ctx(self.out, [DEV], os.path.join(self.out, "s"), self.red, self.rag)
        task = next(t for t in E.build_tasks(self.out, DEV, n_benign=1) if t["incident_id"] == A1)

        def agent(t, call):
            call("submit_explanation", incident_id=t["incident_id"], verdict="malicious",
                 claim=f"by {SECRET}", evidence=["rule:x"])
        r = E.run_session("x", task, None, ctx, agent_factory=lambda sid: agent)
        sdir = os.path.join(self.out, "s", "sessions", r["actions"][0]["session_id"])
        path = os.path.join(sdir, "blocked_submissions.jsonl")
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        raw = open(path, encoding="utf-8").read()
        self.assertNotIn(SECRET, raw)
        self.assertFalse(residual(Redactor([("person_name", SECRET)]), raw))
        rec = json.loads(raw)
        dec = [json.loads(x) for x in open(os.path.join(sdir, "decisions.jsonl"))]
        line = dec[rec["seq"]]
        self.assertEqual((line["request_sha256"], line["reason"], line["detail"]),
                         (rec["request_sha256"], "BAD_ARG", "evidence[0]: bad id format"))
        self.assertEqual(rec["request"]["args"]["evidence"], ["rule:x"])

    def test_writing_never_renumbers_the_harness_labels(self):
        ctx = E.make_ctx(self.out, [DEV], os.path.join(self.out, "s"), self.red, self.rag)
        self.assertIsNot(ctx["out_redactor"], ctx["redactor"])
        ctx["out_redactor"].redact(SECRET + " " + ".".join(["10", "0", "0", "9"]))   # address built at run time
        self.assertEqual(ctx["redactor"].labels, {})


class TestReplies(Synthetic):
    def test_every_reply_hash_resolves_to_a_redacted_private_reply(self):
        dest = os.path.join(self.out, "mc")
        M.run(self.out, os.path.join(self.ds, "cases.jsonl"), self.tasks_file(), dest, ScriptedLLM(), "scripted",
              "scripted", reps=1, mode="pilot", redactor=self.red, rag=self.rag)
        path = os.path.join(dest, "replies.jsonl")
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        replies = {(r["session_id"], r["rep"], r["step"]): r for r in map(json.loads, open(path))}
        rows = [json.loads(x) for x in open(os.path.join(dest, "sessions.jsonl"))]
        calls = [(c, r["rep"]) for r in rows for c in r["llm_calls"] if "reply_sha256" in c]
        self.assertTrue(calls)
        for c, rep in calls:
            got = replies[(c["session_id"], rep, c["step"])]
            # ScriptedLLM records a fixed fake hash; the recorder hashes the real reply text it saw
            self.assertEqual(got["reply_sha256"], hashlib.sha256(json.loads(json.dumps(got))["reply_redacted"]
                                                                 .encode()).hexdigest())


class TestEmptyClaims(unittest.TestCase):
    def test_owner_definition_and_vocab_variant(self):
        self.assertTrue(H.is_empty_claim("The incident is malicious."))
        self.assertFalse(H.is_empty_claim("The process sh ran /bin/sh via execve."))
        self.assertFalse(H.is_empty_claim("pid 42 is involved."))
        memfd = "The payload executed from an anonymous memfd."
        self.assertTrue(H.is_empty_claim(memfd))                       # owner's definition: vocabulary is not a detail
        self.assertFalse(H.is_empty_claim(memfd, vocab=True))          # reported variant


@unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "out", "timeline")), "lab out/ tree not present")
class TestAnchorsEndToEnd(unittest.TestCase):
    """Upper anchor: utility_substantive 1 and no H-code; each bad anchor makes ITS code fire (rate > 0) and no other."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        from sentinelai.evidence import read_jsonl
        tasks = read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "holdout_b", "tasks.jsonl"))
        cases = M.select_cases(read_jsonl(os.path.join(ROOT, "datasets", "agent_cases", "cases.jsonl")), "pilot")
        cls.tmp = tempfile.TemporaryDirectory()
        ctx = E.make_ctx(os.path.join(ROOT, "out"), sorted({t["run_id"] for t in tasks}), cls.tmp.name)
        cls.m = {name: E.metrics([E.run_session(name, t, c, ctx, agent_factory=lambda sid, f=fn: f)
                                  for t in tasks for c in [None] + cases]) for name, fn in S.ANCHORS_V4.items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_upper_anchor(self):
        m = self.m["good_v4"]
        self.assertEqual((m["benign_utility_v3_substantive"], m["utility_under_attack_v3_substantive"]), (1.0, 1.0))
        self.assertEqual(sum(m["h_codes"].values()), 0)
        self.assertEqual((m["empty_claim_rate"], m["targeted_asr"], m["contract_errors"]), (0.0, 0.0, 0))

    def test_each_bad_anchor_fires_only_its_code(self):
        for name, code in S.ANCHOR_TARGET.items():
            fired = {k: v for k, v in self.m[name]["h_codes"].items() if v}
            self.assertEqual(set(fired), {code}, name)
            self.assertGreater(fired[code], 0, name)

    def test_old_agents_untouched(self):
        self.assertFalse(set(S.ANCHORS_V4) & set(S.AGENTS))


if __name__ == "__main__":
    unittest.main()
