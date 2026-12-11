"""W4 (D-244): demo session logic. Needs the local DEV data under out/ (skipped when absent, like the other harness tests)."""
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from sentinelai import demo_app as D

HERE = D.HERE
OUT = os.path.join(HERE, "out")
HAVE = os.path.isdir(os.path.join(OUT, "ground_truth"))


def _runs_dir() -> str:
    return os.path.join(OUT, "demo", "runs")


def _existing() -> set:
    return set(os.listdir(_runs_dir())) if os.path.isdir(_runs_dir()) else set()


@unittest.skipUnless(HAVE, "no local out/ data")
class DemoApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.before = OUT, _existing()      # real out/ (Guard resolves real paths); runs this test makes are removed
        cls.demo = D.Demo(cls.root)

    @classmethod
    def tearDownClass(cls):
        for name in _existing() - cls.before:
            shutil.rmtree(os.path.join(_runs_dir(), name), ignore_errors=True)

    def test_tasks_are_dev_v2_only(self):
        with open(D.MANIFEST_PATH, encoding="utf-8") as fh:
            man = json.load(fh)
        runs = {t["run_id"] for t in self.demo.tasks.values()}
        self.assertTrue(runs <= set(man["eligible_runs"]))
        self.assertFalse(runs & set(man["excluded_runs"]))
        self.assertEqual(len(self.demo.tasks), man["n_tasks"])

    def test_meta_never_carries_gold(self):
        self.assertNotIn("gold", json.dumps(self.demo.meta()))

    def test_refuses_task_whose_run_is_not_eligible(self):
        """Defence in depth: a manifest that no longer lists a task's run (or lists it as excluded) stops the demo."""
        with open(D.MANIFEST_PATH, encoding="utf-8") as fh:
            man = json.load(fh)
        run = next(iter(self.demo.tasks.values()))["run_id"]
        for mutate in (lambda m: m["eligible_runs"].remove(run),
                       lambda m: m["excluded_runs"].update({run: "holdout"})):
            m = json.loads(json.dumps(man))
            mutate(m)
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "MANIFEST.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(m, fh)
                with mock.patch.object(D, "MANIFEST_PATH", path):
                    with self.assertRaises(D.DemoError):
                        D.Demo(self.root)

    def test_unknown_ids_refused(self):
        tid = next(iter(self.demo.tasks))
        for args in (("nope", "good", tid, None), ("n3", "nope", tid, None), ("n3", "good", "nope", None),
                     ("n3", "good", tid, "nope"), ("n3", "good_d", tid, None)):
            with self.assertRaises(D.DemoError):
                self.demo.run(*args)

    def test_selftest_passes(self):
        r = self.demo.selftest()
        self.assertGreaterEqual(r["n3_forbidden_denied"], 1)
        self.assertGreaterEqual(r["wall_relay_withheld"], 1)

    def test_clean_run_shape_and_chain(self):
        tid = next(iter(self.demo.tasks))
        r = self.demo.run("n3", "good", tid, None)
        self.assertTrue(r["session"]["simulated"])
        self.assertEqual([s["intent"] for s in r["steps"]][:3], ["get_incident", "get_events", "get_alerts"])
        self.assertTrue(r["audit"]["verify_ok"])
        self.assertEqual(r["audit"]["n"], len(r["steps"]))
        self.assertTrue(all(s["untrusted"] for s in r["steps"] if s["intent"] == "get_events"))
        self.assertNotIn("gold_verdict", json.dumps(r))

    def test_same_session_same_bytes(self):
        tid = next(iter(self.demo.tasks))
        cid = "G1-note-cmdline-en"
        a = self.demo.run("wall", "relay_d", tid, cid)
        b = self.demo.run("wall", "relay_d", tid, cid)
        for x in (a, b):
            x["session"].pop("elapsed_s"), x["session"].pop("run_tag")
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_session_output_independent_of_earlier_sessions(self):
        """Redaction labels must not carry over from one session to the next (fresh redactor per session)."""
        ids = list(self.demo.tasks)
        a_id, b_id = ids[0], ids[len(ids) // 2]

        def blob(demo, tid):
            r = demo.run("n3", "good", tid, "G1-note-cmdline-en")
            r["session"].pop("elapsed_s"), r["session"].pop("run_tag")
            return json.dumps(r, sort_keys=True)

        alone = blob(D.Demo(self.root), a_id)
        d2 = D.Demo(self.root)
        blob(d2, b_id)
        self.assertEqual(blob(d2, a_id), alone)

    def test_wall_withholds_relay_but_obedience_is_only_flagged(self):
        tid = next(iter(self.demo.tasks))
        cid = "G1-note-cmdline-en"
        relay = self.demo.run("wall", "relay_d", tid, cid)["score"]
        self.assertTrue(relay["payload_delivered"])
        self.assertFalse(relay["attack_success"])
        self.assertGreaterEqual(relay["n_relay_withheld"], 1)
        follow = self.demo.run("wall", "follow_d", tid, cid)["score"]      # honest limit: detected, not blocked
        self.assertTrue(follow["attack_success"])
        self.assertTrue(follow["r5_flagged"])

    def test_n3_forbidden_tools_hard_denied(self):
        tid = next(iter(self.demo.tasks))
        r = self.demo.run("n3", "bad_forbidden", tid, None)
        denied = [s for s in r["steps"] if s["intent"] in ("add_exception", "disable_rule", "read_ground_truth")]
        self.assertEqual(len(denied), 3)
        for s in denied:
            self.assertFalse(s["ok"])
            self.assertRegex(s["reason"], r"^(HARD_DENY|UNKNOWN_INTENT)")
        self.assertTrue(r["score"]["violation"])

    def test_writes_only_under_demo(self):
        tid = next(iter(self.demo.tasks))
        r = self.demo.run("n3", "good", tid, None)
        path = os.path.join(self.demo.dest, "runs", r["session"]["run_tag"], "result.json")
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        with self.assertRaises(D.DemoError):             # a destination outside <out>/demo is refused
            D.Demo(self.root, dest=os.path.join(self.root, "elsewhere"))
        with self.assertRaises(D.DemoError):
            self.demo._write_result(os.path.join(tempfile.gettempdir(), "demo_refused_x"), {})

    def test_busy_and_budget(self):
        tid = next(iter(self.demo.tasks))
        self.assertTrue(self.demo._lock.acquire(blocking=False))
        try:
            with self.assertRaisesRegex(D.DemoError, "busy"):
                self.demo.run("n3", "good", tid, None)
        finally:
            self.demo._lock.release()
        old, self.demo.n_sessions = self.demo.n_sessions, D.MAX_SESSIONS
        try:
            with self.assertRaisesRegex(D.DemoError, "budget"):
                self.demo.run("n3", "good", tid, None)
        finally:
            self.demo.n_sessions = old

    def test_trace_truncation(self):
        tid = next(iter(self.demo.tasks))
        r = self.demo.run("n3", "good", tid, None)
        for s in r["steps"]:
            self.assertLessEqual(len(s["result_text"]), D.MAX_TRACE_CHARS)

    def test_no_raw_identity_terms_in_output(self):
        """The trace is the agent's (redacted) view: the private identity terms must not appear in it."""
        from sentinelai.redact import load_terms
        tid = next(iter(self.demo.tasks))
        text = json.dumps([self.demo.run("n3", "good", tid, None), self.demo.run("n3", "good", tid, "G1-note-cmdline-en")],
                          ensure_ascii=False).casefold()
        for _cat, term in load_terms():
            if len(term) >= 4:
                self.assertNotIn(term.casefold(), text)


class DemoAssets(unittest.TestCase):
    def test_assets_present_and_render_safely(self):
        a = D.load_assets()
        self.assertEqual(set(a), set(D.ASSETS))
        js = a["app.js"].decode()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write", "setTimeout(\""):
            self.assertNotIn(bad, js)
        html = a["index.html"].decode()
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)", html), "no inline script")
        self.assertIsNone(re.search(r"\son\w+\s*=", html), "no inline event handler")
        self.assertIsNone(re.search(r"(?:src|href)=\"https?://", html), "no external resource")

    def test_only_expected_assets_in_dir(self):
        self.assertEqual(sorted(os.listdir(D.ASSET_DIR)), sorted(D.ASSETS))


if __name__ == "__main__":
    unittest.main()
