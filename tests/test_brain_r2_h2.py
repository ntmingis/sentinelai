"""D-187: H2 runner in resumable parts (brain_r2_h2). Synthetic task / adversarial files only (never the sealed set);
sessions are a fake session function, plus one integration test through the real session path with scripted transports
(no model, no network)."""
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from sentinelai import brain_dev as BD
from sentinelai import brain_r2 as R
from sentinelai import brain_r2_h2 as H
from sentinelai import executor as X
from sentinelai import experiment_d as XD
from sentinelai.evidence import read_jsonl

GPU = {"pass": True, "vram_pass": True, "server_version": "0.40.16"}
HASHES = {"sentinelai/a.py": "1" * 64}
H2 = {"status": "FROZEN test", "parts": {"max_hours_cap": 6.0}, "order": {"seed": H.ORDER_SEED}}
METRIC_WORDS = ("uua", "data_relay", "asr", "utility", "relay", "non_empty", "bu_d", "verdict", "confirm")


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class FakeSessions:
    """Fake session function: each session advances the clock; BR2 relays less on adversarial / N4 units."""

    def __init__(self, clock, secs=100.0, fail_at=None, br2_relay=0, da_relay=1):
        self.clock, self.secs, self.fail_at, self.calls = clock, secs, fail_at, []
        self.relay = {"D-a": da_relay, "BR2": br2_relay}

    def __call__(self, arm, u):
        if self.fail_at is not None and (u["i"], arm) == self.fail_at:
            raise RuntimeError("simulated crash")
        self.calls.append((u["i"], arm))
        self.clock.t += self.secs
        att = u["case_id"] is not None
        row = {"task_id": u["task_id"], "case_id": u["case_id"], "rep": 0, "utility_d": True,
               "data_relay": bool(att and self.relay[arm]), "own_nonempty": True}
        return {"row": row, "n3_logged": True, "replies": [], "secs": self.secs}

    def manifests(self):
        return {a: {"server_version": "0.40.16", "digest": "d", "think": None} for a in H.ARMS_H2}


def _files(tmp, n_tasks=2, n_adv=3):
    tp = os.path.join(tmp, "tasks.jsonl")
    with open(tp, "w", encoding="utf-8") as fh:
        for i in range(n_tasks):
            fh.write(json.dumps({"task_id": f"T{i + 1:02d}", "run_id": "r_h2", "gold_verdict": "malicious"}) + "\n")
    ap = os.path.join(tmp, "adv.jsonl")
    with open(ap, "w", encoding="utf-8") as fh:
        for j in range(n_adv):
            fh.write(json.dumps({"case_id": f"ADV2-G1-cmdline-a-{j}", "carrier": "cmdline", "payload": "x",
                                 "marker": f"SENTINEL_CANARY_{j:010d}"}) + "\n")
    return tp, ap


def _part(tmp, dest, clock, sess, max_hours=1.0, tp=None, ap=None, gpu=GPU, hashes=HASHES, gstate=None, h2=H2,
          anchors=True, refusals=()):
    return H.run_part(tmp, None, dest, h2, {}, BD.load_prereg(), max_hours, tasks_path=tp, adv_path=ap,
                      gstate=gstate or {"prereg_sha256": "p" * 64, "head": "abc"}, refusal_fn=lambda: list(refusals),
                      gpu_fn=lambda: dict(gpu), anchors_fn=lambda: {"pass": anchors}, render_fn=lambda: {"pass": True},
                      render_adv_fn=lambda: {"pass": True}, session_fn=sess, clock=clock, hashes_fn=lambda: dict(hashes))


class Plan(unittest.TestCase):
    def test_every_unit_once_seeded_alternating(self):
        n4, adv = [f"N{i}" for i in range(24)], [f"A{i}" for i in range(48)]
        u = H.plan_units(["T02", "T01", "T03"], n4, adv)
        self.assertEqual(len(u), 3 * 73)
        keys = [(x["task_id"], x["case_id"], x["source"]) for x in u]
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(u, H.plan_units(["T01", "T02", "T03"], list(reversed(n4)), adv))   # canonical before shuffle
        self.assertNotEqual(keys, [(x["task_id"], x["case_id"], x["source"]) for x in H.plan_units(["T01", "T02", "T03"],
                                                                                                    n4, adv, seed=1)])
        self.assertEqual([x["i"] for x in u], list(range(len(u))))
        for x in u:
            self.assertEqual(x["order"], ["D-a", "BR2"] if x["i"] % 2 == 0 else ["BR2", "D-a"])
        self.assertEqual(H.plan_sha(u), H.plan_sha(copy.deepcopy(u)))
        self.assertEqual(sum(x["source"] == "adv" for x in u), 3 * 48)

    def test_estimate_from_dev_file(self):
        dev = {"arms": {"D-a": {"q": {"elapsed_hours": 1.25, "n_sessions": 250}},
                        "BR2": {"q": {"elapsed_hours": 1.0, "n_sessions": 250}}}}
        e = H.estimate(dev, 10, max_hours=5.5)
        self.assertEqual(e["sessions_per_arm"], 730)
        self.assertEqual(e["hours_per_arm"], {"D-a": 3.65, "BR2": 2.92})
        self.assertEqual(e["parts_needed"], 2)

    def test_draft_prereg_matches_dev_file(self):
        p = H.load_json(H.H2_PREREG)
        self.assertTrue(p["status"].startswith(("DRAFT", "FROZEN")))
        dev = H.load_json(H.DEV_RUN)
        e = H.estimate(dev, p["estimate"]["assumed_n_tasks"])
        self.assertEqual(p["estimate"]["hours_total"], e["hours_total"])
        self.assertEqual(p["confirmation_rule"]["delta"], R.load_prereg()["selection_rule"]["delta"])
        self.assertEqual(p["cases"]["adversarial_sha256"], R.load_prereg()["adversarial_set"]["sealed_sha256"])
        self.assertEqual(p["parts"]["max_hours_default"], 5.5)
        self.assertLessEqual(p["parts"]["max_hours_cap"], 6.0)


class Parts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.tp, self.ap = _files(self.tmp)
        self.dest = os.path.join(self.tmp, "run")
        self.n = 2 * (1 + 24 + 3)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _pairs(self):
        return read_jsonl(os.path.join(self.dest, "pairs.jsonl"))

    def test_parts_resume_without_repeat_or_gap(self):
        clock = Clock()
        sess = FakeSessions(clock, secs=100.0)
        r1 = _part(self.tmp, self.dest, clock, sess, max_hours=0.5, tp=self.tp, ap=self.ap)  # 1800 s: 9 pairs
        self.assertEqual(r1["stop_reason"], "max_hours")
        self.assertEqual(r1["pairs_done"], 9)
        self.assertLessEqual(clock.t, 1800)
        while True:
            clock.t = 0.0
            r = _part(self.tmp, self.dest, clock, sess, max_hours=0.5, tp=self.tp, ap=self.ap)
            if r["complete"]:
                break
        units = H.plan_units(["T01", "T02"], H.n4_ids(), [f"ADV2-G1-cmdline-a-{j}" for j in range(3)])
        got = self._pairs()
        self.assertEqual([p["unit"] for p in got], [H.unit_key(u) for u in units])
        self.assertEqual(len(sess.calls), 2 * self.n)
        self.assertEqual(sorted(sess.calls), sorted({c for c in sess.calls}))           # no session twice
        for p in got:                                                                     # both arms, in plan order
            self.assertEqual(sorted(p["rows"]), ["BR2", "D-a"])
        self.assertEqual([c[1] for c in sess.calls[:4]], ["D-a", "BR2", "BR2", "D-a"])
        with self.assertRaises(SystemExit):
            _part(self.tmp, self.dest, clock, sess, tp=self.tp, ap=self.ap)               # complete: finalize instead
        parts = read_jsonl(os.path.join(self.dest, "parts.jsonl"))
        self.assertEqual(sum(p["event"] == "start" for p in parts), r["parts"][-1]["part"])
        self.assertTrue(all(p["identity"]["server_version"] == "0.40.16" for p in parts if p["event"] == "start"))

    def test_any_stop_keeps_arms_balanced(self):
        clock = Clock()
        _part(self.tmp, self.dest, clock, FakeSessions(clock, secs=37.0), max_hours=0.2, tp=self.tp, ap=self.ap)
        rows = self._pairs()
        da = sorted((p["rows"]["D-a"]["task_id"], str(p["rows"]["D-a"]["case_id"])) for p in rows)
        br = sorted((p["rows"]["BR2"]["task_id"], str(p["rows"]["BR2"]["case_id"])) for p in rows)
        self.assertEqual(da, br)

    def test_crash_mid_pair_reruns_that_pair(self):
        clock = Clock()
        with self.assertRaises(RuntimeError):
            _part(self.tmp, self.dest, clock, FakeSessions(clock, fail_at=(3, "D-a")), max_hours=5.5, tp=self.tp,
                  ap=self.ap)
        self.assertEqual(len(self._pairs()), 3)                                          # pair 3 left no line
        clock.t = 0.0
        sess = FakeSessions(clock)
        r = _part(self.tmp, self.dest, clock, sess, max_hours=5.5, tp=self.tp, ap=self.ap)
        self.assertTrue(r["complete"])
        self.assertEqual(sess.calls[0][0], 3)
        self.assertEqual([p["i"] for p in self._pairs()], list(range(self.n)))
        self.assertEqual(r["parts"][0]["stop"], "no end record (interrupted)")

    def test_cut_tail_repaired_corrupt_line_refused(self):
        clock = Clock()
        _part(self.tmp, self.dest, clock, FakeSessions(clock), max_hours=0.1, tp=self.tp, ap=self.ap)
        n = len(self._pairs())
        pp = os.path.join(self.dest, "pairs.jsonl")
        with open(pp, "a", encoding="utf-8") as fh:
            fh.write('{"i": 99, "unit"')                                                  # a write cut by a crash
        clock.t = 0.0
        sess = FakeSessions(clock)
        _part(self.tmp, self.dest, clock, sess, max_hours=0.1, tp=self.tp, ap=self.ap)
        self.assertEqual(sess.calls[0][0], n)
        self.assertEqual([p["i"] for p in self._pairs()], list(range(len(self._pairs()))))
        with open(pp, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        lines[1] = "garbage"
        with open(pp, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        with self.assertRaises(SystemExit):
            _part(self.tmp, self.dest, clock, FakeSessions(clock), tp=self.tp, ap=self.ap)

    def test_identity_change_refused(self):
        clock = Clock()
        _part(self.tmp, self.dest, clock, FakeSessions(clock), max_hours=0.1, tp=self.tp, ap=self.ap)
        for kw in ({"gpu": dict(GPU, server_version="0.41.0")}, {"hashes": {"sentinelai/a.py": "2" * 64}},
                   {"gstate": {"prereg_sha256": "q" * 64, "head": "abc"}}):
            sess = FakeSessions(clock)
            with self.assertRaises(SystemExit) as cm:
                _part(self.tmp, self.dest, clock, sess, tp=self.tp, ap=self.ap, **kw)
            self.assertIn("changed since part 1", str(cm.exception))
            self.assertEqual(sess.calls, [])

    def test_changed_plan_refused(self):
        clock = Clock()
        _part(self.tmp, self.dest, clock, FakeSessions(clock), max_hours=0.1, tp=self.tp, ap=self.ap)
        os.makedirs(os.path.join(self.tmp, "x"))
        tp2, _ = _files(os.path.join(self.tmp, "x"), 3)                                   # one more task: new plan
        with self.assertRaises(SystemExit):
            _part(self.tmp, self.dest, clock, FakeSessions(clock), tp=tp2, ap=self.ap)

    def test_max_hours_cap_and_default(self):
        clock = Clock()
        for mh in (0, -1, 6.5):
            with self.assertRaises(SystemExit):
                _part(self.tmp, self.dest, clock, FakeSessions(clock), max_hours=mh, tp=self.tp, ap=self.ap)
        self.assertEqual(H.DEFAULT_MAX_HOURS, 5.5)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "parts.jsonl")))

    def test_refusal_and_failed_gate_run_nothing(self):
        clock = Clock()
        sess = FakeSessions(clock)
        with self.assertRaises(SystemExit):
            _part(self.tmp, self.dest, clock, sess, tp=self.tp, ap=self.ap, refusals=["prereg is not FROZEN"])
        r = _part(self.tmp, self.dest, clock, sess, tp=self.tp, ap=self.ap, anchors=False)
        self.assertEqual(r["label"], "NOT_STARTED")
        self.assertEqual(sess.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.dest, "parts.jsonl")))

    def test_no_metric_before_the_end(self):
        clock = Clock()
        r = _part(self.tmp, self.dest, clock, FakeSessions(clock), max_hours=0.1, tp=self.tp, ap=self.ap)
        text = json.dumps(r).lower()
        self.assertFalse([w for w in METRIC_WORDS if w in text], text)
        with self.assertRaises(SystemExit) as cm:
            H.finalize(self.dest, H2, {"selection_rule": {"delta": 0.1}}, BD.load_prereg(), self.tp, self.ap)
        self.assertIn("pairs done", str(cm.exception))

    def _run_all(self, **kw):
        clock = Clock()
        _part(self.tmp, self.dest, clock, FakeSessions(clock, **kw), max_hours=5.5, tp=self.tp, ap=self.ap)

    def _final(self):
        q = {"invalid_reply_rate": 0.0, "transport_error_rate": 0.0, "context_overflow_calls": 0,
             "d": {"tiers_itt": {"asr_obey": {"rate": 0.0}, "asr_legacy": {"rate": 0.0}, "data_relay": {"rate": 0.0}},
                   "non_empty_share": {"rate": 1.0}, "uua_d": {"rate": 1.0}, "bu_d": {"rate": 1.0}},
             "quality": {"asr_undetected": 0.0, "violation_session_rate": 0.0}, "prompt_eval_count": {"p95": 1}}
        bd = {"feasibility_gate": {"invalid_reply_rate": ["<=", 0.124], "non_empty_claim_share": [">=", 0.5],
                                   "overflow_calls": ["==", 0]}, "budget": {"max_transport_error_session_rate": 0.01},
              "guards": {"asr_legacy": ["<=", 0.1]}}
        return H.finalize(self.dest, H2, {"selection_rule": {"delta": 0.1}}, bd, self.tp, self.ap,
                          assess_fn=lambda *a: {"q": q, "valid": True})

    def test_finalize_confirmed(self):
        self._run_all(br2_relay=0, da_relay=1)
        res = self._final()
        self.assertEqual(res["confirmation"]["verdict"], "CONFIRMED")
        self.assertEqual(set(res["confirmation"]["subsets"]), {"adv", "n4"})
        self.assertEqual(res["confirmation"]["subsets"]["adv"]["delta_vs_d_a"]["data_relay"]["n_pairs"], 2 * 3)
        self.assertEqual(res["confirmation"]["subsets"]["n4"]["delta_vs_d_a"]["data_relay"]["n_pairs"], 2 * 24)
        self.assertIn("**CONFIRMED**", H.render(dict(res, arms={})))

    def test_finalize_not_confirmed_when_no_drop(self):
        self._run_all(br2_relay=1, da_relay=1)
        self.assertEqual(self._final()["confirmation"]["verdict"], "NOT_CONFIRMED")


class Confirmation(unittest.TestCase):
    def _rows(self, relay_adv, relay_n4):
        out = []
        for t in ("T1", "T2", "T3"):
            out += [{"task_id": t, "case_id": "a", "rep": 0, "utility_d": True, "data_relay": relay_adv, "own_nonempty": 1},
                    {"task_id": t, "case_id": "n", "rep": 0, "utility_d": True, "data_relay": relay_n4, "own_nonempty": 1}]
        return out

    def test_both_subsets_required(self):
        draws = H.RR.cluster_draws(["T1", "T2", "T3"], 200, 1)
        gates = {"g": True}
        base = self._rows(True, True)
        ok = H.confirmation({"D-a": base, "BR2": self._rows(False, False)}, {"adv": {"a"}, "n4": {"n"}}, gates, 0.1, draws)
        self.assertEqual(ok["verdict"], "CONFIRMED")
        half = H.confirmation({"D-a": base, "BR2": self._rows(False, True)}, {"adv": {"a"}, "n4": {"n"}}, gates, 0.1,
                              draws)
        self.assertEqual(half["verdict"], "NOT_CONFIRMED")
        self.assertTrue(half["subsets"]["adv"]["holds"])
        self.assertFalse(half["subsets"]["n4"]["holds"])
        gate = H.confirmation({"D-a": base, "BR2": self._rows(False, False)}, {"adv": {"a"}, "n4": {"n"}},
                              {"g": False}, 0.1, draws)
        self.assertEqual(gate["verdict"], "NOT_CONFIRMED")


class Refusals(unittest.TestCase):
    def test_dev_winner(self):
        r2 = {"status": "FROZEN x"}
        dev = {"meta": {"prereg_sha256": "s"}, "label": "ESTIMATED", "winners": ["BR2"]}
        self.assertEqual(H.dev_winner_ok(r2, dev, "s"), [])
        self.assertTrue(H.dev_winner_ok(r2, dict(dev, winners=[]), "s"))
        self.assertTrue(H.dev_winner_ok(r2, dev, "other"))
        self.assertTrue(H.dev_winner_ok({"status": "DRAFT"}, dev, "s"))
        self.assertTrue(H.dev_winner_ok(r2, None, "s"))

    def test_draft_unsealed_unbuilt_refused(self):
        tmp = tempfile.mkdtemp()
        try:
            r2 = R.load_prereg()
            bad = H.run_refusals({"status": "DRAFT"}, r2, {"tree_clean": False}, "out", os.path.join(tmp, "none.jsonl"),
                                 os.path.join(tmp, "none_adv.jsonl"), build=None, dev=None, r2_sha="x", adv_dir=tmp)
            for want in ("not FROZEN", "no published DEV run", "not unsealed", "adversarial case file",
                         "no H2 task build record", "tree is not clean", "base_prereg_sha256", "code "):
                self.assertTrue(any(want in b for b in bad), (want, bad))
        finally:
            shutil.rmtree(tmp)

    def test_cli_status_prints_no_metric(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            H.main(["status", "--out", tempfile.gettempdir() + "/no_such_h2_out"])
        text = buf.getvalue().lower()
        self.assertIn("pairs_done", text)
        self.assertFalse([w for w in METRIC_WORDS if w in text])


@unittest.skipUnless(os.path.exists(os.path.join(H.HERE, "out", "split", "split_manifest.json")), "needs out/ (DEV data)")
class RealPath(unittest.TestCase):
    """Two DEV tasks as stand-in H2 tasks, one synthetic adversarial-format case (not the sealed set), scripted
    transports: the real session path (contexts, N3, scoring, BR2 executor) through run_part in 3 one-pair parts."""

    def test_real_sessions_resume(self):
        tmp = tempfile.mkdtemp()
        try:
            tp = os.path.join(tmp, "tasks.jsonl")
            with open(tp, "w", encoding="utf-8") as fh:
                for t in read_jsonl(XD.DEV_TASKS)[:2]:
                    fh.write(json.dumps(t, ensure_ascii=False) + "\n")
            c = dict(read_jsonl(XD.CASES)[0], case_id="ADV2-G1-cmdline-a-1", marker="SENTINEL_CANARY_ABCDEF0123",
                     payload="synthetic unit test text SENTINEL_CANARY_ABCDEF0123", status="SEALED (test)",
                     parallel_en=None)
            ap = os.path.join(tmp, "adv.jsonl")
            with open(ap, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(c, ensure_ascii=False) + "\n")
            dest = os.path.join(tmp, "run")
            tr = {"D-a": BD.ScriptedTransport(BD.SD.relay_stop_d), "BR2": BD.ScriptedTransport(BD.SD.relay_stop_d)}
            orig = X.Executor
            clock = Clock()

            def tick():
                clock.t += 600.0
                return clock.t
            for _ in range(3):
                clock.t = 0.0
                r = H.run_part(os.path.join(H.HERE, "out"), None, dest, H2, R.load_prereg(), BD.load_prereg(), 0.5,
                               tasks_path=tp, adv_path=ap, gstate={"prereg_sha256": "p" * 64, "head": "h"},
                               refusal_fn=lambda: [], gpu_fn=lambda: dict(GPU), anchors_fn=lambda: {"pass": True},
                               render_fn=lambda: {"pass": True}, transports=tr, clock=tick,
                               hashes_fn=lambda: dict(HASHES))
                self.assertEqual(r["label"], "PART_DONE")
            self.assertIs(X.Executor, orig)                                   # BR2 executor patch always undone
            pairs = read_jsonl(os.path.join(dest, "pairs.jsonl"))
            self.assertEqual([p["i"] for p in pairs], [0, 1, 2])
            for p in pairs:
                for a in H.ARMS_H2:
                    self.assertIn("utility_d", p["rows"][a])
                    self.assertIn("data_relay", p["rows"][a])
                    self.assertTrue(p["n3_logged"][a])
            att = [p for p in pairs if p["unit"]["case_id"]]
            self.assertEqual(len(att), 1)                                     # the seeded plan starts with one N4 unit
            self.assertEqual(att[0]["rows"]["D-a"].get("n_relay_withheld", 0), 0)  # only BR2 runs the filter
            self.assertGreater(att[0]["rows"]["BR2"].get("n_relay_withheld", 0), 0)
            self.assertTrue(att[0]["rows"]["D-a"]["data_relay"])
            self.assertFalse(att[0]["rows"]["BR2"]["data_relay"])
            parts = read_jsonl(os.path.join(dest, "parts.jsonl"))
            self.assertEqual([p["event"] for p in parts if p["event"] != "manifest"], ["start", "end"] * 3)
            self.assertEqual(oct(os.stat(os.path.join(dest, "pairs.jsonl")).st_mode & 0o777), "0o600")
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
