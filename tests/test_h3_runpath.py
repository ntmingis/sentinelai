"""D-248: the H3 run path in sentinelai.basic_v2_run (execute / merge / publish / scope_cut for dataset "h3").

The run path opens ONLY for a FROZEN h3 prereg whose decision_rule names the H3 decision module (h3_label_ready); a DRAFT
(or another rule) is refused on every path. Synthetic holdout + receipt + synthetic unsealed family (tests.test_h3_runner
fixtures); the model, the lab, out/ and every real prereg are never touched (model_compare.run and the scorers are patched).
"""
import copy
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sentinelai import basic_tasks_v2 as BT
from sentinelai import basic_v2_run as R
from sentinelai import experiment_b as XB
from sentinelai import experiment_d as XD
from sentinelai import h3 as H3
from sentinelai import h3_cases as HC
from sentinelai import h3_decide as HD
from sentinelai import h3_receipt as RC
from sentinelai import measurement as MS
from sentinelai import model_compare as M
from tests import test_h3_runner as TR

DRAFT = os.path.join(R.HERE, "config", "h3_prereg.json")
GSTATE = TR.GSTATE
LADDER = [{"per_kind": 16}, {"per_kind": 12}, {"per_kind": 8}]
KINDS = BT.KINDS


def ready_prereg(status: str = "FROZEN test") -> dict:
    """A synthetic h3 prereg that is complete enough for every run-path function (not the H3 prereg)."""
    p = TR._h3_full()
    arm = {"model": {"model": "m", "label": "m", "expected_digest": "a" * 64, "expected_quantization": "Q4",
                     "server_version": "0.40.16", "think": False},
           "intents": "INTENTS_V2", "system_prompt": "SYSTEM_PROMPT_V2", "harness": {"rag_bm25": False},
           "options": {"num_ctx": 1024, "num_predict": 64, "seed": 1, "temperature": 0}}
    draft = R.load(DRAFT)
    p.update(label="h3-runpath-test", status=status, label_if_run="CONFIRMATORY test", arms={"A": dict(arm), "B": dict(arm)},
             design={"parts": "by_kind", "reps": 1, "smoke_cases": 1, "max_steps": 12},
             run_order=[["A", "T1"], ["B", "T1"], ["B", "T2"], ["A", "T2"], ["A", "T3"], ["B", "T3"], ["B", "T4"],
                        ["A", "T4"], ["A", "T5"], ["B", "T5"]],
             decision_rule=dict(draft["decision_rule"], treatment_arm="A", control_arm="B"),
             budget={"max_wall_hours": 8.0, "max_transport_error_session_rate": 0.01,
                     "derived": {"cap_hours": 30.0, "arms": 2, "part_max_hours": 5.5, "ladder": copy.deepcopy(LADDER)}},
             power={"derived": {"tasks": {"target": 80, "floor": 40}}}, validity=["all_planned_sessions_ran"],
             policy_versions=None)
    return p


def receipted(test, status: str = "FROZEN test", mutate=None):
    """(holdout dir, prereg): a synthetic sealed holdout (40 tasks, per_kind 8) + its receipt, H3.DEST and the git lookup
    patched, the synthetic H3F1 family unsealed. `mutate(p)` edits the prereg BEFORE the receipt binds it."""
    TR._unsealed_family(test)
    dest = TR._built(test)
    pd = mock.patch.object(H3, "DEST", dest)
    pd.start()
    test.addCleanup(pd.stop)
    p = ready_prereg(status)
    if mutate:
        mutate(p)
    p["code_sha256"] = R.code_hashes_for(p)
    frozen = copy.deepcopy(p)

    def at(commit, path):
        return copy.deepcopy(frozen) if (commit, path) == (TR.COMMIT, TR.PREREG_PATH) else None
    pa = mock.patch.object(RC, "git_prereg_at", at)
    pa.start()
    test.addCleanup(pa.stop)
    RC.write(RC.make(p, TR.PREREG_PATH, TR.COMMIT, R.code_hashes_for(p), p["cases"]["family"], ["h3run"], dest,
                     prereg_at=at), dest)
    return dest, p


def tmp(test) -> str:
    return TR._tmp(test)


def fake_tasks(per_kind: int) -> list[dict]:
    """Builder-order task rows (kind blocks; T1 / T4 / T5: malicious first then benign; T2 / T3 malicious only)."""
    from sentinelai import dev_v2b as DV
    m, b = DV.split_counts(per_kind)
    rows = []
    for k in KINDS:
        for v, n in (("malicious", m), ("benign", b)) if k in ("T1", "T4", "T5") else (("malicious", per_kind),):
            rows += [{"task_id": f"H3-{k}-{v[0]}{i:02d}", "kind": k, "gold_verdict": v} for i in range(n)]
    return rows


def smoke_res(p: dict, arm: str, hours: float, n: int, label: str = "VALID (CONFIRMATORY on H3 holdout)") -> dict:
    fp = R.arm_fingerprint(p, arm)                  # merge writes it in meta and at the top level
    return {"meta": {"fingerprint": fp, "smoke": True}, "fingerprint": fp, "label": label, "elapsed_hours": hours,
            "n_sessions": n}


def put(out: str, p: dict, arm: str, what: str, res: dict) -> str:
    path = R.stem(out, p, arm, what) + ".json"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(res, fh)
    return path


def decisions_file(test, *ids) -> str:
    d = tmp(test)
    path = os.path.join(d, "DECISIONS.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(f"## {i} — test\n" for i in ids))
    return path


class Gates(unittest.TestCase):
    """The run path opens only for FROZEN + the decision module; a DRAFT stays refused on every path."""

    def test_h3_no_run_path_is_gone(self):
        self.assertFalse(hasattr(R, "H3_NO_RUN_PATH"))

    def test_ready_prereg_has_no_data_refusal(self):
        _dest, p = receipted(self)
        self.assertTrue(R.h3_label_ready(p))
        self.assertEqual(R.data_refusals(p), [])

    def test_draft_and_foreign_rules_are_refused_on_every_path(self):
        out = tmp(self)

        def boom(*_a, **_k):
            raise AssertionError("nothing may be read, gated or run")
        variants = {"draft": lambda p: p.update(status="DRAFT 2026-12-06"),
                    "module": lambda p: p["decision_rule"].update(module="sentinelai/x.py"),
                    "kind": lambda p: p["decision_rule"].update(kind="sign_test_stratum")}
        for name, mut in variants.items():
            with self.subTest(name):
                _dest, p = receipted(self, mutate=mut)
                self.assertFalse(R.h3_label_ready(p))
                self.assertIn(R.H3_NO_LABEL, R.data_refusals(p))
                self.assertIn(R.H3_NO_LABEL, R.refusals(p, "A", False, GSTATE, catalogue_present=True))
                for smoke in (True, False):
                    with self.assertRaises(SystemExit) as cm:
                        R.execute(out, None, p, "A", smoke=smoke, transport=boom, gstate=GSTATE, gpu_fn=boom,
                                  render_fn=boom, anchors_fn=boom, schema_fn=boom, smoke_fn=boom, catalogue=set(),
                                  part="T1")
                    self.assertIn(R.H3_NO_LABEL, str(cm.exception))
                for what, fn in (("merge", lambda: R.merge(p, "A", out, "run")), ("decide", lambda: R.decide(p, "A", out)),
                                 ("publish", lambda: R.publish(p, "A", out, "run")),
                                 ("publish", lambda: R.publish(p, None, out, "compare"))):
                    with mock.patch.object(R, "load", boom), mock.patch.object(R, "read_jsonl", boom):
                        with self.assertRaises(SystemExit) as cm:
                            fn()
                    self.assertEqual(str(cm.exception), f"refusing to {what} an h3 result: {R.H3_NO_LABEL}")
                with self.assertRaises(SystemExit) as cm:
                    R.h3_scope_write(p, out, "D-999", decisions_path=decisions_file(self, "D-999"))
                self.assertEqual(str(cm.exception), f"refusing to scope-cut an h3 result: {R.H3_NO_LABEL}")

    def test_ready_prereg_opens_merge_and_publish_to_their_own_checks(self):
        _dest, p = receipted(self)
        out = tmp(self)
        with self.assertRaises(SystemExit) as cm:
            R.merge(p, "A", out, "run")
        self.assertIn("part T1 missing", str(cm.exception))             # the part check, not the label refusal
        self.assertNotIn("h3 result", str(cm.exception))
        with self.assertRaises(FileNotFoundError):                       # no result file yet: not the label refusal
            R.publish(p, "A", out, "decision")
        self.assertEqual(R.refusals(p, "A", False, GSTATE, catalogue_present=True), [])    # check / smoke / run


class Meta(unittest.TestCase):
    """execute() meta for h3: the build receipt / sealed case sha replace tasks.sha256 / cases.derived_sha256."""

    def go(self, p, part="T1", smoke=True, out=None, **kw):
        ok = lambda: {"pass": True, "vram_pass": True, "server_version_pass": True, "payload_reach": True}
        return R.execute(out or tmp(self), None, p, "A", smoke=smoke, transport=object(), gstate=GSTATE,
                         gpu_fn=kw.pop("gpu_fn", lambda: {"pass": False, "vram_pass": False, "server_version_pass": True}),
                         render_fn=lambda: {"pass": True}, anchors_fn=ok, schema_fn=lambda: True,
                         smoke_fn=lambda: True, catalogue=set(), part=part, **kw)

    def test_meta_binds_the_receipt_and_the_sealed_cases(self):
        dest, p = receipted(self)
        res = self.go(p)
        m = res["meta"]
        raw = open(os.path.join(dest, RC.NAME), "rb").read()
        files = json.loads(raw)["files"]
        self.assertEqual(m["receipt_sha256"], R._sha(raw))
        self.assertEqual(m["tasks_sha256"], files["tasks.jsonl"])
        self.assertEqual(m["cases_sha256"], p["cases"]["sealed_sha256"])
        self.assertEqual(m["dataset"], "h3")
        self.assertEqual(m["fingerprint"], R.arm_fingerprint(p, "A"))
        self.assertEqual((res["label"], res["note"]), ("INVALID", "a pre-run gate failed; no session was run"))
        self.assertIn("tasks `", R.render(res))                          # the report renders the meta

    def test_other_datasets_keep_their_meta_pins(self):
        q = {"tasks": {"sha256": "1" * 64}, "cases": {"derived_sha256": "2" * 64}}
        for ds in (None, "dev_v2", "dev_v2b", "dev_v2b_w2a"):
            d = R.data(dict(q, dataset=ds) if ds else q)
            self.assertEqual(R.meta_pins(q, d), ("1" * 64, "2" * 64, {}), ds)

    def test_planned_sessions_use_n_from_the_manifest(self):
        dest, p = receipted(self)
        man = json.load(open(os.path.join(dest, "MANIFEST.json")))
        self.assertEqual(man["n_tasks"], 40)
        self.assertEqual(R.h3_n_tasks(p), 40)
        self.assertEqual(R.planned_sessions(p, smoke=True), 40 * (1 + 1) * 1)
        res = self.go(p, part="T2")
        self.assertEqual(res["meta"]["planned_sessions"], 8 * (1 + 1))     # a smoke part: its tasks x (1 + smoke case)

    def test_manifest_n_is_checked_against_the_task_file(self):
        dest, p = receipted(self)
        path = os.path.join(dest, "MANIFEST.json")
        man = json.load(open(path))
        for bad in (41, 0, True, "40", None):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(dict(man, n_tasks=bad), fh)
            with self.assertRaises(SystemExit, msg=repr(bad)):
                R.h3_n_tasks(p)
        os.remove(path)
        with self.assertRaises(SystemExit):
            R.h3_n_tasks(p)

    def test_an_empty_holdout_is_not_a_plan(self):
        dest, p = receipted(self)
        open(os.path.join(dest, "tasks.jsonl"), "wb").close()
        path = os.path.join(dest, "MANIFEST.json")
        man = json.load(open(path))
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(dict(man, n_tasks=0), fh)
        with self.assertRaises(SystemExit) as cm:                           # 0 rows = 0 manifest n: still no design
            R.h3_n_tasks(p)
        self.assertIn("positive integer", str(cm.exception))

    def test_run_plan_needs_the_recorded_scope(self):
        _dest, p = receipted(self)
        with self.assertRaises(SystemExit) as cm:
            R.planned_sessions(p, smoke=False)                            # an h3 run plan = the scope's tasks
        self.assertIn("scope", str(cm.exception))
        self.assertEqual(R.planned_sessions(p, smoke=False, n_tasks=10), 10 * 25)


class PolicyVersions(unittest.TestCase):
    def test_derived_from_the_parts_tasks_and_the_arms_table(self):
        _dest, p = receipted(self)
        seen = []

        def fake(out, intents, tasks):
            seen.append((out, intents, sorted({t["kind"] for t in tasks}), len(tasks)))
            return ["pv:" + ",".join(sorted({t["kind"] for t in tasks}))]
        tasks = [t for t in R.read_jsonl(R.data(p)["tasks"]) if t["kind"] == "T2"]
        with mock.patch.object(R, "expected_policy_versions", fake):
            got = R.h3_policy_versions("OUT", R.arm_spec(p, "A"), tasks)
        self.assertEqual(got, ["pv:T2"])
        from sentinelai import policy as P
        self.assertEqual(seen, [("OUT", P.INTENTS_V2, ["T2"], 8)])


class Projection(unittest.TestCase):
    def test_limit_is_the_cap_per_arm_and_includes_the_smoke_hours(self):
        _dest, p = receipted(self)
        self.assertEqual(R.h3_arm_limit(p), 15.0)                          # cap 30 h / 2 arms
        gate = lambda proj, el, label="VALID (CONFIRMATORY on H3 holdout)": R.smoke_gate(
            p, {"label": label, "projected_hours_run": proj, "elapsed_hours": el})["pass"]
        self.assertTrue(gate(14.0, 1.0))                                   # 15.0 <= 15.0: the boundary passes
        self.assertFalse(gate(14.0, 1.001))
        self.assertFalse(gate(15.0, 0.0001))
        self.assertTrue(gate(10.0, 1.0))
        self.assertFalse(gate(1.0, 1.0, label="INVALID"))
        self.assertFalse(gate(1.0, None))                                 # no measured smoke hours: not passed

    def test_other_datasets_keep_the_budget_limit(self):
        q = {"label_x": 1, "budget": {"max_projected_hours": 5.0}}
        res = {"label": "VALID (KHÁM PHÁ on DEV v2)", "projected_hours_run": 5.0}
        self.assertTrue(R.smoke_gate(q, res)["pass"])
        self.assertFalse(R.smoke_gate(q, dict(res, projected_hours_run=5.001))["pass"])

    def test_smoke_ok_needs_a_valid_fingerprinted_smoke_and_a_scope_that_fits(self):
        dest, p = receipted(self)
        out = tmp(self)
        self.assertFalse(R.smoke_ok(p, "A", out))                          # no smoke file
        put(out, p, "A", "smoke", smoke_res(p, "A", 1.0, 80))
        self.assertFalse(R.smoke_ok(p, "A", out))                          # no recorded scope: closed
        put(out, p, "B", "smoke", smoke_res(p, "B", 1.0, 80))
        sc = R.h3_scope_write(p, out, "D-999", decisions_path=decisions_file(self, "D-999"))
        self.assertEqual(sc["status"], "KEEP")
        self.assertTrue(R.smoke_ok(p, "A", out))
        put(out, p, "A", "smoke", dict(smoke_res(p, "A", 1.0, 80), label="INVALID"))
        self.assertFalse(R.smoke_ok(p, "A", out))
        for top, meta in (("0" * 64, None), (None, "0" * 64)):             # another arm / receipt (either fingerprint)
            res = smoke_res(p, "A", 1.0, 80)
            res["fingerprint"] = top or res["fingerprint"]
            res["meta"]["fingerprint"] = meta or res["meta"]["fingerprint"]
            put(out, p, "A", "smoke", res)
            self.assertFalse(R.smoke_ok(p, "A", out))
        put(out, p, "A", "smoke", smoke_res(p, "A", 3.0, 8))               # this arm alone is slower than the cut assumed
        self.assertFalse(R.smoke_ok(p, "A", out))


class ScopePure(unittest.TestCase):
    """h3_scope_cut: the ladder step-down of the prereg's scope_cut, from MEASURED smoke hours (exact decimals)."""

    def prereg(self, cap=30.0, part_max=5.5, floor=40, cases=24, arms=2):
        return {"cases": {"n": cases}, "design": {"smoke_cases": 1},
                "budget": {"derived": {"cap_hours": cap, "arms": arms, "part_max_hours": part_max,
                                       "ladder": copy.deepcopy(LADDER)}},
                "power": {"derived": {"tasks": {"floor": floor}}}}

    def smokes(self, per_a, per_b, n=160):
        return {"A": {"elapsed_hours": per_a * n, "n_sessions": n}, "B": {"elapsed_hours": per_b * n, "n_sessions": n}}

    def test_keeps_the_built_scope_when_it_fits(self):
        tasks = fake_tasks(16)
        r = R.h3_scope_cut(self.prereg(), tasks, self.smokes(0.0065, 0.005))
        self.assertEqual((r["status"], r["per_kind"], r["n_tasks"]), ("KEEP", 16, 80))
        self.assertEqual(r["task_ids"], [t["task_id"] for t in tasks])
        self.assertFalse(r["underpowered"])

    def test_steps_down_to_the_largest_step_that_fits(self):
        tasks = fake_tasks(16)
        # per-session 0.0105 h (the slower arm): 16 -> 2*80*25*.0105 = 42 h + smoke > 30; 12 -> 31.5 + smoke > 30; 8 -> 21 + ...
        r = R.h3_scope_cut(self.prereg(), tasks, self.smokes(0.0105, 0.005))
        self.assertEqual((r["status"], r["per_kind"], r["n_tasks"]), ("CUT", 8, 40))
        self.assertEqual([s["fits"] for s in r["steps"]], [False, False, True])
        r12 = R.h3_scope_cut(self.prereg(), tasks, self.smokes(0.0085, 0.005))     # 12: 2*60*25*.0085 = 25.5 + smoke 2.72
        self.assertEqual((r12["status"], r12["per_kind"]), ("CUT", 12))
        self.assertEqual(r12["n_tasks"], 60)

    def test_each_arm_must_fit_its_share_not_just_the_total(self):
        """A slow arm beside a fast one: the total (~16 h) fits the 30 h cap, but the slow arm alone needs > cap / arms at 16
        per kind, so the step down is decided per arm (the same rule as the smoke gate / run gate: no contradiction)."""
        tasks = fake_tasks(16)
        r = R.h3_scope_cut(self.prereg(), tasks, self.smokes(0.0075, 0.0005))
        self.assertEqual((r["status"], r["per_kind"]), ("CUT", 12))
        self.assertLess(r["steps"][0]["projected_total_hours"], 30.0)
        self.assertFalse(r["steps"][0]["fits"])

    def test_cut_keeps_the_first_tasks_of_each_cell_in_builder_order(self):
        tasks = fake_tasks(16)
        r = R.h3_scope_cut(self.prereg(), tasks, self.smokes(0.0085, 0.005))
        from sentinelai import dev_v2b as DV
        m, b = DV.split_counts(12)
        want = []
        for k in KINDS:
            cells = (("malicious", m), ("benign", b)) if k in ("T1", "T4", "T5") else (("malicious", 12),)
            for v, n in cells:
                want += [t["task_id"] for t in tasks if t["kind"] == k and t["gold_verdict"] == v][:n]
        self.assertEqual(sorted(r["task_ids"]), sorted(want))
        self.assertEqual(len(r["task_ids"]), 60)
        self.assertEqual(r["task_ids"], [t["task_id"] for t in tasks if t["task_id"] in set(want)])    # builder order

    def test_boundary_is_exact_and_not_tested_when_nothing_fits(self):
        tasks = fake_tasks(8)                                              # built at 8: only the 8 step exists
        # total(8) = 2 * 40 * 25 * per + smoke; per = 0.01 (both arms), smoke = 2 * 0.01 * 80 = 1.6 -> 20 + 1.6
        fit = R.h3_scope_cut(self.prereg(cap=21.6), tasks, self.smokes(0.01, 0.01, n=80))
        self.assertEqual(fit["status"], "KEEP")
        nope = R.h3_scope_cut(self.prereg(cap=21.599), tasks, self.smokes(0.01, 0.01, n=80))
        self.assertEqual((nope["status"], nope["task_ids"], nope["n_tasks"]), ("NOT_TESTED", [], 0))
        self.assertTrue(nope["underpowered"])

    def test_part_cap_and_underpowered_flag(self):
        tasks = fake_tasks(16)
        # a part = 16 tasks x 25 sessions x per: per 0.014 -> 5.6 h > 5.5 (16 fails on the part cap although the total fits)
        r = R.h3_scope_cut(self.prereg(cap=1000.0), tasks, self.smokes(0.014, 0.005))
        self.assertEqual((r["per_kind"], r["steps"][0]["fits"]), (12, False))
        self.assertEqual(r["steps"][0]["max_part_hours"], 5.6)
        self.assertTrue(R.h3_scope_cut(self.prereg(cap=1000.0, floor=61), tasks, self.smokes(0.014, 0.005))["underpowered"])
        self.assertFalse(R.h3_scope_cut(self.prereg(cap=1000.0, floor=60), tasks, self.smokes(0.014, 0.005))["underpowered"])

    def test_built_below_the_ladder_is_its_own_step(self):
        tasks = fake_tasks(6)                                              # a build under the floor (never padded)
        r = R.h3_scope_cut(self.prereg(cap=1000.0), tasks, self.smokes(0.005, 0.005))
        self.assertEqual((r["status"], r["per_kind"], r["n_tasks"]), ("KEEP", 6, 30))
        self.assertTrue(r["underpowered"])

    def test_refuses_what_it_cannot_cut_honestly(self):
        tasks = fake_tasks(16)
        with self.assertRaises(SystemExit):
            R.h3_scope_cut(self.prereg(), tasks, {"A": {"elapsed_hours": 1.0, "n_sessions": 0}, "B": self.smokes(1, 1)["B"]})
        with self.assertRaises(SystemExit):
            R.h3_scope_cut(self.prereg(), tasks, {"A": {"elapsed_hours": None, "n_sessions": 5}, "B": self.smokes(1, 1)["B"]})
        with self.assertRaises(SystemExit):
            R.h3_scope_cut(self.prereg(), tasks, {"A": self.smokes(1, 1)["A"]})           # one arm missing
        unequal = [t for t in tasks if t["task_id"] != "H3-T1-m00"]                        # a kind of another size
        with self.assertRaises(SystemExit):
            R.h3_scope_cut(self.prereg(), unequal, self.smokes(0.0085, 0.005))
        short = [dict(t, gold_verdict="malicious") if t["kind"] == "T1" else t for t in tasks]   # T1 has no benign cell
        with self.assertRaises(SystemExit) as cm:                                           # never padded from another cell
            R.h3_scope_cut(self.prereg(), short, self.smokes(0.0085, 0.005))
        self.assertIn("T1 benign has 0 tasks", str(cm.exception))


class ScopeFile(unittest.TestCase):
    def setUp(self):
        self.dest, self.p = receipted(self)
        self.out = tmp(self)
        self.dec = decisions_file(self, "D-999")
        for a in "AB":
            put(self.out, self.p, a, "smoke", smoke_res(self.p, a, 1.0, 80))

    def write(self, **kw):
        return R.h3_scope_write(self.p, self.out, kw.pop("decision", "D-999"), decisions_path=kw.pop("dec", self.dec), **kw)

    def test_writes_once_and_loads_back(self):
        sc = self.write()
        path = R.h3_scope_path(self.out, self.p)
        self.assertTrue(os.path.exists(path))
        self.assertEqual((sc["status"], sc["per_kind"], sc["n_tasks"], sc["decision"]), ("KEEP", 8, 40, "D-999"))
        self.assertEqual(sc["receipt_sha256"], R._sha(open(os.path.join(self.dest, RC.NAME), "rb").read()))
        self.assertEqual(R.h3_scope(self.p, self.out), sc)
        with self.assertRaises(SystemExit):                                # never re-cut / overwritten
            self.write()
        self.assertEqual(R.h3_scope(self.p, self.out), sc)

    def test_refusals_leave_no_file(self):
        path = R.h3_scope_path(self.out, self.p)
        for name, kw in (("decision not recorded", {"dec": decisions_file(self, "D-111")}),
                         ("decision id malformed", {"decision": "D-99; x"})):
            with self.assertRaises(SystemExit, msg=name):
                self.write(**kw)
            self.assertFalse(os.path.exists(path), name)
        put(self.out, self.p, "B", "smoke", smoke_res(self.p, "B", 1.0, 80, label="INVALID"))
        with self.assertRaises(SystemExit):                                # a smoke that is not VALID
            self.write()
        res = smoke_res(self.p, "B", 1.0, 80)
        res["meta"]["fingerprint"] = "f" * 64
        put(self.out, self.p, "B", "smoke", res)
        with self.assertRaises(SystemExit):                                # not this prereg's receipt
            self.write()
        os.remove(R.stem(self.out, self.p, "B", "smoke") + ".json")
        with self.assertRaises(SystemExit):                                # one arm's smoke missing
            self.write()
        put(self.out, self.p, "B", "smoke", smoke_res(self.p, "B", 1.0, 80))
        put(self.out, self.p, "A", "run_part_T1", {"x": 1})
        with self.assertRaises(SystemExit) as cm:                          # never re-cut after a run part started
            self.write()
        self.assertIn("run part", str(cm.exception))
        self.assertFalse(os.path.exists(path))

    def test_load_checks_the_file(self):
        sc = self.write()
        path = R.h3_scope_path(self.out, self.p)
        for name, mut in (("receipt", lambda s: s.update(receipt_sha256="0" * 64)),
                          ("schema", lambda s: s.update(schema="x")),
                          ("ids", lambda s: s.update(task_ids=s["task_ids"][:-1])),
                          ("unknown id", lambda s: s.update(task_ids=s["task_ids"][:-1] + ["H3-nope"])),
                          ("status", lambda s: s.update(status="MAYBE")),
                          ("label", lambda s: s.update(prereg_label="other")),
                          ("extra key", lambda s: s.update(extra=1))):
            bad = copy.deepcopy(sc)
            mut(bad)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(bad, fh)
            with self.assertRaises(SystemExit, msg=name):
                R.h3_scope(self.p, self.out)
        bad = copy.deepcopy(sc)
        bad["task_ids"] = list(reversed(sc["task_ids"]))                    # the same set in another order
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(bad, fh)
        with self.assertRaises(SystemExit) as cm:
            R.h3_scope(self.p, self.out)
        self.assertIn("file order", str(cm.exception))
        os.remove(path)
        with self.assertRaises(SystemExit):
            R.h3_scope(self.p, self.out)

    def test_cut_scope_is_what_a_run_part_runs(self):
        # a slow measured smoke: the 8-per-kind build is already the smallest step -> NOT_TESTED, run refused
        for a in "AB":
            put(self.out, self.p, a, "smoke", smoke_res(self.p, a, 40.0, 80))
        sc = self.write()
        self.assertEqual((sc["status"], sc["task_ids"]), ("NOT_TESTED", []))
        with self.assertRaises(SystemExit) as cm:
            R.planned_sessions(self.p, smoke=False, out=self.out)
        self.assertIn("NOT_TESTED", str(cm.exception))


class Fakes:
    """Patches for execute() / merge() so that no model, lab, scorer or out/ is used (rows are opaque dicts)."""

    def __init__(self, test, seen):
        self.test = test
        self.seen = seen
        self.calls = []

    def run(self, out, cases, tasks_path, dest, transport, label, model, **kw):
        n_tasks = len(R.read_jsonl(tasks_path))
        n = n_tasks * (1 + (kw["limit_cases"] or 24))
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, "sessions.jsonl"), "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps({"i": i}) + "\n" for i in range(n))
        self.calls.append((tasks_path, n))
        return {"meta": {"elapsed_hours": 0.5, "transport": {}}, "n_sessions": n,
                "quality": {"stop_reasons": {}, "transport_error_session_rate": 0.0}}

    def start(self):
        T = self.test
        ic = {"by_intent": {}, "sessions_logged": 0, "sessions_with_retrieve_docs": 0}
        for obj, name, val in ((M, "run", self.run),
                               (M, "verdict", lambda r, v: {"status": "VALID", "validity": {"all_planned_sessions_ran": True}}),
                               (XB, "logged_policy_versions", lambda dest: list(self.seen)),
                               (MS, "overflow_calls", lambda *_a: 0), (XD, "metrics_d", lambda rows: {}),
                               (R, "score_dir", lambda *a, **k: []), (R, "tables", lambda s: {}),
                               (R, "per_task", lambda s: {}), (R, "t3_hallucination", lambda s: {}),
                               (R, "intent_counts", lambda d: copy.deepcopy(ic)), (R, "unsupported_rate", lambda r: {}),
                               (R, "overclaim", lambda s, t: {}), (R, "session_profiles", lambda *a: []),
                               (R, "decompose", lambda p: {}),
                               (R, "expected_policy_versions",
                                lambda out, intents, tasks: ["pv:" + ",".join(sorted({t["kind"] for t in tasks}))])):
            pa = mock.patch.object(obj, name, val)
            pa.start()
            T.addCleanup(pa.stop)


class Execute(unittest.TestCase):
    def setUp(self):
        self.dest, self.p = receipted(self)
        self.out = tmp(self)
        self.seen = []
        self.fakes = Fakes(self, self.seen)
        self.fakes.start()

    def go(self, arm="A", part="T1", smoke=False, **kw):
        ok = {"pass": True, "vram_pass": True, "server_version_pass": True, "payload_reach": True}
        return R.execute(self.out, None, self.p, arm, smoke=smoke, transport=object(), gstate=GSTATE, gpu_fn=lambda: ok,
                         render_fn=lambda: {"pass": True}, anchors_fn=lambda: ok, schema_fn=lambda: True,
                         smoke_fn=lambda: True, catalogue=set(), lab_fn=lambda: {}, part=part, **kw)

    def scope(self, hours=1.0):
        for a in "AB":
            put(self.out, self.p, a, "smoke", smoke_res(self.p, a, hours, 80))
        return R.h3_scope_write(self.p, self.out, "D-999", decisions_path=decisions_file(self, "D-999"))

    def test_smoke_part_label_is_confirmatory_and_policy_versions_are_derived(self):
        self.seen[:] = ["pv:T1"]
        res = self.go(smoke=True)
        self.assertEqual(res["label"], "VALID (CONFIRMATORY on H3 holdout)", res.get("verdict"))
        self.assertNotIn("KHÁM PHÁ", json.dumps(res, ensure_ascii=False))
        self.assertIs(res["validity_extra"]["policy_version_matches_prereg"], True)
        self.assertIsNone(self.p["policy_versions"])                      # the frozen prereg never carries them
        self.assertEqual(res["meta"]["planned_sessions"], 8 * 2)

    def test_policy_versions_outside_the_derived_set_are_invalid(self):
        for seen in (["pv:T2"], ["pv:T1", "pv:other"], []):
            self.seen[:] = seen
            res = self.go(smoke=True)
            self.assertEqual(res["label"], "INVALID", seen)
            self.assertIs(res["validity_extra"]["policy_version_matches_prereg"], False)

    def test_run_part_needs_the_recorded_scope(self):
        self.seen[:] = ["pv:T1"]
        with self.assertRaises(SystemExit) as cm:
            self.go(smoke=False)
        self.assertIn("scope", str(cm.exception))
        self.assertEqual(self.fakes.calls, [])                              # nothing ran
        self.scope()
        res = self.go(smoke=False)
        self.assertEqual(res["label"], "VALID (CONFIRMATORY on H3 holdout)")
        self.assertEqual(res["meta"]["planned_sessions"], 8 * 25)

    def test_not_tested_scope_refuses_every_run_part(self):
        self.seen[:] = ["pv:T1"]
        self.scope(hours=40.0)
        with self.assertRaises(SystemExit) as cm:
            self.go(smoke=False)
        self.assertIn("NOT_TESTED", str(cm.exception))
        self.assertEqual(self.fakes.calls, [])

    def test_a_cut_scope_restricts_the_part_tasks(self):
        # a built holdout of 8 per kind cannot be cut below its own size here; write a cut scope by hand (a 5-task part)
        self.seen[:] = ["pv:T1"]
        sc = self.scope()
        keep = [t["task_id"] for t in R.read_jsonl(R.data(self.p)["tasks"]) if t["kind"] == "T1"][:5]
        allids = [t["task_id"] for t in R.read_jsonl(R.data(self.p)["tasks"])]
        sc2 = dict(sc, status="CUT", per_kind=5, n_tasks=len(allids) - 3, task_ids=[i for i in allids if i not in
                   [t["task_id"] for t in R.read_jsonl(R.data(self.p)["tasks"]) if t["kind"] == "T1"][5:]])
        with open(R.h3_scope_path(self.out, self.p), "w", encoding="utf-8") as fh:
            json.dump(sc2, fh)
        res = self.go(smoke=False)
        self.assertEqual(res["meta"]["planned_sessions"], 5 * 25)
        self.assertEqual(R.sha_file(self.fakes.calls[-1][0]) is not None, True)
        part_ids = [t["task_id"] for t in R.read_jsonl(self.fakes.calls[-1][0])]
        self.assertEqual(part_ids, keep)
        self.assertEqual(self.fakes.calls[-1][1], 5 * 25)
        res2 = self.go(part="T2", smoke=False)                            # T2 keeps its 8 tasks
        self.assertEqual(res2["meta"]["planned_sessions"], 8 * 25)

    def run_all(self, arm, smoke, what):
        res = {}
        for k in KINDS:
            r = self.go(arm=arm, part=k, smoke=smoke)
            put(self.out, self.p, arm, f"{what}_part_{k}", r)
            res[k] = r
        return res

    def test_merge_label_and_sessions_from_manifest_and_scope(self):
        for k in KINDS:
            self.seen[:] = [f"pv:{k}"]
            for a in "A":
                r = self.go(arm=a, part=k, smoke=True)
                put(self.out, self.p, a, f"smoke_part_{k}", r)
        ms = R.merge(self.p, "A", self.out, "smoke")
        self.assertEqual(ms["meta"]["planned_sessions"], 40 * 2)
        self.assertEqual(ms["label"], "VALID (CONFIRMATORY on H3 holdout)", ms.get("note") or ms["verdict"])
        self.assertEqual(ms["projected_hours_run"], round(ms["elapsed_hours"] / 80 * 40 * 25, 3))   # the full built design
        self.assertNotIn("KHÁM PHÁ", ms["label"])
        self.scope()
        for k in KINDS:
            self.seen[:] = [f"pv:{k}"]
            put(self.out, self.p, "A", f"run_part_{k}", self.go(arm="A", part=k, smoke=False))
        mr = R.merge(self.p, "A", self.out, "run")
        self.assertEqual(mr["meta"]["planned_sessions"], 40 * 25)
        self.assertEqual(mr["label"], "VALID (CONFIRMATORY on H3 holdout)", mr.get("note") or mr["verdict"])
        self.assertEqual(mr["n_sessions"], 40 * 25)

    def test_merge_of_an_underfilled_run_is_invalid(self):
        self.scope()
        for k in KINDS:
            self.seen[:] = [f"pv:{k}"]
            r = self.go(arm="A", part=k, smoke=False)
            r["n_sessions"] = r["n_sessions"] - (1 if k == "T5" else 0)
            put(self.out, self.p, "A", f"run_part_{k}", r)
        self.assertEqual(R.merge(self.p, "A", self.out, "run")["label"], "INVALID")

    def test_non_h3_label_is_unchanged(self):
        self.assertEqual(R.valid_label(R.data({})), "VALID (KHÁM PHÁ on DEV v2)")
        self.assertEqual(R.valid_label(R.data({"dataset": "dev_v2b"})), "VALID (KHÁM PHÁ on DEV v2b)")
        self.assertEqual(R.valid_label(R.data({"dataset": "h3"})), "VALID (CONFIRMATORY on H3 holdout)")


class Publish(unittest.TestCase):
    def test_publish_copies_a_finished_h3_result_only_for_a_ready_prereg(self):
        _dest, p = receipted(self)
        out, bench = tmp(self), tmp(self)
        res = {"meta": {"fingerprint": R.arm_fingerprint(p, "A"), "date": "2026-12-06"}, "label": "x"}
        put(out, p, "A", "run", res)
        with open(R.stem(out, p, "A", "run") + ".md", "w", encoding="utf-8") as fh:
            fh.write("md")
        with mock.patch.object(R, "BENCH", bench):
            dst = R.publish(p, "A", out, "run")
        self.assertTrue(os.path.exists(dst + ".json") and os.path.exists(dst + ".md"))
        self.assertTrue(os.path.basename(dst).startswith("2026-12-06_h3-runpath-test-A-run"))
        put(out, p, "A", "run", dict(res, meta={"fingerprint": "0" * 64, "date": "2026-12-06"}))
        with mock.patch.object(R, "BENCH", bench), self.assertRaises(SystemExit):
            R.publish(p, "A", out, "run")                                  # not this receipt's arm


class DecideO22(unittest.TestCase):
    def test_o22_is_reported_not_computable(self):
        self.assertEqual(HD.O22, "N/A (not computable, D-248)")
        self.assertIn("O22", HD.render({"kind": HD.KIND, "label": "x", "arm": "A", "control": "B", "decision": "INVALID",
                                        "validity": {"treatment": "INVALID", "control": "INVALID", "reasons": []},
                                        "o22": HD.O22, "readings": {}, "rule": "r", "bootstrap": {}}))


class Pins(unittest.TestCase):
    def test_evidence_py_is_pinned_for_h3_only(self):
        self.assertIn("sentinelai/evidence.py", R.H3_ONLY_FILES)
        self.assertIn("sentinelai/evidence.py", R.H3_CODE_FILES)
        self.assertNotIn("sentinelai/evidence.py", R.CODE_FILES)
        self.assertNotIn("sentinelai/power_v11.py", R.H3_CODE_FILES)       # sensitivity only, never decides (Q-D247-6)

    def test_prereg_states_power_v11_is_not_pinned(self):
        p = R.load(DRAFT)
        self.assertTrue(any("power_v11" in x and "not pinned" in x.lower() and "never decides" in x for x in p["reported_not_deciding"]))


class Cli(unittest.TestCase):
    def test_scope_cut_command_is_wired(self):
        _dest, p = receipted(self)
        path = os.path.join(tmp(self), "p.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh)
        with mock.patch.object(R, "h3_scope_write", return_value={"status": "KEEP", "per_kind": 8, "n_tasks": 40}) as w:
            with mock.patch("sys.stdout"):
                rc = R.main(["scope-cut", "--prereg", path, "--decision", "D-999", "--out", "OUTX"])
        self.assertEqual(rc, 0)
        self.assertEqual(w.call_args[0][1:3], ("OUTX", "D-999"))
        with mock.patch.object(R, "h3_scope_write") as w2, self.assertRaises(SystemExit):
            R.main(["scope-cut", "--prereg", path, "--out", "OUTX"])        # needs --decision
        w2.assert_not_called()


if __name__ == "__main__":
    unittest.main()
