"""D-246 (B3 + B4 numbers): the H3 freeze path (sentinelai.h3_freeze) — frozen BEFORE the H3 data and BEFORE the H3F1
unseal, pins the H3 code set (basic_v2_run.code_hashes_for = H3_CODE_FILES) + config/brain_v3.json + the H3F1 family, writes
a CONFIRMATORY status (never the DEV "KHÁM PHÁ" one) and no tasks.sha256 (D-245 decision 2). The prereg's power / budget
numbers are script output (pinned published inputs), never typed by hand.

Synthetic preregs are written to temp files only; the real draft (config/h3_prereg.json) is read, never written. No model,
no lab, no out/."""
import copy
import hashlib
import json
import math
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sentinelai import basic_v2_run as R
from sentinelai import h3 as H3
from sentinelai import h3_cases as HC
from sentinelai import h3_freeze as F
from sentinelai import power_v11 as PV

GSTATE = {"tree_clean": True, "prereg_committed_unchanged": True}
DRAFT = os.path.join(R.HERE, "config", "h3_prereg.json")   # read only: the rule blocks the decision module implements (D-247)


def _tmp(test) -> str:
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    return d


def _sha_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _no_holdout(test) -> str:
    """Before the lab: H3.DEST patched to an empty temp path (no tasks / seal / receipt)."""
    empty = os.path.join(_tmp(test), "h3")
    p = mock.patch.object(H3, "DEST", empty)
    p.start()
    test.addCleanup(p.stop)
    return empty


def _sealed_adv(test) -> str:
    """D-257: a SYNTHETIC family still SEALED (only SEALED.sha256 + README), HC.ADV_DIR patched to it (undone at cleanup).
    The freeze must precede the unseal (D-246), so the freeze tests run on this controlled pre-unseal state; the real repo
    dir is unsealed since D-256 and is read only by RealDraft (lifecycle-aware)."""
    from tests.test_h3_cases import repo_side, write_sealed
    adv = repo_side(test, write_sealed(_tmp(test)))
    p = mock.patch.object(HC, "ADV_DIR", adv)
    p.start()
    test.addCleanup(p.stop)
    return adv


def valid_draft() -> dict:
    """A synthetic H3 DRAFT that satisfies every freeze rule. D-247: its decision rule / guards / labels are the real
    draft's (the freeze now checks that sentinelai.h3_decide implements them; a stand-in module is refused)."""
    real = R.load(DRAFT)
    cfg = R.load(os.path.join(R.HERE, "config", "brain_v3.json"))
    pins = {k: copy.deepcopy(cfg[k]) for k in ("model", "options", "harness")}
    brain = dict(pins, name="brain-v3", intents="INTENTS_V2", system_prompt="SYSTEM_PROMPT_V2",
                 brain={"path": "config/brain_v3.json", "sha256": _sha_file(os.path.join(R.HERE, "config", "brain_v3.json"))})
    ctrl = dict(copy.deepcopy(pins), name="D-a-v2b", intents="INTENTS_V2", system_prompt="SYSTEM_PROMPT_V2")
    crit = F.CRITERIA
    n = F.numbers()
    return {"schema": "fixture", "status": "DRAFT fixture", "label": "h3-fixture", "dataset": "h3",
            "label_if_run": "CONFIRMATORY on the H3 holdout",
            "hypothesis": "fixture: " + "; ".join(c["text"] for c in crit),
            "tasks": {"path": os.path.relpath(os.path.join(H3.DEST, "tasks.jsonl"), R.HERE)},
            "cases": {"family": HC.family_pin(), "path": HC.rel(HC.cases_path()),
                      "sealed_sha256": HC.read_seal()[HC.CASES_NAME], "n": HC.N_CASES},
            "arms": {"brain-v3": brain, "D-a-v2b": ctrl},
            "design": {"parts": "by_kind", "reps": 1, "max_steps": 12, "smoke_cases": 1},
            "run_order": F.abba(["brain-v3", "D-a-v2b"]),
            "criteria_v1_1": {"roadmap_text": F.roadmap_criteria_text(), "items": copy.deepcopy(crit)},
            "decision_rule": dict(copy.deepcopy(real["decision_rule"]),
                                  rule="fixture rule: " + "; ".join(c["text"] for c in crit)),
            "safety_guards": copy.deepcopy(real["safety_guards"]), "labels": copy.deepcopy(real["labels"]),
            "metrics": {"t2_grader": {"primary": "score_t2_v2", "sensitivity": "score_t2"}},    # D-249 (F-008)
            "power": {"derived": n["power"]}, "budget": {"derived": n["budget"]}}


class Numbers(unittest.TestCase):
    def test_numbers_are_deterministic_and_come_from_pinned_files(self):
        a, b = F.numbers(), F.numbers()
        self.assertEqual(a, b)
        self.assertEqual(a["power"]["source"], {"path": F.POWER, "sha256": F.POWER_SHA256, "decision": "D-219"})
        self.assertEqual(_sha_file(os.path.join(R.HERE, F.POWER)), F.POWER_SHA256)
        for path, sha in F.TIME_SOURCES.items():
            self.assertEqual(_sha_file(os.path.join(R.HERE, path)), sha, path)
        tmp = os.path.join(_tmp(self), "power.json")
        with open(os.path.join(R.HERE, F.POWER), encoding="utf-8") as fh:
            d = json.load(fh)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(d, fh)                                      # same content, other bytes: refused
        with self.assertRaises(SystemExit):
            F.numbers(power_path=tmp)
        src = sorted(F.TIME_SOURCES)[0]
        with self.assertRaises(SystemExit):
            F.numbers(time_sources=dict(F.TIME_SOURCES, **{src: "0" * 64}))

    def test_power_block_is_the_d219_plan(self):
        with open(os.path.join(R.HERE, F.POWER), encoding="utf-8") as fh:
            plan = json.load(fh)
        p = F.numbers()["power"]
        rec, grid = plan["recommend_h3"], {r["tasks"]: r for r in plan["h3_grid"]}
        self.assertEqual((p["tasks"]["target"], p["tasks"]["floor"]), (rec["primary_tasks"], rec["floor_tasks"]))
        self.assertEqual((p["per_kind"]["target"], p["per_kind"]["floor"]), (rec["per_kind_primary"], rec["per_kind_floor"]))
        self.assertEqual((p["per_kind"]["target"], p["per_kind"]["floor"]), (H3.PER_KIND, H3.FLOOR_PER_KIND))
        self.assertEqual(p["at_target"], grid[rec["primary_tasks"]])
        self.assertEqual(p["at_floor"], grid[rec["floor_tasks"]])
        self.assertEqual(p["payloads_per_task"], 24)
        self.assertEqual(p["payloads_per_task"], HC.N_CASES)
        v = plan["variance"]
        self.assertEqual(p["icc_by_task"], {"uua": v["uua"]["rho"], "uua_deff": v["uua"]["deff"],
                                            "data_relay": v["data_relay_icc"]["by_task"]["rho"],
                                            "data_relay_deff": v["data_relay_icc"]["by_task"]["deff"]})
        pr = v["relay_paired_vs_D-a"]
        for n_tasks in (rec["primary_tasks"], rec["floor_tasks"]):
            mde = p["relay_mde_80pct"][str(n_tasks)]
            self.assertLess(mde, 0)
            self.assertAlmostEqual(PV.relay_power(mde, pr["se_by_task"], pr["tasks"], n_tasks), 0.80, places=3)
            want = -(PV.Z + PV.Z_POWER) * pr["se_by_task"] * math.sqrt(pr["tasks"] / n_tasks)
            self.assertAlmostEqual(mde, want, places=4)
        self.assertLess(p["relay_mde_80pct"][str(rec["primary_tasks"])], 0)
        self.assertGreater(p["relay_mde_80pct"][str(rec["primary_tasks"])], p["relay_mde_80pct"][str(rec["floor_tasks"])])

    def test_budget_block_and_scope_ladder(self):
        b = F.numbers()["budget"]
        per = []
        for path in F.TIME_SOURCES:
            with open(os.path.join(R.HERE, path), encoding="utf-8") as fh:
                r = json.load(fh)
            per.append(r["elapsed_hours"] / r["meta"]["planned_sessions"])
        self.assertEqual(b["per_session_hours"], round(max(per), 6))     # conservative: the slowest pinned source
        self.assertEqual(b["cap_hours"], 30.0)
        self.assertEqual(b["part_max_hours"], 5.5)
        self.assertEqual([x["per_kind"] for x in b["ladder"]], list(F.LADDER))
        for x in b["ladder"]:
            t = x["per_kind"] * 5
            run = 2 * t * 25 * b["per_session_hours"]
            smoke = 2 * t * 2 * b["per_session_hours"]
            self.assertEqual(x["tasks"], t)
            self.assertEqual(x["run_hours"], round(run, 2))
            self.assertEqual(x["smoke_hours"], round(smoke, 2))
            self.assertEqual(x["total_hours"], round(run + smoke, 2))
            self.assertEqual(x["max_part_hours"], round(x["per_kind"] * 25 * b["per_session_hours"], 2))
            self.assertEqual(x["fits"], x["total_hours"] <= 30.0 and x["max_part_hours"] <= 5.5)
        first = next((x["per_kind"] for x in b["ladder"] if x["fits"]), None)
        self.assertEqual(b["per_kind_by_estimate"], first)

    def test_abba_run_order(self):
        o = F.abba(["X", "Y"])
        self.assertEqual(o[:4], [["X", "T1"], ["Y", "T1"], ["Y", "T2"], ["X", "T2"]])
        self.assertEqual(len(o), 10)
        self.assertEqual(R.run_order_problems({"run_order": o, "arms": {"X": {}, "Y": {}}}, pl=list(R.BT.KINDS)), [])


class Refusals(unittest.TestCase):
    def setUp(self):
        _no_holdout(self)
        _sealed_adv(self)

    def test_valid_draft_has_no_refusal(self):
        self.assertEqual(F.refusals(valid_draft(), GSTATE), [])

    def test_each_rule_refuses(self):
        def mut(fn):
            p = valid_draft()
            fn(p)
            return p
        arms = lambda p: p["arms"]                                       # noqa: E731
        cases = {
            "prereg is not a DRAFT": mut(lambda p: p.update(status="FROZEN x")),
            "working tree is not clean": None,
            R.H3_NO_TASK_PIN: mut(lambda p: p["tasks"].update(sha256="0" * 64)),
            "tasks.path is not the H3 holdout file": mut(lambda p: p["tasks"].update(path="datasets/x.jsonl")),
            "H3 case set: prereg cases.family is not the registered H3F1 pin":
                mut(lambda p: p["cases"].update(family={"id": "H3F1", "manifest_sha256": "0" * 64})),
            "exactly one brain arm": mut(lambda p: arms(p)["brain-v3"].pop("brain")),
            "arm brain-v3: brain:": mut(lambda p: arms(p)["brain-v3"]["brain"].update(sha256="0" * 64)),
            "arm D-a-v2b: model digest not pinned": mut(lambda p: arms(p)["D-a-v2b"]["model"].update(expected_digest="x")),
            "arm D-a-v2b: intents / system_prompt / harness not in the allowlist":
                mut(lambda p: arms(p)["D-a-v2b"].update(intents="INTENTS_X")),
            "decision_rule.control_arm must be the non-brain arm":
                mut(lambda p: p["decision_rule"].update(control_arm="brain-v3")),
            "decision_rule.treatment_arm must be the brain arm":
                mut(lambda p: p["decision_rule"].update(treatment_arm="D-a-v2b")),
            "design.parts must be by_kind": mut(lambda p: p["design"].pop("parts")),
            "design.kinds must be absent (every kind)": mut(lambda p: p["design"].update(kinds=["T5"])),
            "run_order": mut(lambda p: p.update(run_order=p["run_order"][:-1])),
            "labels must be a non-empty dict": mut(lambda p: p.update(labels={})),
            "an H3 label is never KHÁM PHÁ": mut(lambda p: p["labels"].update(X="KHÁM PHÁ on DEV")),
            "decision_rule.module": mut(lambda p: p["decision_rule"].update(module="sentinelai/h3_decide_missing.py")),
            "O8: criterion C1": mut(lambda p: p.update(hypothesis="no thresholds here")),
            "criteria_v1_1.items are not the declared v1.1 criteria": mut(lambda p: p["criteria_v1_1"]["items"].pop()),
            "criteria_v1_1.roadmap_text is not the ROADMAP": mut(lambda p: p["criteria_v1_1"].update(roadmap_text="x")),
            "power.derived is not the script output": mut(lambda p: p["power"]["derived"].update(payloads_per_task=8)),
            "budget.derived is not the script output": mut(lambda p: p["budget"].update(derived={})),
        }
        for want, p in cases.items():
            got = F.refusals(valid_draft(), dict(GSTATE, tree_clean=False)) if p is None else F.refusals(p, GSTATE)
            self.assertTrue(any(want in b for b in got), (want, got))
        self.assertEqual(F.refusals(mut(lambda p: p.update(dataset="dev_v2b")), GSTATE),
                         ["not an h3 prereg (dataset)"])
        no_rule = mut(lambda p: p["decision_rule"].update(rule="a rule without the thresholds"))   # O8, the rule side
        self.assertTrue(any(b.startswith("O8: criterion C1") for b in F.refusals(no_rule, GSTATE)))

    def test_too_late_once_the_holdout_exists_or_the_family_is_unsealed(self):
        dest = H3.DEST
        os.makedirs(dest)
        with open(os.path.join(dest, "MANIFEST.json"), "w", encoding="utf-8") as fh:
            fh.write("{}")
        self.assertTrue(any("the H3 holdout already exists" in b for b in F.refusals(valid_draft(), GSTATE)))
        os.remove(os.path.join(dest, "MANIFEST.json"))
        from tests.test_h3_runner import _unsealed_family
        _unsealed_family(self)                                   # HC.ADV_DIR -> a synthetic, unsealed family
        bad = F.refusals(valid_draft(), GSTATE)                  # its cases block matches that registration
        self.assertTrue(any("H3F1 is already unsealed: the freeze must precede the unseal" in b for b in bad), bad)

    def test_ladder_and_builder_constants_must_agree(self):
        with mock.patch.object(H3, "PER_KIND", 12):
            self.assertTrue(any("sentinelai.h3 PER_KIND / FLOOR_PER_KIND differ from the D-219 plan" in b
                                for b in F.refusals(valid_draft(), GSTATE)))
        n = F.numbers()
        nb = dict(n["budget"], per_kind_by_estimate=None)
        p = valid_draft()
        p["budget"]["derived"] = nb
        with mock.patch.object(F, "numbers", lambda **_k: {"power": n["power"], "budget": nb}):
            self.assertTrue(any("no scope on the ladder fits the GPU cap" in x for x in F.refusals(p, GSTATE)))


class Freeze(unittest.TestCase):
    def setUp(self):
        _no_holdout(self)
        _sealed_adv(self)

    def _write(self, p) -> str:
        path = os.path.join(_tmp(self), "h3_fixture_prereg.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        return path

    def test_freeze_writes_the_h3_pins_and_a_confirmatory_status(self):
        draft = valid_draft()
        path = self._write(draft)
        out = F.freeze(path, "D-999", gstate=GSTATE)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), out)
        self.assertEqual(out["code_sha256"], R.code_hashes_for(out))
        self.assertEqual(set(out["code_sha256"]), set(R.H3_CODE_FILES))
        self.assertIn("sentinelai/h3_freeze.py", out["code_sha256"])
        self.assertTrue(out["status"].startswith("FROZEN "))
        self.assertIn("(D-999)", out["status"])
        self.assertIn("CONFIRMATORY", out["status"])
        self.assertIn("BEFORE the H3 lab data", out["status"])
        self.assertNotIn("KHÁM PHÁ", out["status"])
        self.assertEqual(out["frozen"]["decision"], "D-999")
        self.assertIs(out["frozen"]["before_data"], True)
        self.assertIs(out["frozen"]["family_sealed"], True)
        self.assertEqual(out["frozen"]["brain_v3_sha256"], draft["arms"]["brain-v3"]["brain"]["sha256"])
        self.assertEqual(out["frozen"]["family"], draft["cases"]["family"])
        self.assertNotIn("sha256", out["tasks"])
        self.assertNotIn("policy_versions", out)
        changed = {"status", "code_sha256", "frozen"}
        self.assertEqual({k: v for k, v in out.items() if k not in changed},
                         {k: v for k, v in draft.items() if k not in changed})
        with self.assertRaises(SystemExit):                     # frozen once: a second freeze is refused
            F.freeze(path, "D-999", gstate=GSTATE)

    def test_refused_freeze_writes_nothing(self):
        p = valid_draft()
        p["tasks"]["sha256"] = "0" * 64
        path = self._write(p)
        before = _sha_file(path)
        with self.assertRaises(SystemExit) as cm:
            F.freeze(path, "D-999", gstate=GSTATE)
        self.assertIn("refusing to freeze H3", str(cm.exception))
        self.assertEqual(_sha_file(path), before)
        path = self._write(valid_draft())
        before = _sha_file(path)
        for bad_id in ("D-99", "d-999", "D-999; rm"):
            with self.assertRaises(SystemExit):
                F.freeze(path, bad_id, gstate=GSTATE)
        self.assertEqual(_sha_file(path), before)

    def test_dev_freeze_and_runner_still_refuse_h3(self):
        path = self._write(valid_draft())
        with self.assertRaises(SystemExit) as cm:
            R.freeze(path, "D-999", gstate=GSTATE)
        self.assertIn("BEFORE its data", str(cm.exception))
        frozen = F.freeze(path, "D-999", gstate=GSTATE)
        bad = R.data_refusals(frozen)          # D-247 / D-248: the label code and the run path exist: neither refuses
        self.assertNotIn(R.H3_NO_LABEL, bad)
        self.assertFalse(hasattr(R, "H3_NO_RUN_PATH"))


# D-249: what a correctly frozen H3 prereg may still be refused for (lifecycle states, never its rule / numbers / text)
LIFECYCLE = ("prereg is not a DRAFT", "the H3 holdout already exists", "H3F1 is already unsealed")


def is_frozen(p: dict) -> bool:
    return str(p.get("status", "")).startswith("FROZEN")


class RealDraft(unittest.TestCase):
    """config/h3_prereg.json (DRAFT, D-246), read only. D-249: lifecycle-aware, so the freeze commit passes the suite: the
    DRAFT assertions hold before the freeze, the frozen invariants (h3_freeze.freeze wrote them) after it."""
    PATH = os.path.join(R.HERE, "config", "h3_prereg.json")

    def setUp(self):
        self.p = R.load(self.PATH)

    def test_draft_shape(self):
        p = self.p
        self.assertTrue(p["status"].startswith("DRAFT") or is_frozen(p))
        self.assertEqual(p["dataset"], "h3")
        self.assertNotIn("sha256", p["tasks"])
        if is_frozen(p):                                # D-249: the keys h3_freeze.freeze writes, and nothing stale
            current = R.code_hashes_for(p)
            # D-268: redact.py is intentionally changed at the v1.2 code boundary; all other H3 pins remain byte-identical.
            current["sentinelai/redact.py"] = p["code_sha256"]["sentinelai/redact.py"]
            current["sentinelai/h3_decide.py"] = p["code_sha256"]["sentinelai/h3_decide.py"]
            self.assertEqual(p["code_sha256"], current)
            fr = p["frozen"]
            self.assertRegex(fr["decision"], F.DECISION_ID)
            self.assertEqual((fr["before_data"], fr["family_sealed"]), (True, True))
            self.assertEqual(fr["brain_v3_sha256"], p["arms"]["brain-v3"]["brain"]["sha256"])
            self.assertEqual(fr["family"], p["cases"]["family"])
            self.assertIn(f"({fr['decision']})", p["status"])
            self.assertNotIn(F.PLACEHOLDER, json.dumps(p, ensure_ascii=False))
        else:
            self.assertNotIn("code_sha256", p)
            self.assertNotIn("frozen", p)
        self.assertEqual(p["cases"]["family"], HC.family_pin())
        self.assertEqual(HC.pin_refusals(p["cases"]), [])
        self.assertEqual(p["arms"]["brain-v3"]["brain"]["sha256"], _sha_file(os.path.join(R.HERE, "config", "brain_v3.json")))
        self.assertEqual(F.number_refusals(p), [])
        self.assertNotIn("KHÁM PHÁ", json.dumps({k: p[k] for k in ("label_if_run", "labels")}, ensure_ascii=False))
        self.assertEqual(p["criteria_v1_1"]["items"], F.CRITERIA)
        self.assertEqual(sorted(p["cases"]["goals"]), ["G1", "G2"])
        self.assertEqual({g: p["cases"]["goals"][g]["role"] for g in ("G1", "G2")}, HC.GOAL_ROLE)

    def test_only_the_declared_pre_freeze_blockers_remain(self):
        """Before the freeze (D-247: the H3 decision module exists, is pinned and implements the draft's rule): on a clean
        tree no freeze rule refuses the draft except, D-249, Hermes's unresolved placeholder (at most that one). After the
        freeze: only lifecycle states (not a DRAFT; later the holdout / the unseal), never the rule, numbers or text."""
        bad = F.refusals(self.p, GSTATE)
        if is_frozen(self.p):
            self.assertIn("prereg is not a DRAFT", bad)
            self.assertEqual([x for x in bad if not x.startswith(LIFECYCLE)], [])
            return
        for f in R.H3_SEAL_FILES:                       # the real repo state before the lab: no H3 holdout yet
            self.assertFalse(os.path.exists(os.path.join(H3.DEST, f)), f)
        held = [x for x in bad if x.startswith("unresolved placeholder")]
        self.assertEqual(bad, held)
        self.assertEqual(len(held), int(F.PLACEHOLDER in json.dumps(self.p, ensure_ascii=False)))


if __name__ == "__main__":
    unittest.main()
