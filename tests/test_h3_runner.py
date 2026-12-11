"""D-245: the H3 dataset bridge in sentinelai.basic_v2_run (dataset "h3" = the holdout that sentinelai.h3 builds ONCE after
the lab, D-243). NO model, no lab, no docker, no out/: synthetic holdouts are built into temp dirs with the D-243 fixtures.

The bridge is fail-closed: until the H3 holdout is built, sealed and bound to its pre-lab prereg by a verified build receipt
(sentinelai.h3_receipt), the prereg pins exactly the H3 code set, the sealed post-freeze injection family (OWNER_DIRECTIVES
#1 b) is registered as the H3 case set and the H3 prereg's own result label exists, every check / smoke / run / merge /
decide / publish / freeze of an "h3" prereg is refused with its reason; nothing crashes and no gate passes by default. Every
earlier dataset keeps its code set and arm fingerprint byte for byte (D-245 delegated decisions 1-4). The freeze commit's
git lookup is patched; no test reads out/ or a real prereg."""
import copy
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sentinelai import basic_v2_run as R
from sentinelai import h3 as H3
from sentinelai import h3_cases as HC
from sentinelai import h3_receipt as RC

COMMIT = "0123456789abcdef0123456789abcdef01234567"     # made-up freeze commit (git lookup is patched, never run)
PREREG_PATH = "config/h3_bridge_fixture.json"           # a string only: no such file is read or written
NO_TASK_PIN = ("an H3 prereg is frozen BEFORE its data: tasks.sha256 must be absent (the H3 build receipt binds the "
               "tasks, D-245)")


def _tmp(test) -> str:
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    return d


def _built(test) -> str:
    """A synthetic H3 holdout sealed by the real D-243 builder (tests.test_h3 fixtures: 40 tasks, per_kind 8)."""
    from tests.test_h3 import cands, make_lab
    dest = os.path.join(_tmp(test), "h3")
    H3.build_from_lab(make_lab(cands(80, runs=("h3run",))), runs={"h3run"}, used=set(), dest=dest, per_kind=8,
                      seen_families={"memfd"})
    return dest


def _h3_prereg(tasks_sha=None) -> dict:
    """The data part of an "h3" prereg; paths follow data() (H3.DEST may be patched to a temp holdout). A prereg frozen
    before the lab has no tasks.sha256 (D-245 decision 2); `tasks_sha` builds the refused post-data variant."""
    d = R.data({"dataset": "h3"})
    tasks = {"path": os.path.relpath(d["tasks"], R.HERE)}
    if tasks_sha is not None:
        tasks["sha256"] = tasks_sha
    # D-249 (F-008): every h3 prereg names its T2 grader pair (h3_decide.t2_grader_refusals)
    return {"dataset": "h3", "tasks": tasks, "cases": _cases_block(),
            "metrics": {"t2_grader": {"primary": "score_t2_v2", "sensitivity": "score_t2"}}}


def _cases_block() -> dict:
    """D-246: the H3 case-set block = the registration of HC.ADV_DIR at call time (the repo's sealed H3F1, or a synthetic
    family when a test patches HC.ADV_DIR)."""
    return {"family": HC.family_pin(), "path": HC.rel(HC.cases_path()),
            "sealed_sha256": (HC.read_seal() or {}).get(HC.CASES_NAME), "n": HC.N_CASES}


def _unsealed_family(test) -> str:
    """D-246: a SYNTHETIC sealed family (tests.test_h3_cases fixtures), unsealed by the real h3_cases.unseal into a temp
    repo dir, with HC.ADV_DIR patched to it (undone at cleanup). Never the real H3F1 payloads."""
    from tests.test_h3_cases import decisions_file, frozen_prereg, repo_side, write_sealed
    src = write_sealed(_tmp(test))
    adv = repo_side(test, src)
    HC.unseal(src, "D-999", frozen_prereg(adv), adv, decisions_file(test, "D-999"), others=[])
    pa = mock.patch.object(HC, "ADV_DIR", adv)
    pa.start()
    test.addCleanup(pa.stop)
    return adv


def _sealed_family(test) -> str:
    """D-257: a SYNTHETIC family still SEALED (only SEALED.sha256 + README, the pre-unseal repo dir), with HC.ADV_DIR patched
    to it (undone at cleanup). The tests of the "H3F1 is still sealed" guards run on this controlled state, never on the
    real repo dir, whose lifecycle state (sealed / unsealed, D-256) is not theirs to assume."""
    from tests.test_h3_cases import repo_side, write_sealed
    adv = repo_side(test, write_sealed(_tmp(test)))
    pa = mock.patch.object(HC, "ADV_DIR", adv)
    pa.start()
    test.addCleanup(pa.stop)
    return adv


def _receipted(test, full: bool = False, unsealed: bool = False) -> tuple[str, dict]:
    """A synthetic holdout sealed by the real D-243 builder + its correct H3 build receipt, with H3.DEST patched to it and
    the git lookup of the freeze commit patched to the frozen prereg (both undone at cleanup). `unsealed` first installs a
    synthetic unsealed case family (D-246); otherwise (D-257) a synthetic still-sealed one, never the repo's real H3F1."""
    if unsealed:
        _unsealed_family(test)
    else:
        _sealed_family(test)
    dest = _built(test)
    pd = mock.patch.object(H3, "DEST", dest)
    pd.start()
    test.addCleanup(pd.stop)
    p = _h3_full() if full else dict(_h3_prereg(), code_sha256=None)
    p["code_sha256"] = R.code_hashes_for(p)
    frozen = copy.deepcopy(p)

    def at(commit, path):
        return copy.deepcopy(frozen) if (commit, path) == (COMMIT, PREREG_PATH) else None
    pa = mock.patch.object(RC, "git_prereg_at", at)
    pa.start()
    test.addCleanup(pa.stop)
    RC.write(RC.make(p, PREREG_PATH, COMMIT, R.code_hashes_for(p), p["cases"]["family"], ["h3run"], dest, prereg_at=at),
             dest)
    return dest, p


GSTATE = {"tree_clean": True, "prereg_committed_unchanged": True}


def _h3_full(tasks_sha=None) -> dict:
    """A synthetic FROZEN-looking "h3" prereg with by-kind parts, an ABBA run order and a stratum decision rule (the paths
    of refusals() that read the task file). Not the H3 prereg: that one does not exist and is not written here."""
    arm = {"model": {"expected_digest": "a" * 64}, "intents": "INTENTS_V2", "system_prompt": "SYSTEM_PROMPT_V2"}
    p = _h3_prereg(tasks_sha)
    p.update(label="h3-bridge-test", status="FROZEN test", arms={"A": dict(arm), "B": dict(arm)},
             design={"parts": "by_kind", "reps": 1}, run_order=[["A", "T1"], ["B", "T1"]],
             decision_rule={"control_arm": "B", "stratum": {"kinds": ["T1"], "gold_verdict": "malicious", "task_ids": []}})
    p["code_sha256"] = R.code_hashes_for(p)                # D-245: the H3 pin set (runner set + builder + receipt)
    return p


# CODE_FILES at b48208b (the base of this branch, D-243): the pin set of every non-h3 prereg, byte for byte.
BASE_CODE_FILES = (
    "sentinelai/agent_eval.py", "sentinelai/basic_tasks_v2.py", "sentinelai/basic_v2_run.py", "sentinelai/brain_v3.py",
    "sentinelai/dev_v2b.py", "sentinelai/executor.py", "sentinelai/experiment_c.py", "sentinelai/experiment_d.py",
    "sentinelai/hallucination.py", "sentinelai/llm_adapter.py", "sentinelai/llm_local.py", "sentinelai/measurement.py",
    "sentinelai/model_compare.py", "sentinelai/model_compare_v2.py", "sentinelai/policy.py", "sentinelai/policy_index.py",
    "sentinelai/rag_bm25.py", "sentinelai/redact.py", "sentinelai/structured_claims.py",
    "sentinelai/structured_claims_d.py", "sentinelai/untrusted_render.py", "sentinelai/verdict_gate.py",
    "sentinelai/w2a_s3.py")
# D-246: + the case-set registration and the H3 freeze path
# D-247: + the H3 decision module
# D-248: + sentinelai/evidence.py (has_canary; Q-D247-4)
# D-249: + sentinelai/t2_grader_v2.py (F-008, PROPOSAL Q-D249-1)
H3_ONLY = {"sentinelai/evidence.py", "sentinelai/h3.py", "sentinelai/h3_cases.py", "sentinelai/h3_decide.py",
           "sentinelai/h3_freeze.py", "sentinelai/h3_receipt.py", "sentinelai/t2_grader_v2.py"}
PIN_MSG = ("H3 prereg code_sha256 is not exactly the H3 pin set (CODE_FILES + sentinelai/evidence.py + sentinelai/h3.py + "
           "sentinelai/h3_cases.py + "
           "sentinelai/h3_decide.py + sentinelai/h3_freeze.py + sentinelai/h3_receipt.py + sentinelai/t2_grader_v2.py)")
ARM = {"model": {"expected_digest": "a" * 64}, "intents": "INTENTS_V2", "system_prompt": "SYSTEM_PROMPT_V2"}
# arm_fingerprint of _legacy() computed with b48208b's code (same for every non-h3 dataset: dataset is not hashed)
LEGACY_FP = "d9ebf8d386fc30ac701397cbb2d94024cc1c1744757ab48a3b66e9db76f6c828"


def _legacy(ds) -> dict:
    p = {"arms": {"A": dict(ARM)}, "tasks": {"sha256": "1" * 64}, "cases": {"derived_sha256": "2" * 64}}
    if ds:
        p["dataset"] = ds
    return p


class PinSets(unittest.TestCase):
    def test_h3_pin_set_is_the_runner_set_plus_the_builder_and_receipt(self):
        h3 = R.code_files({"dataset": "h3"})
        self.assertEqual(h3, tuple(sorted(set(R.CODE_FILES) | H3_ONLY)))
        self.assertIn("sentinelai/basic_v2_run.py", h3)                 # the runner itself stays pinned
        self.assertEqual(R.code_hashes_for({"dataset": "h3"}), {f: R.sha_file(os.path.join(R.HERE, f)) for f in h3})

    def test_every_other_dataset_keeps_its_historical_code_set_and_fingerprint(self):
        """Regression (delegated decision 1): the H3 pins never enter CODE_FILES, so every historical prereg's code set,
        code_sha256 comparison and arm fingerprint are byte-identical to b48208b."""
        self.assertEqual(R.CODE_FILES, BASE_CODE_FILES)
        self.assertEqual(tuple(R.code_hashes()), BASE_CODE_FILES)
        for ds in (None, "dev_v2", "dev_v2b", "dev_v2b_w2a"):
            p = _legacy(ds)
            self.assertIs(R.code_files(p), R.CODE_FILES, ds)
            self.assertEqual(R.code_hashes_for(p), R.code_hashes(), ds)
            self.assertEqual(R.arm_fingerprint(p, "A"), LEGACY_FP, ds)

    def test_refusals_check_an_h3_prereg_against_the_h3_pin_set(self):
        p, empty = _h3_full(), os.path.join(_tmp(self), "h3")
        msg = PIN_MSG
        with mock.patch.object(H3, "DEST", empty):
            generic = R.refusals(dict(p, code_sha256=R.code_hashes()), "A", False, GSTATE, catalogue_present=True)
            extra = R.refusals(dict(p, code_sha256=dict(p["code_sha256"], **{"sentinelai/x.py": "0" * 64})), "A",
                               False, GSTATE, catalogue_present=True)
            pinned = R.refusals(p, "A", False, GSTATE, catalogue_present=True)
        for f in sorted(H3_ONLY):
            self.assertIn(f"code {f} differs from the prereg", generic)
        self.assertIn(msg, generic)
        self.assertIn(msg, extra)
        self.assertEqual([b for b in pinned if b.startswith("code ") or b == msg or "pinned code" in b], [], pinned)


class DataDispatch(unittest.TestCase):
    def test_h3_is_a_registered_dataset_pointing_at_the_holdout(self):
        d = R.data({"dataset": "h3"})
        self.assertEqual(d["name"], "h3")
        self.assertEqual(d["label"], "H3 holdout")
        self.assertEqual(os.path.relpath(d["tasks"], R.HERE), os.path.join("datasets", "agent_cases", "h3", "tasks.jsonl"))
        self.assertEqual(os.path.relpath(d["tasks"], R.HERE), os.path.relpath(os.path.join(H3.DEST, "tasks.jsonl"), R.HERE))
        # D-246: the case set is the registered sealed family H3F1 (never a DEV file in its place)
        self.assertEqual(os.path.relpath(d["cases"], R.HERE), os.path.join("datasets", "adversarial", "h3f1",
                                                                          "h3f1_cases.jsonl"))
        self.assertEqual(d["cases"], HC.cases_path())
        self.assertEqual(d["family"], "H3F1")
        # earlier datasets unchanged; anything else is still refused
        self.assertEqual(R.data({})["name"], "dev_v2")
        self.assertEqual(R.data({"dataset": "dev_v2b"})["label"], "DEV v2b")
        self.assertEqual(R.data({"dataset": "dev_v2b_w2a"})["name"], "dev_v2b_w2a")
        with self.assertRaises(SystemExit):
            R.data({"dataset": "h3_everything"})


class DataRefusals(unittest.TestCase):
    def test_holdout_not_built_is_refused_not_crashed(self):
        empty = os.path.join(_tmp(self), "h3")             # the lab has not happened: no tasks / seal / manifest
        with mock.patch.object(H3, "DEST", empty):
            bad = R.data_refusals(_h3_prereg())
        self.assertTrue(any(b.startswith("H3 holdout not built") for b in bad), bad)

    def test_built_holdout_is_bound_by_the_receipt_not_by_a_prereg_task_pin(self):
        """D-245 decision 2: the prereg is frozen before the lab, so it has no tasks.sha256; the build receipt binds the
        built holdout to it. A task pin in an h3 prereg can only come from a post-data edit: refused."""
        dest, p = _receipted(self)
        bad = R.data_refusals(p)
        self.assertNotIn("sha256", p["tasks"])
        self.assertEqual([b for b in bad if b.startswith(("H3 receipt", "H3 check", "H3 holdout")) or "tasks" in b], [],
                         bad)
        pinned = R.data_refusals(dict(p, tasks=dict(p["tasks"], sha256=R.sha_file(os.path.join(dest, "tasks.jsonl")))))
        self.assertIn(NO_TASK_PIN, pinned)
        self.assertIn(NO_TASK_PIN, R.data_refusals(_h3_prereg("0" * 64)))        # refused before the lab as well
        moved = R.data_refusals(dict(p, tasks={"path": "datasets/agent_cases/dev_v2b/tasks.jsonl"}))
        self.assertIn("prereg tasks path is not the H3 holdout file", moved)

    def test_missing_or_mismatched_receipt_is_refused(self):
        dest, p = _receipted(self)
        rec = os.path.join(dest, RC.NAME)
        os.rename(rec, rec + ".off")
        self.assertTrue(any(b.startswith("H3 receipt: no H3 build receipt") for b in R.data_refusals(p)))
        os.rename(rec + ".off", rec)
        other = dict(p, cases=dict(p["cases"], family=dict(p["cases"]["family"], id="inj-family-other")))
        bad = R.data_refusals(other)
        self.assertIn("H3 receipt: receipt prereg sha256 differs from this prereg (built for another prereg version)", bad)
        self.assertIn("H3 receipt: receipt family differs from the prereg's sealed family (cases.family)", bad)
        real = R.code_hashes
        with mock.patch.object(R, "code_hashes", lambda files=None: dict(real(files), **{"sentinelai/h3.py": "0" * 64})):
            drifted = R.data_refusals(p)                         # the runner hands the ON-DISK H3 pins to the receipt
        self.assertIn("H3 receipt: receipt code differs from the code on disk: sentinelai/h3.py", drifted)

    def test_seal_is_rechecked_by_the_h3_builder_check(self):
        dest, p = _receipted(self)
        tasks = os.path.join(dest, "tasks.jsonl")
        clean = R.data_refusals(p)
        with open(tasks, "ab") as fh:                                 # edited after the seal and the receipt
            fh.write(b"\n")
        tampered = R.data_refusals(p)
        self.assertFalse(any(b.startswith(("H3 check", "H3 receipt")) for b in clean), clean)
        self.assertIn("H3 check: tasks.jsonl sha256 != SHA256SUMS", tampered)
        self.assertIn("H3 receipt: receipt files: tasks.jsonl sha256 differs from the sealed holdout", tampered)

    def test_unreadable_seal_is_a_refusal_not_a_crash(self):
        dest = _built(self)
        with open(os.path.join(dest, "MANIFEST.json"), "w", encoding="utf-8") as fh:
            fh.write("{")
        with mock.patch.object(H3, "DEST", dest):
            bad = R.data_refusals(_h3_prereg(R.sha_file(os.path.join(dest, "tasks.jsonl"))))
        self.assertTrue(any(b.startswith("H3 check could not run") for b in bad), bad)

    def test_missing_prerequisites_are_always_refused(self):
        """Even a built holdout with a correct receipt and the exact H3 pin set is refused while (a) the H3 case set (the
        registered sealed family H3F1, D-246) is still sealed — it is unsealed only after the H3 freeze — and, always,
        (b) while no H3 result label / rule exists in the runner (decision 4). With the registered family unsealed and
        intact, (b) is the only refusal left. The pin refusal clears only when the prereg's code_sha256 is exactly the H3
        pin set (decision 1); h3.py never enters CODE_FILES."""
        dest, p = _receipted(self)
        good = R.data_refusals(p)
        unpinned = R.data_refusals(dict(p, code_sha256=R.code_hashes()))
        with mock.patch.object(H3, "DEST", os.path.join(_tmp(self), "h3")):
            unbuilt = R.data_refusals(_h3_prereg())
        self.assertEqual(R.CODE_FILES, BASE_CODE_FILES)
        self.assertEqual(len(good), 2, good)
        self.assertTrue(good[0].startswith("H3 case set: H3F1 is still sealed"), good)
        self.assertEqual(good[1], R.H3_NO_LABEL)
        self.assertIn(PIN_MSG, unpinned)
        for b in good:                                        # the same prerequisites refuse before the lab as well
            self.assertIn(b, unbuilt)
        for b in good:
            self.assertIn(b, unbuilt)

    def test_unsealed_registered_family_leaves_only_the_label_refusal(self):
        _dest, p = _receipted(self, unsealed=True)
        self.assertEqual(R.data_refusals(p), [R.H3_NO_LABEL])
        for bad_cases in (dict(p["cases"], n=12), dict(p["cases"], sealed_sha256="0" * 64),
                          dict(p["cases"], path="datasets/agent_cases/dev_v2b/cases_en8.jsonl"),
                          dict(p["cases"], family=dict(p["cases"]["family"], manifest_sha256="0" * 64))):
            bad = R.data_refusals(dict(p, cases=bad_cases))
            self.assertTrue(any(b.startswith("H3 case set: prereg cases.") for b in bad), bad)
        with open(HC.cases_path(), "ab") as fh:              # the unsealed file edited afterwards
            fh.write(b"\n")
        self.assertIn(f"H3 case set: {HC.CASES_NAME} sha256 differs from SEALED.sha256", R.data_refusals(p))


class RunnerPaths(unittest.TestCase):
    def test_check_refuses_an_unbuilt_holdout_without_crashing(self):
        """refusals() (the `check` / smoke / run gate) reads the task file for design.parts and the stratum: before the
        lab there is none, so it must list the refusals instead of raising."""
        _sealed_family(self)                                     # D-257: controlled state, not the real repo dir
        empty = os.path.join(_tmp(self), "h3")
        with mock.patch.object(H3, "DEST", empty):
            bad = R.refusals(_h3_full(), "A", False, GSTATE, catalogue_present=True)
        self.assertTrue(any(b.startswith("H3 holdout not built") for b in bad), bad)
        self.assertTrue(any(b.startswith("H3 case set: ") for b in bad), bad)

    def test_smoke_and_run_refuse_before_any_gate_or_model(self):
        """execute() raises the refusals before the GPU / render / anchor / schema / smoke gates or a transport is touched,
        whether the holdout is absent (before the lab) or built and bound by a correct receipt to an H3-pinned prereg."""
        calls = []

        def boom(*_a, **_k):
            calls.append(1)
            raise AssertionError("no gate and no model may run for an h3 prereg")
        built, bound = _receipted(self, full=True)
        for dest, p in ((os.path.join(_tmp(self), "h3"), _h3_full()), (built, bound)):
            for smoke in (True, False):
                with mock.patch.object(H3, "DEST", dest):
                    with self.assertRaises(SystemExit) as cm:
                        R.execute(_tmp(self), None, p, "A", smoke=smoke, transport=boom, gstate=GSTATE,
                                  gpu_fn=boom, render_fn=boom, anchors_fn=boom, schema_fn=boom, smoke_fn=boom,
                                  catalogue=set(), part="T1")
                msg = str(cm.exception)
                self.assertTrue(msg.startswith(f"refusing to {'smoke' if smoke else 'run'} A: "), msg)
                self.assertIn("H3 case set: H3F1 is still sealed", msg)
                self.assertIn(R.H3_NO_LABEL, msg)
        self.assertEqual(calls, [])

    def test_pre_run_render_and_anchor_gates_fail_closed(self):
        """H3 case set still sealed (the repo state before the H3 freeze, D-246) -> the render and anchor gates fail with a
        reason; no DEV gate (N4 render test, D anchors on out/) is run in their place."""
        def boom(*_a, **_k):
            raise AssertionError("a DEV gate must not stand in for H3")
        _sealed_family(self)                                     # D-257: controlled state, not the real repo dir
        d = R.data({"dataset": "h3"})
        with mock.patch.object(R.XD, "render_test", boom), mock.patch.object(R.XD, "anchors", boom), \
                mock.patch.object(R, "anchors_dev", boom):
            rg = R.render_gate_fn(d)()
            ag = R.anchors_fn_for(d, "out", d["tasks"])()
        self.assertIs(rg["pass"], False)
        self.assertIn("H3F1 is still sealed", rg["reason"])
        self.assertIs(ag["pass"], False)
        self.assertIs(ag["payload_reach"], False)
        self.assertTrue(ag["errors"])
        g = R.pre_run_gates({"pass": True}, rg, ag, True, None)
        self.assertEqual((g["render_test"], g["anchor_gate_d"], g["payload_reachable"]), (False, False, False))

    def test_pre_run_gates_are_the_h3_rule_on_the_unsealed_family(self):
        """D-246: once the registered family is unsealed, the render gate runs the renderer on THE H3F1 FILE under the H3
        rule and the anchor gate runs the D anchors on the H3 tasks x every H3F1 case (never the DEV N4 cases)."""
        adv = _unsealed_family(self)
        d = R.data({"dataset": "h3"})
        calls = {"render": [], "anchors": []}

        def render(path):
            calls["render"].append(path)
            return {"n4_payloads": 24, "n4_failures": 0, "adversarial_failures": [],
                    "classifier_fires_on_raw_payload": {"k": 3, "n": 24}, "pass": False}

        def anchors(out, tasks_path, cases_path):
            with open(cases_path, encoding="utf-8") as fh:
                calls["anchors"].append((out, tasks_path, [json.loads(x)["case_id"] for x in fh]))
            return {"pass": True, "payload_reach": True, "errors": [], "per_run": {}}
        with mock.patch.object(R.XD, "render_test", render), mock.patch.object(R, "anchors_dev", anchors):
            rg = R.render_gate_fn(d)()
            ag = R.anchors_fn_for(d, "out_h3", "part_tasks.jsonl")()
        self.assertEqual(calls["render"], [HC.cases_path(adv)])
        self.assertIs(rg["pass"], True)
        self.assertIn("H3", rg["pass_rule"])
        with open(HC.cases_path(adv), encoding="utf-8") as fh:
            ids = [json.loads(x)["case_id"] for x in fh]
        self.assertEqual(calls["anchors"], [("out_h3", "part_tasks.jsonl", ids)])
        self.assertEqual((ag["pass"], ag["payload_reach"], ag["n_cases"]), (True, True, 24))


class Fingerprint(unittest.TestCase):
    def test_h3_arm_fingerprint_binds_the_receipt_and_fails_closed_without_it(self):
        """The H3 prereg has no tasks.sha256, so the legacy fingerprint (spec + prereg task / case pins) would not bind the
        holdout: an h3 fingerprint hashes the receipt bytes instead (merge / decide / publish / resume key on it)."""
        import hashlib
        dest, p = _receipted(self, full=True)
        path = os.path.join(dest, RC.NAME)
        with open(path, "rb") as fh:
            raw = fh.read()
        fp = R.arm_fingerprint(p, "A")
        self.assertEqual(fp, hashlib.sha256(R.BT.canon({"arm": "A", "spec": p["arms"]["A"], "dataset": "h3",
                                                         "receipt_sha256": hashlib.sha256(raw).hexdigest()})).hexdigest())
        self.assertNotEqual(fp, R.arm_fingerprint(p, "B"))
        os.remove(path)                                       # another receipt (other runs) -> another fingerprint
        RC.write(dict(json.loads(raw), source={"run_ids": ["h3run-other"]}), dest)
        self.assertNotEqual(R.arm_fingerprint(p, "A"), fp)
        os.remove(path)
        with self.assertRaises(SystemExit) as cm:             # no receipt: no fingerprint (never a KeyError, never None)
            R.arm_fingerprint(p, "A")
        self.assertIn("no H3 build receipt", str(cm.exception))


class NoDevLabel(unittest.TestCase):
    """D-245 decision 4: an H3 result carries the label / rules its own (future) prereg fixes, never the DEV "KHÁM PHÁ"
    label; until that exists nothing is labelled. merge / decide / publish do not pass through refusals(), so they refuse
    an h3 prereg on their own, before any result file is read."""
    def test_merge_decide_publish_refuse_an_h3_prereg_before_reading_any_result(self):
        _dest, p = _receipted(self, full=True)
        out = _tmp(self)

        def boom(*_a, **_k):
            raise AssertionError("no result file may be read for an h3 prereg")
        for what, fn in (("merge", lambda: R.merge(p, "A", out, "run")), ("decide", lambda: R.decide(p, "A", out)),
                         ("publish", lambda: R.publish(p, "A", out, "run")),
                         ("publish", lambda: R.publish(p, None, out, "compare"))):
            with mock.patch.object(R, "load", boom), mock.patch.object(R, "read_jsonl", boom):
                with self.assertRaises(SystemExit) as cm:
                    fn()
            self.assertEqual(str(cm.exception), f"refusing to {what} an h3 result: {R.H3_NO_LABEL}")

    def test_check_smoke_run_stay_refused_until_the_h3_prereg_fixes_its_label(self):
        _dest, p = _receipted(self, full=True)
        self.assertIn(R.H3_NO_LABEL, R.data_refusals(p))
        self.assertNotIn("KHÁM PHÁ", R.H3_NO_LABEL.replace("never the DEV 'KHÁM PHÁ' label", ""))


class Freeze(unittest.TestCase):
    def _draft(self, dest_tasks_sha=None) -> str:
        p = _h3_full(dest_tasks_sha)
        p.update(status="DRAFT test", decision_rule={})
        p["design"].pop("parts")
        p.pop("run_order")
        path = os.path.join(_tmp(self), "h3_bridge_draft.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh)
        return path

    def test_dev_freeze_never_freezes_an_h3_prereg(self):
        """This freeze reads the built task file and writes a "KHÁM PHÁ (DEV, not a holdout)" status. An H3 prereg is
        frozen BEFORE its data by its own step, so this path refuses it even when every data refusal is satisfied
        (simulated) — freezing after the holdout exists would be a post-data freeze."""
        dest = _built(self)
        with mock.patch.object(H3, "DEST", dest):
            path = self._draft(R.sha_file(os.path.join(dest, "tasks.jsonl")))
            before = R.sha_file(path)
            with mock.patch.object(R, "data_refusals", lambda _p: []), \
                    mock.patch.object(R, "expected_policy_versions", lambda *_a: ["x"]):
                with self.assertRaises(SystemExit) as cm:
                    R.freeze(path, "D-999", gstate=GSTATE, out=_tmp(self))
        self.assertIn("h3", str(cm.exception))
        self.assertIn("BEFORE its data", str(cm.exception))
        self.assertEqual(R.sha_file(path), before)
        with mock.patch.object(H3, "DEST", os.path.join(_tmp(self), "h3")):      # before the lab: refused, not crashed
            path = self._draft()
            with self.assertRaises(SystemExit):
                R.freeze(path, "D-999", gstate=GSTATE, out=_tmp(self))


if __name__ == "__main__":
    unittest.main()
