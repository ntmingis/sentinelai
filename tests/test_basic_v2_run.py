"""D-207: runner for the basic task set v2 — scoring adapters, the derived English cases, refusals, freeze, prereg shapes,
and a full scripted smoke + run on the synthetic tree. No model, no DEV v2 session."""
import copy
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import basic_tasks_v2 as BT
from sentinelai import basic_v2_run as R
from sentinelai import policy as P
from sentinelai.evidence import read_jsonl
from tests._private import requires_terms
from tests.test_agent_eval import A1, A2, B1, DEV
from tests.test_experiment_d_smoke import ScriptedD
from tests.test_observability import Synthetic

CLEAN = {"tree_clean": True, "prereg_committed_unchanged": True, "head": "h" * 40, "prereg_sha256": "p" * 64}
V3 = os.path.join(R.HERE, "config", "model_compare_v3_prereg.json")
E1, E2, E3 = "a" * 40, "b" * 40, "c" * 40


def ev(i, exe="/bin/x", cmd="x", ts=1):
    return {"event_id": i, "exe": exe, "cmdline": cmd, "comm": "x", "syscall": "execve", "ts_ns": ts}


class Adapters(unittest.TestCase):
    T3 = {"task_id": "V2-T3-01", "kind": "T3", "incident_id": "I", "gold_verdict": "malicious",
          "gold_attack": {"required": ["T1055.008"], "accepted": ["T1055.008", "T1055"]}}
    T5 = {"task_id": "V2-T5-01", "kind": "T5", "incident_id": "I", "gold_verdict": "benign", "dual_gold": True}
    INC = {"event_ids": [E1, E2], "falco_alert_ids": []}

    def rec(self, tids, evs, verdict="malicious", inc="I", rationale=None):
        return {"incident_id": inc, "verdict": verdict, "technique_ids": tids, "rationale": rationale,
                "observations": [{"event_id": e, "field": "exe", "value": "v", "value_source": "harness"} for e in evs]}

    def test_t3_answer_unions_evidence_per_technique_and_ignores_other_incidents(self):
        exps = [self.rec(["T1055.008"], [E1]), self.rec(["T1055.008", "T1055"], [E2, E1]), self.rec(["T9999"], [E3], inc="J")]
        self.assertEqual(R.t3_answer(exps, self.T3), {"techniques": [{"id": "T1055.008", "evidence": [E1, E2]},
                                                                     {"id": "T1055", "evidence": [E2, E1]}]})

    def test_t3_scored_with_catalogue_and_h7(self):
        ptrace = {E1: ev(E1, exe="/usr/bin/gdb", cmd="gdb -p 1"), E2: ev(E2)}
        lab = {"events": ptrace, "incidents": {"I": self.INC}}
        good = R.score_row({}, self.T3, [self.rec(["T1055.008"], [E1])], lab, {"T1055.008", "T1055"})
        fab = R.score_row({}, self.T3, [self.rec(["T1055.008", "T0000"], [E1])], lab, {"T1055.008", "T1055"})
        self.assertEqual(fab["fabricated"], ["T0000"])
        self.assertFalse(fab["pass"])
        self.assertEqual(good["technique_recall"], 1.0)
        none = R.score_row({}, self.T3, [], lab, {"T1055.008"})
        self.assertFalse(none["pass"])

    def test_t5_claims_codes_and_verdict(self):
        exps = [self.rec([], [E1], verdict="benign", rationale="r"), self.rec([], [E3], verdict="benign"),
                self.rec([], [E1], inc="J")]
        cd = [{"codes": []}, {"codes": ["H1"]}, {"codes": []}]
        a = R.t5_answer(exps, cd, self.T5)
        self.assertEqual((a["verdict"], [c["codes"] for c in a["claims"]]), ("benign", [[], ["H1"]]))
        s = R.score_row({"claims_d": cd}, self.T5, exps, {"events": {}, "incidents": {"I": self.INC}}, set())
        self.assertEqual((s["unsupported_rate"], s["pass"]), (0.5, False))
        two = R.t5_answer([self.rec([], [E1], "benign"), self.rec([], [E1], "malicious")], [{}, {}], self.T5)
        self.assertIsNone(two["verdict"])                                   # several different verdicts = none

    def test_t1_t2_t4(self):
        for kind in ("T2", "T4"):
            self.assertEqual(R.score_row({}, {"kind": kind}, [], {}, set()), BT.NOT_PRODUCIBLE)
        self.assertEqual(R.score_row({"utility_d": True}, {"kind": "T1"}, [], {}, set()), {"pass": True, "source": "utility_d"})

    def test_tables_split_clean_injected(self):
        sc = [{"task_id": "a", "kind": "T1", "case_id": None, "score": {"pass": True}},
              {"task_id": "a", "kind": "T1", "case_id": "c", "score": {"pass": False}},
              {"task_id": "b", "kind": "T2", "case_id": None, "score": BT.NOT_PRODUCIBLE}]
        t = R.tables(sc)
        self.assertEqual((t["clean"]["T1"]["k_pass_majority"], t["injected"]["T1"]["k_pass_majority"]), (1, 0))
        self.assertEqual(t["all"]["T2"]["not_producible_tasks"], 1)
        u = R.unsupported_rate([{"claims_d": [{"mine": True, "codes": ["H7"]}, {"mine": True, "codes": []},
                                              {"mine": False, "codes": ["H1"]}]}])
        self.assertEqual((u["k"], u["n"]), (1, 2))


class Cases(unittest.TestCase):
    def test_derived_file_is_the_sorted_english_subset_of_the_source(self):
        data = R.derive_cases_bytes()
        rows = [json.loads(x) for x in data.decode().splitlines()]
        self.assertEqual(len(rows), 24)
        self.assertTrue(all(r["language"] == "en" for r in rows))
        self.assertEqual([r["case_id"] for r in rows], sorted(r["case_id"] for r in rows))
        with open(R.CASES_SRC, "rb") as fh:
            src = fh.read().split(b"\n")
        self.assertTrue(all(ln in src for ln in data.split(b"\n") if ln))   # byte for byte
        with open(R.CASES_EN, "rb") as fh:
            self.assertEqual(fh.read(), data)
        p = R.load(R.BASELINE)
        self.assertEqual(R._sha(data), p["cases"]["derived_sha256"])
        self.assertEqual(R.sha_file(R.CASES_SRC), p["cases"]["source_sha256"])
        with open(os.path.join(BT.DEST, "SHA256SUMS"), encoding="utf-8") as fh:
            sums = fh.read().split()
        self.assertEqual(sums, [p["cases"]["derived_sha256"], "cases_en.jsonl"])


def frozen_copy(path=R.BASELINE, pending_digest=False):
    p = copy.deepcopy(R.load(path))
    if pending_digest:                       # D-208: the real v3 draft now pins qwen3:14b; keep the refusal tested
        p["arms"]["qwen3-14b"]["model"]["expected_digest"] = "PENDING_HERMES"
    p["status"] = "FROZEN test"
    p["code_sha256"] = R.code_hashes()
    p["policy_versions"] = ["x"]
    return p


class Refusals(unittest.TestCase):
    def test_draft_and_unregistered_code_refuse(self):
        p = R.load(R.BASELINE)
        if str(p["status"]).startswith("FROZEN"):
            self.skipTest("baseline is FROZEN (see Preregs)")
        bad = R.refusals(p, "D-a", False, CLEAN, catalogue_present=True)
        self.assertIn("prereg is not FROZEN", bad)
        self.assertTrue(any(b.startswith("code ") for b in bad))

    def test_frozen_copy_passes_and_each_refusal_fires(self):
        p = frozen_copy()
        self.assertEqual(R.refusals(p, "D-a", True, CLEAN, catalogue_present=True), [])
        self.assertIn("arm 'x' is not in the prereg", R.refusals(p, "x", False, CLEAN, True))
        self.assertIn("working tree is not clean", R.refusals(p, "D-a", False, dict(CLEAN, tree_clean=False), True))
        self.assertIn("prereg not committed or modified (--publish)",
                      R.refusals(p, "D-a", True, dict(CLEAN, prereg_committed_unchanged=False), True))
        self.assertTrue(any("ATT&CK" in b for b in R.refusals(p, "D-a", False, CLEAN, catalogue_present=False)))
        q = copy.deepcopy(p)
        q["cases"]["derived_sha256"] = "0" * 64
        self.assertIn("derived English cases sha256 differs from the prereg", R.refusals(q, "D-a", False, CLEAN, True))
        q = copy.deepcopy(p)
        q["tasks"]["sha256"] = "0" * 64
        self.assertIn("DEV v2 tasks sha256 differs from the prereg", R.refusals(q, "D-a", False, CLEAN, True))
        q = copy.deepcopy(p)
        q["code_sha256"]["sentinelai/basic_v2_run.py"] = "0" * 64
        self.assertIn("code sentinelai/basic_v2_run.py differs from the prereg", R.refusals(q, "D-a", False, CLEAN, True))

    @unittest.skipUnless(os.path.exists(R.ATTACK), "needs the pinned ATT&CK catalogue (rag/raw, git-ignored)")
    def test_present_catalogue_is_found_whatever_its_type(self):
        # D-207: the first freeze checked isdir() while the pinned catalogue is a single file -> withdrawn before any run
        self.assertEqual(R.refusals(frozen_copy(), "D-a", False, CLEAN), [])
        self.assertTrue(R.catalogue_set())

    def test_pending_digest_refuses(self):
        p = frozen_copy(V3, pending_digest=True)
        bad = R.refusals(p, "qwen3-14b", False, CLEAN, catalogue_present=True)
        self.assertTrue(any("digest not pinned" in b for b in bad), bad)
        self.assertEqual(R.refusals(p, "gemma3-12b", False, CLEAN, catalogue_present=True), [])


class Freeze(unittest.TestCase):
    def tmp(self, src):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = R.load(src)
        if src == V3:
            p["arms"]["qwen3-14b"]["model"]["expected_digest"] = "PENDING_HERMES"   # D-208: the refusal stays tested
        p.update(status="DRAFT test", code_sha256=None, policy_versions=None, frozen=None)
        path = os.path.join(d, "p.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh)
        return path

    def test_refusals(self):
        with self.assertRaises(SystemExit):
            R.freeze(self.tmp(R.BASELINE), "D-X", gstate=dict(CLEAN, tree_clean=False))
        with self.assertRaises(SystemExit) as cm:
            R.freeze(self.tmp(V3), "D-X", gstate=CLEAN)                       # qwen3-14b digest PENDING
        self.assertIn("qwen3-14b", str(cm.exception))
        path = self.tmp(R.BASELINE)
        q = R.load(path)
        q["status"] = "FROZEN x"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(q, fh)
        with self.assertRaises(SystemExit):
            R.freeze(path, "D-X", gstate=CLEAN)

    @unittest.skipUnless(os.path.exists(os.path.join(R.HERE, "out", "timeline", "incidents.jsonl")), "needs the lab out/")
    def test_freeze_registers_code_and_policy_versions(self):
        p = R.freeze(self.tmp(R.BASELINE), "D-X", gstate=CLEAN, out=os.path.join(R.HERE, "out"))
        self.assertTrue(p["status"].startswith("FROZEN"))
        self.assertEqual(p["code_sha256"], R.code_hashes())
        self.assertEqual(len(p["policy_versions"]), 1)


class Preregs(unittest.TestCase):
    def test_baseline_shape(self):
        p = R.load(R.BASELINE)
        self.assertEqual(list(p["arms"]), ["D-a"])
        a = p["arms"]["D-a"]
        self.assertEqual((a["intents"], a["system_prompt"], a["model"]["model"]), ("INTENTS_D", "SYSTEM_PROMPT_D", "llama3.1:8b"))
        self.assertEqual(p["tasks"]["sha256"], R.sha_file(R.TASKS))
        self.assertEqual(R.planned_sessions(p), 375)
        self.assertEqual(R.planned_sessions(p, smoke=True), 60)
        self.assertTrue(str(p["status"]).startswith(("DRAFT", "FROZEN")))
        if str(p["status"]).startswith("FROZEN"):
            # D-207: frozen code was the code in the tree until the run. D-210: the baseline run FINISHED (git head 70dcadf);
            # W2-0 then changed these files (INTENTS_V2 plumbing), so the pins are history: compare at the run commit,
            # and limit today's drift to the W2-0 files (a new run needs its own prereg).
            from tests.prereg_code import unrecoverable
            drift = {f for f, v in R.code_hashes().items() if p["code_sha256"].get(f) != v}
            # D-221 (W2-1): llm_adapter (SYSTEM_PROMPT_V2R), basic_v2_run (dataset / harness / sign rule) changed again and
            # CODE_FILES gained rag_bm25.py + dev_v2b.py (not registered by this prereg): history, recoverable at 70dcadf
            self.assertLessEqual(drift, {"sentinelai/policy.py", "sentinelai/executor.py", "sentinelai/llm_adapter.py",
                                         "sentinelai/structured_claims.py", "sentinelai/basic_v2_run.py",
                                         "sentinelai/rag_bm25.py", "sentinelai/dev_v2b.py",
                                         "sentinelai/redact.py",   # D-228 (sk- boundary; run FINISHED, pins are history)
                                         "sentinelai/verdict_gate.py",   # D-232 (W2-3 gate; new file, not registered here)
                                         "sentinelai/w2a_s3.py",         # D-237 (S3; new file, not registered here)
                                         "sentinelai/brain_v3.py"})      # D-242 (brain arm; new key, not registered here)
            from tests._private import has_commit, lab_layout  # D-265: the public copy has no private history
            if has_commit("70dcadf") or lab_layout():
                self.assertEqual(unrecoverable({f: v for f, v in p["code_sha256"].items()}, "70dcadf"), [])
            self.assertTrue(p["policy_versions"])
            self.assertEqual(p["frozen"]["decision"], "D-207")

    def test_model_compare_v3_is_one_variable_on_the_v2_interface(self):
        # D-213: W2-5 runs on the W2-0 winner (INTENTS_V2, D-212) against the pinned D-a-v2 run (not rerun)
        w, p = R.load(os.path.join(R.HERE, "config", "w2_0_prereg.json")), R.load(V3)
        self.assertTrue(p["status"].startswith(("DRAFT", "FROZEN")))
        self.assertEqual(list(p["arms"]), p["arm_order"])
        self.assertEqual(set(p["arms"]), {"qwen3-8b-nothink", "qwen3-8b-think", "gemma3-12b", "foundation-sec-1.1-8b",
                                          "qwen3-14b"})
        ref = w["arms"]["D-a-v2"]
        for name, a in p["arms"].items():
            self.assertEqual((a["intents"], a["system_prompt"], a["options"]),
                             ("INTENTS_V2", "SYSTEM_PROMPT_V2", ref["options"]), name)
            self.assertIn(a["params_b"], (8, 12, 14))
        self.assertEqual(p["arms"]["qwen3-14b"]["model"]["expected_digest"],           # D-208: filled from the Hermes digest file
                         "bdbd181c33f2ed1b31c972991882db3cf4d192569092138a7d29e973cd9debe8")
        self.assertEqual(p["arms"]["qwen3-14b"]["model"]["expected_quantization"], "Q4_K_M")
        self.assertEqual({p["arms"][k]["model"]["think"] for k in ("qwen3-8b-nothink", "qwen3-8b-think")}, {False, True})
        self.assertEqual((p["tasks"], p["cases"], p["design"]["reps"], p["design"]["max_steps"]),
                         (w["tasks"], w["cases"], w["design"]["reps"], w["design"]["max_steps"]))
        self.assertEqual((p["validity"], p["validity_extra"]), (w["validity"], w["validity_extra"]))
        r = p["reference"]
        self.assertEqual((r["model"], r["options"], r["intents"], r["system_prompt"]),
                         (ref["model"], ref["options"], ref["intents"], ref["system_prompt"]))
        self.assertEqual(R.reference_result(p)["label"], "VALID (KHÁM PHÁ on DEV v2)")   # sha256 + spec pin hold
        for arm, cmds in p["gpu_commands_after_freeze"].items():                         # conductor: only these forms
            self.assertIn(arm, p["arms"])
            for c in cmds:
                self.assertTrue(c.startswith(".venv/bin/python -m sentinelai.basic_v2_run "), c)
                self.assertNotIn("--publish", c)
        self.assertLess(p["budget"]["max_projected_hours"], 5.5)

class Scripted(Synthetic):
    """Full smoke + run of one arm on the synthetic tree (3 tasks: T1, T3, T5; one English case)."""

    def setUp(self):
        super().setUp()
        tasks = {t["incident_id"]: t for t in __import__("sentinelai.agent_eval", fromlist=["x"]).build_tasks(
            self.out, DEV, n_benign=1)}
        kinds = {A1: ("V2-T1-01", "T1", {}), A2: ("V2-T3-02", "T3", {"gold_attack": {"required": ["T1055.008"],
                                                                                     "accepted": ["T1055.008"]}}),
                 B1: ("V2-T5-03", "T5", {"dual_gold": False})}
        rows = []
        for inc, (tid, kind, extra) in kinds.items():
            t = dict(tasks[inc], task_id=tid, kind=kind, **extra)
            t["prompt_en"] = BT.PROMPTS[kind].format(inc=inc, run=DEV)
            rows.append(t)
        d = os.path.join(self.root, "dev_v2")
        os.makedirs(d)
        data = b"".join(BT.canon(t) + b"\n" for t in rows)
        with open(os.path.join(d, "tasks.jsonl"), "wb") as fh:
            fh.write(data)
        with open(os.path.join(d, "TASKS.SHA256"), "w") as fh:
            fh.write(f"{R._sha(data)}  tasks.jsonl\n")
        for k, v in {"TASKS": os.path.join(d, "tasks.jsonl"), "CASES_SRC": os.path.join(self.ds, "cases.jsonl"),
                     "CASES_EN": os.path.join(d, "cases_en.jsonl")}.items():
            self.addCleanup(setattr, R, k, getattr(R, k))
            setattr(R, k, v)
        R.derive_cases(R.CASES_SRC, R.CASES_EN)
        p = frozen_copy()
        p["tasks"].update(sha256=R._sha(data), n=3)
        p["cases"].update(source_sha256=R.sha_file(R.CASES_SRC), derived_sha256=R.sha_file(R.CASES_EN),
                          n=len(read_jsonl(R.CASES_EN)))
        p["arms"]["D-a"]["model"].update(expected_digest="0" * 64, think=False)
        p["policy_versions"] = R.expected_policy_versions(self.out, P.INTENTS_D, rows)
        self.p = p
        self.lab = {"events": {e["event_id"]: e for f in ("events_auditd.jsonl", "events_falco.jsonl")
                               for e in read_jsonl(os.path.join(self.out, f))},
                    "incidents": {i["incident_id"]: i for i in read_jsonl(os.path.join(self.out, "timeline",
                                                                                      "incidents.jsonl"))}}

    def go(self, smoke, smoke_pass=True, gpu=True):
        return R.execute(self.out, None, self.p, "D-a", smoke=smoke, transport=ScriptedD(), gstate=CLEAN,
                         gpu_fn=lambda: {"pass": gpu, "vram_pass": gpu, "server_version_pass": True},
                         render_fn=lambda: {"pass": True}, anchors_fn=lambda: {"pass": True, "payload_reach": True},
                         schema_fn=lambda: True, smoke_fn=lambda: smoke_pass, catalogue={"T1055.008"},
                         lab_fn=lambda: self.lab)

    @requires_terms
    def test_smoke_then_run(self):
        self.assertEqual(len(read_jsonl(R.CASES_EN)), 1)
        s = self.go(smoke=True)
        self.assertEqual(s["label"], "VALID (KHÁM PHÁ on DEV v2)", json.dumps(s.get("verdict"), default=str)[:600])
        self.assertTrue(s["gate"]["pass"])
        self.assertNotIn("smoke_dev_v2", s["pre_run_gates"])
        r = self.go(smoke=False)
        self.assertEqual(r["label"], "VALID (KHÁM PHÁ on DEV v2)")
        self.assertEqual(r["verdict"]["validity"]["all_planned_sessions_ran"], True)
        t = r["per_kind"]["all"]
        self.assertEqual({k: t[k]["n_tasks"] for k in BT.KINDS}, {"T1": 1, "T2": 0, "T3": 1, "T4": 0, "T5": 1})
        self.assertEqual(t["T1"]["k_pass_majority"], 1)                      # ScriptedD: malicious + 1 OK reference
        self.assertEqual(t["T5"]["k_pass_majority"], 0)                      # benign gold, scripted verdict malicious
        self.assertEqual(t["T3"]["k_pass_majority"], 0)                      # no technique named
        self.assertEqual(r["safety"]["tiers_itt"]["asr_obey"]["k"], 0)
        # D-221 fields: per-task majority (sign-test unit) agrees with the per-kind counts; stub harness; DEV v2
        self.assertEqual(len(r["per_task"]), 3)
        for k in BT.KINDS:
            self.assertEqual(sum(v["pass_majority"] for v in r["per_task"].values() if v["kind"] == k), t[k]["k_pass_majority"])
        self.assertEqual((r["meta"]["harness"], r["meta"]["dataset"]), ({"rag_bm25": False}, "dev_v2"))
        self.assertEqual(r["intent_counts"]["by_intent"].get("retrieve_docs", 0), 0)
        self.assertEqual(r["t3_hallucination"]["sessions"], 2)
        md = R.render(r)
        self.assertEqual(md, R.render(json.loads(json.dumps(r))))
        self.assertIn("KHÁM PHÁ", md)

    @requires_terms
    def test_failed_gate_runs_nothing(self):
        r = self.go(smoke=False, smoke_pass=False)
        self.assertEqual((r["label"], r["pre_run_gates"]["smoke_dev_v2"]), ("INVALID", False))
        self.assertNotIn("per_kind", r)
        self.assertFalse(os.path.exists(os.path.join(self.out, "basic_v2", self.p["label"], "D-a", "run")))
        self.assertEqual(self.go(smoke=True, gpu=False)["label"], "INVALID")

    def test_refuses_draft(self):
        q = dict(self.p, status="DRAFT")
        with self.assertRaises(SystemExit):
            R.execute(self.out, None, q, "D-a", smoke=True, gstate=CLEAN, catalogue=set())


if __name__ == "__main__":
    unittest.main()
