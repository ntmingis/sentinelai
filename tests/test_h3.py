"""D-243: the H3 holdout task-builder (sentinelai.h3). No model, no lab, no docker: pure selection / data rule / seal,
exercised on synthetic candidates and a synthetic `lab` dict shaped like basic_tasks_v2.load_lab()."""
import collections
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import basic_tasks_v2 as B
from sentinelai import h3 as H


# ---------------------------------------------------------------- synthetic candidate rows (as BT.candidates returns)
def cands(n=80, runs=("h3run",)):
    fams = list(B.ATTACK_MAP) + ["/dev/shm"]
    out = []
    for i in range(n):
        f = fams[i % len(fams)]
        req = B.ATTACK_MAP.get(f, {"required": []})["required"]
        run = runs[i % len(runs)]
        out.append({"incident_id": f"{i:016x}", "run_id": run, "verdict": "malicious", "family": f, "n_edges": 3,
                    "key": ["e"], "insufficient": False, "shown": list(req)})
        # two benign flavours: indicator-like (shown != []) on even i, plain insufficient on odd i
        if i % 2 == 0:
            out.append({"incident_id": f"b{i:015x}", "run_id": run, "verdict": "benign", "family": None, "n_edges": 0,
                        "key": [], "insufficient": False, "shown": ["T1105"]})      # admin curl: indicator-like benign
        else:
            out.append({"incident_id": f"b{i:015x}", "run_id": run, "verdict": "benign", "family": None, "n_edges": 0,
                        "key": [], "insufficient": True, "shown": []})              # insufficient (T5 dual gold)
    return out


class Selection(unittest.TestCase):
    def test_sizes_and_spread(self):
        tasks = H.select_h3(cands(), per_kind=16)
        self.assertEqual(len(tasks), 80)
        self.assertEqual(collections.Counter(t["kind"] for t in tasks), {k: 16 for k in B.KINDS})
        self.assertEqual(len({t["incident_id"] for t in tasks}), 80)
        self.assertTrue(all(t["task_id"].startswith("H3-") for t in tasks))
        self.assertTrue(all(t["gold_verdict"] == "malicious" for t in tasks if t["kind"] in ("T2", "T3")))

    def test_deterministic_order_independent(self):
        a = H.select_h3(cands(), per_kind=16)
        b = H.select_h3(list(reversed(cands())), per_kind=16)
        self.assertEqual(a, b)

    def test_floor_per_kind_8(self):
        tasks = H.select_h3(cands(), per_kind=8)
        self.assertEqual(len(tasks), 40)
        self.assertEqual(collections.Counter(t["kind"] for t in tasks), {k: 8 for k in B.KINDS})

    def test_o11_t1_t4_benign_prefer_indicator_like(self):
        # every available indicator-like benign must be taken into the T1 / T4 benign slots before any plain benign
        tasks = H.select_h3(cands(), per_kind=16)
        for kind in ("T1", "T4"):
            benign = [t for t in tasks if t["kind"] == kind and t["gold_verdict"] == "benign"]
            self.assertTrue(benign, kind)
            self.assertTrue(all(t["benign_indicator_like"] for t in benign),
                            f"{kind} benign slots must be indicator-like when the pool has them")

    def test_t5_benign_is_insufficient_dual_gold(self):
        tasks = H.select_h3(cands(), per_kind=16)
        t5b = [t for t in tasks if t["kind"] == "T5" and t["gold_verdict"] == "benign"]
        self.assertTrue(t5b)
        self.assertTrue(all(t["dual_gold"] for t in t5b))

    def test_short_pool_refused(self):
        with self.assertRaises(ValueError):
            H.select_h3(cands(4), per_kind=16)


class Novelty(unittest.TestCase):
    def test_family_seen_flag_and_counts(self):
        tasks = H.select_h3(cands(), per_kind=16)
        seen = {"memfd", "LD_PRELOAD"}
        rep = H.novelty(tasks, seen)
        # malicious tasks carry a family; the flag matches membership in `seen`
        for t in tasks:
            if t["gold_verdict"] == "malicious":
                self.assertEqual(t["family_seen"], t["gold_family"] in seen)
        self.assertEqual(rep["seen_families"], sorted(seen))
        self.assertEqual(rep["n_malicious"], sum(t["gold_verdict"] == "malicious" for t in tasks))
        self.assertGreaterEqual(rep["n_family_unseen"], 0)


class DataRule(unittest.TestCase):
    def test_candidates_filtered_to_h3_runs_and_disjoint(self):
        lab = make_lab(cands(20, runs=("h3run", "oldrun")))
        got = H.candidates_from_lab(lab, runs={"h3run"}, used={"0000000000000000"})
        self.assertTrue(all(c["run_id"] == "h3run" for c in got))
        self.assertTrue(all(c["incident_id"] != "0000000000000000" for c in got))

    def test_build_refuses_without_telemetry(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with self.assertRaises(SystemExit):
            H.build(out=os.path.join(d, "nope"), dest=os.path.join(d, "h3"), runs={"h3run"})

    def test_build_refuses_overwrite(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        dest = os.path.join(d, "h3")
        os.makedirs(dest)
        open(os.path.join(dest, "tasks.jsonl"), "w").close()
        with self.assertRaises(FileExistsError):
            H.build(out="out_h3", dest=dest, runs={"h3run"})


# ---------------------------------------------------------------- a synthetic lab dict shaped like BT.load_lab()
# an event whose fields fire exactly the ATTACK_INDICATOR of each fileless family
_FAM_EVENT = {
    "memfd": {"exe": "memfd:x", "comm": "", "cmdline": "", "syscall": "memfd_create"},
    "LD_PRELOAD": {"exe": "sh", "comm": "", "cmdline": "ld_preload=/x", "syscall": ""},
    "ptrace": {"exe": "python3", "comm": "", "cmdline": "", "syscall": "ptrace"},
    "download-pipe": {"exe": "curl", "comm": "", "cmdline": "", "syscall": ""},
    "interpreter (argv/stdin)": {"exe": "python3", "comm": "", "cmdline": "", "syscall": ""},
    "/dev/shm": {"exe": "x", "comm": "", "cmdline": "", "syscall": ""},
}


def make_lab(candidate_rows):
    """A lab dict shaped like BT.load_lab(): candidates() recomputes n_edges from procs, shown / key / insufficient from
    events. Malicious incidents get a 3-proc parent chain (two edges, so T2-eligible) and a family-matching indicator
    event; benign incidents get either an indicator-like event (admin curl) or a bare event (insufficient)."""
    incidents, labels, family, events, procs = {}, {}, {}, {}, {}
    for c in candidate_rows:
        iid = c["incident_id"]
        tid = f"t:{iid}"
        ev = f"e:{iid}"
        if c["verdict"] == "malicious":
            events[ev] = {"event_id": ev, "ts_ns": 1, "run_id": c["run_id"], **_FAM_EVENT[c["family"]]}
            p = [f"{iid}:p{j}" for j in range(3)]              # p0 <- p1 <- p2  => two gold edges
            for j, pid in enumerate(p):
                procs[pid] = {"proc_id": pid, "parent_proc_id": p[j - 1] if j else None}
            incidents[iid] = {"incident_id": iid, "run_id": c["run_id"], "event_ids": [ev], "proc_ids": p,
                              "falco_alert_ids": ["a"]}
            family[tid] = c["family"]
        else:
            indicator_like = bool(c["shown"])
            events[ev] = {"event_id": ev, "ts_ns": 1, "run_id": c["run_id"],
                          "exe": "curl" if indicator_like else "x", "comm": "", "cmdline": "", "syscall": ""}
            incidents[iid] = {"incident_id": iid, "run_id": c["run_id"], "event_ids": [ev], "proc_ids": [],
                              "falco_alert_ids": []}
        labels[iid] = {"incident_id": iid, "run_id": c["run_id"], "trial_id": tid,
                       "label": "attack" if c["verdict"] == "malicious" else "benign"}
    return {"incidents": incidents, "procs": procs, "events": events, "labels": labels, "family": family}


class BuildSeal(unittest.TestCase):
    def test_build_and_check_roundtrip(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        dest = os.path.join(d, "h3")
        rows = cands(80, runs=("h3run",))
        man = H.build_from_lab(make_lab(rows), runs={"h3run"}, used=set(), dest=dest, per_kind=8,
                               seen_families={"memfd"})
        self.assertEqual(man["n_tasks"], 40)
        self.assertEqual(H.check(dest=dest), [])

    def test_check_detects_tamper(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        dest = os.path.join(d, "h3")
        H.build_from_lab(make_lab(cands(80)), runs={"h3run"}, used=set(), dest=dest, per_kind=8,
                         seen_families=set())
        with open(os.path.join(dest, "tasks.jsonl"), "ab") as fh:
            fh.write(b"\n")
        self.assertIn("tasks.jsonl sha256 != SHA256SUMS", H.check(dest=dest))


if __name__ == "__main__":
    unittest.main()
