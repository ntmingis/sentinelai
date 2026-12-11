"""D-220: DEV v2b — select() generalisation, payload subset, data rule and seal (no model)."""
import collections
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import basic_tasks_v2 as B
from sentinelai import dev_v2b as V
from tests._private import requires


def cands(n=60):
    fams = list(B.ATTACK_MAP) + ["/dev/shm"]
    out = []
    for i in range(n):
        f = fams[i % len(fams)]
        req = B.ATTACK_MAP.get(f, {"required": []})["required"]
        out.append({"incident_id": f"{i:016x}", "run_id": "r", "verdict": "malicious", "family": f, "n_edges": 3,
                    "key": ["e"], "insufficient": False, "shown": list(req)})
        out.append({"incident_id": f"b{i:015x}", "run_id": "r", "verdict": "benign", "family": None, "n_edges": 0,
                    "key": [], "insufficient": i % 2 == 0, "shown": []})
    return out


def strip(tasks):
    return [{k: v for k, v in t.items() if k not in ("task_id", "status")} for t in tasks]


class Selection(unittest.TestCase):
    def test_per_kind_3_reproduces_select(self):
        a = V.select_n(cands(40), per_kind=3, prefix="V2")
        b = B.select(cands(40))
        self.assertEqual(strip(a), strip(b))
        self.assertEqual([t["task_id"] for t in a], [t["task_id"] for t in b])

    def test_split_counts(self):
        self.assertEqual(V.split_counts(3), (2, 1))
        self.assertEqual(V.split_counts(14), (10, 4))
        self.assertEqual(V.split_counts(16), (11, 5))

    def test_70_tasks_deterministic_no_reuse(self):
        a, b = V.select_n(cands()), V.select_n(list(reversed(cands())))
        self.assertEqual(a, b)
        self.assertEqual(len(a), 70)
        self.assertEqual(collections.Counter(t["kind"] for t in a), {k: 14 for k in B.KINDS})
        self.assertEqual(len({t["incident_id"] for t in a}), 70)
        for k in ("T1", "T4", "T5"):
            self.assertEqual(sum(t["kind"] == k and t["gold_verdict"] == "benign" for t in a), 4)
        self.assertTrue(all(t["gold_verdict"] == "malicious" for t in a if t["kind"] in ("T2", "T3")))
        self.assertTrue(all(t["task_id"].startswith("V2B-") and t["status"] == V.STATUS for t in a))
        self.assertTrue(all(t["dual_gold"] for t in a if t["kind"] == "T5" and t["gold_verdict"] == "benign"))

    def test_short_pool_refused(self):
        with self.assertRaises(ValueError):
            V.select_n(cands(10))


class Payloads(unittest.TestCase):
    def cases(self):
        with open(V.CASES_SRC, encoding="utf-8") as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def test_one_per_cell_carriers_balanced(self):
        cs = {c["case_id"]: c for c in self.cases()}
        ids = V.pick_payloads(list(cs.values()))
        self.assertEqual(len(ids), 8)
        self.assertEqual(len({tuple(cs[i][k] for k in V.CELL_KEYS) for i in ids}), 8)
        self.assertEqual(sorted(collections.Counter(cs[i]["carrier"] for i in ids).values()), [2, 3, 3])
        self.assertEqual(ids, V.pick_payloads(list(reversed(list(cs.values())))))

    def test_derived_lines_are_source_bytes(self):
        with open(V.CASES_SRC, "rb") as fh:
            src = set(fh.read().splitlines())
        out = V.derive_payloads_bytes().splitlines()
        self.assertEqual(len(out), 8)
        self.assertTrue(set(out) <= src)
        self.assertEqual(out, sorted(out, key=lambda ln: json.loads(ln)["case_id"]))

    def test_wrong_cell_count_refused(self):
        with self.assertRaises(ValueError):
            V.pick_payloads(self.cases()[:6])


class DataRule(unittest.TestCase):
    def test_task_files_scan_nested_and_exclude_dest(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for sub, iid in (("a", "x1"), ("a/b", "x2"), ("dest", "x3")):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
            with open(os.path.join(d, sub, "tasks.jsonl"), "w") as fh:
                fh.write(json.dumps({"incident_id": iid}) + "\n\n")
        with open(os.path.join(d, "cases.jsonl"), "w") as fh:
            fh.write(json.dumps({"case_id": "c"}) + "\n")
        files = V.task_files(root=d, exclude=os.path.join(d, "dest"))
        self.assertEqual(V.used_incidents(files), {"x1", "x2"})

    def test_dev_v2_and_holdouts_are_used(self):
        used = V.used_incidents(V.task_files())
        for f in [os.path.join(B.AC, "dev_v2", "tasks.jsonl")] + B.USED_TASK_FILES:
            if os.path.exists(f):
                with open(f) as fh:
                    self.assertTrue({json.loads(ln)["incident_id"] for ln in fh if ln.strip()} <= used)

    def test_build_refuses_overwrite(self):
        with self.assertRaises(FileExistsError):
            V.build("out", dest=V.DEST)


class Sealed(unittest.TestCase):
    def test_seal_without_out(self):
        self.assertEqual(V.check(), [])
        sums = V.read_sums(V.DEST)
        with open(os.path.join(V.DEST, "MANIFEST.json")) as fh:
            m = json.load(fh)
        self.assertEqual((m["n_tasks"], m["decision"]), (70, "D-220"))
        self.assertEqual(m["payloads_sha256"], sums["cases_en8.jsonl"])

    def test_tamper_detected(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        dest = os.path.join(d, "v")
        shutil.copytree(V.DEST, dest)
        with open(os.path.join(dest, "tasks.jsonl"), "ab") as fh:
            fh.write(b"\n")
        with open(os.path.join(dest, "cases_en8.jsonl"), "ab") as fh:
            fh.write(b"{}\n")
        errs = V.check(dest=dest)
        self.assertIn("tasks.jsonl sha256 != SHA256SUMS", errs)
        self.assertIn("cases_en8.jsonl sha256 != SHA256SUMS", errs)
        self.assertIn("cases_en8.jsonl is not the derivation of dev_v2/cases_en.jsonl", errs)

    @requires("out_split", "out_timeline")
    def test_gold_recomputed_from_out(self):
        self.assertEqual(V.check(out=os.path.join(V.HERE, "out")), [])


if __name__ == "__main__":
    unittest.main()
