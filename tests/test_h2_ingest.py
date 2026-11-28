"""D-188: h2 ingest on SYNTHETIC directories (no lab data): raw record / check, view, pipeline tables, role override."""
import csv
import hashlib
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import e9_ingest as E9I
from sentinelai import h2_ingest as I

RUN = "e1_custom_20261127_120000_h2"


class H2Ingest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.results = os.path.join(self.d, "results")
        self.rd = os.path.join(self.results, RUN)
        os.makedirs(self.rd)
        os.makedirs(os.path.join(self.results, "e1_custom_20261127_115900_h2smoke"))
        os.makedirs(os.path.join(self.results, "e1_custom_20261127_123000_e10"))
        lines = []
        for f in I.RAW_REQUIRED + ("h2_perl_e_1.out",):
            with open(os.path.join(self.rd, f), "w", encoding="utf-8") as fh:
                fh.write(f"synthetic {f}\n")
            data = f"synthetic {f}\n".encode()
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {f}")
        with open(os.path.join(self.rd, "SHA256SUMS"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.rec = os.path.join(self.d, "raw_sha256.json")

    def test_record_then_check(self):
        rec = I.record(self.results, path=self.rec)
        self.assertEqual(rec["run"], RUN)                                   # h2smoke / e10 never picked
        self.assertEqual(len(rec["sha256"]), 5)
        self.assertEqual(I.check_raw(self.results, self.rec), (RUN, []))
        with self.assertRaises(SystemExit):                                 # written once
            I.record(self.results, path=self.rec)
        with open(os.path.join(self.rd, "audit.log"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        self.assertEqual(I.check_raw(self.results, self.rec)[1], ["audit.log: sha256 differs from raw_sha256.json"])

    def test_record_refusals(self):
        with open(os.path.join(self.rd, "runs.csv"), "a", encoding="utf-8") as fh:
            fh.write("x\n")
        with self.assertRaises(SystemExit):                                 # file differs from SHA256SUMS
            I.record(self.results, path=self.rec)
        os.remove(os.path.join(self.rd, "SHA256SUMS"))
        with self.assertRaises(SystemExit):
            I.record(self.results, path=self.rec)
        os.makedirs(os.path.join(self.results, "e1_custom_20261128_000000_h2"))
        with self.assertRaises(SystemExit):                                 # two main runs
            I.find_run(self.results)
        with self.assertRaises(SystemExit):
            I.check_raw(self.results, os.path.join(self.d, "missing.json"))

    def test_view_adds_only_the_main_run(self):
        main_view = os.path.join(self.d, "main_view")
        os.makedirs(main_view)
        os.symlink("/nonexistent/e1_custom_20261021_010337", os.path.join(main_view, "e1_custom_20261021_010337"))
        names = I.make_view(main_view, os.path.join(self.d, "view"), self.results, RUN)
        self.assertEqual(names, ["e1_custom_20261021_010337", RUN])
        os.symlink("/x", os.path.join(main_view, "e1_custom_20261127_123000_e10"))
        with self.assertRaises(SystemExit):
            I.make_view(main_view, os.path.join(self.d, "view2"), self.results, RUN)

    def test_pipeline_uses_h2_tables_only_change(self):
        a, b = E9I.pipeline_cmds("py", "out_h2"), I.pipeline_cmds("py", "out_h2")
        diff = [(x, y) for ca, cb in zip(a, b) for x, y in zip(ca, cb) if x != y]
        self.assertEqual(sorted(y for _x, y in diff), sorted(I.CFG.values()))
        for p in I.CFG.values():
            self.assertTrue(os.path.exists(os.path.join(I.HERE, p)), p)

    def test_role_override(self):
        sp = os.path.join(self.d, "out", "split")
        os.makedirs(sp)
        with open(os.path.join(sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"run_roles": {RUN: "test", "old": "train"}}, fh)
        rows = [{"run_id": RUN, "role": "test", "y": "0", "dev": "0"}, {"run_id": RUN, "role": "test", "y": "1", "dev": "0"},
                {"run_id": "old", "role": "train", "y": "0", "dev": "1"}]
        with open(os.path.join(sp, "split.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        rec = I.override_roles(os.path.join(self.d, "out"), RUN)
        self.assertEqual(rec["windows"], {"val": 1, "unused_positive": 1, "excluded": 0})
        with open(os.path.join(sp, "split.csv"), encoding="utf-8") as fh:
            got = list(csv.DictReader(fh))
        self.assertEqual([r["role"] for r in got], ["val", "unused_positive", "train"])
        with self.assertRaises(SystemExit):                                  # only from 'test'
            I.override_roles(os.path.join(self.d, "out"), RUN)

    def test_verify_ignores_only_h2_lines(self):
        m, o = os.path.join(self.d, "m"), os.path.join(self.d, "o")
        for root, extra in ((m, ""), (o, f"{RUN}:inc1,x\n")):
            os.makedirs(os.path.join(root, "t"))
            with open(os.path.join(root, "t", "f.csv"), "w", encoding="utf-8") as fh:
                fh.write("h\nold:inc1,y\n" + extra)
        self.assertTrue(I.verify(m, o, RUN, files=("t/f.csv",), whole=())["t/f.csv"]["identical"])
        with open(os.path.join(o, "t", "f.csv"), "a", encoding="utf-8") as fh:
            fh.write("old:inc2,z\n")
        self.assertFalse(I.verify(m, o, RUN, files=("t/f.csv",), whole=())["t/f.csv"]["identical"])


if __name__ == "__main__":
    unittest.main()
