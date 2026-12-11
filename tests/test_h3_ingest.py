"""Q-D249-3: h3 ingest on SYNTHETIC directories only (no lab data, no out/): run discovery, raw record / check, view,
pipeline tables, run-set-aware verify, role override, counts / render, and the `all` flow with a fake runner."""
import csv
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sentinelai import h2_ingest as H2I
from sentinelai import h3_ingest as I

H3 = "e1_custom_20261210_120000_h3"
H3B = "e2_custom_20261210_130000_h3b"
H3_FILES = I.RAW_REQUIRED + ("h3_perl_e_1.out",)
H3B_FILES = I.RAW_REQUIRED_H3B + ("h3b_extra.out",)


def _write_run(results: str, name: str, files, sums: bool = True) -> str:
    rd = os.path.join(results, name)
    os.makedirs(rd)
    lines = []
    for f in files:
        data = f"synthetic {name} {f}\n".encode()
        with open(os.path.join(rd, f), "wb") as fh:
            fh.write(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {f}")
    if sums:
        with open(os.path.join(rd, "SHA256SUMS"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return rd


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.results = os.path.join(self.d, "results")
        os.makedirs(self.results)
        self.rec = os.path.join(self.d, "bench", "raw_sha256.json")

    def lab(self, h3_sums=True, h3b_sums=True, h3b_files=H3B_FILES):
        self.rd3 = _write_run(self.results, H3, H3_FILES, h3_sums)
        self.rd3b = _write_run(self.results, H3B, h3b_files, h3b_sums)
        os.makedirs(os.path.join(self.results, "e1_custom_20261210_115900_h3smoke"))
        os.makedirs(os.path.join(self.results, "e2_custom_20261210_115950_h3smoke"))


class FindRuns(Base):
    def test_exactly_one_of_each_and_smoke_excluded(self):
        self.lab()
        self.assertEqual(I.find_runs(self.results), {"h3": H3, "h3b": H3B})

    def test_other_lab_runs_are_ignored(self):
        # Hermes review (D-251): the real ../results holds many earlier e1_/e2_custom runs (h2, e2, e9, e10 ...).
        self.lab()
        for n in ("e2_custom_20261101_090000", "e2_custom_20261127_120000_e10", "e1_custom_20261127_112324_h2",
                  "e1_custom_20261127_100000_h2smoke"):
            os.makedirs(os.path.join(self.results, n))
        self.assertEqual(I.find_runs(self.results), {"h3": H3, "h3b": H3B})

    def test_missing_either_refuses(self):
        os.makedirs(os.path.join(self.results, H3))
        with self.assertRaises(I.IngestError):                       # h3b missing
            I.find_runs(self.results)
        shutil.rmtree(os.path.join(self.results, H3))
        os.makedirs(os.path.join(self.results, H3B))
        with self.assertRaises(I.IngestError):                       # h3 missing
            I.find_runs(self.results)

    def test_smoke_only_is_missing(self):
        os.makedirs(os.path.join(self.results, "e1_custom_20261210_115900_h3smoke"))
        os.makedirs(os.path.join(self.results, "e2_custom_20261210_115950_h3smoke"))
        with self.assertRaises(I.IngestError):
            I.find_runs(self.results)

    def test_duplicates_refuse(self):
        self.lab()
        os.makedirs(os.path.join(self.results, "e1_custom_20261211_000000_h3"))
        with self.assertRaises(I.IngestError):
            I.find_runs(self.results)
        shutil.rmtree(os.path.join(self.results, "e1_custom_20261211_000000_h3"))
        os.makedirs(os.path.join(self.results, "e2_custom_20261211_000000_h3b"))
        with self.assertRaises(I.IngestError):
            I.find_runs(self.results)

    def test_ingest_error_is_systemexit(self):
        self.assertTrue(issubclass(I.IngestError, SystemExit))


class Record(Base):
    def test_record_writes_both_runs_once(self):
        self.lab()
        rec = I.record(self.results, path=self.rec)
        self.assertEqual({k: v["run"] for k, v in rec["runs"].items()}, {"h3": H3, "h3b": H3B})
        self.assertEqual(len(rec["runs"]["h3"]["sha256"]), 5)
        self.assertEqual(len(rec["runs"]["h3b"]["sha256"]), 5)
        with open(self.rec, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["runs"]["h3b"]["sha256"], rec["runs"]["h3b"]["sha256"])
        want = hashlib.sha256(f"synthetic {H3B} e2_runs.csv\n".encode()).hexdigest()
        self.assertEqual(rec["runs"]["h3b"]["sha256"]["e2_runs.csv"], want)
        self.assertEqual(rec["runs"]["h3"]["sums_file_sha256"], H2I.E9I._sha(os.path.join(self.rd3, "SHA256SUMS")))
        with self.assertRaises(I.IngestError):                       # written once
            I.record(self.results, path=self.rec)

    def _refuses(self):
        with self.assertRaises(I.IngestError):
            I.record(self.results, path=self.rec)
        self.assertFalse(os.path.exists(self.rec))                   # nothing written on refusal
        self.assertFalse(os.path.exists(os.path.dirname(self.rec)))

    def test_refuses_without_sha256sums_in_either_run(self):
        self.lab(h3_sums=False)
        self._refuses()
        shutil.rmtree(self.results)
        os.makedirs(self.results)
        self.lab(h3b_sums=False)
        self._refuses()

    def test_main_run_must_list_the_four_raw_files(self):
        self.lab()
        path = os.path.join(self.rd3, "SHA256SUMS")
        with open(path, encoding="utf-8") as fh:
            keep = [ln for ln in fh if not ln.rstrip().endswith("audit.log")]
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(keep)
        self._refuses()

    def test_h3b_requires_the_e2_layout(self):
        # D-252: the real h3b run (run_e2.sh) writes e2_runs.csv, NOT runs.csv, plus audit.log / falco_events.json / versions.txt
        self.assertEqual(I.RAW_REQUIRED_H3B, ("e2_runs.csv", "falco_events.json", "audit.log", "versions.txt"))
        self.lab(h3b_files=I.RAW_REQUIRED_H3B)
        self.assertEqual(len(I.record(self.results, path=self.rec)["runs"]["h3b"]["sha256"]), 4)

    def test_h3b_with_runs_csv_instead_of_e2_runs_csv_refuses(self):
        self.lab(h3b_files=("runs.csv", "falco_events.json", "audit.log", "versions.txt"))
        self._refuses()

    def test_h3b_missing_required_refuses(self):
        self.lab(h3b_files=("e2_runs.csv", "versions.txt", "other.out"))
        self._refuses()

    def test_sha_mismatch_refuses_for_each_run(self):
        self.lab()
        with open(os.path.join(self.rd3b, "e2_runs.csv"), "a", encoding="utf-8") as fh:
            fh.write("x\n")
        self._refuses()
        with open(os.path.join(self.rd3b, "e2_runs.csv"), "w", encoding="utf-8") as fh:
            fh.write(f"synthetic {H3B} e2_runs.csv\n")                  # restored
        with open(os.path.join(self.rd3, "h3_perl_e_1.out"), "a", encoding="utf-8") as fh:
            fh.write("x\n")
        self._refuses()

    def test_listed_file_missing_on_disk_refuses(self):
        self.lab()
        os.remove(os.path.join(self.rd3, "h3_perl_e_1.out"))
        self._refuses()

    def test_sums_path_traversal_refuses(self):
        self.lab()
        outside = os.path.join(self.results, "outside.txt")
        with open(outside, "wb") as fh:
            fh.write(b"o")
        with open(os.path.join(self.rd3b, "SHA256SUMS"), "a", encoding="utf-8") as fh:
            fh.write(hashlib.sha256(b"o").hexdigest() + "  ../outside.txt\n")
        self._refuses()


class CheckRaw(Base):
    def setUp(self):
        super().setUp()
        self.lab()
        I.record(self.results, path=self.rec)

    def test_clean(self):
        self.assertEqual(I.check_raw(self.results, self.rec), ({"h3": H3, "h3b": H3B}, []))

    def test_no_record_refuses(self):
        with self.assertRaises(I.IngestError):
            I.check_raw(self.results, os.path.join(self.d, "missing.json"))

    def test_tamper_in_either_run_is_listed(self):
        with open(os.path.join(self.rd3, "audit.log"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        with open(os.path.join(self.rd3b, "versions.txt"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        _runs, bad = I.check_raw(self.results, self.rec)
        self.assertEqual(sorted(bad), sorted([f"{H3}/audit.log: sha256 differs from raw_sha256.json",
                                              f"{H3B}/versions.txt: sha256 differs from raw_sha256.json"]))

    def test_missing_file_is_listed(self):
        os.remove(os.path.join(self.rd3b, "e2_runs.csv"))
        self.assertEqual(I.check_raw(self.results, self.rec)[1],
                         [f"{H3B}/e2_runs.csv: missing (recorded in raw_sha256.json)"])

    def test_sums_file_itself_is_pinned(self):
        with open(os.path.join(self.rd3, "SHA256SUMS"), "a", encoding="utf-8") as fh:
            fh.write("\n")
        self.assertEqual(I.check_raw(self.results, self.rec)[1],
                         [f"{H3}/SHA256SUMS: sha256 differs from raw_sha256.json"])

    def test_a_different_run_than_recorded_is_a_problem(self):
        shutil.move(self.rd3b, os.path.join(self.results, "e2_custom_20261212_000000_h3b"))
        _runs, bad = I.check_raw(self.results, self.rec)
        self.assertTrue(any("not the recorded run" in b for b in bad), bad)

    def test_extra_run_refuses(self):
        os.makedirs(os.path.join(self.results, "e1_custom_20261212_000000_h3"))
        with self.assertRaises(I.IngestError):
            I.check_raw(self.results, self.rec)


class View(Base):
    def setUp(self):
        super().setUp()
        self.lab()
        self.mv = os.path.join(self.d, "main_view")
        os.makedirs(self.mv)
        os.symlink("/nonexistent/e1_custom_20261021_010337", os.path.join(self.mv, "e1_custom_20261021_010337"))
        self.runs = {"h3": H3, "h3b": H3B}

    def test_view_is_main_view_plus_both_runs(self):
        view = os.path.join(self.d, "view")
        names = I.make_view(self.mv, view, self.results, self.runs)
        self.assertEqual(names, ["e1_custom_20261021_010337", H3, H3B])
        self.assertEqual(sorted(os.listdir(view)), sorted(names))
        self.assertEqual(os.readlink(os.path.join(view, H3B)), os.path.abspath(os.path.join(self.results, H3B)))
        self.assertEqual(os.readlink(os.path.join(view, "e1_custom_20261021_010337")),
                         "/nonexistent/e1_custom_20261021_010337")
        I.make_view(self.mv, view, self.results, self.runs)               # idempotent: stale links replaced
        self.assertEqual(sorted(os.listdir(view)), sorted(names))

    def test_refuses_any_h3_entry_already_in_main_view(self):
        for i, n in enumerate(("e1_custom_20261201_000000_h3", "e2_custom_20261201_000000_h3b",
                               "e1_custom_20261201_000000_h3smoke")):
            os.symlink("/x", os.path.join(self.mv, n))
            with self.assertRaises(I.IngestError, msg=n):
                I.make_view(self.mv, os.path.join(self.d, f"view{i}"), self.results, self.runs)
            os.remove(os.path.join(self.mv, n))
            self.assertFalse(os.path.exists(os.path.join(self.d, f"view{i}")), n)   # refused before creating anything


class PipelineAndVerify(Base):
    def test_pipeline_is_the_h2_chain(self):
        self.assertEqual(I.pipeline_cmds("py", "out_h3"), H2I.pipeline_cmds("py", "out_h3"))
        flat = [x for c in I.pipeline_cmds("py", "out_h3") for x in c]
        for p in I.CFG.values():
            self.assertIn(p, flat)
            self.assertTrue(os.path.exists(os.path.join(I.HERE, p)), p)
        self.assertEqual(I.CFG, H2I.CFG)
        self.assertTrue(any("out_h3/results_view" in x for x in flat))

    def test_lines_without_drops_every_given_run(self):
        p = os.path.join(self.d, "f.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(f"h\nold:1\n{H3}:a\n{H3B}:b\nx {H3} y\n")
        keep = hashlib.sha256(b"h\nold:1\n").hexdigest()
        self.assertEqual(I.lines_without(p, {H3, H3B}), (keep, 2))
        self.assertEqual(I.lines_without(p, {H3})[1], 3)                 # only that run's lines
        self.assertEqual(I.lines_without(p, set())[1], 5)

    def _pair(self, main_extra="", out_extra=""):
        m, o = os.path.join(self.d, "m"), os.path.join(self.d, "o")
        for root, extra in ((m, main_extra), (o, out_extra)):
            os.makedirs(os.path.join(root, "t"), exist_ok=True)
            with open(os.path.join(root, "t", "f.csv"), "w", encoding="utf-8") as fh:
                fh.write("h\nold:inc1,y\n" + extra)
        return m, o

    def _v(self, m, o):
        return I.verify(m, o, {H3, H3B}, files=("t/f.csv",), whole=())["t/f.csv"]

    def test_difference_only_in_h3_lines_passes(self):
        m, o = self._pair("", f"{H3}:inc1,x\n{H3B}:inc2,z\n")
        v = self._v(m, o)
        self.assertTrue(v["identical"])
        self.assertEqual((v["lines_main"], v["lines_h3_root"]), (2, 2))

    def test_difference_in_non_h3_line_fails(self):
        m, o = self._pair("", f"{H3}:inc1,x\nold:inc2,z\n")
        self.assertFalse(self._v(m, o)["identical"])
        m, o = self._pair("old:inc3,q\n", "")
        self.assertFalse(self._v(m, o)["identical"])

    def test_both_runs_are_ignored_not_just_one(self):
        m, o = self._pair("", f"{H3B}:inc2,z\n")
        self.assertTrue(self._v(m, o)["identical"])
        self.assertFalse(I.verify(m, o, {H3}, files=("t/f.csv",), whole=())["t/f.csv"]["identical"])

    def test_whole_files_compared_by_sha(self):
        m, o = self._pair()
        for root, txt in ((m, "a"), (o, "a")):
            with open(os.path.join(root, "w.json"), "w", encoding="utf-8") as fh:
                fh.write(txt)
        self.assertTrue(I.verify(m, o, {H3, H3B}, files=(), whole=("w.json",))["w.json"]["identical"])
        with open(os.path.join(o, "w.json"), "w", encoding="utf-8") as fh:
            fh.write("b")
        self.assertFalse(I.verify(m, o, {H3, H3B}, files=(), whole=("w.json",))["w.json"]["identical"])


class Roles(Base):
    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.d, "out")
        self.sp = os.path.join(self.out, "split")
        os.makedirs(self.sp)
        self.write({H3: "test", H3B: "test", "old": "train"})

    def write(self, roles):
        with open(os.path.join(self.sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"run_roles": roles}, fh)
        rows = [{"run_id": H3, "role": roles[H3], "y": "0", "dev": "0"}, {"run_id": H3, "role": roles[H3], "y": "1", "dev": "0"},
                {"run_id": H3B, "role": roles[H3B], "y": "0", "dev": "0"}, {"run_id": H3B, "role": roles[H3B], "y": "0", "dev": "0"},
                {"run_id": "old", "role": "train", "y": "0", "dev": "1"}]
        with open(os.path.join(self.sp, "split.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    def raw_split(self):
        with open(os.path.join(self.sp, "split.csv"), encoding="utf-8") as fh:
            return fh.read()

    def split(self):
        with open(os.path.join(self.sp, "split.csv"), encoding="utf-8") as fh:
            return list(csv.DictReader(fh))

    def test_both_runs_become_val(self):
        rec = I.override_roles(self.out, {"h3": H3, "h3b": H3B})
        self.assertEqual(rec["windows"], {H3: {"val": 1, "unused_positive": 1, "excluded": 0},
                                          H3B: {"val": 2, "unused_positive": 0, "excluded": 0}})
        self.assertEqual([(r["role"], r["dev"]) for r in self.split()],
                         [("val", "1"), ("unused_positive", "1"), ("val", "1"), ("val", "1"), ("train", "1")])
        with open(os.path.join(self.sp, "split_manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["run_roles"], {H3: "val", H3B: "val", "old": "train"})
        with open(os.path.join(self.sp, "h3_role_override.json"), encoding="utf-8") as fh:
            saved = json.load(fh)
        self.assertEqual((saved["runs"], saved["role_at_fit"], saved["role_after"]), ([H3, H3B], "test", "val"))
        self.assertFalse(os.path.exists(os.path.join(self.sp, "h2_role_override.json")))

    def test_refuses_unless_both_were_test_and_changes_nothing(self):
        for roles in ({H3: "test", H3B: "train", "old": "train"}, {H3: "val", H3B: "test", "old": "train"}):
            self.write(roles)
            before = self.raw_split()
            with self.assertRaises(I.IngestError):
                I.override_roles(self.out, {"h3": H3, "h3b": H3B})
            self.assertEqual(self.raw_split(), before)
            self.assertFalse(os.path.exists(os.path.join(self.sp, "h3_role_override.json")))

    def test_second_application_refuses(self):
        I.override_roles(self.out, {"h3": H3, "h3b": H3B})
        with self.assertRaises(I.IngestError):
            I.override_roles(self.out, {"h3": H3, "h3b": H3B})

    def test_run_absent_from_manifest_refuses(self):
        with open(os.path.join(self.sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"run_roles": {H3: "test"}}, fh)
        with self.assertRaises(I.IngestError):
            I.override_roles(self.out, {"h3": H3, "h3b": H3B})


def _csv(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def _gt(out, h3=True):
    old_t = {"run_id": "old", "trial_id": "o1", "label": "malicious", "link_method": "marker", "n_linked_incidents": "1"}
    _csv(os.path.join(out, "ground_truth", "trials.csv"),
         ([{"run_id": H3, "trial_id": "t1", "label": "malicious", "link_method": "marker", "n_linked_incidents": "1"},
           {"run_id": H3, "trial_id": "t2", "label": "malicious", "link_method": "none", "n_linked_incidents": "0"},
           {"run_id": H3B, "trial_id": "b1", "label": "benign", "link_method": "marker", "n_linked_incidents": "1"}]
          if h3 else []) + [old_t])
    _csv(os.path.join(out, "ground_truth", "incident_labels.csv"),
         ([{"run_id": H3, "label": "malicious"}, {"run_id": H3B, "label": "benign"}, {"run_id": H3B, "label": "benign"}]
          if h3 else []) + [{"run_id": "old", "label": "malicious"}])


class CountsRender(Base):
    def test_counts_per_run(self):
        out = os.path.join(self.d, "out")
        _gt(out)
        c = I.counts(out, {"h3": H3, "h3b": H3B})
        self.assertEqual(c["h3"], {"trials": 2, "trial_labels": {"malicious": 2}, "link_methods": {"marker": 1, "none": 1},
                                   "unlinked_trials": ["t2"], "incidents": 1, "incident_labels": {"malicious": 1}})
        self.assertEqual((c["h3b"]["trials"], c["h3b"]["incidents"], c["h3b"]["incident_labels"]),
                         (1, 2, {"benign": 2}))

    def _res(self, **kw):
        res = {"runs": {"h3": H3, "h3b": H3B}, "out": "out_h3", "date": "2026-12-10", "raw_errors": [], "view_entries": 40,
               "verify": {"t/f.csv": {"identical": True, "lines_main": 3, "lines_h3_root": 3}}, "verify_pass": True,
               "verify_post": {}, "roles": {"windows": {H3: {"val": 1}, H3B: {"val": 2}}},
               "h3": {"trials": 2, "trial_labels": {"malicious": 2}, "link_methods": {"marker": 2}, "unlinked_trials": [],
                      "incidents": 1, "incident_labels": {"malicious": 1}},
               "h3b": {"trials": 1, "trial_labels": {"benign": 1}, "link_methods": {"marker": 1}, "unlinked_trials": [],
                       "incidents": 2, "incident_labels": {"benign": 2}}}
        res.update(kw)
        return res

    def test_render_is_counts_only_with_generated_header(self):
        md = I.render(self._res(incident_text="SECRET-PAYLOAD"))         # unknown keys never reach the report
        self.assertTrue(md.startswith("<!-- generated by sentinelai.h3_ingest; do not edit by hand -->\n"))
        for needle in (H3, H3B, "PASS", "`t/f.csv`", "trials 2", "trials 1", "incidents 2", "h3_role_override.json"):
            self.assertIn(needle, md)
        self.assertNotIn("SECRET-PAYLOAD", md)
        self.assertIn("FAIL", I.render(self._res(verify_pass=False)))
        self.assertIn("differs", I.render(self._res(raw_errors=["x: sha256 differs"])))


class AllFlow(Base):
    """`all` with a fake runner: the pipeline outputs are pre-built synthetic files, no subprocess ever runs."""

    def setUp(self):
        super().setUp()
        self.lab()
        I.record(self.results, path=self.rec)
        self.main_out, self.out = os.path.join(self.d, "out"), os.path.join(self.d, "out_h3")
        os.makedirs(os.path.join(self.main_out, "results_view"))
        os.symlink("/nonexistent/old", os.path.join(self.main_out, "results_view", "old"))
        self.files = I.E9I.COMPARE_FILTERED + ("sigma/hits.tsv", "findings/findings.jsonl")
        for root, extra in ((self.main_out, ""), (self.out, f"{H3}:x\n{H3B}:y\n")):
            for f in self.files:
                os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
                with open(os.path.join(root, f), "w", encoding="utf-8") as fh:
                    fh.write("h\nold:1\n" + extra)
            for f in I.E9I.COMPARE_WHOLE:
                os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
                with open(os.path.join(root, f), "w", encoding="utf-8") as fh:
                    fh.write("same")
        _gt(self.out)
        _gt(self.main_out, h3=False)
        sp = os.path.join(self.out, "split")
        with open(os.path.join(sp, "split_manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"run_roles": {H3: "test", H3B: "test", "old": "train"}}, fh)
        old = {"run_id": "old", "role": "train", "y": "0", "dev": "1"}
        _csv(os.path.join(sp, "split.csv"), [{"run_id": H3, "role": "test", "y": "0", "dev": "0"},
                                             {"run_id": H3B, "role": "test", "y": "0", "dev": "0"}, old])
        _csv(os.path.join(self.main_out, "split", "split.csv"), [old])
        self.calls = []

    def run_all(self):
        return I.ingest(self.main_out, self.out, self.results, "py", runner=lambda cmd, log: self.calls.append(cmd),
                        raw_path=self.rec)

    def test_happy_path(self):
        res = self.run_all()
        self.assertTrue(res["verify_pass"])
        self.assertEqual(res["runs"], {"h3": H3, "h3b": H3B})
        self.assertEqual(self.calls, I.pipeline_cmds("py", self.out) + I.E9I.post_cmds("py", self.out))
        self.assertEqual(res["view_entries"], 3)
        self.assertEqual((res["h3"]["trials"], res["h3b"]["trials"]), (2, 1))
        with open(os.path.join(self.out, "split", "split_manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["run_roles"][H3B], "val")
        self.assertTrue(os.path.exists(os.path.join(self.out, "split", "h3_role_override.json")))
        self.assertEqual(sorted(os.listdir(os.path.join(self.out, "results_view"))), sorted(["old", H3, H3B]))

    def test_raw_problem_refuses_before_anything_runs(self):
        shutil.rmtree(self.out)
        with open(os.path.join(self.rd3b, "e2_runs.csv"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        with self.assertRaises(I.IngestError):
            self.run_all()
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(self.out))

    def test_no_record_refuses(self):
        os.remove(self.rec)
        with self.assertRaises(I.IngestError):
            self.run_all()
        self.assertEqual(self.calls, [])

    def test_non_h3_difference_fails_verify_and_skips_roles_and_post(self):
        with open(os.path.join(self.out, "features/windows.csv"), "a", encoding="utf-8") as fh:
            fh.write("old:2\n")
        res = self.run_all()
        self.assertFalse(res["verify_pass"])
        self.assertEqual(self.calls, I.pipeline_cmds("py", self.out))
        self.assertNotIn("roles", res)
        self.assertFalse(os.path.exists(os.path.join(self.out, "split", "h3_role_override.json")))


class Cli(Base):
    def test_record_and_all_cli(self):
        import contextlib
        import io
        self.lab()
        bench = os.path.join(self.d, "bench")
        fake = {"verify_pass": True, "runs": {"h3": H3, "h3b": H3B}, "out": "out_h3", "date": "d", "raw_errors": [],
                "view_entries": 1, "verify": {}, "verify_post": {}, "roles": {"windows": {}},
                "h3": {"trials": 1, "trial_labels": {}, "link_methods": {}, "unlinked_trials": [], "incidents": 0,
                       "incident_labels": {}},
                "h3b": {"trials": 2, "trial_labels": {}, "link_methods": {}, "unlinked_trials": [], "incidents": 0,
                        "incident_labels": {}}}
        out = os.path.join(self.d, "out_h3")
        with mock.patch.object(I, "RAW_SHA", self.rec), mock.patch.object(I, "BENCH", bench), \
                mock.patch.object(I, "INGEST_MD", os.path.join(bench, "INGEST.md")), \
                mock.patch.object(I, "ingest", return_value=fake) as ing:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(I.main(["record", "--results", self.results]), 0)
            self.assertTrue(os.path.exists(self.rec))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(I.main(["all", "--results", self.results, "--out", out]), 0)
            self.assertEqual(json.loads(buf.getvalue()), {"verify_pass": True, "h3": fake["h3"], "h3b": fake["h3b"]})
            self.assertEqual(ing.call_args.args[:4], ("out", out, self.results, ".venv/bin/python"))
            self.assertTrue(os.path.exists(os.path.join(out, "ingest.json")))
            self.assertFalse(os.path.exists(os.path.join(bench, "INGEST.md")))          # only with --publish
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(I.main(["all", "--results", self.results, "--out", out, "--publish"]), 0)
            with open(os.path.join(bench, "INGEST.md"), encoding="utf-8") as fh:
                self.assertTrue(fh.read().startswith("<!-- generated by sentinelai.h3_ingest"))
            fake["verify_pass"] = False
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(I.main(["all", "--results", self.results, "--out", out]), 1)

    def test_defaults(self):
        import argparse
        self.assertEqual(I.build_parser().parse_args(["all"]).out, "out_h3")
        a = I.build_parser().parse_args(["all"])
        self.assertEqual((a.main_out, a.results, a.py, a.publish), ("out", "../results", ".venv/bin/python", False))
        self.assertIsInstance(I.build_parser(), argparse.ArgumentParser)


if __name__ == "__main__":
    unittest.main()
