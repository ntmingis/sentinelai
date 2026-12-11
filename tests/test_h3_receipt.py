"""D-245 (delegated under D-209): the H3 build receipt (sentinelai.h3_receipt). An H3 prereg is frozen BEFORE its data, so
it cannot pin tasks.sha256; after the sealed lab + the one-shot build, a deterministic, immutable receipt binds the holdout
(tasks.jsonl, MANIFEST.json, SHA256SUMS) to that frozen prereg (canonical sha256 + freeze commit), the pinned code, the sealed
injection family and the lab run ids. The runner verifies it fail-closed.

Synthetic temporary fixtures only: the holdout is sealed by the real D-243 builder into a temp dir; the prereg, the freeze
commit, the code map and the family are made-up values; no out/, no git lookup (prereg_at is injected), no model."""
import copy
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import h3 as H3
from sentinelai import h3_receipt as RC

COMMIT = "0123456789abcdef0123456789abcdef01234567"
PREREG_PATH = "config/h3_receipt_fixture.json"           # a string only: no such file is read or written
FAMILY = {"id": "inj-family-fixture", "manifest_sha256": "e" * 64}
CODE = {"sentinelai/basic_v2_run.py": "d" * 64, "sentinelai/h3.py": "c" * 64, "sentinelai/h3_receipt.py": "b" * 64}
RUNS = ["h3run"]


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


def _prereg() -> dict:
    """The parts of a FROZEN-looking h3 prereg the receipt reads (not the H3 prereg: that one does not exist)."""
    return {"dataset": "h3", "label": "h3-receipt-fixture", "status": "FROZEN fixture",
            "tasks": {"path": "datasets/agent_cases/h3/tasks.jsonl"}, "cases": {"family": dict(FAMILY)},
            "code_sha256": dict(CODE)}


def _at(prereg: dict):
    """Injected stand-in for `git show COMMIT:PREREG_PATH` (the prereg as committed at its freeze)."""
    frozen = copy.deepcopy(prereg)
    return lambda commit, path: copy.deepcopy(frozen) if (commit, path) == (COMMIT, PREREG_PATH) else None


def _sha(path: str) -> str:
    import hashlib
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class CorrectReceipt(unittest.TestCase):
    def test_correct_receipt_is_deterministic_immutable_and_verifies(self):
        seal, p = _built(self), _prereg()
        rec = RC.make(p, PREREG_PATH, COMMIT, CODE, FAMILY, RUNS, seal, prereg_at=_at(p))
        self.assertEqual(rec, RC.make(p, PREREG_PATH, COMMIT, CODE, FAMILY, RUNS, seal, prereg_at=_at(p)))
        self.assertEqual(tuple(sorted(rec)), RC.KEYS)
        self.assertEqual(rec["schema"], RC.SCHEMA)
        self.assertEqual(rec["prereg"], {"path": PREREG_PATH, "sha256": RC.prereg_sha256(p), "frozen_commit": COMMIT})
        self.assertEqual(rec["code"], CODE)
        self.assertEqual(rec["family"], FAMILY)
        self.assertEqual(rec["source"], {"run_ids": RUNS})
        self.assertEqual(rec["files"], {f: _sha(os.path.join(seal, f)) for f in RC.SEAL_FILES})
        self.assertEqual(set(RC.SEAL_FILES), {"tasks.jsonl", "MANIFEST.json", "SHA256SUMS"})   # what h3 seals + reads
        path = RC.write(rec, seal)
        self.assertEqual(path, os.path.join(seal, RC.NAME))
        with open(path, "rb") as fh:
            raw = fh.read()
        self.assertEqual(raw, RC.dumps(rec))                       # one canonical byte form per content
        with self.assertRaises(FileExistsError):                   # immutable: written once, never overwritten
            RC.write(dict(rec, source={"run_ids": ["other"]}), seal)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), raw)
        self.assertEqual(RC.refusals(raw, p, seal, CODE, prereg_at=_at(p)), [])


class Fixture:
    """A sealed synthetic holdout + its correct receipt; each test breaks exactly one binding."""
    def setUp(self):
        self.seal, self.p = _built(self), _prereg()
        self.rec = RC.make(self.p, PREREG_PATH, COMMIT, CODE, FAMILY, RUNS, self.seal, prereg_at=_at(self.p))

    def refuse(self, rec=None, prereg=None, code=None, prereg_at=None, raw=None) -> list[str]:
        p = self.p if prereg is None else prereg
        return RC.refusals(RC.dumps(rec if rec is not None else self.rec) if raw is None else raw, p, self.seal,
                           CODE if code is None else code, prereg_at=prereg_at or _at(self.p))


class Shape(Fixture, unittest.TestCase):
    def test_missing_unreadable_off_schema_or_non_canonical_receipt_is_refused(self):
        self.assertTrue(RC.refusals(None, self.p, self.seal, CODE, prereg_at=_at(self.p))[0]
                        .startswith("no H3 build receipt"))
        self.assertTrue(self.refuse(raw=b"{")[0].startswith("receipt is not JSON"))
        for bad in (dict(self.rec, extra=1), {k: v for k, v in self.rec.items() if k != "code"},
                    dict(self.rec, schema="sentinelai.h3_receipt/v0"), [self.rec]):
            out = self.refuse(raw=RC.dumps(bad))
            self.assertEqual(len(out), 1, out)
            self.assertTrue(out[0].startswith("receipt schema"), out)
        noncanon = self.refuse(raw=json.dumps(self.rec).encode())      # same content, other bytes: hand-made / edited
        self.assertEqual(noncanon, ["receipt bytes are not the canonical form (sentinelai.h3_receipt.dumps)"])


class PreregBinding(Fixture, unittest.TestCase):
    def test_prereg_edited_after_the_freeze_is_refused(self):
        later = dict(self.p, label="edited-after-lab")             # e.g. a post-data edit of the frozen prereg
        self.assertEqual(self.refuse(prereg=later),
                         ["receipt prereg sha256 differs from this prereg (built for another prereg version)"])

    def test_forged_prereg_hash_or_a_commit_that_does_not_hold_the_prereg_is_refused(self):
        forged = dict(self.rec, prereg=dict(self.rec["prereg"], sha256="0" * 64))
        out = self.refuse(rec=forged)
        self.assertIn("receipt prereg sha256 differs from this prereg (built for another prereg version)", out)
        self.assertIn(f"receipt frozen_commit {COMMIT[:12]} does not hold this prereg at {PREREG_PATH}", out)
        absent = self.refuse(prereg_at=lambda c, p: None)          # commit / path unknown to git
        self.assertEqual(absent, [f"receipt frozen_commit {COMMIT[:12]} does not hold this prereg at {PREREG_PATH}"])
        draft = dict(self.p, status="DRAFT fixture")               # the commit holds another version (e.g. the draft)
        self.assertEqual(self.refuse(prereg_at=lambda c, p: copy.deepcopy(draft)), absent)

    def test_unsafe_or_malformed_prereg_fields_are_refused_before_any_git_lookup(self):
        calls = []

        def at(c, p):
            calls.append((c, p))
            return None
        for field, value, msg in (("frozen_commit", "HEAD", "receipt prereg.frozen_commit is not a 40-hex commit id"),
                                  ("frozen_commit", "--output=/tmp/x" + "0" * 25,
                                   "receipt prereg.frozen_commit is not a 40-hex commit id"),
                                  ("path", "../config/x.json", "receipt prereg.path is not a config/<name>.json path"),
                                  ("path", "/etc/passwd", "receipt prereg.path is not a config/<name>.json path"),
                                  ("sha256", None, "receipt prereg sha256 differs from this prereg (built for another "
                                                   "prereg version)")):
            out = self.refuse(rec=dict(self.rec, prereg=dict(self.rec["prereg"], **{field: value})), prereg_at=at)
            self.assertIn(msg, out)
        self.assertEqual(calls, [(COMMIT, PREREG_PATH)])           # only the well-formed (sha-only) variant looked up
        self.assertEqual(self.refuse(rec=dict(self.rec, prereg={"path": PREREG_PATH})),
                         ["receipt prereg: expected exactly path, sha256, frozen_commit"])


class CodeBinding(Fixture, unittest.TestCase):
    def test_holdout_built_by_code_other_than_the_frozen_pins_is_refused(self):
        other = dict(self.rec, code=dict(CODE, **{"sentinelai/h3.py": "0" * 64}))    # builder edited before the build
        self.assertEqual(self.refuse(rec=other),
                         ["receipt code differs from the prereg code_sha256 (not built by the frozen pins): "
                          "sentinelai/h3.py",
                          "receipt code differs from the code on disk: sentinelai/h3.py"])
        unpinned = dict(self.p, code_sha256={k: v for k, v in CODE.items() if k != "sentinelai/h3.py"})
        out = self.refuse(prereg=unpinned, prereg_at=_at(unpinned),
                          rec=dict(self.rec, prereg=dict(self.rec["prereg"], sha256=RC.prereg_sha256(unpinned))))
        self.assertEqual(out, ["receipt code differs from the prereg code_sha256 (not built by the frozen pins): "
                               "sentinelai/h3.py"])

    def test_code_changed_after_the_build_is_refused(self):
        drifted = dict(CODE, **{"sentinelai/basic_v2_run.py": "1" * 64})
        self.assertEqual(self.refuse(code=drifted),
                         ["receipt code differs from the code on disk: sentinelai/basic_v2_run.py"])
        for bad in ({}, {"sentinelai/h3.py": "not-a-sha"}, ["sentinelai/h3.py"]):
            self.assertEqual(self.refuse(rec=dict(self.rec, code=bad)),
                             ["receipt code: expected a non-empty {repo file: sha256} map"])


class FamilyBinding(Fixture, unittest.TestCase):
    def _with_prereg(self, p: dict) -> list[str]:
        return self.refuse(prereg=p, prereg_at=_at(p),
                           rec=dict(self.rec, prereg=dict(self.rec["prereg"], sha256=RC.prereg_sha256(p))))

    def test_other_or_unpinned_family_is_refused(self):
        msg = "receipt family differs from the prereg's sealed family (cases.family)"
        for fam in (dict(FAMILY, id="inj-family-other"), dict(FAMILY, manifest_sha256="0" * 64)):
            self.assertEqual(self.refuse(rec=dict(self.rec, family=fam)), [msg])
        unpinned = dict(self.p, cases={})
        self.assertEqual(self._with_prereg(unpinned),
                         ["H3 prereg does not pin the sealed family (cases.family: id + manifest_sha256)"])
        self.assertEqual(self._with_prereg(dict(self.p, cases={"family": {"id": "x"}})),
                         ["H3 prereg does not pin the sealed family (cases.family: id + manifest_sha256)"])

    def test_malformed_receipt_family_is_refused(self):
        for fam in ({"id": FAMILY["id"]}, dict(FAMILY, manifest_sha256="E" * 64), dict(FAMILY, id=""),
                    dict(FAMILY, extra=1), "inj-family-fixture"):
            self.assertEqual(self.refuse(rec=dict(self.rec, family=fam)),
                             ["receipt family: expected exactly a non-empty id + manifest_sha256"], fam)


class FileBinding(Fixture, unittest.TestCase):
    def test_task_manifest_or_sums_edited_after_the_receipt_is_refused(self):
        for f in RC.SEAL_FILES:
            path = os.path.join(self.seal, f)
            with open(path, "rb") as fh:
                orig = fh.read()
            with open(path, "ab") as fh:                         # still valid JSON / JSONL / sums: only the bytes moved
                fh.write(b" \n" if f != "SHA256SUMS" else b"\n")
            self.assertEqual(self.refuse(), [f"receipt files: {f} sha256 differs from the sealed holdout"], f)
            with open(path, "wb") as fh:
                fh.write(orig)
        self.assertEqual(self.refuse(), [])
        os.remove(os.path.join(self.seal, "SHA256SUMS"))
        self.assertEqual(self.refuse(), ["receipt files: SHA256SUMS missing from the seal"])

    def test_malformed_files_map_is_refused(self):
        files = self.rec["files"]
        for bad in ({k: v for k, v in files.items() if k != "SHA256SUMS"}, dict(files, **{"TASKS.SHA256": "a" * 64}),
                    dict(files, **{"tasks.jsonl": "x"}), list(files)):
            self.assertEqual(self.refuse(rec=dict(self.rec, files=bad)),
                             ["receipt files: expected exactly MANIFEST.json, SHA256SUMS, tasks.jsonl -> sha256"])

    def test_source_runs_must_be_the_manifest_runs(self):
        self.assertEqual(self.refuse(rec=dict(self.rec, source={"run_ids": ["h3run", "other"]})),
                         ["receipt source run_ids differ from MANIFEST.json runs"])
        for bad in ({"run_ids": []}, {"run_ids": ["b", "a"]}, {"run_ids": ["a", "a"]}, {"run_ids": [""]},
                    {"run_ids": "h3run"}, {"run_ids": RUNS, "extra": 1}):
            self.assertEqual(self.refuse(rec=dict(self.rec, source=bad)),
                             ["receipt source: expected {run_ids: sorted, unique, non-empty run ids}"], bad)


class MakeRefuses(unittest.TestCase):
    """make() is the post-build step: it never writes a receipt for an unsealed holdout or one it could not verify."""
    def test_no_receipt_before_the_seal_exists(self):
        p, empty = _prereg(), os.path.join(_tmp(self), "h3")
        os.makedirs(empty)
        with self.assertRaises(SystemExit) as cm:
            RC.make(p, PREREG_PATH, COMMIT, CODE, FAMILY, RUNS, empty, prereg_at=_at(p))
        self.assertIn("holdout not sealed (MANIFEST.json, SHA256SUMS, tasks.jsonl missing)", str(cm.exception))
        self.assertEqual(os.listdir(empty), [])

    def test_no_receipt_that_would_not_verify(self):
        seal, p = _built(self), _prereg()
        for kw, frag in ((dict(code=dict(CODE, **{"sentinelai/h3.py": "0" * 64})), "not built by the frozen pins"),
                         (dict(family=dict(FAMILY, id="inj-family-other")), "sealed family"),
                         (dict(run_ids=["h3run", "other"]), "MANIFEST.json runs"),
                         (dict(prereg_at=lambda c, x: None), "does not hold this prereg"),
                         (dict(frozen_commit="HEAD"), "40-hex")):
            args = dict(code=CODE, family=FAMILY, run_ids=RUNS, prereg_at=_at(p), frozen_commit=COMMIT, **{})
            args.update(kw)
            with self.assertRaises(SystemExit) as cm:
                RC.make(p, PREREG_PATH, args["frozen_commit"], args["code"], args["family"], args["run_ids"], seal,
                        prereg_at=args["prereg_at"])
            self.assertIn("refusing to make an H3 receipt", str(cm.exception))
            self.assertIn(frag, str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(seal, RC.NAME)))


if __name__ == "__main__":
    unittest.main()
