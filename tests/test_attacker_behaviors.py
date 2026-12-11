"""Tests for sentinelai.attacker_behaviors (D-172): the library check on fake libraries, and the tracked library itself."""
import copy
import os
import tempfile
import unittest

from sentinelai import attacker_behaviors as A

SRC = {"id": "S1", "publisher": "p", "title": "t", "url": "https://example.org/a", "published": "2026-10-30",
       "accessed": "2026-11-26", "read": "TV", "sha256": "a" * 64}
NV = {"id": "S2", "publisher": "p", "title": "t", "url": None, "published": None, "accessed": "2026-11-26",
      "read": "NOT_VERIFIED"}


def beh(i, **kw):
    b = {"id": f"AB{i:02d}", "name": "n", "summary": "s", "evidence": [{"source": "S1", "where": "w"}],
         "attack": [{"id": "T1190", "basis": "inferred"}], "attacker_set_fields": ["prefix"],
         "lab": {"falco": "x", "auditd": "x", "app_log": "x"}, "measurable_now": False}
    b.update(kw)
    return b


def lib(n=15, **kw):
    return {"schema": "sentinelai.attacker_behaviors/v1", "sources": [dict(SRC), dict(NV)],
            "behaviors": [beh(i + 1, **kw) for i in range(n)]}


class TestCheck(unittest.TestCase):
    def test_minimal_valid(self):
        errs, s = A.check(lib(), known_attack={"T1190"})
        self.assertEqual(errs, [])
        self.assertEqual((s["n_behaviors"], s["sources_by_read"]), (15, {"NOT_VERIFIED": 1, "TV": 1}))

    def test_too_few(self):
        self.assertTrue(any("< 15" in e for e in A.check(lib(n=14), None)[0]))

    def test_not_verified_source_is_never_evidence(self):
        errs, _ = A.check(lib(evidence=[{"source": "S2", "where": "w"}]), None)
        self.assertTrue(any("not opened" in e for e in errs))

    def test_opened_source_needs_hash_and_url(self):
        L = lib()
        L["sources"][0]["sha256"] = "abc"
        L["sources"][0]["url"] = "http://insecure"
        errs, _ = A.check(L, None)
        self.assertTrue(any("sha256" in e for e in errs) and any("https" in e for e in errs))

    def test_attack_id_must_be_live_and_have_basis(self):
        errs, _ = A.check(lib(attack=[{"id": "T9999", "basis": "guess"}]), known_attack={"T1190"})
        self.assertTrue(any("not a live technique" in e for e in errs))
        self.assertTrue(any("basis must be" in e for e in errs))

    def test_source_basis_must_appear_in_saved_copy(self):
        with tempfile.TemporaryDirectory() as d:
            old = dict(A.SRC_FILES)
            try:
                A.SRC_FILES["S1"] = ["s1.txt"]
                with open(os.path.join(d, "s1.txt"), "w", encoding="utf-8") as fh:
                    fh.write("mentions T1190 only")
                ok, _ = A.check(lib(attack=[{"id": "T1190", "basis": "source"}]), None, src_dir=d)
                bad, _ = A.check(lib(attack=[{"id": "T1046", "basis": "source"}]), None, src_dir=d)
            finally:
                A.SRC_FILES.clear()
                A.SRC_FILES.update(old)
        self.assertEqual(ok, [])
        self.assertTrue(any("not found in the saved copy" in e for e in bad))

    def test_fields_and_lab(self):
        L = lib(attacker_set_fields=["hostname"])
        del L["behaviors"][0]["lab"]["app_log"]
        errs, _ = A.check(L, None)
        self.assertTrue(any("attacker_set_fields" in e for e in errs))
        self.assertTrue(any("lab.app_log" in e for e in errs))


class TestTrackedLibrary(unittest.TestCase):
    def test_tracked_library_passes(self):
        errs, s = A.check(A.load(), A.attack_ids())
        self.assertEqual(errs, [])
        self.assertGreaterEqual(s["n_behaviors"], 15)

    def test_library_has_no_shell_payload(self):
        # spec only (owner: no attack scripts yet): no shebang, no command substitution, no pipe-to-shell
        txt = open(A.LIB, encoding="utf-8").read()
        for bad in ("#!/", "$(", "| sh", "| bash", "docker exec", "sudo "):
            self.assertNotIn(bad, txt)


if __name__ == "__main__":
    unittest.main()
