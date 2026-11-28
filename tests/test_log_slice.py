"""D-200 (Q-D199-1): log_slice keeps every rotated file and refuses when completeness cannot be proven."""
import json
import os
import tempfile
import unittest

from sentinelai import log_slice as LS


def _rec(sec, serial, txt="x"):
    return f"type=EXECVE msg=audit({sec}.000:{serial}): {txt}\n".encode()


class Slice(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.f = os.path.join(self.d, "audit.log")

    def _w(self, path, data, mode="wb"):
        with open(path, mode) as fh:
            fh.write(data)

    def _mark(self):
        st = os.stat(self.f)
        return f"{st.st_ino} {st.st_size}"

    def _rotate(self):
        """auditd-style: .k -> .k+1, current -> .1, new current."""
        ks = sorted((int(n.rsplit(".", 1)[1]) for n in os.listdir(self.d) if n.startswith("audit.log.")), reverse=True)
        for k in ks:
            os.rename(f"{self.f}.{k}", f"{self.f}.{k + 1}")
        os.rename(self.f, self.f + ".1")
        self._w(self.f, b"")

    def test_no_rotation(self):
        self._w(self.f, _rec(1, 1, "before"))
        m = self._mark()
        self._w(self.f, _rec(2, 2) + _rec(3, 3), "ab")
        data, rep = LS.slice_log(self.f, m, audit=True)
        self.assertEqual(data, _rec(2, 2) + _rec(3, 3))
        self.assertEqual(rep["rotations_in_run"], 0)

    def test_two_rotations_keep_middle_file(self):
        """The E10 case (D-199): the old slice() dropped the middle file."""
        self._w(self.f, _rec(1, 1, "before"))
        m = self._mark()
        self._w(self.f, _rec(2, 2), "ab")
        self._rotate()
        self._w(self.f, _rec(3, 3, "middle"), "ab")
        self._rotate()
        self._w(self.f, _rec(4, 4), "ab")
        data, rep = LS.slice_log(self.f, m, audit=True)
        self.assertEqual(data, _rec(2, 2) + _rec(3, 3, "middle") + _rec(4, 4))
        self.assertEqual(rep["rotations_in_run"], 2)
        self.assertEqual([x["file"] for x in rep["files"]], ["audit.log.2", "audit.log.1", "audit.log"])

    def test_start_rotated_away_refused(self):
        self._w(self.f, _rec(1, 1))
        m = self._mark()
        self._rotate()
        os.remove(self.f + ".1")          # max_log_file_action dropped it
        with self.assertRaises(LS.SliceError):
            LS.slice_log(self.f, m)

    def test_non_contiguous_refused(self):
        self._w(self.f, _rec(1, 1))
        m = self._mark()
        self._rotate()
        self._rotate()
        os.remove(self.f + ".1")
        with self.assertRaises(LS.SliceError):
            LS.slice_log(self.f, m)

    def test_compressed_inside_chain_refused(self):
        self._w(self.f, _rec(1, 1))
        m = self._mark()
        self._rotate()
        self._rotate()
        os.rename(self.f + ".1", self.f + ".1.gz")
        with self.assertRaises(LS.SliceError):
            LS.slice_log(self.f, m)

    def test_truncated_refused(self):
        self._w(self.f, _rec(1, 1) + _rec(2, 2))
        m = self._mark()
        self._w(self.f, _rec(3, 3))       # same inode, smaller
        with self.assertRaises(LS.SliceError):
            LS.slice_log(self.f, m)

    def test_serial_gap_refused(self):
        self._w(self.f, b"")
        m = self._mark()
        self._w(self.f, _rec(10, 100) + _rec(533, 6755), "ab")   # 523 s, serial +6655 (D-199 shape)
        with self.assertRaises(LS.SliceError) as cm:
            LS.slice_log(self.f, m, audit=True, max_serial_jump=100)
        self.assertIn("6655", str(cm.exception))
        data, rep = LS.slice_log(self.f, m, audit=False)       # without --audit only the file chain is checked
        self.assertEqual(len(rep["files"]), 1)

    def test_bad_mark(self):
        self._w(self.f, b"")
        with self.assertRaises(LS.SliceError):
            LS.slice_log(self.f, "abc")

    def test_cli_refusal_writes_no_output(self):
        self._w(self.f, _rec(1, 1))
        m = self._mark()
        self._rotate()
        os.remove(self.f + ".1")
        out, rep = os.path.join(self.d, "out.log"), os.path.join(self.d, "rep.json")
        rc = LS.main(["--file", self.f, "--mark", m, "--out", out, "--report", rep])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(out))
        self.assertIn("refused", json.load(open(rep)))

    def test_cli_ok(self):
        self._w(self.f, b"")
        m = self._mark()
        self._w(self.f, _rec(1, 1), "ab")
        out = os.path.join(self.d, "out.log")
        self.assertEqual(LS.main(["--file", self.f, "--mark", m, "--out", out, "--audit"]), 0)
        self.assertEqual(open(out, "rb").read(), _rec(1, 1))
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
