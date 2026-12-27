"""D-324: the kernel lets approved paths out only while the ledger was read well a moment ago, and the ledger is on a disk that no container can fill.
The real kernel is in ``test_v13_gateway_real``, the real disks are in ``lab.ledger_disk.run``."""
from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sentinelai import v13_access_cli as C
from sentinelai import v13_access_snapshot as SNAP
from sentinelai import v13_gateway_budget as B
from sentinelai import v13_ledger as L
from tests import test_v13_access as T
from tests.test_v13_gateway_budget import Case


class Term(Case):
    def left(self):
        """How long the kernel lets approved paths out from now on, by its own two counts. No term: nothing refuses."""
        seconds, end = self.k.term
        return min(self.k.since + seconds - self.t, end - self.wall / B.A.NS)

    def passes(self, seconds, look=lambda: None):
        for _ in range(round(seconds * 10)):
            self.t += 0.1
            self.wall += T.S // 10
            look()

    def test_a_good_reading_begins_a_term_and_the_next_one_prolongs_it(self):
        self.go()
        self.assertEqual((self.k.term[0], self.left()), (30, 30))
        self.go(8)
        self.assertEqual(self.left(), 22)
        self.go(2)
        self.assertEqual(self.left(), 30)

    def test_the_term_is_there_before_the_first_path(self):
        seen = []
        self.b.nft = lambda g, text: (seen.append("term" if "sentinel_term" in text else "path"), self.k.nft(g, text))
        self.go()
        self.assertEqual((seen[0], seen.count("path"), seen[-1]), ("term", 1, "path"))

    def test_a_term_that_ended_does_not_begin_again_with_an_older_reading(self):
        """The program hangs right after a good reading; a person revokes; the old term ends, and only then the program goes on (review of 5f9ad9b, F1)."""
        for pause in (5, 15, 17, 21, 22, 24, 27, 29, 31):
            for revoked in (True, False):
                with self.subTest(pause=pause, revoked=revoked):
                    self.setUp()
                    judge, states, self.hang = self.b.judge, [], False
                    look = lambda: states.append(bool(self.k.elems) and self.left() > 0)

                    def hangs(snapshot, *head):
                        got = judge(snapshot, *head)
                        if self.hang and snapshot is None:
                            self.hang = False
                            self.grants = [] if revoked else self.grants
                            self.passes(pause, look)
                        return got
                    self.b.judge = hangs
                    self.b.take = lambda g: (self.passes(1.5, look), self.take(g))[1]           # Docker takes its time, and what is open meanwhile counts
                    self.go()
                    states.clear()
                    self.hang = True
                    for _ in range(25):
                        self.passes(2, look)
                        self.b.tick()
                        look()
                    self.assertTrue(states[0])
                    if revoked:
                        self.assertNotIn(True, states[states.index(False):])
                    else:
                        self.assertTrue(states[-1])
                        self.assertEqual(False in states, pause > 20)

    def test_a_term_that_comes_too_late_opens_nothing(self):
        """Nobody waited for the answer any more, and the gateway did it all the same, after the end of the term before."""
        self.go()
        late = []

        def slow(gateway, text):
            late.append(text)
            raise B.NotSet("TimeoutError")
        self.b.nft = slow
        self.go(10)
        self.passes(20.5)
        self.assertLessEqual(self.left(), 0)
        with contextlib.suppress(B.Refused):
            self.k.nft("gw", late[0])
        self.assertLessEqual(self.left(), 0)

    def test_a_term_that_came_late_is_not_longer(self):
        """The count without the clock begins when the change arrives; the end by the clock is over before it. Closed is closed for both."""
        self.go(10)
        late = lambda g, text: (self.passes(8), self.k.nft(g, text))
        self.b.nft = late
        self.go(10)
        self.b.nft = self.k.nft
        self.passes(24)
        self.assertLessEqual(self.left(), 0)
        self.assertGreater(self.k.since + self.k.term[0], self.t)
        asked = self.t - 12                                     # by a reading from before the end
        self.b._prolong(asked)
        self.assertLessEqual(self.left(), 0)

    def test_the_end_by_the_clock_is_not_before_the_other_one(self):
        self.wall += T.S * 9 // 10
        self.go()
        self.assertGreaterEqual(self.k.term[1] - self.wall / T.S, self.k.term[0])

    def test_after_an_end_it_asks_at_each_look(self):
        """Nobody knows whether the first one was taken: not ten seconds more for everybody."""
        def lost(gateway, text):
            if "sentinel_term" in text and not text.startswith("delete"):
                raise B.NotSet("TimeoutError")
            self.k.nft(gateway, text)
        self.go()
        self.passes(31)
        self.b.nft = lost
        self.b.tick()
        self.assertLessEqual(self.left(), 0)
        self.b.nft = self.k.nft
        self.go(2)
        self.assertEqual(self.left(), 30)

    def test_after_an_end_the_first_term_is_short_until_the_ledger_was_read_once_more(self):
        """So a revocation that is stored between the reading and the change is found at once, also when the program hangs again."""
        self.go()
        self.unjudged = True
        for _ in range(16):
            self.go(2)
        self.unjudged, judge, reads = False, self.b.judge, []

        def once(snapshot, *head):
            if snapshot is None:
                reads.append(self.left())
                if len(reads) > 1 and reads[-1] > 0:
                    raise OSError(5, "I/O")
            return judge(snapshot, *head)
        self.b.judge = once
        self.go(2)
        self.assertGreater(reads[-1], 0)
        self.assertLessEqual(self.left(), 15)
        self.b.judge = judge
        self.go(2)
        self.assertEqual(self.left(), 30)

    def test_a_program_that_was_started_again_does_not_know_when_the_term_ended(self):
        for wait, first in ((5, True), (29, True), (40, False)):
            with self.subTest(wait):
                self.setUp()
                self.go()
                self.passes(wait)
                seen, self.asked = [], None
                self.start()
                self.b.nft = lambda g, text: ("sentinel_term" in text and seen.append((text.startswith("delete element"), self.k.since + self.k.term[0] > self.t)),
                                              self.k.nft(g, text))
                self.go(0)
                self.assertEqual(seen[0], (True, first))
                self.assertEqual((self.left(), len(self.k.elems)), (30, 1))

    def test_nothing_prolongs_it_but_a_good_reading(self):
        def error(e):
            def judge(*a):
                raise e
            self.b.judge = judge

        def unknown():
            self.b.judge = lambda *a: ({"in_force": None, "unknown": ["roster_unusable"]}, "5:" + "a" * 64)

        def room():
            self.b.room = lambda: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full"))

        def unread():
            self.unread = True

        def changed():
            self.changed = True

        def refused():                          # the revoked entry could not be taken out: then nobody goes on
            self.grants, self.k.fail = [], "refused"
        for name, what in (("disk", lambda: error(OSError(5, "I/O"))), ("sqlite", lambda: error(sqlite3.OperationalError("disk I/O error"))),
                           ("ledger", lambda: error(L.LedgerError("no"))), ("missing", lambda: error(L.LedgerNotFound())), ("unknown", unknown),
                           ("room", room), ("gateway", unread), ("changed", changed), ("kernel", refused)):
            with self.subTest(name):
                self.setUp()
                self.go()
                what()
                for _ in range(15):
                    self.go(2)
                self.assertEqual(self.left(), 0)

    def test_a_revocation_counts_also_when_there_is_no_room_for_the_next_one(self):
        self.go()
        self.b.room = lambda: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full"))
        self.grants = []
        self.assertEqual(self.go(10)[-1:], [("BUDGET_NOT_JUDGED", None)])
        self.assertEqual((self.k.elems, self.said[-1]["reason"]), ({}, ["the ledger cannot take a revocation: OSError 28"]))
        self.assertEqual(self.said[-1]["all_refused_from"], B.A.iso(self.k.term[1] * B.A.NS))

    def test_a_revoked_path_goes_before_anything_is_written(self):
        """A disk that hangs keeps the test for room waiting: what is known to be revoked must be out by then."""
        self.go()
        self.grants, seen = [], []
        self.b.room = lambda: seen.append(dict(self.k.elems))
        self.go(10)
        self.assertEqual(seen, [{}])

    def test_no_room_for_a_minute_takes_the_entries_too(self):
        self.go()
        self.b.room = lambda: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full"))
        for _ in range(29):
            self.go(2)
        self.go(9)
        self.assertEqual(len(self.k.elems), 1)
        self.go(4)
        self.assertEqual(self.k.elems, {})
        self.b.room = lambda: None
        self.go(2)
        self.assertEqual((len(self.k.elems), self.left()), (1, 30))

    def test_a_reading_that_takes_long_counts_from_its_beginning(self):
        judge = self.b.judge

        def slow(snapshot, *head):
            if snapshot is None:
                self.t += self.long
                self.wall += int(self.long * T.S)
            return judge(snapshot, *head)
        self.b.judge, self.long = slow, 7
        self.go()
        self.assertEqual((self.k.term[0], self.left()), (23, 23))
        self.long = 31
        self.k.term = 1000, self.k.term[1]                      # it does not end meanwhile: this is about the reading alone
        before = self.k.term
        self.go(10)
        self.assertEqual(self.k.term, before)

    def test_after_an_error_it_asks_at_each_look(self):
        self.go()
        self.unjudged = True
        self.go(10)
        self.unjudged = False
        self.go(2)
        self.assertEqual((self.asked, self.left()), (self.t, 30))

    def test_errors_for_fifteen_seconds_cut_nobody_off(self):
        """At every phase against the ten seconds between two readings, and the amount goes on where it was."""
        for phase in range(0, 11):
            with self.subTest(phase=phase):
                self.setUp()
                self.go()
                self.out(100, 3)
                low = 30
                for second in range(1, 60):
                    self.t += 1
                    self.wall += T.S
                    self.unjudged = phase < second <= phase + 15
                    if second % 2 == 0:
                        self.b.tick()
                    low = min(low, self.left())
                self.assertGreater(low, 0)
                self.assertEqual((self.left() > 15, self.out(100, 50)), (True, 600))

    def test_it_is_made_again_with_the_policy(self):
        """A policy that is loaded takes every table away. No path may get an amount before the term is there."""
        self.go()
        self.k.load()
        self.k.term, seen = None, []
        self.b.nft = lambda g, text: (seen.append("term" if "sentinel_term" in text else "path"), self.k.nft(g, text))
        self.go()
        self.assertEqual(seen[:1], ["term"])
        self.assertIsNotNone(self.k.term)

    def test_a_term_that_cannot_be_set_gives_nothing(self):
        self.b.nft = lambda g, text: (_ for _ in ()).throw(B.Refused("nft: exit 1")) if "sentinel_term" in text else self.k.nft(g, text)
        self.go()
        self.assertEqual((self.k.term, self.k.elems, [a["what"] for a in self.said]), (None, {}, ["BUDGET_NOT_SET"]))


class Gateway(unittest.TestCase):
    """The line to the gateway, with a ``docker`` and an ``nft`` that write down what they are given."""
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.put(id="a" * 64, rules='{"nftables": []}\n', code="0")
        for name, text in (("docker", """echo "$@" >> $D/calls
if [ "$1" = inspect ]; then cat $D/id; exit; fi
[ -e $D/full ] && exit 128
shift 3; exec "$@\""""), ("nft", """[ -e $D/slow ] && exec sleep 3
if [ "$1" = -j ]; then cat $D/rules; else cat >> $D/got; fi
exit $(cat $D/code)""")):
            (self.d / name).write_text(f"#!/bin/sh\nD={self.d}\n{text}\n", encoding="utf-8")
            (self.d / name).chmod(0o755)
        p = mock.patch.dict(os.environ, {"PATH": f"{self.d}:{os.environ['PATH']}"})
        p.start()
        self.addCleanup(p.stop)
        self.line = B.Line("gw", 1)
        self.addCleanup(self.line.end)

    def put(self, **kw):
        for name, text in kw.items():
            (self.d / name).write_text(text, encoding="utf-8")

    def opened(self):
        return sum(x.startswith("exec") for x in (self.d / "calls").read_text(encoding="utf-8").splitlines())

    def test_one_line_for_everything(self):
        rules = (self.d / "rules").read_text(encoding="utf-8")
        self.assertEqual(self.line.rules("gw"), rules)
        self.put(full="")                                       # from now on Docker can begin nothing in the gateway
        text = "add x\n" * 30_000 + "last without an end"
        self.line.nft("gw", text)
        self.line.nft("gw", "\n\n")
        self.assertEqual((self.d / "got").read_text(encoding="utf-8"), text + "\n\n")
        self.assertEqual((self.line.rules("gw"), self.line.docker(["exec", "a" * 12, "nft", "-j", "list", "ruleset"])), (rules, rules))
        self.put(rules="x" * 500_000)
        self.assertEqual((len(self.line.rules("gw")), self.opened()), (500_000, 1))
        self.assertEqual(self.line.docker(["inspect", "gw"]), "a" * 64)

    def test_an_error_of_nft(self):
        self.put(code="1")
        with self.assertRaises(B.Refused):
            self.line.nft("gw", "x\n")
        with self.assertRaisesRegex(SNAP.SnapshotError, "exit 1"):
            self.line.rules("gw")
        self.assertEqual(self.opened(), 1)

    def test_no_answer(self):
        """Nobody knows whether the change was taken; what comes too late is not the answer to the next question."""
        self.line.rules("gw")
        self.put(slow="")
        for ask, error in ((lambda: self.line.nft("gw", "x\n"), B.NotSet), (lambda: self.line.rules("gw"), SNAP.SnapshotError)):
            with self.assertRaisesRegex(error, "TimeoutError") as e:
                ask()
            self.assertNotIsInstance(e.exception, B.Refused)
        (self.d / "slow").unlink()
        self.assertIn("nftables", self.line.rules("gw"))
        self.assertEqual(self.opened(), 3)

    def test_the_gateway_was_started_again(self):
        self.line.rules("gw")
        self.line.p.kill()
        self.line.p.wait()
        self.assertIn("nftables", self.line.rules("gw"))
        self.line.p.stdin.write(b"x\n")                         # and one that ends only when it is asked
        self.line.p.stdin.close()
        self.assertIn("nftables", self.line.rules("gw"))
        self.line.p.kill()
        self.line.p.wait()
        self.line.nft("gw", "after\n")                          # nothing was sent yet, so a new one may be begun
        self.assertEqual((self.d / "got").read_text(encoding="utf-8"), "after\n")
        self.line.end()
        self.put(full="")
        with self.assertRaises(SNAP.SnapshotError):
            self.line.rules("gw")
        with self.assertRaises(B.NotSet):
            self.line.nft("gw", "x\n")

    def test_another_container_has_the_name(self):
        self.line.rules("gw")
        self.put(id="b" * 64)
        self.line.rules("a" * 12)
        self.assertEqual(self.opened(), 1)
        self.line.rules("b" * 12)
        self.assertEqual((self.opened(), self.line.to), (2, "b" * 64))

    def test_the_line_ends_with_the_program(self):
        code = "import os, sys; from sentinelai import v13_gateway_budget as B; x = B.Line('gw'); x.rules('gw'); print(x.p.pid, flush=True); os.kill(os.getpid(), 9)"
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
        pid = int(p.stdout)
        for _ in range(100):
            try:
                left = Path(f"/proc/{pid}/cmdline").read_bytes()
            except (FileNotFoundError, ProcessLookupError):         # one look: it may end between two
                return
            if not left:
                return
            time.sleep(0.05)
        self.fail("it is still there")


class Disk(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)

    def docker(self, root="/var/lib/docker", mounts=()):
        boxes = [{"Id": "a" * 64, "Mounts": list(mounts)}]
        return lambda args: {"info": root + "\n", "ps": "a" * 64 + "\n", "inspect": json.dumps(boxes)}[args[0]]

    def mount(self, *own):
        """``own`` are on the disk of the ledger."""
        return lambda path: ("8:16" if any(path == p or path.startswith(p + "/") for p in own) else "8:3", "")

    def test_a_ledger_that_no_container_can_reach(self):
        there = [{"Type": "bind", "Source": "/mnt/x", "RW": True}, {"Type": "bind", "Source": "/srv/led", "RW": False}, {"Type": "tmpfs", "Source": "", "RW": True}]
        self.assertIsNone(B.apart("/srv/led/ledger", docker=self.docker(mounts=there), mount=self.mount("/srv/led")))

    def test_a_ledger_on_the_disk_of_the_containers(self):
        self.assertIn("/var/lib/docker", B.apart("/srv/led", docker=self.docker(), mount=self.mount("/srv", "/var/lib/docker")))
        self.assertIn("/data/docker", B.apart("/data/led", docker=self.docker("/data/docker"), mount=self.mount("/data")))
        self.assertIn("/var/lib/containerd", B.apart("/srv/led", docker=self.docker("/data/docker"), mount=self.mount("/srv", "/var/lib/containerd")))

    def test_a_container_with_a_way_to_it(self):
        for source in ("/data/share", "/srv/led", "/srv/led/ledger", "/srv", "/"):       # the same disk; the ledger itself; above it, with all mounts below
            for kind in ("bind", "volume"):
                with self.subTest(source, kind=kind):
                    why = B.apart("/srv/led/ledger", docker=self.docker(mounts=[{"Type": kind, "Source": source, "RW": True}]), mount=self.mount("/srv/led", "/data"))
                    self.assertIn("a" * 12, why)
        self.assertIn("a" * 12, B.apart("/srv/none/led/ledger", docker=self.docker(mounts=[{"Type": "bind", "Source": "/srv/none", "RW": True}]),
                                        mount=self.mount("/srv/none/led")))             # also where this user may not look
        self.assertIsNone(B.apart("/srv/led/ledger", docker=self.docker(mounts=[{"Type": "bind", "Source": "/srv/le", "RW": True}]), mount=self.mount("/srv/led")))

    def test_a_container_with_a_way_to_the_image_below(self):
        """The disk is a file on another disk: whoever may write to that file, or to the device, may change all of the ledger (review of 5f9ad9b, F2)."""
        block, image = self.d / "block", self.d / "images" / "ledger.img"
        image.parent.mkdir()
        image.write_bytes(b"")
        (self.d / "other").mkdir()
        os.symlink(image.parent, self.d / "link")
        os.link(image, self.d / "second")                       # another name for the same file, as a second mount of the same directory gives
        for name in ("7:5/loop", "8:3/slaves", "8:16", "253:0/slaves/sdb1"):
            (block / name).mkdir(parents=True)
        (block / "7:5/loop/backing_file").write_text(f"{image}\n", encoding="utf-8")
        disk = self.d / "sys" / "sdb"
        (disk / "sdb1").mkdir(parents=True)
        (disk / "dev").write_text("8:16\n", encoding="utf-8")
        (disk / "sdb1" / "partition").write_text("1\n", encoding="utf-8")
        (disk / "sdb1" / "dev").write_text("8:17\n", encoding="utf-8")
        os.symlink(disk / "sdb1", block / "8:17")
        (block / "253:0/slaves/sdb1/dev").write_text("8:17\n", encoding="utf-8")
        mount = lambda path: ({"/srv/led/ledger": "7:5"}.get(path) or ("253:0" if path.startswith(str(self.d)) else "8:3"), "")
        nodes = {"/dev/loop5": "7:5", "/dev/sdb": "8:16", "/dev/sdb1": "8:17", "/dev/dm-0": "253:0", "/dev/sdc": "8:32"}

        def ask(source="", device="", **kw):
            box = {"Id": "a" * 64, "Mounts": [{"Type": "bind", "Source": str(source), "RW": True, **kw}] if source else [],
                   "HostConfig": {"Devices": [{"PathOnHost": device}] if device else None}}
            docker = lambda args: {"info": "/var/lib/docker\n", "ps": "a" * 64 + "\n", "inspect": json.dumps([box])}[args[0]]
            with mock.patch.object(B, "BLOCK", str(block), create=True), mock.patch.object(B, "_node", nodes.get, create=True):
                return B.apart("/srv/led/ledger", docker=docker, mount=mount)
        for source in (image.parent, image, self.d, "/", self.d / "link", self.d / "second"):
            with self.subTest(source=str(source)):
                self.assertIn("a" * 12, ask(source) or "")
        for device in ("/dev/loop5", "/dev/sdb", "/dev/sdb1", "/dev/dm-0"):
            with self.subTest(device):
                self.assertIn("a" * 12, ask(device=device) or "")
        for kw in ({"source": self.d / "other"}, {"source": str(image.parent) + "x"}, {"source": image.parent, "RW": False}, {"device": "/dev/sdc"}, {"device": "/dev/none"}):
            with self.subTest(**kw):
                self.assertIsNone(ask(**kw))

    def test_the_devices_that_a_container_was_given(self):
        self.assertIsNone(B._node(str(self.d)))
        self.assertIsNone(B._node("/dev/null"))                 # not a disk
        self.assertIsNone(B._node(str(self.d / "none")))
        with mock.patch.object(os, "stat", lambda p: os.stat_result((0o060660, 0, 0, 0, 0, 0, 0, 0, 0, 0), {"st_rdev": os.makedev(7, 5)})):
            self.assertEqual(B._node("/dev/loop5"), "7:5")

    def test_the_mount_of_a_path(self):
        table = ("20 1 8:3 / / rw - ext4 /dev/a rw\n21 20 8:16 / /my\\040disk rw - ext4 /dev/b rw\n22 20 0:9 / /my\\040disk rw - tmpfs t rw\n24 23 8:18 / /my/in rw - ext4 /dev/d rw\n23 20 8:17 / /my rw - ext4 /dev/c rw\n")
        with mock.patch.object(Path, "read_text", lambda self, **kw: table), mock.patch.object(os.path, "realpath", lambda p: p):
            self.assertEqual([B._mount(p) for p in ("/x", "/my disk/a", "/my disk", "/my/a", "/my disks", "/", "/my/in/a")],
                             [("8:3", "/"), ("0:9", "/my disk"), ("0:9", "/my disk"), ("8:17", "/my"), ("8:3", "/"), ("8:3", "/"), ("8:18", "/my/in")])
        st = os.stat(self.d)
        self.assertEqual(B._mount(str(self.d))[0], f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}")

    def test_only_the_first_approval_begins_a_ledger(self):
        """A disk that is not mounted is an empty directory: a revocation that is stored there says "done" and nobody ever reads it."""
        for f in ("f", "f.sig", "r", "r.sig", "k", "s", "a"):
            (self.d / f).write_text("{}", encoding="utf-8")
        led = self.d / "led"
        kw = ["--roster", str(self.d / "r"), "--root-key", str(self.d / "k")]
        with contextlib.closing(sqlite3.connect(self.d / "bare")) as conn:
            conn.execute("PRAGMA user_version=1")               # a database, and nothing in it
        bare = (self.d / "bare").read_bytes()
        self.assertGreater(len(bare), 0)
        for args in (["add-revoke", *kw, str(self.d / "f")], ["check", "--snapshot", str(self.d / "s"), *kw, "--assets", str(self.d / "a")], ["replay", "sha256:" + "0" * 64]):
            for there in (None, {}, {L.DB_NAME: b""}, {L.DB_NAME: bare}):
                with self.subTest(args[0], there=there), contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                    if there is not None:
                        led.mkdir()
                        for name, content in there.items():
                            (led / name).write_bytes(content)
                    self.assertEqual(C.main([args[0], "--ledger", str(led), *args[1:]]), 2)
                    self.assertIn("ledger_not_found", err.getvalue())
                    self.assertEqual("NOT revoked" in err.getvalue(), args[0] == "add-revoke")
                    self.assertEqual({p.name: p.read_bytes() for p in led.iterdir()} if led.exists() else None, there)
                shutil.rmtree(led, ignore_errors=True)

    def main(self, ledger, apart=lambda p: None):
        args = [x for o in ("roster", "root-key", "assets") for x in ("--" + o, str(self.d / o))]
        with mock.patch.object(B, "alone", lambda *n: []), mock.patch.object(B.SNAP, "_docker", lambda a: "/gw\n"), mock.patch.object(B, "apart", apart), \
                mock.patch.object(B.Budget, "tick", mock.Mock(side_effect=KeyboardInterrupt)), contextlib.redirect_stderr(io.StringIO()) as err:
            return B.main(["--gateway", "gw", "--ledger", str(ledger), "--state", str(self.d / "state"), *args]), err.getvalue()

    def test_the_program_does_not_start_without_a_ledger_of_its_own(self):
        led = self.d / "led"
        code, said = self.main(led)
        self.assertEqual((code, led.exists()), (2, False))
        self.assertIn("ledger_not_found", said)
        L.Ledger(led).close()
        for apart, word in ((lambda p: "it is on the disk of the containers (/x)", "disk of the containers"),
                            (mock.Mock(side_effect=SNAP.SnapshotError("docker info: exit 1")), "docker info")):       # nobody knows: not started either
            code, said = self.main(led, apart)
            self.assertEqual((code, word in said, (self.d / "state").exists()), (2, True, False))
        self.assertEqual(self.main(led)[0], 0)

    def test_reading_writes_nothing_beside_the_ledger_and_nothing_in_the_temp_directory(self):
        led = self.d / "led"
        with contextlib.closing(L.Ledger(led)) as writer:
            before = {p.name: (p.stat().st_mtime_ns, p.stat().st_size) for p in led.iterdir()}
            with mock.patch.object(tempfile, "tempdir", str(self.d / "not there")):
                B._open(str(led)).close()
            self.assertEqual({p.name: (p.stat().st_mtime_ns, p.stat().st_size) for p in led.iterdir()}, before)
            writer.conn.execute("BEGIN EXCLUSIVE")              # and somebody who holds it does not keep it from being read
            B._open(str(led)).close()
            writer.conn.execute("ROLLBACK")

    def test_somebody_writes_while_it_is_copied(self):
        tries, real = [], L.Ledger.open_snapshot
        L.Ledger(self.d / "led").close()

        def busy(root, **kw):
            tries.append(kw)
            if len(tries) <= self.times:
                raise L.SnapshotError("ledger_changed_during_snapshot")
            return real(root, **kw)
        with mock.patch.object(L.Ledger, "open_snapshot", busy):
            self.times = 2
            B._open(str(self.d / "led")).close()
            self.assertEqual(len(tries), 3)
            tries.clear()
            self.times = 9
            with self.assertRaises(L.SnapshotError):
                B._open(str(self.d / "led"))
            self.assertEqual(len(tries), 3)
        with mock.patch.object(L.Ledger, "open_snapshot", side_effect=L.SnapshotError("size_cap")) as other, self.assertRaises(L.SnapshotError):
            B._open(str(self.d / "led"))
        self.assertEqual(other.call_count, 1)

    def test_room_for_a_revocation(self):
        L.has_room(self.d)
        self.assertEqual(list(self.d.iterdir()), [])
        for bad in (self.d / "none", Path("/proc")):
            with self.subTest(str(bad)), self.assertRaises(OSError):
                L.has_room(bad)
        with mock.patch.object(os, "posix_fallocate", side_effect=OSError(errno.ENOSPC, "full")) as asked, self.assertRaises(OSError):
            L.has_room(self.d)
        self.assertGreaterEqual(asked.call_args[0][2], 1 << 20)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("unshare")
                         and subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode == 0, "no mount namespace without root")
    def test_a_disk_that_is_really_full(self):
        """A small file system of its own: it can be read, there is no room, and with room again all is well."""
        code = """
import os, sys
from sentinelai import v13_gateway_budget as B, v13_ledger as L
d = sys.argv[1]
led = L.Ledger(d + "/led"); led.close()
L.has_room(d + "/led")
with open(d + "/fill", "wb", buffering=0) as f:
    try:
        while f.write(b"x" * 512): pass
    except OSError as e:
        print(e.errno)
B._open(d + "/led").close()
print("read")
try:
    L.has_room(d + "/led")
except OSError as e:
    print(e.errno)
os.unlink(d + "/fill")
L.has_room(d + "/led")
print("room")
"""
        p = subprocess.run(["unshare", "-rm", "sh", "-c", 'mount -t tmpfs -o size=4m tmpfs "$1" && exec "$2" -c "$3" "$1"', "-", str(self.d), sys.executable, code],
                           capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
        self.assertEqual((p.stdout.split(), p.returncode), (["28", "read", "28", "room"], 0), p.stderr[-1500:])


if __name__ == "__main__":
    unittest.main()
