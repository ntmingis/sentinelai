"""The amounts at the gateway (D-318) against a small kernel that does what nft 1.0.2 and Linux 6.8 did in a private network namespace: a change
is taken as a whole or not at all, a counter lets a packet out while the sum with it stays below the amount, and "used" never shows more."""
from __future__ import annotations

import contextlib
import io
import ipaddress
import itertools
import json
import random
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinelai import v13_access as A
from sentinelai import v13_access_log as LOG
from sentinelai import v13_access_snapshot as SNAP
from sentinelai import v13_gateway_budget as B
from tests import test_v13_access as T

S = T.S
DST2 = T.ip(10, 9, 3, 6)
NAME = r"[A-Za-z][A-Za-z0-9_]*"
# written out here once more, as CLOSE below: what the real kernel makes of it is in test_v13_gateway_real
TERM = re.escape("""add table inet sentinel_term
delete table inet sentinel_term
table inet sentinel_term {
  set checked { type nf_proto; flags timeout; elements = { ipv4 timeout @s } }
  chain forward {
    type filter hook forward priority 5; policy accept;
    meta time >= @ counter drop
    meta nfproto != @checked counter drop
  }
}
""").replace("@s", r"(\d+)s").replace(">=\\ @", r">=\ (\d+)")
GOES_ON = "delete element inet sentinel_term checked { ipv4 }\n"      # in front of it: the kernel takes nothing of the change when the term has ended


class Kernel:
    def __init__(self):
        self.handle, self.log = 0, []
        self.time = lambda: 0.0             # by the count that nobody can set
        self.load()
        self.fail = None                    # "refused", "taken" (and an error all the same), "lost" (taken, no answer) or "late" (not taken, nobody knows)

    def load(self):
        self.handle += 5                    # the kernel never gives a handle twice
        self.held, self.elems, self.closed, self.there, self.strange = {}, {}, False, True, False
        self.term = None                    # D-324: (seconds, end by the clock). ``send`` does not look at it: the entries must be right without it, too

    def nft(self, gateway, text):
        if "sentinel_term" in text:         # D-324: ``fail`` and ``log`` are about the amounts
            return self.apply(text)
        self.log.append(text)
        if self.fail == "refused":
            raise B.Refused("nft: exit 1")
        if self.fail != "late":
            self.apply(text)
        if self.fail == "taken":
            raise B.Refused("nft: exit 1")
        if self.fail:
            raise B.NotSet("TimeoutExpired")

    def apply(self, text):
        held, elems, closed, there = dict(self.held), dict(self.elems), self.closed, self.there
        lines = text.splitlines()
        if m := re.fullmatch(f"({re.escape(GOES_ON)})?{TERM}", text):
            if m[1] and (self.term is None or self.time() >= self.since + self.term[0]):
                raise B.Refused("nft: exit 1")
            self.term, self.since = (int(m[2]), int(m[3])), self.time()
            return
        if lines and lines[0] == "create table inet sentinel_budget":       # as nft 1.0.2 did: "File exists", and nothing of the change is done
            if there:
                raise B.Refused("nft: exit 1")
            assert lines[1] == "delete table inet sentinel_budget"
            lines = lines[2:]
        elif lines and (m := re.fullmatch(r"delete table inet handle (\d+)", lines[0])):
            if not there or int(m[1]) != self.handle:
                raise B.Refused("nft: exit 1")
            held, elems, there, lines = {}, {}, False, lines[1:]
        if "sentinel_closed" in text:       # written out here once more: a table that lets through, or hangs elsewhere, is not a closed gateway
            assert lines == ["add table inet sentinel_closed",
                             "add chain inet sentinel_closed forward { type filter hook forward priority -20; policy drop; }"], lines
            assert not there, "a policy is there"
            closed, lines = True, []
        for line in lines:
            if not there:
                raise B.Refused("nft: exit 1")
            if m := re.fullmatch(rf"add quota inet sentinel_budget ({NAME}) \{{ (\d+) bytes used (\d+) bytes \}}", line):
                assert m[1] not in held, "would keep the old count"
                held[m[1]] = [int(m[2]), int(m[3])]
            elif m := re.fullmatch(rf"delete quota inet sentinel_budget ({NAME})", line):
                assert m[1] not in elems.values(), "busy"
                del held[m[1]]
            elif m := re.fullmatch(rf'add element inet sentinel_budget budgets \{{ (.*) : "({NAME})" \}}', line):
                assert m[1] not in elems and m[2] in held
                if any(self.covers(old, m[1]) for old in elems):
                    raise B.Refused("nft: exit 1")
                elems[m[1]] = m[2]
            elif m := re.fullmatch(r"delete element inet sentinel_budget budgets \{ (.*) \}", line):
                del elems[m[1]]
            else:
                assert line == "flush map inet sentinel_budget budgets", line
                elems = {}
        self.held, self.elems, self.closed, self.there = held, elems, closed, there

    @staticmethod
    def covers(old, new):
        """As nft 1.0.2 and Linux 6.8 did: "File exists" when the first or the last corner of the new entry lies in one that is there (D-320)."""
        num = lambda x: int(ipaddress.ip_address(x)) if "." in x else int(x)
        ends = lambda key: [[num(x) for x in (part.split("-") * 2)[:2]] for part in key.replace(" tcp ", " 6 ").split(" . ")]
        return any(all(o[0] <= n[i] <= o[1] for o, n in zip(ends(old), ends(new))) for i in (0, 1))

    def send(self, size, dst=T.WEB, src=T.SRC):
        """How many bytes get out."""
        q = self.held.get(self.elems.get(f"{src} . {dst} . tcp . 443"))
        if self.closed:
            return 0
        if not self.there:
            return size                     # nothing refuses
        if q is None:
            return 0
        q[1] += size
        return size if q[1] < q[0] else 0

    def table(self):
        if not self.there:
            return []
        rows = []
        for key, n in self.elems.items():
            src, dst, proto, port = key.split(" . ")
            rows.append((T.elem(src, {"range": dst.split("-")} if "-" in dst else dst, proto, int(port)), n))
        t = T.budget(rows, [(n, b, min(u, b)) for n, (b, u) in self.held.items()])
        t[0]["table"]["handle"] = self.handle
        if self.strange:
            t[-1]["rule"]["expr"] = [{"accept": None}]
        return t


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file = Path(d.name) / "state.json"
        self.file.write_text("{}", encoding="utf-8")
        self.k, self.t, self.wall, self.open, self.grants = Kernel(), 1000.0, T.NOW, [T.WEB], [T.grant()]
        self.k.time = lambda: self.t
        self.unread = self.unjudged = self.busy = self.first_gone = self.mute = False
        self.unsigned = False               # ssh-keygen gives no answer
        self.changed = False                # the ledger was cut or put back from an old copy
        self.asked = None                   # when the ledger was read last
        self.wide = None                    # an element for a whole network in the first table
        self.answers = []                   # what the next readings say instead of the truth
        self.start()

    def start(self):
        self.said = []
        self.b = B.Budget("gw", self.judge, self.file, read=self.read, take=self.take, nft=self.k.nft, mono=lambda: self.t, clock=lambda: self.wall,
                          say=self.say)

    def say(self, line):
        if self.mute:
            raise OSError(28, "No space left on device")
        self.said.append(json.loads(line))

    def read(self, gateway):
        if self.unread:
            raise SNAP.SnapshotError("no")
        real = self.rules()
        return self.answers.pop(0)(real) if self.answers else real

    def take(self, gateway):
        if self.unread or self.busy:
            raise SNAP.SnapshotError("no")
        return {**T.snap(taken_at_ns=self.wall), "ruleset": self.rules()}

    def rules(self):
        items = T.ruleset([T.elem(dst=d) for d in self.open] + ([self.wide] if self.wide else []), budgets=self.k.table())
        if self.first_gone:
            items = [x for x in items if "sentinel_access" not in json.dumps(x)]
        if self.k.closed:
            items.append({"table": {"family": "inet", "name": B.CLOSED, "handle": 99}})
        if self.k.term:
            items.append({"table": {"family": "inet", "name": "sentinel_term", "handle": 98}})
        return T.raw(items)

    def judge(self, snapshot, *head):
        if self.changed:
            raise getattr(LOG, "Changed", B.L.IntegrityError)("shorter")
        if self.unsigned:
            raise getattr(LOG, "Unchecked", B.L.LedgerError)("a signature could not be checked")
        if self.unjudged:
            raise B.L.LedgerError("cannot be read")
        self.asked = self.t
        report = A.evaluate(self.grants, [], T.ROSTER, T.ASSETS, snapshot, self.wall, 300)
        return (report, self.heads(*head)) if head else report

    def heads(self, last):
        return "5:" + "a" * 64

    def go(self, seconds=2, *, wall=None):
        """Time passes, then the program looks once. What it says."""
        n = len(self.said)
        self.t += seconds
        self.wall += int((seconds if wall is None else wall) * S)
        self.b.tick()
        return [(a["what"], a.get("used_bytes")) for a in self.said[n:]]

    def out(self, size=100, times=1, **kw):
        return sum(self.k.send(size, **kw) for _ in range(times))


class Amounts(Case):
    def test_an_approved_path_gets_its_amount_and_no_more(self):
        self.assertEqual(self.out(), 0)
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(100, 7), 700)
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(), 100)
        self.assertEqual(self.go(), [("BUDGET_NEAR", 800)])
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(100, 50), 100)
        self.assertEqual(self.go(), [("BUDGET_USED_UP", 1000)])
        self.assertEqual(self.go(700), [])
        a = self.said[-1]
        self.assertEqual((a["grant_id"], a["container_ids"], a["destinations"], a["max_bytes"], a["next_period"]),
                         ("g-1", [T.CID], [f"{T.WEB} . tcp . 443"], 1000, A.iso(T.NOW + T.HOUR)))

    def test_a_new_period_begins_a_new_count(self):
        self.go()
        self.out(100, 50)
        self.go(3590)
        self.assertEqual(self.out(), 0)
        self.assertEqual(self.go(20), [])
        self.assertEqual(self.out(100, 50), 900)
        self.assertEqual(self.go(), [("BUDGET_USED_UP", 1000)])
        self.assertEqual(len(self.k.held), 1)

    def test_a_path_that_is_not_approved_gets_nothing_and_that_is_told(self):
        self.open = [T.WEB, DST2]
        self.assertEqual(self.go(), [("BUDGET_NONE", None)])
        self.assertEqual((self.said[0]["destination"], self.said[0]["verdict"], self.said[0]["reasons"], self.said[0]["container_id"]),
                         (f"{DST2} . tcp . 443", "UNAPPROVED", ["no_grant"], T.CID))
        self.assertEqual((self.out(dst=DST2), self.out()), (0, 100))
        self.assertEqual(self.go(500), [])
        self.assertEqual(self.go(110), [("BUDGET_NONE", None)])

    def test_an_old_approval_gets_nothing(self):
        g = T.grant(schema="access_grant_v1")
        del g["doc"]["max_bytes"], g["doc"]["period_seconds"]
        self.grants = [g]
        self.assertEqual(self.go(), [("BUDGET_NONE", None)])
        self.assertEqual((self.out(), self.said[0]["reasons"], self.said[0]["grant_id"]), (0, ["grant_without_limit"], "g-1"))

    def test_a_revoked_one_is_closed_and_does_not_begin_again(self):
        self.go()
        self.out(100, 5)
        grants, self.grants = self.grants, []
        self.go(8)
        self.assertEqual(self.out(), 100)                       # the approvals are read every 10 seconds
        self.go(2)
        self.assertEqual(self.out(), 0)
        self.grants = grants
        self.assertEqual(self.go(10), [])
        self.assertEqual(self.out(100, 50), 300)

    def test_all_paths_of_one_approval_share_its_amount(self):
        self.grants, self.open = [T.grant(dst=T.ip(10, 9, 3, 0) + "/24")], [T.WEB, DST2]
        self.go()
        self.assertEqual(self.out(100, 5) + self.out(100, 50, dst=DST2), 900)
        self.assertEqual(self.go(), [("BUDGET_USED_UP", 1000)])
        self.assertEqual(self.said[0]["destinations"], [f"{T.WEB} . tcp . 443", f"{DST2} . tcp . 443"])

    def test_two_approvals_have_two_counts(self):
        self.grants, self.open = [T.grant(), T.grant("g-2", dst=DST2 + "/32", max_bytes=500)], [T.WEB, DST2]
        self.go()
        self.assertEqual((self.out(100, 50), self.out(100, 50, dst=DST2)), (900, 400))
        self.assertEqual(self.go(), [("BUDGET_USED_UP", 1000), ("BUDGET_USED_UP", 500)])


class Lost(Case):
    """A count that is lost or cannot be read is a count that is used up."""
    def setUp(self):
        super().setUp()
        self.go()
        self.out(100, 3)
        self.go()

    def closed(self, said):
        self.assertEqual(said, [("BUDGET_COUNT_LOST", 1000)])
        self.assertEqual(self.out(), 0)
        self.assertEqual(self.go(), [])
        self.assertEqual(self.go(3600), [])
        self.assertEqual(self.out(100, 50), 900)

    def test_the_table_was_loaded_again(self):
        self.k.load()
        self.closed(self.go())

    def test_the_count_runs_backwards(self):
        next(iter(self.k.held.values()))[1] = 299
        said = self.go()
        self.assertEqual(list(self.k.elems.values()), list(self.k.held))        # the path is there, with nothing left
        self.closed(said)

    def test_an_unusable_file_is_noted_before_anything_else(self):
        """The program is killed right after its start; the next one must not take the new file for a good one."""
        self.file.write_text("", encoding="utf-8")
        self.start()
        self.assertEqual(json.loads(self.file.read_text(encoding="utf-8")), {"*": [self.wall // S, 0]})

    def test_and_also_while_the_program_was_down(self):
        next(iter(self.k.held.values()))[1] = 299
        self.start()
        self.closed(self.go())

    def test_somebody_raised_the_amount(self):
        next(iter(self.k.held.values()))[0] = 5000
        self.closed(self.go())

    def test_somebody_lowered_the_amount(self):
        next(iter(self.k.held.values()))[0] = 999
        self.closed(self.go())

    def test_a_foreign_entry_is_taken_away(self):
        self.k.held["mine"], self.k.elems[f"{T.SRC} . {DST2} . tcp . 443"] = [10 ** 9, 0], "mine"
        self.go()
        self.assertEqual((self.out(dst=DST2), list(self.k.held)), (0, [B.name_of("g-1", 24)]))
        self.assertEqual(self.out(), 100)

    def test_the_file(self):
        for text in (None, "", "[]", '{"g-1": 5}', '{"g-1": [24]}', '{"g-1": [24, -1]}', '{"g-1": [24, true]}', '{"g-1": [24, 0], "g-1": [24, 0]}', "[" * 99999):
            with self.subTest(text and text[:30]):
                self.setUp()
                self.file.unlink() if text is None else self.file.write_text(text, encoding="utf-8")
                self.start()
                self.assertEqual([a["what"] for a in self.said], ["BUDGET_FILE_UNUSABLE"])
                self.closed(self.go())

    def test_the_file_and_a_path_that_is_opened_later(self):
        self.file.write_text("", encoding="utf-8")
        self.grants.append(T.grant("g-2", dst=DST2 + "/32"))
        self.start()
        self.go()
        self.start()
        self.open.append(DST2)
        self.assertEqual(self.go(), [("BUDGET_USED_UP", 1000), ("BUDGET_COUNT_LOST", 1000)])
        self.assertEqual(self.out(dst=DST2), 0)
        self.grants.append(T.grant("g-3", dst=T.ip(10, 9, 3, 7) + "/32", not_before=A.iso(self.wall + 5 * S)))
        self.open.append(T.ip(10, 9, 3, 7))
        self.go(20)
        self.assertEqual(self.out(dst=T.ip(10, 9, 3, 7)), 100)     # its first period began after the file was lost

    def test_the_file_cannot_be_written(self):
        self.full()
        self.assertEqual([x for _ in range(8) for x in self.go(450)][:1], [("BUDGET_NOT_SET", None)])
        self.assertEqual(self.out(100, 50), 600)                    # no new period without the file

    def full(self):
        self.b._save = lambda known: (_ for _ in ()).throw(B.NotSet("state.json: OSError"))

    def test_a_revocation_does_not_wait_for_the_file(self):
        """D-319: with one packet between two looks nothing was ever taken away."""
        self.full()
        self.grants = []
        self.out()
        self.assertEqual(self.go(10), [("BUDGET_NOT_SET", None), ("BUDGET_NONE", None)][::-1])
        self.assertEqual((self.out(), len(self.k.held)), (0, 1))

    def test_what_else_does_not_wait_for_the_file(self):
        foreign = f"{T.SRC} . {DST2} . tcp . 443"

        def wide():
            self.k.held["mine"], self.k.elems[foreign] = [10 ** 9, 0], "mine"

        def raised():
            next(iter(self.k.held.values()))[0] = 5000

        def backwards():
            next(iter(self.k.held.values()))[1] = 0

        def another():                      # as big and as full, but it is not the counter of this approval
            key, name = next(iter(self.k.elems.items()))
            self.k.held["mine"], self.k.elems[key] = list(self.k.held[name]), "mine"

        def other():                        # the approval that had the path was replaced by another one
            self.grants = [T.grant("g-2", max_bytes=5000)]

        def old():
            self.unjudged = True
        for what, seconds, dst in ((wide, 2, DST2), (raised, 2, T.WEB), (backwards, 2, T.WEB), (another, 2, T.WEB), (other, 10, T.WEB), (old, 600, T.WEB)):
            with self.subTest(what.__name__):
                self.setUp()
                self.full()
                self.out()
                what()
                self.go(seconds)
                self.assertEqual(self.out(dst=dst), 0)
                self.assertEqual(self.out(), 100 if what is wide else 0)

    def test_a_restart_alone_changes_nothing(self):
        self.start()
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(100, 50), 600)

    def test_a_path_that_is_closed_and_opened_goes_on_with_its_count(self):
        self.open = []
        self.go(12)
        self.assertEqual((self.out(), self.k.elems), (0, {}))
        self.open = [T.WEB]
        self.start()
        self.assertEqual(self.go(12), [])
        self.assertEqual(self.out(100, 50), 600)

    def test_a_clock_that_goes_back_gives_nothing_twice(self):
        self.go(3600)
        self.assertEqual(self.out(100, 50), 900)
        self.go(2, wall=-3000)
        self.start()
        self.go(2, wall=-3000)
        self.assertEqual(self.out(100, 50), 0)


class Trouble(Case):
    def test_a_change_that_was_refused_is_tried_again(self):
        self.k.fail = "refused"
        self.assertEqual(self.go(), [("BUDGET_NOT_SET", None)])
        self.k.fail = None
        self.assertEqual(self.go(), [])
        self.out(100, 5)
        self.go(3590)
        self.k.fail = "refused"
        self.go(20)
        self.assertEqual(self.out(100, 50), 400)
        self.k.fail = None
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(100, 50), 900)

    def test_a_change_that_is_refused_until_the_approvals_are_old(self):
        self.k.fail = "refused"
        self.go()
        self.unjudged, self.k.fail = True, None
        self.assertEqual(self.go(70), [("BUDGET_NOT_JUDGED", None)])
        self.assertEqual((self.k.elems, [k for k in json.loads(self.file.read_text(encoding="utf-8")) if k != "#"]), ({}, []))
        self.unjudged = False
        self.assertEqual(self.go(20), [])
        self.assertEqual(self.out(100, 50), 900)

    def test_a_change_without_an_answer(self):
        for how, left in (("lost", 900), ("late", 0)):
            with self.subTest(how):
                self.setUp()
                self.k.fail = how
                self.go()
                self.k.fail = None
                self.go()
                self.assertEqual(self.out(100, 50), left)

    def test_a_change_that_was_taken_although_an_error_came_back(self):
        """D-319: that was taken for "nothing happened", so after a new policy the period began again."""
        def new_policy():
            self.k.load()

        def changes_only():
            pass
        for then in (new_policy, changes_only):
            with self.subTest(then.__name__):
                self.setUp()
                self.k.fail = "taken"
                self.assertEqual(self.go(), [("BUDGET_NOT_SET", None)])
                self.k.fail = None
                got = self.out(100, 50)
                then()
                self.go()
                self.assertEqual(got + self.out(100, 50), 900)
        for blind in (True, False):         # nobody can say whether it was taken; or it was the same content in a table that was loaded again
            with self.subTest(blind=blind):
                self.setUp()
                nft, self.said = self.k.nft, []

                def change(gateway, text):
                    if "sentinel_term" in text:
                        return nft(gateway, text)
                    self.unread = blind
                    if not blind:
                        self.k.load()
                    raise B.Refused("nft: exit 1")
                self.b.nft = change
                self.go()
                self.b.nft, self.unread = nft, False
                self.go()
                self.assertEqual(self.out(), 0)

    def test_an_answer_that_was_lost_with_the_file_not_written(self):
        name = B.name_of("g-1", 24)
        self.k.held[name] = [1000, 400]
        self.go()
        self.assertEqual(self.out(100, 50), 500)

    def test_approvals_that_cannot_be_read(self):
        self.unjudged = True
        self.assertEqual(self.go(), [("BUDGET_NOT_JUDGED", None)])
        self.assertEqual(self.out(), 0)
        self.unjudged = False
        self.go(10)
        self.out(100, 5)
        self.unjudged = True
        self.go(590)
        self.assertEqual(self.out(), 100)
        self.go(10)
        self.assertEqual(self.out(), 0)

    def test_signatures_that_cannot_be_checked(self):
        """D-321: with a full disk a revoked approval lived for ten minutes. One minute, and an error of another kind does not begin it anew."""
        for before in (lambda: None, self.start):
            self.setUp()
            self.go()
            before()
            self.unsigned = True
            self.assertEqual(self.go(10), [("BUDGET_NOT_JUDGED", None)])
            self.go(30)
            self.unsigned, self.unjudged = False, True
            self.go(20)
            self.assertEqual(self.out(), 100)
            self.unsigned, self.unjudged = True, False
            self.go(9)
            self.assertEqual(self.out(), 100)
            self.go(1)
            self.assertEqual((self.out(), self.k.elems), (0, {}))
            self.unsigned = False
            self.go(10)
            self.assertEqual(self.out(), 100)
            self.unsigned = True                    # and the minute begins again
            self.go(50)
            self.go(50)
            self.assertEqual(self.out(), 100)
            self.go(10)
            self.assertEqual(self.out(), 0)

    def test_a_ledger_that_cannot_be_read_for_a_minute(self):
        """D-322: whatever keeps the ledger from saying what is in force: its disk is full, a file of the judgement is gone, the roster is unusable. A
        revocation may be waiting in it, and it lived for ten minutes."""
        def error(e):
            def judge(*a):
                raise e
            return judge
        for what in (error(sqlite3.OperationalError("disk I/O error")), error(B.L.LedgerError("roster: FileNotFoundError")), error(OSError(28, "No space left on device")),
                     lambda *a: ({"in_force": None, "unknown": ["roster_unusable"]}, "5:" + "a" * 64)):
            for before in (lambda: None, self.start):
                self.setUp()
                self.go()
                before()
                good, self.b.judge = self.b.judge, what
                self.assertEqual(self.go(10), [("BUDGET_NOT_JUDGED", None)])
                self.go(59)
                self.assertEqual(self.out(), 100)
                self.go(1)
                self.assertEqual((self.out(), self.k.elems), (0, {}))
                self.b.judge = good                     # it can be read again: what is in force comes back, and the minute begins anew
                self.go(10)
                self.assertEqual(self.out(), 100)
                self.b.judge = what
                self.go(50)
                self.go(50)
                self.assertEqual(self.out(), 100)
                self.go(10)
                self.assertEqual(self.out(), 0)

    def test_approvals_that_cannot_be_read_begin_no_period(self):
        self.wall += 3300 * S
        self.go()
        self.out(100, 50)
        self.unjudged = True
        self.go(400)
        self.assertEqual(self.out(), 0)
        self.unjudged = False
        self.go(10)
        self.assertEqual(self.out(), 100)

    def test_no_period_begins_on_an_old_judgement(self):
        """D-319: for up to a minute it did, also when the approval was revoked meanwhile."""
        self.wall += 3585 * S
        self.go(10)
        self.out(100, 50)
        self.unjudged = True
        self.assertEqual(self.go(9), [("BUDGET_USED_UP", 1000), ("BUDGET_NOT_JUDGED", None)][::-1])
        self.assertEqual(self.out(), 0)
        self.unjudged = False
        self.go(2)
        self.assertEqual(self.out(), 100)

    def test_a_start_without_approvals_leaves_the_kernel_alone_for_a_while(self):
        self.go()
        self.start()
        self.unjudged = True
        self.go(590)
        self.assertEqual(self.out(), 100)
        self.go(20)
        self.assertEqual(self.out(), 0)

    def test_a_report_that_is_unknown_opens_nothing(self):
        judge = self.b.judge
        with_unknown = lambda why, r: ({**r[0], "unknown": why}, r[1]) if isinstance(r, tuple) else {**r, "unknown": why}
        self.b.judge = lambda s, *h: with_unknown(["snapshot_stale"], judge(s, *h))
        self.assertEqual(self.go(), [("BUDGET_NOT_JUDGED", None)])
        self.assertEqual(self.out(), 0)
        self.b.judge = lambda s, *h: with_unknown(["containers_not_controlled", "revocation_in_doubt"], judge(s, *h))
        self.go(10)
        self.assertEqual(self.out(), 100)

    def test_containers_that_cannot_be_read(self):
        self.go()
        self.busy = True
        self.assertEqual([self.go(9), self.go(9)], [[], []])
        self.busy = False
        self.assertEqual(self.go(1), [])
        self.busy = True
        self.assertEqual([self.go(19), self.go(1), self.go(50)], [[], [("BUDGET_NOT_JUDGED", None)], []])
        self.go(529)
        self.assertEqual(self.out(), 100)
        self.go(1)
        self.assertEqual(self.out(), 0)

    def test_nothing_can_be_read_for_ten_minutes(self):
        self.go()
        self.out(100, 3)
        self.go()
        self.unread = True
        self.go(597)
        self.assertEqual(self.out(), 100)
        self.go(1)
        self.assertEqual((self.out(), len(self.k.held)), (0, 1))
        n = len(self.k.log)
        self.go(59)
        self.assertEqual(len(self.k.log), n)
        self.go(1)
        self.assertEqual(len(self.k.log), n + 1)
        self.unread = False
        self.go()
        self.assertEqual(self.out(100, 50), 500)

    def test_the_first_table_is_gone(self):
        """D-320: then nobody knows what a person let through, so nothing keeps an entry, and it comes back by itself with the table. For up to ten
        minutes a revoked approval stayed, and a path that was closed just before."""
        self.open = [T.WEB, DST2]
        self.grants.append(T.grant("g-2", dst=DST2 + "/32"))
        self.go()
        self.open = [T.WEB]
        self.go()
        self.first_gone, self.said = True, []
        self.go()
        self.assertEqual((self.out(), self.k.elems), (0, {}))
        self.assertEqual(self.go(10), [("BUDGET_NOT_JUDGED", None)])
        self.start()
        self.go()
        self.assertEqual((self.out(), self.out(dst=DST2)), (0, 0))
        self.first_gone = False
        self.go(10)
        self.assertEqual((self.out(100, 50), self.out(dst=DST2)), (900, 0))

    def test_one_answer_without_the_first_table_cuts_nobody_off(self):
        self.go()
        self.answers = [lambda s: T.raw([x for x in json.loads(s)["nftables"] if "sentinel_access" not in json.dumps(x)])]
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(), 100)

    def test_a_revocation_waits_for_nothing_but_the_ledger(self):
        """D-320: not for Docker, not for the first table, not for the file and not for the log."""
        def docker():
            self.busy = True

        def table():
            self.first_gone = True

        def file_and_log():
            self.mute, self.b._save = True, lambda known: (_ for _ in ()).throw(B.NotSet("full"))

        def everything():
            docker(), file_and_log()
        for what in (docker, table, file_and_log, everything):
            with self.subTest(what.__name__):
                self.setUp()
                self.go()
                self.out()
                what()
                self.go(8)
                self.assertEqual(self.out(), 0 if what is table else 100)
                self.grants = []
                self.go(2)
                self.assertEqual((self.out(), self.k.elems), (0, {}))

    def test_a_ledger_that_was_cut_or_put_back(self):
        """D-320: a revocation at its end was gone with it, and the path opened again without a word."""
        self.go()
        self.changed = True
        self.assertEqual(self.go(10), [("LEDGER_CHANGED", None), ("BUDGET_NOT_JUDGED", None)])
        self.assertEqual((self.out(), self.k.elems), (0, {}))
        self.start()
        self.assertEqual([x[0] for x in self.go()], ["LEDGER_CHANGED", "BUDGET_NOT_JUDGED"])
        self.assertEqual(self.k.elems, {})
        self.assertEqual([x[0] for x in self.go(50)], [])
        self.assertEqual([x[0] for x in self.go(10)], ["LEDGER_CHANGED", "BUDGET_NOT_JUDGED"])
        self.changed = False                                    # the right one is back
        self.go(10)
        self.assertEqual(self.out(100, 50), 900)

    def test_how_far_the_ledger_was_read_is_kept(self):
        first, second, third = (f"{n}:" + "a" * 64 for n in (5, 6, 7))
        asked = []
        self.heads = lambda last: asked.append(last) or first
        self.go()
        self.assertEqual((asked, json.loads(self.file.read_text(encoding="utf-8"))["#"]), ([None, first, first, first], first))      # D-324: three times before the first term is whole
        self.heads = lambda last: asked.append(last) or second          # nothing else changes: written down all the same
        self.go(10)
        self.assertEqual((asked[4:], json.loads(self.file.read_text(encoding="utf-8"))["#"]), ([first, second], second))
        self.start()
        self.go()
        self.assertEqual(asked[6], second)
        b = B.Budget("gw", self.judge, self.file, say=self.say, head=third)     # what a person says counts more
        self.assertEqual((b.head, b.saved), (third, True))
        for bad in (5, "", "5", None, "x:" + "a" * 64):
            self.file.write_text(json.dumps({"#": bad}), encoding="utf-8")
            self.start()
            self.assertEqual((self.b.head, [a["what"] for a in self.said]), (None, [] if bad is None else ["BUDGET_FILE_UNUSABLE"]))

    def test_the_ledger_is_asked_before_docker(self):
        self.go()
        self.grants, seen = [], []
        self.b.take = lambda gateway: seen.append(dict(self.k.elems)) or self.take(gateway)
        self.go(10)
        self.assertEqual(seen, [{}])

    def test_a_ledger_that_cannot_be_read_is_enough_to_know(self):
        """Docker is not asked then, what is known stays known, and no kind of error ends the program."""
        self.go()
        force, take = self.b.force, self.b.take
        self.b.take = lambda gateway: self.fail("asked")
        judge = self.b.judge

        def broken(*a):
            raise sqlite3.OperationalError("disk I/O error")
        for bad in (broken, lambda *a: ({"in_force": None, "unknown": ["roster_unusable"]}, "5:" + "a" * 64)):
            self.b.take, self.b.judge = take, judge
            self.go(10)
            self.b.take, self.b.judge = lambda gateway: self.fail("asked"), bad
            self.go(60)
            self.assertEqual((self.said[-1]["what"], self.b.force, self.out()), ("BUDGET_NOT_JUDGED", force, 100))
        self.b.take, self.b.judge = take, lambda s, h: judge(s, h) if s is None else broken()
        self.go(60)
        self.assertEqual((self.said[-1]["what"], self.said[-1]["reason"]), ("BUDGET_NOT_JUDGED", ["disk I/O error"]))

    def test_what_was_not_approved_long_ago_is_no_news(self):
        self.grants = []
        self.assertEqual(self.go(), [("BUDGET_NONE", None)])
        self.unjudged = True
        self.assertNotIn(("BUDGET_NONE", None), [x for _ in range(14) for x in self.go(50)])

    def test_after_a_new_start_too(self):
        """Nothing was judged yet, and the containers cannot be read: the ledger alone is enough to take away."""
        self.go()
        self.grants, self.busy = [], True
        self.k.held["mine"], self.k.elems[f"{T.SRC} . {DST2} . tcp . 443"] = [10 ** 9, 0], "mine"
        self.open.append(DST2)
        self.start()
        self.go()
        self.assertEqual(self.k.elems, {})

    def test_a_foreign_counter_after_a_new_start_with_nothing_to_read(self):
        self.go()
        self.k.held["mine"], self.k.elems[f"{T.SRC} . {DST2} . tcp . 443"] = [10 ** 9, 0], "mine"
        self.open.append(DST2)
        self.unjudged = True
        self.start()
        self.go()
        self.assertEqual((self.out(), self.out(dst=DST2)), (100, 0))

    def test_another_container_has_the_address(self):
        """The approval is in force, but not for this one, and the file cannot be written."""
        self.go()
        self.out()
        self.b._save = lambda known: (_ for _ in ()).throw(B.NotSet("full"))
        self.take = lambda gateway: {**T.snap(taken_at_ns=self.wall, boxes=[T.box("c" * 12)]), "ruleset": self.rules()}
        self.b.take = self.take
        self.go(10)
        self.assertEqual(self.k.elems, {})

    def test_a_log_that_cannot_be_written(self):
        """D-320: the program ended there, before anything was taken away."""
        self.go()
        self.mute, self.grants = True, []
        self.go(10)
        self.open = [T.WEB, DST2]
        self.go(10)
        self.assertEqual((self.out(), self.said), (0, []))
        self.mute = False
        self.go(1)
        self.assertEqual([a["what"] for a in self.said], ["BUDGET_NONE"] * 2)            # told later, in the same order
        self.assertLess(self.said[0]["at"], self.said[1]["at"])
        self.mute = True
        for i in range(1500):
            self.b._alert("X", n=i)
        self.mute = False
        self.go(1)
        self.assertEqual([a["n"] for a in self.said[2:]], list(range(500, 1500)))

    def test_a_named_counter_of_another_table_changes_nothing(self):
        self.go()
        real = self.rules
        self.rules = lambda: T.raw(json.loads(real())["nftables"] + [{"table": {"family": "inet", "name": "extra", "handle": 90}},
                                   {"counter": {"family": "inet", "table": "extra", "name": "c", "handle": 1, "packets": 0, "bytes": 0}}])
        self.assertEqual(self.go(10), [])
        self.assertEqual(self.out(), 100)
        self.open = []
        self.go()
        self.assertEqual(self.k.elems, {})

    def test_a_refused_new_period_while_somebody_closes_another_path(self):
        """D-320: any other change was taken for this one, and the period was lost."""
        self.grants = [T.grant(period_seconds=60), T.grant("g-2", dst=DST2 + "/32")]
        self.open = [T.WEB, DST2]
        self.go(5)
        nft = self.k.nft

        def closed_meanwhile(gateway, text):
            if "add quota" in text:
                self.b.nft, self.open = nft, [T.WEB]
                self.k.elems.pop(f"{T.SRC} . {DST2} . tcp . 443")
                raise B.Refused("nft: exit 1")
            nft(gateway, text)
        self.b.nft = closed_meanwhile
        self.assertEqual(self.go(56), [("BUDGET_NOT_SET", None)])
        self.assertEqual(self.go(), [])
        self.assertEqual(self.out(100, 50), 900)

    def refuse_once(self, then=lambda: None):
        nft = self.k.nft

        def change(gateway, text):
            if "add quota" in text:
                self.b.nft = nft
                then()
                raise B.Refused("nft: exit 1")
            nft(gateway, text)
        self.b.nft = change

    def test_a_refused_new_period_beside_a_lost_count(self):
        """The counter that is made again was there before: that does not say that the new period of the other one has begun."""
        self.grants = [T.grant(), T.grant("g-2", dst=DST2 + "/32", max_bytes=700, period_seconds=60)]
        self.open = [T.WEB, DST2]
        self.go(5)
        self.out()
        self.go()
        self.k.held[B.name_of("g-1", 24)][1] = 0
        self.refuse_once()
        self.assertEqual(self.go(56), [("BUDGET_NOT_SET", None)])
        self.go()
        self.assertEqual((self.out(100, 50), self.out(100, 50, dst=DST2)), (0, 600))

    def test_a_refused_new_period_and_a_table_nobody_can_read(self):
        self.grants = [T.grant(period_seconds=60)]
        self.go(5)
        no_rule = lambda s: T.raw([x for x in json.loads(s)["nftables"] if "rule" not in x or x["rule"]["table"] != "sentinel_budget"])
        self.refuse_once(lambda: self.answers.append(no_rule))
        self.go(56)
        self.assertEqual(self.go(), [("BUDGET_COUNT_LOST", 1000)])
        self.assertEqual(self.out(), 0)

    def test_the_program_gives_its_options_on(self):
        made, looks, room, head = [], [], [], "5:" + "a" * 64
        d = self.file.parent
        for name in ("roster", "roster.sig", "root.pub"):
            (d / name).write_text("x y z", encoding="utf-8")
        (d / "assets").write_text("{}", encoding="utf-8")
        args = ["--gateway", "gw", "--ledger", str(d / "led"), "--roster", str(d / "roster"), "--root-key", str(d / "root.pub"), "--assets", str(d / "assets"), "--state", str(self.file)]

        class One:
            def __init__(self, gateway, judge, state, **kw):
                made.append((gateway, state, kw["head"]))
                kw["room"]()
                self.judge = judge

            def tick(self):
                self.judge({"s": 1}, "7:x")
                raise KeyboardInterrupt
        with mock.patch.object(B, "alone", lambda *n: []), mock.patch.object(B.SNAP, "_docker", lambda a: "/gw\n"), mock.patch.object(B, "Budget", One), \
                mock.patch.object(B, "apart", lambda p: None), mock.patch.object(B, "_open", lambda p: mock.Mock()), mock.patch.object(B.L, "Ledger", side_effect=AssertionError), \
                mock.patch.object(B.L, "has_room", room.append), mock.patch.object(B.LOG, "look", lambda led, **kw: looks.append((kw["snapshot"], kw["expect_head"]))):
            self.assertEqual((B.main(args), B.main([*args, "--ledger-head", head])), (0, 0))
            for bad in ("5", "x:" + "a" * 64):
                with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                    B.main([*args, "--ledger-head", bad])
                self.assertIn("COUNT:HASH", err.getvalue())
        self.assertEqual((made, looks), ([("gw", self.file, None), ("gw", self.file, head)], [({"s": 1}, "7:x")] * 2))
        self.assertEqual(room, [str(d / "led")] * 2)

    def test_what_it_asks_docker_when_nobody_says_otherwise(self):
        asked = []
        with mock.patch.object(B.SNAP, "take", lambda gateway, **kw: asked.append((gateway, kw))):
            B.Budget("gw", self.judge, self.file).take("gw")
        self.assertEqual([(g, kw["settled"], kw["docker"].__func__) for g, kw in asked], [("gw", True, B.Line.docker)])

    def test_a_path_that_a_person_closed(self):
        """D-319: its entry stayed until the next judgement, and with the first table gone that was open."""
        self.go()
        self.open = []
        self.go()
        self.assertEqual((self.out(), self.k.elems), (0, {}))
        self.open = [T.WEB]
        self.go(10)
        self.assertEqual(self.out(), 100)
        self.open, self.unjudged = [], True
        self.start()                        # and a program that has not judged anything yet
        self.go()
        self.assertEqual((self.out(), self.k.elems), (0, {}))

    def test_the_gateway_cannot_be_read(self):
        self.go()
        self.unread = True
        self.assertEqual(self.go(9), [])
        self.assertEqual(self.go(2), [("BUDGET_NOT_READ", None)])
        self.assertEqual(self.go(50), [])
        self.unread = False
        self.assertEqual(self.go(), [])

    def test_a_second_approval_waits_for_the_end_of_the_first(self):
        self.grants.append(T.grant("g-2", rec=T.NOW - 60 * S))
        self.go()
        self.assertEqual(self.out(100, 50), 900)
        self.assertEqual(self.go(), [("BUDGET_WAITS", None), ("BUDGET_USED_UP", 1000)])
        self.assertEqual((self.said[0]["grant_id"], self.said[0]["waiting"], self.said[0]["what_to_do"]), ("g-1", ["g-2"], "nothing of these counts while g-1 is in force: revoke it"))
        self.assertEqual(self.go(700), [])
        self.assertEqual(self.out(), 0)
        del self.grants[0]
        self.go(10)
        self.assertEqual(self.out(100, 50), 900)

    def test_after_the_oldest_comes_the_next_oldest(self):
        """D-320: the one whose amount fitted the counter that was still there came instead, 5000 for 1000."""
        self.grants = [T.grant(g, max_bytes=n, rec=T.NOW - t * S) for g, n, t in (("g-1", 5000, 3000), ("g-2", 1000, 2000), ("g-3", 5000, 1000))]
        self.go()
        self.assertEqual(list(self.k.elems.values()), [B.name_of("g-1", 24)])
        del self.grants[0]
        self.assertEqual(self.go(10), [])
        self.assertEqual(self.out(100, 50), 900)
        self.assertEqual(self.go(), [("BUDGET_WAITS", None), ("BUDGET_USED_UP", 1000)])
        self.assertEqual((self.said[0]["grant_id"], self.said[0]["waiting"]), ("g-2", ["g-3"]))

    def test_two_approvals_that_overlap_stay(self):
        """D-320: a network and one host in it, the host's approval older: its entry came and went every ten seconds."""
        self.grants = [T.grant(rec=T.NOW - 7200 * S), T.grant("g-2", dst=T.ip(10, 9, 3, 0) + "/24", max_bytes=700)]
        self.wide = T.elem(dst={"prefix": {"addr": T.ip(10, 9, 3, 0), "len": 24}})
        for _ in range(8):
            self.assertEqual(self.go(10), [])
            self.assertEqual(sorted(self.k.elems.values()), sorted([B.name_of("g-1", 24), B.name_of("g-2", 24)]))

    def test_a_host_that_comes_after_its_network(self):
        """D-320, found in the real kernel: it refuses the smaller entry while the bigger one is there, and with it every change for everybody."""
        around = T.ip(10, 9, 3, 0)
        self.grants = [T.grant("g-2", dst=around + "/24", max_bytes=700), T.grant()]
        self.wide, self.open = T.elem(dst={"prefix": {"addr": around, "len": 24}}), []
        self.assertEqual(self.go(), [])
        self.k.held[B.name_of("g-2", 24)][1] = 300
        self.open = [T.WEB]
        self.assertEqual(self.go(10), [])
        self.assertEqual(sorted(self.k.elems.values()), sorted([B.name_of("g-1", 24), B.name_of("g-2", 24)]))
        self.assertEqual(self.k.held[B.name_of("g-2", 24)], [700, 300])         # taken out and put back, and its count goes on
        self.assertEqual(self.out(), 100)
        n = len(self.k.log)
        self.assertEqual((self.go(10), len(self.k.log)), ([], n))               # and then there is nothing to do

    def test_the_order_of_entries(self):
        """Which one is bigger does not matter, only where the corners are."""
        at = lambda dst, port, proto="tcp": ((1, 1), dst, proto, port)
        net, host, half = at((0, 255), (80, 80)), at((3, 3), (80, 80)), at((2, 9), (80, 80))
        ports = at((5, 5), (80, 60000))                                         # more paths than the network, and still first
        for many in itertools.permutations([net, host, half, ports]):
            got = B.in_order(many)
            self.assertEqual(sorted(got), sorted(many))
            self.assertLess(got.index(host), got.index(half))
            self.assertLess(got.index(half), got.index(net))
            self.assertLess(got.index(ports), got.index(net))
        end = at((3, 3), (1, 80))                                               # only its last corner is in the network
        self.assertEqual(B.in_order([net, end]), [end, net])
        other = at((3, 3), (80, 80), "udp")
        self.assertEqual(B.in_order([net, other]), [net, other])
        self.assertEqual(len(B.in_order([net, at((0, 0), (80, 80))])), 2)      # no order is right: the first table cannot hold these two either

    def test_an_entry_that_moves_takes_the_ones_around_it_along(self):
        net, half, host = (((1, 1), dst, "tcp", (80, 80)) for dst in ((0, 255), (2, 9), (3, 3)))
        far = ((2, 2), (0, 255), "tcp", (80, 80))
        self.assertEqual(sorted(B.around([host], [net, half, far])), sorted([net, half]))
        self.assertEqual(B.around([far], [net, half]), [])
        self.assertEqual(B.around([((1, 1), (3, 3), "tcp", (443, 443))], [net, half]), [])      # another port is another path
        side = ((1, 1), (9, 300), "tcp", (80, 80))                              # touches the host's network only through the one between them
        self.assertEqual(sorted(B.around([host], [half, side])), sorted([half, side]))


@unittest.skipUnless(sys.platform == "linux", "names of the kernel")
class Alone(unittest.TestCase):
    def test_only_one_program_for_a_gateway_and_for_a_file(self):
        one, other = f"a test {os.getpid()}", f"another {os.getpid()}"      # the names hold for the whole machine: tests at the same time must not meet
        held = B.alone(one, other)
        self.assertRaises(OSError, B.alone, other)
        for s in held:
            s.close()
        B.alone(other)[0].close()

    def test_the_second_one_ends_before_it_touches_anything(self):
        with tempfile.TemporaryDirectory() as d:
            state, box = Path(d) / "s.json", f"gw-test-{os.getpid()}"
            args = ["--first", "--state", str(state), *(x for o in ("--ledger", "--roster", "--root-key", "--assets") for x in (o, "none"))]
            for name in ("gateway " + box, "state " + str(state.resolve())):
                held = B.alone(name)
                with self.subTest(name), mock.patch.object(B.SNAP, "_docker", lambda a: f"/{box}\n"), mock.patch.object(B, "Budget", side_effect=AssertionError), \
                        mock.patch.object(B, "_open"), mock.patch.object(B, "apart", lambda p: None), contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(B.main(["--gateway", "some-id", *args]), 2)
                self.assertIn("another program", err.getvalue())
                self.assertFalse(state.exists())
                held[0].close()


class Closed(Case):
    def test_containers_that_cannot_be_read_do_not_keep_it_open(self):
        """D-319: a container that came or went at each look was enough."""
        self.go()
        self.busy, self.k.there = True, False
        self.assertEqual(self.go(), [("BUDGET_TABLE_GONE", None)])
        self.assertTrue(self.k.closed)

    def test_one_answer_that_is_not_complete_closes_nothing(self):
        self.go()
        no_table = lambda s: T.raw([x for x in json.loads(s)["nftables"] if "sentinel_budget" not in json.dumps(x)])
        no_rule = lambda s: T.raw([x for x in json.loads(s)["nftables"] if "rule" not in x or x["rule"]["table"] != "sentinel_budget"])
        for f in (no_table, no_rule):
            self.answers = [f]
            self.assertEqual(self.go(), [])
            self.assertEqual(self.out(10), 10)
        no_row = lambda s: T.raw([x for x in json.loads(s)["nftables"] if x.get("table", {}).get("name") != "sentinel_budget"])
        no_start = lambda s: T.raw(no_table(s) and json.loads(no_table(s))["nftables"][1:])
        for f in (no_row, no_start, lambda s: "", lambda s: s[:-9], lambda s: "{}", lambda s: "[]", lambda s: "null", lambda s: "warning\n" + s):
            self.go()
            self.answers = [f, f]                           # not an answer at all, however often: told after 10 seconds
            self.assertEqual(self.go(), [])
            self.assertEqual((self.k.closed, self.out(10)), (False, 10))
        self.answers = [no_table, lambda s: ""]
        self.assertEqual(self.go(), [])
        self.answers = [no_table, no_table]                 # twice the same: the kernel is asked, and it knows better
        self.assertEqual(self.go(), [("BUDGET_TABLE_GONE", None)])
        self.assertEqual((self.k.closed, self.out(10)), (False, 10))

    def test_a_policy_that_is_loaded_between_the_look_and_the_closing(self):
        for how in ("there", "strange"):
            with self.subTest(how):
                self.setUp()
                self.go()
                nft = self.k.nft

                def late(gateway, text):
                    self.k.load()
                    nft(gateway, text)
                setattr(self.k, how, how == "strange")
                self.b.nft = late
                self.assertEqual(self.go(), [("BUDGET_TABLE_GONE", None)])
                self.b.nft = nft
                self.assertFalse(self.k.closed)
                self.assertEqual(self.go(), [("BUDGET_COUNT_LOST", 1000)])

    def test_each_loss_is_told(self):
        """D-319: the second one within a minute was not."""
        self.go()
        for _ in range(2):
            self.k.there = False
            self.assertIn(("BUDGET_TABLE_GONE", None), self.go())
            self.assertEqual([x for x in self.go() if x[0] == "BUDGET_TABLE_GONE"], [])
            self.k.load()
            self.go()
        self.k.there = False
        self.go()
        self.assertIn(("BUDGET_TABLE_GONE", None), self.go(60))

    def test_the_table_is_gone_or_changed(self):
        for how in ("there", "strange"):
            with self.subTest(how):
                self.setUp()
                self.go()
                setattr(self.k, how, how == "strange")
                self.assertEqual(self.go(), [("BUDGET_TABLE_GONE", None)])
                self.assertEqual(self.said[-1]["changed"], how == "strange")
                self.assertTrue(self.k.closed)
                self.assertEqual(self.go(), [("GATEWAY_CLOSED", None)])
                self.k.closed = False                       # taken away again
                self.go()
                self.assertTrue(self.k.closed)

    def test_it_stays_closed_until_a_person_loads_the_policy(self):
        self.go()
        self.k.there = False
        self.go()
        self.k.there = True                 # somebody puts only the one table back
        self.go(20)
        self.assertTrue(self.k.closed)
        self.k.load()
        self.go(20)
        self.assertEqual((self.k.closed, self.out()), (False, 0))
        self.go(3600)
        self.assertEqual(self.out(), 100)

    def test_a_closed_gateway_that_cannot_be_closed_is_told(self):
        self.k.there, self.k.fail = False, "refused"
        self.assertEqual(self.go(), [("BUDGET_TABLE_GONE", None), ("BUDGET_NOT_SET", None)])


class RandomOrders(Case):
    """Whatever happens in whatever order: under one approval never more leaves in one of its periods than it says."""
    def edges(self, seed):
        """What the first orders never reached (D-319): the table goes or is changed, a file that cannot be written, an approval that is revoked, a
        path nobody approved, ten minutes without a judgement. The clock only goes forward. What was reached, and the rules at each step."""
        r = random.Random(seed)
        self.setUp()
        both = [T.grant(period_seconds=60), T.grant("g-2", dst=DST2 + "/32", max_bytes=700, period_seconds=90), T.grant("g-3", max_bytes=5000, rec=T.NOW - 60 * S)]
        self.grants, limits, got, seen, save, full = both[:2], {"g-1": 1000, "g-2": 700, "g-3": 5000}, {}, set(), B.Budget._save, False
        revoked = {}                                # approval -> when it was taken back
        self.open = [T.WEB, DST2]
        for _ in range(90):
            what = r.randrange(20)
            if what == 0:
                self.k.there = False
            elif what == 14:
                self.first_gone = r.random() < .5
            elif what == 18:
                self.changed = r.random() < .5
            elif what == 15:
                self.mute = r.random() < .5
            elif what == 16 and self.k.there:       # somebody with root in the gateway
                self.k.held["mine"], self.k.elems[f"{T.SRC} . {r.choice([T.WEB, DST2])} . tcp . 443"] = [10 ** 9, 0], "mine"
                self.k.held["mine"][1] = 10 ** 9    # used up already: this is about whether it stays, not about what went out before
            elif what == 1 and self.k.there:
                self.k.strange = True
            elif what in (2, 3):
                self.k.load()                       # a person loads the policy
            elif what == 4:
                full = not full
            elif what == 5:
                self.grants = [g for g in both if r.random() < .6]
                revoked = {g: revoked.get(g, self.t) for g in limits if g not in [x["doc"]["grant_id"] for x in self.grants]}
            elif what == 6:
                self.open = r.choice([[T.WEB, DST2], [T.WEB], [DST2, T.ip(10, 9, 3, 7)]])
            elif what == 7:
                self.unjudged = r.random() < .5
            elif what == 8:
                self.busy = r.random() < .5
            elif what == 9:
                self.start()
            elif what == 10:
                self.k.fail = r.choice([None, None, "refused", "taken", "lost", "late"])
            self.b._save = (lambda known: (_ for _ in ()).throw(B.NotSet("full"))) if full else (lambda known, b=self.b: save(b, known))
            for _ in range(r.randrange(1, 4)):
                step = r.choice([1, 2, 5, 11, 30, 300])
                self.go(step)
                seen |= {a["what"] for a in self.said}
                calm = not self.k.fail
                if self.b.gone and calm:
                    self.assertTrue(self.k.closed, seed)
                    seen.add("closed")
                    seen |= {"closed, containers not read"} if self.busy else set()
                if self.k.there and not self.k.closed and calm:
                    held = {k.split(" . ")[1]: n for k, n in self.k.elems.items()}
                    self.assertLessEqual(set(held), set(self.open), seed)
                    self.assertLessEqual(set(held), set() if self.first_gone else {T.WEB, DST2}, seed)
                    self.assertNotIn("mine", held.values(), seed)
                    if self.b._stale(self.t):
                        self.assertEqual(held, {}, seed)
                        seen.add("too old")
                    if self.changed and step >= 11:
                        self.assertEqual(held, {}, (seed, "ledger changed"))
                        seen.add("ledger changed")
                    if not self.unjudged and not self.changed and step >= 11:       # ten seconds, whatever the program says of itself
                        waits = [g for g in ("g-1", "g-3") if g not in revoked]
                        # an older approval that begins later takes over with the next whole judgement
                        self.busy or self.assertIn(held.get(T.WEB, "")[:-1].rsplit("_", 1)[0], {"", *(B.name_of(g, 0)[:-2] for g in waits[:1])}, (seed, "not the oldest"))
                        for g in limits:
                            if g in revoked:
                                self.assertNotIn(B.name_of(g, 0)[:-2], {n.rsplit("_", 1)[0] for n in held.values()}, (seed, "revoked"))
                                seen |= {"revoked"} | {"revoked, " + n for n, on in (("file full", full), ("log full", self.mute), ("containers not read", self.busy)) if on}
                for dst in (T.WEB, DST2):
                    key = self.k.elems.get(f"{T.SRC} . {dst} . tcp . 443")
                    if self.k.there and (n := self.out(r.choice([10, 300]), r.randrange(6), dst=dst)):
                        got[key] = got.get(key, 0) + n
        for g, limit in limits.items():
            for key, n in got.items():
                if key.startswith(B.name_of(g, 0)[:-1]):
                    self.assertLessEqual(n, limit, (seed, key))
        return seen | ({"sent"} if got else set())

    def test_what_the_first_orders_never_reached(self):
        seen = set().union(*(self.edges(seed) for seed in range(60)))
        self.assertLessEqual({"sent", "ledger changed", "LEDGER_CHANGED", "closed", "closed, containers not read", "too old", "revoked", "revoked, file full", "revoked, log full", "revoked, containers not read", "BUDGET_TABLE_GONE", "GATEWAY_CLOSED", "BUDGET_NONE",
                              "BUDGET_NOT_JUDGED", "BUDGET_NOT_SET", "BUDGET_COUNT_LOST", "BUDGET_USED_UP"}, seen)

    def one(self, seed):
        r = random.Random(seed)
        self.setUp()
        self.grants = [T.grant(period_seconds=60), T.grant("g-2", dst=T.ip(10, 9, 3, 0) + "/24", port=443, max_bytes=700, period_seconds=90)]
        every, got = {"g-1": (60, 1000), "g-2": (90, 700)}, {}
        late = 0
        for _ in range(120):
            late = max(late, self.wall)
            what = r.randrange(16)
            if what == 0:
                self.start()
            elif what == 1:
                self.k.load()
            elif what == 2:
                self.k.fail = r.choice([None, "refused", "taken", "lost", "late"])
            elif what == 3:
                self.open = r.sample([T.WEB, DST2], r.randrange(3))
            elif what == 4:
                self.unread = r.random() < .3
            elif what == 5:
                self.unjudged = r.random() < .3
            elif what == 6:
                self.wall += r.choice([-200, -30, 30, 200]) * S
            elif what == 7 and self.wall >= late and r.random() < .3:       # both the clock and the file wrong: nobody can know, see the limits
                self.file.write_text(r.choice(["", "{"]), encoding="utf-8")
                self.start()
            elif what == 8 and self.k.held and not self.unread and not self.k.fail and self.b.judged is not None:
                self.go(0)                      # what left after the last look and was wiped before the next one is known to nobody
                self.k.held and self.k.held[r.choice(list(self.k.held))].__setitem__(1, 0)
                self.go(0)
            self.go(r.choice([0, 1, 2, 5, 11, 30]))
            for dst in r.sample([T.WEB, DST2], 2):
                key = self.k.elems.get(f"{T.SRC} . {dst} . tcp . 443")
                n = self.out(r.choice([10, 100, 300]), r.randrange(6), dst=dst)
                if n:
                    got[key] = got.get(key, 0) + n
        self.assertTrue(all(n <= 1000 for n in got.values()), (seed, got))
        for g, (_, limit) in every.items():
            for key, n in got.items():
                if key.startswith(B.name_of(g, 0)[:-1]):
                    self.assertLessEqual(n, limit, (seed, key))
        return sum(got.values())

    def test_never_more_than_the_amount(self):
        self.assertGreater(sum(self.one(seed) for seed in range(60)), 20000)


class Text(unittest.TestCase):
    def test_a_line_that_is_written_in_pieces(self):
        got = []
        with mock.patch.object(B.sys, "stdout", mock.Mock(fileno=lambda: 7)), mock.patch.object(B.os, "write", lambda fd, data: got.append((fd, data[:3])) or min(3, len(data))):
            B._write("abcd")
        self.assertEqual(got, [(7, b"abc"), (7, b"d\n")])

    @unittest.skipUnless(os.name == "posix", "no directory to sync")
    def test_the_directory_is_synced_after_the_new_name_is_there(self):
        with tempfile.TemporaryDirectory() as d:
            b, said, sync = B.Budget("gw", None, Path(d) / "s.json", say=lambda s: None), [], os.fsync
            with mock.patch.object(B.os, "fsync", lambda fd: said.append((os.path.isdir(f"/proc/self/fd/{fd}"), json.loads((Path(d) / "s.json").read_text()))) or sync(fd)):
                b._save({"g": [1, 2]})
            self.assertEqual([x[0] for x in said], [False, True])
            self.assertEqual(said[1][1], {"g": [1, 2]})

    def test_paths_as_nft_wants_them(self):
        lo, hi = 0x0a090300, 0x0a0903ff
        self.assertEqual(B._key(((lo, lo), (lo, hi), "udp", (5, 9))), f"{T.ip(10, 9, 3, 0)} . {T.ip(10, 9, 3, 0)}-{T.ip(10, 9, 3, 255)} . udp . 5-9")
        row = {"src": T.SRC, "dst": f"{T.ip(10, 9, 3, 0)}-{T.ip(10, 9, 3, 255)}", "proto": "udp", "port": [5, 9]}
        self.assertEqual(B._path(row)[1:], ((lo, hi), "udp", (5, 9)))


if __name__ == "__main__":
    unittest.main()
