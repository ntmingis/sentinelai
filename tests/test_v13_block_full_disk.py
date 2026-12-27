"""D-325: a container that fills the system disk must not turn the automatic block off. The watcher holds one line into the gateway, tries again what could not
be carried out, and says when it could not block at all. The fake Docker is the one of ``test_v13_lab_executor``; the real kernel is in ``test_v13_gateway_real``."""
from __future__ import annotations

import errno
import json
import os
import unittest
from unittest import mock

from sentinelai import v13_gateway_budget as B
from sentinelai import v13_lab_executor as X
from sentinelai import v13_ledger as L
from sentinelai import v13_response_live as V
from tests import test_v13_lab_executor as F
from tests import test_v13_ledger_term as G
from tests import test_v13_response_gate as T

ADDR = F.ADDR


class Again(F.Live):
    """What happens to an attack while nobody can reach the gateway."""
    def setUp(self):
        super().setUp()
        self.at = 1

    def allowed(self):
        return self.led.conn.execute("SELECT count(*) FROM audit_event WHERE action='response.would_execute'").fetchone()[0]

    def on(self, seconds, step=0.5):
        """Runs on with a sensor that proves itself; ``[(second, line)]`` of what was said."""
        out, end = [], self.at + seconds
        while self.at < end:
            self.at += step
            whole = [self.at] if self.at == int(self.at) else []
            self.go(self.at, *self.health(*whole))
            out += [(self.at, a) for a in self.heard]
            self.why = next((a["why"] for a in self.heard if a["what"] == "AUTO_BLOCK_NOT_READY"), getattr(self, "why", None))
        return out

    def begin(self):
        self.go(self.at, *self.health(-40, 0), *self.attack(0.9))

    @staticmethod
    def names(said, *what):
        return [(at, a["what"], a.get("reason")) for at, a in said if not what or a["what"] in what]

    def test_blocked_as_soon_as_the_gateway_answers_again(self):
        self.lab.fail = {"list"}
        self.begin()
        said = self.on(40)
        self.assertEqual([x[1:] for x in self.names(said, "NOT_BLOCKED", "BLOCKED", "NEEDS_A_PERSON", "BLOCK_FAILED")], [("NOT_BLOCKED", "gateway_unreadable")])
        self.assertEqual((self.allowed(), self.lab.elements), (0, {}))       # waiting uses up no block of the hour
        self.lab.fail = set()
        at = self.at
        said = self.names(self.on(20), "BLOCKED", "NOT_BLOCKED")
        self.assertEqual([x[1] for x in said], ["BLOCKED"])
        self.assertLessEqual(said[0][0] - at, 6)
        self.assertEqual((self.allowed(), list(self.lab.elements)), (1, [ADDR]))

    def test_it_ends_with_the_memory_and_stays_open(self):
        self.lab.fail = {"list"}
        self.begin()
        self.on(130)
        self.lab.fail = set()
        said = self.on(400, 2)
        self.assertEqual((self.lab.elements, self.allowed()), ({}, 0))
        self.assertEqual([a["container_ids"] for _, a in said if a["what"] == "STILL_OPEN"], [[T.CID]])

    def test_the_gateway_fails_between_the_look_and_the_block(self):
        """Then there is an ALLOW already, and that one is carried out: a second would count against the limit of the hour."""
        real = X.execute

        def once(*a, **kw):
            self.lab.fail = {"list"}
            try:
                return real(*a, **kw)
            finally:
                self.lab.fail = set()
        with mock.patch.object(X, "execute", once):
            self.begin()
            said = self.names(self.on(3), "NOT_BLOCKED", "BLOCKED")
        self.assertEqual([x[1:] for x in said], [("NOT_BLOCKED", "gateway_unreadable")])
        later = self.names(self.on(40), "NOT_BLOCKED", "BLOCKED")
        self.assertEqual([x[1] for x in later], ["BLOCKED"])
        self.assertLessEqual(later[0][0] - said[0][0], 6)
        self.assertEqual(self.allowed(), 1)

    def lost(self, taken):
        """The line breaks during the change; ``taken``: the kernel has it all the same."""
        real = self.lab.__call__

        def run(args):
            if args[0] == "exec" and args[3] == "add" and not self.broke:
                self.broke = True
                if taken:
                    real(args)
                raise X.Unreachable("TimeoutError")
            return real(args)
        self.broke, self.w.run = False, run
        self.begin()

    def test_a_change_that_got_lost_is_made_again(self):
        self.lost(taken=False)
        said = self.on(45)
        self.assertEqual([(w, a.get("outcome")) for at, a in said for w in [a["what"]] if w in ("BLOCKED", "BLOCK_FAILED")], [("BLOCK_FAILED", "failed"), ("BLOCKED", "applied")])
        self.assertEqual((self.allowed(), list(self.lab.elements)), (2, [ADDR]))

    def test_a_change_that_was_taken_although_nobody_heard_it_is_read_back(self):
        self.lost(taken=True)
        said = self.on(45)
        self.assertEqual([a["outcome"] for _, a in said if a["what"] in ("BLOCKED", "BLOCK_FAILED")], ["applied"])
        self.assertEqual((self.allowed(), list(self.lab.elements)), (1, [ADDR]))

    def test_a_change_nobody_can_read_back(self):
        """It is not called a block; when the gateway answers again it is there, and nothing is asked a second time."""
        real = self.lab.__call__

        def run(args):
            out = real(args)
            if args[0] == "exec" and args[3] == "add":
                self.lab.fail = {"list"}
                raise X.Unreachable("TimeoutError")
            return out
        self.w.run = run
        self.begin()
        said = self.on(20)
        self.assertEqual([a["outcome"] for _, a in said if a["what"] in ("BLOCKED", "BLOCK_FAILED")], ["outcome_unknown"])
        self.lab.fail = set()
        said = self.on(45)
        self.assertEqual(self.names(said, "BLOCKED", "BLOCK_FAILED", "NOT_BLOCKED"), [])
        self.assertIn("ATTACK_CONTINUES_IN_BLOCKED_CONTAINER", [a["what"] for _, a in said])
        self.assertEqual((self.allowed(), len(self.lab.elements)), (1, 1))

    def test_what_the_kernel_refuses_is_not_asked_again(self):
        self.lab.elements = {T.ip(10, 9, 7, 7): 1 << 62, T.ip(10, 9, 7, 8): 1 << 62}
        self.begin()
        said = self.on(60)
        self.assertEqual([(a["outcome"], a["error"]) for _, a in said if a["what"] in ("BLOCKED", "BLOCK_FAILED")], [("failed", "exit 1")])
        self.assertEqual(self.allowed(), 1)

    def test_a_gateway_that_does_not_answer_is_told_without_an_attack(self):
        self.go(self.at, *self.health(-40, 0))
        self.lab.fail = {"list"}
        said = self.names(self.on(100))
        self.assertEqual({x[1] for x in said}, {"AUTO_BLOCK_NOT_READY"})
        self.assertLessEqual(said[0][0] - 1, 11)
        self.assertEqual(len(said), 2)                                      # again after a minute
        self.assertEqual(self.why, "RuntimeError: exit 1")
        self.lab.fail = set()
        at = self.at
        said = self.names(self.on(100))
        self.assertEqual([x[1] for x in said], ["AUTO_BLOCK_READY"])
        self.assertLessEqual(said[0][0] - at, 5.5)

    def test_one_odd_answer_is_no_alarm(self):
        self.go(self.at, *self.health(-40, 0))
        self.on(30)
        self.lab.fail = {"list"}
        self.on(5)
        self.lab.fail = set()
        self.assertEqual(self.on(60), [])

    def test_the_gate_is_not_asked_when_the_gateway_stopped_answering_a_moment_ago(self):
        self.go(self.at, *self.health(-40, 0))
        self.lab.fail = {"list"}
        self.go(self.at, *self.attack(0.9))
        self.assertEqual([x[1:] for x in self.names(self.on(3), "NOT_BLOCKED")], [("NOT_BLOCKED", "gateway_unreadable")])
        self.assertEqual(self.allowed(), 0)

    def test_an_allow_nobody_can_carry_out_is_told_once(self):
        """The gateway answers this program and not the executor, again and again."""
        with mock.patch.object(X, "execute", side_effect=X.Refused("gateway_unreadable")) as tries:
            self.begin()
            said = self.on(50)
        self.assertEqual([x[1:] for x in self.names(said, "NOT_BLOCKED", "BLOCKED")], [("NOT_BLOCKED", "gateway_unreadable")])
        self.assertEqual((tries.call_count > 5, self.allowed()), (True, 1))

    def test_a_change_nobody_could_read_back_and_that_is_gone_is_made_again(self):
        """The gateway took it and was started again before it answered."""
        real = self.lab.__call__

        def run(args):
            out = real(args)
            if args[0] == "exec" and args[3] == "add" and not self.broke:
                self.broke, self.lab.fail = True, {"list"}
            return out
        self.broke, self.w.run = False, run
        self.begin()
        said = self.on(10)
        self.assertEqual([(a["outcome"], a["error"]) for _, a in said if a["what"] == "BLOCK_FAILED"], [("outcome_unknown", None)])
        self.lab.elements, self.lab.fail = {}, set()
        self.assertEqual([x[1] for x in self.names(self.on(45), "BLOCKED", "BLOCK_FAILED")], ["BLOCKED"])
        self.assertEqual((self.allowed(), list(self.lab.elements)), (2, [ADDR]))

    def test_the_gateway_is_asked_at_the_start_and_every_five_seconds(self):
        looks = lambda: sum(c[0] == "exec" for c in self.lab.calls)
        self.go(self.at, *self.health(-40, 0))
        self.assertEqual(looks(), 1)
        self.on(60)
        self.assertTrue(11 <= looks() <= 13, looks())

    def test_a_gateway_that_does_not_answer_is_not_asked_all_the_time(self):
        """Each question may take three seconds, and the sensor is not read meanwhile."""
        self.lab.fail = {"list"}
        self.begin()
        before = len(self.lab.calls)
        self.on(50)
        self.assertLessEqual(sum(c[0] == "exec" for c in self.lab.calls[before:]), 11)

    def test_when_docker_was_slow_the_gateway_waits_for_the_next_tick(self):
        self.go(self.at, *self.health(-40, 0))
        real, looks = X.maintain, []

        def slow(*a, **kw):
            self.lab.shift += 5 * T.S
            return real(*a, **kw)
        with mock.patch.object(X, "maintain", slow), mock.patch.object(X, "blocked", side_effect=lambda *a: looks.append(a) or {}):
            self.on(3)
        self.assertEqual(looks, [])

    def test_the_second_outage_is_told_at_once_too(self):
        self.go(self.at, *self.health(-40, 0))
        for _ in range(2):
            self.lab.fail = {"list"}
            self.assertEqual([x[1] for x in self.names(self.on(16))], ["AUTO_BLOCK_NOT_READY"])
            self.lab.fail = set()
            self.assertEqual([x[1] for x in self.names(self.on(6))], ["AUTO_BLOCK_READY"])

    def test_what_is_final_is_not_tried_again(self):
        """Refused for another reason than the gateway: told once, a person decides."""
        with mock.patch.object(X, "execute", side_effect=X.Refused("not_the_lab")):
            self.begin()
            said = self.on(60)
        self.assertEqual([x[1:] for x in self.names(said, "NOT_BLOCKED", "BLOCKED")], [("NOT_BLOCKED", "not_the_lab")])
        self.assertEqual((self.names(self.on(20), "BLOCKED", "NOT_BLOCKED"), self.allowed()), ([], 1))

    def test_an_allow_that_was_refused_for_good_is_not_used_for_the_next_attack(self):
        with mock.patch.object(X, "execute", side_effect=X.Refused("target_not_behind_gateway")):
            self.begin()
            self.on(31)
        self.go(self.at, *self.attack(self.at - 0.1, pid=300))
        self.assertEqual([a["what"] for a in self.heard], ["BLOCKED"])
        self.assertEqual(self.allowed(), 2)

    def test_a_work_directory_on_a_full_disk(self):
        """The evidence cannot be written, so nothing is decided; and it does not end the watcher."""
        real = V.Path.write_bytes

        def full(p, data):
            if p.suffix == ".jsonl":
                raise OSError(errno.ENOSPC, "full")
            return real(p, data)
        with mock.patch.object(V.Path, "write_bytes", full):
            self.begin()
            self.assertEqual([x[1:] for x in self.names(self.on(30), "NOT_BLOCKED", "BLOCKED")], [("NOT_BLOCKED", "error:OSError")])
        self.assertEqual([x[1] for x in self.names(self.on(6), "NOT_BLOCKED", "BLOCKED")], ["BLOCKED"])

    def test_a_ledger_that_refuses_the_intent_blocks_nothing_and_is_tried_again(self):
        real = X._write

        def full(led, record_id, stage, now, **kw):
            if stage == "intent" and self.at < 20:
                raise L.LedgerError("disk is full")
            return real(led, record_id, stage, now, **kw)
        with mock.patch.object(X, "_write", full):
            self.begin()
            said = self.on(18)
            self.assertEqual([x[1:] for x in self.names(said, "NOT_BLOCKED", "BLOCKED")], [("NOT_BLOCKED", "error:LedgerError")])
            self.assertEqual((self.lab.elements, self.lab.writes()), ({}, []))
            self.assertEqual([x[1] for x in self.names(self.on(6), "NOT_BLOCKED", "BLOCKED")], ["BLOCKED"])
        self.assertEqual(self.allowed(), 1)

    def test_an_allow_that_became_too_old_is_not_carried_out(self):
        real = X._write

        def full(led, record_id, stage, now, **kw):
            if stage == "intent" and self.at < 70:
                raise L.LedgerError("disk is full")
            return real(led, record_id, stage, now, **kw)
        with mock.patch.object(X, "_write", full):
            self.begin()
            self.go(self.at, *self.attack(0.95, pid=300))                    # a second attack in the same container needs no second ALLOW
            said = self.names(self.on(80), "NOT_BLOCKED", "BLOCKED", "NEEDS_A_PERSON")
        self.assertEqual([x[1] for x in said], ["NOT_BLOCKED", "NOT_BLOCKED", "BLOCKED"])
        self.assertEqual(self.allowed(), 2)

    def test_a_ledger_without_room_for_its_lock_does_not_stop_the_watcher(self):
        with mock.patch.object(X, "_alone", side_effect=OSError(errno.ENOSPC, "full")):
            self.begin()
            self.assertIn("LEDGER_NOT_WRITTEN", [a["what"] for a in self.heard])
            self.on(5)
        self.assertEqual([x[1] for x in self.names(self.on(12), "BLOCKED")], ["BLOCKED"])

for _n in [n for n in dir(F.Live) if n.startswith("test_")]:               # those run in their own module
    setattr(Again, _n, None)


class Codes(unittest.TestCase):
    def test_what_docker_says_itself_is_not_the_answer_of_nft(self):
        for code, lost in ((1, False), (124, False), (125, True), (126, True), (128, True)):
            with mock.patch.object(X.subprocess, "run", return_value=mock.Mock(returncode=code, stderr=b"", stdout=b"")), self.assertRaises(RuntimeError) as e:
                X.docker(["exec", "gw", "nft"])
            self.assertEqual((isinstance(e.exception, X.Unreachable), str(e.exception)), (lost, f"exit {code}"))
        with mock.patch.object(X.subprocess, "run", side_effect=X.subprocess.TimeoutExpired("docker", 3)), self.assertRaises(X.Unreachable):
            X.docker(["exec", "gw", "nft"])


class Held(G.Gateway):
    """The line of the watcher: the same as that of the budget program, but it asks for one table."""
    def setUp(self):
        super().setUp()
        self.line = V.gateway_line("gw")
        self.addCleanup(self.line.end)
        self.run_ = V.over(self.line)

    def test_everything_over_one_line(self):
        self.put(rules='{"x": 1}\n')
        look = ["exec", "gw", "nft", "-j", "list", "table", "inet", X.TABLE]
        self.assertEqual(json.loads(self.run_(look)), {"x": 1})
        self.put(full="")                                                   # Docker can begin nothing in the gateway any more
        self.assertEqual(json.loads(self.run_(look)), {"x": 1})
        self.assertEqual(self.run_(["exec", "gw", "nft", "add", "element", "inet", X.TABLE, X.SET, f"{{ {ADDR} timeout 900s }}"]), "")
        self.assertEqual((self.d / "got").read_text(encoding="utf-8"), f"add element inet sentinel_block blocked {{ {ADDR} timeout 900s }}\n")
        self.assertEqual(self.run_(["inspect", "gw"]).strip(), "a" * 64)    # all the rest goes to Docker itself
        self.assertEqual(self.opened(), 1)

    def test_it_asks_for_the_block_table_only(self):
        self.assertIn(f"nft -j list table inet {X.TABLE} ", self.line.serve)
        self.assertNotIn("ruleset", self.line.serve)
        self.assertEqual(self.line.seconds, X.CALL_SECONDS)

    def test_errors(self):
        look, add = ["exec", "gw", "nft", "-j", "list"], ["exec", "gw", "nft", "add", "x"]
        self.run_(look)
        self.put(code="1")
        with self.assertRaises(RuntimeError) as e:                          # the kernel's own no
            self.run_(add)
        self.assertEqual((str(e.exception), isinstance(e.exception, X.Unreachable)), ("exit 1", False))
        with self.assertRaises(X.Unreachable):
            self.run_(look)
        self.put(code="0", full="")
        self.line.end()
        for args in (look, add):
            with self.assertRaises(X.Unreachable):
                self.run_(args)

    def test_another_container_has_the_name_of_the_gateway(self):
        """Nothing may be written into the old one and read back from there."""
        self.run_(["exec", "gw", "nft", "-j", "list"])
        self.put(id="b" * 64)
        self.run_(["exec", "gw", "nft", "add", "x"])
        self.assertEqual((self.line.to, self.opened()), ("b" * 64, 2))


for _n in [n for n in dir(G.Gateway) if n.startswith("test_")]:
    setattr(Held, _n, None)


class Log(unittest.TestCase):
    """A log on a full disk: nothing ends, nothing is torn, and what is gone is counted."""
    def setUp(self):
        self.room, self.got = 10 ** 9, b""
        p = mock.patch.object(V.os, "write", self.write)
        p.start()
        self.addCleanup(p.stop)
        self.out = V.Out(1)

    def write(self, fd, data):
        n = min(self.room, len(data))
        if not n:
            raise OSError(errno.ENOSPC, "full")
        self.room -= n
        self.got += data[:n]
        return n

    def lines(self):
        return self.got.decode().splitlines()

    def test_what_could_not_be_written_comes_later_and_whole(self):
        self.out.say("one")
        self.room = 5
        for x in ("two", "three", "four"):
            self.out.say(x)
        self.assertEqual(self.got, b"one\ntwo\nt")
        self.room = 10 ** 9
        self.out.push()
        self.assertEqual(self.lines(), ["one", "two", "three", "four"])

    def test_the_last_thousand_are_kept_and_the_rest_is_counted(self):
        self.room = 1
        for i in range(1300):
            self.out.say(f"{i}")
        self.room = 10 ** 9
        self.out.push()
        first, told, *rest = self.lines()
        self.assertEqual((first, json.loads(told)["what"], json.loads(told)["count"]), ("0", "LINES_NOT_WRITTEN", 299))
        self.assertEqual((rest[0], rest[-1], len(rest)), ("300", "1299", 1000))
        self.out.say("x")
        self.assertEqual(self.lines()[-1], "x")


    def test_a_log_that_nobody_reads_stops_the_program(self):
        with mock.patch.object(V.os, "write", side_effect=BrokenPipeError(errno.EPIPE, "gone")), self.assertRaises(BrokenPipeError):
            self.out.say("one")


class Main(unittest.TestCase):
    def test_the_program_uses_the_line_and_the_patient_log(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for n in "par":
                with open(os.path.join(d, n), "w", encoding="utf-8") as f:
                    f.write("{}")
            seen = {}

            class Watcher:
                def __init__(self, *a, run, say, **kw):
                    seen.update(run=run, say=say, ticks=0)

                def tick(self):
                    seen["ticks"] += 1
                    if seen["ticks"] == 3:
                        raise KeyboardInterrupt
            line, out = mock.Mock(), mock.Mock()
            with mock.patch.multiple(V, Watcher=Watcher, gateway_line=mock.Mock(return_value=line), over=mock.Mock(return_value="over it"), Out=mock.Mock(return_value=out)):
                code = V.main(["--ledger", os.path.join(d, "l"), "--sensor", "s", "--workdir", d, "--gateway", "gw", "--interval", "0",
                               "--policy", os.path.join(d, "p"), "--allowlist", os.path.join(d, "a"), "--assets", os.path.join(d, "r")])
                V.gateway_line.assert_called_once_with("gw")
                V.over.assert_called_once_with(line)
        self.assertEqual((code, seen["run"], seen["say"], out.push.call_count), (0, "over it", out.say, 2))
        line.end.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
