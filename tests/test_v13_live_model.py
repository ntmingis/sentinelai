"""The live watcher against ``docs/LIVE_STATES_V13.md``: long random orders of attacks, sensor losses, late lines, clock steps, doubtful answers
of Docker, restarts, crashes in the middle of a tick, a cut sensor file, a ledger that cannot be written and containers that stop or move, with
fixed seeds. The judge knows what the fake kernel holds and what a person was told; it does not look into the watcher.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import tempfile
import unittest
from pathlib import Path

from sentinelai import v13_ledger as L
from sentinelai import v13_response_live as V
from tests import test_v13_lab_executor as LAB
from tests import test_v13_response_gate as T

S = T.S
CIDS = (T.CID, T.CID2, T.CID3)
# what tells a person that a container is not, or not surely, blocked
OPEN = {"NOT_BLOCKED", "NEEDS_A_PERSON", "BLOCK_FAILED"}


class World(T.LedgerTests):
    """The fake lab, a sensor file and a watcher that can be started again. ``now`` is the monotonic second of the test."""

    def runTest(self):
        pass

    def setUp(self):
        super().setUp()
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.lab, self.said, self.late, self.faults = LAB.FakeLab(), [], [], {}
        self.away = {}                              # containers that do not run
        self.lab.boxes[T.CID3] = (T.ip(10, 9, 1, 4), "a3")
        self.lab.now, self.drops, self.pid, self.wrong = T.T0, 0, 1000, []
        self.attacks, self.quiet, self.losses, self.starts, self.cuts, self.ends = [], [], [], [], [], []
        self.ticks = []
        self.snapshots = []                         # when each came into the file
        self.reached, self.die_at, self.calls = set(), None, 0
        self.tx = self.led._tx
        self.next_health, self.unsaid = self.now - 40, 0
        self.sensor = self.dir / "events.json"
        self.sensor.write_bytes(b"")
        self.start()

    @property
    def now(self):
        return (self.lab.mono() - T.T0) / S

    def say(self, text):
        a = json.loads(text)
        self.said.append((self.now, a))
        if a["what"] == "BLOCKED" and not self.held(a["container_id"]):
            self.wrong.append(("called blocked", self.now, a["container_id"]))

    def held(self, cid):
        return cid in self.lab.boxes and self.lab.elements.get(self.lab.boxes[cid][0], 0) > self.lab.mono()

    def start(self):
        self.starts.append(self.now)
        self.w = V.Watcher(self.led, self.sensor, self.dir, "gw", policy=json.loads(T.CONFIG.read_text(encoding="utf-8")), allowlist=LAB.ALLOWED,
                           assets=T.registry(*map(T.asset, CIDS)), run=self.docker, clock=self.lab.clock, say=self.say, **LAB.clocks(self.lab))

    def deliver(self, alerts, delay, note):
        """``note(second)`` is called when the lines are in the file."""
        self.late.append((self.now + delay, alerts, note))

    def attack(self, cid, delay=0.0, connects=True):
        if cid not in self.lab.boxes:
            return
        self.pid += 1
        t = self.lab.now
        rows = [T.execve(t, self.pid, T.INIT, T.SHIM, cid=cid)] + ([T.connect(t + S // 100, self.pid, T.INIT, T.SHIM, cid=cid)] if connects else [])
        self.deliver(rows, delay, lambda at: (self.attacks if connects else self.quiet).append((at, cid)))

    def torn(self, cid, first):
        """The sensor file is cut between the two lines of one attack."""
        if cid not in self.lab.boxes:
            return
        self.pid += 1
        t = self.lab.now
        rows = [T.execve(t, self.pid, T.INIT, T.SHIM, cid=cid), T.connect(t + S // 100, self.pid, T.INIT, T.SHIM, cid=cid)]
        self.deliver([rows[first]], 0, lambda at: None)
        self.step(0.5)
        self.cut()
        self.step(0.5)
        self.deliver([rows[1 - first]], 0, lambda at: self.attacks.append((at, cid)))

    def harmless(self, cid):
        if cid in self.lab.boxes:
            self.deliver([T.execve(self.lab.now, 700, T.INIT, T.SHIM, cid=cid, memfd=False, exe="/usr/bin/python3", cmdline="python3 -c pass")], 0, lambda at: None)

    def lose(self, delay=0.0, ahead=0):
        self.deliver([T.drop(self.lab.now + int(ahead * S))], delay, self.losses.append)

    def step(self, seconds=0.5):
        self.lab.now += int(seconds * S)
        while self.next_health <= self.now:
            if "no_metrics" not in self.faults:
                changed, self.unsaid = self.drops != self.unsaid, self.drops
                note = lambda at, changed=changed: (self.snapshots.append(at), self.losses.append(at) if changed else None)
                self.deliver([T.metrics(self.lab.now - int((self.now - self.next_health) * S), self.drops)], self.next_health - self.now, note)
            self.next_health += 2
        ready = sorted((x for x in self.late if x[0] <= self.now), key=lambda x: x[0])
        self.late = [x for x in self.late if x[0] > self.now]
        with open(self.sensor, "ab") as f:
            for _, alerts, note in ready:
                f.write("".join(json.dumps(a) + "\n" for a in alerts).encode())
                note(self.now)
        if self.snapshots and self.now - self.snapshots[-1] > 120:
            self.reached.add("a gap of 120 s")
        for name in [n for n, until in self.faults.items() if until <= self.now]:
            del self.faults[name]
        self.lab.fail = {n for n in self.faults if n not in ("third", "null", "short", "table", "ledger", "no_metrics")} | ({"add", "delete"} if "table" in self.faults else set())
        self.lab.edit = (lambda items: []) if "table" in self.faults else (lambda items: items)
        self.led._tx = self.full if "ledger" in self.faults else self.tx
        third = lambda n: {**n, "Containers": {**n["Containers"], "third": {}}}
        self.lab.net = third if "third" in self.faults else lambda n: n
        self.calls = 0
        self.ticks.append(self.now)
        try:
            self.w.tick()
        except KeyboardInterrupt:                   # killed; somebody starts it again
            self.die_at = None
            self.reached.add("crash")
            self.start()

    def full(self):
        self.reached.add("ledger")
        raise L.LedgerError("disk full")

    def cut(self):
        self.cuts.append(self.now)
        self.sensor.write_bytes(b"")

    def move(self, cid, how):
        """The container stops, comes back, or gets another address."""
        full = cid * 5 + "0000"
        if how == "back":
            if cid not in self.lab.boxes:
                self.lab.stopped.discard(full)
                self.lab.boxes[cid] = self.away.pop(cid)
        elif cid in self.lab.boxes:
            address, net = self.lab.boxes[cid]
            if how == "address":
                self.lab.boxes[cid] = (T.ip(10, 9, 1, 50 + len(self.said) % 200), net)
            else:
                self.away[cid] = self.lab.boxes.pop(cid)
                self.ends.append((self.now, cid))
                self.reached.add("container " + how)
                if how == "stop":
                    self.lab.stopped.add(full)

    def docker(self, args):
        self.calls += 1
        if self.die_at == self.calls:
            raise KeyboardInterrupt
        out = self.lab(args)
        if "null" in self.faults and args[0] == "inspect" and args[1:] != ["gw"]:
            out = json.dumps([{**c, "NetworkSettings": {"Networks": None}} for c in json.loads(out)])
        if "short" in self.faults and args[0] == "ps":                  # the list leaves out everything but the gateway
            out = LAB.GWID
        return out

    def run_for(self, seconds, step=0.5):
        end = self.now + seconds
        while self.now < end:
            self.step(step)

    def clock_step(self, seconds):
        self.lab.now += int(seconds * S)
        self.lab.shift -= int(seconds * S)

    def settle(self):
        """Everything answers again and every late line has come; then nothing may be left over."""
        self.faults.clear()
        self.die_at = None
        while self.late and max(x[0] for x in self.late) > self.now + 2:
            self.step(1)
        self.run_for(70, 1)
        while self.told({"BLOCK_CLOSED"}, self.now - 15):               # what a block covered until just now is decided or told within 10 s
            self.run_for(5, 1)

    def told(self, what, since, cid=None):
        return [at for at, a in self.said if at >= since and a["what"] in what and (cid is None or a.get("container_id") == cid)]

    def forgotten_at_start(self, since):
        return [at for at, a in self.said if at >= since and a["what"] == "EVENTS_NOT_JUDGED" and a.get("why") == "before_start"]

    def judge(self):
        """The rules of the model, as a list of ``(rule, second, container)`` that were broken."""
        out = list(self.wrong)
        ended = lambda at, cid: any(e >= at and c == cid for e, c in self.ends)             # the program died with its container
        for at, cid in self.attacks:
            if not (ended(at, cid) or self.told(OPEN | {"BLOCKED"}, at, cid) or self.held(cid) or self.forgotten_at_start(at)):
                out.append(("attack dropped", at, cid))
        for at, cid in self.quiet:
            if not (ended(at, cid) or self.told(OPEN | {"SUSPICIOUS"}, at, cid) or self.held(cid) or self.forgotten_at_start(at)):
                out.append(("suspicious program dropped", at, cid))
        for at in self.losses:
            again = [s for s in self.starts if s >= at]                 # a restart reads the file again
            limit = min((t for t in self.ticks if t >= at + 8), default=at + 8)              # some orders look only every 5 s
            soon = [t for t in self.told({"SENSOR_LOST_EVENTS"}, at) if t <= limit or (again and t <= again[0] + 8)]
            # not covered by the model: the watcher dies within the wait between two lines, and the file is cut before the next one reads it
            both = any(at <= s <= at + 8 for s in self.starts) and any(at <= c <= at + 8 for c in self.cuts)
            # nor this: cut, then started again before the first new snapshot, so there is nothing to compare with
            cut = max((c for c in self.cuts if c <= at), default=None)
            blind = cut is not None and any(cut <= s <= at for s in self.starts) and not any(cut < m < at for m in self.snapshots)
            if not (soon or both or blind or self.forgotten_at_start(at) or any(at <= t <= at + 8 for t in self.told({"SENSOR_FILE_CUT"}, at))):
                out.append(("loss not told", at, None))
        try:
            left = json.loads((self.dir / "open.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            left = {}
        for cid in {a["container_id"] for _, a in self.said if a["what"] == "BLOCKED"}:
            last = max(at for at, a in self.said if a["what"] == "BLOCKED" and a["container_id"] == cid)
            if cid in self.lab.boxes and not self.held(cid) and not ended(last, cid) and cid not in left:
                out.append(("a block is over, the container runs, nothing is open", self.now, cid))
        return out


def world(case) -> World:
    w = World()
    w.setUp()
    case.addCleanup(w.doCleanups)
    return w


for _n in [n for n in dir(T.LedgerTests) if n.startswith("test_")]:
    setattr(World, _n, None)


def random_walk(w: World, rng: random.Random, steps: int) -> None:
    ops = {"attack": 6, "quiet": 4, "lose": 4, "fault": 6, "clock": 2, "restart": 1, "wait": 6, "near_end": 3, "element": 1,
           "cut": 2, "crash": 2, "move": 3, "drops": 2, "crash_and_cut": 2, "torn": 2, "under_block": 8, "keep_last": 2}
    w.run_for(rng.choice((0.5, 3)))
    for _ in range(steps):
        op = rng.choices(list(ops), list(ops.values()))[0]
        cid, delay = rng.choice(CIDS), rng.choice((0, 0, 0, 0.5, 3, 50, 119, 121, 200))
        if op == "attack":
            for _ in range(rng.choice((1, 1, 2, 3))):
                w.attack(cid, delay)
                w.lab.now += S // 20
        elif op == "quiet":
            w.attack(cid, delay, connects=False)
        elif op == "lose":
            w.lose(delay, rng.choice((0, 0, 0, 60, 4000)))
        elif op == "fault":
            w.faults[rng.choice(("list", "third", "ps", "info", "inspect", "delete", "add", "null", "short", "table", "ledger", "no_metrics"))] = w.now + rng.choice((0.4, 0.9, 2, 8, 40, 150))
        elif op == "clock":
            w.clock_step(rng.choice((-3600, -60, -3, 3, 60, 3600)))
        elif op == "restart":
            w.start()
        elif op == "cut":
            w.cut()
        elif op == "crash":
            w.die_at = rng.randrange(1, 12)
        elif op == "crash_and_cut":                                     # seen, not told, and the lines are gone
            w.attack(cid, 0, connects=rng.random() < 0.7)
            w.die_at = rng.randrange(1, 12)
            w.step(0.5)
            w.die_at = None
            w.start()
            w.cut()
            if rng.random() < 0.7:
                w.harmless(cid)
        elif op == "keep_last":                                         # started again, and of the file only the last line is left (V1, V2)
            for _ in range(rng.choice((1, 2, 3))):
                w.attack(cid, 0, connects=rng.random() < 0.5)
                w.lab.now += S // 20
            w.step(0.5)
            w.cuts.append(w.now)
            w.sensor.write_bytes(b"".join(w.sensor.read_bytes().splitlines(keepends=True)[-1:]))
            w.start()
        elif op == "torn":
            w.torn(cid, rng.randrange(2))
        elif op == "under_block":                                       # pure chance almost never meets a block (review of 30fb09f)
            how = rng.choice(("address", "stop", "ledger", "table", "list", "cut", "refused", "no_metrics"))
            w.run_for(35, 5)
            if how in ("refused", "no_metrics"):
                w.faults[{"refused": "add"}.get(how, how)] = w.now + 12
            w.attack(cid)
            w.run_for(0.5 if how == "cut" else 12 if how == "no_metrics" else 4)
            if how == "cut":
                w.cut()
            elif how in ("address", "stop"):
                w.move(cid, how)
            elif how not in ("refused", "no_metrics"):
                if how == "ledger":
                    w.run_for(885, 5)
                w.faults[how] = w.now + 40
                w.attack(cid)
        elif op == "move":
            w.move(cid, rng.choice(("stop", "remove", "address", "back", "back")))
        elif op == "drops":
            w.drops += 1
        elif op == "element":
            w.lab.elements.clear()
        elif op == "near_end":                                          # just before the kernel ends a block
            live = [e for e in w.lab.elements.values() if e > w.lab.mono()]
            if live:
                left = (min(live) - w.lab.mono()) / S - rng.choice((12, 6, 3, 1))
                w.run_for(max(0, left), 5)
                w.attack(cid)
        w.run_for(rng.choice((0.5, 0.5, 1, 3, 10, 100)), 0.5 if rng.random() < 0.7 else 3)


class RandomOrders(unittest.TestCase):
    # chosen so that together they reach each thing below at least twice
    SEEDS, STEPS = range(*map(int, os.environ["LIVE_MODEL_SEEDS"].split())) if "LIVE_MODEL_SEEDS" in os.environ else (0, 1, 2, 3, 4, 5, 6, 7, 140, 197, 225, 324), 25

    def test_no_order_of_events_breaks_a_rule(self):
        broken, reached = {}, set()
        for seed in self.SEEDS:
            w = world(self)
            try:
                random_walk(w, random.Random(seed), self.STEPS)
                w.settle()
            except Exception as e:                                      # noqa: BLE001  rule 6: nothing may stop the watcher
                broken[seed] = [("watcher stopped", w.now, repr(e))]
            else:
                if w.judge():
                    broken[seed] = w.judge()
            reached |= w.reached | {a["what"] for _, a in w.said} | {a.get("detail") or a.get("reason") for _, a in w.said}
            w.doCleanups()
        self.assertEqual("\n".join(f"seed {s}: {b[:3]}" for s, b in broken.items()), "")
        # an order that never happens proves nothing (review of 30fb09f)
        self.assertEqual({"crash", "ledger", "container_gone", "address_changed", "ttl_ended", "element_missing", "block_state_unknown", "evidence_gone",
                              "sensor_file_cut", "SENSOR_FILE_CUT", "SENSOR_LOST_EVENTS", "LEDGER_NOT_WRITTEN", "BLOCK_NOT_VERIFIED", "SENSOR_SILENT",
                              "a gap of 120 s", "container remove", "container stop", "STILL_OPEN", "ATTACK_CLOSED", "BLOCK_FAILED", "BLOCKED"} - reached, set())


class KnownOrders(unittest.TestCase):
    """The four orders of the review of ``d2339bc``, judged by the same rules."""

    def setUp(self):
        self.w = world(self)

    def clean(self):
        self.w.settle()
        self.assertEqual(self.w.judge(), [])

    def test_doubt_just_before_the_block_ends(self):       # B1
        for fault in ("list", "third"):
            with self.subTest(fault):
                self.w = w = world(self)
                w.attack(T.CID)
                w.run_for(10)
                self.assertTrue(w.held(T.CID))
                w.run_for(884, 4)
                w.attack(T.CID)
                w.faults[fault] = w.now + 4                    # the proof that nothing was lost comes in this time
                w.run_for(30)
                self.assertTrue(w.held(T.CID))
                self.clean()

    def test_two_attacks_before_the_first_snapshot(self):               # B2
        w = self.w
        w.run_for(0.5)
        w.attack(T.CID)
        w.run_for(0.5)
        w.attack(T.CID)
        w.run_for(5)
        self.assertTrue(w.held(T.CID))
        w.run_for(915, 1)
        self.assertFalse(w.held(T.CID))
        w.attack(T.CID, connects=False)
        self.clean()

    def test_a_drop_alert_that_comes_late(self):                        # B4
        for delay in (119, 121, 1000):
            with self.subTest(delay):
                self.w = world(self)
                self.w.lose(delay)
                self.w.run_for(delay + 10, 1)
                self.clean()

    def test_losses_after_one_from_the_future_or_a_clock_step(self):    # B6
        for ahead, back in ((60, 0), (0, -60)):
            with self.subTest(ahead=ahead, back=back):
                self.w = w = world(self)
                w.run_for(10)
                w.lose(ahead=ahead)
                w.run_for(7)
                w.clock_step(back)
                w.lose()
                w.run_for(10)
                self.clean()


if __name__ == "__main__":
    unittest.main()
