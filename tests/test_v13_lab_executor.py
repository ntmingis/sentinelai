"""The lab executor and the live watcher against a fake Docker whose ``nft`` answers have the shape nft 1.0.2 printed for
``lab/egress_gateway/gateway.nft``. Nothing here touches a real firewall."""
from __future__ import annotations

import ast
import contextlib
import copy
import inspect
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from sentinelai import v13_ledger as L
from sentinelai import v13_lab_executor as X
from sentinelai import v13_response_gate as G
from sentinelai import v13_response_live as V
from sentinelai import v13_response_log as R
from tests import test_v13_response_gate as T

ROOT = Path(__file__).resolve().parent.parent
S = T.S
ADDR, ADDR2 = T.ip(10, 9, 1, 2), T.ip(10, 9, 1, 3)
GWID = "9" * 64
ALLOWED = {"schema": "response_allowlist_v1", "entries": []}


class FakeLab:
    """Containers ``{id: (address, network)}`` and the block set of the gateway, with a clock the test moves."""

    def __init__(self):
        self.now, self.elements, self.calls, self.fail = T.NOW, {}, [], set()
        self.boxes = {T.CID: (ADDR, "a1"), T.CID2: (ADDR2, "a2")}
        self.edit = self.net = lambda x: x
        self.stopped = set()                # full ids that "inspect" still knows and "ps" does not list
        self.shift = 0                      # monotonic time minus wall time: a clock step changes both (D-313)

    def clock(self):
        return self.now

    def mono(self):                         # the kernel counts its timeouts with this one
        return self.now + self.shift

    def table(self):
        t = {"family": "inet", "table": "sentinel_block"}
        st = {"family": "inet", "name": "blocked", "table": "sentinel_block", "type": "ipv4_addr", "handle": 2, "size": 2, "flags": ["timeout"]}
        live = {a: e for a, e in self.elements.items() if e > self.mono()}
        if live:
            st["elem"] = [{"elem": {"val": a, "timeout": 900, "expires": (e - self.mono()) // S}} for a, e in live.items()]
        rule = lambda f, h: {"rule": {**t, "chain": "forward", "handle": h, "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": f}}, "right": "@blocked"}},
            {"counter": {"packets": 3, "bytes": 4}}, {"drop": None}]}}
        return self.edit([{"metainfo": {"version": "1.0.2"}}, {"table": {"family": "inet", "name": "sentinel_block", "handle": 2}}, {"set": st},
                          {"chain": {**t, "name": "forward", "handle": 1, "type": "filter", "hook": "forward", "prio": -10, "policy": "accept"}},
                          rule("saddr", 3), rule("daddr", 4)])

    def __call__(self, args):
        self.calls.append(args)
        verb = args[0] if args[0] != "exec" else "list" if args[3] == "-j" else args[3]
        if verb in self.fail:
            raise RuntimeError("exit 1")
        if args[0] == "ps":
            return "\n".join([GWID, *(c * 5 + "0000" for c in self.boxes)])
        if args[0] == "info":
            return T.HOST + "\n"
        if args[:2] == ["network", "ls"]:
            return "n"
        if args[:2] == ["network", "inspect"]:
            row = lambda n: self.net({"Name": n, "Driver": "bridge", "EnableIPv6": False, "Internal": True, "Options": {X.ISOLATED: "isolated"},
                                      "Containers": {i: {} for i in [GWID, *(c * 5 + "0000" for c, b in self.boxes.items() if b[1] == n)]}})
            return json.dumps([row(n) for n in (("a1", "a2", "a3") if args[2:] == ["n"] else args[2:])])
        if args[0] == "inspect":
            here = {i: i for i in (GWID, *(c * 5 + "0000" for c in self.boxes), *self.stopped)}
            full = [GWID if a == "gw" else next((i for i in here if i.startswith(a)), None) for a in args[1:]]
            if None in full:
                raise getattr(X, "NoSuchObject", RuntimeError)("no such object")
            nets = lambda c: ({"a1": {"IPAddress": "g"}, "a2": {"IPAddress": "g"}, "a3": {"IPAddress": "g"}} if c in ("gw", GWID) else
                              {"a1": {"IPAddress": ""}} if c in self.stopped else {self.boxes[c[:12]][1]: {"IPAddress": self.boxes[c[:12]][0]}})
            return json.dumps([{"Id": c, "State": {"Running": c not in self.stopped}, "HostConfig": {"NetworkMode": "x"}, "NetworkSettings": {"Networks": nets(c)}} for c in full])
        if verb == "list":
            return json.dumps({"nftables": self.table()})
        m = re.fullmatch(r"\{ (\S+)(?: timeout (\d+)s)? \}", args[-1])
        if verb == "add":
            if len([e for e in self.elements.values() if e > self.mono()]) >= 2:
                raise RuntimeError("exit 1")
            self.elements[m[1]] = self.mono() + int(m[2]) * S
        else:
            del self.elements[m[1]]
        return ""

    def writes(self):
        return [c[3:] for c in self.calls if c[0] == "exec" and c[3] != "-j"]


def clocks(lab):
    """So that these tests can also be run on the watcher before D-313, which had one clock."""
    return {"mono": lab.mono} if "mono" in inspect.signature(V.Watcher.__init__).parameters else {}


class Base(T.LedgerTests):
    def setUp(self):
        super().setUp()
        self.lab = FakeLab()

    def allow(self, cid=T.CID):
        at = self.lab.now
        return self.decide(at=at, boxes=[T.box()], assets=T.registry(T.asset(), T.asset(T.CID2)))["record_id"]

    def execute(self, record_id, gateway="gw"):
        return X.execute(self.led, record_id, gateway, run=self.lab, clock=self.lab.clock)

    def maintain(self):
        return [(r["stage"], r.get("reason") or r.get("outcome")) for r in X.maintain(self.led, run=self.lab, clock=self.lab.clock)]

    def refused(self, reason, record_id, **kw):
        with self.assertRaises(X.Refused) as e:
            self.execute(record_id, **kw)
        self.assertEqual(str(e.exception), reason)
        self.assertEqual(self.lab.writes(), [])


for _n in [n for n in dir(T.LedgerTests) if n.startswith("test_")]:      # the inherited cases already run in their own module
    setattr(Base, _n, None)


class Executor(Base):
    def test_block_is_recorded_before_it_happens_and_read_back(self):
        rid = self.allow()
        real, seen = self.lab.__call__, []

        def spy(args):
            if args[0] == "exec" and args[3] == "add":
                seen.append("executor.intent" in self.stages(rid))
            return real(args)
        res = X.execute(self.led, rid, "gw", run=spy, clock=self.lab.clock)
        self.assertEqual((res["outcome"], res["address"], seen), ("applied", ADDR, [True]))
        self.assertEqual(self.lab.writes(), [["add", "element", "inet", "sentinel_block", "blocked", f"{{ {ADDR} timeout 900s }}"]])
        self.assertEqual(list(self.stages(rid))[-2:], ["executor.intent", "executor.result"])
        self.assertEqual((X.blocked_containers(self.led), self.maintain()), ({T.CID}, []))
        self.assertEqual(R.replay(self.led, rid), [])
        self.led.verify_chain()

    def test_block_ends_with_the_time_limit(self):
        self.execute(self.allow())
        self.lab.now += 900 * S
        self.assertEqual((self.maintain(), self.maintain()), ([("closed", "ttl_ended")], []))
        self.assertEqual((X.blocked_containers(self.led), len(self.lab.writes())), (set(), 1))

    def test_time_limit_is_capped(self):
        rid = self.decide(pol=T.limits(ttl_default_minutes=60), assets=T.registry(T.asset()))["record_id"]
        self.execute(rid)
        self.assertIn("timeout 900s", self.lab.writes()[0][-1])

    def test_a_new_container_does_not_inherit_the_block(self):
        for change, why in ((lambda: self.lab.boxes.pop(T.CID), "container_gone"),
                            (lambda: self.lab.boxes.update({T.CID: (T.ip(10, 9, 1, 9), "a1")}), "address_changed")):
            with self.subTest(why):
                self.setUp()
                self.execute(self.allow())
                change()
                self.assertEqual(self.maintain(), [("closed", why)])
                self.assertEqual(self.lab.elements, {})

    def test_element_removed_by_somebody_is_reported(self):
        self.execute(self.allow())
        self.lab.elements.clear()
        self.assertEqual(self.maintain(), [("closed", "element_missing")])

    def test_refusals(self):
        rid = self.allow()
        self.refused("gateway_name", rid, gateway="gw;x")
        self.refused("gateway_name", rid, gateway="-gw")
        self.refused("no_valid_decision", "rsp-none")
        denied = self.decide(req=b"{}")["record_id"]
        self.refused("no_valid_decision", denied)
        self.lab.now += 60 * S + 1
        self.refused("decision_too_old", rid)
        self.lab.now = T.NOW - 1
        self.refused("decision_too_old", rid)

    def test_refused_when_the_decision_does_not_replay(self):
        rid = self.allow()
        with T.mock.patch.object(R, "replay", return_value=["verdict"]):
            self.refused("no_valid_decision", rid)

    def test_only_the_lab(self):
        pol = T.policy(playbooks=[])
        rid = self.decide(pol=pol)["record_id"]
        rec = self.stages(rid)["response.decided"]
        fake = {"schema": "response_assets_v1", "assets": [T.asset(zone_kind="it")]}
        real = self.led.get_artifact
        with T.mock.patch.object(R, "replay", return_value=[]), \
                T.mock.patch.object(self.led, "get_artifact", lambda d: json.dumps(fake).encode() if d == rec["assets_sha256"] else real(d)):
            self.refused("not_the_lab", rid)

    def test_target_and_table(self):
        rid = self.allow()
        good = dict(self.lab.boxes)
        for change in ({"Internal": False}, {"EnableIPv6": True}, {"Options": {}}, {"Options": None}, {"Options": {X.ISOLATED: "nat"}},
                       {"Containers": {GWID: {}, T.CID * 5 + "0000": {}, "third": {}}}, {"Containers": {T.CID * 5 + "0000": {}}}):
            self.lab.net = lambda n: {**n, **change}                        # D-310: the gateway is not the only way out
            self.refused("target_not_behind_gateway", rid)
        self.lab.net = lambda n: n

        def two(args):
            out = self.lab(args)
            if args[0] == "inspect" and args[1].startswith(T.CID):
                out = json.loads(out)
                out[0]["NetworkSettings"]["Networks"]["a2"] = {"IPAddress": T.ip(10, 9, 1, 8)}
                out = json.dumps(out)
            return out
        self.assertEqual((X._address(self.lab, T.CID, "gw"), X._address(two, T.CID, "gw")), (ADDR, None))
        for boxes in ({}, {T.CID: (ADDR, "elsewhere")}, {T.CID: ("", "a1")}):
            self.lab.boxes = boxes
            self.refused("target_not_behind_gateway", rid)
        self.lab.boxes = good

        def change(i, kind, **kw):
            def edit(items):
                items = copy.deepcopy(items)
                items[i][kind].update(kw)
                return items
            return edit
        for edit in (change(3, "chain", policy="drop"), change(3, "chain", prio=10), change(3, "chain", hook="input"),
                     change(1, "table", flags=["dormant"]), change(2, "set", size=9), change(2, "set", flags=[]), change(4, "rule", expr=[]),
                     lambda i: i[:4], lambda i: i[:2] + i[3:], lambda i: [*i, i[4]], lambda i: [*i, {"set": {**i[2]["set"], "name": "b"}}], lambda i: []):
            self.lab.edit = edit
            self.refused("gateway_unreadable", rid)
        self.lab.edit = lambda i: i
        self.lab.fail = {"list"}
        self.refused("gateway_unreadable", rid)
        self.lab.fail = set()
        self.lab.elements[ADDR] = T.NOW + 5 * S
        self.refused("already_blocked", rid)
        self.lab.elements.clear()
        self.assertEqual(self.execute(rid)["outcome"], "applied")           # none of the refusals used the decision up

    def test_a_block_that_would_end_at_once_is_refused(self):
        """D-310: nft reads "timeout 0s" as no timeout at all."""
        rid = self.decide(pol=T.limits(ttl_default_minutes=1), assets=T.registry(T.asset()))["record_id"]
        self.lab.now += 30 * S + 1
        self.refused("too_little_time_left", rid)
        self.lab.now -= 1
        self.assertEqual(self.execute(rid)["outcome"], "applied")
        self.assertIn("timeout 30s", self.lab.writes()[0][-1])

    def test_another_container_got_the_address_in_the_meantime(self):
        """D-310: the element is taken out again and nobody is told that the attack was stopped."""
        for broken, want in ((False, "failed"), (True, "outcome_unknown")):
            with self.subTest(broken):
                self.setUp()
                rid = self.allow()

                def swaps(args):
                    if args[0] == "exec" and args[3] == "add":
                        self.lab.boxes = {T.CID3: self.lab.boxes[T.CID]}
                        self.lab.fail = {"delete"} if broken else set()
                    return self.lab(args)
                res = X.execute(self.led, rid, "gw", run=swaps, clock=self.lab.clock)
                self.assertEqual((res["outcome"], res["error"], X.blocked_containers(self.led)), (want, None if broken else "target_changed", set()))
                self.lab.fail = set()
                self.assertEqual(self.maintain(), [("closed", "container_gone")])
                self.assertEqual(self.lab.elements, {})

    def test_doubt_keeps_the_block(self):
        """D-311: "somebody joined the network" and "Docker's answer is incomplete" were taken for "the container is gone", and the block of
        an attacked container was taken out."""
        def says(verb, change):
            def run(args):
                out = self.lab(args)
                return change(out) if args[0] == verb and args[1] != "gw" else out
            return run

        def nets(change):
            def go(out):
                doc = json.loads(out)
                doc[0]["NetworkSettings"]["Networks"] = change(doc[0]["NetworkSettings"]["Networks"])
                return json.dumps(doc)
            return says("inspect", go)
        third = lambda n: {**n, "Containers": {**n["Containers"], "third": {}}}
        for name, net, run in (("third container", third, None), ("no gateway listed", lambda n: {**n, "Containers": {}}, None),
                               ("not internal", lambda n: {**n, "Internal": False}, None), ("no answer", None, says("network", lambda out: "[]")),
                               ("no networks", None, nets(lambda n: {})),
                               ("networks null", None, nets(lambda n: None)),
                               ("no address", None, nets(lambda n: {k: {"IPAddress": ""} for k in n})),
                               ("second network", None, nets(lambda n: {**n, "a2": {"IPAddress": T.ip(10, 9, 1, 8)}}))):
            with self.subTest(name):
                self.setUp()
                rid = self.execute(self.allow())["record_id"]
                self.lab.net, doubt = net or self.lab.net, []
                before = dict(self.lab.elements)
                self.assertEqual(X.maintain(self.led, run=run or self.lab, clock=self.lab.clock, unchecked=doubt), [])
                self.assertEqual((doubt, self.lab.elements), ([rid], before))
                self.lab.net = lambda n: n
                self.assertEqual((self.maintain(), X.is_blocked(self.led, T.CID, run=self.lab)), ([], True))
                self.lab.net = net or self.lab.net
                self.lab.now += 900 * S
                self.assertEqual(self.maintain(), [("closed", "ttl_ended")])

    def test_states_for_the_watcher(self):
        """D-313: "on", "unknown", or no entry; also while another program works, and when time is up."""
        def ask(**kw):
            states = {}
            out = [r.get("reason") for r in X.maintain(self.led, run=self.lab, clock=self.lab.clock, states=states, **kw)]
            return states, out
        self.assertEqual(ask(), ({}, []))
        rid = self.execute(self.allow())["record_id"]
        self.assertEqual((ask(), X.container_of(self.led, rid)), (({T.CID: "on"}, []), T.CID))
        with X._alone(self.led, wait=False):
            self.assertEqual(ask(), ({T.CID: "unknown"}, []))
        calls = len(self.lab.calls)
        self.assertEqual((ask(late=lambda: True), len(self.lab.calls)), (({T.CID: "unknown"}, []), calls))
        self.lab.fail = {"list"}
        self.assertEqual(ask(), ({T.CID: "unknown"}, []))
        box, self.lab.fail = self.lab.boxes.pop(T.CID), {"delete"}
        self.assertEqual(ask(), ({T.CID: "unknown"}, []))                   # gone, but the element could not be taken out
        self.lab.boxes[T.CID], self.lab.fail = box, set()
        self.lab.now += 900 * S
        self.assertEqual(ask(), ({}, ["ttl_ended"]))

    def test_a_row_missing_in_the_list_is_not_a_missing_container(self):
        """D-313 (red team E1, E2): "docker ps" left out the attacked container while it listed the gateway; the block was taken out, or never set."""
        def short(args):
            out = self.lab(args)
            return "\n".join(i for i in out.split() if not i.startswith(T.CID)) if args[0] == "ps" else out
        rid = self.allow()
        self.assertEqual(X.execute(self.led, rid, "gw", run=short, clock=self.lab.clock)["outcome"], "applied")
        self.assertEqual((X.maintain(self.led, run=short, clock=self.lab.clock), list(self.lab.elements)), ([], [ADDR]))
        self.assertIn(T.CID, [b["container_id"] for b in V.runtime(short, self.lab.clock, T.CID)["containers"]])

    def test_gone_means_that_docker_says_so(self):
        full = T.CID * 5 + "0000"
        for name, change, want in (("no such object", lambda: self.lab.boxes.pop(T.CID), True),
                                   ("stopped", lambda: (self.lab.boxes.pop(T.CID), self.lab.stopped.add(full)), True),
                                   ("no answer", lambda: self.lab.fail.add("inspect"), None), ("running", lambda: None, False)):
            with self.subTest(name):
                self.setUp()
                self.execute(self.allow())
                change()
                self.assertIs(X.gone(self.lab, T.CID), want)
                self.assertEqual(self.maintain(), [("closed", "container_gone")] if want else [])
                self.assertEqual(self.lab.elements == {}, want is True)
        self.lab.boxes["aaaaaaaaaaaa"] = (ADDR, "a1")
        other = lambda args: json.dumps([{"Id": "b" * 64, "State": {"Running": False}}])
        self.assertIsNone(X.gone(other, T.CID))                             # an answer about something else

    def test_only_dockers_own_words_mean_no_such_object(self):
        for err, kind in ((b"error: no such object: aaa", X.NoSuchObject), (b"Error: No such container: aaa", X.NoSuchObject),
                          (b"Cannot connect to the Docker daemon", RuntimeError)):
            with T.mock.patch.object(X.subprocess, "run", return_value=T.mock.Mock(returncode=1, stderr=err)), self.assertRaises(RuntimeError) as e:
                X.docker(["inspect", "aaa"])
            self.assertIs(type(e.exception), kind)

    def test_a_docker_that_hangs_is_left_after_three_seconds(self):
        with T.mock.patch.object(X.subprocess, "run", side_effect=X.subprocess.TimeoutExpired("docker", 3)) as run, self.assertRaises(RuntimeError):
            X.docker(["ps"])
        self.assertEqual(run.call_args.kwargs["timeout"], 3)

    def test_an_answer_about_another_or_a_stopped_container_is_no_target(self):
        def answer(**change):
            def ask(args):
                out = self.lab(args)
                return json.dumps([{**json.loads(out)[0], **change}]) if args == ["inspect", T.CID] else out
            return ask
        self.assertEqual(X._address(self.lab, T.CID, "gw"), ADDR)
        self.assertIsNone(X._address(answer(State={"Running": False}), T.CID, "gw"))
        self.lab.boxes["b" * 12] = self.lab.boxes.pop(T.CID)
        self.assertIsNone(X._address(lambda args: self.lab(["inspect", "b" * 12] if args == ["inspect", T.CID] else args), T.CID, "gw"))
        self.lab.boxes.pop("b" * 12)
        self.lab.stopped.add(T.CID * 5 + "0000")
        self.assertNotIn(T.CID, [b["container_id"] for b in V.runtime(self.lab, self.lab.clock, T.CID)["containers"]])

    def test_an_odd_table_is_doubt(self):
        self.execute(self.allow())
        self.lab.edit = lambda rows: [1]
        self.assertIsNone(X.is_blocked(self.led, T.CID, run=self.lab))

    def test_somebody_joins_while_the_block_is_set(self):
        rid = self.allow()

        def joins(args):
            if args[0] == "exec" and args[3] == "add":
                self.lab.net = lambda n: {**n, "Containers": {**n["Containers"], "third": {}}}
            return self.lab(args)
        res = X.execute(self.led, rid, "gw", run=joins, clock=self.lab.clock)
        self.assertEqual((res["outcome"], res["error"], list(self.lab.elements)), ("outcome_unknown", "not_isolated", [ADDR]))

    def test_is_blocked_asks_the_kernel_and_docker(self):
        ask = lambda cid=T.CID: X.is_blocked(self.led, cid, run=self.lab)
        self.assertFalse(ask())
        self.execute(self.allow())
        self.assertEqual((ask(), ask(T.CID2)), (True, False))
        self.lab.fail = {"list"}
        self.assertEqual((ask(), ask(T.CID2)), (None, False))               # D-313: doubt is not "no"
        self.lab.fail, box = set(), self.lab.boxes[T.CID]
        self.lab.boxes[T.CID] = (T.ip(10, 9, 1, 9), "a1")
        self.assertIs(ask(), False)
        self.lab.boxes[T.CID] = box
        self.lab.now += 900 * S
        self.assertEqual((ask(), X.blocked_containers(self.led)), (False, {T.CID}))      # the ledger still says so: nobody closed it yet

    def test_two_programs_on_one_ledger(self):
        """D-310: a second one looked between the intent and the change, closed the action, and the block was left without a record."""
        rid, seen = self.allow(), []

        def spy(args):
            if args[0] == "exec" and args[3] == "add":
                seen.append(self.maintain())
            return self.lab(args)
        self.assertEqual((X.execute(self.led, rid, "gw", run=spy, clock=self.lab.clock)["outcome"], seen), ("applied", [[]]))
        self.assertEqual((self.maintain(), self.lab.elements != {}), ([], True))
        with X._alone(self.led, wait=False) as mine, X._alone(self.led, wait=False) as other:
            self.assertEqual((mine, other), (True, False))

    def test_an_action_waits_a_moment_for_the_lock(self):
        rid, real, tries = self.allow(), X.fcntl.flock, []

        def busy(f, how):
            tries.append(how)
            if len(tries) < 3:
                raise BlockingIOError
            return real(f, how)
        with T.mock.patch.object(X.fcntl, "flock", busy):
            self.assertEqual(self.execute(rid)["outcome"], "applied")

    def test_doubt_about_a_container_is_no_reason(self):
        self.lab.fail = {"inspect"}
        self.assertIsNone(X._released(self.lab, T.CID, ADDR))

    def test_a_record_the_ledger_refuses_is_tried_again(self):
        """D-315. Both places: the end of a block, and the result of an interrupted one."""
        full = T.mock.patch.object(self.led, "add_executor_record", side_effect=L.LedgerError("disk full"))
        ask = lambda **kw: X.maintain(self.led, run=self.lab, clock=self.lab.clock, **kw)
        rid = self.allow()
        self.execute(rid)
        self.lab.elements.clear()
        with full:
            states, unwritten = {}, []
            self.assertEqual((ask(states=states, unwritten=unwritten), states, unwritten), ([], {}, [rid]))
            with self.assertRaises(L.LedgerError):
                ask()
        self.assertEqual(self.maintain(), [("closed", "element_missing")])
        other = self.allow(T.CID2)
        with T.mock.patch.object(X, "_result", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.execute(other)
        with full:
            states, unwritten = {}, []
            cid = X.container_of(self.led, other)
            self.assertEqual((ask(states=states, unwritten=unwritten), states, unwritten), ([], {cid: "unknown"}, [other]))
            with self.assertRaises(L.LedgerError):
                ask()
        self.assertEqual(self.maintain(), [("result", "applied")])

    def test_the_reason_outlives_a_ledger_that_refused_the_record(self):
        """Found on real Docker: the element was taken out, the ledger was locked, and the second try wrote "element_missing"."""
        for why, where in (("address_changed", (T.ip(10, 9, 1, 77), "a1")), ("container_gone", None)):
            with self.subTest(why):
                self.setUp()
                self.execute(self.allow())
                self.lab.boxes.pop(T.CID)
                if where:
                    self.lab.boxes[T.CID] = where
                with T.mock.patch.object(self.led, "add_executor_record", side_effect=L.LedgerError("locked")):
                    X.maintain(self.led, run=self.lab, clock=self.lab.clock, unwritten=[])
                self.assertEqual(self.lab.elements, {})
                self.assertEqual(self.maintain(), [("closed", why)])

    def test_a_missing_element_and_no_answer_from_docker(self):
        self.execute(self.allow())
        self.lab.elements.clear()
        self.lab.fail = {"inspect"}
        self.assertEqual(self.maintain(), [("closed", "element_missing")])

    def test_a_missing_element_and_a_docker_that_fails_between_two_questions(self):
        self.execute(self.allow())
        self.lab.elements.clear()
        asked = []

        def run(args):
            if args[0] == "inspect":
                asked.append(args)
                if len(asked) == 2:
                    raise RuntimeError("docker: gone away")
            return self.lab(args)
        rec, = X.maintain(self.led, run=run, clock=self.lab.clock)
        self.assertEqual((rec["reason"], len(asked)), ("element_missing", 2))

    def test_a_program_that_keeps_the_lock_does_not_stop_the_watcher(self):
        rid = self.allow()
        with X._alone(self.led, wait=False), T.mock.patch.object(X, "LOCK_SECONDS", 0.2):
            self.refused("another_program_holds_the_lock", rid)
        self.assertEqual(self.execute(rid)["outcome"], "applied")

    def test_one_decision_is_carried_out_once(self):
        rid = self.allow()
        self.execute(rid)
        self.lab.elements.clear()
        self.lab.calls.clear()
        self.refused("already_executed", rid)

    def test_no_ledger_no_action(self):
        rid = self.allow()
        with T.mock.patch.object(self.led, "add_executor_record", side_effect=L.LedgerError("full")), self.assertRaises(L.LedgerError):
            self.execute(rid)
        self.assertEqual(self.lab.writes(), [])

    def test_kernel_refuses_a_third_block(self):
        self.lab.elements = {"x": T.NOW + 99 * S, "y": T.NOW + 99 * S}
        rid = self.allow()
        self.assertEqual(self.execute(rid)["outcome"], "failed")
        self.assertEqual((X.blocked_containers(self.led), self.stages(rid)["executor.result"]["error"]), (set(), "exit 1"))

    def test_crash_between_intent_and_result(self):
        for reached in (True, False):
            with self.subTest(reached):
                self.setUp()
                rid = self.allow()

                def dies(args):
                    if args[0] == "exec" and args[3] == "add":
                        if reached:
                            self.lab(args)
                        raise KeyboardInterrupt
                    return self.lab(args)
                with self.assertRaises(KeyboardInterrupt):
                    X.execute(self.led, rid, "gw", run=dies, clock=self.lab.clock)
                self.assertEqual(self.maintain(), [("result", "applied")] if reached else [("result", "failed"), ("closed", "element_missing")])

    def test_dead_gateway(self):
        rid = self.allow()

        def dies(args):
            out = self.lab(args)
            if args[0] == "exec" and args[3] == "add":
                self.lab.fail = {"list"}
            return out
        self.assertEqual(X.execute(self.led, rid, "gw", run=dies, clock=self.lab.clock)["outcome"], "outcome_unknown")
        self.assertEqual(self.maintain(), [])                                # cannot be checked: stays open
        self.lab.fail = set()
        self.lab.now += 901 * S
        self.assertEqual(self.maintain(), [("closed", "ttl_ended")])

    def test_ledger_stages(self):
        rid, denied = self.allow(), self.decide(req=b"{}")["record_id"]
        for r, stage in ((rid, "result"), (rid, "closed"), (denied, "intent"), ("rsp-none", "intent"), (rid, "other")):
            with self.assertRaises(L.LedgerError):
                X._write(self.led, r, stage, T.NOW)
        self.execute(rid)
        with self.assertRaises(L.LedgerError):
            X._write(self.led, rid, "intent", T.NOW)
        other = R._put(self.led, b'{"record_id":"' + rid.encode() + b'","stage":"closed"}', "application/json")
        wrong = self.led.conn.execute("SELECT after_digest FROM audit_event WHERE action='executor.intent'").fetchone()[0]
        for digest in (other, wrong):
            with self.assertRaises(L.LedgerError):
                self.led.add_executor_record(rid, "closed", digest)

    def test_commands_are_closed(self):
        tree = ast.parse((ROOT / "sentinelai" / "v13_lab_executor.py").read_text(encoding="utf-8"))
        words = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        self.assertFalse(words & {"rm", "kill", "stop", "pause", "restart", "run", "flush", "iptables", "sudo", "--privileged", "disconnect"})
        self.assertNotIn("shell", {k.arg for n in ast.walk(tree) if isinstance(n, ast.Call) for k in n.keywords})


class Live(Base):
    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.sensor, self.said = Path(d) / "events.json", []
        self.sensor.write_bytes(b"")
        self.lab.now = T.T0
        self.w = V.Watcher(self.led, self.sensor, d, "gw", policy=json.loads(T.CONFIG.read_text(encoding="utf-8")), allowlist=ALLOWED,
                           assets=T.registry(T.asset(), T.asset(T.CID2), T.asset(T.CID3)), run=self.lab, clock=self.lab.clock, **clocks(self.lab),
                           say=lambda s: self.said.append(json.loads(s)))

    def write(self, *alerts, raw=b""):
        with open(self.sensor, "ab") as f:
            f.write("".join(json.dumps(a) + "\n" for a in alerts).encode() + raw)

    def go(self, seconds, *alerts, **kw):
        self.write(*alerts, **kw)
        self.lab.now = int(T.T0 + seconds * S)
        self.w.tick()
        self.heard, out, self.said[:] = list(self.said), [s["what"] for s in self.said], []
        return out

    def attack(self, at, cid=T.CID, pid=200):
        t = int(T.T0 + at * S)
        return T.execve(t, pid, T.INIT, T.SHIM, cid=cid), T.connect(t + S // 10, pid, T.INIT, T.SHIM, cid=cid)

    def health(self, *seconds, **kw):
        return [T.metrics(int(T.T0 + s * S), **kw) for s in seconds]

    def test_attack_is_blocked_after_the_next_snapshot(self):
        self.assertEqual(self.go(0, *self.health(-40, 0)), [])
        self.assertEqual(self.go(1.2, *self.attack(1)), [])                  # not proven yet that nothing was lost
        self.write(*self.health(2))
        self.lab.now = T.T0 + 2 * S
        self.w.tick()
        self.assertEqual((self.said[0]["what"], self.said[0]["seconds_after_connection"], self.said[0]["container_id"]), ("BLOCKED", 0.9, T.CID))
        self.assertEqual((list(self.lab.elements), self.go(3)), ([ADDR], ["BLOCKED"]))       # the second list only empties ``said``
        self.assertEqual(self.go(4, *self.health(4)), [])

    def test_repeated_payload_does_not_use_up_the_budget(self):
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        for i in range(5):
            self.assertEqual(self.go(4 + 2 * i, *self.attack(3 + 2 * i, pid=300 + i), *self.health(4 + 2 * i)),
                             ["ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])
        self.assertEqual(self.go(20, *self.attack(19, cid=T.CID2), *self.health(20)), ["BLOCKED"])

    def test_third_container_goes_to_a_person(self):
        self.lab.boxes[T.CID3] = (T.ip(10, 9, 1, 4), "a3")
        out = self.go(2, *self.health(-40), *self.attack(1), *self.attack(1.1, T.CID2), *self.attack(1.2, T.CID3), *self.health(2))
        self.assertEqual(sorted(out), ["BLOCKED", "BLOCKED", "NEEDS_A_PERSON"])
        self.assertEqual(len(self.lab.elements), 2)

    def test_sensor_loss_is_never_an_automatic_block(self):
        self.go(1.2, *self.health(-40), *self.attack(1))
        self.assertEqual(self.go(2, *self.health(2, drops=5)), [])
        self.assertEqual(self.go(7), ["SENSOR_LOST_EVENTS", "NEEDS_A_PERSON"])
        self.assertEqual(self.lab.elements, {})

    def test_unreadable_line_is_kept_for_the_gate(self):
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2), raw=b"{broken\n"), ["EVENTS_NOT_JUDGED", "NEEDS_A_PERSON"])

    def test_half_written_line_waits(self):
        line = json.dumps(self.attack(1)[1]).encode()
        self.go(1.2, *self.health(-40), self.attack(1)[0], raw=line[:50])
        self.assertEqual(self.go(2, raw=line[50:] + b"\n" + json.dumps(self.health(2)[0]).encode() + b"\n"), ["BLOCKED"])

    def test_silent_and_shortened_sensor(self):
        self.go(0, *self.health(0))
        self.assertEqual([self.go(10), self.go(10.1), self.go(12), self.go(13, *self.health(13))], [[], ["SENSOR_SILENT"], [], ["SENSOR_BACK"]])
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(14), ["SENSOR_FILE_CUT"])

    def test_error_and_refusal_are_told(self):
        self.lab.fail = {"info"}
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        self.lab.fail = {"list"}
        self.assertEqual(self.go(4, *self.attack(3, T.CID2), *self.health(4)), ["NOT_BLOCKED"])

    def test_ordinary_work_is_left_alone(self):
        quiet = [T.execve(T.T0 + i * S // 10, 200 + i, T.INIT, T.SHIM, memfd=False) for i in range(20)]
        conns = [T.connect(T.T0 + i * S // 10, 200 + i, T.INIT, T.SHIM) for i in range(20)]
        self.assertEqual((self.go(3, *self.health(-40), *quiet, *conns, *self.health(3)), self.lab.writes()), ([], []))

    def test_what_is_not_critical_is_told_to_a_person_once(self):
        """D-309: a program from disk that connects out, or a program from memory that has not connected, is never blocked, but said."""
        alone = T.connect(T.T0 + S, 300, T.INIT, T.SHIM, cid=T.CID2)
        self.assertEqual(self.go(2, *self.health(-40), self.attack(1)[0], alone, *self.health(2)), [])        # it may still become Critical
        self.assertEqual(self.go(5.9), [])
        self.w.tick()
        self.write(*self.health(7))
        self.lab.now = T.T0 + 7 * S
        self.w.tick()
        self.assertEqual([(a["what"], a["container_id"], a["signal"], a["destinations"]) for a in self.said],
                         [("SUSPICIOUS", T.CID, "A", []), ("SUSPICIOUS", T.CID2, "N", [f"{T.OUTSIDE}:443/tcp"])])
        self.said.clear()
        weak = T.execve(T.T0 + 7 * S, 400, T.INIT, T.SHIM, cid=T.CID3, memfd=False, exe="/dev/shm/a")          # level log: kept, not said
        self.write(weak)
        more = [T.connect(T.T0 + 7 * S + i, 300, T.INIT, T.SHIM, cid=T.CID2, port=1000 + i) for i in range(50)]
        self.assertEqual([self.go(20, *more, *self.health(20)), self.lab.writes()], [[], []])                  # one line per container and signal
        self.assertEqual(self.go(21.0, *self.health(21), *self.attack(20.5)), ["BLOCKED", "ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])      # it hides no block

    def test_the_line_for_a_person_names_every_destination(self):
        """D-310: a program that first asks a harmless address hides nothing."""
        rows = [T.connect(T.T0 + S + i, 300, T.INIT, T.SHIM, port=1 + i) for i in (0, 0, *range(1, 23))]
        self.write(*self.health(-40), *rows, *self.health(9))
        self.lab.now = T.T0 + 9 * S
        self.w.tick()
        (a,) = self.said
        self.assertEqual((a["destinations"], a["more_destinations"], a["attack_at"]), ([f"{T.OUTSIDE}:{1 + i}/tcp" for i in range(20)], 3, "2027-01-15T08:00:01.000000Z"))
        self.assertEqual(a["flags"], [])

    def test_the_line_for_a_person_says_what_the_sensor_could_not_prove(self):
        self.write(self.attack(1)[0])
        self.lab.now = T.T0 + 7 * S
        self.w.tick()
        self.assertEqual([a["flags"] for a in self.said if a["what"] == "SUSPICIOUS"], [["degraded"]])

    def test_a_new_attack_after_the_block_ended_gets_its_own_decision(self):
        """D-310: the ledger still called the container blocked in the first look after the timeout, and the attack was waved away."""
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])
        self.assertEqual(self.go(903.5, *self.health(860, 901), *self.attack(902), *self.health(903)), ["BLOCK_CLOSED", "BLOCKED"])

    def test_a_block_nobody_can_check_hides_no_attack_and_is_told(self):
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])
        self.lab.fail = {"list"}
        self.assertEqual(self.go(5, *self.attack(4), *self.health(5)), ["BLOCK_NOT_VERIFIED", "NOT_BLOCKED"])
        self.assertEqual(self.go(6), [])

    def test_a_third_container_does_not_end_the_block(self):
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])
        self.lab.net = lambda n: {**n, "Containers": {**n["Containers"], "third": {}}}
        self.assertEqual(self.go(5, *self.health(5)), ["BLOCK_NOT_VERIFIED"])
        self.assertEqual(self.go(8, *self.attack(7), *self.health(8)), ["NOT_BLOCKED"])          # there may be another way out: say so
        self.assertEqual(list(self.lab.elements), [ADDR])

    def test_every_loss_is_told_not_only_the_first(self):
        """D-311: one cheap loss kept the sensor's later losses quiet for 150 s."""
        self.assertEqual(self.go(2, T.metrics(T.T0 - 40 * S), T.metrics(T.T0 + S, 5)), ["SENSOR_LOST_EVENTS"])
        self.assertEqual(self.go(3.5, T.metrics(T.T0 + 3 * S, 5)), [])
        self.assertEqual(self.go(4.5, T.metrics(T.T0 + 4 * S, 50000)), [])                   # at most one line in 5 s, but none is forgotten
        self.assertEqual(self.go(7, T.metrics(T.T0 + 6 * S, 50000)), ["SENSOR_LOST_EVENTS"])
        self.assertEqual(self.go(30, *self.health(25, drops=50000), T.drop(T.T0 + 29 * S)), ["SENSOR_LOST_EVENTS"])
        self.assertEqual(self.go(50, *self.health(49, drops=50000)), [])
        self.assertEqual(self.go(60, *self.health(59, drops=50000), T.drop(T.T0 + 58 * S)), ["SENSOR_LOST_EVENTS"])

    def test_an_attack_just_before_the_end_is_decided_after_it(self):
        """D-311: it was put aside as "in a blocked container", and nobody looked at it again when the block ended a second later."""
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])
        self.assertEqual(self.go(901, *self.health(860), *self.attack(900, pid=300), *self.health(901)), ["ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])
        self.assertEqual(self.go(901.5, *self.health(901.4)), [])
        self.assertEqual(self.go(903, *self.health(903)), ["BLOCK_CLOSED", "BLOCKED"])
        self.assertEqual(self.go(905, *self.health(905)), [])

    def test_an_attack_that_is_held_gets_no_second_line_for_a_person(self):
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])
        self.go(850, *self.health(850))
        self.assertEqual(self.go(871, *self.attack(870, pid=300), T.connect(int(T.T0 + 870 * S), 900, T.INIT), *self.health(840, 871)),
                         ["ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])
        self.assertEqual(self.go(877, *self.health(877)), [])

    def test_an_unreadable_old_line_does_not_bring_history_back(self):
        """D-311: its time is unknown and taken as now, so everything behind it stayed in memory."""
        old = [T.metrics(T.T0 - 900 * S), T.metrics(T.T0 - 800 * S, start=2), T.metrics(T.T0 - 790 * S, start=2),
               *self.attack(-795), T.metrics(T.T0 - 780 * S, start=2)]
        self.write(raw=b"{broken\n")
        self.go(1, *old, *self.health(-40, 0.5))
        self.assertEqual([(a["what"], a.get("why"), a.get("count")) for a in self.heard],                             # counted, not told as new
                         [("EVENTS_NOT_JUDGED", "before_start", 5), ("SENSOR_LOST_EVENTS", None, None), ("EVENTS_NOT_JUDGED", "unreadable", 1)])

    def test_a_container_id_that_is_no_text_does_not_stop_the_watcher(self):
        odd = [T.execve(T.T0 + S, 300, T.INIT, T.SHIM), T.connect(T.T0 + S, 301, T.INIT, T.SHIM)]
        for a, cid in zip(odd, ([T.CID], {"a": 1})):
            a["output_fields"]["container.id"] = cid
        self.assertEqual(self.go(2, *self.health(-40), *odd, *self.attack(1), *self.health(2)), ["EVENTS_NOT_JUDGED", "NEEDS_A_PERSON"])

    def test_a_blinded_sensor_is_told_without_any_attack(self):
        """D-310: enough noise loses the exec itself, so waiting for an exec means silence."""
        for lines in ([T.metrics(T.T0 - 40 * S), T.metrics(T.T0 + S, 50000)], [T.metrics(T.T0 - 40 * S), T.metrics(T.T0 + S, start=2)], [T.drop(T.T0 + S)]):
            with self.subTest():
                self.setUp()
                self.assertEqual(self.go(2, *lines), ["SENSOR_LOST_EVENTS"])
                self.assertEqual(self.go(4, T.metrics(T.T0 + 4 * S, 60000, start=2)), [])
        self.setUp()
        self.assertEqual(self.go(2, *self.health(-40, 1)), [])

    # ---- D-313: the states of docs/LIVE_STATES_V13.md ----
    def blocked(self):
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCKED"])

    def quiet(self, start, end, step=9, **kw):
        out = []
        for t in range(start, end, step):
            out += self.go(t, *self.health(t), **kw)
        return out

    def test_a_docker_that_answers_null_does_not_stop_the_watcher(self):
        self.blocked()
        real = self.lab.__call__

        def null(args):
            out = real(args)
            if args[0] == "inspect" and args[1:] != ["gw"]:
                out = json.dumps([{**c, "NetworkSettings": {"Networks": None}} for c in json.loads(out)])
            return out
        self.w.run = null
        self.assertEqual(self.go(4, *self.health(4)), ["BLOCK_NOT_VERIFIED"])
        self.assertEqual(self.go(6, *self.attack(5, T.CID2), *self.health(6)), ["NEEDS_A_PERSON"])
        self.assertEqual(list(self.lab.elements), [ADDR])

    def test_a_docker_that_hangs_does_not_hide_a_loss(self):
        self.lab.boxes[T.CID3] = (T.ip(10, 9, 1, 4), "a3")
        self.go(2, *self.health(-40), *self.attack(1), *self.attack(1, T.CID2), *self.health(2))
        self.assertEqual(len(self.lab.elements), 2)

        def hangs(args):
            self.lab.now += X.CALL_SECONDS * S
            raise RuntimeError("TimeoutExpired")
        self.w.run = hangs
        before = self.lab.now
        self.write(*self.health(3), *self.attack(3, T.CID3), *self.attack(3.1, T.CID3, pid=201), T.drop(T.T0 + 3 * S))
        self.lab.now = T.T0 + 4 * S
        self.w.tick()
        self.assertEqual([a["what"] for a in self.said], ["SENSOR_LOST_EVENTS", "BLOCK_NOT_VERIFIED", "BLOCK_NOT_VERIFIED"])
        self.assertLessEqual(self.lab.now - before, (2 + 2 * X.CALL_SECONDS) * S)
        self.said.clear()
        for _ in range(3):
            self.lab.now += S
            self.w.tick()
        self.assertIn(("NOT_BLOCKED", "undecided", T.CID3, 2), [(a["what"], a.get("reason"), a.get("container_id"), a.get("attacks")) for a in self.said])

    def test_an_error_before_the_decision_is_tried_again(self):
        self.lab.fail = {"info"}
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        self.assertEqual([self.go(4, *self.health(4)), self.go(8, *self.health(8))], [[], []])
        self.lab.fail = set()
        self.assertEqual([self.go(9, *self.health(9)), self.go(13.5, *self.health(13))], [[], ["BLOCKED"]])

    def test_an_error_after_the_decision_needs_no_second_decision(self):
        """Every ALLOW counts against the limit of the hour, also one that could not be carried out. The same one is tried again (D-325)."""
        with T.mock.patch.object(X, "execute", side_effect=L.LedgerError("full")):
            self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
            self.assertEqual(self.quiet(8, 60), [])
        self.assertEqual(self.led.conn.execute("SELECT count(*) FROM audit_event WHERE action='response.would_execute'").fetchone()[0], 1)

    def test_attacks_in_a_container_that_cannot_be_blocked_leave_the_limit_to_others(self):
        good = self.lab.net
        self.lab.net = lambda n: {**n, "Containers": {**n["Containers"], "third": {}}} if n["Name"] == "a1" else n
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.attack(1.1, pid=201), *self.attack(1.2, pid=202), *self.health(2)), ["NOT_BLOCKED"])
        self.assertEqual(self.go(5, *self.attack(4, T.CID2), *self.health(5)), ["BLOCKED"])
        self.assertEqual(self.go(12, *self.health(12)), ["NOT_BLOCKED"])                    # the other two: undecided so far, one line
        self.assertEqual((self.heard[0]["reason"], self.heard[0]["attacks"]), ("undecided", 2))
        self.lab.net = good
        self.assertEqual(self.go(31.9, *self.health(20, 31)), [])
        self.assertEqual(self.go(32.1, *self.health(32)), ["BLOCKED", "ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])

    def test_what_was_only_covered_is_told_when_the_block_ends(self):
        """Its lines left the memory long ago, but nobody has dealt with it."""
        self.blocked()
        self.quiet(9, 300)
        self.assertEqual(self.go(302, *self.attack(301, pid=300), *self.health(302)), ["ATTACK_CONTINUES_IN_BLOCKED_CONTAINER"])
        self.assertEqual(self.quiet(309, 900), [])
        self.assertEqual(self.go(903, *self.health(903)), ["BLOCK_CLOSED", "NOT_BLOCKED"])
        self.assertEqual((self.heard[1]["reason"], self.heard[1]["container_id"]), ("evidence_gone", T.CID))
        self.assertEqual(self.quiet(909, 1200), [])
        self.assertEqual(self.go(1204, *self.health(1204)), ["STILL_OPEN"])
        self.assertEqual(self.heard[0]["container_ids"], [T.CID])
        self.assertEqual(self.quiet(1210, 1800), [])
        del self.lab.boxes[T.CID]
        self.assertEqual(self.quiet(1801, 1812), ["ATTACK_CLOSED"])
        self.assertEqual(self.quiet(1819, 4000), [])

    def test_a_block_that_simply_ends_stays_open_for_a_person(self):
        """C3 of the review of 30fb09f: nobody has stopped the program, only the 15 minutes are over."""
        self.blocked()
        self.assertEqual(self.quiet(9, 1200), ["BLOCK_CLOSED"])
        self.assertEqual(self.quiet(1201, 1220), ["STILL_OPEN"])
        del self.lab.boxes[T.CID]
        self.assertEqual(self.quiet(1229, 2000), ["ATTACK_CLOSED"])
        self.assertEqual((self.w.boxes, self.w.attacks), ({}, {}))

    def test_a_container_that_stops_under_its_block_leaves_nothing_open(self):
        self.blocked()
        self.quiet(9, 100)
        del self.lab.boxes[T.CID]
        self.assertEqual(self.quiet(109, 1500), ["BLOCK_CLOSED"])
        self.assertEqual(self.w.boxes, {})

    # ---- the review of 30fb09f ----
    def test_a_cut_sensor_file_drops_no_attack(self):
        """C2: the attack was read but not decided, the file became shorter, and nothing named the container."""
        for ends in (b"", b"x\n"):
            for how in ("connects", "quiet"):
                with self.subTest(ends=ends, how=how):
                    self.setUp()
                    self.go(0, *self.health(-40, 0))
                    self.assertEqual(self.go(1.2, *self.attack(1)[:2 if how == "connects" else 1]), [])
                    self.sensor.write_bytes(ends)
                    out = self.go(2)
                    self.assertEqual(out[:2], ["SENSOR_FILE_CUT", "NOT_BLOCKED" if how == "connects" else "SUSPICIOUS"])
                    self.assertEqual(self.heard[1]["container_id"], T.CID)
                    if how == "connects":
                        self.assertEqual((self.heard[1]["reason"], self.w.boxes[T.CID].open), ("sensor_file_cut", True))
                    self.assertEqual((self.go(3, *self.health(3)), self.lab.elements), (["EVENTS_NOT_JUDGED"] if ends else [], {}))

    def test_a_file_put_in_the_place_of_the_sensor_file_is_a_cut(self):
        self.go(0, *self.health(-40, 0))
        self.go(1.2, *self.attack(1))
        new = self.sensor.with_name("new")
        new.write_bytes(self.sensor.read_bytes() + b"\n" * 9)
        os.replace(new, self.sensor)
        self.assertEqual(self.go(2)[:2], ["SENSOR_FILE_CUT", "NOT_BLOCKED"])

    def test_after_a_cut_the_sensor_must_prove_itself_again_before_a_block(self):
        self.go(0, *self.health(-40, 0))
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(1), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.go(4, *self.attack(3), *self.health(4)), [])
        self.assertEqual(self.go(9.5, *self.health(9)), ["NEEDS_A_PERSON"])
        self.setUp()
        self.go(20, *self.health(-40, 20))
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(21), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.go(55, *self.attack(54), *self.health(55)), [])     # the snapshot of second 20 is from before the cut
        self.assertEqual(self.go(61, *self.health(60)), ["NEEDS_A_PERSON"])
        self.assertEqual(self.go(95, *self.attack(93, T.CID2), *self.health(95)), ["BLOCKED"])

    def test_after_a_cut_the_new_file_is_read_like_at_a_start(self):
        self.go(0, *self.health(-40, 0), raw=b'{"half')
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(1), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.go(2, *self.health(2, drops=1)), ["SENSOR_LOST_EVENTS"])      # its first line is not glued to the old rest
        self.sensor.write_bytes(b"")
        self.write(*self.attack(-500))                                                       # old lines in it are old
        self.assertEqual(self.go(3), ["SENSOR_FILE_CUT", "EVENTS_NOT_JUDGED"])
        self.assertEqual((self.heard[1]["why"], self.w.attacks), ("before_start", {}))

    def test_after_a_cut_the_lines_are_limited_as_before(self):
        self.go(1, *self.health(-40, 0), self.attack(0)[0])
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(2), ["SENSOR_FILE_CUT", "SUSPICIOUS"])
        self.go(3, self.attack(3, pid=300)[0], *self.health(3))
        self.assertEqual(self.go(9, *self.health(9)), [])
        self.assertEqual(self.go(63, *self.health(63)), ["SUSPICIOUS"])

    def test_a_loss_across_a_cut_is_told(self):
        self.go(0, *self.health(-40, 0))
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(1), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.go(2, *self.health(2, drops=1)), ["SENSOR_LOST_EVENTS"])

    def test_a_cut_forgets_no_loss_and_no_second_suspicious_program(self):
        self.go(1, *self.health(-40, 0), T.drop(T.T0 + S // 2))
        self.go(2, T.drop(T.T0 + 2 * S))                                     # waits for the 5 s between two lines
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(3), ["SENSOR_FILE_CUT", "SENSOR_LOST_EVENTS"])
        self.setUp()
        self.go(1, *self.health(-40, 0), self.attack(1)[0])
        self.assertEqual(self.go(7, *self.health(7)), ["SUSPICIOUS"])
        self.go(8, self.attack(8, pid=300)[0])                               # waits for the minute between two lines
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(9), ["SENSOR_FILE_CUT", "SUSPICIOUS"])

    def test_what_a_block_only_covered_outlives_a_cut(self):
        self.blocked()
        self.go(5, self.attack(4, pid=300)[0], *self.health(5))
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(6), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.quiet(12, 900), [])
        self.assertEqual(self.go(903, *self.health(903)), ["BLOCK_CLOSED", "NOT_BLOCKED"])

    def test_killed_before_anybody_was_told_and_the_lines_are_gone(self):
        """C2 and C8: seen, not decided, the watcher dies, and the next one does not find the lines."""
        for rows, gone in ((2, "cut"), (1, "cut"), (2, "late"), (2, "kept"), (1, "kept")):
            with self.subTest(rows=rows, gone=gone):
                self.setUp()
                self.go(0, *self.health(-40, 0))
                self.assertEqual(self.go(1.2, *self.attack(1)[:rows]), [])
                if gone == "cut":
                    self.sensor.write_bytes(b"")
                self.again()
                at = 200 if gone == "late" else 2
                out = self.go(at, *self.health(at))
                if gone == "kept":
                    self.assertEqual(out, ["BLOCKED"] if rows == 2 else [])
                    continue
                told = [a for a in self.heard if a["what"] == "NOT_BLOCKED"]
                self.assertEqual([(a["container_id"], a["reason"]) for a in told], [(T.CID, "evidence_gone")], out)
                self.assertTrue(self.w.boxes[T.CID].open)
                self.assertNotIn("NOT_BLOCKED", self.go(at + 1.5))
                self.again()
                self.assertNotIn("NOT_BLOCKED", self.go(at + 3))

    def weak(self, at, cid=T.CID):
        return T.execve(int(T.T0 + at * S), 700, T.INIT, T.SHIM, cid=cid, memfd=False, exe="/usr/bin/python3", cmdline="python3 -c pass")

    def test_another_line_of_the_container_does_not_stand_for_the_attack(self):
        """R3 of the review of 81bd9a8: killed, the file cut, one harmless line of the same container, and the attack was dropped in silence."""
        harmless = {"weak": lambda at: [self.weak(at)], "high": lambda at: [T.connect(int(T.T0 + at * S), 700, T.INIT, T.SHIM, cid=T.CID)],
                    "attack": lambda at: self.attack(at, pid=300)}
        for rows, name in ((2, "weak"), (1, "weak"), (2, "high"), (1, "high"), (2, "attack")):
            with self.subTest(rows=rows, name=name):
                self.setUp()
                self.go(0, *self.health(-40, 0))
                self.assertEqual(self.go(1.2, *self.attack(1)[:rows]), [])
                self.sensor.write_bytes(b"")
                self.again()
                self.go(2, *harmless[name](2), *self.health(2))
                self.assertEqual([a["container_id"] for a in self.heard if a.get("reason") == "evidence_gone"], [T.CID])
                self.assertTrue(self.w.boxes[T.CID].open)

    def test_the_first_line_of_what_nobody_was_told_is_the_one_that_counts(self):
        """The second attack is still in the file, the first one is not."""
        self.go(0, *self.health(-40, 0))
        self.go(1.2, self.attack(1)[0])
        self.go(1.4, self.attack(1.3, pid=300)[0])
        later = json.dumps(self.attack(1.3, pid=300)[0]) + "\n"
        self.sensor.write_text(later, encoding="utf-8")
        self.again()
        self.assertIn("NOT_BLOCKED", self.go(2, *self.health(2)))

    def test_killed_before_the_first_look_and_the_first_line_is_gone(self):
        """V1, V2: two programs, or a connection and then a program, in one reading; the watcher dies before its next look, and only the later
        lines are left. The list held the last program, which is still there, so nothing was missed."""
        exe = lambda t, pid: self.attack(t, pid=pid)[0]
        for name, first, rest in (("two programs", [exe(1.1, 200)], exe(1.3, 300)), ("the connection came first", [self.attack(1.05)[1]], exe(1.2, 200))):
            with self.subTest(name):
                self.setUp()
                self.go(1, *self.health(-40, 0))
                self.go(1.4, *first, rest)                      # not a second after the last look
                self.sensor.write_text(json.dumps(rest) + "\n", encoding="utf-8")
                self.again()
                self.go(2, *self.health(2))
                self.assertEqual([(a.get("reason"), a["container_id"]) for a in self.heard if a["what"] == "NOT_BLOCKED"], [("evidence_gone", T.CID)])
                self.assertTrue(self.w.boxes[T.CID].open)

    def test_a_line_that_is_not_needed_any_more_may_be_gone(self):
        """A connection from long before the program, and a program a person was told about."""
        for name, first, wait in (("connection", self.attack(1.05)[1], 45), ("program", self.attack(1.1)[0], 45)):
            with self.subTest(name):
                self.setUp()
                self.go(1, *self.health(-40, 0))
                self.go(1.4, first)
                for n in range(3, wait, 3):
                    self.go(n, *self.health(n))
                rest = self.attack(wait, pid=300)[0]
                self.go(wait, *self.health(wait))
                self.go(wait + 0.4, rest)                       # written down before the next look
                self.sensor.write_text(json.dumps(rest) + "\n", encoding="utf-8")
                self.again()
                self.go(wait + 1, *self.health(wait + 1))
                self.assertEqual([a for a in self.heard if a.get("reason") == "evidence_gone"], [])

    def test_a_connection_before_the_cut_and_a_program_again_and_again(self):
        """N1: one line for each of them."""
        self.go(0, *self.health(-40, 0))
        self.go(1.2, self.attack(1)[1])
        self.sensor.write_bytes(b"")
        self.go(2)
        said = [w for n in range(3, 25) for w in self.go(n, self.attack(n)[0], *(self.health(n) if n % 2 else ()))]
        self.assertEqual(said.count("NOT_BLOCKED"), 1)
        self.assertIsNotNone(self.w.boxes[T.CID].pending)       # the others wait for the next line, also when the watcher dies

    def test_a_connection_that_made_another_line_suspicious_counts_as_well(self):
        """Without its connection the program alone is not worth a line: the connection was in the part that is gone."""
        self.go(0, *self.health(-40, 0))
        self.go(1.2, T.connect(int(T.T0 + 1 * S), 700, T.INIT, T.SHIM, cid=T.CID))
        self.assertEqual(self.go(2.4, self.weak(2)), [])
        self.sensor.write_text(json.dumps(self.weak(2)) + "\n", encoding="utf-8")
        self.again()
        self.assertIn("NOT_BLOCKED", self.go(3, *self.health(3)))

    def test_the_earliest_line_waits_in_whatever_order_they_come(self):
        """D-320 (Y13): with the later one in the list, the earlier one was forgotten when the watcher died."""
        for order in ((5, 3, 9), (3, 5, 9), (9, 5, 3)):
            self.w.boxes.pop(T.CID, None)
            for ts in order:
                self.w._seen(T.CID, ts)
            self.assertEqual(self.w.boxes[T.CID].pending, 3)
        self.w.boxes[T.CID].pending = -1                        # not known: that stays
        self.w._seen(T.CID, 3)
        self.assertEqual(self.w.boxes[T.CID].pending, -1)

    def test_a_list_that_an_older_version_wrote_is_told(self):
        for pending, told in ((True, True), (False, False), (None, False)):
            with self.subTest(pending=pending):
                self.setUp()
                (self.w.work / "open.json").write_text(json.dumps({T.CID: {"covered": False, "open": False, "pending": pending}}), encoding="utf-8")
                self.again()
                self.assertEqual("NOT_BLOCKED" in self.go(1, self.weak(1), *self.health(1)), told)

    def test_a_cut_between_the_program_and_its_connection(self):
        """R2: one half before the cut, the other after it. That is no evidence for a block, but it was told only as suspicious, minutes later."""
        for first in (0, 1):
            with self.subTest(first=first):
                self.setUp()
                self.go(0, *self.health(-40, 0))
                half = self.attack(1)
                self.go(1.2, half[first])
                self.sensor.write_bytes(b"")
                self.go(2)
                out = self.go(3.2, half[1 - first], *self.health(3))
                self.assertEqual(out, ["NOT_BLOCKED"])
                self.assertEqual({k: v for k, v in self.heard[-1].items() if k in ("reason", "container_id", "attacks", "attack_at")},
                                 {"reason": "sensor_file_cut", "container_id": T.CID, "attacks": 1, "attack_at": V.iso_from_ns(T.T0 + S)})
                self.assertTrue(self.w.boxes[T.CID].open)
                self.assertNotIn("NOT_BLOCKED", self.go(5, *self.health(5)))
                self.assertIsNone(self.w.boxes[T.CID].pending)          # told, so nothing waits
                self.assertEqual(self.lab.elements, {})

    def test_a_whole_attack_after_the_cut_is_decided_not_torn(self):
        """An older connection, from before the cut, is nearer to the program than its own one."""
        self.go(0, *self.health(-40, 0))
        self.go(1.2, self.attack(1)[1])
        self.sensor.write_bytes(b"")
        self.go(2)
        own = T.connect(int(T.T0 + 2.5 * S), 200, T.INIT, T.SHIM, cid=T.CID)
        self.assertEqual(self.go(3.2, self.attack(1)[0], own, *self.health(3)), [])
        self.assertEqual(self.go(9, *self.health(9)), ["NEEDS_A_PERSON"])

    def test_a_weak_sign_alone_is_not_told(self):
        self.go(0, *self.health(-40, 0))
        self.assertEqual(self.go(1, self.weak(1)) + self.go(8, *self.health(8)) + self.go(70, *self.health(70)), [])

    def test_what_is_blocked_does_not_wait_for_a_line(self):
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        self.go(4, *self.health(4))
        self.assertEqual(self.w.boxes, {})

    def test_an_attack_that_was_told_before_the_cut_is_not_told_again(self):
        self.go(0, *self.health(-40, 0))
        self.go(1.2, *self.attack(1))
        self.sensor.write_bytes(b"")
        self.assertIn("NOT_BLOCKED", self.go(2))
        self.assertEqual(self.go(4, *self.health(4)), [])

    def test_two_halves_in_a_blocked_container(self):
        self.blocked()
        self.go(5, self.attack(4, pid=300)[0], *self.health(5))
        self.sensor.write_bytes(b"")
        self.assertEqual(self.go(6), ["SENSOR_FILE_CUT"])
        self.assertEqual(self.go(8, self.attack(4, pid=300)[1], *self.health(8)), [])
        self.assertTrue(self.w.boxes[T.CID].covered)

    def test_killed_in_the_middle_of_a_tick(self):
        """C8: what was seen is written down before Docker is asked for anything."""
        self.go(0, *self.health(-40, 0))
        self.write(*self.attack(1), *self.health(2))
        self.lab.now = T.T0 + 2 * S

        def dies(args):
            raise KeyboardInterrupt
        self.w.run = dies
        with self.assertRaises(KeyboardInterrupt):
            self.w.tick()
        self.sensor.write_bytes(b"")
        self.again()
        self.assertIn("NOT_BLOCKED", self.go(3, *self.health(3)))

    def dies_in_docker(self, seconds, *alerts):
        """Killed at the first question to Docker; then the file is cut and the watcher started again."""
        self.write(*alerts)
        self.lab.now = int(T.T0 + seconds * S)
        with T.mock.patch.object(self.w, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.w.tick()
        self.sensor.write_bytes(b"")
        self.again()
        self.go(seconds + 1, *self.health(seconds + 1))
        return [(a["what"], a["container_id"]) for a in self.heard if "container_id" in a]

    def test_killed_while_another_container_is_blocked(self):
        self.go(2, *self.health(-40), *self.attack(1, T.CID2), *self.health(2))
        self.assertEqual(self.dies_in_docker(3, self.attack(3)[0]), [("NOT_BLOCKED", T.CID)])          # no connection, so not Critical

    def test_killed_when_something_suspicious_became_critical(self):
        self.go(1, *self.health(-40, 0), self.attack(1)[0])
        self.assertEqual(self.go(7, *self.health(7)), ["SUSPICIOUS"])
        self.assertEqual(self.dies_in_docker(9, self.attack(1)[1], *self.health(9)), [("NOT_BLOCKED", T.CID)])

    def test_what_was_told_is_not_told_again_by_the_next_watcher(self):
        self.lab.fail = {"info"}                                             # an error before the decision: told, and still waiting
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        self.assertEqual(self.go(2.2), [])
        self.sensor.write_bytes(b"")
        self.again()
        self.assertEqual(self.go(3, *self.health(3)), [])
        self.setUp()
        self.go(1, *self.health(-40, 0), self.attack(1)[0])
        self.assertEqual(self.go(7, *self.health(7)), ["SUSPICIOUS"])
        self.assertEqual(self.go(7.2), [])                                   # a tick without a review
        self.assertEqual(self.go(9), [])
        self.sensor.write_bytes(b"")
        self.again()
        self.assertEqual(self.go(10, *self.health(10)), [])

    def test_what_waits_for_the_next_line_outlives_the_watcher(self):
        self.go(1, *self.health(-40, 0), self.attack(1)[0])
        self.assertEqual(self.go(7, *self.health(7)), ["SUSPICIOUS"])
        self.go(8, self.attack(8, pid=300)[0])
        self.assertEqual(self.go(20, *self.health(20)), [])
        self.sensor.write_bytes(b"")
        self.again()
        self.assertEqual(self.go(21, *self.health(21)), ["NOT_BLOCKED"])

    def test_the_last_snapshot_is_kept_for_each_host(self):
        self.go(0, *self.health(-40, 0), *self.health(-40, 0, host="n2"))
        self.go(200, *self.health(200))
        self.assertIn("SENSOR_LOST_EVENTS", self.go(400, *self.health(400, drops=1)))
        self.assertIn("SENSOR_LOST_EVENTS", self.go(406, *self.health(406, drops=1, host="n2")))

    def test_killed_after_a_block_and_before_the_list_was_written(self):
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        (self.w.work / "open.json").write_text(json.dumps({T.CID: {"covered": False, "open": False, "pending": True}}), encoding="utf-8")
        self.sensor.write_bytes(b"")
        self.again()
        self.assertEqual(self.go(3, *self.health(3)), [])                    # the kernel holds it: said when the block ends
        self.assertTrue(self.w.boxes[T.CID].covered)

    def test_a_loss_after_a_long_time_without_a_snapshot_is_told(self):
        """C4: after 119 s it was told, after 121 s there was nothing left to compare with."""
        for gap in (119, 121, 5000):
            for change in ({"drops": 5}, {"start": 77}):
                with self.subTest(gap=gap, change=change):
                    self.setUp()
                    self.go(0, *self.health(-40, 0))
                    noise = lambda t: T.execve(int(T.T0 + t * S), 900, T.INIT, T.SHIM, cid=T.CID2, memfd=False)
                    for t in range(9, gap, 9):
                        self.go(t, noise(t))
                    self.assertIn("SENSOR_LOST_EVENTS", self.go(gap, *self.health(gap, **change)))
                    self.assertNotIn("SENSOR_LOST_EVENTS", self.go(gap + 9, *self.health(gap + 9, **change)))
                    self.assertLess(len(self.w.lines), 20)

    def test_a_loss_while_the_watcher_was_down_is_told(self):
        self.go(0, *self.health(-40, 0))
        self.write(*self.health(5, 10), *self.health(500, drops=5))
        self.again()
        self.assertEqual(self.go(500), ["EVENTS_NOT_JUDGED", "SENSOR_LOST_EVENTS"])
        self.assertEqual(self.heard[0]["count"], 3)

    def test_a_clock_step_is_no_loss(self):
        """C9: ordered by their own times, old and new snapshots were mixed and each change of place was called a loss."""
        self.go(0, *self.health(-40, 0))
        self.go(30, *self.health(30, drops=2))
        self.lab.shift += 25 * S
        out = [self.go(t, *self.health(t, drops=2)) for t in (5, 12, 19, 29, 31, 40)]
        self.assertEqual([x for x in out if x], [])
        self.assertEqual(self.go(50, *self.health(50, drops=3)), ["SENSOR_LOST_EVENTS"])

    def test_a_docker_that_hangs_makes_no_long_tick_of_the_reminders(self):
        """C5: ten open containers were 30 s in one tick."""
        self.go(0, *self.health(-40, 0))
        cids = [f"{i:012x}" for i in range(10, 20)]
        for c in cids:
            self.w._left_open(c)
        real, asked = self.lab, []

        def hangs(args):
            if args[0] == "inspect":
                asked.append(args[1])
                real.now += 3 * S
                raise RuntimeError("timeout")
            return real(args)
        self.w.run = hangs
        self.lab.now = T.T0 + 301 * S
        while self.lab.now < T.T0 + 400 * S:
            began = self.lab.now
            self.w.tick()
            self.assertLessEqual(self.lab.now - began, 6 * S)
            self.lab.now += S // 4
        self.assertEqual(sorted(asked), cids)                                # nobody is left out, nobody is asked twice
        self.assertEqual(sorted(c for a in self.said if a["what"] == "STILL_OPEN" for c in a["container_ids"]), cids)

    def test_a_blocked_container_with_a_new_address_stays_open(self):
        """C6: it was closed as "container gone" while it was running."""
        self.blocked()
        self.quiet(9, 100)
        self.lab.boxes[T.CID] = (T.ip(10, 9, 1, 77), "a1")
        self.assertEqual(self.go(109, *self.health(109)), ["BLOCK_CLOSED"])
        self.assertEqual((self.heard[0]["detail"], self.w.boxes[T.CID].open), ("address_changed", True))
        self.assertEqual(self.quiet(118, 420), ["STILL_OPEN"])

    def test_a_ledger_that_cannot_be_written_does_not_stop_the_watcher(self):
        """C7: the end of a block could not be recorded, and every new start died at the same place."""
        self.blocked()
        self.quiet(9, 899)
        real = self.led.add_executor_record
        self.led.add_executor_record = mock_full = T.mock.Mock(side_effect=V.L.LedgerError("disk full"))
        self.assertEqual(self.go(903, *self.health(903)), ["LEDGER_NOT_WRITTEN"])
        self.assertEqual((self.heard[0]["readable"], len(self.heard[0]["record_ids"])), (True, 1))
        self.assertTrue(mock_full.called)
        self.again()
        out = self.go(906, *self.attack(905, T.CID2), *self.health(906))
        self.assertIn("LEDGER_NOT_WRITTEN", out)
        self.assertIn((T.CID2, "NOT_BLOCKED"), [(a.get("container_id"), a["what"]) for a in self.heard])
        self.led.add_executor_record = real
        self.assertIn("BLOCK_CLOSED", self.go(915, *self.health(915)))

    def test_a_program_that_holds_the_ledger_does_not_make_the_watcher_deaf(self):
        """Each write waited 30 s for the lock, and no line of the sensor was read meanwhile."""
        self.blocked()
        self.quiet(9, 899)
        other = sqlite3.connect(self.led.root / L.DB_NAME, isolation_level=None)
        self.addCleanup(other.close)
        other.execute("BEGIN IMMEDIATE")
        t = time.monotonic()
        out = self.go(903, *self.attack(902, T.CID2), *self.health(903))
        self.assertLess(time.monotonic() - t, 10)
        self.assertEqual(sorted(out), ["LEDGER_NOT_WRITTEN", "NOT_BLOCKED"])
        other.execute("ROLLBACK")
        self.assertIn("BLOCK_CLOSED", self.go(909, *self.health(909)))

    def test_a_ledger_that_cannot_be_read_does_not_stop_the_watcher(self):
        self.go(0, *self.health(-40, 0))
        with T.mock.patch.object(X, "_open", side_effect=V.L.IntegrityError("changed")):
            out = self.go(2, *self.attack(1), *self.health(2))
            self.assertEqual(sorted(out), ["LEDGER_NOT_WRITTEN", "NOT_BLOCKED"])
            self.assertEqual(self.go(9, *self.health(9)), [])                # once a minute is enough

    def test_a_list_that_cannot_be_written_does_not_stop_the_watcher(self):
        self.go(0, *self.health(-40, 0))
        with T.mock.patch.object(V.os, "replace", side_effect=OSError("read-only")):
            self.assertEqual(sorted(self.go(2, *self.attack(1), *self.health(2))), ["BLOCKED", "OPEN_LIST_NOT_WRITTEN"])

    def test_an_unconfirmed_block_is_not_called_a_block(self):
        """The one planted fault that every test of 30fb09f let pass."""
        real = self.lab

        def silent(args):
            if args[0] == "exec" and args[3] == "-j" and real.writes():
                raise RuntimeError("exit 1")
            return real(args)
        self.w.run = silent
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCK_FAILED"])
        self.assertEqual((self.heard[0]["outcome"], self.w.boxes[T.CID].open), ("outcome_unknown", True))

    def test_a_block_taken_out_early_stays_open(self):
        self.blocked()
        self.quiet(9, 200)
        self.lab.elements.clear()
        self.assertEqual(self.quiet(200, 490), ["BLOCK_CLOSED"])
        self.assertEqual(self.go(501, *self.health(501)), ["STILL_OPEN"])

    def test_the_reminder_waits_longer_each_time(self):
        self.lab.boxes[T.CID] = (ADDR, "a2")
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        at = []
        for t in range(9, 20000, 9):
            at += [t] * self.go(t, *self.health(t)).count("STILL_OPEN")
        gaps = [b - a for a, b in zip([2, *at], at)]
        self.assertTrue(all(want <= g <= want + 10 for g, want in zip(gaps, (300, 600, 1200, 2400, 3600, 3600))), gaps)
        self.assertGreaterEqual(len(gaps), 6)

    def again(self):
        """The watcher is started again on the same files."""
        self.w = V.Watcher(self.led, self.sensor, self.w.work, "gw", policy=self.w.policy, allowlist=ALLOWED, assets=self.w.assets, run=self.lab,
                           clock=self.lab.clock, **clocks(self.lab), say=self.w.say)

    def test_what_is_open_or_covered_outlives_a_restart(self):
        self.blocked()
        self.go(5, *self.attack(4, pid=300), *self.health(5))
        self.quiet(14, 500)
        self.again()
        self.assertEqual(self.quiet(501, 900), ["EVENTS_NOT_JUDGED"])
        self.assertEqual((self.go(903, *self.health(903))), ["BLOCK_CLOSED", "NOT_BLOCKED"])
        self.again()
        self.assertEqual(self.quiet(910, 1200), ["EVENTS_NOT_JUDGED"])
        self.assertEqual(self.go(1215, *self.health(1207, 1215)), ["STILL_OPEN"])
        (self.w.work / "open.json").write_text("[1]", encoding="utf-8")
        self.again()
        self.assertEqual(self.said.pop()["what"], "OPEN_LIST_UNREADABLE")

    def test_late_lines_are_judged_like_any_other(self):
        self.go(0, *self.health(-40, 0))
        self.quiet(9, 300)
        late = [T.metrics(T.T0 + s * S) for s in (90, 170)]
        self.assertEqual(self.go(301, *late, *self.attack(130), *self.health(301)), ["BLOCKED"])

    def test_a_wrong_time_hides_nothing(self):
        """One line from the future, or a clock that is set back, stopped every later loss from being told."""
        self.assertEqual(self.go(1, *self.health(-40, 1), T.drop(T.T0 + 9000 * S)), ["SENSOR_LOST_EVENTS"])
        self.assertEqual(self.go(7, *self.health(7), T.drop(T.T0 + 7 * S)), ["SENSOR_LOST_EVENTS"])
        self.lab.now -= 3600 * S
        self.lab.shift += 3600 * S
        self.write(T.drop(self.lab.now))
        self.lab.now += 6 * S
        self.w.tick()
        self.assertEqual([a["what"] for a in self.said], ["SENSOR_LOST_EVENTS"])

    def test_an_attack_whose_lines_are_pushed_out_is_told(self):
        self.go(1.2, *self.health(-40), *self.attack(1))
        with T.mock.patch.object(V, "MAX_LINES", 1):
            self.assertEqual(self.go(1.5, *self.health(1.4)), ["SENSOR_FLOOD", "NOT_BLOCKED"])
        self.assertEqual(self.heard[1]["reason"], "evidence_gone")

    def test_a_second_suspicious_program_waits_for_the_next_line(self):
        self.go(0, *self.health(-40, 0))
        self.assertEqual(self.go(7, self.attack(1)[0], *self.health(7)), [])
        self.assertEqual(self.go(12, *self.health(12)), ["SUSPICIOUS"])
        self.assertEqual(self.go(20, self.attack(19, pid=400)[0], *self.health(20)), [])
        self.assertEqual([self.go(71, *self.health(29, 38, 47, 56, 65, 71)), self.go(73, *self.health(73))], [[], ["SUSPICIOUS"]])

    def test_something_suspicious_under_a_block_is_not_forgotten(self):
        self.blocked()
        self.quiet(9, 400)
        self.go(401, self.attack(400, pid=500)[0], *self.health(401))
        self.assertEqual(self.quiet(410, 900), [])
        self.assertEqual(self.go(903, *self.health(903)), ["BLOCK_CLOSED", "NOT_BLOCKED"])

    def test_a_sensor_that_proves_nothing_is_told(self):
        quiet = [T.execve(T.T0 + 25 * S, 200, T.INIT, memfd=False)]
        self.assertEqual(self.go(30, *quiet), [])
        self.assertEqual(self.go(31, *quiet), ["SENSOR_PROVES_NOTHING"])
        self.assertEqual(self.go(32, *quiet, *self.health(32)), [])
        self.assertEqual(self.go(62, *quiet), [])
        self.said.clear()
        self.setUp()
        self.assertEqual(self.go(5, *self.health(5)), [])
        self.assertEqual(self.go(35, T.metrics(T.T0 + 34 * S, None), *quiet), [])
        self.assertEqual(self.go(36.5, *quiet), ["SENSOR_PROVES_NOTHING"])
        self.assertEqual(self.go(38, *quiet), [])
        self.setUp()
        self.assertEqual([self.go(5, *self.health(5)), self.go(50)], [[], ["SENSOR_SILENT"]])           # one line for one trouble

    def test_a_snapshot_proves_nothing_when_it_is_old_or_carries_a_wrong_time(self):
        quiet = [T.execve(T.T0 + 25 * S, 200, T.INIT, memfd=False)]
        for name, first, late in (("from the future", self.health(0, 9000), []), ("late", self.health(0), self.health(-90))):
            with self.subTest(name):
                self.setUp()
                self.go(0, *first)
                self.go(25, *quiet)
                self.assertEqual(self.go(31, *late, *quiet), ["SENSOR_PROVES_NOTHING"])

    def test_a_loss_on_one_host_does_not_delay_another(self):
        self.assertEqual(self.go(1, *self.health(-40), T.drop(T.T0 + S)), ["SENSOR_LOST_EVENTS"])
        self.assertEqual(self.go(2.5, T.drop(T.T0 + 2 * S, host="other-host")), ["SENSOR_LOST_EVENTS"])

    def test_the_next_line_names_only_what_is_new(self):
        self.go(0, *self.health(-40, 0))
        call = lambda at, port: T.connect(int(T.T0 + at * S), 300, T.INIT, T.SHIM, port=port)
        self.go(1, call(1, 80), *self.health(1))
        self.assertEqual(self.go(7, *self.health(7)), ["SUSPICIOUS"])
        self.go(20, call(19, 80), call(19.5, 81), *self.health(20))
        self.assertEqual(self.quiet(29, 66), [])
        self.assertEqual(self.go(69, *self.health(69)), ["SUSPICIOUS"])
        self.assertEqual((self.heard[0]["destinations"], self.heard[0]["attack_at"]), ([f"{T.OUTSIDE}:81/tcp"], "2027-01-15T08:00:19.500000Z"))
        self.assertEqual(self.go(100, call(99, 80), *self.health(78, 87, 96, 100)) + self.quiet(109, 150), [])       # the same place again is no news

    def test_a_target_the_list_leaves_out_is_still_blocked(self):
        self.w.run = lambda args: GWID if args[0] == "ps" else self.lab(args)
        self.blocked()
        self.assertEqual(self.quiet(9, 100), [])
        self.assertEqual(list(self.lab.elements), [ADDR])

    def test_a_block_the_kernel_refused_leaves_the_container_open_and_is_not_tried_at_once(self):
        self.lab.elements = {"x": T.T0 + 9999 * S, "y": T.T0 + 9999 * S}
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCK_FAILED"])
        self.lab.elements.clear()
        self.assertEqual(self.go(5, *self.attack(4, pid=300), *self.health(5)), ["BLOCK_CLOSED"])
        self.assertEqual(self.go(16, *self.health(14, 16)), ["NOT_BLOCKED"])                 # undecided so far
        self.assertEqual(self.go(33, *self.health(24, 33)), ["BLOCKED"])
        self.setUp()
        self.lab.elements = {"x": T.T0 + 9999 * S, "y": T.T0 + 9999 * S}
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        self.assertEqual(self.quiet(9, 310), ["BLOCK_CLOSED", "STILL_OPEN"])

    def test_an_attack_without_a_decision_leaves_the_container_open(self):
        self.lab.fail = {"info"}
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        self.assertEqual(self.quiet(9, 310), ["STILL_OPEN"])

    def test_what_was_told_before_a_block_is_decided_again_after_it(self):
        """Refused by the gate, then held back by the block of the next attack: when that block ends, it is like any other."""
        self.go(1.2, *self.health(-40), *self.attack(1))
        self.assertEqual(self.go(7, *self.health(7, drops=5)), ["SENSOR_LOST_EVENTS", "NEEDS_A_PERSON"])
        for state, want in (("on", V.COVERED), ("off", V.WAITING)):
            (key, a), = self.w.attacks.items()
            self.w._attack(key, a, (), {T.CID: state}, lambda: state == "off")
            self.assertEqual((a.state, a.told), (want, False))
        self.assertEqual(a.since, self.w.mono())

    def test_an_attack_that_can_still_be_decided_is_not_called_gone(self):
        self.blocked()
        self.go(901.8, *self.health(860, 901), *self.attack(901.5, pid=300))
        self.assertEqual([self.go(902.5), self.go(904, *self.health(904))], [["BLOCK_CLOSED"], ["BLOCKED"]])

    def test_a_waiting_attack_that_leaves_the_memory_under_a_block_is_told_after_it(self):
        self.lab.fail = {"info"}
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        self.lab.fail = set()
        self.assertEqual(self.go(4, *self.attack(3, pid=300), *self.health(4)), ["BLOCKED"])         # the first one waits for its next try
        next(iter(self.w.attacks.values())).told = False                                         # as if nobody had heard of it yet
        with T.mock.patch.object(V, "MAX_LINES", 1):
            self.assertEqual(self.go(4.2, *self.health(4.1)), ["SENSOR_FLOOD"])
        self.assertEqual(self.quiet(9, 910), ["BLOCK_CLOSED", "NOT_BLOCKED"])

    def test_the_reminder_needs_an_answer_to_call_a_container_gone(self):
        self.lab.boxes[T.CID] = (ADDR, "a2")
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["NOT_BLOCKED"])
        self.quiet(9, 200)
        self.go(200, *self.attack(199, pid=300), *self.health(200))                              # told as well, but it moves no reminder
        self.lab.fail = {"inspect"}
        self.assertEqual(self.quiet(207, 300), [])
        self.assertEqual(self.go(303, *self.health(303)), ["STILL_OPEN"])

    def test_no_reminder_is_looked_up_when_docker_was_slow_in_this_tick(self):
        self.blocked()
        self.lab.boxes[T.CID2] = (ADDR2, "a1")
        self.assertEqual(self.go(5, *self.attack(4, T.CID2), *self.health(5)), ["BLOCK_NOT_VERIFIED", "NOT_BLOCKED"])
        self.lab.boxes[T.CID2] = (ADDR2, "a2")
        self.quiet(12, 304)
        asked = []

        def slow(args):
            asked.append(args)
            self.lab.now += (V.BUSY_SECONDS + 1) * S
            raise RuntimeError("TimeoutExpired")
        self.w.run = slow
        self.go(306, *self.health(306))
        self.assertNotIn(["inspect", T.CID2], asked)

    def test_events_nobody_could_judge_are_told_once(self):
        """D-310: a line that cannot be read, or an exec the sensor could not place in a container."""
        lost = T.execve(T.T0 + S, 200, T.INIT, cid=None)
        nameless = {k: v for k, v in T.execve(T.T0 + S, 201, T.INIT).items() if k != "hostname"}
        self.write(*self.health(-40), lost, lost, nameless, *self.health(2))
        self.lab.now = T.T0 + 2 * S
        self.w.tick()
        self.assertEqual([(a["what"], a["why"], a["count"]) for a in self.said], [("EVENTS_NOT_JUDGED", "unreadable", 1), ("EVENTS_NOT_JUDGED", "unplaced", 2)])
        self.said.clear()
        self.assertEqual(self.go(4, lost, nameless, *self.health(4)), [])

    def test_a_container_with_a_critical_gets_no_second_line(self):
        other = T.connect(T.T0 + S, 300, T.INIT, T.SHIM, port=80)
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), other, *self.health(2)), ["BLOCKED"])
        self.assertEqual(self.go(9, *self.health(9)), [])

    def test_kernel_refusal_is_not_called_a_block(self):
        self.lab.elements = {"x": T.T0 + 99 * S, "y": T.T0 + 99 * S}
        self.assertEqual(self.go(2, *self.health(-40), *self.attack(1), *self.health(2)), ["BLOCK_FAILED"])
        self.assertEqual(self.go(2.1), ["BLOCK_CLOSED"])

    def test_end_of_a_block_is_told(self):
        self.go(2, *self.health(-40), *self.attack(1), *self.health(2))
        self.assertEqual(self.go(902, *self.health(902)), ["BLOCK_CLOSED"])

    def test_other_containers_are_not_in_the_evidence(self):
        self.go(2, *self.health(-40), *self.attack(1), T.execve(T.T0 + S, 900, T.INIT, T.SHIM, cid=T.CID2, memfd=False), *self.health(2))
        texts = [self.led.get_artifact(d) for d, in self.led.conn.execute("SELECT artifact_id FROM artifact WHERE source_id GLOB 'src-falco-canon*'")]
        self.assertFalse(any(T.CID2.encode() in t for t in texts))

    def test_old_lines_are_forgotten_but_one_window_stays(self):
        self.go(0, *self.health(-300, -200, -100, 0))
        self.assertEqual([x[2]["ts_ns"] for x in self.w.lines], [T.T0 + t * S for t in (-200, -100, 0)])          # the last one before the window, too
        with T.mock.patch.object(V, "MAX_LINES", 3):
            self.assertEqual(self.go(1, *self.health(1, 1, 1)), ["SENSOR_FLOOD"])
        self.assertEqual((len(self.w.lines), self.heard[0]["dropped"], len(self.w.usable)), (4, 2, 4))

    def test_a_line_from_the_future_is_forgotten_like_any_other(self):
        self.go(0, *self.health(0, 9000))                                    # there when the watcher starts
        self.go(1, *self.health(1, 9000))                                    # and one that comes later
        self.assertEqual(len(self.w.lines), 4)
        self.go(130, *self.health(130))
        self.assertEqual(len(self.w.lines), 2)

    def test_main_stops_loudly(self):
        d = self.sensor.parent
        for n, doc in (("p", {**json.loads(T.CONFIG.read_text(encoding="utf-8"))}), ("a", ALLOWED), ("r", T.registry())):
            (d / n).write_text(json.dumps(doc), encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = V.main(["--ledger", str(d / "l2"), "--sensor", str(d / "absent"), "--workdir", str(d), "--gateway", "gw", "--policy",
                           str(d / "p"), "--allowlist", str(d / "a"), "--assets", str(d / "r")])
        self.assertEqual(code, 1)
        self.assertIn("STOPPED", err.getvalue())


del Base
if __name__ == "__main__":
    unittest.main()
