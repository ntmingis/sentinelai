"""Change assurance v1: real ``ssh-keygen`` signatures, the ledger, replay, the read-only snapshot and the command line.
Keys are made for each test run and thrown away."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinelai import v13_access as A
from sentinelai import v13_access_cli as C
from sentinelai import v13_access_log as LOG
from sentinelai import v13_access_sign as S
from sentinelai import v13_access_snapshot as SNAP
from sentinelai import v13_event as E
from sentinelai import v13_ledger as L
from tests import test_v13_access as T


def sign(key, ns, text):
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "doc"
        f.write_bytes(text.encode("utf-8"))
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", ns, str(f)], check=True, capture_output=True)
        return (Path(d) / "doc.sig").read_text(encoding="ascii")


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.dir, ignore_errors=True)
        cls.pub = {}
        for n in ("root", "boss", "other", "gone", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(cls.dir / n)], check=True,
                           capture_output=True)
            cls.pub[n] = " ".join((cls.dir / (n + ".pub")).read_text(encoding="ascii").split()[:2])
        doc = copy.deepcopy(T.ROSTER)
        for a in doc["approvers"]:
            a["public_key"] = cls.pub[a["name"]]
        cls.roster_doc = doc
        cls.roster = cls.signed("root", S.NS_ROSTER, doc)

    @classmethod
    def signed(cls, who, ns, doc):
        text = json.dumps(doc)
        return {"payload": text, "signature": sign(cls.dir / who, ns, text)}


class Signatures(Keys):
    def names(self):
        return {a["name"]: a["public_key"] for a in self.roster_doc["approvers"]}

    def test_signer(self):
        g = self.signed("boss", S.NS_GRANT, {"a": 1})
        ok = lambda **kw: S.signer(*{**{"p": g["payload"], "s": g["signature"], "k": self.names(), "n": S.NS_GRANT}, **kw}.values())
        self.assertEqual(ok(), "boss")
        for kw in ({"p": g["payload"] + " "}, {"n": S.NS_REVOKE}, {"k": {}}, {"k": {"boss": self.pub["other"]}}, {"s": ""}, {"s": "é"},
                   {"s": None}, {"p": None}, {"p": "\ud800"}, {"p": "x" * (S.MAX_BYTES + 1)},
                   {"k": {"boss": self.pub["boss"] + "\n* " + self.pub["stranger"]}}, {"k": {"*": self.pub["boss"]}},
                   {"k": {"boss": self.pub["boss"], "twin": self.pub["boss"]}}):
            with self.subTest(str(kw)[:40]):
                self.assertIsNone(ok(**kw))
        self.assertIsNone(S.signer(g["payload"], self.signed("stranger", S.NS_GRANT, {"a": 1})["signature"], self.names(), S.NS_GRANT))

    def test_size_limit_applies_to_a_valid_signature(self):
        big = self.signed("boss", S.NS_GRANT, {"a": "x" * S.MAX_BYTES})
        self.assertIsNone(S.signer(big["payload"], big["signature"], self.names(), S.NS_GRANT))

    def test_a_broken_ssh_keygen_is_not_a_bad_signature_either(self):
        """It may end with 1 or 255 for its own reasons. Before "not signed" is believed, it must get a known good signature right."""
        g, real = self.signed("boss", S.NS_GRANT, {"a": 1}), subprocess.run
        self.assertIsNone(S.signer(g["payload"] + " ", g["signature"], self.names(), S.NS_GRANT))
        for code in (1, 255):
            for part in ("find-principals", "verify"):
                def broken(args, **kw):
                    return subprocess.CompletedProcess(args, code, b"", b"") if part in args else real(args, **kw)
                with mock.patch.object(S.subprocess, "run", broken), self.assertRaises(S.CheckNotRun):
                    S.signer(g["payload"], g["signature"], self.names(), S.NS_GRANT)

    def test_an_ssh_keygen_that_was_killed_once_is_not_a_bad_signature(self):
        """The known good signature right after it is recognised, so only the way it ended shows it."""
        g, real, calls = self.signed("boss", S.NS_GRANT, {"a": 1}), subprocess.run, []

        def once(args, **kw):
            calls.append(args)
            return subprocess.CompletedProcess(args, -9, b"", b"") if len(calls) == 1 else real(args, **kw)
        with mock.patch.object(S.subprocess, "run", once), self.assertRaises(S.CheckNotRun):
            S.signer(g["payload"], g["signature"], self.names(), S.NS_GRANT)

    def test_no_ssh_keygen_is_not_a_bad_signature(self):
        g = self.signed("boss", S.NS_GRANT, {"a": 1})
        killed = subprocess.CompletedProcess([], -9, b"", b"")
        for how in ({"side_effect": FileNotFoundError}, {"side_effect": subprocess.TimeoutExpired("x", 20)}, {"return_value": killed}):
            with mock.patch.object(S.subprocess, "run", **how), self.assertRaises(S.CheckNotRun):
                S.signer(g["payload"], g["signature"], self.names(), S.NS_GRANT)

    def test_roster(self):
        self.assertEqual(S.load_roster(self.roster, self.pub["root"]), self.roster_doc)
        forged = self.signed("boss", S.NS_ROSTER, self.roster_doc)
        for signed, key in ((forged, self.pub["root"]), (self.roster, self.pub["boss"]), (self.roster, None), (None, self.pub["root"]),
                            (self.signed("root", S.NS_GRANT, self.roster_doc), self.pub["root"])):
            self.assertIsNone(S.load_roster(signed, key))

    def test_duplicate_keys_in_a_signed_document_are_refused(self):
        self.assertIsNone(S.parse('{"a": 1, "a": 2}'))
        self.assertIsNone(S.parse("[1]"))


class Ledger(Keys):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.path, self.sec = Path(d) / "led", T.NOW // A.NS - 60
        self.led = L.Ledger(self.path, clock=lambda: A.iso(self.sec * A.NS))
        self.addCleanup(lambda: self.led.close())

    def grant(self, who="boss", **kw):
        s = self.signed(who, S.NS_GRANT, T.grant(**kw)["doc"])
        return LOG.record(self.led, "grant", s["payload"], s["signature"])

    def revoke(self, who="boss", gid="g-1", roster=None, **kw):
        s = self.signed(who, S.NS_REVOKE, T.revoke(gid, **kw)["doc"])
        return LOG.revoke(self.led, **s, roster=roster or self.roster, root_key=self.pub["root"])

    def check(self, snap=None, **kw):
        self.sec = T.NOW // A.NS
        return LOG.evaluate(self.led, **{"roster": self.roster, "root_key": self.pub["root"], "assets": T.ASSETS,
                                         "snapshot": snap or T.snap((T.elem(),)), **kw})

    def test_grant_signed_and_recorded_matches_and_replays(self):
        self.grant()
        digest, r = self.check()
        self.assertEqual((r["status"], r["paths"][0]["grant_id"]), ("pass", "g-1"), r)
        self.assertTrue(LOG.replay(self.led, digest))
        self.led.verify_chain()

    def test_a_look_sees_a_ledger_that_went_back(self):
        """D-320: put back from a copy that was made before the revocation, it is whole, and the approval is in force again."""
        look = lambda head=None: LOG.look(self.led, roster=self.roster, root_key=self.pub["root"], assets=T.ASSETS, snapshot=None, expect_head=head)
        self.grant()
        report, old = look()
        self.assertEqual((report["in_force"], report["unknown"], old), ({"g-1": 1000}, ["snapshot_malformed"], LOG.head(self.led)))
        self.led.close()
        shutil.copytree(self.path, str(self.path) + "_old")
        self.led = L.Ledger(self.path, clock=lambda: A.iso(self.sec * A.NS))
        self.revoke()
        report, new = look(old)                                                 # it has grown: that is no change
        self.assertEqual(report["in_force"], {})
        self.led.close()
        self.led = L.Ledger(str(self.path) + "_old", clock=lambda: A.iso(self.sec * A.NS))
        self.assertEqual(look()[0]["in_force"], {"g-1": 1000})
        with self.assertRaisesRegex(LOG.Changed, "shorter"):
            look(new)
        self.revoke(gid="g-1", reason="another text")                           # as long as before, but not the same
        with self.assertRaisesRegex(LOG.Changed, "anchor"):
            look(new)
        self.assertEqual(look()[0]["in_force"], {})
        self.grant(grant_id="g-2")                                              # a look leaves nothing open behind it
        with self.assertRaises(L.LedgerError) as c:
            look("5")
        self.assertNotIsInstance(c.exception, LOG.Changed)

    def test_forged_grant_is_kept_and_named(self):
        self.grant("stranger")
        r = self.check()[1]
        self.assertEqual((r["paths"][0]["verdict"], r["paths"][0]["reasons"]), ("UNAPPROVED", ["bad_signature"]))

    def test_grant_recorded_in_the_second_of_the_snapshot_does_not_count(self):
        self.sec = T.NOW // A.NS
        self.grant()
        self.assertEqual(self.check()[1]["paths"][0]["reasons"], ["recorded_late"])

    def test_later_records_do_not_change_a_replay(self):
        digest, r = self.check()
        self.assertEqual(r["status"], "findings")
        self.sec -= 600                                        # even when the clock is set back
        self.grant()
        self.assertTrue(LOG.replay(self.led, digest))

    def test_revocation(self):
        self.grant()
        self.assertTrue(self.revoke()[1])
        self.assertEqual(self.check()[1]["paths"][0]["verdict"], "EXPIRED")

    def without(self, *names):
        doc = {**self.roster_doc, "approvers": [a for a in self.roster_doc["approvers"] if a["name"] not in names]}
        return self.signed("root", S.NS_ROSTER, doc)

    def test_an_accepted_revocation_stays_when_its_signer_leaves_the_roster(self):
        """C1 of the review of 30fb09f: the approval passed again. A second approver keeps the approval itself valid."""
        doc = copy.deepcopy(self.roster_doc)
        next(a for a in doc["approvers"] if a["name"] == "other")["assets"].append("app-1")
        both = self.signed("root", S.NS_ROSTER, doc)
        self.grant()
        self.assertTrue(self.revoke("other", roster=both, revoked_by="other")[1])
        for roster in (both, self.without("other")):
            digest, r = self.check(roster=roster)
            self.assertEqual((r["status"], r["paths"][0]["verdict"], r["paths"][0]["reasons"]), ("findings", "EXPIRED", ["revoked"]))
            self.assertTrue(LOG.replay(self.led, digest))

    def test_a_revocation_stored_before_the_roster_was_kept_with_it(self):
        self.grant()
        s = self.signed("boss", S.NS_REVOKE, T.revoke()["doc"])
        self.raw_revoke(s)
        self.assertEqual(self.check()[1]["paths"][0]["verdict"], "EXPIRED")
        self.assertEqual(self.check(roster=self.without("boss"))[1]["unsigned_revocations"], 1)

    def raw_revoke(self, s, **more):
        """What somebody who can write to the ledger could put there."""
        with self.led.batch():
            self.led.add_access_record("access.revoke", LOG._put(self.led, {"kind": "revoke", **s, **more}, L.ACCESS_CONTENT_TYPE))

    def test_a_roster_kept_with_a_revocation_must_be_signed_by_the_root_of_today(self):
        self.grant()
        stranger = copy.deepcopy(self.roster_doc)
        stranger["approvers"][0]["public_key"] = self.pub["stranger"]
        s = self.signed("stranger", S.NS_REVOKE, T.revoke()["doc"])
        for roster in (self.signed("stranger", S.NS_ROSTER, stranger), None, "x"):
            self.raw_revoke(s, roster=roster)
        r = self.check()[1]
        self.assertEqual((r["status"], r["paths"][0]["verdict"], r["unsigned_revocations"], r["review"]), ("review", "MATCH", 3, ["g-1"]))

    def test_a_revocation_that_nobody_signed_is_refused(self):
        self.grant()
        rows = lambda: self.led.conn.execute("SELECT count(*) FROM audit_event").fetchone()
        before, good = rows(), self.signed("boss", S.NS_REVOKE, T.revoke()["doc"])
        for bad in (self.signed("stranger", S.NS_REVOKE, T.revoke()["doc"]), self.signed("boss", S.NS_GRANT, T.revoke()["doc"]),
                    {**good, "payload": good["payload"] + " "}, {**good, "signature": "x"}, {**good, "signature": ""}):
            with self.assertRaisesRegex(L.LedgerError, "NOT revoked"):
                LOG.revoke(self.led, **bad, roster=self.roster, root_key=self.pub["root"])
        for kw in ({"root_key": self.pub["boss"]}, {"roster": self.signed("boss", S.NS_ROSTER, self.roster_doc)}, {"roster": self.signed("root", S.NS_ROSTER, {"x": 1})}):
            with self.assertRaisesRegex(L.LedgerError, "roster cannot be used"):
                LOG.revoke(self.led, **{**good, "roster": self.roster, "root_key": self.pub["root"], **kw})
        self.assertEqual(rows(), before)
        with self.assertRaises(L.LedgerError):                            # the old way in, without any check, is closed
            LOG.record(self.led, "revoke", good["payload"], good["signature"])

    def test_a_signed_revocation_without_effect_is_kept_and_its_author_is_told(self):
        self.grant()
        self.assertFalse(self.revoke(gid="g-404")[1])
        self.assertFalse(self.revoke("other", revoked_by="other")[1])
        self.assertTrue(self.revoke()[1])
        self.assertEqual(self.check()[1]["ignored_revocations"], 2)

    def test_no_answer_from_a_ledger_whose_chain_is_broken(self):
        """The payloads were checked, the rows were not: a renamed or removed revocation gave PASS."""
        self.grant()
        self.revoke()
        digest = self.check()[0]
        for change in ("UPDATE audit_event SET action='access.note' WHERE action='access.revoke'", "DELETE FROM audit_event WHERE action='access.revoke'"):
            copy_ = self.path.parent / ("c" + change[:3])
            self.led.close()
            shutil.copytree(self.path, copy_)
            self.led = L.Ledger(self.path, clock=lambda: A.iso(self.sec * A.NS))
            db = sqlite3.connect(copy_ / L.DB_NAME)
            for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
                db.execute(f'DROP TRIGGER "{name}"')
            self.assertEqual(db.execute(change).rowcount, 1)
            db.commit()
            db.close()
            led = L.Ledger(copy_, clock=lambda: A.iso(self.sec * A.NS))
            try:
                s = self.signed("boss", S.NS_REVOKE, T.revoke()["doc"])
                for ask in (lambda: LOG.evaluate(led, roster=self.roster, root_key=self.pub["root"], assets=T.ASSETS, snapshot=T.snap((T.elem(),))),
                            lambda: LOG.look(led, roster=self.roster, root_key=self.pub["root"], assets=T.ASSETS, snapshot=T.snap((T.elem(),))),
                            lambda: LOG.replay(led, digest), lambda: LOG.revoke(led, **s, roster=self.roster, root_key=self.pub["root"])):
                    with self.assertRaises(L.IntegrityError):
                        ask()
            finally:
                led.close()

    def test_a_ledger_cut_at_its_end_is_seen_with_the_head_noted_elsewhere(self):
        self.grant()
        self.revoke()
        head = LOG.head(self.led)
        self.check(expect_head=head)
        self.check(expect_head=head)                                      # rows added since then are fine
        count, digest = head.split(":")
        for bad in (f"{int(count) + 9}:{digest}", f"{int(count) - 1}:{digest}", f"{count}:{'0' * 64}"):
            with self.assertRaises(L.IntegrityError):
                self.check(expect_head=bad)
        for bad in ("", "x:y", f"-1:{digest}", digest, f"{count}:{digest} "):
            with self.assertRaisesRegex(L.LedgerError, "head"):
                self.check(expect_head=bad)

    def test_no_report_when_a_signature_could_not_be_checked(self):
        """D-310: a check that timed out for the revocation alone brought the revoked grant back as a match."""
        self.grant()
        self.revoke()
        digest, real = self.check()[0], subprocess.run
        rows = lambda: self.led.conn.execute("SELECT count(*) FROM audit_event").fetchone()

        def slow(args, **kw):
            if any('namespaces="sentinel-revoke"' in Path(a).read_text() for o, a in zip(args, args[1:]) if o == "-f"):
                raise subprocess.TimeoutExpired("ssh-keygen", 20)
            return real(args, **kw)
        before = rows()
        with mock.patch.object(S.subprocess, "run", slow):
            for ask in (self.check, lambda: LOG.replay(self.led, digest)):
                with self.assertRaisesRegex(L.LedgerError, "could not be checked"):
                    ask()
        self.assertEqual(rows(), before)
        self.assertTrue(LOG.replay(self.led, digest))

    def test_wrong_root_key_is_unknown(self):
        self.grant()
        self.assertEqual(self.check(root_key=self.pub["boss"])[1]["unknown"], ["roster_unusable"])

    def test_replay_sees_a_changed_report_and_a_changed_file(self):
        self.grant()
        digest, r = self.check()
        doc = LOG.load(self.led, digest)[1]
        fake = LOG._put(self.led, {**doc, "report": {**r, "status": "findings"}}, L.ACCESS_CONTENT_TYPE)
        self.led.add_access_record("access.evaluate", fake)
        self.assertFalse(LOG.replay(self.led, fake))
        f = self.path / "objects" / doc["inputs_sha256"][:2] / doc["inputs_sha256"]
        f.chmod(0o644)
        data = f.read_bytes()
        f.write_bytes(data[:-1] + b" ")
        with self.assertRaises(L.IntegrityError):
            LOG.replay(self.led, digest)

    def test_refused_records(self):
        for bad in (("note", "x", "y"), ("grant", None, "y"), ("grant", "x", "y" * (S.MAX_BYTES + 1))):
            with self.assertRaises(L.LedgerError):
                LOG.record(self.led, *bad)
        g = self.grant()
        plain = LOG._put(self.led, {"kind": "grant"})
        for action, digest in (("access.revoke", g), ("access.other", g), ("access.grant", plain), ("access.grant", "0" * 64)):
            with self.assertRaises(L.LedgerError):
                self.led.add_access_record(action, digest)
        with self.assertRaises(L.LedgerError):
            self.led.append_audit(run_id=None, actor_type="ledger", action="access.grant", object_id=g, before_digest=None,
                                  after_digest=g, policy_digest=None)
        for unknown in ("0" * 64, g):
            with self.assertRaises(L.LedgerError):
                LOG.replay(self.led, unknown)
        with self.assertRaises(L.LedgerError):
            self.check(assets={"x": float("nan")})
        self.assertEqual(self.led.conn.execute("SELECT count(*) FROM audit_event WHERE action='access.evaluate'").fetchone()[0], 0)

    def test_command_line(self):
        d = self.path.parent
        g = self.signed("boss", S.NS_GRANT, T.grant()["doc"])
        for name, text in (("g.json", g["payload"]), ("g.json.sig", g["signature"]), ("r.json", self.roster["payload"]),
                           ("r.json.sig", self.roster["signature"]), ("root.pub", self.pub["root"] + " comment\n"),
                           ("assets.json", json.dumps(T.ASSETS)), ("open.json", json.dumps(T.snap((T.elem(), T.elem(port=80))))),
                           ("good.json", json.dumps(T.snap((T.elem(),)))), ("bad.json", json.dumps(T.snap(items=[]))), ("no.json", "{")):
            (d / name).write_bytes(text.encode("utf-8"))
        real = L.Ledger
        led = ["--ledger", str(self.path)]

        def cli(*args):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(C.L, "Ledger", lambda p, **kw: real(p, clock=lambda: A.iso(self.sec * A.NS), **kw)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return C.main(list(args)), out.getvalue(), err.getvalue()

        def check(snap, *more):
            return cli("check", *led, "--snapshot", str(d / snap), "--roster", str(d / "r.json"), "--root-key", str(d / "root.pub"),
                       "--assets", str(d / "assets.json"), *more)
        self.led.close()
        code, _, err = cli("add-grant", *led, str(d / "g.json"))
        self.assertEqual((code, "not checked here" in err), (0, True))
        self.sec = T.NOW // A.NS
        self.assertEqual([check(s)[0] for s in ("good.json", "open.json", "bad.json", "no.json", "absent")], [0, 1, 3, 2, 2])
        code, out, err = check("open.json")
        self.assertIn("RESULT: FINDINGS", out)
        self.assertRegex(out, r"UNAPPROVED +app-1 -> \S+ tcp/80 .*no_grant")
        self.assertLess(out.index("UNAPPROVED app-1"), out.index("MATCH "))
        self.assertEqual(json.loads(check("good.json", "--json")[1])["status"], "pass")
        self.assertIn("ruleset_not_understood", check("bad.json")[1])
        ident = err.split()[1]
        who = ["--roster", str(d / "r.json"), "--root-key", str(d / "root.pub")]
        typo, real_one = (self.signed("boss", S.NS_REVOKE, T.revoke(g)["doc"]) for g in ("g-404", "g-1"))
        for name, s in (("x.json", {"payload": "x", "signature": "x"}), ("t.json", typo), ("v.json", real_one)):
            (d / name).write_bytes(s["payload"].encode())
            (d / (name + ".sig")).write_bytes(s["signature"].encode())
        code, _, err = cli("add-revoke", *led, *who, str(d / "x.json"))     # D-315: refused at once, nothing is stored
        self.assertEqual((code, "NOT revoked" in err), (2, True))
        code, out, err = check("good.json")
        self.assertEqual((code, "RESULT: PASS" in out), (0, True))
        head = err.split("head ")[1].split()[0]
        self.assertEqual((check("good.json", "--expect-head", head)[0], check("good.json", "--expect-head", "1:" + "0" * 64)[0]), (0, 5))
        code, out, err = cli("add-revoke", *led, *who, str(d / "t.json"))
        self.assertEqual((code, "NO EFFECT" in err), (1, True))
        code, out, _ = check("good.json")
        self.assertNotIn("not signed by anybody", out)
        report = json.loads(check("good.json", "--json")[1])
        self.assertIn("2 revocations were not signed by anybody", C.text_report({**report, "unsigned_revocations": 2}))
        self.assertEqual((code, out.splitlines()[0].startswith("RESULT: REVIEW"), "g-404" in out), (4, True, True))
        code, out, err = cli("add-revoke", *led, *who, str(d / "v.json"))
        self.assertEqual((code, "in force" in err), (0, True))
        self.assertEqual(check("good.json")[0], 1)
        self.assertEqual(cli("replay", *led, ident)[0], 0)
        self.assertEqual(cli("replay", *led, "0" * 64)[0], 2)
        with mock.patch.object(LOG, "replay", return_value=False):
            self.assertEqual(cli("replay", *led, ident)[:2], (5, "REPLAY: DIFFERENT\n"))
        with mock.patch.object(LOG, "replay", side_effect=L.IntegrityError("x")):
            self.assertEqual(cli("replay", *led, ident)[0], 5)
        with mock.patch.object(SNAP, "_docker", side_effect=SNAP.SnapshotError("no docker")):
            self.assertEqual(cli("snapshot", "--gateway", "gw", "--out", str(d / "s.json"))[0], 2)
        self.assertFalse((d / "s.json").exists())


ISOLATED = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}


class FakeDocker:
    """Answers like the docker client; ``calls`` shows that only reading commands are used."""

    def __init__(self, boxes, *, second=None, ruleset="{}"):
        self.boxes, self.second, self.ruleset, self.calls, self.lists = boxes, second, ruleset, [], 0

    def __call__(self, args):
        self.calls.append(args)
        if args[0] == "ps":
            self.lists += 1
            now = self.second if self.lists > 1 and self.second is not None else self.boxes
            return "\n".join(c["Id"] for c in now)
        if args[:2] == ["network", "ls"]:
            return "n1 n2"
        if args[:2] == ["network", "inspect"]:
            return json.dumps([{"Name": "app1", "Internal": True, "EnableIPv6": False, "Options": ISOLATED}, {"Name": "up", "Internal": False, "EnableIPv6": False, "Options": {}},
                               {"Name": "six", "Internal": True, "EnableIPv6": True, "Options": None}])
        if args[0] == "info":
            return "lab-host\n"
        if args[0] == "exec":
            return self.ruleset
        every = {c["Id"]: c for c in (self.second if self.lists > 1 and self.second is not None else self.boxes)}
        return json.dumps([every[i] if i in every else next(c for c in every.values() if c["Name"] == i) for i in args[1:]])


def dbox(cid, name, mode, **nets):
    return {"Id": cid * 64, "Name": name, "HostConfig": {"NetworkMode": mode},
            "NetworkSettings": {"Networks": {n: {"IPAddress": a, "GlobalIPv6Address": ""} for n, a in nets.items()}}}


GWBOX = dbox("9", "gw", "app1", app1=T.ip(10, 9, 1, 1), up=T.ip(10, 8, 0, 2))


class Snapshot(unittest.TestCase):
    def test_snapshot_is_what_evaluate_reads(self):
        d = FakeDocker([dbox("a", "app", "app1", app1=T.SRC), GWBOX, dbox("c", "h", "host", host=""), dbox("d", "n", "none", none="")],
                       ruleset=T.raw(T.ruleset((T.elem(),))))
        s = SNAP.take("gw", docker=d, clock=lambda: T.NOW)
        self.assertEqual((s["gateway_id"], s["gateway_networks"]), (T.GW, ["app1", "up"]))
        r = T.run([T.grant()], s=s)
        self.assertEqual([(c["container_id"], c["reasons"]) for c in r["containers"]],
                         [("a" * 12, []), ("c" * 12, ["host_network"]), ("d" * 12, [])])
        self.assertEqual(r["paths"][0]["verdict"], "MATCH")
        self.assertEqual({(a[0], a[1]) if a[0] == "network" else a[0] for a in d.calls},
                         {"ps", "inspect", ("network", "ls"), ("network", "inspect"), "info", "exec"})
        self.assertEqual([a for a in d.calls if a[0] == "exec"], [["exec", T.GW, "nft", "-j", "list", "ruleset"]])

    def test_ipv6_network(self):
        s = SNAP.take("gw", docker=FakeDocker([GWBOX, dbox("a", "app", "six", six=T.SRC)]))
        self.assertTrue(s["containers"][0]["ipv6"])
        app = dbox("a", "app", "app1", app1=T.SRC)
        self.assertFalse(SNAP.take("gw", docker=FakeDocker([GWBOX, app]))["containers"][0]["ipv6"])
        app["NetworkSettings"]["Networks"]["app1"]["GlobalIPv6Address"] = "x"
        self.assertTrue(SNAP.take("gw", docker=FakeDocker([GWBOX, app]))["containers"][0]["ipv6"])

    def test_network_on_which_the_host_has_an_address(self):
        """Without the isolated mode a container on an internal network reaches services of the host past the gateway."""
        for net, want in (("app1", False), ("six", True)):
            s = SNAP.take("gw", docker=FakeDocker([GWBOX, dbox("a", "app", net, **{net: T.SRC})]))
            self.assertIs(s["containers"][0]["networks"][0]["host_address"], want)

    def test_no_snapshot_when_something_changed_or_failed(self):
        app = dbox("a", "app", "app1", app1=T.SRC)
        stopped = dbox("9", "gw", "app1", app1=T.ip(10, 9, 1, 1))
        for name, d in (("started", FakeDocker([GWBOX], second=[GWBOX, app])),
                        ("moved", FakeDocker([app, GWBOX], second=[dbox("a", "app", "app1", app1=T.SRC2), GWBOX])),
                        ("network gone", FakeDocker([GWBOX, dbox("a", "app", "gone", gone=T.SRC)]))):
            with self.subTest(name), self.assertRaises(SNAP.SnapshotError):
                SNAP.take("gw", docker=d)
        off = FakeDocker([app])                          # inspect finds a stopped gateway, ``docker ps`` does not list it
        real = off.__call__
        with self.assertRaises(SNAP.SnapshotError):
            SNAP.take("gw", docker=lambda a: json.dumps([stopped]) if a == ["inspect", "gw"] else real(a))

    def test_what_changed_is_left_out_for_a_program_that_asks_again(self):
        """D-319: a container that came or went at each look kept the amounts from being held at all."""
        app, new = dbox("a", "app", "app1", app1=T.SRC), dbox("b", "new", "app1", app1=T.SRC2)
        for second, want in (([GWBOX, app, new], ["a" * 12]), ([GWBOX], []), ([dbox("a", "app", "app1", app1=T.SRC2), GWBOX], []), ([GWBOX, app], ["a" * 12])):
            s = SNAP.take("gw", docker=FakeDocker([GWBOX, app], second=second), settled=True)
            self.assertEqual([c["container_id"] for c in s["containers"]], want)
        with self.assertRaises(SNAP.SnapshotError):
            SNAP.take("gw", docker=FakeDocker([GWBOX, app], second=[app]), settled=True)

    def test_a_container_that_ended_between_the_two_commands(self):
        """D-320: one that was listed and gone when it was inspected made the whole look fail."""
        real = FakeDocker([GWBOX, dbox("a", "app", "app1", app1=T.SRC)])

        def docker(args, gone="e" * 64):
            if args[0] == "ps":
                return real(args) + "\n" + gone
            if gone in args:
                e = SNAP.Gone("docker inspect: exit 1")
                e.answer = real([x for x in args if x != gone])
                raise e
            return real(args)
        for settled in (False, True):
            self.assertEqual([c["container_id"] for c in SNAP.take("gw", docker=docker, settled=settled)["containers"]], ["a" * 12])

    def test_which_errors_mean_that_it_ended(self):
        for args, err, gone in ((["inspect", "x"], b"Error: No such object: x\n", True), (["inspect", "x"], b"error: no such object: x\nerror: no such object: y\n", True),
                                (["inspect", "x"], b"error: no such object: x\ncannot connect\n", False), (["inspect", "x"], b"", False), (["ps"], b"no such file", False)):
            with self.subTest(err), mock.patch.object(SNAP.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"[7]", err)):
                with self.assertRaises(SNAP.SnapshotError) as c:
                    SNAP._docker(args)
                self.assertEqual((type(c.exception) is SNAP.Gone, c.exception.answer), (gone, "[7]"))

    def test_only_the_rules(self):
        d = FakeDocker([GWBOX], ruleset="x")
        self.assertEqual((SNAP.ruleset("gw", docker=d), d.calls), ("x", [["exec", "gw", "nft", "-j", "list", "ruleset"]]))

    def test_docker_errors(self):
        for kw in ({"side_effect": FileNotFoundError}, {"side_effect": subprocess.TimeoutExpired("docker", 1)},
                   {"return_value": subprocess.CompletedProcess([], 1, b"", b"")}):
            with mock.patch.object(SNAP.subprocess, "run", **kw), self.assertRaises(SNAP.SnapshotError):
                SNAP.take("gw")
        with mock.patch.object(SNAP.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"partial", b"")), \
                self.assertRaisesRegex(SNAP.SnapshotError, "exit 1"):
            SNAP._docker(["ps"])


class NoRoom(unittest.TestCase):
    """D-321: the files for ssh-keygen lay in the temp directory. Full, no signature could be checked, so no revocation counted."""
    def known(self):
        text, space, key, good = S._KNOWN
        return S.signer(text, good, {"known": key}, space)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "files in memory are of Linux")
    def test_no_disk_is_needed(self):
        full = mock.Mock(side_effect=OSError(28, "No space left on device"))
        before = set(os.listdir("/proc/self/fd"))
        with mock.patch.object(tempfile, "mkdtemp", full), mock.patch.object(tempfile, "mkstemp", full):
            self.assertEqual(self.known(), "known")
            text, space, key, _ = S._KNOWN
            self.assertIsNone(S.signer(text + "x", S._KNOWN[3], {"known": key}, space))
        full.assert_not_called()
        self.assertEqual(len(os.listdir("/proc/self/fd")), len(before))

    def test_no_room_is_not_a_bad_signature(self):
        full = mock.Mock(side_effect=OSError(28, "No space left on device"))
        with mock.patch.object(os, "memfd_create", full, create=True), mock.patch.object(S, "_memory", self.memory), self.assertRaises(S.CheckNotRun):
            self.known()

    @staticmethod
    @contextlib.contextmanager
    def memory(*texts):
        os.memfd_create("x")
        yield [], ()

    def test_no_room_for_a_moment(self):
        """The known good signature is checked a moment later, and then there is room again: still not "nobody signed this"."""
        files, times = S._memory or S._disk, []

        def once(*texts):
            times.append(1)
            if len(times) == 1:
                raise OSError(28, "No space left on device")
            return files(*texts)
        with mock.patch.object(S, "_memory", once), self.assertRaises(S.CheckNotRun):
            self.known()

    def test_a_system_without_files_in_memory(self):
        with mock.patch.object(S, "_memory", None):
            self.assertEqual(self.known(), "known")
            with mock.patch.object(tempfile, "mkdtemp", side_effect=OSError(28, "No space left on device")), self.assertRaises(S.CheckNotRun):
                self.known()

    def test_a_revocation_that_was_not_stored_says_so(self):
        """D-322: on a full disk it ended with a traceback and exit code 1, and 1 means "stored, without effect"."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for name in ("x", "x.sig", "r", "r.sig", "k"):
            (d / name).write_text("a b", encoding="utf-8")
        L.Ledger(d / "led").close()                                         # D-324: this command does not begin one

        def cli(cmd="add-revoke", *more):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                return C.main([cmd, "--ledger", str(d / "led"), *(("--roster", str(d / "r"), "--root-key", str(d / "k")) if cmd == "add-revoke" else ()), str(d / "x"), *more]), err.getvalue()
        full, disk = sqlite3.OperationalError("disk I/O error"), OSError(28, "No space left on device")
        for where, bad, code in ((L, full, 2), (L, disk, 2), (LOG, full, 2), (LOG, disk, 2), (LOG, L.LedgerError("cannot start transaction"), 2), (LOG, LOG.Changed("rows"), 5)):
            with self.subTest(where=where.__name__, bad=bad), mock.patch.object(where, "Ledger" if where is L else "revoke", side_effect=bad):
                got, err = cli()
                self.assertEqual((got, err.count("NOT revoked"), "run it again" in err), (code, 1, True), err)
        with mock.patch.object(LOG, "revoke", side_effect=L.LedgerError("nobody signed this. NOT revoked")):
            self.assertEqual(cli()[1].count("NOT revoked"), 1)              # said once
        (d / "x.sig").rename(d / "y.sig")
        self.assertEqual((cli()[0], "NOT revoked" in cli()[1]), (2, True))
        (d / "y.sig").rename(d / "x.sig")
        with mock.patch.object(L, "Ledger", side_effect=full):              # the other commands: no traceback, and nothing about a revocation
            got, err = cli("add-grant")
        self.assertEqual((got, "disk I/O error" in err, "revoked" in err), (2, True, False))
        with mock.patch.object(LOG, "revoke", return_value=("0" * 64, True)), mock.patch.object(C, "print", side_effect=[disk, None], create=True) as said:
            self.assertEqual(cli()[0], 2)                                   # stored, and only the answer could not be written
        self.assertNotIn("NOT revoked", str(said.call_args_list))

    def test_a_check_that_did_not_run_has_its_own_name(self):
        with mock.patch.object(S, "load_roster", side_effect=S.CheckNotRun("x")), self.assertRaises(LOG.Unchecked):
            LOG._compute(None, {"roster": None, "root_key": None}, None)
        self.assertTrue(issubclass(LOG.Unchecked, L.LedgerError))

if __name__ == "__main__":
    unittest.main()
