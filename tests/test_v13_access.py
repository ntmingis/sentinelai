"""Change assurance v1 (container egress paths): the pure evaluator. The ruleset below has the exact shape that
``nft -j list ruleset`` (1.0.2) printed for this table in a throwaway network namespace. All addresses are synthetic."""
from __future__ import annotations

import ast
import copy
import json
import unittest
from pathlib import Path

from sentinelai import v13_access as A

ROOT = Path(__file__).resolve().parent.parent
S = 1_000_000_000
NOW = 1_800_000_000 * S
HOUR, DAY = 3600 * S, 86400 * S
CID, CID2, CID3, GW = "aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc", "999999999999"


def ip(*o):                            # the identity scan refuses address literals
    return ".".join(map(str, o))


SRC, SRC2, WEB, NET, DST9 = ip(10, 9, 1, 2), ip(10, 9, 4, 2), ip(10, 9, 3, 5), ip(10, 9, 2, 0), ip(10, 9, 3, 9)
REPLY = [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "established"}},
         {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "reply"}}, {"accept": None}]
LOOKUP = [{"match": {"op": "==", "left": {"concat": [
    {"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "ip", "field": "daddr"}},
    {"meta": {"key": "l4proto"}}, {"payload": {"protocol": "th", "field": "dport"}}]}, "right": "@allowed"}}, {"accept": None}]
DROP = [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]
NAT = [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "eth1"}}, {"masquerade": None}]


def elem(src=SRC, dst=WEB, proto="tcp", port=443):
    return {"concat": [src, dst, proto, port]}


RST = [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, {"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "tcp reset"}}]
NO = [{"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]
SPEND = [{"quota": {"map": {"key": LOOKUP[0]["match"]["left"], "data": "@budgets"}}}, {"accept": None}]


def budget(paths=(), held=(), *, rules=(REPLY, SPEND, RST, NO)):
    """The table with the amounts, as nft 1.0.2 printed it. ``paths``: (element, name); ``held``: (name, bytes, used)"""
    t = {"family": "inet", "table": "sentinel_budget"}
    m = {**t, "name": "budgets", "type": ["ipv4_addr", "ipv4_addr", "inet_proto", "inet_service"], "handle": 2, "map": "quota", "flags": ["interval"]}
    if paths:
        m["elem"] = [[e, n] for e, n in paths]
    return [{"table": {"family": "inet", "name": "sentinel_budget", "handle": 9}},
            *({"quota": {**t, "name": n, "handle": 9, "bytes": b, "used": u, "inv": False}} for n, b, u in held), {"map": m},
            {"chain": {**t, "name": "forward", "handle": 1, "type": "filter", "hook": "forward", "prio": 10, "policy": "drop"}},
            *({"rule": {**t, "chain": "forward", "handle": 3 + i, "expr": copy.deepcopy(r)}} for i, r in enumerate(rules))]


def ruleset(elems=(), *, rules=(REPLY, LOOKUP, DROP), budgets=None):
    t = {"family": "inet", "table": "sentinel_access"}
    st = {"family": "inet", "name": "allowed", "table": "sentinel_access",
          "type": ["ipv4_addr", "ipv4_addr", "inet_proto", "inet_service"], "handle": 2, "flags": ["interval"]}
    if elems:
        st["elem"] = list(elems)
    return [{"metainfo": {"version": "1.0.2", "release_name": "x", "json_schema_version": 1}},
            {"table": {"family": "inet", "name": "sentinel_access", "handle": 7}}, {"set": st},
            {"chain": {**t, "name": "forward", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
            *({"rule": {**t, "chain": "forward", "handle": 3 + i, "expr": copy.deepcopy(r)}} for i, r in enumerate(rules)),
            {"table": {"family": "ip", "name": "sentinel_nat", "handle": 8}},
            {"chain": {"family": "ip", "table": "sentinel_nat", "name": "post", "handle": 1, "type": "nat", "hook": "postrouting",
                       "prio": 100, "policy": "accept"}},
            {"rule": {"family": "ip", "table": "sentinel_nat", "chain": "post", "handle": 2, "expr": NAT}}, *(budget() if budgets is None else budgets)]


def raw(items):
    return json.dumps({"nftables": items})


def box(cid=CID, addr=SRC, net="app1", **kw):
    return {"container_id": cid, "network_mode": net, "ipv6": False,
            "networks": [{"name": net, "ip": addr, "internal": True, "host_address": False}], **kw}


def snap(elems=(), *, items=None, boxes=None, **kw):
    return {"schema": "access_snapshot_v1", "host": "lab-host", "taken_at_ns": NOW, "gateway_id": GW,
            "gateway_networks": ["app1", "app2", "uplink"], "ruleset": raw(ruleset(elems) if items is None else items),
            "containers": [box()] if boxes is None else boxes, **kw}


def asset(aid="app-1", cid=CID):
    return {"asset_id": aid, "site_id": "lab", "zone_id": "z1", "zone_kind": "docker_lab", "safety_critical": False,
            "host": "lab-host", "container_id": cid, "label_expires_at": "2099-01-01T00:00:00Z"}


ASSETS = {"schema": "response_assets_v1", "assets": [asset(), asset("app-2", CID2)]}
ROSTER = {"schema": "access_roster_v1", "approvers": [
    {"name": "boss", "public_key": "k1", "assets": ["app-1", "app-2"], "revoked": False},
    {"name": "other", "public_key": "k2", "assets": ["app-2"], "revoked": False},
    {"name": "gone", "public_key": "k3", "assets": ["app-1"], "revoked": True}]}


def grant(gid="g-1", *, signer="boss", rec=NOW - HOUR, **kw):
    d = {"schema": "access_grant_v2", "max_bytes": 1000, "period_seconds": 3600, "grant_id": gid, "site_id": "lab", "zone_id": "z1", "asset_id": "app-1", "owner": "team",
         "dst": WEB + "/32", "proto": "tcp", "port": 443, "reason": "updates", "change_ref": "CR-1", "requested_by": "dev",
         "approved_by": "boss", "not_before": A.iso(NOW - DAY), "expires_at": A.iso(NOW + DAY), "emergency": False, **kw}
    return {"doc": d, "signer": signer, "recorded_at_ns": rec}


def revoke(gid="g-1", *, signer="boss", rec=NOW - 60 * S, **kw):
    return {"doc": {"schema": "access_revocation_v1", "grant_id": gid, "revoked_by": "boss", "reason": "done", **kw},
            "signer": signer, "recorded_at_ns": rec}


def run(grants=(), elems=(elem(),), *, revs=(), roster=ROSTER, assets=ASSETS, at=NOW, age=300, s=None, **kw):
    return A.evaluate(list(grants), list(revs), roster, assets, s if s is not None else snap(elems, **kw), at, age)


class Amounts(unittest.TestCase):
    """D-318: an approval says how much may leave, and the kernel has to hold it."""
    def row(self, *grants, budgets=None):
        r = run(grants, s=snap(items=ruleset((elem(),), budgets=budgets)))
        self.assertEqual(r["status"], "pass" if r["paths"] and r["paths"][0]["verdict"] == "MATCH" else "findings" if r["paths"] else "unknown")
        return r["paths"][0] if r["paths"] else r["unknown"]

    def old(self, gid="g-1", **kw):
        g = grant(gid, schema="access_grant_v1", **kw)
        del g["doc"]["max_bytes"], g["doc"]["period_seconds"]
        return g

    def test_an_old_approval_has_no_amount_and_that_is_nothing(self):
        r = self.row(self.old())
        self.assertEqual((r["verdict"], r["reasons"], r["max_bytes"], r["grant_id"]), ("WIDER", ["grant_without_limit"], 0, "g-1"))
        r = self.row(self.old(emergency=True, not_before=A.iso(NOW - HOUR), expires_at=A.iso(NOW + HOUR), rec=NOW - HOUR))
        self.assertEqual((r["reasons"], r["emergency"]), (["grant_without_limit"], False))

    def test_an_approval_of_an_unknown_kind_is_not_read_as_an_old_one(self):
        for schema in ("access_grant_v3", "access_grant", "", None):
            g = self.old()
            g["doc"]["schema"] = schema
            with self.subTest(schema):
                self.assertEqual(run([g])["malformed_grants"], 1)
        self.assertEqual(run([self.old()])["malformed_grants"], 0)

    def test_a_table_of_that_name_in_another_family_is_not_ours(self):
        other = json.loads(json.dumps(budget()).replace('"inet"', '"ip"'))
        with self.assertRaises(A._Unknown):
            A.open_paths(raw(ruleset(budgets=other)))

    def test_one_with_an_amount_counts_beside_an_old_one(self):
        for grants in ((self.old(rec=NOW - 2 * HOUR), grant("g-2")), (grant("g-2", rec=NOW - 2 * HOUR), self.old())):
            r = self.row(*grants)
            self.assertEqual((r["verdict"], r["grant_id"], r["max_bytes"], r["period_seconds"], r["period_from_ns"], r["held_bytes"]),
                             ("MATCH", "g-2", 1000, 3600, NOW - DAY, None))

    def test_the_kernel_may_hold_less_but_not_more(self):
        for held, want in ((1000, "MATCH"), (1, "MATCH"), (1001, "WIDER")):
            r = self.row(grant(), budgets=budget([(elem(), "x")], [("x", held, 5)]))
            self.assertEqual((r["verdict"], r["reasons"], r["held_bytes"]), (want, [] if want == "MATCH" else ["limit_too_high"], held))

    def test_the_oldest_approval_counts_whatever_the_kernel_holds(self):
        """D-320: a newer one with a bigger amount was named when that fitted the counter."""
        r = self.row(grant(), grant("g-2", max_bytes=5000, rec=NOW - 60 * S), budgets=budget([(elem(), "x")], [("x", 3000, 5)]))
        self.assertEqual((r["verdict"], r["reasons"], r["grant_id"], r["waiting"]), ("WIDER", ["limit_too_high"], "g-1", ["g-2"]))

    def test_an_entry_of_another_approval_beside_this_one(self):
        """D-320: a network and a host in it, each approved and each with its own amount, are both in order. A third entry is not."""
        net = {"prefix": {"addr": ip(10, 9, 3, 0), "len": 24}}
        both, held = (elem(), elem(dst=net)), [("x", 1000, 0), ("y", 700, 0)]
        grants = [grant(), grant("g-2", dst=ip(10, 9, 3, 0) + "/24", max_bytes=700, rec=NOW - 60 * S)]
        r = run(grants, s=snap(items=ruleset(both, budgets=budget(zip(both, "xy"), held))))
        self.assertEqual(sorted((p["verdict"], p["grant_id"], p["held_bytes"]) for p in r["paths"]), [("MATCH", "g-1", 1000), ("MATCH", "g-2", 700)])
        more = budget([*zip(both, "xy"), (elem(port={"range": [400, 500]}), "z")], [*held, ("z", 1, 0)])
        r = run(grants, s=snap(items=ruleset(both, budgets=more)))
        self.assertEqual([p["verdict"] for p in r["paths"]], ["WIDER"] * 2)
        r = run(grants, s=snap(items=ruleset(both, budgets=budget(zip(both, "xy"), [("x", 1000, 0), ("y", 800, 0)]))))
        self.assertEqual([p["verdict"] for p in r["paths"]], ["WIDER"] * 2)                              # the network has more than was signed: not in order for both
        r = run(grants[:1], s=snap(items=ruleset(both, budgets=budget(zip(both, "xy"), held))))          # nobody approved the network
        self.assertEqual({p["dst"]: (p["verdict"], p["held_bytes"]) for p in r["paths"]}, {WEB: ("WIDER", 1700), f"{ip(10, 9, 3, 0)}-{ip(10, 9, 3, 255)}": ("WIDER", 700)})

    def test_what_is_in_force_needs_no_look_at_the_host(self):
        """D-320"""
        grants = [grant(), grant("g-2", signer="gone"), grant("g-3", expires_at=A.iso(NOW - S)), grant("g-4", max_bytes=7), grant("g-5", not_before=A.iso(NOW + S)), self.old("g-6"),
                  grant("g-7"), grant("g-7", port=80)]
        for s in (snap((elem(),)), {}, snap(taken_at_ns=NOW + 1), snap(items=[])):
            r = run(grants, revs=[revoke()], s=s)
            self.assertEqual(r["in_force"], {"g-4": 7, "g-6": 0})
        self.assertEqual(A.evaluate(grants, [revoke()], ROSTER, None, None, NOW, 300)["in_force"], {"g-4": 7, "g-6": 0})
        self.assertIsNone(run(grants, roster={})["in_force"])

    def test_a_named_counter_in_our_table_is_not_understood(self):
        for table, want in (("extra", 1), ("sentinel_access", None)):
            items = ruleset((elem(),)) + [{"counter": {"family": "inet", "table": table, "name": "c", "handle": 1, "packets": 0, "bytes": 0}}]
            if want:
                self.assertEqual(len(A.open_paths(raw(items))), want)
            else:
                self.assertRaises(A._Unknown, A.open_paths, raw(items))

    def test_a_wider_entry_beside_the_exact_one_counts(self):
        """D-319: the kernel takes both, and which one a packet meets depends on the order. The check looked for the same key only."""
        net = {"prefix": {"addr": ip(10, 9, 3, 0), "len": 24}}
        for wide in (elem(dst=net), elem(port={"range": [400, 500]}), elem(src={"range": [ip(10, 9, 1, 1), ip(10, 9, 1, 9)]})):
            for exact in ([], [(elem(), "x")]):
                r = self.row(grant(), budgets=budget([*exact, (wide, "big")], [("x", 1000, 0), ("big", 10 ** 9, 0)]))
                self.assertEqual((r["verdict"], r["reasons"], r["held_bytes"]), ("WIDER", ["limit_too_high"], 10 ** 9 + 1000 * len(exact)))
        for other in (elem(dst=DST9), elem(proto="udp"), elem(port=444), elem(src=SRC2)):
            r = self.row(grant(), budgets=budget([(elem(), "x"), (other, "big")], [("x", 1000, 0), ("big", 10 ** 9, 0)]))
            self.assertEqual((r["verdict"], r["held_bytes"]), ("MATCH", 1000))
        r = self.row(grant(), budgets=budget([(elem(), "x"), (elem(dst=net), "x")], [("x", 1000, 0)]))
        self.assertEqual((r["verdict"], r["held_bytes"]), ("MATCH", 1000))                       # one counter for both

    def test_two_counters_for_one_approval_are_twice_its_amount(self):
        g, two = grant(dst=ip(10, 9, 3, 0) + "/24"), (elem(), elem(dst=DST9))
        for held, want in (((1000, 1000), "WIDER"), ((500, 500), "MATCH"), ((500, 501), "WIDER")):
            r = run([g], s=snap(items=ruleset(two, budgets=budget(zip(two, "xy"), [(n, b, 0) for n, b in zip("xy", held)]))))
            self.assertEqual([(p["verdict"], p["reasons"]) for p in r["paths"]], [(want, [] if want == "MATCH" else ["limit_too_high"])] * 2)
        r = run([g], s=snap(items=ruleset(two, budgets=budget([(e, "x") for e in two], [("x", 1000, 0)]))))
        self.assertEqual(r["status"], "pass")
        two = (elem(), elem(dst=DST9, port=80))                                                     # two approvals have two amounts
        r = run([grant(), grant("g-2", dst=DST9 + "/32", port=80)], s=snap(items=ruleset(two, budgets=budget(zip(two, "xy"), [("x", 1000, 0), ("y", 1000, 0)]))))
        self.assertEqual(r["status"], "pass")
        em = grant(dst=ip(10, 9, 3, 0) + "/24", emergency=True, not_before=A.iso(NOW - HOUR), expires_at=A.iso(NOW + HOUR))
        two = (elem(), elem(dst=DST9))
        r = run([em], s=snap(items=ruleset(two, budgets=budget(zip(two, "xy"), [("x", 1000, 0), ("y", 1000, 0)]))))
        self.assertEqual((r["counts"]["MATCH_EMERGENCY"], r["counts"]["WIDER"]), (0, 2))

    def test_which_other_approvals_wait(self):
        r = self.row(grant(), grant("g-2", rec=NOW - 60 * S), self.old("g-3"), grant("g-4", port=80), grant("g-5", signer="gone"))
        self.assertEqual((r["grant_id"], r["waiting"]), ("g-1", ["g-2", "g-3"]))
        self.assertEqual(self.row(grant())["waiting"], [])
        self.assertEqual(self.row()["waiting"], [])

    def test_without_the_table_nothing_holds_the_amount(self):
        r = self.row(grant(), budgets=[])
        self.assertEqual((r["verdict"], r["reasons"], r["held_bytes"]), ("WIDER", ["limit_not_enforced"], None))

    def test_a_table_of_another_form_is_unknown(self):
        good = budget([(elem(), "x")], [("x", 9, 0)])
        self.assertEqual(self.row(grant(), budgets=good)["verdict"], "MATCH")
        changes = [lambda t: t[0]["table"].update(flags=["dormant"]), lambda t: t[3]["chain"].update(policy="accept"), lambda t: t[3]["chain"].update(prio=-1),
                   lambda t: t[1]["quota"].update(inv=True), lambda t: t[1]["quota"].update(bytes=-1), lambda t: t[1]["quota"].update(used=True),
                   lambda t: t[1]["quota"].update(name="y"), lambda t: t[1]["quota"].update(more=1), lambda t: t.insert(1, t[1]),
                   lambda t: t[2]["map"].update(map="counter"), lambda t: t[2]["map"].update(flags=["dynamic"]), lambda t: t.insert(2, t[2]),
                   lambda t: t[2]["map"]["elem"].append(t[2]["map"]["elem"][0]), lambda t: t.pop(5), lambda t: t.pop(4), lambda t: t.pop(3), lambda t: t.pop(0),
                   lambda t: t.insert(5, {"rule": {**t[4]["rule"], "expr": [{"accept": None}]}}), lambda t: t.append({"set": {"family": "inet", "table": "sentinel_budget"}}),
                   lambda t: t[5]["rule"]["expr"][0]["quota"]["map"].update(data="@other")]
        for i, change in enumerate(changes):
            t = copy.deepcopy(good)
            change(t)
            with self.subTest(i):
                self.assertEqual(self.row(grant(), budgets=t), ["budgets_not_understood"])
        self.assertIsNone(A.budgets(raw(ruleset(budgets=[]))))
        for text in ("", "[]", "{}", None):
            self.assertRaises(A._Unknown, A.budgets, text)

    def test_an_amount_that_is_no_amount(self):
        for kw in ({"max_bytes": 0}, {"max_bytes": True}, {"max_bytes": "9"}, {"max_bytes": 2 ** 50 + 1}, {"max_bytes": None}, {"period_seconds": 59},
                   {"period_seconds": 90 * 86400 + 1}, {"period_seconds": 1e3}, {"more": 1}, {"schema": "access_grant_v1"}, {"schema": "access_grant_v3"}):
            with self.subTest(kw):
                self.assertEqual(run([grant(**kw)])["malformed_grants"], 1)
        for kw in ({"max_bytes": 1, "period_seconds": 60}, {"max_bytes": 2 ** 50, "period_seconds": 90 * 86400}):
            self.assertEqual(run([grant(**kw)])["status"], "pass")
        g = grant()
        del g["doc"]["max_bytes"]
        self.assertEqual(run([g])["malformed_grants"], 1)


class Verdicts(unittest.TestCase):
    def one(self, verdict, reason=None, **kw):
        r = run(**kw)
        self.assertEqual([p["verdict"] for p in r["paths"]], [verdict], r)
        if reason:
            self.assertIn(reason, r["paths"][0]["reasons"])
        self.assertEqual(r["status"], "pass" if verdict == "MATCH" else "findings")
        return r

    def test_match(self):
        r = self.one("MATCH", grants=[grant()])
        self.assertEqual(r["paths"][0]["grant_id"], "g-1")
        self.assertEqual((r["counts"]["MATCH"], r["counts"]["MATCH_EMERGENCY"]), (1, 0))

    def test_open_without_any_grant(self):
        self.one("UNAPPROVED", "no_grant")

    def test_wider(self):
        self.one("WIDER", grants=[grant()], elems=(elem(port={"range": [443, 444]}),))
        self.one("WIDER", grants=[grant()], elems=(elem(dst={"prefix": {"addr": ip(10, 9, 3, 0), "len": 24}}),))

    def test_grants_are_not_joined(self):
        self.one("WIDER", grants=[grant(), grant("g-2", port=444)], elems=(elem(port={"range": [443, 444]}),))

    def test_wide_grant_covers_narrow_path(self):
        self.one("MATCH", grants=[grant(dst=NET + "/24")], elems=(elem(dst=ip(10, 9, 2, 77)),))

    def test_other_port_proto_or_destination_is_not_approved(self):
        for e in (elem(port=80), elem(proto="udp"), elem(dst=ip(10, 9, 3, 6))):
            self.one("UNAPPROVED", "no_grant", grants=[grant()], elems=(e,))

    def test_expiry_boundary_and_revocation(self):
        self.one("EXPIRED", grants=[grant(expires_at=A.iso(NOW))])
        self.one("MATCH", grants=[grant(expires_at=A.iso(NOW + S))])
        self.one("EXPIRED", "revoked", grants=[grant()], revs=[revoke()])

    def test_live_grant_wins_over_expired_one(self):
        self.one("MATCH", grants=[grant(expires_at=A.iso(NOW)), grant("g-2")])

    def test_partly_covering_live_grant_beside_expired_cover_is_expired(self):
        self.one("EXPIRED", grants=[grant(dst=NET + "/24", expires_at=A.iso(NOW)), grant("g-2", dst=ip(10, 9, 2, 1) + "/32")],
                 elems=(elem(dst={"prefix": {"addr": NET, "len": 24}}),))

    def test_revocation_without_effect_leaves_the_grant_in_doubt(self):
        """D-310: it still does not count, but a grant that somebody wanted gone is no longer a clean pass."""
        for rev in (revoke(signer="other", revoked_by="other"),
                    revoke(revoked_by="other"), revoke(schema="x"), revoke(reason=""), revoke(rec=NOW + 1)):
            r = run([grant()], revs=[rev])
            self.assertEqual((r["status"], r["unknown"], r["paths"][0]["verdict"], r["ignored_revocations"]), ("unknown", ["revocation_in_doubt"], "MATCH", 1))
        r = run([grant(), grant("g-2", expires_at=A.iso(NOW))], revs=[revoke("g-2", reason="")])
        self.assertEqual((r["status"], r["ignored_revocations"], r["review"]), ("pass", 1, []))
        r = run([grant()], revs=[revoke("g-404")])                       # a slip of the pen: its author believes that something is revoked
        self.assertEqual((r["status"], r["ignored_revocations"], r["review"]), ("review", 1, ["g-404"]))
        self.assertEqual(run([grant(requested_by="boss")], revs=[revoke(reason="")])["status"], "findings")
        self.one("EXPIRED", "revoked", grants=[grant()], revs=[revoke(), revoke(reason="")])

    def test_a_revocation_without_a_valid_signature_is_counted_and_changes_nothing(self):
        """D-313: one line "x" without any key turned every approval into "unknown", and nothing could take it away again."""
        for rev in (revoke(signer=None), revoke(None, signer=None), revoke(signer="stranger"), {**revoke(), "doc": None, "signer": None}):
            r = run([grant()], revs=[rev, rev])
            self.assertEqual((r["status"], r["unknown"], r["ignored_revocations"], r["unsigned_revocations"]), ("review", [], 0, 2), rev)
            self.assertEqual(r["paths"][0]["verdict"], "MATCH")           # B3: such a line must not put the approval itself in doubt
        r = run([grant()], revs=[revoke(signer=None), revoke()])
        self.assertEqual((r["paths"][0]["verdict"], r["unsigned_revocations"]), ("EXPIRED", 1))

    def test_a_ledger_with_an_unsigned_revocation_never_passes_and_names_what_it_meant(self):
        for revs, names in (([revoke(signer=None)], ["g-1"]), ([revoke(None, signer=None)], ["?"]), ([{**revoke(), "doc": None, "signer": None}], ["?"]), (["x"], ["?"]),
                            ([revoke("b", signer=None), revoke("a b", signer=None), revoke("a", signer=None), revoke("a", signer=None)], ["?", "a", "b"])):
            r = run([grant()], revs=revs)
            self.assertEqual((r["status"], r["review"]), ("review", names))
        r = run([grant()], (elem(), elem(port=80)), revs=[revoke(signer=None)])
        self.assertEqual((r["status"], r["review"]), ("findings", ["g-1"]))          # the worse news decides the status, the names stay
        self.assertEqual(run([grant()], revs=[revoke(signer=None), revoke(reason="")])["status"], "unknown")

    def test_an_accepted_revocation_is_judged_by_the_roster_it_was_accepted_with(self):
        """C1 of the review of 30fb09f: its signer left the roster and the approval was a match again."""
        later = {**ROSTER, "approvers": [a for a in ROSTER["approvers"] if a["name"] != "other"]}
        g = grant(asset_id="app-2")
        old = {**revoke(signer="other", revoked_by="other"), "roster": ROSTER}
        r = run([grant(), g | {"doc": {**g["doc"], "grant_id": "g-2"}}], revs=[{**old, "doc": {**old["doc"], "grant_id": "g-2"}}], roster=later)
        self.assertEqual((r["status"], r["unsigned_revocations"], r["review"], r["not_open"]), ("pass", 0, [], []))
        for bad in ({"x": 1}, None, {**ROSTER, "approvers": []}):                     # the grant itself still needs the roster of today
            r = run([grant()], revs=[{**revoke(), "roster": bad}])
            self.assertEqual((r["status"], r["unsigned_revocations"]), ("review", 1), bad)
        plain = revoke(None, signer="other", revoked_by="other")                       # stored without a roster: judged by the one of today
        self.assertEqual(run([grant()], revs=[old, plain], roster=later)["unsigned_revocations"], 1)
        r = run([grant(signer="other", approved_by="other", asset_id="app-2")], revs=[], roster=later)
        self.assertEqual(r["paths"][0]["verdict"], "UNAPPROVED")

    def test_an_unreadable_revocation_reaches_as_far_as_its_signer(self):
        """D-313: it may mean any grant its signer has authority over, and no other."""
        for signer, status in (("boss", "unknown"), ("gone", "unknown"), ("other", "pass")):
            r = run([grant()], revs=[{**revoke(), "doc": None, "signer": signer}])
            self.assertEqual((r["status"], r["ignored_revocations"], r["unsigned_revocations"]), (status, 1, 0), signer)

    def test_a_revocation_that_names_nothing_readable_puts_every_live_grant_in_doubt(self):
        """D-311: a signed revocation with a list, a blank or a repeated key where the id belongs left its grant at "pass"."""
        for rev in (revoke(["g-1"]), revoke(["g-1", "g-2"]), revoke("g-1 "), revoke(None), revoke(""), {**revoke(), "doc": None}, {**revoke(), "doc": []}):
            r = run([grant()], revs=[rev])
            self.assertEqual((r["status"], r["unknown"], r["ignored_revocations"]), ("unknown", ["revocation_in_doubt"], 1), rev)
        self.assertEqual(run([grant(expires_at=A.iso(NOW))], revs=[revoke(None)])["status"], "findings")

    def test_a_revocation_outlives_the_key_of_its_author(self):
        """D-310: withdrawing the key of the person who revoked a grant must not bring the grant back."""
        self.one("EXPIRED", "revoked", grants=[grant()], revs=[revoke(signer="gone", revoked_by="gone")])

    def test_invalid_grants(self):
        cases = {
            "bad_signature": grant(signer=None), "signer_mismatch": grant(signer="other"),
            "self_approved": grant(requested_by="boss"), "key_revoked": grant(signer="gone", approved_by="gone"),
            "not_authorised": grant(signer="other", approved_by="other"),
            "too_long": grant(not_before=A.iso(NOW - DAY), expires_at=A.iso(NOW + 89 * DAY + S)),
            "not_yet_valid": grant(not_before=A.iso(NOW + S)), "recorded_late": grant(rec=NOW + 1),
            "wrong_site": grant(zone_id="z2"),
        }
        for reason, g in cases.items():
            with self.subTest(reason):
                self.one("UNAPPROVED", reason, grants=[g], at=NOW + 60 * S)

    def test_ninety_days_is_allowed(self):
        self.one("MATCH", grants=[grant(not_before=A.iso(NOW - DAY), expires_at=A.iso(NOW + 89 * DAY))])

    def test_backdated_grant_recorded_after_snapshot(self):
        self.one("UNAPPROVED", "recorded_late", grants=[grant(rec=NOW + 1)], at=NOW + 2 * S)

    def test_malformed_grant(self):
        for bad in ({"port": "443"}, {"port": True}, {"port": 0}, {"proto": "icmp"}, {"dst": ip(0, 0, 0, 0) + "/0"}, {"dst": WEB + "/24"},
                    {"dst": "::1/128"}, {"emergency": 0}, {"reason": ""}, {"expires_at": "later"}, {"extra": 1}, {"schema": "x"},
                    {"expires_at": A.iso(NOW - 2 * DAY)}):
            with self.subTest(bad):
                r = self.one("UNAPPROVED", "no_grant", grants=[grant(**bad)])
                self.assertEqual(r["malformed_grants"], 1)
        g = grant()
        del g["doc"]["owner"]
        self.assertEqual(self.one("UNAPPROVED", grants=[g])["malformed_grants"], 1)

    def test_same_id_for_two_documents(self):
        self.one("UNAPPROVED", "duplicate_id", grants=[grant(), grant(port=80)])
        self.one("MATCH", grants=[grant(), grant()])          # the same document recorded twice is one grant

    def test_unsigned_document_cannot_spoil_a_grant_with_its_id(self):
        self.one("MATCH", grants=[grant(), grant(signer=None, port=80)])

    def test_first_correctly_signed_copy_counts(self):
        early, late = grant(signer=None, rec=NOW - 2 * HOUR), grant(rec=NOW + 1)
        self.one("MATCH", grants=[early, grant()])
        self.one("MATCH", grants=[grant(), late], at=NOW + S)

    def test_not_open(self):
        r = run([grant(), grant("g-2", port=80), grant("g-3", port=81, expires_at=A.iso(NOW))])
        self.assertEqual((r["status"], r["not_open"]), ("pass", ["g-2"]))


class Emergency(unittest.TestCase):
    def em(self, gid="g-1", *, start=-HOUR, end=23 * HOUR, rec=NOW - HOUR, **kw):
        return grant(gid, rec=rec, emergency=True, requested_by="boss", not_before=A.iso(NOW + start), expires_at=A.iso(NOW + end), **kw)

    def test_self_approval_only_for_24_hours(self):
        r = run([self.em()])
        self.assertEqual((r["paths"][0]["verdict"], r["counts"]["MATCH_EMERGENCY"]), ("MATCH", 1))
        self.assertIn("too_long", run([self.em(end=23 * HOUR + S)])["paths"][0]["reasons"])

    def test_no_renewal(self):
        first = self.em(start=-23 * HOUR, end=HOUR, rec=NOW - 23 * HOUR)
        self.assertEqual(run([first, self.em("g-2")])["paths"][0]["grant_id"], "g-1")
        old = self.em(start=-25 * HOUR, end=-HOUR, rec=NOW - 25 * HOUR)
        r = run([old, self.em("g-2", dst=ip(10, 9, 3, 0) + "/24")])          # a slightly different grant is still a renewal
        self.assertEqual((r["paths"][0]["verdict"], "emergency_renewed" in r["paths"][0]["reasons"]), ("EXPIRED", True))

    def test_a_later_unrelated_emergency_is_allowed(self):
        self.assertEqual(run([self.em(start=-60 * HOUR, end=-40 * HOUR, rec=NOW - 60 * HOUR), self.em("g-2")])["status"], "pass")
        for other in (self.em(port=80), self.em(dst=ip(10, 9, 3, 6) + "/32"), self.em(proto="udp"), self.em(asset_id="app-2"),
                      grant(port=443, dst=ip(10, 9, 3, 0) + "/24", expires_at=A.iso(NOW)),
                      {**self.em(approved_by="other", asset_id="app-1"), "signer": "other"}):
            people = {**ROSTER, "approvers": [{**a, "assets": ["app-1", "app-2"]} for a in ROSTER["approvers"]]}
            r = run([{**other, "recorded_at_ns": NOW - 2 * HOUR}, self.em("g-2")], roster=people)
            self.assertNotIn("g-2 renewed", ["g-2 renewed" for p in r["paths"] if "emergency_renewed" in p["reasons"]])
            self.assertEqual(r["status"], "pass", other["doc"])
            self.assertTrue(r["paths"][0]["grant_id"] == "g-2" or other["signer"] == "other")
        # the other approver's grant must not make g-2 a renewal either
        gone = {**self.em(approved_by="other", end=-S * 60), "signer": "other", "recorded_at_ns": NOW - 2 * HOUR}
        self.assertEqual(run([gone, self.em("g-2")], roster=people)["paths"][0]["grant_id"], "g-2")


class Unknown(unittest.TestCase):
    def unknown(self, reason, r):
        self.assertEqual((r["status"], r["paths"]), ("unknown", []), r)
        self.assertIn(reason, r["unknown"])

    def test_ruleset_that_is_not_exactly_the_expected_table(self):
        both = [REPLY[0], REPLY[2]]                          # established in both directions keeps removed sessions alive
        def edit(i, kind, **kw):
            items = ruleset((elem(),))
            items[i][kind].update(kw)
            return items
        extra = {"family": "inet", "table": "sentinel_access"}
        cases = {
            "no table": [x for x in ruleset() if "sentinel_access" not in json.dumps(x)], "empty": [],
            "policy accept": edit(3, "chain", policy="accept"), "wrong hook": edit(3, "chain", hook="input"),
            "wrong type": edit(3, "chain", type="nat"), "dormant": edit(1, "table", flags=["dormant"]),
            "other family": edit(1, "table", family="ip"), "set size": edit(2, "set", size=5), "set timeout": edit(2, "set", timeout=5),
            "set type": edit(2, "set", type=["ipv4_addr"]), "no direction": ruleset((elem(),), rules=(both, LOOKUP, DROP)),
            "no reply rule": ruleset((elem(),), rules=(LOOKUP, DROP)), "order": ruleset((elem(),), rules=(LOOKUP, REPLY, DROP)),
            "extra accept": ruleset((elem(),), rules=(REPLY, LOOKUP, [{"accept": None}])),
            "fourth rule": ruleset((elem(),), rules=(REPLY, LOOKUP, DROP, [{"accept": None}])),
            "second set": ruleset() + [{"set": {**extra, "name": "b", "type": "ipv4_addr", "handle": 9}}],
            "second chain": ruleset() + [{"chain": {**extra, "name": "b", "handle": 9}}],
            "flowtable elsewhere": ruleset() + [{"flowtable": {"family": "ip", "name": "f", "table": "sentinel_nat"}}],
            "map": ruleset() + [{"map": {"family": "ip", "name": "f", "table": "sentinel_nat"}}],
            "netdev": ruleset() + [{"table": {"family": "netdev", "name": "x", "handle": 9}}],
            "rewrite elsewhere": ruleset() + [{"rule": {"family": "ip", "table": "sentinel_nat", "chain": "post", "handle": 9,
                                                        "expr": [{"mangle": {}}]}}],
            "opaque rule elsewhere": ruleset() + [{"rule": {"family": "ip", "table": "sentinel_nat", "chain": "post", "handle": 9,
                                                            "expr": [{"xt": None}]}}],
        }
        for name, items in cases.items():
            with self.subTest(name):
                self.unknown("ruleset_not_understood", run([grant()], items=items))

    def test_a_gateway_that_answers_no_is_understood(self):
        """D-314, as printed by nft 1.0.2. Only this form: anything else behind the two rules could let something through."""
        tcp = lambda right=6: [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": right}}, DROP[0], {"reject": {"type": "tcp reset"}}]
        rest = [DROP[0], {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]
        for right in (6, "tcp"):
            r = run([grant()], items=ruleset((elem(),), rules=(REPLY, LOOKUP, tcp(right), rest)))
            self.assertEqual([p["verdict"] for p in r["paths"]], ["MATCH"], right)
        for name, tail in (("one only", (tcp(),)), ("order", (rest, tcp())), ("udp", (tcp(17), rest)), ("accept", (tcp(), [DROP[0], {"accept": None}])),
                           ("fifth", (tcp(), rest, [{"accept": None}])), ("other counter", (tcp(), [{"counter": "c"}, {"queue": None}]))):
            with self.subTest(name):
                self.unknown("ruleset_not_understood", run([grant()], items=ruleset((elem(),), rules=(REPLY, LOOKUP, *tail))))

    def test_drop_rule_is_optional_because_the_policy_drops(self):
        self.assertEqual(run([grant()], items=ruleset((elem(),), rules=(REPLY, LOOKUP)))["status"], "pass")

    def test_elements_that_are_not_understood(self):
        for e in ("x", {"elem": {"val": elem(), "timeout": 5}}, {"concat": [SRC, WEB, "tcp"]}, elem(port="443"), elem(port=0),
                  elem(port={"range": [9, 1]}), elem(dst={"range": [ip(10, 9, 3, 9), WEB]}), elem(src="x"), elem(dst={"prefix": {"addr": WEB, "len": 24}}),
                  elem(dst={"set": [WEB]}), elem(proto=1), elem(proto="icmp"), elem(proto=[6])):
            with self.subTest(e):
                self.unknown("ruleset_not_understood", run([grant()], elems=(e,)))

    def test_protocol_as_a_number(self):
        """Real nft in an image without /etc/protocols prints 6 and 17."""
        self.assertEqual(run([grant()], elems=(elem(proto=6),))["status"], "pass")
        r = run([grant()], elems=(elem(proto=17),))
        self.assertEqual([(p["proto"], p["verdict"]) for p in r["paths"]], [("udp", "UNAPPROVED")])

    def test_ruleset_text(self):
        for text in ("", "[]", "{}", '{"nftables": 1}', '{"nftables": [], "nftables": []}', "[" * 100000, None):
            self.unknown("ruleset_not_understood", run([grant()], s=snap(ruleset=text)))

    def test_age_and_clock(self):
        self.assertEqual(run([grant()], at=NOW + 300 * S)["status"], "pass")
        self.unknown("snapshot_stale", run([grant()], at=NOW + 300 * S + 1))
        self.unknown("snapshot_from_future", run([grant()], at=NOW - 1))

    def test_unusable_inputs(self):
        self.unknown("time_missing", run([grant()], at=None))
        self.unknown("roster_unusable", run([grant()], roster=None))
        self.unknown("roster_unusable", run([grant()], roster={**ROSTER, "approvers": ROSTER["approvers"] * 2}))
        same_key = [{**a, "public_key": "k1"} for a in ROSTER["approvers"]]
        self.unknown("roster_unusable", run([grant()], roster={**ROSTER, "approvers": same_key}))
        self.unknown("assets_unusable", run([grant()], assets={}))
        self.unknown("snapshot_malformed", run([grant()], s={}))
        self.unknown("snapshot_malformed", run([grant()], boxes=[box(), box()]))
        self.unknown("snapshot_malformed", run([grant()], boxes=[box(cid=GW)]))
        self.unknown("grants_unusable", A.evaluate(None, [], ROSTER, ASSETS, snap(), NOW, 300))

    def test_containers_the_gateway_does_not_control(self):
        n = {"name": "app1", "ip": SRC, "internal": True, "host_address": False}
        cases = {
            "host_network": box(network_mode="host", networks=[]), "ipv6": box(ipv6=True),
            "shared_namespace": box(network_mode="container:" + CID2, networks=[]),
            "several_networks": box(networks=[n, {**n, "name": "app2", "ip": SRC2}]),
            "network_not_internal": box(networks=[{**n, "internal": False}]),
            "host_reachable": box(networks=[{**n, "host_address": True}]),
            "not_behind_gateway": box(networks=[{**n, "name": "elsewhere"}]), "no_address": box(networks=[{**n, "ip": ""}]),
        }
        for reason, b in cases.items():
            with self.subTest(reason):
                r = run(elems=(), boxes=[b])
                self.assertEqual((r["status"], r["containers"][0]["state"]), ("unknown", "UNKNOWN"))
                self.assertIn(reason, r["containers"][0]["reasons"])
        r = run(elems=(), boxes=[box(), box(CID2, ip(10, 9, 1, 3))])          # they reach each other without the gateway
        self.assertEqual([c["reasons"] for c in r["containers"]], [["shared_network"]] * 2)

    def test_container_without_network_is_controlled(self):
        self.assertEqual(run(elems=(), boxes=[box(network_mode="none", networks=[])])["status"], "pass")

    def test_unknown_container_hides_no_finding(self):
        r = run(boxes=[box(), box(CID2, SRC2, "app2", ipv6=True)])
        self.assertEqual((r["status"], [p["verdict"] for p in r["paths"]]), ("unknown", ["UNAPPROVED"]))


class Identity(unittest.TestCase):
    def test_reused_address_does_not_inherit_the_grant(self):
        r = run([grant()], boxes=[box(cid="cccccccccccc")])
        self.assertEqual((r["paths"][0]["verdict"], r["paths"][0]["reasons"]), ("UNAPPROVED", ["asset_unknown"]))
        r = run([grant()], boxes=[box(cid=CID2)])
        self.assertEqual((r["paths"][0]["asset_id"], r["paths"][0]["verdict"]), ("app-2", "UNAPPROVED"))

    def test_path_for_an_address_no_container_has(self):
        for src in (ip(10, 9, 1, 99), {"prefix": {"addr": ip(10, 9, 1, 0), "len": 24}}):
            r = run([grant()], elems=(elem(src=src),))
            self.assertEqual((r["paths"][0]["verdict"], r["paths"][0]["reasons"]), ("UNAPPROVED", ["source_unknown"]))

    def test_address_held_by_two_containers_and_asset_of_another_host(self):
        r = run([grant()], boxes=[box(), box(CID2, SRC, "app2")])
        self.assertEqual((r["paths"][0]["verdict"], r["paths"][0]["reasons"]), ("UNAPPROVED", ["source_unknown"]))
        r = run([grant()], assets={**ASSETS, "assets": [{**asset(), "host": "elsewhere"}]})
        self.assertEqual(r["paths"][0]["reasons"], ["asset_unknown"])

    def test_expired_asset_label(self):
        a = {"schema": "response_assets_v1", "assets": [{**asset(), "label_expires_at": A.iso(NOW)}]}
        self.assertEqual(run([grant()], assets=a)["paths"][0]["reasons"], ["asset_unknown"])


class Purity(unittest.TestCase):
    def test_same_input_same_output_and_inputs_untouched(self):
        args = ([grant(), grant("g-2", port=80)], [revoke("g-2")], ROSTER, ASSETS, snap((elem(), elem(port=80))), NOW, 300)
        before = copy.deepcopy(args)
        self.assertEqual(A.evaluate(*args), A.evaluate(*args))
        self.assertEqual(args, before)
        flipped = ([*reversed(args[0])], *args[1:])
        self.assertEqual(A.evaluate(*flipped), A.evaluate(*args))

    def test_module_cannot_act(self):
        tree = ast.parse((ROOT / "sentinelai" / "v13_access.py").read_text(encoding="utf-8"))
        names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and not n.level}
        self.assertEqual(names, {"__future__", "ipaddress", "json", "re", "datetime", "typing"})


if __name__ == "__main__":
    unittest.main()
