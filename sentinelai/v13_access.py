"""Change assurance v1: does every open egress path of a container have a valid approval? (spec CHANGE_ASSURANCE_V1.md)

``evaluate`` is a pure function: no I/O, no clock, no model. It reads what the kernel reports and never changes a rule.

* Reality is the text of ``nft -j list ruleset`` taken where the containers' traffic is forwarded. Only one form is understood:
  table ``inet sentinel_access`` with policy drop, replies accepted by ``ct direction reply``, and one set ``allowed`` of
  (source, destination, protocol, port). Anything else is UNKNOWN. The set is a ceiling: another table can only block more.
* A grant names an asset, never an address. The address is resolved through the snapshot and the asset registry, so a new
  container that gets an old address inherits nothing.
* ``signer`` is the roster name whose key verified the document (``v13_access_sign``), or ``None``.
* Grants are not joined: one grant must cover the whole path.
* A grant says how many bytes may leave in which period (``access_grant_v2``, D-318). An older one approves a destination but no amount, and that
  means NONE: its path is WIDER than approved. The amount is held by the kernel, in table ``inet sentinel_budget``; without that table nothing
  holds it, and every path is WIDER.

MATCH means approved, not safe. A path opened and closed between two snapshots is not seen.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .parse_falco import iso_to_ns
from .v13_response_gate import GateInputError, check_assets, no_duplicate_keys

EVALUATOR_VERSION = "access/10"
NS = 1_000_000_000
EMERGENCY_MAX_NS = 24 * 3600 * NS
GRANT_MAX_NS = 90 * 24 * 3600 * NS
VERDICTS = ("MATCH", "EXPIRED", "WIDER", "UNAPPROVED")
TABLE, SET = "sentinel_access", "allowed"
BUDGET, BUDGETS = "sentinel_budget", "budgets"
MAX_BYTES, MIN_PERIOD = 2 ** 50, 60

_GRANT_TEXT = ("site_id", "zone_id", "asset_id", "owner", "reason", "change_ref", "requested_by", "approved_by")
_GRANT_KEYS = {"schema", "grant_id", "dst", "proto", "port", "not_before", "expires_at", "emergency", *_GRANT_TEXT}
_LIMIT_KEYS = {"max_bytes", "period_seconds"}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CONTAINER = re.compile(r"[0-9a-f]{12}")
_REPLY = [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "established"}},
          {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "reply"}}, {"accept": None}]
_LOOKUP = [{"match": {"op": "==", "left": {"concat": [
    {"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "ip", "field": "daddr"}},
    {"meta": {"key": "l4proto"}}, {"payload": {"protocol": "th", "field": "dport"}}]}, "right": "@" + SET}}, {"accept": None}]
# what may stand behind the two rules: nothing, a counter, or an answer to the sender instead of silence (D-314)
_L4 = {"op": "==", "left": {"meta": {"key": "l4proto"}}}
_TAILS = ([], [[{"counter": None}, {"drop": None}]],
          *([[{"match": {**_L4, "right": tcp}}, {"counter": None}, {"reject": {"type": "tcp reset"}}],
             [{"counter": None}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]] for tcp in (6, "tcp")))
# what a rule of another table may do: accept, block or rewrite the source. A flowtable, a copy or a redirect could go round
# the forward hook, and an ``xt`` rule cannot be read, so those make the whole snapshot UNKNOWN.
_HARMLESS = frozenset({"match", "counter", "accept", "drop", "reject", "return", "jump", "goto", "masquerade", "snat", "log"})
# the one rule that writes to a set: the counters of the gateway (D-316). It cannot reach the approved set, which is in another table
WATCH_TABLE = "sentinel_watch"
WATCH_COUNT = [{"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "original"}}, {"match": {**_L4, "right": {"set": [6, 17]}}},
               {"set": {"op": "update", "elem": _LOOKUP[0]["match"]["left"], "set": "@flows"}}, {"return": None}]
# the table that holds the amounts (D-318): behind the approved set, so it can only let out less. A path without an entry gets nothing
_KEY = _LOOKUP[0]["match"]["left"]
_SPEND = [{"quota": {"map": {"key": _KEY, "data": "@" + BUDGETS}}}, {"accept": None}]


class _Unknown(Exception):
    """Reality or an input cannot be read; the reason is a closed code."""


def iso(ts_ns: int) -> str:
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ts_ns // 1000)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _need(ok: bool, reason: str) -> None:
    if not ok:
        raise _Unknown(reason)


def _int(v: Any, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _text(v: Any) -> bool:
    return isinstance(v, str) and 0 < len(v) <= 500


# ---- reality --------------------------------------------------------------------------------------------------------
def _addresses(v: Any) -> tuple:
    if isinstance(v, dict) and set(v) == {"prefix"} and isinstance(v["prefix"], dict) and set(v["prefix"]) == {"addr", "len"}:
        net = ipaddress.IPv4Network((v["prefix"]["addr"], v["prefix"]["len"]))
        return int(net[0]), int(net[-1])
    if isinstance(v, dict) and set(v) == {"range"}:
        lo, hi = v["range"]
        out = int(ipaddress.IPv4Address(lo)), int(ipaddress.IPv4Address(hi))
        _need(out[0] <= out[1], "ruleset_not_understood")
        return out
    _need(isinstance(v, str), "ruleset_not_understood")
    return (int(ipaddress.IPv4Address(v)),) * 2


def _ports(v: Any) -> tuple:
    lo, hi = v["range"] if isinstance(v, dict) and set(v) == {"range"} else (v, v)
    _need(_int(lo, 1, 65535) and _int(hi, lo, 65535), "ruleset_not_understood")
    return lo, hi


def _element(e: Any) -> tuple:
    _need(isinstance(e, dict) and set(e) == {"concat"} and isinstance(e["concat"], list) and len(e["concat"]) == 4,
          "ruleset_not_understood")
    src, dst, proto, port = e["concat"]
    proto = {"tcp": "tcp", "udp": "udp", 6: "tcp", 17: "udp"}.get(proto)     # nft prints the number without /etc/protocols
    _need(proto is not None, "ruleset_not_understood")
    return _addresses(src), _addresses(dst), proto, _ports(port)


def budgets(ruleset: Any) -> Optional[tuple]:
    """``({path: name}, {name: (bytes, used)})`` as the kernel holds them, ``None`` when there is no such table. ``_Unknown`` for any other form:
    then nobody knows whether an amount is held."""
    bad = "budgets_not_understood"
    try:
        got: dict = {"table": [], "chain": [], "rule": [], "map": [], "quota": []}
        for item in json.loads(ruleset, object_pairs_hook=no_duplicate_keys)["nftables"]:
            for kind, x in item.items():
                if x.get("family") == "inet" and x.get("name" if kind == "table" else "table") == BUDGET:
                    got[kind].append({k: v for k, v in x.items() if k != "handle"})
        if not any(got.values()):
            return None
        _need(got["table"] == [{"family": "inet", "name": BUDGET}], bad)
        _need(got["chain"] == [{"family": "inet", "table": BUDGET, "name": "forward", "type": "filter", "hook": "forward", "prio": 10,
                                "policy": "drop"}], bad)
        rules = [[{"counter": None} if set(s) == {"counter"} else s for s in r["expr"]] for r in got["rule"]]
        _need(rules[:2] == [_REPLY, _SPEND] and rules[2:] in _TAILS and len(got["map"]) == 1, bad)
        rows = got["map"][0].pop("elem", [])
        _need(got["map"][0] == {"family": "inet", "name": BUDGETS, "table": BUDGET, "map": "quota", "flags": ["interval"],
                                "type": ["ipv4_addr", "ipv4_addr", "inet_proto", "inet_service"]}, bad)
        held, paths = {}, {}
        for q in got["quota"]:
            _need(set(q) == {"family", "name", "table", "bytes", "used", "inv"} and q["inv"] is False and q["name"] not in held
                  and _int(q["bytes"], 0, 2 ** 64) and _int(q["used"], 0, 2 ** 64), bad)
            held[q["name"]] = q["bytes"], q["used"]
        for key, name in rows:
            path = _element(key)
            _need(name in held and path not in paths, bad)
            paths[path] = name
        return paths, held
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise _Unknown(bad) from None


def open_paths(ruleset: Any) -> list:
    """The elements of the ``allowed`` set as ``(source, destination, protocol, ports)`` intervals; ``_Unknown`` unless the
    ruleset has exactly the form described above."""
    bad = "ruleset_not_understood"
    try:
        doc = json.loads(ruleset, object_pairs_hook=no_duplicate_keys)
        items = [next(iter(x.items())) for x in doc["nftables"] if len(x) == 1 or _need(False, bad)]
        ours: dict = {"chain": [], "rule": [], "set": [], "table": []}
        for kind, x in items:
            if kind == "metainfo":
                continue
            name = x["name"] if kind == "table" else x["table"]
            if name == BUDGET and x["family"] == "inet":
                continue                                # ``budgets`` reads it; whatever it holds, it lets out only what this table let out
            if kind == "counter" and name != TABLE:
                continue                                # a named counter of another table only counts (D-320)
            _need(kind in ours and x["family"] in ("ip", "ip6", "inet"), bad)
            if name == TABLE and x["family"] == "inet":
                ours[kind].append({k: v for k, v in x.items() if k != "handle"})
            elif kind == "rule":
                _need(name == WATCH_TABLE and x["expr"] == WATCH_COUNT or all(len(s) == 1 and set(s) <= _HARMLESS for s in x["expr"]), bad)
        _need(ours["table"] == [{"family": "inet", "name": TABLE}], bad)      # a "dormant" flag means that nothing is enforced
        _need(ours["chain"] == [{"family": "inet", "table": TABLE, "name": "forward", "type": "filter", "hook": "forward",
                                 "prio": 0, "policy": "drop"}], bad)
        _need(len(ours["set"]) == 1, bad)
        found = dict(ours["set"][0])
        elements = found.pop("elem", [])
        _need(found == {"family": "inet", "name": SET, "table": TABLE, "flags": ["interval"],
                        "type": ["ipv4_addr", "ipv4_addr", "inet_proto", "inet_service"]}, bad)
        _need(all(set(r) == {"family", "table", "chain", "expr"} for r in ours["rule"]), bad)
        rules = [[{"counter": None} if set(s) == {"counter"} else s for s in r["expr"]] for r in ours["rule"]]
        _need(rules[:2] == [_REPLY, _LOOKUP] and rules[2:] in _TAILS, bad)
        return [_element(e) for e in elements]
    except (ValueError, TypeError, KeyError, AttributeError, StopIteration, RecursionError):
        raise _Unknown(bad) from None


def _check_snapshot(s: Any) -> None:
    bad = "snapshot_malformed"
    _need(isinstance(s, dict) and set(s) == {"schema", "host", "taken_at_ns", "gateway_id", "gateway_networks", "ruleset",
                                             "containers"} and s["schema"] == "access_snapshot_v1", bad)
    _need(_text(s["host"]) and _int(s["taken_at_ns"], 1, 2 ** 63) and isinstance(s["gateway_id"], str)
          and _CONTAINER.fullmatch(s["gateway_id"]) is not None and isinstance(s["containers"], list)
          and isinstance(s["gateway_networks"], list) and all(_text(n) for n in s["gateway_networks"]), bad)
    for c in s["containers"]:
        _need(isinstance(c, dict) and set(c) == {"container_id", "network_mode", "ipv6", "networks"}
              and isinstance(c["container_id"], str) and _CONTAINER.fullmatch(c["container_id"]) is not None
              and _text(c["network_mode"]) and isinstance(c["ipv6"], bool) and isinstance(c["networks"], list), bad)
        for n in c["networks"]:
            _need(isinstance(n, dict) and set(n) == {"name", "ip", "internal", "host_address"} and _text(n["name"]) and isinstance(n["ip"], str)
                  and isinstance(n["internal"], bool) and isinstance(n["host_address"], bool), bad)
    ids = [c["container_id"] for c in s["containers"]] + [s["gateway_id"]]
    _need(len(set(ids)) == len(ids), bad)


def _uncontrolled(c: dict, snapshot: dict) -> list:
    """Why the forward table of the gateway does not decide everything this container can reach."""
    out, mode, nets = [], c["network_mode"], c["networks"]
    if mode == "host":
        out.append("host_network")
    elif mode.startswith("container:"):
        out.append("shared_namespace")
    elif not nets and mode != "none":
        out.append("no_address")
    if c["ipv6"]:
        out.append("ipv6")
    if len(nets) > 1:
        out.append("several_networks")
    for n in nets:
        if not n["internal"]:
            out.append("network_not_internal")
        if n["host_address"]:
            out.append("host_reachable")
        if n["name"] not in snapshot["gateway_networks"]:
            out.append("not_behind_gateway")
        if n["ip"] == "":
            out.append("no_address")
        if any(o is not c and n["name"] in [m["name"] for m in o["networks"]] for o in snapshot["containers"]):
            out.append("shared_network")
    return sorted(set(out))


# ---- approvals ------------------------------------------------------------------------------------------------------
def check_roster(roster: Any) -> dict:
    bad = "roster_unusable"
    _need(isinstance(roster, dict) and set(roster) == {"schema", "approvers"} and roster["schema"] == "access_roster_v1"
          and isinstance(roster["approvers"], list), bad)
    out: dict = {}
    for a in roster["approvers"]:
        _need(isinstance(a, dict) and set(a) == {"name", "public_key", "assets", "revoked"} and isinstance(a["name"], str)
              and _ID.fullmatch(a["name"]) is not None and _text(a["public_key"]) and isinstance(a["revoked"], bool)
              and isinstance(a["assets"], list) and all(_text(x) for x in a["assets"]) and a["name"] not in out, bad)
        out[a["name"]] = a
    # one key under two names would let one person be both requester and approver
    _need(len({a["public_key"] for a in out.values()}) == len(out), bad)
    return out


def _parse_grant(g: Any) -> Optional[dict]:
    """The grant with parsed times and intervals, or ``None`` when a field is missing, unknown or unusable."""
    try:
        d = g["doc"]
        limited = d["schema"] == "access_grant_v2"
        if limited and not (_int(d["max_bytes"], 1, MAX_BYTES) and _int(d["period_seconds"], MIN_PERIOD, GRANT_MAX_NS // NS)):
            return None
        if (set(d) != _GRANT_KEYS | (_LIMIT_KEYS if limited else set()) or not limited and d["schema"] != "access_grant_v1" or _ID.fullmatch(d["grant_id"]) is None
                or not all(_text(d[k]) for k in _GRANT_TEXT) or d["proto"] not in ("tcp", "udp") or not _int(d["port"], 1, 65535)
                or not isinstance(d["emergency"], bool) or not _int(g["recorded_at_ns"], 1, 2 ** 63)):
            return None
        net = ipaddress.IPv4Network(d["dst"])
        start, end = iso_to_ns(d["not_before"]), iso_to_ns(d["expires_at"])
        if net.prefixlen == 0 or end <= start:
            return None
        return {"max_bytes": 0, "period_seconds": None, **d, "start": start, "end": end, "signer": g["signer"], "recorded": g["recorded_at_ns"],
                "net": (int(net[0]), int(net[-1])), "ports": (d["port"],) * 2, "text": json.dumps(d, sort_keys=True)}
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def _signed(g: dict, people: dict) -> list:
    """Is the document really from the approver it names, with authority over the asset?"""
    if g["signer"] not in people:
        return ["bad_signature"]
    p = people[g["signer"]]
    return [r for r, hit in (("signer_mismatch", g["approved_by"] != g["signer"]), ("key_revoked", p["revoked"]),
                             ("not_authorised", g["asset_id"] not in p["assets"])) if hit]


def _overlap(a: tuple, b: tuple) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def _covers(a: tuple, b: tuple) -> bool:
    return a[0] <= b[0] and b[1] <= a[1]


def _problems(g: dict, grants: list, people: dict, taken: int) -> list:
    """Why a grant never counted, apart from having ended."""
    out = _signed(g, people)
    if g["requested_by"] == g["approved_by"] and not g["emergency"]:
        out.append("self_approved")
    if g["end"] - g["start"] > (EMERGENCY_MAX_NS if g["emergency"] else GRANT_MAX_NS):
        out.append("too_long")
    if g["start"] > taken:
        out.append("not_yet_valid")
    if g["recorded"] > taken:                      # the ledger time counts, so a grant cannot be signed with an old date
        out.append("recorded_late")
    others = [o for o in grants if o is not g and not _signed(o, people)]
    if any(o["grant_id"] == g["grant_id"] for o in others):
        out.append("duplicate_id")
    if g["emergency"] and any(
            o["emergency"] and o["signer"] == g["signer"] and o["asset_id"] == g["asset_id"] and o["proto"] == g["proto"]
            and _overlap(o["net"], g["net"]) and _overlap(o["ports"], g["ports"])
            and (o["recorded"], o["grant_id"]) < (g["recorded"], g["grant_id"])
            and g["start"] < o["end"] + EMERGENCY_MAX_NS for o in others):
        out.append("emergency_renewed")
    return out


def _load_grants(grants: list, people: dict) -> tuple:
    parsed = [_parse_grant(g) for g in grants]
    unique: dict = {}
    for g in sorted((g for g in parsed if g is not None), key=lambda g: (g["recorded"], g["grant_id"], g["text"], str(g["signer"]))):
        # the first correctly signed copy of a document is the one that counts
        old = unique.get(g["text"])
        if old is None or (_signed(old, people) and not _signed(g, people)):
            unique[g["text"]] = g
    return list(unique.values()), parsed.count(None)


def _revoked(revocations: list, grants: list, people: dict, at_ns: int) -> tuple:
    """``(ids of revoked grants, ids that a revocation without effect names or may mean, how many of those there are, how many were not signed
    by anybody in the roster, ids that a person has to look at)``

    A revocation that was accepted is judged by the roster it was accepted with, for good: it does not end when its signer leaves (D-315).

    A revocation stays good when the key of its author is revoked later: taking a right away needs no trust that lasts (D-310).
    One that nobody in the roster signed changes no approval: otherwise everybody who can add a line could put every approval in doubt for
    good (D-313). But somebody wanted something gone, or can write to the ledger, so the report is never a plain "pass" then. A signature that could not be CHECKED never gets here: then there is no report at all (``v13_access_log``)."""
    ids, doubt, ignored, unsigned, look, today = set(), set(), 0, 0, set(), people
    for r in revocations:
        try:
            people = check_roster(r["roster"]) if isinstance(r, dict) and "roster" in r else today
        except _Unknown:
            people = {}
        if not isinstance(r, dict) or not isinstance(r.get("signer"), str) or r["signer"] not in people:
            unsigned += 1
            meant = r["doc"].get("grant_id") if isinstance(r, dict) and isinstance(r.get("doc"), dict) else None
            look.add(meant if isinstance(meant, str) and _ID.fullmatch(meant) else "?")
            continue
        named = None
        try:
            d = r["doc"]
            named = d.get("grant_id")
            ok = (set(d) == {"schema", "grant_id", "revoked_by", "reason"} and d["schema"] == "access_revocation_v1"
                  and _text(d["reason"]) and _int(r["recorded_at_ns"], 1, at_ns)
                  and any(g["grant_id"] == d["grant_id"]
                          and set(_signed({**g, "signer": r["signer"], "approved_by": d["revoked_by"]}, people)) <= {"key_revoked"}
                          for g in grants))
        except (TypeError, KeyError, AttributeError):
            ok = False
        if ok:
            ids.add(d["grant_id"])
        else:
            ignored += 1
            # which grant was meant is not readable: then it may be any of those the signer has authority over (D-311, D-313)
            unclear, reach = not isinstance(named, str) or _ID.fullmatch(named) is None, people[r["signer"]]["assets"]
            doubt |= {g["grant_id"] for g in grants if (g["asset_id"] in reach if unclear else g["grant_id"] == named)}
            if not unclear and all(g["grant_id"] != named for g in grants):
                look.add(named)                             # signed, but there is no such approval: probably a slip of the pen
    return ids, doubt, ignored, unsigned, sorted(look)


# ---- the comparison -------------------------------------------------------------------------------------------------
def _limit(g: dict, held: Optional[int], table: bool) -> list:
    """Why the amount this path may carry is not the one that was approved. No entry of its own means that nothing gets out: that is fine."""
    if not g["max_bytes"]:
        return ["grant_without_limit"]
    return [] if table and (held or 0) <= g["max_bytes"] else ["limit_too_high"] if table else ["limit_not_enforced"]


def _judge(asset: Optional[dict], path: tuple, grants: list, held: Optional[int], table: bool) -> dict:
    _, dst, proto, ports = path
    out = {"verdict": "UNAPPROVED", "reasons": [], "grant_id": None, "emergency": False, "max_bytes": 0, "period_seconds": None, "period_from_ns": None,
           "waiting": []}
    if asset is None:
        return {**out, "reasons": ["asset_unknown"]}
    near = [g for g in grants if g["asset_id"] == asset["asset_id"] and g["proto"] == proto and _overlap(g["net"], dst)
            and _overlap(g["ports"], ports)]
    full = [g for g in near if _covers(g["net"], dst) and _covers(g["ports"], ports)]
    live = [g for g in near if not g["problems"] and not g["ended"]]
    # the oldest approval in force counts, WHATEVER the kernel holds (D-320); one without an amount only when there is no other
    good = sorted((g for g in full if g in live), key=lambda g: not g["max_bytes"])
    if good:
        g, why = good[0], _limit(good[0], held, table)
        return {"verdict": "WIDER" if why else "MATCH", "reasons": why, "grant_id": g["grant_id"], "emergency": g["emergency"] and not why,
                "waiting": [o["grant_id"] for o in good[1:]],           # good as well, but only one amount counts: the oldest approval (D-319)
                "max_bytes": g["max_bytes"], "period_seconds": g["period_seconds"], "period_from_ns": g["start"]}
    out["reasons"] = sorted({r for g in near for r in g["problems"] + g["ended"]}) or ["no_grant"]
    for g in full:
        if not g["problems"]:
            return {**out, "verdict": "EXPIRED", "grant_id": g["grant_id"]}
    if live:
        return {**out, "verdict": "WIDER", "reasons": sorted({*out["reasons"]} - {"no_grant"} | {"grant_covers_part"}),
                "grant_id": live[0]["grant_id"]}
    return out


def _amounts(path: tuple, names: dict, approved: set) -> set:
    """The counters a packet of this path may meet and that nobody approved for another path: the kernel takes a wider entry beside the exact one
    (D-319). An entry of another approved path holds the amount of that approval, and that one covers these packets too (D-320)."""
    src, dst, proto, ports = path
    return {n for e, n in names.items() if (e == path or e not in approved) and e[2] == proto
            and _overlap(e[0], src) and _overlap(e[1], dst) and _overlap(e[3], ports)}


def _span(v: tuple) -> str:
    return "-".join(dict.fromkeys(str(ipaddress.IPv4Address(x)) for x in v))


def _evaluate(grants: Any, revocations: Any, roster: Any, assets: Any, snapshot: Any, at_ns: Any, max_age: Any, out: dict) -> None:
    _need(_int(at_ns, 1, 2 ** 63) and _int(max_age, 1, 86400), "time_missing")
    people = check_roster(roster)
    _need(isinstance(grants, list) and isinstance(revocations, list), "grants_unusable")
    known, out["malformed_grants"] = _load_grants(grants, people)
    revoked, doubt, out["ignored_revocations"], out["unsigned_revocations"], out["review"] = _revoked(revocations, known, people, at_ns)
    for g in known:
        g["ended"] = (["expired"] if g["end"] <= at_ns else []) + (["revoked"] if g["grant_id"] in revoked else [])
    # known without any look at the host: whatever cannot be read below, an approval that is not in here lets nothing out any more (D-320)
    out["in_force"] = {g["grant_id"]: g["max_bytes"] for g in known if not g["ended"] and not _problems(g, known, people, at_ns)}
    _check_snapshot(snapshot)
    taken = snapshot["taken_at_ns"]
    out.update(host=snapshot["host"], snapshot_taken_at_ns=taken)
    _need(taken <= at_ns, "snapshot_from_future")
    _need(at_ns - taken <= max_age * NS, "snapshot_stale")
    try:
        check_assets(assets)
    except (GateInputError, ValueError, TypeError):
        raise _Unknown("assets_unusable") from None
    paths = open_paths(snapshot["ruleset"])
    amounts = budgets(snapshot["ruleset"])
    names, held_bytes = amounts or ({}, {})

    owner = {a["container_id"]: a for a in assets["assets"]
             if a["host"] == snapshot["host"] and iso_to_ns(a["label_expires_at"]) > at_ns}
    where = {a["asset_id"]: (a["site_id"], a["zone_id"]) for a in assets["assets"]}
    for g in known:
        g["problems"] = _problems(g, known, people, taken)
        if g["asset_id"] in where and where[g["asset_id"]] != (g["site_id"], g["zone_id"]):
            g["problems"].append("wrong_site")

    holders: dict = {}
    for c in snapshot["containers"]:
        why = _uncontrolled(c, snapshot)
        out["containers"].append({"container_id": c["container_id"], "asset_id": owner.get(c["container_id"], {}).get("asset_id"),
                                  "state": "UNKNOWN" if why else "controlled", "reasons": why})
        for n in c["networks"]:
            holders.setdefault(n["ip"], []).append(c["container_id"])
    used, spent, approved = set(), {}, set()
    for path in sorted(paths):
        own = held_bytes[names[path]][0] if path in names else None
        src, dst, proto, ports = path
        held = holders.get(_span(src), [])               # a source range has no holder
        row = {"container_id": None, "asset_id": None, "src": _span(src), "dst": _span(dst), "proto": proto, "port": list(ports),
               "max_bytes": 0, "period_seconds": None, "period_from_ns": None, "held_bytes": None, "waiting": []}
        if len(held) == 1:
            asset = owner.get(held[0])
            row.update(container_id=held[0], asset_id=asset["asset_id"] if asset else None, **_judge(
                asset, path, known, own, amounts is not None))
            used |= {g["grant_id"] for g in known if asset and g["asset_id"] == asset["asset_id"] and g["proto"] == proto
                     and _overlap(g["net"], dst) and _overlap(g["ports"], ports)}
        else:
            row.update(verdict="UNAPPROVED", reasons=["source_unknown"], grant_id=None, emergency=False)
        out["paths"].append(row)
        if row["verdict"] == "MATCH":
            approved.add(path)
    for path, row in zip(sorted(paths), out["paths"]):
        mine = _amounts(path, names, approved)
        row["held_bytes"] = sum(held_bytes[n][0] for n in mine) if mine else None
        spent.setdefault(row["grant_id"], set()).update(mine)
    for row in out["paths"]:                                # two counters for two paths of one approval are twice its amount (D-319)
        if row["verdict"] == "MATCH" and sum(held_bytes[n][0] for n in spent[row["grant_id"]]) > row["max_bytes"]:
            row.update(verdict="WIDER", reasons=["limit_too_high"], emergency=False)
    out["not_open"] = sorted(g["grant_id"] for g in known if not g["problems"] and not g["ended"] and g["grant_id"] not in used)
    if any(g["grant_id"] in doubt and not g["problems"] and not g["ended"] for g in known):
        out["unknown"].append("revocation_in_doubt")        # somebody wanted this grant gone: a person has to look
    if any(c["state"] == "UNKNOWN" for c in out["containers"]):
        out["unknown"].append("containers_not_controlled")


def evaluate(grants: Any, revocations: Any, roster: Any, assets: Any, snapshot: Any, at_ns: Any, max_age_seconds: Any) -> dict:
    """The report. ``status`` is ``pass`` only when everything could be read, every open path is MATCH and no revocation waits for a person
    (``review``: which approvals those name, ``?`` for one that cannot be read)."""
    out: dict = {"schema": "access_report_v1", "evaluator_version": EVALUATOR_VERSION, "at_ns": at_ns, "host": None,
                 "snapshot_taken_at_ns": None, "status": "unknown", "unknown": [], "containers": [], "paths": [], "not_open": [],
                 "in_force": None, "malformed_grants": 0, "ignored_revocations": 0, "unsigned_revocations": 0, "review": []}
    try:
        _evaluate(grants, revocations, roster, assets, snapshot, at_ns, max_age_seconds, out)
    except _Unknown as e:
        out.update(unknown=[str(e)], containers=[], paths=[], not_open=[])
    out["counts"] = {v: sum(p["verdict"] == v for p in out["paths"]) for v in VERDICTS}
    out["counts"]["MATCH_EMERGENCY"] = sum(p["emergency"] for p in out["paths"])
    if not out["unknown"]:
        out["status"] = "findings" if out["counts"]["MATCH"] != len(out["paths"]) else "review" if out["review"] else "pass"
    return out
