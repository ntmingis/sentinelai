"""LAB ONLY: carries out ``block_container_egress`` for one container, on the lab gateway (owner approval 2026-12-23).

This is the only module that changes anything, and it can do two things: add one IPv4 address with a timeout to the set
``inet sentinel_block blocked`` in the network namespace of the gateway CONTAINER, and take it out again. It never touches the
firewall of the host, a process or a container, and never sends anything to an attacker.

* It accepts a ledger record id, nothing else. The decision must replay from the ledger, be an ALLOW, be fresh, and be for an
  asset of kind ``docker_lab``. Address and gateway are read from Docker, never from the request or the evidence.
* ``intent`` is in the ledger before the change; if it cannot be written, nothing is done. The result is read back from the kernel.
* Limits that hold even when this program is wrong or dead: the kernel removes the element after its timeout, and the set holds
  at most two elements.
* When the container stops or changes its address the element is removed, so a new container does not inherit the block. A container
  that is started again is therefore NOT blocked any more; the lab gives it no route until a person does.
  "Stopped" and "changed" must be Docker's answer about this very container; a row missing in a list is no answer (D-313). When its answer is
  incomplete, or somebody else joined the network, the element stays and the action is reported as unverified (D-311).
* "applied" means (D-310): the element is in the kernel, AND the container still has that address, AND it stands alone with the gateway on
  one internal network without an address of the host, so that its traffic has no other way out. Everything else is not a success.
"""
from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import re
import subprocess
import time
from typing import Any, Callable, Iterator, Optional

from . import v13_event as E
from . import v13_ledger as L
from . import v13_response_log as R
from .v13_response_gate import ALLOW, NS, no_duplicate_keys

VERSION = "lab-executor/4"
TABLE, SET = "sentinel_block", "blocked"
MAX_TTL_SECONDS = 15 * 60          # approved limit; the gate's own maximum is higher
MIN_TTL_SECONDS = 30               # nft reads "timeout 0s" as: for ever. A block that would end at once is no block either
MAX_DECISION_AGE_SECONDS = 60
LOCK_SECONDS = 3                   # how long an action waits for another program on the same ledger, then it is refused (D-315)
CALL_SECONDS = 3                   # a Docker that hangs must not keep the sensor from being read (D-313)
ODD = (RuntimeError, ValueError, KeyError, TypeError, IndexError, AttributeError)      # an answer of Docker or nft that settles nothing
UNREACHABLE = "gateway_unreachable"
ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4"
_GATEWAY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")


class Refused(Exception):
    """Nothing was changed; the reason is a closed code."""


class Unreachable(RuntimeError):
    """The gateway was not asked, or its answer got lost. Not the kernel's own no: another try may succeed (D-325)."""


class NoSuchObject(RuntimeError):
    """Docker itself answered that it does not know this container."""


def docker(args: list) -> str:
    try:
        p = subprocess.run(["docker", *args], capture_output=True, timeout=CALL_SECONDS)
    except (OSError, subprocess.SubprocessError) as e:
        raise Unreachable(type(e).__name__) from None
    if p.returncode != 0:
        if re.search(rb"no such (object|container)", p.stderr, re.IGNORECASE):
            raise NoSuchObject("no such object")
        raise (Unreachable if p.returncode >= 125 else RuntimeError)(f"exit {p.returncode}")      # 125 and more: Docker itself, not nft
    return p.stdout.decode("utf-8", "replace")


def _rule(field: str) -> list:
    return [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": field}}, "right": "@" + SET}},
            {"counter": None}, {"drop": None}]


def blocked(run: Callable, gateway: str) -> dict:
    """``{address: seconds left}``. Raises when the block table is not exactly the expected one: an element in a set that no rule
    reads would look like a block and stop nothing."""
    doc = json.loads(run(["exec", gateway, "nft", "-j", "list", "table", "inet", TABLE]), object_pairs_hook=no_duplicate_keys)
    items = [next(iter(x.items())) for x in doc["nftables"]]
    rows = [(k, {a: b for a, b in v.items() if a != "handle"}) for k, v in items if k != "metainfo"]
    sets = [v for k, v in rows if k == "set"]
    if len(sets) != 1:
        raise ValueError("block table")
    elements = sets[0].pop("elem", [])
    rules = [v for k, v in rows if k == "rule"]
    for r in rules:
        r["expr"] = [{"counter": None} if set(s) == {"counter"} else s for s in r["expr"]]
    base = {"family": "inet", "table": TABLE}
    if [r for r in rows if r[0] not in ("set", "rule")] != [
            ("table", {"family": "inet", "name": TABLE}),
            ("chain", {**base, "name": "forward", "type": "filter", "hook": "forward", "prio": -10, "policy": "accept"})] \
            or sets[0] != {**base, "name": SET, "type": "ipv4_addr", "size": 2, "flags": ["timeout"]} \
            or rules != [{**base, "chain": "forward", "expr": _rule(f)} for f in ("saddr", "daddr")]:
        raise ValueError("block table")
    return {e["elem"]["val"]: e["elem"]["expires"] for e in elements}


def _address(run: Callable, container_id: str, gateway: str) -> Optional[str]:
    """The container's address if the gateway is its only way out: one internal IPv4 network, no address of the host on it, and nobody
    there but the two of them. On any other network a rule in the gateway would stop nothing."""
    try:
        box = json.loads(run(["inspect", container_id]))[0]
    except NoSuchObject:
        return None
    gw = json.loads(run(["inspect", gateway]))[0]
    if not box["Id"].startswith(container_id) or box["State"]["Running"] is not True:
        return None
    nets = {n: r["IPAddress"] for n, r in (box["NetworkSettings"]["Networks"] or {}).items()}
    if len(nets) != 1 or not set(nets) <= set(gw["NetworkSettings"]["Networks"]):
        return None
    net = json.loads(run(["network", "inspect", *nets]))[0]
    if (net["Internal"] is not True or net["EnableIPv6"] is not False or (net["Options"] or {}).get(ISOLATED) != "isolated"
            or set(net["Containers"]) != {box["Id"], gw["Id"]}):
        return None
    try:
        return str(ipaddress.IPv4Address(next(iter(nets.values()))))
    except ValueError:
        return None


def gone(run: Callable, container_id: str) -> Optional[bool]:
    """Does this container no longer run? ``True`` only when Docker says so about this very container: no such object, or not running. A row
    that is missing in a list says nothing (D-313). ``None``: no answer."""
    try:
        box = json.loads(run(["inspect", container_id]))[0]
        if not box["Id"].startswith(container_id):
            return None
        return {True: False, False: True}.get(box["State"]["Running"])
    except NoSuchObject:
        return True
    except ODD:
        return None


def _released(run: Callable, container_id: str, address: str) -> "str | bool | None":
    """Why the address no longer belongs to the container: ``container_gone`` or ``address_changed`` (it still runs, D-315). ``False``: it
    still does; ``None`` when Docker's answer does not settle it. This is another question than ``_address``: a container that is no longer
    isolated is still there, and still the one that was attacked (D-311)."""
    over = gone(run, container_id)
    if over is not False:
        return "container_gone" if over else None
    held = [r["IPAddress"] for r in json.loads(run(["inspect", container_id]))[0]["NetworkSettings"]["Networks"].values()]
    if address in held:
        return False
    try:
        return "address_changed" if [ipaddress.IPv4Address(a) for a in held] else None
    except ValueError:
        return None


def _why_missing(run: Callable, container_id: str, address: str) -> str:
    try:
        return _released(run, container_id, address) or "element_missing"
    except ODD:
        return "element_missing"


def _write(led: L.Ledger, record_id: str, stage: str, now: int, **fields: Any) -> dict:
    rec = {"record_schema": "executor_record_v1", "executor_version": VERSION, "record_id": record_id, "stage": stage, "at_ns": now,
           "dry_run": False, **fields}
    with led.batch():
        digest = led.put_artifact(E.canonical_json(rec), source_id="src-lab-executor", content_type=L.EXECUTOR_CONTENT_TYPE,
                                  sensitivity="internal", parser_version=VERSION)
        led.add_executor_record(record_id, stage, digest)
    return rec


def _records(led: L.Ledger, record_id: str) -> dict:
    return {a: json.loads(led.get_artifact(d)) for a, d in led.conn.execute(
        "SELECT action, after_digest FROM audit_event WHERE object_id=? ORDER BY audit_id", (record_id,)).fetchall()}


def _open(led: L.Ledger) -> dict:
    """Actions whose element may still be in the kernel: an intent without ``closed``."""
    ids = [r for r, in led.conn.execute("SELECT object_id FROM audit_event WHERE action='executor.intent' AND object_id NOT IN "
                                        "(SELECT object_id FROM audit_event WHERE action='executor.closed') ORDER BY audit_id").fetchall()]
    return {i: _records(led, i) for i in ids}


def container_of(led: L.Ledger, record_id: str) -> str:
    return _records(led, record_id)["executor.intent"]["container_id"]


def blocked_containers(led: L.Ledger) -> set:
    return {r["executor.intent"]["container_id"] for r in _open(led).values()
            if r.get("executor.result", {}).get("outcome") == "applied"}


def _state(run: Callable, intent: dict) -> str:
    """Of one open action, read from Docker and the kernel: ``on``, ``off`` (not in the kernel), the answer of ``_released`` (in the kernel, but
    the address is no longer the container's) or ``unknown``. Doubt is never one of the others (D-313)."""
    cid, gateway, address = intent["container_id"], intent["gateway"], intent["address"]
    try:
        if address not in blocked(run, gateway):
            return "off"
        if _address(run, cid, gateway) == address:
            return "on"
        return _released(run, cid, address) or "unknown"
    except ODD:
        return "unknown"


def is_blocked(led: L.Ledger, container_id: str, *, run: Callable = docker) -> Optional[bool]:
    """Is this container cut off NOW? The ledger alone cannot know that a timeout has passed (D-310). ``None``: cannot be told."""
    seen = {_state(run, r["executor.intent"]) for r in _open(led).values() if r["executor.intent"]["container_id"] == container_id}
    return True if "on" in seen else None if "unknown" in seen else False


@contextlib.contextmanager
def _alone(led: L.Ledger, wait: bool) -> Iterator[bool]:
    """One program at a time changes blocks and their records. Two on one ledger would close each other's actions (D-310)."""
    until = time.monotonic() + (LOCK_SECONDS if wait else 0)
    with open(led.root / "executor.lock", "a") as f:
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if time.monotonic() < until:
                    time.sleep(0.05)
                    continue
                yield False
            else:
                yield True
            return


def execute(led: L.Ledger, record_id: str, gateway: str, *, run: Callable = docker, clock: Callable = time.time_ns) -> dict:
    """Carry out one recorded ALLOW. Returns the ``result`` record; raises ``Refused`` when nothing was changed."""
    with _alone(led, wait=True) as mine:
        if not mine:
            raise Refused("another_program_holds_the_lock")
        return _execute(led, record_id, gateway, run, clock)


def _execute(led: L.Ledger, record_id: str, gateway: str, run: Callable, clock: Callable) -> dict:
    if not isinstance(gateway, str) or _GATEWAY.fullmatch(gateway) is None:
        raise Refused("gateway_name")
    rec, now = _records(led, record_id), clock()
    plan, decided = rec.get("response.would_execute"), rec.get("response.decided")
    if plan is None or decided["verdict"] != ALLOW or R.replay(led, record_id):
        raise Refused("no_valid_decision")
    if "executor.intent" in rec:
        raise Refused("already_executed")
    if not 0 <= now - plan["at_ns"] <= MAX_DECISION_AGE_SECONDS * NS:
        raise Refused("decision_too_old")
    assets = json.loads(led.get_artifact(decided["assets_sha256"]))["assets"]
    if [a["zone_kind"] for a in assets if a["asset_id"] == plan["asset_id"]] != ["docker_lab"]:
        raise Refused("not_the_lab")
    try:
        address, before = _address(run, plan["container_id"], gateway), blocked(run, gateway)
    except ODD:
        raise Refused("gateway_unreadable") from None
    if address is None:
        raise Refused("target_not_behind_gateway")
    if address in before:
        raise Refused("already_blocked")
    ttl = min(MAX_TTL_SECONDS, (plan["expires_at_ns"] - now) // NS)
    if ttl < MIN_TTL_SECONDS:
        raise Refused("too_little_time_left")
    _write(led, record_id, "intent", now, container_id=plan["container_id"], address=address, gateway=gateway, ttl_seconds=ttl)
    error = None
    try:
        run(["exec", gateway, "nft", "add", "element", "inet", TABLE, SET, f"{{ {address} timeout {ttl}s }}"])
    except Unreachable:                            # nobody knows whether the kernel has it: it is read back
        error = UNREACHABLE
    except RuntimeError as e:                      # for example: the kernel refuses a third element
        error = str(e)
    return _result(led, record_id, plan["container_id"], address, gateway, run, clock, error)


def _remove(run: Callable, gateway: str, address: str) -> None:
    run(["exec", gateway, "nft", "delete", "element", "inet", TABLE, SET, f"{{ {address} }}"])


def _result(led: L.Ledger, record_id: str, container_id: str, address: str, gateway: str, run: Callable, clock: Callable,
            error: Optional[str]) -> dict:
    try:
        outcome = "applied" if address in blocked(run, gateway) else "failed"
        if outcome == "applied" and _address(run, container_id, gateway) != address:
            if _released(run, container_id, address):
                _remove(run, gateway, address)      # the address went to somebody else in the meantime: that one must not pay for it
                outcome, error = "failed", "target_changed"
            else:
                outcome, error = "outcome_unknown", "not_isolated"
    except ODD:
        outcome = "outcome_unknown"
    return _write(led, record_id, "result", clock(), address=address, outcome=outcome, error=error)


def maintain(led: L.Ledger, *, run: Callable = docker, clock: Callable = time.time_ns, unchecked: Optional[list] = None,
             states: Optional[dict] = None, late: Callable = lambda: False, unwritten: Optional[list] = None) -> list:
    """Compare every open action with the kernel: finish an interrupted one, take out the element of a container that is gone,
    close what has ended. Returns the records written. An action that cannot be checked stays open; its id goes to ``unchecked``.

    ``states`` gets ``{container: "on" | "unknown"}``; a container that is not in it has no block. While another program holds the lock, and
    for what is left when ``late()`` says that time is up, that is ``unknown``. An action whose record the ledger refuses goes to ``unwritten`` and
    is tried again next time; without that list the error is raised (D-315)."""
    states = {} if states is None else states
    with _alone(led, wait=False) as mine:
        if mine:
            return _maintain(led, run, clock, [] if unchecked is None else unchecked, states, late, unwritten)
        states.update({r["executor.intent"]["container_id"]: "unknown" for r in _open(led).values()})
        return []


def _maintain(led: L.Ledger, run: Callable, clock: Callable, unchecked: list, states: dict, late: Callable, unwritten: Optional[list]) -> list:
    out: list = []
    for record_id, rec in _open(led).items():
        intent = rec["executor.intent"]
        cid, address, gateway = intent["container_id"], intent["address"], intent["gateway"]
        if late():
            states.setdefault(cid, "unknown")
            continue
        if "executor.result" not in rec:                        # the program died between intent and result
            try:
                out.append(_result(led, record_id, cid, address, gateway, run, clock, "interrupted"))
            except L.LedgerError:
                if unwritten is None:
                    raise
                states.setdefault(cid, "unknown")
                unwritten.append(record_id)
                continue
        state = _state(run, intent)
        if state in ("container_gone", "address_changed"):
            try:
                _remove(run, gateway, address)
            except ODD:
                state = "unknown"
        if state == "on":
            states[cid] = "on"
            continue
        if state == "unknown":
            states.setdefault(cid, "unknown")
            unchecked.append(record_id)             # doubt keeps the block; the kernel ends it in time
            continue
        ended = clock() >= intent["at_ns"] + intent["ttl_seconds"] * NS
        if state == "off":                          # it may have been taken out for a reason that the ledger then refused to record (D-315)
            state = "ttl_ended" if ended else _why_missing(run, cid, address)
        try:
            out.append(_write(led, record_id, "closed", clock(), address=address, reason=state))
        except L.LedgerError:
            if unwritten is None:
                raise
            unwritten.append(record_id)             # the block is over all the same: the container is not in ``states``
    return out
