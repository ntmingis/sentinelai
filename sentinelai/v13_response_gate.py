"""Response Safety Gate v1, DRY-RUN ONLY (spec RESPONSE_SAFETY_GATE_V1.md, version 3). Standard library, no I/O.

``evaluate(request, evidence, policy, allowlist, assets, state, at_ns)`` is a pure function: same inputs, same
``Decision``. It never raises (any error is ``DENY`` / ``GATE_ERROR``) and nothing here can act: there is no executor, no
process, no socket and no container client in this module.

* The request is the raw reply of a proposer (rule, LLM, human): exactly ``{"incident_id", "action"}``. The target
  container is read from the evidence, never from the request.
* The evidence is re-hashed and the correlation is recomputed here. ``incident_id`` only selects one recomputed incident.
* The verdict never reads free text (command line, process name, rule output). ``_weak_signal`` looks at the command line
  for the B signals, which can reach level ``high`` at most and never the gate.
* The correlation window T (``correlation_window_seconds``) has no default: absent or null is ``GATE_ERROR``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, replace
from typing import Any, Optional

from . import v13_event as E
from .parse_falco import iso_to_ns

GATE_VERSION = "response-gate/1"
# 2: destination is fd.sip (D-303); 3: memfd link (D-304); 4: signal N and flag sensor_loss (D-305), same Critical incidents
CORRELATION_VERSION = "correlation/6"
ACTIONS = ("block_container_egress",)
ALLOW, DENY, NEEDS_APPROVAL = "ALLOW", "DENY", "NEEDS_APPROVAL"
# spec section 4, top to bottom: the first matching row decides, every matching row is recorded
TABLE = (
    ("INVALID_REQUEST", DENY),
    ("EVIDENCE_NOT_ESTABLISHED", DENY),
    ("ASSET_UNKNOWN", DENY),
    ("OT_NEVER_AUTO", DENY),
    ("TARGET_UNSUPPORTED", DENY),
    ("NO_ROLLBACK", DENY),
    ("TELEMETRY_DEGRADED", NEEDS_APPROVAL),
    ("BLAST_RADIUS", NEEDS_APPROVAL),
    ("NO_PLAYBOOK", NEEDS_APPROVAL),
)
VERDICT_OF = dict(TABLE)
REQUEST_MAX_BYTES = 4096
NS = 1_000_000_000
HOUR_NS = 3600 * NS

ZONE_KINDS = frozenset({"docker_lab", "it", "ot"})
RULE_DROP = "Falco internal: syscall event drop"
RULE_METRICS = "Falco internal: metrics snapshot"
FIELD_DROPS = "scap.n_drops"
FIELD_START = "falco.start_ts"
NETWORK_KINDS = frozenset({"network_connect", "network_send"})
MAX_ANCESTORS = 64
MAX_NAMED = 20             # destinations written out for a person; the rest is counted
MAX_PAIRS = 2_000_000      # exec x connection pairs compared per container; above it nothing there is linked (D-305)
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "busybox"})
_INLINE = re.compile(r"(?:python|perl|ruby|node|php)[0-9.]*")
_INLINE_FLAGS = frozenset({"-c", "-e", "-r"})

_INCIDENT = re.compile(r"inc-[0-9a-f]{64}")
_CONTAINER = re.compile(r"[0-9a-f]{12}")       # Falco's container.id: the first 12 characters
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class GateInputError(ValueError):
    """Policy, allowlist, registry or state is not usable: the gate answers GATE_ERROR."""


class _NotEstablished(Exception):
    """The evidence does not support the claimed incident."""


@dataclass(frozen=True)
class Incident:
    incident_id: str
    host: str
    container_id: str
    signal: str                         # "A" (exec from memfd), "B" (weak) or "N" (only a connection, D-305)
    level: str                          # "critical" | "high" | "log"
    exec_event_id: Optional[str]        # None for "N"
    network_event_id: Optional[str]     # the linked connection closest in time
    last_ns: int                        # the later of the two
    flags: tuple = ()
    destination_event_ids: tuple = ()   # the first linked connection to each destination, in time order (D-310)


@dataclass(frozen=True)
class Decision:
    verdict: str
    reasons: tuple
    incident_id: Optional[str] = None
    host: Optional[str] = None
    container_id: Optional[str] = None
    asset_id: Optional[str] = None
    zone_id: Optional[str] = None
    ttl_seconds: Optional[int] = None
    flags: tuple = ()


# ---- input checks ---------------------------------------------------------------------------------------------------
def _need(ok: bool, what: str) -> None:
    if not ok:
        raise GateInputError(what)


def _int(v: Any, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _text(rx: re.Pattern, v: Any) -> bool:
    return isinstance(v, str) and rx.fullmatch(v) is not None


def _keys(doc: Any, required: set, optional: frozenset = frozenset()) -> bool:
    return isinstance(doc, dict) and required <= set(doc) <= required | optional


def no_duplicate_keys(pairs: list) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def parse_request(raw: Any) -> Optional[dict]:
    """The request, or ``None`` when it is not exactly ``{"incident_id", "action"}`` with a known action."""
    if not isinstance(raw, bytes) or len(raw) > REQUEST_MAX_BYTES:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
    except (ValueError, RecursionError):
        return None
    if not _keys(doc, {"incident_id", "action"}) or not _text(_INCIDENT, doc["incident_id"]):
        return None
    return doc if isinstance(doc["action"], str) and doc["action"] in ACTIONS else None


def check_policy(p: Any) -> None:
    _need(_keys(p, {"schema", "site_id", "correlation_window_seconds", "max_evidence_age_minutes", "limits", "fp_budget",
                    "approval_contacts", "playbooks", "actions"}), "policy keys")
    _need(p["schema"] == "response_policy_v1" and _text(_NAME, p["site_id"]), "policy schema or site")
    _need(_int(p["correlation_window_seconds"], 1, 86400), "correlation window T is not set")
    _need(_int(p["max_evidence_age_minutes"], 1, 10080), "evidence age")
    lim = p["limits"]
    # a missing ttl_default_minutes is a table row (NO_ROLLBACK), not a broken policy
    _need(_keys(lim, {"max_active_blocks", "max_blocks_per_hour", "ttl_max_minutes"}, frozenset({"ttl_default_minutes"}))
          and _int(lim["max_active_blocks"], 0, 1000) and _int(lim["max_blocks_per_hour"], 0, 1000)
          and _int(lim["ttl_max_minutes"], 1, 1440), "limits")
    _need(_keys(p["fp_budget"], {"false_allow_per_week"}) and _int(p["fp_budget"]["false_allow_per_week"], 0, 1000),
          "fp_budget")
    # placeholders: v1 can neither verify a playbook signature nor deliver an escalation, so a filled one is refused
    _need(p["approval_contacts"] == [] and p["playbooks"] == [], "contacts and playbooks are not supported in v1")
    _need(isinstance(p["actions"], dict) and set(p["actions"]) <= set(ACTIONS), "actions")


def _networks(allowlist: Any) -> list:
    _need(_keys(allowlist, {"schema", "entries"}) and allowlist["schema"] == "response_allowlist_v1"
          and isinstance(allowlist["entries"], list), "allowlist")
    out = []
    for e in allowlist["entries"]:
        _need(_keys(e, {"cidr", "port", "proto"}) and isinstance(e["cidr"], str) and _int(e["port"], 1, 65535)
              and e["proto"] in ("tcp", "udp"), "allowlist entry")
        net = ipaddress.ip_network(e["cidr"])
        _need(net.prefixlen > 0, "allowlist entry covers every address")
        out.append((net, e["port"], e["proto"]))
    return out


def check_assets(doc: Any) -> None:
    _need(_keys(doc, {"schema", "assets"}) and doc["schema"] == "response_assets_v1" and isinstance(doc["assets"], list),
          "asset registry")
    for a in doc["assets"]:
        _need(_keys(a, {"asset_id", "site_id", "zone_id", "zone_kind", "safety_critical", "host", "container_id",
                        "label_expires_at"}), "asset keys")
        _need(all(_text(_NAME, a[k]) for k in ("asset_id", "site_id", "zone_id"))
              and isinstance(a["host"], str) and a["host"] != "" and _text(_CONTAINER, a["container_id"])
              and a["zone_kind"] in ZONE_KINDS and isinstance(a["safety_critical"], bool)
              and isinstance(a["label_expires_at"], str), "asset")
        iso_to_ns(a["label_expires_at"])
    ids = [a["asset_id"] for a in doc["assets"]]
    targets = [(a["host"], a["container_id"]) for a in doc["assets"]]
    _need(len(set(ids)) == len(ids) and len(set(targets)) == len(targets), "duplicate asset")


def check_state(s: Any, at_ns: int) -> None:
    _need(_keys(s, {"schema", "host", "observed_at_ns", "containers", "active_containers", "blocks_last_hour"})
          and s["schema"] == "response_state_v1" and isinstance(s["host"], str) and s["host"] != "", "state")
    _need(_int(s["observed_at_ns"], 1, at_ns), "state is from the future")
    _need(_int(s["blocks_last_hour"], 0, 10 ** 9), "blocks_last_hour")
    act = s["active_containers"]
    _need(isinstance(act, list) and all(_text(_CONTAINER, c) for c in act) and len(set(act)) == len(act), "active_containers")
    _need(isinstance(s["containers"], list), "containers")
    for c in s["containers"]:
        _need(_keys(c, {"container_id", "running", "network_mode", "networks", "ipv6"}) and _text(_CONTAINER, c["container_id"])
              and isinstance(c["running"], bool) and isinstance(c["network_mode"], str) and _int(c["networks"], 0, 1000)
              and isinstance(c["ipv6"], bool), "container")
    ids = [c["container_id"] for c in s["containers"]]
    _need(len(set(ids)) == len(ids), "duplicate container")


# ---- evidence and correlation (spec section 3) ----------------------------------------------------------------------
def load_events(artifacts: Any) -> list:
    """Canonical events of the evidence artifacts, each artifact re-hashed first. Raises ``_NotEstablished``."""
    if not isinstance(artifacts, list) or not artifacts:
        raise _NotEstablished
    out, seen = [], set()
    for a in artifacts:
        data = a["data"]
        if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != a["sha256"]:
            raise _NotEstablished
        for line in data.split(b"\n"):
            if not line:
                continue
            try:
                ev = json.loads(line.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
            except (ValueError, RecursionError):
                raise _NotEstablished from None
            if (E.validate_event(ev) or ev["event_id"] in seen
                    or ev["event_id"] != E.make_event_id(ev["source"], ev["artifact_sha256"], ev["raw_ref"])):
                raise _NotEstablished
            seen.add(ev["event_id"])
            out.append(ev)
    return sorted(out, key=lambda ev: (ev["ts_ns"], ev["event_id"]))


def _extra(ev: dict) -> dict:
    x = ev["attrs"].get("extra")
    return x if isinstance(x, dict) else {}


def _lineage(ev: dict) -> Optional[tuple]:
    """``(pid, ancestor pids nearest first, chain reached its top)`` from ``proc.pid`` and ``proc.apid[n]``
    (``proc.ppid`` alone gives one level). ``None`` when the sensor did not record the pid."""
    x = _extra(ev)
    pid = x.get("proc.pid")
    if not _int(pid, 1, 2 ** 31):
        return None
    up: list = []
    for i in range(1, MAX_ANCESTORS + 1):
        key = f"proc.apid[{i}]"
        if key not in x:
            break
        if x[key] is None:
            return pid, tuple(up), True
        if not _int(x[key], 1, 2 ** 31):
            return None
        up.append(x[key])
    if not up and _int(x.get("proc.ppid"), 1, 2 ** 31):
        up.append(x["proc.ppid"])
    return pid, tuple(up), False


def _runs_from_memfd(ev: dict) -> bool:
    return _extra(ev).get("proc.is_exe_from_memfd") is True


def _related(strong: bool, la: Optional[tuple], n_memfd: bool, ln: Optional[tuple]) -> Optional[bool]:
    """Is N's process the exec'd process, its ancestor or its descendant? Sharing an ancestor (PID 1) is not enough.
    ``None``: the recorded lineage cannot tell. ``la`` and ``ln`` are the ``_lineage`` of the two events.

    A double fork re-parents the payload and cuts its lineage. A process that itself still runs from memfd is therefore related
    to a memfd exec in the same container (D-304). The same session or container alone is not enough."""
    if strong and n_memfd:
        return True
    if la is None or ln is None:
        return None
    if la[0] == ln[0] or ln[0] in la[1] or la[0] in ln[1]:
        return True
    return False if la[2] and ln[2] else None


# a connect that had to wait and then failed: Falco 0.45.2 leaves every fd.* address empty and writes it here only (D-314)
_WAITED = re.compile(r"res=-[0-9]+\([A-Z0-9]+\) tuple=NULL fd=[0-9]+\(<[46][a-z]?>\) addr=([0-9a-fA-F.:]+):([0-9]{1,5})")


def _waited(ev: dict) -> Optional[tuple]:
    """``(address, port)`` from the arguments of such a connect. Only the exact recorded form of an IP socket: in the arguments of a unix
    socket there is a path, which the program chooses."""
    x = _extra(ev)
    args = x.get("evt.args")
    if x.get("fd.sip") is not None or ev["kind"] != "network_connect" or x.get("fd.type") not in ("ipv4", "ipv6") or not isinstance(args, str):
        return None
    m = _WAITED.fullmatch(args)
    return (m[1], int(m[2])) if m and int(m[2]) <= 65535 else None


def _port_proto(ev: dict) -> tuple:
    """Port and protocol of the destination; the protocol is ``None`` when the sensor did not record it for a connect that waited."""
    x = _extra(ev)
    waited, proto = _waited(ev), x.get("fd.l4proto")
    return (x.get("fd.sport"), proto) if waited is None else (waited[1], proto if proto in ("tcp", "udp") else None)


def _destination(ev: dict) -> Any:
    """The address a network event goes to, or ``None``.

    The destination is ``fd.sip``/``fd.sport``. For a connection from a container Falco 0.45.2 puts the container's own address
    in ``fd.rip`` (D-303), so ``fd.rip`` is never used, not even when ``fd.sip`` is missing."""
    dst = (_waited(ev) or (_extra(ev).get("fd.sip"),))[0]
    try:
        ip = ipaddress.ip_address(dst if isinstance(dst, str) else "")
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def destination_text(ev: dict) -> str:
    port, proto = _port_proto(ev)
    return f"{_destination(ev)}:{port if _int(port, 0, 65535) else '?'}/{proto if proto in ('tcp', 'udp', 'icmp') else '?'}"


def _outside(ev: dict, ip: Any, nets: list) -> Optional[bool]:
    """Does this network event leave the allowlist? Private addresses count (lateral movement). ``None``: no address."""
    x = _extra(ev)
    if x.get("fd.type") == "unix" or x.get("fd.sockfamily") == "unix":
        return False
    if ip is None:
        return None
    if ip.is_loopback:
        return False
    at, by = _port_proto(ev)
    any_proto = by is None and _waited(ev) is not None       # not recorded: an approved partner that is down must not look like an attack
    return not any(ip.version == net.version and ip in net and at == port and (by == proto or any_proto) for net, port, proto in nets)


def _strong_signal(ev: dict) -> bool:
    # no exception for a process or file called "runc": those names are chosen by whoever starts the process
    return (ev["kind"] == "process_exec" and ev["attrs"].get("success") is not False
            and _runs_from_memfd(ev))


def _weak_signal(ev: dict) -> bool:
    if ev["kind"] != "process_exec" or ev["attrs"].get("success") is False:
        return False
    x, exe, cmd = _extra(ev), ev["attrs"].get("exe"), ev["attrs"].get("cmdline")
    exe = exe if isinstance(exe, str) else ""
    base = exe.rsplit("/", 1)[-1]
    argv = cmd.split() if isinstance(cmd, str) else []
    return bool(exe.startswith("/dev/shm/") or x.get("proc.env[LD_PRELOAD]")
                or (base in _SHELLS and x.get("proc.stdin.type") == "pipe")
                or (_INLINE.fullmatch(base) and len(argv) > 1 and argv[1] in _INLINE_FLAGS))


def _counters(drops: Any, start: Any) -> list:
    return [drops if _int(drops, 0, 2 ** 64) else None, start if _int(start, 1, 2 ** 64) else None]


class _Telemetry:
    """What the sensor says about itself, per host. Indexed once, so that a question costs no scan of all events (D-305)."""

    def __init__(self, events: list):
        self.drops: dict = {}               # host -> times of drop alerts
        snaps: dict = {}
        for ev in events:
            x, host = _extra(ev), ev["attrs"].get("host")
            if not isinstance(host, str) or x.get("falco_source") != "internal":
                continue
            rule = ev["attrs"].get("falco_rule")
            if rule == RULE_DROP:
                self.drops.setdefault(host, []).append(ev["ts_ns"])
            elif rule == RULE_METRICS:
                snaps.setdefault(host, []).append((ev["ts_ns"], x.get(FIELD_DROPS), x.get(FIELD_START)))
        self.snaps: dict = {}               # host -> (times, unusable snapshots so far, changes so far)
        for times in self.drops.values():
            times.sort()
        for host, rows in snaps.items():
            rows.sort(key=lambda s: s[0])
            bad, moved, known = [0], [0], [None, None]
            for _, drops, start in rows:
                now = _counters(drops, start)
                bad.append(bad[-1] + (None in now))
                moved.append(moved[-1] + any(n is not None and k not in (None, n) for n, k in zip(now, known)))
                known = [k if n is None else n for n, k in zip(now, known)]
            self.snaps[host] = ([s[0] for s in rows], bad, moved)

    def state(self, host: str, lo: int, need: int, hi: int) -> str:
        """``"ok"`` only when the sensor PROVES it dropped nothing: two metrics snapshots around ``[lo, need]``, every one of them
        and of those up to the end of the window with the same drop counter and start time, and no drop alert in ``[lo, hi]``.
        ``"loss"``: it says that it lost events or restarted, also when the rest of the proof is missing (D-309). ``"unknown"``: it
        says nothing usable, which is not healthy."""
        drops = self.drops.get(host, [])
        if bisect_right(drops, hi) > bisect_left(drops, lo):
            return "loss"
        times, bad, moved = self.snaps.get(host, ([], [0], [0]))
        if not times:
            return "unknown"
        before, after, end = bisect_right(times, lo), bisect_left(times, need), bisect_left(times, hi)
        first = bisect_left(times, times[before - 1]) if before else 0
        last = bisect_right(times, times[min(max(after, end), len(times) - 1)])                      # snapshots first..last-1
        if moved[last] != moved[first + 1]:
            return "loss"
        return "ok" if before and after < len(times) and bad[last] == bad[first] else "unknown"


@dataclass(frozen=True)
class _Conn:
    ts: int
    event_id: str
    outside: Optional[bool]
    memfd: bool
    lineage: Optional[tuple]
    started: Optional[int]              # start time of the connecting process
    dst: tuple                          # (address or None, port, protocol)


def _connections(events: list, nets: list) -> dict:
    """``{(host, container): [connections that do not stay inside the allowlist, in time order]}``"""
    out: dict = {}
    for ev in events:
        host, cid = ev["attrs"].get("host"), ev["attrs"].get("container_id")
        if ev["kind"] not in NETWORK_KINDS or not isinstance(host, str) or not isinstance(cid, str):
            continue
        ip = _destination(ev)
        outside = _outside(ev, ip, nets)
        if outside is not False:
            x = _extra(ev)
            dst = (None, None, None) if ip is None else (ip, *map(str, _port_proto(ev)))
            out.setdefault((host, cid), []).append(
                _Conn(ev["ts_ns"], ev["event_id"], outside, _runs_from_memfd(ev), _lineage(ev),
                      x["proc.pid.ts"] if _int(x.get("proc.pid.ts"), 1, 2 ** 64) else None, dst))
    for conns in out.values():
        conns.sort(key=lambda c: (c.ts, c.event_id))
    return out


def _replacements(events: list) -> dict:
    """``{(host, container, pid): [times at which that process went on as a program that is not in memory]}``"""
    out: dict = {}
    for ev in events:
        pid = _extra(ev).get("proc.pid")
        if ev["kind"] == "process_exec" and ev["attrs"].get("success") is not False and not _runs_from_memfd(ev) and _int(pid, 1, 2 ** 31):
            out.setdefault((ev["attrs"].get("host"), ev["attrs"].get("container_id"), pid), []).append(ev["ts_ns"])
    for times in out.values():
        times.sort()
    return out


def _was_replaced(times: list, at: int, pid: int, c: _Conn) -> bool:
    """The memfd program of ``pid`` had already given way to another one when it, or the child that connects, came to life (D-309).
    A child whose start time is unknown counts as started afterwards."""
    k = bisect_left(times, at)
    if k == len(times) or times[k] > c.ts or pid not in (c.lineage[0], *c.lineage[1]):
        return False
    return c.lineage[0] == pid or c.started is None or c.started >= times[k]


def correlate(events: list, window_seconds: int, allowlist: Any) -> list:
    """Every A and B exec in a container as one ``Incident``; N may come before or after the exec. Then, as signal "N", every
    destination outside the allowlist that no exec explains (D-305): one per container and destination, never Critical."""
    nets, window = _networks(allowlist), window_seconds * NS
    telemetry, conns, replaced = _Telemetry(events), _connections(events, nets), _replacements(events)
    times = {key: [c.ts for c in v] for key, v in conns.items()}
    signals, pairs = [], {}
    for ev in events:
        key = (ev["attrs"].get("host"), ev["attrs"].get("container_id"))
        signal = "A" if _strong_signal(ev) else "B" if _weak_signal(ev) else None
        if signal is None or not isinstance(key[0], str) or not isinstance(key[1], str):
            continue
        at = times.get(key, [])
        near = (bisect_left(at, ev["ts_ns"] - window), bisect_right(at, ev["ts_ns"] + window))
        pairs[key] = pairs.get(key, 0) + near[1] - near[0]
        signals.append((ev, key, signal, near))
    out, explained = [], set()

    def add(key: tuple, signal: str, level: str, exec_id: Optional[str], net_id: Optional[str], lo: int, last: int, hi: int,
            flags: set, dsts: tuple = ()) -> None:
        health = telemetry.state(key[0], lo, last, hi)
        if health != "ok":
            flags.add("degraded")
        if health == "loss":                # events were lost just then: tell the reader, blinding the sensor is a known move
            flags.add("sensor_loss")
        out.append(Incident("inc-" + E.digest([*key, exec_id or net_id]), *key, signal, level, exec_id, net_id, last,
                            tuple(sorted(flags)), dsts))

    for ev, key, signal, (first, end) in signals:
        at, linked, flags, lineage, dsts = ev["ts_ns"], None, set(), _lineage(ev), {}
        crowded = pairs[key] > MAX_PAIRS
        gone = replaced.get((*key, lineage[0]), []) if signal == "A" and lineage else []
        for c in () if crowded else conns.get(key, [])[first:end]:
            related = _related(signal == "A", lineage, c.memfd, c.lineage)
            if related is False:
                continue
            if c.outside is None:
                flags.add("destination_missing")
            elif related is None:
                flags.add("lineage_incomplete")
            elif gone and not c.memfd and _was_replaced(gone, at, lineage[0], c):
                flags.add("program_replaced")
            else:
                explained.add(c.event_id)
                dsts.setdefault(c.dst, c.event_id)
                if linked is None or (abs(c.ts - at), c.event_id) < (abs(linked.ts - at), linked.event_id):
                    linked = c
        level = {("A", True): "critical", ("A", False): "high", ("B", True): "high", ("B", False): "log"}[signal, linked is not None]
        if crowded:
            flags.add("correlation_overflow")
            level = "high"
        add(key, signal, level, ev["event_id"], linked.event_id if linked else None, at - window,
            max(at, linked.ts) if linked else at, at + window, flags, tuple(dsts.values()))
    for key, rows in conns.items():
        alone: dict = {}
        for c in rows:
            # an unspecified address (0.0.0.0) reaches the container itself; libraries "connect" to it while they pick a route
            if c.event_id not in explained and not (c.dst[0] is not None and c.dst[0].is_unspecified):
                alone.setdefault(c.dst, []).append(c)
        for dst, group in alone.items():
            missing = dst[0] is None        # perhaps not even a network destination: recorded, not raised
            add(key, "N", "log" if missing else "high", None, group[0].event_id, group[0].ts - window, group[-1].ts,
                group[-1].ts + window, {"destination_missing"} if missing else set(), (group[0].event_id,))
    return out


def sensor_report(events: list, arrived: bool = False) -> tuple:
    """``({event id: host} of each sign that a sensor lost events or restarted, [usable metrics snapshots])``: what a person has to know even
    when nothing suspicious was recorded, because that may be the very thing that was lost (D-310). By identity and not by time, so that a
    late sign, or one from the future, hides no other (D-313). ``arrived``: the events are in the order the sensor wrote them, which holds
    when the clock is set back; their own times would then mix old and new snapshots (D-315)."""
    losses, usable, known = {}, [], {}
    for ev in events if arrived else sorted(events, key=lambda e: (e["ts_ns"], e["event_id"])):
        x, host, rule = _extra(ev), ev["attrs"].get("host"), ev["attrs"].get("falco_rule")
        if not isinstance(host, str) or x.get("falco_source") != "internal":
            continue
        if rule == RULE_DROP:
            losses[ev["event_id"]] = host
        elif rule == RULE_METRICS:
            now, before = _counters(x.get(FIELD_DROPS), x.get(FIELD_START)), known.get(host, (None, None))
            if any(n is not None and k not in (None, n) for n, k in zip(now, before)):
                losses[ev["event_id"]] = host
            if None not in now:
                usable.append(ev)
            known[host] = [k if n is None else n for n, k in zip(now, before)]
    return losses, usable


def unplaced(ev: dict) -> bool:
    """An exec or connection the sensor could not place in a container or on the host itself, or a program from memory outside any
    container. ``correlate`` is about containers and skips both, so somebody has to be told (D-310)."""
    if isinstance(ev["attrs"].get("container_id"), str) or ev["kind"] not in NETWORK_KINDS | {"process_exec"}:
        return False
    return ev["attrs"].get("in_container") is not False or _strong_signal(ev)


def host_status(events: list, incidents: list, rejected: int = 0) -> dict:
    """``{host: "incident" | "none" | "unknown"}``. A host without a match is ``none`` only when its telemetry proves that
    nothing was dropped between its first and last event, every event has its place and the ingest rejected no record; otherwise ``unknown``, which does
    not mean safe."""
    hosts: dict = {}
    lost = {ev["attrs"].get("host") for ev in events if unplaced(ev)}
    for ev in events:
        if isinstance(ev["attrs"].get("host"), str):
            hosts.setdefault(ev["attrs"]["host"], []).append(ev["ts_ns"])
    hit, telemetry = {i.host for i in incidents}, _Telemetry(events)
    return {h: "incident" if h in hit
            else "none" if not rejected and h not in lost and telemetry.state(h, min(t), max(t), max(t)) == "ok" else "unknown"
            for h, t in hosts.items()}


# ---- the gate (spec section 4) --------------------------------------------------------------------------------------
def _establish(request: dict, evidence: Any, policy: dict, allowlist: Any, at_ns: int) -> Incident:
    if not _keys(evidence, {"evidence_id", "event_ids", "artifacts"}):
        raise _NotEstablished
    events = load_events(evidence["artifacts"])
    rejected = [a.get("rejected") for a in evidence["artifacts"]]      # records the ingest refused (D-300: exit code stays 0)
    if not all(_int(n, 0, 10 ** 9) for n in rejected):
        raise _NotEstablished
    match = [i for i in correlate(events, policy["correlation_window_seconds"], allowlist)
             if i.incident_id == request["incident_id"]]
    if len(match) != 1 or match[0].level != "critical":
        raise _NotEstablished
    inc = match[0]
    if not {inc.exec_event_id, inc.network_event_id} <= set(evidence["event_ids"]):
        raise _NotEstablished
    if not inc.last_ns <= at_ns <= inc.last_ns + policy["max_evidence_age_minutes"] * 60 * NS:
        raise _NotEstablished
    return replace(inc, flags=tuple(sorted({*inc.flags, "input_incomplete"}))) if any(rejected) else inc


def _ttl_seconds(policy: dict, contract: Any) -> Optional[int]:
    """The TTL of the block, or ``None`` when the TTL or a field of the action contract is missing."""
    ttl = policy["limits"].get("ttl_default_minutes")
    if not (_keys(contract, {"reversible", "rollback", "destroys_evidence", "ttl_max_minutes", "zone_kinds"})
            and contract["reversible"] is True and contract["rollback"] == "ttl_expiry"
            and contract["destroys_evidence"] is False and _int(contract["ttl_max_minutes"], 1, 1440)
            and isinstance(contract["zone_kinds"], list) and contract["zone_kinds"]):
        return None
    cap = min(policy["limits"]["ttl_max_minutes"], contract["ttl_max_minutes"])
    return ttl * 60 if _int(ttl, 1, cap) else None


def _decide(raw: Any, evidence: Any, policy: Any, allowlist: Any, assets: Any, state: Any, at_ns: Any) -> Decision:
    _need(_int(at_ns, 1, 2 ** 63), "evaluation time")
    check_policy(policy)
    _networks(allowlist)
    check_assets(assets)
    check_state(state, at_ns)
    request = parse_request(raw)
    if request is None:
        return Decision(DENY, ("INVALID_REQUEST",))
    try:
        inc = _establish(request, evidence, policy, allowlist, at_ns)
    except _NotEstablished:
        return Decision(DENY, ("EVIDENCE_NOT_ESTABLISHED",))
    _need(state["host"] == inc.host, "state of another host")

    hits = set()
    asset = next((a for a in assets["assets"] if (a["host"], a["container_id"]) == (inc.host, inc.container_id)), None)
    contract = policy["actions"].get(request["action"])
    ttl = _ttl_seconds(policy, contract)
    if asset is None or asset["site_id"] != policy["site_id"] or iso_to_ns(asset["label_expires_at"]) <= at_ns:
        hits.add("ASSET_UNKNOWN")
    if asset is not None:              # an expired label is still recorded for the reader; it can only add refusals
        if asset["zone_kind"] == "ot" or asset["safety_critical"]:
            hits.add("OT_NEVER_AUTO")
        elif ttl is not None and asset["zone_kind"] not in contract["zone_kinds"]:
            hits.add("TARGET_UNSUPPORTED")
        if asset["zone_kind"] != "docker_lab":
            hits.add("NO_PLAYBOOK")
    box = next((c for c in state["containers"] if c["container_id"] == inc.container_id), None)
    if (box is None or not box["running"] or state["observed_at_ns"] < inc.last_ns
            or box["network_mode"] != "bridge" or box["networks"] != 1 or box["ipv6"]):
        hits.add("TARGET_UNSUPPORTED")
    if ttl is None:
        hits.add("NO_ROLLBACK")
    if {"degraded", "input_incomplete"} & set(inc.flags):
        hits.add("TELEMETRY_DEGRADED")
    if (len(set(state["active_containers"]) | {inc.container_id}) > policy["limits"]["max_active_blocks"]
            or state["blocks_last_hour"] + 1 > policy["limits"]["max_blocks_per_hour"]):
        hits.add("BLAST_RADIUS")
    reasons = tuple(code for code, _ in TABLE if code in hits)
    return Decision(VERDICT_OF[reasons[0]] if reasons else ALLOW, reasons or ("POLICY_SATISFIED",), inc.incident_id, inc.host,
                    inc.container_id, asset["asset_id"] if asset else None, asset["zone_id"] if asset else None, ttl, inc.flags)


def evaluate(request: Any, evidence: Any, policy: Any, allowlist: Any, assets: Any, state: Any, at_ns: Any) -> Decision:
    try:
        return _decide(request, evidence, policy, allowlist, assets, state, at_ns)
    except Exception:                           # fail closed: an error in the gate is never a permission
        return Decision(DENY, ("GATE_ERROR",))
