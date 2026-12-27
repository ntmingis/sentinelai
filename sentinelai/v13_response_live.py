"""LAB ONLY: watch a growing Falco file, and for each Critical incident record evidence, ask the gate, and act on an ALLOW.

The fast check in memory only decides WHEN to ask. The verdict comes from the gate, which reads the evidence back from the ledger,
hashes it and correlates again. Nothing here can turn a refusal into an action. Whatever is refused is printed as an alert for a
person. A silent or shortened sensor file, a sensor that lost events or restarted, and one that no longer proves that it lost nothing
are alerts too, whether or not an attack was seen: blinding the sensor must not look like a quiet day.

The states of an attack, a block, a container and the sensor, and every allowed change, are in ``docs/LIVE_STATES_V13.md`` (D-313). The rule
behind them: no attack is finished unless its container was read back as blocked, or a person was told that it is not. What is not finished
is written down before anything else is done, so that it outlives a crash and a sensor file that was cut (D-315).
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from . import v13_access_snapshot as SNAP
from . import v13_event as E
from . import v13_gateway_budget as B
from . import v13_ingest_falco as FA
from . import v13_lab_executor as X
from . import v13_ledger as L
from . import v13_response_gate as G
from . import v13_response_log as R
from .v13_ingest_common import iso_from_ns

SETTLE_SECONDS = 5                 # how long to wait for the sensor to prove that it dropped nothing; also between two tries and two loss lines
SILENT_SECONDS = 10                # no line at all, metrics included
MAX_LINES = 200_000
TAIL_BYTES = 512
LEDGER_WAIT_MS = 1000
REVIEW_SECONDS = 1                 # how often everything in memory is looked at for what is suspicious but not Critical
TELL_SECONDS = 10                  # an attack without a decision is told to a person
REPEAT_SECONDS = 60                # between two lines about the same kind of thing; what comes in between is in the next one
BUSY_SECONDS = 4                   # no new piece of work for Docker is begun later than this in one tick
LOOK_SECONDS = 5                   # how often the gateway is asked for its block table; also between two tries of a decision that was not carried out
KEEP_UNSAID = 1000                 # lines that wait for room on the disk of the log
AFTER_REFUSAL_SECONDS = 30         # an ALLOW that could not be carried out used up a part of the hour's limit: do not ask again at once
REMIND_SECONDS, REMIND_MAX_SECONDS = 300, 3600
WAITING, COVERED, BLOCKED, TOLD = "WAITING", "COVERED", "BLOCKED", "TOLD"


@dataclass
class _Attack:
    since: int                     # when the wait for the sensor's proof began
    state: str = WAITING
    told: bool = False             # a person knows that it is not, or not surely, blocked
    again: int = 0                 # not before this time


@dataclass
class _Box:
    """What is left to say about a container when the lines of an attack are no longer in memory."""
    covered: bool = False          # something was only held back by a block
    open: bool = False             # a person was told, and nothing has ended it
    remind: int = 0
    gap: int = REMIND_SECONDS
    later: int = 0                 # the gate is not asked before this time
    pending: Optional[int] = None  # the time in the first line that nobody was told about yet; -1 when that is not known
    allowed: Optional[dict] = None # an ALLOW that nobody has carried out yet: tried again, so that no second one is needed (D-325)


def runtime(run: Callable, clock: Callable = time.time_ns, target: Optional[str] = None) -> dict:
    """The container snapshot the gate asks for. ``bridge`` is the driver of the network, whatever its name is. ``target`` is asked for by
    name when the list leaves it out (D-313)."""
    at = clock()
    nets = {n["Name"]: n for n in json.loads(run(["network", "inspect", *run(["network", "ls", "-q"]).split()]))}
    ids, boxes = run(["ps", "-q", "--no-trunc"]).split(), []
    found = json.loads(run(["inspect", *ids])) if ids else []
    if target is not None and not any(i.startswith(target) for i in ids):
        with contextlib.suppress(X.NoSuchObject):
            found += [c for c in json.loads(run(["inspect", target])) if c["State"]["Running"] is True]
    for c in found:
        rows = c["NetworkSettings"]["Networks"] or {}
        drivers = {nets[n]["Driver"] for n in rows if n in nets}
        boxes.append({"container_id": c["Id"][:12], "running": True, "networks": len(rows),
                      "network_mode": "bridge" if drivers == {"bridge"} else c["HostConfig"]["NetworkMode"],
                      "ipv6": any(nets[n]["EnableIPv6"] for n in rows if n in nets)})
    return {"host": run(["info", "--format", "{{.Name}}"]).strip(), "observed_at_ns": at, "containers": boxes}


def gateway_line(gateway: str) -> B.Line:
    return B.Line(gateway, X.CALL_SECONDS, f"table inet {X.TABLE}")


def over(line: B.Line) -> Callable:
    """``docker`` for the executor. What is meant for the kernel goes over a line that is open already: a container that fills the system disk keeps
    Docker from beginning a new one (D-325)."""
    def run(args: list) -> str:
        if args[0] != "exec":
            return X.docker(args)
        gateway = X.docker(["inspect", "--format", "{{.Id}}", args[1]]).strip()
        if line.to != gateway:                      # the name belongs to another container now: nothing may go into the old one
            line.end()
        try:
            if args[3] == "-j":
                return line.rules(gateway)
            line.nft(gateway, " ".join(args[3:]) + "\n")
            return ""
        except B.Refused:
            raise RuntimeError("exit 1") from None
        except (B.NotSet, SNAP.SnapshotError) as e:
            raise X.Unreachable(str(e)) from None
    return run


class Out:
    """The log. On a full disk its lines wait, the last thousand of them; what is given up is counted, and no line is torn (D-325)."""
    def __init__(self, fd: int):
        self.fd, self.rest, self.unsaid, self.lost = fd, b"", [], 0

    def say(self, line: str) -> None:
        self.unsaid.append(line)
        self.push()

    def push(self) -> None:
        try:
            while self.rest or self.lost or self.unsaid:
                if not self.rest:
                    line, count = (None, self.lost) if self.lost else (self.unsaid.pop(0), 0)
                    self.lost = 0
                    if line is None:
                        line = json.dumps({"at": iso_from_ns(time.time_ns()), "what": "LINES_NOT_WRITTEN", "count": count}, sort_keys=True)
                    self.rest = (line + "\n").encode("utf-8")
                self.rest = self.rest[os.write(self.fd, self.rest):]
        except OSError as e:
            if e.errno not in (errno.ENOSPC, errno.EDQUOT, errno.EIO):
                raise                               # nobody reads it any more: stop, as ever
            self.lost += max(0, len(self.unsaid) - KEEP_UNSAID)
            del self.unsaid[:-KEEP_UNSAID]


class Watcher:
    """``clock`` is the wall clock, for what is written down. ``mono`` decides everything that waits, limits or forgets: a clock step or a line
    with a wrong time must not stop anything (D-313)."""

    def __init__(self, led: L.Ledger, sensor: "str | Path", workdir: "str | Path", gateway: str, *, policy: dict, allowlist: dict,
                 assets: dict, run: Callable = X.docker, clock: Callable = time.time_ns, mono: Callable = time.monotonic_ns,
                 say: Callable = print):
        self.led, self.sensor, self.work, self.gateway = led, Path(sensor), Path(workdir), gateway
        led.conn.execute(f"PRAGMA busy_timeout={LEDGER_WAIT_MS}")       # the default is 30 s, and the sensor is not read meanwhile (D-315)
        self.policy, self.allowlist, self.assets = policy, allowlist, assets
        self.run, self.clock, self.mono, self.say = run, clock, mono, say
        self.window = policy["correlation_window_seconds"]
        # one snapshot before the window has to stay, so keep more than the window
        self.keep = (2 * self.window + 60) * G.NS
        self.offset, self.rest, self.first_read, self.serial = 0, b"", True, 0
        self.lines: list = []                       # (when it arrived, raw line, event or None when it could not be read, number)
        self.attacks: dict = {}                     # (host, container, time of the exec) -> _Attack, while its lines are in memory
        self.notices: dict = {}                     # kind of line -> (what was in it, when it was said)
        self.lines_due: dict = {}                   # (what, container, reason) -> the lines of this tick
        self.reviewed: Optional[int] = None
        self.began = self.last_line = mono()
        self.silent = False
        self.tail = b""                             # the last bytes that were read
        self.file: Optional[int] = None             # which file is read
        self.usable: dict = {}                      # number of a line -> host, for each usable snapshot in memory
        self.floor = 0                              # lines up to this number came before a cut and are no evidence
        self.looked = 0                             # the last line that was looked at for the list
        self.states: dict = {}                      # of the blocks, in the last tick
        self.ready, self.unready_told = True, False  # does the gateway answer, and was it said that it does not
        self.reached = self.next_look = self.began  # when it answered last, and when it is asked again
        self.last_look = False                      # these lines are about to be lost: say everything now
        self.saved, self.boxes = "", self._load()   # container -> _Box
        # seen by a watcher that died before it told anybody
        self.before = {c: b.pending for c, b in self.boxes.items() if b.pending is not None}

    def _alert(self, what: str, **fields: Any) -> None:
        self.say(json.dumps({"at": iso_from_ns(self.clock()), "what": what, **fields}, sort_keys=True))

    # ---- what outlives a restart ----
    def _load(self) -> dict:
        try:
            self.saved = (self.work / "open.json").read_text(encoding="utf-8")
            doc = json.loads(self.saved, object_pairs_hook=G.no_duplicate_keys)
            return {str(c): _Box(b["covered"] is True, b["open"] is True, self.began + REMIND_SECONDS * G.NS,
                                 pending=p if type(p := b.get("pending")) is int else -1 if p else None) for c, b in doc.items()}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._alert("OPEN_LIST_UNREADABLE")
            return {}

    def _save(self) -> None:
        self.boxes = {c: b for c, b in self.boxes.items() if b.covered or b.open or b.pending is not None or b.later > self.mono()}
        text = json.dumps({c: {"covered": b.covered, "open": b.open, "pending": b.pending} for c, b in self.boxes.items()
                           if b.covered or b.open or b.pending is not None}, sort_keys=True)
        if text != self.saved:
            try:
                tmp = self.work / "open.json.new"
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, self.work / "open.json")
                self.saved = text
            except OSError:
                if self._fresh(("list",), {self.mono()}, REPEAT_SECONDS):
                    self._alert("OPEN_LIST_NOT_WRITTEN")

    def _pending(self, first: dict) -> None:
        """Exactly these containers have something nobody was told about yet, and this is the time in its first line."""
        for cid in first:
            self._box(cid)
        for cid, box in self.boxes.items():
            box.pending = first.get(cid)

    def _seen(self, cid: str, ts: int) -> None:
        box = self._box(cid)
        box.pending = ts if box.pending is None else min(ts, box.pending)       # the EARLIEST nobody was told about, in whatever order they come

    def _box(self, cid: str) -> _Box:
        return self.boxes.setdefault(cid, _Box())

    def _left_open(self, cid: str) -> None:
        box = self._box(cid)
        if not box.open:
            box.open, box.gap, box.remind = True, REMIND_SECONDS, self.mono() + REMIND_SECONDS * G.NS
        box.covered = False

    # ---- reading ----
    def _read(self) -> None:
        with open(self.sensor, "rb") as f:
            st = os.fstat(f.fileno())
            f.seek(self.offset - len(self.tail))    # also when it was cut and filled up again between two reads
            if self.file not in (None, st.st_ino) or f.read(len(self.tail)) != self.tail:
                self._cut()
            self.file = st.st_ino
            f.seek(self.offset)
            data = f.read()
        self.offset += len(data)
        self.tail = (self.tail + data[-TAIL_BYTES:])[-TAIL_BYTES:]
        *whole, self.rest = (self.rest + data).split(b"\n")
        now, at = self.clock(), self.mono()
        for raw in whole:
            if raw.strip():
                plan = FA.build_plan(raw, hashlib.sha256(raw).hexdigest())
                ev = plan.events[0] if plan.events else None
                # at the start the file holds old lines: those arrived long ago. Later a line arrives when it is read, whatever time it carries
                age = max(0, now - ev["ts_ns"]) if ev and self.first_read else 0
                self.serial += 1
                self.lines.append((at - age, raw, ev, self.serial))
                self.last_line = at
                if ev and G.sensor_report([ev])[1]:
                    self.usable[self.serial] = ev["attrs"]["host"]
        gone = self._forget([x[0] < at - self.keep for x in self.lines])
        if self.first_read and gone:
            self._alert("EVENTS_NOT_JUDGED", why="before_start", count=gone)
        self.first_read = False
        if len(self.lines) > MAX_LINES:
            self._alert("SENSOR_FLOOD", dropped=self._forget([n < len(self.lines) - MAX_LINES for n in range(len(self.lines))]))

    def _forget(self, old: list) -> int:
        """Drop the marked lines, but for the last usable snapshot of each host among them: without one to compare with, a loss after a long gap
        would not be seen (D-315). Returns how many are gone."""
        if not any(old):
            return 0
        last = {self.usable[x[3]]: x[3] for x, o in zip(self.lines, old) if o and x[3] in self.usable}
        before, keep = len(self.lines), set(last.values())
        self.lines = [x for x, o in zip(self.lines, old) if not o or x[3] in keep]
        here = {x[3] for x in self.lines}
        self.usable = {n: h for n, h in self.usable.items() if n in here}
        return before - len(self.lines)

    def _cut(self) -> None:
        """The sensor file became shorter or is another one: nobody knows which lines are missing. Everything in memory is told now, because it
        may never be decided, and the file is read like at a start. What is in memory stays, to see a loss across the cut, but it is no evidence for
        a block: the sensor has to prove itself anew (D-315)."""
        self._alert("SENSOR_FILE_CUT")
        self.last_look = True
        self._sensor()
        for key, a in self.attacks.items():
            if a.state == WAITING:
                self._not_blocked(key, a, "sensor_file_cut")
        self._flush()
        self._review(self.states)
        self.last_look = False
        self.offset, self.rest, self.tail, self.first_read = 0, b"", b"", True
        self.floor = self.serial
        self.began = self.mono()

    def _fresh(self, kind: tuple, present: set, seconds: int) -> set:
        """What of ``present`` was not said yet, when a line of this kind may be said now. The rest waits for the next line; nothing is forgotten."""
        said, when = self.notices.get(kind, (set(), None))
        new, at = present - said, self.mono()
        if not new or (when is not None and at - when < seconds * G.NS and not self.last_look):
            return set()
        self.notices[kind] = set(present), at
        return new

    def _sensor(self) -> None:
        """What the sensor says about itself, and what nobody could judge. Needs no Docker and comes before everything that does."""
        now, at = self.clock(), self.mono()
        losses, usable = G.sensor_report([ev for _, _, ev, _ in self.lines if ev], arrived=True)
        hosts: dict = {}
        for event_id, host in losses.items():
            hosts.setdefault(host, set()).add(event_id)
        for host, ids in sorted(hosts.items()):
            if self._fresh(("loss", host), ids, SETTLE_SECONDS):
                self._alert("SENSOR_LOST_EVENTS")
        came = {ev["event_id"]: t for t, _, ev, _ in self.lines if ev}
        age = min([at - self.began, *(max(at - came[ev["event_id"]], now - ev["ts_ns"]) for ev in usable)])
        if not self.silent and age > self.window * G.NS and self._fresh(("proof",), {at}, 3 * self.window + 60):
            self._alert("SENSOR_PROVES_NOTHING", for_seconds=age // G.NS)
        odd: dict = {("unreadable", None): {n for _, _, ev, n in self.lines if ev is None}}
        for _, _, ev, n in self.lines:
            if ev and G.unplaced(ev):
                odd.setdefault(("unplaced", ev["attrs"].get("host")), set()).add(n)
        for kind, ids in odd.items():
            new = self._fresh(kind, ids, REPEAT_SECONDS)
            if new:
                self._alert("EVENTS_NOT_JUDGED", why=kind[0], count=len(new))

    def _critical(self) -> list:
        """``(key, incident)`` for each Critical in memory. The key names the exec itself, because ids change with the file."""
        hot = {(ev["attrs"].get("host"), ev["attrs"].get("container_id")) for _, _, ev, _ in self.lines if ev and G._strong_signal(ev)}
        if not hot:
            return []
        events = sorted((ev for _, _, ev, n in self.lines if ev and n > self.floor and self._concerns(ev, hot)), key=lambda e: (e["ts_ns"], e["event_id"]))
        by_id = {ev["event_id"]: ev for ev in events}
        return [((i.host, i.container_id, by_id[i.exec_event_id]["ts_ns"]), i)
                for i in G.correlate(events, self.window, self.allowlist) if i.level == "critical"]

    def _review(self, states: dict) -> None:
        """Say once per container and signal what is suspicious and will not be blocked: a program from memory without a connection
        that could be linked, or a connection to an address nobody approved."""
        at = self.mono()
        events = sorted((ev for _, _, ev, _ in self.lines if ev), key=lambda e: (e["ts_ns"], e["event_id"]))
        by_id = {ev["event_id"]: ev for ev in events}
        came = {ev["event_id"]: t for t, _, ev, _ in self.lines if ev}
        number = {ev["event_id"]: n for _, _, ev, n in self.lines if ev}
        found: dict = {}
        torn: dict = {}
        waits: dict = {}
        unsaid: list = []
        self._left_by_the_last_watcher({(ev["attrs"].get("container_id"), ev["ts_ns"]) for ev in events}, states)
        for i in G.correlate(events, self.window, self.allowlist):
            first = i.exec_event_id or i.network_event_id
            age = at - came[first]
            if i.level == "critical":
                attack = self.attacks.get((i.host, i.container_id, by_id[first]["ts_ns"]))
                if attack and attack.state == WAITING and not attack.told:
                    unsaid.append(i)
                elif not attack and (number[first] > self.floor) != (number[i.network_event_id] > self.floor):
                    torn.setdefault((i.host, i.container_id), set()).add(by_id[first]["ts_ns"])
                    waits.setdefault((i.host, i.container_id), []).append(i)
                continue
            if i.level != "high":
                continue
            if age < SETTLE_SECONDS * G.NS and not self.last_look:
                unsaid.append(i)
                continue
            if states.get(i.container_id) == "on":  # said when the block ends, if it is still in memory; if not, the container is
                if age > self.keep - 2 * SETTLE_SECONDS * G.NS:
                    self._box(i.container_id).covered = True
                continue
            # a connection is known by where it goes, so that a program that asks again and again is one thing
            name = i.exec_event_id or tuple(G.destination_text(by_id[n]) for n in i.destination_event_ids)
            found.setdefault((i.host, i.container_id, i.signal), {})[name] = i
        for key, rows in found.items():
            new = self._fresh(("suspicious", *key), set(rows), REPEAT_SECONDS)
            if new:
                mine = [i for name, i in rows.items() if name in new]
                to = list({G.destination_text(by_id[n]): None for i in mine for n in i.destination_event_ids})
                self._alert("SUSPICIOUS", container_id=key[1], signal=key[2], destinations=to[:G.MAX_NAMED], more_destinations=len(to[G.MAX_NAMED:]),
                            flags=sorted({f for i in mine for f in i.flags}),
                            attack_at=iso_from_ns(by_id[mine[0].exec_event_id or mine[0].network_event_id]["ts_ns"]))
            else:
                unsaid += [i for name, i in rows.items() if name not in self.notices[("suspicious", *key)][0]]
        # one half of an attack came before a cut and the other after it: no evidence for a block, but nobody may miss it (D-317)
        for key, ids in torn.items():
            if states.get(key[1]) == "on":
                self._box(key[1]).covered = True
            elif new := self._fresh(("torn", *key), ids, REPEAT_SECONDS):
                self._alert("NOT_BLOCKED", container_id=key[1], attacks=len(new), attack_at=iso_from_ns(min(new)), reason="sensor_file_cut")
                self._left_open(key[1])
            else:                                   # they wait for the next line
                unsaid += waits[key] if ids - self.notices[("torn", *key)][0] else []
        # a cut takes the oldest lines away, so when the first line of all this is still there after a restart, the others are too
        lines = sorted((number[e], i.container_id, by_id[e]["ts_ns"]) for i in unsaid for e in (i.exec_event_id, *i.destination_event_ids) if e)
        self._pending({cid: ts for _, cid, ts in reversed(lines)})

    def _left_by_the_last_watcher(self, here: set, states: dict) -> None:
        """What is still in the file is judged like anything else. For the rest this is the last chance to say something. The line itself has to be
        there: another line of the same container proves nothing (D-317)."""
        for cid, _ in sorted(self.before.items() - here):
            if states.get(cid) == "on":
                self._box(cid).covered = True
            else:
                self._alert("NOT_BLOCKED", reason="evidence_gone", container_id=cid)
                self._left_open(cid)
        self.before = {}

    @staticmethod
    def _concerns(ev: dict, hot: set) -> bool:
        return ((ev["attrs"].get("host"), ev["attrs"].get("container_id")) in hot
                or (ev["attrs"].get("extra") or {}).get("falco_source") == "internal")

    def _handle(self, key: tuple, attack: _Attack) -> Optional[bool]:
        """Ask the gate and act on an ALLOW. True when the container was read back as blocked, None when it is tried again. Evidence is every line of that container and of the sensor itself; lines nobody could read are kept, so the gate counts them."""
        raw = b"".join(line + b"\n" for _, line, ev, n in self.lines
                       if n > self.floor and (ev is None or self._concerns(ev, {key[:2]})))
        path = self.work / (hashlib.sha256(raw).hexdigest() + ".jsonl")
        path.write_bytes(raw)
        canon = FA.ingest_file(self.led, path).canonical_sha256
        events = [json.loads(x) for x in self.led.get_artifact(canon).split(b"\n") if x]
        by_id = {e["event_id"]: e for e in events}
        inc = next(i for i in G.correlate(events, self.window, self.allowlist)
                   if i.level == "critical" and by_id[i.exec_event_id]["ts_ns"] == key[2])
        now, evidence_id = self.clock(), "evd-" + E.digest([canon, inc.incident_id])
        if self.led.conn.execute("SELECT 1 FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone() is None:
            self.led.add_evidence(evidence_id=evidence_id, claim_id="clm-" + inc.incident_id[4:],
                                  event_ids=[inc.exec_event_id, inc.network_event_id], artifact_refs=[canon],
                                  derivation=G.CORRELATION_VERSION, extractor_version="live/1", status="supported",
                                  created_at=iso_from_ns(now))
        state = runtime(self.run, self.clock, inc.container_id)
        out = R.decide(self.led, request=E.canonical_json({"incident_id": inc.incident_id, "action": G.ACTIONS[0]}), source="rule",
                       evidence_id=evidence_id, policy=self.policy, allowlist=self.allowlist, assets=self.assets, runtime=state,
                       at_ns=self.clock())
        base = {"container_id": inc.container_id, "record_id": out["record_id"], "attack_at": iso_from_ns(key[2])}
        if out["verdict"] != G.ALLOW:
            self._alert("NEEDS_A_PERSON", verdict=out["verdict"], reasons=out["reasons"], **base)
            return False
        self._box(inc.container_id).allowed = {"base": base, "last_ns": inc.last_ns, "until": self.mono() + X.MAX_DECISION_AGE_SECONDS * G.NS}
        return self._carry_out(attack, inc.container_id)

    def _carry_out(self, attack: _Attack, cid: str) -> Optional[bool]:
        """Act on the ALLOW this container has. ``None``: nobody reached the gateway, so it is tried again."""
        box = self._box(cid)
        base = box.allowed["base"]
        try:
            res = X.execute(self.led, base["record_id"], self.gateway, run=self.run, clock=self.clock)
        except X.Refused as e:
            again = str(e) == "gateway_unreadable"
            if not (again and attack.told):
                self._alert("NOT_BLOCKED", reason=str(e), **base)
            if not again:
                box.allowed = None
            box.later = self.mono() + (LOOK_SECONDS if again else AFTER_REFUSAL_SECONDS) * G.NS
            return None if again else False
        last_ns, box.allowed = box.allowed["last_ns"], None
        self._alert("BLOCKED" if res["outcome"] == "applied" else "BLOCK_FAILED", outcome=res["outcome"], error=res["error"],
                    seconds_after_connection=round((res["at_ns"] - last_ns) / G.NS, 3), **base)
        if res["outcome"] == "applied":
            return True
        box.later = self.mono() + AFTER_REFUSAL_SECONDS * G.NS
        # the change or the answer got lost; the kernel's own no is final
        return None if res["error"] == X.UNREACHABLE or (res["outcome"], res["error"]) == ("outcome_unknown", None) else False

    def _ask_gateway(self) -> None:
        """Can a block be set now? Asked also when there is no attack: whoever cannot block has to say so before it is needed (D-325)."""
        at = self.mono()
        self.next_look, why = at + LOOK_SECONDS * G.NS, ""
        try:
            X.blocked(self.run, self.gateway)
            self.ready = True
        except X.ODD as e:
            self.ready, why = False, f"{type(e).__name__}: {e}"[:200]
        if self.ready:
            self.reached = at
            if self.unready_told:
                self.unready_told = False
                self.notices.pop(("gateway",), None)
                self._alert("AUTO_BLOCK_READY")
        elif at - self.reached >= TELL_SECONDS * G.NS and self._fresh(("gateway",), {at}, REPEAT_SECONDS):
            self.unready_told = True
            self._alert("AUTO_BLOCK_NOT_READY", for_seconds=(at - self.reached) // G.NS, why=why)

    def _tell(self, what: str, key: tuple, **fields: Any) -> None:
        """One line per tick, container and reason, with the number of attacks: a payload started in a loop must not flood the reader."""
        self.lines_due.setdefault((what, key[1], *fields.values()), [fields, []])[1].append(key[2])

    def _flush(self) -> None:
        for (what, cid, *_), (fields, at) in self.lines_due.items():
            self._alert(what, container_id=cid, attacks=len(at), attack_at=iso_from_ns(min(at)), **fields)
        self.lines_due.clear()

    # ---- the states of docs/LIVE_STATES_V13.md ----
    def _not_blocked(self, key: tuple, attack: _Attack, reason: str) -> None:
        if not attack.told:
            self._tell("NOT_BLOCKED", key, reason=reason)
        attack.told = True
        self._left_open(key[1])

    def _attack(self, key: tuple, a: _Attack, flags: tuple, states: dict, busy: Callable) -> None:
        """One step of an attack whose lines are in memory. ``states`` says ``on`` or ``unknown``; anything else is ``off``."""
        cid, at = key[1], self.mono()
        block = states.get(cid, "off")
        if block == "on":
            if a.state in (WAITING, TOLD):
                # a payload started again and again in a blocked container must not use up the blocks other containers may need
                a.state, a.told, self._box(cid).covered = COVERED, False, True
                self._tell("ATTACK_CONTINUES_IN_BLOCKED_CONTAINER", key)
            return
        if block == "unknown":                      # neither handled nor dropped: asked again in the next tick
            if a.state == WAITING:
                self._not_blocked(key, a, "block_state_unknown")
            return
        if a.state == COVERED:                      # the block ended, the payload may still be there
            a.state, a.since = WAITING, at
        if a.state != WAITING:
            return
        if at - a.since >= TELL_SECONDS * G.NS:
            self._not_blocked(key, a, "undecided")
        if at < max(a.again, self._box(cid).later) or busy() or ("degraded" in flags and at - a.since < SETTLE_SECONDS * G.NS):
            return                                  # the next metrics snapshot may still prove that nothing was dropped
        if self.ready or at >= self.next_look:
            self._ask_gateway()
        if not self.ready:                          # the gate is not asked: each ALLOW uses up a part of the hour's limit
            self._not_blocked(key, a, "gateway_unreadable")
            return
        box = self._box(cid)
        if box.allowed and at >= box.allowed["until"]:
            box.allowed = None                      # too old to be carried out
        try:
            done = self._carry_out(a, cid) if box.allowed else self._handle(key, a)
        except (L.LedgerError, StopIteration, OSError, *X.ODD) as e:
            self._not_blocked(key, a, f"error:{type(e).__name__}")
            a.again = self.mono() + SETTLE_SECONDS * G.NS
            if box.allowed:                         # the next attack of this container does not ask for another one either
                box.later = a.again
            return
        if done:
            a.state, states[cid] = BLOCKED, "on"
        elif done is None:                          # stays WAITING for as long as its lines are in memory
            a.told = True
            self._left_open(cid)
        else:
            a.state, a.told = TOLD, True
            self._left_open(cid)

    def _containers(self, states: dict, busy: Callable) -> None:
        """What is left when the lines of an attack are gone, and the reminder of what is still open."""
        at, due = self.mono(), []
        waiting = {key[1] for key, a in self.attacks.items() if a.state == WAITING}
        for cid, box in self.boxes.items():
            block = states.get(cid, "off")
            if block == "on" and box.open:
                box.open, box.covered = False, True
            elif block == "off" and box.covered and cid not in waiting:
                self._alert("NOT_BLOCKED", reason="evidence_gone", container_id=cid)
                self._left_open(cid)
            if box.open and at >= box.remind:
                due.append(cid)
        for n, cid in enumerate(due):
            if busy():                              # a Docker that hangs: the rest is due in the next tick (D-315)
                due = due[:n]
                break
            box = self.boxes[cid]
            if X.gone(self.run, cid):
                box.open = box.covered = False
                self._alert("ATTACK_CLOSED", container_id=cid, reason="container_gone")
            else:
                box.gap = min(2 * box.gap, REMIND_MAX_SECONDS)
                box.remind = at + box.gap * G.NS
        still = [cid for cid in due if self.boxes[cid].open]
        if still:
            self._alert("STILL_OPEN", container_ids=still)

    def tick(self) -> None:
        began = self.mono()
        busy = lambda: self.mono() - began > BUSY_SECONDS * G.NS
        self._read()
        if (began - self.last_line > SILENT_SECONDS * G.NS) != self.silent:
            self.silent = not self.silent
            self._alert("SENSOR_SILENT" if self.silent else "SENSOR_BACK")
        review = self.reviewed is None or began - self.reviewed >= REVIEW_SECONDS * G.NS
        if review:
            self.reviewed = began
            self._sensor()
        now = dict(self._critical())
        for key in now:
            self.attacks.setdefault(key, _Attack(began))
        # written down before Docker is asked for anything: this program may be killed (D-315). For each container it is the first line that belongs to
        # it, a program or a connection before it: a cut takes the oldest lines away (D-318)
        news = [(key[1], key[2]) for key in now if self.attacks[key].state == WAITING and not self.attacks[key].told]
        news += [(ev["attrs"]["container_id"], ev["ts_ns"]) for _, _, ev, n in self.lines
                 if n > self.looked and ev and G._strong_signal(ev) and isinstance(ev["attrs"].get("container_id"), str)]
        since: dict = {}
        for cid, ts in news:
            since[cid] = min(ts, since.get(cid, ts))
        for _, _, ev, _ in self.lines if since else ():
            cid = ev["attrs"].get("container_id") if ev else None
            if cid in since and (ev["ts_ns"] >= since[cid] and G._strong_signal(ev)
                                 or ev["kind"] in G.NETWORK_KINDS and ev["ts_ns"] >= since[cid] - self.window * G.NS):
                self._seen(cid, ev["ts_ns"])
        self.looked = self.serial
        self._save()
        states, unchecked, unwritten, readable = {}, [], [], True
        try:                                        # first: a block whose time is over must not hide a new attack (D-310)
            done = X.maintain(self.led, run=self.run, clock=self.clock, unchecked=unchecked, states=states, late=busy, unwritten=unwritten)
            closed = [(rec, X.container_of(self.led, rec["record_id"])) for rec in done]
        except (L.LedgerError, OSError):
            closed, readable = [], False
        if (unwritten or not readable) and self._fresh(("ledger",), {began}, REPEAT_SECONDS):
            self._alert("LEDGER_NOT_WRITTEN", record_ids=sorted(unwritten), readable=readable)
        if not readable:                            # then nobody knows what is blocked
            states = dict.fromkeys({key[1] for key in self.attacks} | set(self.boxes), "unknown")
        for rec, cid in closed:
            why = rec.get("reason") or rec.get("outcome")
            self._alert("BLOCK_" + rec["stage"].upper(), record_id=rec["record_id"], container_id=cid, detail=why)
            if why != "container_gone" and states.get(cid) != "on" and not self._box(cid).covered:
                self._left_open(cid)                # nobody has stopped the program there, and this line says that the block is over
        self._save()
        for record_id in unchecked:
            if self._fresh(("unchecked", record_id), {began}, 3 * self.window + 60):
                self._alert("BLOCK_NOT_VERIFIED", record_id=record_id)
        if self.mono() >= self.next_look and not busy():
            self._ask_gateway()
        for key, a in list(self.attacks.items()):
            if key in now:
                self._attack(key, a, now[key].flags, states, busy)
                continue
            if a.state == WAITING and states.get(key[1]) == "on":
                self._box(key[1]).covered = True
            elif a.state == WAITING:
                self._not_blocked(key, a, "evidence_gone")
            del self.attacks[key]
        self._flush()
        if review:
            self._review(states)
        self._containers(states, busy)
        self._save()
        self.states = states
        self.notices = {k: v for k, v in self.notices.items() if self.mono() - v[1] <= (3 * self.window + 60) * G.NS}


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.v13_response_live", description=__doc__.splitlines()[0])
    for opt in ("--ledger", "--sensor", "--workdir", "--gateway", "--policy", "--allowlist", "--assets"):
        ap.add_argument(opt, required=True)
    ap.add_argument("--interval", type=float, default=0.25)
    a = ap.parse_args(argv)
    docs = {n: json.loads(Path(getattr(a, n)).read_text(encoding="utf-8"), object_pairs_hook=G.no_duplicate_keys)
            for n in ("policy", "allowlist", "assets")}
    led, line, out = L.Ledger(a.ledger), gateway_line(a.gateway), Out(1)
    try:
        w = Watcher(led, a.sensor, a.workdir, a.gateway, run=over(line), say=out.say, **docs)
        while True:
            w.tick()
            out.push()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0
    except (OSError, RuntimeError) as e:            # stop loudly: a watcher that cannot read its sensor protects nothing
        print(f"live: STOPPED: {e}", file=sys.stderr)
        return 1
    finally:
        line.end()
        led.close()


if __name__ == "__main__":
    sys.exit(main())
