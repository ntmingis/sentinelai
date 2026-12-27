"""LAB ONLY: hold every approved path to the number of bytes a person signed for it (D-318).

The kernel does the counting and the refusing, in table ``inet sentinel_budget`` of the gateway. This program only decides which paths have an entry
there, and starts a new count when a new period begins. It reads the approvals from the ledger, and gives an entry to a path only while the
change check (``v13_access``) says MATCH. When it does not run, nothing fills up again, and after half a minute nothing goes out.

The kernel lets an approved path out only for ``TERM_SECONDS`` after the ledger was last read well (D-324): one more table, which this program makes
again after each good reading and which refuses everybody when the time is over. So a program that is dead, stopped or waiting for a disk or for
Docker closes the gateway by doing nothing, and the entries are still there when it comes back. A ledger that could not take a revocation now, because
its disk is full or read-only, counts as one that was not read. It is read from a copy in memory, and nothing is written to its disk.

One amount belongs to one approval: all paths and containers under it share it. The name of the kernel's counter carries the number of the period,
counted from ``not_before``. A file remembers which period was begun and how much was used, and is written BEFORE the kernel is asked. So a counter
that is gone, changed or runs backwards is known, and its period counts as used up. So does every period that is running when the file cannot be
read: ``*`` in the new file says when that was.

Taking away and giving are two things (D-320). At every look, before anything is written or asked, each entry goes that is not all of this: its path
is in the first table; its counter is the one the file knows, not smaller; its approval is in force; and the last judgement gave it to this path. Whether
an approval is in force needs only the ledger, not Docker and not the first table. Only giving needs the file and a complete judgement. After ten
minutes without one no path keeps an entry, and after one minute when the ledger does not say what is in force: it cannot be read, or its signatures
cannot be checked (D-321, D-322).

The file also has the head of the ledger. A ledger that is shorter than it was, or another one, may have lost a revocation: then no approval is in
force and nothing is let out until a person says which head is right (``--ledger-head``, from ``v13_access_cli check``).

When two readings in a row say that the table itself is gone or has another form, the gateway is closed for everybody with one more table that
refuses all. The kernel does that only while the table is still the one that was read, so a policy that a person loads in the meantime is not closed.
This program never takes the closing table away: a person loads the policy again. Only one of these programs may run for a gateway.

Bytes are whole packets as the gateway sees them: headers, repeats, and the acknowledgements of a download count too.
What it cannot stop: whatever stays below the amount, again in every period, and up to twice the amount around the turn of a period. It does not
know what the bytes mean.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import select
import stat
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

from . import v13_access as A
from . import v13_access_cli as C
from . import v13_access_log as LOG
from . import v13_access_snapshot as SNAP
from . import v13_ledger as L
from .v13_ingest_common import iso_from_ns
from .v13_response_gate import no_duplicate_keys

CLOSED = "sentinel_closed"
CLOSE = f"add table inet {CLOSED}\nadd chain inet {CLOSED} forward {{ type filter hook forward priority -20; policy drop; }}\n"
# in front of CLOSE, in the same change: "create" fails when there is a table of this name, and then the kernel does nothing at all
IF_GONE = f"create table inet {A.BUDGET}\ndelete table inet {A.BUDGET}\n"
# "timeout" counts without the clock of the machine; "meta time" ends the term also when this change reaches the kernel late
TERM = "sentinel_term"
TERM_IS = f"""add table inet {TERM}
delete table inet {TERM}
table inet {TERM} {{
  set checked {{ type nf_proto; flags timeout; elements = {{ ipv4 timeout %ds }} }}
  chain forward {{
    type filter hook forward priority 5; policy accept;
    meta time >= %d counter drop
    meta nfproto != @checked counter drop
  }}
}}
"""
EMPTY = f"flush map inet {A.BUDGET} {A.BUDGETS}\n"          # no path has an entry; the counters stay
JUDGE_SECONDS = 10                 # between two looks at the approvals
TERM_SECONDS = 30                  # from the beginning of a good reading of the ledger; three of them fit in it
FIRST_SECONDS = 15                 # a term after an end: only until the ledger was read once more
# in front of a change of the term: the kernel takes nothing of the change when the term has ended or nobody began one
GOES_ON = f"delete element inet {TERM} checked {{ ipv4 }}\n"
KEEP_SECONDS = 600                 # so long an entry stays without a complete judgement; nothing is filled up meanwhile
UNCHECKED_SECONDS = 60             # and so long when it is the ledger that does not say what is in force: a revocation may be waiting there
REPEAT_SECONDS = 60
AGAIN_SECONDS = 600
NEAR = 0.8
HEAD = "#"                         # in the file, beside the approvals: no approval has such a name
# doubts of the change check that do not touch the judgement of a single path
_SOFT = {"revocation_in_doubt", "containers_not_controlled"}


class NotSet(Exception):
    """The file could not be written, or nobody knows whether the kernel took the change."""


class Refused(NotSet):
    """The kernel took nothing of the change: it does all of it or nothing."""


class Look(NamedTuple):
    """One reading of the gateway. ``paths`` is None when the table of the amounts is gone (``handle`` None) or has another form. The kernel gives a
    table that is made again a new handle. ``open`` is what the first table lets through, ``None`` when that one is gone or has another form."""
    rules: str
    handle: Any
    open: Optional[set]
    paths: Optional[dict]
    held: Optional[dict]


# in the gateway, for as long as the program lives: the number of bytes, and then a change that is so long. 0 asks for the rules,
# all of them or one table
SERVE = """while read -r size; do
  if [ "$size" = 0 ]; then nft -j list %s 2>/dev/null; else text=$(head -c "$size"; echo x); printf %%s "${text%%x}" | nft -f - 2>/dev/null; fi
  printf '\\n=%%s\\n' "$?"
done"""


class Line:
    """One ``docker exec`` that stays. A new one needs room on the system disk, and a container can take all of it: then nothing could be read or closed
    any more (measured, D-324). An answer that does not come in time ends it, and the next question begins a new one."""
    def __init__(self, gateway: str, seconds: float = 10, what: str = "ruleset"):
        self.serve = SERVE % what
        self.gateway, self.seconds, self.p, self.rest, self.to = gateway, seconds, None, b"", ""

    def end(self) -> None:
        p, self.p, self.rest = self.p, None, b""
        if p is not None:
            p.kill()
            for f in (p.stdin, p.stdout):
                with contextlib.suppress(OSError):
                    f.close()
            p.wait()

    def ask(self, text: str = "") -> tuple:
        """``(exit code, what nft said)``; ``OSError`` when nobody knows."""
        data, until = text.encode("ascii"), time.monotonic() + self.seconds
        if self.p is not None and self.p.poll() is not None:
            self.end()
        try:
            if self.p is None:
                self.to = SNAP._docker(["inspect", "--format", "{{.Id}}", self.gateway]).strip()
                self.p = subprocess.Popen(["docker", "exec", "-i", self.to, "sh", "-c", self.serve], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, bufsize=0)
                os.set_blocking(self.p.stdin.fileno(), False)
            left, mark = b"%d\n" % len(data) + data, b"\n="
            while True:
                at = self.rest.find(mark)
                end = self.rest.find(b"\n", at + 1) if at >= 0 else -1
                if end >= 0:
                    said, code, self.rest = self.rest[:at], int(self.rest[at + len(mark):end]), self.rest[end + 1:]
                    return code, said.decode("utf-8", "replace")
                r, w, _ = select.select([self.p.stdout], [self.p.stdin] if left else [], [], max(0.0, until - time.monotonic()))
                if not r and not w:
                    raise TimeoutError("no answer")
                if w:
                    left = left[os.write(self.p.stdin.fileno(), left):]
                if r:
                    more = os.read(self.p.stdout.fileno(), 1 << 16)
                    if not more:
                        raise ConnectionError("the gateway ended it")
                    self.rest += more
        except (OSError, ValueError, SNAP.SnapshotError) as e:
            self.end()
            raise e if isinstance(e, OSError) else ConnectionError("not an answer") from None

    def rules(self, gateway: str) -> str:
        if gateway != self.gateway and not self.to.startswith(gateway):
            self.end()                                  # Docker says that the name belongs to another container now
        for again in (True, False):                     # reading twice does no harm: the old one may have ended with a gateway that was started again
            try:
                code, said = self.ask()
                break
            except OSError as e:
                if not again or isinstance(e, TimeoutError):
                    raise SNAP.SnapshotError(f"gateway: {type(e).__name__}") from None
        if code != 0:
            raise SNAP.SnapshotError(f"gateway: nft exit {code}")
        return said

    def nft(self, gateway: str, text: str) -> None:
        try:
            code, _ = self.ask(text)
        except OSError as e:
            raise NotSet(type(e).__name__) from None
        if code != 0:
            raise Refused(f"nft: exit {code}")

    def docker(self, args: list) -> str:
        """For the snapshot: all as ever, only the rules come over this line."""
        return self.rules(args[1]) if args[0] == "exec" else SNAP._docker(args)


def _mount(path: str) -> tuple:
    """``(device, mount point)`` of the file system that holds ``path``, also where this user may not look."""
    path, best = os.path.realpath(path), ("", "")
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        row = line.split(" ")
        at = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), row[4])
        if (path == at or path.startswith(at.rstrip("/") + "/")) and len(at) >= len(best[1]):      # the later one of two at the same place lies on top
            best = row[2], at
    return best


BLOCK = "/sys/dev/block"


def _node(path: str) -> Optional[str]:
    """The number of a disk or of a part of one; ``None`` for anything else."""
    with contextlib.suppress(OSError):
        st = os.stat(path)
        if stat.S_ISBLK(st.st_mode):
            return f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
    return None


def _below(device: str, mount: Callable) -> tuple:
    """What this file system lies on, all the way down: the numbers of the disks, and the files that are used as a disk."""
    todo, disks, files = [device], set(), []
    while todo:
        if (d := todo.pop()) in disks:
            continue
        disks.add(d)
        at = Path(os.path.realpath(f"{BLOCK}/{d}"))
        with contextlib.suppress(OSError):
            files.append((at / "loop" / "backing_file").read_text(encoding="utf-8", errors="surrogateescape").rstrip("\n"))
            todo.append(mount(files[-1])[0])
        for other in (*at.glob("slaves/*/dev"), *([at.parent / "dev"] if (at / "partition").exists() else [])):
            todo.append(other.read_text(encoding="ascii").strip())
    return disks, files


def _holds(source: str, path: str) -> bool:
    """Is ``path`` this file, or anywhere under this directory? Also when the same directory has another name here."""
    for p in (Path(path), *Path(path).parents):
        with contextlib.suppress(OSError):
            if str(p) == source or os.path.samefile(p, source):
                return True
    return False


def apart(ledger: str, *, docker: Callable = SNAP._docker, mount: Callable = _mount) -> Optional[str]:
    """Why a container could fill or change the disk of this ledger; ``None`` when none that runs now can (D-324). Whoever may talk to Docker or is
    privileged is root on this machine and is not meant here."""
    own = mount(ledger)[0]
    disks, files = _below(own, mount)
    files = [os.path.realpath(p) for p in (ledger, *files)]
    for root in (docker(["info", "--format", "{{.DockerRootDir}}"]).strip(), "/var/lib/containerd"):       # newer versions keep the images there
        if mount(root)[0] == own:
            return f"it is on the disk of the containers ({root})"
    for c in SNAP._running(docker):
        for m in c.get("Mounts") or []:
            source = os.path.realpath(m.get("Source") or "/")
            if m.get("RW") and m.get("Type") in ("bind", "volume") and (mount(source)[0] == own or any(_holds(source, p) for p in files)):
                return f"container {c['Id'][:12]} may write to its disk ({source})"
        for d in (c.get("HostConfig") or {}).get("Devices") or []:
            if _node(d["PathOnHost"]) in disks:
                return f"container {c['Id'][:12]} was given its disk ({d['PathOnHost']})"
    return None


def name_of(grant_id: str, period: int) -> str:
    return f"g{hashlib.sha256(grant_id.encode('utf-8')).hexdigest()[:24]}_{period}"


def _key(path: tuple) -> str:
    src, dst, proto, ports = path
    span = lambda v, of: "-".join(dict.fromkeys(str(of(x)) for x in v))
    return f"{span(src, ipaddress.IPv4Address)} . {span(dst, ipaddress.IPv4Address)} . {proto} . {span(ports, int)}"


def _path(row: dict) -> tuple:
    ends = lambda text: tuple(int(ipaddress.IPv4Address(x)) for x in (text.split("-") * 2)[:2])
    return ends(row["src"]), ends(row["dst"]), row["proto"], tuple(row["port"])


def _inside(new: tuple, old: tuple) -> bool:
    """The kernel refuses ``new`` while ``old`` is there, and all of the change with it: the first or the last corner of ``new`` lies in ``old``."""
    dims = [(new[i], old[i]) for i in (0, 1, 3)]
    return new[2] == old[2] and any(all(o[0] <= n[end] <= o[1] for n, o in dims) for end in (0, 1))


def in_order(paths: Any) -> list:
    """An entry only after all that lie in it. There is such an order for every set that the first table holds: the kernel asks the same there."""
    left, out = sorted(paths), []
    while left:
        k = next((k for k in left if not any(n != k and _inside(n, k) for n in left)), left[0])
        left.remove(k)
        out.append(k)
    return out


def around(new: list, there: list) -> list:
    """The entries that must go out and in again, in the same change, so that the new ones find room."""
    move, left = list(new), list(there)
    for n in move:                                  # grows while it is read: what goes in again needs room, too
        found = [k for k in left if _inside(n, k)]
        move += found
        left = [k for k in left if k not in found]
    return move[len(new):]


def alone(*names: str) -> list:
    """Hold these names for as long as the program lives; ``OSError`` when another one has them. Not a file: a full disk must not matter, and nothing
    is left behind by a program that was killed."""
    out = []
    for n in names:
        out.append(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        try:
            out[-1].bind("\0sentinel_budget_" + hashlib.sha256(n.encode("utf-8")).hexdigest())
        except OSError:
            for s in out:
                s.close()
            raise
    return out


class Budget:
    def __init__(self, gateway: str, judge: Callable, state: Path, *, read: Optional[Callable] = None,
                 take: Optional[Callable] = None, nft: Optional[Callable] = None, mono: Callable = time.monotonic,
                 clock: Callable = time.time_ns, say: Callable = print, head: Optional[str] = None, room: Callable = lambda: None):
        line = Line(gateway)
        self.gateway, self.judge, self.file, self.read, self.nft = gateway, judge, state, read or line.rules, nft or line.nft
        self.take = take or (lambda g: SNAP.take(g, settled=True, docker=line.docker))
        self.mono, self.clock, self.say, self.room = mono, clock, say, room
        self.until: Optional[str] = None            # when the kernel ends the last term
        self.ends = float("inf")                    # the same by our own count: a change that came late must not make a term longer than it is
        self.ended = False                          # that was seen, so what is read from now on may begin one again
        self.rows: list = []                        # the approved paths of the last judgement that worked
        self.others: list = []                      # and the open ones that it did not approve
        self.force: Optional[dict] = None           # approval in force -> its amount, from the ledger alone
        self.head: Optional[str] = None             # how far the ledger was read
        self.stored: Optional[str] = None           # and how far the file says
        self.unsaid: list = []                      # what could not be said yet
        self.judged = self.tried = None             # when that was, and when the last one was tried
        self.unchecked: Optional[float] = None      # since when the ledger does not say what is in force
        self.read_at = self.began = mono()
        self.gone = False                           # the table was not there at the last reading
        self.lines: dict = {}
        known = self._load()
        self.head = head or self.head               # what a person says now counts more than what the file remembers
        self.known = {"*": [clock() // A.NS, 0]} if known is None else known           # approval -> [period, bytes used]
        self.saved = known is not None
        if not self.saved:                          # every period that runs now is over, also for a path that is only opened later
            self._alert("BUDGET_FILE_UNUSABLE")
            try:
                self._save(self.known)
            except NotSet:
                pass                                # tried again, and told, at the first look

    def _alert(self, what: str, **fields: Any) -> None:
        self.unsaid.append(json.dumps({"at": iso_from_ns(self.clock()), "what": what, **fields}, sort_keys=True))
        self._speak()

    def _speak(self) -> None:
        """A log on a full disk must not end the program: what cannot be said waits, the last thousand lines of it (D-320)."""
        try:
            while self.unsaid:
                self.say(self.unsaid[0])
                del self.unsaid[0]
        except (OSError, ValueError):
            del self.unsaid[:-1000]

    def _due(self, about: Any, seconds: float) -> bool:
        now = self.mono()
        if about in self.lines and now - self.lines[about] < seconds:
            return False
        self.lines[about] = now
        return True

    def _load(self) -> Optional[dict]:
        try:
            doc = json.loads(self.file.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)
            head = doc.pop(HEAD, None) if isinstance(doc, dict) else None
            ok = isinstance(doc, dict) and (head is None or isinstance(head, str) and LOG.HEAD.fullmatch(head) is not None) and all(isinstance(v, list) and len(v) == 2 and all(type(x) is int and x >= 0 for x in v) for v in doc.values())
            self.head = self.stored = head if ok else None
            return doc if ok else None
        except (OSError, ValueError, RecursionError):
            return None

    def _save(self, known: dict) -> None:
        part = self.file.with_name(self.file.name + ".part")
        try:
            with open(part, "w", encoding="utf-8") as f:
                f.write(json.dumps({**known, **({HEAD: self.head} if self.head else {})}, sort_keys=True))
                f.flush()
                os.fsync(f.fileno())
            os.replace(part, self.file)
            if os.name == "posix":                  # the new name too must last through a power loss
                d = os.open(self.file.parent, os.O_RDONLY)
                try:
                    os.fsync(d)
                finally:
                    os.close(d)
        except OSError as e:
            raise NotSet(f"{self.file.name}: {type(e).__name__}") from None
        self.known, self.saved, self.stored = known, True, self.head

    def _look(self) -> Look:
        rules, bad = self.read(self.gateway), "the ruleset of the gateway is not complete"
        try:
            items = [(kind, x) for item in json.loads(rules, object_pairs_hook=no_duplicate_keys)["nftables"] for kind, x in item.items()]
            mine = [(kind, x) for kind, x in items if x.get("family") == "inet" and x.get("name" if kind == "table" else "table") == A.BUDGET]
            handles = [x["handle"] for kind, x in mine if kind == "table"]
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise SNAP.SnapshotError(bad) from None
        if len(handles) != bool(mine) or "metainfo" not in dict(items):
            raise SNAP.SnapshotError(bad)
        try:
            got = A.budgets(rules)
        except A._Unknown:
            got = None
        try:
            open_ = set(A.open_paths(rules))
        except A._Unknown:
            open_ = None
        return Look(rules, handles[0] if handles else None, open_, *(got or (None, None)))

    def _stale(self, now: float) -> bool:
        return (now - (self.began if self.judged is None else self.judged) >= KEEP_SECONDS
                or self.unchecked is not None and now - self.unchecked >= UNCHECKED_SECONDS)

    def tick(self) -> None:
        now = self.mono()
        self._speak()
        try:
            look = self._look()
            if look.paths is None or look.open is None:
                look = self._look()                 # one answer that misses something must not cut everybody off
        except SNAP.SnapshotError as e:
            if now - self.read_at > A.MIN_PERIOD / 6 and self._due("unread", REPEAT_SECONDS):
                self._alert("BUDGET_NOT_READ", reason=str(e), all_refused_from=self.until)
            if self._stale(now) and self._due("empty", REPEAT_SECONDS):
                try:
                    self.nft(self.gateway, EMPTY)
                except NotSet:
                    pass                            # nothing works, and that is told above
            return
        self.read_at = now
        try:
            if f'"{CLOSED}"' in look.rules and self._due("closed", REPEAT_SECONDS):
                self._alert("GATEWAY_CLOSED")
            if look.paths is None:
                self._close(look)                   # again each time: whoever took the first table away may take the closing one too
                return
            self.gone = False
            look = self._take_away(look, now)       # with what is known already: this waits for nothing
            if self._judge_due(now) or f'"{TERM}"' not in look.rules:             # gone with a policy that was loaded: nothing may open without it
                self.tried, since = now, self.unchecked
                for _ in range(3):                  # after an end: that it has ended, a short one, the whole one
                    asked = self.mono()
                    why = self._ask_ledger()
                    look = self._take_away(look, now)       # before Docker is asked, which may take long; and so the snapshot shows what is left
                    why = why or self._ask_room(since)
                    if why or self._prolong(asked):         # only when what is not in force any more is really out of the kernel: otherwise all closes
                        break
                why = why or self._judge(now)
                look = self._take_away(look, now)
                self._tell_judgement(why, now)
            if self.judged is not None and not self._stale(now):
                self._hold(look, now)
        except NotSet as e:
            if self._due("set", REPEAT_SECONDS):
                self._alert("BUDGET_NOT_SET", reason=str(e), all_refused_from=self.until)

    def _prolong(self, asked: float) -> bool:
        """The kernel may let approved paths out for another while, counted from the beginning of the reading that found them in force. A term that has
        ended does not go on: somebody may have revoked after that reading, and who saw the path closed must not see it open again. A reading that began
        after the end may begin a short one, and the next reading makes it whole. Not covered: a revocation between that reading and the short term it
        begins. Then the path is open once more until the next reading, 0.2 s when the review of ba118cd forced it. ``False``: read once more."""
        first = self.ended
        left = int((FIRST_SECONDS if first else TERM_SECONDS) - (self.mono() - asked))
        if left <= 0:
            return True                             # too old for anything; the next look asks again
        end, ends = self.clock() // A.NS + left + 1, self.mono() + left     # not before the timeout, which the kernel looks at when a term is to go on
        try:
            if not first and self.mono() >= self.ends:
                raise Refused("it has ended")
            self.nft(self.gateway, ("" if first else GOES_ON) + TERM_IS % (left, end))
        except Refused:
            if first:
                raise
            self.ended = True
            return False
        self.until, self.ends, self.ended = A.iso(end * A.NS), ends, False
        return not first

    def _take_away(self, look: Look, now: float) -> Look:
        """THE rule (D-320): what is not wholly in order goes, now. Nothing is written first, and nothing is given here."""
        open_, stale = look.open or set(), self._stale(now)
        self.rows = [p for p in self.rows if _path(p) in open_ and (self.force is None or p["grant_id"] in self.force)]
        gave = {_path(p): p["grant_id"] for p in self.rows}
        mine = {name_of(g, period): (g, used) for g, (period, used) in self.known.items()}

        def good(k: tuple, n: str) -> bool:
            g, used = mine.get(n, (None, 0))
            return (g is not None and k in open_ and not stale and look.held[n][1] >= used
                    and (self.force is None or self.force.get(g) == look.held[n][0]) and (self.judged is None or gave.get(k) == g))
        bad = [k for k, n in look.paths.items() if not good(k, n)]
        if bad:
            self.nft(self.gateway, "".join(f"delete element inet {A.BUDGET} {A.BUDGETS} {{ {_key(k)} }}\n" for k in bad))
        return look._replace(paths={k: n for k, n in look.paths.items() if k not in bad})

    def _close(self, look: Look) -> None:
        due = self._due("gone", REPEAT_SECONDS)
        if due or not self.gone:
            self._alert("BUDGET_TABLE_GONE", changed=look.handle is not None)
        self.gone = True
        try:
            # a table of another form is taken away: whatever it was, all is refused now, and its counters count as lost anyway
            self.nft(self.gateway, (IF_GONE if look.handle is None else f"delete table inet handle {look.handle}\n") + CLOSE)
        except Refused:
            try:
                if self._look().paths is not None:
                    return                          # a person loaded the policy in the meantime
            except SNAP.SnapshotError:
                pass
            raise

    def _running(self, p: dict) -> int:
        return (self.clock() - p["period_from_ns"]) // (p["period_seconds"] * A.NS)

    def _judge_due(self, now: float) -> bool:
        turn = any(self._running(p) > self.known.get(p["grant_id"], (-1,))[0] for p in self.rows)       # a new period needs a judgement of now
        return self.tried is None or now - self.tried >= JUDGE_SECONDS or turn or self.unchecked is not None or self.ended    # the term runs: ask at each look

    def _ask_ledger(self) -> list:
        """Which approvals are in force? Without Docker and without the gateway. No answer, for WHATEVER reason, starts the minute (D-322)."""
        self.unchecked = self.tried if self.unchecked is None else self.unchecked
        try:
            report, self.head = self.judge(None, self.head)
        except LOG.Changed as e:                    # a revocation may be missing in it: nothing is in force (D-320)
            self.force = {}
            if self._due("ledger", REPEAT_SECONDS):
                self._alert("LEDGER_CHANGED", reason=str(e), what_to_do="compare the head of the ledger with the one noted elsewhere; start again with --ledger-head when it is right")
            return [str(e)]
        except (L.LedgerError, sqlite3.Error, OSError) as e:
            return [str(e)]
        if report["in_force"] is None:
            return report["unknown"]
        self.force, self.unchecked = report["in_force"], None
        return []

    def _ask_room(self, since: Optional[float]) -> list:
        """Could the next revocation be stored? If not, whoever revokes must not find the path open: as if the ledger had not been read (D-324)."""
        try:
            self.room()
        except OSError as e:
            self.unchecked = self.tried if since is None else since
            return [f"the ledger cannot take a revocation: {type(e).__name__} {e.errno}"]
        return []

    def _judge(self, now: float) -> list:
        try:
            report, self.head = self.judge(self.take(self.gateway), self.head)
        except SNAP.SnapshotError as e:             # a container that ends while it is read is no news: at once again, and told when it lasts
            self.tried = None
            return [] if now - (self.began if self.judged is None else self.judged) < 2 * JUDGE_SECONDS else [str(e)]
        except (L.LedgerError, sqlite3.Error, OSError) as e:
            return [str(e)]
        if why := sorted(set(report["unknown"]) - _SOFT):
            return why
        self.judged, self.rows = now, [p for p in report["paths"] if p["verdict"] == "MATCH"]
        self.others = [p for p in report["paths"] if p["verdict"] != "MATCH"]
        return []

    def _tell_judgement(self, why: list, now: float) -> None:
        if why and self._due("judge", REPEAT_SECONDS):
            self._alert("BUDGET_NOT_JUDGED", reason=why, all_refused_from=self.until)
        for p in self.others if self.judged == now else []:
            if self._due((p["src"], p["dst"], p["proto"], *p["port"]), AGAIN_SECONDS):
                self._alert("BUDGET_NONE", container_id=p["container_id"], destination=_key(_path(p)).split(" . ", 1)[1], verdict=p["verdict"],
                            reasons=p["reasons"], grant_id=p["grant_id"])

    def _hold(self, look: Look, now: float) -> None:
        """Bring the table in line: first the file, then the kernel in one step."""
        paths, held, fresh, start = look.paths, look.held, self.judged == now, self.known
        known, want, make, lost = dict(start), {}, {}, []
        for g, (period, used) in known.items():     # also of those that have no open path now
            name = name_of(g, period)
            if name in held:
                known[g] = [period, max(used, held[name][1])]
        for p in self.rows:
            g, limit = p["grant_id"], p["max_bytes"]
            running = self._running(p)
            period, used = known.get(g, (-1, 0))
            if running > period and fresh:          # a clock that was set back does not begin a period a second time
                begun, name = p["period_from_ns"] + running * p["period_seconds"] * A.NS, name_of(g, running)
                if "*" in known and begun <= known["*"][0] * A.NS + A.NS:
                    known[g] = [running, limit]     # so whatever the kernel has is too little: lost, below
                elif name in held:                  # the answer of the kernel was lost, not the change
                    known[g] = [running, held[name][1]]
                else:
                    known[g] = [running, 0]
                    make[name] = limit, 0
                period, used = known[g]
            name = name_of(g, period)
            if period < 0:
                continue
            if name not in make and (name not in held or held[name][0] != limit or held[name][1] < used):
                known[g] = [period, limit]
                make[name] = limit, limit
                lost.append(p)
            want[_path(p)] = name
        drop = [k for k, n in paths.items() if want.get(k) != n]
        add = [k for k, n in want.items() if paths.get(k) != n]
        stay = {n for k, n in paths.items() if k not in drop} | set(make)
        move = around(add, [k for k in paths if k not in drop])
        drop, add = drop + move, in_order(add + move)
        mine = {name_of(g, period) for g, (period, _) in known.items()}
        old = [n for n in held if n in make or n not in stay and n not in mine]
        text = "".join([*(f"delete element inet {A.BUDGET} {A.BUDGETS} {{ {_key(k)} }}\n" for k in drop),
                        *(f"delete quota inet {A.BUDGET} {n}\n" for n in old),
                        *(f"add quota inet {A.BUDGET} {n} {{ {limit} bytes used {used} bytes }}\n" for n, (limit, used) in make.items()),
                        *(f"add element inet {A.BUDGET} {A.BUDGETS} {{ {_key(k)} : \"{want[k]}\" }}\n" for k in add)])
        if known != self.known or not self.saved or self.stored != self.head:
            self._save(known)
        if text:
            try:
                self.nft(self.gateway, text)
            except Refused:
                if self._begun(look, [n for n in make if n not in held]):
                    raise                           # the kernel took it after all, or nobody knows: the period has begun
                self._save({g: known[g] if known[g][0] == v[0] else v for g, v in start.items()})      # so no period has begun
                raise
        self._tell(lost, known, want)

    def _begun(self, before: Look, new: list) -> bool:
        """After an error: may one of the new counters be there? What else somebody changed meanwhile does not matter (D-320)."""
        try:
            after = self._look()
        except SNAP.SnapshotError:
            return True
        return after.handle != before.handle or after.held is None or any(n in after.held for n in new)

    def _tell(self, lost: list, known: dict, want: dict) -> None:
        by: dict = {}
        for p in self.rows:
            by.setdefault(p["grant_id"], []).append(p)
        for g, rows in by.items():
            if _path(rows[0]) not in want:
                continue
            (period, used), limit = known[g], rows[0]["max_bytes"]
            waiting = sorted({x for p in rows for x in p["waiting"]})
            if used >= limit and waiting and self._due((g, period, *waiting), float("inf")):
                self._alert("BUDGET_WAITS", grant_id=g, waiting=waiting, what_to_do=f"nothing of these counts while {g} is in force: revoke it")
            what = "BUDGET_COUNT_LOST" if rows[0] in lost else "BUDGET_USED_UP" if used >= limit else "BUDGET_NEAR" if used >= NEAR * limit else None
            if what is None or (g, period, "BUDGET_COUNT_LOST") in self.lines or not self._due((g, period, what), float("inf")):
                continue
            self._alert(what, grant_id=g, container_ids=sorted({p["container_id"] for p in rows}), max_bytes=limit, used_bytes=min(used, limit),
                        destinations=[_key(_path(p)).split(" . ", 1)[1] for p in rows],
                        next_period=A.iso(rows[0]["period_from_ns"] + (period + 1) * rows[0]["period_seconds"] * A.NS))


def _open(ledger: str) -> L.Ledger:
    """A copy in memory. Somebody who writes at this moment is no reason to give up at once."""
    for again in (True, True, False):
        try:
            return L.Ledger.open_snapshot(ledger, temp="/dev/shm")
        except L.SnapshotError as e:
            if not again or e.reason != "ledger_changed_during_snapshot":
                raise
    raise AssertionError


def _write(line: str) -> None:
    """Without a buffer: one that could not be written stays full and fails again at the end of the program."""
    data = (line + "\n").encode("utf-8")
    while data:
        data = data[os.write(sys.stdout.fileno(), data):]


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.v13_gateway_budget", description=__doc__.splitlines()[0])
    for opt in ("--gateway", "--ledger", "--roster", "--root-key", "--assets", "--state"):
        ap.add_argument(opt, required=True)
    ap.add_argument("--first", action="store_true", help="begin a new state file; refused when there is one")
    ap.add_argument("--ledger-head", help="COUNT:HASH as printed by check: the ledger was replaced on purpose, and this is how far a person knows it")
    ap.add_argument("--interval", type=float, default=2.0)
    a = ap.parse_args(argv)

    if a.ledger_head is not None and LOG.HEAD.fullmatch(a.ledger_head) is None:
        ap.error("--ledger-head is COUNT:HASH, as printed by check")

    def judge(snapshot: Optional[dict], head: Optional[str]) -> tuple:
        # read again each time: a roster or a registry that a person changes counts at the next look
        try:
            kw = {"roster": {"payload": C._read(a.roster), "signature": C._read(a.roster + ".sig")}, "assets": C._json(a.assets),
                  "root_key": " ".join(C._read(a.root_key).split()[:2]), "snapshot": snapshot}
        except C.InputError as e:
            raise L.LedgerError(str(e)) from None
        led = _open(a.ledger)
        try:
            return LOG.look(led, expect_head=head, **kw)
        finally:
            led.close()
    try:
        name = SNAP._docker(["inspect", "--format", "{{.Name}}", a.gateway]).strip().lstrip("/")
    except SNAP.SnapshotError:
        name = a.gateway
    try:
        only = alone("gateway " + name, "state " + str(Path(a.state).resolve()))           # noqa: F841  held until the end
    except OSError:
        print(f"budget: another program holds {name} or {a.state}: two would lose each other's counts", file=sys.stderr)
        return 2
    try:
        with contextlib.suppress(L.IntegrityError, sqlite3.Error, L.MigrationError):       # told by the first look; it may be repaired meanwhile
            _open(a.ledger).close()
        why = apart(a.ledger)
    except (L.LedgerError, SNAP.SnapshotError, OSError) as e:
        why = str(e) or type(e).__name__
    if why:
        print(f"budget: {a.ledger}: {why}. The ledger needs a disk of its own that is mounted and that no container can write to", file=sys.stderr)
        return 2
    try:
        if a.first:
            with open(a.state, "x", encoding="utf-8") as f:
                f.write("{}")
    except OSError as e:
        print(f"budget: {a.state}: {type(e).__name__}", file=sys.stderr)
        return 2
    b = Budget(a.gateway, judge, Path(a.state), say=_write, head=a.ledger_head, room=lambda: L.has_room(a.ledger))
    try:
        while True:
            b.tick()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
