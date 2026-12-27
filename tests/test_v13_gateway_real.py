"""The policy of the gateway and the closing table in the REAL kernel (D-319), in a network namespace of their own: no root, nothing of the host is
touched. The fake kernel of the other tests knows nft only from the outside. Skipped where there is no nft or the kernel does not allow it."""
from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinelai import v13_access as A
from sentinelai import v13_gateway_budget as B
from sentinelai import v13_lab_executor as X
from sentinelai import v13_response_live as V
from tests import test_v13_access as T
from tests import test_v13_gateway_budget as F
from tests.test_v13_access import ip

POLICY = Path(__file__).resolve().parent.parent / "lab" / "egress_gateway" / "gateway.nft"
APP, OUT = ip(10, 9, 1), ip(10, 9, 3)
UNSHARE = ["unshare", "-rnm"]
SINK = r"""
import socket, threading
def one(c):
    n = 0
    while d := c.recv(65536):
        n += len(d)
        c.sendall(b"%d\n" % n)
def port(p):
    s = socket.socket()
    s.bind(("", p))
    s.listen(9)
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
for p in (8000, 8001):
    threading.Thread(target=port, args=(p,)).start()
"""
SEND = r"""
import socket, sys, time
port, left, hold = map(int, sys.argv[2:])
got = "0"
try:
    s = socket.create_connection((sys.argv[1], port), 1)
    s.settimeout(1)
    if hold:                                    # one byte now and one later, on the same connection
        s.sendall(b"x")
        s.recv(99)
        print("open", flush=True)
        time.sleep(hold)
        left = 1
    while left > 0:
        s.sendall(b"x" * min(left, 1000))
        left -= 1000
        got = s.recv(9999).split()[-1].decode()
except OSError:
    pass
print(got)
"""
# app - this namespace (the gateway) - out. "try PORT N" prints how many of N bytes arrived. Without /etc/protocols nft prints numbers, as in the lab
LAB = """set -e
mount --bind /dev/null /etc/protocols
ip link set lo up; echo 1 > /proc/sys/net/ipv4/ip_forward
unshare -n sleep 300 & a=$!; unshare -n sleep 300 & o=$!; s=
trap 'kill $a $o $s 2>/dev/null || true' EXIT
me=$(readlink /proc/self/ns/net)
until [ "$(readlink /proc/$a/ns/net)" != "$me" ] && [ "$(readlink /proc/$o/ns/net)" != "$me" ]; do sleep 0.05; done
join() {
  ip link add name $1 type veth peer name eth0 netns $2; ip addr add $3.1/24 dev $1; ip link set $1 up
  nsenter -t $2 -n sh -c "ip link set lo up; ip addr add $3.2/24 dev eth0; ip link set eth0 up; ip route add default via $3.1"
}
join va $a $APP; join vo $o $OUT
nsenter -t $o -n $PYTHON $D/sink.py & s=$!
try() { nsenter -t $a -n $PYTHON $D/send.py $OUT.2 $1 $2 ${3:-0}; }
n=0; until [ "$(try 8001 1)" = 1 ]; do n=$((n+1)); [ $n -lt 50 ]; sleep 0.1; done
"""


def possible() -> bool:
    if sys.platform != "linux" or not all(map(shutil.which, ("unshare", "nsenter", "nft", "ip"))):
        return False
    return subprocess.run([*UNSHARE, "nft", "list", "tables"], capture_output=True).returncode == 0


@unittest.skipUnless(possible(), "no nft, or no network namespace without root")
class Real(unittest.TestCase):
    def lines(self, script: str) -> list:
        with tempfile.TemporaryDirectory() as d:
            path = f"{APP}.2 . {OUT}.2 . tcp . 8000"
            for name, text in (("sink.py", SINK), ("send.py", SEND), ("gone.nft", B.IF_GONE + B.CLOSE), ("close.nft", B.CLOSE), ("empty.nft", B.EMPTY),
                               ("open.nft", f"add element inet sentinel_access allowed {{ {path} }}\n"),
                               ("take.nft", f"delete element inet sentinel_budget budgets {{ {path} }}\ndelete quota inet sentinel_budget q\n"),
                               ("give.nft", f'add quota inet sentinel_budget q {{ 20000 bytes used 0 bytes }}\nadd element inet sentinel_budget budgets {{ {path} : "q" }}\n')):
                Path(d, name).write_text(text, encoding="utf-8")
            p = subprocess.run([*UNSHARE, "bash", "-c", LAB + script], capture_output=True, text=True, timeout=120,
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "APP": APP, "OUT": OUT, "PYTHON": sys.executable, "D": d, "POLICY": str(POLICY)})
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        return p.stdout.splitlines()

    def test_the_closing_table_refuses_everything(self):
        """Also on a connection that is open already."""
        *got, rules = self.lines("""
try 8000 100
try 8000 0 3 > $D/held & c=$!
sleep 1
nft -f $D/gone.nft
try 8000 100; try 8001 100; wait $c; cat $D/held
nft -j list ruleset
""")
        self.assertEqual(got, ["100", "0", "0", "open", "0"])
        items = [(k, {x: v for x, v in i.items() if x != "handle"}) for row in json.loads(rules)["nftables"] for k, i in row.items() if k != "metainfo"]
        self.assertEqual(items, [("table", {"family": "inet", "name": "sentinel_closed"}),
                                 ("chain", {"family": "inet", "table": "sentinel_closed", "name": "forward", "type": "filter", "hook": "forward", "prio": -20, "policy": "drop"})])

    def test_the_closing_is_refused_while_there_is_a_policy(self):
        rules, *got = self.lines("""
count() { nft list tables | grep -c "$1" || true; }
nft -f $POLICY
nft -j list ruleset
nft -f $D/gone.nft 2>/dev/null || echo refused
{ echo "delete table inet handle 9999"; cat $D/close.nft; } | nft -f - 2>/dev/null || echo refused
count closed
h=$(nft -j list tables | $PYTHON -c 'import json,sys; print([t["table"]["handle"] for t in json.load(sys.stdin)["nftables"] if t.get("table",{}).get("name")=="sentinel_budget"][0])')
{ echo "delete table inet handle $h"; cat $D/close.nft; } | nft -f -
count closed; count budget
nft -f $D/gone.nft
nft -f $POLICY; count closed; count budget
""")
        self.assertEqual((A.open_paths(rules), A.budgets(rules)), ([], ({}, {})))
        self.assertEqual(got, ["refused", "refused", "0", "1", "0", "0", "1"])

    def test_close_believes_only_a_table_that_refuses(self):
        """D-321: labctl.sh itself, with a docker that hands everything to nft. Without the tables the kernel says "no such file" as well."""
        got = self.lines("""
mkdir $D/bin; cat > $D/bin/docker <<'E'
#!/bin/bash
if [ "$1" = inspect ]; then echo $APP.2; exit; fi
[ "$2" = -i ] && shift; shift 3; exec nft "$@"
E
chmod +x $D/bin/docker; export PATH=$D/bin:$PATH
close() { bash $(dirname $POLICY)/labctl.sh close x $OUT.2 tcp 8000 2>$D/err && echo closed || { echo no; grep -o "^NOT CLOSED: sentinel_[a-z]*" $D/err || cat $D/err; }; }
nft -f $POLICY; nft -f $D/open.nft; close; nft list set inet sentinel_access allowed | grep -c $APP || true
for t in access budget; do nft -f $POLICY; nft delete table inet sentinel_$t; close; done
nft delete table inet sentinel_access; close
nft -f $POLICY; nft 'chain inet sentinel_access forward { policy accept; }'; close
nft -f $POLICY; nft flush chain inet sentinel_budget forward; nft delete chain inet sentinel_budget forward; nft add chain inet sentinel_budget forward; close
nft -f $POLICY; nft flush chain inet sentinel_access forward; nft delete chain inet sentinel_access forward
nft 'add chain inet sentinel_access forward { type filter hook input priority 0; policy drop; }'; close
nft -f $POLICY; close
""")
        a, b = "NOT CLOSED: sentinel_access", "NOT CLOSED: sentinel_budget"
        self.assertEqual(got, ["closed", "0", "no", a, "no", b, "no", a, "no", a, "no", b, "no", a, "closed"])

    def test_the_changes_of_the_program_are_taken(self):
        """D-320: what it wrote for a network and then for hosts in it goes to the real kernel, each change as it was."""
        c = F.Amounts("test_an_approved_path_gets_its_amount_and_no_more")
        c.setUp()
        self.addCleanup(c.doCleanups)
        c.grants = [T.grant("g-2", dst=ip(10, 9, 3, 0) + "/24", max_bytes=700), T.grant(), T.grant("g-3", dst=F.DST2 + "/32")]
        c.wide, c.open = T.elem(dst={"prefix": {"addr": ip(10, 9, 3, 0), "len": 24}}), []
        for more in ([], [T.WEB], [T.WEB, F.DST2]):
            c.open = more
            c.go(10)
        self.assertEqual(len(c.k.log), 3)
        *got, rules = self.lines("nft -f $POLICY\n" + "".join(f"nft -f - <<'E' && echo taken\n{text}E\n" for text in c.k.log) + "nft -j list ruleset\n")
        self.assertEqual(got, ["taken"] * 3)
        paths, _ = A.budgets(rules)
        self.assertEqual(sorted(paths.values()), sorted(c.k.elems.values()))
        self.assertEqual(len(paths), 3)

    def test_the_term_ends_by_itself(self):
        """D-324: also on a connection that is open, without any program, and at once when the change came too late. Neither end needs the other."""
        term = lambda left, end: "nft -f - <<E\n" + B.TERM_IS.replace("%ds", f"{left}s").replace("%d", f"$(($(date +%s)+{end}))") + "E\n"
        *got, rules = self.lines(f"""
nft -f $POLICY; nft -f $D/open.nft; nft -f $D/give.nft
{term(30, 30)}
try 8000 100
{term(2, 30)}
try 8000 100; try 8000 0 3 > $D/held & c=$!
sleep 0.5; sleep 2; try 8000 100; wait $c; cat $D/held
{term(30, 2)}
try 8000 100; sleep 2.2; try 8000 100
{term(30, 0)}
try 8000 100
{term(30, 30)}
try 8000 100
nft -j list ruleset
""")
        self.assertEqual(got, ["100", "100", "0", "open", "0", "100", "0", "0", "100"])
        self.assertEqual((len(A.open_paths(rules)), len(A.budgets(rules)[0])), (1, 1))

    def test_a_term_goes_on_only_while_it_runs(self):
        """D-324: the kernel itself refuses to prolong a term that has ended, or that nobody began; and then nothing is changed."""
        term = lambda left, end, first="": "nft -f - 2>/dev/null <<E && echo 0 || echo 1\n" + first + B.TERM_IS.replace("%ds", f"{left}s").replace("%d", f"$(($(date +%s)+{end}))") + "E\n"
        got = self.lines(f"""
nft -f $POLICY; nft -f $D/open.nft; nft -f $D/give.nft
{term(30, 30, B.GOES_ON)}
{term(2, 30)}
{term(3, 30, B.GOES_ON)}
sleep 2.3; try 8000 100
sleep 1; try 8000 100
{term(30, 30, B.GOES_ON)}
try 8000 100
{term(30, 30)}
try 8000 100
""")
        self.assertEqual(got, ["1", "0", "0", "100", "0", "1", "0", "0", "100"])

    def test_the_line_of_the_watcher_blocks_and_takes_back(self):
        """D-325: the real table, the real shell loop, and the texts the executor writes; a third address is refused and the timeout is the kernel's own."""
        set_ = lambda verb, a, t="": f"{verb} element inet {X.TABLE} {X.SET} {{ {a}{t} }}\n"
        send = lambda text: f"{len(text)}\n{text}"
        ask = "0\n"
        text = "".join([ask, send(set_("add", APP + ".2", " timeout 900s")), ask, send(set_("add", APP + ".3", " timeout 2s")), send(set_("add", APP + ".4", " timeout 9s")), ask,
                        send(set_("delete", APP + ".2")), ask])
        out = "\n".join(self.lines(f"nft -f $POLICY\nsh -c {shlex.quote(V.gateway_line('gw').serve)} <<'E'\n{text}E\n"))
        said, codes = zip(*re.findall(r"(.*?)\n=(\d+)\n", out + "\n", re.DOTALL))
        self.assertEqual(list(codes), ["0", "0", "0", "0", "1", "0", "0", "0"])
        sets = [X.blocked(lambda _: said[i], "gw") for i in (0, 2, 5, 7)]
        self.assertEqual([sorted(s) for s in sets], [[], [APP + ".2"], [APP + ".2", APP + ".3"], [APP + ".3"]])
        self.assertTrue(895 <= sets[1][APP + ".2"] <= 900, sets)

    def test_an_amount_is_held_and_taken_back(self):
        *got, rules = self.lines("""
nft -f $POLICY; nft -f $D/open.nft
try 8000 100
nft -f $D/give.nft
try 8000 1000; try 8000 100000; try 8000 100
nft -f $D/take.nft; nft -f $D/give.nft
try 8000 100; try 8001 100
nft -f $D/empty.nft; try 8000 100
nft -j list ruleset
""")
        self.assertEqual(got[:2] + got[3:], ["0", "1000", "0", "100", "0", "0"])
        self.assertTrue(10_000 < int(got[2]) < 19_000, got[2])
        paths, held = A.budgets(rules)
        self.assertEqual((paths, list(held), held["q"][0], 100 < held["q"][1] < 1500), ({}, ["q"], 20000, True))


if __name__ == "__main__":
    unittest.main()
