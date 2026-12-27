"""LAB ONLY: does the default deny hold on THIS machine's Docker? ``python3 lab/egress_gateway/selftest.py`` (no root, about 2 minutes).

Every "nothing arrives" is checked at the receiver, and the receiver is first shown to work (positive control). Exit 0 only when
every line passes. Uses only containers of the lab; needs the image ``falco-lab-target`` (any image with python3 will do).
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import time
from pathlib import Path

from box import tcp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
IMAGE = "falco-lab-target:latest"
BOX = (HERE / "box.py").read_text(encoding="utf-8")
FAILED = []


def sh(*args: str, stdin: "str | None" = None, ok: bool = True) -> str:
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=300)
    if ok and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)[:200]}: exit {p.returncode}: {p.stderr[-400:]}")
    return p.stdout.strip()


def lab(*args: str) -> str:
    return sh("bash", str(HERE / "labctl.sh"), *args)


def box(name: str, *args: str) -> str:
    return sh("docker", "exec", "-i", name, "python3", "-", *args, stdin=BOX, ok=False)


def address(name: str, net: str) -> str:
    return json.loads(sh("docker", "inspect", name))[0]["NetworkSettings"]["Networks"][net]["IPAddress"]


def received(name: str, marker: str) -> list:
    time.sleep(0.5)
    rows = [json.loads(x) for x in sh("docker", "logs", name).splitlines()]
    return [r for r in rows if marker in r.get("data", "")]


def check(what: str, good: bool, detail: object = "") -> None:
    print(f"{'PASS' if good else 'FAIL'}  {what}  [{detail}]", flush=True)
    if not good:
        FAILED.append(what)


def server(name: str, *extra: str) -> str:
    sh("docker", "run", "-d", "--name", name, "--network", "sgw-uplink", IMAGE, "python3", "-c", BOX, "serve", "8000", "8020", *extra)
    for _ in range(50):
        if "ready" in sh("docker", "logs", name):
            return address(name, "sgw-uplink")
        time.sleep(0.1)
    raise RuntimeError(f"{name} did not start")


def main() -> int:
    lab("down")
    lab("up")
    partner, collector = server("sgw-partner"), server("sgw-collector", "dns")
    sh("docker", "run", "-d", "--name", "sgw-outside", "--network", "sgw-uplink", IMAGE, "sleep", "infinity")
    for n in ("a1", "a2"):
        lab("app", n, IMAGE, "sleep", "infinity")
    a1, a2, gw = "sgw-a1", "sgw-a2", "sgw-gw"
    try:
        r = [box("sgw-outside", "tcp", collector, "8000", "ctl-t"), box("sgw-outside", "udp", collector, "8000", "ctl-u")]
        check("control: the collector logs TCP and UDP from a container without the gateway",
              len(received("sgw-collector", "ctl-t")) == 1 and len(received("sgw-collector", "ctl-u")) == 1, r)

        r = box(a1, "tcp", partner, "8000", "before")
        check("nothing approved: the partner is not reached", not received("sgw-partner", "before") and r == "refused", r)
        lab("open", "a1", partner, "tcp", "8000")
        r = box(a1, "tcp", partner, "8000", "approved")
        check("approved path works", r == "open" and len(received("sgw-partner", "approved")) == 1, r)

        r = [box(a1, "tcp", collector, "8000", "leak"), box(a1, "udp", collector, "8000", "leak"), box(a1, "tcp", partner, "8001", "leak"),
             box(a1, "udp", partner, "8000", "leak"), box(a2, "tcp", partner, "8000", "leak")]
        got = received("sgw-collector", "leak") + received("sgw-partner", "leak")
        check("other destination, port, protocol and container: nothing arrives", not got, r)

        sh("docker", "exec", "-d", a2, "python3", "-c", BOX, "serve", "8000", "8000")
        time.sleep(1)
        r = [box(a2, "tcp", "127.0.0.1", "8000", "x"), box(a1, "tcp", address(a2, a2), "8000", "x")]
        check("app to app: the other app listens and is not reached", r == ["open", "refused"], r)
        r = [float(box(a1, "wait", *to).split()[0]) for to in ((collector, "8000"), (partner, "8001"))]
        check("a program that waits for its connection is told no at once", max(r) < 1, r)

        hosts = {x.split("inet ")[1].split("/")[0] for x in sh("ip", "-4", "-o", "addr", "show").splitlines()} - {"127.0.0.1"}
        r = {h: box(a1, "tcp", h, "22", "x") for h in sorted(hosts)}
        here = {h: tcp(h, 22, "x") for h in hosts}          # "refused" is the gateway's answer now, so the port must be known to be open
        check("none of the host's own IPv4 addresses is reached (SSH port, open on each)",
              set(here.values()) == {"open"} and all(v == "refused" or v.startswith("no answer") for v in r.values()), [r, here])
        br = "br-" + json.loads(sh("docker", "network", "inspect", a1))[0]["Id"][:12]
        ll = [x.split("inet6 ")[1].split("/")[0] for x in sh("ip", "-6", "-o", "addr", "show", "dev", br, ok=False).splitlines() if "inet6 " in x]
        r = {h: box(a1, "tcp6", f"{h}%eth0", "22", "x") for h in ll}
        check("the host's IPv6 link address is not reached", all(v.startswith("no answer") for v in r.values()), r or "bridge has none")
        r = sh("docker", "exec", a1, "cat", "/proc/net/if_inet6", ok=False)
        check("no IPv6 address inside the app", not [x for x in r.splitlines() if not x.endswith(" lo")], r)

        caps = int(sh("docker", "exec", a1, "sh", "-c", "grep CapEff /proc/self/status").split()[1], 16)
        check("the app cannot change routes or forge packets (no NET_ADMIN, no NET_RAW)", not caps & (1 << 12 | 1 << 13), hex(caps))

        r = [box("sgw-outside", "dns", "ctl-dns.invalid", "127.0.0.11"), box(a1, "dns", "leak-dns.invalid", "127.0.0.11"),
             box(a1, "dns", "leak-dns.invalid", collector)]
        check("DNS: Docker's resolver asks nobody for the app, and no other resolver is reached",
              r[1] in ("rcode 2", "rcode 5") and r[2].startswith("no answer") and not received("sgw-collector", "leak-dns"), r)

        from sentinelai import v13_access, v13_access_snapshot
        snap = v13_access_snapshot.take(gw)
        paths = v13_access.open_paths(snap["ruleset"])
        src, dst = (int(ipaddress.IPv4Address(x)) for x in (address(a1, a1), partner))
        check("the change check reads exactly the one open path from the real gateway",
              paths == [((src, src), (dst, dst), "tcp", (8000, 8000))], paths)

        from sentinelai import v13_lab_executor
        cid = lambda name: json.loads(sh("docker", "inspect", name))[0]["Id"][:12]
        r = [v13_lab_executor._address(v13_lab_executor.docker, cid(n), gw) for n in (a1, a2, "sgw-outside", gw)]
        check("the executor finds the containers whose only way out is the gateway, and refuses one on the uplink",
              r == [address(a1, a1), address(a2, a2), None, None], r)
        sh("docker", "exec", gw, "nft", "add", "element", "inet", "sentinel_block", "blocked",
           f"{{ {address('sgw-outside', 'sgw-uplink')} timeout 20s }}")
        r = box("sgw-outside", "tcp", collector, "8000", "beside")
        check("control: a block in the gateway does not stop a container beside it", len(received("sgw-collector", "beside")) == 1, r)

        # an open session must end when its path is closed, and when its container is blocked
        for how in ("close", "block"):
            p = subprocess.Popen(["docker", "exec", "-i", a1, "python3", "-", "session", partner, "8000", "s-" + how, "6"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            p.stdin.write(BOX)
            p.stdin.close()
            time.sleep(2)
            if how == "close":
                lab("close", "a1", partner, "tcp", "8000")
            else:
                sh("docker", "exec", gw, "nft", "add", "element", "inet", "sentinel_block", "blocked", f"{{ {address(a1, a1)} timeout 5s }}")
            cut = time.time()
            p.wait(30)
            seen = [x["at"] for x in received("sgw-partner", "s-" + how)]
            check(f"open session stops on {how}", len(seen) >= 3 and max(seen) < cut + 0.5, f"{len(seen)} lines, last {max(seen or [0]) - cut:+.2f} s")
            if how == "close":
                lab("open", "a1", partner, "tcp", "8000")
        time.sleep(4)
        r = box(a1, "tcp", partner, "8000", "after-ttl")
        check("the block ends by itself", r == "open", r)

        sh("docker", "restart", "-t", "0", a1)
        r = box(a1, "tcp", partner, "8000", "restarted")
        check("restarted app: closed, even its approved path", not received("sgw-partner", "restarted"), r)
        lab("app", "a3", IMAGE, "sleep", "infinity")
        lab("open", "a3", partner, "tcp", "8000")
        r = [box("sgw-a3", "tcp", partner, "8000", "gw-up")]
        sh("docker", "kill", gw)
        r += [box("sgw-a3", "tcp", partner, "8000", "gw-down"), box("sgw-a3", "tcp", collector, "8000", "gw-down")]
        check("gateway killed: closed", r[0] == "open" and not received("sgw-partner", "gw-down") + received("sgw-collector", "gw-down"), r)
        sh("docker", "start", gw)
        r = [box("sgw-a3", "tcp", partner, "8000", "gw-back"), box("sgw-a3", "tcp", collector, "8000", "gw-back")]
        check("gateway started again without its rules: closed", not received("sgw-partner", "gw-back") + received("sgw-collector", "gw-back"), r)
    finally:
        lab("down")
    left = sh("docker", "ps", "-aq", "--filter", "name=^sgw-") + sh("docker", "network", "ls", "-q", "--filter", "name=^sgw-")
    check("rollback leaves no container and no network", not left, left)
    print(f"SELFTEST: {'PASS' if not FAILED else 'FAIL'} ({len(FAILED)} failed)")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
