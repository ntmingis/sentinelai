"""Read-only snapshot of reality for change assurance: the forward table of the gateway container and every running container.

Only ``docker ps``, ``docker inspect``, ``docker network inspect`` and ``docker exec GATEWAY nft -j list ruleset`` are run.
Whoever is root on the observed host can return a false answer; a hash does not change that.
"""
from __future__ import annotations

import json
import subprocess
import time
from typing import Any, Callable, Optional

SCHEMA = "access_snapshot_v1"
_MODE = "com.docker.network.bridge.gateway_mode_ipv4"      # any mode but "isolated" gives the host an address on the bridge


class SnapshotError(Exception):
    """Reality could not be read completely: there is no snapshot, and so no verdict."""


class Gone(SnapshotError):
    """Docker answered, but some of the containers it was asked about had ended by then. ``answer`` has the others."""


def _docker(args: list) -> str:
    try:
        p = subprocess.run(["docker", *args], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise SnapshotError(f"docker {args[0]}: {type(e).__name__}") from None
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0:
        said = [x.lower() for x in p.stderr.decode("utf-8", "replace").splitlines() if x.strip()]
        kind = Gone if args[0] == "inspect" and said and all("no such" in x for x in said) else SnapshotError
        e = kind(f"docker {args[0]}: exit {p.returncode}")
        e.answer = out
        raise e
    return out


def _running(docker: Callable) -> list:
    ids = sorted(docker(["ps", "-q", "--no-trunc"]).split())
    try:
        rows = docker(["inspect", *ids]) if ids else "[]"
    except Gone as e:                               # ended between the two commands: not running, and so not in the list (D-320)
        rows = e.answer
    return sorted(json.loads(rows), key=lambda c: c["Id"])


def _view(c: dict, nets: dict) -> dict:
    """The part of one container that decides what it can reach."""
    rows = c["NetworkSettings"]["Networks"] or {}
    mode = c["HostConfig"]["NetworkMode"]
    real = {n: r for n, r in rows.items() if n not in ("none", "host")}
    return {"container_id": c["Id"][:12], "network_mode": mode,
            "ipv6": any(r.get("GlobalIPv6Address") or nets[n]["EnableIPv6"] for n, r in real.items()),
            "networks": [{"name": n, "ip": r.get("IPAddress") or "", "internal": nets[n]["Internal"],
                          "host_address": (nets[n]["Options"] or {}).get(_MODE) != "isolated"} for n, r in sorted(real.items())]}


def _owners(rows: list) -> dict:
    """Who holds each address, with which endpoint: Docker gives a new endpoint id each time a container joins a network. A container in the network
    of another one has the address of that one, too."""
    out: dict = {}
    for c in rows:
        for n in (c["NetworkSettings"]["Networks"] or {}).values():
            holds = out.setdefault(n.get("IPAddress"), set())
            holds.add((c["Id"][:12], n["EndpointID"]))
            holds.update((o["Id"][:12], "shared") for o in rows if o["HostConfig"]["NetworkMode"] == "container:" + c["Id"])
    return out


def ruleset(gateway: str, *, docker: Callable = _docker) -> str:
    """Only the rules of the gateway: no other container can keep this from working (D-319)."""
    return docker(["exec", gateway, "nft", "-j", "list", "ruleset"])


def take(gateway: str, *, docker: Callable = _docker, clock: Callable = time.time_ns, detail: Optional[dict] = None, settled: bool = False) -> dict:
    """The snapshot. The containers are read before and after the ruleset and must not have changed in between. ``detail`` gets what the gateway
    watch needs and the evidence does not: who holds each address with which endpoint, and when the gateway was started (D-317).

    ``settled`` leaves out every container that changed in between instead of giving up (D-319). For a program that decides again every few seconds:
    whoever is left out holds no address then, so its paths are not approved. It is no evidence about the whole host."""
    try:
        nets = {n["Name"]: n for n in json.loads(docker(["network", "inspect", *docker(["network", "ls", "-q"]).split()]))}
        host = docker(["info", "--format", "{{.Name}}"]).strip()
        first = _running(docker)
        before: Any = [_view(c, nets) for c in first]
        gid = json.loads(docker(["inspect", gateway]))[0]["Id"][:12]
        rules = ruleset(gid, docker=docker)
        rows = _running(docker)
        after = [_view(c, nets) for c in rows]
        # stamped at the end: a grant recorded while the snapshot was taken may count, one recorded later may not
        taken = clock()
        if detail is not None:
            old = _owners(first)
            detail.update(started=[c["State"]["StartedAt"] for c in rows if c["Id"][:12] == gid],
                          owners={address: held for address, held in _owners(rows).items() if old.get(address) == held})
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as e:
        raise SnapshotError(f"unexpected docker output: {type(e).__name__}") from None
    if settled:
        after = [c for c in after if c in before]
    elif before != after:
        raise SnapshotError("containers changed while the snapshot was taken")
    own = [c for c in after if c["container_id"] == gid]
    if len(own) != 1:
        raise SnapshotError("the gateway is not running")
    return {"schema": SCHEMA, "host": host, "taken_at_ns": taken, "gateway_id": gid,
            "gateway_networks": [n["name"] for n in own[0]["networks"]], "ruleset": rules,
            "containers": [c for c in after if c["container_id"] != gid]}
