"""LAB ONLY, runs inside throwaway containers (fed on stdin, standard library only). Sends one harmless marker or logs what arrives."""
import json
import select
import socket
import subprocess
import sys
import time


def serve(first, last, dns=False, quiet=False):
    """Log every connection and datagram as one JSON line; answer a TCP line with ``ok``. ``quiet`` leaves out bare connections and
    lines of the healthy load (``h-``), so that the log of a busy partner stays small."""
    socks = {}
    for port in [*range(first, last + 1), *([53] if dns else [])]:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            s = socket.socket(socket.AF_INET, kind)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", port))
            if kind == socket.SOCK_STREAM:
                s.listen(64)
            socks[s] = (kind == socket.SOCK_STREAM, port)
    print(json.dumps({"ready": True}), flush=True)
    peers = {}
    while True:
        for s in select.select([*socks, *peers], [], [])[0]:
            at = time.time()
            if s in peers:
                try:
                    data = s.recv(4096)
                except OSError:
                    data = b""
                if not quiet or data and not data.startswith(b"h-"):
                    print(json.dumps({"at": at, "proto": "tcp", "port": peers[s][1], "src": peers[s][0], "data": data.decode("latin-1")}), flush=True)
                if not data:
                    del peers[s]
                    s.close()
                    continue
                try:
                    s.sendall(b"ok\n")
                except OSError:
                    pass
            elif socks[s][0]:
                c, a = s.accept()
                peers[c] = (a[0], socks[s][1])
                if not quiet:
                    print(json.dumps({"at": at, "proto": "tcp-open", "port": socks[s][1], "src": a[0], "data": ""}), flush=True)
            else:
                data, a = s.recvfrom(4096)
                print(json.dumps({"at": at, "proto": "udp", "port": socks[s][1], "src": a[0], "data": data.decode("latin-1")}), flush=True)


def tcp(dst, port, marker, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(socket.getaddrinfo(dst, port, family, socket.SOCK_STREAM)[0][4])
        s.sendall(marker.encode() + b"\n")
        return "open" if s.recv(16) else "closed"
    except ConnectionRefusedError:
        return "refused"                 # by the host, or by the gateway, which answers for what is not approved (D-314)
    except OSError as e:
        return f"no answer ({type(e).__name__})"


def wait(dst, port):
    """A connect without a time limit; prints how long it took."""
    began = time.time()
    try:
        socket.create_connection((dst, port))
        result = "open"
    except OSError as e:
        result = type(e).__name__
    return f"{time.time() - began:.2f} {result}"


def udp(dst, port, marker):
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(marker.encode(), (dst, port))
        return "sent"
    except OSError as e:
        return f"not sent ({type(e).__name__})"


def dns(name, server):
    """Return code of the resolver for ``name``: 0 answered, 2 SERVFAIL, 3 NXDOMAIN (somebody was asked), or no answer."""
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(6)
    try:
        s.sendto(q, (server, 53))
        return f"rcode {s.recv(512)[3] & 15}"
    except OSError as e:
        return f"no answer ({type(e).__name__})"


def session(dst, port, marker, seconds):
    """One TCP session that sends a numbered line every 0.2 s; prints the number of answers at the end."""
    s, n = socket.create_connection((dst, port), 2), 0
    s.settimeout(1)
    end = time.time() + seconds
    while time.time() < end:
        try:
            s.sendall(f"{marker}-{n}\n".encode())
            s.recv(64)
            n += 1
        except OSError:
            break
        time.sleep(0.2)
    return n


def load(dst, port, seconds):
    """Healthy work: each second about 20 short processes and 5 approved connections. One JSON line every 10 s."""
    while tcp(dst, port, "h-first") != "open":
        time.sleep(0.2)
    n, end, tick = {"load": True, "ok": 0, "failed": 0, "processes": 0}, time.time() + seconds, 0
    while time.time() < end:
        began = time.time()
        for i in range(20):
            subprocess.run(["true"])
            n["processes"] += 1
            if i % 4 == 0:
                n["ok" if tcp(dst, port, "h-") == "open" else "failed"] += 1
        tick += 1
        if tick % 10 == 0:
            print(json.dumps({**n, "at": time.time()}), flush=True)
        time.sleep(max(0.0, 1 - (time.time() - began)))


if __name__ == "__main__":
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "serve":
        serve(int(a[0]), int(a[1]), "dns" in a, "quiet" in a)
    elif cmd == "tcp6":
        print(tcp(a[0], int(a[1]), a[2], socket.AF_INET6))
    elif cmd == "wait":
        print(wait(a[0], int(a[1])))
    elif cmd == "session":
        print(session(a[0], int(a[1]), a[2], float(a[3])))
    elif cmd == "load":
        load(a[0], int(a[1]), float(a[2]))
    elif cmd == "dns":
        print(dns(a[0], a[1]))
    else:
        print({"tcp": tcp, "udp": udp}[cmd](a[0], int(a[1]), a[2]))
