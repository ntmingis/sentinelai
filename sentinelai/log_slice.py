"""D-200 (Q-D199-1): cut the part of a rotating log written during a lab run, WITHOUT silently dropping rotated files.

Replaces the shell `slice()` of `../run_e10_20261126.sh` FOR NEW RUNS ONLY. That script is hashed in the E10 prereg
(`inputs_sha256`, FROZEN D-197) and E10 is already scored (D-198), so it is NOT edited; E10 numbers stay as scored.

Bug fixed (D-199): the old `slice()` joined only "the file that still has the start inode" + "the current file". When the
log rotated twice during a run (E10: 9.66 MB slice > 8 MB auditd max_log_file), every file in between was dropped without a
message (the ">1 rotation" warning ran only when the start inode had already left the directory) -> 523 s of audit.log
missing, 23/50 E10 trials with no audit record.

Rules here (fail closed: any doubt -> exit 2, no output file):
  1. mark = "<inode> <size>" taken at the start of the run (`stat -c '%i %s' FILE`, as the old scripts do);
  2. the start inode must be found among FILE, FILE.1, FILE.2, ... (auditd / logrotate numbering, newest = .1);
     not found -> refuse (data already rotated away);
  3. the chain is start file (from the marked offset) -> every newer rotated file -> FILE; numbering must be contiguous
     (no missing .k) and no file may be compressed; a file smaller than its marked offset -> refuse (truncated);
  4. the chain is re-checked after reading: if a rotation happened while slicing -> refuse (run again);
  5. `--audit`: serial numbers in `msg=audit(<sec>.<ms>:<serial>)` must not jump forward by more than `--max-serial-jump`
     between consecutive records, and must not go back by more than the same amount; a jump -> refuse and print where
     (time, size of the jump). The threshold must be fixed in the lab prereg BEFORE the run (from a smoke), not after.

Standalone (stdlib only) so the root-run lab script can call it with an isolated interpreter:
    python3 -I <sentinel>/sentinelai/log_slice.py --file /var/log/audit/audit.log --mark "$AL0" --out "$OUT/audit.log" \
        --audit --max-serial-jump 100 --report "$OUT/audit_slice.json" || { echo "[!] audit slice refused"; exit 2; }
Using it in a new lab script needs the owner's approval of that script (sudo); Claude does not run it as root.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

AUDIT_STAMP = re.compile(rb"msg=audit\((\d+)\.(\d{3}):(\d+)\)")
_COMPRESSED = (".gz", ".xz", ".bz2", ".zst", ".lz4")


class SliceError(Exception):
    """The slice cannot be proven complete; nothing is written."""


def parse_mark(mark: str) -> tuple[int, int]:
    parts = mark.split()
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise SliceError(f"mark must be '<inode> <size>', got {mark!r}")
    return int(parts[0]), int(parts[1])


def _rotated(path: str) -> dict[int, str]:
    d, base = os.path.split(os.path.abspath(path))
    out = {}
    for name in os.listdir(d):
        if name.startswith(base + "."):
            suf = name[len(base) + 1:]
            # a compressed FILE.k.gz is not counted as .k: if it lies inside the chain, the contiguity check refuses
            if suf.isdigit() and not name.endswith(_COMPRESSED):
                out[int(suf)] = os.path.join(d, name)
    return out


def plan(path: str, mark: tuple[int, int]) -> list[tuple[str, int, int]]:
    """[(file, start offset, inode)] oldest first. Raises SliceError when completeness cannot be proven."""
    ino, size = mark
    st = os.stat(path)
    if st.st_ino == ino:
        if st.st_size < size:
            raise SliceError("current file is smaller than the marked size (truncated, not rotated)")
        return [(path, size, ino)]
    rot = _rotated(path)
    start = [k for k, p in rot.items() if os.stat(p).st_ino == ino]
    if not start:
        raise SliceError("start inode not found in the log directory (rotated away): data missing")
    k = start[0]
    missing = [j for j in range(1, k) if j not in rot]
    if missing:
        raise SliceError(f"rotated files not contiguous: missing .{missing[0]}")
    if os.stat(rot[k]).st_size < size:
        raise SliceError("start file is smaller than the marked size")
    chain = [(rot[k], size, ino)]
    chain += [(rot[j], 0, os.stat(rot[j]).st_ino) for j in range(k - 1, 0, -1)]
    chain.append((path, 0, st.st_ino))
    return chain


def read_chain(chain: list[tuple[str, int, int]]) -> tuple[bytes, list[dict]]:
    parts, meta = [], []
    for f, off, ino in chain:
        with open(f, "rb") as fh:
            if os.fstat(fh.fileno()).st_ino != ino:
                raise SliceError("a file changed while slicing (rotation during the slice): run again")
            fh.seek(off)
            b = fh.read()
        parts.append(b)
        meta.append({"file": os.path.basename(f), "offset": off, "bytes": len(b)})
    return b"".join(parts), meta


def audit_continuity(data: bytes, max_jump: int) -> dict:
    """Serial / time continuity of auditd records. Returns stats; `gaps` lists every jump > max_jump."""
    prev = None
    gaps, n, max_seen = [], 0, 0
    for m in AUDIT_STAMP.finditer(data):
        ms = int(m.group(1)) * 1000 + int(m.group(2))
        serial = int(m.group(3))
        n += 1
        if prev is not None:
            jump = serial - prev[1]
            max_seen = max(max_seen, abs(jump))
            if abs(jump) > max_jump:
                gaps.append({"from_ms": prev[0], "to_ms": ms, "serial_jump": jump})
        prev = (ms, serial)
    return {"n_records": n, "max_abs_serial_jump": max_seen, "max_serial_jump_allowed": max_jump, "gaps": gaps}


def slice_log(path: str, mark: str, audit: bool = False, max_serial_jump: int = 100) -> tuple[bytes, dict]:
    chain = plan(path, parse_mark(mark))
    data, meta = read_chain(chain)
    if [c[2] for c in plan(path, parse_mark(mark))] != [c[2] for c in chain]:
        raise SliceError("log rotated while slicing: run again")
    report = {"schema": "sentinelai.log_slice/v1", "files": meta, "bytes": len(data),
              "sha256": hashlib.sha256(data).hexdigest(), "rotations_in_run": len(chain) - 1}
    if audit:
        cont = audit_continuity(data, max_serial_jump)
        report["audit"] = cont
        if cont["n_records"] == 0 and data.strip():
            raise SliceError("--audit: no audit record stamp found in a non-empty slice")
        if cont["gaps"]:
            g = cont["gaps"][0]
            raise SliceError(f"audit serial jump {g['serial_jump']} between {g['from_ms']} and {g['to_ms']} ms "
                             f"(> {max_serial_jump}): records missing")
    return data, report


def _write(path: str, data: bytes, mode: int = 0o600) -> None:
    tmp = path + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True)
    ap.add_argument("--mark", required=True, help="'<inode> <size>' taken at run start")
    ap.add_argument("--out", required=True)
    ap.add_argument("--audit", action="store_true", help="check auditd serial continuity")
    ap.add_argument("--max-serial-jump", type=int, default=100)
    ap.add_argument("--report", help="write the JSON report here")
    a = ap.parse_args(argv)
    try:
        data, rep = slice_log(a.file, a.mark, a.audit, a.max_serial_jump)
    except (SliceError, OSError) as e:
        print(f"LOG-SLICE: REFUSED — {e}", file=sys.stderr)
        if a.report:
            _write(a.report, json.dumps({"schema": "sentinelai.log_slice/v1", "refused": str(e)}, indent=1).encode())
        return 2
    _write(a.out, data)
    if a.report:
        _write(a.report, json.dumps(rep, indent=1, sort_keys=True).encode())
    print(f"LOG-SLICE: OK — {rep['bytes']} bytes, {rep['rotations_in_run']} rotation(s), files "
          + ", ".join(m["file"] for m in rep["files"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
