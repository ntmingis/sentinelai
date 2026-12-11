"""ADR-007 (D-169, PROPOSED): Falco dynamic testing by capture / replay — skeleton.

Not run on real data yet (no capture exists; spike F1 is the owner's, with sudo). Tests use fake alerts only.

`replay()` is the only function that starts a process. It runs `falco` without a shell, as the current (non-root) user,
with `config/falco_replay_diag_nosock.yaml` by default since D-182 (Q-D176-1): the docker engine is on with a socket path
under /nonexistent that cannot exist without root, every other engine is off, and `check_config()` refuses any config that
could reach a real daemon (ADR-007 V6). `V7_CONFIG` (config/falco_replay.yaml, every engine off) stays for the D-171 /
F1-bis reproductions. Capture files (*.scap) hold full syscall data: they
are PRIVATE like out/ and this module only reads them.

API
  build_command(rules_files, scap_path)  -> argv list (checked as a string in tests, never executed there)
  parse_alerts(text)                     -> list of alert dicts (Falco JSON lines; live journal lines have the same shape)
  replay(rules_files, scap_path)         -> list of alert dicts
  compare(live, replayed, marker)        -> spike criteria C1 (parity) and C2 (container fields)
  canonical(alerts)                      -> byte-stable text, for C4 (two replays of one file must be identical)
  score(alerts_by_capture, manifest)     -> R4F / R5F (new criteria; thresholds come from a future prereg)

CLI (writes only under --out):
  python -m sentinelai.falco_replay plan    --rules R [--rules R2] --scap F
  python -m sentinelai.falco_replay replay  --rules R [--rules R2] --scap F --dest out/falco_replay/<name>.jsonl
  python -m sentinelai.falco_replay compare --live L.jsonl --replay R.jsonl --marker F1_IN_WINDOW
  python -m sentinelai.falco_replay score   --manifest M.json --alerts A.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

from sentinelai.measurement import wilson

HERE = Path(__file__).resolve().parent.parent
V7_CONFIG = HERE / "config" / "falco_replay.yaml"                  # ADR-007 V7: every container engine off
DIAG_CONFIG = HERE / "config" / "falco_replay_diag_nosock.yaml"    # D-171 / F1-bis: docker engine on, socket cannot exist
DEFAULT_CONFIG = DIAG_CONFIG   # D-182 (Q-D176-1): diag-nosock is the default (C2 PASS in F1-bis); check_config() unchanged
MANIFEST_SCHEMA = "sentinelai.falco_replay_manifest/v1"
LABELS = ("positive", "benign")
CONTAINER_FIELDS = ("container.id", "container.image.repository")
IGNORED_IN_PARITY = ("hostname",)  # the only top-level key allowed to differ between live and replay
NA = ("", "<NA>", None)
# conservative path charset: Falco parses `-o key=value` values as YAML scalars, and a leading '-' would be read as a flag
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9_./+-]+$")


class FalcoReplayError(RuntimeError):
    pass


def _check_path(p, what: str, suffixes: tuple[str, ...]) -> str:
    s = str(p)
    if not _SAFE_PATH.match(s) or "/-" in s or "/../" in s or s.endswith("/.."):
        raise FalcoReplayError(f"{what}: must be an absolute path of [A-Za-z0-9_./+-], no '..', no component starting "
                               f"with '-': {s!r}")
    if suffixes and not s.endswith(suffixes):
        raise FalcoReplayError(f"{what}: must end with one of {suffixes}: {s!r}")
    return s


def build_command(rules_files, scap_path, *, falco_bin: str = "falco", config=DEFAULT_CONFIG) -> list[str]:
    """argv for one replay. The order of `rules_files` is kept: with rule_matching=first it must equal the live order."""
    rules = list(rules_files) if not isinstance(rules_files, (str, Path)) else [rules_files]
    if not rules:
        raise FalcoReplayError("at least one rules file is required")
    if falco_bin != "falco":
        _check_path(falco_bin, "falco_bin", ())
    cmd = [falco_bin, "-c", _check_path(config, "config", (".yaml", ".yml")),
           "-o", "engine.kind=replay",
           "-o", "engine.replay.capture_file=" + _check_path(scap_path, "scap", (".scap",)),
           "-U"]
    for r in rules:
        cmd += ["-r", _check_path(r, "rules", (".yaml", ".yml"))]
    return cmd


def parse_alerts(text: str) -> list[dict]:
    """Every line starting with '{' must be a complete alert; anything else (Falco summary lines) is ignored.
    A malformed alert line is an error, never skipped (it would silently lower recall)."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except ValueError as e:
            raise FalcoReplayError(f"line {i}: not JSON ({e})") from None
        if not (isinstance(a, dict) and isinstance(a.get("rule"), str) and isinstance(a.get("time"), str)
                and isinstance(a.get("output_fields"), dict)):
            raise FalcoReplayError(f"line {i}: not a Falco alert (needs rule, time, output_fields)")
        out.append(a)
    return out


SOCKET_SANDBOX = "/nonexistent/"  # D-176: the only place an enabled engine's socket may point (cannot exist without root)
ENGINES = ("docker", "podman", "containerd", "cri", "lxc", "libvirt_lxc", "bpm")


def check_config(config) -> list[str]:
    """D-176 guard, run by replay() before Falco starts: the replay config can never reach a real container daemon.
    Allowed: config_files == [] (no /etc/falco/config.d merge), every container engine listed, and each engine either
    disabled or enabled with a non-empty `sockets` list whose every entry is an absolute path under /nonexistent/ that does
    not exist (lexists, so a symlink there is refused too). Returns the list of violations (empty = ok)."""
    import yaml  # local import: only replay paths need it
    try:
        c = yaml.safe_load(Path(config).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        return [f"unreadable config: {e}"]
    bad = []
    if not isinstance(c, dict):
        return ["config is not a mapping"]
    if c.get("config_files") != []:
        bad.append("config_files must be [] (config.d would re-enable engines)")
    root_exists = os.path.lexists(SOCKET_SANDBOX.rstrip("/"))
    plugins = [p for p in (c.get("plugins") or []) if isinstance(p, dict) and p.get("name") == "container"]
    if "container" in (c.get("load_plugins") or []) and len(plugins) != 1:
        bad.append("container plugin loaded without exactly one init_config")
    for p in plugins:
        engines = ((p.get("init_config") or {}).get("engines")) or {}
        for eng in ENGINES:
            e = engines.get(eng)
            if not isinstance(e, dict) or not isinstance(e.get("enabled"), bool):
                bad.append(f"engine {eng}: must be listed with enabled: true|false (plugin default may be on)")
                continue
            if not e["enabled"]:
                continue
            socks = e.get("sockets")
            if not isinstance(socks, list) or not socks:
                bad.append(f"engine {eng}: enabled without sockets (plugin default socket is the real daemon)")
                continue
            for s in socks:
                s = str(s)
                if not s.startswith(SOCKET_SANDBOX) or "/../" in s or not _SAFE_PATH.match(s):
                    bad.append(f"engine {eng}: socket outside {SOCKET_SANDBOX}: {s!r}")
                elif root_exists or os.path.lexists(s):
                    bad.append(f"engine {eng}: socket path exists: {s!r}")
        for eng in set(engines) - set(ENGINES):
            bad.append(f"engine {eng}: unknown engine")
    return bad


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def replay(rules_files, scap_path, *, falco_bin: str = "falco", config=DEFAULT_CONFIG, timeout: int = 900,
           expected_sha256: str | None = None, run=subprocess.run) -> list[dict]:
    scap = Path(scap_path).absolute()
    st = os.lstat(scap)  # FileNotFoundError is fine: no capture, no replay
    if not stat.S_ISREG(st.st_mode):
        raise FalcoReplayError(f"scap must be a regular file (not a symlink): {scap}")
    if expected_sha256 is not None and sha256_file(scap) != expected_sha256:
        raise FalcoReplayError(f"scap sha256 differs from the manifest: {scap}")
    rules = [Path(r).absolute() for r in ([rules_files] if isinstance(rules_files, (str, Path)) else rules_files)]
    for r in rules:
        if not r.is_file():
            raise FalcoReplayError(f"rules file missing: {r}")
    bad = check_config(config)
    if bad:
        raise FalcoReplayError("replay config refused (D-176): " + "; ".join(bad))
    cmd = build_command(rules, scap, falco_bin=falco_bin, config=Path(config).absolute())
    env ={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "HOME": os.environ.get("HOME", "/")}
    r = run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    if r.returncode != 0:
        raise FalcoReplayError(f"falco exit {r.returncode}: {(r.stderr or '')[-800:]}")
    return parse_alerts(r.stdout)


def canonical(alerts: list[dict]) -> str:
    rows = sorted(json.dumps(a, sort_keys=True, ensure_ascii=False) for a in alerts)
    return "".join(x + "\n" for x in rows)


def _key(a: dict) -> tuple[str, str]:
    return a["rule"], a["time"]


def _field(a: dict, name: str):
    return a.get("rule") if name == "rule" else a["output_fields"].get(name)


def _diff(live: dict, rep: dict) -> list[str]:
    keys = (set(live) | set(rep)) - set(IGNORED_IN_PARITY) - {"output_fields"}
    d = [k for k in sorted(keys) if live.get(k) != rep.get(k)]
    lf, rf = live["output_fields"], rep["output_fields"]
    d += ["output_fields." + k for k in sorted(set(lf) | set(rf)) if lf.get(k) != rf.get(k)]
    return d


def compare(live: list[dict], replayed: list[dict], marker: str | None = None) -> dict:
    """C1: every selected live alert has exactly one replayed alert with the same (rule, time) and no field difference
    (hostname excepted). C2: container.id / container.image.repository are set and equal to live on every matched
    pair. No selected live alert -> NOT_TESTED, never PASS. Every deviation is listed."""
    sel = (lambda a: marker in str(a["output_fields"].get("proc.cmdline", ""))) if marker else (lambda a: True)
    lv = [a for a in live if sel(a)]
    rp = [a for a in replayed if sel(a)]
    by_key: dict = {}
    for a in rp:
        by_key.setdefault(_key(a), []).append(a)
    live_keys = Counter(_key(a) for a in lv)
    used: Counter = Counter()
    missing, diffs, c2_bad, pairs = [], [], [], []
    for a in lv:  # the i-th live alert of a key is paired with the i-th replayed alert of that key
        k = _key(a)
        cands = by_key.get(k, [])
        if used[k] >= len(cands):
            missing.append(list(k))
            continue
        b = cands[used[k]]
        used[k] += 1
        pairs.append((a, b))
        d = _diff(a, b)
        if d:
            diffs.append({"key": list(k), "fields": d})
    extra = sorted([list(k), n - live_keys.get(k, 0)] for k, n in Counter(_key(a) for a in rp).items()
                   if n > live_keys.get(k, 0))
    for a, b in pairs:
        for f in CONTAINER_FIELDS:
            v = b["output_fields"].get(f)
            if v in NA or v != a["output_fields"].get(f):
                c2_bad.append({"key": list(_key(a)), "field": f, "live": a["output_fields"].get(f), "replay": v})
    n = len(lv)
    c1_ok = n > 0 and not (missing or diffs or extra)
    return {"marker": marker,
            "C1": {"status": "NOT_TESTED" if n == 0 else ("PASS" if c1_ok else "FAIL"), "n_live": n,
                   "n_matched": len(pairs), "missing_in_replay": missing, "extra_in_replay": extra,
                   "field_differences": diffs},
            "C2": {"status": "NOT_TESTED" if not pairs else ("FAIL" if c2_bad else "PASS"), "n_checked": len(pairs),
                   "fields": list(CONTAINER_FIELDS), "failures": c2_bad}}


def _spec_ok(s) -> bool:
    return isinstance(s, dict) and set(s) == {"field", "contains"} and isinstance(s["field"], str) and s["field"] \
        and isinstance(s["contains"], str) and s["contains"]


def _match(a: dict, spec: dict) -> bool:
    return spec["contains"] in str(_field(a, spec["field"]) or "")


def validate_manifest(m) -> list[dict]:
    if not isinstance(m, dict) or m.get("schema") != MANIFEST_SCHEMA:
        raise FalcoReplayError(f"manifest schema must be {MANIFEST_SCHEMA!r}")
    caps = m.get("captures")
    if not isinstance(caps, list) or not caps:
        raise FalcoReplayError("manifest: captures must be a non-empty list")
    seen = set()
    for c in caps:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not c["id"]:
            raise FalcoReplayError("manifest: every capture needs a string id")
        if c["id"] in seen:
            raise FalcoReplayError(f"manifest: duplicate capture id {c['id']!r}")
        seen.add(c["id"])
        if c.get("label") not in LABELS:
            raise FalcoReplayError(f"manifest {c['id']}: label must be one of {LABELS}")
        if not (isinstance(c.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", c["sha256"])):
            raise FalcoReplayError(f"manifest {c['id']}: sha256 of the .scap is required")
        if c["label"] == "positive":
            if not (isinstance(c.get("family"), str) and c["family"]) or not _spec_ok(c.get("attribution")):
                raise FalcoReplayError(f"manifest {c['id']}: a positive needs family and attribution {{field, contains}}")
        ex = c.get("exclude", [])
        if not isinstance(ex, list) or not all(_spec_ok(s) for s in ex):
            raise FalcoReplayError(f"manifest {c['id']}: exclude must be a list of {{field, contains}}")
    return caps


def score(alerts_by_capture: dict, manifest: dict) -> dict:
    """R4F / R5F (ADR-007 §6). Every manifest capture must have a replay result (an empty list is a result; a missing
    key is an error, never 'not detected'), and no result may lack a manifest entry. Report only: PASS/FAIL thresholds
    belong to a future prereg."""
    caps = validate_manifest(manifest)
    ids = {c["id"] for c in caps}
    if not isinstance(alerts_by_capture, dict) or set(alerts_by_capture) != ids:
        have = set(alerts_by_capture) if isinstance(alerts_by_capture, dict) else set()
        raise FalcoReplayError(f"alerts must cover exactly the manifest captures; missing {sorted(ids - have)}, "
                               f"unknown {sorted(have - ids)}")
    pos_rows, ben_rows = [], []
    for c in caps:
        al = [a for a in alerts_by_capture[c["id"]] if not any(_match(a, s) for s in c.get("exclude", []))]
        if c["label"] == "positive":
            att = [a for a in al if _match(a, c["attribution"])]
            pos_rows.append({"id": c["id"], "family": c["family"], "detected": bool(att), "n_attributed": len(att),
                             "rules": sorted({a["rule"] for a in att}), "n_unattributed": len(al) - len(att)})
        else:
            ben_rows.append({"id": c["id"], "n_fp": len(al), "rules": sorted({a["rule"] for a in al})})
    fams = sorted({r["family"] for r in pos_rows})
    r4f = {"status": "REPORT" if pos_rows else "NOT_TESTED",
           "overall": wilson(sum(r["detected"] for r in pos_rows), len(pos_rows)),
           "by_family": {f: wilson(sum(r["detected"] for r in pos_rows if r["family"] == f),
                                   sum(r["family"] == f for r in pos_rows)) for f in fams},
           "captures": pos_rows}
    fp_rules = Counter(rule for r in ben_rows for rule in r["rules"])
    r5f = {"status": "REPORT" if ben_rows else "NOT_TESTED", "n_benign_captures": len(ben_rows),
           "captures_with_fp": wilson(sum(r["n_fp"] > 0 for r in ben_rows), len(ben_rows)),
           "fp_alerts_total": sum(r["n_fp"] for r in ben_rows), "fp_captures_by_rule": dict(sorted(fp_rules.items())),
           "captures": ben_rows,
           "note": "no PASS/FAIL here: the threshold is set by a prereg before any replay (ADR-007 §6)"}
    return {"R4F": r4f, "R5F": r5f, "falco_version": manifest.get("falco_version")}


def _under(path: Path, root: Path) -> Path:
    p, r = path.absolute(), root.absolute()
    if p != r and r not in p.parents:
        raise FalcoReplayError(f"output must be under {r}: {p}")
    return p


def _read(path) -> str:
    return Path(path).read_text(encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.falco_replay", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--rules", action="append", required=True)
        p.add_argument("--scap", required=True)
        p.add_argument("--config", default=str(DEFAULT_CONFIG))
        if name == "replay":
            p.add_argument("--dest", required=True)
            p.add_argument("--out", default="out")
            p.add_argument("--sha256")
    p = sub.add_parser("compare")
    p.add_argument("--live", required=True)
    p.add_argument("--replay", required=True)
    p.add_argument("--marker")
    p = sub.add_parser("score")
    p.add_argument("--manifest", required=True)
    p.add_argument("--alerts", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "plan":
            cmd = build_command([str(Path(r).absolute()) for r in a.rules], str(Path(a.scap).absolute()),
                                config=str(Path(a.config).absolute()))
            print(shlex.join(cmd))
        elif a.cmd == "replay":
            dest = _under(Path(a.dest), Path(a.out))
            alerts = replay(a.rules, a.scap, config=a.config, expected_sha256=a.sha256)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(canonical(alerts), encoding="utf-8")
            print(f"{len(alerts)} alerts -> {dest}")
        elif a.cmd == "compare":
            print(json.dumps(compare(parse_alerts(_read(a.live)), parse_alerts(_read(a.replay)), a.marker),
                             indent=1, sort_keys=True))
        else:
            print(json.dumps(score(json.loads(_read(a.alerts)), json.loads(_read(a.manifest))), indent=1,
                             sort_keys=True))
    except FalcoReplayError as e:
        print(f"falco_replay: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
