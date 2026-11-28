"""ADR-008 (D-172, PROPOSED): static checks for the attacker-behaviour library datasets/attacker_behaviors/behaviors.yaml.

    python -m sentinelai.attacker_behaviors check      # exit 1 and list every problem; prints a JSON summary on success

Checks (no network, no lab): schema; >= MIN_BEHAVIORS behaviours; every evidence item cites a source that was actually
opened (read TV or MP: a NOT_VERIFIED or TT source is never evidence); every opened source has url, ISO dates and sha256;
ATT&CK ids are well formed, carry a basis (source | inferred) and, when the local ATT&CK bundle (rag/raw/attack_enterprise,
PRIVATE, gitignored) exists, name a live technique; a `basis: source` id must appear in the saved copy of one of the cited
sources (out/attacker_sources_20261126/, PRIVATE) when that copy exists. Missing private inputs are reported, not failed.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(HERE, "datasets", "attacker_behaviors", "behaviors.yaml")
ATTACK = os.path.join(HERE, "rag", "raw", "attack_enterprise")
SRC_DIR = os.path.join(HERE, "out", "attacker_sources_20261126")
SRC_FILES = {"U42-ARTEX": ["u42_artex.txt"], "WIZ-ARTEX": ["wiz.txt"], "IC3-FLASH-261113": ["ic3.txt"],
             "ELASTIC-CSAI": ["el_csai.txt"], "DD-ARTEX-AWS": ["dd.txt"],
             "TD-AAD": ["td_readme.md", "td_proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yml",
                        "td_02-ai-model-api-traffic-from-servers.kql", "td_dns_query_out_of_band_testing_domain.yml",
                        "td_web_container_registry_agent_write_test.yml"]}
MIN_BEHAVIORS = 15
READ_OK = ("TV", "MP")
READ_ALL = READ_OK + ("TT", "NOT_VERIFIED")
FIELDS = ("prefix", "user_agent", "path", "proc_name", "timing")
LAB_KEYS = ("falco", "auditd", "app_log")
TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
SHA = re.compile(r"^[0-9a-f]{64}$")


def _date(v) -> bool:
    if isinstance(v, dt.date):
        return True
    try:
        dt.date.fromisoformat(str(v))
        return True
    except ValueError:
        return False


def attack_ids(path=ATTACK) -> set | None:
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    out = set()
    for o in d.get("objects", []):
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            out |= {r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"}
    return out


def source_text(sid: str, src_dir=SRC_DIR) -> str | None:
    paths = [os.path.join(src_dir, f) for f in SRC_FILES.get(sid, [])]
    if not paths or not all(os.path.exists(p) for p in paths):
        return None
    return "\n".join(open(p, encoding="utf-8", errors="replace").read() for p in paths)


def check(lib: dict, known_attack: set | None = None, src_dir=SRC_DIR) -> tuple[list[str], dict]:
    errs: list[str] = []
    notes: list[str] = []
    if lib.get("schema") != "sentinelai.attacker_behaviors/v1":
        errs.append("schema must be sentinelai.attacker_behaviors/v1")
    srcs = {}
    for s in lib.get("sources") or []:
        sid = s.get("id")
        if not sid or sid in srcs:
            errs.append(f"source id missing or duplicated: {sid!r}")
            continue
        srcs[sid] = s
        if s.get("read") not in READ_ALL:
            errs.append(f"{sid}: read must be one of {READ_ALL}")
        if not _date(s.get("accessed")):
            errs.append(f"{sid}: accessed must be an ISO date")
        if s.get("read") in READ_OK:
            if not str(s.get("url") or "").startswith("https://"):
                errs.append(f"{sid}: an opened source needs an https url")
            if not _date(s.get("published")):
                errs.append(f"{sid}: an opened source needs a published date")
            if not SHA.match(str(s.get("sha256") or "")):
                errs.append(f"{sid}: an opened source needs the sha256 of the fetched copy")
            if s.get("read") == "MP" and not s.get("read_parts"):
                errs.append(f"{sid}: read MP needs read_parts")
    behs = lib.get("behaviors") or []
    if len(behs) < MIN_BEHAVIORS:
        errs.append(f"{len(behs)} behaviours < {MIN_BEHAVIORS}")
    seen, n_src_basis, n_verified_in_text = set(), 0, 0
    for b in behs:
        bid = b.get("id", "?")
        if bid in seen or not re.match(r"^AB\d{2}$", str(bid)):
            errs.append(f"behaviour id bad or duplicated: {bid!r}")
        seen.add(bid)
        for k in ("name", "summary"):
            if not str(b.get(k) or "").strip():
                errs.append(f"{bid}: {k} empty")
        ev = b.get("evidence") or []
        if not ev:
            errs.append(f"{bid}: no evidence")
        cited = []
        for e in ev:
            s = srcs.get(e.get("source"))
            if s is None:
                errs.append(f"{bid}: evidence cites unknown source {e.get('source')!r}")
            elif s.get("read") not in READ_OK:
                errs.append(f"{bid}: evidence cites {e['source']} which was not opened ({s.get('read')})")
            else:
                cited.append(e["source"])
            if not str(e.get("where") or "").strip():
                errs.append(f"{bid}: evidence without 'where'")
        att = b.get("attack") or []
        if not att:
            errs.append(f"{bid}: no ATT&CK id")
        for a in att:
            tid = str(a.get("id"))
            if not TECH.match(tid):
                errs.append(f"{bid}: malformed ATT&CK id {tid!r}")
            elif known_attack is not None and tid not in known_attack:
                errs.append(f"{bid}: {tid} is not a live technique in the local ATT&CK bundle")
            if a.get("basis") not in ("source", "inferred"):
                errs.append(f"{bid}: {tid} basis must be source | inferred")
            if a.get("basis") == "source":
                n_src_basis += 1
                texts = [source_text(c, src_dir) for c in cited]
                if all(t is None for t in texts):
                    notes.append(f"{bid}: {tid} basis=source not checked (no saved copy)")
                elif any(t is not None and tid.lower() in t.lower() for t in texts):
                    n_verified_in_text += 1
                else:
                    errs.append(f"{bid}: {tid} basis=source but not found in the saved copy of {cited}")
        f = b.get("attacker_set_fields") or []
        if not f or any(x not in FIELDS for x in f):
            errs.append(f"{bid}: attacker_set_fields must be a non-empty subset of {FIELDS}")
        lab = b.get("lab") or {}
        for k in LAB_KEYS:
            if not str(lab.get(k) or "").strip():
                errs.append(f"{bid}: lab.{k} must say how (or why not) it is measured")
        if not isinstance(b.get("measurable_now"), bool):
            errs.append(f"{bid}: measurable_now must be true / false")
    summary = {"n_behaviors": len(behs), "n_sources": len(srcs),
               "sources_by_read": dict(sorted(__import__("collections").Counter(s.get("read") for s in srcs.values()).items())),
               "n_measurable_now": sum(b.get("measurable_now") is True for b in behs),
               "attack_checked_against_local_bundle": known_attack is not None,
               "n_attack_basis_source": n_src_basis, "n_attack_basis_source_found_in_saved_copy": n_verified_in_text,
               "notes": notes}
    return errs, summary


def load(path=LIB) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.attacker_behaviors", description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["check"])
    ap.add_argument("--lib", default=LIB)
    a = ap.parse_args(argv)
    errs, summary = check(load(a.lib), attack_ids())
    if errs:
        print("ATTACKER-BEHAVIORS: FAIL", file=sys.stderr)
        for e in errs:
            print("  " + e, file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True))
    print("ATTACKER-BEHAVIORS: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
