"""ADR-008 §5 (D-174, DRAFT): static check of the E10 variant SPEC datasets/attacker_behaviors/e10_variants.yaml.

    python -m sentinelai.e10_spec check      # exit 1 and list every problem; JSON summary on success

Nothing is executed and nothing touches the lab. Checks: every variant names a library behaviour (behaviors.yaml); container,
network and every host-looking token stay inside the allow-list (no outbound network, no IP literal, no URL to another
host); each behaviour has exactly one base variant; a renamed variant declares one field in RENAME_FIELDS and differs from
the base of its behaviour ONLY in attacker_fields[field] (every other key identical); the label never sits inside an
attacker field, so a rename can never remove it; no lab rule file mentions the E10 label prefix (rules must not key on the
label); the spec holds no shell payload (it is a declaration, not a script).
"""
import argparse
import collections
import json
import os
import re
import sys

import yaml

from sentinelai import attacker_behaviors as AB
from sentinelai.rename_robustness import RENAME_FIELDS

HERE = AB.HERE
SPEC = os.path.join(HERE, "datasets", "attacker_behaviors", "e10_variants.yaml")
LAB_RULES = [os.path.join(os.path.dirname(HERE), "rules", f) for f in ("custom_rules.yaml", "candidate_rules_v2.yaml")]
LABEL_PREFIX = "e10_"
SHELL_BAD = ("$(", "`", "| sh", "| bash", "rm -", "sudo", "docker ", "#!/", "&&", "||", ">/")  # not ";": user agents hold it
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
URL_HOST = re.compile(r"\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?/", re.I)
HOSTPORT = re.compile(r"\b([a-z][a-z0-9-]*):\d{2,5}\b", re.I)
SKIP_KEYS = ("id", "field")


def _strings(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)
    elif isinstance(o, str):
        yield o


def check(spec: dict, behaviors: set, rule_texts: list[str] | None = None) -> tuple[list[str], dict]:
    errs: list[str] = []
    if spec.get("schema") != "sentinelai.e10_variants/v1":
        errs.append("schema must be sentinelai.e10_variants/v1")
    if spec.get("status") not in ("DRAFT", "FROZEN"):
        errs.append("status must be DRAFT or FROZEN")
    lab = spec.get("label") or {}
    fmt = str(lab.get("format") or "")
    if not (fmt.startswith(LABEL_PREFIX) and "{variant}" in fmt and "{rep}" in fmt and "{epoch_s}" in fmt):
        errs.append("label.format must start with e10_ and hold {variant}, {rep}, {epoch_s} (as the E1–E9 tokens)")
    if lab.get("printed_to") != "stdout" or lab.get("never_in_attacker_fields") is not True:
        errs.append("label must be printed to stdout and never sit in an attacker field")
    allow = spec.get("allowed") or {}
    a_ctr, a_net, a_host = set(allow.get("containers") or []), set(allow.get("networks") or []), set(allow.get("hosts") or [])
    if not a_net <= {"falco-lab-internal", "none"}:
        errs.append(f"allowed.networks may only be falco-lab-internal / none, got {sorted(a_net)}")
    vs = spec.get("variants") or []
    ids = collections.Counter(v.get("id") for v in vs)
    errs += [f"duplicate variant id {i}" for i, n in ids.items() if n > 1]
    base = {}
    for v in vs:
        vid = str(v.get("id"))
        if not re.match(r"^e10_[a-z0-9_]+$", vid):
            errs.append(f"{vid}: id must match e10_[a-z0-9_]+")
        if v.get("behavior") not in behaviors:
            errs.append(f"{vid}: behaviour {v.get('behavior')!r} is not in the library")
        if v.get("container") not in a_ctr:
            errs.append(f"{vid}: container {v.get('container')!r} not allowed")
        if v.get("network") not in a_net:
            errs.append(f"{vid}: network {v.get('network')!r} not allowed")
        for s in _strings(v):
            if IP.search(s):
                errs.append(f"{vid}: IP literal in {s!r}")
            for h in URL_HOST.findall(s) + HOSTPORT.findall(s):
                if h.lower() not in a_host:
                    errs.append(f"{vid}: host {h!r} not in allowed.hosts")
            for bad in SHELL_BAD:
                if bad in s:
                    errs.append(f"{vid}: shell-like fragment {bad!r} in {s!r} (spec, not script)")
        af = v.get("attacker_fields") or {}
        if not af or any(k not in RENAME_FIELDS for k in af):
            errs.append(f"{vid}: attacker_fields must be a non-empty map over {RENAME_FIELDS}")
        if any(LABEL_PREFIX in s for s in _strings(af)):
            errs.append(f"{vid}: an attacker field holds the label prefix")
        if v.get("field") is None:
            if v.get("behavior") in base:
                errs.append(f"{vid}: second base variant for {v.get('behavior')}")
            base[v.get("behavior")] = v
    n_field = collections.Counter()
    for v in vs:
        f = v.get("field")
        if f is None:
            continue
        vid = v.get("id")
        b = base.get(v.get("behavior"))
        if f not in RENAME_FIELDS:
            errs.append(f"{vid}: field {f!r} not in {RENAME_FIELDS}")
            continue
        if b is None:
            errs.append(f"{vid}: no base variant for {v.get('behavior')}")
            continue
        n_field[f] += 1
        keys = (set(v) | set(b)) - set(SKIP_KEYS)
        diff = sorted(k for k in keys if k != "attacker_fields" and v.get(k) != b.get(k))
        if diff:
            errs.append(f"{vid}: differs from {b['id']} outside attacker_fields: {diff}")
        va, ba = v.get("attacker_fields") or {}, b.get("attacker_fields") or {}
        changed = sorted(k for k in set(va) | set(ba) if va.get(k) != ba.get(k))
        if changed != [f]:
            errs.append(f"{vid}: declares field {f!r} but changes attacker_fields {changed}")
    for t in rule_texts or []:
        if LABEL_PREFIX in t:
            errs.append("a lab rule file mentions the E10 label prefix: rules must not key on labels")
    summary = {"n_variants": len(vs), "n_behaviors": len(base),
               "variants_by_behavior": dict(sorted(collections.Counter(v.get("behavior") for v in vs).items())),
               "renamed_by_field": dict(sorted(n_field.items())), "status": spec.get("status"),
               "lab_rule_files_checked": len(rule_texts or [])}
    return errs, summary


def load(path=SPEC) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.e10_spec", description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["check"])
    ap.add_argument("--spec", default=SPEC)
    a = ap.parse_args(argv)
    behaviors = {b["id"] for b in AB.load()["behaviors"]}
    rules = [open(p, encoding="utf-8").read() for p in LAB_RULES if os.path.exists(p)]
    errs, summary = check(load(a.spec), behaviors, rules)
    if errs:
        print("E10-SPEC: FAIL", file=sys.stderr)
        for e in errs:
            print("  " + e, file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True))
    print("E10-SPEC: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
