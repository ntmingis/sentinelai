"""D-180 — static check of the E10 lab script (outside the repo, like run_e9.sh) against the E10 variant spec (D-174).

    python -m sentinelai.e10_static --script run_e10_20261126.sh     # exit 1 + every problem; nothing is executed

Checks (the script is only read; `bash -n` / shellcheck parse it):
  * the variant list E10=... equals the spec ids and the run_e10_* functions;
  * every run_<id> body is ONE call of its behaviour's helper whose arguments are, in order, the spec's attacker_fields
    values for that id, then "$1" (the label): so a renamed variant differs from its base only in the renamed values and the
    label can never sit in a renamed field;
  * helpers / capture trigger: host side only `docker` (exec into falco-lab-target / falco-lab-client) and `printf`; no
    forbidden pattern of e9_static (sudo, --privileged, host network, mounts, wget / nc, URLs to another host, ...); no IP
    literal; every URL is falco-lab-server:8000; each helper prints its label;
  * the capture trigger only runs under CAPTURE=1 and its marker (e10cap_) is not the E10 label prefix (e10_);
  * exit trap: snapshot + back to the default ruleset; originals (run_e1.sh, parse_e1.py) unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

import yaml

from sentinelai import e10_spec as ES
from sentinelai import e9_static as E9

LAB = E9.LAB
HELPER = {"AB16": "e10_ab16", "AB17": "e10_ab17", "AB05": "e10_get", "AB06": "e10_get"}
TRIGGER = "e10_capture_trigger"


def helper_args(behavior: str, f: dict) -> list[str]:
    """Spec attacker_fields -> the helper's argument list (without the label)."""
    if behavior == "AB16":
        return [f["proc_name"]["agent"], f["path"]["agent"], f["proc_name"]["tool"], f["path"]["tool"]]
    if behavior == "AB17":
        return [f["proc_name"]["searcher"], f["path"]["target_file"]]
    if behavior == "AB05":
        return [f["prefix"]["placeholder"], f["user_agent"]["ua"]]
    if behavior == "AB06":
        return ["", f["user_agent"]["ua"]]
    raise KeyError(behavior)


def bodies(text: str, names_rx: str) -> dict:
    """name -> body for `name(){ ... }` at line start (quotes respected), as e9_static.functions but any name."""
    out = {}
    for m in re.finditer(r"^(" + names_rx + r")\(\)\{", text, re.M):
        i, depth, q = m.end(), 1, None
        while i < len(text) and depth:
            c = text[i]
            if q:
                if c == "\\" and q == '"':
                    i += 1
                elif c == q:
                    q = None
            elif c in "'\"":
                q = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        out[m.group(1)] = text[m.end():i - 1]
    return out


def variant_list(text: str) -> list[str]:
    m = re.search(r'^E10="([^"]*)"', text, re.M)
    return m.group(1).replace("\\\n", " ").split() if m else []


def check(lab: str = LAB, script: str = "run_e10_20261126.sh", spec_path: str = ES.SPEC) -> dict:
    path = os.path.join(lab, script)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    with open(spec_path, encoding="utf-8") as fh:
        spec = yaml.safe_load(fh)
    res = {"script": script, "sha256": E9.sha(path), "spec_sha256": E9.sha(spec_path), "checks": {}}
    c = res["checks"]
    c["originals_unchanged"] = {f: E9.sha(os.path.join(lab, f)) == h for f, h in E9.ORIGINALS.items()}
    p = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
    c["bash_n"] = "PASS" if p.returncode == 0 else "FAIL: " + p.stderr[:200]
    sc = shutil.which("shellcheck")
    c["shellcheck"] = ("PASS" if subprocess.run([sc, "-S", "error", path], capture_output=True).returncode == 0 else "FAIL")\
        if sc else "NOT_TESTED: shellcheck not installed"
    ids = [v["id"] for v in spec["variants"]]
    runs = bodies(text, r"run_e10_\w+")
    lst = variant_list(text)
    c["variants"] = {"n_spec": len(ids), "list_equals_spec": lst == ids,
                     "functions_equal_spec": sorted(n[len("run_"):] for n in runs) == sorted(ids)}
    arg_bad = {}
    for v in spec["variants"]:
        body = runs.get("run_" + v["id"])
        want = [HELPER[v["behavior"]]] + helper_args(v["behavior"], v["attacker_fields"]) + ["$1"]
        try:
            got = shlex.split(body.strip().rstrip(";").strip()) if body is not None else None
        except ValueError as e:
            got = [f"unparsable: {e}"]
        if got != want:
            arg_bad[v["id"]] = {"want": want, "got": got}
    c["variant_calls_match_spec"] = arg_bad
    helpers = bodies(text, "|".join(sorted(set(HELPER.values()) | {TRIGGER})))
    c["helpers_present"] = sorted(set(HELPER.values()) | {TRIGGER}) == sorted(helpers)
    harm = {}
    for n, b in helpers.items():
        errs = []
        bad_host = sorted(set(E9.host_commands(b)) - E9.HOST_OK)
        if bad_host:
            errs.append("host command(s): " + ", ".join(bad_host))
        errs += E9.docker_targets_ok(b)
        errs += [rx for rx in E9.FORBIDDEN if re.search(rx, b)]
        if ES.IP.search(b):
            errs.append("IP literal")
        hosts = set(re.findall(r"https?://([^/:\s\"']+)", b))
        if hosts - {"falco-lab-server"}:
            errs.append(f"URL host(s) {sorted(hosts - {'falco-lab-server'})}")
        if n != TRIGGER and not re.search(r'echo [^\n]*"\$L"', b):
            errs.append("does not print its label")
        if errs:
            harm[n] = errs
    c["harmless_violations"] = harm
    c["capture"] = {"default_off": bool(re.search(r"CAPTURE=\$\{CAPTURE:-0\}", text)),
                    "trigger_only_if_capture": bool(re.search(r'if \[ "\$CAPTURE" = 1 \]; then\n[^\n]*' + TRIGGER, text)),
                    "trigger_marker_not_label_prefix": "e10cap_" in text and not "e10cap_".startswith(ES.LABEL_PREFIX)}
    fin = bodies(text.replace("finish(){", "run_finish(){"), "run_finish").get("run_finish") or ""
    c["trap"] = {"exit_trap": bool(re.search(r"^trap finish EXIT", text, re.M)),
                 "finish_restores_baseline": "back_to_default" in fin,
                 "baseline_restores_default_ruleset": "./ruleset.sh default first" in text,
                 "finish_snapshots_logs": "falco_events.json" in fin and "audit.log" in fin}
    res["tools_needed"] = {"falco-lab-target": ["sh", "cat", "mkdir", "chmod", "dirname", "printf", "grep", "cp", "python3"],
                           "falco-lab-client": ["sh", "curl"]}
    res["owner_tool_check"] = {img: f"sudo docker run --rm --entrypoint sh {img} -c 'for b in {' '.join(t)}; do "
                                    "command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE'"
                               for img, t in res["tools_needed"].items()}
    v = c["variants"]
    res["pass"] = (all(c["originals_unchanged"].values()) and c["bash_n"] == "PASS" and not c["shellcheck"].startswith("FAIL")
                   and v["list_equals_spec"] and v["functions_equal_spec"] and not arg_bad and c["helpers_present"]
                   and not harm and all(c["capture"].values()) and all(c["trap"].values()))
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.e10_static", description=__doc__.split("\n")[0])
    ap.add_argument("--lab", default=LAB)
    ap.add_argument("--script", default="run_e10_20261126.sh")
    a = ap.parse_args(argv)
    res = check(a.lab, a.script)
    print(json.dumps(res, indent=1, sort_keys=True, ensure_ascii=False))
    print("E10-STATIC:", "PASS" if res["pass"] else "FAIL")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
