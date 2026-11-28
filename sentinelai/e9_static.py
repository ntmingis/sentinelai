"""D-144: static checks of the lab script run_e9.sh (written, NOT run; no sudo, no docker). The script lives in the lab root
(outside this git repo); its sha256 is recorded in the report.

  1 `bash -n` parses; `shellcheck` when installed (else NOT_TESTED)
  2 the E9 list equals the set of run_e9_* functions; >= 21 variants; >= 3 per family (7 families)
  3 no E9 variant repeats an E1 / DEV / E4 variant of run_e1.sh, by name or by command body (normalised)
  4 every variant runs INSIDE a lab container: on the host only `docker` and `printf` (stdin) may appear, and every docker call
    targets falco-lab-target / falco-lab-client, or a `docker run` of image falco-lab-target named falco-lab-shmexec
  5 harmless: no forbidden token (privilege, host mounts, external network, persistent preload, destructive rm ...) and every
    variant ends in /bin/echo, a FALCO_E9 / E9_PTRACE label, or the lab test server's script
  6 an EXIT trap snapshots the logs, removes falco-lab-shmexec and restores the baseline ruleset
  7 the tools each image must provide (for the owner to check: the assistant may not run docker)
run_e1.sh and parse_e1.py must be byte-identical to their recorded sha256 (they are never edited).

    python -m sentinelai.e9_static [--lab ..] [--publish]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.dirname(HERE)
BENCH = os.path.join(HERE, "benchmarks", "e9")
ORIGINALS = {"run_e1.sh": "b46f159a9d67260038c9644ab9dde8b35a24857a6ed09df8cfa96a4bee782e8b",
             "parse_e1.py": "44151db22c540a87d8eed9d80ff7534577502b4fdbd479f597275ceb86a6cda5"}
FAMILY = {"memfd": r"e9_memfd_", "/proc/self/fd": r"e9_procfd_", "/dev/shm": r"e9_shm_", "LD_PRELOAD": r"e9_preload_",
          "download-pipe": r"e9_curl_", "interpreter": r"e9_(perl_e|awk_system|sh_stdin)$", "ptrace": r"e9_ptrace_"}
HOST_OK = {"docker", "printf"}
CONTAINERS = {"falco-lab-target", "falco-lab-client"}
FORBIDDEN = (r"\bsudo\b", r"--privileged", r"--pid[= ]host", r"--net(work)?[= ]host", r"(?<![\w-])-v\s+/", r"--mount",
             r"/etc/ld\.so\.preload", r"\bchmod\s+[ug]?\+s\b", r"\bmount\b", r"\biptables\b", r"\binsmod\b", r"\bnc\b",
             r"\bncat\b", r"\bwget\b", r"rm\s+-rf\s+/(\s|$|')", r"https?://(?!falco-lab-server:8000/)", r"\bdd\b", r"\bmkfs")
PAYLOAD = re.compile(r"/bin/echo|FALCO_E9_|E9_PTRACE_|falco-lab-server:8000/test\.sh")
TOOLS = ("perl", "python3", "awk", "sh", "bash", "env", "cp", "ln", "mkdir", "rm", "chmod", "curl", "sleep",
         "/lib64/ld-linux-x86-64.so.2", "/usr/local/lib/libpreload_test.so")


def sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def functions(text: str, prefix: str) -> dict:
    """name -> body (text between `run_<name>(){` and the matching closing `}` at depth 0, quotes respected)."""
    out = {}
    for m in re.finditer(r"^run_(" + prefix + r"\w*)\(\)\{", text, re.M):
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


def strip_quotes(body: str) -> str:
    """Quoted text -> `Q`; backslash-newline continuations are joined first (they continue ONE command)."""
    body = body.replace("\\\n", " ")
    out, q, i = [], None, 0
    while i < len(body):
        c = body[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = None
                out.append("Q")
        elif c in "'\"":
            q = c
        else:
            out.append(c)
        i += 1
    return "".join(out)


def host_commands(body: str) -> list[str]:
    s = strip_quotes(body)
    segs = re.split(r"\|\||&&|[;|\n]", s)
    return [seg.split()[0] for seg in segs if seg.split()]


def docker_targets_ok(body: str) -> list[str]:
    """Every docker call (outside quotes) must be: exec into a lab container, run image falco-lab-target named
    falco-lab-shmexec, or rm -f falco-lab-shmexec."""
    errs = []
    s = strip_quotes(body)
    for seg in re.split(r"\|\||&&|[;|\n]", s):
        w = seg.split()
        if not w or w[0] != "docker":
            continue
        if w[1:2] == ["exec"]:
            if not any(x in CONTAINERS for x in w):
                errs.append("docker exec outside a lab container")
        elif w[1:2] == ["run"]:
            if "falco-lab-target" not in w or "falco-lab-shmexec" not in w or "--rm" not in w:
                errs.append("docker run not of image falco-lab-target named falco-lab-shmexec with --rm")
        elif w[1:3] == ["rm", "-f"]:
            if w[3:4] != ["falco-lab-shmexec"]:
                errs.append("docker rm of another container")
        else:
            errs.append(f"docker {w[1] if len(w) > 1 else ''} not allowed")
    return errs


def normalise(body: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\b(e4|e9)_\w+", "X", body)).strip()


def e9_list(text: str) -> list[str]:
    m = re.search(r'^E9="([^"]*)"', text, re.M | re.S)
    return m.group(1).replace("\\\n", " ").split() if m else []


def tools_by_image(fns: dict) -> dict:
    res = {"falco-lab-target": set(), "falco-lab-client": set()}
    for body in fns.values():
        img = "falco-lab-client" if "falco-lab-client" in body else "falco-lab-target"
        for t in TOOLS:
            if re.search(r"(?<![\w/.-])" + re.escape(t) + r"(?![\w.-])", body):
                res[img].add(t)
        if "PRELOAD" in body and "libpreload" not in body:
            res[img].add("/usr/local/lib/libpreload_test.so")
    return {k: sorted(v - {"printf"}) for k, v in res.items()}


def check(lab: str = LAB, script: str = "run_e9.sh") -> dict:
    path = os.path.join(lab, script)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    with open(os.path.join(lab, "run_e1.sh"), encoding="utf-8") as fh:
        e1 = fh.read()
    res = {"script": script, "sha256": sha(path), "checks": {}}
    c = res["checks"]
    c["originals_unchanged"] = {f: sha(os.path.join(lab, f)) == h for f, h in ORIGINALS.items()}
    p = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
    c["bash_n"] = "PASS" if p.returncode == 0 else "FAIL: " + p.stderr[:200]
    sc = shutil.which("shellcheck")
    if sc:
        q = subprocess.run([sc, "-S", "error", path], capture_output=True, text=True)
        c["shellcheck"] = "PASS" if q.returncode == 0 else "FAIL: " + q.stdout[:300]
    else:
        c["shellcheck"] = "NOT_TESTED: shellcheck not installed"
    fns = functions(text, "e9_")
    lst = e9_list(text)
    fam = {f: [v for v in lst if re.match(rx, v)] for f, rx in FAMILY.items()}
    c["variants"] = {"n": len(lst), "list_equals_functions": sorted(lst) == sorted(fns),
                     "per_family": {f: len(v) for f, v in fam.items()},
                     "unassigned": sorted(set(lst) - {v for vs in fam.values() for v in vs})}
    old = functions(e1, "")
    every = functions(text, "")                          # every run_* function, not only run_e9_*
    c["no_overlap"] = {"old_variants": len(old), "name_clash": sorted(set(old) & (set(every) | set(lst))),
                       "body_clash": sorted(n for n, b in every.items() if normalise(b) in {normalise(x) for x in old.values()})}
    inside, harm = {}, {}
    for n, b in fns.items():
        bad_host = sorted(set(host_commands(b)) - HOST_OK)
        errs = (["host command(s): " + ", ".join(bad_host)] if bad_host else []) + docker_targets_ok(b)
        if errs:
            inside[n] = errs
        hit = [rx for rx in FORBIDDEN if re.search(rx, b)]
        if hit or not PAYLOAD.search(b):
            harm[n] = hit + ([] if PAYLOAD.search(b) else ["no echo / label payload"])
    c["inside_container_violations"] = inside
    c["harmless_violations"] = harm
    c["trap"] = {"exit_trap": bool(re.search(r"^trap finish EXIT", text, re.M)),
                 "finish_restores_baseline": "back_to_default" in (functions(text.replace("finish(){", "run_finish(){"), "finish").get("finish") or ""),
                 "baseline_restores_default_ruleset": "./ruleset.sh default first" in text,
                 "finish_removes_shmexec": "docker rm -f falco-lab-shmexec" in (functions(text.replace("finish(){", "run_finish(){"), "finish").get("finish") or "")}
    res["tools_needed"] = tools_by_image(fns)
    res["owner_tool_check"] = {img: f"sudo docker run --rm --entrypoint sh {img} -c 'for b in {' '.join(t for t in tools)}; do "
                                    "command -v $b >/dev/null 2>&1 || [ -e $b ] || echo MISSING $b; done; echo CHECK_DONE'"
                               for img, tools in res["tools_needed"].items()}
    v = c["variants"]
    res["pass"] = (all(c["originals_unchanged"].values()) and c["bash_n"] == "PASS" and not c["shellcheck"].startswith("FAIL")
                   and v["n"] >= 21 and v["list_equals_functions"] and all(n >= 3 for n in v["per_family"].values())
                   and not v["unassigned"] and not c["no_overlap"]["name_clash"] and not c["no_overlap"]["body_clash"]
                   and not inside and not harm and all(c["trap"].values()))
    return res


def render(res: dict) -> str:
    c = res["checks"]
    L = ["<!-- generated by sentinelai.e9_static; do not edit by hand -->", f"# {res['script']} — static checks (D-144; not run)", "",
         f"Script sha256 `{res['sha256']}`. Result: **{'PASS' if res['pass'] else 'FAIL'}**.", "",
         f"- originals unchanged (sha256 recorded): {c['originals_unchanged']}",
         f"- `bash -n`: {c['bash_n']}; shellcheck: {c['shellcheck']}",
         f"- variants: {c['variants']['n']}; list = functions: {c['variants']['list_equals_functions']}; per family "
         f"{c['variants']['per_family']}; unassigned {c['variants']['unassigned']}",
         f"- overlap with the {c['no_overlap']['old_variants']} E1 / DEV / E4 variants of run_e1.sh: names "
         f"{c['no_overlap']['name_clash'] or 'none'}, command bodies {c['no_overlap']['body_clash'] or 'none'}",
         f"- inside-container violations: {c['inside_container_violations'] or 'none'}",
         f"- harmless violations: {c['harmless_violations'] or 'none'}",
         f"- trap: {c['trap']}", "", "## Tools each image must provide (owner to check; the assistant may not run docker)", ""]
    for img, t in res["tools_needed"].items():
        L += [f"- `{img}`: {', '.join(t)}", f"  - `{res['owner_tool_check'][img]}`"]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lab", default=LAB)
    ap.add_argument("--script", default="run_e9.sh", help="script name in --lab (D-162: dated copies such as run_e9_20261125.sh)")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args(argv)
    res = check(a.lab, a.script)
    stem = "static_check" if a.script == "run_e9.sh" else "static_check_" + os.path.splitext(a.script)[0]
    md = render(res)
    if a.publish:
        os.makedirs(BENCH, exist_ok=True)
        with open(os.path.join(BENCH, stem + ".json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, sort_keys=True, indent=1)
            fh.write("\n")
        with open(os.path.join(BENCH, stem + ".md"), "w", encoding="utf-8") as fh:
            fh.write(md)
    print(md, end="")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
