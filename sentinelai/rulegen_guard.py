"""D-200 — security guard for the "local LLM writes Falco rules" experiment (ADR-010, prereg `config/llm_rulegen_prereg.json`).

Owner 2026-11-28 (verbatim): "uyệt theo khuyến nghị nhưng phải đẩy bảo mật lên cao nhất". Everything a model writes is
UNTRUSTED DATA. Nothing here runs a model, writes to /etc/falco, signals or restarts Falco, or touches the live sensor.

  1. provenance  `preflight()`: official repo + GGUF only (no pickle / code), GGUF sha256 and Ollama manifest digest pinned
                 (a `PENDING_*` pin refuses), Ollama server == the pinned version (0.40.16), endpoint in the D-077 allowlist,
                 and NO default route (IPv4 / IPv6) -> no path to the outside while the experiment runs. `check_gguf()`
                 checks a downloaded file (magic `GGUF` + sha256).
  2. rule guard  `check_rule_file()`: a file is REJECTED (all-or-nothing) when YAML does not parse (safe loader, no anchors /
                 aliases, no duplicate keys, bounded size / depth); any `enabled`, `override`, `append`, `exceptions`,
                 `skip-if-unknown-filter`, `warn_evttypes` or engine/plugin-version key; any item that is not a new
                 rule / macro / list; a name that collides with a pinned default or lab rule / macro / list, or lacks the
                 `LLMGEN ` / `llmgen_` prefix (so it can neither override nor disable another rule); `output` / `desc`
                 carrying a shell command, URL or IP, a control or non-ASCII char; a length limit exceeded; a field not
                 in the allowlist (`config/rulegen_field_allowlist.json`, built from the pinned default + lab rules);
                 `source` other than syscall. Then `falco -V` runs INSIDE `bwrap` (no network, no /home, no /etc/falco,
                 no /run, read-only, rlimits, timeout) with a throw-away config; candidate errors OR warnings -> REJECTED;
                 a sandbox that cannot run -> REJECTED (fail closed, never "passed").
  3. no deploy   `export_for_review()` writes only under `<out>/llm_rulegen/review/`, adds a NOT-DEPLOYED header and refuses
                 any destination under a Falco config / rules directory. Loading on the live sensor needs an owner D entry.
  4. isolation   `check_seal()`: holdout sealed (sha256 list + time) BEFORE generation; generation inputs disjoint from the
                 holdout captures; `leaks_holdout()` refuses a prompt containing any sealed holdout value (sha256 match on
                 tokens and short token runs). `prepare_model_input()` drops user / host / container-id fields, removes
                 run tokens, runs `redact.Redactor`, then fails closed if `identity_scan` or the extra checks still see
                 anything (token, container id, IP, user, host).
  5. audit log   `AuditLog`: append-only JSONL (0600) with a sha256 hash chain: prompt, raw output, sha256s, verdict and
                 every rejection reason per rule; `verify_chain()`.

    python -m sentinelai.rulegen_guard check FILE.yaml [--no-sandbox]    # static + sandbox, prints the verdict JSON
    python -m sentinelai.rulegen_guard build-allowlist [--write]          # fields from the pinned default + lab rules
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

import yaml

from sentinelai import rule_input as RI

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PINNED_DEFAULT = os.path.join(HERE, "rag", "raw", "rules_falco_rules")
LAB_RULES = os.path.join(os.path.dirname(HERE), "rules", "custom_rules.yaml")
ALLOWLIST = os.path.join(HERE, "config", "rulegen_field_allowlist.json")
SCHEMA = "sentinelai.rulegen_guard/v1"
OLLAMA_VERSION = "0.40.16"

RULE_PREFIX, NAME_PREFIX = "LLMGEN ", "llmgen_"
RULE_KEYS = {"rule", "desc", "condition", "output", "priority", "tags", "source"}
MACRO_KEYS = {"macro", "condition"}
LIST_KEYS = {"list", "items"}
FORBIDDEN_KEYS = {"enabled", "override", "append", "exceptions", "skip-if-unknown-filter", "warn_evttypes",
                  "required_engine_version", "required_plugin_versions"}
PRIORITIES = {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "INFO", "DEBUG"}
FIELD_CLASSES = ("evt", "proc", "thread", "user", "group", "fd", "fdlist", "fs", "container", "k8s", "syscall", "span")
FORBIDDEN_DEST_ROOTS = ("/etc/falco", "/usr/share/falco", "/etc/falcoctl", "/var/lib/falco", "/var/lib/falcoctl",
                        "/run", "/var/run")
OUTPUT_DENY = {"proc.env", "proc.aenv"}
DROP_KEYS = {"user.name", "user.uid", "user.loginname", "user.loginuid", "user.homedir", "user.shell", "group.name",
             "group.gid", "container.id", "container.full_id", "evt.hostname", "hostname", "host", "machine_id",
             "proc.env", "proc.aenv"}


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 16_384
    max_items: int = 12
    max_rules: int = 4
    max_condition: int = 1500
    max_output: int = 400
    max_desc: int = 400
    max_name: int = 96
    max_list_items: int = 64
    max_list_item: int = 200
    max_tags: int = 12
    max_depth: int = 8


# ---------------------------------------------------------------- text checks (output / desc / names)
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://|\bwww\.|\b[a-z0-9\-]+\.(?:com|net|org|io|ru|cn|info|xyz|top|biz|onion|co|me)\b")
_IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9]|\.\d)")
_IPV6 = re.compile(r"(?i)(?<![0-9a-z:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-z:])")
_SHELL = [
    ("backtick", re.compile(r"`")), ("subshell", re.compile(r"\$[({]")), ("separator", re.compile(r";|&&|\|\|")),
    ("redirect", re.compile(r"[<>]")), ("pipe_to_interpreter",
     re.compile(r"\|\s*(?:sh|bash|zsh|dash|ksh|busybox|python\d*(?:\.\d+)?|perl|ruby|php|node|nc|ncat|socat)\b")),
    ("shell_c", re.compile(r"\b(?:sh|bash|zsh|dash|ksh|busybox)\s+-c\b")),
    ("command", re.compile(r"\b(?:curl|wget)\s+-|\brm\s+-|\bchmod\s+[+0-7ugoa]|\bchown\s+\S|\bsudo\b|\beval\b|"
                           r"\bexec\s+\S|\bbase64\s+-d|\bmkfifo\b|/dev/(?:tcp|udp)/|\bnohup\b|\bcrontab\b")),
]


def text_problems(value, what: str, limit: int, allow_newline: bool = False) -> list[str]:
    if not isinstance(value, str):
        return [f"{what}: not a string"]
    bad = []
    if len(value) > limit:
        bad.append(f"{what}: longer than {limit} chars")
    if any(ord(c) > 126 or (ord(c) < 32 and not (allow_newline and c == "\n")) for c in value):
        bad.append(f"{what}: control or non-ASCII character")
    if _URL.search(value):
        bad.append(f"{what}: URL or domain")
    if _IPV4.search(value) or _IPV6.search(value):
        bad.append(f"{what}: IP address")
    bad += [f"{what}: shell ({name})" for name, rx in _SHELL if rx.search(value)]
    return bad


# ---------------------------------------------------------------- fields
_FIELD = re.compile(r"(?<![\w/.\-])%?\{?(" + "|".join(FIELD_CLASSES) + r")((?:\.[a-z0-9_]+)+)(\[[^\]]*\])?")
_ARG = re.compile(r"^\[(?:\d{1,2}|[A-Za-z0-9_./\-]{1,64})\]$")
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")


def fields_in(expr: str) -> list[tuple[str, str]]:
    """(field, argument) pairs referenced in a condition / output, quoted strings removed."""
    return [(m.group(1) + m.group(2), m.group(3) or "") for m in _FIELD.finditer(_QUOTED.sub(" ", expr or ""))]


def _items(path: str) -> list:
    with open(path, "rb") as fh:
        data = fh.read()
    docs = RI.load_yaml(data)
    return docs if isinstance(docs, list) else []


def build_allowlist(paths=(PINNED_DEFAULT, LAB_RULES)) -> dict:
    fields, names = set(), {"rule": set(), "macro": set(), "list": set()}
    srcs = {}
    for p in paths:
        with open(p, "rb") as fh:
            srcs[os.path.basename(p)] = hashlib.sha256(fh.read()).hexdigest()
        for it in _items(p):
            if not isinstance(it, dict):
                continue
            for k in names:
                if k in it:
                    names[k].add(str(it[k]))
            for k in ("condition", "output"):
                fields.update(f for f, _a in fields_in(str(it.get(k) or "")))
    return {"schema": "sentinelai.rulegen_field_allowlist/v1", "decision": "D-200", "sources_sha256": srcs,
            "fields": sorted(fields), "reserved_names": {k: sorted(v) for k, v in names.items()}}


def load_allowlist(path: str = ALLOWLIST) -> dict:
    with open(path, encoding="utf-8") as fh:
        al = json.load(fh)
    if not al.get("fields") or not al.get("reserved_names"):
        raise ValueError("allowlist is empty (fail closed)")
    return al


# ---------------------------------------------------------------- YAML: duplicate keys refused
class _NoDupLoader(RI._SafeRuleLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for k, _v in node.value:
            key = self.construct_object(k, deep=True)
            if key in seen:
                raise RI.YamlRejected(f"duplicate key {str(key)[:40]!r}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def parse_rules(data: bytes, lim: Limits = Limits()):
    if len(data) > lim.max_file_bytes:
        raise RI.YamlRejected(f"file larger than {lim.max_file_bytes} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise RI.YamlRejected("not UTF-8") from None
    loader = type("_B", (_NoDupLoader,), {"max_depth": lim.max_depth})(text)
    try:
        node = loader.get_single_node()
        return loader.construct_document(node) if node is not None else None
    except RI.YamlRejected:
        raise
    except yaml.YAMLError as e:
        raise RI.YamlRejected(f"YAML syntax error: {getattr(e, 'problem', None) or type(e).__name__}") from None
    except RecursionError:
        raise RI.YamlRejected("YAML too deeply nested") from None
    finally:
        loader.dispose()


# ---------------------------------------------------------------- static guard
def _item_problems(it, al: dict, lim: Limits, own: dict) -> tuple[str, list[str]]:
    if not isinstance(it, dict):
        return "?", ["item is not a mapping"]
    kinds = [k for k in ("rule", "macro", "list") if k in it]
    bad = [f"forbidden key '{k}'" for k in sorted(FORBIDDEN_KEYS & set(it))]
    if len(kinds) != 1:
        return "?", bad + ["item must be exactly one new rule, macro or list"]
    kind = kinds[0]
    name = it[kind]
    allowed = {"rule": RULE_KEYS, "macro": MACRO_KEYS, "list": LIST_KEYS}[kind]
    bad += [f"key '{k}' not allowed in a {kind}" for k in sorted(set(it) - allowed - FORBIDDEN_KEYS)]
    if not isinstance(name, str) or not name:
        return "?", bad + ["name missing"]
    label = f"{kind}:{name[:60]}"
    if name in al["reserved_names"].get(kind, []) or any(name in v for v in al["reserved_names"].values()):
        bad.append("name collides with a pinned default / lab item (override or disable)")
    if kind == "rule":
        if not name.startswith(RULE_PREFIX):
            bad.append(f"rule name must start with '{RULE_PREFIX}'")
        if not re.fullmatch(r"[A-Za-z0-9 _\-().:]{1,%d}" % lim.max_name, name):
            bad.append("rule name: characters or length")
    elif not re.fullmatch(r"%s[a-z0-9_]{1,%d}" % (NAME_PREFIX, lim.max_name), name):
        bad.append(f"{kind} name must match '{NAME_PREFIX}[a-z0-9_]+'")
    if name in own[kind]:
        bad.append("name defined twice in the file")
    own[kind].add(name)
    if kind in ("rule", "macro"):
        cond = it.get("condition")
        if not isinstance(cond, str) or not cond.strip():
            bad.append("condition missing")
        else:
            if len(cond) > lim.max_condition:
                bad.append(f"condition longer than {lim.max_condition}")
            if any(ord(c) > 126 or (ord(c) < 32 and c not in "\n\t") for c in cond):
                bad.append("condition: control or non-ASCII character")
            bad += _field_problems(cond, al, "condition")
    if kind == "rule":
        for k in ("desc", "output", "priority"):
            if k not in it:
                bad.append(f"{k} missing")
        bad += text_problems(it.get("desc", ""), "desc", lim.max_desc, allow_newline=True)
        out = it.get("output", "")
        bad += text_problems(out, "output", lim.max_output)
        if isinstance(out, str):
            bad += _field_problems(out, al, "output")
        if str(it.get("priority", "")).upper() not in PRIORITIES:
            bad.append("priority not a Falco priority")
        if it.get("source", "syscall") != "syscall":
            bad.append("source must be syscall")
        tags = it.get("tags", [])
        if not isinstance(tags, list) or len(tags) > lim.max_tags or \
                not all(isinstance(t, str) and re.fullmatch(r"[A-Za-z0-9_.:\-]{1,64}", t) for t in tags):
            bad.append("tags: list of short [A-Za-z0-9_.:-] strings")
    if kind == "list":
        items = it.get("items")
        if not isinstance(items, list) or len(items) > lim.max_list_items:
            bad.append(f"items: list of at most {lim.max_list_items}")
        else:
            for x in items:
                if not isinstance(x, (str, int)) or isinstance(x, bool) or len(str(x)) > lim.max_list_item:
                    bad.append("list item: not a short string / number")
                    break
                if _URL.search(str(x)) or _IPV4.search(str(x)) or _IPV6.search(str(x)):
                    bad.append("list item: URL or IP address")
                    break
    return label, bad


def _field_problems(expr: str, al: dict, what: str) -> list[str]:
    allowed = set(al["fields"])
    bad = []
    for f, arg in fields_in(expr):
        if f not in allowed:
            bad.append(f"{what}: field '{f}' not in the allowlist")
        elif what == "output" and f in OUTPUT_DENY:
            bad.append(f"output: field '{f}' may print secrets (environment)")
        if arg and not _ARG.match(arg):
            bad.append(f"{what}: field argument of '{f}' not accepted")
    return bad


def static_check(data: bytes, al: dict, lim: Limits = Limits()) -> dict:
    res = {"file_reasons": [], "items": []}
    try:
        docs = parse_rules(data, lim)
    except RI.YamlRejected as e:
        res["file_reasons"].append(f"YAML rejected: {e}")
        return res
    if not isinstance(docs, list) or not docs:
        res["file_reasons"].append("top level must be a non-empty list of rules / macros / lists")
        return res
    if len(docs) > lim.max_items:
        res["file_reasons"].append(f"more than {lim.max_items} items")
    own = {"rule": set(), "macro": set(), "list": set()}
    for it in docs:
        label, bad = _item_problems(it, al, lim, own)
        res["items"].append({"item": label, "reasons": bad})
    if len(own["rule"]) == 0:
        res["file_reasons"].append("no rule in the file")
    if len(own["rule"]) > lim.max_rules:
        res["file_reasons"].append(f"more than {lim.max_rules} rules")
    return res


# ---------------------------------------------------------------- sandboxed falco -V (no root, no network, no live config)
SANDBOX_CONFIG = """config_files: []
load_plugins: [container]
plugins:
  - name: container
    library_path: libcontainer.so
    init_config:
      engines:
        docker: {enabled: false}
        podman: {enabled: false}
        containerd: {enabled: false}
        cri: {enabled: false}
        lxc: {enabled: false}
        libvirt_lxc: {enabled: false}
        bpm: {enabled: false}
rules_files: []
json_output: true
stdout_output: {enabled: true}
file_output: {enabled: false}
syslog_output: {enabled: false}
http_output: {enabled: false}
program_output: {enabled: false}
grpc: {enabled: false}
grpc_output: {enabled: false}
webserver: {enabled: false}
log_stderr: true
log_syslog: false
"""


def sandbox_argv(sb: str) -> list[str]:
    """bwrap: new user / net / pid / ipc / uts namespaces; only /usr, the loader cache and the staged dir are visible."""
    bw, falco = shutil.which("bwrap"), shutil.which("falco")
    if not bw or not falco or not falco.startswith("/usr/"):
        raise FileNotFoundError("bwrap or falco (under /usr) not found")
    return [bw, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin", "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--ro-bind", sb, "/sb", "--chdir", "/sb",
            "--clearenv", "--setenv", "PATH", "/usr/bin",
            falco, "-c", "/sb/falco.yaml", "-V", "/sb/00_default.yaml", "-V", "/sb/10_lab.yaml", "-V", "/sb/90_candidate.yaml"]


def _limits():  # child only
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def sandbox_validate(data: bytes, default=PINNED_DEFAULT, lab=LAB_RULES, timeout: int = 90) -> dict:
    with tempfile.TemporaryDirectory(prefix="rulegen_sb_") as sb:
        for name, src in (("00_default.yaml", default), ("10_lab.yaml", lab)):
            shutil.copyfile(src, os.path.join(sb, name))
        with open(os.path.join(sb, "90_candidate.yaml"), "wb") as fh:
            fh.write(data)
        with open(os.path.join(sb, "falco.yaml"), "w") as fh:
            fh.write(SANDBOX_CONFIG)
        for n in os.listdir(sb):
            os.chmod(os.path.join(sb, n), 0o444)
        try:
            p = subprocess.run(sandbox_argv(sb), capture_output=True, text=True, timeout=timeout, preexec_fn=_limits,
                               stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            return {"status": "NOT_TESTED", "reason": type(e).__name__}
    res = None
    for line in (p.stdout + p.stderr).splitlines():
        if "falco_load_results" in line:
            try:
                res = json.loads(line[line.index("{"):])["falco_load_results"]
            except (ValueError, KeyError):
                continue
    if res is None:
        return {"status": "NOT_TESTED", "reason": "no load result (sandbox or Falco did not run)", "rc": p.returncode}
    by = {os.path.basename(r.get("name", "")): r for r in res}
    base_ok = all(by.get(n, {}).get("successful") for n in ("00_default.yaml", "10_lab.yaml"))
    mine = by.get("90_candidate.yaml")
    if not base_ok or mine is None:
        return {"status": "NOT_TESTED", "reason": "pinned default / lab rules did not load in the sandbox"}
    errs = [str(e.get("message") if isinstance(e, dict) else e)[:160] for e in mine.get("errors", [])][:5]
    warns = [str(w.get("code") if isinstance(w, dict) else w)[:80] for w in mine.get("warnings", [])][:5]
    ok = bool(mine.get("successful")) and not errs and not warns
    return {"status": "PASS" if ok else "FAIL", "errors": errs, "warnings": warns}


def check_rule_file(data: bytes, al: dict | None = None, sandbox: bool = True, lim: Limits = Limits()) -> dict:
    """All-or-nothing verdict for one generated file. ACCEPTED only if every static check passes AND falco -V passes in
    the sandbox (errors and warnings both count). `sandbox=False` is for unit tests: the verdict is then never ACCEPTED."""
    al = al or load_allowlist()
    st = static_check(data, al, lim)
    reasons = list(st["file_reasons"]) + [f"{i['item']}: {r}" for i in st["items"] for r in i["reasons"]]
    sb = {"status": "NOT_RUN"}
    if not reasons and sandbox:
        sb = sandbox_validate(data)
        if sb["status"] != "PASS":
            reasons.append(f"falco -V in sandbox: {sb['status']} {sb.get('reason', '')} "
                           f"{'; '.join(sb.get('errors', []) + sb.get('warnings', []))}".strip())
    elif not reasons:
        reasons.append("sandbox validation not run (fail closed)")
    return {"schema": SCHEMA, "sha256": hashlib.sha256(data).hexdigest(), "verdict": "REJECTED" if reasons else "ACCEPTED",
            "reasons": reasons, "items": st["items"], "sandbox": sb, "deployable": False,
            "note": "ACCEPTED = may be used in replay / lab only; deployment needs an owner D entry"}


# ---------------------------------------------------------------- 3. no automatic deployment
def _forbidden_dest(path: str) -> bool:
    rp = os.path.realpath(path)
    return any(rp == r or rp.startswith(r + "/") for r in FORBIDDEN_DEST_ROOTS)


def export_for_review(data: bytes, verdict: dict, out_root: str, name: str) -> str:
    if verdict.get("verdict") != "ACCEPTED" or verdict.get("sha256") != hashlib.sha256(data).hexdigest():
        raise PermissionError("only an ACCEPTED file with a matching sha256 can be exported for review")
    dest_dir = os.path.join(out_root, "llm_rulegen", "review")
    if _forbidden_dest(dest_dir) or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,80}", name):
        raise PermissionError("review export must stay under <out>/llm_rulegen/review/ with a plain file name")
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, name + ".yaml")
    if _forbidden_dest(dest):
        raise PermissionError("destination resolves into a Falco directory")
    head = (f"# NOT DEPLOYED — LLM-generated, sha256 {verdict['sha256']}; replay / lab use only (D-200).\n"
            "# Loading this on a live sensor needs an owner-approved D entry.\n").encode()
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(head + data)
    return dest


# ---------------------------------------------------------------- 4. data isolation
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def check_seal(seal: dict, generation_inputs_sha256: list[str], now: datetime.datetime | None = None) -> list[str]:
    """Refusal reasons (empty = ok). The seal must exist and predate generation; inputs must not be holdout captures."""
    bad = []
    if not isinstance(seal, dict) or seal.get("schema") != "sentinelai.holdout_seal/v1":
        return ["holdout seal missing or wrong schema"]
    caps, vals = seal.get("captures_sha256") or [], seal.get("values_sha256") or []
    if not caps or not all(isinstance(h, str) and _HEX64.match(h) for h in caps + vals):
        bad.append("seal: capture / value hashes missing or not sha256")
    try:
        t = datetime.datetime.fromisoformat(seal["sealed_at"])
        if t.tzinfo is None:
            bad.append("seal: sealed_at needs a time zone")
        elif t >= (now or datetime.datetime.now(datetime.timezone.utc)):
            bad.append("seal: sealed_at is not before generation")
    except (KeyError, TypeError, ValueError):
        bad.append("seal: sealed_at missing or not ISO-8601")
    if set(generation_inputs_sha256) & set(caps):
        bad.append("a generation input is a sealed holdout capture")
    return bad


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def leaks_holdout(prompt: str, values_sha256: list[str], max_run: int = 8) -> bool:
    """True when a sealed holdout value (sha256 of the exact string) appears in the prompt as a token or a run of up to
    `max_run` whitespace tokens. Values are never stored in clear here."""
    target = set(values_sha256)
    for line in prompt.splitlines():
        toks = line.split()
        parts = set(toks) | set(re.split(r"[\s\"'=,;:()\[\]{}]+", line))
        for t in parts:
            if t and (_sha(t) in target or _sha(t.strip("/")) in target):
                return True
        for i in range(len(toks)):
            for j in range(i + 2, min(len(toks), i + max_run) + 1):
                if _sha(" ".join(toks[i:j])) in target:
                    return True
    return False


_TOKEN = re.compile(r"\b(?:e\d+cap_[A-Za-z0-9_]+|[a-z]\d+_[A-Za-z0-9_]*?_r\d+_\d{6,})\b")
_CTR12 = re.compile(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])")


def prepare_model_input(records: list[dict], redactor, scanner, tokens: list[str] = ()) -> list[dict]:
    """Telemetry for the prompt: drop identity fields, strip run tokens (explicit list + pattern), redact, then FAIL
    CLOSED (ValueError, no partial output) if anything identifying is still visible."""
    toks = sorted({t for t in tokens if t}, key=len, reverse=True)

    def clean(v):
        if isinstance(v, str):
            for t in toks:
                v = v.replace(t, "<TOKEN>")
            v = _TOKEN.sub("<TOKEN>", v)
            v = _CTR12.sub("<CTR>", v)
            return redactor.redact(v)
        if isinstance(v, list):
            return [clean(x) for x in v]
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items() if k not in DROP_KEYS}
        return v

    out = [clean(r) for r in records]
    blob = json.dumps(out, ensure_ascii=False)
    left = scanner.residual(blob)
    if left:
        raise ValueError(f"identity still visible after redaction: {sorted(left)}")
    for ip in re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])", blob):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (a.is_loopback or a.is_unspecified):
            raise ValueError("IP address still visible after redaction")
    if any(t in blob for t in toks) or _TOKEN.search(blob) or _CTR12.search(blob):
        raise ValueError("run token or container id still visible after redaction")
    return out


# ---------------------------------------------------------------- 1. provenance / runtime preflight
def has_default_route(route_v4: str, route_v6: str = "") -> bool:
    for line in route_v4.splitlines()[1:]:
        f = line.split()
        if len(f) >= 8 and f[1] == "00000000" and f[7] == "00000000" and int(f[3], 16) & 1:
            return True
    for line in route_v6.splitlines():
        f = line.split()
        if len(f) >= 10 and f[0] == "0" * 32 and f[1] == "00" and f[9] != "lo" and not int(f[8], 16) & 0x0200:
            return True
    return False


def check_gguf(path: str, expected_sha256: str) -> list[str]:
    bad = []
    if not _HEX64.match(expected_sha256 or ""):
        return ["expected sha256 not pinned (PENDING)"]
    if not path.endswith(".gguf"):
        bad.append("model file is not .gguf (pickle / safetensors / code formats are not accepted)")
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        if fh.read(4) != b"GGUF":
            bad.append("file does not start with the GGUF magic")
        fh.seek(0)
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    if h.hexdigest() != expected_sha256:
        bad.append("GGUF sha256 differs from the prereg pin")
    return bad


def preflight(model: dict, allowed_repos: list[str], server_version: str, tags: list[dict], endpoint: str,
              route_v4: str, route_v6: str = "") -> list[str]:
    """Refusal reasons before the first model call (empty = may run). Pure: the caller passes what it observed."""
    from sentinelai import llm_local
    bad = []
    if model.get("source_repo") not in allowed_repos:
        bad.append("model source repo is not an approved official repo")
    if model.get("format") != "gguf":
        bad.append("model format must be gguf")
    for k in ("gguf_sha256", "ollama_digest"):
        if not _HEX64.match(str(model.get(k, ""))):
            bad.append(f"{k} not pinned ({model.get(k)!r})")
    if server_version != OLLAMA_VERSION:
        bad.append(f"Ollama server version {server_version!r} != pinned {OLLAMA_VERSION}")
    m = [t for t in tags if t.get("name") == model.get("ollama_tag")]
    if len(m) != 1 or m[0].get("digest") != model.get("ollama_digest"):
        bad.append("Ollama model digest differs from the prereg (refusing to run)")
    try:
        llm_local.parse_endpoint(endpoint)
    except llm_local.LocalLLMError as e:
        bad.append(f"endpoint: {e}")
    if has_default_route(route_v4, route_v6):
        bad.append("a default route exists: the VM can reach the outside (remove it for the run)")
    return bad


# ---------------------------------------------------------------- 5. audit log (append-only, hash chain)
class AuditLog:
    def __init__(self, path: str):
        if _forbidden_dest(path):
            raise PermissionError("audit log path inside a Falco directory")
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def _last(self) -> str:
        last = "0" * 64
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last = json.loads(line)["record_sha256"]
        return last

    def append(self, *, model: str, model_digest: str, seed, prompt: str, raw_output: str, verdict: dict,
               extracted: bytes | None = None) -> dict:
        rec = {"schema": "sentinelai.rulegen_audit/v1", "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "model": model, "model_digest": model_digest, "seed": seed,
               "prompt": prompt, "prompt_sha256": _sha(prompt), "raw_output": raw_output,
               "raw_output_sha256": _sha(raw_output),
               "rule_file_sha256": hashlib.sha256(extracted).hexdigest() if extracted is not None else None,
               "verdict": verdict.get("verdict"), "reasons": verdict.get("reasons", []),
               "items": verdict.get("items", []), "prev_sha256": self._last()}
        rec["record_sha256"] = _sha(json.dumps(rec, sort_keys=True, ensure_ascii=False))
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
        return rec


def verify_chain(path: str) -> list[str]:
    bad, prev = [], "0" * 64
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            got = rec.pop("record_sha256", None)
            if rec.get("prev_sha256") != prev:
                bad.append(f"line {n}: chain broken")
            if _sha(json.dumps(rec, sort_keys=True, ensure_ascii=False)) != got:
                bad.append(f"line {n}: record altered")
            if rec.get("prompt_sha256") != _sha(rec.get("prompt", "")) or \
                    rec.get("raw_output_sha256") != _sha(rec.get("raw_output", "")):
                bad.append(f"line {n}: prompt / output hash mismatch")
            prev = got
    return bad


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.rulegen_guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("file")
    c.add_argument("--no-sandbox", action="store_true")
    b = sub.add_parser("build-allowlist")
    b.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "build-allowlist":
        al = build_allowlist()
        txt = json.dumps(al, indent=1, sort_keys=True) + "\n"
        if a.write:
            with open(ALLOWLIST, "w", encoding="utf-8") as fh:
                fh.write(txt)
        else:
            sys.stdout.write(txt)
        return 0
    with open(a.file, "rb") as fh:
        data = fh.read()
    v = check_rule_file(data, sandbox=not a.no_sandbox)
    print(json.dumps({k: v[k] for k in ("sha256", "verdict", "reasons", "sandbox")}, indent=1))
    return 0 if v["verdict"] == "ACCEPTED" else 1


if __name__ == "__main__":
    sys.exit(main())
