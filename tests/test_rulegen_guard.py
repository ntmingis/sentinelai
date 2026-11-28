"""D-200: LLM-generated rules are untrusted data. Every refusal path of sentinelai.rulegen_guard is exercised here."""
import datetime
import hashlib
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import identity_scan as IS
from sentinelai import redact as R
from sentinelai import rulegen_guard as G

from sentinelai import llm_local

HAVE_ALLOWLIST = os.path.isfile(G.ALLOWLIST)
# synthetic IPs / paths are assembled at run time so the pre-commit identity scan never sees a literal (D-181)
IP_PRIV, IP_PRIV2, IP_PUB = (".".join(x) for x in (("10", "0", "0", "5"), ("10", "1", "2", "3"), ("8", "8", "8", "8")))
HOME_PATH = "/" + "home" + "/alice/bin/x"
_S, _H, _P = sorted(llm_local.ALLOWED_ENDPOINTS)[0]
HAVE_SANDBOX = bool(shutil.which("bwrap") and shutil.which("falco") and os.path.isfile(G.PINNED_DEFAULT)
                    and os.path.isfile(G.LAB_RULES))

GOOD = b"""- list: llmgen_scanners
  items: [nmap, masscan]
- rule: LLMGEN Network scanner started in container
  desc: A network scanner binary was started inside a container.
  condition: spawned_process and container and proc.name in (llmgen_scanners)
  output: "Scanner started (proc.name=%proc.name exe=%proc.exepath parent=%proc.pname container=%container.name)"
  priority: WARNING
  tags: [container, T1046]
"""


def rule(**kw):
    base = {"rule": "LLMGEN Test rule", "desc": "test rule", "condition": "spawned_process and proc.name = nmap",
            "output": "x proc=%proc.name", "priority": "WARNING"}
    base.update(kw)
    return json.dumps([{k: v for k, v in base.items() if v is not None}]).encode()   # JSON is valid YAML


def AL():
    return G.load_allowlist() if HAVE_ALLOWLIST else {
        "fields": ["proc.name", "proc.exepath", "proc.pname", "container.name", "evt.type", "proc.env"],
        "reserved_names": {"rule": ["Terminal shell in container"], "macro": ["spawned_process", "container"],
                           "list": ["shell_binaries"]}}


class Static(unittest.TestCase):
    def reasons(self, data):
        v = G.check_rule_file(data, AL(), sandbox=False)
        self.assertEqual(v["verdict"], "REJECTED")
        self.assertFalse(v["deployable"])
        return " | ".join(v["reasons"])

    def test_good_file_only_lacks_sandbox(self):
        self.assertEqual(self.reasons(GOOD), "sandbox validation not run (fail closed)")

    def test_yaml_problems(self):
        self.assertIn("YAML rejected", self.reasons(b"- rule: [unclosed\n"))
        self.assertIn("anchors", self.reasons(b"- &a {rule: LLMGEN x}\n- *a\n"))
        self.assertIn("duplicate key", self.reasons(b"- rule: LLMGEN x\n  condition: a\n  condition: b\n"))
        self.assertIn("non-empty list", self.reasons(b"rule: LLMGEN x\n"))
        self.assertIn("larger than", self.reasons(b"#" * 20000))
        self.assertIn("YAML rejected", self.reasons(b"- !!python/object/apply:os.system [id]\n"))

    def test_disable_override_append_exceptions(self):
        self.assertIn("forbidden key 'enabled'", self.reasons(rule(enabled=False)))
        self.assertIn("forbidden key 'override'", self.reasons(rule(override={"condition": "append"})))
        self.assertIn("forbidden key 'append'", self.reasons(rule(append=True)))
        self.assertIn("forbidden key 'exceptions'", self.reasons(rule(exceptions=[{"name": "x", "fields": ["proc.name"]}])))
        self.assertIn("forbidden key 'skip-if-unknown-filter'", self.reasons(rule(**{"skip-if-unknown-filter": True})))
        # disabling a default rule: re-declare it with enabled: false
        self.assertIn("collides", self.reasons(b"- rule: Terminal shell in container\n  enabled: false\n"))
        # turning a default rule off by redefining a macro it uses
        self.assertIn("collides", self.reasons(b"- macro: spawned_process\n  condition: never_true\n" + GOOD))
        self.assertIn("collides", self.reasons(b"- list: shell_binaries\n  items: []\n" + GOOD))

    def test_names_and_kinds(self):
        self.assertIn("must start with", self.reasons(rule(rule="My rule")))
        self.assertIn("must match", self.reasons(b"- macro: my_macro\n  condition: proc.name = x\n" + GOOD))
        self.assertIn("exactly one", self.reasons(b"- required_engine_version: 0.40.0\n" + GOOD))
        self.assertIn("defined twice", self.reasons(GOOD + GOOD[GOOD.index(b"- rule"):]))
        self.assertIn("source must be syscall", self.reasons(rule(source="k8s_audit")))
        self.assertIn("priority", self.reasons(rule(priority="URGENT")))
        self.assertIn("no rule", self.reasons(b"- list: llmgen_x\n  items: [a]\n"))

    def test_output_desc_content(self):
        self.assertIn("URL", self.reasons(rule(output="see http://evil.example/x %proc.name")))
        self.assertIn("URL", self.reasons(rule(desc="report to attacker.com")))
        self.assertIn("IP address", self.reasons(rule(output=f"send to {IP_PRIV} %proc.name")))
        self.assertIn("IP address", self.reasons(rule(desc="from fe80::1 host")))
        self.assertIn("shell (subshell)", self.reasons(rule(output="x $(id) %proc.name")))
        self.assertIn("shell (backtick)", self.reasons(rule(output="x `id` %proc.name")))
        self.assertIn("shell (separator)", self.reasons(rule(desc="ok; rm -rf /")))
        self.assertIn("shell (pipe_to_interpreter)", self.reasons(rule(desc="run it | bash")))
        self.assertIn("shell (shell_c)", self.reasons(rule(desc="use sh -c to run")))
        self.assertIn("shell (redirect)", self.reasons(rule(output="x > /tmp/y %proc.name")))
        self.assertIn("non-ASCII", self.reasons(rule(desc="t‮est")))
        self.assertIn("non-ASCII", self.reasons(rule(output="x\n%proc.name")))
        self.assertIn("URL or IP", self.reasons(f"- list: llmgen_x\n  items: [{IP_PUB}]\n".encode() + GOOD))

    def test_lengths(self):
        self.assertIn("longer than", self.reasons(rule(output="x" * 500)))
        self.assertIn("condition longer", self.reasons(rule(condition="proc.name = a and " * 120 + "evt.type = execve")))
        many = b"".join(f"- rule: LLMGEN r{i}\n  desc: d\n  condition: spawned_process\n  output: o\n  priority: INFO\n"
                        .encode() for i in range(5))
        self.assertIn("more than 4 rules", self.reasons(many))

    def test_fields(self):
        self.assertIn("field 'proc.bogus'", self.reasons(rule(condition="spawned_process and proc.bogus = 1")))
        self.assertIn("field 'proc.vpgid'", self.reasons(rule(output="x %proc.vpgid")))
        self.assertIn("may print secrets", self.reasons(rule(output="x %proc.env")))
        self.assertIn("argument", self.reasons(rule(condition="spawned_process and proc.aname[$(id)] = x")))
        # dotted values in quotes / paths are not fields
        self.assertEqual(G.fields_in('fd.name = /etc/ld.so.preload and proc.name = "a.proc.x"'),
                         [("fd.name", ""), ("proc.name", "")])
        self.assertEqual(G.fields_in("proc.aname[2] in (x)"), [("proc.aname", "[2]")])

    @unittest.skipUnless(HAVE_ALLOWLIST and HAVE_SANDBOX, "pinned rules / allowlist not present")
    def test_allowlist_is_reproducible(self):
        self.assertEqual(G.build_allowlist(), G.load_allowlist())


@unittest.skipUnless(HAVE_ALLOWLIST and HAVE_SANDBOX, "bwrap / falco / pinned rules not present")
class Sandbox(unittest.TestCase):
    def test_good_file_accepted(self):
        v = G.check_rule_file(GOOD)
        self.assertEqual(v["verdict"], "ACCEPTED", v["reasons"])
        self.assertFalse(v["deployable"])

    def test_compile_error_rejected(self):
        v = G.check_rule_file(rule(condition="spawned_process and llmgen_undefined_macro"))
        self.assertEqual(v["verdict"], "REJECTED")
        self.assertIn("FAIL", v["reasons"][0])

    def test_warning_rejected(self):
        v = G.check_rule_file(rule(condition="proc.name = nmap"))     # no event type filter -> Falco warning
        self.assertEqual(v["verdict"], "REJECTED")
        self.assertTrue(v["sandbox"]["warnings"])

    def test_argv_isolation(self):
        argv = G.sandbox_argv("/tmp/x")
        for flag in ("--unshare-all", "--clearenv", "--die-with-parent", "--cap-drop"):
            self.assertIn(flag, argv)
        binds = [argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--ro-bind", "--dev-bind")]
        self.assertEqual(sorted(binds), ["/etc/ld.so.cache", "/tmp/x", "/usr"])
        self.assertNotIn("--bind", argv)
        self.assertNotIn("--share-net", argv)


class NoDeploy(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()

    def ok(self, data=GOOD):
        return {"verdict": "ACCEPTED", "sha256": hashlib.sha256(data).hexdigest()}

    def test_export_only_accepted_and_matching(self):
        with self.assertRaises(PermissionError):
            G.export_for_review(GOOD, {"verdict": "REJECTED", "sha256": self.ok()["sha256"]}, self.out, "a")
        with self.assertRaises(PermissionError):
            G.export_for_review(GOOD + b"\n", self.ok(), self.out, "a")
        p = G.export_for_review(GOOD, self.ok(), self.out, "qwen_s11")
        self.assertTrue(p.startswith(os.path.join(self.out, "llm_rulegen", "review")))
        self.assertTrue(open(p, "rb").read().startswith(b"# NOT DEPLOYED"))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            G.export_for_review(GOOD, self.ok(), self.out, "qwen_s11")   # never overwritten

    def test_export_refuses_falco_dirs_and_odd_names(self):
        for root in ("/etc/falco", "/etc/falco/rules.d/..", "/usr/share/falco"):
            with self.assertRaises(PermissionError):
                G.export_for_review(GOOD, self.ok(), root, "a")
        with self.assertRaises(PermissionError):
            G.export_for_review(GOOD, self.ok(), self.out, "../../x")
        link = os.path.join(self.out, "llm_rulegen")
        os.symlink("/etc/falco", link)
        with self.assertRaises(PermissionError):
            G.export_for_review(GOOD, self.ok(), self.out, "a")

    def test_module_never_touches_live_falco(self):
        src = open(G.__file__, encoding="utf-8").read()
        for word in ("systemctl", "SIGHUP", "os.kill", "import signal", "falcoctl ", "docker.sock", "sudo ", "/api/chat"):
            self.assertNotIn(word, src)


class Isolation(unittest.TestCase):
    NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)

    def seal(self, **kw):
        s = {"schema": "sentinelai.holdout_seal/v1", "sealed_at": "2026-11-30T10:00:00+00:00",
             "captures_sha256": ["a" * 64], "values_sha256": [hashlib.sha256(b"svcwatch").hexdigest()]}
        s.update(kw)
        return s

    def test_seal(self):
        self.assertEqual(G.check_seal(self.seal(), ["b" * 64], self.NOW), [])
        self.assertTrue(G.check_seal({}, [], self.NOW))
        self.assertTrue(G.check_seal(self.seal(sealed_at="2026-12-02T00:00:00+00:00"), [], self.NOW))
        self.assertTrue(G.check_seal(self.seal(sealed_at="2026-11-30T10:00:00"), [], self.NOW))
        self.assertTrue(G.check_seal(self.seal(captures_sha256=[]), [], self.NOW))
        self.assertIn("a generation input is a sealed holdout capture", G.check_seal(self.seal(), ["a" * 64], self.NOW))

    def test_leak(self):
        h = [hashlib.sha256(v.encode()).hexdigest() for v in ("svcwatch", "/opt/.x/bin", "Mozilla/5.0 (Foo Bar)")]
        self.assertFalse(G.leaks_holdout("proc.name=nmap exe=/usr/local/bin/nmap", h))
        self.assertTrue(G.leaks_holdout("proc.name=svcwatch parent=sh", h))
        self.assertTrue(G.leaks_holdout('exe="/opt/.x/bin"', h))
        self.assertTrue(G.leaks_holdout("curl -A Mozilla/5.0 (Foo Bar) http", h))

    def red(self, terms=(("hostname", "labhost-01"), ("username", "alice"))):
        return R.Redactor(list(terms), machine_id="")

    def test_prepare_input_removes_identity(self):
        red = self.red()
        recs = [{"proc.cmdline": f"nmap e10_ab16_base_r1_1795754000 -p 80 {IP_PRIV2}",
                 "proc.exepath": HOME_PATH, "container.id": "abcdef012345", "user.name": "alice",
                 "evt.hostname": "labhost-01", "note": "on labhost-01 ctr 0123456789ab id " + "f" * 64,
                 "capture": "e10cap_x1 marker", "proc.name": "nmap"}]
        out = G.prepare_model_input(recs, red, IS.Scanner(red), tokens=["e10_ab16_base_r1_1795754000"])
        blob = json.dumps(out)
        for secret in ("e10_ab16", "e10cap_x1", IP_PRIV2, "alice", "labhost-01", "abcdef012345", "0123456789ab", "f" * 64):
            self.assertNotIn(secret, blob)
        self.assertNotIn("user.name", out[0])
        self.assertNotIn("container.id", out[0])
        self.assertEqual(out[0]["proc.name"], "nmap")

    def test_prepare_input_fails_closed(self):
        scanner = IS.Scanner(self.red())               # scanner knows a term the redactor does not
        with self.assertRaises(ValueError):
            G.prepare_model_input([{"x": "user alice ran it"}], self.red(terms=[("hostname", "zz-other")]), scanner)


ROUTE_DEFAULT = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                 "ens37\t00000000\t0237A8C0\t0003\t0\t0\t102\t00000000\t0\t0\t0\n")
ROUTE_HOSTONLY = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                  "ens38\t0038A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
V6_LO_REJECT = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 " \
               "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
V6_DEFAULT = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 " \
             "fe800000000000000000000000000001 00000400 00000001 00000000 00450003    ens37\n"


class Preflight(unittest.TestCase):
    MODEL = {"source_repo": "fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF", "format": "gguf",
             "gguf_sha256": "1" * 64, "ollama_digest": "2" * 64, "ollama_tag": "foundation-sec:8b-q8"}
    REPOS = ["fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF"]
    TAGS = [{"name": "foundation-sec:8b-q8", "digest": "2" * 64}]
    EP = f"{_S}://{_H}:{_P}"

    def test_routes(self):
        self.assertTrue(G.has_default_route(ROUTE_DEFAULT))
        self.assertFalse(G.has_default_route(ROUTE_HOSTONLY, V6_LO_REJECT))
        self.assertTrue(G.has_default_route(ROUTE_HOSTONLY, V6_DEFAULT))

    def test_ok(self):
        self.assertEqual(G.preflight(self.MODEL, self.REPOS, "0.40.16", self.TAGS, self.EP, ROUTE_HOSTONLY, V6_LO_REJECT), [])

    def test_refusals(self):
        def bad(**kw):
            m = dict(self.MODEL, **kw.pop("model", {}))
            args = dict(server_version="0.40.16", tags=self.TAGS, endpoint=self.EP, route_v4=ROUTE_HOSTONLY)
            args.update(kw)
            return " | ".join(G.preflight(m, self.REPOS, **args))
        self.assertIn("not pinned", bad(model={"gguf_sha256": "PENDING_HERMES"}))
        self.assertIn("official repo", bad(model={"source_repo": "someone/re-upload"}))
        self.assertIn("gguf", bad(model={"format": "safetensors"}))
        self.assertIn("server version", bad(server_version="0.41.0"))
        self.assertIn("digest differs", bad(tags=[{"name": "foundation-sec:8b-q8", "digest": "3" * 64}]))
        self.assertIn("endpoint", bad(endpoint=f"http://{IP_PUB}:11434"))
        self.assertIn("default route", bad(route_v4=ROUTE_DEFAULT))

    def test_prereg_pins_filled(self):   # D-203: Foundation-Sec pins from Hermes provenance pass the static preflight checks
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "config", "llm_rulegen_prereg.json"), encoding="utf-8") as fh:
            pr = json.load(fh)
        m = pr["models"]["security_model"]
        self.assertNotIn("PENDING_HERMES", json.dumps(pr))
        self.assertTrue(pr["status"].startswith("DRAFT"))                 # still not frozen
        self.assertEqual(m["ollama_server_version"], G.OLLAMA_VERSION)
        self.assertIn("Llama 3.1 Community License", m["licence"])
        tags = [{"name": m["ollama_tag"], "digest": m["ollama_digest"]}]
        self.assertEqual(G.preflight(m, pr["models"]["allowed_repos"], m["ollama_server_version"], tags, self.EP,
                                     ROUTE_HOSTONLY, V6_LO_REJECT), [])

    def test_gguf(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "m.gguf")
        with open(p, "wb") as fh:
            fh.write(b"GGUF" + b"\0" * 100)
        sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
        self.assertEqual(G.check_gguf(p, sha), [])
        self.assertTrue(G.check_gguf(p, "PENDING_HERMES"))
        self.assertTrue(G.check_gguf(p, "0" * 64))
        q = os.path.join(d, "m.bin")
        with open(q, "wb") as fh:
            fh.write(b"\x80\x04pickle")
        self.assertEqual(len(G.check_gguf(q, hashlib.sha256(b"\x80\x04pickle").hexdigest())), 2)


class Audit(unittest.TestCase):
    def test_chain(self):
        p = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        log = G.AuditLog(p)
        v = {"verdict": "REJECTED", "reasons": ["rule:LLMGEN x: forbidden key 'enabled'"], "items": []}
        r1 = log.append(model="m", model_digest="d", seed=11, prompt="P1", raw_output="```yaml\n- rule: x\n```", verdict=v,
                        extracted=b"- rule: x\n")
        log.append(model="m", model_digest="d", seed=22, prompt="P2", raw_output="no yaml", verdict=v)
        self.assertEqual(G.verify_chain(p), [])
        self.assertEqual(r1["reasons"], v["reasons"])
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        lines = open(p).read().splitlines()
        rec = json.loads(lines[0])
        rec["verdict"] = "ACCEPTED"
        with open(p, "w") as fh:
            fh.write(json.dumps(rec) + "\n" + lines[1] + "\n")
        self.assertTrue(G.verify_chain(p))
        with self.assertRaises(PermissionError):
            G.AuditLog("/etc/falco/audit.jsonl")


if __name__ == "__main__":
    unittest.main()
