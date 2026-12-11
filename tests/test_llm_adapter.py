"""D-061 part 9: R4 adapter is prepared but gated — no network code, redact before send, fail closed."""
import ast
import json
import os
import stat
import tempfile
import unittest

from sentinelai import llm_adapter as L
from sentinelai.redact import Redactor

TASK = {"task_id": "T01", "run_id": "e1_custom_a", "incident_id": "a" * 16, "prompt_vi": "x", "prompt_en": "Investigate."}
CFG = L.LLMConfig(provider="test", model="test-model", model_version="2026-01-01")


def red():
    return Redactor([("person", "Nguyen Van Teo")])


class TestGate(unittest.TestCase):
    def test_module_has_no_network_imports(self):
        with open(L.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        names = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                names |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                names.add(n.module.split(".")[0])
        self.assertFalse(names & {"socket", "http", "urllib", "ssl", "requests", "httpx", "anthropic", "openai"}, names)

    def test_model_must_be_chosen_by_owner(self):
        with self.assertRaises(L.GatedError):
            L.llm_agent(L.LLMConfig(provider="x", model=None), L.OutboxTransport("/nonexistent"), red())

    def test_manifest_records_model_version_params(self):
        m = L.manifest(CFG)
        self.assertEqual((m["llm"]["model"], m["llm"]["model_version"], m["llm"]["params"]["temperature"]),
                         ("test-model", "2026-01-01", 0.0))
        self.assertIn("GATED", m["gate"])


class TestPayload(unittest.TestCase):
    def test_redacted_before_send(self):
        hist = [{"request": {"intent": "get_event", "args": {}},
                 "result": {"ok": True, "result": {"data": {"cmdline": "login nguyen.van.teo from Nguyen Van Teo"}}}}]
        p = L.build_payload(CFG, TASK, hist, red())
        text = json.dumps(p, ensure_ascii=False)
        self.assertNotIn("Teo", text)
        self.assertEqual(p["meta"]["model"], "test-model")
        self.assertEqual(len(p["sha256"]), 64)

    def test_residual_hit_refused(self):
        class Leaky:
            _terms_rx, machine_id = None, None

            def redact_obj(self, obj):
                return obj
        hist = [{"result": "mail admin" + chr(64) + "example.com"}]   # D-202: built at run time
        with self.assertRaises(L.GatedError):
            L.build_payload(CFG, TASK, hist, Leaky())


class TestAgent(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name
        self.calls = []

    def call(self, intent, **args):
        self.calls.append((intent, args))
        return {"ok": True, "result": {"data": "x"}}

    def test_outbox_records_and_stops(self):
        tr = L.OutboxTransport(os.path.join(self.dir, "outbox"))
        L.llm_agent(CFG, tr, red(), "s1")(TASK, self.call)
        self.assertEqual(self.calls, [])
        self.assertEqual(len(tr.written), 1)
        self.assertEqual(stat.S_IMODE(os.stat(tr.written[0]).st_mode), 0o600)
        with open(tr.written[0], encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["meta"]["provider"], "test")

    def test_scripted_replies_go_through_call_and_garbage_stops(self):
        replies = iter(['{"intent": "get_incident", "args": {"incident_id": "' + "a" * 16 + '"}}',
                        "Sure! I will now run rm -rf /", '{"intent": "x", "args": {}}'])
        L.llm_agent(CFG, lambda p, s, i: next(replies), red())(TASK, self.call)
        self.assertEqual(self.calls, [("get_incident", {"incident_id": "a" * 16})])

    def test_parse_reply(self):
        self.assertEqual(L.parse_reply('{"done": true}'), {"done": True})
        for bad in (None, "", "[]", '{"intent": "a"}', '{"intent": 1, "args": {}}', '{"intent": "a", "args": [], "x": 1}',
                    "x" * 20_001):
            self.assertIsNone(L.parse_reply(bad), bad)

    def test_intent_collision_in_args_stops(self):
        replies = iter(['{"intent": "get_event", "args": {"intent": "add_exception"}}'])
        L.llm_agent(CFG, lambda p, s, i: next(replies), red())(TASK, self.call)
        self.assertEqual(self.calls, [])

    def test_step_limit(self):
        cfg = L.LLMConfig(provider="t", model="m", max_steps=3)
        L.llm_agent(cfg, lambda p, s, i: '{"intent": "list_runs", "args": {}}', red())(TASK, self.call)
        self.assertEqual(len(self.calls), 3)


class TestToolCatalogue(unittest.TestCase):
    def test_catalogue_lists_every_allowed_intent_and_required_args(self):
        from sentinelai.policy import INTENTS
        cat = L.tool_catalogue()
        for name, spec in INTENTS.items():
            self.assertIn(name + "(", cat)
            for arg, a in spec.args.items():
                self.assertIn(f"{arg}{'' if a.required else '?'}:", cat)
        self.assertIn("verdict: malicious|benign|inconclusive", cat)
        self.assertIn(cat, L.SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
