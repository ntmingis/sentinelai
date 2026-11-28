"""Tests for sentinelai.e10_spec (D-174): static E10 spec check on fake specs + the tracked spec."""
import unittest

from sentinelai import attacker_behaviors as AB
from sentinelai import e10_spec as E


def var(vid, field, af, **kw):
    v = {"id": vid, "behavior": "AB16", "field": field, "container": "falco-lab-target", "network": "falco-lab-internal",
         "tool_stub": True, "action": "stub prints label", "attacker_fields": af}
    v.update(kw)
    return v


BASE_AF = {"proc_name": {"tool": "nmap"}, "path": {"tool": "/usr/local/bin"}}


def spec(*variants):
    return {"schema": "sentinelai.e10_variants/v1", "status": "DRAFT",
            "label": {"format": "e10_{variant}_r{rep}_{epoch_s}", "printed_to": "stdout", "carried_in": "argv",
                      "never_in_attacker_fields": True},
            "allowed": {"containers": ["falco-lab-target", "falco-lab-client"], "networks": ["falco-lab-internal", "none"],
                        "hosts": ["falco-lab-server"]},
            "variants": list(variants) or [var("e10_ab16_base", None, BASE_AF),
                                           var("e10_ab16_proc_name", "proc_name",
                                               {"proc_name": {"tool": "svchealth"}, "path": {"tool": "/usr/local/bin"}})]}


class TestCheck(unittest.TestCase):
    def ok(self, s, rules=None):
        return E.check(s, {"AB16", "AB05"}, rules)

    def test_valid(self):
        errs, s = self.ok(spec())
        self.assertEqual(errs, [])
        self.assertEqual(s["renamed_by_field"], {"proc_name": 1})

    def test_rename_must_change_exactly_declared_field(self):
        both = var("e10_ab16_x", "proc_name", {"proc_name": {"tool": "svchealth"}, "path": {"tool": "/tmp"}})
        none = var("e10_ab16_y", "path", dict(BASE_AF))
        errs, _ = self.ok(spec(var("e10_ab16_base", None, BASE_AF), both, none))
        self.assertTrue(any("e10_ab16_x" in e and "changes attacker_fields" in e for e in errs))
        self.assertTrue(any("e10_ab16_y" in e and "changes attacker_fields" in e for e in errs))

    def test_rename_must_not_change_anything_else(self):
        other = var("e10_ab16_z", "proc_name", {"proc_name": {"tool": "svchealth"}, "path": {"tool": "/usr/local/bin"}},
                    container="falco-lab-client")
        errs, _ = self.ok(spec(var("e10_ab16_base", None, BASE_AF), other))
        self.assertTrue(any("outside attacker_fields" in e for e in errs))

    def test_network_and_hosts(self):
        bad = var("e10_ab16_base", None, BASE_AF, network="bridge", action="GET http://example.com/x then " + ".".join(["10", "0", "0", "1"]))   # D-202: run time
        errs, _ = self.ok(spec(bad))
        self.assertTrue(any("network" in e for e in errs))
        self.assertTrue(any("example.com" in e for e in errs))
        self.assertTrue(any("IP literal" in e for e in errs))
        good = var("e10_ab16_base", None, BASE_AF, action="GET falco-lab-server:8000/zzz")
        self.assertEqual(self.ok(spec(good))[0], [])

    def test_label_never_in_attacker_field_and_rules_never_key_on_it(self):
        bad = var("e10_ab16_base", None, {"proc_name": {"tool": "e10_tool"}})
        errs, _ = self.ok(spec(bad), rules=["- rule: x\n  condition: proc.cmdline contains e10_"])
        self.assertTrue(any("label prefix" in e for e in errs))
        self.assertTrue(any("must not key on labels" in e for e in errs))

    def test_no_shell_payload_unknown_behaviour_single_base(self):
        errs, _ = self.ok(spec(var("e10_ab16_base", None, BASE_AF, action="run $(id)"),
                               var("e10_ab16_b2", None, BASE_AF), var("e10_ab99_base", None, BASE_AF, behavior="AB99")))
        self.assertTrue(any("shell-like" in e for e in errs))
        self.assertTrue(any("second base" in e for e in errs))
        self.assertTrue(any("not in the library" in e for e in errs))

    def test_user_agent_semicolon_is_not_shell(self):
        v = var("e10_ab16_base", None, {"user_agent": {"ua": "Mozilla/5.0 (X11; Linux x86_64)"}})
        self.assertEqual(self.ok(spec(v))[0], [])


class TestTrackedSpec(unittest.TestCase):
    def test_tracked_spec_passes(self):
        behaviors = {b["id"] for b in AB.load()["behaviors"]}
        errs, s = E.check(E.load(), behaviors, [])
        self.assertEqual(errs, [])
        self.assertEqual(s["status"], "DRAFT")  # not frozen: no prereg yet


if __name__ == "__main__":
    unittest.main()
