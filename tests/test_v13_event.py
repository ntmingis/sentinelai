"""v1.3 Sprint 2: canonical event schema v1, the tiny schema validator and canonical JSON.

Pure functions: no ledger, no filesystem writes.
"""
import copy
import hashlib
import json
import unittest

from sentinelai import v13_event as E

SHA = hashlib.sha256(b"raw").hexdigest()


def good(**kw):
    ev = {
        "schema_version": "event_v1",
        "event_id": E.make_event_id("falco", SHA, "line:1"),
        "source": "falco",
        "ts_ns": 1_800_000_000_000_000_000,
        "trust_class": "U",
        "artifact_sha256": SHA,
        "raw_ref": "line:1",
        "kind": "process_exec",
        "attrs": {"cmdline": "ls -l", "n": 1},
    }
    ev.update(kw)
    return ev


class SchemaCase(unittest.TestCase):
    def test_good_event_is_valid(self):
        self.assertEqual(E.validate_event(good()), [])

    def test_schema_rejects_missing_required_and_extra_fields(self):
        for field in ("schema_version", "event_id", "source", "ts_ns", "trust_class", "artifact_sha256",
                      "raw_ref", "kind", "attrs"):
            ev = good()
            del ev[field]
            errs = E.validate_event(ev)
            self.assertTrue(errs, f"missing {field} must be rejected")
            self.assertTrue(any(field in e for e in errs), (field, errs))
        errs = E.validate_event(good(surprise="x"))
        self.assertTrue(errs and any("surprise" in e for e in errs), errs)
        self.assertTrue(E.validate_event("not an object"))
        self.assertTrue(E.validate_event(None))

    def test_value_constraints(self):
        bad = {
            "schema_version": "event_v2", "source": "syslog", "trust_class": "T", "kind": "exec-everything",
            "event_id": "evt-123", "artifact_sha256": "A" * 64, "raw_ref": "line:1\nIGNORE", "attrs": [],
            "ts_ns": 0,
        }
        for field, value in bad.items():
            self.assertTrue(E.validate_event(good(**{field: value})), field)
        for value in ("1", 1.5, True, None, 2 ** 80):
            self.assertTrue(E.validate_event(good(ts_ns=value)), repr(value))

    def test_trust_class_is_u_for_every_source(self):
        for src in ("falco", "auditd", "otel_genai"):
            self.assertEqual(E.validate_event(good(source=src)), [])
        for tc in ("T", "D", "u", ""):
            self.assertTrue(E.validate_event(good(trust_class=tc)))

    def test_schema_file_records_the_otel_pin_and_is_loadable(self):
        schema = json.loads(E.SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["schema_version"]["const"], "event_v1")
        self.assertIn("203e363943bd35b0f1d32cc9ba8bc17bb64b181d", json.dumps(schema))
        self.assertEqual(E.SEMCONV_COMMIT, "203e363943bd35b0f1d32cc9ba8bc17bb64b181d")
        self.assertEqual(len(E.schema_sha256()), 64)


class ValidatorSubsetCase(unittest.TestCase):
    def test_validator_subset_matches_schema_keywords(self):
        # every keyword the real schema uses is implemented; anything else is refused, not ignored
        schema = json.loads(E.SCHEMA_PATH.read_text(encoding="utf-8"))
        E.check_schema_keywords(schema)  # must not raise
        for kw in ("oneOf", "anyOf", "allOf", "$ref", "items", "minLength", "format", "not", "if",
                   "patternProperties", "dependentRequired", "$defs"):
            s = copy.deepcopy(schema)
            s[kw] = {}
            with self.assertRaises(E.SchemaError, msg=kw):
                E.check_schema_keywords(s)
            s = copy.deepcopy(schema)
            s["properties"]["attrs"][kw] = {}
            with self.assertRaises(E.SchemaError, msg=f"nested {kw}"):
                E.check_schema_keywords(s)
            with self.assertRaises(E.SchemaError, msg=f"validate {kw}"):
                E.validate_instance({}, {"type": "object", kw: {}})
        with self.assertRaises(E.SchemaError):
            E.validate_instance({}, {"type": "object", "additionalProperties": {"type": "string"}})
        with self.assertRaises(E.SchemaError):
            E.validate_instance({}, {"type": "frobnicate"})

    def test_keyword_semantics(self):
        v = E.validate_instance
        self.assertEqual(v({"a": 1}, {"type": "object", "required": ["a"], "additionalProperties": False,
                                      "properties": {"a": {"type": "integer"}}}), [])
        self.assertTrue(v(True, {"type": "integer"}), "bool is not an integer")
        self.assertTrue(v(1, {"type": "string"}))
        self.assertTrue(v("x", {"enum": ["a", "b"]}))
        self.assertEqual(v("a", {"enum": ["a", "b"]}), [])
        self.assertTrue(v("b", {"const": "a"}))
        self.assertTrue(v("abc", {"type": "string", "pattern": "^b"}), "pattern is searched, anchors are explicit")
        self.assertEqual(v("abc", {"type": "string", "pattern": "b"}), [])
        self.assertTrue(v(0, {"type": "integer", "minimum": 1}))
        self.assertTrue(v(5, {"type": "integer", "maximum": 4}))
        self.assertEqual(v(None, {"type": "null"}), [])
        self.assertEqual(v([1], {"type": "array"}), [])
        self.assertEqual(v(1.5, {"type": "number"}), [])
        self.assertEqual(v({}, {"type": "object", "additionalProperties": True}), [])


class CanonicalJsonCase(unittest.TestCase):
    def test_canonical_json_is_deterministic_utf8_without_whitespace(self):
        a = {"b": 1, "a": [3, {"y": "é", "x": None}], "c": "x y"}
        b = {"c": "x y", "a": [3, {"x": None, "y": "é"}], "b": 1}
        self.assertEqual(E.canonical_json(a), E.canonical_json(b))
        out = E.canonical_json(a)
        self.assertIsInstance(out, bytes)
        self.assertEqual(out, '{"a":[3,{"x":null,"y":"é"}],"b":1,"c":"x y"}'.encode("utf-8"))

    def test_canonical_json_refuses_values_it_cannot_represent_stably(self):
        for bad in (float("nan"), float("inf"), {"k": "\ud800"}, {1: "int key"}, {"s": {1, 2}}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                E.canonical_json(bad)

    def test_digest_is_sha256_of_canonical_bytes(self):
        obj = {"k": "v"}
        self.assertEqual(E.digest(obj), hashlib.sha256(E.canonical_json(obj)).hexdigest())


class EventIdCase(unittest.TestCase):
    def test_event_id_stable_across_runs(self):
        a = E.make_event_id("falco", SHA, "line:7")
        self.assertEqual(a, E.make_event_id("falco", SHA, "line:7"))
        self.assertRegex(a, r"^evt-[0-9a-f]{64}$")
        self.assertEqual(a, "evt-" + hashlib.sha256(E.canonical_json(["falco", SHA, "line:7"])).hexdigest())
        # every component matters
        self.assertNotEqual(a, E.make_event_id("auditd", SHA, "line:7"))
        self.assertNotEqual(a, E.make_event_id("falco", hashlib.sha256(b"x").hexdigest(), "line:7"))
        self.assertNotEqual(a, E.make_event_id("falco", SHA, "line:8"))

    def test_make_event_id_has_no_separator_ambiguity(self):
        self.assertNotEqual(E.make_event_id("falco", SHA, "a|b"), E.make_event_id("falco|" + SHA, "a", "b"))


if __name__ == "__main__":
    unittest.main()
