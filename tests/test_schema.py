import json
import os
import tempfile
import unittest

from sentinelai.schema import Event, make_event_id, read_jsonl, validate, write_jsonl


def mk(**kw):
    base = dict(run_id="r1", source="auditd", ts_ns=1, raw_ref="r1/audit.log:serial=7")
    base.update(kw)
    base["event_id"] = make_event_id(base["source"], base["run_id"], base["raw_ref"])
    return Event(**base)


class TestSchema(unittest.TestCase):
    def test_valid_minimal(self):
        self.assertEqual(validate(mk()), [])

    def test_event_id_deterministic(self):
        self.assertEqual(make_event_id("falco", "r", "x"), make_event_id("falco", "r", "x"))
        self.assertNotEqual(make_event_id("falco", "r", "x"), make_event_id("auditd", "r", "x"))

    def test_rejects_bad_source_and_tampered_id(self):
        ev = mk(source="syslog")
        self.assertTrue(any("source" in e for e in validate(ev)))
        ev2 = Event(**{**mk().to_dict(), "event_id": "deadbeef", "tags": ()})
        self.assertTrue(any("event_id" in e for e in validate(ev2)))

    def test_rejects_missing_raw_ref_and_bad_types(self):
        errs = validate(mk(raw_ref="", pid="12"))
        self.assertTrue(any("raw_ref" in e for e in errs))
        self.assertTrue(any("pid" in e for e in errs))

    def test_bool_is_not_int(self):
        self.assertTrue(any("ts_ns" in e for e in validate(mk(ts_ns=True))))

    def test_falco_needs_rule(self):
        self.assertTrue(any("falco_rule" in e for e in validate(mk(source="falco"))))

    def test_no_label_field(self):
        # Ground truth must never live on the telemetry event.
        self.assertFalse({"label", "is_attack", "technique"} & set(mk().to_dict()))

    def test_from_dict_rejects_unknown(self):
        with self.assertRaises(ValueError):
            Event.from_dict({**mk().to_dict(), "label": 1})

    def test_jsonl_roundtrip(self):
        evs = [mk(tags=("a", "b"), extra={"k": [1]}), mk(raw_ref="r1/audit.log:serial=8")]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "e.jsonl")
            write_jsonl(p, evs)
            self.assertEqual(read_jsonl(p), evs)
            with open(p) as fh:
                self.assertEqual(json.loads(fh.readline())["tags"], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
