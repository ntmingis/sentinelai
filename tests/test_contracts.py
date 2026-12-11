"""D-055 data contracts: contract file stays in sync with code, and the checker catches drift (synthetic out/)."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import fields

from sentinelai import contracts as K
from sentinelai.schema import Event


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class TestContracts(unittest.TestCase):
    def setUp(self):
        self.c = K.load_contracts()
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.out = t.name
        for name, c in self.c["artefacts"].items():
            for rel in c["paths"]:
                p = os.path.join(self.out, rel)
                if c["format"] == "jsonl":
                    rec = {k: None for k in c["required"]}
                    rec.update(c.get("constants", {}))
                    if "event_id" in c.get("patterns", {}):
                        rec.update(event_id="a" * 40, source="auditd")
                    if "incident_id" in c.get("patterns", {}):
                        rec["incident_id"] = "b" * 16
                    w(p, json.dumps(rec) + "\n")
                elif c["format"] in ("csv", "tsv"):
                    sep = "\t" if c["format"] == "tsv" else ","
                    cols = list(c["required"]) + (["f_n_exec"] if c.get("feature_columns_from") else [])
                    w(p, sep.join(cols) + "\n")
                else:
                    obj = {k: 1 for k in c["required"]}
                    if name == "FeatureList":
                        obj["features"] = {"f_n_exec": "x"}
                    w(p, json.dumps(obj))

    def bad(self):
        return {(n, r): e for n, ps in K.check(self.out, self.c).items() for r, e in ps.items() if e}

    def test_event_contract_matches_schema_dataclass(self):
        self.assertEqual(self.c["artefacts"]["NormalizedEvent"]["required"], [f.name for f in fields(Event)])

    def test_synthetic_out_passes(self):
        self.assertEqual(self.bad(), {})

    def test_missing_file_and_key(self):
        os.remove(os.path.join(self.out, "eval/results.json"))
        w(os.path.join(self.out, "timeline/incidents.jsonl"), json.dumps({"incident_id": "b" * 16}) + "\n")
        bad = self.bad()
        self.assertEqual(bad[("EvaluationResult", "eval/results.json")], ["missing file"])
        self.assertIn("missing", bad[("SecurityIncident", "timeline/incidents.jsonl")][0])

    def test_patterns_constants_and_garbage(self):
        rec = {k: None for k in self.c["artefacts"]["NormalizedEvent"]["required"]}
        rec.update(event_id="XYZ", source="syslog", untrusted_text=False)
        w(os.path.join(self.out, "events_falco.jsonl"), json.dumps(rec) + "\nnot json\n[1]\n")
        errs = self.bad()[("NormalizedEvent", "events_falco.jsonl")]
        self.assertEqual(len(errs), 5)

    def test_feature_column_drift_and_json_shape(self):
        w(os.path.join(self.out, "features/feature_list.json"), json.dumps({"window_s": 15, "features": {"f_new": ""}}))
        w(os.path.join(self.out, "models/models_manifest.json"), "[]")
        bad = self.bad()
        self.assertIn("f_new", bad[("FeatureVector", "features/windows.csv")][0])
        self.assertEqual(bad[("ModelMetadata", "models/models_manifest.json")], ["top level is not an object"])

    def test_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(K.main(["check", "--out", self.out]), 0)
        self.assertIn("CONTRACTS: PASS", buf.getvalue())
        os.remove(os.path.join(self.out, "split/split.csv"))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(K.main(["check", "--out", self.out]), 1)


if __name__ == "__main__":
    unittest.main()
