"""D-183: E10 parser on a SYNTHETIC run directory (no lab data; no E9 / E8 data)."""
import json
import os
import shutil
import tempfile
import unittest

from sentinelai import e10_parse as P

T0 = 1795700000000                        # ms


def _alert(rule, t_ms, cmd, container="falco-lab-target", pcmd=None):
    of = {"evt.time": t_ms * 1_000_000, "container.name": container, "proc.cmdline": cmd}
    if pcmd:
        of["proc.pcmdline"] = pcmd
    return json.dumps({"rule": rule, "output": f"x cmd={cmd}", "output_fields": of})


class E10Parse(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.tok1, self.tok2 = f"e10_ab16_base_r1_{T0 // 1000}", f"e10_ab05_base_r1_{T0 // 1000 + 20}"
        self.cap = f"e10cap_e10_ab16_base_r1_{T0 // 1000 - 2}"
        self.write("runs.csv",
                   "technique,rep,start_ms,end_ms,exit_code,token,audit_lost_delta,capture_token\n"
                   f"e10_ab16_base,1,{T0},{T0 + 5000},0,{self.tok1},0,{self.cap}\n"
                   f"e10_ab05_base,1,{T0 + 20000},{T0 + 25000},0,{self.tok2},0,\n")
        self.write("e10_ab16_base_1.out", f"E10_AB16_TOOL {self.tok1}\nE10_AB16 {self.tok1}\n")
        self.write("e10_ab05_base_1.out", f"E10_GET 404 {self.tok2}\n")
        self.write("falco_events.json", "\n".join([
            _alert("Rule A", T0 - 1000, f"python3 -c x {self.cap}"),                   # capture trigger: set apart
            _alert("Rule B", T0 + 1000, "nmap", pcmd=f"sh -c nmap {self.tok1}"),        # token in the parent: attributed
            _alert("Rule C", T0 + 2000, "ls"),                                           # in window, no token
            _alert("Rule D", T0 + 60000, f"x {self.tok1}"),                              # outside every window
        ]) + "\n")
        arg = f"sh -c tool {self.tok1}".encode().hex().upper()
        self.write("audit.log", f'type=EXECVE msg=audit({T0 // 1000 + 1}.250:42): argc=3 a0="sh" a1="-c" a2={arg}\n'
                                f'type=EXECVE msg=audit({T0 // 1000 + 21}.000:43): argc=2 a0="curl" a1="-s"\n')

    def write(self, name, text):
        with open(os.path.join(self.d, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_attribution(self):
        r = P.parse(self.d)
        a, b = r["trials"]
        self.assertEqual((a["behavior"], a["field"]), ("AB16", None))
        self.assertEqual(a["falco_attributed"], [(("Rule B", "falco-lab-target"), 1)])
        self.assertEqual(a["falco_unattributed"], [(("Rule C", "falco-lab-target"), 1)])
        self.assertEqual(a["falco_capture_trigger"], 1)
        self.assertEqual(a["auditd_execve_with_token"], 1)                     # hex-decoded argv
        self.assertTrue(a["payload"]["ok"])
        self.assertEqual(b["payload"]["http_code"], "404")
        self.assertEqual(b["falco_attributed"], [])
        self.assertEqual(r["n_alerts_outside_every_window"], 1)
        self.assertNotIn("nmap", json.dumps(r, default=list))                  # no command line in the output

    def test_payload_needs_exit_zero_and_own_token(self):
        self.write("e10_ab05_base_1.out", f"E10_GET 404 {self.tok1}\n")         # someone else's token
        self.assertFalse(P.parse(self.d)["trials"][1]["payload"]["ok"])
        os.remove(os.path.join(self.d, "e10_ab16_base_1.out"))
        self.assertFalse(P.parse(self.d)["trials"][0]["payload"]["out_file"])

    def test_refusals(self):
        os.remove(os.path.join(self.d, "falco_events.json"))
        with self.assertRaises(P.E10ParseError):
            P.parse(self.d)

    def _internal(self, t_ms):
        return json.dumps({"rule": "Falco internal: capture size limit reached", "source": "internal",
                           "output": "x", "output_fields": {"max_file_size_mb": 100, "written_bytes": 1},
                           "time": "2026-11-27T00:00:00Z", "priority": "Debug"})

    def test_internal_events_skipped_and_counted(self):          # D-197 (owner Q-D194-1)
        base = P.parse(self.d)
        with open(os.path.join(self.d, "falco_events.json"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        lines.insert(1, self._internal(T0))
        lines.append(self._internal(T0 + 1000))
        self.write("falco_events.json", "\n".join(lines) + "\n")
        r = P.parse(self.d)
        self.assertEqual(r["falco_internal_skipped"],
                         {"n": 2, "by_rule": {"Falco internal: capture size limit reached": 2}})
        self.assertEqual(r["n_alerts"], base["n_alerts"])                     # never an alert
        self.assertEqual(r["trials"], base["trials"])                         # never attributed
        self.assertEqual(r["n_alerts_outside_every_window"], base["n_alerts_outside_every_window"])
        self.assertEqual(base["falco_internal_skipped"], {"n": 0, "by_rule": {}})

    def test_non_internal_without_evt_time_still_an_error(self):
        self.write("falco_events.json", json.dumps({"rule": "Rule X", "source": "syscall", "output_fields": {}}) + "\n")
        with self.assertRaises(P.E10ParseError):
            P.parse(self.d)
        self.write("falco_events.json", json.dumps({"rule": "Rule X", "output_fields": {"max_file_size_mb": 1}}) + "\n")
        with self.assertRaises(P.E10ParseError):                              # no source key: not internal
            P.parse(self.d)

    def test_unknown_variant_or_bad_token(self):
        self.write("runs.csv", "technique,rep,start_ms,end_ms,exit_code,token\ne10_zz,1,1,2,0,e10_zz_r1_1\n")
        with self.assertRaises(P.E10ParseError):
            P.read_runs(self.d, P.load_spec())
        self.write("runs.csv", f"technique,rep,start_ms,end_ms,exit_code,token\ne10_ab16_base,1,1,2,0,{self.tok2}\n")
        with self.assertRaises(P.E10ParseError):
            P.read_runs(self.d, P.load_spec())

    def test_spec_has_ten_variants(self):
        s = P.load_spec()
        self.assertEqual(len(s), 10)
        self.assertEqual({v["behavior"] for v in s.values()}, set(P.LABEL_LINE))


if __name__ == "__main__":
    unittest.main()
