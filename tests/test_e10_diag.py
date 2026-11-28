"""D-199: e10_diag on a fake run directory (no real data)."""
import json
import os
import tempfile
import unittest

from sentinelai import e10_diag

T1, T2 = 1_795_754_000_000, 1_795_754_200_000  # ms; second trial sits inside an audit gap


def _alert(rule, ms, cmd, pname, exe, cname="falco-lab-target"):
    return {"rule": rule, "source": "syscall", "output": "o",
            "output_fields": {"evt.time": ms * 1_000_000, "proc.cmdline": cmd, "proc.pname": pname,
                              "proc.exepath": exe, "container.name": cname, "proc.name": None}}


class Diag(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        tok1, tok2 = f"e10_ab16_base_r1_{T1 // 1000}", f"e10_ab16_base_r2_{T2 // 1000}"
        with open(os.path.join(self.d, "runs.csv"), "w") as f:
            f.write("technique,rep,start_ms,end_ms,exit_code,token,audit_lost_delta,capture_token\n")
            f.write(f"e10_ab16_base,1,{T1},{T1 + 5000},0,{tok1},0,e10cap_x1\n")
            f.write(f"e10_ab16_base,2,{T2},{T2 + 5000},0,{tok2},0,e10cap_x2\n")
        al = [_alert("LAB Exec via proc fd in container", T1 + 22, "6 init", "runc", "/runc"),
              _alert("LAB Exec via proc fd in container", T2 + 22, "6 init", "runc", "/runc"),
              _alert("Some rule", T1 + 50, f"nmap {tok1}", "sh", "/usr/local/bin/nmap"),
              _alert("Fileless execution via memfd_create", T1 - 100, "3 e10cap_x1", "containerd-shim", "memfd:x"),
              {"rule": "Falco internal: capture size limit reached", "source": "internal", "output_fields": {}}]
        with open(os.path.join(self.d, "falco_events.json"), "w") as f:
            f.write("".join(json.dumps(a) + "\n" for a in al))
        lines = []
        for i, ms in enumerate([T1 - 1000, T1 + 100, T1 + 6000, T2 + 90_000]):
            s, r = divmod(ms, 1000)
            arg = f'a0="nmap" a1="{tok1}"' if ms == T1 + 100 else 'a0="ls"'
            lines.append(f"type=EXECVE msg=audit({s}.{r:03d}:{100 + i * (1 if i < 3 else 500)}): argc=2 {arg}")
        with open(os.path.join(self.d, "audit.log"), "w") as f:
            f.write("\n".join(lines) + "\n")
        with open(os.path.join(self.d, "audit_status_end.txt"), "w") as f:
            f.write("enabled 1\nlost 0\n")

    def test_falco_and_audit(self):
        r = e10_diag.diagnose(self.d)
        f, a = r["falco"], r["auditd"]
        self.assertEqual(f["n_alerts"], 4)                       # internal record skipped
        self.assertEqual(f["n_attributed"], 1)
        self.assertEqual(f["n_unattributed_in_window"], 2)       # capture trigger excluded
        self.assertEqual(f["runc_heartbeat_trials"], 2)
        self.assertEqual(len(a["gaps"]), 1)
        self.assertEqual(a["trials_in_gap"], 1)
        self.assertEqual(a["trials_with_token_outside_gap"], 1)
        self.assertEqual(a["lost_end"], "0")
        self.assertNotIn("nmap " + "e10", json.dumps(r))      # no command line in the output


if __name__ == "__main__":
    unittest.main()
