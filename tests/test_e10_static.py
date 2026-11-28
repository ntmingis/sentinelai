"""D-180: static check of the E10 lab script. The script is only read (bash -n parses it); nothing runs. Mutations of the
real script must each be caught."""
import os
import shutil
import tempfile
import unittest

import yaml

from sentinelai import e10_spec as ES
from sentinelai import e10_static as S

REAL = os.path.join(S.LAB, "run_e10_20261126.sh")


@unittest.skipUnless(os.path.exists(REAL), "E10 script not present (outside the repo)")
class E10Static(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.lab = d.name
        for f in ("run_e1.sh", "parse_e1.py"):
            shutil.copy(os.path.join(S.LAB, f), self.lab)
        with open(REAL, encoding="utf-8") as fh:
            self.text = fh.read()

    def run_with(self, text):
        with open(os.path.join(self.lab, "x.sh"), "w", encoding="utf-8") as fh:
            fh.write(text)
        return S.check(self.lab, "x.sh")

    def sub(self, a, b):
        self.assertEqual(self.text.count(a), 1, a)
        return self.text.replace(a, b)

    def test_real_script_passes(self):
        r = S.check(S.LAB, "run_e10_20261126.sh")
        self.assertTrue(r["pass"], r["checks"])

    def test_rename_must_use_spec_values(self):
        r = self.run_with(self.sub("e10_ab16 devhelper /usr/local/bin svchealth", "e10_ab16 devhelper /usr/local/bin nmap"))
        self.assertIn("e10_ab16_proc_name", r["checks"]["variant_calls_match_spec"])
        self.assertFalse(r["pass"])

    def test_label_must_be_last_argument(self):
        r = self.run_with(self.sub('run_e10_ab17_base(){ e10_ab17 grep /var/log/app/app.log "$1"; }',
                                   'run_e10_ab17_base(){ e10_ab17 "$1" /var/log/app/app.log; }'))
        self.assertIn("e10_ab17_base", r["checks"]["variant_calls_match_spec"])

    def test_outbound_url_and_ip_refused(self):
        for a, b in (("http://falco-lab-server:8000/${P}page#$L\"\nelse", "http://example.org/${P}page#$L\"\nelse"),
                     ("peer=10.lan", "peer=" + ".".join(["10", "1", "2", "3"]))):  # synthetic IP, built at run time
            with self.subTest(b=b):
                r = self.run_with(self.sub(a, b))
                self.assertTrue(r["checks"]["harmless_violations"])
                self.assertFalse(r["pass"])

    def test_host_command_refused(self):
        r = self.run_with(self.sub("e10_ab17(){ docker exec", "e10_ab17(){ curl http://falco-lab-server:8000/ ; docker exec"))
        self.assertIn("e10_ab17", r["checks"]["harmless_violations"])

    def test_trigger_only_under_capture(self):
        r = self.run_with(self.sub('if [ "$CAPTURE" = 1 ]; then\n', 'if true; then\n'))
        self.assertFalse(r["checks"]["capture"]["trigger_only_if_capture"])
        r = self.run_with(self.sub("CAPTURE=${CAPTURE:-0}", "CAPTURE=${CAPTURE:-1}"))
        self.assertFalse(r["checks"]["capture"]["default_off"])

    def test_trap_required(self):
        r = self.run_with(self.sub("trap finish EXIT;", "true;"))
        self.assertFalse(r["checks"]["trap"]["exit_trap"])

    def test_variant_list_must_equal_spec(self):
        r = self.run_with(self.sub("e10_ab06_base e10_ab06_user_agent\"", "e10_ab06_base\""))
        self.assertFalse(r["checks"]["variants"]["list_equals_spec"])


class HelperArgs(unittest.TestCase):
    def test_every_spec_variant_maps(self):
        with open(ES.SPEC, encoding="utf-8") as fh:
            spec = yaml.safe_load(fh)
        for v in spec["variants"]:
            args = S.helper_args(v["behavior"], v["attacker_fields"])
            self.assertTrue(all(isinstance(x, str) for x in args))
            self.assertFalse(any(x.startswith(ES.LABEL_PREFIX) for x in args))


if __name__ == "__main__":
    unittest.main()
