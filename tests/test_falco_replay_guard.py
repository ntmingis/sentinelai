"""D-176: the replay config guard (falco_replay.check_config). Proves that neither the default replay config nor the
diagnostic one (docker engine on, socket under /nonexistent) can reach a real container daemon, and that replay() refuses
any config that could, before Falco is started. No Falco, no docker, no socket is ever opened here."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from sentinelai import falco_replay as fr

DIAG = fr.HERE / "config" / "falco_replay_diag_nosock.yaml"


def strip_comments(p: Path) -> list[str]:
    return [ln.split("#", 1)[0].rstrip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.split("#", 1)[0].strip()]


class Guard(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.base = yaml.safe_load(DIAG.read_text(encoding="utf-8"))

    def write(self, cfg) -> Path:
        p = Path(self.d.name) / "c.yaml"
        p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        return p

    def engines(self, cfg):
        return cfg["plugins"][0]["init_config"]["engines"]

    def test_repo_configs_pass(self):
        self.assertEqual(fr.check_config(fr.V7_CONFIG), [])
        self.assertEqual(fr.check_config(DIAG), [])
        self.assertEqual(fr.check_config(fr.DEFAULT_CONFIG), [])

    def test_diag_differs_from_default_only_in_docker_engine(self):
        a, b = strip_comments(fr.V7_CONFIG), strip_comments(DIAG)
        self.assertEqual(len(a), len(b))
        diff = [(x, y) for x, y in zip(a, b) if x != y]
        self.assertEqual(len(diff), 1)
        self.assertIn("docker: {enabled: false}", diff[0][0])
        self.assertIn("docker: {enabled: true, sockets: [\"/nonexistent/", diff[0][1])

    def test_diag_socket_cannot_exist(self):
        socks = self.engines(self.base)["docker"]["sockets"]
        self.assertTrue(socks and all(s.startswith(fr.SOCKET_SANDBOX) for s in socks))
        self.assertFalse(os.path.lexists("/nonexistent"))
        on = [e for e, v in self.engines(self.base).items() if v["enabled"]]
        self.assertEqual(on, ["docker"])

    def test_real_or_escaping_sockets_refused(self):
        for s in ("/var/run/docker.sock", "/run/docker.sock", "unix:///var/run/docker.sock",
                  "/nonexistent/../var/run/docker.sock", "nonexistent/docker.sock", "/nonexistentx/docker.sock"):
            with self.subTest(sock=s):
                c = yaml.safe_load(DIAG.read_text(encoding="utf-8"))
                self.engines(c)["docker"]["sockets"] = [s]
                self.assertTrue(any("socket outside" in b for b in fr.check_config(self.write(c))))

    def test_enabled_without_sockets_refused(self):
        for socks in (None, []):
            with self.subTest(socks=socks):
                c = yaml.safe_load(DIAG.read_text(encoding="utf-8"))
                c["plugins"][0]["init_config"]["engines"]["podman"] = (
                    {"enabled": True} if socks is None else {"enabled": True, "sockets": socks})
                self.assertTrue(any("without sockets" in b for b in fr.check_config(self.write(c))))

    def test_unlisted_engine_and_config_d_refused(self):
        c = yaml.safe_load(DIAG.read_text(encoding="utf-8"))
        del self.engines(c)["cri"]
        c["config_files"] = ["/etc/falco/config.d"]
        bad = fr.check_config(self.write(c))
        self.assertTrue(any("engine cri" in b for b in bad))
        self.assertTrue(any("config_files" in b for b in bad))

    def test_existing_sandbox_refused(self):
        real = os.path.lexists
        with mock.patch("os.path.lexists", side_effect=lambda p: p == "/nonexistent" or real(p)):
            self.assertTrue(any("exists" in b for b in fr.check_config(DIAG)))
        self.assertEqual(fr.check_config(fr.V7_CONFIG), [])  # no engine on: nothing to check

    def test_replay_refuses_before_starting_falco(self):
        c = yaml.safe_load(DIAG.read_text(encoding="utf-8"))
        self.engines(c)["docker"]["sockets"] = ["/var/run/docker.sock"]
        cfg = self.write(c)
        scap = Path(self.d.name) / "x.scap"
        scap.write_bytes(b"\0")
        rules = Path(self.d.name) / "r.yaml"
        rules.write_text("[]\n", encoding="utf-8")
        called = []

        def run(cmd, **kw):
            called.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with self.assertRaises(fr.FalcoReplayError):
            fr.replay([rules], scap, config=cfg, run=run)
        self.assertEqual(called, [])
        fr.replay([rules], scap, config=DIAG, run=run)
        self.assertEqual(len(called), 1)


if __name__ == "__main__":
    unittest.main()
