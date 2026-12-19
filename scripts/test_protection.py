"""Exercise guarded reloads in disposable profiles, never against the user's network."""

import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import live
import protection as p
import test_live


class FakeCore:
    def __init__(self, base):
        self.cfg = base
        self.fail = False
        self.calls = 0
        self.choice = "Keep"

    def request(self, path, data=None):
        if path.startswith("/configs?"):
            self.calls += 1
            self.cfg = live.yaml.safe_load(data["payload"])
            if self.fail and self.calls == 1:
                raise TimeoutError()
            return
        if path == "/configs":
            return {"mode": "rule", "mixed-port": 7897, "tun": {"enable": False}}
        if path == "/rules":
            return {"rules": [{"payload": r} for r in self.cfg["rules"]]}
        if path == "/proxies":
            return {
                "proxies": {
                    x["name"]: {"type": "Selector", "now": x["proxies"][0], "all": x["proxies"]}
                    for x in self.cfg.get("proxy-groups", [])
                }
            }
        raise AssertionError(path)


@unittest.skipUnless(os.getenv("TEST_CORE"), "requires isolated core")
class Protection(unittest.TestCase):
    def setUp(self):
        t = test_live.Workflow()
        t.setUp()
        self.addCleanup(t.doCleanups)
        self.folder = t.p
        self.root, self.slot = t.profile()
        self.old = self.slot.read_bytes()
        self.plan = live.prepare(t.p, self.root)
        self.runtime = dict(t.base, **{"mixed-port": 7897})
        live.save(self.root / "clash-verge.yaml", live.encode(self.runtime))
        self.core = FakeCore(self.runtime)
        self.system = {"local_ports": {"HTTP": 17890, "HTTPS": 17890}, "external": [], "pac": False}
        for mock in [
            patch.object(live, "controller", return_value=self.core.request),
            patch.object(p, "capture", return_value={"system": self.system}),
            patch.object(p.handover, "system", return_value=self.system),
            patch.object(p, "health"),
        ]:
            mock.start()
            self.addCleanup(mock.stop)

    def worker(self, decision=None):
        def respond(folder, info):
            if callable(decision):
                return decision()
            return decision

        with patch.object(p, "response", respond):
            p.worker(
                self.folder,
                self.root,
                self.root / "api",
                "Wi-Fi",
                self.plan["id"],
                os.environ["TEST_CORE"],
                "1" * 20,
                window=0 if decision is None else p.WINDOW,
            )

    def status(self):
        return p.state(self.folder)["status"]

    def test_timeout_reverts_runtime_and_slot(self):
        self.worker()
        self.assertEqual(self.status(), "restored")
        self.assertEqual(self.slot.read_bytes(), self.old)
        self.assertEqual(self.core.cfg, self.runtime)
        self.assertEqual(self.core.calls, 2)
        self.assertFalse(live.journal(self.folder))
        launcher = self.folder / "恢复原网络.command"
        self.assertTrue(os.access(launcher, os.X_OK))
        self.assertEqual(launcher.stat().st_mode & 0o077, 0)
        self.assertNotIn("private-test", launcher.read_text())

    def test_reload_fails_after_applying(self):
        self.core.fail = True
        self.worker()
        self.assertEqual(self.status(), "restored")
        self.assertEqual(self.core.cfg, self.runtime)
        self.assertEqual(self.slot.read_bytes(), self.old)

    def test_original_offline_no_write(self):
        with patch.object(p, "health", side_effect=OSError()):
            self.worker()
        self.assertEqual(self.status(), "blocked")
        self.assertEqual(self.core.calls, 0)
        self.assertEqual(self.slot.read_bytes(), self.old)

    def test_user_edit_is_not_overwritten(self):
        def edit():
            self.slot.write_bytes(b"// manual")
            return "cancel"

        self.worker(edit)
        self.assertEqual(self.status(), "manual-recovery")
        self.assertEqual(self.slot.read_bytes(), b"// manual")

    def test_confirm_and_emergency_restore(self):
        self.worker("finish")
        self.assertEqual(self.status(), "committed")
        self.assertNotEqual(self.slot.read_bytes(), self.old)
        p.recover(self.folder, p.state(self.folder))
        self.assertEqual(self.status(), "restored")
        self.assertEqual(self.core.cfg, self.runtime)
        self.assertEqual(self.slot.read_bytes(), self.old)
        p.recover(self.folder, p.state(self.folder))
        self.assertEqual(self.core.calls, 2)

    def test_failed_new_path_restores_before_confirm(self):
        with patch.object(p, "health", side_effect=[None, OSError(), None]):
            self.worker("finish")
        self.assertEqual(self.status(), "restored")
        self.assertEqual(self.core.cfg, self.runtime)
        self.assertEqual(self.slot.read_bytes(), self.old)

    def test_corrupt_backup_keeps_new_slot(self):
        self.worker("finish")
        info = p.state(self.folder)
        installed = self.slot.read_bytes()
        (p.directory(self.folder, info["token"]) / "original.bak").write_bytes(b"broken")
        p.recover(self.folder, info)
        self.assertEqual(self.status(), "manual-recovery")
        self.assertEqual(self.slot.read_bytes(), installed)

    def test_controller_mismatch_stops_before_write(self):
        cfg = dict(self.runtime, **{"mixed-port": 4567})
        live.save(self.root / "clash-verge.yaml", live.encode(cfg))
        with self.assertRaises(live.Stop):
            self.worker()
        self.assertEqual(self.slot.read_bytes(), self.old)
        self.assertEqual(self.core.calls, 0)

    def test_cli_cannot_use_unguarded_install(self):
        import sys

        run = subprocess.run(
            [
                sys.executable,
                "-B",
                live.__file__,
                "install",
                str(self.folder),
                "--core",
                os.environ["TEST_CORE"],
                "--verge-dir",
                str(self.root),
                "--confirm",
                self.plan["id"],
            ],
            capture_output=True,
        )
        self.assertEqual(run.returncode, 2)
        self.assertEqual(self.slot.read_bytes(), self.old)

    def test_rescue_restores_proxy_before_extension(self):
        self.worker("finish")
        info = p.state(self.folder)
        new = {"HTTP": 7897, "HTTPS": 7897}
        live.save(
            self.folder / "handover.json",
            live.encode(
                dict(
                    root=str(self.root),
                    service="Wi-Fi",
                    trial_id="trial",
                    old=self.system["local_ports"],
                    new=new,
                    status="committed",
                )
            ),
        )
        ports = dict(new)

        class Mac:
            def read(self, name):
                return ports[name]

            def set(self, name, port):
                ports[name] = port

        with patch.object(p.handover, "Mac", return_value=Mac()), patch.object(p.handover, "check_path"):
            p.recover(self.folder, info)
        self.assertEqual(ports, self.system["local_ports"])
        self.assertEqual(self.status(), "restored")
        self.assertEqual(self.core.cfg, self.runtime)

    def test_keep_user_selection_if_still_available(self):
        initial = {"one": "A", "two": "B"}
        self.assertEqual(
            p.retained_choices(
                initial,
                initial,
                {"one": "B", "two": "C"},
                {"one": {"all": ["A", "B"]}, "two": {"all": ["B"]}},
            ),
            {"one": "B", "two": "B"},
        )
