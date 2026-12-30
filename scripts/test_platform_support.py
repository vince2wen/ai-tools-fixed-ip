"""Host checks use private directories, fake routes or local TCP endpoints."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import os
import socket
import unittest

import live
import platform_support as host
import windows_support


class Platform(unittest.TestCase):
    def test_private_working_directory_and_create_only_publish(self):
        with host.temporary() as work:
            private = work / "测试 data"
            host.create_private(private)
            self.assertTrue(host.is_private(private))
            with self.assertRaises(live.Stop):
                host.create_private(private)
            out = private / "profile.yaml"
            host.publish(out, b"original")
            with self.assertRaises(FileExistsError):
                host.publish(out, b"replacement")
            self.assertEqual(out.read_bytes(), b"original")
            self.assertEqual(list(private.iterdir()), [out])
            if os.name != "nt":
                private.chmod(0o755)
                self.assertFalse(host.is_private(private))
            else:
                self.assertTrue(windows_support.private_acl(out))

    def test_no_controller_or_auth_inheritance(self):
        with patch.dict(os.environ, CLASH_OVERRIDE_EXTERNAL_CONTROLLER="0.0.0.0:1234",
                        HTTPS_PROXY="private", SYSTEMROOT="system"):
            env = host.core_env(Path.cwd())
        self.assertEqual(env["SYSTEMROOT"], "system")
        self.assertNotIn("CLASH_OVERRIDE_EXTERNAL_CONTROLLER", env)
        self.assertNotIn("HTTPS_PROXY", env)

    def test_listener_owned_by_process(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            self.assertIn(sock.getsockname()[1], host.listeners(os.getpid()))

    @patch.object(host, "SYSTEM", "linux")
    def test_linux_route_and_interface_evidence(self):
        routes = ("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                  "eth0 00000000 1100000A 0003 0 0 8 00000000\n"
                  "wlan0 00000000 0100000A 0003 0 0 40 00000000\n"
                  "tun0 00000000 0100000B 0003 0 0 1 00000000\n"
                  "eth0 0000000A 00000000 0001 0 0 0 00FFFFFF\n")
        ps = Mock()
        ps.net_if_addrs.return_value = {
            name: [SimpleNamespace(address=addr, family=socket.AF_INET)]
            for name, addr in (("eth0", "10.0.0.1"), ("wlan0", "10.0.0.2"), ("tun0", "10.0.0.3"))
        }
        ps.net_if_stats.return_value = {n: SimpleNamespace(isup=True) for n in ps.net_if_addrs()}
        outbound = SimpleNamespace(laddr=SimpleNamespace(ip="10.0.0.1"),
                                   raddr=SimpleNamespace(ip="192.0.2.1"), status=ps.CONN_ESTABLISHED)
        ps.Process().net_connections.return_value = [outbound]
        with patch.object(host, "psutil_module", return_value=ps), patch.object(Path, "read_text", return_value=routes):
            self.assertEqual(host.primary_device(), "eth0")
            self.assertEqual(host.primary_device("wlan0"), "wlan0")
            with self.assertRaises(live.Stop):
                host.primary_device("tun0")
            host.verify_interface(123, "eth0")
            with self.assertRaises(live.Stop):
                host.verify_interface(123, "wlan0")

    @patch.object(host, "SYSTEM", "win32")
    def test_windows_friendly_names_and_selection(self):
        for name in ("Wi-Fi", "以太网 2", "Ethernet (2)"):
            self.assertTrue(host.valid_device(name))
        for name in ("", "eth0#DIRECT", "Wi-Fi\n", "loopback", "tun0"):
            self.assertFalse(host.valid_device(name))
        ps = Mock()
        ps.net_if_addrs.return_value = {k: [SimpleNamespace(family=socket.AF_INET)] for k in ["Wi-Fi", "以太网"]}
        ps.net_if_stats.return_value = {n: SimpleNamespace(isup=True) for n in ps.net_if_addrs()}
        with patch.object(host, "psutil_module", return_value=ps), patch.object(
                windows_support, "default_routes", return_value=[(1, "Wi-Fi"), (1, "以太网")]):
            with self.assertRaises(live.Stop):
                host.primary_device()
            self.assertEqual(host.primary_device("Wi-Fi"), "Wi-Fi")
        with patch.object(windows_support, "internet_settings",
                          return_value=("manual", [("https", "localhost", 7890)])):
            self.assertEqual(host.proxy_status({"mixed-port": 7890}), "clash")
            self.assertEqual(host.proxy_status({"mixed-port": 8888}), "other")

    @unittest.skipUnless(os.name == "nt", "Windows host")
    def test_windows_native_network_readers_do_not_modify_settings(self):
        self.assertIsInstance(windows_support.default_routes(), list)
        self.assertIn(windows_support.internet_settings()[0], ("automatic", "off", "unknown", "manual", "mixed"))

    @unittest.skipUnless(host.SYSTEM.startswith("linux"), "Linux host")
    def test_linux_native_network_readers(self):
        self.assertIsInstance(host.linux_defaults(Path("/proc/net/route").read_text()), list)
        self.assertIn(host.proxy_status({}), ("off", "automatic", "other", "unknown", "mixed"))
