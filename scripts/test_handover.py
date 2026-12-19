"""Only simulated macOS settings. No system commands or external traffic."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import json
import time
import sys
import subprocess
import handover as h

OLD = {"HTTP": 17890, "HTTPS": 17890, "SOCKS": 17890}
NEW = dict.fromkeys(OLD, 7897)


class Sim:
    def __init__(self):
        self.ports = OLD.copy()
        self.fail = None

    def read(self, k):
        return self.ports[k]

    def set(self, k, n):
        if self.fail == k and n == 7897:
            raise OSError()
        self.ports[k] = n


class Recovery(unittest.TestCase):
    def test_partial(self):
        a = Sim()
        a.fail = "HTTPS"
        with self.assertRaises(OSError):
            h.apply(a, OLD, NEW)
        self.assertEqual(h.restore(a, OLD, NEW), [])
        self.assertEqual(a.ports, OLD)

    def test_foreign_change(self):
        a = Sim()
        a.ports = NEW.copy()
        a.ports["HTTP"] = 4567
        self.assertEqual(h.restore(a, OLD, NEW), ["HTTP"])
        self.assertEqual(a.ports, dict(OLD, HTTP=4567))

    def test_proxy_detection(self):
        r = h.detect(
            "HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 17890\n ProxyAutoConfigEnable : 1"
        )
        self.assertTrue(r["pac"])
        self.assertEqual(r["local_ports"], {"HTTP": 17890})
        self.assertEqual(
            h.detect("HTTPEnable : 1\nHTTPProxy : hidden\nHTTPPort : 99")["external"], ["HTTP"]
        )

    def test_failed_health(self):
        a = Sim()
        events = []
        with self.assertRaises(h.Stop):
            h.trial(a, OLD, NEW, lambda: False, lambda: True, events.append)
        self.assertEqual(events, ["restored"])
        self.assertEqual(a.ports, OLD)

    def test_success(self):
        a = Sim()
        events = []
        h.trial(a, OLD, NEW, lambda: True, lambda: True, events.append)
        self.assertEqual(events, ["trial", "committed"])
        self.assertEqual(a.ports, NEW)

    def test_finish_requires_codex_through_new_inbound(self):
        info = dict(root=".", socket="sock", plan="id", since=1, new=NEW)
        group = dict(services=["openai"], selected="A", routes={"A": ["F1"]})
        plan = dict(unchanged=True, id="id", report={"groups": {"ai": group}})
        conn = {
            "start": "2026-12-01T12:00:00Z",
            "metadata": {"host": "chatgpt.com", "process": "browser", "inboundPort": 7897},
            "chains": ["FixedIP/ai", "FixedIP/A/F1"],
        }
        endpoints = {
            "/configs": {"mode": "rule", "mixed-port": 7897},
            "/proxies": {"proxies": {"FixedIP/ai": {"now": "FixedIP/A/F1"}}},
            "/connections": {"connections": [conn]},
        }
        with patch.object(h.live, "prepare", return_value=plan), patch.object(
            h.live, "controller", return_value=endpoints.get
        ):
            with self.assertRaises(h.Stop):
                h.finish(None, info)
            conn["metadata"].update(process="Codex", inboundPort=17890)
            with self.assertRaises(h.Stop):
                h.finish(None, info)
            conn["metadata"].update(inboundPort=7897)
            h.finish(None, info)

    def test_lost_agent(self):
        # A separate launcher exits without waiting or acknowledging the switch.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            launcher = """import subprocess,sys
subprocess.Popen([sys.executable,'-B',sys.argv[1],'simulate',sys.argv[2]],start_new_session=True,
stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)"""
            subprocess.run(
                [sys.executable, "-B", "-c", launcher, str(Path(__file__).resolve()), tmp], check=True
            )
            for _ in range(100):
                if (p / "finished").exists():
                    break
                time.sleep(0.05)
            self.assertEqual(json.loads((p / "finished").read_text()), ["trial", "restored", OLD])


if __name__ == "__main__" and sys.argv[1:2] == ["simulate"]:
    a = Sim()
    states = []
    h.trial(a, OLD, NEW, lambda: True, lambda: False, lambda status: states.append(status), 0.35)
    (Path(sys.argv[2]) / "finished").write_text(json.dumps(states + [a.ports]))
