"""Synthetic dual-client routing and bounded measurement."""

from unittest.mock import patch
import unittest
import json
import live
import test_live


class Flow(unittest.TestCase):
    def setUp(self):
        self.t = test_live.Workflow()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def test_dual(self):
        t = self.t
        root, slot = t.profile()
        t.base["proxies"].append(dict(type="http", name="old", server="127.0.0.1", port=17890))
        t.base["rules"] = [
            "DOMAIN,localhost,DIRECT",
            "DOMAIN,claude.ai,Keep",
            "IN-TYPE,TUN,old",
            "MATCH,Keep",
        ]
        t.base["tun"] = {"route-address": ["192.0.2.0/24"]}
        (slot.parent / "active.yaml").write_text(json.dumps(t.base))
        (t.p / "observations.json").unlink()
        report = live.preflight(t.p, root)
        self.assertEqual(report["overlap_indices"], [1])
        self.assertEqual(report["local_tun_handoffs"], [2])
        self.assertTrue(report["restricted_tun"])
        self.assertEqual(report["network"], "keep")
        cat, row = t.measured()
        t.write("observations.json", [row])
        plan = live.prepare(t.p, root)
        self.assertEqual(plan["report"]["override_indices"], [1])
        self.assertEqual(plan["merged"]["rules"][-2], "IN-TYPE,TUN,old")
        self.assertEqual(plan["merged"]["tun"], t.base["tun"])
        self.assertEqual(plan["merged"]["rules"][0], "DOMAIN,localhost,DIRECT")
        self.assertNotIn("private-test", json.dumps(report))

        t.settings.update(network="migrate", handoff_port=17890, daily=["F1"])
        t.write("settings.json", t.settings)
        t.write(
            "daily.json",
            dict(
                at=int(live.time.time()),
                identity=live.digest(live.encode(live.daily_batch(cat, t.settings))),
                results={"F1": {"passed": 3, "median_ms": 40}},
            ),
        )
        plan = live.prepare(t.p, root)
        rules = plan["merged"]["rules"]
        self.assertEqual(rules[-2:], ["IN-TYPE,TUN,FixedIP/Daily", "MATCH,FixedIP/Daily"])
        self.assertEqual(plan["merged"]["tun"], t.base["tun"])
        self.assertEqual(slot.read_bytes(), plan["old"])
        t.settings.update(handoff_port=12345)
        t.write("settings.json", t.settings)
        with self.assertRaises(live.Stop):
            live.preflight(t.p, root)
        t.settings.update(network="keep", handoff_port=17890)
        with self.assertRaises(live.Stop):
            live.validate(cat, t.settings)

    def test_full_fixture(self):
        t = self.t
        t.settings.update(regions=["SG", "HK"], approved={"SG": ["openai", "claude"], "HK": ["claude"]})
        t.write(
            "nodes.yaml",
            {"proxies": [dict(t.base["proxies"][0], name="🇸🇬 " + str(i)) for i in range(35)]},
        )
        t.settings["front_regions"] = {"F" + str(i): "HK" for i in range(20, 36)}
        t.write(
            "regions.json", [{"line": i, "region_label": "SG" if i <= 5 else "HK"} for i in range(1, 8)]
        )
        (t.p / "static-socks5.txt").write_text(
            "".join("192.0.2.%d:1080:test:demo\n" % (i + 10) for i in range(1, 8))
        )
        cat = live.catalog(t.p)

        def run(batch, *args, **kwargs):
            for f, e in batch["pairs"]:
                yield dict(
                    front=f,
                    exit=e,
                    rounds=[dict(echo=e, ms={target["name"]: 33 for target in batch["targets"]})] * 3,
                )

        with patch.object(live.bench_mihomo, "execute", run):
            result = live.measure(t.p, cat, t.settings, None, False)
            self.assertEqual((result["pairs"], result["tested"], result["untested"]), (127, 21, 106))
            self.assertEqual(len(result["results"]["openai"]["routes"]), 5)
            self.assertEqual(len(result["results"]["claude"]["routes"]), 7)

    def test_quick(self):
        t = self.t
        t.write(
            "nodes.yaml",
            {"proxies": [dict(t.base["proxies"][0], name="🇸🇬 " + str(i)) for i in range(19)]},
        )
        cat = live.catalog(t.p)
        seen = []

        def run(batch, *args, **kwargs):
            for f, e in batch["pairs"]:
                seen.append(f)
                yield dict(
                    front=f,
                    exit=e,
                    rounds=[dict(echo=e, ms={"openai": 10, "claude": 20} if f != "F1" else {})] * 3,
                )

        with patch.object(live.bench_mihomo, "execute", run):
            out = live.measure(t.p, cat, t.settings, None, False)
            self.assertEqual(len(seen), 4)
            self.assertEqual(out["untested"], 15)
            live.measure(t.p, cat, t.settings, None, False)
            self.assertEqual(len(seen), 4)
            t.settings["speed"] = "full"
            full = live.measure(t.p, cat, t.settings, None, False)
            self.assertEqual(len(seen), 19)
            self.assertEqual(full["untested"], 0)
            self.assertEqual(len(next(iter(full["results"]["claude"]["routes"].values()))), 3)

    def test_separate_app(self):
        t = self.t
        cat, row = t.measured()
        groups = live.rank(cat, t.settings, [row])
        node = "FixedIP/" + row["exit"] + "/F1"
        menu = "FixedIP/openai"
        proxies = {menu: {"now": node}}
        conn = {
            "metadata": {"host": "chatgpt.com", "sourcePort": 123},
            "start": "2026-12-01T12:00:00Z",
            "chains": [node, menu],
        }

        def result():
            return live.runtime_report(groups, proxies, [conn], 1)["openai"]["services"]["openai"]

        self.assertEqual(result()["matched"], 0)
        conn["metadata"]["process"] = "Google Chrome"
        self.assertNotIn("codex", result()["processes"])
        conn["metadata"]["process"] = "Codex"
        self.assertEqual(result()["processes"], {"codex": 1})
