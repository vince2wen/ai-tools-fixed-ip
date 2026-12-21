"""From just three data files to the object written to a standalone profile."""

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
import standalone as v3


class Standalone(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        nodes = [
            dict(
                name=flag + " node",
                type="anytls",
                port=443,
                password="front-secret",
                server="front%d.invalid" % i,
                sni="original.invalid",
                **{"skip-cert-verify": i == 1}
            )
            for i, flag in enumerate(["🇸🇬", "🇸🇬", "🇭🇰", "🇺🇸"])
        ]
        src = {
            "proxies": nodes,
            "proxy-groups": [{"name": "old"}],
            "rules": ["MATCH,old"],
            "external-controller": "0.0.0.0:9999",
            "tun": {"enable": True},
        }
        (self.folder / "nodes.yaml").write_text(yaml.safe_dump(src, allow_unicode=True))
        (self.folder / "static-socks5.txt").write_text(
            "".join("192.0.2.%d:1080:private:exit-password\n" % i for i in range(1, 5))
        )
        (self.folder / "regions.json").write_text(
            json.dumps(
                [dict(line=i + 1, region_label=r) for i, r in enumerate(("SG", "SG", "HK", "US"))]
            )
        )

    def test_three_files_create_standalone_profile(self):
        result = v3.generate(self.folder, "en0", measure=successful)
        cfg = yaml.safe_load(result.yaml)
        self.assertNotIn("external-controller", cfg)
        self.assertNotIn("old", str(cfg))
        self.assertFalse(cfg["allow-lan"])
        self.assertFalse(cfg.get("tun", {}).get("enable", False))
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(groups["OpenAI 出口"]["proxies"], ["新加坡 01", "新加坡 02", "美国 01"])
        self.assertEqual(groups["Google AI 出口"]["proxies"][0], "香港 01")
        self.assertEqual(len(groups["新加坡 01"]["proxies"]), 2)
        nodes = {n["name"]: n for n in cfg["proxies"]}
        for name in groups["新加坡 01"]["proxies"]:
            self.assertEqual(nodes[name]["server"], "192.0.2.1")
            self.assertIn(nodes[name]["dialer-proxy"], nodes)
        self.assertTrue(nodes["新加坡 中转 F2"]["skip-cert-verify"])
        self.assertFalse(nodes["新加坡 中转 F1"]["skip-cert-verify"])
        self.assertIn("DOMAIN-SUFFIX,claude.ai,Claude 出口", cfg["rules"])
        self.assertIn("DOMAIN,gemini.google.com,Google AI 出口", cfg["rules"])
        self.assertIn("DOMAIN,www.google.com,Google 搜索", cfg["rules"])
        self.assertIn("GEOSITE,cn,DIRECT", cfg["rules"])
        self.assertEqual(cfg["rules"][-1], "MATCH,日常上网")
        self.assertEqual(len(list(self.folder.iterdir())), 3)

    def test_wrong_echo_and_different_working_relays(self):
        def network(cat, settings, dns, core):
            rows, daily = successful(cat, settings, dns, core)
            sg = [e for e, v in cat["exits"].items() if v["region"] == "SG"]
            for row in rows:
                if row["exit"] == sg[0]:
                    row["rounds"][0]["echo"] = "mismatch"
                if row["front"] == "F1":
                    for shot in row["rounds"]:
                        shot["ms"].pop("claude")
            return rows, daily

        result = v3.generate(self.folder, "en0", measure=network)
        cfg = yaml.safe_load(result.yaml)
        self.assertNotIn("192.0.2.1", result.yaml.decode())
        groups = {g["name"]: g for g in cfg["proxy-groups"]}

        def first(menu):
            return groups[groups[menu]["proxies"][0]]["proxies"]

        self.assertEqual(len(first("OpenAI 出口")), 2)
        self.assertEqual(len(first("Claude 出口")), 1)
        self.assertTrue(first("Claude 出口")[0].endswith("F2"))

    def test_missing_required_service_never_falls_back_to_daily(self):
        with self.assertRaises(v3.live.Stop):
            v3.generate(self.folder, "en0", measure=lambda *args: ([], ["F1"]))

    def test_custom_https_dns_and_credential_privacy(self):
        path = self.folder / "nodes.yaml"
        doc = yaml.safe_load(path.read_bytes())
        endpoint = "https://dns.invalid/user-path/to-dns"
        doc["dns"] = {
            "listen": "0.0.0.0:53",
            "nameserver": ["https://regular.invalid/dns-query"],
            "proxy-server-nameserver": [endpoint, "https://dns.invalid/dns-query"],
        }
        path.write_text(yaml.safe_dump(doc, allow_unicode=True))
        result = v3.generate(self.folder, "en0", measure=successful)
        dns = yaml.safe_load(result.yaml)["dns"]
        self.assertIn(endpoint + "#en0", dns["proxy-server-nameserver"])
        self.assertNotIn("listen", dns)
        self.assertEqual(dns["nameserver"], ["https://regular.invalid/dns-query#en0"])
        for secret in ("user-path", "exit-password", "front-secret", "192.0.2."):
            self.assertNotIn(secret, str(result.report))

    def test_runtime_must_match_real_selector_and_inner_path(self):
        from standalone_probe import check_routes

        result = v3.generate(self.folder, "en0", measure=successful)
        cfg = yaml.safe_load(result.yaml)
        menus = {g["name"]: {"now": g["proxies"][0], "all": g["proxies"]} for g in cfg["proxy-groups"]}
        self.assertEqual(
            check_routes(cfg, menus),
            {n: g["now"] for n, g in menus.items() if n in v3.GROUPS or n == "日常上网"},
        )
        menus["新加坡 01"]["all"] = ["香港 01 / F3"]
        with self.assertRaises(v3.live.Stop):
            check_routes(cfg, menus)

    def test_existing_files_are_not_replaced(self):
        path = self.folder / "output.yaml"
        path.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            v3.publish(path, b"new")
        self.assertEqual(path.read_bytes(), b"original")
        target = self.folder / "new.yaml"
        v3.publish(target, b"new")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_no_export_if_runtime_check_fails(self):
        from unittest.mock import Mock

        target = self.folder / "private.yaml"
        check = Mock(side_effect=v3.live.Stop("wrong route"))
        with self.assertRaises(v3.live.Stop):
            v3.build(
                self.folder, target, "en0", "dummy", self.folder, measure=successful, validate=check
            )
        check.assert_called_once()
        self.assertFalse(target.exists())

    def test_only_three_inputs_and_no_old_results(self):
        for name in ("settings.json", "daily.json", "observations.json", "change.json"):
            (self.folder / name).write_text("invalid content")
        target = self.folder / "standalone.yaml"
        report = v3.build(
            self.folder,
            target,
            "en0",
            "dummy",
            self.folder,
            measure=successful,
            validate=lambda *args: {"verified_selections": 12},
        )
        self.assertEqual(report["verified_selections"], 12)
        self.assertNotIn("exit-password", str(report))
        self.assertIn("exit-password", target.read_text())
        self.assertNotIn("invalid content", target.read_text())

    def test_mihomo_reads_real_menus_and_switches_only_one_group(self):
        from standalone_probe import isolated, check_routes
        from urllib.parse import quote

        core = os.getenv("TEST_CORE")
        geo = os.getenv("TEST_GEO_DIR")
        if not core or not geo:
            self.skipTest("requires TEST_CORE and TEST_GEO_DIR")
        result = v3.generate(self.folder, "en0", measure=successful)
        profile = yaml.safe_load(result.yaml)

        def build(reserve):
            # Run disconnected. Syntax-check the original, then point all peers and
            # automatic probes at loopback for the actual selector switching test.
            cfg = yaml.safe_load(result.yaml)
            cfg.update(authentication=["test:private"], dns={"enable": False})
            cfg["mixed-port"] = reserve()
            for n in cfg["proxies"]:
                n.update(server="127.0.0.1", port=1)
            for g in cfg["proxy-groups"]:
                if "url" in g:
                    g["url"] = "https://127.0.0.1:1/health"
            return cfg, None

        with isolated(core, build, geo, result.yaml) as (_, api, _):
            initial = check_routes(profile, api("/proxies")["proxies"])
            self.assertEqual(initial["OpenAI 出口"], "新加坡 01")
            api("/proxies/" + quote("OpenAI 出口"), dict(name="新加坡 02"))
            now = api("/proxies")["proxies"]
            self.assertEqual(now["OpenAI 出口"]["now"], "新加坡 02")
            self.assertEqual(now["Claude 出口"]["now"], "新加坡 01")
            self.assertEqual(now["Google AI 出口"]["now"], "香港 01")
            self.assertEqual(api("/rules")["rules"][-1]["proxy"], "日常上网")


def successful(cat, settings, dns, core):
    return [
        v3.live.record(
            batch,
            dict(
                front=f,
                exit=e,
                rounds=[{"echo": e, "ms": {t["name"]: 10 for t in batch["targets"]}} for _ in range(3)],
            ),
        )
        for batch in v3.live.batches(cat, settings)
        for f, e in batch["pairs"]
    ], list(cat["fronts"])
