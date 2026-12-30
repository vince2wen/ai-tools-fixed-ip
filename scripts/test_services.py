"""No subscriptions or external services. Synthetic exports and controller rows only."""
import ipaddress
import json
import platform_support
import unittest
from unittest.mock import Mock, patch

import yaml
import exit_check
import live
import observe
import probe
import services
import standalone
from test_standalone import successful


CUSTOM = {"future": {"name": "Future AI", "aliases": ["FutureAI"],
                     "primary": ["api.future.example.org", "app.future.example.org"],
                     "web": ["app.future.example.org"], "extra": ["assets.future.example.org"],
                     "apps": ["futureai"]}}
NEW = ["cursor", "grok", "perplexity", "windsurf", "kiro"]


def row(uid, host, process):
    return dict(id=uid, start="2026-01-01T00:00:01Z", upload=30, download=90,
                metadata=dict(host=host, process=process, secret="must-not-appear"))


class Services(unittest.TestCase):
    def setUp(self):
        temp = platform_support.temporary()
        self.folder = temp.__enter__()
        self.addCleanup(temp.__exit__, None, None, None)
        (self.folder / "nodes.yaml").write_text(json.dumps({"proxies": [
            dict(name=region + " 01", type="socks5", port=1080, server="127.0.0.1")
            for region in ["JP", "SG"]]}))
        (self.folder / "static-socks5.txt").write_text("192.0.2.1:1080:u:private\n192.0.2.2:1080:u:private\n")
        (self.folder / "regions.json").write_text(json.dumps([
            dict(line=1, region_label="JP"), dict(line=2, region_label="SG")]))
        self.rules = self.folder / "rules.json"
        self.rules.write_bytes(live.encode(CUSTOM))
        self.cache = self.folder / "services.local.json"

    def build(self, name, use, check=lambda *_: {}, **kwargs):
        output = self.folder / name
        standalone.build(self.folder, output, "en0", None, None, use=use, library=self.cache,
                         measure=successful, validate=check, **kwargs)
        return yaml.safe_load(output.read_bytes())

    def test_builtin_targets_and_domains_follow_only_requested_regions(self):
        selections = []

        def measure(cat, cfg, dns, core):
            for batch in live.batches(cat, cfg):
                region = cat["exits"][batch["pairs"][0][1]]["region"]
                selections.append((region, {t["name"]: t["method"] for t in batch["targets"]}))
            return successful(cat, cfg, dns, core)

        profile = standalone.generate(self.folder, "en0", use=["ChatGPT=SG"] +
                                      [key + "=JP" for key in NEW], measure=measure)
        self.assertEqual(dict(selections), {"SG": {"openai": "GET"}, "JP": {k: "TLS" for k in NEW}})
        data = yaml.safe_load(profile.yaml)
        self.assertNotIn(services.EXTENSION, data)
        self.assertEqual(len(profile.report["groups"]), 6)
        self.assertFalse(any("PROCESS-" in rule for rule in data["rules"]))
        self.assertIn("DOMAIN,q.us-east-1.amazonaws.com,Kiro 出口", data["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,amazonaws.com,Kiro 出口", data["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,x.com,Grok 出口", data["rules"])
        for key in NEW:
            item = services.BUILTINS[key]
            h = item["verify"][0]
            self.assertEqual(profile.hosts[item["menu"]], [h])
            self.assertEqual(observe.evidence(key, h, observe.app_label(key + ".exe")), key)
        self.assertEqual(observe.evidence("grok", "grok.com", "browser"), "grok-web")
        self.assertEqual(observe.evidence("cursor", "cursor.com", "cursor"), "auxiliary")
        self.assertEqual(observe.app_label(r"C:\Program Files\Cursor\Cursor.exe"), "cursor")
        self.assertEqual(observe.app_label("/opt/kiro/kiro-cli"), "kiro")

    def test_only_validated_rules_saved_and_reusable(self):
        def reject(*args):
            raise live.Stop("no route")

        with self.assertRaises(live.Stop):
            self.build("failed.yaml", ["future=JP"], reject, custom_file=self.rules)
        self.assertFalse(self.cache.exists())
        self.assertFalse((self.folder / "failed.yaml").exists())
        cfg = self.build("a.yaml", ["FutureAI=SG"], custom_file=self.rules, domains=["unused=u.example.org"])
        self.assertEqual(cfg[services.EXTENSION], CUSTOM)
        self.assertEqual(live.load(self.cache), CUSTOM)
        self.assertNotIn("private", self.cache.read_text())
        self.rules.unlink()
        other = self.build("b.yaml", ["future=JP"])
        self.assertIn("DOMAIN,api.future.example.org,Future AI 出口", other["rules"])
        self.assertEqual(other["proxy-groups"][0]["proxies"], ["日本 01"])
        original = self.cache.read_bytes()
        self.assertNotIn(services.EXTENSION, self.build("c.yaml", ["openai=JP"]))
        self.assertEqual(original, self.cache.read_bytes())

    def test_service_and_exit_proof_follows_export_even_if_library_is_gone(self):
        cfg = self.build("a.yaml", ["future=SG"], custom_file=self.rules)
        self.cache.unlink()
        menus = {r["name"]: dict(now=r["proxies"][0], all=r["proxies"]) for r in cfg["proxy-groups"]}
        m = observe.Observation(cfg, menus, 7890, 0, [])
        events = [
            row("a", "api.future.example.org", "FutureAI.exe"),
            row("b", "assets.future.example.org", "FutureAI"),
            row("c", "api.future.example.org", "Safari"),
            row("d", "app.future.example.org", "msedge.exe"),
            row("e", "unrelated.future.example.org", "FutureAI"),
            row("f", "api.future.example.org", "FutureAI"),
        ]
        menu = "Future AI 出口"
        choice = menus[menu]["now"]
        leaf = menus[choice]["now"]
        for e in events[:-1]:
            e["chains"] = [leaf, choice, menu]
        events[-1]["chains"] = ["DIRECT"]
        m.sample(events)
        report = m.report()["future"]
        self.assertEqual(report["apps"], {"future": 1, "future-web": 1})
        self.assertEqual((report["auxiliary"], report["route_only"], report["unexpected"]), (1, 1, 1))
        self.assertNotIn("must-not-appear", json.dumps(report))
        state = dict(profile=cfg, menus=menus, choices={menu: choice})
        with patch.object(exit_check, "check_paths", return_value={leaf: ipaddress.ip_address("192.0.2.2")}):
            check = exit_check.recheck(state, m.paths, None)[menu]
        self.assertEqual((check["status"], check["observed_path"]), ("matched", "same"))
        cfg[services.EXTENSION]["future"]["primary"].append("elsewhere.example.org")
        with self.assertRaises(live.Stop):
            services.from_profile(cfg)

    def test_reject_invalid_untrusted_fields_and_overlapping_rules_before_testing(self):
        for spec in ["api.openai.com", "www.gstatic.com", "*.org", "a,REJECT", "a:443",
                     "foo.local", "https://u:p@host.com", "127.0.0.1", "localhost", "my.host.org/path"]:
            with self.subTest(spec=spec), self.assertRaises(live.Stop):
                self.build("bad.yaml", ["openai=JP", "other=SG"], domains=["other=" + spec])
        for item in [dict(primary=["api.example.org"], password="secret"),
                     dict(primary=["api.example.org"], suffix=["org"]),
                     dict(primary=["api.example.org"], aliases=["codex"]),
                     dict(primary=["api.example.org"], web=["else.org"]),
                     dict(primary=["api.example.org"], name="a,REJECT"),
                     dict(primary=[])]:
            with self.assertRaises(live.Stop):
                services.Catalog({"new": item})
        for key in ["daily", "openai", "a,b", "google-ai", "codex"]:
            with self.assertRaises(live.Stop):
                services.Catalog({key: {"primary": ["api.example.org"]}})
        self.assertFalse(self.cache.exists())

    def test_domain_shorthand_explicit_and_no_implicit_new_services(self):
        self.assertEqual(len(standalone.selection(None)), 4)
        item = self.build("test.yaml", ["other=JP"], domains=["other=AI.EXAMPLE.ORG"])
        self.assertIn("DOMAIN,ai.example.org,other 出口", item["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,example.org,other 出口", item["rules"])

    def test_tls_probe_requires_matching_exit_and_validated_tunnel(self):
        target = services.DEFAULT.target("cursor")
        batch = dict(targets=[target], local_auth="user:secret", echo="https://echo.example.org/")
        pair = dict(port=8090, expected="192.0.2.9")
        request = Mock(return_value=(200, 1, b"", b"192.0.2.10"))
        self.assertEqual(probe.measure_round(batch, pair, request), ("wrong-exit-or-echo", {}))
        request.assert_called_once()
        request.side_effect = [(200, 1, b"", b"192.0.2.9"), RuntimeError("tls-failed")]
        self.assertEqual(probe.measure_round(batch, pair, request)[1]["cursor"], (None, "tls-failed"))
        with patch("http.client.HTTPSConnection") as client:
            probe.fetch(8090, "user:secret", target["url"], "TLS")
            client.return_value.connect.assert_called_once()
            client.return_value.request.assert_not_called()
            client.return_value.close.assert_called_once()

    def test_discover_only_new_bidirectional_desktop_traffic(self):
        stale = row("0", "old.example.org", "FutureAI")
        valid = row("1", "api.example.org", "FutureAI Helper (Renderer)")
        samples = [stale, valid, row("2", "no.example.org", "Other"),
                   row("3", "127.0.0.1", "FutureAI"), row("4", "a.local", "FutureAI"),
                   dict(row("5", "idle.example.org", "FutureAI"), download=0)]
        get = Mock(side_effect=[dict(connections=[stale]), dict(connections=samples)])
        candidates = observe.discover(get, "futureai", 3, lambda: None, Mock(side_effect=[False, True]))
        self.assertEqual(candidates, ["api.example.org"])
        for app in ("safari", "chrome", "node", "python3", ""):
            with self.assertRaises(live.Stop):
                observe.discover(get, app, 3, None, None)

    def test_discovery_requires_stable_process_when_metadata_is_missing(self):
        event = row("new", "app.example.org", "")
        event["metadata"].update(sourceIP="127.0.0.1", sourcePort=59721, inboundPort=7890, network="tcp")
        identified = {59721: (13, "futureai")}
        for after, expected in [(identified, ["app.example.org"]),
                                ({59721: (15, "futureai")}, []), ({}, [])]:
            get = Mock(side_effect=[dict(connections=[]), dict(connections=[event]), dict(connections=[event])])
            with patch.object(observe, "owners", side_effect=[identified, after]) as lookup:
                actual = observe.discover(get, "futureai", 2, lambda: None,
                                          Mock(side_effect=[False, True]), 7890)
                self.assertEqual(actual, expected)
                identify = lookup.call_args.kwargs["identify"]
                self.assertEqual(identify("FutureAI.exe"), "futureai")
                self.assertIsNone(identify("Safari"))
