"""Isolated v2 workflow. All settings and addresses below are synthetic."""

import json
import os
from pathlib import Path
import tempfile
import unittest

import live


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.p = self.root / "private"
        self.p.mkdir(mode=0o700)
        self.base = {
            "proxies": [
                {
                    "name": "🇸🇬 Demo",
                    "type": "anytls",
                    "server": "192.0.2.1",
                    "password": "private-test",
                    "port": 443,
                    "skip-cert-verify": True,
                }
            ],
            "proxy-groups": [{"name": "Keep", "type": "select", "proxies": ["🇸🇬 Demo"]}],
            "rules": ["DOMAIN,keep.example,DIRECT", "MATCH,Keep"],
        }
        self.write("nodes.yaml", self.base)
        (self.p / "static-socks5.txt").write_text("192.0.2.2:1080:user:private-test\n")
        self.write("regions.json", [{"line": 1, "region_label": "SG", "protocol": "socks5"}])
        self.settings = {
            "groups": {"openai": {"services": ["openai"]}, "claude": {"services": ["claude"]}},
            "regions": ["SG"],
            "approved": {"SG": ["openai", "claude"]},
            "targets": [
                {
                    "name": s,
                    "url": "https://example.org",
                    "method": "GET",
                    "marker": "test",
                    "status": 200,
                }
                for s in ["openai", "claude"]
            ],
            "echo": "https://example.org/echo",
        }

    def write(self, name, data):
        (self.p / name).write_text(json.dumps(data))

    def test_materials(self):
        catalog = live.catalog(self.p)
        self.assertNotIn("private-test", json.dumps(live.summary(catalog)))
        self.assertFalse(catalog["fronts"]["F1"]["proxy"]["skip-cert-verify"])
        self.assertTrue(
            json.loads((self.p / "nodes.yaml").read_text())["proxies"][0]["skip-cert-verify"]
        )
        self.assertEqual(len(catalog["exits"]), 1)

    def measured(self):
        cat = live.catalog(self.p)
        batch = list(live.batches(cat, self.settings))[0]
        e = next(iter(cat["exits"]))
        sample = {
            "front": "F1",
            "exit": e,
            "rounds": [{"echo": e, "ms": {"openai": 25, "claude": 34}} for _ in range(3)],
        }
        return cat, live.record(batch, sample)

    def test_only_fresh_same_chain_passes(self):
        cat, record = self.measured()
        groups = live.rank(cat, self.settings, [record])
        self.assertTrue(groups["claude"]["selected"])
        record["rounds"][0]["echo"] = "mismatch"
        self.assertTrue(live.rank(cat, self.settings, [record])["claude"]["blocked"])
        cat, record = self.measured()
        cat["fronts"]["F1"]["proxy"]["password"] = "changed"
        self.assertTrue(live.rank(cat, self.settings, [record])["openai"]["blocked"])

    def test_hk_filtered_before_probe(self):
        cat = live.catalog(self.p)
        self.settings.update(regions=["HK"], approved={"HK": ["openai", "claude"]})
        cat["fronts"]["F1"]["region"] = "HK"
        next(iter(cat["exits"].values()))["region"] = "HK"
        batch = list(live.batches(cat, self.settings))[0]
        self.assertEqual([t["name"] for t in batch["targets"]], ["claude"])

    def test_extension(self):
        cat, row = self.measured()
        groups = live.rank(cat, self.settings, [row])
        ext = live.extension(cat, self.settings, groups)
        merged = live.expand(self.base, ext)
        self.assertEqual(merged["rules"][-2:], self.base["rules"])
        self.assertIn("DOMAIN-SUFFIX,claude.ai,FixedIP/claude", merged["rules"])
        self.assertFalse(merged["proxies"][1]["skip-cert-verify"])
        self.assertEqual(merged["proxies"][0], self.base["proxies"][0])
        self.assertEqual(live.expand(merged, ext), merged)
        for edit in (
            {"rules": ["DOMAIN,claude.ai,DIRECT", "MATCH,Keep"]},
            {"proxy-groups": [{"name": "FixedIP/claude", "type": "select", "proxies": ["DIRECT"]}]},
        ):
            with self.assertRaises(live.Stop):
                live.expand(dict(self.base, **edit), ext)

    def profile(self):
        cat, row = self.measured()
        self.write("observations.json", [row])
        self.write("settings.json", self.settings)
        root = self.root / "verge"
        scripts = root / "profiles"
        scripts.mkdir(parents=True)
        index = {
            "current": "active",
            "items": [
                {"type": "local", "uid": "active", "file": "active.yaml", "option": {"script": "slot"}},
                {"type": "script", "uid": "slot", "file": "slot.js"},
            ],
        }
        (root / "profiles.yaml").write_text(json.dumps(index))
        (scripts / "active.yaml").write_text(json.dumps(self.base))
        slot = scripts / "slot.js"
        slot.write_text("// Default\nfunction main(config, profileName) { return config; }")
        return root, slot

    @unittest.skipUnless(os.getenv("TEST_CORE"), "set TEST_CORE for isolated core validation")
    def test_undo_and_conflict(self):
        root, slot = self.profile()
        old = slot.read_bytes()
        review = live.prepare(self.p, root)
        self.assertEqual(slot.read_bytes(), old)
        self.assertNotIn("private-test", json.dumps(review["report"]))
        slot.write_bytes(b"// manual")
        with self.assertRaises(live.Stop):
            live.install(self.p, root, review["id"], os.environ["TEST_CORE"])
        self.assertEqual(slot.read_bytes(), b"// manual")
        slot.write_bytes(old)
        live.install(self.p, root, review["id"], os.environ["TEST_CORE"])
        self.assertTrue(live.prepare(self.p, root)["unchanged"])
        managed = slot.read_bytes()
        slot.write_bytes(b"// other edit")
        with self.assertRaises(live.Stop):
            live.undo(self.p, root, review["id"])
        slot.write_bytes(managed)
        live.undo(self.p, root, review["id"])
        self.assertEqual(slot.read_bytes(), old)

    def test_custom_script_never_executed(self):
        root, slot = self.profile()
        slot.write_bytes(b"function main(config){config.ipv6=true;return config;}")
        with self.assertRaises(live.Stop):
            live.prepare(self.p, root)

    def test_verification_distinguishes_service_and_process(self):
        cat, row = self.measured()
        groups = live.rank(cat, self.settings, [row])
        node = "FixedIP/" + row["exit"] + "/F1"
        proxies = {"FixedIP/claude": {"now": node}}
        conn = {
            "metadata": {"host": "claude.ai", "process": "browser"},
            "start": "2026-12-01T12:00:00Z",
            "chains": [node, "FixedIP/claude"],
        }
        result = live.runtime_report(groups, proxies, [conn], 1)
        self.assertEqual(result["claude"]["services"]["claude"]["matched"], 1)
        self.assertFalse(result["openai"]["menu_loaded"])
        conn["chains"] = ["DIRECT"]
        self.assertEqual(
            live.runtime_report(groups, proxies, [conn], 1)["claude"]["services"]["claude"][
                "unexpected"
            ],
            1,
        )

    def test_daily_requires_evidence(self):
        root, slot = self.profile()
        self.settings["daily"] = ["F1"]
        self.write("settings.json", self.settings)
        with self.assertRaises(live.Stop):
            live.prepare(self.p, root)
        cat = live.catalog(self.p)
        self.write(
            "daily.json",
            dict(
                at=int(live.time.time()),
                results={"F1": {"passed": 3, "median_ms": 20}},
                identity=live.digest(live.encode(live.daily_batch(cat, self.settings))),
            ),
        )
        merged = live.prepare(self.p, root)["merged"]
        self.assertEqual(merged["rules"][-1], "MATCH,FixedIP/Daily")
        self.assertEqual(merged["proxy-groups"][-1]["proxies"][-1], "Keep")

    def test_override_and_expiry(self):
        root, slot = self.profile()
        self.base["rules"].insert(0, "DOMAIN-SUFFIX,claude.ai,Keep")
        (slot.parent / "active.yaml").write_text(json.dumps(self.base))
        self.assertEqual(live.prepare(self.p, root)["report"]["override_indices"], [0])
        self.settings["override_indices"] = [0]
        self.write("settings.json", self.settings)
        self.assertEqual(live.prepare(self.p, root)["report"]["override_indices"], [0])
        rows = live.load(self.p / "observations.json")
        rows[0]["at"] -= 100000
        self.write("observations.json", rows)
        with self.assertRaises(live.Stop):
            live.prepare(self.p, root)

    def test_simulation_blocked(self):
        cat = live.catalog(self.p)
        self.settings["simulation"] = True
        with self.assertRaises(live.Stop):
            list(live.batches(cat, self.settings))

    def test_daily_without_static_material(self):
        root, slot = self.profile()
        (self.p / "static-socks5.txt").unlink()
        settings = {"groups": {}, "daily": ["F1"]}
        self.write("settings.json", settings)
        cat = live.catalog(self.p)
        self.write(
            "daily.json",
            dict(
                at=int(live.time.time()),
                results={"F1": {"passed": 2, "median_ms": 60}},
                identity=live.digest(live.encode(live.daily_batch(cat, settings))),
            ),
        )
        plan = live.prepare(self.p, root)
        self.assertEqual(plan["merged"]["rules"], ["DOMAIN,keep.example,DIRECT", "MATCH,FixedIP/Daily"])

    def test_preserve_local_exceptions(self):
        root, slot = self.profile()
        self.base["rules"].insert(0, "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        (slot.parent / "active.yaml").write_text(json.dumps(self.base))
        plan = live.prepare(self.p, root)
        self.assertEqual(plan["merged"]["rules"][0], self.base["rules"][0])

    def test_subscription_tls_requires_source_and_approval(self):
        self.settings["subscription_tls"] = ["F1"]
        cat, row = self.measured()
        batch = next(live.batches(cat, self.settings))
        ports = iter(range(20000, 20100)).__next__
        with self.assertRaises(ValueError):
            live.bench_mihomo.build(batch, ports)
        with self.assertRaises(live.Stop):
            live.measure(self.p, cat, self.settings, "/nonexistent", False)
        config, _, _ = live.bench_mihomo.build(batch, ports, allowed_tls={"F1"})
        self.assertIs(config["proxies"][0]["skip-cert-verify"], True)
        self.assertFalse(config["proxies"][1].get("skip-cert-verify"))
        root, _ = self.profile()
        plan = live.prepare(self.p, root)
        self.assertEqual(plan["report"]["subscription_tls"], ["F1"])
        self.assertIs(plan["merged"]["proxies"][1]["skip-cert-verify"], True)
        batch["exits"][row["exit"]]["proxy"]["skip-cert-verify"] = True
        with self.assertRaises(ValueError):
            live.bench_mihomo.build(batch, ports, allowed_tls={"F1"})
        self.base["proxies"][0]["skip-cert-verify"] = False
        self.write("nodes.yaml", self.base)
        with self.assertRaises(live.Stop):
            list(live.batches(live.catalog(self.p), self.settings))

    def test_subscription_tls_cache_and_scope(self):
        self.settings["subscription_tls"] = ["F1"]
        cat, row = self.measured()
        token = live.tls_review(cat, self.settings)["tls_review_id"]
        self.base["proxies"][0]["server"] = "192.0.2.22"
        self.write("nodes.yaml", self.base)
        changed = live.catalog(self.p)
        self.assertNotEqual(token, live.tls_review(changed, self.settings)["tls_review_id"])
        del self.settings["subscription_tls"]
        self.assertTrue(live.rank(cat, self.settings, [row])["claude"]["blocked"])
        self.assertFalse(cat["fronts"]["F1"]["proxy"]["skip-cert-verify"])

    def test_mixed_fronts_only_selected_original_exception_is_reused(self):
        first = self.base["proxies"][0]
        self.base["proxies"].extend(
            [dict(first, name="other"), dict(first, name="pinned", fingerprint="ab" * 32)]
        )
        self.write("nodes.yaml", self.base)
        self.settings.update(subscription_tls=["F1"], front_regions={"F2": "SG", "F3": "SG"})
        cat = live.catalog(self.p)
        review = live.tls_review(cat, self.settings)
        self.assertEqual(review["subscription_tls_candidates"], ["F1", "F2"])
        self.assertEqual(review["front_count"], 3)
        batch = next(live.batches(cat, self.settings))
        config, _, _ = live.bench_mihomo.build(
            batch, iter(range(20000, 20100)).__next__, allowed_tls={"F1"}
        )
        self.assertEqual(
            [n["name"] for n in config["proxies"] if n.get("skip-cert-verify")], ["front-F1"]
        )
        self.settings["subscription_tls"] = ["F3"]
        with self.assertRaises(live.Stop):
            live.tls_review(cat, self.settings)
        self.settings.update(fronts=["F1"], subscription_tls=["F2"])
        with self.assertRaises(live.Stop):
            live.tls_review(cat, self.settings)

    def test_original_settings_follow_active_nodes_only(self):
        first = self.base["proxies"][0]
        self.base["proxies"].extend(
            [
                dict(first, name="strict", **{"skip-cert-verify": False}),
                dict(first, name="pinned", fingerprint="ab" * 32),
                dict(first, name="unused"),
            ]
        )
        self.write("nodes.yaml", self.base)
        self.settings.update(
            subscription_tls="original",
            fronts=["F1", "F2", "F3"],
            front_regions={"F2": "SG", "F3": "SG", "F4": "SG"},
        )
        cat = live.catalog(self.p)
        review = live.tls_review(cat, self.settings)
        self.assertEqual(review["subscription_tls"], ["F1"])
        self.assertNotIn("warning", review)
        batch = next(live.batches(cat, self.settings))
        cfg, _, _ = live.bench_mihomo.build(
            batch, iter(range(20000, 20100)).__next__, allowed_tls=review["subscription_tls"]
        )
        nodes = {n["name"]: n for n in cfg["proxies"]}
        self.assertIs(nodes["front-F1"]["skip-cert-verify"], True)
        self.assertIs(nodes["front-F2"]["skip-cert-verify"], False)
        self.assertEqual(nodes["front-F3"]["fingerprint"], "ab" * 32)
        self.assertIs(nodes["front-F3"]["skip-cert-verify"], False)
        self.assertNotIn("front-F4", nodes)
        root, _ = self.profile()
        plan = live.prepare(self.p, root)
        self.assertEqual(plan["report"]["subscription_tls"], ["F1"])
        self.assertTrue(plan["merged"]["proxies"][4]["skip-cert-verify"])
