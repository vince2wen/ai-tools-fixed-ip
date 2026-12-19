"""Black-box tests for the synthetic v2 preview. No external network or client."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from preview import compare, preview, report


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "offline.json"


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(EXAMPLE.read_text(encoding="utf-8"))

    def test_independent_and_shared(self):
        plan = preview(self.data)
        self.assertEqual(plan["groups"]["openai"]["routes"], {"A": ["F1", "F2"]})
        self.assertEqual(plan["groups"]["claude"]["routes"], {"A": ["F1"], "B": ["F3"]})
        self.assertEqual(plan["groups"]["claude"]["selected"], "B")
        self.assertEqual(plan["groups"]["google-ai"]["routes"], {"H": ["F4", "F5"]})
        self.assertEqual(plan["groups"]["search"]["routes"], {"H": ["F4"]})
        self.data["groups"] = {"shared": {"services": ["openai", "claude"]}}
        self.assertEqual(preview(self.data)["groups"]["shared"]["routes"], {"A": ["F1"]})

    def test_exit_region_and_authorized_cross_region(self):
        self.data["exits"]["H"]["approved"].append("openai")
        for r in self.data["samples"][3]["rounds"]:
            r["ms"]["openai"] = 1
        self.data["fronts"]["F2"]["region"] = "HK"
        self.assertEqual(preview(self.data)["groups"]["openai"]["routes"], {"A": ["F1"]})
        self.data["cross_region"] = [["F2", "A"]]
        self.assertEqual(preview(self.data)["groups"]["openai"]["routes"], {"A": ["F1", "F2"]})

    def test_mismatch_and_stale_samples(self):
        self.data["samples"][0]["rounds"][0]["echo"] = "B"
        self.data["fronts"]["F2"]["version"] += 1
        self.data["samples"][2]["at"] = 899
        plan = preview(self.data)
        self.assertEqual(plan["groups"]["openai"]["routes"], {})
        self.assertIsNone(plan["groups"]["claude"]["selected"])
        self.assertEqual(plan["groups"]["google-ai"]["selected"], "H")

    def test_no_shared_success_without_same_round(self):
        self.data["groups"] = {"shared": {"services": ["openai", "claude"]}}
        rounds = self.data["samples"][0]["rounds"]
        del rounds[0]["ms"]["openai"]
        del rounds[1]["ms"]["claude"]
        self.assertEqual(preview(self.data)["groups"]["shared"]["routes"], {})

    def test_unavailable_selection_never_silently_replaced(self):
        self.data["groups"]["claude"]["selected"] = "H"
        group = preview(self.data)["groups"]["claude"]
        self.assertIsNone(group["selected"])
        self.assertTrue(group["blocked"])

    def test_ineligible_service_fails_closed(self):
        self.data["exits"]["H"]["approved"].remove("gemini")
        self.assertTrue(preview(self.data)["groups"]["google-ai"]["blocked"])
        self.assertEqual(preview(self.data)["groups"]["search"]["selected"], "H")

    def test_config_routes_and_chain_references(self):
        config = preview(self.data)["config"]
        rules = config["rules"]
        self.assertIn("DOMAIN-SUFFIX,claude.ai,AI/claude", rules)
        self.assertIn("DOMAIN-SUFFIX,chatgpt.site,AI/openai", rules)
        self.assertIn("DOMAIN,gemini.google.com,AI/google-ai", rules)
        self.assertIn("DOMAIN,daily-cloudcode-pa.googleapis.com,AI/google-ai", rules)
        self.assertNotIn("DOMAIN-SUFFIX,google.com,AI/search", rules)
        self.assertIn("NETWORK,UDP", rules[rules.index("DOMAIN-SUFFIX,claude.ai,AI/claude") - 1])
        self.assertEqual(rules[-1], "MATCH,Daily")
        groups = {g["name"]: g for g in config["proxy-groups"]}
        proxies = {p["name"]: p for p in config["proxies"]}
        self.assertEqual(groups["AI/claude"]["proxies"][0], "B/F3")
        self.assertEqual(groups["AI/search"]["proxies"], ["H/F4"])
        auto = groups[groups["AI/openai"]["proxies"][0]]
        self.assertEqual((auto["interval"], auto["tolerance"]), (7200, 50))
        self.assertEqual(auto["proxies"], ["A/F1", "A/F2"])
        for name in auto["proxies"]:
            self.assertEqual(proxies[name]["server"], "192.0.2.10")
            self.assertEqual(proxies[name]["dialer-proxy"], name.split("/")[1])
        self.assertFalse(config["tun"]["enable"])
        self.assertFalse(config["allow-lan"])

    def test_no_fallback_on_blocked_group(self):
        self.data["regions"] = ["HK"]
        self.data["daily"] = []
        config = preview(self.data)["config"]
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,REJECT", config["rules"])
        self.assertFalse(any(g["name"] == "AI/openai" for g in config["proxy-groups"]))
        self.assertEqual(config["rules"][-1], "MATCH,Original")

    def test_strict_simulation_input(self):
        for fragment in ({"simulation": False}, {"password": "private"},
                         {"daily": ["not-found"]}, {"cross_region": [["F4", "missing"]]},
                         {"groups": {"a": {"services": ["claude", "claude"]}}},
                         {"samples": self.data["samples"] * 2}):
            with self.subTest(keys=list(fragment)), self.assertRaises(ValueError):
                preview(dict(self.data, **fragment))
        self.data["fronts"]["F1"]["server"] = "private"
        with self.assertRaisesRegex(ValueError, "字段"):
            preview(self.data)

    def test_no_duplicate_references_or_undefined_nodes(self):
        plan = preview(self.data)
        self.assertEqual(plan, preview(self.data))
        cfg = plan["config"]
        names = [p["name"] for p in cfg["proxies"] + cfg["proxy-groups"]]
        self.assertEqual(len(set(names)), len(names))
        for group in cfg["proxy-groups"]:
            self.assertTrue(group["proxies"])
            self.assertTrue(set(group["proxies"]) <= set(names))
        for rule in cfg["rules"]:
            self.assertIn(rule.split(",")[-1], names + ["DIRECT", "REJECT", "no-resolve"])

    def test_no_materials(self):
        for key in ("fronts", "exits", "groups", "samples"):
            data = dict(self.data, **{key: [] if key == "samples" else {}})
            self.assertNotIn("config", preview(data))
            self.assertTrue(preview(data)["missing"])

    def test_report_and_comparison(self):
        original = preview(self.data)
        self.assertEqual(compare(original, original), [])
        self.data["groups"]["claude"]["selected"] = "A"
        changed = preview(self.data)
        self.assertEqual(compare(original, changed), ["claude"])
        self.assertIn("3/3", report(changed))
        self.assertIn("模拟", report(changed))
        self.assertIn("香港", report(changed))

    def test_partial_round_and_deterministic_recommendation(self):
        del self.data["groups"]["claude"]["selected"]
        self.data["samples"][2]["rounds"][1]["echo"] = None
        group = preview(self.data)["groups"]["claude"]
        self.assertEqual(group["selected"], "A")
        self.assertEqual(group["evidence"]["F3/B"]["passed"], 2)
        self.assertEqual(group["evidence"]["F3/B"]["total"], 3)

    def test_cli_never_echoes_real_material_or_accepts_apply(self):
        script = Path(__file__).with_name("preview.py")
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "scenario.json"
            self.data["fronts"]["F1"]["password"] = "sentinel-PRIVATE"
            path.write_text(json.dumps(self.data), encoding="utf-8")
            for flags in ([], ["--apply"]):
                p = subprocess.run([sys.executable, "-B", str(script), str(path)] + flags,
                                   capture_output=True, cwd=scratch)
                self.assertEqual(p.returncode, 2)
                self.assertFalse(p.stdout)
                self.assertNotIn(b"sentinel-PRIVATE", p.stderr)
                self.assertNotIn(b"Traceback", p.stderr)
            self.assertEqual(list(Path(scratch).iterdir()), [path])

    def test_support_status_is_not_inferred_from_speed(self):
        self.data["exits"]["A"]["region"] = "ZZ"
        self.data["regions"].append("ZZ")
        self.data["cross_region"] = [["F1", "A"], ["F2", "A"]]
        self.assertTrue(preview(self.data)["groups"]["openai"]["blocked"])

    def test_synthetic_addresses_only(self):
        plan = preview(self.data)
        for p in plan["config"]["proxies"]:
            self.assertTrue(p["server"].startswith(("192.0.2.", "198.51.100.")))
        for group in plan["config"]["proxy-groups"]:
            if "url" in group:
                self.assertIn("probe.invalid/", group["url"])
        self.assertFalse({"port", "listeners", "external-controller"} & plan["config"].keys())


if __name__ == "__main__":
    unittest.main()
