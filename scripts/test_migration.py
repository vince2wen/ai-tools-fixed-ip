"""Synthetic fixtures only. No system proxy writes."""

import unittest
import test_live
import live
import migration


class Migration(unittest.TestCase):
    def setUp(self):
        fixture = test_live.Workflow()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.p = fixture.p
        self.root, self.slot = fixture.profile()
        cfg = fixture.settings
        cfg["daily"] = ["F1"]
        cfg["interface-name"] = "en0"
        cat, row = fixture.measured()
        fixture.write("settings.json", cfg)
        self.groups = live.rank(cat, cfg, [row])
        script = live.extension(cat, cfg, self.groups, "Keep")
        self.slot.write_bytes(script)
        self.runtime = live.expand(fixture.base, script)
        fixture.write("change.json", dict(id="legacy", target=str(self.slot), new=live.digest(script)))
        self.menus = {
            g["name"]: dict(now=g["proxies"][0], all=g["proxies"]) for g in self.runtime["proxy-groups"]
        }
        self.rules = [
            dict(type=r.split(",")[0].replace("-", ""), payload=r.split(",")[1], proxy=r.split(",")[-1])
            for r in self.runtime["rules"]
        ]
        self.save_runtime()

    def save_runtime(self):
        (self.root / "clash-verge.yaml").write_bytes(live.encode(self.runtime))

    def adopt(self):
        return migration.adopt(self.p, self.root, self.menus, self.rules)

    def test_adopt_existing_without_install_or_rewrite(self):
        files = [self.slot, self.p / "settings.json", self.p / "change.json"]
        before = [f.read_bytes() for f in files]
        plan = self.adopt()
        self.assertEqual(
            plan["report"]["groups"]["openai"]["selected"], self.groups["openai"]["selected"]
        )
        self.assertFalse((self.p / "protection.json").exists())
        self.assertEqual(before, [f.read_bytes() for f in files])
        self.slot.write_bytes(b"// manual edit")
        with self.assertRaises(live.Stop):
            self.adopt()

    def test_changed_node_or_active_rule_blocks_adoption(self):
        self.runtime["proxies"][-1]["password"] = "another"
        self.save_runtime()
        with self.assertRaises(live.Stop):
            self.adopt()
        self.runtime["proxies"][-1]["password"] = "private-test"
        self.save_runtime()
        self.adopt()
        next(r for r in self.rules if r["payload"] == "api.openai.com")["proxy"] = "DIRECT"
        with self.assertRaises(live.Stop):
            self.adopt()

    def test_front_traffic_must_increase_on_physical_interface(self):
        def sample(dev, size):
            return migration.counters(
                ",interface,state,bytes_in,bytes_out,\nverge-mihomo.123,,,0,0,\ntcp4 10.0.0.1:25000<->192.0.2.1:443,%s,Established,%s,%s,\n"
                % (dev, size, size),
                123,
            )

        old = sample("en0", 10)
        for current in [old, sample("utun23", 99), sample("lo0", 99), {}]:
            with self.assertRaises(live.Stop):
                migration.require_progress(old, current, "192.0.2.1:443", "en0")
        migration.require_progress(old, sample("en0", 40), "192.0.2.1:443", "en0")

    def test_probe_must_use_new_port_and_planned_chain(self):
        g = self.groups["openai"]
        name = "FixedIP/" + g["selected"] + "/F1"
        row = dict(
            metadata=dict(
                host="api.openai.com", sourcePort="53211", inboundPort="7897", sourceIP="127.0.0.1"
            ),
            chains=["FixedIP/openai", name],
        )

        def match():
            return migration.probe_front(
                [row], 53211, 7897, "api.openai.com", "openai", self.groups, self.menus
            )

        self.assertEqual(match(), "FixedIP/Front/F1")
        row["metadata"]["inboundPort"] = 17890
        with self.assertRaises(live.Stop):
            match()
        row["metadata"]["inboundPort"] = 7897
        row["chains"] = ["DIRECT"]
        with self.assertRaises(live.Stop):
            match()

    def test_only_matching_service_and_core(self):
        order = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"
        ps = "122 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -ext-ctl-unix /run/other.sock\n123 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -ext-ctl-unix /run/current.sock"

        def actual(device, processes=ps):
            return migration.identify(order, "Wi-Fi", device, processes, "/run/current.sock")

        self.assertEqual(actual("en0"), 123)
        with self.assertRaises(live.Stop):
            actual("utun1")
        with self.assertRaises(live.Stop):
            actual("en0", ps + "\n" + ps)

    def test_explicit_adoption_only_and_no_bypass_of_pending_recovery(self):
        import handover as h
        from unittest.mock import patch
        from test_handover import OLD, Sim

        api = {
            "/rules": {"rules": self.rules},
            "/proxies": {"proxies": self.menus},
            "/configs": {"mode": "rule", "mixed-port": 7897},
        }
        with patch.object(h, "Mac", return_value=Sim()), patch.object(
            h, "system", return_value=dict(local_ports=OLD, external=[], pac=False)
        ), patch.object(live, "controller", return_value=api.get):
            with self.assertRaises(live.Stop):
                h.snapshot(self.p, self.root, "sock", "Wi-Fi")
            preview = h.snapshot(self.p, self.root, "sock", "Wi-Fi", adopt=True)
            self.assertTrue(preview["adopt"])
            (self.p / "protection.json").write_text('{"status":"manual-recovery"}')
            with self.assertRaises(live.Stop):
                h.snapshot(self.p, self.root, "sock", "Wi-Fi", adopt=True)

    def test_rehearsal_always_restores_and_refuses_unverified_route(self):
        import handover as h
        from unittest.mock import patch
        from test_handover import OLD, NEW, Sim

        client = Sim()
        api = {
            "/rules": {"rules": self.rules},
            "/proxies": {"proxies": self.menus},
            "/configs": {"mode": "rule", "mixed-port": 7897},
        }

        def state():
            return dict(local_ports=client.ports.copy(), external=[], pac=False)

        def path(info, ports):
            if client.ports == NEW:
                trial = live.load(self.p / "handover.json")
                live.save(
                    self.p / "handover-response.json",
                    live.encode(dict(action="finish", trial_id=trial["trial_id"])),
                )

        with patch.object(h, "Mac", return_value=client), patch.object(
            h, "system", side_effect=state
        ), patch.object(live, "controller", return_value=api.get), patch.object(
            h, "check_path", side_effect=path
        ), patch.object(
            migration, "audit", side_effect=live.Stop("unverified")
        ) as route:
            key = h.snapshot(self.p, self.root, "sock", "Wi-Fi", True, True)["id"]
            self.assertNotEqual(key, h.snapshot(self.p, self.root, "sock", "Wi-Fi", True)["id"])
            with self.assertRaises(live.Stop):
                h.run_guard(self.p, self.root, "sock", "Wi-Fi", key, True, True)
            self.assertEqual(live.load(self.p / "handover.json")["status"], "blocked")
            self.assertEqual(client.ports, OLD)
            route.side_effect = None
            route.return_value = dict(device="en0", verified=["openai"])
            with patch.object(h, "REHEARSAL", 0.4):
                h.run_guard(self.p, self.root, "sock", "Wi-Fi", key, True, True)
            receipt = live.load(self.p / "handover.json")
            self.assertEqual(receipt["status"], "restored")
            self.assertIn("since", receipt)
            self.assertEqual(client.ports, OLD)

    def test_formal_trial_requires_reply_and_new_codex_connection(self):
        self.formal_trial(automatic=False)

    def test_formal_trial_accepts_current_codex_round_trip_without_manual_flag(self):
        self.formal_trial(automatic=True)

    def formal_trial(self, automatic):
        import handover as h
        from unittest.mock import patch
        from test_handover import NEW, Sim
        import contextlib, io, datetime
        import os

        self.addCleanup(os.umask, os.umask(0o077))
        client = Sim()
        connections = []
        api = {
            "/rules": {"rules": self.rules},
            "/proxies": {"proxies": self.menus},
            "/configs": {"mode": "rule", "mixed-port": 7897},
            "/connections": {"connections": connections},
        }

        def confirm(_):
            info = live.load(self.p / "handover.json")
            args = ["handover.py", "finish", str(self.p), "--confirm", info["trial_id"]]
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
                io.StringIO()
            ), patch.object(h.sys, "argv", args):
                with self.assertRaises(SystemExit):
                    h.main()
                if automatic:
                    args[1] = "challenge"
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        h.main()
                    args[1] = "finish"
                    args.extend(["--reply-code", h.json.loads(output.getvalue())["reply_code"]])
                else:
                    args.append("--reply-received")
                with self.assertRaises(SystemExit):
                    h.main()
                connections.append(
                    dict(
                        start=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        id="new",
                        upload=1024,
                        download=2048,
                        metadata=dict(
                            host="api.openai.com",
                            process="" if automatic else "Codex",
                            inboundPort=7897,
                            sourceIP="127.0.0.1",
                            sourcePort=55555,
                            network="tcp",
                        ),
                        chains=["FixedIP/openai", self.menus["FixedIP/openai"]["now"]],
                    )
                )
                h.main()

        with patch.object(h, "Mac", return_value=client), patch.object(
            h,
            "system",
            side_effect=lambda: dict(local_ports=client.ports.copy(), pac=False, external=[]),
        ), patch.object(live, "controller", return_value=api.get), patch.object(
            h, "check_path"
        ), patch.object(
            migration, "audit", return_value={"device": "en0", "verified": ["openai"]}
        ), patch.object(
            h.time, "sleep", side_effect=confirm
        ), patch.object(
            h, "codex_parent", return_value=42
        ), patch.object(
            h, "codex_sockets", return_value={55555: 42}
        ):
            key = h.snapshot(self.p, self.root, "sock", "Wi-Fi", True)["id"]
            h.run_guard(self.p, self.root, "sock", "Wi-Fi", key, True)
            self.assertEqual(client.ports, NEW)
            self.assertEqual(live.load(self.p / "handover.json")["status"], "committed")
            self.assertTrue(live.load(self.p / "handover-response.json")["reply_received"])

    def test_same_exit_and_front_checked_once_without_cache_or_disclosure(self):
        from unittest.mock import patch

        cfg = live.load(self.p / "settings.json")
        e = self.groups["openai"]["selected"]
        observed = {"openai": ("F1", e), "claude": ("F1", e)}
        proxies = migration.indexed(self.runtime["proxies"])
        with patch.object(live.bench_mihomo, "execute", return_value=["matched"]) as run:
            result = migration.check_exits(self.p, cfg, proxies, observed, "/test/core")
            self.assertEqual(result, {"openai": "matched", "claude": "matched"})
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0]["pairs"], [["F1", e]])
            self.assertEqual(run.call_args.args[0]["interface-name"], "en0")
            self.assertTrue(run.call_args.kwargs["echo_only"])
            run.return_value = ["mismatch"]
            self.assertEqual(
                migration.check_exits(self.p, cfg, proxies, observed, "/test/core")["openai"], "mismatch"
            )
            proxies["FixedIP/Front/F1"]["password"] = "changed"
            with self.assertRaises(live.Stop):
                migration.check_exits(self.p, cfg, proxies, observed, "/test/core")
            self.assertEqual(run.call_count, 2)

    def test_wrong_ip_stops_before_switch(self):
        from unittest.mock import patch
        from test_handover import OLD, Sim
        import handover as h

        client = Sim()
        api = {
            "/rules": {"rules": self.rules},
            "/proxies": {"proxies": self.menus},
            "/configs": {"mode": "rule", "mixed-port": 7897},
        }
        with patch.object(h, "Mac", return_value=client), patch.object(
            h, "system", return_value=dict(local_ports=OLD, external=[], pac=False)
        ), patch.object(live, "controller", return_value=api.get), patch.object(
            migration,
            "audit",
            return_value=dict(device="en0", verified=["openai", "daily"], exits={"openai": "mismatch"}),
        ), patch.object(
            h, "check_path"
        ) as check:
            key = h.snapshot(self.p, self.root, "sock", "Wi-Fi", True, False, "/test/core")["id"]
            with self.assertRaises(live.Stop):
                h.run_guard(self.p, self.root, "sock", "Wi-Fi", key, True, False, "/test/core")
            self.assertEqual(client.ports, OLD)
            self.assertEqual(live.load(self.p / "handover.json")["status"], "blocked")
            check.assert_not_called()
