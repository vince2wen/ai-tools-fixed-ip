"""Only synthetic connections and isolated loopback controllers."""

import json
import unittest

import observe

PORT = 9527


def fixture():
    pairs = {
        "OpenAI 出口": "新加坡 03",
        "Claude 出口": "新加坡 01",
        "Google AI 出口": "香港 02",
        "Google 搜索": "香港 02",
        "日常上网": "自动优选",
    }
    menus = {}
    groups = []
    for name, choice in pairs.items():
        menus[name] = {"all": [choice], "now": choice}
        groups.append(dict(name=name, type="select", proxies=[choice]))
        if choice in menus:
            continue
        leaf = choice + " / F1" if choice != "自动优选" else "香港 中转 F1"
        menus[choice] = {"all": [leaf], "now": leaf}
        groups.append(dict(name=choice, type="url-test", proxies=[leaf]))
    rules = [
        "DOMAIN-SUFFIX,chatgpt.com,OpenAI 出口",
        "DOMAIN-SUFFIX,claude.ai,Claude 出口",
        "DOMAIN,gemini.google.com,Google AI 出口",
        "DOMAIN,cloudcode-pa.googleapis.com,Google AI 出口",
        "DOMAIN,www.google.com,Google 搜索",
        "GEOSITE,cn,DIRECT",
        "MATCH,日常上网",
    ]
    return {"proxies": [], "proxy-groups": groups, "rules": rules}, menus


def conn(uid, host="chatgpt.com", proc="Codex", menu="OpenAI 出口", **kw):
    _, menus = fixture()
    name = menus[menu]["now"]
    return dict(
        {
            "id": uid,
            "metadata": dict(
                host=host,
                network="tcp",
                sourcePort="50001",
                sourceIP="127.0.0.1",
                inboundPort=str(PORT),
                process=proc,
            ),
            "start": "2026-01-01T00:00:01.12345678Z",
            "chains": [menus[name]["now"], name, menu],
            "upload": 100,
            "download": 300,
        },
        **kw,
    )


class Evidence(unittest.TestCase):
    def test_closed_connections_remain_deduplicated_without_private_fields(self):
        monitor = observe.Observation(*fixture(), PORT, 1767225600, [])
        a = conn("private-id")
        monitor.sample([a])
        monitor.sample([a])
        monitor.sample([])
        result = monitor.report()
        self.assertEqual(result["openai"]["apps"], {"codex": 1})
        self.assertEqual(result["openai"]["selected"], "新加坡 03")
        for secret in ("private-id", "chatgpt.com", "127.0.0.1", "50001", "F1"):
            self.assertNotIn(secret, json.dumps(result))

    def test_existing_bytes_stale_records_and_one_way_are_not_new_usage(self):
        old = conn("a", start="2025-12-31T23:00:00Z")
        m = observe.Observation(*fixture(), PORT, 1767225600, [old])
        m.sample(
            [
                old,
                dict(old, id="other"),
                conn("none", download=0),
                conn("no-start", start="unknown"),
                dict(old, upload=101),
            ]
        )
        self.assertEqual(m.report()["openai"]["apps"], {})
        m.sample([dict(old, upload=102, download=305)])
        self.assertEqual(m.report()["openai"]["apps"], {"codex": 1})
        self.assertEqual(m.report()["openai"]["reused"], 1)

    def test_only_lookup_a_missing_application_when_traffic_has_changed(self):
        first = conn("idle", proc="")
        monitor = observe.Observation(*fixture(), PORT, 1767225600, [first])
        self.assertFalse(monitor.sample([first]))
        self.assertFalse(monitor.sample([dict(first, upload=101)]))
        self.assertFalse(monitor.sample([conn("with-process")]))
        active = dict(first, upload=101, download=301)
        self.assertTrue(monitor.sample([active]))
        self.assertFalse(monitor.sample([active]))
        self.assertFalse(monitor.sample([conn("wrong", proc="", menu="日常上网")]))
        owners = {50001: (123, "codex")}
        monitor.sample([active], owners, owners)
        self.assertEqual(monitor.report()["openai"]["apps"], {"codex": 2})

    def test_browser_cannot_prove_a_codex_or_antigravity_request(self):
        m = observe.Observation(*fixture(), PORT, 1767225600, [])
        m.sample(
            [
                conn("a", proc="Google Chrome Helper"),
                conn("b", "cloudcode-pa.googleapis.com", "Safari", "Google AI 出口"),
                conn("c", "gemini.google.com", "Google Chrome", "Google AI 出口"),
                conn("d", "www.google.com", "Codex", "Google 搜索"),
                conn("e", "claude.ai", "Claude", "日常上网"),
                conn("f", "claude.ai", "Claude", "Claude 出口"),
                conn("g", "chatgpt.com.sneaky.invalid", "Codex", "日常上网"),
            ]
        )
        data = m.report()
        self.assertEqual(data["openai"]["apps"], {"chatgpt-web": 1})
        self.assertEqual(data["openai"]["unexpected"], 0)
        self.assertEqual(data["antigravity"]["apps"], {})
        self.assertEqual(data["gemini"]["apps"], {"gemini-web": 1})
        self.assertEqual(data["search"]["route_only"], 1)
        self.assertEqual(data["claude"]["unexpected"], 1)
        self.assertEqual(data["claude"]["apps"], {"claude": 1})

    def test_unattributed_short_flow_requires_stable_local_socket(self):
        item = conn("first", proc="")
        owner = {50001: (21, "codex")}

        def run(after):
            m = observe.Observation(*fixture(), PORT, 1767225600, [])
            m.sample([item], owner, after)
            return m.report()["openai"]

        self.assertEqual(run(owner)["apps"], {"codex": 1})
        self.assertEqual(run({50001: (22, "codex")})["route_only"], 1)
        item["metadata"]["inboundPort"] = "8000"
        self.assertEqual(run(owner)["route_only"], 1)
        item["metadata"]["sourceIP"] = "192.0.2.1"
        item["metadata"]["inboundPort"] = str(PORT)
        self.assertEqual(run(owner)["route_only"], 1)

    def test_daily_and_mainland_counts_only_confirmed_matches(self):
        m = observe.Observation(*fixture(), PORT, 1767225600, [])
        m.sample(
            [
                conn(
                    "dom",
                    "private.example",
                    "unknown",
                    chains=["DIRECT"],
                    rule="GeoSite",
                    rulePayload="cn",
                ),
                conn("lan", "router.lan", chains=["DIRECT"], rule="DomainSuffix", rulePayload="lan"),
                conn("abroad", "abroad.example", "Safari", "日常上网", rule="Match"),
            ]
        )
        data = m.report()
        self.assertEqual(data["domestic"]["matched"], 1)
        self.assertEqual(data["daily"]["matched"], 1)
        self.assertNotIn("private.example", json.dumps(data))

    def test_cannot_validate_the_wrong_profile_or_change_menus_midway(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        rootdir = TemporaryDirectory()
        self.addCleanup(rootdir.cleanup)
        root = Path(rootdir.name)
        profiles = root / "profiles"
        profiles.mkdir()
        (root / "profiles.yaml").write_text("current: a\nitems: [{uid: a, type: local, file: a.yaml}]")
        base, menus = fixture()
        original = root / "export.yaml"
        original.write_text(json.dumps(base))
        (root / "clash-verge.yaml").write_text(json.dumps(dict(base, **{"mixed-port": PORT})))
        active = profiles / "a.yaml"
        active.write_text("{}")
        rules = []
        for raw in base["rules"]:
            kind, payload, policy = (
                raw.split(",") if not raw.startswith("MATCH") else ("MATCH", "", "日常上网")
            )
            rules.append(dict(type=kind.replace("-", "").title(), payload=payload, proxy=policy))
        runtime = {
            "/proxies": {"proxies": menus},
            "/configs": {"mode": "rule", "mixed-port": PORT},
            "/rules": {"rules": rules},
        }
        with self.assertRaises(observe.live.Stop):
            observe.active_profile(original, root, runtime.__getitem__)
        active.write_bytes(original.read_bytes())
        state = observe.active_profile(original, root, runtime.__getitem__)
        self.assertEqual(state["port"], PORT)
        original_rule = rules[0]
        rules[0] = dict(original_rule, payload="wrong.invalid")
        with self.assertRaises(observe.live.Stop):
            observe.active_profile(original, root, runtime.__getitem__)
        rules[0] = original_rule
        menus["OpenAI 出口"]["now"] = "attacker text"
        with self.assertRaises(observe.live.Stop):
            observe.active_profile(original, root, runtime.__getitem__)
        menus["OpenAI 出口"]["now"] = "新加坡 03"
        runtime["/configs"]["mode"] = "global"
        with self.assertRaises(observe.live.Stop):
            observe.active_profile(original, root, runtime.__getitem__)

    def test_mac_socket_owners_resolved_from_client_side_only(self):
        from unittest.mock import patch

        sockets = "p211\ncCodex\nn127.0.0.1:50001->127.0.0.1:9527\np212\ncverge-mi\nn127.0.0.1:9527->127.0.0.1:50001\np213\ncOther\nn127.0.0.1:50002->127.0.0.1:9527\n"
        processes = "  211 /Applications/Codex.app/Contents/MacOS/Codex\n  213 /Applications/Other.app/Contents/MacOS/other"
        with patch("subprocess.check_output", side_effect=[sockets, processes]):
            self.assertEqual(observe.owners(PORT), {50001: (211, "codex")})

    def test_read_only_window_detects_an_exit_change_and_discards_results(self):
        from unittest.mock import Mock

        profile, menus = fixture()

        def get(path):
            if path == "/connections":
                return {"connections": []}
            if path == "/proxies":
                return {"proxies": menus}
            if path == "/configs":
                return {"mode": "rule", "mixed-port": PORT}
            self.fail(path)

        state = dict(profile=profile, menus=menus, port=PORT, choices={"OpenAI 出口": "新加坡 03"})
        ready = Mock()

        def finish():
            menus["OpenAI 出口"]["now"] = "新加坡 01"
            return True

        with self.assertRaises(observe.live.Stop):
            observe.watch(get, state, 1, ready, finish)
        self.assertTrue(ready.called)

    def test_start_and_finish_with_real_clash_and_a_closed_test_connection(self):
        import os, sys, socket, socketserver, threading, time, subprocess, base64, tempfile
        from pathlib import Path
        from contextlib import ExitStack
        import http.client

        core = os.getenv("TEST_CORE")
        if not core:
            self.skipTest("requires TEST_CORE")

        # Receive the CONNECT request locally. This endpoint never opens an outbound socket.
        class Socks(socketserver.StreamRequestHandler):
            def handle(self):
                self.request.settimeout(4)
                try:
                    if self.rfile.read(1) != bytes([5]):
                        return
                    self.rfile.read(self.rfile.read(1)[0])
                    self.wfile.write(bytes([5, 0]))
                    atyp = self.rfile.read(4)[3]
                    size = self.rfile.read(1)[0] if atyp == 3 else (4 if atyp == 1 else 16)
                    host = self.rfile.read(size)
                    self.rfile.read(2)
                    self.wfile.write(bytes([5, 0, 0, 1]) + bytes(6))
                    if host == b"chatgpt.com":
                        self.wfile.write(self.rfile.read(4))
                        self.rfile.read(1)
                except (OSError, IndexError):
                    pass

        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))).resolve()
            srv = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Socks))
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            stack.callback(srv.shutdown)
            source, menus = fixture()
            for group in source["proxy-groups"]:
                if group["type"] == "url-test":
                    group.update(url="http://127.0.0.1:1/health", interval=120, lazy=True)
                    source["proxies"].append(
                        dict(
                            name=group["proxies"][0],
                            type="socks5",
                            server="127.0.0.1",
                            port=srv.server_address[1],
                        )
                    )
            source.update(mode="rule", authentication=["local:test"], dns={"enable": False})
            source["rules"].remove("GEOSITE,cn,DIRECT")
            with socket.socket() as tmp:
                tmp.bind(("127.0.0.1", 0))
                p = tmp.getsockname()[1]
            source["mixed-port"] = p
            raw = json.dumps(source, ensure_ascii=False)
            export = root / "delivery.yaml"
            export.write_text(raw)
            (root / "profiles").mkdir()
            (root / "profiles/a.yaml").write_text(raw)
            (root / "profiles.yaml").write_text(
                "current: a\nitems: [{uid: a, type: local, file: a.yaml}]"
            )
            (root / "clash-verge.yaml").write_text(raw)
            sock = root / "observe.sock"
            proc = subprocess.Popen(
                [
                    core,
                    "-d",
                    str(root),
                    "-f",
                    str(root / "clash-verge.yaml"),
                    "-ext-ctl-unix",
                    str(sock),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            stack.callback(proc.wait, 5)
            stack.callback(proc.terminate)
            for _ in range(80):
                if sock.is_socket():
                    break
                time.sleep(0.05)
            self.assertTrue(sock.is_socket())

            def cli(*args):
                r = subprocess.run(
                    [sys.executable, "-B", observe.__file__, *args],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                return json.loads(r.stdout)

            ready = cli("start", export, "--verge-dir", root, "--seconds", "12")
            self.assertEqual(ready["status"], "ready")
            try:
                tunnel = http.client.HTTPConnection("127.0.0.1", p, timeout=3)
                try:
                    tunnel.set_tunnel(
                        "chatgpt.com",
                        443,
                        headers={
                            "Proxy-Authorization": "Basic " + base64.b64encode(b"local:test").decode()
                        },
                    )
                    tunnel.connect()
                    tunnel.sock.sendall(b"ping")
                    self.assertEqual(tunnel.sock.recv(4), b"ping")
                    time.sleep(1.2)
                finally:
                    tunnel.close()
                time.sleep(0.35)
            finally:
                result = cli("finish", ready["session"])
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["services"]["openai"]["route_only"], 1)
            self.assertEqual(result["services"]["openai"]["apps"], {})
            self.assertEqual((root / "clash-verge.yaml").read_text(), raw)
            self.assertNotIn("local:test", json.dumps(result))
            self.assertFalse(observe.session(ready["session"]).exists())
            timed = cli("start", export, "--verge-dir", root, "--seconds", "1")
            time.sleep(1.6)
            complete = cli("finish", timed["session"])
            self.assertEqual(complete["status"], "complete")
            self.assertEqual(complete["services"]["openai"]["route_only"], 0)
            self.assertFalse(observe.session(timed["session"]).exists())


class Discovery(unittest.TestCase):
    def test_service_mode_resolves_only_current_user(self):
        from pathlib import Path
        from unittest.mock import patch
        import os

        def process(uid):
            folder = f"/Library/Application Support/clash-verge-service/users/{uid}/runtime"
            socket = f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"
            return f"123 /Library/Application Support/clash-verge-service/core/verge-mihomo -d {folder} -f {folder}/config.yaml -ext-ctl-unix {socket}"

        user = os.getuid()
        root = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
        with patch("subprocess.check_output", return_value=process(user + 1)):
            with self.assertRaises(observe.live.Stop):
                observe.controller_path(root)
        with patch("subprocess.check_output", return_value=process(user + 1) + "\n" + process(user)):
            self.assertEqual(
                observe.controller_path(root),
                Path(f"/var/run/clash-verge-service/users/{user}/verge-mihomo.sock"),
            )
