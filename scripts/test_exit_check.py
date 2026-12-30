"""Post-import IP checks use synthetic credentials and loopback services only."""

from contextlib import ExitStack
from copy import deepcopy
from http.server import ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml
import exit_check
import live
import observe
import standalone
import standalone_probe
from test_bench_mihomo import Echo, Server, Socks, serve
from test_standalone import successful


def fixture():
    selected = "日本 02"
    leaf = selected + " / F2"
    front = "日本 中转 F2"
    profile = {
        "x-fixed-ip-sha256": {selected: live.digest(b"192.0.2.4")},
        "proxies": [
            {"name": leaf, "server": "gateway.invalid", "type": "socks5", "dialer-proxy": front},
            {"name": front, "type": "ss", "password": "front-secret"},
            {"name": "unused", "server": "unused.invalid"},
        ],
    }
    menus = {selected: {"all": [selected + " / F1", leaf], "now": leaf}}
    choices = {"Claude 出口": selected, "OpenAI 出口": selected, "日常上网": "自动优选"}
    return dict(profile=profile, choices=choices, menus=menus)


class Recheck(unittest.TestCase):
    def test_only_replays_selected_leaf_once_and_distinguishes_evidence(self):
        state = fixture()
        before = deepcopy(state)
        leaf = "日本 02 / F2"
        observed = {"OpenAI 出口": {leaf}, "Claude 出口": {"日本 02 / F1"}}
        with patch.object(
            exit_check, "check_paths", return_value={leaf: ipaddress.ip_address("192.0.2.4")}
        ) as run:
            result = exit_check.recheck(state, observed, None)
        run.assert_called_once()
        self.assertEqual(list(run.call_args.args[2]), [leaf])
        self.assertEqual(state, before)
        self.assertEqual(set(result), {"Claude 出口", "OpenAI 出口"})
        self.assertEqual(
            result["OpenAI 出口"],
            dict(selected="日本 02", observed_path="same", status="matched", masked_ip="x.x.x.4"),
        )
        self.assertEqual(result["Claude 出口"]["observed_path"], "different")
        for secret in ("192.0.2.", "gateway.invalid", "front-secret", "F2"):
            self.assertNotIn(secret, json.dumps(result))
        state["menus"]["日本 02"]["now"] = "日本 02 / F1"
        exit_check.invalidate_switched_paths(result, before, state)
        self.assertEqual(result["OpenAI 出口"]["status"], "changed")
        self.assertNotIn("masked_ip", result["OpenAI 出口"])

    def test_failed_timeout_and_unverified_are_not_success(self):
        state = fixture()
        for value, expected in [
            (ipaddress.ip_address("198.51.100.8"), "mismatch"),
            (ipaddress.ip_address("2001:db8::f"), "mismatch"),
            (None, "unavailable"),
        ]:
            with patch.object(exit_check, "check_paths", return_value={"日本 02 / F2": value}):
                result = exit_check.recheck(state, {}, None)["OpenAI 出口"]
            self.assertEqual(result["status"], expected)
            self.assertEqual(result["observed_path"], "unseen")
            self.assertNotIn(str(value), json.dumps(result))
        with patch.object(exit_check, "check_paths", side_effect=live.Stop("private")):
            result = exit_check.recheck(state, {}, None)
            self.assertEqual(result["OpenAI 出口"]["status"], "unavailable")
            self.assertNotIn("private", json.dumps(result))

    def test_passive_legacy_and_invalid_paths_never_probe(self):
        state = fixture()
        with patch.object(exit_check, "check_paths") as run:
            self.assertEqual(
                exit_check.recheck(state, {}, None, True)["OpenAI 出口"]["status"], "skipped"
            )
            state["profile"]["proxies"].pop(1)
            self.assertEqual(
                exit_check.recheck(state, {}, None)["OpenAI 出口"]["status"], "unavailable"
            )
            del state["profile"]["x-fixed-ip-sha256"]
            self.assertEqual(
                exit_check.recheck(state, {}, None)["OpenAI 出口"]["status"], "no_reference"
            )
            run.assert_not_called()

    def test_only_retry_an_unavailable_echo_not_a_valid_mismatch(self):
        reply = (200, 5, b"", b"192.0.2.9\n")
        with patch.object(exit_check.probe, "fetch_https", side_effect=[reply]) as fetch:
            self.assertEqual(str(exit_check.read_ip(5555, "private")), "192.0.2.9")
            fetch.assert_called_once()
        with patch.object(exit_check.probe, "fetch_https", side_effect=[RuntimeError(), reply]) as fetch:
            self.assertEqual(str(exit_check.read_ip(5555, "private")), "192.0.2.9")
            self.assertEqual(
                [call.args[2] for call in fetch.call_args_list], list(exit_check.ECHO_URLS)
            )
        with patch.object(exit_check.probe, "fetch_https", return_value=(200, 0, b"", b"<html>")):
            self.assertIsNone(exit_check.read_ip(5555, "private"))

    @unittest.skipUnless(os.getenv("TEST_CORE"), "requires TEST_CORE")
    def test_worker_rechecks_two_hops_without_using_or_changing_the_active_listener(self):
        core = Path(os.environ["TEST_CORE"])
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            folder = Path(tmp)
            cert, key = folder / "cert.pem", folder / "key.pem"
            config = folder / "openssl.cnf"
            config.write_text(
                "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                "[dn]\nCN=localhost\n[ext]\nbasicConstraints=critical,CA:TRUE\n"
                "subjectAltName=IP:127.0.0.1\n"
            )
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-config",
                    config,
                    "-out",
                    cert,
                    "-keyout",
                    key,
                ],
                check=True,
                capture_output=True,
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            class TestEcho(Echo):
                def handle(self):
                    try:
                        super().handle()
                    except (ConnectionResetError, BrokenPipeError):
                        # A successful TLS-only probe closes before any HTTP bytes.
                        if getattr(self, "raw_requestline", None):
                            raise

            server = ThreadingHTTPServer(("127.0.0.1", 0), TestEcho)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            echo = serve(stack, server)

            def socks(destination, authenticated=False):
                listener = Server(("127.0.0.1", 0), Socks)
                listener.destination = destination
                listener.authenticated = authenticated
                listener.reject_health_port = 1
                return serve(stack, listener)

            gateway = socks(echo, True)
            front = socks(gateway)
            (folder / "nodes.yaml").write_text(
                json.dumps(
                    {"proxies": [dict(name="日本 1", type="socks5", server="127.0.0.1", port=front)]}
                )
            )
            (folder / "static.csv").write_text(
                "server,port,username,password,expected,protocol,region_label\n"
                f"127.0.0.1,{gateway},u,test-password,192.0.2.4,socks5,JP\n"
            )
            # Synthetic speed results only. Observe and recheck with two real Mihomo cores.
            from services import Catalog
            profile = standalone.generate(
                folder, "en0", measure=successful, use=["openai=JP", "cursor=JP", "extra=JP"],
                catalog=Catalog({"extra": {"primary": ["ai.example.org"]}}),
            )
            source = yaml.safe_load(profile.yaml)
            self.assertNotIn(b"192.0.2.4", profile.yaml)
            source["dns"] = {"enable": False}
            source["rules"] = [r for r in source["rules"] if not r.startswith(("GEOIP,", "GEOSITE,"))]
            for g in source["proxy-groups"]:
                if "url" in g:
                    g["url"] = "http://127.0.0.1:1/health"

            def build(reserve):
                source["mixed-port"] = reserve()
                source["authentication"] = ["test:private"]
                return source, None

            with patch.object(standalone_probe.platform, "core_env",
                              wraps=standalone_probe.platform.core_env) as env:
                if os.name == "nt":
                    import windows_support as transport
                else:
                    transport = live
                with patch.object(transport, "controller", wraps=transport.controller) as controller:
                    _, api, _ = stack.enter_context(standalone_probe.isolated(core, build))
                    root = env.call_args.args[0]
                    sock = controller.call_args.args[0 if os.name == "nt" else 1]
            stack.enter_context(patch.object(observe, "controller_path", return_value=sock))
            stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(cert)))
            stack.enter_context(
                patch.object(exit_check, "ECHO_URLS", (f"https://127.0.0.1:{echo}/echo",))
            )
            # Exercise the same measurement routine used before delivery.
            # Connect only to the ephemeral local HTTPS endpoint through both
            # hops. A wrong IP must stop probing before any service is tested.
            cat = standalone.inventory(folder)
            pair = ["F1", next(iter(cat["exits"]))]
            url = f"https://127.0.0.1:{echo}"
            batch = dict(cat, pairs=[pair], echo=url + "/echo", targets=[
                dict(name="model", url=url + "/models", method="GET",
                     status=401, marker="authentication_required")])
            listeners = standalone_probe.listeners(batch, {"enable": False}, set())
            with standalone_probe.isolated(core, listeners) as ((_, full), _, _):
                # TLS-only custom targets use 443 in production. The local
                # test server must be free to choose an unprivileged port.
                full["targets"].append(dict(name="extra", url=url + "/", method="TLS"))
                shots = standalone_probe.sample_chain(full, full["pairs"][0])
                self.assertEqual(len(shots), 3)
                for error, checks in shots:
                    self.assertIsNone(error)
                    self.assertEqual(set(checks), {"model", "extra"})
                    for ms, failure in checks.values():
                        self.assertIsNone(failure)
                        self.assertGreaterEqual(ms, 0)
                wrong = dict(full["pairs"][0], expected="192.0.2.8")
                self.assertEqual(standalone_probe.sample_chain(full, wrong), [("wrong-exit-or-echo", {})])
            (root / "profiles").mkdir()
            (root / "profiles.yaml").write_text(
                "current: a\nitems: [{uid: a, type: local, file: a.yaml}]"
            )
            raw = (root / "clash-verge.yaml").read_bytes()
            export = folder / "export.yaml"
            export.write_bytes(raw)
            (root / "profiles/a.yaml").write_bytes(raw)
            (folder / "stop").touch()
            # Production reports intentionally hide transport failures. In this
            # local-only fixture keep the exception code to identify regressions.
            errors = []

            def trace(fn):
                def call(*args, **kwargs):
                    try:
                        return fn(*args, **kwargs)
                    except Exception as exc:
                        errors.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
                        raise
                return call

            stack.enter_context(patch.object(exit_check, "check_paths", trace(exit_check.check_paths)))
            stack.enter_context(patch.object(exit_check.probe, "fetch_https", trace(exit_check.probe.fetch_https)))
            observe.worker(folder, export, root, 1, core)
            self.assertFalse(errors, errors)
            result = live.load(folder / "result")
            self.assertEqual(result["status"], "complete", result)
            self.assertEqual(
                result["exits"]["OpenAI 出口"],
                dict(selected="日本 01", status="matched", masked_ip="x.x.x.4", observed_path="unseen"),
            )
            self.assertFalse(result["services"]["openai"]["apps"])
            self.assertEqual(result["exits"]["extra 出口"]["status"], "matched")
            self.assertEqual(result["exits"]["Cursor 出口"]["status"], "matched")
            self.assertEqual(api("/proxies")["proxies"]["OpenAI 出口"]["now"], "日本 01")
            self.assertEqual((root / "clash-verge.yaml").read_bytes(), raw)
            for secret in ("192.0.2.", "127.0.0.", "test-password", "test:private"):
                self.assertNotIn(secret, json.dumps(result))
