"""Run the public CLI end to end against loopback and a disposable Verge directory."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import ssl
import socket
import time
import hashlib
import secrets
import subprocess
import sys
import tempfile
from http.server import ThreadingHTTPServer

import live
import migration
from unittest.mock import patch
from test_bench_mihomo import Echo, Socks, Server, serve


class Service(Echo):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(204)
            self.end_headers()
        else:
            super().do_GET()


def run(core):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        path = Path(tmp).resolve()
        cert = path / "cert.pem"
        key = path / "key.pem"
        conf = path / "openssl.cnf"
        conf.write_text(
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
                str(conf),
                "-out",
                str(cert),
                "-keyout",
                str(key),
            ],
            check=True,
            capture_output=True,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        https = ThreadingHTTPServer(("127.0.0.1", 0), Service)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        port = serve(stack, https)
        url = "https://127.0.0.1:%d" % port

        def socks(dest, auth=False):
            srv = Server(("127.0.0.1", 0), Socks)
            srv.destination = dest
            srv.authenticated = auth
            return serve(stack, srv)

        out = socks(port, True)
        ns = [
            dict(name="test%d" % i, type="socks5", server="127.0.0.1", port=socks(d))
            for i, d in enumerate([out, out, port])
        ]
        base = {"proxies": ns, "rules": ["MATCH,DIRECT"]}
        folder = path / "private"
        folder.mkdir(mode=0o700)
        (folder / "nodes.yaml").write_text(json.dumps(base))
        (folder / "static.csv").write_text(
            "server,port,username,password,expected,protocol,region_label\n"
            f"127.0.0.1,{out},u,test-password,192.0.2.4,socks5,SG\n"
        )
        names = ["openai", "claude"]
        cfg = dict(
            groups={n: {"services": [n]} for n in names},
            regions=["SG"],
            approved={"SG": names},
            fronts=["F1", "F2"],
            daily=["F3"],
            front_regions={"F1": "SG", "F2": "SG"},
            echo=url + "/echo",
            health_url=url + "/health",
            targets=[
                dict(
                    name=n,
                    url=url + "/model",
                    marker="authentication_required",
                    status=401,
                    method="GET",
                )
                for n in names
            ],
        )
        (folder / "settings.json").write_text(json.dumps(cfg))
        root = path / "verge"
        (root / "profiles").mkdir(parents=True)
        (root / "profiles.yaml").write_text(
            json.dumps(
                {
                    "current": "base",
                    "items": [
                        dict(uid="base", type="local", option=dict(script="slot"), file="demo.yaml"),
                        dict(uid="slot", type="script", file="slot.js"),
                    ],
                }
            )
        )
        (root / "profiles/demo.yaml").write_text(json.dumps(base))
        slot = root / "profiles/slot.js"
        slot.write_text("// original")

        def call(action, *extra, rejected=False):
            args = [
                sys.executable,
                "-B",
                str(Path(__file__).with_name("live.py")),
                action,
                str(folder),
                "--core",
                core,
                "--verge-dir",
                str(root),
                *extra,
            ]
            r = subprocess.run(
                args,
                capture_output=True,
                timeout=115,
                text=True,
                env=dict(os.environ, CURL_CA_BUNDLE=str(cert)),
            )
            if rejected:
                assert r.returncode == 2 and "--accept-subscription-tls" in r.stderr
                return
            assert r.returncode == 0, (action, r.stderr, r.stdout)
            assert "test-password" not in r.stdout + r.stderr
            print(action, "OK")
            return json.loads(r.stdout.splitlines()[-1])

        assert call("scan")["fronts"] == 3
        assert call("check")["pairs"] == 2
        assert call("preflight")["proxy_trial"] == "keep"
        result = call("bench", "--isolated-route-checked")
        assert result["daily"]["F3"]["passed"] == 3
        assert all(len(g["evidence"]) == 2 for g in result["results"].values()), result
        plan = call("plan")
        receipt = live.install(folder, root, plan["preview_id"], core)
        assert "test-password" in slot.read_text() and slot.stat().st_mode & 0o077 == 0
        assert call("plan")["action"] == "unchanged"
        live.undo(folder, root, receipt["undo"])
        assert slot.read_text() == "// original"

        # Use a second, isolated Mihomo as a self-signed AnyTLS upstream.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            local = sock.getsockname()[1]
        password = secrets.token_hex(20)
        inbound = dict(
            name="test",
            type="anytls",
            listen="127.0.0.1",
            port=local,
            users={"demo": password},
            certificate=str(cert),
            **{"private-key": str(key)},
        )
        server = path / "test-inbound.json"
        server.write_text(
            json.dumps(
                dict(
                    listeners=[inbound], rules=["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,REJECT"]
                )
            )
        )
        proc = stack.enter_context(
            subprocess.Popen(
                [core, "-d", str(path), "-f", str(server)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        stack.callback(proc.terminate)
        for _ in range(60):
            assert proc.poll() is None, "test AnyTLS core stopped"
            try:
                with socket.create_connection(("127.0.0.1", local), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("missing test AnyTLS listener")
        node = dict(
            name="test",
            type="anytls",
            server="127.0.0.1",
            port=local,
            password=password,
            sni="localhost",
            **{"skip-cert-verify": True},
        )

        def save_case():
            (folder / "nodes.yaml").write_text(json.dumps({"proxies": [node]}))
            (folder / "settings.json").write_text(json.dumps(cfg))

        cfg.update(fronts=["F1"], daily=["F1"], front_regions={"F1": "SG"})
        save_case()
        flags = ["--isolated-route-checked"]
        strict = call("bench", *flags)
        assert all(g["blocked"] for g in strict["results"].values())
        assert not strict["daily"]["F1"]["passed"]
        cfg["subscription_tls"] = "original"
        save_case()
        token = call("check")["tls_review_id"]
        call("bench", *flags, rejected=True)
        call("bench", *flags, "--accept-subscription-tls", "wrong", rejected=True)
        result = call("bench", *flags, "--review-id", token)
        assert all(g["selected"] for g in result["results"].values()), result
        assert result["daily"]["F1"]["passed"] == 3
        plan = call("plan")
        assert plan["subscription_tls"] == ["F1"]
        receipt = live.install(folder, root, plan["preview_id"], core)
        assert '"skip-cert-verify":true' in slot.read_text()
        live.undo(folder, root, receipt["undo"])
        assert slot.read_text() == "// original"
        active = live.prepare(folder, root)["merged"]
        proxies = migration.indexed(active["proxies"])
        observed = {name: ("F1", group["selected"]) for name, group in result["results"].items()}
        with patch.dict(os.environ, CURL_CA_BUNDLE=str(cert)):
            assert migration.check_exits(folder, cfg, proxies, observed, core) == {
                "openai": "matched",
                "claude": "matched",
            }
            print("Same-chain isolated IP verification OK")
        del cfg["subscription_tls"]
        node["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        save_case()
        pinned = call("bench", *flags)
        assert all(g["selected"] for g in pinned["results"].values()), pinned
        assert call("plan")["subscription_tls"] == []
        node["fingerprint"] = "00" * 32
        save_case()
        wrong = call("bench", *flags)
        assert all(g["blocked"] for g in wrong["results"].values()), wrong
        print("AnyTLS strict, reviewed subscription, valid and invalid pins OK")


if __name__ == "__main__":
    run(sys.argv[1])
