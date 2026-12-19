"""Run the public CLI end to end against loopback and a disposable Verge directory."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from http.server import ThreadingHTTPServer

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
        path = Path(tmp)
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

        def call(action, *extra):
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
                timeout=60,
                text=True,
                env=dict(os.environ, CURL_CA_BUNDLE=str(cert)),
            )
            assert r.returncode == 0, (action, r.stderr, r.stdout)
            assert "test-password" not in r.stdout + r.stderr
            print(action, "OK")
            return json.loads(r.stdout.splitlines()[-1])

        assert call("scan")["fronts"] == 3
        assert call("check")["pairs"] == 2
        result = call("bench", "--isolated-route-checked")
        assert result["daily"]["F3"]["passed"] == 3
        assert all(len(g["evidence"]) == 2 for g in result["results"].values()), result
        plan = call("plan")
        receipt = call("install", "--confirm", plan["preview_id"])
        assert "test-password" in slot.read_text() and slot.stat().st_mode & 0o077 == 0
        assert call("plan")["action"] == "unchanged"
        call("undo", "--confirm", receipt["undo"])
        assert slot.read_text() == "// original"


if __name__ == "__main__":
    run(sys.argv[1])
