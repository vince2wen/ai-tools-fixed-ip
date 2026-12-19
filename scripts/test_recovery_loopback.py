"""Run isolated Mihomo over a temporary Unix socket. No user profiles or system writes."""

import os, json, socket, sys, time, tempfile, subprocess, ssl
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from test_live_loopback import Service, serve
import test_live, live, protection as p

SYSTEM = {"local_ports": {}, "external": [], "pac": False}


def simulate(folder, root, sock, core, token, window):
    with patch.object(p, "capture", return_value={"system": SYSTEM}), patch.object(
        p.handover, "system", return_value=SYSTEM
    ):
        plan = live.prepare(folder, root)
        p.worker(folder, root, sock, "Wi-Fi", plan["id"], core, token, window=window)


def test(core):
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp")))
        sock = tmp / "core.sock"
        t = test_live.Workflow()
        t.setUp()
        stack.callback(t.doCleanups)
        root, slot = t.profile()
        original = slot.read_bytes()
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        conf = tmp / "openssl.cnf"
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
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        https = ThreadingHTTPServer(("127.0.0.1", 0), Service)
        https.socket = context.wrap_socket(https.socket, server_side=True)
        url = "https://127.0.0.1:%d" % serve(stack, https)
        stack.enter_context(patch.dict(os.environ, CURL_CA_BUNDLE=str(cert)))
        # No outbound Internet path. Even automatic health checks go to a loopback server.
        t.base["rules"] = ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"]
        t.base["proxies"][0].update(server="127.0.0.1", port=1)
        t.write("nodes.yaml", t.base)
        (slot.parent / "active.yaml").write_bytes(live.encode(t.base))
        t.settings.update(health_url=url + "/health", echo=url + "/echo")
        for target in t.settings["targets"]:
            target.update(url=url + "/model", status=401, marker="authentication_required")
        t.write("settings.json", t.settings)
        t.write("observations.json", [t.measured()[1]])
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        cfg = dict(
            t.base,
            **{
                "mode": "rule",
                "mixed-port": port,
                "allow-lan": False,
                "tun": {"enable": False},
                "dns": {"enable": False},
            }
        )
        profile = root / "clash-verge.yaml"
        profile.write_bytes(live.encode(cfg))
        proc = stack.enter_context(
            subprocess.Popen(
                [core, "-d", str(root), "-f", str(profile), "-ext-ctl-unix", str(sock)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        stack.callback(proc.terminate)
        for _ in range(80):
            if sock.is_socket():
                break
            time.sleep(0.1)
        api = live.controller(root, sock)
        original_signature = p.signature(api)

        def run(token, action):
            # The child outlives its launcher. It must revert even if no agent responds.
            code = """import sys,subprocess
subprocess.Popen(sys.argv[1:],start_new_session=True,stdin=subprocess.DEVNULL)"""
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    code,
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "child",
                    str(t.p),
                    str(root),
                    str(sock),
                    core,
                    token,
                    "2" if action == "timeout" else "12",
                ],
                check=True,
            )
            tried = False
            for _ in range(450):
                info = p.state(t.p)
                if info.get("token") == token:
                    if info["status"] == "trial" and not tried:
                        tried = True
                        assert "FixedIP/openai" in api("/proxies")["proxies"]
                        if action != "timeout":
                            subprocess.run(
                                [sys.executable, "-B", p.__file__, action, t.p, "--confirm", token],
                                check=True,
                            )
                    if info["status"] in p.FINAL or info["status"] == "manual-recovery":
                        break
                time.sleep(0.1)
            print(action, info.get("status"), info.get("error"), info.get("recovery_error"))
            assert tried and info["status"] == ("committed" if action == "finish" else "restored")

        run("1" * 20, "timeout")
        assert slot.read_bytes() == original and p.signature(api) == original_signature
        run("2" * 20, "finish")
        assert slot.read_bytes() != original
        launcher = t.p / p.LAUNCHER
        subprocess.run([str(launcher)], input=b"NO\n", check=True)
        assert slot.read_bytes() != original
        with patch.object(p.handover, "system", return_value=SYSTEM), patch(
            "builtins.input", return_value="YES"
        ):
            p.emergency(t.p, "2" * 20)
        assert slot.read_bytes() == original and p.signature(api) == original_signature
        assert p.state(t.p)["status"] == "restored"
        print("Real core reload, loss of launcher, timeout, commit and rescue passed")


if __name__ == "__main__":
    if sys.argv[1] == "child":
        simulate(*map(Path, sys.argv[2:5]), sys.argv[5], sys.argv[6], float(sys.argv[7]))
    else:
        test(sys.argv[1])
