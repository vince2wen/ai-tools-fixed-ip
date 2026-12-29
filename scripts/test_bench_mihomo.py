"""Loopback integration test. Pass a local Mihomo binary. Requires curl, lsof and openssl."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading


class Socks(socketserver.StreamRequestHandler):
    rbufsize = 0

    def take(self, size):
        result = bytearray()
        while len(result) < size:
            chunk = self.rfile.read(size - len(result))
            if not chunk:
                raise EOFError()
            result.extend(chunk)
        return bytes(result)

    def handle(self):
        try:
            version, methods = self.take(2)
            assert version == 5
            offers = self.take(methods)
            if getattr(self.server, "authenticated", False):
                assert 2 in offers
                self.wfile.write(b"\x05\x02")
                assert self.take(1) == b"\x01"
                assert self.take(self.take(1)[0]) == b"u"
                assert self.take(self.take(1)[0]) == b"test-password"
                self.wfile.write(b"\x01\x00")
            else:
                assert 0 in offers
                self.wfile.write(b"\x05\x00")
            assert self.take(4) == b"\x05\x01\x00\x01"
            address = socket.inet_ntoa(self.take(4))
            port = struct.unpack("!H", self.take(2))[0]
            if address == "127.0.0.1" and port == getattr(self.server, "reject_health_port", None):
                self.wfile.write(b"\x05\x05\x00\x01" + bytes(6))
                return
            assert address == "127.0.0.1" and port == self.server.destination
            with socket.create_connection((address, port), 5) as dest:
                self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
                peers = {dest: self.request, self.request: dest}
                while True:
                    ready, _, _ = select.select(list(peers), [], [], 5)
                    if not ready:
                        return
                    for source in ready:
                        chunk = source.recv(16384)
                        if not chunk:
                            return
                        peers[source].sendall(chunk)
        except (EOFError, ConnectionError):
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        echo = self.path == "/echo"
        self.send_response(200 if echo else 401)
        self.end_headers()
        self.wfile.write(b"192.0.2.4" if echo else b"authentication_required")

    def log_message(self, *_):
        pass


def serve(stack, server):
    stack.enter_context(server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_port if hasattr(server, "server_port") else server.server_address[1]


def test(core):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        path = Path(tmp)
        cert, key = path / "ca.pem", path / "key.pem"
        conf = path / "openssl.cnf"
        conf.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                        "[dn]\nCN=localhost\n[ext]\nbasicConstraints=critical,CA:TRUE\n"
                        "subjectAltName=IP:127.0.0.1\n")
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-config", str(conf), "-out", str(cert), "-keyout", str(key)],
                       check=True, capture_output=True)
        https = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        https.socket = context.wrap_socket(https.socket, server_side=True)
        http_port = serve(stack, https)
        exit_server = Server(("127.0.0.1", 0), Socks)
        exit_server.destination = http_port
        exit_port = serve(stack, exit_server)
        front_server = Server(("127.0.0.1", 0), Socks)
        front_server.destination = exit_port
        front_port = serve(stack, front_server)

        def proxy(port):
            return dict(type="socks5", server="127.0.0.1", port=port)

        url = "https://127.0.0.1:%d" % http_port
        plan = {"fronts": {"F": {"proxy": proxy(front_port), "tcp_endpoint": {
                    "address": "127.0.0.1", "port": front_port}}},
                "exits": {"A": {"proxy": proxy(exit_port), "region": "JP", "expected": "192.0.2.3"},
                          "B": {"proxy": proxy(exit_port), "region": "SG", "expected": "192.0.2.4"}},
                "pairs": [["F", "A"], ["F", "B"]], "echo": url + "/echo", "targets": [
                    dict(name="model", url=url+"/model", status=401, marker="authentication_required", method="GET")]}
        manifest = path / "plan.json"
        manifest.write_text(json.dumps(plan))
        manifest.chmod(0o600)
        args = [sys.executable, "-B", str(Path(__file__).with_name("bench_mihomo.py")),
                str(manifest), "--core", core, "--rounds", "2"]
        result = subprocess.run(args, check=False, capture_output=True, timeout=45, text=True,
                                env=dict(os.environ, CURL_CA_BUNDLE=str(cert)))
        assert result.returncode == 0, result.stderr
        events = result.stderr.splitlines()
        assert "分段 1/2 · JP · F → A" in events
        assert "整链已完成 1/2 · F → A · 通过 0/1 轮" in events
        assert "整链 2/2 · SG · F → B · 第 2/2 轮" in events
        assert events[-1] == "整链已完成 2/2 · F → B · 通过 2/2 轮"
        legs_a, legs_b, bad, good = [json.loads(row) for row in result.stdout.splitlines()]
        for row in (legs_a, legs_b):
            for stage in ("machine_to_front_tcp", "via_front_to_exit_socks5"):
                assert row[stage]["ok"] == 2 and row[stage]["median_ms"] >= 0, row
        assert bad["ok"] == 0 and bad["failures"] == ["wrong-exit-or-echo"], bad
        assert good["ok"] == 2 and good["tries"] == 2, good
        print("Loopback checks passed: both legs, two-stage forwarding, wrong-exit rejection, independent region.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    test(parser.parse_args().core)
