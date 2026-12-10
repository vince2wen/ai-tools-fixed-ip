"""Time approved TCP ingress and SOCKS5 exit handshakes via isolated HTTP listeners."""
import argparse
import base64
import ipaddress
import json
import os
import re
import socket
import statistics
import time
from pathlib import Path


def port(value):
    if type(value) is not int or not 0 < value < 65536:
        raise ValueError("port")
    return value


def alias(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,48}", value):
        raise ValueError("alias")
    return value


def endpoint(record):
    return str(ipaddress.ip_address(record["address"])), port(record["port"])


def tcp(front):
    # The caller verifies the route to the resolved address before enabling this test.
    with socket.create_connection(endpoint(front), timeout=5):
        pass


def read_exact(stream, size):
    result = stream.read(size)
    if len(result) != size:
        raise ConnectionError("short response")
    return result


def via_front(front, exit_proxy, auth):
    host, number = endpoint(exit_proxy)
    authority = f"[{host}]:{number}" if ":" in host else f"{host}:{number}"
    credential = base64.b64encode(auth.encode("ascii")).decode("ascii")
    request = (f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
               f"Proxy-Authorization: Basic {credential}\r\n\r\n")
    with socket.create_connection(("127.0.0.1", port(front["listener"])), timeout=5) as sock:
        sock.sendall(request.encode("ascii"))
        with sock.makefile("rb") as stream:
            fields = stream.readline(2048).split()
            if len(fields) < 2 or fields[1] != b"200":
                raise ConnectionError("front CONNECT rejected")
            remaining = 8192
            while remaining > 0:
                line = stream.readline(remaining)
                if line == b"\r\n":
                    break
                if not line:
                    raise ConnectionError("incomplete CONNECT")
                remaining -= len(line)
            else:
                raise ConnectionError("invalid CONNECT")
            # Wait for the remote proxy itself. Some local listeners acknowledge CONNECT early.
            sock.sendall(b"\x05\x02\x00\x02")
            if read_exact(stream, 2) not in (b"\x05\x00", b"\x05\x02"):
                raise ConnectionError("SOCKS5 negotiation rejected")


def sample(fn, rounds, *args):
    times = []
    failures = []
    for _ in range(rounds):
        start = time.monotonic()
        try:
            fn(*args)
        except OSError as exc:
            failures.append(type(exc).__name__)
        else:
            times.append((time.monotonic() - start) * 1000)
    return {"ok": len(times), "tries": rounds,
            "median_ms": round(statistics.median(times), 1) if times else None,
            "errors": failures}


def run(plan, rounds, on_start=None):
    auth = plan["local_auth"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z0-9_-]+", auth):
        raise ValueError("auth")
    fronts = plan["fronts"]
    exits = plan["exits"]
    pairs = plan["pairs"]
    if not pairs or not 1 <= rounds <= 10:
        raise ValueError("pairs or rounds")
    listeners = set()
    for key, front in fronts.items():
        alias(key)
        listener = port(front["listener"])
        if listener in listeners:
            raise ValueError("duplicate listener")
        listeners.add(listener)
        if "address" in front:
            endpoint(front)
    for key, entry in exits.items():
        alias(key)
        port(entry["port"])
        if entry.get("address") is not None:
            endpoint(entry)
    for f, e in pairs:
        if f not in fronts or e not in exits:
            raise ValueError("unknown pair")

    ingress = {}
    for index, (f, e) in enumerate(pairs, 1):
        if on_start is not None:
            on_start(index, f, e)
        front = fronts[f]
        if f not in ingress:
            ingress[f] = sample(tcp, rounds, front) if "address" in front else None
        exit_proxy = exits[e]
        negotiation = None
        if exit_proxy.get("type") == "socks5" and exit_proxy.get("address") is not None:
            negotiation = sample(via_front, rounds, front, exit_proxy, auth)
        yield {"front": f, "exit": e, "machine_to_front_tcp": ingress[f],
               "via_front_to_exit_socks5": negotiation}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    args = parser.parse_args()
    try:
        if os.name == "posix" and args.manifest.stat().st_mode & 0o077:
            raise ValueError("manifest permissions")
        for row in run(json.loads(args.manifest.read_text()), args.rounds):
            print(json.dumps(row), flush=True)
    except (OSError, ValueError, KeyError, TypeError):
        parser.exit(2, "Invalid private manifest or local I/O error.\n")
