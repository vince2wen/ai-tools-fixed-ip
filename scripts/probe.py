"""Probe only pre-bound, isolated loopback HTTP proxy listeners. Python 3.8+, curl."""
import argparse
import ipaddress
import json
import os
import re
import statistics
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


def require(ok):
    if not ok:
        raise ValueError("invalid manifest")


def validate(m):
    def https(s):
        u = urlsplit(s)
        return u.scheme == "https" and u.hostname and not (u.username or u.password or u.query or u.fragment)
    def alias(s):
        return isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}", s)
    require(https(m["echo"]) and re.fullmatch(r"[a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+", m["local_auth"]))
    require(m["pairs"] and m["targets"])
    ports, names = set(), set()
    for p in m["pairs"]:
        require(alias(p["name"]) and p["name"] not in names)
        require(type(p["port"]) is int and 0 < p["port"] < 65536 and p["port"] not in ports)
        ipaddress.ip_address(p["expected"])
        ports.add(p["port"])
        names.add(p["name"])
    for t in m["targets"]:
        require(https(t["url"]) and alias(t["name"]) and t["method"] in ("GET", "OPTIONS"))
        require(t["status"] in (200, 204, 401, 403, 405) and isinstance(t["marker"], str) and t["marker"])
    require(len({t["name"] for t in m["targets"]}) == len(m["targets"]))


def fetch(port, auth, url, method):
    cmd = ["curl", "-q", "--globoff", "--silent", "--config", "-", "--proxy", "http://127.0.0.1:%d" % port,
           "--noproxy", "", "--request", method, "--max-time", "10", "--max-filesize", "65536",
           "--suppress-connect-headers", "-i", "-w", "\n%{http_code} %{time_starttransfer}", url]
    r = subprocess.run(cmd, input=('proxy-user = "%s"\n' % auth).encode(), capture_output=True, timeout=12)
    if r.returncode:
        raise RuntimeError("curl-%d" % r.returncode)
    raw, metrics = r.stdout.rsplit(b"\n", 1)
    status, elapsed = metrics.split()
    headers, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise RuntimeError("invalid-response")
    return int(status), round(1000 * float(elapsed)), headers, body


def measure(m, p, request):
    status, _, _, body = request(p["port"], m["local_auth"], m["echo"], "GET")
    try:
        ok = status == 200 and ipaddress.ip_address(body.strip().decode()) == ipaddress.ip_address(p["expected"])
    except (ValueError, UnicodeError):
        ok = False
    if not ok:
        raise RuntimeError("wrong-exit-or-echo")
    times = []
    for t in m["targets"]:
        status, ms, headers, body = request(p["port"], m["local_auth"], t["url"], t["method"])
        if status != t["status"] or t["marker"].lower().encode() not in (headers+b"\n"+body).lower():
            raise RuntimeError("%s:unexpected-%s" % (t["name"], status))
        times.append(ms)
    return times


def run(m, batch, rounds, request=fetch):
    validate(m)
    print("pair  pass/tries  target-TTFB-median(ms):", *(t["name"] for t in m["targets"]), " failures")
    for i, p in enumerate(m["pairs"] if batch else m["pairs"][:1]):
        good, errors = [], []
        for _ in range(rounds):
            try:
                good.append(measure(m, p, request))
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                errors.append(str(e) if isinstance(e, RuntimeError) else "timeout")
                if i == 0 and not good:
                    break
        print(p["name"], "%d/%d" % (len(good), len(good)+len(errors)),
              *(statistics.median(col) for col in zip(*good)), ",".join(errors) or "-", flush=True)
        if i == 0 and errors:
            print("pilot not stable; batch stopped")
            return 1
    return 0


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("manifest", type=Path)
    a.add_argument("--batch", action="store_true")
    a.add_argument("--rounds", type=int, choices=range(1, 11), default=1)
    args = a.parse_args()
    try:
        if os.name == "posix":
            require(not (args.manifest.stat().st_mode & 0o077))
        result = run(json.loads(args.manifest.read_text()), args.batch, args.rounds)
    except (OSError, ValueError, KeyError, TypeError):
        a.exit(2, "Invalid private manifest, unavailable curl, or local I/O error.\n")
    raise SystemExit(result)
