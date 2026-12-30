"""Probe only pre-bound, isolated loopback HTTP proxy listeners. Python 3.8+, curl."""
import argparse
import base64
from contextlib import contextmanager
import http.client
import ssl
import time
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
        require(https(t["url"]) and alias(t["name"]))
        if t["method"] == "TLS":
            require(t.keys() == {"name", "url", "method"} and
                    t["url"] == "https://" + urlsplit(t["url"]).hostname + "/")
            continue
        require(t["method"] in ("GET", "OPTIONS"))
        require(t["status"] in (200, 204, 401, 403, 405) and isinstance(t["marker"], str) and t["marker"])
    require(len({t["name"] for t in m["targets"]}) == len(m["targets"]))


@contextmanager
def https_tunnel(port, auth, host, target_port=443, timeout=10):
    """Connect only through this private listener, never environment proxy/direct."""
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout,
                                       context=ssl.create_default_context())
    try:
        cred = base64.b64encode(auth.encode()).decode()
        conn.set_tunnel(host, target_port, headers={"Proxy-Authorization": "Basic " + cred})
        conn.connect()
        yield conn
    finally:
        conn.close()


def fetch_https(port, auth, url, method, *, timeout=10):
    """Use the same TLS trust and proxy path for v4 health, service and IP checks."""
    dest = urlsplit(url)
    require(dest.scheme == "https" and dest.hostname and not dest.username and not dest.password)
    require(method in ("TLS", "GET"))
    start = time.monotonic()
    try:
        with https_tunnel(port, auth, dest.hostname, dest.port or 443, timeout) as conn:
            if method == "TLS":
                return None, round(1000 * (time.monotonic() - start)), b"", b""
            conn.request("GET", dest.path or "/", headers={"Connection": "close"})
            with conn.getresponse() as resp:
                elapsed = round(1000 * (time.monotonic() - start))
                body = resp.read(65537)
                if len(body) > 65536:
                    raise RuntimeError("response-too-large")
                return resp.status, elapsed, resp.headers.as_bytes(), body
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError(type(exc).__name__) from None


def fetch(port, auth, url, method, *, timeout=10):
    if method == "TLS":
        return fetch_https(port, auth, url, method, timeout=timeout)
    cmd = ["curl", "-q", "--globoff", "--silent", "--config", "-", "--proxy", "http://127.0.0.1:%d" % port,
           "--noproxy", "", "--request", method, "--max-time", str(timeout), "--max-filesize", "65536",
           "--suppress-connect-headers", "-i", "-w", "\n%{http_code} %{time_starttransfer}", url]
    r = subprocess.run(cmd, input=('proxy-user = "%s"\n' % auth).encode() if auth else b"", capture_output=True, timeout=timeout+2)
    if r.returncode:
        raise RuntimeError("curl-%d" % r.returncode)
    raw, metrics = r.stdout.rsplit(b"\n", 1)
    status, elapsed = metrics.split()
    headers, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise RuntimeError("invalid-response")
    return int(status), round(1000 * float(elapsed)), headers, body


def check_echo(m, p, request):
    try:
        status, _, _, body = request(p["port"], m["local_auth"], m["echo"], "GET")
        if status != 200:
            return "echo:unavailable"
        actual = ipaddress.ip_address(body.strip().decode())
        if actual != ipaddress.ip_address(p["expected"]):
            return "wrong-exit-or-echo"
    except (ValueError, UnicodeError):
        return "echo:invalid"
    except RuntimeError as exc:
        return "echo:" + str(exc)
    except subprocess.TimeoutExpired:
        return "echo:timeout"
    return None


def measure_round(m, p, request):
    error = check_echo(m, p, request)
    if error in ("echo:unavailable", "echo:invalid"):
        return "wrong-exit-or-echo", {}
    if error:
        return error, {}
    args = p["port"], m["local_auth"]
    targets = {}
    for target in m["targets"]:
        try:
            status, ms, headers, body = request(*args, target["url"], target["method"])
            if target["method"] == "TLS":
                if status is not None:
                    raise RuntimeError("tls-failed")
            elif status != target["status"] or target["marker"].lower().encode() not in (headers+b"\n"+body).lower():
                raise RuntimeError("unexpected-%s" % status)
            targets[target["name"]] = (ms, None)
        except RuntimeError as exc:
            targets[target["name"]] = (None, str(exc))
        except subprocess.TimeoutExpired:
            targets[target["name"]] = (None, "timeout")
    return None, targets


def summarize(samples, targets):
    matched = 0
    good = []
    failures = []
    services = {t["name"]: {"times": [], "failures": []} for t in targets}
    for echo_error, observations in samples:
        if echo_error:
            failures.append(echo_error)
            continue
        matched += 1
        errors = []
        for name, (ms, error) in observations.items():
            if error:
                services[name]["failures"].append(error)
                errors.append(name + ":" + error)
            else:
                services[name]["times"].append(ms)
        if errors:
            failures.append(",".join(errors))
        else:
            good.append([observations[name][0] for name in services])

    for row in services.values():
        times = row.pop("times")
        row.update(ok=len(times), tries=matched, skipped=len(samples)-matched,
                   median_ms=statistics.median(times) if times else None)
    return dict(ok=len(good), tries=len(samples), echo_ok=matched, failures=failures,
                services=services, target_ttfb_median_ms=[statistics.median(col) for col in zip(*good)])


def run(m, batch, rounds, request=fetch):
    validate(m)
    print("pair  pass/tries  target-TTFB-median(ms):", *(t["name"] for t in m["targets"]), " failures")
    for i, p in enumerate(m["pairs"] if batch else m["pairs"][:1]):
        samples = []
        for _ in range(rounds):
            sample = measure_round(m, p, request)
            samples.append(sample)
            if i == 0 and sample[0]:
                break
        result = summarize(samples, m["targets"])
        print(p["name"], "%d/%d" % (result["ok"], result["tries"]),
              *result["target_ttfb_median_ms"], ",".join(result["failures"]) or "-", flush=True)
        print(json.dumps(dict(pair=p["name"], **result)), flush=True)
        if i == 0 and result["failures"]:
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
