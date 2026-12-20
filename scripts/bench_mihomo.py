"""Benchmark an explicitly selected plan with a disposable Mihomo core (macOS/Linux with lsof)."""

import argparse
import json
import os
import secrets
import shutil
import statistics
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import probe
import probe_legs


def build(plan, reserve, *, allowed_tls=()):
    # Low-level JSON plans cannot grant themselves permission.
    def upstream_copy(alias):
        front = plan["fronts"][alias]
        node = dict(front["proxy"], name="front-" + alias)
        if node.get("dialer-proxy"):
            raise ValueError("dependent front")
        if node.get("skip-cert-verify") and not (
            alias in allowed_tls
            and front.get("strict_copy") is True
            and node["skip-cert-verify"] is True
            and not node.get("fingerprint")
        ):
            raise ValueError("unapproved front TLS setting")
        return node

    auth = {"username": secrets.token_hex(12), "password": secrets.token_hex(20)}
    local_auth = auth["username"] + ":" + auth["password"]
    legs = {"local_auth": local_auth, "fronts": {}, "exits": {}, "pairs": plan["pairs"]}
    full = {"local_auth": local_auth, "echo": plan["echo"], "targets": plan["targets"], "pairs": []}
    dns = dict(plan.get("dns", {"enable": False}))
    dns.pop("listen", None)
    cfg = {
        "mode": "rule",
        "allow-lan": False,
        "tun": {"enable": False},
        "dns": dns,
        "hosts": plan.get("hosts", {}),
        "proxies": [],
        "listeners": [],
        "rules": ["MATCH,REJECT"],
    }
    if plan.get("interface-name"):
        cfg["interface-name"] = plan["interface-name"]

    def listener(name):
        port = reserve()
        cfg["listeners"].append(
            {
                "name": "in-" + name,
                "type": "http",
                "listen": "127.0.0.1",
                "port": port,
                "users": [auth],
                "proxy": name,
            }
        )
        return port

    seen = set()
    for front_id in plan.get("daily", []):
        probe_legs.alias(front_id)
        node = upstream_copy(front_id)
        cfg["proxies"].append(node)
        legs["fronts"][front_id] = {"listener": listener(node["name"])}
    for index, (front_id, exit_id) in enumerate(plan["pairs"], 1):
        probe_legs.alias(front_id)
        probe_legs.alias(exit_id)
        if (front_id, exit_id) in seen:
            raise ValueError("duplicate pair")
        seen.add((front_id, exit_id))
        front = plan["fronts"][front_id]
        front_name = "front-" + front_id
        if front_id not in legs["fronts"]:
            upstream = upstream_copy(front_id)
            cfg["proxies"].append(upstream)
            legs["fronts"][front_id] = dict(front.get("tcp_endpoint", {}), listener=listener(front_name))

        e = plan["exits"][exit_id]
        probe_legs.alias(e["region"])
        proxy = e["proxy"]
        if proxy["type"] not in ("http", "socks5") or proxy.get("skip-cert-verify"):
            raise ValueError("unsupported exit")
        address = e.get("probe_address", proxy["server"])
        # A host name can be used by the core. Avoid measuring a different DNS path.
        try:
            probe_legs.endpoint({"address": address, "port": proxy["port"]})
        except ValueError:
            address = None
        legs["exits"][exit_id] = {
            "address": address,
            "port": proxy["port"],
            "type": proxy["type"] if not proxy.get("tls") else "tls",
        }
        chain = "pair-%d" % index
        cfg["proxies"].append(dict(proxy, name=chain, **{"dialer-proxy": front_name}))
        full["pairs"].append({"name": chain, "port": listener(chain), "expected": e["expected"]})
    if plan.get("daily"):
        if plan["pairs"] or not plan["echo"].startswith("https://"):
            raise ValueError("expected daily-only plan with HTTPS target")
    else:
        probe.validate(full)
    return cfg, legs, full


def progress(message):
    print(message, file=sys.stderr, flush=True)


def benchmark(plan, full, rounds):
    records = []
    # Test each candidate once before spending more requests on it.
    total = len(plan["pairs"])
    for index, (pair, (f, e)) in enumerate(zip(full["pairs"], plan["pairs"]), 1):
        result = {
            "region": plan["exits"][e]["region"],
            "front": f,
            "exit": e,
            "targets": [t["name"] for t in full["targets"]],
        }
        samples = []
        for attempt in range(1, rounds + 1):
            progress(f"整链 {index}/{total} · {result['region']} · {f} → {e} · 第 {attempt}/{rounds} 轮")
            sample = probe.measure_round(full, pair, probe.fetch)
            samples.append(sample)
            if attempt == 1 and sample[0]:
                break
        result.update(probe.summarize(samples, full["targets"]))
        rounds_seen = []
        for error, observations in samples:
            echo = ("mismatch" if error == "wrong-exit-or-echo" else None) if error else e
            rounds_seen.append(
                {
                    "echo": echo,
                    "ms": {
                        name: max(ms, 1) for name, (ms, failure) in observations.items() if not failure
                    },
                }
            )
        records.append({"front": f, "exit": e, "rounds": rounds_seen})
        print(json.dumps(result), flush=True)
        progress(f"整链已完成 {index}/{total} · {f} → {e} · 通过 {result['ok']}/{result['tries']} 轮")

    return records


def execute(plan, core, rounds, *, allowed_tls=(), echo_only=False):
    if not shutil.which("lsof"):
        raise ValueError("listener ownership requires lsof")
    with tempfile.TemporaryDirectory(prefix="ai-fixed-ip-") as work, ExitStack() as held:

        def reserve():
            sock = held.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

        cfg, legs, full = build(plan, reserve, allowed_tls=allowed_tls)
        config = Path(work) / "profile.yaml"
        with open(config, "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
            json.dump(cfg, out)
        args = ["-d", work, "-f", str(config)]
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        # Keep diagnostics private. Some core versions include server addresses in errors.
        if subprocess.run([core, "-t", *args], timeout=20, capture_output=True, env=env).returncode:
            raise RuntimeError("isolated configuration rejected")
        held.close()
        proc = subprocess.Popen(
            [core, *args], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            ports = {str(item["port"]) for item in cfg["listeners"]}
            for _ in range(50):
                if proc.poll() is not None:
                    raise RuntimeError("isolated core stopped")
                owners = subprocess.run(
                    ["lsof", "-nP", "-a", "-p", str(proc.pid), "-iTCP", "-sTCP:LISTEN", "-Fn"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                owned = {
                    s.rsplit(":", 1)[1]
                    for s in owners.stdout.splitlines()
                    if s.startswith("n127.0.0.1:")
                }
                if ports <= owned:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("isolated listeners unavailable")
            for port in ports:
                denied = subprocess.run(
                    [
                        "curl",
                        "-q",
                        "-s",
                        "--noproxy",
                        "",
                        "--proxy",
                        "http://127.0.0.1:" + port,
                        "--proxy-user",
                        "invalid:invalid",
                        "--max-time",
                        "4",
                        "-o",
                        os.devnull,
                        "-w",
                        "%{http_connect}",
                        full["echo"],
                    ],
                    capture_output=True,
                    env=env,
                )
                if denied.stdout not in (b"403", b"407"):
                    raise RuntimeError("isolated listener authentication not verified")
            if echo_only:

                def verify(pair):
                    error = probe.check_echo(full, pair, probe.fetch)
                    if not error:
                        return "matched"
                    return "mismatch" if error == "wrong-exit-or-echo" else "unavailable"

                with ThreadPoolExecutor(max_workers=4) as pool:
                    return list(pool.map(verify, full["pairs"]))
            if plan.get("daily"):

                def daily_test(item):
                    f, front = item
                    times = []
                    for _ in range(rounds):
                        try:
                            status, ms, _, _ = probe.fetch(
                                front["listener"], full["local_auth"], full["echo"], "GET"
                            )
                            if status == 204:
                                times.append(ms)
                        except (RuntimeError, subprocess.TimeoutExpired):
                            pass
                    result = {
                        "passed": len(times),
                        "median_ms": statistics.median(times) if times else None,
                    }
                    progress(f"日常上网 {f} · 通过 {len(times)}/{rounds}")
                    return f, result

                with ThreadPoolExecutor(max_workers=4) as pool:
                    return dict(pool.map(daily_test, legs["fronts"].items()))
            total = len(legs["pairs"])

            def start_legs(index, front, exit_id):
                region = plan["exits"][exit_id]["region"]
                progress(f"分段 {index}/{total} · {region} · {front} → {exit_id}")

            for row in probe_legs.run(legs, rounds, on_start=start_legs):
                print(json.dumps(row), flush=True)
            return benchmark(plan, full, rounds)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("plan", type=Path)
    cli.add_argument("--core", required=True, help="Installed Mihomo executable")
    cli.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    args = cli.parse_args()
    try:
        if os.name == "posix" and args.plan.stat().st_mode & 0o077:
            raise ValueError("plan permissions")
        execute(json.loads(args.plan.read_text()), args.core, args.rounds)
    except RuntimeError as err:
        cli.exit(2, "Benchmark interrupted: %s.\n" % err)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as err:
        cli.exit(
            2,
            "Benchmark interrupted (%s). Check private plan, dependencies and isolated core.\n"
            % type(err).__name__,
        )
