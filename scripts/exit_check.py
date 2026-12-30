"""Repeat the current fixed-IP paths in a temporary core, never the ordinary proxy port."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import secrets
import subprocess

import live
import probe
from standalone import ECHO
from services import from_profile
from standalone_probe import isolated

ECHO_URLS = (ECHO, "https://checkip.amazonaws.com/")


def read_ip(port, auth):
    # A valid but unexpected IP is a result, not a reason to try another site.
    for url in ECHO_URLS:
        try:
            status, _, _, body = probe.fetch_https(port, auth, url, "GET", timeout=5)
            if status == 200 and b"%" not in body:
                return ipaddress.ip_address(body.strip().decode("ascii"))
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            continue
    return None


def check_paths(core, profile, paths):
    """One authenticated listener per *actual* leaf. Do not run a second auto-selector."""
    user = dict(username=secrets.token_hex(12), password=secrets.token_hex(20))
    auth = user["username"] + ":" + user["password"]

    def build(reserve):
        ports = {leaf: reserve() for leaf in paths}
        nodes = {}
        for exit_node, front in paths.values():
            nodes[front["name"]] = front
            nodes[exit_node["name"]] = exit_node
        dns = dict(profile.get("dns") or {"enable": False})
        dns.pop("listen", None)
        cfg = {
            "mode": "rule",
            "allow-lan": False,
            "ipv6": False,
            "tun": {"enable": False},
            "dns": dns,
            "proxies": list(nodes.values()),
            "listeners": [
                dict(
                    name=f"echo-{i}",
                    type="http",
                    listen="127.0.0.1",
                    port=port,
                    users=[user],
                    proxy=leaf,
                )
                for i, (leaf, port) in enumerate(ports.items())
            ],
            "rules": ["MATCH,REJECT"],
        }
        if profile.get("interface-name"):
            cfg["interface-name"] = profile["interface-name"]
        return cfg, ports

    with isolated(core, build) as (ports, _, _):
        with ThreadPoolExecutor(max_workers=min(len(ports), 6)) as pool:
            pending = {leaf: pool.submit(read_ip, port, auth) for leaf, port in ports.items()}
            return {leaf: job.result() for leaf, job in pending.items()}


def recheck(state, observed, core, passive=False):
    """Return only selector labels, evidence scope, verdicts and masked public IPs."""
    profile = state["profile"]
    nodes = {p["name"]: p for p in profile["proxies"]}
    expected = profile.get("x-fixed-ip-sha256")
    if not isinstance(expected, dict):
        expected = {}
    report, paths, selected = {}, {}, {}
    groups = from_profile(profile).groups
    for menu, choice in state["choices"].items():
        if menu not in groups:
            continue
        pool = state["menus"][choice]
        leaf = pool["now"]
        seen = observed.get(menu, set())
        scope = "unseen" if not seen else ("same" if seen == {leaf} else "different")
        entry = report[menu] = dict(selected=choice, observed_path=scope, status="unavailable")
        if passive:
            entry["status"] = "skipped"
            continue
        # v3.0 has no expected-IP record. A server address is not proof of egress.
        if not re.fullmatch(r"[0-9a-f]{64}", str(expected.get(choice, ""))):
            entry["status"] = "no_reference"
            continue
        node = nodes.get(leaf, {})
        front = nodes.get(node.get("dialer-proxy"), {})
        if (
            leaf not in pool["all"]
            or node.get("type") not in ("socks5", "http")
            or not front
            or front.get("dialer-proxy")
        ):
            continue
        paths[leaf] = node, front
        selected[menu] = leaf
    if not paths:
        return report
    try:
        actual = check_paths(core, profile, paths)
    except (live.Stop, OSError, ValueError, subprocess.SubprocessError):
        # A missing binary or failed outbound check must not erase passive evidence.
        return report
    for menu, leaf in selected.items():
        ip = actual.get(leaf)
        if ip is None:
            continue
        entry = report[menu]
        match = live.digest(str(ip).encode()) == expected[entry["selected"]]
        entry["status"] = "matched" if match else "mismatch"
        entry["masked_ip"] = (
            "x.x.x." + str(ip.packed[-1]) if ip.version == 4 else "…:" + ip.exploded.split(":")[-1]
        )
    return report


def invalidate_switched_paths(report, before, after):
    """An auto-selector may change relays without changing the fixed-IP menu."""
    for entry in report.values():
        name = entry["selected"]
        if before["menus"][name]["now"] != after["menus"][name]["now"]:
            entry.update(status="changed", observed_path="different")
            entry.pop("masked_ip", None)
