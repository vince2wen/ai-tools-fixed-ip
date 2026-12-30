"""Disposable Mihomo processes for the standalone generator. No active profile access."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import http.client
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
from urllib.parse import quote

import yaml

import bench_mihomo
import live
from live import ensure
import migration
import probe
import platform_support as platform


def log(message):
    print(message, file=sys.stderr, flush=True)


@contextmanager
def isolated(core, build, geo=None, raw=None):
    """Reserve loopback ports until launch, then verify ownership before sending secrets."""
    ensure(core and Path(core).is_absolute() and os.access(core, os.X_OK), "未找到可执行的 Mihomo")
    with platform.temporary(short=True) as tmp, ExitStack() as held:
        work = Path(tmp).resolve()
        windows = platform.SYSTEM == "win32"
        if windows:
            import windows_support
            sock = windows_support.PIPE + "fixed-ip-" + secrets.token_hex(16)
        else:
            sock = work / "api.sock"
        env = platform.core_env(work)
        ports = set()

        def reserve():
            listener = held.enter_context(socket.socket())
            if windows:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            ports.add(port)
            return port

        def lint(path):
            check = subprocess.run(
                [core, "-t", "-d", str(work), "-f", str(path)], capture_output=True, env=env, timeout=30
            )
            ensure(not check.returncode, "Mihomo 配置检查失败，未生成文件")

        if geo:
            for name in ("Country.mmdb", "geosite.dat"):
                src = Path(geo) / name
                ensure(src.is_file() and not src.is_symlink(), "缺少本地地理数据 " + name)
                shutil.copyfile(src, work / name)
        if raw is not None:
            live.save(work / "standalone.yaml", raw)
            lint(work / "standalone.yaml")
        cfg, items = build(reserve)
        path = work / "clash-verge.yaml"
        live.save(path, live.encode(cfg))
        lint(path)
        held.close()
        proc = subprocess.Popen(
            [core, "-d", str(work), "-f", str(path), "-ext-ctl-pipe" if windows else "-ext-ctl-unix", str(sock)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        try:
            for _ in range(100):
                ensure(proc.poll() is None, "隔离内核启动中断")
                if (windows or sock.is_socket()) and ports and ports <= platform.listeners(proc.pid):
                    if not windows or windows_support.pipe_ready(sock):
                        break
                time.sleep(0.1)
            else:
                raise live.Stop("无法核实隔离内核监听端口")
            # Verify every temporary listener requires authentication before probing.
            for port in ports:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("CONNECT", "127.0.0.1:1", headers={"Host": "127.0.0.1:1"})
                    ensure(conn.getresponse().status in (403, 407), "隔离端口不要求认证，已停止")
                finally:
                    conn.close()
            api = windows_support.controller(sock, proc.pid) if windows else live.controller(work, sock)
            yield items, api, proc.pid
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@contextmanager
def tunnel(port, auth, host):
    conn = http.client.HTTPSConnection(
        "127.0.0.1", port, timeout=10, context=ssl.create_default_context()
    )
    try:
        cred = "Basic " + base64.b64encode(auth.encode()).decode()
        conn.set_tunnel(host, 443, headers={"Proxy-Authorization": cred})
        conn.connect()
        yield conn.sock.getsockname()[1]
    finally:
        conn.close()


def listeners(batch, dns, allowed):
    def build(reserve):
        cfg, legs, full = bench_mihomo.build(dict(batch, dns=dns), reserve, allowed_tls=allowed)
        return cfg, (legs, full)

    return build


def check_interface(pid, device):
    if platform.SYSTEM != "darwin":
        return platform.verify_interface(pid, device)
    flows = migration.traffic(pid)
    outbound = [
        (dev, rx, tx)
        for label, (dev, rx, tx) in flows.items()
        if not label.split("<->")[-1].startswith(("127.", "[::1]"))
    ]
    ensure(
        outbound
        and all(dev == device for dev, _, _ in outbound)
        and any(rx and tx for _, rx, tx in outbound),
        "无法确认前置通过指定物理网卡出站，停止测试",
    )


def daily_routes(cat, settings, dns, core, allowed):
    batch = live.daily_batch(cat, settings)
    with isolated(core, listeners(batch, dns, allowed)) as ((legs, full), _, pid):

        def sample(item):
            f, row = item
            times = []
            for _ in range(3):
                try:
                    status, ms, _, _ = probe.fetch(
                        row["listener"], full["local_auth"], full["echo"], "GET"
                    )
                    if status == 204:
                        times.append(ms)
                except (RuntimeError, subprocess.TimeoutExpired):
                    pass
            return f, times

        with ThreadPoolExecutor(max_workers=6) as pool:
            scores = [
                (-len(t), statistics.median(t), f)
                for f, t in pool.map(sample, legs["fronts"].items())
                if len(t) >= 2
            ]
        daily = [f for _, _, f in sorted(scores)]
        log(f"日常线路通过 {len(daily)}/{len(batch['daily'])}")
        ensure(daily, "日常线路均未通过，停止测试")
        # Keep a real application tunnel open while observing the test core only.
        for f in daily[:3]:
            try:
                with tunnel(legs["fronts"][f]["listener"], full["local_auth"], "www.gstatic.com"):
                    check_interface(pid, settings["interface-name"])
                    return daily
            except OSError:
                continue
        raise live.Stop("未能复核日常线路")


def sample_chain(full, pair):
    shots = []
    for _ in range(3):
        failure, results = probe.measure_round(full, pair, probe.fetch)
        shots.append((failure, results))
        if failure == "wrong-exit-or-echo":
            break
    return shots


def measure(cat, settings, dns, core):
    allowed = set(live.tls_review(cat, settings)["subscription_tls"])
    daily = daily_routes(cat, settings, dns, core, allowed)
    order = {f: i for i, f in enumerate(daily)}
    pending = {}
    for batch in live.batches(cat, settings):
        e = batch["pairs"][0][1]
        pending.setdefault(e, dict(batch, pairs=[]))["pairs"].extend(batch["pairs"])
    samples = []
    for batch in pending.values():
        batch["pairs"].sort(key=lambda pair: order.get(pair[0], len(order)))
    while True:
        plans = live.rank(cat, settings, samples)
        selected = []
        for e, batch in pending.items():
            eligible = {t["name"] for t in batch["targets"]}
            need = max(
                (
                    3 - len(p["routes"].get(e, []))
                    for p in plans.values()
                    if set(p["services"]) <= eligible
                ),
                default=0,
            )
            selected.extend(batch["pairs"][:need])
            del batch["pairs"][:need]
        if not selected:
            return samples, daily
        # Each listener is pinned to one pair. Never pass a forbidden region's targets to it.
        combined = dict(cat, pairs=selected, echo=settings["echo"], targets=settings["targets"])
        combined["interface-name"] = settings["interface-name"]
        with isolated(core, listeners(combined, dns, allowed)) as ((_, full), _, pid):

            def run(item):
                (f, e), pair = item
                batch = pending[e]
                shots = sample_chain(dict(full, targets=batch["targets"]), pair)
                rounds = []
                for error, results in shots:
                    echo = ("mismatch" if error == "wrong-exit-or-echo" else None) if error else e
                    rounds.append(
                        dict(
                            echo=echo, ms={s: max(ms, 1) for s, (ms, err) in results.items() if not err}
                        )
                    )
                return live.record(batch, dict(front=f, exit=e, rounds=rounds))

            with ThreadPoolExecutor(max_workers=6) as pool:
                for row in pool.map(run, zip(selected, full["pairs"])):
                    samples.append(row)
                    log(
                        f"已测 {len(samples)} 组 · {cat['exits'][row['exit']]['region']} · 回显匹配 {sum(r['echo']==row['exit'] for r in row['rounds'])}/3"
                    )


def check_routes(cfg, menus):
    picked = {}
    for group in cfg["proxy-groups"]:
        label = group["name"]
        options = group["proxies"]
        actual = menus.get(label, {})
        ensure(
            actual.get("all") == options and actual.get("now") in options,
            "内核运行的线路与文件不一致：" + label,
        )
        if group["type"] == "select":
            ensure(actual["now"] == options[0], "初始选择与配置不一致：" + label)
            picked[label] = actual["now"]
    return picked


def verify(profile, core, geo, echo, hosts):
    """Probe rules on the normal listener. Only IP checks use selector-bound listeners."""
    source = yaml.safe_load(profile.yaml)
    user = dict(username=secrets.token_hex(12), password=secrets.token_hex(20))
    auth = user["username"] + ":" + user["password"]

    def build(reserve):
        port = reserve()
        checks = {name: reserve() for name in profile.report["groups"]}
        cfg = dict(
            source,
            authentication=[auth],
            listeners=[
                dict(
                    name=f"test-{i}",
                    type="http",
                    listen="127.0.0.1",
                    port=number,
                    users=[user],
                    proxy=name,
                )
                for i, (name, number) in enumerate(checks.items())
            ],
        )
        cfg["mixed-port"] = port
        # Only the disposable copy is bound. Keep the same egress constraints
        # as the speed tests, even when the user is still running another VPN.
        if "interface-name" not in cfg:
            cfg["interface-name"] = profile.device
            cfg["proxies"] = [dict(p) for p in source["proxies"]]
            for node in cfg["proxies"]:
                if not node.get("dialer-proxy"):
                    node["interface-name"] = profile.device
            cfg["dns"] = dict(source["dns"])
            for key in ("nameserver", "proxy-server-nameserver"):
                cfg["dns"][key] = [v + "#" + profile.device for v in source["dns"][key]]
        return cfg, (port, checks)

    with isolated(core, build, geo, profile.yaml) as ((port, ports), api, pid):

        def menus():
            return api("/proxies")["proxies"]

        initial = check_routes(source, menus())

        def choose(group, label):
            api("/proxies/" + quote(group, safe=""), dict(name=label))
            current = menus()
            for name, value in initial.items():
                ensure(current[name]["now"] == (label if name == group else value), "切换影响了其他菜单")

        def check_ip(group, label):
            result = probe.check_echo(
                dict(echo=echo, local_auth=auth),
                dict(port=ports[group], expected=profile.expected[label]),
                probe.fetch,
            )
            ensure(not result, "固定出口回显未通过：" + group + " / " + label)

        verified = 0
        for group, options in profile.report["groups"].items():
            for label in options:
                choose(group, label)
                check_ip(group, label)
                verified += 1
            choose(group, initial[group])
            log(f"{group} 已核对 {len(options)} 个出口")
        check_routes(source, menus())
        routed = []
        for group, domains in hosts.items():
            for host in domains:
                try:
                    with tunnel(port, auth, host) as local:
                        matches = [
                            c["chains"]
                            for c in api("/connections")["connections"] or []
                            if c["metadata"].get("sourceIP") == "127.0.0.1"
                            and str(c["metadata"].get("sourcePort")) == str(local)
                            and str(c["metadata"].get("inboundPort")) == str(port)
                            and c["metadata"].get("host") == host
                        ]
                        ensure(len(matches) == 1, host + " 未观察到独立测试连接")
                        chain = matches[0]
                        if group == "DIRECT":
                            ensure(chain == ["DIRECT"], "国内网站未直连")
                        else:
                            option = initial[group]
                            ensure(
                                group in chain
                                and option in chain
                                and len(set(chain).intersection(menus()[option]["all"])) == 1,
                                host + " 未走指定线路",
                            )
                        if not routed:
                            check_interface(pid, profile.device)
                        routed.append(host)
                except OSError:
                    raise live.Stop(host + " 握手未通过") from None
        return dict(verified_selections=verified, verified_hosts=routed)
