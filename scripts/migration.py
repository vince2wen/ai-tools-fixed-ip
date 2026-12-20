"""Validate the existing v2 installation as a read-only source for a port trial."""

import json
import live
from live import ensure, encode, digest, read, load

NS = "FixedIP/"


def payload(script):
    # Never evaluate JavaScript from the client.
    marker = "const extra = "
    text = script.decode()
    ensure(marker in text, "无法识别此版本的扩展")
    return json.JSONDecoder(object_pairs_hook=live.unique_keys).raw_decode(text.split(marker, 1)[1])[0]


def indexed(items):
    result = {i["name"]: i for i in items}
    ensure(len(result) == len(items), "配置中有重名节点或分组")
    return result


def adopt(folder, root, menus, rules):
    slot, _, context = live.profile(root)
    journal = live.journal(folder)
    script = read(slot)
    ensure(
        journal.get("id")
        and journal.get("target") == str(slot)
        and journal.get("new") == digest(script),
        "旧版脚本或活动订阅与安装记录不符，已保留原文件",
    )
    cfg = load(folder / "settings.json")
    cat = live.catalog(folder)
    live.validate(cat, cfg)
    extra = payload(script)
    raw = read(root / "clash-verge.yaml")
    runtime = live.yaml.safe_load(raw)
    groups = indexed(extra["groups"])
    for section, key in [("groups", "proxy-groups"), ("proxies", "proxies")]:
        current = indexed(runtime[key])
        ensure(
            indexed(extra[section]) == {n: x for n, x in current.items() if n.startswith(NS)},
            "运行配置与旧版扩展不一致",
        )
    for n, g in groups.items():
        ensure(menus.get(n, {}).get("all") == g["proxies"], "当前内核策略组成员不一致")
    plans = {}
    for name, group in cfg["groups"].items():
        menu = NS + name
        routes = {}
        for choice in groups[menu]["proxies"]:
            paths = groups[choice]["proxies"] if choice in groups else [choice]
            e = choice.split("/")[1]
            exit = cat["exits"].get(e)
            ensure(
                exit
                and exit["region"] in cfg["regions"]
                and exit["region"] != "ZZ"
                and set(group["services"]) <= set(cfg["approved"].get(exit["region"], []))
                and not ("openai" in group["services"] and exit["region"] == "HK"),
                "出口不在获准的服务范围",
            )
            ensure(
                e not in routes and paths and all(p.startswith(NS + e + "/") for p in paths),
                "旧版线路跨出口混用",
            )
            routes[e] = [p.split("/")[-1] for p in paths]
        selected = menus[menu].get("now", "")
        ensure(selected in groups[menu]["proxies"], "请核对当前手选出口")
        plans[name] = dict(
            services=group["services"], routes=routes, selected=selected.split("/")[1], blocked=None
        )
    daily = [p.split("/")[-1] for p in groups[NS + "Best"]["proxies"]]
    ensure(daily and set(daily) <= set(cfg.get("daily", [])), "原日常线路已变化")
    # Rebuild just the data from trusted materials, retaining the installed ordering.
    ordered = {k: dict(g, selected=next(iter(g["routes"]))) for k, g in plans.items()}
    expected = payload(live.extension(cat, dict(cfg, daily=daily), ordered, extra["original"]))
    for key in ("groups", "proxies"):
        ensure(indexed(expected[key]) == indexed(extra[key]), "旧线路与材料不匹配，请核对节点和认证")
    check_rules(runtime["rules"], rules, expected["rules"])
    identity = digest(encode([context, journal, digest(raw), cfg, plans, rules_for_id(rules)]))[:20]
    return dict(
        id=identity, unchanged=True, report=dict(groups=plans, preflight=dict(daily_may_bypass=False))
    )


def rules_for_id(rules):
    return [(r.get("type"), r.get("payload"), r.get("proxy")) for r in rules]


def check_rules(disk, rules, expected):
    ensure(
        len(disk) == len(rules)
        and disk[-1] == "MATCH,FixedIP/Daily"
        and rules[-1]["proxy"] == "FixedIP/Daily",
        "日常兜底规则未生效",
    )
    ensure(
        not any("IN-TYPE,TUN" in r.upper() and not r.endswith(",FixedIP/Daily") for r in disk),
        "仍有旧 TUN 转发，请先检查",
    )
    for rule in expected:
        ensure(rule in disk, "缺少目标规则")
        if rule.startswith("DOMAIN"):
            kind, domain, name = rule.split(",")
            actual = rules[disk.index(rule)]
            ensure(
                (actual["type"].lower(), actual["payload"], actual["proxy"])
                == (kind.lower().replace("-", ""), domain, name),
                "服务规则与当前内核不一致",
            )


def counters(text, pid):
    import csv

    data = {}
    owned = False
    for row in csv.reader(text.splitlines()):
        if not row:
            continue
        label = row[0].strip()
        if not label.startswith("tcp"):
            owned = label.endswith("." + str(pid))
        elif owned and len(row) >= 5 and row[2] == "Established" and "<->" in label:
            if row[3].isdigit() and row[4].isdigit():
                data[label] = (row[1], int(row[3]), int(row[4]))
    return data


def require_progress(before, after, endpoint, device):
    moved = False
    for conn, (dev, rx, tx) in after.items():
        if not conn.endswith("<->" + endpoint):
            continue
        ensure(dev == device and dev.startswith("en"), "前置连接经过其他接口，保留原代理")
        _, old_rx, old_tx = before.get(conn, ("", 0, 0))
        moved |= rx > old_rx and tx > old_tx
    ensure(moved, "未观察到前置在物理网卡双向传输，保留原代理")


def probe_front(connections, local, port, host, name, groups, menus):
    found = []
    for c in connections:
        m = c["metadata"]
        if (
            str(m.get("sourcePort")) == str(local)
            and m.get("host") == host
            and str(m.get("inboundPort")) == str(port)
            and m.get("sourceIP") == "127.0.0.1"
        ):
            found.append(c["chains"])
    ensure(len(found) == 1, "无法将新连接与 Clash 入口对应")
    chain = found[0]
    menu = NS + name
    selected = menus[menu]["now"]
    ensure(menu in chain and selected in chain, "探测连接未命中当前策略")
    if name == "Daily":
        paths = [p for p in chain if p.startswith(NS + "Front/")]
        ensure(
            selected == NS + "Auto" and len(paths) == 1 and paths[0] in menus[NS + "Best"]["all"],
            "日常流量绕过预期线路",
        )
        return paths[0]
    plan = groups[name]
    e = plan["selected"]
    allowed = {NS + e + "/" + f for f in plan["routes"][e]}
    paths = allowed.intersection(chain)
    ensure(len(paths) == 1 and selected.split("/")[1] == e, "探测未命中预期静态出口")
    return NS + "Front/" + paths.pop().split("/")[-1]


def identify(order, service, device, ps, sock):
    import re

    ensure(
        re.fullmatch("en[0-9]+", device)
        and re.search(
            r"(?m)^\(\d+\) "
            + re.escape(service)
            + r"\n\(Hardware Port: [^\n]+, Device: "
            + device
            + r"\)$",
            order,
        ),
        "当前主网卡与所选网络服务不一致",
    )
    pids = []
    for line in ps.splitlines():
        if "/verge-mihomo -" in line and str(sock) in line.split() and line.split()[0].isdigit():
            pids.append(int(line.split()[0]))
    ensure(len(pids) == 1, "无法确认当前 Mihomo 进程，请核对控制套接字")
    return pids[0]


def machine(service, sock):
    import re
    import subprocess

    def output(*args):
        return subprocess.check_output(args, stderr=subprocess.PIPE, text=True, timeout=6)

    device = re.findall(
        r"PrimaryInterface\s*:\s*(\w+)",
        subprocess.check_output(
            ["/usr/sbin/scutil"],
            input="show State:/Network/Global/IPv4\n",
            text=True,
            timeout=4,
            stderr=subprocess.PIPE,
        ),
    )
    ensure(len(device) == 1, "无法识别主网卡")
    pid = identify(
        output("/usr/sbin/networksetup", "-listnetworkserviceorder"),
        service,
        device[0],
        output("/bin/ps", "-axo", "pid=,command="),
        sock,
    )
    return device[0], pid


def traffic(pid):
    import subprocess

    text = subprocess.check_output(
        [
            "/usr/bin/nettop",
            "-L",
            "1",
            "-m",
            "tcp",
            "-n",
            "-p",
            str(pid),
            "-J",
            "interface,state,bytes_in,bytes_out",
        ],
        text=True,
        timeout=6,
        stderr=subprocess.PIPE,
    )
    return counters(text, pid)


def tunnel(stack, ctx, port, host):
    import http.client

    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx)
    stack.callback(conn.close)
    conn.set_tunnel(host, 443)
    conn.connect()
    return conn.sock.getsockname()[1]


def check_exits(folder, cfg, proxies, observed, core):
    """Replay only the exact front/exit pairs seen during this audit."""
    cat = live.catalog(folder)
    eligible = {tuple(pair) for batch in live.batches(cat, cfg) for pair in batch["pairs"]}
    pairs = list(dict.fromkeys(observed.values()))
    ensure(pairs and set(pairs) <= eligible, "当前线路与所选范围不一致，未发起检查")
    for f, e in pairs:
        name = NS + "Front/" + f
        front = dict(cat["fronts"][f]["proxy"], name=name)
        if cfg.get("interface-name"):
            front["interface-name"] = cfg["interface-name"]
        chain = NS + e + "/" + f
        exit_node = dict(cat["exits"][e]["proxy"], name=chain, **{"dialer-proxy": name})
        ensure(
            proxies.get(name) == front and proxies.get(chain) == exit_node,
            "原材料与正在使用的线路不一致，未发起检查",
        )
    batch = dict(cat, pairs=[list(p) for p in pairs], echo=cfg["echo"], targets=cfg["targets"])
    if cfg.get("interface-name"):
        batch["interface-name"] = cfg["interface-name"]
    inherited = live.inherited_fronts(cat, cfg)
    allowed = {f for f, _ in pairs if f in inherited}
    statuses = live.bench_mihomo.execute(batch, core, 1, allowed_tls=allowed, echo_only=True)
    results = dict(zip(pairs, statuses))
    return {service: results[pair] for service, pair in observed.items()}


def audit(folder, root, sock, service, plan, port, core=None):
    """Correlate a live TLS handshake with a policy and TCP traffic on the primary NIC."""
    from contextlib import ExitStack
    import ipaddress
    import ssl
    from urllib.parse import urlsplit

    cfg = load(folder / "settings.json")
    device, pid = machine(service, sock)
    get = live.controller(root, sock)
    runtime = plan.get("merged") or live.yaml.safe_load(read(root / "clash-verge.yaml"))
    proxies = indexed(runtime["proxies"])
    groups = plan["report"]["groups"]
    hostmap = {t["name"]: urlsplit(t["url"]).hostname for t in cfg["targets"]}
    tests = [(name, s, hostmap[s]) for name, g in groups.items() for s in g["services"]]
    tests.append(("Daily", "daily", urlsplit(live.health_url(cfg)).hostname))
    ctx = ssl.create_default_context()
    results = []
    observed = {}
    for name, service_name, host in tests:
        with ExitStack() as stack:
            before = traffic(pid)
            try:
                local = tunnel(stack, ctx, port, host)
            except Exception as exc:
                raise live.Stop(f"{service_name} 握手未通过 ({type(exc).__name__})") from None
            front = probe_front(
                get("/connections")["connections"],
                local,
                port,
                host,
                name,
                groups,
                get("/proxies")["proxies"],
            )
            proxy = proxies[front]
            ensure(
                not proxy.get("dialer-proxy") and proxy.get("interface-name", device) == device,
                "前置依赖其他代理或绑定了不同网卡",
            )
            try:
                ip = ipaddress.IPv4Address(proxy["server"])
            except ValueError:
                raise live.Stop("自动验证暂需 IPv4 前置地址")
            ensure(ip.is_global and not ip.is_multicast, "前置不是公网 IPv4，无法核实独立连接")
            require_progress(before, traffic(pid), str(ip) + ":" + str(proxy["port"]), device)
            if name != "Daily":
                observed[service_name] = (front.split("/")[-1], groups[name]["selected"])
            results.append(service_name)
    ensure(machine(service, sock) == (device, pid), "验收期间网卡或进程变化")
    report = dict(device=device, verified=results)
    if core:
        report["exits"] = check_exits(folder, cfg, proxies, observed, core)
        ensure(machine(service, sock) == (device, pid), "验收期间网卡或进程变化")
    return report
