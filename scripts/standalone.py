"""Build a new local Mihomo profile from private node and fixed-IP files."""

import argparse
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import yaml

import live
from standalone_probe import measure, verify
from live import ensure

# Defaults for this workflow. Eligibility is separate from relay location.
REGIONS = {"SG": "新加坡", "HK": "香港", "US": "美国"}
GROUPS = {
    "OpenAI 出口": ("openai", ["openai"], ["SG", "US"]),
    "Claude 出口": ("claude", ["claude"], ["SG", "US"]),
    "Google AI 出口": ("google-ai", ["antigravity", "gemini"], ["HK", "SG", "US"]),
    "Google 搜索": ("search", ["search"], ["HK", "SG", "US"]),
}
ECHO = "https://api.ipify.org/"
CHECKS = {
    "openai": ("https://api.openai.com/v1/models", 401, "authentication"),
    "claude": ("https://api.anthropic.com/v1/models", 401, "authentication_error"),
    "antigravity": ("https://antigravity.google/robots.txt", 200, "user-agent:"),
    "gemini": ("https://gemini.google.com/robots.txt", 200, "gemini"),
    "search": ("https://www.google.com/robots.txt", 200, "user-agent:"),
}
LOCAL = ["DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT"] + [
    ("IP-CIDR6" if ":" in block else "IP-CIDR") + "," + block + ",DIRECT,no-resolve"
    for block in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


@dataclass(repr=False)
class Profile:
    yaml: bytes
    # Private expectations for this run only. Never include them in the report.
    expected: dict
    report: dict


def network_dns(source, device):
    # Carry only resolvers, never import listeners, policies, hosts or hooks.
    dns = source.get("dns") or {}
    bootstrap = [
        str(ipaddress.IPv4Address(s))
        for s in dns.get("default-nameserver", [])
        if isinstance(s, str) and re.fullmatch(r"[0-9.]+", s) and ipaddress.IPv4Address(s).is_global
    ]
    bootstrap = bootstrap or ["223.5.5.5", "119.29.29.29"]

    def bound(kind):
        resolvers = [
            v
            for v in dns.get(kind, [])
            if isinstance(v, str) and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[^#\s]*", v)
        ]
        return [v + "#" + device for v in resolvers]

    normal = bound("nameserver") or [v + "#" + device for v in bootstrap]
    return {
        "enable": True,
        "ipv6": False,
        "use-hosts": False,
        "use-system-hosts": False,
        "default-nameserver": bootstrap,
        "proxy-server-nameserver": bound("proxy-server-nameserver") or normal[:],
        "nameserver": normal,
    }


def selection(use):
    """One ordered set of countries per menu. Both Google AI products share a menu."""
    if use is None:
        return GROUPS
    selected = {}
    ensure(use, "至少选择一项服务")
    for item in use:
        key, sep, value = item.partition("=")
        for label, (group, services, defaults) in GROUPS.items():
            if key != group and key not in services:
                continue
            regions = value.upper().split(",") if sep else defaults
            ensure(
                set(regions) <= set(defaults) and len(regions) == len(set(regions)),
                label + " 只支持 " + "、".join(REGIONS[r] for r in defaults),
            )
            enabled = services if group == key else [key]
            _, prior, priority = selected.get(label, (group, [], regions))
            ensure(priority == regions, "Antigravity 和 Gemini 共用菜单，请选择相同的出口地区")
            ensure(not set(prior).intersection(enabled), "同一服务只能选择一次")
            selected[label] = group, prior + enabled, regions
            break
        else:
            raise live.Stop("请核对所选软件名称")
    return selected


def settings(cat, device, selected):
    available = {e["region"] for e in cat["exits"].values()} & {
        v["region"] for v in cat["fronts"].values()
    }
    missing = [
        label for label, (_, _, allowed) in selected.items() if not available.intersection(allowed)
    ]
    ensure(not missing, "这些服务在所选地区缺少固定 IP 或相同地区的节点：" + "、".join(missing))
    regions = available.intersection(r for _, _, allowed in selected.values() for r in allowed)
    fronts = [f for f, v in cat["fronts"].items() if v["region"] in regions]
    enabled = {s for _, services, _ in selected.values() for s in services}
    cfg = dict(
        groups={key: dict(services=services) for key, services, _ in selected.values()},
        regions=sorted(regions),
        approved={
            r: [s for _, services, allowed in selected.values() if r in allowed for s in services]
            for r in regions
        },
        echo=ECHO,
        targets=[
            dict(name=s, url=url, method="GET", status=status, marker=marker)
            for s, (url, status, marker) in CHECKS.items()
            if s in enabled
        ],
        fronts=fronts,
        daily=fronts,
        subscription_tls="original",
    )
    cfg["interface-name"] = device
    live.validate(cat, cfg)
    for f in fronts:
        cat["fronts"][f]["proxy"]["interface-name"] = device
    return cfg


def inventory(folder):
    """Reject a provider reference or a names-only list before any network request."""
    incomplete = "请提供含完整节点信息的本地 Clash 导出文件"
    try:
        cat = live.catalog(folder)
    except (AttributeError, KeyError, TypeError, ValueError, yaml.YAMLError):
        raise live.Stop("请核对完整节点文件、固定 IP 列表和地区资料的格式") from None
    for alias, front in list(cat["fronts"].items()):
        node = front["proxy"]
        kind = node["type"]
        if (
            not node.get("server")
            or not str(node.get("port", "")).isdigit()
            or not 0 < int(node["port"]) < 65536
            or (kind in ("anytls", "ss", "trojan") and not node.get("password"))
            or (kind in ("vmess", "vless") and not node.get("uuid"))
        ):
            del cat["fronts"][alias]
    ensure(cat["fronts"], incomplete)
    ensure(cat["exits"], "固定 IP 列表中没有可用记录")
    return cat


def generate(folder, device, *, measure=measure, core=None, use=None):
    ensure(re.fullmatch("en[0-9]+", device), "请核对物理网络接口")
    cat = inventory(folder)
    dns = network_dns(yaml.safe_load(live.read(folder / "nodes.yaml")), device)
    selected = selection(use)
    cfg = settings(cat, device, selected)
    samples, daily = measure(cat, cfg, dns, core)
    daily = [f for f in daily if f in cfg["daily"]]
    ensure(daily, "没有可用日常线路")
    plans = live.rank(cat, cfg, samples)
    missing = [label for label, (key, _, _) in selected.items() if plans[key]["blocked"]]
    ensure(not missing, "没有通过验证的线路，未生成文件：" + "、".join(missing))
    return render(cat, cfg, dns, plans, daily, len(samples), selected)


def render(cat, cfg, dns, plans, daily, count, selected):
    proxies, groups, expected, pools = {}, {}, {}, {}
    health = live.health_url(cfg)

    def relay(f):
        row = cat["fronts"][f]
        name = REGIONS[row["region"]] + " 中转 " + f
        proxies[name] = dict(row["proxy"], name=name)
        return name

    def pool(name, paths):
        groups[name] = {
            "name": name,
            "type": "url-test",
            "url": health,
            "interval": 7200,
            "lazy": True,
            "hidden": True,
            "tolerance": 50,
            "expected-status": 204,
            "proxies": paths,
        }
        return name

    def select(label, options):
        groups[label] = dict(name=label, type="select", proxies=options)

    labels = {}
    for region, label in REGIONS.items():
        for i, e in enumerate(sorted(e for e, v in cat["exits"].items() if v["region"] == region), 1):
            labels[e] = f"{label} {i:02}"

    def choice(e, fronts, menu):
        key = (e, tuple(sorted(fronts)))
        if key not in pools:
            label = labels[e]
            if label in groups:
                label += " · " + menu
            paths = []
            for f in fronts:
                name = labels[e] + " / " + f
                proxies[name] = dict(cat["exits"][e]["proxy"], name=name, **{"dialer-proxy": relay(f)})
                paths.append(name)
            expected[label] = cat["exits"][e]["expected"]
            pools[key] = pool(label, paths)
        return pools[key]

    rules = LOCAL.copy()
    report = dict(
        fronts=len(cat["fronts"]), fixed=len(cat["exits"]), tested=count, daily=len(daily), groups={}
    )
    for menu, (key, _, priority) in selected.items():
        plan = plans[key]
        routes = plan["routes"]
        ordered = sorted(routes, key=lambda e: priority.index(cat["exits"][e]["region"]))
        options = [choice(e, routes[e], menu) for e in ordered]
        select(menu, options)
        report["groups"][menu] = {opt: len(routes[e]) for e, opt in zip(ordered, options)}
        rules.extend(rule.replace("FixedIP/" + key, menu) for rule in live.service_rules({key: plan}))
    everyday = [relay(f) for f in daily]
    select("日常上网", [pool("自动优选", everyday[:3])] + everyday)
    rules.extend(["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,日常上网"])
    profile = {
        "mode": "rule",
        "mixed-port": 7890,
        "allow-lan": False,
        "ipv6": False,
        "interface-name": cfg["interface-name"],
        "dns": dns,
        "proxies": list(proxies.values()),
        "proxy-groups": sorted(groups.values(), key=lambda g: g["type"] != "select"),
        "rules": rules,
    }
    raw = yaml.safe_dump(profile, sort_keys=False, allow_unicode=True, width=4096).encode()
    return Profile(raw, expected, report)


def publish(path, data):
    """Atomic create-only delivery. Never overwrite a previous private export."""
    with tempfile.NamedTemporaryFile(dir=path.parent) as staging:
        staging.write(data)
        staging.flush()
        os.fsync(staging.fileno())
        os.link(staging.name, path)


HOSTS = {
    "openai": ["api.openai.com", "chatgpt.com"],
    "claude": ["api.anthropic.com", "claude.ai"],
    "antigravity": [
        "antigravity.google",
        "cloudcode-pa.googleapis.com",
    ],
    "gemini": [
        "gemini.google.com",
        "generativelanguage.googleapis.com",
    ],
    "search": ["www.google.com"],
    "日常上网": ["www.gstatic.com"],
    "DIRECT": ["www.baidu.com"],
}


def primary_device():
    text = subprocess.check_output(
        ["/usr/sbin/scutil"],
        input="show State:/Network/Global/IPv4\n",
        text=True,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )
    devices = re.findall(r"PrimaryInterface\s*:\s*(en[0-9]+)\b", text)
    ensure(len(devices) == 1, "没有找到唯一物理网络接口")
    return devices[0]


def materials(temp, *, folder=None, nodes=None, fixed=None, labels=None, regions=None):
    """Read only the supplied files. Never consume earlier settings or observations."""
    if folder is not None:
        ensure(not any((nodes, fixed, labels)), "目录和单独文件只能选一种")
        nodes, fixed = folder / "nodes.yaml", folder / "static-socks5.txt"
        if (folder / "regions.json").exists():
            labels = folder / "regions.json"
    ensure(nodes and fixed, "需要完整节点文件和固定 IP 列表")
    ensure(not (labels and regions is not None), "已有地区表，请勿重复指定地区")
    ensure(nodes.is_file(), "请提供含完整节点信息的 YAML 文件")
    ensure(fixed.is_file(), "请提供固定 IP 列表")
    live.save(temp / "nodes.yaml", live.read(nodes))
    raw = live.read(fixed)
    if fixed.suffix.lower() == ".csv":
        ensure(not labels and regions is None, "请使用 CSV 中的地区列")
        live.save(temp / "static.csv", raw)
        return
    live.save(temp / "static-socks5.txt", raw)
    if labels:
        live.save(temp / "regions.json", live.read(labels))
    elif regions is not None:
        rows = [n for n, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1) if line.strip()]
        codes = regions.upper().split(",")
        if len(codes) == 1:
            codes *= len(rows)
        ensure(
            len(codes) == len(rows) and all(r in REGIONS for r in codes),
            "请提供一个共同地区，或按列表顺序标明每条固定 IP 的地区",
        )
        live.save(
            temp / "regions.json",
            live.encode([dict(line=n, region_label=r) for n, r in zip(rows, codes)]),
        )


def scan(folder, **paths):
    from collections import Counter

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        materials(work, folder=folder, **paths)
        cat = inventory(work)
        rows = list(live.fixed_rows(work))
        if (work / "static-socks5.txt").is_file():
            numbers = [
                n
                for n, line in enumerate(
                    live.read(work / "static-socks5.txt").decode("utf-8-sig").splitlines(), 1
                )
                if line.strip()
            ]
        else:
            numbers = list(range(2, len(rows) + 2))
    fronts = Counter(v["region"] for v in cat["fronts"].values())
    fixed = Counter(v["region"] for v in cat["exits"].values())
    return dict(
        fronts=fronts,
        fixed=fixed,
        available=[r for r in REGIONS if fronts[r] and fixed[r]],
        unlabeled_lines=[
            i for i, row in zip(numbers, rows) if (row.get("region_label") or "ZZ").upper() == "ZZ"
        ],
    )


def build(folder, output, device, core, geo, *, measure=measure, validate=verify, use=None, paths=None):
    for directory in (folder, output.parent):
        if directory is None:
            continue
        ensure(
            directory.is_dir()
            and directory.stat().st_uid == os.getuid()
            and not directory.stat().st_mode & 0o077,
            "材料和输出请放在仅本人可访问的私有目录",
        )
        ensure(
            not any((d / ".git").exists() for d in (directory.resolve(), *directory.resolve().parents)),
            "请在代码仓库外处理私有材料",
        )
    ensure(not output.exists() and not output.is_symlink(), "请指定新的输出文件，已有文件将保留")
    # Snapshot only these files. Old settings, profiles and observations are never consulted.
    with tempfile.TemporaryDirectory() as temp:
        materials(Path(temp), folder=folder, **(paths or {}))
        profile = generate(Path(temp), device, measure=measure, core=core, use=use)
    hosts = {
        label: [host for s in services for host in HOSTS[s]]
        for label, (_, services, _) in selection(use).items()
    }
    hosts.update({k: HOSTS[k] for k in ("日常上网", "DIRECT")})
    verified = validate(profile, core, geo, ECHO, hosts)
    publish(output, profile.yaml)
    return dict(profile.report, **verified, device=device)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, help="原始材料所在的私有目录")
    parser.add_argument("--nodes", type=Path)
    parser.add_argument("--fixed", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--regions", help="一个共同地区或逐条地区，如 SG,SG,HK")
    parser.add_argument("--scan", action="store_true", help="仅离线清点")
    parser.add_argument(
        "--use",
        action="append",
        metavar="SERVICE[=REGIONS]",
        help="可重复，如 openai=SG,US 或 gemini=HK",
    )
    parser.add_argument("--output", type=Path, help="写入新 YAML，不覆盖已有文件")
    parser.add_argument(
        "--core", type=Path, default=Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
    )
    parser.add_argument(
        "--geo-dir",
        type=Path,
        default=Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
    )
    args = parser.parse_args()
    os.umask(0o077)
    paths = dict(nodes=args.nodes, fixed=args.fixed, labels=args.labels, regions=args.regions)
    try:
        if args.scan:
            print(json.dumps(scan(args.folder, **paths), ensure_ascii=False))
            return
        ensure(args.output, "请指定新配置的输出位置")
        ensure(
            all(
                (args.geo_dir / x).is_file() and not (args.geo_dir / x).is_symlink()
                for x in ("Country.mmdb", "geosite.dat")
            ),
            "请指定本机 geosite.dat 和 Country.mmdb 所在目录",
        )
        report = build(
            args.folder,
            args.output,
            primary_device(),
            args.core,
            args.geo_dir,
            use=args.use,
            paths=paths,
        )
    except live.Stop as exc:
        parser.exit(2, str(exc) + "\n")
    except Exception as exc:
        parser.exit(2, "生成中止，请检查原材料、内核或网络环境 (" + type(exc).__name__ + ")\n")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
