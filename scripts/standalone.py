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


def settings(cat, device):
    regions = {e["region"] for e in cat["exits"].values()} & REGIONS.keys()
    ensure(regions, "未发现可用地区的静态出口")
    fronts = [f for f, v in cat["fronts"].items() if v["region"] in regions]
    ensure(fronts, "未找到同区节点")
    cfg = dict(
        groups={key: dict(services=services) for key, services, _ in GROUPS.values()},
        regions=sorted(regions),
        approved={
            r: [s for _, services, allowed in GROUPS.values() if r in allowed for s in services]
            for r in regions
        },
        echo=ECHO,
        targets=[
            dict(name=s, url=url, method="GET", status=status, marker=marker)
            for s, (url, status, marker) in CHECKS.items()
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


def generate(folder, device, *, measure=measure, core=None):
    ensure(re.fullmatch("en[0-9]+", device), "请核对物理网络接口")
    cat = live.catalog(folder)
    dns = network_dns(yaml.safe_load(live.read(folder / "nodes.yaml")), device)
    cfg = settings(cat, device)
    ensure(any(r in cfg["regions"] for r in ("US", "SG")), "没有可供 OpenAI 使用的出口")
    samples, daily = measure(cat, cfg, dns, core)
    ensure(daily, "没有可用日常线路")
    plans = live.rank(cat, cfg, samples)
    missing = [label for label, (key, _, _) in GROUPS.items() if plans[key]["blocked"]]
    ensure(not missing, "没有通过验证的线路，未生成文件：" + "、".join(missing))
    return render(cat, cfg, dns, plans, daily, len(samples))


def render(cat, cfg, dns, plans, daily, count):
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
    for menu, (key, _, priority) in GROUPS.items():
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
    "OpenAI 出口": ["api.openai.com", "chatgpt.com"],
    "Claude 出口": ["api.anthropic.com", "claude.ai"],
    "Google AI 出口": [
        "antigravity.google",
        "cloudcode-pa.googleapis.com",
        "gemini.google.com",
        "generativelanguage.googleapis.com",
    ],
    "Google 搜索": ["www.google.com"],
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


def build(folder, output, device, core, geo, *, measure=measure, validate=verify):
    for directory in (folder, output.parent):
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
        for name in ("nodes.yaml", "static-socks5.txt", "regions.json"):
            live.save(Path(temp) / name, live.read(folder / name))
        profile = generate(Path(temp), device, measure=measure, core=core)
    verified = validate(profile, core, geo, ECHO, HOSTS)
    publish(output, profile.yaml)
    return dict(profile.report, **verified, device=device)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="三份原始材料所在的私有目录")
    parser.add_argument("--output", type=Path, required=True, help="写入新 YAML，不覆盖已有文件")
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
    try:
        ensure(
            all(
                (args.geo_dir / x).is_file() and not (args.geo_dir / x).is_symlink()
                for x in ("Country.mmdb", "geosite.dat")
            ),
            "请指定本机 geosite.dat 和 Country.mmdb 所在目录",
        )
        report = build(args.folder, args.output, primary_device(), args.core, args.geo_dir)
    except live.Stop as exc:
        parser.exit(2, str(exc) + "\n")
    except Exception as exc:
        parser.exit(2, "生成中止，请检查原材料、内核或网络环境 (" + type(exc).__name__ + ")\n")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
