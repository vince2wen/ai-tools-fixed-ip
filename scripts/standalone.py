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
import services as registry
from regions import CODES, label as region_label, upstream_region
from standalone_probe import measure, verify
from live import ensure

GROUPS = registry.DEFAULT.groups
CORE = Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
ECHO = "https://api.ipify.org/"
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
    # Keep the actual addresses out of the report.
    expected: dict
    report: dict
    device: str
    hosts: dict


def network_dns(source, device=None):
    # Carry only resolvers, never import listeners, policies, hosts or hooks.
    dns = source.get("dns") or {}
    bootstrap = [
        str(ipaddress.IPv4Address(s))
        for s in dns.get("default-nameserver", [])
        if isinstance(s, str) and re.fullmatch(r"[0-9.]+", s) and ipaddress.IPv4Address(s).is_global
    ]
    bootstrap = bootstrap or ["223.5.5.5", "119.29.29.29"]

    suffix = "#" + device if device else ""

    def resolvers_for(kind):
        resolvers = [
            v
            for v in dns.get(kind, [])
            if isinstance(v, str) and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[^#\s]*", v)
        ]
        return [v + suffix for v in resolvers]

    normal = resolvers_for("nameserver") or [v + suffix for v in bootstrap]
    return {
        "enable": True,
        "ipv6": False,
        "use-hosts": False,
        "use-system-hosts": False,
        "default-nameserver": bootstrap,
        "proxy-server-nameserver": resolvers_for("proxy-server-nameserver") or normal[:],
        "nameserver": normal,
    }


def selection(use, available=None, catalog=registry.DEFAULT):
    """One ordered set of countries per menu. Both Google AI products share a menu."""
    if use is None:
        use = [key for key, _, defaults in catalog.groups.values() if defaults]
    selected = {}
    ensure(use, "至少选择一项服务")
    for item in use:
        key, sep, value = item.partition("=")
        key = catalog.aliases.get(key.casefold(), key.casefold())
        for label, (group, services, defaults) in catalog.groups.items():
            if key != group and key not in services:
                continue
            regions = [r.strip().upper() for r in value.split(",")] if sep else defaults
            if not sep and available is not None and not set(defaults).intersection(available):
                alternatives = sorted(available - ({"HK"} if group in ("openai", "claude") else set()))
                ensure(len(alternatives) == 1, label + " 没有可用的默认地区，请指定出口地区")
                regions = alternatives
            ensure(
                set(regions) <= CODES and len(regions) == len(set(regions)),
                label + " 需要不重复的两位国家或地区代码",
            )
            ensure(regions, label + " 请指定地区")
            enabled = services if group == key else [key]
            _, prior, priority = selected.get(label, (group, [], regions))
            ensure(priority == regions, "Antigravity 和 Gemini 共用菜单，请选择相同的出口地区")
            ensure(not set(prior).intersection(enabled), "同一服务只能选择一次")
            selected[label] = group, prior + enabled, regions
            break
        else:
            raise live.Stop("请核对所选软件名称")
    catalog.check_selection(selected)
    return selected


def available_regions(cat):
    return CODES.intersection(
        (e["region"] for e in cat["exits"].values()),
        (f["region"] for f in cat["fronts"].values()),
    )


def settings(cat, device, selected, catalog=registry.DEFAULT):
    available = available_regions(cat)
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
        targets=[catalog.target(s) for s in catalog.items if s in enabled],
        fronts=fronts,
        daily=fronts,
        subscription_tls="original",
    )
    cat["service_ids"] = sorted(enabled)
    cfg["interface-name"] = device
    live.validate(cat, cfg)
    for f in fronts:
        cat["fronts"][f]["proxy"]["interface-name"] = device
    return cfg


def inventory(folder, front_regions=None):
    """Reject a provider reference or a names-only list before any network request."""
    incomplete = "请提供含完整节点信息的本地 Clash 导出文件"
    try:
        cat = live.catalog(folder, region_for_node=upstream_region)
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
    ensure(
        all(e["region"] in CODES or e["region"] == "ZZ" for e in cat["exits"].values()),
        "请核对固定 IP 列表中的两位地区代码",
    )
    for entry in front_regions or []:
        alias, _, code = entry.upper().partition("=")
        front = cat["fronts"].get(alias)
        ensure(front and front["region"] == "ZZ" and code in CODES, "请仅为未知节点补充地区，如 F1=JP")
        front["region"] = code
    # The shared v2 test/ranking code otherwise applies its own fixed HK exclusion.
    cat["user_regions"] = True
    return cat


def generate(
    folder, device, *, measure=measure, core=None, use=None, front_regions=None, bind_interface=False,
    catalog=registry.DEFAULT,
):
    ensure(re.fullmatch("en[0-9]+", device), "请核对物理网络接口")
    cat = inventory(folder, front_regions)
    source = yaml.safe_load(live.read(folder / "nodes.yaml"))
    selected = selection(use, available_regions(cat), catalog)
    cfg = settings(cat, device, selected, catalog)
    warnings = [
        menu + " 选择了香港，请核对服务和账号的可用地区，建议优先使用其他可用地区。"
        for menu, (key, _, regions) in selected.items()
        if key in ("openai", "claude") and "HK" in regions and "HK" in cfg["regions"]
    ]
    samples, daily = measure(cat, cfg, network_dns(source, device), core)
    daily = [f for f in daily if f in cfg["daily"]]
    ensure(daily, "没有可用日常线路")
    plans = live.rank(cat, cfg, samples)
    missing = [label for label, (key, _, _) in selected.items() if plans[key]["blocked"]]
    ensure(not missing, "没有通过验证的线路，未生成文件：" + "、".join(missing))
    dns = network_dns(source, device if bind_interface else None)
    result = render(cat, cfg, dns, plans, daily, len(samples), selected, bind_interface, catalog)
    result.report["warnings"] = warnings
    return result


def render(cat, cfg, dns, plans, daily, count, selected, bind_interface, catalog):
    proxies, groups, expected, pools = {}, {}, {}, {}
    health = live.health_url(cfg)

    def relay(f):
        row = cat["fronts"][f]
        name = region_label(row["region"]) + " 中转 " + f
        proxies[name] = dict(row["proxy"], name=name)
        if not bind_interface:
            proxies[name].pop("interface-name", None)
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
    for region in cfg["regions"]:
        label = region_label(region)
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
        # Antigravity and Gemini share one API host and always share this selector.
        matches = live.service_rules({key: plan}, catalog.domains)
        rules.extend(rule.replace("FixedIP/" + key, menu) for rule in dict.fromkeys(matches))
    everyday = [relay(f) for f in daily]
    select("日常上网", [pool("自动优选", everyday[:3])] + everyday)
    rules.extend(["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,日常上网"])
    profile = {
        "mode": "rule",
        "mixed-port": 7890,
        "allow-lan": False,
        "ipv6": False,
        "dns": dns,
        # A provider may use a gateway whose address differs from the public IP.
        # Retain a comparison value in the single export, never guess from server.
        "x-fixed-ip-sha256": {name: live.digest(ip.encode()) for name, ip in expected.items()},
        "proxies": list(proxies.values()),
        "proxy-groups": sorted(groups.values(), key=lambda g: g["type"] != "select"),
        "rules": rules,
    }
    custom = catalog.subset(selected)
    if custom:
        profile[registry.EXTENSION] = custom
    if bind_interface:
        profile["interface-name"] = cfg["interface-name"]
    else:
        profile["tun"] = {"auto-detect-interface": True}
    raw = yaml.safe_dump(profile, sort_keys=False, allow_unicode=True, width=4096).encode()
    hosts = {
        menu: [host for s in services for host in catalog.hosts[s]]
        for menu, (_, services, _) in selected.items()
    }
    hosts.update({"日常上网": ["www.gstatic.com"], "DIRECT": ["www.baidu.com"]})
    return Profile(raw, expected, report, cfg["interface-name"], hosts)


def publish(path, data):
    """Atomic create-only delivery. Never overwrite a previous private export."""
    with tempfile.NamedTemporaryFile(dir=path.parent) as staging:
        staging.write(data)
        staging.flush()
        os.fsync(staging.fileno())
        os.link(staging.name, path)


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
        codes = [r.strip().upper() for r in regions.split(",")]
        if len(codes) == 1:
            codes *= len(rows)
        ensure(
            len(codes) == len(rows) and set(codes) <= CODES,
            "请提供一个共同地区，或按列表顺序标明每条固定 IP 的地区",
        )
        live.save(
            temp / "regions.json",
            live.encode([dict(line=n, region_label=r) for n, r in zip(rows, codes)]),
        )


def scan(folder, *, front_regions=None, **paths):
    from collections import Counter

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        materials(work, folder=folder, **paths)
        cat = inventory(work, front_regions)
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
        available=sorted(available_regions(cat)),
        unlabeled_fronts=[f for f, node in cat["fronts"].items() if node["region"] == "ZZ"],
        unlabeled_lines=[
            i for i, row in zip(numbers, rows) if (row.get("region_label") or "ZZ").upper() == "ZZ"
        ],
    )


def build(
    folder,
    output,
    device,
    core,
    geo,
    *,
    measure=measure,
    validate=verify,
    use=None,
    paths=None,
    front_regions=None,
    bind_interface=False,
    custom_file=None,
    domains=None,
    library=None,
):
    for directory in (folder, output.parent, library.parent if library else None):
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
    if library:
        ensure(library.name == "services.local.json" and not library.is_symlink()
               and library.resolve() != output.resolve(), "请使用独立的私有规则库 services.local.json")
    catalog, cached = registry.load_catalog(custom_file, domains, library)
    # Snapshot only these files. Old settings, profiles and observations are never consulted.
    with tempfile.TemporaryDirectory() as temp:
        materials(Path(temp), folder=folder, **(paths or {}))
        profile = generate(
            Path(temp),
            device,
            measure=measure,
            core=core,
            use=use,
            front_regions=front_regions,
            bind_interface=bind_interface,
            catalog=catalog,
        )
    verified = validate(profile, core, geo, ECHO, profile.hosts)
    publish(output, profile.yaml)
    if library:
        added = yaml.safe_load(profile.yaml).get(registry.EXTENSION, {})
        if added:
            try:
                current = live.load(library) if library.exists() else {}
                ensure(current == cached, "规则库已更新")
                live.save(library, live.encode({**cached, **added}))
            except (OSError, ValueError, live.Stop):
                profile.report["warnings"].append("配置已生成，但未能保存本地规则，请保留自定义规则文件")
    return dict(profile.report, **verified, device=device, bound_interface=bind_interface)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, help="原始材料所在的私有目录")
    parser.add_argument("--domain", action="append", help="仅匹配指定域名，如 tool=api.example.org")
    parser.add_argument("--custom", type=Path, help="本次自定义工具 JSON")
    parser.add_argument("--library", type=Path, help="仅本人可访问的 services.local.json")
    parser.add_argument("--list-services", action="store_true", help="离线列出可选工具")
    parser.add_argument("--nodes", type=Path)
    parser.add_argument("--fixed", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--regions", help="一个共同地区或逐条地区，如 SG,SG,HK")
    parser.add_argument("--front-region", action="append", help="补充未知节点的地区，如 F1=JP，可重复")
    parser.add_argument("--bind-interface", action="store_true", help="导出时固定使用当前物理网卡")
    parser.add_argument("--scan", action="store_true", help="仅离线清点")
    parser.add_argument(
        "--use",
        action="append",
        metavar="SERVICE[=REGIONS]",
        help="可重复，如 openai=SG,US 或 gemini=HK",
    )
    parser.add_argument("--output", type=Path, help="写入新 YAML，不覆盖已有文件")
    parser.add_argument("--core", type=Path, default=CORE)
    parser.add_argument(
        "--geo-dir",
        type=Path,
        default=Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
    )
    args = parser.parse_args()
    os.umask(0o077)
    paths = dict(nodes=args.nodes, fixed=args.fixed, labels=args.labels, regions=args.regions)
    try:
        if args.list_services:
            catalog, _ = registry.load_catalog(args.custom, args.domain, args.library)
            print(json.dumps({k: dict(menu=v["menu"], aliases=v.get("aliases", []))
                              for k, v in catalog.items.items()}, ensure_ascii=False))
            return
        ensure(not (args.custom or args.domain) or args.use, "请指定自定义工具和地区")
        if args.scan:
            print(
                json.dumps(
                    scan(args.folder, front_regions=args.front_region, **paths), ensure_ascii=False
                )
            )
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
            custom_file=args.custom,
            domains=args.domain,
            library=args.library,
            paths=paths,
            front_regions=args.front_region,
            bind_interface=args.bind_interface,
        )
    except live.Stop as exc:
        parser.exit(2, str(exc) + "\n")
    except Exception as exc:
        parser.exit(2, "生成中止，请检查原材料、内核或网络环境 (" + type(exc).__name__ + ")\n")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
