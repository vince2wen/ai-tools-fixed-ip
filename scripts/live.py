"""Private v2 workflow. Only explicitly approved operations may reload or probe."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import platform
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import yaml

import bench_mihomo
from inventory import upstream_region
from preview import evaluate, unique_keys, unique_strings
from preview_config import DOMAINS
import probe


class Stop(Exception):
    """Only messages written here may appear on stdout/stderr."""


def ensure(ok, reason):
    if not ok:
        raise Stop(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(
        value, sort_keys=True, allow_nan=False, ensure_ascii=False, separators=(",", ":")
    ).encode()


def read(path):
    ensure(path.is_file() and not path.is_symlink(), "缺少文件或路径为符号链接")
    return path.read_bytes()


def load(path):
    return json.loads(read(path).decode("utf-8-sig"), object_pairs_hook=unique_keys)


def save(path, data):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def fixed_rows(folder):
    labels = folder / "regions.json"
    meta = {row["line"]: row for row in load(labels)} if labels.exists() else {}
    csv_path = folder / "static.csv"
    plain = folder / "static-socks5.txt"
    ensure(not (csv_path.exists() and plain.exists()), "请选择一份静态代理列表")
    if csv_path.exists():
        yield from csv.DictReader(io.StringIO(read(csv_path).decode("utf-8-sig")))
        return
    for i, line in enumerate(read(plain).decode("utf-8-sig").splitlines(), 1):
        if line.strip():
            parts = line.strip().split(":", 3)
            ensure(len(parts) == 4, "代理列表格式错误，行号 %d" % i)
            yield dict(
                meta.get(i, {}), server=parts[0], port=parts[1], username=parts[2], password=parts[3]
            )


def catalog(folder, *, region_for_node=upstream_region):
    source = yaml.safe_load(read(folder / "nodes.yaml"))
    fronts, exits, seen, ips = {}, {}, set(), set()
    for index, node in enumerate(source.get("proxies", []), 1):
        if node.get("dialer-proxy") or node.get("type") not in (
            "anytls",
            "socks5",
            "http",
            "ss",
            "trojan",
            "vmess",
            "vless",
        ):
            continue
        if any(k in node for k in ("plugin", "plugin-opts", "private-key", "certificate")):
            continue
        f = "F%d" % index
        proxy = dict(node)
        proxy.pop("name")
        if "skip-cert-verify" in proxy:
            proxy["skip-cert-verify"] = False
        region = region_for_node(node["name"].encode("utf-16", "surrogatepass").decode("utf-16"))
        fronts[f] = {
            "proxy": proxy,
            "region": region if region != "unknown" else "ZZ",
            "strict_copy": node.get("skip-cert-verify") is True,
        }
        try:
            address = str(ipaddress.ip_address(proxy["server"]))
        except ValueError:
            continue
        fronts[f]["tcp_endpoint"] = {"address": address, "port": proxy["port"]}
    if not any((folder / name).exists() for name in ("static.csv", "static-socks5.txt")):
        return {"fronts": fronts, "exits": {}}
    for n, row in enumerate(fixed_rows(folder), 1):
        server = row["server"]
        expected = str(ipaddress.ip_address(row.get("expected") or server))
        region = (row.get("region_label") or "ZZ").upper()
        kind = row.get("protocol") or "socks5"
        ensure(
            re.fullmatch("[A-Z]{2}", region)
            and kind in ("socks5", "http")
            and 0 < int(row["port"]) < 65536
            and server
            and row["username"]
            and row["password"],
            "静态代理字段错误，记录 %d" % n,
        )
        proxy = dict(
            type=kind,
            server=server,
            port=int(row["port"]),
            udp=False,
            username=row["username"],
            password=row["password"],
        )
        entry = dict(region=region, expected=expected, proxy=proxy)
        if encode(entry) in seen:
            continue
        seen.add(encode(entry))
        # Keep the same alias after reordering the list. Never identify an exit by region alone.
        alias = region + "-" + digest(expected.encode())[:8].upper()
        ensure(
            expected not in ips and alias not in exits,
            "同一预期出口存在多组认证或地区冲突，请先选择使用哪一组",
        )
        ips.add(expected)
        exits[alias] = entry
    return {"fronts": fronts, "exits": exits}


def summary(catalog):
    fs = catalog["fronts"]
    return {
        "fronts": len(fs),
        "by_region": dict(Counter(f["region"] for f in fs.values())),
        "strict_tls_copies": sum(f["strict_copy"] for f in fs.values()),
        "subscription_tls_candidates": [
            f for f, v in fs.items() if v["strict_copy"] and not v["proxy"].get("fingerprint")
        ],
        "front_regions": {k: v["region"] for k, v in fs.items()},
        "exits": {k: v["region"] for k, v in catalog["exits"].items()},
    }


def inherited_fronts(cat, cfg, active=None):
    """Resolve only source exceptions. Older plans retain their exact allowlist."""
    requested = cfg.get("subscription_tls", [])
    if requested == "original":
        return sorted(
            name
            for name, front in cat["fronts"].items()
            if (active is None or name in active)
            and front["strict_copy"]
            and not front["proxy"].get("fingerprint")
        )
    unique_strings(requested)
    return sorted(requested)


def validate(cat, cfg):
    services = set(cat.get("service_ids", DOMAINS))
    ensure(
        set(cfg)
        <= {
            "groups",
            "regions",
            "approved",
            "targets",
            "echo",
            "daily",
            "cross_region",
            "fronts",
            "exits",
            "override_indices",
            "interface-name",
            "front_regions",
            "health_url",
            "subscription_tls",
            "network",
            "speed",
            "keep_routes",
            "handoff_port",
        },
        "未知设置或模拟数据，拒绝进入真实流程",
    )
    ensure(cfg["groups"] or cfg.get("daily"), "请选择服务")
    ensure(re.fullmatch(r"https://[a-zA-Z0-9.:/_-]+", health_url(cfg)), "健康检测需要 HTTPS 地址")
    ensure(cfg.get("network", "keep") in ("keep", "migrate"), "请选择保留旧网络或迁移")
    ensure(cfg.get("speed", "quick") in ("quick", "full"), "测速模式无效")
    ensure(
        type(cfg.get("keep_routes", 3)) is int and 3 <= cfg.get("keep_routes", 3) <= 5,
        "每组每出口保留 3 到 5 条",
    )
    if "handoff_port" in cfg:
        ensure(
            cfg.get("network") == "migrate"
            and cfg.get("daily")
            and type(cfg["handoff_port"]) is int
            and 0 < cfg["handoff_port"] < 65536,
            "只有明确迁移日常流量才可替换本地 TUN 转发",
        )
    requested = inherited_fronts(cat, cfg)
    ensure(set(requested) <= cat["fronts"].keys(), "沿用证书设置的前置不存在，请重新清点")
    for alias, front in cat["fronts"].items():
        proxy = front["proxy"]
        if alias in requested:
            ensure(
                front["strict_copy"] and not proxy.get("fingerprint"),
                "仅允许沿用原本跳过校验且没有证书指纹的前置设置",
            )
        if "skip-cert-verify" in proxy:
            proxy["skip-cert-verify"] = alias in requested
    used = set()
    for name, group in cfg["groups"].items():
        ensure(
            "selected" not in group or group["selected"] in cat["exits"], "指定出口不存在，请重新选择"
        )
        ensure(
            re.fullmatch("[a-z][a-z0-9-]{0,23}", name) and set(group) <= {"services", "selected"},
            "检查服务组别名和字段",
        )
        items = group["services"]
        unique_strings(items)
        ensure(items and used.isdisjoint(items) and set(items) <= services, "服务不存在或重复分组")
        used.update(items)
    for f, r in cfg.get("front_regions", {}).items():
        ensure(f in cat["fronts"] and re.fullmatch("[A-Z]{2}", r), "检查前置地区")
        cat["fronts"][f]["region"] = r
    for key in ("fronts", "exits", "daily", "regions"):
        values = cfg.get(key, [])
        unique_strings(values)
        if key != "regions":
            ensure(
                set(values) <= cat["exits" if key == "exits" else "fronts"].keys(),
                "节点别名已变化，请重新清点",
            )
    for f, e in cfg.get("cross_region", []):
        ensure(f in cat["fronts"] and e in cat["exits"], "未知跨区组合")
    if not used:
        return
    ensure(cat["exits"], "未发现静态代理材料，无法固定出口")
    for region, allowed in cfg["approved"].items():
        unique_strings(allowed)
        ensure(re.fullmatch("[A-Z]{2}", region) and set(allowed) <= services, "检查地区资格")
    ensure(
        all(not t["url"].split("/")[2].endswith(".example") for t in cfg["targets"]),
        "示例探测地址不可用于实测，请先核对端点与响应标记",
    )
    ensure({t["name"] for t in cfg["targets"]} == used, "选中服务与探测目标必须对应")
    probe.validate(
        {
            "local_auth": "test:test",
            "echo": cfg["echo"],
            "targets": cfg["targets"],
            "pairs": [{"name": "check", "port": 1, "expected": "192.0.2.1"}],
        }
    )


def batches(cat, cfg):
    validate(cat, cfg)
    if not cfg["groups"]:
        return
    for e in cfg.get("exits", cat["exits"]):
        exit_def = cat["exits"][e]
        region = exit_def["region"]
        if region not in cfg["regions"] or region == "ZZ":
            continue
        targets = [
            t
            for t in cfg["targets"]
            if t["name"] in cfg["approved"].get(region, [])
            and not (region == "HK" and t["name"] == "openai" and not cat.get("user_regions"))
        ]
        if not targets:
            continue
        fronts = [
            f
            for f in cfg.get("fronts", cat["fronts"])
            if cat["fronts"][f]["region"] == region or [f, e] in cfg.get("cross_region", [])
        ]
        for start in range(0, len(fronts), 12):
            batch = dict(
                cat,
                targets=targets,
                echo=cfg["echo"],
                pairs=[[f, e] for f in fronts[start : start + 12]],
            )
            if cfg.get("interface-name"):
                batch["interface-name"] = cfg["interface-name"]
            yield batch


def identity(batch, f, e):
    return digest(
        encode(
            [
                platform.node(),
                batch["fronts"][f],
                batch["exits"][e],
                batch.get("interface-name"),
                batch["echo"],
                batch["targets"],
            ]
        )
    )


def record(batch, sample):
    return dict(sample, at=int(time.time()), identity=identity(batch, sample["front"], sample["exit"]))


def fresh(batch, row):
    return 0 <= time.time() - row["at"] <= 86400 and row["identity"] == identity(
        batch, row["front"], row["exit"]
    )


def rank(cat, cfg, observations):
    validate(cat, cfg)
    if not cfg["groups"]:
        return {}
    evidence = {(row["front"], row["exit"]): row for row in observations}
    data = dict(
        cat,
        regions=cfg["regions"],
        samples=[],
        as_of=int(time.time()),
        valid_for=86400,
        cross_region=cfg.get("cross_region", []),
    )
    data["fronts"] = {f: dict(v, version=1) for f, v in cat["fronts"].items()}
    data["exits"] = {
        e: dict(v, version=1, approved=cfg["approved"].get(v["region"], []))
        for e, v in cat["exits"].items()
    }
    for batch in batches(cat, cfg):
        for f, e in batch["pairs"]:
            row = evidence.get((f, e))
            if row and fresh(batch, row):
                data["samples"].append(dict(row, versions=[1, 1]))
    results = {name: evaluate(data, group) for name, group in cfg["groups"].items()}
    for result in results.values():
        for fs in result["routes"].values():
            del fs[cfg.get("keep_routes", 3) :]
    return results


def health_url(cfg):
    return cfg.get("health_url", "https://www.gstatic.com/generate_204")


def daily_batch(cat, cfg):
    plan = dict(
        fronts={f: cat["fronts"][f] for f in cfg["daily"]},
        daily=cfg["daily"],
        pairs=[],
        exits={},
        targets=[],
        echo=health_url(cfg),
    )
    if cfg.get("interface-name"):
        plan["interface-name"] = cfg["interface-name"]
    return plan


def tls_review(cat, cfg):
    pairs = [pair for batch in batches(cat, cfg) for pair in batch["pairs"]]
    active = {f for f, _ in pairs} | set(cfg.get("daily", []))
    requested = inherited_fronts(cat, cfg, active)
    ensure(set(requested) <= active, "沿用订阅设置的前置必须在本次实际测速范围内")
    report = {
        "pairs": len(pairs),
        "exits": dict(Counter(e for f, e in pairs)),
        "daily": cfg.get("daily", []),
        "subscription_tls": requested,
        "front_count": len(active),
        "subscription_tls_candidates": sorted(
            active.intersection(summary(cat)["subscription_tls_candidates"])
        ),
    }
    if requested:
        # Bind consent to the actual routes, not just positional F numbers.
        scope = [
            platform.node(),
            cfg,
            pairs,
            {f: cat["fronts"][f] for f in requested},
            {e: cat["exits"][e] for f, e in pairs if f in requested},
        ]
        report["tls_review_id"] = digest(encode(scope))[:20]

    return report


def measure(folder, cat, cfg, core, repeat, approval=None):
    review = tls_review(cat, cfg)
    allowed = set(review["subscription_tls"])
    ensure(
        approval == review.get("tls_review_id"),
        "请重新运行 check 后使用本次检查编号 --review-id（兼容 --accept-subscription-tls）",
    )
    path = folder / "observations.json"
    cache = load(path) if path.exists() else []
    rows = {(row["front"], row["exit"]): row for row in cache}
    daily = {}
    if cfg.get("daily"):
        batch = daily_batch(cat, cfg)
        daily = bench_mihomo.execute(batch, core, 3, allowed_tls=allowed)
        save(
            folder / "daily.json",
            encode(dict(at=int(time.time()), identity=digest(encode(batch)), results=daily)),
        )
    ensure(review["pairs"] or daily, "无合格组合，请核对同区前置、出口和服务资格")
    limit = cfg.get("keep_routes", 3)
    full = cfg.get("speed") == "full"
    tested = 0
    pending = {}
    for batch in batches(cat, cfg):
        e = batch["pairs"][0][1]
        if e not in pending:
            pending[e] = dict(batch, pairs=[])
        pending[e]["pairs"].extend(batch["pairs"])
    cached = 0
    if repeat:
        for batch in pending.values():
            for pair in batch["pairs"]:
                rows.pop(tuple(pair), None)
        save(path, encode(list(rows.values())))
    for e, batch in pending.items():
        candidates = []
        for f, _ in batch["pairs"]:
            if (f, e) in rows and fresh(batch, rows[f, e]):
                cached += 1
            else:
                candidates.append([f, e])

        def quality(pair):
            r = daily.get(pair[0], {})
            return -r.get("passed", 0), r.get("median_ms") or float("inf")

        candidates.sort(key=quality)
        targets = {t["name"] for t in batch["targets"]}
        relevant = [name for name, g in cfg["groups"].items() if set(g["services"]) <= targets]
        while candidates:
            size = 12
            if not full and relevant:
                current = rank(cat, cfg, list(rows.values()))
                size = max((limit - len(current[n]["routes"].get(e, [])) for n in relevant), default=0)
                if not size:
                    break
            part, candidates = candidates[:size], candidates[size:]
            for item in bench_mihomo.execute(dict(batch, pairs=part), core, 3, allowed_tls=allowed):
                rows[item["front"], item["exit"]] = record(batch, item)
                tested += 1
            save(path, encode(list(rows.values())))
    return {
        **review,
        "results": rank(cat, cfg, list(rows.values())),
        "daily": daily,
        "tested": tested,
        "cached_pairs": cached,
        "untested": review["pairs"] - tested - cached,
    }


def service_rules(groups, domains_by_service=DOMAINS):
    rules = []
    for name, g in groups.items():
        menu = "FixedIP/" + name
        for service in g["services"]:
            for kind, domains in domains_by_service[service].items():
                for domain in domains:
                    match = kind + "," + domain
                    rules.extend(["AND,((NETWORK,UDP),(" + match + ")),REJECT", match + "," + menu])
    return rules


def extension(cat, cfg, groups, original=None, overrides=()):
    ensure(not any(g["blocked"] for g in groups.values()), "存在未通过的组，请补测或缩小服务范围")
    health = health_url(cfg)
    proxies, menus = {}, {}
    ns = "FixedIP/"

    def upstream(f):
        name = ns + "Front/" + f
        proxies[name] = dict(cat["fronts"][f]["proxy"], name=name)
        if cfg.get("interface-name"):
            proxies[name]["interface-name"] = cfg["interface-name"]
        return name

    def auto(name, paths):
        menus[name] = dict(
            name=name,
            type="url-test",
            proxies=paths,
            url=health,
            interval=7200,
            tolerance=50,
            lazy=True,
            hidden=True,
            **{"expected-status": 204}
        )
        return name

    def choice(e, fs):
        paths = []
        for f in fs:
            key = ns + e + "/" + f
            proxies[key] = dict(cat["exits"][e]["proxy"], name=key, **{"dialer-proxy": upstream(f)})
            paths.append(key)
        if len(paths) == 1:
            return paths[0]
        return auto(ns + e + "/" + digest(encode(sorted(fs)))[:8], paths)

    for name, g in groups.items():
        menu = ns + name
        order = [g["selected"]] + [e for e in g["routes"] if e != g["selected"]]
        choices = [choice(e, g["routes"][e]) for e in order]
        menus[menu] = dict(name=menu, type="select", proxies=choices)
    rules = service_rules(groups)
    if cfg.get("daily"):
        ensure(original and original not in ("REJECT", "PASS"), "日常优化需要唯一且可用的原兜底")
        paths = [upstream(f) for f in cfg["daily"]]
        best = auto(ns + "Best", paths)
        menus[ns + "Auto"] = dict(
            name=ns + "Auto",
            type="fallback",
            proxies=[best] + paths,
            url=health,
            interval=7200,
            hidden=True,
        )
        menus[ns + "Daily"] = dict(name=ns + "Daily", type="select", proxies=[ns + "Auto", original])
    payload = dict(
        proxies=list(proxies.values()),
        groups=list(menus.values()),
        rules=rules,
        daily=bool(cfg.get("daily")),
        original=original,
        overrides=list(overrides),
        handoff=cfg.get("handoff_port"),
    )
    template = read(Path(__file__).with_name("merge.js"))
    return template.replace(b"__FIXED_PAYLOAD__", encode(payload))


def expand(base, script, inspect=False):
    # Execute only our generated function, with input supplied as JSON via stdin.
    runner = """
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const run = require("vm").runInNewContext(input.source + "\\nmain",Object.create(null));
try { process.stdout.write(JSON.stringify(run(input.base))); }
catch(e) { process.stderr.write(e.message); process.exitCode=1; }
"""
    ret = subprocess.run(
        ["node", "-e", runner],
        input=encode({"source": script.decode(), "base": base}),
        timeout=10,
        capture_output=True,
    )
    if inspect and not ret.returncode:
        return []
    if ret.returncode and re.fullmatch(rb"conflicts=[0-9,]+", ret.stderr):
        if inspect:
            return [int(x) for x in ret.stderr.decode().split("=")[1].split(",")]
        raise Stop(
            "已有规则与目标域名重叠，请检查原规则编号 (从 0 起) " + ret.stderr.decode().split("=")[1]
        )
    ensure(not ret.returncode, "规则、菜单或原兜底冲突，已停止合并。检查目标域名和 include-all")
    return json.loads(ret.stdout)


def profile(root):
    directory = root / "profiles"
    index = yaml.safe_load(read(root / "profiles.yaml"))
    entries = {e["uid"]: e for e in index["items"]}
    active = entries[index["current"]]
    ensure(active["type"] in ("local", "remote") and not directory.is_symlink(), "请核对活动订阅")
    script_id = active.get("option", {}).get("script")
    ensure(script_id in entries and entries[script_id]["type"] == "script", "当前订阅缺少独立脚本槽")
    ensure(
        sum((e.get("option") or {}).get("script") == script_id for e in entries.values()) == 1,
        "多个配置共用脚本，不能自动改写",
    )

    def local(entry):
        path = directory / entry["file"]
        ensure(path.parent == directory and not path.is_symlink(), "扩展路径异常")
        return path

    slot = local(entries[script_id])
    ensure(
        slot.suffix == ".js"
        and slot.name != "Script.js"
        and sum(e.get("file") == slot.name for e in entries.values()) == 1,
        "需要独立且唯一的订阅脚本",
    )
    base = read(local(active))
    context = [digest(base), digest(read(root / "profiles.yaml"))]
    for kind in ("merge", "groups", "rules", "proxies"):
        uid = active["option"].get(kind)
        if uid:
            raw = read(local(entries[uid]))
            custom = yaml.safe_load(raw)
            ensure(
                not custom or (isinstance(custom, dict) and not any(custom.values())),
                "存在自定义合并项，请先在独立副本核对",
            )
            context.append(digest(raw))
    for entry in entries.values():
        if entry.get("file") in ("Script.js", "Merge.yaml"):
            raw = read(local(entry))
            if entry["file"] == "Script.js":
                ensure(empty_script(raw), "全局脚本可能改变分流，请在副本核对")
            else:
                ensure(set(yaml.safe_load(raw) or {}) <= {"profile"}, "全局合并项需要人工复核")
            context.append(digest(raw))
    return slot, json.loads(json.dumps(yaml.safe_load(base))), context


def empty_script(raw):
    text = re.sub(r"(?m)^\s*//[^\n]*", "", raw.decode("utf-8-sig"))
    compact = re.sub(r"\s+", "", text)
    return not compact or bool(
        re.fullmatch(r"functionmain\(config(?:,profileName)?\)\{returnconfig;?\}", compact)
    )


def journal(folder):
    path = folder / "change.json"
    return load(path) if path.exists() else {}


def inspect_base(base, cfg):
    rules = base.get("rules", [])
    ensure(
        base.get("mode", "rule").lower() == "rule"
        and rules
        and rules[-1].startswith("MATCH,")
        and not any(r.startswith("MATCH,") for r in rules[:-1]),
        "需规则模式和唯一末尾 MATCH",
    )
    locals_by_name = {
        p["name"]: p.get("port")
        for p in base.get("proxies", [])
        if p.get("server") in ("localhost", "127.0.0.1", "::1") and p.get("type") in ("http", "socks5")
    }
    tun_indices = [i for i, r in enumerate(rules) if re.search(r"IN-TYPE,\s*TUN,", r, re.I)]
    handoffs = [
        i
        for i in tun_indices
        if rules[i].startswith("IN-TYPE,TUN,") and rules[i].split(",", 2)[2] in locals_by_name
    ]
    if "handoff_port" in cfg:
        ensure(
            len(handoffs) == 1
            and tun_indices == handoffs
            and locals_by_name[rules[handoffs[0]].split(",")[2]] == cfg["handoff_port"],
            "原本地转发已变或不唯一，保留原网络",
        )
    payload = dict(rules=service_rules(cfg["groups"]), proxies=[], groups=[], overrides=[], daily=False)
    script = read(Path(__file__).with_name("merge.js")).replace(b"__FIXED_PAYLOAD__", encode(payload))
    conflicts = expand(base, script, inspect=True)
    tun = base.get("tun") or {}
    return dict(
        network=cfg.get("network", "keep"),
        overlap_indices=conflicts,
        local_tun_handoffs=handoffs,
        tun_rules=tun_indices,
        restricted_tun=bool(tun.get("route-address") or tun.get("route-address-set")),
        daily_may_bypass=bool(cfg.get("daily") and tun_indices and "handoff_port" not in cfg),
        replace_local_handoff="handoff_port" in cfg,
        complex_rules=any(re.search(r"RULE-SET|DOMAIN-REGEX|GEOSITE", r, re.I) for r in rules),
        changes_tun_routes=False,
    )


def preflight(folder, root):
    cfg = load(folder / "settings.json")
    cat = catalog(folder)
    review = tls_review(cat, cfg)
    slot, base, _ = profile(root)
    previous = read(slot)
    state = journal(folder)
    ensure(not state or state.get("target") == str(slot), "私有目录属于另一订阅")
    ensure(empty_script(previous) or state.get("new") == digest(previous), "已有自定义脚本，保留原文件")
    report = inspect_base(base, cfg)
    report["previous_selection"] = state.get("selected", {})
    report["changed_fronts"] = [
        f
        for f, old in state.get("fronts", {}).items()
        if f not in cat["fronts"] or digest(encode(cat["fronts"][f])) != old
    ]
    report["missing_exits"] = sorted(set(state.get("selected", {}).values()) - set(cat["exits"]))
    report["new_fronts"] = sorted(set(cat["fronts"]) - set(state["fronts"])) if "fronts" in state else []
    report["previous_inventory_known"] = "fronts" in state
    report["candidate_pairs"] = review["pairs"]
    report["cached_pairs"] = 0
    records = folder / "observations.json"
    if records.exists():
        cache = {(row["front"], row["exit"]): row for row in load(records)}
        report["cached_pairs"] = sum(
            1
            for batch in batches(cat, cfg)
            for pair in batch["pairs"]
            if tuple(pair) in cache and fresh(batch, cache[tuple(pair)])
        )
    report["first_pass_limit"] = (
        sum(min(n, cfg.get("keep_routes", 3)) for n in review["exits"].values())
        if cfg.get("speed", "quick") == "quick"
        else review["pairs"]
    )
    return report


def prepare(folder, root):
    cfg = load(folder / "settings.json")
    cat = catalog(folder)
    groups = rank(cat, cfg, load(folder / "observations.json") if cfg["groups"] else [])
    if cfg.get("daily"):
        samples = load(folder / "daily.json")
        ensure(
            samples["identity"] == digest(encode(daily_batch(cat, cfg)))
            and 0 <= time.time() - samples["at"] <= 86400,
            "日常节点变化或记录过期，请重新测试",
        )
        cfg["daily"] = sorted(
            (f for f in cfg["daily"] if samples["results"][f]["passed"] >= 2),
            key=lambda f: samples["results"][f]["median_ms"],
        )
        del cfg["daily"][cfg.get("keep_routes", 3) :]
        ensure(cfg["daily"], "没有通过检测的日常上网节点")
    included = set(cfg.get("daily", []))
    for group in groups.values():
        for aliases in group["routes"].values():
            included.update(aliases)
    slot, base, context = profile(root)
    previous = read(slot)
    state = journal(folder)
    ensure(
        not state or state.get("target") == str(slot),
        "该私有目录绑定了另一活动项，请切换回原订阅或使用独立材料目录",
    )
    managed = state.get("target") == str(slot) and state.get("new") == digest(previous)
    if managed:
        for name, group in groups.items():
            chosen = state.get("selected", {}).get(name)
            ensure(
                not chosen or group["selected"] == chosen or "selected" in cfg["groups"][name],
                "上次默认出口发生变化，请核对当前手选并明确 selected",
            )
    ensure(managed or empty_script(previous), "已有自定义脚本或脚本被编辑，保留原文件并停止")
    rules = base.get("rules", [])
    ensure(
        base.get("mode", "rule").lower() == "rule"
        and rules
        and rules[-1].startswith("MATCH,")
        and all(not r.startswith("MATCH,") for r in rules[:-1]),
        "需规则模式和唯一末尾 MATCH",
    )
    check = inspect_base(base, cfg)
    cfg.setdefault("override_indices", check["overlap_indices"])
    default = rules[-1].split(",", 1)[1]
    overrides = [
        rules[i] for i in cfg.get("override_indices", []) if type(i) is int and 0 <= i < len(rules) - 1
    ]
    ensure(len(overrides) == len(cfg.get("override_indices", [])), "规则编号错误")
    ext = extension(cat, cfg, groups, default, overrides)
    merged = expand(base, ext)
    ensure(expand(merged, ext) == merged, "扩展重复运行结果不一致")
    change = digest(encode([str(slot), context, digest(previous), digest(ext), cfg]))[:20]
    return {
        "fronts": {f: digest(encode(v)) for f, v in cat["fronts"].items()},
        "id": change,
        "slot": slot,
        "old": previous,
        "new": ext,
        "merged": merged,
        "unchanged": previous == ext,
        "report": {
            "groups": groups,
            "daily": cfg.get("daily", []),
            "override_indices": cfg.get("override_indices", []),
            "subscription_tls": sorted(included.intersection(inherited_fronts(cat, cfg))),
            "preflight": check,
            "previous_groups": sorted(state.get("selected", {})),
            "removed_groups": sorted(set(state.get("selected", {})) - set(groups)),
            "undo": state.get("id"),
            "added_rules": len(merged["rules"]) - len(rules),
            "added_proxies": len(merged["proxies"]) - len(base.get("proxies", [])),
            "action": "unchanged" if previous == ext else ("update" if managed else "install"),
        },
    }


def check_core(merged, core, root):
    ensure(core and Path(core).is_absolute(), "需指定已核实的内核绝对路径")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "profile.json"
        # Supply local geodata to the private core instead of downloading on each preview.
        for name in ("geoip.dat", "geosite.dat", "Country.mmdb", "ASN.mmdb"):
            source = root / name
            if source.is_file() and not source.is_symlink():
                save(Path(work) / name, read(source))
        save(path, encode(merged))
        result = subprocess.run(
            [core, "-t", "-d", work, "-f", str(path)],
            capture_output=True,
            env={"PATH": os.environ["PATH"], "HOME": work},
            timeout=45,
        )
        ensure(not result.returncode, "内核校验失败，请核对版本及地理数据依赖，未应用")


def install(folder, root, confirmation, core):
    plan = prepare(folder, root)
    ensure(plan["id"] == confirmation, "输入或活动配置已变化，请重新预览")
    if plan["unchanged"]:
        return {"status": "unchanged"}
    check_core(plan["merged"], core, root)
    path = plan["slot"]
    ensure(prepare(folder, root)["id"] == confirmation, "检查期间配置已变化")
    backup = folder / ("original-" + confirmation + ".bak")
    if not backup.exists():
        save(backup, plan["old"])
    ensure(read(backup) == plan["old"], "备份不匹配")
    entry = {
        "id": confirmation,
        "target": str(path),
        "fronts": plan["fronts"],
        "old": digest(plan["old"]),
        "selected": {name: g["selected"] for name, g in plan["report"]["groups"].items()},
        "new": digest(plan["new"]),
        "parent": journal(folder).get("id"),
    }
    save(folder / ("change-" + confirmation + ".json"), encode(entry))
    ensure(read(path) == plan["old"], "脚本发生并发变化")
    save(folder / "change.json", encode(entry))
    if read(path) != plan["old"]:
        raise Stop("提交前发现脚本已改变，保留用户内容")
    save(path, plan["new"])
    ensure(read(path) == plan["new"], "写入后读回内容不一致")
    return {"status": "pending-client-reload", "undo": confirmation}


def undo(folder, root, confirmation):
    state = journal(folder)
    ensure(
        re.fullmatch("[a-f0-9]{20}", confirmation) and state and state["id"] == confirmation,
        "撤销编号不匹配",
    )
    slot, _, _ = profile(root)
    ensure(str(slot) == state["target"], "活动配置已更换")
    backup = read(folder / ("original-" + confirmation + ".bak"))
    ensure(digest(backup) == state["old"], "备份已变更")
    current = digest(read(slot))
    ensure(current in (state["new"], state["old"]), "用户已修改脚本，保留当前文件")
    parent = state.get("parent")
    ensure(not parent or re.fullmatch("[a-f0-9]{20}", parent), "备份记录异常")
    restored = read(folder / ("change-" + parent + ".json")) if parent else b"{}"
    if current == state["new"]:
        save(slot, backup)
        ensure(read(slot) == backup, "备份恢复后读回不符")
    save(folder / "change.json", restored)
    return {"status": "restored-pending-client-reload"}


def runtime_report(plans, proxies, connections, since):
    """Check routing evidence; never report a host name, user path or credential."""
    from datetime import datetime

    result = {}
    for name, group in plans.items():
        menu = "FixedIP/" + name
        selector = proxies.get(menu, {})
        current = selector.get("now", "")
        e = current.split("/")[1] if current.startswith("FixedIP/") and current.count("/") == 2 else None
        paths = {"FixedIP/" + e + "/" + f for f in group["routes"].get(e, [])} if e else set()
        inner = proxies.get(current, {})
        candidates = set(inner.get("all", [current]))
        known = bool(paths and candidates and candidates <= paths)
        row = {
            "menu_loaded": bool(selector),
            "selection_verified": known,
            "selected": e if known else None,
            "as_planned": bool(known and group["selected"] == e),
            "services": {},
        }
        for service in group["services"]:
            good, wrong, unknown = 0, 0, 0
            processes = Counter()
            for c in connections:
                m = c["metadata"]
                host = m.get("host", "").lower().rstrip(".")
                if not any(
                    host == d or (kind == "DOMAIN-SUFFIX" and host.endswith("." + d))
                    for kind, domains in DOMAINS[service].items()
                    for d in domains
                ):
                    continue
                stamp = c.get("start", "").replace("Z", "+00:00")
                try:
                    stamp = re.sub(r"(\.\d{6})\d+", r"\1", stamp)
                    if datetime.fromisoformat(stamp).timestamp() < since:
                        continue
                except ValueError:
                    continue
                chain = c.get("chains", [])
                if (
                    not known
                    or menu not in chain
                    or current not in chain
                    or not paths.intersection(chain)
                ):
                    wrong += 1
                elif m.get("process"):
                    proc = Path(m["process"]).name.lower().removesuffix(".exe")
                    processes[
                        (
                            proc
                            if proc in ("codex", "claude", "chatgpt", "antigravity", "gemini")
                            else "other"
                        )
                    ] += 1
                    good += 1
                else:
                    unknown += 1
            row["services"][service] = {
                "matched": good,
                "unexpected": wrong,
                "unattributed": unknown,
                "processes": dict(processes),
                "application": "pending",
            }
        result[name] = row
    return result


def controller(root, socket_path):
    import http.client
    import socket

    ensure(
        socket_path
        and socket_path.is_socket()
        and not socket_path.is_symlink()
        and socket_path.stat().st_uid in (0, os.getuid()),
        "需核实本机内核的 Unix 套接字",
    )
    secret = yaml.safe_load(read(root / "clash-verge.yaml")).get("secret", "")

    class Controller(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.settimeout(4)
            self.sock.connect(str(socket_path))

    def get(endpoint, data=None):
        client = Controller("localhost")
        try:
            headers = {"Authorization": "Bearer " + secret}
            if data is None:
                client.request("GET", endpoint, headers=headers)
            else:
                ensure(
                    endpoint == "/configs?force=false" or endpoint.startswith("/proxies/"),
                    "不支持的控制操作",
                )
                headers["Content-Type"] = "application/json"
                client.request("PUT", endpoint, body=encode(data), headers=headers)
            resp = client.getresponse()
            if data is not None:
                ensure(resp.status == 204, "内核拒绝变更")
                return
            ensure(resp.status == 200, "读取控制器失败，请检查内核位置及授权")
            return json.load(resp)
        finally:
            client.close()

    return get


def verify(folder, root, socket_path, since):
    ensure(since and 0 < since <= time.time(), "请指定本次真实请求开始前的 Unix 时间")
    plan = prepare(folder, root)
    ensure(plan["unchanged"], "磁盘方案已变化或尚未写入，无法归属")
    get = controller(root, socket_path)
    ensure(get("/configs")["mode"].lower() == "rule", "内核没有使用规则模式")
    return runtime_report(
        plan["report"]["groups"],
        get("/proxies")["proxies"],
        get("/connections")["connections"] or [],
        since,
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument(
        "action", choices=["preflight", "scan", "check", "bench", "plan", "install", "undo", "verify"]
    )
    cli.add_argument("folder", type=Path, help="Private directory outside this repository")
    cli.add_argument("--verge-dir", type=Path)
    cli.add_argument("--core", type=Path)
    cli.add_argument("--confirm")
    cli.add_argument("--isolated-route-checked", action="store_true")
    cli.add_argument(
        "--accept-subscription-tls",
        "--review-id",
        metavar="TLS_REVIEW_ID",
        help="Bind the benchmark to the reviewed selection from check",
    )
    cli.add_argument("--repeat", action="store_true")
    cli.add_argument("--socket", type=Path)
    cli.add_argument("--service")
    cli.add_argument("--independent-route-checked", action="store_true")
    cli.add_argument("--since", type=int)
    args = cli.parse_args()
    os.umask(0o077)
    try:
        folder = args.folder.resolve(strict=True)
        ensure(
            folder.is_dir()
            and Path(__file__).resolve().parents[1] not in folder.parents
            and folder != Path(__file__).resolve().parents[1],
            "请使用仓库之外的私人目录",
        )
        if os.name == "posix":
            ensure(
                folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
                "材料目录必须仅当前用户可访问",
            )
        action = args.action
        if action in ("scan", "check", "bench"):
            cat = catalog(folder)
            if action == "scan":
                output = summary(cat)
                if args.verge_dir:
                    import handover

                    output["system_proxy"] = handover.system()
                    try:
                        _, base, _ = profile(args.verge_dir.resolve(strict=True))
                        output["routing"] = inspect_base(base, {"groups": {}})
                    except Stop as err:
                        output["profile_blocker"] = str(err)
            else:
                cfg = load(folder / "settings.json")
                if action == "check":
                    output = tls_review(cat, cfg)
                    previous = folder / "observations.json"
                    if previous.exists():
                        output["cached"] = rank(cat, cfg, load(previous))
                else:
                    ensure(
                        args.core and args.core.is_absolute() and args.isolated_route_checked,
                        "先核实前置路由不被现用代理再次接管，再指定内核与隔离检查标记",
                    )
                    if args.verge_dir:
                        inspected = preflight(folder, args.verge_dir.resolve(strict=True))
                        if cfg.get("network") == "migrate":
                            import handover

                            ensure(
                                handover.eligibility(handover.system(), cfg, inspected)
                                == "check-service-and-independent-route",
                                "当前系统代理或转发无法试切，先核实预检结果；保留现网时使用 keep",
                            )
                    elif cfg.get("network") == "migrate":
                        raise Stop("迁移前请指定 --verge-dir 并核对 preflight")
                    output = measure(
                        folder, cat, cfg, str(args.core), args.repeat, args.accept_subscription_tls
                    )
        else:
            ensure(args.verge_dir, "需要明确指定 Clash Verge 数据目录")
            root = args.verge_dir.resolve(strict=True)
            if action == "preflight":
                import handover

                output = preflight(folder, root)
                output["system_proxy"] = handover.system()
                output["proxy_trial"] = handover.eligibility(
                    output["system_proxy"], load(folder / "settings.json"), output
                )
            elif action == "plan":
                plan = prepare(folder, root)
                check_core(plan["merged"], args.core, root)
                output = dict(plan["report"], preview_id=plan["id"])
            elif action == "verify":
                output = verify(folder, root, args.socket, args.since)
            else:
                ensure(os.name == "posix" and args.confirm, "写入只支持已确认方案的 POSIX 环境")
                import protection

                if action == "install":
                    ensure(args.independent_route_checked, "先验证独立前置路径、旧 VPN 和恢复能力")
                    output = protection.launch(
                        folder, root, args.socket, args.service, args.confirm, args.core
                    )
                else:
                    with protection.lock(folder):
                        info = protection.state(folder)
                        if info and info["status"] not in ("restored", "blocked"):
                            ensure(
                                info["root"] == str(root) and info["change"] == args.confirm,
                                "恢复编号或客户端不匹配",
                            )
                            protection.recover(folder, info)
                            output = {"status": protection.state(folder)["status"]}
                        else:
                            output = undo(folder, root, args.confirm)
        print(json.dumps(output, ensure_ascii=False))
    except Stop as err:
        cli.exit(2, str(err) + "\n")
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OSError,
        csv.Error,
        yaml.YAMLError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as err:
        cli.exit(2, "操作中止，请检查私有输入、依赖和权限 (%s)\n" % type(err).__name__)


if __name__ == "__main__":
    sys.modules.setdefault("live", sys.modules[__name__])
    main()
