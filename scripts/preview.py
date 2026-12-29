"""Evaluate fixed-exit plans using synthetic, per-round observations only."""
import argparse
import json
import re
from pathlib import Path
from statistics import median

from preview_config import DOMAINS, render


def require(ok, reason="模拟数据格式错误"):
    if not ok:
        raise ValueError(reason)


def fields(obj, required, optional=""):
    require(isinstance(obj, dict) and set(required.split()) <= obj.keys()
            <= set((required + " " + optional).split()), "请检查必填字段，禁止附加真实配置或认证字段")


def unique_strings(values):
    require(isinstance(values, list) and all(isinstance(v, str) for v in values)
            and len(values) == len(set(values)), "列表应包含不重复的别名")


def positive(value):
    return type(value) is int and 0 < value < 2**53


def validate(data):
    fields(data, "simulation", "groups regions fronts exits samples daily cross_region as_of valid_for")
    require(data["simulation"] is True, "仅接受 simulation=true 的合成场景")
    missing = [text for key, text in (("fronts", "前置节点"), ("groups", "服务选择"),
                                      ("exits", "静态出口"), ("regions", "出口地区"),
                                      ("samples", "模拟轮次")) if not data.get(key)]
    if missing:
        return missing
    require(positive(data.get("as_of")) and positive(data.get("valid_for")), "缺少有效模拟时间")
    unique_strings(data["regions"])
    require(all(re.fullmatch("[A-Z]{2}", r) for r in data["regions"]))
    for key in ("fronts", "exits"):
        require(isinstance(data[key], dict))
        ids = set()
        for name, item in data[key].items():
            pattern = "F[1-9][0-9]{0,2}" if key == "fronts" else "[A-Z][A-Z0-9-]{0,11}"
            require(isinstance(name, str) and re.fullmatch(pattern, name), "请使用合成节点别名")
            fields(item, "id region version" + (" approved" if key == "exits" else ""))
            require(positive(item["id"]) and item["id"] <= 254 and item["id"] not in ids,
                    "节点或出口编号重复或超出范围")
            ids.add(item["id"])
            require(positive(item["version"]) and isinstance(item["region"], str)
                    and re.fullmatch("[A-Z]{2}", item["region"]))
            if key == "exits":
                unique_strings(item["approved"])
                require(set(item["approved"]) <= DOMAINS.keys())
    daily = data.get("daily", [])
    unique_strings(daily)
    require(set(daily) <= data["fronts"].keys(), "日常节点不存在")
    require(isinstance(data["groups"], dict))
    assigned = set()
    for name, group in data["groups"].items():
        require(isinstance(name, str) and re.fullmatch("[a-z][a-z0-9-]{0,23}", name))
        fields(group, "services", "selected")
        services = group["services"]
        unique_strings(services)
        require(services and set(services) <= DOMAINS.keys() and assigned.isdisjoint(services),
                "服务未知、缺失或重复分组")
        assigned.update(services)
        if "selected" in group:
            require(isinstance(group["selected"], str)
                    and re.fullmatch("[A-Z][A-Z0-9-]{0,11}", group["selected"]))

    def pair(f, e):
        require(isinstance(f, str) and isinstance(e, str)
                and f in data["fronts"] and e in data["exits"], "找不到对应前置或出口")

    require(isinstance(data.get("cross_region", []), list))
    for value in data.get("cross_region", []):
        require(isinstance(value, list) and len(value) == 2)
        pair(*value)
    require(isinstance(data["samples"], list))
    seen = set()
    for sample in data["samples"]:
        fields(sample, "front exit at versions rounds")
        f, e = sample["front"], sample["exit"]
        pair(f, e)
        require((f, e) not in seen, "同一条链的观测应放在一份轮次列表中")
        seen.add((f, e))
        versions = sample["versions"]
        require(positive(sample["at"]) and isinstance(versions, list)
                and len(versions) == 2 and all(positive(v) for v in versions))
        require(isinstance(sample["rounds"], list))
        for trial in sample["rounds"]:
            fields(trial, "echo ms")
            require(trial["echo"] is None or (isinstance(trial["echo"], str)
                                               and trial["echo"] in data["exits"]))
            require(isinstance(trial["ms"], dict) and trial["ms"].keys() <= DOMAINS.keys()
                    and all(positive(ms) for ms in trial["ms"].values()))
    return []


def exclusion(data, sample, services):
    f, e = sample["front"], sample["exit"]
    front, exit_def = data["fronts"][f], data["exits"][e]
    region = exit_def["region"]
    if region not in data["regions"] or region == "ZZ":
        return "地区未选择或未知"
    if region == "HK" and "openai" in services and not data.get("user_regions"):
        return "Codex 排除香港静态出口"
    missing = sorted(set(services) - set(exit_def["approved"]))
    if missing:
        return "未确认地区资格 " + ", ".join(missing)
    if front["region"] != region and [f, e] not in data.get("cross_region", []):
        return "未授权跨区前置"
    if sample["versions"] != [front["version"], exit_def["version"]]:
        return "线路定义已变更"
    if not 0 <= data["as_of"] - sample["at"] <= data["valid_for"]:
        return "验证时间无效或已过期"
    if any(r["echo"] not in (None, e) for r in sample["rounds"]):
        return "出口不符"
    return None


def score(rounds, services):
    # Count only simultaneous successes on the same chain.
    times = [max(r["ms"][s] for s in services) for r in rounds
             if r["echo"] and all(s in r["ms"] for s in services)]
    if len(rounds) < 3 or 3 * len(times) < 2 * len(rounds):
        return None
    return {"passed": len(times), "total": len(rounds), "median_ms": median(times)}


def evaluate(data, group):
    ranked, excluded, evidence = [], {}, {}
    services = group["services"]
    for sample in data["samples"]:
        front, exit_id = sample["front"], sample["exit"]
        reason = exclusion(data, sample, services)
        result = None if reason else score(sample["rounds"], services)
        if result is None:
            excluded[front + "/" + exit_id] = reason or "同轮通过不足"
        else:
            evidence[front + "/" + exit_id] = result
            rank = (-result["passed"] / result["total"], result["median_ms"])
            ranked.append((rank, exit_id, front))
    routes = {}
    for _, exit_id, front in sorted(ranked):
        routes.setdefault(exit_id, []).append(front)
    selected = group.get("selected", next(iter(routes), None))
    blocked = None
    if selected not in routes:
        blocked = "原选择不可用，请重新选择" if routes else "没有共同可用的线路，请核对材料或拆分服务"
        selected = None
    return {"services": services, "routes": routes, "selected": selected,
            "blocked": blocked, "excluded": excluded, "evidence": evidence}


def preview(data):
    missing = validate(data)
    if missing:
        return {"simulation": True, "missing": missing}
    groups = {name: evaluate(data, group) for name, group in data["groups"].items()}
    return {"simulation": True, "groups": groups, "config": render(data, groups),
            "daily": data.get("daily", []),
            "regions": {k: v["region"] for k, v in data["exits"].items()}}


def compare(before, after):
    """Compare menu choices and allowed chains, without treating latency noise as a change."""
    def menus(plan):
        result = {name: (g["services"], g["selected"], g["routes"])
                  for name, g in plan["groups"].items()}
        result["Daily"] = plan["daily"]
        return result

    a, b = menus(before), menus(after)
    return sorted(key for key in a.keys() | b.keys() if a.get(key) != b.get(key))


def report(plan, details=False):
    lines = ["离线模拟 · 仅使用虚构数据，未连接 Clash 或外部服务"]
    if "missing" in plan:
        return "\n".join(lines + ["还缺少 " + "、".join(plan["missing"])])
    lines.append("Codex 排除香港静态出口。Antigravity 可选香港，仍需确认账号及地区资格。")
    for name, group in plan["groups"].items():
        lines.append("\nAI/%s  ·  %s" % (name, ", ".join(group["services"])))
        if group["blocked"]:
            lines.append("  暂停分流 (REJECT) · " + group["blocked"])
        for exit_id, fronts in group["routes"].items():
            marker = "默认" if group["selected"] == exit_id else "可选"
            lines.append("  %s %s %s · %d 条线路" % (
                marker, plan["regions"][exit_id], exit_id, len(fronts)))
            for f in fronts:
                sample = group["evidence"][f + "/" + exit_id]
                lines.append(f"    {f}  {sample['passed']}/{sample['total']}  {sample['median_ms']} ms")
        if details or group["blocked"]:
            for pair, reason in sorted(group["excluded"].items()):
                lines.append("  跳过 %s · %s" % (pair, reason))
    lines.append("\n日常上网 · " + (", ".join(plan["daily"]) or "保留原选择器"))
    lines.append("固定出口只在同一 IP 内换线。多线路组间隔 120 分钟，容差 50 ms。")
    return "\n".join(lines)


def unique_keys(pairs):
    mapping = dict(pairs)
    require(len(mapping) == len(pairs), "JSON 字段重复")
    return mapping


def load_plan(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("无法读取模拟 JSON，请检查文件和编码") from None
    return preview(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("scenario", type=Path, help="synthetic scenario JSON")
    parser.add_argument("--format", choices=("report", "json", "config"), default="report")
    parser.add_argument("--details", action="store_true", help="explain excluded chains")
    parser.add_argument("--previous", type=Path, help="compare against another synthetic scenario")
    args = parser.parse_args()
    try:
        plan = load_plan(args.scenario)
        if args.previous:
            old = load_plan(args.previous)
            require("missing" not in old and "missing" not in plan, "缺少比较材料")
            plan["changed_menus"] = compare(old, plan)
        if args.format == "report":
            print(report(plan, args.details))
            if args.previous:
                print("菜单变动 · " + (", ".join(plan["changed_menus"]) or "无"))
        else:
            if args.format == "config":
                require("config" in plan, "材料不完整，无法生成模拟配置")
            payload = plan if args.format == "json" else plan["config"]
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1 if "missing" in plan or any(g["blocked"] for g in plan["groups"].values()) else 0
    except ValueError as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
