"""Protect the Clash extension and running Mihomo during an explicitly approved reload."""

import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import sys
import time
from urllib.parse import quote

import handover
import live
from live import Stop, ensure, read, load, encode, save, digest

WINDOW = 120
ROUTING = ("rules", "proxies", "proxy-groups")
FINAL = {"committed", "restored", "blocked"}
LAUNCHER = "恢复原网络.command"


def state(folder):
    path = folder / "protection.json"
    return load(path) if path.exists() else {}


def report(folder, info, status):
    info["status"] = status
    save(folder / "protection.json", encode(info))


@contextmanager
def lock(folder):
    fd = os.open(folder / "operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def capture(service):
    mac = handover.Mac(service)
    result = {"system": handover.system(), "service": service}
    for name, args in {
        "effective_proxy": ["/usr/sbin/scutil", "--proxy"],
        "dns": ["/usr/sbin/scutil", "--dns"],
        "vpn": ["/usr/sbin/scutil", "--nc", "list"],
        "interfaces": ["/usr/sbin/scutil", "--nwi"],
        "routes": ["/usr/sbin/netstat", "-rn"],
    }.items():
        result[name] = subprocess.check_output(args, text=True, stderr=subprocess.PIPE, timeout=6)
    for field in [
        *handover.PROXIES.values(),
        "proxybypassdomains",
        "dnsservers",
        "autoproxyurl",
        "proxyautodiscovery",
    ]:
        result[field] = mac.run("-get" + field, service)
    commands = subprocess.check_output(["/bin/ps", "-axo", "comm="], text=True, timeout=5)
    result["clients"] = sorted(
        {
            Path(x.strip()).name
            for x in commands.splitlines()
            if re.search("clash|mihomo|maomaoyun|vpn", x, re.I)
        }
    )
    return result


def menus(api):
    return {
        name: p["now"]
        for name, p in api("/proxies")["proxies"].items()
        if p.get("type") == "Selector" and p.get("now")
    }


def signature(api):
    config = api("/configs")
    ensure(config["mode"].lower() == "rule", "内核必须处于规则模式")
    rules = [(r.get("type"), r.get("payload"), r.get("proxy")) for r in api("/rules")["rules"]]
    return digest(encode([config.get("mixed-port"), (config.get("tun") or {}).get("enable"), rules]))


def select(api, choices):
    current = api("/proxies")["proxies"]
    for name, value in choices.items():
        if name in current and current[name].get("now") != value:
            ensure(value in current[name].get("all", []), "原手选项已失效")
            api("/proxies/" + quote(name, safe=""), {"name": value})
    after = menus(api)
    ensure(all(after.get(k) == v for k, v in choices.items()), "原手选出口未恢复")


def health(info, new=False):
    system = handover.system()
    ensure(system == info["system"], "系统代理发生变化")
    ports = set(system["local_ports"].get(k) for k in ("HTTPS", "HTTP")) - {None}
    ports.add(info["port"])
    for port in ports:
        handover.probe(port, info["url"], 204)
    if "SOCKS" in system["local_ports"]:
        handover.probe(system["local_ports"]["SOCKS"], info["url"], 204, True)
    if new:
        for target in info["targets"]:
            status, _, headers, body = live.probe.fetch(
                info["port"], "", target["url"], target["method"]
            )
            ensure(
                status == target["status"]
                and target["marker"].lower().encode() in (headers + b"\n" + body).lower(),
                "服务验证未通过",
            )


def directory(folder, token):
    ensure(re.fullmatch("[a-f0-9]{20}", token), "无效恢复编号")
    store = folder / "recovery"
    dest = store / token
    ensure(not store.is_symlink() and not dest.is_symlink(), "恢复路径异常")
    return dest


def bundle(folder, dest):
    # Keep a local copy so the original skill may be moved while recovery is pending.
    scripts = dest / "scripts"
    scripts.mkdir(mode=0o700)
    for name in (
        "protection",
        "live",
        "handover",
        "bench_mihomo",
        "inventory",
        "preview",
        "preview_config",
        "probe",
        "probe_legs",
    ):
        save(scripts / (name + ".py"), read(Path(__file__).with_name(name + ".py")))
    subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(scripts / "protection.py"), "--help"],
        check=True,
        timeout=8,
        capture_output=True,
    )
    launcher = folder / LAUNCHER
    marker = "#!/bin/zsh -f\n# ai-tools-fixed-ip recovery\n"
    ensure(not launcher.exists() or read(launcher).startswith(marker.encode()), "恢复入口同名文件已存在")
    command = shlex.join(
        [
            sys.executable,
            "-E",
            "-s",
            "-B",
            str(scripts / "protection.py"),
            "rescue",
            str(folder),
            "--confirm",
            dest.name,
        ]
    )
    save(launcher, (marker + command + "\n").encode())
    launcher.chmod(0o700)


def snapshot(folder, root, sock, service, plan, core, token):
    dest = directory(folder, token)
    dest.mkdir(mode=0o700, parents=True)
    api = live.controller(root, sock)
    net = capture(service)
    system = net["system"]
    ensure(not system["external"] and not system["pac"], "不支持外部系统代理或 PAC，保持现状")
    source = read(root / "clash-verge.yaml")
    runtime = live.yaml.safe_load(source)
    active = api("/configs")
    net["controller"] = active
    net["runtime_rules"] = api("/rules")["rules"]
    port = active.get("mixed-port")
    ensure(
        type(port) is int
        and 0 < port < 65536
        and port == runtime.get("mixed-port")
        and not active.get("authentication"),
        "运行端口不符或需要认证",
    )
    ensure(
        bool((active.get("tun") or {}).get("enable")) == bool((runtime.get("tun") or {}).get("enable")),
        "运行 TUN 与客户端快照不符",
    )
    ensure(runtime.get("mode", "rule").lower() == "rule", "客户端模式不匹配")
    ensure(not runtime.get("post-up") and not runtime.get("post-down"), "检测到重载钩子，保留原网络")
    slot, base, context = live.profile(root)
    before = signature(api)
    prior = state(folder)
    if prior.get("status") == "restored" and prior.get("previous"):
        prior = load(directory(folder, prior["previous"]) / "committed.json")
    # A previous protected reload may still be serving a newer config than Verge's disk cache.
    if (
        prior.get("status") == "committed"
        and prior.get("after") == before
        and prior["disk"] == digest(source)
    ):
        previous = read(directory(folder, prior["token"]) / "candidate.json")
        ensure(digest(previous) == prior["candidate"], "前次运行快照已改变")
        runtime = live.yaml.safe_load(previous)
    else:
        for k in ROUTING:
            ensure(
                runtime.get(k, []) == base.get(k, [])
                or (
                    prior.get("status") == "committed"
                    and prior.get("after") == before
                    and runtime.get(k, [])
                    == load(directory(folder, prior["token"]) / "candidate.json").get(k, [])
                ),
                "运行规则与已核实来源不同，保留现状",
            )
    ensure(len(api("/rules")["rules"]) == len(runtime["rules"]), "实际规则数与运行文件不符")
    proxy_names = set(api("/proxies")["proxies"])
    ensure(
        all(g["name"] in proxy_names for g in runtime.get("proxy-groups", [])),
        "实际策略组与运行文件不符",
    )
    candidate = dict(runtime)
    for k in ROUTING:
        candidate[k] = plan["merged"].get(k, [])
    live.check_core(runtime, core, root)
    live.check_core(candidate, core, root)
    cfg = load(folder / "settings.json")
    info = dict(
        token=token,
        root=str(root),
        socket=str(sock),
        slot=str(slot),
        change=plan["id"],
        service=service,
        system=system,
        url=live.health_url(cfg),
        targets=cfg.get("targets", []),
        port=port,
        before=before,
        context=context,
        disk=digest(source),
        old=digest(plan["old"]),
        new=digest(plan["new"]),
        pid=os.getpid(),
        selected=menus(api),
        parent=live.journal(folder),
        previous=prior.get("token") if prior.get("status") == "committed" else None,
        handover=handover_id(folder),
    )
    for name, data in {
        "runtime": encode(runtime),
        "candidate": encode(candidate),
        "network": encode(net),
        "original": plan["old"],
        "active": read(root / "profiles.yaml"),
    }.items():
        save(
            dest / (name + ".json" if name in ("runtime", "network", "candidate") else name + ".bak"),
            data,
        )
        info[name] = digest(data)
    return info


def handover_id(folder):
    p = folder / "handover.json"
    return load(p).get("trial_id") if p.exists() else None


def response(folder, info):
    path = folder / "protection-response.json"
    if path.exists():
        data = load(path)
        if data["token"] == info["token"]:
            return data["action"]


def stable(root, info):
    slot, _, context = live.profile(root)
    ensure(
        str(slot) == info["slot"]
        and context == info["context"]
        and digest(read(root / "clash-verge.yaml")) == info["disk"],
        "订阅或运行快照已变，保留当前文件",
    )
    return slot


def retained_choices(initial, loaded, current, restored):
    # A user can change menus after acceptance. Keep choices still present in the old config.
    choices = dict(initial)
    for name, chosen in current.items():
        if (
            name in initial
            and name in loaded
            and chosen != loaded[name]
            and chosen in restored.get(name, {}).get("all", [])
        ):
            choices[name] = chosen
    return choices


def restore_proxy(folder, info):
    if handover_id(folder) == info["handover"]:
        return
    h = load(folder / "handover.json")
    ensure(
        h.get("root") == info["root"]
        and h["service"] == info["service"]
        and h["old"] == info["system"]["local_ports"],
        "系统代理快照不匹配",
    )
    if h["status"] not in ("restored", "blocked"):
        handover.check_path(h, h["old"])
        failed = handover.restore(handover.Mac(h["service"]), h["old"], h["new"])
        handover.record(folder, h, "manual-recovery" if failed else "restored")
        ensure(not failed, "系统代理已被修改")


def recover(folder, info):
    ensure(state(folder)["token"] == info["token"], "存在较新的配置，停止恢复")
    if info["status"] in ("restored", "blocked"):
        return
    try:
        report(folder, info, "restoring")
    except OSError:
        # Try reverting even if a status update failed.
        pass
    try:
        root = Path(info["root"])
        dest = directory(folder, info["token"])
        original = read(dest / "original.bak")
        runtime = read(dest / "runtime.json")
        ensure(digest(original) == info["old"] and digest(runtime) == info["runtime"], "备份已改变")
        restore_proxy(folder, info)
        slot = stable(root, info)
        current = digest(read(slot))
        ensure(current in (info["old"], info["new"]), "用户已修改脚本")
        journal = live.journal(folder)
        ensure(journal == info["parent"] or journal.get("id") == info["change"], "变更记录冲突")
        if current == info["new"]:
            save(slot, original)
        ensure(read(slot) == original, "未能恢复原脚本")
        save(folder / "change.json", encode(info["parent"]))
        api = live.controller(root, Path(info["socket"]))
        observed = signature(api)
        if info.get("reload_attempted"):
            ensure(
                not info.get("after") or observed in (info["before"], info["after"]), "运行规则另有变更"
            )
            current_choices = menus(api)
            api("/configs?force=false", {"payload": runtime.decode()})
            desired = retained_choices(
                info["selected"], info.get("loaded", {}), current_choices, api("/proxies")["proxies"]
            )
            select(api, desired)
        ensure(signature(api) == info["before"], "恢复后内核不一致")
        health(info)
        report(folder, info, "restored")
    except Exception as exc:
        info["recovery_error"] = type(exc).__name__
        report(folder, info, "manual-recovery")


def validate_running(api, plan):
    proxies = api("/proxies")["proxies"]
    groups = live.runtime_report(plan["report"]["groups"], proxies, [], 1)
    ensure(all(g["as_planned"] for g in groups.values()), "策略组未按计划生效")
    if plan["report"]["daily"]:
        ensure(proxies.get("FixedIP/Daily", {}).get("now") == "FixedIP/Auto", "日常策略组未按计划生效")


def worker(folder, root, sock, service, confirmation, core, token, window=WINDOW):
    with lock(folder):
        prior = state(folder)
        ensure(not prior or prior["status"] in FINAL, "上次操作待恢复")
        ensure(
            not (folder / "handover.json").exists() or load(folder / "handover.json")["status"] in FINAL,
            "上次系统代理试切尚未结束",
        )
        plan = live.prepare(folder, root)
        ensure(plan["id"] == confirmation and not plan["unchanged"], "计划变化或没有新变更")
        info = snapshot(folder, root, sock, service, plan, core, token)
        api = live.controller(root, sock)
        try:
            health(info)
            stable(root, info)
            ensure(signature(api) == info["before"] and menus(api) == info["selected"], "当前策略已变化")
        except Exception:
            if prior:
                raise Stop("旧网络或运行状态检查未通过")
            report(folder, info, "blocked")
            return
        bundle(folder, directory(folder, token))
        report(folder, info, "armed")
        committed = False
        try:
            deadline = time.monotonic() + window
            live.install(folder, root, confirmation, core)
            ensure(response(folder, info) != "cancel", "用户取消")
            payload = read(directory(folder, token) / "candidate.json")
            ensure(
                digest(payload) == info["candidate"]
                and digest(read(stable(root, info))) == info["new"]
                and signature(api) == info["before"]
                and menus(api) == info["selected"],
                "加载前运行状态发生变化",
            )
            info["reload_attempted"] = True
            report(folder, info, "reloading")
            api("/configs?force=false", {"payload": payload.decode()})
            info["after"] = signature(api)
            ensure(len(api("/rules")["rules"]) == len(plan["merged"]["rules"]), "新规则未加载")
            select(api, {k: v for k, v in info["selected"].items() if not k.startswith("FixedIP/")})
            validate_running(api, plan)
            health(info, True)
            info["loaded"] = menus(api)
            info["since"] = time.time()
            report(folder, info, "trial")
            next_probe = time.monotonic() + 15
            while time.monotonic() < deadline:
                if time.monotonic() >= next_probe:
                    health(info)
                    next_probe = time.monotonic() + 15
                action = response(folder, info)
                if action == "cancel":
                    return
                if action == "finish":
                    ensure(
                        digest(read(stable(root, info))) == info["new"]
                        and signature(api) == info["after"],
                        "配置已变化",
                    )
                    validate_running(api, plan)
                    health(info, True)
                    ensure(time.monotonic() < deadline, "确认超时")
                    ensure(response(folder, info) == "finish", "验收被取消")
                    save(
                        directory(folder, token) / "committed.json",
                        encode(dict(info, status="committed")),
                    )
                    report(folder, info, "committed")
                    committed = True
                    return
                time.sleep(0.2)
        except Exception as exc:
            info["error"] = type(exc).__name__
        finally:
            if not committed:
                recover(folder, info)


def emergency(folder, token):
    info = state(folder)
    ensure(info.get("token") == token, "请使用与当前配置匹配的恢复入口")
    print("将恢复本次变更前的代理端口、扩展文件和内核规则。不会退出 VPN 或重写 DNS。")
    if input("确认恢复请输入 YES 后回车：").strip() != "YES":
        return
    save(folder / "protection-response.json", encode(dict(token=token, action="cancel")))
    if handover_id(folder) != info["handover"]:
        save(
            folder / "handover-response.json",
            encode(dict(trial_id=handover_id(folder), action="cancel")),
        )
    deadline = time.monotonic() + 150
    while True:
        try:
            with lock(folder):
                info = state(folder)
                ensure(info["token"] == token, "恢复记录已经变化")
                recover(folder, info)
                break
        except BlockingIOError:
            ensure(time.monotonic() < deadline, "另一恢复进程仍在运行，请检查状态")
            time.sleep(0.5)
    if state(folder)["status"] == "restored":
        print("已恢复并通过联网检查。请确认当前应用可以正常使用。")
    else:
        print("未能确认恢复。请检查旧 VPN、系统代理和 Clash 订阅，保留私有备份。")


def launch(folder, root, sock, service, confirmation, core):
    ensure(
        sys.platform == "darwin"
        and service
        and sock
        and sock.is_absolute()
        and core
        and core.is_absolute(),
        "受保护的安装需要 macOS、网络服务、绝对路径的套接字和内核",
    )
    ensure(
        folder.is_dir() and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
        "材料目录必须为本人私有",
    )
    plan = live.prepare(folder, root)
    ensure(plan["id"] == confirmation, "请重新预览")
    if plan["unchanged"]:
        return {"status": "unchanged"}
    token = secrets.token_hex(10)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-E",
            "-s",
            "-B",
            str(Path(__file__).resolve()),
            "_worker",
            str(folder),
            "--root",
            str(root),
            "--socket",
            str(sock),
            "--service",
            service,
            "--confirm",
            confirmation,
            "--core",
            str(core),
            "--token",
            token,
        ],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        if state(folder).get("token") == token:
            break
        ensure(proc.poll() is None, "未能完成预检或生成恢复工具，未开始受保护安装")
        time.sleep(0.1)
    return dict(
        token=token,
        pid=proc.pid,
        status=state(folder).get("status") if state(folder).get("token") == token else "starting",
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("action", choices=["status", "finish", "cancel", "rescue", "_worker"])
    cli.add_argument("folder", type=Path)
    cli.add_argument("--confirm")
    cli.add_argument("--token")
    cli.add_argument("--root", type=Path)
    cli.add_argument("--core", type=Path)
    cli.add_argument("--service")
    cli.add_argument("--socket", type=Path)
    args = cli.parse_args()
    os.umask(0o077)
    try:
        folder = args.folder.resolve(strict=True)
        ensure(
            folder.is_dir()
            and folder.stat().st_uid == os.getuid()
            and not folder.stat().st_mode & 0o077,
            "需要私有目录",
        )
        if args.action == "_worker":
            ensure(
                sys.platform == "darwin"
                and Path(__file__).resolve().parents[1] not in (folder, *folder.parents),
                "仅支持 macOS 私有目录",
            )
            signal.signal(signal.SIGHUP, signal.SIG_IGN)

            def interrupt(*_):
                raise Stop("中断")

            signal.signal(signal.SIGTERM, interrupt)
            worker(folder, args.root, args.socket, args.service, args.confirm, args.core, args.token)
            return
        if args.action == "rescue":
            emergency(folder, args.confirm)
            return
        info = state(folder)
        ensure(info, "无保护记录")
        if args.action != "status":
            ensure(info["token"] == args.confirm and info["status"] not in FINAL, "编号不符或已结束")
            ensure(args.action == "cancel" or info["status"] == "trial", "请先等待新规则通过检查")
            save(
                folder / "protection-response.json", encode(dict(token=args.confirm, action=args.action))
            )
            print("已提交请求，需再次核对 status")
        else:
            print(
                live.json.dumps(
                    {
                        k: info[k]
                        for k in ("token", "status", "pid", "since", "error", "recovery_error")
                        if k in info
                    }
                )
            )
    except Stop as exc:
        cli.exit(2, str(exc) + "\n")
    except Exception as exc:
        cli.exit(2, "操作中止，请检查备份和客户端状态 (%s)\n" % type(exc).__name__)


if __name__ == "__main__":
    main()
