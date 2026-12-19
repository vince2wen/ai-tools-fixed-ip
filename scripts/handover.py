"""Timed macOS proxy trial. Never stop a client, edit TUN, or change DNS."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import live
from live import ensure, Stop, save, load, encode

PROXIES = {"HTTP": "webproxy", "HTTPS": "securewebproxy", "SOCKS": "socksfirewallproxy"}
WINDOW = 120


def detect(text):
    fields = dict(re.findall(r"(?m)^\s*(\w+)\s*:\s*([^\r\n]+)", text))
    ports = {}
    external = []
    for name in PROXIES:
        if fields.get(name + "Enable") == "1":
            if fields.get(name + "Proxy") == "127.0.0.1":
                ports[name] = int(fields[name + "Port"])
            else:
                external.append(name)
    return dict(
        local_ports=ports,
        external=external,
        pac=any(fields.get(k) == "1" for k in ("ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable")),
    )


def eligibility(state, cfg, report):
    if cfg.get("network") != "migrate":
        return "keep"
    ports = state.get("local_ports", {})
    if (
        state.get("pac")
        or state.get("external")
        or not {"HTTP", "HTTPS"} <= ports.keys()
        or len(set(ports.values())) != 1
    ):
        return "unsupported-proxy"
    if not cfg.get("daily") or not any("openai" in g["services"] for g in cfg["groups"].values()):
        return "needs-daily-and-codex"
    if report["daily_may_bypass"] or cfg.get("handoff_port", ports["HTTP"]) != ports["HTTP"]:
        return "check-legacy-handoff"
    return "check-service-and-independent-route"


def system():
    if sys.platform != "darwin":
        return {"unsupported": True}
    return detect(
        subprocess.check_output(
            ["/usr/sbin/scutil", "--proxy"], text=True, stderr=subprocess.PIPE, timeout=4
        )
    )


class Mac:
    def __init__(self, service):
        ensure(
            sys.platform == "darwin"
            and service
            and not service.startswith("-")
            and service.isprintable(),
            "请指定 macOS 当前网络服务",
        )
        self.service = service

    def run(self, *args):
        return subprocess.check_output(
            ["/usr/sbin/networksetup", *args], text=True, stderr=subprocess.PIPE, timeout=5
        )

    def read(self, name):
        text = self.run("-get" + PROXIES[name], self.service)
        ensure(
            "Enabled: Yes" in text
            and "Server: 127.0.0.1\n" in text
            and "Authenticated Proxy Enabled: 0" in text,
            "仅支持已启用的无认证本地代理",
        )
        return int(re.search(r"(?m)^Port: (\d+)$", text)[1])

    def set(self, name, port):
        self.run("-set" + PROXIES[name], self.service, "127.0.0.1", str(port), "off")
        ensure(self.read(name) == port, "代理写入后读回不符")


def apply(client, old, new, attempted=None):
    for name, port in new.items():
        ensure(client.read(name) == old[name], "系统代理已改变")
        if attempted is not None:
            attempted[name] = old[name]
        client.set(name, port)


def restore(client, old, new):
    conflicts = []
    for name, port in old.items():
        try:
            current = client.read(name)
            if current == new[name]:
                client.set(name, port)
            elif current != port:
                conflicts.append(name)
        except Exception:
            conflicts.append(name)
    return conflicts


def trial(client, old, new, healthy, accepted, report, window=WINDOW):
    attempted = {}
    committed = False
    deadline = time.monotonic() + window
    try:
        apply(client, old, new, attempted)
        ensure(healthy(), "新代理检查失败")
        report("trial")
        while time.monotonic() < deadline:
            if accepted():
                ensure(healthy() and time.monotonic() < deadline, "提交检查失败")
                report("committed")
                committed = True
                return
            time.sleep(0.25)
    finally:
        if not committed:
            failed = restore(client, attempted, new)
            report("manual-recovery" if failed else "restored")


def probe(port, url, expected, socks=False):
    scheme = "socks5h" if socks else "http"
    code = subprocess.check_output(
        [
            "/usr/bin/curl",
            "-q",
            "--globoff",
            "--silent",
            "--proxy",
            f"{scheme}://127.0.0.1:{port}",
            "--noproxy",
            "",
            "--max-time",
            "5",
            "--proto",
            "=https",
            "--output",
            os.devnull,
            "--write-out",
            "%{http_code}",
            url,
        ],
        timeout=7,
        stderr=subprocess.PIPE,
    )
    ensure(code == str(expected).encode(), "代理健康检查失败，保留原网络")


def snapshot(folder, root, sock, service):
    client = Mac(service)
    state = system()
    old = state["local_ports"]
    ensure(
        not state["pac"]
        and not state["external"]
        and {"HTTP", "HTTPS"} <= old.keys()
        and len(set(old.values())) == 1,
        "仅支持同一端口的本地 HTTP、HTTPS 代理和可选 SOCKS",
    )
    ensure(all(client.read(k) == v for k, v in old.items()), "系统代理与服务设置不一致")
    cfg = load(folder / "settings.json")
    ensure(cfg.get("network") == "migrate" and cfg.get("daily"), "需明确选择迁移并配置日常线路")
    protected = load(folder / "protection.json")
    ensure(
        protected["status"] == "committed"
        and protected["root"] == str(root)
        and protected["socket"] == str(sock)
        and protected["service"] == service
        and protected["change"] == live.journal(folder).get("id"),
        "先完成受保护的扩展重载和验收",
    )
    plan = live.prepare(folder, root)
    ensure(
        eligibility(state, cfg, plan["report"]["preflight"]) == "check-service-and-independent-route",
        "系统代理或转发不符合试切要求",
    )
    ensure(
        plan["unchanged"] and not plan["report"]["preflight"]["daily_may_bypass"],
        "先核对已加载的分流和日常转发",
    )
    get = live.controller(root, sock)
    active = get("/configs")
    port = active.get("mixed-port")
    ensure(
        not active.get("authentication")
        and active["mode"].lower() == "rule"
        and type(port) is int
        and 0 < port < 65536
        and port not in old.values(),
        "请先确认 Clash 的独立混合代理端口",
    )
    menus = get("/proxies")["proxies"]
    groups = plan["report"]["groups"]
    ensure(any("openai" in g["services"] for g in groups.values()), "当前试切需通过 Codex 新连接验收")
    ensure(
        all(g["as_planned"] for g in live.runtime_report(groups, menus, [], 1).values())
        and menus.get("FixedIP/Daily", {}).get("now") == "FixedIP/Auto",
        "运行菜单与计划不符",
    )
    target = next(t for t in cfg["targets"] if t["name"] == "openai")
    key = live.digest(encode([str(folder), str(root), str(sock), plan["id"], service, old, port]))[:20]
    return dict(
        id=key,
        service=service,
        old=old,
        new=dict.fromkeys(old, port),
        url=live.health_url(cfg),
        target=target,
        plan=plan["id"],
        window=WINDOW,
    )


def check_path(info, ports):
    probe(ports["HTTPS"], info["url"], 204)
    if "SOCKS" in ports:
        probe(ports["SOCKS"], info["url"], 204, True)
    t = info["target"]
    status, _, headers, body = live.probe.fetch(ports["HTTPS"], "", t["url"], t["method"])
    ensure(
        status == t["status"] and t["marker"].lower().encode() in (headers + b"\n" + body).lower(),
        "OpenAI 目标检查失败",
    )


def record(folder, info, status):
    save(folder / "handover.json", encode(dict(info, status=status)))


def run_guard(folder, root, sock, service, confirmation):
    import fcntl

    fd = os.open(folder / "operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prior = folder / "handover.json"
        if prior.exists():
            ensure(
                load(prior).get("status") in {"committed", "restored", "blocked"},
                "存在未完成的试切，先检查状态并恢复",
            )
        info = snapshot(folder, root, sock, service)
        ensure(info["id"] == confirmation, "系统或活动配置变更，请重新预览")
        info.update(pid=os.getpid(), trial_id=secrets.token_hex(10), socket=str(sock), root=str(root))
        report = lambda status: record(folder, info, status)
        report("checking")
        client = Mac(service)
        try:
            check_path(info, info["old"])
            check_path(info, info["new"])
            ensure(snapshot(folder, root, sock, service)["id"] == confirmation, "试切前系统代理已变化")
        except Exception:
            report("blocked")
            raise
        report("armed")

        def progress(state):
            if state == "trial":
                info["since"] = time.time()
            if state == "restored":
                try:
                    if system() != dict(local_ports=info["old"], external=[], pac=False):
                        state = "manual-recovery"
                except Exception:
                    state = "manual-recovery"
            report(state)

        def healthy():
            for _ in range(10):
                if system() == dict(local_ports=info["new"], pac=False, external=[]):
                    check_path(info, info["new"])
                    return all(client.read(k) == v for k, v in info["new"].items())
                time.sleep(0.2)
            return False

        def accepted():
            p = folder / "handover-response.json"
            if not p.exists():
                return False
            answer = load(p)
            if answer.get("trial_id") != info["trial_id"]:
                return False
            ensure(answer["action"] == "finish", "请求回退")
            return True

        trial(client, info["old"], info["new"], healthy, accepted, progress)


def finish(folder, info):
    root = Path(info["root"])
    sock = Path(info["socket"])
    plan = live.prepare(folder, root)
    ensure(plan["unchanged"] and plan["id"] == info["plan"], "配置发生变化")
    get = live.controller(root, sock)
    port = info["new"]["HTTPS"]
    active = get("/configs")
    ensure(active["mode"].lower() == "rule" and active["mixed-port"] == port, "内核状态变更")
    conns = [
        c
        for c in get("/connections")["connections"] or []
        if str(c["metadata"].get("inboundPort")) == str(port)
    ]
    result = live.runtime_report(
        plan["report"]["groups"], get("/proxies")["proxies"], conns, info["since"]
    )
    ensure(
        any(
            v["as_planned"]
            and v["services"].get("openai", {}).get("processes", {}).get("codex")
            and not v["services"]["openai"]["unexpected"]
            for v in result.values()
        ),
        "尚未观察到通过新端口及指定出口的 Codex 新连接，未提交",
    )


def guard_entry(folder, root, sock, service, confirmation):
    import signal

    def interrupt(*_):
        raise Stop("试切已中断")

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    run_guard(folder, root, sock, service, confirmation)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("action", choices=["preview", "start", "status", "finish", "cancel", "restore"])
    cli.add_argument("folder", type=Path)
    cli.add_argument("--verge-dir", type=Path)
    cli.add_argument("--socket", type=Path)
    cli.add_argument("--service")
    cli.add_argument("--confirm")
    cli.add_argument("--independent-route-checked", action="store_true")
    args = cli.parse_args()
    os.umask(0o077)
    try:
        folder = args.folder.resolve(strict=True)
        ensure(
            folder.is_dir()
            and folder.stat().st_uid == os.getuid()
            and not folder.stat().st_mode & 0o077
            and Path(__file__).resolve().parents[1] not in (folder, *folder.parents),
            "请使用私有目录",
        )
        action = args.action
        if action in ("start", "preview"):
            ensure(
                args.verge_dir and args.socket and args.service,
                "请指定已核实的客户端、控制套接字与网络服务",
            )
            root = args.verge_dir.resolve(strict=True)
            sock = args.socket.absolute()
            info = snapshot(folder, root, sock, args.service)
            if action == "start":
                ensure(
                    args.independent_route_checked and args.confirm == info["id"],
                    "先验证独立路由并确认预览编号",
                )
                # Run in a fresh session. The worker alone owns all writes and timeout handling.
                code = "import sys;from pathlib import Path;from handover import guard_entry;guard_entry(*map(Path,sys.argv[1:4]),*sys.argv[4:])"
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-E",
                        "-c",
                        code,
                        str(folder),
                        str(root),
                        str(sock),
                        args.service,
                        args.confirm,
                    ],
                    cwd=Path(__file__).resolve().parent,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                print(json.dumps({"status": "launch-requested", "pid": proc.pid}))
                return
        else:
            info = load(folder / "handover.json")
            if action != "status":
                ensure(args.confirm == info["trial_id"], "试切编号不符")
                if action == "restore":
                    import fcntl

                    fd = os.open(
                        folder / "operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
                    )
                    with os.fdopen(fd, "r+") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        ensure(load(folder / "handover.json") == info, "试切记录改变，请重新核对")
                        check_path(info, info["old"])
                        failed = restore(Mac(info["service"]), info["old"], info["new"])
                        info["status"] = "manual-recovery" if failed else "restored"
                        record(folder, info, info["status"])
                else:
                    ensure(info["status"] == "trial", "当前没有等待验收的试切")
                    if action == "finish":
                        finish(folder, info)
                    save(
                        folder / "handover-response.json",
                        encode({"action": action, "trial_id": args.confirm}),
                    )
                    info["status"] = "request-sent"
        print(
            json.dumps(
                {
                    k: info[k]
                    for k in ("status", "trial_id", "id", "old", "new", "window", "since", "pid")
                    if k in info
                }
            )
        )
    except Stop as e:
        cli.exit(2, str(e) + "\n")
    except Exception as e:
        cli.exit(2, "检查未通过，请核对 status 和系统代理 (%s)\n" % type(e).__name__)


if __name__ == "__main__":
    main()
