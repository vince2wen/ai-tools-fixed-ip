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
REHEARSAL = 20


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


def loaded_plan(folder, root, sock, adopt):
    if not adopt:
        return live.prepare(folder, root)
    import migration

    path = folder / "protection.json"
    ensure(not path.exists() and not path.is_symlink(), "已有重载保护记录，不能按旧版接管")
    get = live.controller(root, sock)
    return migration.adopt(folder, root, get("/proxies")["proxies"], get("/rules")["rules"])


def snapshot(folder, root, sock, service, adopt=False, rehearse=False, core=None):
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
    if adopt:
        cfg = dict(cfg, network="migrate")
    else:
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
    plan = loaded_plan(folder, root, sock, adopt)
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
    key = live.digest(
        encode(
            [str(folder), str(root), str(sock), plan["id"], service, old, port, adopt, rehearse, core]
        )
    )[:20]
    return dict(
        id=key,
        adopt=adopt,
        rehearse=rehearse,
        core=core,
        service=service,
        old=old,
        new=dict.fromkeys(old, port),
        url=live.health_url(cfg),
        target=target,
        plan=plan["id"],
        window=REHEARSAL if rehearse else WINDOW,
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


def audit(folder, root, sock, info):
    import migration

    plan = loaded_plan(folder, root, sock, info["adopt"])
    ensure(plan["id"] == info["plan"] and plan["unchanged"], "审查期间配置变化")
    return migration.audit(folder, root, sock, info["service"], plan, info["new"]["HTTPS"], info["core"])


def run_guard(folder, root, sock, service, confirmation, adopt=False, rehearse=False, core=None):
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
        info = snapshot(folder, root, sock, service, adopt, rehearse, core)
        ensure(info["id"] == confirmation, "系统或活动配置变更，请重新预览")
        info.update(pid=os.getpid(), trial_id=secrets.token_hex(10), socket=str(sock), root=str(root))
        report = lambda status: record(folder, info, status)
        report("checking")
        client = Mac(service)
        try:
            info["route"] = audit(folder, root, sock, info)
            if core:
                exits = info["route"].get("exits", {})
                ensure(
                    exits
                    and set(exits) == set(info["route"]["verified"]) - {"daily"}
                    and all(v == "matched" for v in exits.values()),
                    "部分固定 IP 未核对通过，保留当前网络",
                )
            check_path(info, info["old"])
            check_path(info, info["new"])
            ensure(
                snapshot(folder, root, sock, service, adopt, rehearse, core)["id"] == confirmation,
                "试切前系统代理已变化",
            )
        except Exception as exc:
            info["reason"] = str(exc) if isinstance(exc, Stop) else type(exc).__name__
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
                    else:
                        check_path(info, info["old"])
                except Exception:
                    state = "manual-recovery"
            report(state)

        def healthy():
            for _ in range(10):
                if system() == dict(local_ports=info["new"], pac=False, external=[]):
                    check_path(info, info["new"])
                    if "since" in info:
                        response = load(folder / "handover-response.json")
                        ensure(
                            not rehearse
                            and response.get("action") == "finish"
                            and response.get("trial_id") == info["trial_id"]
                            and response.get("reply_received") is True,
                            "验收已取消",
                        )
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
            if rehearse and answer["action"] == "finish":
                return False
            ensure(answer["action"] == "finish", "请求回退")
            ensure(answer.get("reply_received") is True, "尚未核实 Codex 回复")
            ensure(audit(folder, root, sock, info) == info["route"], "试切期间出站接口变化")
            ensure(load(p) == answer, "验收已取消")
            return True

        try:
            trial(client, info["old"], info["new"], healthy, accepted, progress, info["window"])
        except Exception as exc:
            saved = load(prior)
            if saved.get("trial_id") == info["trial_id"]:
                saved["reason"] = str(exc) if isinstance(exc, Stop) else type(exc).__name__
                save(prior, encode(saved))
            raise


def codex_parent():
    """Only a local Codex tool invocation can use the automatic reply check."""
    pid = os.getppid()
    try:
        for _ in range(16):
            if pid <= 1:
                break
            row = subprocess.check_output(
                ["/bin/ps", "-p", str(pid), "-o", "ppid=,comm="],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).strip()
            parent, command = row.split(None, 1)
            if Path(command).name.lower() == "codex":
                return pid
            pid = int(parent)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def can_check_reply():
    pid = codex_parent()
    if not pid:
        return False
    try:
        rows = subprocess.check_output(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-u", str(os.getuid()), "-d", "cwd", "-Fpc"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return "ccodex" in rows.lower().splitlines()
    except (OSError, subprocess.SubprocessError):
        return False


def codex_sockets(port):
    """Match client sockets only, never the reverse socket owned by the proxy."""
    try:
        rows = subprocess.check_output(
            [
                "/usr/sbin/lsof",
                "-nP",
                "-a",
                "-u",
                str(os.getuid()),
                "-iTCP:" + str(port),
                "-sTCP:ESTABLISHED",
                "-Fpcn",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    owners = {}
    pid, command = None, ""
    for line in rows.splitlines():
        if line.startswith("p"):
            pid, command = line[1:], ""
        elif line.startswith("c"):
            command = line[1:].lower()
        elif command == "codex" and pid and pid.isdigit():
            match = re.fullmatch(r"n127\.0\.0\.1:(\d+)->127\.0\.0\.1:" + str(port), line)
            if match:
                owners[int(match[1])] = int(pid)
    return owners


def owner(metadata, sockets):
    if (
        metadata.get("network") == "tcp"
        and metadata.get("sourceIP") == "127.0.0.1"
        and metadata.get("inboundIP") in (None, "", "127.0.0.1")
        and str(metadata.get("sourcePort", "")).isdigit()
    ):
        return sockets.get(int(metadata["sourcePort"]))


def challenge(folder, info):
    ensure(info["status"] == "trial" and not info.get("rehearse"), "仅正式试切可核对新回复")
    pid = codex_parent()
    ensure(pid, "无法识别当前本机 Codex，请用本次实际回复验收")
    get = live.controller(Path(info["root"]), Path(info["socket"]))
    baseline = {
        c["id"]: [c["upload"], c["download"]]
        for c in get("/connections")["connections"] or []
        if c.get("id") and str(c["metadata"].get("inboundPort")) == str(info["new"]["HTTPS"])
    }
    code = secrets.token_hex(12)
    save(
        folder / "handover-challenge.json",
        encode(
            dict(
                trial_id=info["trial_id"], pid=pid, baseline=baseline, digest=live.digest(code.encode())
            )
        ),
    )
    return code


def finish(folder, info, reply_code=None):
    root = Path(info["root"])
    sock = Path(info["socket"])
    plan = loaded_plan(folder, root, sock, info.get("adopt", False))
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
    proof = None
    if reply_code is not None:
        proof = load(folder / "handover-challenge.json")
        ensure(
            proof["trial_id"] == info["trial_id"]
            and proof["pid"] == codex_parent()
            and proof["digest"] == live.digest(reply_code.encode()),
            "本次对话验收不匹配，未提交",
        )
    sockets = (
        codex_sockets(port) if proof or any(not c["metadata"].get("process") for c in conns) else {}
    )
    checked = []
    for c in conns:
        m = c["metadata"]
        pid = owner(m, sockets)
        if pid and not m.get("process"):
            m = dict(m, process="codex")
        if proof:
            up, down = proof["baseline"].get(c.get("id"), (0, 0))
            # Keep wrong-route evidence visible even if it cannot prove a reply.
            if not (
                pid == proof["pid"]
                and c.get("id")
                and m.get("host", "").lower().rstrip(".") in ("chatgpt.com", "api.openai.com")
                and c.get("upload", 0) > up
                and c.get("download", 0) > down
            ):
                m = dict(m, process="")
        checked.append(dict(c, metadata=m))
    result = live.runtime_report(
        plan["report"]["groups"], get("/proxies")["proxies"], checked, info["since"]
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


def guard_entry(folder, root, sock, service, confirmation, adopt, rehearse, core):
    import signal

    def interrupt(*_):
        raise Stop("试切已中断")

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    run_guard(folder, root, sock, service, confirmation, adopt == "1", rehearse == "1", core)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument(
        "action",
        choices=["preview", "audit", "start", "status", "challenge", "finish", "cancel", "restore"],
    )
    cli.add_argument("folder", type=Path)
    cli.add_argument("--verge-dir", type=Path)
    cli.add_argument("--socket", type=Path)
    cli.add_argument("--service")
    cli.add_argument("--core", help="已核实的 Mihomo 绝对路径，使用相同线路核对固定 IP")
    cli.add_argument("--confirm")
    cli.add_argument("--independent-route-checked", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--adopt", action="store_true", help="只复用已核实的旧版扩展，不重载或覆盖")
    cli.add_argument("--rehearse", action="store_true", help="只演练回滚，不能提交")
    reply = cli.add_mutually_exclusive_group()
    reply.add_argument("--reply-code", help="当前 Codex 在下一次工具调用中返回本次检查码")
    reply.add_argument(
        "--reply-received", action="store_true", help="已核实当前 Codex 新请求收到有效回复"
    )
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
        ensure(
            not args.rehearse or action in ("start", "preview", "audit"),
            "演练参数只用于预览、探测和启动",
        )
        if action in ("start", "preview", "audit"):
            ensure(
                args.verge_dir and args.socket and args.service,
                "请指定已核实的客户端、控制套接字与网络服务",
            )
            root = args.verge_dir.resolve(strict=True)
            sock = args.socket.absolute()
            if args.core:
                ensure(
                    Path(args.core).is_absolute()
                    and Path(args.core).is_file()
                    and os.access(args.core, os.X_OK),
                    "需要可执行的 Mihomo 绝对路径",
                )
            if action == "start":
                ensure(args.core, "试切前需指定 --core 核对固定 IP")
            info = snapshot(folder, root, sock, args.service, args.adopt, args.rehearse, args.core)
            if action == "preview" and not args.rehearse:
                info["reply_check"] = "current-codex" if can_check_reply() else "manual"
            if action == "audit":
                info["route"] = audit(folder, root, sock, info)
                ensure(
                    snapshot(folder, root, sock, args.service, args.adopt, args.rehearse, args.core)[
                        "id"
                    ]
                    == info["id"],
                    "验收期间网络已变化",
                )
            if action == "start":
                ensure(
                    args.confirm == info["id"],
                    "请确认预览编号",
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
                        "1" if args.adopt else "0",
                        "1" if args.rehearse else "0",
                        args.core,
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
                if action == "challenge":
                    print(json.dumps({"reply_code": challenge(folder, info)}))
                    return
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
                        try:
                            ensure(
                                not failed
                                and system() == dict(local_ports=info["old"], external=[], pac=False),
                                "恢复后端口不符",
                            )
                            check_path(info, info["old"])
                            info["status"] = "restored"
                        except Exception:
                            info["status"] = "manual-recovery"
                        record(folder, info, info["status"])
                else:
                    ensure(info["status"] == "trial", "当前没有等待验收的试切")
                    if action == "finish":
                        ensure(
                            not info.get("rehearse") and (args.reply_received or args.reply_code),
                            "演练不可提交，正式试切需核实 Codex 已回复",
                        )
                        finish(folder, info, args.reply_code)
                    save(
                        folder / "handover-response.json",
                        encode(
                            {
                                "action": action,
                                "trial_id": args.confirm,
                                "reply_received": action == "finish",
                            }
                        ),
                    )
                    info["status"] = "request-sent"
        print(
            json.dumps(
                {
                    k: info[k]
                    for k in (
                        "status",
                        "trial_id",
                        "id",
                        "old",
                        "new",
                        "window",
                        "since",
                        "pid",
                        "adopt",
                        "rehearse",
                        "route",
                        "reply_check",
                        "reason",
                    )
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
