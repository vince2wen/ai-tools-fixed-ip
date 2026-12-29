"""Observe the imported profile without writing to it. Recheck exits in isolation."""

from collections import Counter
from datetime import datetime
from pathlib import Path
import re
import os
import subprocess
import sys
import time
import yaml
import live
import exit_check

from live import ensure
from regions import valid_choice
from standalone import CORE, DOMAINS, LEGACY_DOMAINS, GROUPS, SHARED_GOOGLE_API

# Hostnames can identify a connection to a service, never the contents of a TLS
# request. Login, assets, feature flags and background updates are weaker evidence.
PRIMARY = {
    "openai": {"chatgpt.com", "api.openai.com"},
    "claude": {"claude.ai", "api.anthropic.com"},
    "antigravity": {
        "antigravity.googleapis.com",
        SHARED_GOOGLE_API,
        "daily-cloudcode-pa.googleapis.com",
    },
    "gemini": {"gemini.google.com", "generativelanguage.googleapis.com", SHARED_GOOGLE_API},
    "search": {"www.google.com", "google.com"},
}


def app_label(executable):
    """Return only fixed labels. Never emit the user's executable name or path."""
    v = executable.lower()
    name = Path(v).name
    for app in ("codex", "claude", "chatgpt", "antigravity", "gemini"):
        if name == app or "/" + app + ".app/" in v or name.startswith(app + " helper"):
            return app
    if re.match(
        r"^(google chrome|safari|firefox|microsoft edge|arc|brave browser|com\.apple\.webkit\.networking)(?:$| helper)",
        name,
    ):
        return "browser"
    return None


def evidence(service, host, app):
    if host not in PRIMARY[service]:
        return "auxiliary"
    if service == "openai":
        if app in ("codex", "chatgpt"):
            return app
        if app == "browser" and host != "api.openai.com":
            return "chatgpt-web"
    if service == "claude":
        if app == "claude":
            return app
        if app == "browser" and host == "claude.ai":
            return "claude-web"
    if service == "antigravity" and app == "antigravity":
        return app
    if service == "gemini":
        if app == "browser" and host == "gemini.google.com":
            return "gemini-web"
        if app == "gemini":
            return app
    if service == "search" and app == "browser":
        return "google-web"
    return "route_only"


def service_hosts(rules, menu, service):
    """Index only rules present in this export, including v3.0 exact API hosts."""
    matches = {}
    for table in (LEGACY_DOMAINS, DOMAINS):
        for kind, domains in table[service].items():
            for domain in domains:
                if domain != SHARED_GOOGLE_API and f"{kind},{domain},{menu}" in rules:
                    matches[domain] = (service, kind == "DOMAIN-SUFFIX")
    return matches


class Observation:
    """Retain at most one verdict per connection, not the controller response."""

    def __init__(self, profile, menus, port, since, baseline):
        self.port = port
        self.since = since
        self.matches = {}
        self.expected = {}
        self.paths = {}
        self.verdicts = {}
        self.baseline = {
            row["id"]: (row.get("upload", 0), row.get("download", 0))
            for row in baseline
            if row.get("id")
        }
        rules = set(profile["rules"])
        for menu, (_, services, _) in GROUPS.items():
            for service in services:
                hosts = service_hosts(rules, menu, service)
                if not hosts:
                    continue
                self.matches.update(hosts)
                selected = menus[menu]["now"]
                self.expected[service] = menu, selected, set(menus[selected]["all"])
        if f"DOMAIN,{SHARED_GOOGLE_API},Google AI 出口" in rules:
            service = "antigravity" if "antigravity" in self.expected else "gemini"
            if service in self.expected:
                self.matches[SHARED_GOOGLE_API] = (service, False)
        ensure(self.expected, "未找到此配置的固定出口规则")
        daily = menus["日常上网"]["now"]
        self.expected["daily"] = ("日常上网", daily, set(menus.get(daily, {}).get("all", [daily])))
        self.expected["domestic"] = ("DIRECT", "DIRECT", {"DIRECT"})

    def service(self, host):
        for domain, (service, suffix) in self.matches.items():
            if host == domain or (suffix and host.endswith("." + domain)):
                return service

    def sample(self, rows, before=None, after=None):
        needs_owner = False
        for row in rows:
            uid = row.get("id")
            m = row["metadata"]
            host = (m.get("host") or "").lower().rstrip(".")
            service = self.service(host)
            if (
                not service
                and row.get("rule") in ("GeoSite", "GeoIP")
                and str(row.get("rulePayload")).lower() == "cn"
            ):
                service = "domestic"
            if not service and row.get("rule") == "Match":
                service = "daily"
            if not uid or not service:
                continue
            up, down = self.baseline.get(uid, (0, 0))
            if row.get("upload", 0) <= up or row.get("download", 0) <= down:
                continue
            if uid not in self.baseline:
                stamp = (row.get("start") or "").replace("Z", "+00:00")
                stamp = re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), stamp)
                try:
                    if datetime.fromisoformat(stamp).timestamp() < self.since:
                        continue
                except ValueError:
                    continue
            menu, selected, paths = self.expected[service]
            chain = row.get("chains") or []
            if (
                menu not in chain
                or selected not in chain
                or len(paths.intersection(chain)) != 1
                or (service == "domestic" and chain != ["DIRECT"])
            ):
                result = "unexpected"
            else:
                process = m.get("processPath") or m.get("process")
                app = app_label(process or "")
                if (
                    not process
                    and host in PRIMARY.get(service, ())
                    and m.get("network") == "tcp"
                    and m.get("sourceIP") in ("127.0.0.1", "::1")
                    and str(m.get("inboundPort")) == str(self.port)
                    and str(m.get("sourcePort", "")).isdigit()
                ):
                    port = int(m["sourcePort"])
                    if before is None and uid not in self.verdicts:
                        needs_owner = True
                    elif before and after and port in before and before[port] == after.get(port):
                        _, app = before[port]
                if (
                    host == SHARED_GOOGLE_API
                    and app in ("gemini", "antigravity")
                    and app in self.expected
                ):
                    service = app
                result = "matched" if service in ("daily", "domestic") else evidence(service, host, app)
                if result not in ("matched", "auxiliary"):
                    self.paths.setdefault(menu, set()).update(paths.intersection(chain))
            prev = self.verdicts.get(uid)
            if not prev or prev[1] == "route_only" or result == "unexpected":
                self.verdicts[uid] = service, result
        return needs_owner

    def report(self):
        report = {}
        for service, (_, selected, _) in self.expected.items():
            counts = Counter(v for s, v in self.verdicts.values() if s == service)
            reused = sum(uid in self.baseline and s == service for uid, (s, v) in self.verdicts.items())
            if service == "daily" and selected != "自动优选":
                selected = "手选线路"
            report[service] = dict(
                selected=selected,
                reused=reused,
                matched=counts.pop("matched", 0),
                unexpected=counts.pop("unexpected", 0),
                auxiliary=counts.pop("auxiliary", 0),
                route_only=counts.pop("route_only", 0),
                apps=dict(counts),
            )
        return report


def active_profile(export, root, get):
    """Reject old imports and even partially overlaid routing tables."""
    info = yaml.safe_load(live.read(root / "profiles.yaml"))
    item = next((x for x in info.get("items") or [] if x.get("uid") == info.get("current")), {})
    file = item.get("file") or ""
    directory = root / "profiles"
    ensure(
        item.get("type") == "local" and file and Path(file).name == file and not directory.is_symlink(),
        "请在订阅页选中刚导入的本地配置",
    )
    data = live.read(export)
    source = yaml.safe_load(data)
    imported = yaml.safe_load(live.read(directory / file))
    # A client may drop an unknown extension when storing the imported copy.
    # Only the original export supplies the reference. Still compare every rule,
    # proxy, credential and setting, rejecting a conflicting reference as well.
    if isinstance(imported, dict) and "x-fixed-ip-sha256" in source:
        imported.setdefault("x-fixed-ip-sha256", source["x-fixed-ip-sha256"])
    ensure(imported == source, "当前启用的配置与导出文件不同")
    deployed = yaml.safe_load(live.read(root / "clash-verge.yaml"))
    ensure(
        all(source[k] == deployed.get(k) for k in ("proxies", "rules", "proxy-groups")),
        "当前线路或规则与导出文件不同",
    )
    runtime = get("/configs")
    port = runtime.get("mixed-port")
    ensure(
        str(runtime.get("mode", "")).lower() == "rule"
        and type(port) is int
        and 0 < port < 65536
        and port == deployed.get("mixed-port"),
        "请核对规则模式和当前代理入口",
    )
    # The active core may still be running different rules after a failed reload.
    loaded = get("/rules")["rules"]
    reason = "当前运行的分流规则与导出文件不同"
    ensure(len(loaded) == len(source["rules"]), reason)
    for raw, rule in zip(source["rules"], loaded):
        # The final field is the action. Compound UDP rules contain their own commas.
        match, action = raw.removesuffix(",no-resolve").rsplit(",", 1)
        kind, _, payload = match.partition(",")
        kind = "IPCIDR" if kind == "IP-CIDR6" else kind.replace("-", "")
        ensure(rule.get("proxy") == action and rule.get("type", "").upper() == kind, reason)
        actual = rule.get("payload", "").lower()
        payload = payload.lower()
        if kind == "AND":
            # Mihomo renders ((NETWORK,UDP),(DOMAIN,...)) with an infix &&.
            actual = (
                actual.replace(" ", "").replace(")&&(", "),(").replace("domain-suffix", "domainsuffix")
            )
            payload = payload.replace("domain-suffix", "domainsuffix")
        ensure(actual == payload, reason)
    menus = get("/proxies")["proxies"]
    choices = {}
    for group in source["proxy-groups"]:
        name = group["name"]
        actual = menus.get(name, {})
        choice = actual.get("now")
        ensure(
            actual.get("all") == group["proxies"] and choice in group["proxies"],
            "Clash 尚未加载相同的菜单和线路",
        )
        if group["type"] == "select":
            if name in GROUPS:
                ensure(valid_choice(choice, GROUPS), "无法识别固定出口")
            choices[name] = choice
    return {
        "profile": source,
        "menus": menus,
        "port": port,
        "runtime": runtime,
        "choices": choices,
        "digest": live.digest(data),
    }


def command(*args):
    return subprocess.check_output(
        args, text=True, errors="replace", timeout=3, stderr=subprocess.DEVNULL
    )


def system_proxy(text, runtime):
    """Compare the effective macOS proxy settings with this core's listener ports."""
    if "<dictionary>" not in text:
        return "unknown"
    values = dict(re.findall(r"(?m)^\s*(\w+)\s*:\s*(\S+)", text))
    pac = any(values.get(k) == "1" for k in ("ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"))
    matches = []
    for kind in ("HTTP", "HTTPS", "SOCKS"):
        if values.get(kind + "Enable") != "1":
            continue
        host = values.get(kind + "Proxy", "").lower()
        port = values.get(kind + "Port", "")
        other = "socks-port" if kind == "SOCKS" else "port"
        ports = {runtime.get("mixed-port"), runtime.get(other)}
        matches.append(
            host in ("127.0.0.1", "::1", "[::1]", "localhost")
            and port.isdigit()
            and int(port) > 0
            and int(port) in ports
        )
    if not matches:
        return "automatic" if pac else "off"
    if pac or (any(matches) and not all(matches)):
        return "mixed"
    return "clash" if all(matches) else "other"


def network_status(runtime):
    """Read switches only. Even a live utun device cannot prove app coverage."""
    try:
        proxy = system_proxy(command("/usr/sbin/scutil", "--proxy"), runtime)
    except (OSError, subprocess.SubprocessError, ValueError):
        proxy = "unknown"
    tun = runtime.get("tun") or {}
    status = "off" if tun.get("enable") is False else "unknown"
    if tun.get("enable") is True:
        status = "enabled"
        device = tun.get("device") or ""
        if re.fullmatch(r"utun[0-9]+", device):
            try:
                flags = command("/sbin/ifconfig", device).split("\n", 1)[0]
                status = "up" if re.search(r"\bUP\b", flags) else "down"
            except subprocess.CalledProcessError:
                status = "missing"
            except (OSError, subprocess.SubprocessError):
                pass
    return dict(system_proxy=proxy, tun=status)


def owners(port):
    """Resolve missing process metadata without inspecting command-line arguments."""
    try:
        rows = command(
            "/usr/sbin/lsof",
            "-nP",
            "-a",
            "-u",
            str(os.getuid()),
            f"-iTCP:{port}",
            "-sTCP:ESTABLISHED",
            "-Fpn",
        )
        clients = {}
        pid = None
        for row in rows.splitlines():
            if row.startswith("p"):
                pid = int(row[1:]) if row[1:].isdigit() else None
            match = re.fullmatch(
                r"n(?:127\.0\.0\.1|\[::1\]):(\d+)->(?:127\.0\.0\.1|\[::1\]):" + str(port), row
            )
            if match and pid:
                clients[int(match[1])] = pid
        if not clients:
            return {}
        names = command(
            "/bin/ps", "-p", ",".join(str(p) for p in set(clients.values())), "-o", "pid=,comm="
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    labels = {}
    for row in names.splitlines():
        parts = row.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            labels[int(parts[0])] = app_label(parts[1])
    return {p: (pid, labels[pid]) for p, pid in clients.items() if labels.get(pid)}


def watch(get, state, seconds, ready, finish, observed_paths=None):
    """Begin before the user opens an app. Keep evidence after a TCP connection closes."""
    port = state["port"]

    def connections():
        return get("/connections").get("connections") or []

    def check_selection():
        cfg = get("/configs")
        menus = get("/proxies")["proxies"]
        ensure(
            str(cfg.get("mode", "")).lower() == "rule"
            and cfg.get("mixed-port") == port
            and all(menus.get(k, {}).get("now") == v for k, v in state["choices"].items()),
            "观察期间切换了配置或出口，请重新验收",
        )

    baseline = connections()
    observation = Observation(state["profile"], state["menus"], port, time.time(), baseline)
    del baseline
    start = time.monotonic()
    next_check = start + 1
    ready()
    while time.monotonic() - start < seconds and not finish():
        rows = connections()
        # Query the OS only for target connections with missing app metadata.
        if observation.sample(rows):
            before = owners(port)
            if before:
                observation.sample(connections(), before, owners(port))
        if time.monotonic() >= next_check:
            check_selection()
            next_check = time.monotonic() + 1
        time.sleep(0.2)
    check_selection()
    if observed_paths is not None:
        observed_paths.update(observation.paths)
    return observation.report()


VERGE_DIR = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"


def controller_path(root):
    # Verge passes the socket on the command line. Its YAML may name a stale path.
    processes = command("/bin/ps", "-axo", "pid=,command=")
    matches = []
    service = (
        Path("/Library/Application Support/clash-verge-service/users") / str(os.getuid()) / "runtime"
    )
    service_socket = Path("/var/run/clash-verge-service/users") / str(os.getuid()) / "verge-mihomo.sock"
    for line in processes.splitlines():
        if not re.match(r"^\s*\d+\s+/.+/(?:verge-)?mihomo(?:-alpha)?\s", line):
            continue
        local = f" -d {root} " in line or f" -f {root}/clash-verge.yaml " in line
        managed = (
            root == VERGE_DIR and f" -d {service} " in line and f" -f {service}/config.yaml " in line
        )
        match = re.search(r"\s--?ext-ctl-unix[= ]+(/\S+)", line)
        if match and (local or (managed and Path(match[1]) == service_socket)):
            matches.append(Path(match[1]))
    ensure(len(matches) == 1, "无法确定当前 Clash 内核，未开始验收")
    return matches[0]


def record(directory, status, **values):
    live.save(directory / "result", live.encode(dict(status=status, **values)))


def worker(directory, export, root, seconds, core=CORE, passive=False):
    try:
        sock = controller_path(root)
        inode = sock.stat().st_ino
        get = live.controller(root, sock)
        state = active_profile(export, root, get)
        network = network_status(state["runtime"])
        observed = {}

        def current_profile():
            current = active_profile(export, root, get)
            ensure(
                sock.stat().st_ino == inode
                and all(current[k] == state[k] for k in ("port", "choices", "digest")),
                "验收期间配置变化，本次结果未采用",
            )
            return current

        result = watch(
            get,
            state,
            seconds,
            lambda: record(directory, "ready", network=network, passive=passive),
            lambda: (directory / "stop").exists(),
            observed,
        )
        current = current_profile()
        exits = exit_check.recheck(current, observed, core, passive)
        if not passive:
            after = current_profile()
            exit_check.invalidate_switched_paths(exits, current, after)
            current = after
        final = network_status(current["runtime"])
        record(
            directory,
            "complete",
            services=result,
            exits=exits,
            network=final,
            network_changed=network != final,
        )
    except live.Stop as exc:
        record(directory, "failed", message=str(exc))
    except Exception:
        record(directory, "failed", message="无法持续读取当前配置和连接，本次未验收")


def session(token):
    import tempfile

    ensure(re.fullmatch(r"[0-9a-f]{24}", token), "本次验收编号无效")
    return Path(tempfile.gettempdir()) / ("fixed-ip-check-" + token)


def verify_directory(directory):
    ensure(
        directory.is_dir()
        and not directory.is_symlink()
        and directory.stat().st_uid == os.getuid()
        and not directory.stat().st_mode & 0o077,
        "找不到本次私有验收结果",
    )


def wait_for_report(directory, starting):
    deadline = time.monotonic() + (12 if starting else 60)
    path = directory / "result"
    while time.monotonic() < deadline:
        if path.is_file():
            result = live.load(path)
            if result["status"] == "ready" and starting:
                return result
            if result["status"] in ("complete", "failed"):
                (directory / "stop").unlink(missing_ok=True)
                path.unlink()
                directory.rmdir()
                ensure(result["status"] != "failed", result.get("message", "验收失败"))
                ensure(not starting, "观察已结束，未能开始本次验收")
                return result
        time.sleep(0.08)
    live.save(directory / "stop", b"")
    raise live.Stop("无法确认观察程序仍在运行，本次未验收")


def main():
    import argparse, json, secrets

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for op in ("start", "_worker"):
        cmd = commands.add_parser(op)
        cmd.add_argument("export", type=Path)
        cmd.add_argument("--verge-dir", type=Path, default=VERGE_DIR)
        cmd.add_argument("--seconds", type=int, default=180)
        cmd.add_argument("--core", type=Path, default=CORE, help="出口复测使用的 Mihomo 内核")
        cmd.add_argument("--passive", action="store_true", help="只观察，不发起公网 IP 复测")
        if op == "_worker":
            cmd.add_argument("token")
    commands.add_parser("finish").add_argument("token")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "finish":
            directory = session(args.token)
            verify_directory(directory)
            live.save(directory / "stop", b"")
            result = wait_for_report(directory, False)
        else:
            ensure(1 <= args.seconds <= 300, "验收时长应在 1 到 300 秒之间")
            root = args.verge_dir.resolve(strict=True)
            if args.action == "_worker":
                directory = session(args.token)
                verify_directory(directory)
                worker(directory, args.export, root, args.seconds, args.core, args.passive)
                return
            token = secrets.token_hex(12)
            directory = session(token)
            directory.mkdir(mode=0o700)
            subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "_worker",
                    str(args.export.absolute()),
                    token,
                    "--verge-dir",
                    str(root),
                    "--seconds",
                    str(args.seconds),
                    "--core",
                    str(args.core.absolute()),
                    *(["--passive"] if args.passive else []),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            result = dict(wait_for_report(directory, True), session=token, seconds=args.seconds)
        print(json.dumps(result, ensure_ascii=False))
    except live.Stop as exc:
        parser.exit(2, str(exc) + "\n")
    except Exception:
        parser.exit(2, "未完成验收，请核对本机的 Clash 与所选文件\n")


if __name__ == "__main__":
    main()
