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
import platform_support as platform
from platform_support import VERGE_DIR

from live import ensure
from regions import valid_choice
from standalone import CORE, GROUPS
from preview_config import DOMAINS as LEGACY_DOMAINS
from services import APP, DEFAULT, EXTENSION, SHARED_GOOGLE_API, from_profile, valid_host


def executable_name(executable):
    return executable.replace("\\", "/").casefold().rsplit("/", 1)[-1].removesuffix(".exe")


def is_browser(name):
    return re.match(
        r"^(google chrome|chrome|chromium|safari|firefox|microsoft edge|msedge|arc|brave|brave browser|com\.apple\.webkit\.networking)(?:$| helper)",
        name,
    )


def app_label(executable, catalog=DEFAULT):
    """Process names provide evidence only. No routing rule depends on a process."""
    name = executable_name(executable)
    if is_browser(name):
        return "browser"
    for app, label in catalog.apps.items():
        if (name == app or "/" + app + ".app/" in executable.casefold()
                or name.startswith(app + " helper")):
            return label
    return None


def evidence(service, host, app, catalog=DEFAULT):
    item = catalog.items[service]
    if host not in item["primary"]:
        return "auxiliary"
    if app == "browser" and host in item.get("web", []):
        return item.get("web_label", service + "-web")
    if app and app in {catalog.apps[a] for a in item.get("apps", [])}:
        return app
    return "route_only"


def service_hosts(rules, menu, service, catalog=DEFAULT):
    """Index only rules present in this export, including v3.0 exact API hosts."""
    matches = {}
    for table in (LEGACY_DOMAINS, catalog.domains):
        for kind, domains in table.get(service, {}).items():
            for domain in domains:
                if domain != SHARED_GOOGLE_API and f"{kind},{domain},{menu}" in rules:
                    matches[domain] = (service, kind == "DOMAIN-SUFFIX")
    return matches


def client_port(meta, listener):
    if (listener and meta.get("network") == "tcp" and meta.get("sourceIP") in ("127.0.0.1", "::1")
            and str(meta.get("inboundPort")) == str(listener)
            and str(meta.get("sourcePort", "")).isdigit()):
        return int(meta["sourcePort"])
    return None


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
        self.catalog = from_profile(profile)
        for menu, (_, services, _) in self.catalog.groups.items():
            for service in services:
                hosts = service_hosts(rules, menu, service, self.catalog)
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
                app = app_label(process or "", self.catalog)
                port = client_port(m, self.port)
                if not process and port and host in self.catalog.items.get(service, {}).get("primary", ()):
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
                result = "matched" if service in ("daily", "domestic") else evidence(service, host, app, self.catalog)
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
    catalog = from_profile(source)
    for field in ("x-fixed-ip-sha256", EXTENSION):
        if isinstance(imported, dict) and field in source:
            imported.setdefault(field, source[field])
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
            if name != "日常上网":
                ensure(name in catalog.groups and valid_choice(choice, catalog.groups), "无法识别固定出口")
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
        if platform.SYSTEM == "darwin":
            proxy = system_proxy(command("/usr/sbin/scutil", "--proxy"), runtime)
        else:
            proxy = platform.proxy_status(runtime)
    except (OSError, subprocess.SubprocessError, ValueError):
        proxy = "unknown"
    tun = runtime.get("tun") or {}
    status = "off" if tun.get("enable") is False else "unknown"
    if tun.get("enable") is True:
        status = "enabled"
        device = tun.get("device") or ""
        if platform.SYSTEM != "darwin" and device:
            stats = platform.psutil_module().net_if_stats()
            if device in stats:
                status = "up" if stats[device].isup else "down"
        elif re.fullmatch(r"utun[0-9]+", device):
            try:
                flags = command("/sbin/ifconfig", device).split("\n", 1)[0]
                status = "up" if re.search(r"\bUP\b", flags) else "down"
            except subprocess.CalledProcessError:
                status = "missing"
            except (OSError, subprocess.SubprocessError):
                pass
    return dict(system_proxy=proxy, tun=status)


def owners(port, catalog=DEFAULT, identify=None):
    """Resolve missing process metadata without inspecting command-line arguments."""
    if identify is None:
        identify = lambda name: app_label(name, catalog)
    if platform.SYSTEM != "darwin":
        return platform.owner_labels(port, identify)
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
            labels[int(parts[0])] = identify(parts[1])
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
            before = owners(port, observation.catalog)
            if before:
                observation.sample(connections(), before, owners(port, observation.catalog))
        if time.monotonic() >= next_check:
            check_selection()
            next_check = time.monotonic() + 1
        time.sleep(0.2)
    check_selection()
    if observed_paths is not None:
        observed_paths.update(observation.paths)
    return observation.report()


def controller_path(root):
    if platform.SYSTEM == "win32":
        import windows_support
        return windows_support.controller_path(root)
    if platform.SYSTEM != "darwin":
        return platform.linux_controller(root)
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


def discover(get, app, seconds, ready, finish, listener=None):
    """Return candidate hosts only, without URLs, paths, other apps or raw sessions."""
    ensure(APP.fullmatch(app) and not is_browser(app) and app not in
           {"browser", "python", "python3", "node", "electron", "java", "curl", "webview2", "msedgewebview2"},
           "请指定独立应用的进程名，网页工具请提供网址或官方域名")

    def identify(process):
        name = executable_name(process)
        return app if name == app or name.startswith(app + " helper") else None

    def rows():
        return get("/connections").get("connections") or []

    baseline = {r["id"]: (r.get("upload", 0), r.get("download", 0)) for r in rows() if r.get("id")}
    found = set()
    ready()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not finish() and len(found) < 64:
        pending = {}
        for row in rows():
            meta = row.get("metadata") or {}
            process = meta.get("processPath") or meta.get("process")
            uid = row.get("id")
            host = (meta.get("host") or "").lower().rstrip(".")
            if not uid or not valid_host(host) or host in found:
                continue
            up, down = baseline.get(uid, (0, 0))
            if row.get("upload", 0) <= up or row.get("download", 0) <= down:
                continue
            if process and identify(process):
                found.add(host)
                if len(found) == 64:
                    break
            elif not process:
                port = client_port(meta, listener)
                if port:
                    pending[uid] = (port, host)
        if pending:
            before = owners(listener, identify=identify)
            if before:
                # A source port can be reused. Require the same connection and
                # the same owning process on both sides of another sample.
                current = rows()
                after = owners(listener, identify=identify)
                for row in current:
                    uid = row.get("id")
                    if uid not in pending or len(found) >= 64:
                        continue
                    port, host = pending[uid]
                    meta = row.get("metadata") or {}
                    if (port in before and before[port] == after.get(port)
                            and port == client_port(meta, listener)
                            and host == (meta.get("host") or "").lower().rstrip(".")
                            and identify(meta.get("processPath") or meta.get("process") or app)):
                        found.add(host)
        time.sleep(0.2)
    return sorted(found)


def worker(directory, export, root, seconds, core=CORE, passive=False, app=None):
    try:
        sock = controller_path(root)
        inode = platform.control_identity(sock)
        if platform.SYSTEM == "win32":
            import windows_support
            get = windows_support.controller(sock)
        else:
            get = live.controller(root, sock)
        if app is not None:
            candidates = discover(
                get, app, seconds, lambda: record(directory, "ready", passive=True),
                lambda: (directory / "stop").exists(),
                get("/configs").get("mixed-port"),
            )
            ensure(platform.control_identity(sock) == inode, "观察期间内核变化，未采用候选域名")
            record(directory, "complete", candidates=candidates)
            return
        state = active_profile(export, root, get)
        network = network_status(state["runtime"])
        observed = {}

        def current_profile():
            current = active_profile(export, root, get)
            ensure(
                platform.control_identity(sock) == inode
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
        platform.is_private(directory),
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
    for op in ("start", "discover", "_worker"):
        cmd = commands.add_parser(op)
        if op == "discover":
            cmd.add_argument("app", help="只观察指定桌面应用的候选域名")
        else:
            cmd.add_argument("export", type=Path)
        cmd.add_argument("--verge-dir", type=Path, default=VERGE_DIR)
        cmd.add_argument("--seconds", type=int, default=180)
        cmd.add_argument("--core", type=Path, default=CORE, help="出口复测使用的 Mihomo 内核")
        cmd.add_argument("--passive", action="store_true", help="只观察，不发起公网 IP 复测")
        if op == "_worker":
            cmd.add_argument("token")
            cmd.add_argument("--app")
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
                worker(directory, args.export, root, args.seconds, args.core, args.passive, args.app)
                return
            discovering = args.action == "discover"
            token = secrets.token_hex(12)
            directory = session(token)
            platform.create_private(directory)
            subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "_worker",
                    str(root if discovering else args.export.absolute()),
                    token,
                    "--verge-dir",
                    str(root),
                    "--seconds",
                    str(args.seconds),
                    "--core",
                    str(args.core.absolute()),
                    *(["--passive"] if args.passive else []),
                    *(["--app", executable_name(args.app)] if discovering else []),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **platform.child_options(),
            )
            result = dict(wait_for_report(directory, True), session=token, seconds=args.seconds)
        print(json.dumps(result, ensure_ascii=False))
    except live.Stop as exc:
        parser.exit(2, str(exc) + "\n")
    except Exception:
        parser.exit(2, "未完成验收，请核对本机的 Clash 与所选文件\n")


if __name__ == "__main__":
    main()
