"""Host-specific parts of the standalone workflow. Never change a route or system proxy."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

import live
from live import ensure


SYSTEM = sys.platform
APP_ID = "io.github.clash-verge-rev.clash-verge-rev"


def default_paths():
    home = Path.home()
    if SYSTEM == "darwin":
        return (Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"),
                home / "Library/Application Support" / APP_ID)
    if SYSTEM == "win32":
        data = Path(os.getenv("APPDATA", home / "AppData/Roaming")) / APP_ID
        roots = [Path(os.getenv("ProgramFiles", "C:/Program Files")),
                 Path(os.getenv("LOCALAPPDATA", home / "AppData/Local")) / "Programs"]
        candidates = [root / "Clash Verge" / "verge-mihomo.exe" for root in roots]
        names = ["verge-mihomo.exe", "mihomo.exe"]
    else:
        data = Path(os.getenv("XDG_DATA_HOME", home / ".local/share")) / APP_ID
        candidates = [Path(prefix) / "verge-mihomo" for prefix in
                      ("/usr/bin", "/usr/lib/clash-verge", "/opt/clash-verge", "/usr/local/bin")]
        names = ["verge-mihomo", "mihomo"]
    for name in names:
        binary = shutil.which(name)
        if binary and Path(binary).is_absolute() and Path(binary).parent.resolve() != Path.cwd():
            candidates.append(Path(binary))
    return next((p for p in candidates if p.is_file()), candidates[0]), data


CORE, VERGE_DIR = default_paths()


def psutil_module():
    try:
        import psutil
        ensure(hasattr(psutil.Process, "net_connections"), "请安装 psutil 6 或更新版")
        return psutil
    except ImportError:
        raise live.Stop("Windows 和 Linux 需要 psutil 6 或更新版") from None


def is_private(path):
    if not path.is_dir() or path.is_symlink():
        return False
    if SYSTEM == "win32":
        import windows_support
        return windows_support.private_acl(path)
    return path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077


def create_private(path):
    """Never tighten an existing folder's permissions behind the user's back."""
    ensure(not path.exists() and not path.is_symlink(), "请选择尚不存在的私有目录")
    if SYSTEM == "win32":
        import windows_support
        windows_support.mkdir(path)
    else:
        path.mkdir(mode=0o700)
    ensure(is_private(path), "无法确认新建目录的访问权限")


@contextmanager
def temporary(short=False):
    # Unix domain sockets have a short path limit. Windows uses named pipes.
    base = "/tmp" if short and SYSTEM != "win32" else None
    with tempfile.TemporaryDirectory(prefix="fixed-", dir=base) as tmp:
        path = Path(tmp).resolve()
        if SYSTEM == "win32":
            path = path / "private"
            create_private(path)
        yield path


def publish(path, data):
    """Atomic no-replace. NTFS rename fails if the target already exists."""
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if SYSTEM == "win32":
            os.rename(name, path)
        else:
            os.link(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def child_options():
    if SYSTEM == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW}
    return {"start_new_session": True}


def core_env(work):
    # Never inherit a CLASH_OVERRIDE_* control endpoint or a proxy environment.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "PATHEXT",
                                           "COMSPEC", "LANG", "LC_ALL") if key in os.environ}
    env.update(HOME=str(work), USERPROFILE=str(work), TMP=str(work), TEMP=str(work))
    return env


def valid_device(name):
    if SYSTEM == "darwin":
        return re.fullmatch(r"en[0-9]+", name) is not None
    return (bool(re.fullmatch(r"[\w][\w. ()+-]{0,95}", name)) and name == name.strip()
            and not re.match(r"^(?:lo(?:opback)?\d*$|utun|tun|tap|wg\d|tailscale|docker|veth|virbr|zt\w{8})",
                             name, re.I))


def linux_defaults(routes):
    found = []
    for row in routes.splitlines()[1:]:
        parts = row.split()
        if len(parts) >= 8 and parts[1] == parts[7] == "00000000" and int(parts[3], 16) & 1:
            found.append((int(parts[6]), parts[0]))
    return found


def primary_device(requested=None):
    reason = "无法确定出站网卡，请核对当前联网网卡后用 --interface 指定"
    if SYSTEM == "darwin":
        text = subprocess.check_output(
            ["/usr/sbin/scutil"], input="show State:/Network/Global/IPv4\n", text=True,
            stderr=subprocess.DEVNULL, timeout=5,
        )
        devices = re.findall(r"PrimaryInterface\s*:\s*(en[0-9]+)\b", text)
        ensure(len(devices) == 1 and requested in (None, devices[0]), "没有找到唯一物理网络接口")
        return devices[0]
    ps = psutil_module()
    addresses = ps.net_if_addrs()
    active = {name for name, stat in ps.net_if_stats().items()
              if stat.isup and valid_device(name) and
              any(addr.family == socket.AF_INET for addr in addresses.get(name, []))}
    if requested:
        ensure(requested in active, reason)
        return requested
    if SYSTEM == "win32":
        import windows_support
        routes = windows_support.default_routes()
    else:
        routes = linux_defaults(Path("/proc/net/route").read_text())
    candidates = sorted((metric, name) for metric, name in routes if name in active)
    ensure(candidates and (len(candidates) == 1 or candidates[0][0] < candidates[1][0]), reason)
    return candidates[0][1]


def listeners(pid):
    if SYSTEM == "darwin":
        ensure(shutil.which("lsof"), "需要 lsof 核实隔离端口")
        rows = subprocess.run(
            ["lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN", "-Fn"],
            capture_output=True, text=True, timeout=4,
        ).stdout.splitlines()
        return {int(r.rsplit(":", 1)[-1]) for r in rows if r.startswith("n127.0.0.1:")}
    ps = psutil_module()
    return {c.laddr.port for c in ps.Process(pid).net_connections(kind="tcp4")
            if c.status == ps.CONN_LISTEN and c.laddr.ip == "127.0.0.1"}


def verify_interface(pid, device):
    """Called with the target TLS socket still open. Verify the test core's source IPs."""
    ps = psutil_module()
    addresses = {a.address for a in ps.net_if_addrs().get(device, []) if a.family == socket.AF_INET}
    outgoing = {c.laddr.ip for c in ps.Process(pid).net_connections(kind="tcp4")
                if c.status == ps.CONN_ESTABLISHED and c.raddr and not c.raddr.ip.startswith("127.")}
    ensure(outgoing and outgoing <= addresses, "无法确认测试内核使用了指定网卡的地址，停止测试")


def linux_controller(root):
    uid = os.getuid()
    service = Path("/run/clash-verge-service/users") / str(uid) / "verge-mihomo.sock"
    found = set()
    ps = psutil_module()
    for proc in ps.process_iter(["name", "cmdline", "uids"]):
        info = proc.info
        if not re.fullmatch(r"(?:verge-)?mihomo(?:-alpha)?", info["name"] or ""):
            continue
        if not info["uids"] or info["uids"].effective not in (0, uid):
            continue
        args = info["cmdline"] or []
        flags = dict(zip(args, args[1:]))
        sock = flags.get("-ext-ctl-unix") or flags.get("--ext-ctl-unix")
        if not sock:
            continue
        if (flags.get("-d") == str(root) or flags.get("-f") == str(root / "clash-verge.yaml")
                or (root == VERGE_DIR and Path(sock).resolve() == service)):
            found.add(Path(sock))
    if not found:
        candidates = [root / "verge-mihomo.sock"]
        if root == VERGE_DIR:
            candidates.append(service)
        found = {p for p in candidates if p.is_socket() and not p.is_symlink()}
    ensure(len(found) == 1, "无法确定当前用户的 Clash 控制接口")
    return found.pop()


def control_identity(endpoint):
    if SYSTEM == "win32":
        import windows_support
        return windows_support.identity(endpoint)
    return endpoint.stat().st_ino


def owner_labels(port, label):
    ps = psutil_module()
    clients = {}
    try:
        for row in ps.net_connections(kind="tcp"):
            if not (row.pid and row.status == ps.CONN_ESTABLISHED and row.raddr
                    and row.raddr.port == port and row.raddr.ip in ("127.0.0.1", "::1")
                    and row.laddr.ip in ("127.0.0.1", "::1")):
                continue
            try:
                process = ps.Process(row.pid)
                if process.username() != ps.Process().username():
                    continue
                value = label(process.name())
                if value:
                    clients[row.laddr.port] = row.pid, value
            except (ps.Error, OSError):
                continue
    except (ps.Error, OSError):
        return {}
    return clients


def proxy_status(runtime):
    """Read Windows Internet Settings or GNOME proxy mode. Unknown is not off."""
    def matches(kind, host, port):
        ports = {runtime.get("mixed-port"), runtime.get("socks-port" if kind == "socks" else "port")}
        return host.strip("[]").lower() in ("127.0.0.1", "::1", "localhost") and port > 0 and port in ports

    if SYSTEM == "win32":
        import windows_support
        status, proxies = windows_support.internet_settings()
    else:
        if not os.getenv("DBUS_SESSION_BUS_ADDRESS") or not shutil.which("gsettings"):
            return "unknown"

        def setting(key, kind=""):
            return subprocess.check_output(
                ["gsettings", "get", "org.gnome.system.proxy" + kind, key],
                text=True, timeout=2, stderr=subprocess.DEVNULL,
            ).strip().strip("'")

        mode = setting("mode")
        if mode != "manual":
            return {"none": "off", "auto": "automatic"}.get(mode, "unknown")
        status = "manual"
        proxies = [(kind, setting("host", "." + kind), int(setting("port", "." + kind)))
                   for kind in ("http", "https", "socks")]
    if status != "manual":
        return status
    flags = [matches(kind, host, port) for kind, host, port in proxies if host]
    if not flags:
        return "unknown"
    return "clash" if all(flags) else ("mixed" if any(flags) else "other")
