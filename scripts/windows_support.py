"""Windows-only helpers. No proxy mutation or elevated service operations."""

from contextlib import contextmanager
import ctypes
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import time

import live
from live import ensure


def user_sid():
    import win32api
    import win32con
    import win32security as sec
    token = sec.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    return sec.GetTokenInformation(token, sec.TokenUser)[0]


def mkdir(path):
    """Set a protected, inheritable DACL at creation, before writing any bytes."""
    import pywintypes
    import win32file
    import win32security as sec
    sid = sec.ConvertSidToStringSid(user_sid())
    attrs = pywintypes.SECURITY_ATTRIBUTES()
    attrs.SECURITY_DESCRIPTOR = sec.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")", sec.SDDL_REVISION_1
    )
    win32file.CreateDirectory(str(path), attrs)


def private_acl(path):
    import win32security as sec
    import stat
    if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    sd = sec.GetFileSecurity(str(path), sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION)
    trusted = {sec.ConvertSidToStringSid(user_sid()), "S-1-5-18", "S-1-5-32-544"}
    acl = sd.GetSecurityDescriptorDacl()
    if acl is None or sec.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in trusted:
        return False
    for index in range(acl.GetAceCount()):
        (kind, _), _, *fields = acl.GetAce(index)
        if kind == sec.ACCESS_DENIED_ACE_TYPE:
            continue
        if kind != sec.ACCESS_ALLOWED_ACE_TYPE or sec.ConvertSidToStringSid(fields[-1]) not in trusted:
            return False
    return True


def default_routes():
    # Keep names intact on non-English installations and exclude virtual adapters.
    script = """
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $ids = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -ExpandProperty ifIndex)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
      Where-Object { $ids -contains $_.ifIndex } |
      Select-Object InterfaceAlias,RouteMetric,InterfaceMetric)
    ConvertTo-Json -Compress -InputObject $routes
    """
    shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    raw = subprocess.check_output([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                                  timeout=15, stderr=subprocess.DEVNULL)
    return [(r["RouteMetric"] + (r.get("InterfaceMetric") or 0), r["InterfaceAlias"])
            for r in json.loads(raw.decode("utf-8-sig"))]


def internet_settings():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
        def value(name):
            try:
                return winreg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                return None
        if not value("ProxyEnable"):
            return ("automatic" if value("AutoConfigURL") else "off"), []
        if value("AutoConfigURL"):
            return "mixed", []
        items = []
        for raw in (value("ProxyServer") or "").split(";"):
            kind, _, addr = raw.rpartition("=")
            host, _, port = addr.rpartition(":")
            if not host or not port.isdigit():
                return "unknown", []
            items.append((kind.lower(), host, int(port)))
        return "manual", items


PIPE = "\\\\.\\pipe\\"


def pipe_ready(name):
    import win32pipe
    import pywintypes
    try:
        win32pipe.WaitNamedPipe(name, 50)
        return True
    except pywintypes.error:
        return False


def controller_path(root):
    """Accept a per-user service/sidecar pipe or the one tied to this profile root."""
    import win32security as sec
    import psutil

    key = live.digest(sec.ConvertSidToStringSid(user_sid()).encode())
    names = [PIPE + "verge-mihomo-production-" + key, PIPE + "verge-mihomo-sidecar-release-" + key]
    for proc in psutil.process_iter(["name", "cmdline"]):
        if not re.fullmatch(r"(?:verge-)?mihomo(?:-alpha)?\.exe", proc.info["name"] or "", re.I):
            continue
        args = proc.info["cmdline"] or []
        flags = dict(zip(args, args[1:]))
        pipe = flags.get("-ext-ctl-pipe") or flags.get("--ext-ctl-pipe")
        if pipe and (Path(flags.get("-d", "")) == root or
                     Path(flags.get("-f", "")) == root / "clash-verge.yaml"):
            names.append(pipe)
    candidates = {n for n in names if n.startswith(PIPE) and pipe_ready(n)}
    ensure(len(candidates) == 1, "无法确定当前用户的 Clash 控制接口")
    return candidates.pop()


@contextmanager
def open_pipe(name, expected_pid=None):
    import psutil
    import win32con
    import win32file
    import win32pipe
    from ctypes import wintypes

    ensure(str(name).startswith(PIPE) and re.fullmatch(r"[\w.-]+", str(name)[len(PIPE):]),
           "只接受本机控制接口")
    win32pipe.WaitNamedPipe(str(name), 2000)
    handle = win32file.CreateFile(
        str(name), win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
        win32con.OPEN_EXISTING, 0x00100000, None,  # SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS
    )
    try:
        pid = wintypes.ULONG()
        ensure(ctypes.windll.kernel32.GetNamedPipeServerProcessId(
            wintypes.HANDLE(int(handle)), ctypes.byref(pid)), "无法识别控制接口所属进程")
        process = psutil.Process(pid.value)
        if expected_pid is not None:
            ensure(pid.value == expected_pid, "隔离内核进程已变化")
        else:
            ensure(re.fullmatch(r"(?:verge-)?mihomo(?:-alpha)?\.exe", process.name(), re.I),
                   "控制接口不属于 Mihomo")
        yield handle, (pid.value, process.create_time())
    finally:
        handle.Close()


def identity(pipe, pid=None):
    with open_pipe(pipe, pid) as (_, current):
        return current


class ResponseBuffer(io.BytesIO):
    def makefile(self, *args):
        return self


def controller(pipe, pid=None):
    """Talk HTTP over local IPC. Only the transient child supports menu changes."""
    import pywintypes
    import win32file
    import win32pipe

    original = identity(pipe, pid)

    def get(endpoint, data=None):
        method = "GET" if data is None else "PUT"
        if data is not None:
            ensure(pid is not None and endpoint.startswith("/proxies/"), "只允许切换隔离测试菜单")
        body = b"" if data is None else live.encode(data)
        headers = (f"{method} {endpoint} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
        raw = bytearray()
        with open_pipe(pipe, pid) as (handle, current):
            ensure(current == original, "内核进程已变化")
            win32file.WriteFile(handle, headers.encode("ascii") + body)
            deadline = time.monotonic() + 5
            while True:
                ensure(time.monotonic() < deadline and len(raw) < 32 * 1024 * 1024,
                       "控制接口响应异常")
                try:
                    available = win32pipe.PeekNamedPipe(handle, 0)[1]
                    if available:
                        raw.extend(win32file.ReadFile(handle, min(available, 65536))[1])
                    else:
                        time.sleep(0.01)
                except pywintypes.error as exc:
                    if exc.winerror in (109, 232, 233):
                        break
                    raise
        with http.client.HTTPResponse(ResponseBuffer(raw)) as response:
            response.begin()
            ensure(response.status == (200 if data is None else 204), "内核未接受请求")
            if data is None:
                return json.loads(response.read())
    return get
