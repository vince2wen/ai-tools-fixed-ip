"""CI only. No credentials or user inputs. Fetch a pinned Mihomo and public routing data."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
from urllib.request import urlopen
from zipfile import ZipFile

HASHES = {
    "darwin-arm64": "49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb",
    "darwin-amd64-compatible": "36cd7990fe964a73fc17d0cfa7faf95e29e2d4cdfbd7c810bdb395f3e34c3f63",
    "linux-amd64-compatible": "fd5dffb1d8b3a9428fc63b42dc31c7620165cb46a76e0fe313eb1d41ef4d0f69",
    "windows-amd64-compatible": "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609",
}
VERSION = "v1.19.36"


def download(url, digest):
    with urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected release asset digest")
    return data


def prepare():
    system = platform.system().lower()
    arch = "arm64" if platform.machine().lower() == "arm64" else "amd64-compatible"
    target = system + "-" + arch
    ext = ".zip" if system == "windows" else ".gz"
    asset = f"mihomo-{target}-{VERSION}{ext}"
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/{asset}"
    binary = download(url, HASHES[target])
    work = Path(os.environ["RUNNER_TEMP"]) / "fixed-ip-tests"
    work.mkdir()
    core = work / ("mihomo.exe" if system == "windows" else "mihomo")
    if system == "windows":
        with ZipFile(io.BytesIO(binary)) as z:
            entry, = (name for name in z.namelist() if name.endswith(".exe"))
            core.write_bytes(z.read(entry))
    else:
        core.write_bytes(gzip.decompress(binary))
        core.chmod(0o700)
    data = json.loads(subprocess.check_output(
        ["gh", "api", "repos/MetaCubeX/meta-rules-dat/releases/latest"], timeout=45))
    assets = {a["name"].lower(): a for a in data["assets"]}
    for name in ("Country.mmdb", "geosite.dat"):
        item = assets[name.lower()]
        (work / name).write_bytes(download(item["browser_download_url"], item["digest"].removeprefix("sha256:")))
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as out:
        print(f"TEST_CORE={core}", file=out)
        print(f"TEST_GEO_DIR={work}", file=out)


if __name__ == "__main__":
    prepare()
