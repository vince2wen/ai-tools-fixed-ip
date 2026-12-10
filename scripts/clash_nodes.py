"""Read local Clash Verge nodes or a verified Clash/Mihomo config. Never fetch subscriptions."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys

from inventory import upstream_region


def read_yaml(path):
    import yaml
    with path.open(encoding="utf-8-sig") as source:
        return yaml.safe_load(source) or {}


def verge_dir():
    app_id = "io.github.clash-verge-rev.clash-verge-rev"
    if sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    elif os.name == "nt":
        base = Path(os.environ["APPDATA"])
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    return base / app_id


def active_file(directory):
    index = read_yaml(directory / "profiles.yaml")
    current = index.get("current")
    if not current:
        raise ValueError("no active profile")
    for entry in index.get("items") or []:
        if entry.get("uid") == current and entry.get("type") in ("local", "remote"):
            return local_path(directory / "profiles", entry["file"])
    raise ValueError("active profile not found")


def local_path(base, value):
    root = base.resolve()
    path = (root / value).resolve()
    path.relative_to(root)
    return path


def collect(config, core_dir):
    doc = read_yaml(config)
    nodes = {}
    unresolved = 0
    ambiguous = set()

    def merge(items):
        for item in items:
            if not isinstance(item, dict) or not all(item.get(k) for k in ("name", "type", "server", "port")):
                continue
            name = item["name"]
            if name in nodes and nodes[name] != item:
                ambiguous.add(name)
            else:
                nodes[name] = item

    merge(doc.get("proxies") or [])
    for provider in (doc.get("proxy-providers") or {}).values():
        if provider.get("payload"):
            merge(provider["payload"])
        elif core_dir and provider.get("path"):
            try:
                saved = read_yaml(local_path(core_dir, provider["path"]))
                merge(saved["proxies"])
            except (OSError, KeyError, ValueError):
                unresolved += 1
        else:
            unresolved += 1
    upstreams = [v for k,v in nodes.items() if k not in ambiguous and not v.get("dialer-proxy")]
    return upstreams, len(nodes) - len(ambiguous) - len(upstreams), unresolved, len(ambiguous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verge-dir", type=Path, help="Verge application data directory")
    parser.add_argument("--config", type=Path, help="Verified loaded or active configuration file")
    parser.add_argument("--core-dir", type=Path, help="Actual core data directory for provider caches")
    args = parser.parse_args()
    try:
        import yaml
    except ImportError:
        parser.exit(2, "PyYAML unavailable; use a local YAML reader.\n")
    try:
        config = args.config or active_file(args.verge_dir or verge_dir())
        nodes, chains, missing, conflicts = collect(config, args.core_dir)
        print(json.dumps({"source": "supplied_config" if args.config else "active_profile",
                          "candidate_nodes": len(nodes),
                          "regions_by_flag": dict(Counter(upstream_region(n["name"]) for n in nodes)),
                          "chained_entries": chains, "unresolved_providers": missing,
                          "conflicting_names": conflicts}))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, yaml.YAMLError):
        parser.exit(2, "Cannot identify or read active nodes. Check the running client's config path.\n")


if __name__ == "__main__":
    main()
