"""Offline region inventory for Mihomo YAML and a direct IP:port:user:password export."""
import argparse
from collections import Counter
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import re


def upstream_region(name):
    flags = re.findall(r"[🇦-🇿]{2}", name)
    if len(set(flags)) == 1:
        return "".join(chr(ord("A") + ord(letter) - ord("🇦")) for letter in flags[0])
    return "unknown"


def inventory(document, lines, lookup):
    # Fixed exits chained through an upstream are already the second hop.
    fronts = Counter(
        upstream_region(proxy["name"]) for proxy in document.get("proxies", [])
        if not proxy.get("dialer-proxy")
    )
    exits = Counter()
    seen = set()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            address, port, user, password = line.strip().split(":", 3)
            ip = ipaddress.IPv4Address(address)
            if not 0 < int(port) <= 65535 or not user or not password:
                raise ValueError()
        except ValueError:
            raise ValueError("unsupported proxy format on line %d" % number) from None
        if ip not in seen:
            seen.add(ip)
            code = (lookup(str(ip)) or {}).get("country", {}).get("iso_code", "")
            exits[code if re.fullmatch("[A-Z]{2}", code) else "unknown"] += 1
    return [(region, exits[region], fronts[region]) for region in sorted(fronts.keys() | exits.keys())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("subscription", type=Path)
    parser.add_argument("fixed_list", type=Path)
    parser.add_argument("--country-db", type=Path, help="Existing local country MMDB")
    args = parser.parse_args()
    try:
        import yaml
        with ExitStack() as stack:
            lookup = lambda _: None
            if args.country_db:
                import maxminddb
                lookup = stack.enter_context(maxminddb.open_database(str(args.country_db))).get
            try:
                document = yaml.safe_load(args.subscription.read_text(encoding="utf-8-sig"))
            except yaml.YAMLError:
                parser.exit(2, "Could not parse subscription YAML.\n")
            lines = stack.enter_context(args.fixed_list.open(encoding="utf-8-sig"))
            counts = inventory(document, lines, lookup)
            print("region  unique_fixed_ips  labeled_fronts")
            for row in counts:
                print(*row)
            if document.get("proxy-providers"):
                print("External proxy-providers excluded; resolve authorized providers before reporting totals.")
    except ImportError as err:
        parser.exit(2, "Missing local dependency: %s\n" % err.name)
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        parser.exit(2, "Check the local database and input formats; no proxy details printed.\n")


if __name__ == "__main__":
    main()
