"""Service definitions shared by generation, route validation and observation."""

from pathlib import Path
import re

import live
from live import ensure

BUILTINS = live.load(Path(__file__).with_name("services.json"))
EXTENSION = "x-fixed-ip-services"
SHARED_GOOGLE_API = "cloudcode-pa.googleapis.com"
RESERVED = {"domestic", "daily", "direct", "reject", "match", "browser", "google-ai"}
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
LABEL = re.compile(r"[\w][\w .+-]{0,39}")
APP = re.compile(r"[a-z0-9][a-z0-9 _+.-]{0,63}")


def valid_host(value):
    """Only a literal public DNS name, never a URL, IP, rule or local hostname."""
    return (
        isinstance(value, str) and len(value) <= 253 and HOST.fullmatch(value)
        and not value.endswith((".localhost", ".local", ".lan", ".internal", ".home.arpa",
                                ".invalid", ".test", ".example", ".onion", ".arpa"))
    )


def validate_custom(key, item):
    reason = "自定义工具仅接受名称、别名、主要域名、辅助域名和验收用的应用标识"
    ensure(isinstance(key, str) and re.fullmatch("[a-z][a-z0-9-]{0,23}", key)
           and key not in RESERVED and key not in BUILTINS, "自定义工具代号无效或已被占用")
    ensure(isinstance(item, dict) and item.keys() <= {"name", "aliases", "primary", "extra", "apps", "web"}, reason)
    name = item.get("name", key)
    ensure(isinstance(name, str) and LABEL.fullmatch(name) and name == name.strip(), reason)
    for field in ("primary", "extra", "aliases", "apps", "web"):
        values = item.get(field, [])
        ensure(isinstance(values, list) and len(values) <= 32 and all(isinstance(v, str) for v in values)
               and len(values) == len(set(values)), reason)
    ensure(item.get("primary") and set(item.get("web", [])) <= set(item["primary"]),
           "请指定主要域名，网页验收域名必须在主要域名中")
    ensure(all(valid_host(v) for v in item["primary"] + item.get("extra", [])),
           "请提供准确的小写公网域名，不含协议、路径、通配符或端口")
    ensure(not set(item["primary"]).intersection(item.get("extra", [])), "主要域名和辅助域名重复")
    ensure(all(LABEL.fullmatch(v) and v == v.strip() for v in item.get("aliases", [])), reason)
    ensure(all(APP.fullmatch(v) and v != "browser" for v in item.get("apps", [])), reason)


def domain_rules(item):
    suffix = item.get("suffix", [])
    exact = [host for host in item["primary"] + item.get("extra", [])
             if not any(host == s or host.endswith("." + s) for s in suffix)]
    return {k: tuple(v) for k, v in (("DOMAIN-SUFFIX", suffix), ("DOMAIN", exact)) if v}


class Catalog:
    def __init__(self, custom=None):
        self.custom = {} if custom is None else custom
        ensure(isinstance(self.custom, dict) and len(self.custom) <= 100, "请核对本地工具规则格式")
        self.items = dict(BUILTINS)
        for key, item in self.custom.items():
            validate_custom(key, item)
            self.items[key] = dict(item, menu=item.get("name", key) + " 出口")
        self.aliases, self.groups, self.domains, self.hosts = {}, {}, {}, {}
        self.apps = {}
        for key, item in self.items.items():
            for alias in [key, item.get("name", key), *item.get("aliases", [])]:
                alias = alias.casefold()
                ensure(alias not in RESERVED and self.aliases.setdefault(alias, key) == key,
                       "软件名称或别名重复，请换一个名称")
            group = item.get("group", key)
            menu = item["menu"]
            defaults = item.get("default", [])
            previous, members, regions = self.groups.setdefault(menu, (group, [], defaults))
            ensure(previous == group and regions == defaults, "固定出口菜单重名")
            members.append(key)
            self.domains[key] = domain_rules(item)
            self.hosts[key] = item.get("verify", item["primary"])
            for app in item.get("apps", []):
                ensure(app not in self.apps, "应用标识重复，无法可靠区分验收结果")
                self.apps[app] = app if key in ("openai", "claude") else key

    def target(self, key):
        item = self.items[key]
        if "check" in item:
            url, status, marker = item["check"]
            return dict(name=key, url=url, method="GET", status=status, marker=marker)
        return dict(name=key, url="https://" + self.hosts[key][0] + "/", method="TLS")

    def check_selection(self, selected):
        # A domain can follow only one selector, regardless of process or rule order.
        seen = []
        for menu, (_, services, _) in selected.items():
            for key in services:
                for kind, hosts in self.domains[key].items():
                    suffix = kind == "DOMAIN-SUFFIX"
                    for host in hosts:
                        for other, wide, label in seen:
                            if label != menu and (other == host or (wide and host.endswith("." + other))
                                                  or (suffix and other.endswith("." + host))):
                                raise live.Stop(f"{label} 和 {menu} 的域名重叠，请只保留一个出口规则")
                        seen.append((host, suffix, menu))
        if self.custom:
            for key in self.custom:
                for host in self.items[key]["primary"] + self.items[key].get("extra", []):
                    ensure(host not in ("www.gstatic.com", "www.baidu.com", "api.ipify.org",
                                        "checkip.amazonaws.com"), "该域名用于线路自检，请更换域名")

    def subset(self, selected):
        return {s: self.custom[s] for _, services, _ in selected.values()
                for s in services if s in self.custom}


DEFAULT = Catalog()


def from_profile(profile):
    if EXTENSION not in profile:
        return DEFAULT
    custom = profile[EXTENSION]
    ensure(isinstance(custom, dict) and custom, "自定义工具记录无效")
    catalog = Catalog(custom)
    for key in custom:
        menu = catalog.items[key]["menu"]
        for kind, domains in catalog.domains[key].items():
            ensure(all(f"{kind},{d},{menu}" in profile["rules"] for d in domains),
                   "自定义工具与导出规则不一致")
    return catalog


def load_catalog(custom_file=None, domains=(), library=None):
    """Use an explicit private data file only. A new definition replaces its own id."""
    cached = live.load(library) if library and library.exists() else {}
    custom = live.load(custom_file) if custom_file else {}
    ensure(isinstance(custom, dict) and isinstance(cached, dict), "请核对工具规则文件格式")
    for spec in domains or ():
        key, sep, hosts = spec.partition("=")
        ensure(sep and key not in custom, "请为每个工具提供一组域名，如 mytool=api.example.org")
        custom[key] = dict(primary=[h.strip().lower() for h in hosts.split(",")])
    return Catalog({**cached, **custom}), cached
