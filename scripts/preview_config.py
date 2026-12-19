"""Render a standalone synthetic Mihomo profile. Never import an existing profile."""

# Exact hosts for shared providers. Avoid redirecting entire browsers or runtimes.
DOMAINS = {
    "openai": {
        "DOMAIN-SUFFIX": ("chatgpt.com", "chatgpt.site", "oaistatic.com", "oaiusercontent.com"),
        "DOMAIN": ("api.openai.com",),
    },
    "claude": {
        "DOMAIN-SUFFIX": ("claude.ai", "claude.com", "claudeusercontent.com", "claudeassets.com"),
        "DOMAIN": ("api.anthropic.com",),
    },
    "antigravity": {
        "DOMAIN-SUFFIX": ("antigravity.google",),
        "DOMAIN": ("antigravity.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com"),
    },
    "gemini": {
        "DOMAIN": ("gemini.google.com", "generativelanguage.googleapis.com"),
    },
    "search": {"DOMAIN": ("google.com", "www.google.com")},
}


def auto_group(name, paths, lazy=True):
    return {"name": name, "type": "url-test", "proxies": paths, "hidden": True,
            "url": "https://probe.invalid/generate_204", "expected-status": 204,
            "interval": 7200, "tolerance": 50, "lazy": lazy}


def render(data, plans):
    # Only RFC 5737 placeholders. No listeners or real probe endpoint.
    proxies = {name: {"name": name, "type": "socks5", "server": "198.51.100.%d" % f["id"],
                      "port": 1080, "udp": False}
               for name, f in sorted(data["fronts"].items())}
    groups = [{"name": "Original", "type": "select", "proxies": list(proxies) or ["REJECT"]}]
    rules = ["DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT",
             "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
             "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
             "IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve"]
    pools = {}

    def route(exit_id, fronts):
        paths = []
        for front in fronts:
            name = exit_id + "/" + front
            paths.append(name)
            proxies[name] = {"name": name, "type": "socks5", "port": 1080, "udp": False,
                             "server": "192.0.2.%d" % data["exits"][exit_id]["id"],
                             "dialer-proxy": front}
        if len(paths) == 1:
            return paths[0]
        key = (exit_id, tuple(sorted(fronts)))
        if key not in pools:
            pool = "Pool/" + exit_id + "/" + "+".join(key[1])
            pools[key] = pool
            groups.append(auto_group(pool, paths))
        return pools[key]

    for name, plan in sorted(plans.items()):
        target = "REJECT"
        if not plan["blocked"]:
            target = "AI/" + name
            selected = plan["selected"]
            order = [selected] + [e for e in plan["routes"] if e != selected]
            groups.append({"name": target, "type": "select",
                           "proxies": [route(e, plan["routes"][e]) for e in order]})
        for service in plan["services"]:
            for kind, domains in DOMAINS[service].items():
                for domain in domains:
                    match = kind + "," + domain
                    rules.append("AND,((NETWORK,UDP),(" + match + ")),REJECT")
                    rules.append(match + "," + target)

    daily = data.get("daily", [])
    if daily:
        groups.append(auto_group("Best", daily, lazy=False))
        groups.append({"name": "Auto", "type": "fallback", "proxies": ["Best"] + daily,
                       "url": "https://probe.invalid/generate_204", "interval": 7200, "hidden": True})
        groups.append({"name": "Daily", "type": "select", "proxies": ["Auto", "Original"]})
    rules.append("MATCH," + ("Daily" if daily else "Original"))
    return {"mode": "rule", "allow-lan": False, "tun": {"enable": False},
            "proxies": list(proxies.values()), "proxy-groups": groups, "rules": rules}
