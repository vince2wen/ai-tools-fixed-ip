// ai-tools-fixed-ip v2. Generated for a private profile. Do not publish.
function main(config) {
  const extra = __FIXED_PAYLOAD__;
  const original = config.proxies || [];
  const groups = config["proxy-groups"] || [];
  const rules = config.rules || [];
  const ns = "FixedIP/";
  const additions = extra.proxies.concat(extra.groups);
  const names = new Set(original.concat(groups).map(p => p.name));
  const matching = additions.filter(p => names.has(p.name));
  if (matching.length) {
    const all = original.concat(groups);
    const same = matching.length === additions.length && matching.every(p =>
      all.some(q => JSON.stringify(p) === JSON.stringify(q)));
    if (same && extra.rules.every(r => rules.includes(r)) &&
        (!extra.daily || rules[rules.length - 1] === "MATCH,FixedIP/Daily")) return config;
    throw Error("managed name conflict");
  }
  if (groups.some(g => g["include-all"] || g["include-all-proxies"]))
    throw Error("existing group would automatically include private proxies");
  if (rules.some(r => r.includes(ns))) throw Error("existing rule references reserved group");
  const before = rules.slice();
  const targets = extra.rules.filter(r => r.startsWith("DOMAIN")).map(r => r.split(","));
  const conflicts = [];
  for (const [index, r] of before.entries()) {
    const tokens = r.toLowerCase().split(/[(),]/).map(s => s.trim());
    const overlap = tokens.some((kind, i) => {
      const value = tokens[i+1];
      if (!value) return false;
      return targets.some(([type, d]) => {
        if (kind === "domain-keyword") return d.includes(value);
        if (kind !== "domain" && kind !== "domain-suffix") return false;
        return d === value || (kind === "domain-suffix" && d.endsWith("." + value)) ||
               (type === "DOMAIN-SUFFIX" && value.endsWith("." + d));
      });
    });
    if (overlap && !extra.overrides.includes(r)) conflicts.push(index);
  }
  if (conflicts.length) throw Error("conflicts=" + conflicts.join(","));
  if (extra.overrides.some(r => !before.includes(r))) throw Error("changed rule");
  if (extra.handoff) {
    const matches = before.filter(r => /IN-TYPE,\s*TUN,/i.test(r));
    const rule = matches[0] || "";
    const target = rule.split(",")[2];
    if (!extra.daily || matches.length !== 1 || rule !== "IN-TYPE,TUN," + target ||
        !original.some(p => p.name === target && ["http","socks5"].includes(p.type) &&
          ["localhost","127.0.0.1","::1"].includes(p.server) && p.port === extra.handoff))
      throw Error("local TUN handoff changed");
    before[before.indexOf(rule)] = "IN-TYPE,TUN,FixedIP/Daily";
  }
  if (extra.daily) {
    if (before[before.length - 1] !== "MATCH," + extra.original)
      throw Error("default route changed");
    before[before.length - 1] = "MATCH,FixedIP/Daily";
  }
  config.proxies = original.concat(extra.proxies);
  config["proxy-groups"] = groups.concat(extra.groups);
  // Preserve leading loopback and private-network exceptions, not broad catch-alls.
  const local = /^(DOMAIN,localhost|DOMAIN-SUFFIX,local|DOMAIN-SUFFIX,lan|IP-CIDR,(127[.]0[.]0[.]0[/]8|10[.]0[.]0[.]0[/]8|172[.]16[.]0[.]0[/]12|192[.]168[.]0[.]0[/]16|169[.]254[.]0[.]0[/]16)|IP-CIDR6,(::1[/]128|fc00::[/]7|fe80::[/]10)),DIRECT(,no-resolve)?$/i;
  let at = 0;
  while (at < before.length && local.test(before[at])) ++at;
  config.rules = before.slice(0, at).concat(extra.rules, before.slice(at));
  return config;
}
