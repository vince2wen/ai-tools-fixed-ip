# Fixed IP for AI tools · v3

[简体中文](README.md) | **English**

Give your agent a local Clash YAML containing complete proxy definitions and a list of static proxies. The Skill measures routes, checks public IPs and tests the selected services in an isolated Mihomo instance. You receive a single YAML file for manual import. Your running profile, VPN and system proxy stay untouched.

## Get started

Use a complete v3 checkout as the `ai-tools-fixed-ip` Skill or point the agent at its `SKILL.md`. Keep any prior installation separate. This project supplies neither proxies nor IP addresses.

> Use $ai-tools-fixed-ip to make a Clash profile. Use Singapore for Codex and Claude, Hong Kong for Gemini. Benchmark the routes and check the exits. I will import the file myself.

Give local paths instead of pasting credentials. Regions may come from a CSV, a companion regions file or a description of the rows in your text list. Ask for an offline inventory if you only want to check the inputs.

In Clash Verge, open Profiles, drag in the YAML, select the new card and use Rule mode. Keep the old profile available. Decide separately whether to enable the system proxy. The new file has its own rules.

After import, ask the agent to verify routing. Wait until observation starts, use the selected apps, then tell the agent you are done. The report distinguishes app traffic from domain-only matches and missing evidence. Sampling can miss very short connections.

## Routing and limits

Codex and ChatGPT share one selector. Claude web and Claude Code share another. Both prefer Singapore and support the US. Antigravity and Gemini can be selected individually or share Google AI. Google Search has its own selector. These groups prefer Hong Kong and can also use Singapore and the US, subject to account eligibility.

Up to three verified paths serve each static IP. Automatic relay selection keeps that IP. LAN and mainland Chinese destinations use direct rules. Other traffic uses ordinary upstreams. Apps bypassing Clash are outside these domain rules.

This workflow targets macOS with Clash Verge Rev, Python 3.9+, PyYAML, Mihomo, local geographic data, curl, lsof and nettop. Use only trusted inputs. Keep the exported file private as it contains credentials. Regenerate it when the physical network interface or subscription changes. Legacy v2 migration and installation commands are outside the v3 workflow. See the [operator guide and tests in Chinese](docs/standalone.md).
