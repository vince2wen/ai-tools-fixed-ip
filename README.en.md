# Fixed IP for AI tools · v4

[简体中文](README.md) | **English**

Give your agent a complete proxy node file (such as a Clash node YAML) and a list of static proxies. The Skill benchmarks routes, checks public IPs, and tests the selected services in an isolated Mihomo instance, then outputs a single configuration file for manual import into a proxy client (using **Clash Verge** as an example below).

> **This Skill generates and checks your routing profile.** It leaves imports, the system proxy, TUN, and your existing VPN under your control. After importing the profile, route your traffic into the client yourself or ask an agent separately using the examples below.

This project supplies neither proxy nodes nor static IP addresses. Your existing network setup stays untouched.

## Get started

On macOS, Windows, or Linux, use a complete v4 checkout as the `ai-tools-fixed-ip` Skill or point your agent at its `SKILL.md`. Keep any prior installation separate to avoid mixing versions.

### Prompt to copy

Copy the prompt below and replace both `[...]` placeholders, including the brackets, with the full paths to your local files. Keep file contents and passwords out of the chat.

```text
Please use $ai-tools-fixed-ip to set up fixed IPs for my AI tools.

Please read these two local files.
- Proxy nodes (YAML) [full path to the node file]
- Static IP list (TXT or CSV) [full path to the IP list]

Apply the following routing rules.

- Codex and ChatGPT should use a static IP in Singapore.
- Claude and Claude Code should use a static IP in Singapore.
- Antigravity and Gemini should use a static IP in Hong Kong.
- Google Search should use a static IP in Hong Kong.
- Cursor should use a static IP in the US.
- Automatically select the best available relay for everyday browsing.

Benchmark the routes, verify each group's exit IP, and generate a new Clash profile.
Save the file locally and tell me where to find it.

I'll import it myself. Keep my current network settings unchanged.
```

**Singapore, Hong Kong, and the US are examples.** Remove any tools you don't use and choose regions where you have both a relay and a static IP. Check that the service and your account support each region.

The agent recognizes flags, common Chinese and English place names, and abbreviations in node names. If your static IP list omits regions, provide the path to a companion region file or describe the regions in row order. To see your options first, send a separate message asking the agent to list matching regions offline without running network tests.

## Add another tool

Name each tool and its region in your prompt. For example, “Use the US for Grok and Perplexity, and Japan for Windsurf and Kiro.” Each of these tools gets a separate selector. The agent only tests selected tools and regions.

**For an unlisted tool**, give its name and region, plus exact hostnames if you know them. The agent checks saved rules and vendor documentation first. If the available information is incomplete, it may ask you to use the desktop app while it briefly observes that app’s connections through Clash. It may need a website or hostnames if it cannot attribute the traffic reliably.

Custom rules match exact hosts. After the checks pass, the agent can save the rules locally for reuse. The rule library excludes proxy credentials. Ask to skip saving if you prefer. Changing regions still requires the two input files and a fresh benchmark. See the [custom tool guide (in Chinese)](docs/services.md).

Routing uses domains only. Two apps that reach the same host share its route. The Skill never downloads or refreshes proxy subscriptions.

## Import and verify (using Clash Verge as an example)

1. Open your proxy client (for example, Clash Verge), go to **Profiles**, and drag in the generated YAML.
2. Select the new profile card and switch to **Rule** mode. The profile works standalone without merging old rules, and your previous profile stays available as a fallback.
3. Importing only loads the routing rules—**app traffic still needs to enter the proxy client** (via system proxy, TUN mode, or per-app proxy settings) for the rules to take effect.

Once traffic is going through the client, send **“I've imported the profile. Start verification.”** in the same chat. Wait for the agent to confirm that observation has started, then use your selected apps normally within the next three minutes. Reply **“Done”** when finished. No extra scripts are needed.

The agent checks system proxy and TUN settings. It reports connections to primary service hosts separately from auxiliary traffic, incorrect routes, and missing observations. For instance, a Codex connection to `ab.chatgpt.com` alone is insufficient to confirm a primary connection.

At the end, a temporary core replays each currently selected relay and static proxy to check the public IP. The report shows only the last segment. **An exit can match even if an app bypasses Clash.** The check leaves your active configuration untouched and never reads chat content. Ask for local observation only to skip outbound checks. v3.1 profiles still support exit checks. Earlier profiles support observation only. Regenerate and import a new profile to recheck their IPs.

## Asking an agent to switch traffic after import

Switching live traffic is a separate task for your agent. These examples use Clash. Substitute your own client when appropriate.

### 1. Check which apps already use Clash

> I imported the profile and selected Rule mode. Check the system proxy, TUN, and the local proxy port. Look for primary connections from Codex, Claude Code, and Antigravity in Clash. Leave my network unchanged and report any gaps.

### 2. Move system traffic to Clash before leaving an existing VPN

> I imported the profile into Clash and my computer is still using another VPN. Help me switch in stages.
>
> 1. Check which client currently routes my traffic and whether the two clients have conflicting TUN settings. Prepare a way to recover if I lose connectivity.
> 2. Keep the old VPN running while you verify that Clash can connect independently and this agent session can continue through Clash. Set a per-app proxy if needed.
> 3. After verifying both the session and basic connectivity, disconnect the old VPN, enable Clash TUN if needed, and check AI tools and domestic direct routing. Keep the old VPN connected if independence is uncertain.

### 3. Keep my VPN and route only selected command-line tools through Clash

> Leave my VPN and system network settings untouched. I imported the profile into Clash. Check its local proxy port and set temporary proxy variables only for Claude Code and Codex terminal sessions. Check app connections and exit IPs separately.

### 4. Investigate an app missing from verification

> I imported the profile, but verification missed primary connections from Codex. Check the system proxy, TUN, other VPNs, and the route Codex is using. Share your findings and a plan for my approval before changing anything.

> If your agent session depends on the old VPN, **keep it connected until the new route works**. Otherwise you may lose the session midway through the switch.

## Which traffic switches together

- Codex and ChatGPT share the **OpenAI exit**, including login, legacy chat, and API hosts under openai.com.
- Claude web, the desktop app, and Claude Code share the **Claude exit**, including anthropic.com and its subdomains. Both groups prefer Singapore, then the US. Explicitly choosing Hong Kong prompts an eligibility reminder.
- Antigravity and Gemini can be selected individually or share one **Google AI exit**. Gemini includes related AI Studio hosts. Google Search has a separate selector. Both Google groups prefer Hong Kong by default.
- Up to three verified relay paths serve each static IP. Automatic relay selection keeps the same IP. LAN and mainland Chinese destinations go direct by default. Other unmatched requests use the everyday group. Different apps visiting the same domain share its rule.

## Requirements and limits

- The exported YAML uses the Mihomo (Clash Meta) format. Automated post-import checks support **Clash Verge Rev** on macOS, Windows, and Linux. Your user account needs access to the local core controller.
- You need Python 3.9+, PyYAML, Mihomo, and geo data. macOS uses the built-in `lsof` and `nettop`. Linux and Windows require psutil 6+. Windows also requires pywin32. See the [operator guide and tests (in Chinese)](docs/standalone.md).
- The five new tools and custom tools use TLS handshakes for connectivity tests. Host-only evidence is reported separately when app attribution is unavailable. Some desktop environments do not expose system proxy status.
- The default export follows the current network. After switching between Wi-Fi, Ethernet, and a hotspot, try verifying again. Other VPNs or multiple interfaces may affect routing. Regenerate after a subscription update or if you explicitly bound an interface that changed.
- Only use trusted inputs. The exported YAML contains plaintext proxy credentials. Keep it local and private. Connectivity checks do not guarantee account eligibility or model behavior.

Legacy v2 installation, migration, and recovery tools remain available to existing users. The v4 workflow leaves them unused.
