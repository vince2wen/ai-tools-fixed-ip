# Fixed IP for AI Coding Tools (`ai-tools-fixed-ip`) Tutorial

[简体中文](README.md) | **English**

> **v2 offline preview** — Run `python3 -B scripts/preview.py examples/offline.json --format json` to inspect independent service groups with synthetic data. The preview never contacts or changes Clash. See the [preview guide in Chinese](docs/offline-preview.md). The live workflow below still uses the original shared selector.

Want **Codex, Claude Code, Antigravity, or T3 Code** to consistently exit through the same static IP—without switching your browser or other everyday apps to that IP, and without hand-writing chained proxy and routing rules yourself?

This tutorial walks you step by step through installing this skill and letting your AI agent guide you through **read nodes and fixed IPs → choose exit regions in chat → test routes → review pairings and confirm → apply and verify each tool**.

Here is the end-state routing layout you will get:

```text
Everyday apps (browser, chat, etc.) ──▶ Your existing proxy route (unchanged)
Selected AI coding tools            ──▶ Existing upstream node ──▶ Your static IP exit proxy ──▶ AI services
```

> **Two things upfront**
> 1. **This skill does not provide free proxy nodes or static IPs.** It safely chains, tests, and configures routes using the services you already have.
> 2. **It never modifies your proxy configuration without your explicit approval.** If you only want to inspect your current setup, you can stop at the report.

---

## Fastest Way to Start: Copy This Prompt to Your Agent

Don't want to run installation commands yourself? Copy and paste the prompt below directly into **Codex, Claude Code, Antigravity**, or any AI agent with local file access—it will **install the skill and immediately start guiding you**:

```text
Please install and use the ai-tools-fixed-ip skill for me:
1. Install https://github.com/vince2wen/ai-tools-fixed-ip.git into your local skills directory (for Codex, put it in ~/.codex/skills/ai-tools-fixed-ip; if the directory already exists, ask me before updating it).
2. After installing, read SKILL.md from that directory and immediately follow its beginner workflow to help me set up a fixed IP for my AI coding tools.
3. Read the node file I specify or discover nodes in my existing proxy client. Reuse the fixed IP list and regions I provide. Ask only for missing details. Apply the plan after I confirm it and use aliases in reports.
```

> - **Only want an inspection without changing anything?** Change "help me set up a fixed IP for my AI coding tools" in step 2 to "inspect my current setup only without modifying any configuration".
> - **First-time install note:** Your agent can read `SKILL.md` and guide you right away in the same session. To pick it from the Codex skills menu (`给 AI 工具固定 IP`) later, simply start a new session.
> - Prefer manual installation or want to see what happens at each stage first? Keep reading the full walkthrough below.

---

## Before You Start

Check what you have on hand before beginning (**no need to export or clean up config files ahead of time**):

- **An AI coding agent that supports local skills:** Examples below use **Codex** (which also reads the skill menu metadata in `agents/openai.yaml`); other `SKILL.md`-compatible agents work the same way once placed in their skills directory.
- **First hop (upstream node):** The proxy client and working nodes you normally use to reach AI tools. If they already run in your client, you can start right away—no separate YAML file needed.
- **Second hop (static IP exit proxy):** A static/fixed IP proxy service you purchased (you need protocol, host, port, auth method, and expected exit IP; a bare public IP alone is not enough). The easiest option is downloading the proxy list file from your provider's dashboard and keeping it locally.

### Support Scope

It helps to distinguish between **which AI tools the skill can identify** and **which proxy clients it can test and configure automatically**:

| Area | Current Support | Details |
| :--- | :--- | :--- |
| **AI tools recognized** | Codex, T3 Code, Claude Code, Antigravity | Generates narrow rules based on actual installation and live connections rather than hijacking broad domains. Note: T3 Code model requests may originate from a container or remote server and must be handled on the host actually sending requests. |
| **Automated isolated probing & setup** | **Mihomo core** (e.g., Clash Verge) | Discovery and testing use the active client and its supported protocols. See the five steps below for the bundled runner’s limits and how changes are applied. |
| **Other proxy clients** | Read-only capability check first | The agent checks support for isolated tests, persistent routing and rollback. It uses the client’s CLI first and its interface for the remaining operations. If a capability is missing, you decide whether to use another setup. |

---

## The five-step workflow

For example: “I have Clash and a fixed IP list at `~/Downloads/static-proxies.txt`. Set up Japanese and Singaporean exits for Codex and T3 Code using Clash Verge in TUN mode.”
To test the skill from scratch, ask for the five steps in an independent new chat. It receives the original inputs and your choices and verifies the setup on the machine. See the [full workflow](SKILL.md).

### Step 1. Read the upstream nodes and fixed IP list

The agent reads the active client configuration and locally cached node providers. If you specify a node file, it uses that file. It reuses any fixed IP list path you already supplied. It asks for a client export only if the active configuration, running core and local caches cannot supply the nodes. You can stop after a read-only inspection. For a container or remote backend, first identify the machine that sends the requests.

### Step 2. Choose exit regions in the chat table

The agent shows regions with fixed IPs and any region you named that lacks an exit. For example:

| Exit region | Unique fixed IPs | Same-region upstream nodes |
| --- | ---: | ---: |
| Japan | 2 | 4 |
| Singapore | 1 | 3 |
| Hong Kong | 0 | 2 |

Counts use distinct expected public exit IPs. Regions come from provider metadata or a local GeoIP database, with the source identified. A confirmed absence is shown as zero and unresolved entries are marked unverified. Select one or more regions. If you already chose them, or only one is available, testing begins as soon as the table is shown. Hong Kong in this example is still eligible as an upstream.

### Step 3. Follow the live route tests

- **Screen candidates.** Isolated probes preserve the current selection and TUN state. They time the connection to each upstream, then the handshake with the fixed proxy through it. The second measurement starts at the client. A separate upstream-to-proxy measurement requires timing at the upstream itself. Unobservable legs are marked unmeasured.
- **Check the whole chain.** Each selected fixed IP gets at least one trial. After an HTTPS echo matches the expected IP exactly, the agent sends a read-only probe to each target service without credentials or model generation. An unverified exit skips the service probes for that round. One service failure still allows the others to run.
- **Retest and fill gaps.** By default, two same-region upstreams and two distinct exits produce four candidate pairs. Shortlisted pairs get three rounds each. With one exit, compare upstreams. If you specify one shared upstream, compare the exits through it. When pairings or service coverage fall short, test the next eligible candidates until the gap is filled or the authorized set is exhausted. The agent asks before expanding to a different upstream region and continues other authorized regions. Chat updates show the region, current pair, completed/total pairs, rounds and reasons for extra tests. Download throughput is a separate, bounded test on request.

The bundled Mihomo runner works on macOS/Linux with an installed Mihomo core, curl and lsof. It supports independently dialable upstreams and HTTP/SOCKS5 fixed proxies. It rejects an upstream that depends on another dialer or skips TLS verification. In those cases the agent checks for an equivalent isolated test and flags missing measurements. [Mihomo testing and configuration](references/mihomo.md)

### Step 4. Review pairings and results for each service

By default, each selected region keeps up to two verified fixed IPs (or more if you request them), and **each exit keeps multiple verified upstreams in its own inner `url-test` group** to auto-select the best relay without ever changing the IP. With only one fixed IP, the original single-exit layout is preserved with no extra outer selector. The pairing table gives the upstream, exit, both leg timings and matching IP echoes per attempted round. A second table breaks results down by service. For example:

| Pair | Service (tools) | Passed / attempted | Median TTFB of passes | Failures or skips |
| --- | --- | ---: | ---: | --- |
| HK-03 → JP-01 | ChatGPT (Codex, T3 Code) | 2/2 | 530 ms | 1 round skipped because the exit was unverified |
| HK-03 → JP-01 | DeepSeek (Cindy) | 0/2 | — | 2 unexpected responses, 1 round skipped |

This pair offers partial coverage. A shared default requires a matching exit and all target services passing **in the same round**. Compare all-service success rates first, then timings for the same service. If coverage remains partial, the report names the affected tools and leaves the default unset. A service with no attempts is untested. A service that failed every attempt shows 0/N.

The preview names the client, default exit, affected tools and domains, failure behavior, reload impact and recovery procedure. For TUN it includes which traffic will be captured. Stop here for benchmarking only, or confirm the specific plan once to apply it.

### Step 5. Apply the shared selector and verify each tool

1. **Use the existing client.** The agent backs up and validates a copy, uses supported CLI operations first, completes remaining operations in the same client’s interface and reads back the live state. In Clash Verge it adds the exits, groups and rules through the active profile’s persistent extension. One profile stays one. With several, only the active profile is extended. An empty client plus a node file gets one active profile containing the ordinary nodes, routing rules and fixed exits.
2. **Select a route on the Proxies page.** For example, open **Clash Verge → Proxies → AI 出口** and manually select **Japan exit JP-01** or **Singapore exit SG-01**. Each actual fixed IP gets a separate option with a stable identifier. By default, each exit uses an inner `url-test` group to automatically choose among multiple verified upstreams leading to **that same fixed IP**—the card names the exit and its current child names the active upstream (expand the group if the client hides the child; if only one upstream passes for an exit, it uses that single chain directly). Ordinary proxy groups remain independently selectable. New model connections from every integrated tool follow the shared selection. If all upstreams for the selected exit fail, target requests fail rather than silently switching IPs. With only one fixed IP, no extra outer selector is created and AI rules point directly to that exit.
3. **Test the switch.** Record the current exit A, select a verified exit B in the live client and compare the visible card, the core’s selected chain and an independent public IP echo on that chain. Check ordinary traffic against its baseline. Send a normal model request from each tool’s target backend, reconnecting long-lived sessions if needed. When TUN is requested, the agent persistently enables rule mode and the virtual interface, then verifies the TUN inbound, matched rule and final chain on each real new connection. A service probe or explicit-proxy connection alone leaves that tool’s TUN check pending.
4. **Read the results.** The chat report lists each tool and backend, selected exit, observed connection and verification status. A test-only switch is restored to A and checked. If you selected B for daily use, it stays selected. With one fixed IP, verify that exit and each tool’s new connection directly.

---

## Rollback and ongoing maintenance

- **Need to undo changes?**
  A backup is created before applying. If applying or reloading fails, only that change is rolled back without overwriting your later edits. You can also ask the agent to restore from backup at any time.
- **What if your proxy subscription updates later?**
  Re-run this skill after updating your subscription; it only re-tests definitions that changed and **never silently swaps your fixed exit IP**.

---

## Manual installation

To install manually, choose either option below (using Codex's default `~/.codex/skills/` path as an example):

### Option A: Clone with Git (Recommended)

Run in your terminal:

```bash
mkdir -p ~/.codex/skills
git clone https://github.com/vince2wen/ai-tools-fixed-ip.git ~/.codex/skills/ai-tools-fixed-ip
```

### Option B: Download ZIP

1. Click **Code → Download ZIP** on the GitHub repository page.
2. Unzip it and rename the folder to `ai-tools-fixed-ip`.
3. Move the folder to `~/.codex/skills/ai-tools-fixed-ip` (make sure `SKILL.md` is directly inside it).

> **Verify installation:** Reopen or start a new Codex session and check that **`给 AI 工具固定 IP`** (`ai-tools-fixed-ip`) appears in your skills list.

---

## FAQ

**1. Will this change the IP of my browser or other apps?**
The goal is to preserve the existing exit for ordinary traffic. If you request TUN, the agent records the baseline first, checks ordinary sites, LAN and DNS after activation, and rolls back the network changes if these controls deviate.

**2. Why isn't checking an "IP lookup" website in my browser enough?**
A browser tab, an IP-check endpoint, and a desktop/CLI AI tool's API request can match completely different rules. Only inspecting a real request triggered by the target tool proves it uses the right chain.

**3. Are my proxy credentials safe?**
- Reports use aliases and avoid printing passwords, subscription URLs, or controller tokens.
- Probe files and rollback backups stay in private local directories. Temporary probe files are cleaned up after use. The backup remains available for recovery.
- **Important:** Never paste passwords, subscription links, or credential-bearing configs into GitHub Issues or public screenshots. If a password was ever exposed in a screenshot, rotate it in your provider's dashboard.

**4. Why does T3 Code require checking where the backend runs?**
T3 Code's UI runs in a browser, but the actual model requests may be sent from your local machine, a Docker container, or a remote server. A local proxy client cannot intercept traffic from a remote host, so the skill verifies where the backend runs first.

---

**5. Can I use a different tool or proxy client?**
For tools such as Orca, Gemini CLI or Cursor, the agent identifies the backend and checks the actual model destination in a live connection. For other proxy clients, it checks the installed version for chained routing, persistence and rollback, and handles the supported steps.

---

## Repository Structure & Offline Self-Check (For Developers)

```text
ai-tools-fixed-ip/
├── README.md                # Chinese tutorial (default)
├── README.en.md             # English tutorial (this file)
├── LICENSE                  # MIT License
├── .gitignore               # Prevents committing local credentials or temp artifacts
├── SKILL.md                 # Core skill workflow and safety rules
├── agents/
│   └── openai.yaml          # Codex menu display name and default prompt
├── references/
│   ├── agents.md            # Domain/process guidance for Codex, T3 Code, Claude Code, Antigravity
│   └── mihomo.md            # Isolated Mihomo probing and persistent client setup guide
└── scripts/
    ├── clash_nodes.py
    ├── inventory.py
    ├── test_inventory.py
    ├── probe_legs.py
    ├── bench_mihomo.py
    ├── test_bench_mihomo.py
    ├── probe.py             # Probes pre-bound isolated loopback HTTP proxy listeners only
    └── test_probe.py        # Offline self-test script
```

Run the offline self-check (requires Python 3.8+; **no network access, nodes, or credentials needed**):

```bash
python3 -B scripts/test_probe.py
python3 -B scripts/test_inventory.py
```

Seeing `offline checks passed` confirms the probe script's validation and pilot-gating logic works as expected.

To exercise both forwarding hops on loopback with a real core, use macOS/Linux with curl, lsof and OpenSSL. Substitute the path to your installed Mihomo executable.

```bash
python3 -B scripts/test_bench_mihomo.py --core "/path/to/mihomo"
```
