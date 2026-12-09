# Fixed IP for AI Coding Tools (`ai-tools-fixed-ip`) Tutorial

[简体中文](README.md) | **English**

Want **Codex, Claude Code, Antigravity, or T3 Code** to consistently exit through the same static IP—without switching your browser or other everyday apps to that IP, and without hand-writing chained proxy and routing rules yourself?

This tutorial walks you step by step through installing this skill and letting your AI agent guide you through **environment detection → isolated probing → plan preview → confirmed configuration → live request verification**.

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
3. Start with a read-only, credential-free environment check and ask me for details one step at a time. Do not modify any proxy configuration without my explicit confirmation, and never print my passwords, tokens, or subscription URLs.
```

> - **Only want an inspection without changing anything?** Change "help me set up a fixed IP for my AI coding tools" in step 2 to "inspect my current setup only without modifying any configuration".
> - **First-time install note:** Your agent can read `SKILL.md` and guide you right away in the same session. To pick it from the Codex skills menu (`给 AI 工具固定 IP`) later, simply start a new session.
> - Prefer manual installation or want to see what happens at each stage first? Keep reading the full walkthrough below.

---

## Before You Start

Check what you have on hand before beginning (**no need to export or clean up config files ahead of time**):

- **An AI coding agent that supports local skills:** Examples below use **Codex** (which also reads the skill menu metadata in `agents/openai.yaml`); other `SKILL.md`-compatible agents work the same way once placed in their skills directory.
- **First hop (upstream node):** The proxy client and working nodes you normally use to reach AI tools. If they already run in your client, you can start right away—no separate YAML file needed.
- **Second hop (static IP exit proxy):** A static/fixed IP proxy service you purchased (you need protocol, host, port, auth method, expected exit IP, and region; a bare public IP alone is not enough). The easiest option is downloading the proxy list file from your provider's dashboard and keeping it locally.

### Support Scope

It helps to distinguish between **which AI tools the skill can identify** and **which proxy clients it can test and configure automatically**:

| Area | Current Support | Details |
| :--- | :--- | :--- |
| **AI tools recognized** | Codex, T3 Code, Claude Code, Antigravity | Generates narrow rules based on actual installation and live connections rather than hijacking broad domains. Note: T3 Code model requests may originate from a container or remote server and must be handled on the host actually sending requests. |
| **Automated isolated probing & setup** | **Mihomo core** (e.g., Clash Verge) | Includes a complete isolated probing workflow that never switches your active production node, and applies rules through the client's persistent extension mechanism. |
| **Other proxy clients** | Read-only capability check first | Only proceeds if an equivalent isolated test and persistent write method is verified; otherwise provides manual steps or stops safely without forcing changes. |

---

## Step 1: Manually Install the Skill (If You Skipped the Quick Prompt)

If your agent already installed the skill via the prompt above, jump straight to **Step 2** (or continue in that conversation).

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

## Step 2: Start the Conversation and Pick Your AI Tools

You don't need to memorize commands or explain protocols, ports, or proxy cores.

1. Select **`给 AI 工具固定 IP`** in Codex (or type `$ai-tools-fixed-ip`).
2. Send a short message such as:

```text
Start
```

or:

```text
Help me set up a fixed IP for my AI coding tools
```

> **Tip:** If you only want a read-only check, start with: **"Check my current AI tool egress setup only—do not change any configuration."**

### What happens next?

The agent first runs a **read-only, credential-free inspection** (OS, running proxy client/core, and detected AI tools), then asks only one decision at a time.

Example opening dialogue (redacted):

```text
You: Start

Agent: I checked your local environment: Clash Verge (Mihomo core) is running,
       and both Codex and Claude Code are installed.
       This was read-only—nothing has been changed yet.

       Which apps do you want to give a fixed IP? (Multiple allowed)
       1. Codex
       2. Claude Code

You: Only Codex.
```

---

## Step 3: Provide Proxy Information (Missing Pieces Are Fine)

Once you pick the target apps, the agent checks your existing client nodes first and **only asks for what is missing**:

- **Case 1: Working nodes are already in your client, and you have a static proxy list file**
  - The agent asks for the local file path (e.g., `~/Downloads/static-proxies.txt`).
  - **Do not paste passwords or subscription URLs into the chat.**
- **Case 2: You have upstream nodes, but no static IP proxy yet**
  - The agent explains that your existing nodes can be tested on their own, but a fixed exit cannot be configured yet.
  - It will not pretend a regular proxy node is a static IP, and will pause until you have one.
- **Case 3: No working upstream nodes found (or neither hop is ready)**
  - The agent asks which client you normally use to connect to AI tools and guides you to check its subscription/nodes; if the first hop is truly missing, it stops cleanly without buying anything or changing system networking.

---

## Step 4: Isolated Probing and Plan Preview

Before touching any live config, the agent tests candidates safely without switching your active node:

1. **Pilot one complete chain first:** Under a supported Mihomo setup, the agent launches an **isolated temporary loopback listener** (separate from your production port, with TUN disabled) and verifies in order:
   - chosen upstream node → chosen static exit → HTTPS IP echo **exactly matches** the expected static IP → target AI service returns the expected response.
   - If the pilot fails, it diagnoses connection, authentication, exit mismatch, or double-proxying instead of blindly retrying in bulk.
2. **Compare same-region candidates & re-test finalists:** If multiple regions exist, you choose the region first; shortlisted chains undergo multiple rounds of testing.
3. **Plain-language recommendation + preview:** You get a clear recommendation first, followed by redacted probe results and a preview of what will change.

### Multiple static IPs: you choose the exit; Clash chooses the upstream

Ask: “Give my AI tools a manual exit group for the US and Singapore, with Singapore selected initially.” Once applied, open **Clash Verge → Proxies → AI-出口** and select an exit without regenerating the config. For example, the US exit can switch from a Japanese upstream to a Hong Kong upstream while the AI service still sees exactly the same US IP.

Each static IP gets its own option, even when two IPs are in the same region. If all upstreams for the selected IP fail, new requests fail rather than silently using another IP. Select a different exit yourself if needed. Verify with a new connection; existing sessions may need to reconnect. With only one static IP, the original single-exit workflow below stays unchanged: no extra selector.

Example preview before confirmation (redacted):

```text
Agent: I recommend routing Codex through your Singapore static IP (exit-sg-01),
       leaving all other apps unchanged.
       Preview of changes:
       - Routed to fixed exit: official API domains currently used by Codex
       - Unchanged: browser and all other traffic
       - A backup of your current config will be saved before applying

       (Redacted probe table below: pass count, median TTFB, failure notes)

       Apply this plan now?
```

> **Safety gate:** Up to this point, **nothing in your live proxy config has been modified.** If you'd rather stop or test another region, just say so.

---

## Step 5: Confirm, Apply, and Verify with One Real Message

After you reply **"Yes, apply this plan"**:

1. The agent backs up your live configuration, merges and validates the rules on a copy, checks that the original file was not concurrently modified, and loads it via the client's persistent extension mechanism.
2. It will **not** send paid prompts on your behalf. Instead, it asks you for one simple action:

```text
Agent: Rules have been applied and reloaded.
       Please send one normal message in Codex so I can verify it hits
       the fixed exit chain we just configured.
```

3. Once you send a message, the agent inspects the real connection alongside a normal traffic control check and reports 4 separate verification columns:
   - **Exit echo matched:** The proxy chain's echoed exit IP matches the expected static IP.
   - **Real tool request matched:** Your live message hit the new rule and fixed exit chain.
   - **Target service echoed IP directly:** If the AI API does not echo client IPs, the report explicitly states that verification is cross-checked via the same chain's echo.
   - **Control traffic unchanged:** Everyday traffic still follows its original path.

At that point, setup and verification are complete.

---

## Step 6: Rollback and Ongoing Maintenance

- **Need to undo changes?**
  A backup is created before applying. If applying or reloading fails, only that change is rolled back without overwriting your later edits. You can also ask the agent to restore from backup at any time.
- **What if your proxy subscription updates later?**
  Re-run this skill after updating your subscription; it only re-tests definitions that changed and **never silently swaps your fixed exit IP**.

---

## FAQ

**1. Will this change the IP of my browser or other apps?**
No. The goal is to give only your selected AI coding tools a fixed exit. The skill does not tweak global TUN, system proxy, or browser settings to fake a pass, and it explicitly checks control traffic afterward.

**2. Why isn't checking an "IP lookup" website in my browser enough?**
A browser tab, an IP-check endpoint, and a desktop/CLI AI tool's API request can match completely different rules. Only inspecting a real request triggered by the target tool proves it uses the right chain.

**3. Are my proxy credentials safe?**
- Reports use aliases and avoid printing passwords, subscription URLs, or controller tokens.
- Temporary probe configs and rollback backups stay in local private directories with strict permissions and are cleaned up after use.
- **Important:** Never paste passwords, subscription links, or credential-bearing configs into GitHub Issues or public screenshots. If a password was ever exposed in a screenshot, rotate it in your provider's dashboard.

**4. Why does T3 Code require checking where the backend runs?**
T3 Code's UI runs in a browser, but the actual model requests may be sent from your local machine, a Docker container, or a remote server. A local proxy client cannot intercept traffic from a remote host, so the skill verifies where the backend runs first.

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
    ├── probe.py             # Probes pre-bound isolated loopback HTTP proxy listeners only
    └── test_probe.py        # Offline self-test script
```

Run the offline self-check (requires Python 3.8+; **no network access, nodes, or credentials needed**):

```bash
python3 -B scripts/test_probe.py
```

Seeing `offline checks passed` confirms the probe script's validation and pilot-gating logic works as expected.
