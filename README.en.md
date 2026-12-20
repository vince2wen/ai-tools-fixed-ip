# Fixed IP for AI tools · v2

[简体中文](README.md) | **English**

Choose separate static exits for OpenAI, Claude and Google AI, or deliberately share one selector. Chrome visits to Claude follow Claude Code. T3 follows its actual backend. Google Search and everyday browsing are optional. The inner health check selects a route to the same static proxy. It never adds a different IP or a direct fallback to the fixed group.

## Try it

Point your agent at the local SKILL.md in a complete checkout of v2. Preserve existing installations. For a demo with no network access or personal data, run:

```sh
python3 -B scripts/preview.py examples/offline.json --format json
```

For a real setup, ask your agent to inspect local materials and show a plan before changing Clash. Give it file paths, never paste credentials. Select the services and eligible exit regions. Codex excludes Hong Kong exits. Antigravity may use Hong Kong, subject to account eligibility. Verify each service separately. Domain rules can also affect other apps using the same host.

## Existing VPN

Keep the current VPN running. Inspect system proxies and existing TUN forwarding before measuring. Quick mode seeks three passing paths per group and exit, expanding on demand. Full mode tests all approved pairs. The experimental [macOS proxy trial](references/handover.md) requires an explicit migration request and a new Codex connection. An independent local process attempts to restore the previous local proxy ports on timeout. It does not stop VPN clients, expand TUN routes or restore DNS. Use --adopt for a compatible legacy v2 installation with its original journal. The audit command checks active paths without switching. A --rehearse trial changes real proxy ports for a 20-second window and always attempts rollback. A permanent switch requires a verified Codex reply.

## Support and limits

The live workflow targets macOS with Clash Verge Rev, Mihomo, Python 3.9+, PyYAML, Node.js, curl and lsof. Windows writes are disabled. Linux client integration is unverified. No nodes or static IPs are supplied. Input can be a SOCKS5 text file with region labels or an HTTP/SOCKS5 CSV. Keep materials, generated scripts and backups private. They contain credentials.

After checking isolation, run small batches before wider measurements. Select tools and regions before testing. Upstreams default to strict validation and may use trusted certificate fingerprints. Reusing a subscription’s existing verification exceptions requires explicit, scoped consent due to impersonation and proxy credential exposure risks. There is no automatic downgrade. Service checks and exact IP echoes gate each route. Daily health checks use ordinary upstreams. The default interval is 120 minutes with 50 ms tolerance. Health checks alone cannot establish the current public IP or service eligibility.

The plan tests a generated extension against a copy of the active profile. Installation needs the current preview ID and a dedicated empty or managed script slot. Existing custom scripts block automatic changes. On macOS the [protected reload](references/protection.md) uses a separate local process and a verified Unix controller. Keep the old VPN running. Confirm actual connectivity within 120 seconds or the worker will attempt rollback. Double-click 恢复原网络.command in the private folder to request emergency recovery. A forced shutdown, reboot or loss of the controller can require manual intervention. A disk write alone does not prove activation. Use the recorded undo ID to restore the last backup and reload again. User edits block automatic restoration.

See the [command guide in Chinese](references/live.md), [offline guide](docs/offline-preview.md) and [test commands](README.md#开发与测试). The authenticated loopback test uses a disposable profile and requires OpenSSL. Live client and account behavior must be verified on the target machine.
