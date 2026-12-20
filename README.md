# AI 工具固定 IP · v2

**简体中文** | [English](README.en.md)

这个 Skill 可以让 Codex 和 ChatGPT 用一个静态出口，Claude 网页和 Claude Code 用另一个，Antigravity 和 Gemini 再单独选择。每个 IP 背后可以保留多条前置线路，Clash 自动换线时仍经过用户选择的静态代理。

适合已有代理节点和固定代理服务的用户。项目不提供节点或 IP。仅优化日常上网不需要静态代理。

## 从哪里开始

把包含 `SKILL.md`、`scripts`、`references`、`examples` 和 `docs` 的完整仓库放在 Agent 的 Skill 目录。已有安装请先比较版本，保留用户改动。开发分支可以直接指定本地 SKILL.md 文件使用，尚未发布的版本请勿从默认分支安装。

第一次用，建议先对 Agent 说：

> 使用 ai-tools-fixed-ip 模拟一次配置。用样本展示各服务出口，不读取真实代理资料。

要使用自己的线路，可以这样说：

> 帮我配置 AI 工具固定 IP。先清点已有节点和我指定的静态代理列表。请让我选择服务和地区，先展示方案，确认后才修改 Clash。

无需把密码贴进对话。提供本地材料路径即可。收到计划后，先看哪些工具一起切换、哪些服务还没有通过检测，以及普通上网是否会受影响。

| 项目 | 默认处理 |
|---|---|
| OpenAI | Codex、ChatGPT、Sites 一组。选择受支持的非香港静态出口。 |
| Claude | 网页、客户端和 Claude Code 跟随 Claude。 |
| Google AI | Antigravity 可选香港。账号资格和 Gemini 可用性分别核实。 |
| Google 搜索 | 按需启用独立选择器，仅覆盖域名表列出的主机。 |
| 日常上网 | 任选。仅使用普通前置，保留原兜底作为手选项。 |

服务范围由[域名表](scripts/preview_config.py)决定。同一域名的其他进程也可能命中。T3 取决于实际后端。自定义网关、远端和容器的出口须单独核对。服务政策与账号资格见[产品设计](docs/product-design.md)。

## 已经开着 VPN，如何开始

默认保留原 VPN。先查清系统代理与 Clash TUN 分别接管哪些请求，再决定测试范围。日常优化只处理进入 Clash 的流量。要把系统代理迁到 Clash 时，请明确提出，旧客户端会保持运行。

[macOS 代理试切](references/handover.md)为实验功能，仅支持指定条件下的本地无认证代理与可观察的 Codex 新连接。默认 120 秒内未完成验收会尝试恢复代理端口。它不负责恢复 DNS、TUN、客户端重载或被终止的 VPN。兼容有安装记录的旧版 v2。可只检查当前出站，也可做 20 秒真实切换演练，演练只回滚。

## 如果切换时聊天断网了

保持旧 VPN 和 Clash 运行。受保护安装会在第一次写入前生成 **恢复原网络.command**，放在你指定的私有材料目录。可以等待本地进程超时回退，也可以双击该文件并输入 YES 主动恢复。详情见[重载保护与紧急恢复](references/protection.md)。

默认验收窗口为 120 秒。重载保护与系统代理试切分开执行。进程被强杀、内核崩溃或重启后不保证自动恢复。正式迁移要在目标机器确认 Codex 新回复。

## 真实配置与恢复

当前实现针对 macOS 上的 Clash Verge Rev 和 Mihomo。需要 Python 3.9+、PyYAML、Node.js、curl、lsof 及可执行内核。Linux 尚未做完整客户端验证，Windows 当前不支持自动写入。仅离线演示不需要 PyYAML 或 Clash。

1. 从私有材料清点前置、固定 IP 和地区。静态代理支持 SOCKS5 或 HTTP。先选软件和地区，再处理前置证书。默认严格校验，可使用可信指纹。用户明确接受冒充和凭据泄露风险后，可仅对指定前置[沿用订阅设置](references/live.md#前置证书选择)，失败不会自动降级。
2. 按实际服务定义无账号的探测。默认每个出口为每组优先找 3 条合格线路，不够再补测。可选择全量。只保留回显与服务都达标的链。默认自动测速间隔为 120 分钟，容差 50 毫秒。
3. 生成独立脚本并校验合并结果。只写活动项的空白或本工具管理的独立脚本槽。冲突时保留原文件。扩展安装本身不会切换系统代理、TUN 开关或嗅探。显式迁移可预览替换一条旧的本地 TUN 转发规则。
4. 确认后由独立进程保存网络快照，写入并通过本地控制套接字加载候选规则。检查实际菜单、目标软件新连接及其他网络对照。回显与独立链路测试无法替代应用验收。
5. 需要恢复时使用私有目录内的紧急恢复工具。用户后来修改过的脚本不会被直接覆盖。

私有目录、扩展脚本、展开配置和备份可能携带明文认证信息。使用只允许本用户访问的目录，避免上传、同步或提交。切换线路不保证服务资格、模型能力或永久固定的公网地址。

## 开发与测试

- [真实材料格式、命令和故障恢复](references/live.md)
- [离线预览与菜单比较](docs/offline-preview.md)
- [分流原理](docs/clash-routing-design.md) · [验收场景](docs/test-plan.md)

```sh
python3 -B scripts/preview.py examples/offline.json
python3 -B scripts/test_preview.py
python3 -B scripts/test_probe.py
python3 -B scripts/test_inventory.py
TEST_CORE="$CORE" python3 -B -m unittest discover -s scripts -p 'test_*.py'
python3 -B scripts/test_bench_mihomo.py --core "$CORE"
python3 -B scripts/test_live_loopback.py "$CORE"
python3 -B scripts/test_recovery_loopback.py "$CORE"
```

CORE 为已安装的 Mihomo 可执行文件绝对路径。最后三项还需要 OpenSSL 和回环监听权限。它们只连接本机测试服务。临时目录中的写入、重跑、撤销已经覆盖，实际客户端与真实服务仍需在目标机器验收。
