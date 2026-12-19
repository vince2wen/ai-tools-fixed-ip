# 保留旧 VPN 的系统代理试切

默认保留现有网络。这里的迁移仅切换一个 macOS 网络服务已经启用的本机代理端口。它不启动、断开或退出 VPN，不改 TUN、DNS、PAC、路由或服务优先级。若用户要迁移所有公网流量，先检查受限 TUN 和显式代理，不能把系统代理切换当作完成整机接管。

## 先判断能否试切

需要本机 Codex、已核实的 Clash Verge Rev 数据目录 V、该内核的 Unix 控制套接字 SOCKET、独立私有目录 P 和当前网络服务 SERVICE。按[真实流程](live.md)选择 network 为 migrate，配置 OpenAI 和日常节点。在测速前检查 preflight 的 proxy_trial。

- 仅支持同一 127.0.0.1 端口的已启用 HTTP 和 HTTPS，可同时有相同端口的 SOCKS。必须无认证、无 PAC、无自动发现，并有权限通过 networksetup 读写和恢复原服务。管理策略、VPN 强制接管、网络服务不明确、路由冲突或无法观察 Codex 进程时保留原网络。
- 核实原网络服务和有效代理一致。记录局域网、DNS 和普通网页对照。确认能在本地终端恢复旧代理，并确认执行环境允许独立子进程存活。不能保证时不试切。
- 先完成[受保护的扩展安装与重载](protection.md)，核对本次 committed 状态和网络服务相符。旧版只有文件安装记录时无法直接试切。独立检查 Clash 混合端口正在监听，策略组、实际出口和新连接正确。核对前置的物理路由、TUN 例外和代理链，确认新入口无须再经过旧代理。直接指定端口能访问网页也可能经过旧代理，证据不足时禁止添加独立路由标志。
- 若要改写原 TUN 转发，先确认不会中断控制连接且能独立恢复，单独列出实际影响。脚本只改明确匹配的规则，TUN 网段和开关保持原状。默认保留旧转发。

## 预览与开始

```sh
python3 -B scripts/handover.py preview "$P" --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE"
```

预览不改系统。核对 old、new、服务、120 秒窗口和恢复限制。只有用户明确同意这些变更，且旧 VPN 会继续工作，才使用本次 id 运行以下命令。检查会通过新旧入口访问已认可的健康地址和无凭据 OpenAI 目标。

```sh
python3 -B scripts/handover.py start "$P" --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --confirm "$ID" --independent-route-checked
python3 -B scripts/handover.py status "$P"
```

launch-requested 只表示发起了本地进程。用 PID 和 id 核对本次记录。进程独立于聊天会话，先检查新旧入口并保存原设置，然后逐项写入并读回。只有 trial 表示进入待验收状态。进程未启动、旧记录或 blocked 时不要继续。试切期间不要重载、编辑或删除 Skill 与私有目录。

## 观察新请求，再决定保留或恢复

trial 后让用户在本机 Codex 正常发起新请求，核对实际回复、普通网络、局域网和 DNS。取 status 的 trial_id 作为 TRIAL，在新连接仍可见时运行 finish。要主动放弃则改用 cancel，二者只选一个。

```sh
python3 -B scripts/handover.py finish "$P" --confirm "$TRIAL"
python3 -B scripts/handover.py status "$P"
```

必须同时看到计划内的 OpenAI 出口、Codex 进程、新端口和试切后的连接时间。缺少证据不提交，不要靠强制断线制造新连接。request-sent 仅代表收到请求，重新检查 status。独立进程复核新路径后才写 committed。无回应、超时、健康检查失败或 cancel 时，尝试恢复仍属于本次改动的端口。120 秒为验收窗口，系统命令、探测和恢复另需时间。第三方改动保留，manual-recovery 需要人工核对。restored 后也要检查实际联网。

如需在本地终端撤销，使用以下命令。仍在 trial 选 cancel。独立进程已结束，且用户确认需要恢复时，先保证旧客户端工作，再用 restore。最后复核 status、系统代理和真实请求。

```sh
python3 -B scripts/handover.py cancel "$P" --confirm "$TRIAL"
# 仅在进程结束且需要恢复时使用下一条
python3 -B scripts/handover.py restore "$P" --confirm "$TRIAL"
```

若本地进程被强杀、电脑重启、权限丢失或原 VPN 停止，自动恢复无法保证。必要时在 macOS 网络服务的代理设置中按 old 恢复对应端口，保留其余字段。扩展撤销另按 live.py undo 处理。试切提交后默认仍保留旧客户端，用户另行要求退出时先确认无依赖、保留重连办法，退出后重新验证。不要自动强杀进程。
