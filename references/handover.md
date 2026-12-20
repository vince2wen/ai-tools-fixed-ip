# 保留旧 VPN 的系统代理试切

默认保留现有网络。这里的迁移仅切换一个 macOS 网络服务已经启用的本机代理端口。它不启动、断开或退出 VPN，不改 TUN、DNS、PAC、路由或服务优先级。若用户要迁移所有公网流量，先检查受限 TUN 和显式代理，不能把系统代理切换当作完成整机接管。

## 先判断能否试切

需要本机 Codex、已核实的 Clash Verge Rev 数据目录 V、该内核的 Unix 控制套接字 SOCKET、独立私有目录 P 和当前网络服务 SERVICE。新安装按[真实流程](live.md)选择 network 为 migrate，配置 OpenAI 和日常节点。在测速前检查 preflight 的 proxy_trial。

- 仅支持同一 127.0.0.1 端口的已启用 HTTP 和 HTTPS，可同时有相同端口的 SOCKS。必须无认证、无 PAC、无自动发现，并有权限通过 networksetup 读写和恢复原服务。管理策略、VPN 强制接管、网络服务不明确、路由冲突或无法观察 Codex 进程时保留原网络。
- 核实原网络服务和有效代理一致。记录局域网、DNS 和普通网页对照。确认能在本地终端恢复旧代理，并确认执行环境允许独立子进程存活。不能保证时不试切。
- 新安装先完成[受保护的扩展安装与重载](protection.md)，核对 committed 和网络服务。已有旧版安装时看下节。两种情况都要核对实际出口和应用，检查 TUN 例外及其他强制接管。不能确认时保留原网络。
- 若要改写原 TUN 转发，先确认不会中断控制连接且能独立恢复，单独列出实际影响。脚本只改明确匹配的规则，TUN 网段和开关保持原状。默认保留旧转发。

## 已经装过旧版时

如果原目录有 `change.json`、`settings.json` 和完整材料，却从未产生 `protection.json`，可以在 preview、audit、start 三个命令里都加 `--adopt`。此选择只允许复用已运行的 v2 分流进行端口迁移。保留原订阅、扩展、手选出口和旧设置，无需把 network 改为 migrate。不会执行旧脚本、重载内核或补造安装记录。

程序检查活动脚本路径和摘要，从脚本读取分组及节点数据，使用原材料重新计算并核对，检查运行文件、内核菜单及服务规则。只接受已有 OpenAI 和日常策略的兼容配置。按原安装设置核对，后台确认线路和授权范围一致。接管不能延长旧测速的有效期，过期的公网 IP 回显要另行复测。若材料缺失、配置有冲突或已有待恢复记录，先停下核实。不要删除记录来强制接管。

## 只检查或限时演练

CORE 是已核实的本机 Mihomo 可执行文件绝对路径。以下是旧版接管示例。新安装去掉 `--adopt`。preview 只读本机。audit 在获准后通过新入口对每个服务和日常健康地址做 TLS 握手，不发模型请求，不切系统代理。只获准查出站时省略 audit 的 --core，不测公网 IP。需要核对固定 IP 时按下方命令执行。start 自带核对，已明确允许直接试切时不重复执行 audit。

```sh
python3 -B scripts/handover.py audit "$P" --adopt --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --core "$CORE"
python3 -B scripts/handover.py preview "$P" --adopt --rehearse --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --core "$CORE"
# 用户已同意短时切换，ID 取自带 --rehearse 的预览
python3 -B scripts/handover.py start "$P" --adopt --rehearse --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --core "$CORE" --confirm "$ID"
python3 -B scripts/handover.py status "$P"
```

带 `--core` 的 audit 根据实际连接识别每个服务命中的前置和静态出口，与原材料逐项比对，使用独立内核按相同设置请求原有 HTTPS 回显地址。只测本次观察到的线路，同一对前置和出口只查一次。无需访问每家网站的诊断页。服务连接命中和同链回显是两份证据，不能说成目标网站直接返回 IP。

查看 `route.exits` 的每项结果。matched 表示 IP 匹配，mismatch 表示返回了其他 IP，unavailable 表示无法取得有效结果。没有该字段不能报告回显通过。先在后台排查，无法完成时只说明哪项未通过和当前网络是否保持。试切前和正式提交前都重新核对，不能使用历史记录代替。preview 和 start 使用同一 CORE 和参数，不能拿仅查出站的编号试切。

演练真实修改端口，窗口为 20 秒，禁止提交。确认同一进程先进入 trial 再显示 restored，并复核三项代理和实际联网。若没有进入 trial，不能仅凭 restored 判断切换成功。演练编号不能用于正式迁移。

程序用连接的源端口、入口和域名核对策略链，并用 nettop 对照同一内核进程到前置的 TCP 收发字节。只支持能识别主网卡的 macOS 网络服务、可见的 Verge Mihomo 进程、443 端口的目标和公网 IPv4 前置。观察到的是本次选中线路在物理网卡上的活动。复用连接、同一端点上的并行流量可能影响归因。没有验证全部备选、DNS 或关闭旧 VPN 后的行为。无法观察时停止，不允许手动标记跳过。

## 正式预览与开始

```sh
python3 -B scripts/handover.py preview "$P" --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --core "$CORE"
```

预览不改系统。核对 old、new、服务、120 秒窗口和恢复限制。reply_check 为 current-codex 时已能识别发起命令的本机 Codex 进程，正式试切优先自动验收。为 manual 时，提前说明需要一次实际回复。若 Clash 和 macOS 都无法识别应用，先停止，不要让用户反复测试或修改 Clash 设置。只有用户明确同意这些变更，且旧 VPN 会继续工作，才使用本次 id 运行以下命令。检查会通过新旧入口访问已认可的健康地址和无凭据 OpenAI 目标。

```sh
python3 -B scripts/handover.py start "$P" --verge-dir "$V" --socket "$SOCKET" --service "$SERVICE" --core "$CORE" --confirm "$ID"
python3 -B scripts/handover.py status "$P"
```

launch-requested 只表示发起了本地进程。用 PID 和 id 核对本次记录。进程独立于聊天会话，先检查新旧入口并保存原设置，然后逐项写入并读回。只有 trial 表示进入待验收状态。进程未启动、旧记录或 blocked 时不要继续。试切期间不要重载、编辑或删除 Skill 与私有目录。

## 观察新请求，再决定保留或恢复

只在已授权正式迁移且 status 为 trial 时执行。核对普通上网、局域网和 DNS，取本次 trial_id 作为 TRIAL。优先在当前本机 Codex 对话中完成以下两次独立工具调用。不要打开新对话、代发额外的模型测试请求或要求用户抄写检查码。

第一步单独运行，必须把结果返回给当前模型。

```sh
python3 -B scripts/handover.py challenge "$P" --confirm "$TRIAL"
```

模型读到结果后，在下一次工具调用中把返回的 reply_code 原样替换下方占位符。禁止用脚本、管道、变量或预先排队的命令自动转交检查码。这样才能检验当前对话在试切后还能接收工具结果并生成下一步操作。

```sh
python3 -B scripts/handover.py finish "$P" --confirm "$TRIAL" --reply-code "<本次检查码>"
python3 -B scripts/handover.py status "$P"
```

程序要求同一次试切、同一 Codex 进程、试切后通过新端口和计划出口建立的 OpenAI 连接，并且检查码生成后该连接有新的双向传输。Clash 未标明应用时，用 macOS 看到的本机 TCP 两端地址和端口匹配进程。只看网页、健康检查或有流量都不够。自动验收检验对话能继续，不读取消息内容，也不能证明用户已看到界面上的文字。若另有并行对话导致无法区分请求，改用实际回复验收。

仅在自动核对不可用或证据不足、且仍能识别新线路时，请用户在当前对话做一次简短回复测试。用户已证实本次切换后收到新回复时，直接用 `finish "$P" --confirm "$TRIAL" --reply-received`，不能沿用之前试切的确认。仍须核实 Codex 新连接。无证据时不要强制断线或反复询问。要放弃用 cancel。

request-sent 仅代表收到请求，重新检查 status。独立进程复核新路径后才写 committed。无回应、超时、健康检查失败或 cancel 时，尝试恢复仍属于本次改动的端口。120 秒为验收窗口，系统命令、探测和恢复另需时间。第三方改动保留，manual-recovery 需要人工核对。restored 后也要检查实际联网。

如需在本地终端撤销，使用以下命令。仍在 trial 选 cancel。独立进程已结束，且用户确认需要恢复时，先保证旧客户端工作，再用 restore。最后复核 status、系统代理和真实请求。

```sh
python3 -B scripts/handover.py cancel "$P" --confirm "$TRIAL"
# 仅在进程结束且需要恢复时使用下一条
python3 -B scripts/handover.py restore "$P" --confirm "$TRIAL"
```

若本地进程被强杀、电脑重启、权限丢失或原 VPN 停止，自动恢复无法保证。必要时在 macOS 网络服务的代理设置中按 old 恢复对应端口，保留其余字段。扩展撤销另按 live.py undo 处理。试切提交后默认仍保留旧客户端，用户另行要求退出时先确认无依赖、保留重连办法，退出后重新验证。不要自动强杀进程。
