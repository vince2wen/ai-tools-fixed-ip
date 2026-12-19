# 在 Clash Verge Rev 中配置独立出口

以下命令由运行 Skill 的 Agent 执行。默认使用 macOS、Python 3.9+ 及 PyYAML，另需 Node.js、curl、lsof 和已安装的 Mihomo。按实际安装选择解释器。`python3 -c 'import yaml'` 失败时先找已有环境。不要自动安装软件、改权限或改用户的全局环境。

目录变量 `P` 是仓库外独立私有目录，`V` 是该客户端实际数据目录，`CORE` 是核实过的内核绝对路径。不要把示例路径当作发现结果。每个活动项使用不同 P，权限应为 700，材料和记录仅本人访问。日志只保留别名。

## 材料与地区

- `nodes.yaml` 为可信的完整节点定义副本，含 `proxies` 数组。指定文件可直接在私有目录使用。只有活动订阅时，在获得准备材料的权限后把活动节点复制到私有目录。先排除已有链和冲突，按原始位置编号 F1、F2 等。前置副本使用独立名称，保留服务器、端口、认证和 SNI。默认严格校验，前置例外见下文。
- `static-socks5.txt` 每行是 IPv4、端口、用户名、密码四段，用冒号分隔。默认接入 IP 就是期望回显 IP。可选 `regions.json` 是按原始行号从 1 编号的数组，例如 `[{"line":1,"region_label":"SG","protocol":"socks5"}]`。可另加 `expected`。地区和协议必须有来源。
- 或使用 `static.csv`，表头为 `server,port,username,password,expected,protocol,region_label`。支持 socks5 或 http，域名入口要写明预期 IP。两种列表只选一种。重复行合并，同一 IP 多套不同资料需要先选一套。只有日常优化可以不提供静态代理。
- `scan` 只读本地，输出前置编号与地区、静态出口别名和需要严格验证的副本数。ZZ 为未知地区，先核实再填。地区标签不能证明 IP 是住宅或证明真实出口。

```sh
python3 -B scripts/live.py scan "$P" --verge-dir "$V"
```

scan 可不指定客户端，指定 V 时增加本地系统代理和活动订阅检查。端口号不能证明接管方，要与对应进程、运行配置和真实连接核对。遇到已有自定义扩展时先报告，不覆盖、不临时复制修改模板。

## 准备 settings.json

按实际需求在 P 内生成。以下为结构示例，`.example` 地址故意不能通过实测检查。按用户实际后端替换，不能把示例响应当成官方保证。无其他真实探测依据时停在预览，不虚构数据。

```json
{
  "network":"keep",
  "speed":"quick",
  "keep_routes":3,
  "groups": {
    "openai": {"services":["openai"]},
    "claude": {"services":["claude"]},
    "google-ai": {"services":["antigravity","gemini"]},
    "search": {"services":["search"]}
  },
  "regions":["SG","HK"],
  "approved":{"SG":["openai","claude"],"HK":["antigravity","gemini","search"]},
  "fronts":["F1","F2","F3"],
  "daily":["F3"],
  "cross_region":[],
  "echo":"https://echo.example/ip",
  "targets":[
    {"name":"openai","method":"GET","url":"https://openai.example/models","status":401,"marker":"authentication"},
    {"name":"claude","method":"GET","url":"https://claude.example/models","status":401,"marker":"authentication"},
    {"name":"antigravity","method":"GET","url":"https://ag.example/","status":200,"marker":"Antigravity"},
    {"name":"gemini","method":"GET","url":"https://gemini.example/","status":200,"marker":"Gemini"},
    {"name":"search","method":"GET","url":"https://search.example/","status":200,"marker":"Google"}
  ]
}
```

服务名必须与 [域名表](../scripts/preview_config.py) 对应，可以只选部分服务。每项只归一个组，组名使用小写英文、数字和连字符。要共用就把多个服务放到一个 services 数组中。`selected` 放在组内，值为 scan 输出的出口别名。更新前读取实际选择并显式写入。缺省按成功率和延迟推荐。外层菜单显示 FixedIP/组名，内层名称包含出口代号与线路标识。

`approved` 只填经过核实的服务资格。没有核实的地区不尝试。香港静态出口即使误填 openai 也会在探测前过滤。香港前置可显式配对其他获准出口。把 `["F3","出口别名"]` 放进 cross_region，必要时用 `front_regions` 对照表修正前置标签。`fronts` 和 `exits` 可缩小测试范围，省略表示全部。`daily` 是明确选定的普通前置。仅优化日常时可以只填 `{"groups":{},"daily":["F1","F2"]}`。

每个选中服务给出一条经过核对的只读请求。用 HTTPS、GET 或 OPTIONS，状态限 200、204、401、403、405，同时要求稳定且特有的响应头或正文标记。403 等只能证明识别到特定响应，地区拒绝页、验证码页、统一拦截页不能当服务成功。响应上限 64 KiB，避免大型首页和重定向。禁止在 URL 中携带账号、令牌或查询参数。echo 仅返回单个 IP。自动测速及日常检测默认使用 https://www.gstatic.com/generate_204 ，可用 `health_url` 指定获准的 HTTPS 204 地址。

## 测速之前先检查现有规则

```sh
python3 -B scripts/live.py preflight "$P" --verge-dir "$V"
```

只读预检无需测速记录。看 system_proxy、local_tun_handoffs、restricted_tun 和 daily_may_bypass，解释现有应用为何会进入不同代理。列表编号从 0 开始。存在复杂规则或运行配置与订阅不一致时，需单独核对真实命中情况。新版本安装后会在私有变更记录保存节点摘要。changed_fronts 根据原行号比较内容，节点重排也会被标为变化。旧记录无摘要时不能宣称节点未变。核对 missing_exits 和当前手选，不能直接沿用消失的出口。

- network 默认 keep，保留旧 VPN 和 TUN 转发。daily 只影响到达 Clash 兜底的流量。仅优化 AI 时省略 daily。
- 明确选择 migrate 时，先读[系统代理试切](handover.md)。若存在唯一一条 IN-TYPE,TUN 转发到已核实的本地 HTTP 或 SOCKS5 代理，可以在预览中设置 handoff_port 为其整数端口，把该规则目标改到 FixedIP/Daily。仅适用于已选日常优化的迁移方案。保留其余规则和 TUN 网段，端口或规则不符时停止。写入授权必须覆盖这条规则的变化。不能确认独立恢复时不安装这项变化。
- speed 默认 quick，keep_routes 可填 3 到 5。每个服务组、每个出口先凑足该数量的合格线路。开启日常优化时先按普通前置健康率和延迟排序，否则按指定顺序。数量不足继续补测，直到满足或穷尽。first_pass_limit 是冷启动首批预计组合上限，candidate_pairs 是全部范围。full 测所有获准组合，仍只安装排名靠前的线路。日常菜单也最多保留 keep_routes 个前置。快速模式不能保证找到全局最快线路。

## 前置证书选择

先选软件和地区，再运行 `check`。不主动向节点发送证书探测。用 `front_count` 报告参与本次测速的不同前置数，`pairs` 为整链组合数。只有 `subscription_tls_candidates` 内的别名可选 A，包含本次选入的日常节点。以下授权仅涉及前置，静态代理定义和目标 HTTPS 验证保持不变。

- **C 严格校验**为默认。省略 `subscription_tls`。从其他模式切回时删除这个字段并重新检查。失效线路不能挤掉其他可用线路。
- **B 证书指纹**。在私有副本中为对应 AnyTLS 节点设置 `fingerprint`，使用独立可信来源提供的 64 位十六进制 SHA-256 叶证书指纹。保留原 SNI，不能用 `client-fingerprint` 代替。已有指纹时先核实，禁止自动覆盖。叶证书指纹只验证证书匹配，换证时需重新核实。参见 [Mihomo TLS 说明](https://wiki.metacubex.one/config/proxies/tls/)。指纹不匹配时不得自动退回 A。
- **A 沿用订阅**。先说明前置可能被冒充，静态代理凭据可能泄露。明确同意后，才在本次私有 settings.json 加入例如 `"subscription_tls":["F1","F3"]`，只列用户接受且本次选中的别名。仅原本为布尔值 `skip-cert-verify: true` 且无指纹的前置可用。原节点及其他前置不变。再次执行 `check`，核实输出的范围，取 `tls_review_id` 作为下方 TLS_ID。此时用下面的命令代替常规 bench，仍需获准测速并确认路由隔离。

```sh
python3 -B scripts/live.py bench "$P" --verge-dir "$V" --core "$CORE" --isolated-route-checked --accept-subscription-tls "$TLS_ID"
```

编号绑定本机、所选配置、相关前置及出口。改变范围或节点后重新 check，新增风险需重新征得同意。不能只凭旧文件认定已经同意。若先小样本后扩大，在已同意范围内同步调整前置列表和例外列表。测速缓存按实际校验参数区分。plan 中的 `subscription_tls` 只列实际将写入扩展的例外。需在写入前说明重载后的长期影响并单独确认。修改 settings.json 不会改变已经安装的扩展，恢复严格校验需重新规划并应用，或撤销。

## 隔离探测

```sh
python3 -B scripts/live.py check "$P"
python3 -B scripts/live.py bench "$P" --verge-dir "$V" --core "$CORE" --isolated-route-checked
```

check 显示配对数和已有缓存的结果。第二条命令会使用真实网络。仅当用户授权、前置服务地址已核实、系统路由确认不再经过生产代理时才能加隔离标志。必要时使用 `interface-name` 绑定已核实的物理出口。该参数会同时用于生成的前置。需要额外 DNS、hosts、外部插件或其他代理链才能复现时，不直接使用简化组合。

每批最多 12 对，每对默认三轮，首轮回显失败时停止该对。首次使用未知材料时可先小样本验证。汇总区分 tested 新测、cached_pairs 复用与 untested 未测，未测不能说失败。分段记录和整链结果逐行输出，最后一行是汇总。每轮先核对回显，再按服务分别测试。回显异常的链保守排除。至少三轮且有三分之二同轮成功才入选。共用时取同轮最慢服务的耗时中位数。每条完整链单独保存观测，24 小时内可复用相同主机、前置、出口、目标和出接口的记录。`--repeat` 强制复测。变更凭据和地区后重新 check。日常节点每次独立验证，仅保留三次中至少两次返回 204 的线路。

## 安装与恢复

```sh
python3 -B scripts/live.py plan "$P" --verge-dir "$V" --core "$CORE"
python3 -B scripts/live.py install "$P" --verge-dir "$V" --core "$CORE" --confirm "$PREVIEW_ID"
```

第一条只计算计划。在 Node 中用内置模板对活动源副本运行两次，确认不会叠加，再以临时目录运行内核 `-t`。校验完整配置可能需要客户端已有的规则集或地理数据，缺失时停止。只支持规则模式、末尾唯一 MATCH、独立且空白或本工具管理的脚本。全局和独立扩展复杂时停止。脚本不会执行用户的自定义 JS。显式目标规则重叠会提示从 0 起的序号。预览自动列出 override_indices 并模拟新规则优先，无须为离线计算另行询问。在最终确认中说明受影响规则，用户不同意则不安装。对正则、规则集和复杂逻辑还需人工核对，不能仅凭脚本判断没有冲突。

第二条仅在用户确认具体影响范围后执行，PREVIEW_ID 取自本次 plan。自动提交只支持 POSIX 独立脚本文件。写前重算输入、创建私有备份、记录 change.json 和本次变更，原子替换当前脚本。扩展脚本和展开配置含明文代理资料，核实客户端目录权限，避免同步到云端。当前订阅不会被替换。前置是本次验证过的独立副本，原订阅节点更新后须重新拷贝材料、探测变化项并重新规划。自动测速不会验证公网 IP 是否一直不变。

`pending-client-reload` 仅表示已写入。保存返回的 undo 编号，在客户端通过已核实的入口重载活动项，检查订阅数、代理页及运行控制器。客户端记忆的选择可能覆盖默认值。配置重载或网络验证失败，撤销本次修改再重载。若程序中断，先读 change.json 和当前脚本摘要，未变时不要重复导入。

```sh
python3 -B scripts/live.py verify "$P" --verge-dir "$V" --socket "$SOCKET" --since "$START"
python3 -B scripts/live.py undo "$P" --verge-dir "$V" --confirm "$UNDO_ID"
```

SOCKET 是从实际内核参数核实的本地 Unix 套接字，START 为发起新连接前的秒级 Unix 时间。只读模式、策略组与当下连接。连接很短时可在用户触发请求时重复采集。只输出各服务域名命中、路径偏离和证据不足的数量。没有新连接、磁盘已变或证据已过期时不能声称通过。先确认服务域名属于当前进程，再逐工具核对，不能靠同域名的其他进程代替。运行连接证据和独立回显是两份证据，无法证明目标服务直接回显了 IP。没有 Unix 套接字时通过客户端连接面板核对。

verify 的 processes 仅统计识别到的进程。只有源端口的连接归为 unattributed。application 保持 pending，由用户实际操作结果补充。

undo 仅按最近一次编号恢复扩展文件。用户后来修改了脚本、活动项改变或备份损坏时拒绝覆盖。撤销后需重载并复查。重复撤销时使用上一次的编号，直到恢复原始脚本。
