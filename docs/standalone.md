# 生成并验收独立 Clash 配置

以下命令供 Agent 在 Skill 根目录执行。用户提供本地文件和使用偏好，收到 YAML 后自行导入并把应用流量切到代理客户端。只使用用户信任的节点和文件。不要把原始材料、完整地址、控制令牌或连接日志发到聊天里。

## 准备与清点

macOS 需要 Python 3.9+ 和 PyYAML。先在本机找能执行 `import yaml` 的 Python 解释器。生成还需要 curl、lsof、nettop、Clash Verge 的 Mihomo 内核，以及客户端数据目录中的 Country.mmdb 和 geosite.dat。默认使用标准安装位置，其他位置用 `--core` 和 `--geo-dir` 指明。无需 Node.js、已有活动订阅或旧版运行记录。

设置 N 指向包含完整 proxies 的 YAML，F 指向固定 IP 列表。节点按国旗、常见中英文地名和地区缩写识别。依赖其他代理或外部插件的节点不会直接使用。只有名称、截图、分享链接或外部订阅引用时，需要完整的本地节点导出文件。

```sh
python3 -B scripts/standalone.py --scan --nodes "$N" --fixed "$F"
```

清点只在本机进行。`fronts` 和 `fixed` 分别按地区计数，`available` 给出两边都有的地区。未识别或标记冲突的节点列在 `unlabeled_fronts`，例如 F3 指原文件 proxies 中的第 3 项。只在需要用它且用户或服务商明确给了地区时，给清点和生成命令都加 `--front-region F3=JP`。可以重复指定。未知地区 ZZ 不参与配对。

已有标准材料目录 P 时，可以用下方的目录形式，文件名为 nodes.yaml、static-socks5.txt 和可选的 regions.json。

```sh
python3 -B scripts/standalone.py --scan "$P"
```

- TXT 每个非空行一条 `IPv4:端口:用户名:密码`，默认按 SOCKS5 处理，第一列是预期公网出口。
- 有地区表时给文件形式加 `--labels "$L"`，格式如 `[{"line":1,"region_label":"SG"}]`。line 从 1 开始，含空行。实际出口不同于接入地址时用同一条记录的 expected 字段。
- 没有地区表时可用 `--regions SG` 表示全部新加坡，或 `--regions SG,SG,HK` 按非空行依次填写。只根据用户或服务商给出的信息填写。清点结果中的 unlabeled_lines 指明缺少地区的行。用户无需制作 JSON。
- 也可以给 F 指定 CSV，表头为 `server,port,username,password,expected,protocol,region_label`，协议用 socks5 或 http。CSV 自带地区列，无需搭配其他地区参数。

## 选择与生成

从清点结果选地区，使用 ISO 3166-1 两位代码，如日本 JP、台湾 TW、英国 GB、德国 DE、波兰 PL。相同地区的节点和固定 IP 才能配对。没有中文显示名时，菜单会显示地区代码，例如 `PL 01`。只补齐要用的资料。保留节点原协议和认证参数。已有的身份验证要求不能降级。使用跳过身份验证的来源可能导致中转被冒充，暴露代理凭据。只选可信来源，遇到新的风险用一句话解释后果，不引导用户配置技术选项。

每个 `--use` 选择一个菜单或产品。优先写出用户选定的地区，等号后的顺序同时限定测试范围和优先顺序。例如 `--use openai=JP,SG` 表示首选日本，允许新加坡作为备选。只选日本就只测日本。省略所有 `--use` 表示选用下表全部默认项。

| 选项 | 覆盖范围 | 默认地区顺序 |
|---|---|---|
| openai | Codex、ChatGPT 及相关域名 | SG、US |
| claude | Claude 网页、客户端、Claude Code | SG、US |
| google-ai | Antigravity 和 Gemini 共用一个菜单 | HK、SG、US |
| antigravity 或 gemini | 单独选择其中一个产品 | HK、SG、US |
| search | google.com 和 www.google.com | HK、SG、US |

默认地区都不可用时，如果只剩一个合适的地区，默认方案会用它。还有多个选择时请用户指定。OpenAI 和 Claude 不自动选择香港。用户明确选香港时可以生成，提醒核对服务与账号的适用地区即可。读取生成结果中的 `warnings`，同一提醒只说一次。

[分流规则](../scripts/standalone.py)覆盖 openai.com、anthropic.com 及各自子域名。Gemini 和 AI Studio 只匹配具体的 Google 主机。Antigravity 与 [Gemini CLI](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/code_assist/server.ts) 共用 cloudcode-pa.googleapis.com，单选其中之一也会影响访问同一域名的其他程序。普通上网从所选地区的健康节点中优选。局域网和国内规则优先于日常兜底。新文件不合并原订阅。

输出使用仓库外、本用户所有、仅本人可访问的目录。优先用符合条件的「下载」目录。需要时在本机创建一个独立的私有子目录，不修改已有目录的权限。将 OUT 设为其中尚不存在的 `AI-Fixed-IP.yaml`，重名用新文件名。以下两例按实际需求选一种，沿用清点时的材料和地区参数。

```sh
# 已有标准材料，使用完整默认方案
python3 -B scripts/standalone.py "$P" --output "$OUT"

# 三条固定 IP，OpenAI 首选日本、允许新加坡备选，Gemini 只用德国
python3 -B scripts/standalone.py --nodes "$N" --fixed "$F" --regions JP,SG,DE \
  --use openai=JP,SG --use gemini=DE --output "$OUT"
```

生成会通过候选线路访问 api.ipify.org、gstatic 和所选服务的无账号接口或公开页面。每条完整线路测三轮，出现错误出口时提前淘汰。至少两轮在同一轮内通过 IP 和组内全部服务检查才能入选。每个 IP 最多保留三条合格中转。未通过的指定菜单会阻止交付。程序先检查文件，再用临时内核逐项切换、核对出口、检查其他菜单不受影响，并恢复默认项验证分流。只在隔离副本替换监听端口和加入认证与测试入口。

成功后只交付一份文件。`groups` 中每组第一项是预设出口，编号仅在本次文件中有意义。`verified_selections` 和 `verified_hosts` 是隔离验证结果。文件含明文代理凭据，权限为 600，不要上传、同步或提交。独立运行时的混合端口为 7890，导入后以客户端实际端口为准。订阅刷新不会自动更新导出文件。

测速和隔离验证都绑定生成时的物理网卡。默认导出时去掉顶层、节点和 DNS 上的网卡绑定，普通模式跟随系统路由，在 [TUN 设置](https://wiki.metacubex.one/en/config/inbound/tun/#auto-detect-interface)中写入 `auto-detect-interface: true`，不会开启 TUN。换网后可直接复验。多个 VPN 或网卡并存时，系统可能仍通过旧 VPN 出站。用户明确要求固定到当前物理网卡才加 `--bind-interface`，这时换网卡需重新生成。

## 验收

用户手动导入 Clash Verge Rev，选中新卡片并使用规则模式后开始。请提醒用户自行决定使用系统代理、TUN 或应用内代理。导入只加载规则，不会让所有应用自动切过去。OUT 指向本次导出的文件。非默认客户端目录可指定 `--verge-dir`，复测内核可用 `--core` 指定。在运行应用的 Mac 上执行。

```sh
python3 -B scripts/observe.py start "$OUT"
```

程序核对本地订阅、实际运行的规则和菜单。返回 `ready` 后保留 `session`，请用户正常使用所选软件并回复「好了」。不用让用户复制编号或运行脚本。默认观察 180 秒，启动时可用 `--seconds` 指定 1 至 300 秒。默认结束时联网复测公网 IP。只查看本机连接时，在 start 命令后加 `--passive`，不发起公网请求。

收到回复就用刚才的 session 作为 SESSION 读取一次结果。此操作会提前结束尚在运行的观察，并清理临时摘要。超过观察时间仍可以读取已收集的结果。

```sh
python3 -B scripts/observe.py finish "$SESSION"
```

`complete` 只说明这轮检查已经结束。读结果时把以下三件事分开。

1. **流量入口。** `network.system_proxy` 比较 macOS 当前启用的代理项与该内核端口。`clash` 表示已启用的代理均指向本机对应端口，`other` 指向别处，`mixed` 表示存在多种设置，`automatic` 表示自动代理，`off` 表示关闭。`tun` 来自内核运行状态。`up` 表示同时看到了启用的虚拟网卡，`enabled` 只确认开关打开，`down` 或 `missing` 需要检查网卡，`off` 表示关闭。`unknown` 表示读不到。`network_changed` 表示首尾状态不同。即使两项都关了，应用仍可单独设置代理。
2. **应用连接。** `services` 中先看 `unexpected`，有走错的连接就单列。`apps` 记录对应应用在主要域名上新增的双向流量。`route_only` 只确认主要域名线路，`auxiliary` 只看到辅助域名。例如 Codex 只访问 ab.chatgpt.com 时，不能说已经看到主要连接。[OpenAI 的网络说明](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)也区分了对话更新和 Codex 请求使用的主机。`reused` 统计有新增双向流量的旧连接，`daily` 和 `domestic` 的 `matched` 分别统计日常上网与国内直连。极短、未经过 Clash 或窗口之外的连接可能看不到。程序不读对话内容，无法证明模型已回复。
3. **所选出口。** `exits` 按菜单给出结果。程序从内核读取当前选中的固定 IP 和中转，在临时内核中按原组合访问 api.ipify.org。只有未取得有效 IP 时才尝试 checkip.amazonaws.com。相同线路只测一次，不切换运行中的菜单。返回地址与生成时的预期值一致记为 `matched`，不一致记为 `mismatch`，只展示脱敏地址。`unavailable` 表示这次没测到，`skipped` 表示只观察。复测期间中转切换会标为 `changed`，不能沿用之前的成功结果。

`observed_path` 为 `same` 表示观察到的主要连接使用了复测的同一条线路，`different` 表示中转有差异，`unseen` 表示没有看到匹配的主要连接。即使复测 IP 一致，仍需单独核对应用。复测不能证明所有流量均已切换或旧 VPN 已退出。

v3.1 把预期公网 IP 的比较值放在 YAML 的 `x-fixed-ip-sha256` 中，无需额外文件。旧版缺少这个值时显示 `no_reference`，仍可观察分流。接入地址可能和公网出口不同，不据此猜测。需要复测时用 v3.1 重新生成并导入。

## 本地回归

```sh
python3 -B -m unittest discover -s scripts -p 'test_*.py'
```

全仓测试另需 Node.js。指定 `TEST_CORE` 和 `TEST_GEO_DIR` 后，测试会使用真实 Mihomo 和本地模拟服务，验证菜单切换、短连接记录和两跳出口复测。复测测试使用 OpenSSL 生成临时证书，不改系统信任设置。
