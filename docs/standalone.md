# 生成并验收独立 Clash 配置

以下命令供 Agent 在 Skill 根目录执行。用户只需要提供本地文件和使用偏好，最后在 Clash Verge 里选中生成的 YAML。只使用用户信任的节点和文件。不要把原始材料、完整地址、控制令牌或连接日志发到聊天里。

## 准备与清点

macOS 需要 Python 3.9+ 和 PyYAML。先在本机找能执行 `import yaml` 的 Python 解释器。生成还需要 curl、lsof、nettop、Clash Verge 的 Mihomo 内核，以及客户端数据目录中的 Country.mmdb 和 geosite.dat。默认使用标准安装位置，其他位置用 `--core` 和 `--geo-dir` 指明。无需 Node.js、已有活动订阅或旧版运行记录。

设置 N 指向包含完整 proxies 的 YAML，F 指向固定 IP 列表。节点按名称中的国旗识别地区，依赖其他代理或外部插件的节点不会直接使用。只有节点名称、分享链接或外部订阅引用时，向用户索取完整的本地节点导出文件。不要把截图当作节点定义。

```sh
python3 -B scripts/standalone.py --scan --nodes "$N" --fixed "$F"
```

清点只在本机进行。fronts 和 fixed 分别按地区计数，available 是两边都有的支持地区，ZZ 代表未知。已有标准材料目录 P 时，可以用下方的目录形式，文件名为 nodes.yaml、static-socks5.txt 和可选的 regions.json。

```sh
python3 -B scripts/standalone.py --scan "$P"
```

- TXT 每个非空行一条 `IPv4:端口:用户名:密码`，默认按 SOCKS5 处理，第一列是预期公网出口。
- 有地区表时给文件形式加 `--labels "$L"`，格式如 `[{"line":1,"region_label":"SG"}]`。line 从 1 开始，含空行。实际出口不同于接入地址时用同一条记录的 expected 字段。
- 没有地区表时可用 `--regions SG` 表示全部新加坡，或 `--regions SG,SG,HK` 按非空行依次填写。只根据用户或服务商给出的信息填写。清点结果中的 unlabeled_lines 指明缺少地区的行。用户无需制作 JSON。
- 也可以给 F 指定 CSV，表头为 `server,port,username,password,expected,protocol,region_label`，协议用 socks5 或 http。CSV 自带地区列，无需搭配其他地区参数。

## 选择与生成

从清点结果选出可用方案，地区限定为新加坡 SG、香港 HK、美国 US。没有足够的地区信息时先补齐要用的部分。保留节点原协议和认证参数。已有的身份验证要求不能降级。使用跳过身份验证的来源可能导致中转被冒充，暴露代理凭据。只选可信来源，遇到新的风险用一句话解释后果，不引导用户配置技术选项。

只提供要配置的服务。每个 `--use` 选择一个菜单或产品，等号后的顺序同时限定允许的地区和首选顺序。只指定一个地区时不会向其他地区补测。省略所有 `--use` 表示选择下表全部默认项。

| 选项 | 覆盖范围 | 默认地区顺序 |
|---|---|---|
| openai | Codex、ChatGPT 及相关域名 | SG、US |
| claude | Claude 网页、客户端、Claude Code | SG、US |
| google-ai | Antigravity 和 Gemini 共用一个菜单 | HK、SG、US |
| antigravity 或 gemini | 单独选择其中一个产品 | HK、SG、US |
| search | google.com 和 www.google.com | HK、SG、US |

只有用户同意使用其他地区作为备选时才加入。地区可用性以对应服务与账号为准。各产品按[域名表](../scripts/preview_config.py)分流，其他进程访问同一域名也会命中。普通上网自动从所选地区的健康节点中优选。局域网和国内规则优先于日常兜底。导入新配置会使用新文件中的规则，不合并原订阅。

输出使用仓库外、本用户所有、仅本人可访问的目录。优先用符合条件的「下载」目录。需要时在本机创建一个独立的私有子目录，不修改已有目录的权限。将 OUT 设为其中尚不存在的 `AI-Fixed-IP.yaml`，重名用新文件名。以下两例按实际需求选一种，沿用清点时的材料和地区参数。

```sh
# 已有标准材料，使用完整默认方案
python3 -B scripts/standalone.py "$P" --output "$OUT"

# 两份原始文件，三条固定 IP，只为 OpenAI 使用新加坡、Gemini 使用香港
python3 -B scripts/standalone.py --nodes "$N" --fixed "$F" --regions SG,SG,HK \
  --use openai=SG --use gemini=HK --output "$OUT"
```

生成会通过候选线路访问 api.ipify.org、gstatic 和所选服务的无账号接口或公开页面。每条完整线路测三轮，出现错误出口时提前淘汰。至少两轮在同一轮内通过 IP 和组内全部服务检查才能入选。每个 IP 最多保留三条合格中转。未通过的指定菜单会阻止交付。程序先检查文件，再用临时内核逐项切换、核对出口、检查其他菜单不受影响，并恢复默认项验证分流。只在隔离副本替换监听端口和加入认证与测试入口。

成功后只交付一份文件。groups 中每组的第一项是预设出口，编号仅在本次文件中有意义。verified_selections 和 verified_hosts 是隔离验证结果。文件含明文代理凭据，权限为 600，不要上传、同步或提交。文件绑定生成时的物理网卡，独立运行时的混合端口为 7890。订阅刷新不会自动更新导出文件。导入时保留原配置，用户可以随时切回。

## 验收

用户手动导入并选中后再开始。OUT 指向本次导出的文件。验收不需要重新生成或提供原始材料。非默认客户端目录可指定 `--verge-dir`。在运行应用的 Mac 上执行。

```sh
python3 -B scripts/observe.py start "$OUT"
```

检查会核对选中的本地订阅、实际运行的规则和菜单。只有返回 ready，才把返回的 session 保存到本次对话上下文，并请用户在接下来三分钟里正常使用所选软件。告诉用户使用后回复即可。程序只在本机观察，不产生公网流量。无需用户复制编号、执行命令、重启软件或更改网络。默认 180 秒自动停止，启动时可用 `--seconds` 指定 1 至 300 秒。

收到回复就用刚才的 session 作为 SESSION 读取一次结果。此操作会提前结束尚在运行的观察，并清理临时摘要。超过观察时间仍可以读取已收集的结果。

```sh
python3 -B scripts/observe.py finish "$SESSION"
```

只报告本轮结果。complete 仅表示观察完成。先看 unexpected，有走错的连接就单列。apps 表示确实观察到对应软件的双向流量，route_only 仅代表线路匹配。reused 是开始前已存在、观察期间有新增双向流量的连接数。daily 和 domestic 用 matched 表示日常分流与国内直连。没有证据标为未观察到，不能算成功或失败。极短连接、未经过 Clash 的请求和观察窗口之外的活动可能无法捕获。验收不读取对话内容，也不能证明模型回复或当前公网 IP。

## 本地回归

```sh
python3 -B -m unittest discover -s scripts -p 'test_standalone.py'
python3 -B -m unittest discover -s scripts -p 'test_observe.py'
```

指定 TEST_CORE 和 TEST_GEO_DIR 后，会额外启动隔离的真实内核并使用本机虚构服务，验证菜单切换和已关闭连接的保留。
