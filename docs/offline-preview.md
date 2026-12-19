# 试用 2.0 离线预览

在仓库根目录运行下方命令。Python 3.9 以上即可，无需安装依赖、启动 Clash 或提供代理文件。

```sh
python3 -B scripts/preview.py examples/offline.json
```

这是完整的合成场景。预览器只读取命令指定的场景，结果打印在终端。没有应用入口，不执行测速，不查询真实 IP，不访问客户端或系统设置。**请勿导入生成的配置**，其中的代理地址和探测网址专供演示，无法提供上网服务。

## 先观察哪些应用一起切换

| 菜单 | 默认选择 | 允许的前置 |
|---|---|---|
| OpenAI | 新加坡 A | F1、F2 |
| Claude | 新加坡 B | B 可经 F3，手选到 A 后只能经 F1 |
| Google AI | 香港 H | F4、F5 |
| Google 搜索 | 香港 H | 只有 F4 |
| 日常上网 | 普通线路自动选择 | F4、F5，不经过静态代理 |

Claude 网页和 API 都归 Claude。尽管 Google AI 和搜索选中了同一个 IP，F5 没通过搜索验证，因此搜索不会使用 F5。示例仅用域名规则演示服务归属，不识别真实进程或远端后端。原始手选组和本地例外均为预设样例。

## 改一项选择，看哪些菜单会变

复制 [offline.json](../examples/offline.json) 到自己的临时目录。把副本中 `groups.claude.selected` 从 `B` 改为 `A`。在下面的命令里用副本实际路径替代 `copy.json`。

```sh
python3 -B scripts/preview.py copy.json --previous examples/offline.json
python3 -B scripts/preview.py copy.json --details
```

第一条应仅报告 `claude` 变动。比较范围是服务归属、选择、可用出口及前置列表，排除单纯的延迟数字变化。第二条会解释每条未入选链路。若把原选择改为 H，程序会阻止该组并提示重选，不会悄悄切回 A。

再试一次共享。把副本中的整个 `groups` 值替换为以下对象，其他字段保持原样。

```json
{"shared": {"services": ["openai", "claude"]}}
```

结果只剩 A 经 F1。两个服务需要在同一条链的同一轮里都成功。不同轮次各自成功不能拼成一次共享成功。

## 如何构造自己的模拟样本

| 字段 | 约定 |
|---|---|
| `simulation` | 必须为 `true`。禁止真实服务器、订阅、密码或令牌字段，别名只填虚构代号。 |
| `as_of`、`valid_for`、样本的 `at` | 同一模拟时钟的正整数秒。样本来自未来或超过有效期就排除。程序不读系统时间。 |
| `fronts`、`exits` | 前置别名如 F1，出口别名如 A。各自的 `id` 为 1 至 254 的唯一整数，用来生成文档保留地址。定义变化时手动递增 `version`。 |
| `regions`、`cross_region` | 选择静态出口地区，未知填 ZZ。跨区默认禁用，可在列表中添加 `["F4","A"]` 授权单个配对，还需给出该配对的模拟样本。 |
| `approved` | 当前出口已确认资格的服务列表，仅作演示输入。OpenAI 额外排除香港静态出口。Antigravity 和 Gemini 需要各自通过。 |
| `groups` | 服务名见 [域名表](../scripts/preview_config.py)，每个服务只能归一组。省略 `selected` 用排名推荐。指定但不合格时保留候选供重选，示例规则明确拒绝该组的目标流量。 |
| `daily` | 已选普通前置的别名列表。留空保留虚构的原手选组。 |
| `samples` | 每个前置和出口配对只出现一次。`versions` 依次是前置版本、出口版本。缺失配对视为未测。 |
| `rounds` | 一轮一个对象。`echo` 是模拟回显对应的出口别名，`null` 表示本轮回显失败。`ms` 只填写通过的服务及正整数毫秒值。 |

任一明确的出口不符会排除整条链。至少三轮且三分之二以上轮次同组全通过才入选。先按通过率排序，持平时比较每轮组内最慢服务的首字节耗时中位数，最后按别名稳定排序。这是离线设计阈值，尚未经过真实网络校准。

## 供程序和测试使用

```sh
python3 -B scripts/preview.py examples/offline.json --format json
python3 -B scripts/preview.py examples/offline.json --format config
python3 -B scripts/test_preview.py
```

`json` 返回模拟标记、分组、逐链统计、跳过原因和配置。`config` 仅返回可供 Mihomo 离线语法校验的 JSON 配置。地址使用文档网段，测速目标使用 `.invalid`，没有代理监听或控制入口。退出码 0 表示预览完成，1 表示材料不足或有组被阻止，2 表示参数、输入或格式错误。材料不足时无法单独输出配置。

当前阶段仅覆盖从合成场景到独立配置的计算。真实清点、导入、与现有扩展合并、持久化和运行验收不在本入口执行，参见[实施计划](implementation-plan.md)。
