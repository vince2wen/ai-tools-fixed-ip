# Mihomo：隔离测试，不切生产节点
先发现用户正在运行的内核、版本和合法配置来源。不要复制其整份配置后启动：可能启动第二个 TUN、开放控制端口或继承修改流量的脚本。使用单独的私有临时目录和内核数据目录；只带入候选前置完整定义及其必要 hosts、DNS、物理出接口等依赖。如果需要依赖复杂 provider 或现有链且无法安全展开，报告无法隔离测试，不改成直连近似。检查到前置地址的实际路由不会被生产 TUN 再次捕获；无法证明时不排名。

**为每个获准组合建立一条有明确目的地的临时监听。** 分配空闲回环端口、无碰撞别名和随机本地凭据。配置骨架如下（花括号为说明，必须按实际版本替换；不是可直接导入的配置）：

    mode: rule
    allow-lan: false
    tun: {enable: false}
    proxies:
      - {name: F1, ...经验证的前置定义}
      - {name: E1-via-F1, type: 实际协议, ...落地参数, dialer-proxy: F1}
    listeners:
      - name: probe-1
        type: http
        listen: 127.0.0.1
        port: 分配端口
        users: [{username: 随机用户名, password: 随机密码}]
        proxy: E1-via-F1
    rules: [ 'MATCH,REJECT' ]

不设开放的控制器；不继承系统代理环境；不关闭 TLS 验证。用实际内核的 -t -d 私有目录 -f 临时配置 先做语法验证，然后用相同 -d 和 -f 启动。确认监听属于新进程，错误本地凭据会被拒绝，且该监听固定到对应链（同出口不同前置时尤其不能只靠回显判定前置）。若版本不支持这些字段，停止或改用该版本已验证的等效实现。内核原始日志可能含凭据，不要粘贴。完成、失败或中断时均结束自己启动的进程并清理临时文件。

**探测接口。** 在私有目录生成权限 0600 的 JSON 清单供随 skill 的 scripts/probe.py 读取。示意结构如下，替换示意值。每个 port 必须来自刚确认的隔离监听，不能用日常代理端口。使用提供商或用户认可的、只返回一个纯文本 IP 的 HTTPS 回显；目标请求不附账号、cookie、API key，不触发生成。为本次真实后端选择只读 GET 或 OPTIONS，定义可辨认的响应正文或响应头标记；不能用任意 HTTP 响应充数。不支持的探测协议单独验证并明确限制。

    {"echo":"https://echo.example/ip","local_auth":"randomUser:randomPassword",
     "pairs":[{"name":"front01-exit01","port":49180,"expected":"192.0.2.1"}],
     "targets":[{"name":"provider","url":"https://ai.example/models","method":"GET",
                 "status":401,"marker":"authentication_error"}]}

先用 python3 scripts/probe.py PRIVATE.json。首条成功后才扩展监听和清单；选好地区后用 --batch，保留已通过的组合作第一条，失败即停止扩展。对入围组合用缩小的清单加 --batch --rounds 3。逐行打印成功次数、各服务首字节时间中位数和失败类别；只在通过次数可比的组合间比较速度，部分成功保留失败信息。脚本不会选择出口或写客户端；退出码 0 表示遍历完成，并不代表每行成功。少量样本不证明长期稳定。

**落到真实客户端。** 对每个保留的前置复制同一落地代理定义，只改变 dialer-proxy；策略组选择的是完整链，不能只把前置放进 url-test。组中只包含所选落地出口。按用户的频率和可容忍延迟差决定用手选还是 url-test；容差不等于硬冷却期。不让 TCP-only 落地的 UDP 另走普通节点；按目标范围明确处理，不能全局关闭 UDP。生成客户端支持的增量规则，保留原有本地例外，放在会抢先匹配的宽泛规则之前。Clash Verge 用当前订阅支持的持久扩展入口，不编辑刷新即覆盖的运行时快照。其他客户端单独验证写入方式。确认后才写入。运行态核对配置、实际连接和非目标对照；客户端记录无出口 IP 时，报告是“依据同一链的回显交叉核验”，不是目标服务亲自回显。

字段依据：[指定入站监听的出站](https://wiki.metacubex.one/config/inbound/listeners/)、[用 dialer-proxy 指定前置](https://wiki.metacubex.one/config/proxies/dialer-proxy/)。
