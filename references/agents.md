# 从工具找到请求，而不是猜 App 名
以下是定位起点，不是全量白名单。按安装版本、实际 provider/base URL、用户选择的功能和一次新连接生成最窄可行规则。将模型、登录和可选下载分开；不要为了登录包下整个身份服务域名。
 
- **Codex：** 分清桌面、CLI、ChatGPT 登录、API key、自定义 provider。ChatGPT 会话可观察 chatgpt.com 的后端请求；官方 API 可观察 api.openai.com。自定义地址按实际域名，不读取 token。桌面启动的 app-server 不一定用终端的代理变量。
- **T3 Code：** 先定位 T3 server 在本机、容器还是远端，以及本次会话的 provider。Codex app-server 复用 Codex 路径；Claude 后端复用 Claude 路径；ACP 看实际适配器。浏览器→T3 UI 或 localhost 的连接不是模型请求。远程后端只提供远端执行建议，除非用户授权且有访问条件。相同 UI 里的两个 provider 分别验收。
- **Claude Code：** 官方直连先看 api.anthropic.com；自定义网关、云提供商使用的 host 可能完全不同。Claude 网页不等于 Claude Code。后台更新、插件下载不随模型流量一并改道。
- **Antigravity：** 从实际连接核对 antigravity.google、aicode.googleapis.com、cloudcode-pa.googleapis.com 等候选，只纳入本版本实际使用或有官方依据的服务。共享 Google 登录域名优先保留原路；用户明确要分流且客户端能可靠识别发起进程时才加组合条件。不要匹配整个 googleapis.com 或 google.com。浏览器登录回跳与模型调用分别验收。

若环境改变，先核对软件的官方网络文档或当前安装的后端配置，再结合实际连接修订。域名匹配覆盖其他访问同域名的进程；若用户要求严格按 App 隔离，应明确告知并核实进程识别能力。IP 查询站页面和它调用的检测域名可能走不同规则。
