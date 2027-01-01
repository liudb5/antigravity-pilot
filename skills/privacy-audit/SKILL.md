---
name: privacy-audit
description: 零外联与敏感凭据防泄露本地自检手册。当用户要求验证插件本身的离线检查结果、排查敏感文件泄露风险或检查工作区隐私护栏配置时使用。不适用：常规业务代码漏洞扫描、第三方依赖安全审计或与 AGY Pilot 隐私护栏无关的开发任务不要加载。
---

# 零外联与敏感凭据防泄露自检手册

## 1. 插件自身零外联校验

运行以下纯离线自检（不发任何网络请求）：
- 调用 MCP 工具 `pilot_check_privacy`，或在终端执行：
  ```bash
  python3 "${PLUGIN_ROOT}/scripts/pilot_cli.py" --privacy-audit
  ```
- 检查项包括：
  1. AST 遍历 `core/`、`hooks/`、`mcp/`、`scripts/` 下全部 `.py` 文件，确认无 `socket`、`urllib`、`http`、`ssl`、`requests`、`httpx`、`aiohttp` 等任何网络库导入。
  2. 正则检查 `mcp/panel/panel.html`，确认无任何外链脚本、样式、字体、`fetch`、`XMLHttpRequest` 或 `WebSocket`。
  3. 确认面板运行在无 HTTP 端口的 MCP App stdio 模式下，CSP 为最严默认 `default-src 'none'`。

## 2. 敏感文件与外传拦截规则说明

- **默认拦截读取/修改的敏感路径**：`.env`（放行 `.env.example` / `.env.sample` / `.env.template`）、`~/.ssh/`、`*.pem`、`*.key`、`*.p12`、`*credentials*`、`*secret*`、`~/.aws/`、`~/.kube/`、`~/.docker/`、`~/.netrc`、`~/_netrc`、`~/.npmrc`、`~/.pypirc`、`~/.git-credentials`（同时剥离 `file:///` URI 并解码 `%2F`/`%2E` 等百分号绕过）。
- **护栏配置自保护**：写文件工具修改 `hooks.json`、`mcp_config.json`、`.agents/agy-pilot.json` 或 `agy-pilot/config.json` 时强制触发确认（`ask`），防止新版 Auto 模式下无意自篡改。
- **默认弹窗/拦截的外传命令**：`curl`/`wget`/`nc`/`ncat`/`scp`/`rsync`/`sftp` 或内联脚本向非本机（非 `localhost` / `127.0.0.1` / `::1`）上传数据的命令。
- **环境变量整体输出强制确认**：`env`、`printenv`、`export -p`、`/proc/self/environ`、`print(os.environ)`、`console.log(process.env)` 等命令需确认后执行。
- **命令输出侧兜底脱敏（`outputRedactionGuard`）**：默认开启（仅全局可关闭），在 `PostToolUse` 经 `overwriteResult` 遮蔽 `run_command` 输出中的私钥块、平台 API 令牌、完整 JWT、认证头、带密码 DSN 与非占位敏感环境变量，保留换行与退出码且仅落盘脱敏类别审计。
- **能力边界**：终端检测为启发式匹配，防的是模型误操作而非蓄意对抗；真正的安全边界仍是宿主沙箱与审批。
- **团队自定义白名单**：若某个开发测试文件需要临时读取，可在右侧控制面板添加路径白名单，或在项目根目录 `.agents/agy-pilot.json` 中配置 `sensitivePathAllowlist`（工作区白名单仅允许精确相对路径并自动绑定至当前工作区，禁止通配符或家目录凭据放行）。
