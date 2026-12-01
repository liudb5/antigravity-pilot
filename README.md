# AGY Pilot

**100% 离线零外联的 Google Antigravity 自动模式路由、多 Agent 编排与安全护栏插件。**

---

## 核心特性

1. **零外联与绝对隐私（Zero-Network Guarantee）**
   - 运行时代码（`hooks/`、`mcp/`、`scripts/`）仅使用 **Python 3.8+ 标准库**，不包含任何网络库导入，无在线更新检查、无遥测统计、无第三方请求。
   - 坚持 **零 OAuth 套壳、零第三方代理、零外部查额接口**（规避账号风控与封号风险），配额核对仅引导使用 Antigravity 官方原生 `/usage`。
   - 右侧控制面板基于 Antigravity 原生 **MCP App（`stdio` 通道 + `ui://` 单文件资源）** 运行，**不监听任何 HTTP 端口**，受隔离 iframe `default-src 'none'` CSP 物理禁止外联。
   - 内置 AST + HTML 静态隐私审计工具，可随时一键自检验证零外联。

2. **解决“不知道选哪种模式”的五级自动路由 + 执行前实时徽章**
   - **⚡ L0 直出**：问答、只读排查、1–2 文件微调（≤ 30 行）→ 直接处理。
   - **🧭 L1 澄清（等价 `/grill-me`）**：需求模糊或关键约束缺失 → 集中选择题对齐。
   - **🗺️ L2 规划（等价 `/plan`）**：≥ 3 文件或高风险改动 → 先出计划等待批准。
   - **🧩 L3 多 Agent 编排**：自动按 `L1(flash_lite)` / `L2(flash)` / `L3(pro)` / `L4(inherit)` 调度内置 6 大 `pilot-*` 专家子 Agent，严格隔离文件所有权；多文件扇出与分阶段流水线采用 `run_workflow`，超大型并行任务提示切 `/swarm`；只读插问优先引导 `/btw` 保护主缓存。
   - **🛡️ L4 攻坚与熔断（等价 `/boost` 引导）**：疑难故障或连续失败达到阈值 → 立即锁写切只读诊断。
   - **执行前实时亮牌 + 最终确认**：需要调用工具时，首轮同步通过 `update_focus` 展示带模式徽章的实时状态条（L2/L3 多步骤配合 `update_steps` 实时步骤清单），避免等到执行结束才知道所选轨道；最终回复首行输出最终确认徽章。
   - **零 Token 实时 Hook 状态条**：通过 Antigravity 原生 `metadata.user_markdown`（`systemMessage: ""`）注入预判模式徽章、单轮口头覆写及锁状态，**模型不可见、0 Token 消耗、不破坏 Prompt 缓存**（实际即时渲染效果取决于宿主客户端版本对 `PreInvocation` `user_markdown` 的支持）。

3. **确定性本地安全护栏（`hooks.json`）**
   - **隐私防泄密守卫**：默认拦截读取/修改 `.env`（自动放行 `.env.example` 等模板）、`~/.ssh/`、`*.pem`、`*.key`、`*credentials*`、`*secret*`、`~/.aws/`、`~/.kube/`、`~/.docker/`、`~/.netrc`、`~/_netrc`、`~/.npmrc`、`~/.pypirc`、`~/.git-credentials` 等敏感路径，支持 `file:///` URI 与 `%XX` 编码绕过还原，与新版 Auto 模式及终端沙箱防线对齐。
   - **护栏自保护与工作区防降级**：写文件工具修改 `hooks.json`、`mcp_config.json`、`.agents/agy-pilot.json` 时强制确认；工作区 `.agents/agy-pilot.json` 仅可覆写安全协作项，禁止静默关闭全局护栏或放行家目录凭据。
   - **外传命令与高危命令门禁**：对向非本机目标上传数据的 `curl`/`wget`/`scp`/`rsync`/`nc` 以及 `rm -rf /`、`git push --force`、`git reset --hard` 等命令强制弹窗确认或拦截。
   - **Plan 审批守卫**：规划未获批前拦截源码修改与静默退出规划模式。
   - **Stop 失败自动重试与交付门禁**：测试失败时拉回继续修复，兼容宿主 `continuation_active` 防止无限循环，可选开启“改源码后必须跑通测试才允许交付”。

4. **原生右侧控制面板（Side Pane）**
   - 自动识别宿主 MCP `_meta["antigravity.google/root_conversation_id"]` 置顶并高亮「当前对话」，支持单会话独立解锁、按动作筛选脱敏审计日志、调整路由/护栏/敏感路径黑白名单及执行可视化零外联隐私自检。

5. **下一条消息预测（默认关闭，实验性）**
   - 可在控制面板、配置文件或对话中随时开启/关闭；开启后在每次回复末尾结合线程上下文提供 2–3 条编号建议，直接回复 `1`/`2`/`3` 即可继续执行，零额外工具延迟、零外部请求。

6. **省额保缓存模式与 `release-check` 验收闭环（可选）**
   - 可在控制面板、配置文件或对话中通过 `开启省额模式` / `关闭省额模式` 随时切换；开启后优先在当前单主模型会话内按需读取 Skills（如 `release-check`）吃满 Prompt Cache，避免高频切模型或自动派发插件子 Agent 触发高倍率扣额。
   - 内置 `release-check` 交付验收技能：覆盖真实测试执行、UI 交互与持久化复验、反削弱断言审查以及 `Passed / Failed / Untested` 三栏诚实汇报。

---

## 环境要求

- **Google Antigravity Desktop / IDE / CLI**
- **Python 3.8+**
- 直接通过分发包或 Git 仓库安装**无需安装 Node.js / npm**（单文件面板 `mcp/panel/panel.html` 已预打包）。

---

## 安装方式

### 方式 1：从仓库安装（macOS / Linux）

```bash
git clone https://github.com/liudb5/antigravity-pilot.git agy-pilot
cd agy-pilot
bash ./scripts/install.sh
```

本地二次开发建议使用软链接模式：

```bash
bash ./scripts/install.sh --link
```

### 方式 2：Windows PowerShell 安装

```powershell
git clone https://github.com/liudb5/antigravity-pilot.git agy-pilot
cd agy-pilot
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

> 说明：Windows 环境若仅有 `python` 而无 `python3` 别名，安装脚本会自动将目标目录中的 `hooks.json` 与 `mcp_config.json` 入口适配为 `python`。

### 方式 3：离线 ZIP 包安装（适合离线环境或分发）

可从 GitHub Releases 下载发布包，或自行执行打包脚本生成离线包：

```bash
bash ./scripts/package.sh
```

获取 `dist/agy-pilot-v1.0.0.zip` 与 `dist/SHA256SUMS.txt` 后，解压到 `~/.gemini/config/plugins/agy-pilot/`（宿主亦兼容 `~/.agents/skills` 自动发现全局 Skill，同名时优先 `~/.gemini`），或直接使用 `agy` CLI 校验并安装（`agy plugin validate` 已支持本地目录、`.zip` 及 GitHub 仓库 URL）：

```bash
agy plugin validate --strict ./dist/agy-pilot-v1.0.0.zip
agy plugin install ./dist/agy-pilot-v1.0.0.zip
```

---

## 项目级共享配置（可选）

在任意代码仓库根目录创建 `.agents/agy-pilot.json`，即可为项目统一测试门禁、路由策略与敏感路径白名单规则（适合个人多项目复用或多人协作）：

```json
{
  "routingMode": "auto",
  "deliveryTestGate": true,
  "deliveryTestCmd": "npm run typecheck && npm test",
  "sensitivePathAllowlist": [".env.example", "tests/fixtures/mock.key"]
}
```

可通过 CLI 快速导出模板或查看状态：

```bash
python3 scripts/pilot_cli.py --export-team-config
python3 scripts/pilot_cli.py --status
python3 scripts/pilot_cli.py --privacy-audit
```

---

## 打开右侧控制面板

- 在 Antigravity Desktop 右侧边栏点击 **`+`** 菜单，选择 **AGY Pilot**。
- 或者直接在对话中发送：`打开 AGY Pilot 右侧控制面板`。

---

## 自检与测试

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/pilot_cli.py --privacy-audit
agy plugin validate --strict .
```
