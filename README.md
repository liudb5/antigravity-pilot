# AGY Pilot

**100% 离线零外联的 Google Antigravity 自动模式路由、多 Agent 编排与安全护栏插件。**

---

## 核心特性

1. **零外联与隐私保护（Zero-Network）**
   - 运行时代码（`hooks/`、`mcp/`、`scripts/`）仅使用 **Python 3.8+ 标准库**，不包含任何网络库导入，无在线更新检查、无遥测统计、无第三方请求。
   - 坚持 **零 OAuth 套壳、零第三方代理、零外部查额接口**（契合 Antigravity 2026-12-01 新版 ToS 合规立场：官方允许无修改调用原生 Harness / ACP，仍禁止第三方工具冒用登录凭据），配额核对仅引导使用官方原生 `/usage` 或 `agy usage --json`。
   - 右侧控制面板基于 Antigravity 原生 **MCP App（`stdio` 通道 + `ui://` 单文件资源）** 运行，**不监听任何 HTTP 端口**，受隔离 iframe `default-src 'none'` CSP 物理禁止外联。
   - 内置 AST + HTML 静态隐私审计工具，可随时一键自检插件**自身代码**是否零外联（审计对象是插件源码，而非你业务项目的代码）。

2. **解决“不知道选哪种模式”的五级自动路由 + 执行前实时徽章**
   - **⚡ L0 直出**：问答、只读排查、1–2 文件微调（≤ 30 行）→ 直接处理。
   - **🧭 L1 澄清（等价 `/grill-me`）**：需求模糊或关键约束缺失 → 集中选择题对齐。
   - **🗺️ L2 规划（等价 `/plan`）**：≥ 3 文件或高风险改动 → 先出计划等待批准。
   - **🧩 L3 多 Agent 编排**：自动按 `L1(flash_lite)` / `L2(flash)` / `L3(pro)` / `L4(inherit)` 调度内置 6 大 `pilot-*` 专家子 Agent，严格隔离文件所有权；多文件扇出与分阶段流水线采用 `run_workflow`，超大型并行任务提示切 `/swarm`；只读插问优先引导 `/btw` 保护主缓存。
   - **🛡️ L4 攻坚与熔断（等价 `/boost` 引导）**：疑难故障或连续失败达到阈值 → 先只读定位根因，默认在下次写操作时通过原生弹窗确认（允许即当场解锁继续当前回合，无需等对话结束再发「解除熔断」；亦可在面板切换为严格硬锁写或关闭）。
   - **执行前实时亮牌 + 最终确认**：需要调用工具时，首轮同步通过 `update_focus` 展示带模式徽章的实时状态条（L2/L3 多步骤配合 `update_steps` 实时步骤清单），避免等到执行结束才知道所选轨道；最终回复首行输出最终确认徽章。
   - **零 Token 实时 Hook 状态条与缓存预警**：通过 Antigravity 原生 `metadata.user_markdown`（`systemMessage: ""`）注入预判模式徽章、单轮口头覆写、锁状态，以及基于 Hook 原生 `modelName` 的 **L0 误挂 `xhigh` 提示与会话中途切模型断缓存预警**，**模型不可见、0 Token 消耗、不破坏 Prompt 缓存**；同时三把写锁的系统提示做了状态指纹去重，避免同回合内重复注入膨胀历史。

3. **本地安全护栏（`hooks.json`，定位为宿主沙箱之上的额外一层）**
   - **隐私防泄密守卫**：默认拦截读取/修改 `.env`（自动放行 `.env.example` 等模板）、`~/.ssh/`、`*.pem`、`*.key`、`*credentials*`、`*secret*`、`~/.aws/`、`~/.kube/`、`~/.docker/`、`~/.netrc`、`~/_netrc`、`~/.npmrc`、`~/.pypirc`、`~/.git-credentials` 等敏感路径，支持 `file:///` URI 与 `%XX` 编码绕过还原；`env` / `printenv` / `print(os.environ)` 等整体输出环境变量的命令强制确认。
   - **护栏自保护与工作区防降级**：写文件工具修改 `hooks.json`、`mcp_config.json`、`.agents/agy-pilot.json` 时强制确认；工作区 `.agents/agy-pilot.json` 仅可覆写安全协作项，禁止静默关闭全局护栏或放行家目录凭据。
   - **外传命令与高危命令门禁**：对向非本机目标上传数据的 `curl`/`wget`/`scp`/`rsync`/`nc` 以及 `rm -rf /`、`git push --force`、`git reset --hard` 等命令强制弹窗确认或拦截。
   - **只读 / 熔断弹窗确认 / Plan 写锁与 `exit_plan_mode` 硬拦截**：完整覆盖 `edit_file`、`write_file` 与新版 **`apply_edits`** 批量编辑；熔断默认采用 `force_ask` 原生弹窗确认（忽略缓存，允许即在 `PostToolUse` 当场解除熔断继续当前回合，拒绝则保持锁定，且纯只读排查命令如 `rg`/`grep` 无匹配退出码 1 不误累加失败；可选切换为 `deny` 硬锁写或 `off` 关闭）；Plan 锁未获批时同步硬拦截 `exit_plan_mode` 防止只读 Plan Mode 偷跑；开启「省额保缓存模式」时对 `invoke_subagent` / `run_workflow` 执行确定性 `ask` 确认；默认开启「内置 1× 子 Agent 优先」（调研/盲审用内置 `research`、轻执行用 `self`，规避自定义子 Agent 4× 倍率）；工作区外写入边界确认引导将常用跨仓目录加入 **Multi-folder Project**。
   - **宿主深度对账、Hunk 级反削弱断言与 `Stop` 四重安全刹车（v1.3.0 新增）**：
     - **Subagent / Swarm Worker 分层隔离**：隐私/外传/高危安全底线仍保护子 Agent，但路由徽章、Plan 锁与 `Stop` 自动重试对子 Agent 自动放行；自动过滤宿主空闲心跳唤醒；
     - **`PostToolUse` 日志尾读对账**：宿主省略 `error` 字段时，高速尾读 `transcript.jsonl`（尾 256KB）反查真实退出码，杜绝测试失败漏判；
     - **Hunk 级确定性反削弱断言审计**：编辑测试文件时遮蔽注释/字符串并比对修改前后 Hunk，捕获净增 `skip`/`ignore`（含 `skip: false → true`）或净减少断言，在 `Stop` 阶段拉回质询（口令「允许删改断言」可单轮豁免）；
     - **`Stop` 四重安全刹车 + 跨 `/compact` 延续 + 独立盲审核验**：内置 **无进展刹车（拉回后 0 新动作即放行）**、**429 / `RESOURCE_EXHAUSTED` 限流自动放行**、**原生 `/goal` & `/swarm` 活跃退让**；支持跨 `/compact` 延续未验证交付测试门禁；可选开启「写前计划冷审（`prePlanReview`）」与「完工独立盲审（`postPlanBlindReview`，`Stop` 核验真实调起内置 1× `research`）」。

4. **原生右侧控制面板（Side Pane）与离线会话体检**
   - 自动识别宿主 MCP `_meta["antigravity.google/root_conversation_id"]` 置顶并高亮「当前对话」，支持单会话独立解锁、按动作筛选脱敏审计日志、调整路由/护栏/敏感路径黑白名单及执行可视化零外联隐私自检。
   - **本地会话离线周度体检（v1.2.0 新增）**：在面板「审计隐私」页点击 **「立即体检」**（通过仅面板可见的 `pilot_weekly_audit`，零模型上下文开销）或运行 `python3 scripts/pilot_cli.py --weekly-audit`，纯本地只读扫描近 N 天 `transcript.jsonl` 与 `audit.jsonl`，统计全局 Prompt Cache 命中率、新会话首轮固定基线、`xhigh` 占比、中途切模型次数与报错/截断热点，可直接复制周报配合 `/learn` 或 `outer-loop-learn` 复盘。

5. **下一条消息预测（默认关闭，实验性）**
   - 可在控制面板、配置文件或对话中随时开启/关闭；开启后在每次回复末尾结合线程上下文提供 2–3 条编号建议，直接回复 `1`/`2`/`3` 即可继续执行，零额外工具延迟、零外部请求。

6. **省额保缓存模式与 `release-check` 验收闭环（可选）**
   - 可在控制面板、配置文件或对话中通过 `开启省额模式` / `关闭省额模式` 随时切换；开启后优先在当前单主模型会话内按需读取 Skills（如 `release-check`）吃满 Prompt Cache，避免高频切模型或自动派发插件子 Agent 触发高倍率扣额。
   - 内置 `release-check` 交付验收技能：覆盖真实测试执行、UI 交互与持久化复验、反削弱断言审查以及 `Passed / Failed / Untested` 三栏诚实汇报。

7. **强模型友好上下文工程：结构化 Handoff、Outer Loop 沉淀与离线 Skill 评估**
   - 精简常驻规则 [rules/AGENTS.md](rules/AGENTS.md)（≤ 60 行），减少与 Hook 的重复约束；内置全部 7 个 Skills 均标注显式负向排除边界（Negative Cases），防止误触发劫持常规对话。
   - **结构化交接卡（`session-handoff`）**：支持在右侧控制面板会话列表一键点击「交接卡」（通过仅面板可见的 `pilot_export_handoff` 导出，零额外模型上下文开销）或通过 CLI `python3 scripts/pilot_cli.py --export-handoff` 导出脱敏 Markdown 骨架，替代多轮有损 `/compact`。
   - **Outer Loop 本地沉淀（`outer-loop-learn`）**：熔断恢复或验收闭环后，引导将已验证的测试命令、白名单或高频排坑经验（经用户明确确认后）沉淀为项目级 `.agents/agy-pilot.json` 或极简项目 Skill。
   - **离线 Skill 卫生检查与退化（Retire）对照表**：内置 `scripts/eval_skills.py` 与 `evals/skill_eval_cases.json`，纯离线校验规则预算、负向边界、引用完整性与用例覆盖，并支持导出新模型迭代对照表（`--export-retire-matrix`）。

---

## 安全边界与已知局限（请务必阅读）

- **真正的安全边界是 Antigravity 宿主沙箱与审批机制**。AGY Pilot 的护栏是叠加在其上的额外一层，用于提前拦截常见误操作与泄露途径，不应替代或关闭宿主沙箱。
- **终端命令检测是启发式的**：基于分词与正则匹配，可以覆盖常见写法，但无法穷举字符串拼接、编码、间接脚本等变形（例如在脚本文件中拼接 `.env` 路径后执行）。防护对象是模型的误操作，而非蓄意对抗的攻击者。
- **“零外联”指插件自身**：插件代码与面板不发起任何网络请求（可由 `--privacy-audit` 验证）；模型在你项目中执行的命令是否联网，由外传守卫提示确认，最终仍以宿主沙箱为准。
- **Remote Agents 兼容性边界**：AGY Pilot 作为本地 `stdio` MCP App 与本地生命周期 Hooks 插件，运行于本地 **Antigravity App / CLI / IDE**；根据官方规范，本地 `stdio` 插件不会自动带入云端 **Remote Agents** 会话。若需在云端使用团队规范与密钥，请将精简规则与 `.agents/skills/` 纳入仓库，并使用官方云端 **Network Secrets**（代理按 Host 白名单注入）。
- **Skill 评估只做静态检查**：`eval_skills.py` 校验格式、负向边界、行数预算与用例覆盖，**不会调用任何模型**。某个 Skill 能否淘汰，需要你用 `--export-retire-matrix` 导出对照表，在新模型上人工关闭该 Skill 跑一遍后自行判断。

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

获取 `dist/agy-pilot-v<版本号>.zip`（版本号以 `plugin.json` 为唯一来源）与 `dist/SHA256SUMS.txt` 后，解压到 `~/.gemini/config/plugins/agy-pilot/`（宿主亦兼容 `~/.agents/skills` 自动发现全局 Skill，同名时优先 `~/.gemini`），或直接使用 `agy` CLI 校验并安装（`agy plugin validate` 已支持本地目录、`.zip` 及 GitHub 仓库 URL）：

```bash
agy plugin validate --strict ./dist/agy-pilot-v1.3.0.zip
agy plugin install ./dist/agy-pilot-v1.3.0.zip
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
python3 scripts/pilot_cli.py --export-handoff
python3 scripts/pilot_cli.py --weekly-audit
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
python3 scripts/eval_skills.py
agy plugin validate --strict .
```

修改 `ui-src/` 或 `plugin.json` 版本号后，需运行 `npm --prefix ui-src run build` 重新生成面板；测试与打包脚本会比对 `panel.html` 内嵌的源码哈希，不一致时报错。
