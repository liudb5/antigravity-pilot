# 配置与本地数据

[中文首页](../README.md) · [English overview](../README.en.md) · [验收指南](validation.md)

## 作用范围

Hook 从内置默认值开始，加载全局配置，再按宿主给出的工作区顺序合并各仓库的 `.agents/agy-pilot.json`。多根工作区中的同名协作项以后读取的有效值为准。面板修改全局配置。会话验收列表保存最近一次收到相关 Hook 时所用的检查，变更配置后可在下一轮对话中核对。对话中的单轮指令优先于自动路由。

`--data-dir`、已展开的 `PLUGIN_DATA`、`~/.gemini/antigravity/plugin_data/agy-pilot` 依次决定存储位置。请在插件目录运行 CLI。Windows 可以将 `python3` 换成 `python`。

```bash
python3 scripts/pilot_cli.py --status
python3 scripts/pilot_cli.py --export-team-config
python3 scripts/pilot_cli.py --set routingBadgeMode=non_trivial
python3 scripts/pilot_cli.py --set 'requiredChecks=npm run typecheck,npm test,npm run lint'
python3 scripts/pilot_cli.py --set deliveryTestGate=true
```

`--export-team-config` 只输出模板。请将实际需要的字段复制到项目中。`--set` 更新全局配置，列表按逗号分隔。含逗号的命令请在面板逐行填写或在 JSON 中使用数组。不要把凭据写进命令、配置或提示。

## 验收和恢复

| 字段 | 初始值 | 用法 |
| --- | --- | --- |
| `deliveryTestGate` | `false` | 有源码改动且最终验证不完整时，在 Stop 提醒补跑 |
| `requiredChecks` | `[]` | 最多 32 条独立命令，每条上限 300 字符，不支持管道、换行及多命令操作符 |
| `deliveryTestCmd` | 空字符串 | 兼容原有配置。仅当必需列表为空时生效，支持简单 `&&` 串联（含 `cd`/`export` 等上下文段时按整链核验） |
| `maxRetries` | `3` | 每轮测试失败或漏测的自动重试上限，范围 0–50 |
| `metricsEnabled` | `true` | 是否采集本地脱敏运行指标（摘要耗时中位数/P95、补证成功率、重复调用与人工确认等）；关闭后不改变任何门禁或停止判定 |
| `maxSubagentsPerTurn` / `maxTurnDurationSec` / `maxTurnTokens` | `0` / `0` / `0` | 可选的每轮子任务、时长（秒）与可获 Token 预算上限；默认 `0` 仅观察不截断，设为正数后触顶即停止自动拉回并记录缺口，绝不伪造通过或绕过熔断解锁 |
| `circuitBreakerThreshold` | `3` | 连续失败或同类失败的熔断阈值，范围 1–20 |
| `circuitBreakerMode` | `force_ask` | 下次写入请求确认，另可选 `deny` 锁定或 `off` 关闭 |
| `prePlanReview` / `postPlanBlindReview` | `false` / `false` | 可选的写前复核与完工独立复核。完工盲审必须绑定当前计划 ID、源码版本、目标摘要与结构化结论；普通调查、旧版本审查或无结论调用不满足盲审。用户禁止委派优先于盲审，任务明确要求复核时不因省额自动免除，同一已授权范围在省额模式下不重复请求确认 |

- 检查按去除首尾空白后的完整命令与执行目录共同区分。同一检查以当前编辑序号上同目录匹配的结果为准；子目录执行（如 `cd beta && npm test` 或切换 `cwd`）的通过不会覆盖根目录失败，也不替代根目录的 `requiredChecks`。多目录项目如需将子目录设为必需检查，请配置单条独立命令（如 `npm --prefix beta test` 或 `pytest packages/beta`）。额外参数、限定文件或调整内部空白可能产生不同记录。命令参数在报告中用短摘要标识。
- 工作区的 `deliveryTestCmd` 仅按完整命令识别。仅由项目声明的检查在锁内仍需符合内置规则或用户的全局授权。全局自定义命令可以追加参数。请使用具体的测试入口，避免把解释器本身设为全局授权命令。
- 主会话处于只读锁时，可查询 Git 分支（含 `--format`、`--sort`、`--points-at` 等查询参数）、检索字面量或运行允许的验证命令。创建分支、Ruff/ESLint 的自动修复、Jest/Vitest 快照更新（`-u`/`--updateSnapshot`/`--update`）以及未带 `--noEmit` 的 `tsc` 编译等写入操作会被锁拦截（快照更新与 `tsc` 放行后仍可计为测试）。未知命令受当前锁策略限制。内置规则无法推断项目脚本的全部副作用。
- 宿主明确拒绝、跳过或取消的调用不会记为通过。对于有调用 ID 的硬拒绝，插件还会在最近 128 个调用的去重窗口内忽略迟到的完成事件。
- 成功的简单 `&&` 组合可给各个已识别的检查记通过；若 `deliveryTestCmd` 包含 `export`、`cd`、`pushd`、`popd` 等环境或目录上下文切换段，则会保留为单条整链检查，需在目标根目录原样跑通整链（自定义多步脚本也推荐直接封装为单条脚本入口）。组合失败时保留一项组合结果，请重跑原组合。管道等可能掩盖退出码的写法无法提供可靠通过证据。建议每项分别执行。
- 有明确退出码或唯一关联的完整日志退出码时按该证据记录，错误优先标记失败；完全缺字段、仅返回 `SUCCESS`、显式 `null` 或日志无法唯一匹配时保守保留 `unknown`，绝不误判通过。旧版缺乏退出码的历史通过记录及仅含旧布尔 `postPlanReviewDone` 的历史盲审记录仅供展示，再用于交付时须补证或人工核对。
- 验收报告、交接卡与控制面板统一按 **开发 / 交付 / 发布** 三层范围展示状态、配置来源（兼容 `requiredChecks` 优先、`deliveryTestCmd` 回退）、检查版本、证据时间与缺口：本地单测通过仅代表开发范围，绝不推断为完整交付或发布通过；未获授权、未执行与失败在交付层分列；发布层仅采信回执与独立 `releaseTarget` 均明确绑定当前整型 `revision`、且标识完全相符的完整提交哈希（40/64 位 hex）或完整 SHA-256 产物摘要（目标同时声明提交与产物摘要时必须两者同时匹配，不接受部分回执），禁止回执自证，缺当前目标或版本时保守待核对且保留失败与过期状态；`LICENSE`、安装脚本、打包脚本或 CI 配置等发布输入变动仅使发布层证据待核对，不强迫普通文档改动重跑全部 CI。
- 失败项和未确认结果需要同范围复验。源码编辑后，已有项目显示为过期。旧失败会继续阻止完整通过。每个会话最多保留 96 种检查，容量用尽时优先淘汰非必需的通过记录，无法安全淘汰时提示复核。
- 关闭交付门禁时，已发生的失败仍可触发自动重试。设 `maxRetries=0` 可关闭这两类重试。断言复核和熔断有独立提示。取消、限流、无进展、只读查看报告和宿主任务运行中会限制 Stop 的再次介入。

## 调度和提示

| 字段 | 初始值 | 选项或行为 |
| --- | --- | --- |
| `routingMode` | `auto` | 自动路由、`plan_first` 计划优先、`guard_only` 仅护栏 |
| `routingBadgeMode` | `non_trivial` | 默认仅 L1–L4，`all` 全部，`off` 关闭 |
| `hookNoticeMode` | `all` | `events_only` 仅事件，`off` 关闭 Hook 状态提示 |
| `sessionMode` | `assist` | 全局选项，`remind` 仅提醒，`assist` 智能辅助，`auto` 单次授权后自动续接。工作区配置不能覆写 |
| `planApprovalGuard` | `true` | 计划未批准时限制写入及退出计划模式 |
| `accountTier` | `free` | 也可选 `pro_ultra`，用于本地建议 |
| `quotaSaverMode` | `false` | 优先留在主会话，委派前提示确认 |
| `preferBuiltinSubagents` | `true` | 有适合的内置角色时优先选用 |
| `nextPromptPredictions` | `false` | 可选回复末尾建议 |

路由按风险、依赖和用户指令建议 L0 直出、L1 澄清、L2 规划、L3 协作或 L4 诊断。锁由用户指令、会话状态和配置共同决定。自动模式下，单纯被归为 L2 的任务仍可能没有计划锁。

| 输入示例 | 主会话行为 |
| --- | --- |
| 先制定详细计划，等我审核后再开始 | 启用计划锁，等待批准 |
| 确认、OK、LGTM、OK，可以执行 | 整条消息仅由短确认组成时批准待审计划 |
| 按照计划来、跳过审批 | 允许按计划继续，保留熔断 |
| 同意，按计划执行。顺便问下要不要打 tag？ | 批准所在子句非问句，正常批准计划 |
| 继续 | 保留已有计划锁和熔断锁 |
| 本轮只读、只看别改 | 限制本轮写入 |
| 不要修改原有接口，帮我新增一个 v2 接口 | 仅排除特定目标，不锁成只读 |
| OK，先别执行 | 暂缓执行，保留待审计划 |
| 解除熔断 | 仅解除熔断，保留本轮只读及待审计划 |
| 批准计划并解除熔断 | 明确授权两项操作，仍需遵守其他保护规则 |
| 这次不要使用子 Agent | 本轮仅限主会话 |

计划锁下的源码修改会被拒绝，可能写入的终端命令交由宿主确认。熔断弹窗只处理熔断授权。模型是否遵循提示取决于宿主及可用工具。

## 会话建议

在对话侧栏的「总览」看建议。继续调试、验证、有审批或失败待处理时，优先留在原会话。明确切换需求或阶段时会提示新开或带摘要续接。已观察到 12 轮用户输入后，每隔 12 轮最多提示一次长会话建议。可识别的 `/compact` 会重置轮数。轮数是经验值，累计 Token 不能换算成上下文占比。Hook 遵守 `hookNoticeMode` 和 `guard_only`，只提示，不拦截、重发或代为压缩。

- 发送前可点「判断下一步」，在面板输入草稿并预览。草稿通过宿主传给本地 MCP 做规则分析，Pilot 不把草稿写入会话状态。Advisor 只展示随包目录中的建议，不改变模型。宿主可能保留调用记录，请勿填写密钥。
- 交接摘要只列本地已知的项目名、版本、部分文件、检查统计及可识别的只读或委派限制。请补充目标、关键决策和遗留事项，在新会话重新核对分支和授权。勾选「独立任务」只发送草稿。普通交接卡仍可从「会话」导出。
- 智能辅助需核对预览再点击发送。自动续接仅在当前回合仍运行时提供单条独立任务的预约。点击授权后，面板每 4 秒查询一次本地状态，最多等 15 分钟。取消等待、编辑草稿、切换会话或模式、离开总览、页面隐藏或销毁会中止等待。宿主未正常结束、仍有待办或无法核实回合时不发送。
- [Antigravity 侧栏接口](https://antigravity.google/docs/mcp-apps/)在同一项目创建后台会话并发送首条消息。当前仅对标识为 Antigravity 2.43.1 且提供消息能力和当前会话 ID 的宿主启用。其他版本请复制后手动新建。每个来源回合只登记一次，失败或缺少新会话 ID 都不重试，请到项目侧栏核对。发送时使用宿主和模型服务，可能消耗额度。

## 隐私和数据生命周期

`privacyGuardMode` 默认 `deny`。`outboundNetworkGuard`、`dangerousCommandGuard` 默认 `force_ask`。三项均可设置为 `deny`、`force_ask` 或 `off`。`sensitivePathPatterns` 内置常见凭据路径，`sensitivePathAllowlist` 默认为空。模板文件如 `.env.example` 可正常使用。请保持宿主审批开启。

项目配置无法修改上述三项护栏模式、全局敏感路径模式或审计保留时间，也无法放宽已开启的计划审批、交付门禁与更严格的熔断模式。项目白名单只接受受限的仓库内具体相对路径。对不熟悉的仓库，请在运行前审查其检查配置及脚本内容。

路径展示与交付验收分别处理。普通源码如 `tokenizer.dart` 可以展示。凭据备份和环境文件如 `server.pem.bak`、`.npmrc.backup`、`prod.env.local` 会隐藏路径，编辑事实继续计入源码版本。读取旧记录时也会应用当前的路径过滤规则，单纯查看不会改写历史文件。

默认导出（无指定 ID）按文件修改时间查找最近的有效记录，跳过缺失或损坏的记录；显式目标优先于宿主活动会话。控制面板与状态统计保留损坏会话的可见性与锁状态（并将其中已通过的检查降级为结果不明），方便及时查看和解锁。报告 JSON 的 `found` 表示是否找到记录，`recovered` 表示是否有过损坏恢复，`passed` 仍单独表明验收结论。

| 本地文件 | 保留策略 |
| --- | --- |
| `config.json` | 保存原始全局配置，直至用户修改或移除 |
| `sessions/*.json` | 记录会话 ID、普通源码路径、命令摘要、执行结果及锁状态等。超过 7 天未更新的记录在会话清理时移除 |
| `audit.jsonl` | 最多 100 条，`auditRetentionDays` 默认 7，范围 1–90。读时过滤，写入时清除过期行 |
| 宿主的 `transcript.jsonl` | 仅由宿主管理。Pilot 在事件处理时按需读取片段，周度体检按指定范围读取日志 |

```bash
python3 scripts/pilot_cli.py --verification
python3 scripts/pilot_cli.py --verification SESSION_ID --json
python3 scripts/pilot_cli.py --export-handoff SESSION_ID
python3 scripts/pilot_cli.py --weekly-audit --days 7 --top 5
python3 scripts/pilot_cli.py --privacy-audit
```

省略会话 ID 时，报告使用最近更新的会话。JSON 中 `passed` 的 `true` 表示已记录检查满足条件，`false` 表示有当前失败，`null` 表示尚不能判断。命令成功输出报告时返回 0。对历史断言提示和恢复过的损坏状态，请另外复核。

**删除与解锁**。`--clear-session SESSION_ID` 立即移除指定会话的 Pilot 记录及关联审计行。面板等价操作有确认框。`--reset-audit` 清空 Pilot 审计，`--unlock` 解除所有会话的计划锁和熔断锁。仅需处理单个会话时建议使用面板。上述操作保留宿主原始对话。
