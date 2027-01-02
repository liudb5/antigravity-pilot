# 更新记录

## 1.5.3（2027-01-02）

### 热路径性能与长会话降延

- **构建身份 Racy-Git 安全缓存与敏感路径预展开**（`core/execution_receipt.py`、`hooks/guards.py`）：`compute_build_identity()` 改用单次 `os.lstat` 并引入线程安全、有界（16 项）的 2 秒 Racy-Git 保护窗 stat 缓存（`OSError` 与非常规 `plugin.json` 自动清槽防脏读），避免单次 Hook 重复读盘 52 文件 / 2.23 MB；`_expand_norm()` 对 `file://` 与 `%XX` 增设快路径短路，`_match_pattern()` 按家目录环境变量组合键（区分 `None` 与 `""`）缓存模式展开，同时捕获 Windows 缺失家目录环境变量时 `Path.expanduser()` 抛出的 `RuntimeError` 并保留 `~/` 尾段兜底敏感拦截。
- **多锚点单探针与 `tail_cache` 冲突索引**（`hooks/transcript_tail.py`、`hooks/results.py`）：抽离 `_probe_official_transcript_stat()` 与纯内存 `_evaluate_integrity_from_stat()`，使多锚点核验与 `_reconcile_settled_conflicts()` 复用单次路径探针；`lookup_settled_call_conflicts()` 在当次局部 `tail_cache` 内单趟构建只读冲突索引，彻底消除长会话下的百万次 `realpath()` 与 O(N³) JSONL 重复解析。

### 跨平台 CI 并行加速与路由加固

- **纯标准库多核并行单测调度器与 Layer2 五档并发**（`scripts/run_tests_parallel.py`、`scripts/eval_behavior.py`、`.github/workflows/ci.yml`、`docs/validation.md`）：新增零外联、跨平台、兼容 Python 3.8+ 的多核并行单测调度器（支持导入失败 fail-closed、重型模块拆类与超大/留出类按方法分桶 LPT 调度、以及 `Ran N tests` 总数守恒核验），并实现离线 Layer2 五档 arm 并发与 `AGY_PILOT_LAYER2_WORKERS=1` 防嵌套过载控制；跨平台 CI 矩阵全线提速近 5 倍（Windows `32m31s` → `6m35s`、macOS `19m45s` → `4m02s`、Ubuntu 3.11 `11m43s` → `2m23s`、Python 3.8 `15m16s` → `5m03s`）。
- **子 Agent 路由引号换行解包与仓库维护 Skill**（`hooks/routing.py`、`.agents/skills/stop-worktree-triage/SKILL.md`）：加固 `subagent_model_override()` 对首尾双引号含真实换行、Windows 路径反斜杠或多段独立引用 Prompt 的解包逻辑，防止误跳过降档；新增仓库专属排查与热路径红线 Skill。

## 1.5.2（2027-01-02）

### 安全护栏与输出防泄密

- **`PostToolUse` 命令输出高置信凭据脱敏**（`core/redaction.py`、`hooks/engine.py`、`hooks/config.py`、`ui-src/`）：新增默认开启、工作区不可关闭的 `outputRedactionGuard`（可在控制面板切换），对 `run_command` 返回结果中的六类高置信凭据及截断私钥块（含多行、加密头与单行长 PEM 首行）自动脱敏并写无明文审计日志，对普通日志、URL 与文档占位示例零误伤；子 Agent 同样生效。
- **`define_subagent` 委派与写权限锁守卫**（`hooks.json`、`hooks/engine.py`、`hooks/guards.py`）：将 `define_subagent` 纳入 `PreToolUse` 监听；在 `noAgents` 下直接 `deny`，省额保缓存模式下弹确认且不虚增派发计数；定义可写子 Agent 时严格校验只读模式（`deny`）与 Plan 锁（`ask`），只读子 Agent 不误拦。

### 性能提速与代码模块化拆分

- **Hook 按需懒加载与意图正则单源收敛**（`core/intent_router.py`、`hooks/engine.py`、`hooks/routing.py`、`rules/AGENTS.md`、`skills/mode-advisor/SKILL.md`）：收敛路由正则与规范文档单源维护、优化热路径按需懒加载启动开销，并清理遗留 Swift 占位测试文件。
- **控制面板前端模块化拆分**（`ui-src/app.js`、`ui-src/constants.js`、`ui-src/session_guide.js`、`ui-src/views.js`、`ui-src/build.mjs`、`hooks/privacy_scanner.py`）：将控制面板逻辑按常量、会话导航与视图渲染拆分至独立模块，并同步更新源码哈希清单校验，保持单文件离线零外联面板产物。
- **`hooks/state.py` 拆分与按需懒加载**（`hooks/state.py`、`hooks/state_sanitize.py`、`hooks/state_reports.py`）：将状态净化与历史版本迁移拆分至 `hooks/state_sanitize.py`，将验收报告、回执摘要与交接卡渲染拆分至 `hooks/state_reports.py`，`hooks/state.py` 瘦身至 849 行并完整保留既有公开 API 契约。

## 1.5.1（2026-12-31）

### 验收护栏与跨平台工作树稳定性

- **全量单测严格超集消解历史非必需失败**（`core/verification.py`、`hooks/state.py`）：在更高源码修订跑通同工具链全量测试后，自动消解更早修订的非必需局部 `priorFailure` 并清零 `compactCarryoverDirty`；同时严格守住必需检查、跨工具类型、参数降级（如 `-race`）、同修订防 flaky、`pytest -o` 覆盖采集与 Go `-tags` 非单调超集等安全红线。
- **精确识别 `/compact` 与宿主取消文案**（`hooks/transcript_tail.py`、`hooks/engine.py`、`core/failure_tracker.py`）：排除普通工具输出、后台单测日志与讨论问句中的 `/compact` 字面文本误判，对宿主真实 `CHECKPOINT` 按步号去重防止跨轮反复置脏；补充识别 Antigravity 取消后台任务的美式文案（`Tool execution was canceled` / `Task id ... was canceled`），不再误记为失败。
- **统一 Git 生效内容摘要与跨平台行尾对齐**（`core/worktree.py`）：改为按受关注文件的最终生效工作区内容（索引 + 工作区差异 + 声明输入）建模，使已测通代码执行 `git add` / `git commit` / `git commit --amend` 后保持摘要稳定不再误标 `stale`；对含 CR 或启用 `.gitattributes` / `.git/info/attributes` 的普通文件批量调用纯只读 `git hash-object` 对齐 `core.autocrlf=true`（Windows 默认）与行尾规范化结果，并附并发改盘 `lstat` 复核（纯 LF 无 `.gitattributes` 仓库零额外子进程开销）。

### 交互体验、路由与 CI

- **Stop 拉回防重复下一条建议**（`hooks/engine.py`）：开启 `nextPromptPredictions` 时，在 `PreInvocation` 与 Stop Hook 拉回提示中明确约束同一回合内不重复总结或再次附带已有建议，同时保持脱敏审计日志洁净。
- **`/run-workflow` 批处理修饰词匹配修复**（`core/intent_router.py`）：支持在 `每个/所有/全部/各个`（及英文 `every/each/all`）与 `文件/模块/文档/脚本` 之间带语言或类型修饰词（如「把 docs 目录下所有 markdown 文件逐个检查死链」），同时保持单文件修改不被误判。
- **CI 升级至 Node 24**（`.github/workflows/ci.yml`）：将 `actions/checkout`、`actions/setup-python`、`actions/setup-node` 升级至 `v7`，覆盖 Linux / macOS / Windows 及 Python 3.8–3.11 全矩阵。

## 1.5.0（2026-12-31）

### 统一命令与模型导航大脑

- **统一官方模型目录与方案 A1**（`core/model_catalog.py`）：单一维护 Antigravity 官方模型能力表与方案 A1 缓存友好选型（Free 默认全 4 档 `Gemini Helium`，`pro_ultra` 仅极高档升 `Gemini Neon`，严格拒绝 `Carbon`/`Argon` 极高），桌面路由与子 Agent 选档统一复用，彻底消除多处重复映射。
- **全量 13 个官方斜杠命令意图大脑**（`core/intent_router.py`）：覆盖直发、`/plan`、`/grill-me`、`/plan /grill-me`、`/swarm`、`/teamwork`、`/run-workflow`、`/boost`、`/browser`、`/goal`、`/btw`、`/fork`、`/compact` 与 `/learn`；紧密耦合跨层任务在 `pro_ultra` 下优先推荐 `Orchestrator` + `/plan` 避免并行写冲突，仅独立可并行模块推荐 `/swarm`。
- **首页常驻「发前任务导航」与统一会话预览**：控制面板新增 `pilot_advise_task`（无需已有活跃会话即可随时使用，带脱敏敏感词拦截），输入任务草稿一键展示推荐命令、方案 A1 模型/思考力度与一键复制带命令前缀；「判断下一步 → 预览」同步切换至同一意图大脑，消除双脑推荐不一致。
- **单一 4 档 `modelRoutingMode` 配置**：新增个人全局配置字段 `modelRoutingMode`（`off` / `subagent_only` / `pilot_deep` / `desktop_auto`，工作区不可覆写，100% 双向兼容原有 5 个布尔开关及 `desktop_draft`），调度页精简为单一 4 档分段选择器并附只读脱敏 macOS 桌面选型就绪状态条。

### 官方 Hook 协议对齐与交互体验

- **对齐 Antigravity 最新 Hook 契约**：`PostToolUse` 支持行首锚定直读 `result` 退出码（防 stdout 正文伪造），子会话判定优先采信官方标准字段 `rootConversationId`；默认关闭每轮持久注入旧版路由系统提示，减少长会话上下文膨胀；清理 8 个已退役旧工具别名与 0 引用代码。
- **Fail-Closed 数字回复安全解锁 Plan 锁**：处于待审批计划锁且开启下一条消息预测时，回复单个数字（如 `1` / `选1`）仅当可信日志中上一条助手回复末尾编号列表的对应条目明确包含批准计划语义时才解锁；方案二选一、“批准前先调整”、只读选项或不可信日志一律拒绝，且与熔断锁严格隔离。
- **排坑 `/learn` 沉淀闭环与 `/boost` 放行**：本轮经历测试失败/熔断恢复并最终验绿后自动标记 `learnSuggested`，在侧栏首页弹出 `/learn` 提醒条并引导末尾预测优先推荐 `/learn`（执行 `/learn` 或面板忽略后自动清零）；解除 `pro_ultra` 账号对 `/boost` 的压制，遇死锁、竞态或连续受阻时主动建议 `/boost`。

### 架构瘦身与每轮上下文减负

- **剥离历史原型与外部独立包**：移除旧 `advisor/`（含 macOS Swift 原型、`CodexProbe`、232 KB 权重与 5 套留出集）及 `standalone/` 独立外部 Skill 发布包（共 43 个冗余文件 / 7,415 行），同时完整保留 macOS 桌面自动选型主力（`hooks/desktop_*.py` + `sidecars/`）与 Antigravity 原生验收护栏。
- **每轮上下文大幅精简（`skills 6 · agents 1`）**：移除 7 个与官方内置 `research`/`self`/`/swarm` 重合的自定义子 Agent，仅保留按需升档刚需 `agents/pilot-deep.md`；移除退役 `AUTO_EXECUTORS` 并将旧 `pilot-auto/<depth>` 派发收紧为 fail-closed 拒绝；将 `outer-loop-learn` 的确定性沉淀优先级合并至 `skills/release-check/SKILL.md` 第 6 节，同步精简 `skills/mode-advisor/SKILL.md` 与 `skills/pilot-multi-agent-dispatch/SKILL.md`。

### 从 1.4.x 升级

- 原有 5 个自动选型布尔配置字段自动平滑映射到 `modelRoutingMode`，旧会话状态缺省字段无损兼容，无需手动迁移；macOS 用户若已安装旧版副本，请运行 `bash scripts/install.sh` 后在 Plugins Manager 重载 `agy-pilot` 插件以重启侧栏 MCP 服务。

## 1.4.1（2026-12-17）

### 安全

- 锁内只读判定排除 `git diff/log/show --output`（含缩写）、`--ext-diff`、`rg --pre` 与 `date -s`，防止借只读命令写文件或执行任意程序；同时安全放行常规 `cd` 目录切换前置子命令（仅允许 `-L`/`-P`/`--` 与单个路径，排除写重定向与命令替换），避免多模块项目在只读/熔断锁内执行 `cd subpkg && npm test` 被误拦或误触发熔断解锁。
- 工作区的 `deliveryTestCmd` 和 `requiredChecks` 可指定验收项，锁内执行权限由内置规则和用户全局设置单独判断。拒绝、取消及跳过的调用不会产生通过记录。
- 区分 Git 分支查询（含 `--format`/`--sort`/`--points-at` 独立值参数）和修改、搜索选项和字面量；拦截 Ruff/ESLint 自动修复、Jest/Vitest 快照更新（`-u`/`--updateSnapshot`/`--update`）及未带 `--noEmit` 的 `tsc` 锁内运行。多项限制同时命中时优先执行硬拒绝。
- 计划审批与熔断解锁独立生效。“确认”“OK”“LGTM”以及纯短确认组合（如“OK，可以执行”）仅批准待审计划。解除熔断需要明确授权。
- 补充“先制定详细计划”“本轮只读”等中英文表达，按子句识别否定、暂缓、问句和引用示例，避免“不要修改原有接口，新增 v2”被误锁只读或批准后附带提问导致授权失效；进一步支持英文祈使/等待确认计划与独立子句只读表达（如 `make a plan in steps`、`wait for my ok before you edit`、`no changes yet`），并剥离正文夹带的 Markdown 引用行（`> ...`）以防粘贴外部报告误触发指令锁。
- 默认敏感路径规则补齐 `*.env`、`*.env.*`、`.envrc`、`~/.gnupg/`、`id_*` 私钥、`*.pfx`、`.netrc`、`.npmrc`、`.pypirc` 与 `.git-credentials`，并在 `PreToolUse` 路径与终端读取检测中剥离 `.bak`/`.backup`/`.old`/`~` 等凭据备份后缀（保留 `.env.example` 模板与常规代码文件豁免）；`public_config` 展示脱敏保留 `--maxfail=1`、`-count=1`、`CI=true` 等非敏感命令行选项与开关，同时加固 `redact()` 对带前后缀或空格分隔的敏感 CLI 开关（如 `--secret-key=`、`--password-val=`、`--token-value=`、`--api-key-v2=`、`--client-secret-key <val>`、`--auth=`、`--dsn=`）的脱敏拦截。
- 精确将 `.git/info/exclude` 与 `.git/info/attributes`（含 worktree/submodule 对应路径）归为与 `.gitignore` 等价的非源码路径以避免误触发源码交付门禁；同时将 `.git/config`、`.git/config.worktree`、`.git/hooks/*` 及裸 `.git` 指针文件纳入自保护写入确认守卫（Plan 锁未获批时继续优先硬拒绝）。

### 验收与恢复

- 源码编辑状态独立于路径展示。记录 `tokenizer.dart` 等普通源码，隐藏凭据备份与多段环境文件名，并保留审计文本中 `token.strip()` 等普通代码词与无引号命令的标准标签。路径隐藏后仍会检查是否需要补测或复核。
- 默认导出跳过损坏记录，按需补足最近有效会话；面板与状态统计仍保留损坏会话可见性（降级其通过项）以便查看和解锁。指定会话损坏或缺失时提示原因，保留目标 ID。
- 支持真实宿主 `PostToolUse` 延迟验收对账。宿主省略 `exitCode` 且 `transcript.jsonl` 晚于回调落盘、或命令转为后台任务时，按脱敏步号与命令指纹在后续事件、`Stop` 门禁及面板/CLI 只读视图中自动回填真实退出码（不跨源码版本认证，掩盖退出码命令与损坏会话保持保守拦截）。
- 修复延迟对账的乱序与证据归属问题：
  - 仅允许经精确 `tool_call_id`、精确结果步号或显式规划步号加唯一命令偏移确认归属的日志结果认证通过；宿主省略 `stepIdx` 且日志无匹配调用 ID 时绝不凭指纹猜认通过，保守保持 `unknown`。即时结算与延迟回填均登记已消耗的结果行步号（`claimedSteps`），防止旧结果被后续重跑或新版本复用；`SYSTEM_MESSAGE` 仅用于按任务 ID 匹配后台完成通知，绝不作为普通命令结果行候选。
  - 直接 Hook 回调与日志读取共用未执行状态集合（`CANCELLED`/`CANCELED`/`REJECTED`/`DENIED`/`SKIPPED`/`BLOCKED`/`ABORTED`），且优先于退出码判定，避免被跳过或拒绝的调用携带 `exitCode=0` 时误判通过。
  - 检查结果按执行先后编号，即时回调与延迟回填共用结果写回逻辑：有效历史版本按 `(revision, seq)` 全序竞争并保留真实版本号，旧版本通过无既有条目时不补建检查项但登记通过水位以抵消更早的倒序失败，中间版本的迟到失败不再被更早通过掩盖；组合键与成员键均纳入执行目录上下文（锚点按来源分级 `scopeAnchorSource`：由 `workspacePaths` 确立的 `"ws"` 锚点永久锁定，仅由首次 `cwd` 建立的 `"cwd"` 临时锚点在尚无检查证据前收到明确工作区根路径时自动升格（`pwd`、`git status` 等普通命令的调用与结算记录不计为检查证据，仅已锁定检查目标的在途调用或带检查键的结算会阻止升格；旧版本会话缺少来源时，尚无检查证据前若旧指纹匹配任一当前根则保持原根并锁定为 `"ws"`，若旧指纹仅为子目录则统一升格为工作区根）；精确追踪 `cd`/`pushd`/`popd` 目录栈，其中 `pushd -n` 原样保存相对路径并在 `popd` 时按届时工作目录求值，与真实 bash 语义一致；启动登记锁定调用目录与成员身份 `calls[*].mpairs`，不受完成回调省略 `Cwd`、切换 `cwd` 或重排 `workspacePaths` 影响），根目录与子目录同名测试互不覆盖，子目录通过不替代根目录必需检查；组合检查按完整范围记录最近通过序号（`chainPasses` 同时保护待对账队列与启动登记在途组合）。
  - 无调用 ID 时结合步号、工具名与命令指纹生成去重事件键，避免同一规划步的不同命令互相去重；在 `PreToolUse` 预登记无 ID 带步号调用并保存脱敏检查目标（`calls[*].ckey/mkeys/mpairs/label`），仅可识别检查或已登记的在途调用保持开放身份，普通命令不再占用调用表，极端溢出淘汰（`callsOverflows > 0`）后对失踪身份回调强制步号核验，无法证明属当前版本一律保守返回 `-1` 绝不认证新源码；并单独记录源码修改调用自身携带的 `stepIdx`（`revisionEditSteps`），与编辑共享同一规划步且无法证明先后的无 ID 未登记调用保守归到旧版本。
  - `PostToolUse` 省略 `callId` 时前置从精确结果行、唯一规划步（含按未执行结果行唯一消歧）或唯一在途调用还原原始调用身份并校验 `cmdHash` 兼容性；`PreToolUse` 省略 `callId` 时优先按命令指纹、执行目录与规划顺序从已落盘 `PLANNER_RESPONSE` 绑定未登记规划调用，规划行未落盘时为同规划步多次匿名启动分配独立槽位保留各自真实启动 `seq`——规划行在多次匿名启动之间可见时按原始偏移与原 `seq` 升序原地回绑既有匿名槽位；规划行晚于多次匿名启动落盘时严格按 `PLANNER_RESPONSE.tool_calls` 原始下标映射精确结果步偏移（避免穿插不同命令导致过滤后重编号错位或匿名槽残留），并结合已确认兄弟目录与目录守恒判定兼容规划省略 `Cwd` 的同目录批次（目录无歧义时仅回绑真实存在的 `K` 条匿名槽位、绝不为未启动项建僵尸；多目录共享规划步且规划全省略 `Cwd` 时不盲猜未到兄弟目录，而是按当前目标在兼容规划项中的前后位置双端认领同目录匿名槽，严守启动顺序且绝不分配晚于后续独立重跑的新 `seq` 或留下匿名残留），并对旧版升级仅留单条匿名记录时的缺失兄弟按需从同规划步锚点派生双级全序 `(rev, seq, sub)`；带 `callId` 回调即使省略 `stepIdx`、直给 `exitCode` 甚至单条回调省略/置空 `transcriptPath`，仍按精确 ID 从日志恢复规划步、结果步与规划目录，且只要持久化会话存在更早源码版本的匿名启动（含未认领槽位、`fromAnon=True` 晋升摘要，以及在有步号历史会话中升级自旧版而缺失 `fromAnon` 来源标记的更早版本结算摘要，新版结算摘要以三态 `True`/`False`/缺失精确区分）即绝不直接认证新版本或覆写当前版本已有失败（暂缓为 `unknown` 入队待后续有日志路径时对账归属，无步号 `RUNNING` 标记 `unverifiedRev` 并在补齐步号或对账向下修正 `revision` 时通过统一原语 `rebind_pending_revision` 与修复后的版本感知 `newer_pending_covers` 从证据账本恢复原版本有效检查状态）；接受迟到成功前核验日志中已落盘的精确取消、无 `tool_call_id` 但无冲突归属规划槽位的取消行及同规划步全取消终态（精确 `tool_call_id` 命中的非取消结果行优先于异位匿名取消行，仅在同一步号冲突时判取消，兼顾位置互换与同批全取消防复活，`lookup_evidence` 仍保持常规路径惰性早停）；跨中间版本升级时按 `cancelledCallsMigrated` 幂等补迁全部遗留 `cancelledCalls` 至受检查池保护的 `legacy` 条目，检查取消池溢出时双向关联规划步与结果步保守拦截；在途队列、结算摘要与各回合结算流水统一保留原始启动步号 `startStep` 与子序号 `sub`，连续多轮异文案 `USER_INPUT` 延迟确认时在 `priorTurns` 保留有序占位并按连续悬空边界链补齐端点与跨桶重分账（分批落盘叠加调用序号重启时同样按前序内容与步号水位优先局部补齐既有悬空边界，保留未落盘当前轮的 `userRowPending` 并同步按统一的 `init` 字段维持重启候选 `turnPendingMarks` 与 `turnStartSeq`），升级前错分至后续历史桶的已结算记录在更正失败时按精确启动步或启动序号自动迁回原桶并双桶重算熔断；`Stop` 补齐迟到 `USER_INPUT` 边界后立即合并变更标志并持久化落盘；`pendingPlainOutcomes` 跨回合保留并在延迟落盘后归入原历史回合桶独立判定熔断，并在 `SOFT_PRIOR_TURNS` 软上限下保护“任意可更正通过记录且总记录数不少于熔断阈值”的历史回合桶；会话状态持久化完整保留反削弱断言审计的 `loss` 级别。
  - 首次结果未确认（含缺少状态且日志尚未落盘）的检查调用保持开放，不提前关闭，确保后续明确 `FAILED` 或未执行终态回调能够认领并正常结算；无命令参数的明确失败终态按已登记目标或待对账项直接结算并清理队列（防止后到成功日志翻盘，无参数成功回调仍保守不认证）；引入只追加脱敏证据账本 `evidenceLog`（上限 128 条 FIFO），撤销、在途 `RUNNING` 取消或冲突改判失败时不再依赖快照级联修补，而是直接更新账本并按 `(rev, seq)` 全序重算组合键与所有成员键，彻底消除组合成员残留通过、取消残留幽灵 `unknown` 阻塞、连续三次撤销恢复过期成功及跨版本单项取消丢失 `priorFailure` 等乱序问题（账本淘汰的记录按检查键并入账本外水位 `evidenceFloor`，重算时与账本共同按 `(rev, seq)` 比较，满载后的组合失败与乱序回调下更新的失败均可恢复；缺少水位的旧会话加载时以既有检查行与组合通过水位播种，升级后取消重跑不再抹掉原失败；被撤销的水位降级为 `unknown`（仍作为顺序下界，更早调用的迟到成功不得覆盖），水位表溢出、状态降级或旧会话检查表/账本曾满载时标记 `evidenceTruncated`，此后撤销重算不恢复任何通过类候选并保持阻塞的 `unknown`；历史不完整时撤销整组通过会保留组合键阻塞并记录 `(rev, seq)` 顺序下界（拒绝更早迟到成功，直至更新的同目录整组重跑通过）；证据账本与账本外水位均记录脱敏调用键 `ekey`、结果步号 `step` 与匿名标记 `anon`（组合水位同时保留成员键），普通非检查命令不再写入结算摘要且容量对齐 192 条以保护所有活跃检查/组合与恢复候选；冲突撤销/改判与取消改用结构化终态记录 `cancelledEntries`（上限 256 条、每调用单槽、检查取消优先留存不被普通取消挤出，并区分明确 `callId`、执行目录指纹 `dirFp` 与匿名调用，升级旧会话时自动将旧 `cancelledCalls` 迁入受检查池保护的 `legacy` 条目防被后续普通取消挤出或屏蔽；极端检查取消溢出时以 `cancelledCheckOverflow`/`cancelledEvictedMaxStep` 与队列 `unverifiedLaunch` 双重阻断无 `PreToolUse` 启动证据的即时成功与延迟对账转成功）；省略 `callId` 的回调优先从精确结果行或唯一规划行偏移还原原 `tool_call_id` 关联规划步/结果步与执行目录，并对省略 `callId` 且省略 `args.Cwd` 的重复回调按 `cmdHash` 阻断跨目录冒充通过；匿名取消早于结果行落盘时唯一关联并关闭在途调用（同时在 `reconcile_pending` 提交端复核匿名取消，多兄弟并发绝不误伤）；反向补发 `callId` 时对无独立在途记录的重复成功回调回查同一步匿名结算记录；非只读普通命令在 `PreToolUse` 通过独立启动顺序表 `plainCallOrder`（上限 64 条，独立于 `calls` 与 `scopeAnchor`）提前确定执行序号 `seq` 防止批处理乱序误熔断，并在结算流水绑定 `ekey`、`cmdHash` 与 `dirFp`（同时保留独立轻量队列 `pendingPlainOutcomes`，上限 16 条静默 FIFO 淘汰）；旧会话升级取消优先从 `transcript.jsonl` 精准还原 `tool_call_id` 匹配原调用，并在多候选消歧中通过已知摘要映射、规划命令与前后双侧未排除失败行判定彻底排除无关命令或其他检查失败的干扰（信息物理不可区分时保守标为待复验绝不误绿）；明确 `FAILED` 回调携带非零 `exitCode` 时优先采用统一的 `exit status N` 失败指纹，确保与常规非零退出一致累加 `repeatedFailures`。
  - `PreInvocation` 记录已消费的显式用户输入步号（`lastUserInputStep`）、待补齐标记（`userRowPending`）、歧义回合延迟确认标记（`turnPendingConfirm`）与本回合编辑步号映射（`turnEditSteps`，隐藏敏感路径以 `"__hidden__"` 记录绝不落盘原路径）：同文案且调用序号重启、但日志尚无新 `USER_INPUT` 时（无论日志尾部是否已有无关任务通知）先保留编辑并记录起点等待后续事件或 `Stop` 确认，彻底解决后台失败通知晚落盘误清编辑的问题；晚落盘的显式 `USER_INPUT` 补到时按用户输入步号回溯重置，仅清除该步号及之前的旧轮编辑与失败记录，完整保留本回合新编辑与失败计数（`PreInvocation` 与 `Stop` 采用同一回溯规则，不再依赖 `initialNumSteps` 水位；待确认状态仅由新用户行或允许结束的 `Stop` 清除，不被中间普通调用、无关系统通知或拉回重试的首次 `Stop` 清除；进入待确认或新文案回合用户行待补时按 `turnPendingMarks` 记录各候选起点的调用/编辑序号与熔断快照，晚落盘 `USER_INPUT` 优先匹配带明确整数步号的最近起点；切入新回合时将封口回合归档为按 `(startStep, endStep]` / `(startSeq, endSeq]` 隔离的历史回合桶 `priorTurns`（软上限 8 个自动清理死回合、活跃在途上限 64 个并按最小信息损失顺序优先保留带失败记录的在途回合，同步维护兼容镜像 `priorTurnOutcomes` 与无流水粘性标记 `breakerSticky`），即便处于后续轮次的 `turnPendingConfirm` 待确认期间，严格早于已确认边界的更早回合迟到结果仍立即分流至原历史桶独立重算，既保证本轮乱序重放绝不解除旧轮真实熔断、不同旧回合失败互不混算，也能在旧轮中间成功迟到时自动纠正假熔断并在撤销旧轮中间通过后即时补触发熔断）。
  - 待对账信息改为调用级队列（`pendingReconciles`），每次结果未知的调用独立入队并按执行顺序结算：组合检查不再覆盖更新的待回填重跑、不阻断较早单项写入；队列超上限淘汰当前版本记录时计次（`pendingQueueOverflows`）并将未被更新证据覆盖的检查项保守置为 `unknown`；修改源码后的延迟复验通过可覆盖旧版本过期失败（未落盘期间仍保留旧失败提示）；后台任务完成通知先于 `RUNNING` 行落盘时倒序尾读仍可完整匹配；统计与展示分离，按脱敏结算流水（`outcomeLog`）依 `seq` 顺序统一重放每步验收快照、失败历史与熔断判定（历史通过重放仅重置失败计数而不清空 `repeatedPatches`，仅最新完整通过时清零），即时与日志回填共享同一失败指纹；同一次调用的所有回调共享首次分配的执行序号与版本（`calls`），日志回填与最终回调互斥去重，旧调用的晚到成功回调不再覆盖更新失败，同一失败不再重复计数。局部队列数据损坏时标记恢复提示（`stateRecovered`）；旧版会话加载时自动迁移。
  - 新增只读脱敏诊断计数 `hostPayloadStats`，统计 `run_command` 回调携带 `stepIdx`、`toolCall.id`、`error`、`exitCode` 的次数（不保存任何原始内容），便于核查宿主回调字段完整性。
  - 即时结果与 `Stop`/`PreInvocation`/`PostToolUse` 延迟回填共用同一熔断判定，延迟确认的第三次失败同样触发熔断与写入确认。
- 验收识别检查项前先剥离 `2>&1`、`>/dev/null` 等不影响退出码的重定向（引号内保持原样），`pytest 2>&1` 与 `pytest` 视为同一检查项；带管道的运行不再被切成 `pytest 2>` 这类无法重跑的残缺记录，补跑原命令即可消除未知状态。`requiredChecks` 与 `deliveryTestCmd` 使用同一规范化，配置 `npm test >/dev/null` 原样执行即可通过，等价项自动去重。
- 面板增删敏感路径规则改为服务端持锁单条执行（`pilot_update_config` 新增 `listOp`），前端按序排队，连续添加时不再丢失先前规则。
- 在常驻规则、`release-check`、`outer-loop-learn`、专职子 Agent、完工独立盲审提示与独立分发包 `pilot-release-check` 中补齐并对齐「根因优先（≤3 行）」「先失败再修复（同命令复跑转绿）」「重构守契约」「以拒绝合并标准审 Diff 并明示剩余风险」及「具体 Bug 优先沉淀为回归测试」的协作纪律，兼顾省额单会话与多 Agent 流程。
- 收敛交付测试门禁误拦与提示可读性：
  - 非必需检查以管道、分号、多行或掩盖退出码等不可靠形式运行且未报错时，拒绝认证通过但不写入永久阻塞项，也不覆写既有可靠通过的 `lastTestCmd`；旧源码版本（`stale`）的非必需普通 `unknown` 在最终版本跑通有效检查后不再永久阻塞门禁（同步演进 `standalone/pilot-release-check` 的旧版可选 `unknown` 语义并保持双端同构）。
  - 为队列溢出淘汰（含当前版与旧版延迟入队）、历史截断、撤销兜底（含 `seq=0` 占位）与损坏恢复降级产生的 `unknown` 统一标记 `hardBlock=True` 并落盘 `evidenceFloor` 未知下界，加载净化对非法类型 `hardBlock` 执行 fail-closed 强制保留，确保安全红线绝不被取消重跑、旧版延迟通过或配置损坏洗绿。
  - `reconcile_pending()` 为 `lookup_evidence`、`inspect_call_in_transcript` 与 `lookup_planner_step_bounds` 统一补齐 `1MB` 兜底尾读窗口并共享单次对账尾块缓存 `tail_cache`，防止长会话在途测试滚出 `256KB` 窗口而无法结算或漏拦匿名取消。
  - `SessionStart`（及配置翻转时）与 `Stop`（自动重试/交付门禁）向模型展示经 `redact()` 脱敏的可读必需检查与 `.agents/agy-pilot.json` 指引（超长截断带省略号、重试时明确失败项优先排序、提醒无需重复输出完整交付总结），同时通过 `audit_text` 严格隔离，保证 `sessions/*.json` 与 `audit.jsonl` 继续只落盘短哈希。
  - 修复含 `export`/`cd`/`pushd`/`popd` 等目录或环境上下文切换段的链式 `deliveryTestCmd` 必自锁缺陷：`required_commands()` 不再将含上下文段的 `&&` 链拆为彼此独立的根目录伪必需检查，整链通过时对命中 `requiredChecks` 的组合键保留通过状态（含 `_apply_result`、`_recompute_keys` 与 `_apply_virtual_check` 同构同步），同时支持纯自定义脚本的目录切换整链精确命中且严格保持子目录隔离。

### 性能与维护

- Hook 按需加载路由、断言审计、日期和临时目录模块，单次调用耗时降低约 17–25%。
- 面板按文件修改时间查找最近 50 个会话（含损坏会话恢复提示）并将读取结果复用于统计。`pilot_cli.py --status` 同步复用单次加载结果。
- 面板构建剔除 zod 多语言文案，`panel.html` 由 620 KB 降至 356 KB；前端移除全部 `innerHTML`、修复未加载完时调整保留期的空值问题并收拢开关绑定。
- Transcript 头/尾读按需惰性限行解析（`lookup_result` 命中末尾即停），周度体检改为逐行流式读取降低内存峰值。
- 合并重复的护栏判定、单趟引号与重定向扫描、会话批量更新、子句过滤与 MCP 工具定义，清理冗余判断。
- 兼容 Python 3.12+ 中 `unittest discover` 匹配 0 个用例返回退出码 5 的行为差异，确保独立评审样本生成与回归校验在 Python 3.8–3.14 下结果一致。

## 1.4.0

### 验收与恢复

- 各检查按会话编辑序号独立记录，区分通过、失败、未执行、已过期和结果不明。增加 `requiredChecks`、验收报告和单会话清理。
- 跟踪调用标识、检查开始时的版本和重复事件。保留未解决失败，减少跨轮、压缩上下文和并行结果导致的误判。
- 按编辑片段和测试作用域检查断言变化、移除用例和新增跳过。对缺少旧内容的整文件写入标记为无法比较。
- 区分取消、限流、环境故障和重复失败。只读查看报告时保留原有证据。

### 交互和可维护性

- 简化常驻规则。新安装默认省略 L0 徽章，保留已有显式设置。优先识别先审批和本轮禁止委派。
- 面板新增「验收」页。CLI、面板与七节交接卡使用同一组检查结果。支持查看测试变更提示、设置审计保留天数和按会话清理。
- 增加离线路由回放、可选的实测数据评分、浏览器交互测试、跨平台 CI 配置及可重复打包与解压验证。

### 从 1.3 升级

原有 `deliveryTestCmd` 在 `requiredChecks` 为空时继续使用。旧版会话保留最近一次测试的摘要，无法还原每条命令在各版本的结果。升级后请在最终代码上重新验证。使用自定义安装流程时务必同时复制新增的 `core/`。
