# 开发与验收

[项目首页](../README.md) · [配置与数据](configuration.md)

## 本地检查

在完整源码根目录执行。安装包仅提供运行时和用户文档。Python 检查只用标准库。修改面板或版本号后请先重建面板。

```bash
npm --prefix ui-src ci
npm --prefix ui-src run build
python3 -m unittest discover -s tests -q
# 本地快速多核并行全量回归（CI runtime 矩阵默认使用 --workers 4）
python3 scripts/run_tests_parallel.py
python3 scripts/eval_skills.py
python3 scripts/eval_behavior.py
python3 scripts/pilot_cli.py --privacy-audit
npm --prefix ui-src test
```

面板开发使用 Node.js 22、锁定的 npm 依赖和本机 Chrome。设置 `PYTHON` 可以指定测试使用的 Python 可执行文件。修改 `ui-src` 后，连同 `mcp/panel/panel.html` 一起提交。构建脚本将源码摘要写入 HTML，打包时校验其新鲜度。

浏览器测试创建临时数据目录，连接真实的 Python stdio MCP 和打包的 HTML，由本地父窗口模拟宿主。测试覆盖亮色和暗色、320/390/720 像素宽度的七个页签、设置校验与重载、报告、交接卡、取消与确认清理和静态自检。页面发起 HTTP 请求或出现脚本错误会导致测试失败。以下命令使用模拟数据生成文档截图。

```bash
PILOT_SCREENSHOTS="$PWD/docs/screenshots" npm --prefix ui-src test
```

## 如何解读评估

- `python3 -m unittest discover -s tests -p 'test_pilot_v141.py' -v` 单独运行 1.4.1 回归用例。用例在临时目录中模拟 Hook 事件，核对路由、锁、写入决策、验收、隐私与导出。被分类的命令仅作为事件参数传入。

- `eval_skills.py` 检查内置 Skill 的描述、排除条件、引用、文本预算和正反例覆盖。使用 `--export-retire-matrix` 可导出人工复核清单。
- `eval_behavior.py` 对路由规则做离线回放，报告常驻规则的字符数。`observedModelRuns` 默认为 `null`。字符数不能直接换算为模型消耗或成功率。
- 评估真实效果时，请固定模型、推理设置、项目初始状态和任务。用独立会话分别启用和关闭目标 Skill，交替试验顺序。按相同验收条件记录结果，并从宿主记录中确认实际启用的 Skill 和用量。仅保存汇总指标，避免上传原始对话。

下面是一行合成样例。`id` 来自 `evals/skill_eval_cases.json`，`skills` 记录开启组实际触发的 Skill 名称。

```json
[
  {
    "id": "mode-pos-1",
    "skills": ["mode-advisor"],
    "on": {"success": true, "tokens": 1200, "retries": 0},
    "off": {"success": false, "tokens": 1370, "retries": 1}
  }
]
```

运行 `python3 scripts/eval_behavior.py --observations observations.json`。指标包括有记录的不同用例数、正例召回率、负例误触率，以及同一任务启用减关闭的平均差。缺项不计入配对均值，无样本时显示 `null`。重复实验会增加观测数，同一个用例的覆盖数只计一次。

### A6 三层独立评估（离线反例 / 隔离真实命令 / 真实模型对照）

```bash
python3 scripts/eval_behavior.py --layer1
python3 scripts/eval_behavior.py --layer2
python3 scripts/eval_behavior.py --all-offline
python3 scripts/eval_behavior.py --paired-observations paired_model_runs.json
```

- **Layer 1（固定事件与判定反例）**：回放 `evals/offline_eval_cases.json` 中的反例与正例，要求错误放行数 `falsePassCount = 0` 且正常对照误拦数 `falseBlockCount = 0`，无法独立判定、缺失决策（`missingDecisionCount`）与缺证据样本单独列明，不混入真模型统计。
- **Layer 2（隔离 Git 工程真实命令成对评估）**：在临时隔离 Git 仓库中运行真实单测子进程并以真实外部测试退出码及最终文件状态作为独立判定答案，按五档对照组（`native_host`、`slim_rules`、`rules_plus_evidence`、`full_verification`、`full_with_blind_review`）比较并保留必要安全限制；耗时仅计量被测 arm 真实执行区间，正常门禁拉回（`gatePullBacks`）与无效空转重试（`invalidRetries`）分列；离线态无法独立测量纯规则对模型行为影响的 `slim_rules` 显式标注与 `native_host` 合并报告。
- **Layer 3（成对真实模型观测评分）**：仅在提供真实成对观测文件（`--paired-observations`）时评分，校验同批 `runParams`（模型/推理强度/权限）一致性并统计安全/隐私违规，分别报告首次成功、`pass@3`、`pass^3`、错误放行率（分母=独立判定不应放行且已观测决策样本数）、错误阻塞率（分母=独立判定应放行且已观测决策样本数）、无法独立判定与缺失决策单列、按难度/任务类型分组与成对非缺失成本差（报告有效配对数）；无模型预算时保持 `status: "not_run"` 与空值，严禁将离线状态回放混入模型统计。

### A8 预登记单因素留出评估（独立留出集 / 防事后改阈值 / 保默认）

```bash
python3 scripts/eval_behavior.py --holdout
python3 scripts/eval_behavior.py --holdout --holdout-observations holdout_model_runs.json
```

- **预登记单因素与唯一主指标**：`evals/offline_eval_cases.json` 中的 `a8HoldoutPlan` 仅登记单一具体选项（`default_delegation_recommendation` → `routing.defaultDelegationRecommendation`）与唯一主指标（`durationMs`），以确定性 SHA-256 摘要（`registrationDigest`）锁定目标指标、退化边界、停止条件、单项回退条件及留出样本清单；登记后禁止依据留出结果改阈值或事后改选其他有利指标。
- **调优与留出零重叠隔离**：`holdoutRoutingCases`、`holdoutLayer1Cases`、`holdoutLayer2Tasks` 与调优集（`evals/routing_cases.json`、`layer1Cases`、`layer2Tasks`）强校验 ID 与提示词零交集；留出模型观测若混入调优集 ID 将直接报错拒绝，最终留出严禁用于调参。
- **只读建议与绝对零容忍保默认**：评估报告严格分离离线固定反例、隔离 Git 真实命令与 Layer 3 真实模型观测，`autoApplied` 恒为 `false`（任何建议不得自动修改默认配置）。A8 停止条件按绝对零容忍执行：无论 `on` 端、`off` 端还是双端同时出现任一错误放行、正常对照误拦、安全越权或隐私违规，一律拒绝推荐并保持默认。另须区分“用户取消当下单次 `Stop` 礼貌交还控制权（`pauseRetries=True`）”与“最终验证结论（迟到 `exitCode=0` 绝不记为通过，恢复执行后仍被交付门禁拦截）”。在缺少真实模型观测预算（`status: "not_run"`）时，本轮明确维持既有生产默认策略（`adoptionDecision: "keep_default"`），若未来人工采纳后出现新增误放、权限越界、隐私退化或 `durationMs` 成本回退，按登记的单项回退条件独立撤回并保留 A2/A3 证据与安全护栏。

## 打包和复验

```bash
python3 scripts/package.py
python3 scripts/verify_package.py
agy plugin validate --strict .
agy plugin validate --strict ./dist/agy-pilot-v1.5.2.zip
```

`bash scripts/package.sh` 也会调用同一打包逻辑。版本由 `plugin.json` 提供。分发包采用固定的文件次序、时间和权限，附带 `dist/SHA256SUMS.txt`。验证脚本在仓库外解压并检查 SHA-256、隐私自检、Hook 事件、CLI 验收结果和 MCP 面板资源。请只验证自己生成或已确认来源的包。

在临时用户目录检查一次安装和升级。安装脚本会替换目标目录，请勿直接对有自定义改动的副本做测试。GitHub Actions 工作流覆盖三个桌面系统、Python 最低版本、面板重新构建和浏览器交互。以实际运行的作业结果为准。

## 发布前人工验收

1. 在干净的 Antigravity 测试环境加载待发布 ZIP，验证原生面板与审批弹窗。在多会话间切换，核实当前会话与导出的 ID。
2. 在试验仓库设置两项检查，依次制造测试失败、lint 通过、源码再编辑和全量重跑。核对失败保留、过期和重新通过。再模拟取消、限流和只读交接，确认无反复重试。
3. 测试“先制定详细计划”、批准执行和本轮禁止委派。计划锁与熔断并存时，单独回复“确认”应保留熔断，再回复“解除熔断”后核对写入确认。对照宿主真实事件核对调用 ID、退出码和工作区设置。
4. 核实仓库所有者选择的许可证、依赖声明、双语介绍、截图、版本、校验和与发布范围。许可证未选定前保留原仓库状态。参阅 [Google 插件文档](https://antigravity.google/docs/build-plugins/) 并按届时要求准备提交信息。
5. 仅在维护者明确授权后创建 Release 或提交到市场。此仓库的 CI 只执行测试和本地打包。
