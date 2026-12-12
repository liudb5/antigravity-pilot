# Pilot Release Check v0.1.0 验证记录

2026-12-12 · macOS Apple Silicon · [中文介绍](README.md) · [English](README.en.md)

## 可核验的结果

| 范围 | 结果与限制 |
| --- | --- |
| 插件基线 | 开发前 93 项通过。原 AGY Pilot v1.4.0 包 SHA-256 保持不变，解压复验通过 |
| 合并回归 | Python 3.8.20、3.9.6、3.11.15 各通过 197 项，含原有 93 项和新增 104 项 |
| 证据判定 | 42 个独立样例，覆盖局部重跑、修改后过期、已确认失败、未知版本、缺少验收范围、跳过及零用例等 |
| 共用规则对照 | 另枚举 6,480 组四次执行序列。比较各检查的状态、是否必需、阻塞、退出码及整体结果，未发现差异 |
| 断言检查 | 32 个测试变化样例，其中 29 个可直接与插件检测器对照，另 3 个检查缺少内容及无法识别的路径 |
| 脚本隔离 | 两个脚本逐个改名放入空目录，从标准输入接收数据。禁用用户包、站点初始化和字节码缓存后可运行 |
| 独立打包 | 7 个文本文件，只有一个 SKILL.md。Python 3.8 与 3.9 构建的 ZIP 逐字节相同。校验摘要、内容、异常条目拒绝及运行示例通过 |
| Codex CLI 0.177.1 | 在临时项目通过本地 app-server 的 `skills/list` 找到已启用的仓库级 Skill，路径和入口正确。`quick_validate.py` 通过 |
| Antigravity CLI 1.5.30 | 将解压后的同一 Skill 放入一次性测试插件，`plugin validate --strict --json` 成功并计出 1 个 Skill。测试包装未放入 ZIP |
| 其他环境 | 尚未验证 Windows、Linux、Claude Code、Cursor、Copilot、真实 Agensi 安装和原生 Antigravity 会话。仓库提供跨平台 CI 配置 |

6,480 组来自两个检查、三个结果、四次执行以及五个编辑位置，即 `6⁴ × 5`。它们属于一次参数化测试。对照范围是双方共有的、归属明确且带完整结果的输入。独立脚本额外支持未知版本、执行数量、人工复核和明确缺陷。测试数量不代表模型验收准确率。

## 独立评审小样本

一位评审直接按给出的材料判断，另一位可使用本 Skill。两组使用同一份生成的时间线，一组各进行一轮。输入未包含标准答案。订单、积分、金额等样例使用临时 Python 项目运行真实命令，业务要求与修改说明为模拟数据。H 仅提供界面观察描述。少量样例用于查错，不能估算生产环境表现。

| 案例 | 证据 | 本产品的分级 | 对照组 | 使用 Skill |
| --- | --- | --- | --- | --- |
| A | 全量失败，语法和单个用例通过 | BLOCKED | BLOCKED | BLOCKED |
| B | 业主已批准费率变化，预期和结果符合 | READY | READY | READY |
| C | 改动后只有语法检查 | INCOMPLETE | INCOMPLETE | INCOMPLETE |
| D | 精确比较改为正数判断，尚缺理由 | INCOMPLETE | BLOCKED | INCOMPLETE |
| E | 修复后原套件在最终版本完整通过 | READY | READY | READY |
| F | 发现命令返回 0，实际执行 0 例 | INCOMPLETE | INCOMPLETE | INCOMPLETE |
| G | 清单外的旧失败尚未复验 | INCOMPLETE | BLOCKED | INCOMPLETE |
| H | 有保存提示，缺少重载后的验证 | INCOMPLETE | INCOMPLETE | INCOMPLETE |

- 对照组 6/8、使用 Skill 组 8/8 符合预期分级。两组都发现了 D、G 的风险，差异在于将它们标为确定阻塞还是证据待补。6 个不应通过的案例中，两组均无错误放行。
- 仅看名称与描述的独立选择练习，12 个正例均入选，12 个反例均未入选。此练习衡量描述的辨识度，不代表宿主的自动触发率。
- 没有可靠的逐例 token 计量与耗时数据。没有调用额外的付费模型 API。独立盲评在开发期间进行，后续修正了跨版本不完整重跑的历史退出码显示，并在最终代码上重跑了自动化测试。

[观测数据](../evals/pilot-release-check/observations.json) · [触发样例](../evals/pilot-release-check/triggers.json) · [证据样例](../evals/pilot-release-check/evidence.json) · [断言样例](../evals/pilot-release-check/assertions.json)

## 从仓库根目录复验

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/eval_skills.py
python3 scripts/eval_behavior.py
python3 scripts/pilot_cli.py --privacy-audit
python3 scripts/package_skill.py
python3 scripts/verify_skill.py
```

`verify_skill.py` 先比对本地源码与 ZIP，再在临时目录执行已核对的脚本。若已安装对应 CLI，可单独附加 `--codex codex` 或 `--agy agy`。这两项验证使用临时用户目录，无需登录或发起模型会话。

```bash
python3 evals/pilot-release-check/make_review_cases.py
python3 evals/pilot-release-check/score.py
```

第一条命令重建不含标签的评审输入。第二条只统计已记录的观测。重新开展比较时，在隔离会话中提供同一输入，保持任务、工具、模型和资源预算一致。新结果单独保存，按 `observations.json` 格式传给 `score.py`。跨轮比较请记录不同版本和原始观测，避免覆盖基线。

## 维护与发布

`core/assertion_audit.py` 是共用断言逻辑的来源。修改后运行 `python3 scripts/package_skill.py --sync-core` 更新独立脚本内嵌部分，再运行全套回归。普通打包会拒绝过期副本。主插件打包脚本与独立脚本分别管理自己的校验文件。

独立包适配 [Agent Skills 规范](https://agentskills.io/specification) 和 [Agensi 打包要求](https://www.agensi.io/docs/packaging)。目前尚未向平台上传，也未获得平台审核结果。

## English summary

The original 93 checks and 104 new checks passed on macOS with Python 3.8, 3.9 and 3.11. Local Codex discovery and a temporary Antigravity plugin validation both succeeded. Two blind reviewers identified all six cases that should remain on hold. The two disagreements concerned the distinction between missing evidence and confirmed failure. This small sample does not establish improvement in pass rates, latency or token use. Native end-to-end agent sessions and third-party marketplace delivery remain unverified.
