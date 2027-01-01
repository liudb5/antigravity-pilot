---
name: mode-advisor
description: Antigravity 官方命令与模型档位速查。当用户不确定该选直发、/plan、/grill-me、/swarm、/teamwork、/run-workflow、/boost、/browser、/goal、/automation、/schedule、/generative_ui、/btw、/fork、/compact、/learn 或模型力度时使用。不适用：简单需求可直接 L0 直出，或用户已明确指定命令与模型时不要加载。
---

# 官方命令与模型档位速查

优先尊重用户指定命令、模型与委派限制；可配合首页「发前任务导航」使用。

## 1. 官方命令与方案 A1 矩阵

| 场景 | 命令 | 模型/力度（A1） | 要点 |
| --- | --- | --- | --- |
| 翻译/换算/简答 | 直发 | `Helium` 低 | 最快最省额 |
| 常规单点修改/补测 | 直发 | `Helium` 中 | 单会话吃满缓存 |
| 需求模糊/选型 | `/grill-me`（含规划 `/plan /grill-me`） | `Helium` 中 | 逐题对齐约束 |
| 架构重构/高风险 | `/plan` | `Helium` 高 | 审阅后再改 |
| 跨层强耦合联动 | `/plan` | Pro+ `Orchestrator`；Free `Helium` 高 | 可自定义 Planner/Executor |
| 独立可并行模块 | `/swarm`（大迁移 Pro+ `/teamwork`） | `Helium` 中/高 | 文件互斥+`@verifier` |
| 多文件同清单批查 | `/run-workflow` | `Helium` 低 | 脚本扇出省上下文 |
| 页面实测 / 交互图 | `/browser` · `/generative_ui`（App） | `Helium` 中 | 浏览器核验 / 一次性图表 |
| 死锁/竞态/受阻 | Pro+ `/boost`；Free 高/极高 | 疑难 `Helium` 高；证明 Pro+ `Neon` 极高 | 先只读定因再修复 |
| 自治 / 定时任务 | `/goal` · `/schedule` · `/automation` | 中/高 · 保持 · 中 | 自治 / 会话定时 / 后台巡检 |
| 插问/分叉/压/沉淀 | `/btw` · `/fork` · `/compact` · `/learn` | 保持当前 | 旁路/分叉/12轮压/排坑沉淀 |

## 2. 选型、BYOK 与口令

- **4 档选型（全局）**：`off`、`subagent_only`、`pilot_deep`、`desktop_auto`；查额用 `/usage`。桌面 App 绑定个人 Gemini API Key（BYOK）时本地仅走 Gemini 计费且不可用 Claude。
- **单轮口令**：`跳过测试`、`最多重试 N 次`、`这次不用重试`、`只看别改`、`先制定计划`、`跳过审批`、`同意，按计划执行`（待批 Plan 锁回批准项数字也可解锁）、`解除熔断`、`不要使用子 Agent`、`跳过计划审查`、`必须盲审`、`允许删改断言`。
- **会话开关**：`开启/关闭下一条预测`、`开启/关闭省额模式`。
