---
name: mode-advisor
description: Antigravity 全量官方命令与模型档位决策指南。当用户不确定该选直发、/plan、/grill-me、/swarm、/teamwork、/run-workflow、/boost、/browser、/goal、/btw、/fork、/compact、/learn，或不知模型与思考力度怎么选时使用。不适用：需求简单明确可直接 L0 直出，或用户已明确指定命令和模型时不要加载。
---

# Antigravity 官方命令与模型档位速查

先尊重用户已指定的命令、模型与委派限制，可用项以当前宿主为准。本表用于回答选型问题或配合首页「发前任务导航」。

## 1. 官方命令与方案 A1 模型矩阵

| 场景 | 推荐命令 | 模型与力度（A1） | 要点 |
| --- | --- | --- | --- |
| 翻译 / 换算 / 简答 | 直发 | `Helium` 低 | 最快最省额 |
| 常规单点修改 / 补测 | 直发 | `Helium` 中 | 单会话吃满缓存 |
| 需求模糊 / 互斥选型 | `/grill-me`（含规划用 `/plan /grill-me`） | `Helium` 中 | 逐题对齐约束 |
| 架构重构 / 高风险变更 | `/plan` | `Helium` 高 | 审阅计划后再改 |
| 强耦合跨层前后端联动 | `/plan` | Pro+ `Orchestrator`；Free `Helium` 高 | 单会话防并行冲突 |
| 独立可并行多模块 | `/swarm`（跨仓大项目 Pro+ `/teamwork`） | `Helium` 中/高 | 文件互斥 + `@verifier` |
| 多文件同清单批查 | `/run-workflow` | `Helium` 低 | 脚本扇出省上下文 |
| 页面布局 / 交互验收 | `/browser` | `Helium` 中 | 真实页面与 Console 核验 |
| 死锁 / 竞态 / 连续受阻 | Pro+ `/boost`；Free 高/极高直查 | 疑难 `Helium` 高；跨系统证明 Free `Helium` 极高 / Pro+ `Neon` 极高 | 先只读定因再最小修复 |
| 明确目标长耗时自治 | `/goal` | `Helium` 中/高 | Stop 门禁自动让位 |
| 中途插问 / 试错 / 压缩 / 沉淀 | `/btw` · `/fork` · `/compact` · `/learn` | 保持当前 | 旁路问 / 分叉试 / 满 12 轮压 / 排坑后沉淀 |

## 2. `modelRoutingMode` 与口令速查

- **4 档选型（仅全局）**：`off` 手选；`subagent_only` 仅子 Agent 选档；`pilot_deep` 按需文本升档；`desktop_auto` macOS 桌面预选+提交全自动。核对额度只用 `/usage` 或 `agy usage --json`。
- **单轮口令**：`跳过测试`、`最多重试 N 次`、`这次不用重试`、`只看别改`、`先制定计划`、`跳过审批`、`同意，按计划执行`（待批 Plan 锁回明确批准项数字如 `1` 也可安全解锁）、`解除熔断`、`不要使用子 Agent`、`跳过计划审查`、`必须盲审`、`允许删改断言`。
- **会话开关**：`开启/关闭下一条预测`、`开启/关闭省额模式`。
