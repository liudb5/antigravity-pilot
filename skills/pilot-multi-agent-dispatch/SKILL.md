---
name: pilot-multi-agent-dispatch
description: 多 Agent 并行拆解与文件所有权隔离 SOP。当任务涉及 2 个及以上独立模块并行开发、测试日志隔离或架构设计与多角色审计流水线时使用。
---

# 多 Agent 并行拆解与文件所有权隔离 SOP

## 1. 标准三段式流水线

1. **阶段一：只读侦察 / 架构设计**
   - 目录与简单扫描：派发 `pilot-scout`（`Model: "flash_lite"`）。
   - 调用链追踪与源码测绘：派发 `pilot-explorer`（`Model: "flash"`）。
   - 跨模块接口契约与分片蓝图：派发 `pilot-architect`（`Model: "pro"`）。
2. **阶段二：正交并行实现**
   - 为每个互不重叠的模块派发独立的 `pilot-implementer`（常规传 `flash`，复杂核心状态机传 `pro`）。
   - 同一轮并发调用多个 `invoke_subagent`，发完后等待系统响应式唤醒，绝不轮询。
   - 如涉及同一仓库内并发构建或需要 git 分支隔离，使用 `Workspace: "share"` 或 `"branch"`。
3. **阶段三：测试排查与安全审计**
   - 运行测试套件与定位失败堆栈：派发 `pilot-debugger`（常规 `flash`，疑难 `pro`）。
   - 最终 Diff 审查与零外联/安全校验：派发 `pilot-reviewer`（`Model: "pro"`）。

## 2. 派发简报（Self-Contained Brief）强制模板

由于子 Agent 看不到主会话上下文，派发时必须包含：
1. **任务目标**：1–2 句说清要完成什么以及完成标准。
2. **关联文件与契约**：给出精确文件路径、行号范围与接口签名。
3. **独占可写文件清单**：明确允许新建或修改的路径；写明**严禁修改**的共享文件或他人模块。
4. **自检验证命令**：要求子 Agent 完成后运行对应的语法/单元测试并返回结果摘要。
