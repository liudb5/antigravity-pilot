# Pilot Release Check

[English](README.en.md) · [独立 Skill](pilot-release-check/SKILL.md) · [验证记录](VALIDATION.md) · [AGY Pilot 插件](../README.md)

**准备合并时，先核实测试到底覆盖了哪一版代码。** Pilot Release Check 按验收条件核对实际测试、最终改动和未解决的问题，给出可以交付、已有阻塞或仍待核实的结论。

例如，完整单测失败后，只跑了一个文件和 lint，两个都通过。Skill 会保留完整套件的失败，列出已经通过的范围，并指出需要复跑哪些检查。它也会提示你复核被删除的断言、放宽的预期和新增跳过。

## 安装到一个项目

将 `pilot-release-check-v0.1.0.zip` 解压到目标项目的 `.agents/skills/` 目录，保留 ZIP 内自带的 `pilot-release-check` 文件夹。也可以直接复制本目录下的 `pilot-release-check/`。若有同名自定义版本，请先核对差异。正确的入口路径如下。

```text
your-project/.agents/skills/pilot-release-check/SKILL.md
```

重新打开项目会话后，用下面的指令试用。项目级技能目录参考 [Codex](https://developers.openai.com/codex/skills) 和 [Antigravity](https://antigravity.google/docs/skills/) 的官方说明。

> 使用 $pilot-release-check 验收这次修改。只看现有差异和 CI 记录，不改文件，不跑新命令。哪些失败仍未解决？哪些检查需要在最终版本补跑？

> 请对照批准的计划做交付验收。可以运行仓库已有的本地测试。重点检查订单金额断言有没有被放宽，以及保存设置后重新打开页面能否保留数据。

## 如何理解报告

| 结论 | 意义 | 建议动作 |
| --- | --- | --- |
| **READY** | 已明确的必需检查均在目标版本通过，没有未处理的重要问题 | 核对验收范围，再由交付负责人决策 |
| **BLOCKED** | 当前仍有明确失败或已确认的缺陷 | 定位失败，修复后按相同范围复验 |
| **INCOMPLETE** | 证据过期、缺失、不明，或测试变化仍需复核 | 补充指定证据，解释变化或补测 |

报告分为 Passed、Failed 和 Untested。对于旧版本的失败，即使该检查原本不在清单里，也会提醒复核。查看[中英文示例](pilot-release-check/references/report-examples.md)。

## 工作方式和边界

- **已授权测试**。Agent 先查阅项目实际脚本和 CI，按需执行已获允许的验证。支持从 JavaScript、TypeScript、Python、Go、Rust 及通用项目配置寻找依据。可用的命令、浏览器和网络权限由宿主及用户决定。
- **只读复核**。只使用用户指定的材料。没有运行时证据时，截图只能说明画面，保存、刷新、恢复等行为需要另行验证。
- **无脚本环境**。可按同样的规则手工核对，并在结果里标明。Python 3.8+ 可用时，两个独立脚本只使用标准库，从标准输入读取 JSON，生成 JSON 输出。参见[输入和退出码](pilot-release-check/references/evidence-format.md)。
- **隐私**。脚本无需联网、读取凭据或访问仓库文件。请给它们提供脱敏的标签和测试片段。Agent 的上下文、模型服务及项目自己执行的命令各有独立的数据和网络边界。
- **使用限制**。Skill 依靠 Agent 收集执行证据，无法后台监控编辑历史、自动拦截写入或独立证明日志真实性。已有 AGY Pilot 用户仍可使用插件内置的 `release-check` 和面板。两个入口可分别调用，建议一次验收只选一个。

## 分发材料草稿

**中文标题**　Pilot Release Check · AI 编程交付验收

**一句话简介**　检查 AI 编程助手提交的测试证据，找出仍然失败、已经过期和未覆盖的项目，明确合并前还缺哪一步。

**适用场景**　修复后回归、合并前复核、多平台 CI 结果核对、前端设置持久化验收，以及跨会话工程交接。

**权限说明**　基础复核可用用户提供的结果。脚本模式需要 Python 和执行权限。查阅仓库、运行测试、操作浏览器需有对应权限。产品不依赖 AGY Pilot、专用服务、账号或 API 密钥。

可分发文件仅为单 Skill ZIP 及其校验值。本目录的介绍、测试、评估样例和展示材料保留在源码仓库。对外定价、许可证和平台发布尚未决定。
