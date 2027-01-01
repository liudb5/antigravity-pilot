"""AGY Pilot 统一任务意图与全量 Antigravity 官方命令/模型导航引擎（纯标准库，零外联）。

将“什么时候用哪个官方命令”与“选哪个模型和思考力度（方案 A1）”收敛为单一决策源，
同时服务于侧栏发前任务导航、PreInvocation 零 Token 提示与桌面/子 Agent 自动选型。
"""

from __future__ import annotations

import re
from typing import Any

from core.model_catalog import EFFORT_LABELS, desktop_models_for_tier

# 官方内置斜杠命令元信息（对齐 https://antigravity.google/docs/slash-commands.md）
OFFICIAL_COMMANDS: dict[str, dict[str, str]] = {
    "/plan": {
        "label": "/plan · 先出方案再改码",
        "summary": "只读探索、生成可审阅的 Implementation Plan 并在点击 Proceed 后实施",
    },
    "/grill-me": {
        "label": "/grill-me · 逐题采访定约束",
        "summary": "每次只问一个带推荐答案的关键问题，先对齐边界再开工",
    },
    "/plan /grill-me": {
        "label": "/plan /grill-me · 先采访再出计划",
        "summary": "组合命令：先一问一答收敛需求，再直接整理成可审批计划",
    },
    "/swarm": {
        "label": "/swarm · 多模块并行协同",
        "summary": "拆分为多个独立分片在共享看板并行推进，并配 @verifier 核验",
    },
    "/teamwork": {
        "label": "/teamwork · 大型多阶段团队",
        "summary": "面向跨仓库迁移与多里程碑大项目的团队协作（Pro/Ultra 档位）",
    },
    "/run-workflow": {
        "label": "/run-workflow · 批量固定流水线",
        "summary": "生成并执行 Python 编排脚本，对多文件按同一清单批量检查或分阶段聚合",
    },
    "/boost": {
        "label": "/boost · 深度多轮推理攻坚",
        "summary": "针对死锁、竞态、疑难并发与复杂算法执行多轮实现-反驳-复验（Pro/Ultra 档位）",
    },
    "/browser": {
        "label": "/browser · 浏览器实测验收",
        "summary": "调用内置浏览器子 Agent 真实打开页面、核对布局截图与 Console 报错",
    },
    "/goal": {
        "label": "/goal · 长耗时自治闭环",
        "summary": "围绕明确验收目标持续推进直至自证完成，中途不频繁停顿",
    },
    "/automation": {
        "label": "/automation · 周期后台自动化",
        "summary": "创建按 cron 定时在后台运行的独立自动化任务（Sidecar，App/Web 可用）",
    },
    "/schedule": {
        "label": "/schedule · 会话定时唤醒",
        "summary": "在当前会话内单次或按计划定时唤醒 Agent 复查或继续执行",
    },
    "/generative_ui": {
        "label": "/generative_ui · 交互式图解组件",
        "summary": "即时生成一次性交互式架构图、图表或可视化演示组件（App 可用）",
    },
    "/btw": {
        "label": "/btw · 旁路只读插问",
        "summary": "在只读分叉中回答顺带问题，不中断当前任务也不污染主对话历史",
    },
    "/fork": {
        "label": "/fork · 分叉独立试验",
        "summary": "从当前节点分叉出独立会话（App 支持 Fork in New Git Worktree 隔离改动）",
    },
    "/compact": {
        "label": "/compact · 压缩保留上下文",
        "summary": "将长历史摘要为结构化检查点并保留关键决策、路径与产物",
    },
    "/learn": {
        "label": "/learn · 沉淀排坑规则",
        "summary": "从本会话纠错与排坑提炼可复用 Rule 或 Skill，经确认后落盘",
    },
}

# 共享底层文本清洗正则（同时服务于 core.intent_router、hooks.routing 与 hooks.desktop_router）
_FENCED_RE = re.compile(r"(?m)^[ \t]*`{3}[^\n]*\n[\s\S]*?^[ \t]*`{3}[ \t]*\r?$")
_MD_QUOTE_RE = re.compile(r"^\s*>.*$")
_MD_QUOTE_PREFIX_RE = re.compile(r"^\s*(?:>\s*)+")
_INLINE_QUOTE_RE = re.compile(
    r'“[^”]*”|「[^」]*」|『[^』]*』|‘[^’]*’|"[^"]*"|(?<!\w)\'[^\'\n]*\'(?!\w)'
    r'|`{3}[\s\S]*?`{3}|`[^`\n]*`'
)
_LOG_LINE_RE = re.compile(
    r"^\s*(?:\[?(?:error|warn(?:ing)?|info|fatal|debug|trace)\b|\d{4}[-/]\d\d[-/]\d\d[ T]|at \S+\(|traceback \(most recent)",
    re.I,
)
_LEADING_SLASH_RE = re.compile(
    r"^\s*(/(?:plan|grill-me|swarm|teamwork|run-workflow|boost|browser|goal|automation|schedule|generative_ui|btw|fork|compact|learn)\b(?:\s+/(?:plan|grill-me)\b)?)",
    re.I,
)

# 共享原子意图/复杂度基元（单一事实源，上层按各自语义边界组合使用）
CONTINUE_RE = re.compile(
    r"^(?:(?:嗯|好[的吧]?|行|可以|没问题|确认|同意|批准|ok(?:ay)?|yes|lgtm|approved?)[,，。.!！ ]*){0,2}"
    r"(?:(?:请|那就)?(?:继续|接着|往下)(?:吧|做|执行|推进|实施|下一步)?|下一步|照做|"
    r"(?:please )?(?:go ahead|proceed|continue|carry on|resume)(?: as planned)?)[!！,.。?\s]*$",
    re.I,
)
_CONTINUE_RE = CONTINUE_RE
_BLOCKED_RE = re.compile(
    r"(?:没有|缺少|缺失|未开通|拿不到|无法提供|未上传).{0,10}(?:权限|凭证|凭据|访问权|附件|原图|日志|测试账号|密钥|token)"
    r"|权限不足|无权访问|拒绝访问|访问被拒|连不上|网络不通|限流|额度(?:用完|耗尽)"
    r"|\b(?:permission denied|access denied|not authorized|401 unauthorized|403 forbidden|missing credentials|out of quota)\b",
    re.I,
)
_SIDE_QUESTION_RE = re.compile(
    r"(?:顺便|顺带|插一句|插个问题|旁路问|题外话|不打断(?:当前|主线)|问个小问题)"
    r"|\b(?:side question|quick side|by the way|without interrupting|off[- ]topic)\b",
    re.I,
)
_FORK_RE = re.compile(
    r"(?:另试|平行对比|并行对比|尝试另一[个种套]|对比两[种个套]实现|别弄脏(?:当前|原)(?:分支|工作区|主线)|分叉(?:出来|试一下))"
    r"|\b(?:try an? alternative|compare two implementations|without touching (?:the )?(?:current|main)|fork (?:this|the) (?:thread|conversation|branch)|side by side)\b",
    re.I,
)
_SCHEDULE_RE = re.compile(
    r"(?:(?:过|等|每隔)?\s*(?:\d+|半|一|两|三|五|十)\s*(?:秒|分钟|小时)(?:后|之后|以后)?\s*(?:提醒我?|唤醒|再(?:检查|复查|跑|看|确认)|继续|轮询))"
    r"|(?:在?(?:当前|这个)会话(?:里|中)?(?:定时|按计划|周期)(?:提醒|唤醒|检查|运行|复查))"
    r"|\b(?:in \d+\s*(?:seconds?|mins?|minutes?|hours?)\s+(?:remind|check|wake|re-?run|follow up)|schedule (?:a )?(?:timer|reminder|check) in this (?:chat|session|conversation))\b",
    re.I,
)
_AUTOMATION_RE = re.compile(
    r"(?:每(?:天|日|周[一二三四五六日天]?|月|隔\s*\d+\s*(?:天|小时)).{0,16}(?:自动|定时|后台|定期|巡检|检查|汇总|扫描|发报告))"
    r"|(?:创建|新建|设置|配一个)(?:一个)?(?:周期性?|定期|定时|后台)?自动化(?:任务|巡检)"
    r"|\b(?:every\s+(?:day|morning|night|monday|tuesday|wednesday|thursday|friday|saturday|sunday|week|weekday)\b.{0,24}\b(?:automatically|auto|check|audit|summariz|report|triage)|recurring background (?:task|automation)|set up (?:an? )?automation)\b",
    re.I,
)
_LONG_GOAL_RE = re.compile(
    r"(?:一直(?:跑到|执行到|修到|改到)|不要中途停|中途别停|直到全部(?:通过|完成|修复)|自治(?:跑完|完成|执行)|挂机|过夜|通宵|自主完成全部)"
    r"|\b(?:autonomously until|run until all|keep going until|don'?t stop until|overnight|end-to-end unattended)\b",
    re.I,
)
_BATCH_WORKFLOW_RE = re.compile(
    r"(?:对|把|将).{0,20}(?:每个|所有|全部|各个)[^，,。；;！!？?\n]{0,16}(?:文件|模块|文档|脚本).{0,16}(?:逐一|逐个|批量|按同一|用同一|检查|审查|扫描|核对)"
    r"|(?:逐个|逐一|批量)(?:检查|审查|扫描|验证|核对|跑一遍).{0,20}(?:文件|模块|目录|文档|链接|脚本)"
    r"|(?:固定(?:顺序|流水线|步骤|清单).{0,12}(?:批量|多文件|逐个))"
    r"|\b(?:review|check|audit|scan|validate)\s+(?:every|each|all)\s+(?:[a-z0-9_.-]+\s+){0,2}(?:files?|modules?|docs?)\b"
    r"|\bfor each\s+(?:[a-z0-9_.-]+\s+){0,2}file in\b|\brun[- ]workflow\b",
    re.I,
)
_VISUAL_RE = re.compile(
    r"(?:页面|界面|前端|浏览器|布局|样式|白屏|错位|响应式|视口|截图|渲染|弹窗|按钮点击|交互流程|console\s*报错|控制台报错|404\s*资源)"
    r"|\b(?:browser|ui layout|screenshot|viewport|blank page|console error|visual check|render cleanly|live page|localhost:\d+)\b",
    re.I,
)
_GENERATIVE_UI_RE = re.compile(
    r"(?:(?:画|生成|做|构建|展示)(?:一个|张|套)?(?:可)?交互式?.{0,12}(?:图表|架构图|流程图|图解|看板|演示|原型|可视化|组件|卡片))"
    r"|(?:交互式(?:图表|图解|可视化|演示组件|解释器))"
    r"|\b(?:interactive (?:diagram|chart|visuali[sz]ation|explainer|widget|dashboard)|generative[_ ]ui)\b",
    re.I,
)
_CLARIFY_RE = re.compile(
    r"(?:怎么做更好|选型|不确定|纠结|哪个(?:方案|模式|框架|库)|怎么选|帮我决定|先问清|先采访|需求还(?:不明确|模糊)|有什么坑需要定)"
    r"|\b(?:which (?:one|approach|option)|not sure|undecided|help me decide|clarify requirements|interview me|or should i)\b",
    re.I,
)
_TEAMWORK_RE = re.compile(
    r"(?:整个仓库|全仓|跨仓|多仓库|多里程碑|大型迁移|全面重构|长期项目|多天)"
    r"|\b(?:repo[- ]?wide|multi[- ]repo|repository migration|multi[- ]milestone|large[- ]scale migration)\b",
    re.I,
)
_SWARM_PARALLEL_RE = re.compile(
    r"(?:多个?独立模块|独立分片|互不依赖|互不重叠|并行(?:开发|实现|排查|调查|推进)|同时开发.{0,12}(?:模块|部分|子系统)|分工协作|多\s*agent)"
    r"|\b(?:independent (?:modules?|parts?|tracks?|slices?)|in parallel|parallel (?:workers?|agents?|tracks?)|split across)\b",
    re.I,
)
_COUPLED_MULTI_RE = re.compile(
    r"(?:前后端|后端.{0,12}前端|前端.{0,12}后端|客户端.{0,12}服务端|服务端.{0,12}客户端|跨层|跨模块|多文件联动|端到端打通|同步修改.{0,12}(?:接口|数据库|页面))"
    r"|\b(?:full[- ]?stack|end[- ]to[- ]end|backend.{0,20}frontend|frontend.{0,20}backend|across (?:files|layers|modules))\b",
    re.I,
)
FAULT_SUBJECT_RE = re.compile(
    r"并发|竞态|死锁|分布式|跨(?:区|机房|服务|系统)|网络分区|幂等|一致性|分片|容灾|事务|故障恢复"
    r"|锁顺序|内存泄漏|竞争条件|性能瓶颈|状态机|故障重试|重复(?:扣款|发奖|支付)|偶发|崩溃|丢单|脏读"
    r"|\b(?:concurren(?:t|cy)|deadlock|race condition|distributed|partition|idempoten\w*|consistency|memory leak|intermittent|flaky|double[- ]charge)\b",
    re.I,
)
ARCH_CHANGE_SUBJECT_RE = re.compile(
    r"架构|数据迁移|回滚|\b(?:architecture|migration)\b",
    re.I,
)
DIAGNOSE_REQUEST_RE = re.compile(
    r"证明|论证|反例|不变量|推演|根因|最小复现|正确性|能否同时|恰好一次|定位|排查|最小修复|诊断|查明|为什么会|为何会"
    r"|\b(?:prove|proof|counterexample|invariant|root cause|exactly[- ]once|correctness|diagnose|debug|investigate)\b",
    re.I,
)
TRADEOFF_REQUEST_RE = re.compile(
    r"权衡|取舍|回滚方案|\btrade-?offs?\b",
    re.I,
)
DISTRIBUTED_RE = re.compile(
    r"分布式|网络分区|跨(?:区|服务|机房|系统)|多机房|双写|多活|第三方|异步复制|分区读写"
    r"|\b(?:distributed|partition|multi[- ]region|cross[- ]service|third[- ]party)\b",
    re.I,
)
FORMAL_PROOF_RE = re.compile(
    r"不变量|线性一致|恰好一次|绝不|形式化|严格证明|严谨证明"
    r"|\b(?:invariants?|linearizability|exactly[- ]once|formal)\b",
    re.I,
)
STRICT_GUARANTEE_RE = re.compile(
    r"反例|不变量|证明|论证|恰好一次|能否同时|不可兼得|线性一致|绝不|一致性保证|严谨证明|形式化"
    r"|\b(?:prove|proof|counterexample|invariant|exactly[- ]once|linearizability|formal)\b",
    re.I,
)
_DEEP_SUBJECT_RE = FAULT_SUBJECT_RE
_DEEP_REQUEST_RE = DIAGNOSE_REQUEST_RE
_DISTRIBUTED_RE = DISTRIBUTED_RE
_STRICT_GUARANTEE_RE = STRICT_GUARANTEE_RE
_DESIGN_PLAN_RE = re.compile(
    r"(?:架构|重构|方案|计划|规划|设计|迁移|改造|回滚策略|分阶段|落地步骤|先给方案|等我审|不要直接改)"
    r"|\b(?:architect(?:ure)?|refactor|design (?:a|an|the)|migration plan|rollout|rollback|plan first|before (?:editing|writing))\b",
    re.I,
)
CORE_IMPLEMENT_RE = re.compile(
    r"函数|接口|代码|脚本|查询|算法|实现|解析器|正则|编写"
    r"|\b(?:sql|python|javascript|function|implement|query|parser)\b",
    re.I,
)
IMPLEMENT_RE = re.compile(
    r"函数|接口|代码|脚本|查询|算法|实现|修复|新增|添加|编写|补测|单测|解析器|正则"
    r"|\b(?:implement|fix|add|build|write|create|function|endpoint|parser|test|sql|python|typescript)\b",
    re.I,
)
_IMPLEMENT_RE = IMPLEMENT_RE
TEXT_TRANSFORM_RE = re.compile(
    r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:翻译|润色|改写|摘录|提取|转写|排版|校对|复述|总结|概括|摘要"
    r"|translate\b|rewrite\b|summari[sz]e\b|reformat\b|proofread\b)",
    re.I,
)
BA_TRANSFORM_RE = re.compile(
    r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:把|将)[^，。！？：:\n]{0,24}(?:翻译|润色|改写|整理|总结|转写)",
    re.I,
)
DIRECT_FACT_RE = re.compile(
    r"换算|是多少秒|是多少分钟|多少(?:秒|分钟|小时|厘米)|只回(?:复)?数字|只给(?:出)?数字|什么是|是什么[？?。]?$|解释一下|一句话解释"
    r"|\b(?:convert|what is|what does|define)\b|^[\d\s()+*/=.%?？×÷-]+$",
    re.I,
)
SIMPLE_LIGHT_RE = re.compile(
    r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:(?:把|将)[^，。！？：:\n]{0,24}(?:翻译|润色|改写|整理|总结|转写)"
    r"|翻译|润色|改写|摘录|提取|转写|排版|校对|复述|总结|概括|摘要|解释|说明|什么是|是什么|换算|多少(?:秒|分钟|小时|厘米))"
    r"|^(?:translate|rewrite|summari[sz]e|reformat|proofread|explain|what is|what does|define|convert)\b"
    r"|^[\d\s()+*/=.%?？×÷-]+$",
    re.I,
)
_SIMPLE_LIGHT_RE = SIMPLE_LIGHT_RE


def strip_quoted_examples(
    text: str, *, drop_log_lines: bool = False, lowercase: bool = False
) -> str:
    """统一剥离围栏代码块、Markdown 引用行、可选纯日志行与引号/反引号内示例。"""
    src = str(text or "")
    if lowercase:
        src = src.lower()
    stripped = _FENCED_RE.sub(" ", src)
    if ">" in stripped or drop_log_lines:
        lines = stripped.splitlines()
        non_quote = [ln for ln in lines if not _MD_QUOTE_RE.match(ln)]
        if any(ln.strip() for ln in non_quote):
            kept = non_quote
        else:
            # 全篇仅含引用行时去除行首 `>` 前缀，确保中英文带 `^` 锚点的指令解析对称
            kept = [_MD_QUOTE_PREFIX_RE.sub("", ln) for ln in lines]
        if drop_log_lines:
            no_log = [ln for ln in kept if not _LOG_LINE_RE.match(ln)]
            if any(ln.strip() for ln in no_log):
                kept = no_log
        stripped = "\n".join(kept)
    cleaned = _INLINE_QUOTE_RE.sub(" ", stripped)
    return cleaned.strip() if drop_log_lines else cleaned


def _clean_for_intent(text: str) -> str:
    """剥离代码块、引用块、引号内示例与纯日志行，只保留用户真实诉求文本。"""
    return strip_quoted_examples(text, drop_log_lines=True)


def _model_for_effort(effort: str, account_tier: str) -> tuple[str, str, str]:
    """按方案 A1 返回 (模型族名, 中文力度, 英文力度键)。"""
    tier = "pro_ultra" if account_tier == "pro_ultra" else "free"
    mapping = desktop_models_for_tier(tier)
    key = effort if effort in mapping else "medium"
    family, label = mapping[key]
    return family, label, key


def _is_auto_handled(model_routing_mode: str, family: str, effort_key: str) -> bool:
    """判断当前选型模式下插件是否会自动完成主模型/升档切换。"""
    if effort_key in ("keep", "roles") or family in ("保持当前", "Orchestrator"):
        return False
    if model_routing_mode in ("desktop_auto", "desktop_draft"):
        return True
    if model_routing_mode == "pilot_deep" and effort_key in ("medium", "high", "xhigh"):
        return True
    return False


def advise_task(
    text: str,
    *,
    account_tier: str = "free",
    has_history: bool = False,
    turns: int = 0,
    learn_suggested: bool = False,
    model_routing_mode: str = "off",
    breaker_active: bool = False,
) -> dict[str, Any]:
    """对单条任务文本给出统一的「Antigravity 官方命令 + 方案 A1 模型/思考力度 + 会话提示」建议。"""
    tier = "pro_ultra" if account_tier == "pro_ultra" else "free"
    raw = str(text or "").strip()
    session_tips: list[str] = []
    if learn_suggested:
        session_tips.append("/learn · 本轮经历过排坑/恢复，建议趁热沉淀为 Rule 或 Skill")
    if turns >= 12:
        session_tips.append("/compact · 当前会话已满 12 轮，继续同一任务可先压缩上下文保性能")

    def _pack(
        family: str,
        command: str,
        model: str,
        effort_label: str,
        effort_key: str,
        reason: str,
        action: str,
        *,
        alt_command: str = "",
        warning: str = "",
    ) -> dict[str, Any]:
        cmd_meta = OFFICIAL_COMMANDS.get(command, {})
        cmd_label = cmd_meta.get("label") if command else "直接发送（无需斜杠命令）"
        return {
            "family": family,
            "command": command,
            "commandLabel": cmd_label,
            "altCommand": alt_command,
            "model": model,
            "effort": effort_label,
            "effortKey": effort_key,
            "autoHandled": _is_auto_handled(model_routing_mode, model, effort_key),
            "reason": reason,
            "action": action,
            "warning": warning,
            "sessionTips": session_tips,
            "accountTier": tier,
        }

    if not raw:
        return _pack(
            "empty", "", "保持当前", "保持当前", "keep",
            "请先输入准备发送的任务描述。",
            "填写任务后即可获得推荐的官方命令、模型和思考力度。",
        )

    # 1. 用户已显式填写前导斜杠命令：尊重用户命令，仅补充对应模型建议
    slash_match = _LEADING_SLASH_RE.match(raw)
    if slash_match:
        chosen = " ".join(slash_match.group(1).lower().split())
        effort = "high" if chosen in ("/plan", "/plan /grill-me", "/boost") else "medium"
        if chosen in ("/btw", "/compact", "/fork", "/learn", "/schedule"):
            return _pack(
                "explicit_command", chosen, "保持当前", "保持当前", "keep",
                f"已显式使用 {chosen}，保留当前模型和缓存即可。",
                "直接发送，按官方原生流程执行。",
            )
        m_name, m_lbl, m_key = _model_for_effort(effort, tier)
        return _pack(
            "explicit_command", chosen, m_name, m_lbl, m_key,
            f"已显式使用 {chosen}，匹配方案 A1 对应推理力度。",
            "直接发送即可。",
        )

    body = _clean_for_intent(raw)
    if not body or _CONTINUE_RE.match(body):
        return _pack(
            "continue", "", "保持当前", "保持当前", "keep",
            "属于续接或确认语，继续复用当前会话与 Prompt Cache 即可。",
            "留在当前会话直接发送，无需切换模型或新建会话。",
        )

    if _BLOCKED_RE.search(body) and not re.search(r"解释|什么意思|含义|explain|what does", body, re.I):
        return _pack(
            "blocked", "", "保持当前", "保持当前", "keep",
            "缺少权限、附件或运行前提，提高模型档位或切命令无法补足条件。",
            "先补齐访问权限、依赖或输入材料后再发任务。",
        )

    # 2. 旁路插问（仅已有历史会话时推荐 /btw）
    if has_history and _SIDE_QUESTION_RE.search(body):
        return _pack(
            "side_question", "/btw", "保持当前", "保持当前", "keep",
            "在长任务中途顺带提问，用 /btw 在只读分叉回答，不污染主线上下文。",
            "在问题前加上 /btw 发送；若后续需要动手改代码可一键转正为独立对话。",
        )

    # 3. 平行对比替代方案 / 隔离试错 -> /fork
    if _FORK_RE.search(body):
        return _pack(
            "fork", "/fork", "保持当前", "保持当前", "keep",
            "想平行尝试替代方案且不污染当前主线，用官方分叉最安全。",
            "在 App 气泡菜单选 Fork in New Git Worktree（或 CLI 运行 /fork）后在新分支试错。",
        )

    # 3.5 当前会话定时唤醒 -> /schedule；跨会话后台周期自动化 -> /automation
    if _SCHEDULE_RE.search(body):
        return _pack(
            "schedule", "/schedule", "保持当前", "保持当前", "keep",
            "需要在当前会话内定时或按间隔唤醒复查，使用 /schedule 最轻量且保留上下文。",
            "在任务前加上 /schedule 并写清延时或 cron 计划（若需跨会话独立后台运行，改用 /automation）。",
            alt_command="/automation",
        )

    if _AUTOMATION_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("medium", tier)
        return _pack(
            "automation", "/automation", m_name, m_lbl, m_key,
            "属于跨会话长期周期后台巡检，用 /automation 创建托管定时 Sidecar 任务最稳妥（App/Web 可用）。",
            "在任务前加上 /automation，明确触发时间、目标仓库与所需最小只读权限；仅限当前会话定时请用 /schedule。",
            alt_command="/schedule",
        )

    # 4. 边界清晰的长耗时自治闭环 -> /goal
    if _LONG_GOAL_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("high" if _DEEP_SUBJECT_RE.search(body) else "medium", tier)
        return _pack(
            "long_goal", "/goal", m_name, m_lbl, m_key,
            "任务边界明确且需要持续自测直至完全达标，适合交给 /goal 自治推进。",
            "在任务前加上 /goal 并写清最终验收命令（Pilot 的 Stop 门禁会自动退让给 /goal）。",
        )

    # 5. 多文件同标准批处理/流水线 -> /run-workflow
    if _BATCH_WORKFLOW_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("low", tier)
        return _pack(
            "batch_workflow", "/run-workflow", m_name, m_lbl, m_key,
            "属于对多文件执行同一清单的批量处理，用 /run-workflow 跑脚本扇出最省上下文。",
            "在任务前加上 /run-workflow，写明目标目录、检查项与每文件单行输出格式。",
        )

    # 6. 疑难诊断 / 并发死锁 / 跨系统一致性证明 -> /boost（Pro/Ultra）或只读高/极高档
    is_deep_diag = bool(breaker_active or (_DEEP_SUBJECT_RE.search(body) and _DEEP_REQUEST_RE.search(body)))
    is_xhigh = bool(_DISTRIBUTED_RE.search(body) and _STRICT_GUARANTEE_RE.search(body))
    if is_deep_diag or is_xhigh:
        effort = "xhigh" if is_xhigh else "high"
        m_name, m_lbl, m_key = _model_for_effort(effort, tier)
        if tier == "pro_ultra":
            return _pack(
                "diagnose", "/boost", m_name, m_lbl, m_key,
                "涉及并发、竞态、跨系统不变量或反复受阻的疑难故障，适合 /boost 多轮反驳复验。",
                "若单轮排查已卡住或涉及极难根因，直接前置 /boost 并附复现命令；常规排查也可直接高/极高档先只读定因。",
                alt_command="/plan" if _DESIGN_PLAN_RE.search(body) else "",
            )
        return _pack(
            "diagnose", "", m_name, m_lbl, m_key,
            "涉及深层故障定位或严格推演，应直接用高/极高思考力度先只读查清根因。",
            "保持单会话只读排查根因并附最小复现，再按证据做最小修复（升级 Pro/Ultra 后可用 /boost）。",
            alt_command="/plan" if _DESIGN_PLAN_RE.search(body) else "",
        )

    # 7. 需求模糊 / 互斥技术选型 -> /grill-me（叠加规划需求时推荐 /plan /grill-me）
    if _CLARIFY_RE.search(body):
        wants_plan = bool(_DESIGN_PLAN_RE.search(body))
        cmd = "/plan /grill-me" if wants_plan else "/grill-me"
        m_name, m_lbl, m_key = _model_for_effort("medium", tier)
        return _pack(
            "clarify", cmd, m_name, m_lbl, m_key,
            "关键约束或技术取舍尚未敲定，直接写代码容易大面积返工。",
            f"前置 {cmd} 让助手一问一答给出推荐选项，先定死约束再实施。",
            alt_command="/plan" if not wants_plan else "/grill-me",
        )

    # 8. 多模块独立并行协作 -> /swarm 或 /teamwork（仅当模块彼此独立可并行时）
    if _SWARM_PARALLEL_RE.search(body) or _TEAMWORK_RE.search(body):
        is_teamwork = bool(_TEAMWORK_RE.search(body))
        if is_teamwork and tier == "pro_ultra":
            m_name, m_lbl, m_key = _model_for_effort("high", tier)
            return _pack(
                "multi_parallel", "/teamwork", m_name, m_lbl, m_key,
                "跨仓库或全仓多里程碑改造，适合 /teamwork 的阶段采访与里程碑审计门禁。",
                "前置 /teamwork 描述总体目标与约束边界；若只需几条独立并行线可改用 /swarm。",
                alt_command="/swarm",
            )
        m_name, m_lbl, m_key = _model_for_effort("medium", tier)
        return _pack(
            "multi_parallel", "/swarm", m_name, m_lbl, m_key,
            "任务可拆分为互不重叠的独立模块，适合 /swarm 共享看板并行开发并配 @verifier 验收。",
            "前置 /swarm 并声明各分片的文件归属与验收命令；不要让两个 worker 改同一文件。",
            alt_command="/plan",
        )

    # 9. 紧密耦合跨层联动开发（已批准设计取舍 1：Pro/Ultra 推荐 Orchestrator，避免 /swarm 写冲突）
    if _COUPLED_MULTI_RE.search(body):
        if tier == "pro_ultra":
            return _pack(
                "multi_coupled", "/plan", "Orchestrator", "按角色设置", "roles",
                "前后端/跨层改动强耦合，单会话 Orchestrator（Neon 规划 + Helium 执行）比 /swarm 更少文件冲突。",
                "模型选择 Orchestrator（或先用 /plan 对齐共享接口契约再一气呵成实施）。",
                alt_command="/swarm",
            )
        m_name, m_lbl, m_key = _model_for_effort("high", tier)
        return _pack(
            "multi_coupled", "/plan", m_name, m_lbl, m_key,
            "跨层强耦合修改应保持在单会话内先定接口再分步实施，避免并行写冲突。",
            "前置 /plan 明确接口契约与改动清单，批准后留在当前会话吃满缓存逐步落地。",
        )

    # 10. UI / 页面 / 截图 / 前端运行时验收 -> /browser
    if _VISUAL_RE.search(body) and not _DESIGN_PLAN_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("medium", tier)
        return _pack(
            "visual", "/browser", m_name, m_lbl, m_key,
            "页面布局、白屏与 Console 报错无法仅靠单测覆盖，须真实浏览器核验。",
            "在任务前加上 /browser，指明目标 URL（如 localhost 端口）和要核对的交互步骤。",
        )

    # 10.5 一次性交互式架构图/图表/可视化解释 -> /generative_ui（App 可用）
    if _GENERATIVE_UI_RE.search(body) and not _VISUAL_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("medium", tier)
        return _pack(
            "generative_ui", "/generative_ui", m_name, m_lbl, m_key,
            "适合用 /generative_ui 直接渲染一次性交互式图表或图解组件，无需搭建独立 MCP App。",
            "在任务前加上 /generative_ui，说明需要交互的维度与核心数据（若需持久化面板则构建 MCP App）。",
        )

    # 11. 架构设计 / 重构 / 高风险变更 -> /plan
    if _DESIGN_PLAN_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("high", tier)
        return _pack(
            "design", "/plan", m_name, m_lbl, m_key,
            "涉及架构演进、重构或较高改动风险，先出可审阅计划可显著降低返工。",
            "前置 /plan 先做只读探索并生成 Implementation Plan，审阅后点击 Proceed 再动手。",
            alt_command="/plan /grill-me",
        )

    # 12. 简单翻译 / 换算 / 轻量解释 -> 无需命令 + 低档
    if _SIMPLE_LIGHT_RE.search(body) and not _IMPLEMENT_RE.search(body):
        m_name, m_lbl, m_key = _model_for_effort("low", tier)
        return _pack(
            "light", "", m_name, m_lbl, m_key,
            "边界清晰的单点问答或文本处理，直出最快且最省额度。",
            "无需任何斜杠命令，直接发送即可。",
        )

    # 13. 默认常规编码/单点修改 -> 无需命令 + 中档
    m_name, m_lbl, m_key = _model_for_effort("medium", tier)
    return _pack(
        "standard", "", m_name, m_lbl, m_key,
        "常规单点实现或局部修复，单线程直接推进即可吃满 Prompt Cache。",
        "直接发送任务并附预期验收命令；遇到跨模块复杂度上升再切 /plan。",
    )


def pre_invocation_command_hint(
    text: str,
    mode_key: str,
    *,
    account_tier: str = "free",
    has_history: bool = False,
    breaker_active: bool = False,
) -> str:
    """为 PreInvocation 零 Token 提示条生成精炼的官方命令徽章（仅在确实命中高价值命令时补充）。"""
    raw = str(text or "").strip()
    if not raw or raw.startswith("/"):
        return ""
    res = advise_task(
        raw,
        account_tier=account_tier,
        has_history=has_history,
        breaker_active=breaker_active,
    )
    cmd = res.get("command") or ""
    if not cmd:
        return ""
    # L1 / L2 徽章本身已含 /grill-me 或 /plan，避免重复打印同一命令
    if mode_key == "L1" and cmd == "/grill-me":
        return ""
    if mode_key == "L2" and cmd == "/plan":
        return ""
    return f"💡 推荐命令 `{cmd}`"
