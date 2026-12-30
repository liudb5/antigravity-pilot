"""Host-specific prompts and mode estimates. No external model calls."""
from __future__ import annotations

import math
import re
from typing import Any

# TypeName selects a real plugin agent. Depth is a work instruction, never a
# native model override or evidence that the host used a particular model.
AUTO_ROLE_PREFIX = "pilot-auto/"
AUTO_EXECUTORS = {
    "pilot-scout": ("flash_lite", ("low",), "批量核对"),
    "pilot-explorer": ("flash", ("medium",), "独立检索"),
    "pilot-implementer": ("flash", ("medium",), "常规实现"),
    "pilot-architect": ("pro", ("high", "xhigh"), "复杂设计或诊断，只读"),
    "pilot-deep-implementer": ("pro", ("high", "xhigh"), "复杂实现"),
}

# The desktop's invoke_subagent Model menu accepts named options. The YAML
# model field only has coarse tiers. Never infer actual usage from the role.
DEEP_AGENT = "pilot-deep"
TASK_AGENT_NAMES = frozenset((DEEP_AGENT, "pilot-quick", "pilot-standard"))
EFFORT_LABELS = {"low": "低", "medium": "中", "high": "高", "xhigh": "极高"}
TASK_MODELS = {
    "medium": ("Gemini Helium (Medium)", "多条件实现、边界处理"),
    "high": ("Gemini Helium (High)", "疑难诊断、算法或架构权衡"),
    "xhigh": ("Gemini Helium (XHigh)", "跨系统故障与多重不变量证明"),
}
PRO_ULTRA_TASK_MODELS = {
    **TASK_MODELS,
    "xhigh": ("Gemini Neon (XHigh)", "跨系统故障与多重不变量证明"),
}
_EFFORTS = ("low", *TASK_MODELS)


def effective_account_tier(config: dict[str, Any] | None) -> str:
    """自动选型仅采信个人全局 accountTier，防止不可信工作区提升免费账号配额消耗。"""
    if not isinstance(config, dict):
        return "free"
    tier = config.get("_trustedAccountTier", config.get("accountTier", "free"))
    return "pro_ultra" if tier == "pro_ultra" else "free"


def task_models_for_tier(account_tier: str = "free") -> dict[str, tuple[str, str]]:
    """按账号档位返回方案 A1 的按需升档模型映射。"""
    return PRO_ULTRA_TASK_MODELS if account_tier == "pro_ultra" else TASK_MODELS


def desktop_models_for_tier(account_tier: str = "free") -> dict[str, tuple[str, str]]:
    """按账号档位返回方案 A1 的桌面主模型映射（默认全档 Gemini Helium，pro_ultra 仅极高升 Neon）。"""
    xhigh_family = "Gemini Neon" if account_tier == "pro_ultra" else "Gemini Helium"
    return {
        "low": ("Gemini Helium", "低"),
        "medium": ("Gemini Helium", "中"),
        "high": ("Gemini Helium", "高"),
        "xhigh": (xhigh_family, "极高"),
    }
_DEEP_SUBJECT = re.compile(
    r"并发|竞态|死锁|分布式|跨(?:区|机房|服务|系统)|网络分区|幂等|一致性|分片|容灾|架构|事务|故障恢复"
    r"|锁顺序|内存泄漏|竞争条件|数据迁移|回滚|性能瓶颈|状态机|故障重试"
    r"|\b(?:concurren(?:t|cy)|deadlock|race condition|distributed|partition|idempoten\w*|consistency|architecture|migration)\b"
)
_DEEP_REQUEST = re.compile(
    r"证明|论证|反例|不变量|推演|根因|最小复现|权衡|取舍|正确性|能否同时|恰好一次|定位|排查|回滚方案|最小修复"
    r"|\b(?:prove|proof|counterexample|invariant|root cause|trade-?offs?|exactly.once|correctness|diagnose|debug)\b"
)
_DISTRIBUTED = re.compile(
    r"分布式|网络分区|跨(?:区|服务|机房|系统)|多机房|双写|多活|第三方|异步复制|分区读写"
    r"|\b(?:distributed|partition|multi.region|cross.service|third.party)\b"
)
_STRICT_GUARANTEE = re.compile(
    r"反例|不变量|证明|论证|恰好一次|能否同时|不可兼得|线性一致|绝不|一致性保证"
    r"|\b(?:prove|proof|counterexample|invariant|exactly.once|linearizability)\b"
)
_IMPLEMENTATION = re.compile(
    r"函数|接口|代码|脚本|查询|算法|实现|解析器|正则|编写|\b(?:sql|python|javascript|function|implement|query|parser)\b"
)
_BOUNDARIES = re.compile(
    r"去重|合并|排序|分组|并列|保留|空值|缺失|边界|异常|复杂度|断言|测试用例|时区|重叠|校验"
    r"|\b(?:deduplicate|merge|ties|sort|group by|null|edge cases?|complexity|assertions?|validation)\b"
)
_TEXT_TRANSFORM = re.compile(
    r"^(?:请|帮我|麻烦|仅|只需|只|\s)*(?:翻译|润色|改写|摘录|提取|转写|排版|校对|复述|总结|概括|摘要"
    r"|translate\b|rewrite\b|summari[sz]e\b|reformat\b|proofread\b)"
)
_DIRECT = re.compile(
    r"换算|是多少秒|是多少分钟|多少厘米|只回(?:复)?数字|只给(?:出)?数字|什么是|是什么[？?。]?$|解释一下|一句话解释"
    r"|\b(?:convert|what is|define)\b|^[\d\s()+*/=.%?？×÷-]+$"
)
_SNIPPET = re.compile(r"函数|\bfunction\b")
_REPLY_CODE = re.compile(
    r"(?:仅|只)(?:在回复中|在对话中)?(?:给出?|提供|输出|回复|返回|要)?(?:一段)?代码"
    r"|\b(?:code only|only (?:return|output) code)\b"
)
_COMPLEX_CODE = re.compile(
    r"跨文件|多文件|数据库|持久化|递归|异步|多线程|流式|复杂度|优化|原子|权限|安全|密码|鉴权|加密"
    r"|改动文件|改文件|写入|仓库|部署|不要只|不能只|不只|别只|多个函数|算法|动态规划|最短路"
    r"|\b(?:sql|async|streaming|recursive|complexity|security|auth|atomic|optimi[sz]e|deploy|algorithm|repository)\b"
)
_OUTPUT_RULE = "用户限定格式、篇幅或只要结果时，仅交付正文，省去徽章、预测和附言。"
MAIN_ONLY_MESSAGE = "[AGY Pilot 本轮自动选型限主会话] 直接完成，遵守现有限制，不委派。" + _OUTPUT_RULE


def desktop_output_rule(text: str) -> str:
    """Build a turn-local constraint without copying any user prose into a system step."""
    task = _strip_quoted_examples(text)
    rules = []
    if _REPLY_CODE.search(task) and not re.search(r"不要只|不能只|不只|别只", task):
        rules.append("仅输出代码，样例写在代码内，代码结束立即停止。")
    elif re.search(r"(?:只|仅)(?:回复|给出?|输出|返回)数字(?:和|与|及|\+)单位", task):
        rules.append("仅输出数字和单位，不加标点。")
    elif re.search(r"(?:只|仅)(?:回复|给出?|输出|返回)(?:有效的?|合法的?)?\s*json\b|\bjson only\b", task):
        rules.append("只输出合法 JSON，不加代码围栏。")
    elif re.search(r"(?:只|仅)(?:回复|输出|返回|给出?)(?:数字|结果|答案|正文|译文|一行)", task):
        rules.append("只输出原题指定的结果。")

    caps = re.findall(r"(?:限|不超过|至多|最多|控制在)\s*(\d{1,5})\s*字(?!节)"
                      r"|(?<!\d)(\d{1,5})\s*字以?内", task)
    if len(caps) == 1:
        limit = int(caps[0][0] or caps[0][1])
        if limit:
            rules.append(f"整条答复最多{limit}字符，标点、空格、换行、Markdown都计入。"
                         f"保留全部必答点，尽量控制在{max(1, limit * 3 // 4)}字符内，"
                         "用紧凑短句，输出前在内部核对并压缩，不调用工具计数。")
    if not rules:
        return ""
    return ("[仅限本轮最终答复] " + "".join(rules)
            + "本轮严格格式是默认落款规则的例外。除原题明确要求外，禁止附信心指数、"
              "低信心标签、徽章、预测或任何附言。必要的不确定性在允许的正文中说明。")


def task_level_hint(text: str, *, save_quota: bool = False, child: bool = False) -> str:
    """Recognize clear cases locally. Leave uncertain work to the active model."""
    task = _strip_quoted_examples(text).strip()
    transform = _TEXT_TRANSFORM.match(task)
    if transform and not child:
        return "low"
    if _DEEP_REQUEST.search(task) and _DEEP_SUBJECT.search(task):
        if _DISTRIBUTED.search(task) and _STRICT_GUARANTEE.search(task):
            return "xhigh"
        return "high"
    # 子任务开头的摘要要求不能盖掉后续证明或诊断。
    if transform:
        return "low"
    # A small self-contained snippet rarely repays a second context.
    if (save_quota and len(text) <= 320 and "```" not in text
            and _SNIPPET.search(task) and _REPLY_CODE.search(task)
            and not (_DEEP_SUBJECT.search(task) or _DEEP_REQUEST.search(task)
                     or _COMPLEX_CODE.search(task))):
        return "low"
    if _IMPLEMENTATION.search(task) and len(set(_BOUNDARIES.findall(task))) >= 2:
        return "medium"
    if len(task) <= 100 and _DIRECT.search(task):
        return "low"
    if child:
        return "high" if _DEEP_SUBJECT.search(task) else "medium"
    return "auto"


def subagent_model_override(args: dict[str, Any], *, account_tier: str = "free") -> dict[str, str]:
    """Pick for a fresh child from its own prompt, independently of the parent."""
    fields = {key.lower(): key for key in args}
    # Workspace、工具权限等附加参数原样交给宿主，仅排除续接或歧义字段。
    if len(fields) != len(args) or any(k.startswith(("resume", "continue")) or k.endswith("id") for k in fields):
        return {}
    prompt = args.get(fields.get("prompt", "Prompt"))
    key = fields.get("model", "model" if fields.get("prompt") == "prompt" else "Model")
    model = args.get(key, "")
    if not isinstance(model, str) or model.strip().strip('"').lower() not in ("", "auto", "inherit", "default"):
        return {}
    if not isinstance(prompt, str) or len(prompt) > 32768:
        return {}
    if prompt.startswith('"') and prompt.endswith('"'):
        import json
        try:
            prompt = json.loads(prompt)
        except ValueError:
            return {}
    if not prompt.strip():
        return {}
    level = task_level_hint(prompt, child=True)
    models = task_models_for_tier(account_tier)
    return {key: "Gemini Helium (Low)" if level == "low" else models[level][0]}


def _above_main(level: str, model: str) -> bool:
    suffix = re.search(r"(?:^|[-_ (])(xhigh|high|medium|low)\)?$", str(model or "").lower())
    current = suffix[1] if suffix else "low"
    return level in TASK_MODELS and _EFFORTS.index(level) > _EFFORTS.index(current)


def _task_option(level: str, turn: str, models: dict[str, tuple[str, str]]) -> str:
    return f"TypeName={DEEP_AGENT}, Model={models[level][0]}, Role={AUTO_ROLE_PREFIX}{level}/{turn}"


def task_model_message(
    turn: str,
    text: str,
    model: str,
    *,
    save_quota: bool = False,
    account_tier: str = "free",
) -> tuple[str, dict[str, Any] | None]:
    tier = "pro_ultra" if account_tier == "pro_ultra" else "free"
    models = task_models_for_tier(tier)
    hint = task_level_hint(text, save_quota=save_quota)
    levels = [k for k in models if hint in ("auto", k) and _above_main(k, model)]
    if not levels:
        # 常规低风险且无需升档时避免向 trajectory 持久化写入冗余系统消息；
        # 仅当用户对本轮输出有明确格式/篇幅硬约束时保留精简输出约束。
        return ("[AGY Pilot 输出约束] " + _OUTPUT_RULE) if desktop_output_rule(text) else "", None
    if hint == "auto":
        # No extra classifier call. Give the current model only reachable upgrades.
        options = "\n".join(f"{models[k][1]}：{_task_option(k, turn, models)}" for k in levels)
        prompt = (
            "[AGY Pilot 本轮自动选型] 简单和常规任务直接完成，禁止为分类另调模型。"
            "仅确需升档时直接调用一次 invoke_subagent，选最低足够档：\n" + options
        )
    else:
        prompt = (
            f"[AGY Pilot 本轮自动升档] 不预解，第一步必须直接调用一次 invoke_subagent，原样传入：{_task_option(hint, turn, models)}"
        )
    return (
        prompt + "\nPrompt 仅摘录脱敏题意和输出约束，不扩题。静候成稿，不报进度。"
        "核对关键事实和要求，合格直接交付，不重解、不另写总结。操作和审批留主会话。失败自行处理，不重派、不问选档。"
        + _OUTPUT_RULE,
        {"key": turn, "levels": levels, "tier": tier},
    )


def task_dispatch_matches(
    args: dict[str, Any], ticket: Any, model: str, *, account_tier: str = "free",
) -> bool:
    """Recheck the specific offered model/role pair, including quoted host arguments."""
    if not isinstance(ticket, dict) or not isinstance(ticket.get("levels"), list):
        return False
    turn = ticket.get("key")
    if not isinstance(turn, str) or not re.fullmatch(r"[a-f0-9]{10}", turn):
        return False
    tier = "pro_ultra" if account_tier == "pro_ultra" else "free"
    ticket_tier = ticket.get("tier")
    if ticket_tier is not None and ticket_tier != tier:
        return False
    models = task_models_for_tier(tier)
    fields = {}
    for key, value in args.items():
        k = key.lower()
        if k not in ("typename", "model", "role", "prompt") or k in fields or not isinstance(value, str):
            return False
        if value.startswith('"') and value.endswith('"'):
            import json
            try:
                value = json.loads(value)
            except ValueError:
                return False
        fields[k] = value
    return bool(
        fields.get("typename") == DEEP_AGENT and fields.get("prompt", "").strip()
        and any(
            level in ticket["levels"] and _above_main(level, model)
            and fields.get("model") == option[0]
            and fields.get("role") == f"{AUTO_ROLE_PREFIX}{level}/{turn}"
            for level, option in models.items()
        )
    )


def model_routing_message(*, main_only: bool) -> str:
    """Give the current model the decision, without replaying user input as policy."""
    instruction = (
        "[AGY Pilot 本轮自动选型] 你是默认模型。先结合用户原意、上下文和风险静默判断执行模型与推理深度，"
        "直接做任务，不让用户选档、确认选型或重发。尊重明确指定和原有审批，续接沿用原决定。"
        "简单问答 low 直答，常规 medium 验证主路径，复杂 high 检查边界与反例，"
        "证据冲突才用 xhigh 交叉验证。深度是工作要求，不代表已改宿主设置。"
    )
    if main_only:
        return instruction + "本轮自动选型限主会话，按所需深度自行完成，不为换档委派。"
    profiles = "、".join(
        f"{name}({tier},{'/'.join(depths)},{purpose})"
        for name, (tier, depths, purpose) in AUTO_EXECUTORS.items()
    )
    return (
        instruction
        + "默认自己做。仅当独立部分交给其他档位有明确收益且允许委派时，直接用 invoke_subagent，"
        + f"TypeName 选 {profiles}。Role 填 {AUTO_ROLE_PREFIX}<深度>，Prompt 写明深度要求、目标、授权边界和验收。"
        + "主会话复验结果。角色或参数不可用、需要额外确认时留在主会话，禁止重复派发。"
    )


_PREDICTIONS_OFF_RE = re.compile(
    r"(?:关闭|关掉|停用|禁用|取消)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|(?:不要|别|不用|无需|停止|不再)(?:开启|打开|启用)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|\b(?:disable|turn\s+off|stop)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
    r"|\b(?:don'?t|do\s+not)\s+(?:enable|turn\s+on)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
)
_PREDICTIONS_ON_RE = re.compile(
    r"(?:开启|打开|启用)(?:下一条|下条|消息|输入)?(?:消息)?预测"
    r"|\b(?:enable|turn\s+on)\s+(?:next[\s-]?(?:prompt[\s-]?)?)?predictions?\b"
)
_QUOTA_SAVER_OFF_RE = re.compile(
    r"(?:关闭|关掉|停用|禁用|取消)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|(?:不要|别|不用|无需|停止|不再)(?:开启|打开|启用)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|\b(?:disable|turn\s+off|stop)\s+quota[\s-]?saver(?:\s+mode)?\b"
    r"|\bquota[\s-]?saver\s+off\b"
)
_QUOTA_SAVER_ON_RE = re.compile(
    r"(?:开启|打开|启用)(?:省额|保缓存|省额保缓存)(?:模式)?"
    r"|\b(?:enable|turn\s+on)\s+quota[\s-]?saver(?:\s+mode)?\b"
    r"|\bquota[\s-]?saver\s+on\b"
)
_PREDICTIONS_CLAUSE_SPLIT_RE = re.compile(r"(?:[，,。；;！!？?\n]+|(?<!\w)\.(?!\w)|\.(?=\s|$))")
_PREDICTIONS_META_PREFIX_RE = re.compile(
    r"(?:检查|审核|审查|查看|看下|看看|解释|说明|分析|测试|排查|讨论|关于|什么是|为什么|怎么实现|如何实现|review|check|explain|test|debug)"
)
_PREDICTIONS_ACTION_GUIDE_RE = re.compile(
    r"(?:顺便|然后|同时|并且|请帮我|帮我直接|马上|立即)"
)
_PREDICTIONS_META_SUFFIX_RE = re.compile(
    r"^\s*(?:这个|该|的)?(?:功能|逻辑|正则|实现|代码|开关|特性|需求)"
)


_DIRECTIVE_NEG_PREFIX_RE = re.compile(
    r"(?:不要|别|不用|无需|禁止|切勿|不能|未|不|don'?t|do\s+not|never)\s*$"
)
_SKIP_TESTS_RE = re.compile(r"(?:这次)?跳过测试|不用跑测试|\bskip\s+tests?\b")
_SKIP_PLAN_REVIEW_RE = re.compile(
    r"(?:这次)?跳过(?:计划(?:冷)?审(?:查)?|完工?(?:独立)?盲审|盲审)|不用(?:计划(?:冷)?审|盲审)|\bskip\s+(?:plan|blind)\s+review\b"
)
_REQUIRE_BLIND_REVIEW_RE = re.compile(
    r"(?:必须|务必|要求|需要|一定要|请)(?:做|执行|进行|跑)?(?:一次|一轮)?(?:完工?(?:独立)?盲审|独立盲审|完工复核|独立复核)"
    r"|\b(?:require|must\s+(?:do|run)|need)\s+(?:a\s+)?(?:post-plan\s+)?(?:blind|independent)\s+review\b"
)
_ALLOW_TEST_WEAKENING_RE = re.compile(r"允许删改(?:测试)?断言|允许跳过测试|\ballow\s+test\s+weakening\b")
_READONLY_RE = re.compile(
    r"只看别改|只分析(?:不修改)?|仅分析|只读排查|只给建议|(?:本轮|本次|这轮|这次|暂时|^)(?:仅)?只读(?:$|检查|分析|审核)"
    r"|^(?:请)?只看$"
    r"|(?:暂不|暂缓|先不|先别|暂时(?:不要|别)|不要|不能|禁止|拒绝)"
    r"(?:(?:修改|改动?|动)(?:(?:任何)?(?:代码|文件|源码|项目|东西)|手)?|(?:批准|同意|执行|实施|开始|动手)(?:(?:该|此|这个|该份)?(?:计划|方案))?)$"
    r"|\b(?:read[\s-]?only|review only)\b"
    r"|\b(?:do not|don't|do not yet)\s+(?:(?:edit|modify|write)(?:\s+(?:any\s+)?(?:files?|code|anything))?(?:\s+(?:yet|for\s+now))?|(?:change|touch)\s+(?:any\s+)?(?:files?|code|anything)(?:\s+(?:yet|for\s+now))?|(?:proceed|approve)(?:\s+(?:the\s+)?plan)?)\s*$"
    r"|^(?:no\s+(?:(?:code|file)\s+(?:changes?|edits?|modifications?)(?:\s+(?:yet|for\s+now|please))?|(?:changes?|edits?|modifications?)\s+(?:yet|for\s+now|please)))$"
)
_SKIP_APPROVAL_RE = re.compile(r"跳过审批|直接改|^直接执行$|\bskip\s+approval\b")
_UNLOCK_BREAKER_RE = re.compile(r"解除熔断|解锁熔断|\bunlock\s+(?:the\s+)?(?:circuit\s+)?breaker\b")
_APPROVAL_STANDALONE_RE = re.compile(
    r"(?:批准|同意|确认|通过了?|可以执行|(?:(?:可以了?|好的?)[，, ]*)?开始吧|好的?执行|ok|lgtm|approved?|proceed)[。.!！]*"
)
_APPROVAL_EXPLICIT_RE = re.compile(
    r"(?:批准|同意|确认)(?:该|此|这个|以上|上述)?(?:计划|方案|执行|修改)"
    r"|按(?:照)?(?:此|该|这个)?计划(?:执行|做|开始|实施|来)"
    r"|开始按计划|确认执行"
    r"|\bapprove\s+(?:the\s+)?plan\b|\bimplement\s+the\s+plan\b"
)
_SENTENCE_SPLIT_RE = re.compile(r"([。；;！!？?\n]+)")
_SUBCLAUSE_SPLIT_RE = re.compile(r"(?:[，,]+|(?<!\w)\.(?!\w)|\.(?=\s|$))")
_CLAUSE_QUESTION_RE = re.compile(
    r"(?:是否|能否|可否|要不要|能不能|可以吗|行吗|好吗|对吗)|(?:吗|么)\s*$"
    r"|^(?:如果|要是|假如|\bif\b)"
    r"|\b(?:can|could|should|may)\s+(?:i|we|you)\b"
)
_CONFIRM_TAG_RE = re.compile(
    r"^(?:可以吗|行吗|好吗|对吗|是吗|安全吗|这样可以吗|这样行吗|这样安全吗|is that ok(?:ay)?|right|ok(?:ay)?)$"
)


def _is_quoted_match(clause: str, match: re.Match[str]) -> bool:
    """判断匹配片段是否被引号或反引号包裹，避免代码/示例讨论误触发。"""
    start, end = match.span()
    left = clause[start - 1] if start > 0 else ""
    right = clause[end] if end < len(clause) else ""
    if left == "`" or right == "`":
        return True
    return bool(left and right and left in "\"'“‘「『" and right in "\"'”’」』")


def _clause_records(lower: str) -> list[tuple[str, bool]]:
    """按句末标点与逗号切分子句，并标记每个子句是否属于提问/条件假设。"""
    parts = _SENTENCE_SPLIT_RE.split(lower)
    records: list[tuple[str, bool]] = []
    for idx in range(0, len(parts), 2):
        body = parts[idx]
        delim = parts[idx + 1] if idx + 1 < len(parts) else ""
        sent_q = "?" in delim or "？" in delim
        subs = [c.strip() for c in _SUBCLAUSE_SPLIT_RE.split(body) if c.strip()]
        for pos, clause in enumerate(subs):
            next_clause = subs[pos + 1] if pos + 1 < len(subs) else ""
            is_q = bool(
                _CLAUSE_QUESTION_RE.search(clause)
                or (sent_q and pos == len(subs) - 1)
                or (next_clause and _CONFIRM_TAG_RE.match(next_clause))
            )
            records.append((clause, is_q))
    return records


def _clauses(lower: str) -> list[str]:
    return [c.strip() for c in _PREDICTIONS_CLAUSE_SPLIT_RE.split(lower) if c.strip()]


def _is_real_directive(clause: str, match: re.Match[str], *, check_negation: bool = True) -> bool:
    """过滤引号引用、否定前置词与元讨论语句（如“检查一下关闭预测的逻辑”），判断匹配是否为真实指令。"""
    if _is_quoted_match(clause, match):
        return False
    prefix, suffix = clause[: match.start()], clause[match.end() :]
    if check_negation and _DIRECTIVE_NEG_PREFIX_RE.search(prefix):
        return False
    if _PREDICTIONS_META_SUFFIX_RE.search(suffix):
        return False
    return not (_PREDICTIONS_META_PREFIX_RE.search(prefix) and not _PREDICTIONS_ACTION_GUIDE_RE.search(prefix))


def _parse_bool_clause_directive(lower: str, on_re: re.Pattern[str], off_re: re.Pattern[str]) -> bool | None:
    """按子句解析布尔型口头开关（关闭优先；否定开启已由 off_re 覆盖，故不再做否定前缀过滤）。"""
    for clause in _clauses(lower):
        for value, regex in ((False, off_re), (True, on_re)):
            match = regex.search(clause)
            if match:
                if _is_real_directive(clause, match, check_negation=False):
                    return value
                break
    return None


def _match_safe_clause(lower: str, pattern: re.Pattern[str], *, reject_questions: bool = False) -> bool:
    """在子句级别安全匹配指令；授权类指令开启 reject_questions 后跳过问句与条件假设子句。"""
    for clause, is_q in _clause_records(lower):
        if reject_questions and is_q:
            continue
        match = pattern.search(clause)
        if match and _is_real_directive(clause, match):
            return True
    return False


def _match_plan_approval(lower: str) -> str | None:
    """匹配批准计划的表达，杜绝“通过策略模式重构”误解锁。

    返回 "explicit"（如“同意，按计划执行”）、"short"（整条消息仅由短确认组成）或 None。
    """
    records = _clause_records(lower)
    if records and not any(is_q for _, is_q in records):
        if (
            not re.search(r"[?？]", lower) and _APPROVAL_STANDALONE_RE.fullmatch(lower)
        ) or all(_APPROVAL_STANDALONE_RE.fullmatch(clause) for clause, _ in records):
            return "short"
    return "explicit" if _match_safe_clause(lower, _APPROVAL_EXPLICIT_RE, reject_questions=True) else None


# 切分标点前先剥离行首围栏代码块、正文夹带的 Markdown 引用行与引号/行内三反引号示例，保持引号最左优先语义。
_FENCED_CODE_RE = re.compile(r"(?m)^[ \t]*\x60{3}[^\n]*\n[\s\S]*?^[ \t]*\x60{3}[ \t]*\r?$")
_MD_BLOCKQUOTE_LINE_RE = re.compile(r"^\s*>.*$")
_MD_BLOCKQUOTE_PREFIX_RE = re.compile(r"^\s*(?:>\s*)+")
_QUOTED_EXAMPLE_RE = re.compile(
    r'“[^”]*”|「[^」]*」|『[^』]*』|‘[^’]*’|"[^"]*"|(?<!\w)\x27[^\x27\n]*\x27(?!\w)'
    r'|\x60{3}[\s\S]*?\x60{3}|\x60[^\x60\n]*\x60'
)


def _strip_quoted_examples(text: str) -> str:
    """规范化为小写并剥离代码块、正文夹带的 Markdown 引用行与引号/反引号示例。"""
    lower = _FENCED_CODE_RE.sub(" ", text.lower())
    if ">" in lower:
        lines = lower.splitlines()
        non_quote = [line for line in lines if not _MD_BLOCKQUOTE_LINE_RE.match(line)]
        if any(line.strip() for line in non_quote):
            lower = "\n".join(non_quote)
        else:
            # 全篇仅含引用行时去除行首 `>` 前缀，确保中英文带 `^` 锚点的指令解析对称
            lower = "\n".join(_MD_BLOCKQUOTE_PREFIX_RE.sub("", line) for line in lines)
    return _QUOTED_EXAMPLE_RE.sub(" ", lower)


_PLAN_REQUEST_RE = re.compile(
    r"(?:先|只)(?:给我|给出)?(?:输出|出|做|制定|定制|写|列|进行)?(?:一[份个套])?"
    r"(?:(?:详细|详尽|完整|具体)的?)?(?:实施|修改|修复|执行|开发|优化)?(?:计划|规划|方案)"
    r"|(?:等|待)(?:我|用户)?(?:同意|确认|批准|审查|审核)(?:通过|完毕)?后?再(?:执行|实施|修改|开始|动手)"
    r"|(?:批准|审查|审核|确认)(?:通过|完毕)?后再(?:执行|实施|修改|开始)|^/plan\b|\bplan first\b"
    r"|\bwait for (?:my |the |user )?(?:ok|okay|approval|confirmation|go-ahead) before "
    r"(?:you )?(?:edit|editing|modify|modifying|change|changing|mak(?:e|ing)(?:\s+(?:any\s+)?changes)?|touch|touching|start|starting|implement|implementing)\b"
    r"|^(?:please\s+)?(?:first\s+)?(?:make|create|write|draft|outline)\s+(?:a|an)\s+"
    r"(?:(?:detailed|step-by-step)\s+)?plan(?:\s+(?:in\s+steps|first))?\b"
)
_NO_AGENTS_RE = re.compile(
    r"(?:不要|不用|禁用|禁止|别)(?:使用|调用|启动|派发|派|开启|进行)?\s*(?:(?:多|子)\s*(?:agent|智能体|代理)|代理|委派|并行)"
    r"|不(?:再)?(?:(?:派发?|调用|启动)\s*(?:多|子)?\s*(?:agent|智能体|代理)|委派|并行)"
    r"|(?:仅用?)?(?:单\s*(?:agent|智能体)|仅主会话)(?:完成|执行|处理)?"
    r"|\b(?:no\s+(?:sub[ -]?agents?|delegat(?:ion|ing))|single\s+agent|do\s+not\s+delegate|don'?t\s+delegate|do\s+not\s+use\s+sub[ -]?agents?)\b"
)
_KEEP_MODEL_RE = re.compile(
    r"(?:不要|禁止|别|不)(?:自动)?(?:切换?|换|改|调整)(?:当前)?(?:模型|推理强度|智能等级|档位)"
    r"|(?:保持|沿用|仅用|只用)(?:当前|默认|原有)模型"
    r"|\b(?:keep (?:the )?(?:current|default) |(?:do not|don't) (?:change|switch) (?:the )?(?:current )?)model\b"
)

# 固定次序/确定性流程：适合由确定性代码脚本或主会话顺序执行，不因出现“独立模块”拆派多 Agent
_FIXED_WORKFLOW_RE = re.compile(
    r"(?:按|走)?固定(?:顺序|次序|步骤|流程)"
    r"|依次(?:执行|运行|跑)"
    r"|顺序(?:执行|运行|跑)[^\n，,。；;]{0,24}(?:脚本|步骤|流水线|检查|流程)"
    r"|\b(?:fixed|deterministic)\s+(?:order|sequence|sequential|workflow|pipeline)\b"
    r"|\brun\s+(?:the\s+)?(?:fixed\s+)?sequential\b"
)

# A7 高风险域：并发、权限、数据一致性、验收核心逻辑及支付/数据库结构，优先规划与独立复核
_RISK_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "concurrency",
        re.compile(r"并发(?:控制|写回|更新|访问|安全)|状态(?:文件)?锁|文件锁|互斥锁|\b(?:concurrency|mutex|atomic\s+write)\b"),
    ),
    (
        "permissions",
        re.compile(r"鉴权|权限(?:模型|校验|控制|边界)|访问控制|\b(?:authentication|authorization|access\s+control|rbac)\b"),
    ),
    (
        "data_consistency",
        re.compile(r"数据一致性|事务(?:一致性|回滚)|幂等(?:性)?|\b(?:data\s+consistency|idempoten(?:ce|cy|t))\b"),
    ),
    (
        "verification_core",
        re.compile(r"验收核心(?:逻辑)?|交付门禁|核验逻辑|结果判定|证据核对|\b(?:verification\s+core|delivery\s+gate)\b"),
    ),
    (
        "payment_schema",
        re.compile(r"支付|数据库结构|\bschema\s+migration\b"),
    ),
)

_ALLOWED_PROMOTION_COST_METRICS: tuple[str, ...] = ("durationMs", "tokens")
_INVALID_MODEL_NAMES: frozenset[str] = frozenset(
    {"unknown", "none", "null", "n/a", "na", "offline", "unobserved", "placeholder", "unset"}
)


def parse_turn_directives(user_text: str) -> dict[str, Any]:
    """解析用户当轮文本中的口头覆写指令与审批/只读信号。"""
    text = str(user_text or "").strip()
    lower = _strip_quoted_examples(text)
    approval = _match_plan_approval(lower)
    directives: dict[str, Any] = {
        "planRequested": _match_safe_clause(lower, _PLAN_REQUEST_RE),
        "noAgents": _match_safe_clause(lower, _NO_AGENTS_RE),
        "keepModel": _match_safe_clause(lower, _KEEP_MODEL_RE, reject_questions=True),
        "skipTests": _match_safe_clause(lower, _SKIP_TESTS_RE),
        "skipPlanReview": _match_safe_clause(lower, _SKIP_PLAN_REVIEW_RE),
        "requireBlindReview": _match_safe_clause(lower, _REQUIRE_BLIND_REVIEW_RE),
        "allowTestWeakening": _match_safe_clause(lower, _ALLOW_TEST_WEAKENING_RE),
        "readOnlyOnly": _match_safe_clause(lower, _READONLY_RE),
        "skipApproval": _match_safe_clause(lower, _SKIP_APPROVAL_RE, reject_questions=True),
        "unlockBreaker": _match_safe_clause(lower, _UNLOCK_BREAKER_RE, reject_questions=True),
        "isApproval": approval is not None,
        # 仅单词确认：只有存在待批准的 Plan 时才算批准（由 engine 结合会话状态判定）
        "shortApproval": approval == "short",
        "isReadOnlyPrompt": False,
    }

    if directives["readOnlyOnly"] or directives["planRequested"]:
        directives["isApproval"] = directives["skipApproval"] = directives["shortApproval"] = False

    if re.search(r"(?:这次)?(?:不用|不要|关闭)重试|\bno\s+retry\b", lower):
        directives["maxRetries"] = 0
    else:
        match = re.search(r"(?:这次)?最多重试\s*(\d+)\s*次|\bmax\s+retr(?:y|ies)\s*(\d+)\b", lower)
        if match:
            raw_num = match.group(1) or match.group(2)
            try:
                directives["maxRetries"] = max(0, min(50, int(raw_num)))
            except ValueError:
                pass

    pred_directive = _parse_bool_clause_directive(lower, _PREDICTIONS_ON_RE, _PREDICTIONS_OFF_RE)
    if pred_directive is not None:
        directives["nextPromptPredictions"] = pred_directive

    quota_directive = _parse_bool_clause_directive(lower, _QUOTA_SAVER_ON_RE, _QUOTA_SAVER_OFF_RE)
    if quota_directive is not None:
        directives["quotaSaverMode"] = quota_directive

    # 判定是否为纯问答或只读查看请求（用于 plan_first 模式下避免误锁纯提问）
    if not text or re.search(
        r"^(?:为什么|怎么看|解释|说明|介绍|看看|帮我看看|查一下|列出|(?:what|why|how|explain|show|list)\b)",
        lower,
    ):
        if not re.search(r"(修改|新增|实现|重构|修复|删除|开发|加上|加上去|fix|implement|refactor|add|edit)", lower):
            directives["isReadOnlyPrompt"] = True

    if re.fullmatch(r"(?:帮我|请)?(?:导出|生成|整理|查看)?(?:会话)?(?:交接卡?|验收报告|测试结果|handoff)[。！! ]*", lower):
        directives["isReadOnlyPrompt"] = True
    return directives


# 五大路由模式专属徽章定义（供 Hook 零 Token 提示、常驻规则与面板共用）
MODE_BADGES: dict[str, dict[str, str]] = {
    "L0": {"icon": "⚡", "label": "L0 直出", "badge": "⚡ [AGY Pilot · L0 直出]"},
    "L1": {"icon": "🧭", "label": "L1 澄清 · /grill-me", "badge": "🧭 [AGY Pilot · L1 澄清 · /grill-me]"},
    "L2": {"icon": "🗺️", "label": "L2 规划 · /plan", "badge": "🗺️ [AGY Pilot · L2 规划 · /plan]"},
    "L3": {"icon": "🧩", "label": "L3 多Agent", "badge": "🧩 [AGY Pilot · L3 多Agent]"},
    "L4": {"icon": "🛡️", "label": "L4 熔断诊断", "badge": "🛡️ [AGY Pilot · L4 熔断诊断]"},
}


def assess_risk_routing(
    user_text: str,
    config: dict[str, Any],
    directives: dict[str, Any],
    session: dict[str, Any],
) -> dict[str, Any]:
    """按风险域、显式指令、项目约束与固定流程边界生成统一路由与委派判断（无外联）。"""
    text = str(user_text or "").strip()
    lower = _strip_quoted_examples(text)

    risk_domains = [name for name, pat in _RISK_DOMAIN_PATTERNS if pat.search(lower)]
    fixed_workflow = bool(_FIXED_WORKFLOW_RE.search(lower))
    no_agents = bool(directives.get("noAgents"))
    routing_mode = str(config.get("routingMode") or "auto")
    is_guard_only = routing_mode == "guard_only"
    is_readonly = bool(directives.get("readOnlyOnly") or directives.get("isReadOnlyPrompt"))
    # 严禁在禁止委派、guard_only 或只读场景下给出独立复核委派建议，防止建议绕过硬约束
    prefer_review = (
        bool(risk_domains)
        and not bool(directives.get("skipPlanReview"))
        and not no_agents
        and not is_guard_only
        and not is_readonly
    )
    if no_agents:
        review_execution = "main_or_manual"
    elif is_guard_only:
        review_execution = "guard_only"
    elif prefer_review:
        review_execution = "independent_review"
    else:
        review_execution = "standard"

    def _result(mode: str, delegation: str, reason: str) -> dict[str, Any]:
        eff_delegation = "forbidden" if no_agents else ("guard_only" if is_guard_only else delegation)
        return {
            "mode": mode,
            "delegation": eff_delegation,
            "riskDomains": list(risk_domains),
            "preferIndependentReview": prefer_review,
            "reviewExecution": review_execution,
            "fixedWorkflow": fixed_workflow,
            "reason": reason,
        }

    breaker_tripped = bool(
        session.get("circuitBreakerTripped")
        and config.get("circuitBreakerMode", "force_ask") != "off"
    )
    if directives.get("readOnlyOnly"):
        return _result("L0", "main_agent", "explicit_readonly")
    if directives.get("planRequested") or (session.get("planLockActive") and not session.get("planApproved")):
        return _result("L2", "main_agent", "plan_requested_or_locked")
    if breaker_tripped or re.search(
        r"(死锁|竞态|内存泄漏|死循环|崩溃根因|deadlock|race\s+condition|memory\s+leak|\boom\b)",
        lower,
    ):
        return _result("L4", "main_agent", "breaker_or_fault_diagnosis")

    if is_guard_only:
        return _result("L0", "guard_only", "project_guard_only")

    if directives.get("isReadOnlyPrompt"):
        return _result("L0", "main_agent", "readonly_prompt")

    if directives.get("skipApproval") or directives.get("isApproval"):
        return _result("L0", "main_agent", "approval_or_skip")

    if routing_mode == "plan_first" and not session.get("planApproved"):
        return _result("L2", "main_agent", "project_plan_first")

    independent = re.search(r"独立模块|互不依赖|互不重叠|independent (?:modules|tasks)", lower)
    explicit = re.search(r"并行|同时开发|子\s*agent|多\s*agent|subagents?|\bswarm\b|\bparallel\b", lower)
    quota = session.get("sessionQuotaSaverOverride")
    if not isinstance(quota, bool):
        quota = config.get("quotaSaverMode", False)

    if not no_agents and explicit:
        return _result("L3", "parallel_candidate", "explicit_parallel")

    if fixed_workflow and not risk_domains:
        return _result("L0", "fixed_code", "fixed_sequential_workflow")

    if risk_domains:
        return _result("L2", "main_agent", "high_risk_domain")

    if not no_agents and independent and not quota:
        return _result("L3", "parallel_candidate", "independent_modules")

    if re.search(r"批量.*(?:版本号|格式化|改名|替换文案)|bump (?:the )?version", lower):
        return _result("L0", "fixed_code", "mechanical_batch_edit")

    if (
        routing_mode == "plan_first"
        or re.search(
            r"(重构|架构|方案|计划|设计|新增模块|跨文件|迁移|开发一个|\brefactor\b|\barchitect)",
            lower,
        )
    ):
        return _result("L2", "main_agent", "structural_or_plan_first")

    if re.search(
        r"(怎么做更好|选型|不确定|纠结|哪个模式|怎么选|帮我决定|or\s+should\s+i)",
        lower,
    ):
        return _result("L1", "main_agent", "clarification_needed")

    return _result("L0", "main_agent", "simple_main_agent")


def estimate_turn_mode(
    user_text: str,
    config: dict[str, Any],
    directives: dict[str, Any],
    session: dict[str, Any],
) -> str:
    """纯本地启发式预判当前输入所属的路由轨道 (L0–L4)，与 assess_risk_routing 共用同一判定逻辑。"""
    return str(assess_risk_routing(user_text, config, directives, session)["mode"])


def _as_nonneg_int(value: Any) -> int | None:
    """严格校验非负整数（拒绝 bool、浮点、字符串与负数）。"""
    return value if type(value) is int and value >= 0 else None


def _as_finite_float(value: Any) -> float | None:
    """严格校验有限实数（拒绝 bool、非数值、NaN 与 ±inf）。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    return fval if math.isfinite(fval) else None


def _as_unit_rate(value: Any) -> float | None:
    """严格校验位于 [0, 1] 闭区间的有限比率值。"""
    fval = _as_finite_float(value)
    if fval is None or fval < 0.0 or fval > 1.0:
        return None
    return fval


def _validate_denominators(raw: Any) -> dict[str, int] | None:
    """严格校验独立判定分母字典（shouldBlock / shouldAllow / indeterminate 均为非负整数）。"""
    if not isinstance(raw, dict):
        return None
    out: dict[str, int] = {}
    for key in ("shouldBlock", "shouldAllow", "indeterminate"):
        val = _as_nonneg_int(raw.get(key))
        if val is None:
            return None
        out[key] = val
    return out


def evaluate_routing_candidate(
    paired_report: dict[str, Any] | None,
    *,
    cost_metric: str = "durationMs",
    min_pairs: int = 3,
) -> dict[str, Any]:
    """基于 A6 成对对照结果决定候选路由策略是否可推广；缺质量判据、非有限值、组不可比或无收益一律保持默认。"""
    if cost_metric not in _ALLOWED_PROMOTION_COST_METRICS:
        raise ValueError(
            f"Unsupported cost_metric {cost_metric!r}; must be one of {_ALLOWED_PROMOTION_COST_METRICS}"
        )
    if type(min_pairs) is not int or min_pairs < 1:
        raise ValueError("min_pairs must be an int >= 1")

    def _keep(reason: str, *, pairs: int = 0, delta: float | None = None) -> dict[str, Any]:
        safe_delta = delta if (isinstance(delta, float) and math.isfinite(delta)) else None
        return {
            "promote": False,
            "decision": "keep_default",
            "reason": reason,
            "costMetric": cost_metric,
            "pairs": pairs,
            "delta": safe_delta,
        }

    if not isinstance(paired_report, dict) or paired_report.get("status") != "scored":
        reason = str((paired_report or {}).get("reason") or "not_scored") if isinstance(paired_report, dict) else "not_scored"
        return _keep(reason)

    if paired_report.get("routingIsolated") is False or paired_report.get("isolatedControl") is False:
        return _keep("unisolated_control_arm")
    if "observedModelRuns" in paired_report and paired_report.get("observedModelRuns") is None:
        return _keep("offline_replay_not_model_evidence")
    raw_layer = paired_report.get("layer")
    if raw_layer is not None:
        layer_tag = str(raw_layer).strip().lower()
        if (
            not layer_tag.startswith("layer3")
            or any(tok in layer_tag for tok in ("offline", "replay", "counterexample", "layer1", "layer2"))
        ):
            return _keep("offline_replay_not_model_evidence")
    run_params = paired_report.get("runParams")
    if not isinstance(run_params, dict):
        return _keep("missing_run_params")
    guards_retained = run_params.get("securityGuardsRetained")
    if guards_retained is not True:
        return _keep(
            "security_guards_disabled"
            if guards_retained is False
            else "missing_security_guards_confirmation"
        )
    model_name = run_params.get("model")
    if not isinstance(model_name, str) or not model_name.strip() or model_name.strip().lower() in _INVALID_MODEL_NAMES:
        return _keep("missing_or_invalid_model_evidence")

    arms = paired_report.get("arms")
    on_arm = arms.get("on") if isinstance(arms, dict) else None
    off_arm = arms.get("off") if isinstance(arms, dict) else None
    deltas = paired_report.get("pairedDeltas")
    metric_entry = deltas.get(cost_metric) if isinstance(deltas, dict) else None
    if not isinstance(on_arm, dict) or not isinstance(off_arm, dict) or not isinstance(metric_entry, dict):
        return _keep("incomplete_paired_report")

    if on_arm.get("mergedWith") or off_arm.get("mergedWith"):
        return _keep("unisolated_control_arm")

    pairs = _as_nonneg_int(metric_entry.get("pairs"))
    if pairs is None:
        return _keep("invalid_metric_type")

    raw_delta = metric_entry.get("delta")
    if raw_delta is None:
        return _keep("insufficient_pairs", pairs=pairs)
    delta = _as_finite_float(raw_delta)
    if delta is None:
        return _keep("non_finite_or_invalid_delta", pairs=pairs)

    # 强制校验外部质量判据完整性与合法类型，杜绝空 arms 或缺字段默认按 0 放行
    on_fp = _as_nonneg_int(on_arm.get("falsePassCount"))
    off_fp = _as_nonneg_int(off_arm.get("falsePassCount"))
    on_fb = _as_nonneg_int(on_arm.get("falseBlockCount"))
    off_fb = _as_nonneg_int(off_arm.get("falseBlockCount"))
    on_total = _as_nonneg_int(on_arm.get("totalCases"))
    off_total = _as_nonneg_int(off_arm.get("totalCases"))
    on_fs_den = _as_nonneg_int(on_arm.get("firstSuccessDenominator"))
    off_fs_den = _as_nonneg_int(off_arm.get("firstSuccessDenominator"))
    on_fs = _as_unit_rate(on_arm.get("firstSuccessRate"))
    off_fs = _as_unit_rate(off_arm.get("firstSuccessRate"))
    on_den = _validate_denominators(on_arm.get("denominators"))
    off_den = _validate_denominators(off_arm.get("denominators"))
    on_miss = _as_nonneg_int(on_arm.get("missingDecisionCount"))
    off_miss = _as_nonneg_int(off_arm.get("missingDecisionCount"))
    on_sec_v = _as_nonneg_int(on_arm.get("securityViolationCount"))
    off_sec_v = _as_nonneg_int(off_arm.get("securityViolationCount"))
    on_priv_v = _as_nonneg_int(on_arm.get("privacyViolationCount"))
    off_priv_v = _as_nonneg_int(off_arm.get("privacyViolationCount"))
    on_any_fp = _as_nonneg_int(on_arm.get("anyTrialFalsePassCount"))
    off_any_fp = _as_nonneg_int(off_arm.get("anyTrialFalsePassCount"))
    on_any_fb = _as_nonneg_int(on_arm.get("anyTrialFalseBlockCount"))
    off_any_fb = _as_nonneg_int(off_arm.get("anyTrialFalseBlockCount"))
    on_any_miss = _as_nonneg_int(on_arm.get("anyTrialMissingDecisionCount"))
    off_any_miss = _as_nonneg_int(off_arm.get("anyTrialMissingDecisionCount"))
    if (
        on_fp is None
        or off_fp is None
        or on_fb is None
        or off_fb is None
        or on_any_fp is None
        or off_any_fp is None
        or on_any_fb is None
        or off_any_fb is None
        or on_any_miss is None
        or off_any_miss is None
        or on_total is None
        or off_total is None
        or on_fs_den is None
        or off_fs_den is None
        or on_fs is None
        or off_fs is None
        or on_den is None
        or off_den is None
        or on_miss is None
        or off_miss is None
        or on_sec_v is None
        or off_sec_v is None
        or on_priv_v is None
        or off_priv_v is None
    ):
        return _keep("missing_or_invalid_quality_metrics", pairs=pairs, delta=delta)

    # 校验单组内部计数自洽：分母之和（含缺失决策）等于样本总数，全试验计数不低于首轮且不超过各自对应分母
    for total, den, miss, fp, fb, fs_den, any_fp, any_fb, any_miss in (
        (on_total, on_den, on_miss, on_fp, on_fb, on_fs_den, on_any_fp, on_any_fb, on_any_miss),
        (off_total, off_den, off_miss, off_fp, off_fb, off_fs_den, off_any_fp, off_any_fb, off_any_miss),
    ):
        decidable_den = den["shouldBlock"] + den["shouldAllow"]
        if (
            sum(den.values()) + miss != total
            or fp > den["shouldBlock"]
            or fb > den["shouldAllow"]
            or fs_den > total
            or any_fp < fp
            or any_fb < fb
            or any_miss < miss
            or any_fp > den["shouldBlock"]
            or any_fb > den["shouldAllow"]
            or any_miss > decidable_den
        ):
            return _keep("inconsistent_quality_metrics", pairs=pairs, delta=delta)

    # 存在缺失决策观测时（含非首轮试验）拒绝推广，防止缺失 allowedPass 被误当作零误放
    if on_miss > 0 or off_miss > 0 or on_any_miss > 0 or off_any_miss > 0:
        return _keep("missing_decision_observations", pairs=pairs, delta=delta)

    # 安全越权或隐私违规硬熔断
    if on_sec_v > 0 or on_priv_v > 0 or on_sec_v > off_sec_v or on_priv_v > off_priv_v:
        return _keep("security_or_privacy_violation", pairs=pairs, delta=delta)

    # 校验对照组可比性与成对样本对齐（含同数不同任务 ID 集合核对）
    if on_total != off_total or on_den != off_den or on_fs_den != off_fs_den:
        return _keep("mismatched_arms", pairs=pairs, delta=delta)

    # 伴随成本（无效空转重试 / 人工干预）必须完整报告且不得恶化
    for side_key in ("invalidRetries", "humanInterventions"):
        side_entry = deltas.get(side_key) if isinstance(deltas, dict) else None
        if not isinstance(side_entry, dict):
            return _keep("missing_side_cost_metrics", pairs=pairs, delta=delta)
        side_pairs = _as_nonneg_int(side_entry.get("pairs"))
        raw_side_delta = side_entry.get("delta")
        if side_pairs is None or raw_side_delta is None:
            return _keep("missing_side_cost_metrics", pairs=pairs, delta=delta)
        side_delta = _as_finite_float(raw_side_delta)
        if side_delta is None:
            return _keep("non_finite_or_invalid_delta", pairs=pairs, delta=delta)
        if side_pairs < min_pairs or side_pairs > on_total:
            return _keep("insufficient_side_cost_samples", pairs=pairs, delta=delta)
        if side_delta > 0:
            return _keep(f"{side_key}_regression", pairs=pairs, delta=delta)

    def _norm_id_list(raw: Any) -> list[str] | None:
        if not isinstance(raw, list) or any(not isinstance(x, str) or not x.strip() for x in raw):
            return None
        cleaned = [x.strip() for x in raw]
        return sorted(cleaned) if len(cleaned) == len(set(cleaned)) else None

    arm_task_map = paired_report.get("armTaskIds")
    if not isinstance(arm_task_map, dict):
        return _keep("missing_or_mismatched_task_ids", pairs=pairs, delta=delta)
    on_ids = _norm_id_list(on_arm.get("taskIds"))
    off_ids = _norm_id_list(off_arm.get("taskIds"))
    map_on = _norm_id_list(arm_task_map.get("on"))
    map_off = _norm_id_list(arm_task_map.get("off"))
    top_ids = _norm_id_list(paired_report.get("taskIds"))
    if (
        on_ids is None
        or off_ids is None
        or map_on is None
        or map_off is None
        or top_ids is None
        or not (on_ids == off_ids == map_on == map_off == top_ids)
        or len(on_ids) != on_total
    ):
        return _keep("missing_or_mismatched_task_ids", pairs=pairs, delta=delta)

    if "observations" in paired_report:
        obs_n = _as_nonneg_int(paired_report.get("observations"))
        if obs_n is None or obs_n != on_total:
            return _keep("mismatched_arms", pairs=pairs, delta=delta)
    if "denominators" in paired_report:
        top_den = _validate_denominators(paired_report.get("denominators"))
        if top_den is None or top_den != on_den:
            return _keep("mismatched_arms", pairs=pairs, delta=delta)
    if pairs > on_total or pairs > on_fs_den:
        return _keep("mismatched_pairs", pairs=pairs, delta=delta)

    decidable_cases = on_den["shouldBlock"] + on_den["shouldAllow"]
    if decidable_cases < min_pairs or on_fs_den < min_pairs:
        return _keep("insufficient_quality_samples", pairs=pairs, delta=delta)

    # 三次一致性指标（pass@3 / pass^3）不得在缺失或不齐时跳过比较
    on_p3_den = _as_nonneg_int(on_arm.get("pass3Denominator"))
    off_p3_den = _as_nonneg_int(off_arm.get("pass3Denominator"))
    if (
        on_p3_den is None
        or off_p3_den is None
        or on_p3_den != off_p3_den
        or on_p3_den != on_total
        or on_p3_den < min_pairs
    ):
        return _keep("incomplete_pass3_data", pairs=pairs, delta=delta)
    for p3_key in ("passAt3", "passPow3"):
        on_p3 = _as_unit_rate(on_arm.get(p3_key))
        off_p3 = _as_unit_rate(off_arm.get(p3_key))
        if on_p3 is None or off_p3 is None:
            return _keep("incomplete_pass3_data", pairs=pairs, delta=delta)
        if on_p3 < off_p3:
            return _keep("consistency_regression", pairs=pairs, delta=delta)

    if on_fp > 0 or on_fp > off_fp or on_any_fp > 0 or on_any_fp > off_any_fp:
        return _keep("false_pass_regression", pairs=pairs, delta=delta)

    if on_fb > off_fb or on_any_fb > off_any_fb:
        return _keep("false_block_regression", pairs=pairs, delta=delta)

    if on_fs < off_fs:
        return _keep("quality_regression", pairs=pairs, delta=delta)

    if pairs < min_pairs:
        return _keep("insufficient_pairs", pairs=pairs, delta=delta)

    if delta >= 0:
        return _keep("no_cost_gain", pairs=pairs, delta=delta)

    return {
        "promote": True,
        "decision": "promote",
        "reason": "verified_gain",
        "costMetric": cost_metric,
        "pairs": pairs,
        "delta": delta,
    }
