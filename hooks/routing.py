"""Host-specific prompts and mode estimates. No external model calls."""
from __future__ import annotations

import re
from typing import Any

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
_SKIP_PLAN_REVIEW_RE = re.compile(r"(?:这次)?跳过计划(?:冷)?审(?:查)?|不用计划(?:冷)?审|\bskip\s+plan\s+review\b")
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
    r"(?:不要|不用|禁用|禁止|别)(?:使用|调用|启动|派发|开启)?\s*(?:(?:多|子)\s*(?:agent|智能体|代理)|并行)"
    r"|\b(?:no sub[ -]?agents?|single agent|do not delegate|do not use sub[ -]?agents?)\b"
)


def parse_turn_directives(user_text: str) -> dict[str, Any]:
    """解析用户当轮文本中的口头覆写指令与审批/只读信号。"""
    text = str(user_text or "").strip()
    lower = _strip_quoted_examples(text)
    approval = _match_plan_approval(lower)
    directives: dict[str, Any] = {
        "planRequested": _match_safe_clause(lower, _PLAN_REQUEST_RE),
        "noAgents": _match_safe_clause(lower, _NO_AGENTS_RE),
        "skipTests": _match_safe_clause(lower, _SKIP_TESTS_RE),
        "skipPlanReview": _match_safe_clause(lower, _SKIP_PLAN_REVIEW_RE),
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


def estimate_turn_mode(
    user_text: str,
    config: dict[str, Any],
    directives: dict[str, Any],
    session: dict[str, Any],
) -> str:
    """纯本地启发式预判当前输入所属的路由轨道 (L0–L4)，供零 Token Hook 状态条使用。"""
    text = str(user_text or "").strip()
    lower = _strip_quoted_examples(text)

    breaker_tripped = bool(
        session.get("circuitBreakerTripped")
        and config.get("circuitBreakerMode", "force_ask") != "off"
    )
    if directives.get("readOnlyOnly"):
        return "L0"
    if directives.get("planRequested") or session.get("planLockActive") and not session.get("planApproved"):
        return "L2"
    if breaker_tripped or re.search(
        r"(死锁|竞态|内存泄漏|死循环|崩溃根因|deadlock|race\s+condition|memory\s+leak|\boom\b)",
        lower,
    ):
        return "L4"

    if directives.get("isReadOnlyPrompt"):
        return "L0"

    if directives.get("skipApproval") or directives.get("isApproval"):
        return "L0"

    independent = re.search(r"独立模块|互不依赖|互不重叠|independent (?:modules|tasks)", lower)
    explicit = re.search(r"并行|同时开发|子\s*agent|多\s*agent|subagents?|\bswarm\b|\bparallel\b", lower)
    quota = session.get("sessionQuotaSaverOverride")
    if not isinstance(quota, bool):
        quota = config.get("quotaSaverMode", False)
    if not directives.get("noAgents") and (explicit or (independent and not quota)):
        return "L3"
    if re.search(r"批量.*(?:版本号|格式化|改名|替换文案)|bump (?:the )?version", lower):
        return "L0"
    if re.search(r"支付|鉴权|权限模型|并发控制|数据库结构|schema migration|authentication", lower):
        return "L2"

    if (
        config.get("routingMode") == "plan_first"
        or re.search(
            r"(重构|架构|方案|计划|设计|新增模块|跨文件|迁移|开发一个|\brefactor\b|\barchitect)",
            lower,
        )
    ):
        return "L2"

    if re.search(
        r"(怎么做更好|选型|不确定|纠结|哪个模式|怎么选|帮我决定|or\s+should\s+i)",
        lower,
    ):
        return "L1"

    return "L0"
