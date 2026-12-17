#!/usr/bin/env python3
"""AGY Pilot 统一生命周期 Hook 入口（支持 SessionStart/PreInvocation/PreToolUse/PostToolUse/Stop）。"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

# 确保无论宿主以何种工作目录调用，都能正确导入同仓库下的 hooks 包
_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core import failure_tracker, verification  # noqa: E402
from core.redaction import command_label, fingerprint, redact, safe_path  # noqa: E402
from hooks import results  # noqa: E402
from hooks.config import load_config, resolve_data_dir  # noqa: E402
from hooks.guards import (  # noqa: E402
    FILE_READ_TOOLS,
    FILE_SEARCH_TOOLS,
    FILE_WRITE_TOOLS,
    SUBAGENT_DISPATCH_TOOLS,
    check_command_sensitive_read,
    check_dangerous_command,
    check_env_dump,
    check_outbound_network,
    extract_command_line,
    extract_file_paths,
    extract_search_targets,
    is_outside_workspace,
    is_protected_guard_config_path,
    is_lock_safe_command,
    is_readonly_shell_command,
    is_sensitive_path,
    is_source_file,
    normalize_tool_name,
)
from hooks.state import (  # noqa: E402
    append_audit,
    cleanup_old_sessions,
    clear_breaker_state,
    load_session,
    record_run_command_payload,
    update_session,
)
from hooks.transcript_tail import (  # noqa: E402
    detect_subagent_or_swarm_worker,
    has_not_executed_in_transcript,
    inspect_call_in_transcript,
    inspect_stop_brakes,
    inspect_wakeup_details,
    inspect_wakeup_steps,
    inspect_wakeup_user_rows,
    is_host_idle_notice,
    latest_step_index,
    lookup_planner_launch_call_id,
    lookup_planner_step_bounds,
    lookup_planner_step_calls,
    lookup_step_call_id,
    lookup_step_call_info,
    resolve_transcript_path,
)

# 会话级累计触达文件上限（防止超长会话状态文件无限增长）
SESSION_EDITED_FILES_CAP = 200
# 熔断待确认放行工具调用 ID 保留上限（兼容并行工具调用）
PENDING_BREAKER_CALL_IDS_CAP = 16

_USER_REJECT_ERROR_RE = re.compile(
    r"\b(?:user\s+)?(?:denied|rejected|declined|cancell?ed|aborted|not\s+allowed|permission\s+denied)\b"
    r"|用户拒绝|已拒绝|已取消|拒绝执行",
    re.IGNORECASE,
)

# 新一轮用户输入时重置的回合级标量状态（列表字段在调用处单独新建，避免共享可变对象）
_TURN_RESET: dict[str, Any] = {
    "turnSourceEdited": False,
    "dirtySinceLastTest": False, "lastTestPassed": None, "testWeakeningPrompted": False,
    "lastStopActionCount": -1, "pauseRetries": False, "postPlanReviewDone": False,
    "postPlanReviewPrompted": False,
}

STOP_ALLOW_REASONS: frozenset[str] = frozenset(
    {
        "USER_CANCELED",
        "MAX_INVOCATIONS",
        "MAX_FORCED_INVOCATIONS",
        "MAX_TOKEN_BUDGET_EXCEEDED",
        "TERMINAL_CUSTOM_HOOK",
        "INJECTED_RESPONSE",
    }
)


def _breaker_mode(config: dict[str, Any]) -> str:
    """获取当前生效的熔断保护方式（force_ask 弹窗确认 / deny 硬锁写 / off 关闭）。"""
    return results.breaker_mode(config)


def _reconcile_and_trip(session: dict[str, Any], config: dict[str, Any], transcript_path: Any) -> tuple[bool, bool]:
    """逐条结算待对账调用并判定熔断，返回 (是否变更, 是否新触发熔断)。"""
    was_tripped = bool(session.get("circuitBreakerTripped"))
    changed = results.reconcile_pending(session, config, transcript_path)
    if changed:
        results.trip_breaker_if_needed(session, config)
    return changed, (not was_tripped and bool(session.get("circuitBreakerTripped")))


def _audit_breaker_trip(
    event: str, config: dict[str, Any], conv_id: Any, tool_name: str, data_dir: Path
) -> None:
    """记录熔断触发审计（即时与延迟回填路径共用同一文案）。"""
    threshold = int(config.get("circuitBreakerThreshold") or 3)
    trigger_msg = (
        f"连续失败达到阈值 ({threshold})，已触发熔断（下次写操作将弹窗确认解锁）"
        if _breaker_mode(config) == "force_ask"
        else f"连续失败达到阈值 ({threshold})，已触发只读熔断锁"
    )
    append_audit(event, "circuit_breaker", trigger_msg, conv_id, tool_name, data_dir)


def _plan_locked(session: dict[str, Any], config: dict[str, Any]) -> bool:
    return bool(config.get("planApprovalGuard", True) and session.get("planLockActive")
                and not session.get("planApproved"))


def _is_user_rejection_error(error: str | None) -> bool:
    """识别工具因用户在弹窗中拒绝/取消而产生的错误，防止拒绝操作被误判为放行解锁。"""
    text = str(error or "").strip()
    return bool(text and _USER_REJECT_ERROR_RE.search(text))


def _record_breaker_ask(conv_id: str | None, tool_call_id: str, data_dir: Path) -> None:
    """记录已弹出熔断确认框的状态与待放行工具调用 ID，供 PostToolUse 解锁与 Stop 防二次打扰使用。"""

    def _mutate(session: dict[str, Any]) -> bool:
        changed = False
        if not session.get("breakerAskTriggered"):
            session["breakerAskTriggered"] = True
            changed = True
        if tool_call_id:
            pending = [
                str(cid) for cid in (session.get("pendingBreakerUnlockCallIds") or []) if str(cid)
            ]
            if tool_call_id not in pending:
                pending.append(tool_call_id)
                session["pendingBreakerUnlockCallIds"] = pending[-PENDING_BREAKER_CALL_IDS_CAP:]
                changed = True
        return changed

    update_session(conv_id, _mutate, data_dir=data_dir)


def _hash_input(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _user_markdown_step(markdown_text: str) -> dict[str, Any]:
    """构造仅渲染给用户的零 Token 提示 step（systemMessage 为空串，模型完全不可见）。"""
    return {
        "systemMessage": {
            "systemMessage": "",
            "metadata": {"user_markdown": markdown_text},
        }
    }


def _badge_preference_message(badge_mode: str) -> str | None:
    """当徽章策略不是默认的 all 时，向模型说明首行徽章显示偏好。"""
    if badge_mode == "non_trivial":
        return "[AGY Pilot 徽章策略] 当前仅 L1–L4 任务需要输出回复首行模式徽章，L0 直出模式请省略徽章。"
    if badge_mode == "off":
        return "[AGY Pilot 徽章策略] 用户已关闭回复首行模式徽章，请勿在回复开头输出模式徽章。"
    return None


def _effective_predictions(
    config: dict[str, Any], session: dict[str, Any] | None = None
) -> bool:
    """结合全局配置与本会话口头覆写，计算当前是否开启下一条消息预测。"""
    if isinstance(session, dict) and isinstance(session.get("sessionPredictionsOverride"), bool):
        return bool(session["sessionPredictionsOverride"])
    return bool(config.get("nextPromptPredictions", False))


def _effective_quota_saver(
    config: dict[str, Any], session: dict[str, Any] | None = None
) -> bool:
    """结合全局配置与本会话口头覆写，计算当前是否开启省额保缓存模式。"""
    if isinstance(session, dict) and isinstance(session.get("sessionQuotaSaverOverride"), bool):
        return bool(session["sessionQuotaSaverOverride"])
    return bool(config.get("quotaSaverMode", False))


def _clip_cmd_text(text: str, limit: int = 120) -> str:
    """安全裁剪可读命令展示长度，超长时附带省略号以免被误当作完整命令。"""
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 1)].rstrip() + "…"


def _quote_inline_cmd(text: str) -> str:
    """将可读命令安全包裹为行内代码，兼容含反引号的命令。"""
    if "`" not in text:
        return f"`{text}`"
    fence = "``"
    while fence in text:
        fence += "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _readable_required_map(config: dict[str, Any]) -> dict[str, str]:
    """为当前配置的必需检查构造 {脱敏短标签: redact 可读命令} 映射（仅用于运行期模型提示，绝不落盘）。"""
    mapping: dict[str, str] = {}
    collisions: set[str] = set()
    for cmd in verification.required_commands(config):
        label = command_label(cmd)
        readable = _clip_cmd_text(redact(cmd), 120)
        if not label or not readable:
            continue
        if label in mapping and mapping[label] != readable:
            collisions.add(label)
        else:
            mapping[label] = readable
    for dup in collisions:
        mapping.pop(dup, None)
    return mapping


def _format_required_list(cmds: list[str], *, limit: int = 5) -> str:
    """格式化发给模型的脱敏可读必需检查列表（截断并保留总数提示）。"""
    shown = [_clip_cmd_text(redact(c), 120) for c in cmds[:limit] if redact(c).strip()]
    if not shown:
        return ""
    suffix = f" 等共 {len(cmds)} 项" if len(cmds) > limit else ""
    return "、".join(_quote_inline_cmd(c) for c in shown) + suffix


def _policy_messages(
    config: dict[str, Any], session: dict[str, Any] | None = None
) -> tuple[str, list[str]]:
    """根据当前路由策略、徽章模式、账号档位与开关状态生成策略指纹与精简系统指令。"""
    routing_mode = str(config.get("routingMode", "auto"))
    badge_mode = str(config.get("routingBadgeMode", "non_trivial"))
    account_tier = str(config.get("accountTier", "free"))
    pred_on = _effective_predictions(config, session)
    quota_on = _effective_quota_saver(config, session)
    prefer_builtin = bool(config.get("preferBuiltinSubagents", True))
    pre_plan_rev = bool(config.get("prePlanReview", False))
    post_plan_rev = bool(config.get("postPlanBlindReview", False))
    gate_req_cmds = verification.required_commands(config) if config.get("deliveryTestGate") else []
    policy_key = (
        f"{routing_mode}|{badge_mode}|{account_tier}|quiet={int(config.get('hookNoticeMode') == 'off')}|pred={int(pred_on)}|quota={int(quota_on)}"
        f"|builtin={int(prefer_builtin)}|preplan={int(pre_plan_rev)}|postrev={int(post_plan_rev)}"
    )
    policy_key += f"|solo={int(bool((session or {}).get('turnOverrides', {}).get('noAgents')))}"
    if gate_req_cmds:
        # 仅将必需检查列表的 8 位哈希编入策略指纹，绝不落盘原始命令文本
        policy_key += f"|gate={fingerprint(chr(10).join(gate_req_cmds))[:8]}"
    last_tokens = set(str((session or {}).get("lastInjectedPolicyKey") or "").split("|"))

    msgs: list[str] = []
    if routing_mode == "guard_only":
        msgs.append(
            "[AGY Pilot 路由策略] 当前处于 guard_only 模式：仅保留安全护栏，请按常规对话流直接响应，无需强行套用 L0–L4 路由流程或首行徽章。"
        )
    else:
        badge_msg = _badge_preference_message(badge_mode)
        if badge_msg and (badge_mode == "off" or config.get("hookNoticeMode") == "off"
                          or "all" in last_tokens or "off" in last_tokens):
            msgs.append(badge_msg)
        elif badge_mode == "all":
            msgs.append("[AGY Pilot 徽章策略] 所有任务均显示模式徽章。")

    if account_tier == "pro_ultra":
        msgs.append(
            "[AGY Pilot 配额档位] 当前账号为 Pro/Ultra 档位：遇疑难死锁/并发故障或熔断时可主动建议 /boost。"
        )

    no_agents = (session or {}).get("turnOverrides", {}).get("noAgents", False)
    # (当前是否开启, 上次注入时开启状态的指纹, 开启文案, 关闭文案)：仅在开启或刚从开启翻转为关闭时注入
    toggles = (
        (pred_on, "pred=1",
         "[AGY Pilot 下一条消息预测] 已开启：请在每次正式回复正文末尾，结合当前线程上下文附带 2–3 条具体可执行的下一条消息建议（编号 1/2/3，用户可直接回复数字执行）。",
         "[AGY Pilot 下一条消息预测] 已关闭：请停止在回复末尾附加下一条消息建议。"),
        (quota_on, "quota=1",
         "[AGY Pilot 省额保缓存] 已开启：优先在当前单主模型会话内按需加载 Skills（如 release-check）完成任务以吃满 Prompt Cache；避免自动派发子 Agent（规避冷启动与高倍率扣额），仅在用户显式要求或大规模独立并行任务时启用多 Agent / /swarm。",
         "[AGY Pilot 省额保缓存] 已关闭：恢复按任务规模自动路由与按需派发子 Agent（仍优先保护长上下文 Prompt Cache）。"),
        (not prefer_builtin, "builtin=0",
         "[AGY Pilot 子 Agent 路由] 已关闭内置角色优先。",
         "[AGY Pilot 子 Agent 路由] 已恢复内置角色优先。"),
        (pre_plan_rev and not no_agents, "preplan=1",
         "[AGY Pilot 写前计划冷审] 已开启：提交实施计划等待用户审批前，最多先派 1 轮内置只读 research 核查跨文件引用方与遗漏点（用户说“跳过计划审查”可豁免）。",
         "[AGY Pilot 写前计划冷审] 已关闭。"),
        (post_plan_rev and not no_agents, "postrev=1",
         "[AGY Pilot 完工独立盲审] 已开启：按已批准计划完成源码改动并跑通测试后，请派 1 轮内置只读 research 对照批准计划条款与实际 Git Diff 逐条核销防跑偏（优先核查测试断言变更、计划遗漏、行为回退与边界风险，无问题时说明剩余验证风险）。",
         "[AGY Pilot 完工独立盲审] 已关闭。"),
    )
    for active, prev_token, on_msg, off_msg in toggles:
        if active:
            msgs.append(on_msg)
        elif prev_token in last_tokens:
            msgs.append(off_msg)

    if gate_req_cmds:
        formatted_reqs = _format_required_list(gate_req_cmds)
        if formatted_reqs:
            msgs.append(
                f"[AGY Pilot 交付测试门禁] 已开启：修改源码后须在工作区根目录原样跑通必需检查："
                f"{formatted_reqs}（可在 `.agents/agy-pilot.json` 或 AGY Pilot 面板核对）。"
            )
    elif any(tok.startswith("gate=") for tok in last_tokens):
        if not config.get("deliveryTestGate"):
            msgs.append("[AGY Pilot 交付测试门禁] 已关闭：不再强制要求交付前补跑必需检查。")
        else:
            msgs.append("[AGY Pilot 交付测试门禁] 必需检查清单已清空：修改源码后按常规跑通有效测试即可。")

    return policy_key, msgs


def _build_pre_invocation_notice(
    mode_key: str,
    directives: dict[str, Any],
    session: dict[str, Any],
    config: dict[str, Any],
    *,
    model_name: str = "",
    prev_model_name: str = "",
) -> tuple[str, bool]:
    """构建 PreInvocation 零 Token 实时提示文案，返回 (markdown, has_special_event)。"""
    on_off = {True: "开启", False: "关闭"}
    pred, quota = directives.get("nextPromptPredictions"), directives.get("quotaSaverMode")
    breaker_mode = _breaker_mode(config)
    breaker_on = bool(session.get("circuitBreakerTripped") and breaker_mode != "off")
    plan_on = _plan_locked(session, config)
    can_prompt = breaker_mode == "force_ask" and not plan_on and not directives.get("readOnlyOnly")
    candidates = (
        (directives.get("skipTests"), "⏭️ 本轮跳过测试门禁"),
        ("maxRetries" in directives, f"🔁 重试上限={directives.get('maxRetries')}"),
        (directives.get("readOnlyOnly"), "🔒 只读锁定"),
        (directives.get("skipApproval"), "⚡ 跳过审批"),
        (directives.get("isApproval"), "✅ 已批准执行"),
        (isinstance(pred, bool), f"💡 已{on_off.get(pred)}下一条预测"),
        (isinstance(quota, bool), f"💰 已{on_off.get(quota)}省额保缓存"),
        (directives.get("breakerUnlocked"), "🔓 已解除熔断锁"),
        (breaker_on and can_prompt, "🛡️ 熔断待确认（下次写操作将弹窗确认解锁，也可回复「解除熔断」）"),
        (breaker_on and not can_prompt, "🛡️ 熔断锁激活（回复「解除熔断」或在面板解锁）"),
        (plan_on, "🗺️ Plan 锁等待批准"),
        (directives.get("noAgents"), "仅主会话"),
        # 基于 Hook 原生 modelName 字段的零 Token 缓存与档位预警
        (prev_model_name and model_name and model_name != prev_model_name,
         f"⚠️ 中途切模型 `{prev_model_name}` → `{model_name}`（可能重置缓存）"),
        (mode_key == "L0" and model_name and "xhigh" in model_name.lower(),
         "💡 L0 任务挂着 xhigh，日常可切 Medium/Orchestrator 省额"),
    )
    tags = [tag for hit, tag in candidates if hit]
    has_special_event = bool(tags)

    suffix = f" · {' · '.join(tags)}" if tags else ""
    if config.get("routingMode") == "guard_only":
        if not has_special_event:
            return "", False
        return f"> 🛡️ [AGY Pilot · 仅安全护栏]{suffix}", True

    mode = config.get("routingBadgeMode")
    if mode == "off" or mode == "non_trivial" and mode_key == "L0":
        return (f"> 🛡️ AGY Pilot{suffix}", True) if has_special_event else ("", False)

    from hooks.routing import MODE_BADGES  # noqa: PLC0415

    badge = MODE_BADGES.get(mode_key, MODE_BADGES["L0"])["badge"]
    return f"> {badge}（预判）· 零外联护栏运行中{suffix}", has_special_event


def _handle_session_start(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """初始化会话文件、清理过期会话，并按配置注入零 Token 绿盾启动条（子 Agent/Swarm Worker 自动跳过）。"""
    if detect_subagent_or_swarm_worker(payload):
        return {}
    cleanup_old_sessions(data_dir=data_dir)
    conv_id = payload.get("conversationId")
    policy_msgs: list[str] = []

    def initialize(session: dict) -> bool:
        nonlocal policy_msgs
        key, policy_msgs = _policy_messages(config, session)
        session["lastInjectedPolicyKey"] = key
        results.ensure_project_name(session, payload)
        verification.sync_requirements(session, config)
        return True

    update_session(conv_id, initialize, data_dir=data_dir)

    inject_steps: list[dict[str, Any]] = []
    if config.get("hookNoticeMode", "all") != "off":
        routing = config.get("routingMode", "auto")
        retries = config.get("maxRetries", 3)
        privacy = config.get("privacyGuardMode", "deny")
        notice = (
            f"> 🛡️ **AGY Pilot 已就绪** · 100% 离线零外联"
            f" · 路由 `{routing}` · 重试上限 `{retries}` · 隐私守卫 `{privacy}`"
        )
        inject_steps.append(_user_markdown_step(notice))

    if policy_msgs:
        inject_steps.append({"systemMessage": {"systemMessage": "\n".join(policy_msgs)}})

    return {"injectSteps": inject_steps} if inject_steps else {}


def _push_turn_mark(session: dict[str, Any], initial_steps: Any, *, reset: bool = False) -> None:
    """记录待确认回合起点的调用/编辑序号与熔断状态水位，供晚落盘 USER_INPUT 按步号就近匹配边界。"""
    seq = int(session.get("checkSeq") or 0)
    edit_seq = int(session.get("editSeq") or 0)
    mark = {
        "init": initial_steps if type(initial_steps) is int else None,
        "seq": seq,
        "editSeq": edit_seq,
        "tripped": bool(session.get("circuitBreakerTripped")),
    }
    marks = session.get("turnPendingMarks")
    if reset or not isinstance(marks, list):
        marks = []
    marks.append(mark)
    if len(marks) > 8:
        del marks[:-8]
    session["turnPendingMarks"] = marks
    if reset or len(marks) == 1:
        session["turnPendingSeq"] = seq
        session["turnPendingEditSeq"] = edit_seq


def _resolve_turn_floor(
    session: dict[str, Any],
    cutoff_step: int | None,
    *,
    min_init_exclusive: int | None = None,
) -> tuple[int | None, int | None, bool]:
    """按晚落盘用户输入步号挑选最贴近的可定位回合起点水位，返回 (checkSeq水位, editSeq水位, 起点时是否已熔断)。

    优先采用带明确整数 init 且 init <= cutoff_step 的最新起点；未知 init（None）绝不覆盖已匹配的已知起点。
    """
    marks = session.get("turnPendingMarks")
    if isinstance(marks, list) and marks:
        chosen_known: dict[str, Any] | None = None
        first_unknown: dict[str, Any] | None = None
        if type(cutoff_step) is int:
            for mk in marks:
                if not isinstance(mk, dict):
                    continue
                init_val = mk.get("init")
                if type(init_val) is int:
                    if min_init_exclusive is not None:
                        if min_init_exclusive < init_val <= cutoff_step:
                            chosen_known = mk
                    elif init_val <= cutoff_step:
                        chosen_known = mk
                elif min_init_exclusive is None and first_unknown is None:
                    first_unknown = mk
        chosen = chosen_known or first_unknown
        if chosen is None and min_init_exclusive is None:
            chosen = marks[0] if isinstance(marks[0], dict) else None
        if chosen is not None:
            return (
                int(chosen.get("seq") or 0),
                int(chosen.get("editSeq") or 0),
                bool(chosen.get("tripped")),
            )
        if min_init_exclusive is not None:
            return None, None, bool(session.get("circuitBreakerTripped"))
    if min_init_exclusive is not None:
        return None, None, bool(session.get("circuitBreakerTripped"))
    return (
        int(session.get("turnPendingSeq") or 0),
        int(session.get("turnPendingEditSeq") or 0),
        bool(session.get("circuitBreakerTripped")),
    )


def _is_outcome_from_new_turn(
    rec: dict[str, Any], cutoff_step: int, floor_seq: int | None
) -> bool:
    """回溯切轮分账：优先依据原始启动步号 startStep 与切轮前序号水位判断该记录是否属于新回合，防止结果步号跨界误分。"""
    rec_start = rec.get("startStep")
    if type(rec_start) is int:
        return rec_start > cutoff_step
    rec_step = rec.get("step")
    if type(rec_step) is int and rec_step <= cutoff_step:
        return False
    rec_seq = rec.get("seq")
    if type(floor_seq) is int and type(rec_seq) is int:
        if rec_seq <= floor_seq:
            return False
    if type(rec_step) is int:
        return rec_step > cutoff_step
    return type(floor_seq) is int and type(rec_seq) is int and rec_seq > floor_seq


def _reset_turn_state(
    session: dict[str, Any],
    config: dict[str, Any],
    *,
    directives: dict[str, Any] | None = None,
    cutoff_step: int | None = None,
    stepless_floor_seq: int | None = None,
    stepless_edit_floor: int | None = None,
    allow_untrip_on_reset: bool = False,
    new_turn_start_step: int | None = None,
    new_turn_start_seq: int | None = None,
    archive_previous: bool = True,
) -> None:
    """重置本回合源码编辑与失败计数；将封口回合归档进 priorTurns 独立保账，并在回溯时保留新回合编辑与失败。

    stepless_floor_seq：本回合起点（歧义重启或用户行待补时）的调用序号水位，序号更大的无步号结算流水同样保留；
    stepless_edit_floor：同一起点的编辑序号水位，仅有推算步号的编辑若编辑序号更大，按真实发生顺序保留。
    """
    old_start_step = session.get("turnStartStep")
    old_start_seq = int(session.get("turnStartSeq") or 0)
    old_trimmed = bool(session.get("outcomeTrimmed"))
    was_tripped = bool(session.get("circuitBreakerTripped"))
    was_sticky = bool(session.get("breakerSticky"))
    had_prior_tripped = results._any_prior_tripped(session)
    has_inflight = bool(
        session.get("calls")
        or session.get("pendingReconciles")
        or session.get("plainCallOrder")
        or session.get("pendingPlainOutcomes")
    )

    if type(cutoff_step) is int:
        old_steps = session.get("turnEditSteps") if isinstance(session.get("turnEditSteps"), dict) else {}
        old_order = session.get("turnEditOrder") if isinstance(session.get("turnEditOrder"), dict) else {}
        kept_order = {
            k: v for k, v in old_order.items()
            if isinstance(k, str) and k and type(v) is int
            and type(stepless_edit_floor) is int and v > stepless_edit_floor
        }
        kept_steps = {
            k: v for k, v in old_steps.items()
            if isinstance(k, str) and k and type(v) is int and (v > cutoff_step or k in kept_order)
        }
        for k in kept_order:
            # 无步号且无可推算步号的本回合编辑：以回溯起点之后作为保守步号下界
            kept_steps.setdefault(k, cutoff_step + 1)
        kept_files = [
            p for p in (session.get("editedSourceFiles") or [])
            if isinstance(p, str) and type(kept_steps.get(p)) is int
        ]
        kept_hidden = type(kept_steps.get("__hidden__")) is int
        old_outcomes = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
        kept_outcomes: list[dict[str, Any]] = []
        prior_outcomes: list[dict[str, Any]] = []
        for rec in old_outcomes:
            if not isinstance(rec, dict):
                continue
            if _is_outcome_from_new_turn(rec, cutoff_step, stepless_floor_seq):
                kept_outcomes.append(rec)
            else:
                prior_outcomes.append(rec)
        # 待回填的普通非只读命令跨轮保留（与 pendingReconciles 一致），落盘后由 account_outcome 按回合边界分桶归属
        session.update(_TURN_RESET, editedSourceFiles=kept_files, testWeakeningEvents=[], turnEditSteps=kept_steps,
                       turnEditOrder=kept_order)
        if kept_files or kept_hidden:
            session["turnSourceEdited"] = True
            cur_verdict = verification.verdict(session)
            session["lastTestPassed"] = cur_verdict
            session["dirtySinceLastTest"] = cur_verdict is not True
    else:
        old_outcomes = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
        prior_outcomes = [rec for rec in old_outcomes if isinstance(rec, dict)]
        kept_outcomes = []
        session.update(_TURN_RESET, editedSourceFiles=[], testWeakeningEvents=[], turnEditSteps={}, turnEditOrder={})

    # 计划审批与熔断授权相互独立。批准计划不能清除尚未解决的失败。
    breaker_mode = _breaker_mode(config)
    if breaker_mode == "off":
        clear_breaker_state(session)
        return
    if was_tripped and (directives or {}).get("unlockBreaker"):
        clear_breaker_state(session)
        if directives is not None:
            directives["breakerUnlocked"] = True
        return

    # 正常切轮或晚落盘回溯切轮：保留历史回合桶（绝不擦除更早回合的流水与真实熔断），将刚封口的回合归档入 priorTurns
    if was_tripped and not was_sticky and not had_prior_tripped and not old_outcomes and not allow_untrip_on_reset:
        session["breakerSticky"] = True
    end_step = new_turn_start_step if type(new_turn_start_step) is int else (
        cutoff_step if type(cutoff_step) is int else None
    )
    end_seq = (
        new_turn_start_seq
        if type(new_turn_start_seq) is int
        else (
            stepless_floor_seq
            if (type(cutoff_step) is int and type(stepless_floor_seq) is int)
            else int(session.get("checkSeq") or 0)
        )
    )
    should_archive = archive_previous and (
        bool(prior_outcomes)
        or end_seq > old_start_seq
        or type(old_start_step) is int
        or has_inflight
        or bool(session.get("userRowPending"))
    )
    if should_archive:
        force_prior_trip = bool(
            was_tripped
            and not allow_untrip_on_reset
            and not was_sticky
            and not had_prior_tripped
            and old_trimmed
        )
        results.archive_turn_outcomes(
            session,
            config,
            outcomes=prior_outcomes,
            start_step=old_start_step if type(old_start_step) is int else None,
            end_step=end_step,
            start_seq=old_start_seq,
            end_seq=end_seq,
            trimmed=old_trimmed,
            force_tripped=force_prior_trip,
        )

    # 重置当前回合局部计数器，再按保留的新轮流水与全部历史回合桶合成最终熔断状态；
    # 若切换前已处于真实熔断且本轮未解锁、无新轮保留流水，则保留展示用的失败计数（如 3/3）供弹窗提示
    session.update(
        outcomeLog=[],
        outcomeTrimmed=False,
        lastFailSeq=0,
        lastPassSeq=0,
        breakerAskTriggered=False,
        breakerPrompted=False,
        pendingBreakerUnlockCallIds=[],
    )
    if kept_outcomes:
        failure_tracker.reset(session)
        session["outcomeLog"] = kept_outcomes
        results.replay_outcomes(session, config, kept_outcomes, allow_untrip=True)
        session["lastTestPassed"] = verification.verdict(session)
    else:
        still_tripped = results.sync_breaker_state(session, config, current_tripped=False, allow_untrip=True)
        if not (was_tripped and still_tripped):
            failure_tracker.reset(session)


def _pending_boundary_chain(session: dict[str, Any]) -> list[tuple[int | None, int | None]]:
    """计算紧邻当前回合的连续悬空用户边界链（从早到晚），每项为 (左侧历史桶索引, 右侧历史桶索引或 None 表示当前轮)。"""
    if not session.get("userRowPending") or session.get("turnStartStep") is not None:
        return []
    prior_turns = session.get("priorTurns")
    if not isinstance(prior_turns, list) or not prior_turns:
        return [(None, None)]
    last_idx = len(prior_turns) - 1
    if not (isinstance(prior_turns[last_idx], dict) and prior_turns[last_idx].get("endStep") is None):
        return [(None, None)]
    chain: list[tuple[int | None, int | None]] = [(last_idx, None)]
    idx = last_idx
    while (
        idx > 0
        and isinstance(prior_turns[idx], dict)
        and prior_turns[idx].get("startStep") is None
        and isinstance(prior_turns[idx - 1], dict)
        and prior_turns[idx - 1].get("endStep") is None
    ):
        chain.append((idx - 1, idx))
        idx -= 1
    chain.reverse()
    return chain


def _catchup_pending_user_boundaries(
    session: dict[str, Any], config: dict[str, Any], u_steps: list[int]
) -> None:
    """补齐一段连续待确认回合迟到落盘的显式 USER_INPUT 步号边界链，回填历史桶端点并按启动步重分账。"""
    steps = [s for s in u_steps if type(s) is int]
    if not steps:
        return
    chain = _pending_boundary_chain(session)
    if not chain:
        _catchup_pending_user_row(session, config, steps[-1])
        return
    fill_count = min(len(steps), len(chain))
    prior_turns = session.get("priorTurns") if isinstance(session.get("priorTurns"), list) else []
    touched_indices: set[int] = set()
    filled_current_step: int | None = None
    for (left_idx, right_idx), step_val in zip(chain[:fill_count], steps[:fill_count]):
        if left_idx is not None and 0 <= left_idx < len(prior_turns) and isinstance(prior_turns[left_idx], dict):
            if prior_turns[left_idx].get("endStep") is None:
                prior_turns[left_idx]["endStep"] = step_val
            touched_indices.add(left_idx)
        if right_idx is not None and 0 <= right_idx < len(prior_turns) and isinstance(prior_turns[right_idx], dict):
            if prior_turns[right_idx].get("startStep") is None:
                prior_turns[right_idx]["startStep"] = step_val
            touched_indices.add(right_idx)
        else:
            filled_current_step = step_val

    misplaced: list[dict[str, Any]] = []
    # 1) 检查刚补齐端点的历史桶：按精确启动步把错放进较晚待补桶的旧轮结果抽回重分
    for idx in sorted(touched_indices):
        if not (0 <= idx < len(prior_turns) and isinstance(prior_turns[idx], dict)):
            continue
        bucket = prior_turns[idx]
        outs = bucket.get("outcomes")
        if not isinstance(outs, list) or not outs:
            continue
        kept_b: list[dict[str, Any]] = []
        for rec in outs:
            if not isinstance(rec, dict):
                continue
            r_start = rec.get("startStep")
            if type(r_start) is int and not results._bucket_step_matches(bucket, r_start):
                misplaced.append(rec)
            else:
                kept_b.append(rec)
        if len(kept_b) != len(outs):
            bucket["outcomes"] = kept_b
            results._recompute_prior_bucket_tripped(session, config, bucket)

    # 2) 若当前轮的起始步号也已补齐，回溯拆分当前轮 outcomeLog 与 turnEditSteps
    floor_seq = int(session.get("turnPendingSeq") or session.get("turnStartSeq") or 0)
    floor_edit = int(session.get("turnPendingEditSeq") or 0)
    moved_from_current = False
    if type(filled_current_step) is int:
        old_outcomes = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
        kept_outcomes: list[dict[str, Any]] = []
        for rec in old_outcomes:
            if not isinstance(rec, dict):
                continue
            if not _is_outcome_from_new_turn(rec, filled_current_step, floor_seq):
                misplaced.append(rec)
                moved_from_current = True
            else:
                kept_outcomes.append(rec)
        if moved_from_current:
            session["outcomeLog"] = kept_outcomes

    if misplaced:
        misplaced.sort(key=verification.rec_seq_key)
        for rec in misplaced:
            r_start = rec.get("startStep") if type(rec.get("startStep")) is int else None
            results._record_prior_turn_outcome(
                session,
                config,
                rec,
                bucket_step=r_start,
                verified_start_step=r_start,
            )

    if moved_from_current:
        cur_log = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
        if cur_log:
            results.replay_outcomes(session, config, cur_log, allow_untrip=True)
        else:
            still_tripped = results.sync_breaker_state(session, config, current_tripped=False, allow_untrip=True)
            if not still_tripped:
                failure_tracker.reset(session)
    elif misplaced:
        results._sync_prior_mirror(session)
        results.sync_breaker_state(session, config, allow_untrip=True)

    if type(filled_current_step) is int:
        old_steps = session.get("turnEditSteps") if isinstance(session.get("turnEditSteps"), dict) else {}
        old_order = session.get("turnEditOrder") if isinstance(session.get("turnEditOrder"), dict) else {}
        if old_steps:
            kept_order = {
                k: v for k, v in old_order.items()
                if isinstance(k, str) and k and type(v) is int and v > floor_edit
            }
            kept_steps = {
                k: v for k, v in old_steps.items()
                if isinstance(k, str) and k and type(v) is int and (v > filled_current_step or k in kept_order)
            }
            if len(kept_steps) != len(old_steps):
                session["turnEditSteps"] = kept_steps
                session["turnEditOrder"] = kept_order
                kept_files = [
                    p for p in (session.get("editedSourceFiles") or [])
                    if isinstance(p, str) and type(kept_steps.get(p)) is int
                ]
                session["editedSourceFiles"] = kept_files
                has_any_edit = bool(kept_files or type(kept_steps.get("__hidden__")) is int)
                session["turnSourceEdited"] = has_any_edit
                if not has_any_edit:
                    session["dirtySinceLastTest"] = False
        if session.get("turnStartStep") is None:
            session["turnStartStep"] = filled_current_step
        session["userRowPending"] = False
        if session.get("turnPendingConfirm"):
            session["turnPendingMarks"] = [
                m
                for m in (session.get("turnPendingMarks") or [])
                if isinstance(m, dict)
                and type(m.get("init")) is int
                and m["init"] > filled_current_step
            ]
        else:
            session["turnPendingMarks"] = []
    session["lastUserInputStep"] = steps[fill_count - 1]


def _catchup_pending_user_row(
    session: dict[str, Any], config: dict[str, Any], u_step: int
) -> None:
    """补齐当前已启动回合迟到落盘的单条显式 USER_INPUT 步号边界，封口上一历史桶并将早于边界的结果归回上一回合。"""
    prior_turns = session.get("priorTurns")
    if isinstance(prior_turns, list) and prior_turns and isinstance(prior_turns[-1], dict):
        if prior_turns[-1].get("endStep") is None:
            prior_turns[-1]["endStep"] = u_step
    floor_seq = int(session.get("turnPendingSeq") or session.get("turnStartSeq") or 0)
    floor_edit = int(session.get("turnPendingEditSeq") or 0)
    old_outcomes = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
    kept_outcomes: list[dict[str, Any]] = []
    moved_any = False
    for rec in old_outcomes:
        if not isinstance(rec, dict):
            continue
        if not _is_outcome_from_new_turn(rec, u_step, floor_seq):
            r_start = rec.get("startStep") if type(rec.get("startStep")) is int else None
            results._record_prior_turn_outcome(
                session, config, rec, bucket_step=r_start, verified_start_step=r_start
            )
            moved_any = True
        else:
            kept_outcomes.append(rec)
    if moved_any:
        session["outcomeLog"] = kept_outcomes
        if kept_outcomes:
            results.replay_outcomes(session, config, kept_outcomes, allow_untrip=True)
        else:
            still_tripped = results.sync_breaker_state(session, config, current_tripped=False, allow_untrip=True)
            if not still_tripped:
                failure_tracker.reset(session)
    old_steps = session.get("turnEditSteps") if isinstance(session.get("turnEditSteps"), dict) else {}
    old_order = session.get("turnEditOrder") if isinstance(session.get("turnEditOrder"), dict) else {}
    if old_steps:
        kept_order = {
            k: v for k, v in old_order.items()
            if isinstance(k, str) and k and type(v) is int and v > floor_edit
        }
        kept_steps = {
            k: v for k, v in old_steps.items()
            if isinstance(k, str) and k and type(v) is int and (v > u_step or k in kept_order)
        }
        if len(kept_steps) != len(old_steps):
            session["turnEditSteps"] = kept_steps
            session["turnEditOrder"] = kept_order
            kept_files = [
                p for p in (session.get("editedSourceFiles") or [])
                if isinstance(p, str) and type(kept_steps.get(p)) is int
            ]
            session["editedSourceFiles"] = kept_files
            has_any_edit = bool(kept_files or type(kept_steps.get("__hidden__")) is int)
            session["turnSourceEdited"] = has_any_edit
            if not has_any_edit:
                session["dirtySinceLastTest"] = False
    if session.get("turnStartStep") is None:
        session["turnStartStep"] = u_step
    session["lastUserInputStep"] = u_step
    session["userRowPending"] = False
    session["turnPendingMarks"] = []


def _handle_pre_invocation(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """检测新一轮用户输入、注入零 Token 实时提示并在必要时注入最小系统约束（子 Agent 与宿主空闲通知跳过）。"""
    if detect_subagent_or_swarm_worker(payload):
        return {}
    user_input = str(payload.get("lastUserInput") or "")
    if is_host_idle_notice(user_input):
        return {}
    # 懒加载：路由正则仅新一轮用户输入时需要，避免每次工具调用都编译
    from hooks.routing import estimate_turn_mode, parse_turn_directives  # noqa: PLC0415

    conv_id = payload.get("conversationId")
    initial_steps = payload.get("initialNumSteps")
    invocation_num = payload.get("invocationNum")
    model_name = str(payload.get("modelName") or "").strip()
    transcript_path = resolve_transcript_path(payload)
    user_rows, has_system_notice_in_tail, latest_sys_step = inspect_wakeup_user_rows(transcript_path)
    user_steps = [s for s, _ in user_rows]
    latest_user_step = user_steps[-1] if user_steps else None
    input_hash = _hash_input(user_input)
    inject_steps: list[dict[str, Any]] = []
    breaker_triggered = False

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal inject_steps, breaker_triggered
        inject_steps = []
        breaker_triggered = False
        last_invocation = session.get("lastInvocationNum")
        last_initial_steps = session.get("lastTurnInitialSteps")
        last_user_step = session.get("lastUserInputStep")
        prev_model = str(session.get("lastModelName") or "").strip()
        model_switched = bool(prev_model and model_name and model_name != prev_model)
        user_cursor = (
            last_user_step
            if type(last_user_step) is int
            else (last_initial_steps if type(last_initial_steps) is int else None)
        )
        new_user_rows = (
            [(s, h) for s, h in user_rows if s > user_cursor]
            if user_cursor is not None
            else []
        )
        new_user_steps = [s for s, _ in new_user_rows]
        has_new_explicit_user = bool(new_user_steps)
        input_changed = bool(user_input) and input_hash != session.get("lastTurnInputHash")
        # 仅将晚于上次 PreInvocation 步号（或无步号）的系统通知视为本次唤醒信号，避免旧回合残留通知干扰
        is_system_wakeup_now = has_system_notice_in_tail and (
            latest_sys_step is None
            or not isinstance(last_initial_steps, int)
            or latest_sys_step > last_initial_steps
        )
        invocation_restarted = (
            isinstance(invocation_num, int)
            and isinstance(last_invocation, int)
            and invocation_num <= last_invocation
            and (
                invocation_num < last_invocation
                or (isinstance(initial_steps, int) and initial_steps != last_initial_steps)
            )
        )
        continuing_same_turn = (
            (isinstance(invocation_num, int) and isinstance(last_invocation, int) and invocation_num > last_invocation)
            or is_system_wakeup_now
        )
        pending_boundary_k = len(_pending_boundary_chain(session))
        # 因新回合（含连续多个异文案待补回合）已启动、但对应显式 USER_INPUT 日志行晚落盘时，
        # 按悬空边界链补齐对应步号端点并重分账，不误建额外历史桶：
        # 1) 同回合推进（continuing_same_turn）：条数 <= k 且满 k 条时末行兼容当前文案；
        # 2) 调用号重启（not continuing_same_turn）：若条数 < k 且末行为前序异文案或步号 <= last_initial_steps，
        #    或条数 == k 且末行兼容当前文案且步号 <= last_initial_steps，说明落盘行属于前序/当前悬空边界补齐，
        #    而非本次重启的新同文案回合，先补齐边界并保留本次重启的歧义待确认；
        # 若落盘条数超过悬空链长度，则在切轮分支中先补齐既有悬空边界，再切分多出条数。
        last_row_hash = new_user_rows[-1][1] if new_user_rows else ""
        last_row_matches_cur = (not last_row_hash) or (last_row_hash == input_hash)
        last_row_diff_text = bool(last_row_hash and last_row_hash != input_hash)
        rows_within_prev_turn = (
            isinstance(last_initial_steps, int)
            and bool(new_user_steps)
            and new_user_steps[-1] <= last_initial_steps
        )
        delayed_user_row_catchup = (
            bool(user_input)
            and not input_changed
            and pending_boundary_k > 0
            and has_new_explicit_user
            and len(new_user_steps) <= pending_boundary_k
            and (
                (
                    continuing_same_turn
                    and (len(new_user_steps) < pending_boundary_k or last_row_matches_cur)
                )
                or (
                    not continuing_same_turn
                    and (
                        (
                            len(new_user_steps) < pending_boundary_k
                            and (last_row_diff_text or rows_within_prev_turn)
                        )
                        or (
                            len(new_user_steps) == pending_boundary_k
                            and last_row_matches_cur
                            and rows_within_prev_turn
                        )
                    )
                )
            )
        )
        # 歧义回合延迟确认：有 transcript 时，同文案 + 调用序号重启 + 尚无属于本次重启的新 USER_INPUT
        # （含仅补齐了前序悬空边界链的情况），先保留旧轮编辑并记录起点水位，待晚到用户行或 Stop 核对。
        ambiguous_restart = (
            bool(user_input)
            and not input_changed
            and (not has_new_explicit_user or delayed_user_row_catchup)
            and invocation_restarted
            and transcript_path is not None
        )
        # 显式 USER_INPUT 步号推进必定是新回合（不受后续系统通知干扰）；
        # 无 transcript 时仍沿用 invocation_restarted 判定同文案新回合。
        if delayed_user_row_catchup or ambiguous_restart:
            same_input_new_round = False
        else:
            same_input_new_round = has_new_explicit_user or (
                invocation_restarted and not is_system_wakeup_now
            )
        is_new_turn = bool(user_input) and (input_changed or same_input_new_round)
        session_dirty, breaker_triggered = _reconcile_and_trip(session, config, transcript_path)
        if results.ensure_scope_anchor(session, payload):
            session_dirty = True
        if results.ensure_project_name(session, payload):
            session_dirty = True

        if model_name and model_name != prev_model:
            session["lastModelName"] = model_name
            session_dirty = True

        if is_new_turn:
            directives = parse_turn_directives(user_input)
            # 单词确认（ok/确认/lgtm）只在确有待批准的 Plan 时生效，避免回答无关问题时误批准并解除熔断
            if directives.get("shortApproval") and not (
                session.get("planLockActive") and not session.get("planApproved")
            ):
                directives["isApproval"] = False
            had_prev_turn = bool(session.get("lastTurnInputHash"))
            user_row_seen = has_new_explicit_user if had_prev_turn else (latest_user_step is not None)
            had_pending_boundary = bool(session.get("turnPendingConfirm") or session.get("userRowPending"))
            is_same_turn_advance = (
                isinstance(invocation_num, int)
                and isinstance(last_invocation, int)
                and invocation_num > last_invocation
            )
            # 若上一轮修改了源码尚未验证且期间触发了 /compact，跨压缩延续交付测试门禁状态（在多步切分前采样脏标记）
            is_compact_turn = bool(
                re.search(r"(?:^|\s)/compact\b", user_input.lower())
                or inspect_stop_brakes(transcript_path).get("compactDetected")
            )
            if is_compact_turn and (
                session.get("dirtySinceLastTest") or session.get("sessionDirtySinceLastTest")
            ):
                session["compactCarryoverDirty"] = True

            if not input_changed and has_new_explicit_user:
                # 先补齐既有连续悬空边界链，再把多出的显式 USER_INPUT 按步号升序逐条切分并独立归档各历史回合桶
                split_steps = list(new_user_steps)
                prev_u: int | None = None
                if pending_boundary_k > 0 and len(split_steps) > pending_boundary_k:
                    _catchup_pending_user_boundaries(session, config, split_steps[:pending_boundary_k])
                    prev_u = split_steps[pending_boundary_k - 1]
                    split_steps = split_steps[pending_boundary_k:]
                for idx_u, u_step in enumerate(split_steps):
                    is_last_u = idx_u == len(split_steps) - 1
                    use_u_floor = had_pending_boundary and not (
                        not is_same_turn_advance
                        and isinstance(initial_steps, int)
                        and u_step >= initial_steps
                    )
                    if use_u_floor:
                        u_seq, u_edit, u_mark_tripped = _resolve_turn_floor(
                            session, u_step, min_init_exclusive=prev_u
                        )
                        u_allow_untrip = u_seq is not None and (not u_mark_tripped or idx_u > 0)
                    else:
                        u_seq, u_edit, u_allow_untrip = None, None, (idx_u > 0)
                    u_start_seq = u_seq if type(u_seq) is int else int(session.get("checkSeq") or 0)
                    _reset_turn_state(
                        session,
                        config,
                        directives=directives if is_last_u else None,
                        cutoff_step=u_step,
                        stepless_floor_seq=u_seq,
                        stepless_edit_floor=u_edit,
                        allow_untrip_on_reset=u_allow_untrip,
                        new_turn_start_step=u_step,
                        new_turn_start_seq=u_start_seq,
                        archive_previous=had_prev_turn or idx_u > 0,
                    )
                    session["turnStartStep"] = u_step
                    session["turnStartSeq"] = u_start_seq
                    prev_u = u_step
            else:
                # 输入文本已变化（input_changed）或无显式新用户行：
                # 结合 USER_INPUT 内容哈希精确区分“上一轮延迟补齐的用户行”与“本轮新用户行”，避免同一用户行被重复消费
                cand_rows = new_user_rows if had_prev_turn else user_rows
                curr_turn_user_step: int | None = None
                inter_steps: list[int] = []
                if cand_rows:
                    last_s, last_h = cand_rows[-1]
                    matches_current = (not last_h or last_h == input_hash) and not (
                        had_prev_turn
                        and bool(session.get("userRowPending"))
                        and not last_h
                        and isinstance(initial_steps, int)
                        and last_s < initial_steps
                    )
                    if matches_current:
                        curr_turn_user_step = last_s
                        inter_steps = [s for s, _ in cand_rows[:-1]] if had_prev_turn else []
                    else:
                        curr_turn_user_step = None
                        inter_steps = [s for s, _ in cand_rows] if had_prev_turn else []
                user_row_seen = curr_turn_user_step is not None

                archived_any = False
                if input_changed and inter_steps:
                    idx_start = 0
                    prev_u: int | None = None
                    if pending_boundary_k > 0:
                        # 未消费的异文案用户行优先补齐连续悬空边界链，不重复建空桶
                        catch_n = min(len(inter_steps), pending_boundary_k)
                        _catchup_pending_user_boundaries(session, config, inter_steps[:catch_n])
                        prev_u = inter_steps[catch_n - 1]
                        idx_start = catch_n
                    for idx_u, u_step in enumerate(inter_steps[idx_start:]):
                        u_seq, u_edit, u_mark_tripped = _resolve_turn_floor(
                            session, u_step, min_init_exclusive=prev_u
                        )
                        u_allow_untrip = u_seq is not None and (not u_mark_tripped or idx_u > 0)
                        u_start_seq = u_seq if type(u_seq) is int else int(session.get("checkSeq") or 0)
                        _reset_turn_state(
                            session,
                            config,
                            cutoff_step=u_step,
                            stepless_floor_seq=u_seq,
                            stepless_edit_floor=u_edit,
                            allow_untrip_on_reset=u_allow_untrip,
                            new_turn_start_step=u_step,
                            new_turn_start_seq=u_start_seq,
                            archive_previous=had_prev_turn or idx_u > 0,
                        )
                        session["turnStartStep"] = u_step
                        session["turnStartSeq"] = u_start_seq
                        prev_u = u_step
                        archived_any = True
                new_start_step = curr_turn_user_step
                new_start_seq = int(session.get("checkSeq") or 0)
                _reset_turn_state(
                    session,
                    config,
                    directives=directives,
                    cutoff_step=curr_turn_user_step,
                    stepless_floor_seq=None,
                    stepless_edit_floor=None,
                    allow_untrip_on_reset=False,
                    new_turn_start_step=new_start_step,
                    new_turn_start_seq=new_start_seq,
                    archive_previous=had_prev_turn or archived_any,
                )
                session["turnStartStep"] = new_start_step
                session["turnStartSeq"] = new_start_seq

            session["userRowPending"] = bool(not user_row_seen)
            session["turnPendingConfirm"] = False
            session["turnPendingMarks"] = []
            session["lastTurnInputHash"] = input_hash
            if isinstance(initial_steps, int):
                session["lastTurnInitialSteps"] = initial_steps
            if isinstance(invocation_num, int):
                session["lastInvocationNum"] = invocation_num
            if latest_user_step is not None:
                session["lastUserInputStep"] = latest_user_step
            verification.sync_requirements(session, config)
            session.update(retryCount=0, turnOverrides=directives, pendingBreakerUnlockCallIds=[])
            if "nextPromptPredictions" in directives:
                session["sessionPredictionsOverride"] = directives["nextPromptPredictions"]
            if "quotaSaverMode" in directives:
                session["sessionQuotaSaverOverride"] = directives["quotaSaverMode"]
            if session.get("userRowPending"):
                # 新回合已开始但用户行尚未落盘：记住本轮起点，补到后据此保留其后的无步号失败与编辑
                _push_turn_mark(session, initial_steps, reset=True)

            if directives.get("planRequested"):
                session.update(planApproved=False, planLockActive=True)
            elif directives.get("isApproval") or directives.get("skipApproval"):
                session.update(planApproved=True, planLockActive=False)
            elif (
                config.get("routingMode") == "plan_first"
                and config.get("planApprovalGuard", True)
                and not directives.get("isReadOnlyPrompt")
            ):
                is_major_new_task = bool(
                    re.search(
                        r"(重构|架构|新增模块|迁移|重新设计|\brefactor\b|\barchitect)",
                        user_input.lower(),
                    )
                )
                if not session.get("planApproved") or is_major_new_task:
                    session.update(planApproved=False, planLockActive=True)

            session_dirty = True

            session["lastRoute"] = estimate_turn_mode(user_input, config, directives, session)
            notice_mode = config.get("hookNoticeMode", "all")
            if notice_mode != "off":
                mode_key = session["lastRoute"]
                notice_md, has_special = _build_pre_invocation_notice(
                    mode_key,
                    directives,
                    session,
                    config,
                    model_name=model_name,
                    prev_model_name=prev_model,
                )
                if notice_md and (notice_mode == "all" or (notice_mode == "events_only" and has_special)):
                    inject_steps.append(_user_markdown_step(notice_md))
        else:
            # 同一回合或歧义延迟确认：不清空源码编辑/失败计数，推进调用游标并在必要时锚定旧轮用户步号上界
            if (
                (ambiguous_restart or is_system_wakeup_now)
                and not delayed_user_row_catchup
                and session.get("lastUserInputStep") is None
                and isinstance(last_initial_steps, int)
            ):
                session["lastUserInputStep"] = last_initial_steps
                session_dirty = True
            if delayed_user_row_catchup:
                _catchup_pending_user_boundaries(session, config, new_user_steps)
                session_dirty = True
            if ambiguous_restart:
                session["turnPendingConfirm"] = True
                # 每次歧义重启都追加一个按 initialNumSteps 标记的候选边界：
                # 若后续晚到用户行属于旧起点（如 K 场景 init=9, msg=10），仍命中早起点保留本轮无步号操作；
                # 若属于新重启（如 E 场景后台唤醒 init=9 后再真重发 init=19, msg=20），则精准命中新边界清除旧轮残留
                _push_turn_mark(session, initial_steps, reset=False)
                session_dirty = True
            # 系统唤醒通知不再提前结束待确认：无关任务通知可能先于晚到用户行落盘，
            # 保留待确认状态交由后续用户行或 Stop 核对（Stop 无新用户行时视为同一回合并清除）
            if isinstance(invocation_num, int) and invocation_num != last_invocation:
                session["lastInvocationNum"] = invocation_num
                session_dirty = True
            if isinstance(initial_steps, int) and initial_steps != last_initial_steps:
                session["lastTurnInitialSteps"] = initial_steps
                session_dirty = True
            if (
                latest_user_step is not None
                and not delayed_user_row_catchup
                and session.get("lastUserInputStep") is None
            ):
                session["lastUserInputStep"] = latest_user_step
                session["userRowPending"] = False
                session_dirty = True
            if model_switched and config.get("hookNoticeMode", "all") != "off":
                inject_steps.append(
                    _user_markdown_step(
                        f"> ⚠️ [AGY Pilot · 缓存预警] 检测到会话中途切换模型 `{prev_model}` → `{model_name}`，可能重置 Prompt Cache。"
                    )
                )

        messages: list[str] = []
        overrides = session.get("turnOverrides") or {}
        ro_active = bool(overrides.get("readOnlyOnly"))
        breaker_mode = _breaker_mode(config)
        breaker_active = bool(session.get("circuitBreakerTripped") and breaker_mode != "off")
        plan_active = _plan_locked(session, config)
        # 锁状态指纹去重：同一回合内锁状态未变时不再重复注入 systemMessage，遵循官方防上下文膨胀建议
        lock_key = (
            f"{session.get('lastTurnInputHash', '')}|ro={int(ro_active)}"
            f"|brk={int(breaker_active)}:{breaker_mode}|plan={int(plan_active)}"
        )
        if lock_key != session.get("lastInjectedLockKey"):
            if overrides.get("noAgents"):
                messages.append("[AGY Pilot] 本轮按用户要求仅限主会话执行。")
            session["lastInjectedLockKey"] = lock_key
            session_dirty = True
            if ro_active:
                messages.append("[AGY Pilot] 本轮已启用只读覆写：严禁修改任何文件，仅输出分析结论。")
            if breaker_active:
                if breaker_mode == "force_ask" and (ro_active or plan_active):
                    messages.append(
                        "[AGY Pilot 熔断确认] 请保持只读并汇报排查结果。回复「解除熔断」仅清除熔断，其他限制继续生效。"
                    )
                elif breaker_mode == "force_ask":
                    messages.append(
                        "[AGY Pilot 熔断确认] 连续失败已达阈值：请先简短只读核查真实根因（切忌盲猜乱改），"
                        "明确修复方案后请直接发起修改/写入工具调用——本地 Hook 会自动弹出确认框由用户当场决定是否解除熔断并继续"
                        "（切勿为此提前结束对话等待二次会话）；仅当用户在弹窗中明确拒绝或需多方案选型时，才停写并汇报诊断报告。"
                    )
                else:
                    messages.append(
                        "[AGY Pilot 熔断中] 写操作（含终端写入命令）已锁定，请切只读视角排查根因并向用户汇报方案；"
                        "用户可回复「解除熔断」或在控制面板解锁。批准计划只解除计划锁。"
                    )
            if plan_active:
                plan_msg = "[AGY Pilot Plan 守卫] 当前处于规划锁状态：请先输出清晰实施计划，等待用户批准后再修改源码。"
                if config.get("prePlanReview") and not overrides.get("skipPlanReview") and not overrides.get("noAgents"):
                    plan_msg += "（已开启写前计划冷审：提交方案前可先派 1 轮内置只读 research 查跨文件引用方遗漏。）"
                messages.append(plan_msg)

        policy_key, policy_msgs = _policy_messages(config, session)
        if policy_key != session.get("lastInjectedPolicyKey"):
            session["lastInjectedPolicyKey"] = policy_key
            session_dirty = True
            if policy_msgs:
                messages.extend(policy_msgs)

        if messages:
            inject_steps.append({"systemMessage": {"systemMessage": "\n".join(messages)}})

        return session_dirty

    update_session(conv_id, _mutate, data_dir=data_dir)
    if breaker_triggered:
        _audit_breaker_trip("PreInvocation", config, conv_id, "", data_dir)
    return {"injectSteps": inject_steps, "terminationBehavior": ""} if inject_steps else {}


def _handle_pre_tool_use(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """在工具执行前进行确定性安全与护栏校验：安全操作放行，越界/提权交宿主确认，违规拦截。"""
    conv_id = payload.get("conversationId")
    tool_call = payload.get("toolCall") or {}
    tool_name = normalize_tool_name(tool_call.get("name"))
    tool_call_id = str(tool_call.get("id") or "").strip()
    args = tool_call.get("args") or {}
    is_subagent = detect_subagent_or_swarm_worker(payload)
    session = load_session(conv_id, data_dir=data_dir)
    overrides = session.get("turnOverrides") or {}
    breaker_mode = _breaker_mode(config)
    breaker_active = bool(
        not is_subagent and breaker_mode != "off" and session.get("circuitBreakerTripped")
    )
    # 只读覆写 / Plan 锁仅约束主会话
    read_only = bool(not is_subagent and overrides.get("readOnlyOnly"))
    plan_locked = not is_subagent and _plan_locked(session, config) and not overrides.get("skipApproval")
    bypass_sandbox = args.get("BypassSandbox") is True or args.get("bypassSandbox") is True
    threshold = int(config.get("circuitBreakerThreshold") or 3)
    fail_count = max(
        int(session.get("consecutiveCmdFailures") or 0),
        int(session.get("editFailCycles") or 0),
    )

    def decide(decision: str, reason: str) -> dict[str, Any]:
        if decision == "deny" and tool_name == "run_command" and tool_call_id and not is_subagent:
            key = fingerprint(tool_call_id)
            deny_step = payload.get("stepIdx", payload.get("step_idx"))
            deny_step_int = deny_step if type(deny_step) is int else None
            deny_cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
            deny_dir_fp = results.dir_fingerprint(results.resolve_exec_dir(payload, args))
            deny_is_check = bool(cmd and results.check_parts(cmd, config)[0])

            def mark_denied(current: dict) -> bool:
                changed = False
                if not results.is_cancelled_call(current, key):
                    results.remember_cancelled_call(
                        current,
                        key,
                        has_id=True,
                        is_check=deny_is_check,
                        step=deny_step_int,
                        cmd_hash=deny_cmd_hash,
                        dir_fp=deny_dir_fp,
                    )
                    changed = True
                if key not in current["recentCalls"]:
                    results.close_call(current, key)
                    changed = True
                return changed

            update_session(conv_id, mark_denied, data_dir=data_dir)
        append_audit("PreToolUse", decision, reason, conv_id, tool_name, data_dir)
        return {"decision": decision, "reason": reason}

    def breaker_ask(target: str, extras: list[str]) -> dict[str, Any]:
        extra_hint = f"（注意：{'；'.join(extras)}）" if extras else ""
        _record_breaker_ask(conv_id, tool_call_id, data_dir)
        return decide("force_ask", (
            f"[AGY Pilot 熔断确认] 连续失败已达阈值 ({fail_count}/{threshold})，{target}"
            f"点击「允许」将立即解除熔断并继续执行；点击「拒绝」则保持锁定。{extra_hint}"
        ))

    cmd = extract_command_line(args) if tool_name == "run_command" else ""
    # 先处理所有硬拒绝，确认提示不能覆盖只读锁、计划锁或其他守卫的拒绝。
    confirmation = ""

    # 1. 隐私敏感路径防泄密守卫
    privacy_mode = config.get("privacyGuardMode", "deny")
    if privacy_mode != "off":
        if tool_name in FILE_READ_TOOLS or tool_name in FILE_WRITE_TOOLS:
            if any(is_sensitive_path(p, config) for p in extract_file_paths(args)):
                confirmation = "[AGY Pilot 隐私守卫] 目标路径命中敏感凭据保护规则。"
                if privacy_mode == "deny" or tool_name in FILE_READ_TOOLS:
                    return decide(privacy_mode, confirmation)
        elif tool_name in FILE_SEARCH_TOOLS:
            if any(is_sensitive_path(t, config) for t in extract_search_targets(args)):
                return decide(privacy_mode, "[AGY Pilot 隐私守卫] 检索范围命中敏感凭据保护规则，已禁止检索。")
        elif tool_name == "run_command":
            cmd_reason = check_command_sensitive_read(cmd, config)
            if cmd_reason:
                confirmation = f"[AGY Pilot 隐私守卫] {cmd_reason}。"
                if privacy_mode == "deny":
                    return decide("deny", confirmation)
            elif env_reason := check_env_dump(cmd):
                confirmation = f"[AGY Pilot 隐私守卫] {env_reason}，建议只读取所需的单个非敏感变量。"

    # 2. 外传网络与高危命令守卫
    if tool_name == "run_command":
        for key, title, check in (("outboundNetworkGuard", "零外联", check_outbound_network),
                                  ("dangerousCommandGuard", "高危命令", check_dangerous_command)):
            mode = config.get(key, "force_ask")
            reason = check(cmd) if mode != "off" else None
            if reason:
                notice = f"[AGY Pilot {title}守卫] {reason}。"
                if mode == "deny":
                    return decide("deny", notice)
                confirmation += notice

        # 只读覆写 / 熔断锁 / Plan 锁生效时（仅主会话），终端仅放行只读排查与测试验证命令
        if (read_only or breaker_active or plan_locked) and not is_lock_safe_command(cmd, config):
            if read_only:
                return decide("deny", "[AGY Pilot 只读守卫] 用户要求本轮“只看别改”，终端仅允许只读排查或测试命令。")
            if breaker_active and breaker_mode == "deny":
                return decide("deny", "[AGY Pilot 熔断锁] 当前仅允许只读排查或测试复现命令，请先向用户汇报根因与方案。")
            if confirmation:
                return decide("force_ask", confirmation)
            if breaker_active:
                extras = (["当前 Plan 计划亦尚未获批"] if plan_locked else []) + (
                    ["该命令请求出沙箱执行"] if bypass_sandbox else [])
                return breaker_ask("该终端命令可能产生写入或副作用。", extras)
            return decide("ask", "[AGY Pilot Plan 守卫] 计划尚未获批，该终端命令可能修改文件，请确认是否执行。")
        if confirmation:
            return decide("force_ask", confirmation)

    # 2.5 硬拦截 exit_plan_mode 防只读 Plan Mode 偷跑（仅主会话）
    if tool_name == "exit_plan_mode" and plan_locked:
        return decide("deny", (
            "[AGY Pilot Plan 守卫] 计划尚未获得用户明确批准，已禁止调用 exit_plan_mode 跳过审批。"
            "请先在对话正文中输出完整计划并等待用户回复批准。"
        ))

    # 3. 写文件工具的只读覆写 / Plan 审批锁 / 熔断守卫（主会话）与自保护 / 工作区边界守卫（全会话）
    if tool_name in FILE_WRITE_TOOLS:
        paths = extract_file_paths(args)
        if read_only:
            return decide("deny", "[AGY Pilot 只读守卫] 用户要求本轮“只看别改”，已拦截文件写入。")
        # 仅在修改非纯文档的源码时强拦截（优先级高于熔断弹窗，防止弹窗放行绕过 Plan 锁）
        if plan_locked and any(is_source_file(p) for p in paths):
            return decide("deny", (
                "[AGY Pilot Plan 守卫] 计划尚未获得用户批准，已拦截修改源码。"
                "请先在对话中输出完整计划等待确认（或由用户在提示中加上“跳过审批”）。"
            ))

        if confirmation and not (breaker_active and breaker_mode == "deny"):
            return decide("force_ask", confirmation)
        workspace_paths = payload.get("workspacePaths")
        cwd_val = payload.get("cwd")
        if not isinstance(workspace_paths, list):
            workspace_paths = [cwd_val] if isinstance(cwd_val, str) and cwd_val else []
        artifact_dir = payload.get("artifactDirectoryPath")
        artifact_str = artifact_dir if isinstance(artifact_dir, str) else None
        cwd_str = cwd_val if isinstance(cwd_val, str) else None
        protected = any(is_protected_guard_config_path(p) for p in paths)
        outside = any(is_outside_workspace(p, workspace_paths, artifact_str, cwd=cwd_str) for p in paths)

        if breaker_active and breaker_mode == "force_ask":
            extras = (["目标含护栏、MCP 或 Git 关键配置/钩子文件"] if protected else []) + (
                ["目标文件位于当前工作区之外"] if outside else [])
            return breaker_ask("写文件操作已触发熔断保护。", extras)
        if breaker_active:
            return decide("deny", (
                "[AGY Pilot 熔断锁] 连续失败次数已达上限，当前禁止继续盲改代码。"
                "请先只读排查根因并向用户汇报方案。"
            ))
        if protected:
            return decide("ask", "[AGY Pilot 自保护守卫] 目标文件属于护栏、MCP 或 Git 关键配置/钩子文件，请确认是否允许修改。")
        if outside:
            return decide("ask", (
                "[AGY Pilot 边界守卫] 目标文件位于当前工作区之外，请确认是否允许写入"
                "（常用跨仓目录建议加入 Antigravity Multi-folder Project）。"
            ))

    if not is_subagent and tool_name in SUBAGENT_DISPATCH_TOOLS:
        if overrides.get("noAgents"):
            return decide("deny", "[AGY Pilot] 本轮用户已明确禁用多 Agent。")
        # 3.5 省额保缓存模式下对自动派发子 Agent / 工作流执行确定性确认门禁
        if _effective_quota_saver(config, session):
            return decide("ask", (
                "[AGY Pilot 省额保缓存] 当前已开启省额保缓存模式，派发子 Agent/工作流将触发独立冷启动与更高配额消耗，请确认是否继续。"
            ))

    if tool_name == "run_command" and not is_subagent:
        pre_step = payload.get("stepIdx", payload.get("step_idx"))
        pre_step_int = pre_step if type(pre_step) is int else None
        pre_key = _call_event_key(tool_call_id, pre_step_int, tool_name, cmd)
        pre_transcript_path = resolve_transcript_path(payload)
        pre_exec_dir = results.resolve_exec_dir(payload, args)
        pre_cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
        pre_dir_fp = results.dir_fingerprint(pre_exec_dir)

        def _resolve_pre_identity(current: dict[str, Any], *, split_anon_dir: bool) -> tuple[str, bool, bool, bool]:
            """解析 PreToolUse 启动身份：规划行可见时先按原 seq 升序回绑既有匿名启动记录，再为本次启动分配未登记规划 ID。"""
            if tool_call_id:
                return pre_key, True, False, False
            rebound = False
            if pre_step_int is not None and pre_cmd_hash and pre_transcript_path:
                dir_resolver = lambda raw_cwd: results.dir_fingerprint(  # noqa: E731
                    results.resolve_exec_dir(payload, {"Cwd": raw_cwd})
                )
                is_exact_offset, planned_calls = lookup_planner_step_calls(
                    pre_transcript_path,
                    pre_step_int,
                    cmd_hash=pre_cmd_hash,
                    dir_fp_resolver=dir_resolver,
                    include_offsets=True,
                )
                if planned_calls:
                    rebound = results.rebind_anonymous_pre_calls(
                        current,
                        step=pre_step_int,
                        cmd_hash=pre_cmd_hash,
                        planned_calls=planned_calls,
                        is_check=split_anon_dir,
                        planner_exact_offset=is_exact_offset,
                    )
                planned_cid, all_registered = lookup_planner_launch_call_id(
                    pre_transcript_path,
                    pre_step_int,
                    cmd_hash=pre_cmd_hash,
                    exec_dir_fp=pre_dir_fp,
                    dir_fp_resolver=dir_resolver,
                    known_ekeys=results.known_call_event_keys(current),
                )
                if planned_cid:
                    return fingerprint(planned_cid), True, False, rebound
                if all_registered:
                    return "", False, True, rebound
            eff_key = results.resolve_anonymous_pre_key(
                current,
                pre_key,
                step=pre_step_int,
                tool_name=tool_name,
                cmd_hash=pre_cmd_hash,
                dir_fp=pre_dir_fp,
                is_check=split_anon_dir,
            )
            return eff_key, False, False, rebound

        if pre_key and results.check_parts(cmd, config)[0]:

            def _register_pre(current: dict[str, Any]) -> bool:
                anchored = results.ensure_scope_anchor(current, payload)
                proj_changed = results.ensure_project_name(current, payload)
                eff_pre_key, eff_pre_has_id, is_dup_pre, rebound = _resolve_pre_identity(current, split_anon_dir=True)
                if is_dup_pre or not eff_pre_key:
                    return anchored or proj_changed or rebound
                open_key, open_label, member_pairs, _, _, _ = results.resolve_command_targets(
                    cmd, config, exec_dir=pre_exec_dir, anchor_fp=str(current.get("scopeAnchor") or "")
                )
                began = results.begin_key(
                    current,
                    eff_pre_key,
                    check_key=open_key,
                    member_keys=[m[0] for m in member_pairs],
                    label=open_label,
                    member_pairs=member_pairs,
                    step=pre_step_int,
                    cmd_hash=pre_cmd_hash,
                    dir_fp=pre_dir_fp,
                    has_id=eff_pre_has_id,
                )
                return anchored or proj_changed or rebound or began

            update_session(conv_id, _register_pre, data_dir=data_dir)
        elif pre_key and cmd and not is_readonly_shell_command(cmd):
            # 非只读普通命令在 PreToolUse 提前独立分配执行序号 seq，不占用 calls 且不影响 scopeAnchor 升格

            def _register_plain_pre(current: dict[str, Any]) -> bool:
                eff_pre_key, eff_pre_has_id, is_dup_pre, rebound = _resolve_pre_identity(current, split_anon_dir=False)
                if is_dup_pre or not eff_pre_key:
                    return rebound
                return results.register_plain_call(
                    current,
                    eff_pre_key,
                    step=pre_step_int,
                    cmd_hash=pre_cmd_hash,
                    has_id=eff_pre_has_id,
                ) or rebound

            update_session(conv_id, _register_plain_pre, data_dir=data_dir)

    # 4. 未命中拦截规则时的精确放行：出沙箱提权命令交由宿主审批("ask")，其余安全操作明确放行("allow")
    if tool_name == "run_command" and bypass_sandbox:
        return {"decision": "ask"}
    return {"decision": "allow"}


def _call_event_key(
    tool_call_id: str, step_int: int | None, tool_name: str, cmd_text: str = ""
) -> str:
    """生成单次工具调用的脱敏去重事件键：有 ID 用 ID；无 ID 时结合步号、工具名与命令指纹区分同批命令。"""
    if tool_call_id:
        return fingerprint(tool_call_id)
    if step_int is None:
        return ""
    if tool_name == "run_command" and cmd_text.strip():
        return fingerprint(f"{step_int}:{tool_name}:{fingerprint(cmd_text.strip())}")
    return fingerprint(f"{step_int}:{tool_name}")


def _handle_post_tool_use(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """纯本地加锁更新会话源码修改、测试状态、反削弱断言审计与失败熔断计数（子 Agent 自动跳过）。"""
    if detect_subagent_or_swarm_worker(payload):
        return {}
    conv_id = payload.get("conversationId")
    tool_call = payload.get("toolCall") or {}
    tool_name = normalize_tool_name(tool_call.get("name"))
    tool_call_id = str(tool_call.get("id") or "").strip()
    args = tool_call.get("args") or {}
    if tool_name == "apply_edits" and args.get("dryRun") is True:
        return {}
    transcript_path = resolve_transcript_path(payload)
    cmd_text = extract_command_line(args) if tool_name == "run_command" else ""
    error, code, status, matched_step = results.outcome_with_step(payload, transcript_path, tool_call_id, cmd_text)
    host_status = results.host_status(payload)
    in_progress = host_status in results.IN_PROGRESS and not error
    if in_progress and tool_name != "run_command":
        return {}
    step = payload.get("stepIdx", payload.get("step_idx"))
    step_int = step if type(step) is int else None
    raw_payload_error = bool(str(payload.get("error") or "").strip())
    raw_payload_code = payload.get("exitCode", payload.get("exit_code"))
    has_payload_exit_code = type(raw_payload_code) is int
    min_step = (
        latest_step_index(transcript_path)
        if tool_name == "run_command" and status == "unknown" and step_int is None and transcript_path
        else None
    )
    event_key = _call_event_key(tool_call_id, step_int, tool_name, cmd_text)

    weakening_audit: dict[str, Any] | None = None
    if tool_name in FILE_WRITE_TOOLS and not error:
        # 懒加载：断言审计依赖 ast/textwrap，仅写文件时需要
        from hooks.test_audit import detect_test_assertion_weakening  # noqa: PLC0415

        weakening_audit = detect_test_assertion_weakening(tool_name, args)

    breaker_mode = _breaker_mode(config)
    breaker_triggered = False
    breaker_unlocked = False
    weakening_recorded = False
    is_write_action = (tool_name in FILE_WRITE_TOOLS) or (
        tool_name == "run_command" and not is_lock_safe_command(cmd_text, config)
    )

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal breaker_triggered, breaker_unlocked, weakening_recorded
        changed, breaker_triggered = _reconcile_and_trip(session, config, transcript_path)
        if results.ensure_scope_anchor(session, payload):
            changed = True
        if results.ensure_project_name(session, payload):
            changed = True
        exec_dir = results.resolve_exec_dir(payload, args) if tool_name == "run_command" else ""
        anchor_fp = str(session.get("scopeAnchor") or "")
        if tool_name == "run_command":
            record_run_command_payload(
                session,
                has_step_idx=step_int is not None,
                has_call_id=bool(tool_call_id),
                has_error=raw_payload_error,
                has_exit_code=has_payload_exit_code,
            )
            changed = True
        overrides = session.get("turnOverrides") or {}
        revision = session["revision"]
        call_seq: int | None = None
        is_not_exec = (
            failure_tracker.cancelled(error)
            or failure_tracker.limited(error)
            or host_status in results.NOT_EXECUTED
        )
        cmd_hash = fingerprint(cmd_text.strip()) if (tool_name == "run_command" and cmd_text and cmd_text.strip()) else ""
        raw_dir_fp = results.dir_fingerprint(exec_dir) if tool_name == "run_command" else ""
        has_explicit_cwd = results.has_explicit_exec_dir(args) if tool_name == "run_command" else True

        # 统一前置还原真实调用身份（eff_call_id / eff_event_key）：
        # 省略 callId 时优先从 transcript 精确结果行或唯一规划行还原原 tool_call_id；
        # 若日志尚未落盘则匹配同 (step, cmdHash) 唯一在途调用，确保后续目录范围、执行序号与取消记录全程沿用启动身份。
        eff_call_id = tool_call_id
        eff_event_key = event_key
        eff_matched_step = matched_step
        if tool_name == "run_command" and not tool_call_id:
            if transcript_path:
                for cand_s in (matched_step, step_int):
                    if type(cand_s) is int:
                        r_cid, r_step = lookup_step_call_info(
                            transcript_path,
                            cand_s,
                            cmd_hash=cmd_hash,
                            not_executed_only=is_not_exec,
                        )
                        if r_cid and results.is_ekey_cmd_compatible(session, fingerprint(r_cid), cmd_hash):
                            eff_call_id = r_cid
                            eff_event_key = fingerprint(r_cid)
                            if type(r_step) is int and (eff_matched_step is None or eff_matched_step == step_int):
                                eff_matched_step = r_step
                            break
            if not eff_call_id and (type(eff_matched_step) is int or type(step_int) is int or is_not_exec):
                unique_open = results.find_unique_open_call(
                    session,
                    step=eff_matched_step,
                    planner_step=step_int,
                    cmd_hash=cmd_hash,
                    dir_fp=(raw_dir_fp if has_explicit_cwd else ""),
                    require_step_match=(not is_not_exec),
                )
                if isinstance(unique_open, dict) and unique_open.get("ekey"):
                    eff_event_key = str(unique_open["ekey"])
                    if unique_open.get("callId"):
                        eff_call_id = str(unique_open["callId"])

        has_eff_id = bool(eff_call_id) or (bool(eff_event_key) and eff_event_key != event_key)
        eff_step = eff_matched_step if type(eff_matched_step) is int else step_int
        eff_planner_step = step_int
        tx_planner_step: int | None = None
        transcript_not_exec = False
        transcript_not_exec_step: int | None = None
        planner_dir_fp = ""
        earlier_planner_sibs: list[str] = []
        if tool_name == "run_command" and transcript_path:
            if eff_call_id:
                # 即使回调直接提供了 exitCode 且省略 stepIdx，仍按精确 callId 从日志恢复规划步、结果步、规划目录与取消终态
                call_tx_info = inspect_call_in_transcript(transcript_path, eff_call_id)
                p_bound = call_tx_info.get("plannerStep")
                planned_r = call_tx_info.get("plannedResultStep")
                actual_r = call_tx_info.get("actualResultStep")
                if type(p_bound) is int:
                    eff_planner_step = p_bound
                    tx_planner_step = p_bound
                if eff_matched_step is None and type(actual_r) is int:
                    eff_matched_step = actual_r
                if eff_step is None:
                    eff_step = actual_r if type(actual_r) is int else (planned_r if type(planned_r) is int else None)
                if is_not_exec and type(eff_planner_step) is int and eff_step == eff_planner_step:
                    cand_r = actual_r if type(actual_r) is int else planned_r
                    if type(cand_r) is int:
                        eff_step = cand_r
                planned_cwd = str(call_tx_info.get("plannedCwd") or "")
                if not has_explicit_cwd and planned_cwd:
                    planner_dir_fp = results.dir_fingerprint(
                        results.resolve_exec_dir(payload, {"Cwd": planned_cwd})
                    )
                earlier_planner_sibs = [
                    str(sid) for sid in (call_tx_info.get("earlierSiblingIds") or []) if isinstance(sid, str) and sid
                ]
                transcript_not_exec = bool(call_tx_info.get("notExecuted"))
                tx_ne_step = call_tx_info.get("notExecutedStep")
                transcript_not_exec_step = tx_ne_step if type(tx_ne_step) is int else None
                # 若回调携带的 callId 未在规划/结果行中单独命中，但所指规划步下全部同名调用均已落盘取消，同样视为已取消
                if (
                    not transcript_not_exec
                    and p_bound is None
                    and actual_r is None
                    and (type(eff_step) is int or type(eff_planner_step) is int)
                ):
                    transcript_not_exec, transcript_not_exec_step = has_not_executed_in_transcript(
                        transcript_path,
                        step=eff_step,
                        planner_step=eff_planner_step,
                        cmd_hash=cmd_hash,
                    )
            else:
                if type(eff_step) is int:
                    p_bound, r_bound = lookup_planner_step_bounds(
                        transcript_path,
                        eff_step,
                        call_id="",
                        cmd_hash=cmd_hash,
                    )
                    if type(p_bound) is int:
                        eff_planner_step = p_bound
                        tx_planner_step = p_bound
                    if is_not_exec and type(r_bound) is int and eff_step == p_bound:
                        eff_step = r_bound
                transcript_not_exec, transcript_not_exec_step = has_not_executed_in_transcript(
                    transcript_path,
                    step=eff_step,
                    planner_step=eff_planner_step,
                    cmd_hash=cmd_hash,
                )

        # 若规划行晚于匿名 PreToolUse 落盘，在回调按规划顺序回绑真实存在的匿名槽位（不伪造未启动项），
        # 并对旧版升级缺失兄弟按需派生同批 (rev, seq, sub) 保持早于后续独立重跑
        if (
            tool_name == "run_command"
            and eff_call_id
            and eff_event_key
            and transcript_path
            and type(eff_planner_step) is int
            and cmd_hash
            and not results.has_open_call(session, eff_event_key, eff_call_id)
            and not results.has_plain_call(session, eff_event_key, call_id=eff_call_id)
            and eff_event_key not in session["recentCalls"]
            and results.lookup_settled_call(session, eff_event_key) is None
        ):
            _, batch_planned = lookup_planner_step_calls(
                transcript_path,
                eff_planner_step,
                cmd_hash=cmd_hash,
                dir_fp_resolver=lambda raw_cwd: results.dir_fingerprint(
                    results.resolve_exec_dir(payload, {"Cwd": raw_cwd})
                ),
                include_offsets=True,
            )
            if len(batch_planned) >= 2 and results.materialize_anonymous_planner_batch(
                session,
                planner_step=eff_planner_step,
                cmd_hash=cmd_hash,
                planned_calls=batch_planned,
                target_call_id=eff_call_id,
                dir_fp=(raw_dir_fp if has_explicit_cwd else planner_dir_fp),
            ):
                changed = True

        # 若 PreToolUse 省略了 callId（以匿名步号键登记），而本次回调携带或从日志补出了明确 callId，
        # 先将唯一匹配的匿名在途记录迁转绑定至 eff_event_key，完整继承原源码版本、执行序号与锁定目录；
        # 若同规划步同目录前排尚有未登记兄弟，则不让后排调用抢领唯一早启动占位，防止逆序回调时序号倒挂
        has_unregistered_earlier_sib = bool(
            earlier_planner_sibs
            and any(fingerprint(sid) not in results.known_call_event_keys(session) for sid in earlier_planner_sibs)
        )
        if (
            tool_name == "run_command"
            and eff_call_id
            and eff_event_key
            and not has_unregistered_earlier_sib
            and not results.has_open_call(session, eff_event_key, eff_call_id)
            and not results.has_plain_call(session, eff_event_key, call_id=eff_call_id)
            and eff_event_key not in session["recentCalls"]
            and results.lookup_settled_call(session, eff_event_key) is None
        ):
            if results.promote_anonymous_open_call(
                session,
                target_ekey=eff_event_key,
                call_id=eff_call_id,
                steps={s for s in (step_int, eff_step, eff_planner_step) if type(s) is int},
                cmd_hash=cmd_hash,
                dir_fp=(raw_dir_fp if has_explicit_cwd else planner_dir_fp),
            ):
                changed = True

        known_key, known_mpairs, known_label = (
            results.lookup_open_spec(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else ("", [], "")
        )
        known_members = [m[0] for m in known_mpairs]
        open_start_step = (
            results.lookup_open_start_step(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else None
        )
        start_step_cands = [s for s in (open_start_step, eff_planner_step, step_int) if type(s) is int]
        call_start_step = min(start_step_cands) if start_step_cands else None
        locked_dir_fp = (
            results.lookup_open_dir_fp(session, eff_event_key, eff_call_id)
            if (tool_name == "run_command" and not has_explicit_cwd)
            else ""
        )
        dir_fp = locked_dir_fp or raw_dir_fp
        is_check_cmd = bool(
            tool_name == "run_command"
            and (known_key or (cmd_text and results.check_parts(cmd_text, config)[0]))
        )
        has_open_invocation = bool(
            tool_name == "run_command"
            and (
                results.has_open_call(session, eff_event_key, eff_call_id)
                or results.has_plain_call(session, eff_event_key, call_id=eff_call_id)
            )
        )
        is_terminal_fail = bool(
            tool_name == "run_command"
            and not in_progress
            and not is_not_exec
            and (status == "failed" or error)
        )
        call_sub = 0
        call_from_anon = False
        defer_unverified_pass = False
        if eff_event_key:
            has_sibling = (
                results.has_sibling_open_call(
                    session,
                    eff_event_key,
                    step=eff_step,
                    planner_step=eff_planner_step,
                    cmd_hash=cmd_hash,
                    dir_fp=(dir_fp if (has_explicit_cwd or locked_dir_fp) else ""),
                    check_key=known_key,
                )
                if tool_name == "run_command"
                else False
            )
            if tool_name == "run_command" and results.is_cancelled_invocation(
                session,
                event_key=eff_event_key,
                has_call_id=has_eff_id,
                step=eff_step,
                planner_step=eff_planner_step,
                cmd_hash=cmd_hash,
                dir_fp=dir_fp,
                has_open_call_flag=has_open_invocation,
                has_sibling_open=has_sibling,
                has_explicit_cwd=(has_explicit_cwd or bool(locked_dir_fp)),
                is_passed=(not in_progress and not is_not_exec and not error and status == "passed"),
                is_terminal_fail=is_terminal_fail,
                is_check=is_check_cmd,
            ):
                return changed
            # 日志已明确记录该调用为未执行/取消终态时，拒绝接受迟到的矛盾成功或进行中回调，并就地按取消收尾
            if tool_name == "run_command" and not is_not_exec and transcript_not_exec:
                tx_cancel_step = (
                    transcript_not_exec_step if type(transcript_not_exec_step) is int else eff_step
                )
                prev_settled = results.lookup_settled_call(session, eff_event_key)
                if isinstance(prev_settled, dict) and prev_settled.get("ok") is True:
                    was_tripped = bool(session.get("circuitBreakerTripped"))
                    results.revoke_passed_call(
                        session,
                        config,
                        event_key=eff_event_key,
                        settled=prev_settled,
                        cmd=cmd_text,
                        remove_outcome=True,
                        step=tx_cancel_step,
                        planner_step=eff_planner_step,
                        has_call_id=has_eff_id,
                        exec_dir=exec_dir,
                        anchor_fp=anchor_fp,
                    )
                    if type(tx_cancel_step) is int:
                        verification.remember_claim(session, tx_cancel_step)
                    if not was_tripped and session.get("circuitBreakerTripped"):
                        breaker_triggered = True
                    return True
                cancel_rev, cancel_seq = revision, 0
                cancel_sub = results.lookup_open_sub(session, eff_event_key, eff_call_id)
                if results.has_open_call(session, eff_event_key, eff_call_id):
                    cancel_rev, cancel_seq = results.close_call_identity(
                        session, eff_event_key, step=eff_step, call_id=eff_call_id, verify_step=step_int
                    )
                else:
                    results.close_call(session, eff_event_key)
                verification.drop_pending_call(session, eff_call_id, eff_event_key)
                results.pop_plain_pending(session, call_id=eff_call_id, event_key=eff_event_key, step=eff_step)
                results.pop_plain_call(
                    session, eff_event_key, step=eff_step, cmd_hash=cmd_hash, has_call_id=has_eff_id
                )
                results.remember_cancelled_call(
                    session,
                    eff_event_key,
                    has_id=has_eff_id,
                    is_check=is_check_cmd,
                    step=tx_cancel_step,
                    planner_step=eff_planner_step,
                    cmd_hash=cmd_hash,
                    dir_fp=dir_fp,
                )
                if cancel_seq > 0:
                    tx_ckey = known_key
                    tx_cmembers = list(known_members)
                    if not tx_ckey and cmd_text:
                        tc_key, _, tc_mpairs, _, tc_parts, _ = results.resolve_command_targets(
                            cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp
                        )
                        if tc_parts:
                            tx_ckey = tc_key
                            tx_cmembers = [m[0] for m in tc_mpairs]
                    if tx_ckey:
                        verification.cancel_pending_call(
                            session,
                            check_key=tx_ckey,
                            member_keys=tx_cmembers,
                            revision=cancel_rev,
                            seq=cancel_seq,
                            sub=cancel_sub,
                            config=config,
                        )
                if type(tx_cancel_step) is int:
                    verification.remember_claim(session, tx_cancel_step)
                return True
            settled_hit = (
                results.lookup_settled_call(session, eff_event_key) if tool_name == "run_command" else None
            )
            is_conflict_terminal = bool(
                tool_name == "run_command"
                and (is_not_exec or (not in_progress and (status == "failed" or error)))
            )
            # 三类精准回查：
            # 1) 冲突终态未按 eff_event_key 直接命中（含旧会话升级）；
            # 2) 省略且未能还原 callId 时按步号重投（含成功/失败/取消）；
            # 3) 带/已还原 callId 但无独立 PreToolUse 在途记录的重复成功回调：按 anon_only=True 反向回查同一步匿名结算记录。
            need_anon_reverse = bool(
                tool_name == "run_command"
                and has_eff_id
                and not is_conflict_terminal
                and type(eff_step) is int
            )
            if (
                tool_name == "run_command"
                and (is_conflict_terminal or (not has_eff_id and type(eff_step) is int) or need_anon_reverse)
                and settled_hit is None
                and cmd_text
                and not has_open_invocation
            ):
                l_key, l_label, l_mpairs, _, l_parts, _ = results.resolve_command_targets(
                    cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp
                )
                if l_parts:
                    settled_hit = results.lookup_conflict_target(
                        session,
                        step=eff_step,
                        check_key=l_key,
                        member_keys=[m[0] for m in l_mpairs],
                        label=l_label,
                        event_key=eff_event_key,
                        has_call_id=has_eff_id,
                        transcript_path=transcript_path,
                        allow_legacy_fallback=is_conflict_terminal,
                        config=config,
                        anchor_fp=anchor_fp,
                        anon_only=need_anon_reverse,
                        dir_fp=dir_fp,
                    )
                elif type(eff_step) is int:
                    settled_hit = results.lookup_plain_by_step(
                        session,
                        step=eff_step,
                        event_key=eff_event_key,
                        has_call_id=has_eff_id,
                        cmd_hash=cmd_hash,
                        transcript_path=transcript_path if is_conflict_terminal else None,
                        anon_only=need_anon_reverse,
                        dir_fp=dir_fp,
                    )
            # 省略 callId 且省略 args.Cwd 的非冲突重复检查回调：若该结果步号已被其他目录的检查消费，绝不冒充当前目录新通过
            if (
                tool_name == "run_command"
                and not tool_call_id
                and not has_explicit_cwd
                and not is_conflict_terminal
                and not has_open_invocation
                and is_check_cmd
                and settled_hit is None
                and results.has_settled_step_any_dir(session, step=eff_step, cmd_hash=cmd_hash)
            ):
                return changed
            # 凡在去重窗口内，或能通过 settledCalls/evidenceLog/evidenceFloor/各回合流水/兼容查找定位到已结算记录的调用，
            # 均走冲突撤销/改判或去重忽略路径，绝不再分配新序号
            if eff_event_key in session["recentCalls"] or isinstance(settled_hit, dict):
                # 同一次调用此前已被认证为通过，但本次最终回调给出明确失败或未执行状态：撤销认证，宁可保守不放行
                settled = settled_hit if isinstance(settled_hit, dict) else None
                if not (isinstance(settled, dict) and settled.get("ok") is True):
                    if isinstance(settled, dict) and eff_event_key not in session["recentCalls"]:
                        results.touch_recent_call(session, eff_event_key)
                        return True
                    return changed
                if is_not_exec:
                    was_tripped = bool(session.get("circuitBreakerTripped"))
                    results.revoke_passed_call(
                        session,
                        config,
                        event_key=eff_event_key,
                        settled=settled,
                        cmd=cmd_text,
                        remove_outcome=True,
                        step=eff_step,
                        planner_step=eff_planner_step,
                        has_call_id=has_eff_id,
                        exec_dir=exec_dir,
                        anchor_fp=anchor_fp,
                    )
                    if type(eff_step) is int:
                        verification.remember_claim(session, eff_step)
                    if not results.is_prior_turn_activity(
                        session, step=eff_step, start_step=call_start_step, seq=settled.get("seq")
                    ):
                        session["pauseRetries"] = True
                    if not was_tripped and session.get("circuitBreakerTripped"):
                        breaker_triggered = True
                    return True
                if not in_progress and (status == "failed" or error):
                    was_tripped = bool(session.get("circuitBreakerTripped"))
                    verified_start_cands = [s for s in (open_start_step, tx_planner_step) if type(s) is int]
                    verified_override_start = min(verified_start_cands) if verified_start_cands else None
                    results.override_settled_failure(
                        session,
                        config,
                        event_key=eff_event_key,
                        settled=settled,
                        cmd=cmd_text,
                        error=error,
                        code=code,
                        readonly=is_readonly_shell_command(cmd_text),
                        claimed_step=eff_step,
                        planner_step=tx_planner_step,
                        start_step=verified_override_start,
                        has_call_id=has_eff_id,
                        exec_dir=exec_dir,
                        anchor_fp=anchor_fp,
                    )
                    if not was_tripped and session.get("circuitBreakerTripped"):
                        breaker_triggered = True
                    return True
                return changed
            if tool_name == "run_command":
                # 未预先登记（不在 calls/pendingChecks/pendingReconciles 中）时，无论是否从日志补出 ID，均须以最早关联步号核对所属源码版本；
                # 仅可识别检查或已登记的在途调用在结果未确认时保持开放，普通命令绝不占用调用身份表
                step_cands = [s for s in (eff_planner_step, step_int, eff_step) if type(s) is int]
                is_unverified_open = results.is_open_call_unverified_rev(session, eff_event_key, eff_call_id)
                if is_unverified_open and step_cands:
                    if results.rebind_unverified_open_rev(
                        session,
                        event_key=eff_event_key,
                        call_id=eff_call_id,
                        steps=set(step_cands),
                        cmd_hash=cmd_hash,
                        dir_fp=dir_fp,
                        config=config,
                    ):
                        is_unverified_open = False
                        changed = True
                call_sub = results.lookup_open_sub(session, eff_event_key, eff_call_id)
                call_from_anon = results.lookup_open_from_anon(session, eff_event_key, eff_call_id)
                # 缺乏 PreToolUse 启动登记（或仅由无步号 RUNNING 暂估了版本）且本回调与日志均无任何步号证据，
                # 但会话中存在更早源码版本的未认领同命令同目录匿名启动（或有步号历史的旧版缺失 fromAnon 结算）时，
                # 即使当前单条回调省略/置空 transcriptPath，也绝不直接认证新版本，暂缓为待对账 unknown 待后续有路径时核实
                session_has_step_history = bool(
                    transcript_path
                    or session.get("revisionSteps")
                    or session.get("revisionEditSteps")
                    or type(session.get("revisionStep")) is int
                    or type(session.get("lastUserInputStep")) is int
                )
                if (
                    not in_progress
                    and not is_not_exec
                    and status == "passed"
                    and is_check_cmd
                    and (not has_open_invocation or is_unverified_open)
                    and not step_cands
                    and results.has_older_revision_anonymous_open_call(
                        session,
                        cmd_hash=cmd_hash,
                        dir_fp=dir_fp,
                        cur_rev=session["revision"],
                        allow_legacy_unknown=session_has_step_history,
                    )
                ):
                    defer_unverified_pass = True
                inferred_step = (
                    None
                    if results.has_open_call(session, eff_event_key, eff_call_id)
                    else (min(step_cands) if step_cands else None)
                )
                is_tracked_cmd = bool(
                    (cmd_text and results.check_parts(cmd_text, config)[0])
                    or results.has_open_call(session, eff_event_key, eff_call_id)
                )
                if in_progress or defer_unverified_pass or (status == "unknown" and not is_not_exec):
                    if is_tracked_cmd:
                        t_key, t_label, t_mpairs, _, t_parts, _ = (
                            results.resolve_command_targets(
                                cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp
                            )
                            if cmd_text
                            else ("", "", [], [], [], True)
                        )
                        revision, call_seq = results.call_identity(
                            session,
                            eff_event_key,
                            step=inferred_step,
                            call_id=eff_call_id,
                            verify_step=step_int,
                            check_key=known_key or (t_key if t_parts else ""),
                            member_keys=known_members if known_key else ([m[0] for m in t_mpairs] if t_parts else ()),
                            label=known_label or (t_label if t_parts else ""),
                            member_pairs=known_mpairs if known_key else (t_mpairs if t_parts else ()),
                            cmd_hash=cmd_hash,
                            dir_fp=dir_fp,
                        )
                        if (not has_open_invocation or is_unverified_open) and not step_cands:
                            results.mark_open_call_unverified_rev(session, eff_event_key)
                    else:
                        existing_plain = results.find_plain_pending(
                            session, call_id=eff_call_id, event_key=eff_event_key, step=step_int
                        )
                        if isinstance(existing_plain, dict):
                            revision, call_seq = existing_plain["rev"], existing_plain["seq"]
                        else:
                            pre_plain = results.pop_plain_call(
                                session, eff_event_key, step=step_int, cmd_hash=cmd_hash, has_call_id=has_eff_id
                            )
                            if isinstance(pre_plain, dict):
                                revision, call_seq = pre_plain["rev"], pre_plain["seq"]
                            else:
                                revision, call_seq = session["revision"], verification.next_seq(session)
                else:
                    plain_hit = (
                        results.pop_plain_pending(
                            session, call_id=eff_call_id, event_key=eff_event_key, step=step_int
                        )
                        if not results.has_open_call(session, eff_event_key, eff_call_id)
                        else None
                    )
                    if not isinstance(plain_hit, dict) and not results.has_open_call(session, eff_event_key, eff_call_id):
                        plain_hit = results.pop_plain_call(
                            session, eff_event_key, step=step_int, cmd_hash=cmd_hash, has_call_id=has_eff_id
                        )
                    if isinstance(plain_hit, dict):
                        revision, call_seq = plain_hit["rev"], plain_hit["seq"]
                        results.touch_recent_call(session, eff_event_key)
                    else:
                        revision, call_seq = results.close_call_identity(
                            session, eff_event_key, step=inferred_step, call_id=eff_call_id, verify_step=step_int
                        )
            elif in_progress:
                pending = session["pendingChecks"]
                if eff_event_key not in pending and len(pending) >= 128:
                    pending.pop(next(iter(pending)))
                revision = pending.setdefault(eff_event_key, revision)
            else:
                revision = results.close_call(session, eff_event_key)
            changed = True
        if is_not_exec:
            verification.drop_pending_call(session, eff_call_id, eff_event_key)
            if tool_name == "run_command":
                results.pop_plain_pending(session, call_id=eff_call_id, event_key=eff_event_key, step=eff_step)
                results.pop_plain_call(
                    session, eff_event_key, step=eff_step, cmd_hash=cmd_hash, has_call_id=has_eff_id
                )
            if tool_name == "run_command" and eff_event_key:
                # 若省略 callId 的取消已精确还原到具体原调用（has_eff_id=True），仅封锁该精确调用键，
                # 绝不额外写入宽泛的 hasId=False 规划步记录，从根源杜绝误伤同批兄弟调用
                results.remember_cancelled_call(
                    session,
                    eff_event_key,
                    has_id=has_eff_id,
                    is_check=is_check_cmd,
                    step=eff_step,
                    planner_step=eff_planner_step,
                    cmd_hash=cmd_hash,
                    dir_fp=dir_fp,
                )
            if tool_name == "run_command" and type(call_seq) is int and call_seq > 0:
                cancel_key = known_key
                cancel_members = list(known_members)
                if not cancel_key and cmd_text:
                    c_key, _, c_mpairs, _, c_parts, _ = results.resolve_command_targets(
                        cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp
                    )
                    if c_parts:
                        cancel_key = c_key
                        cancel_members = [m[0] for m in c_mpairs]
                if cancel_key:
                    verification.cancel_pending_call(
                        session,
                        check_key=cancel_key,
                        member_keys=cancel_members,
                        revision=revision,
                        seq=call_seq,
                        sub=call_sub,
                        config=config,
                    )
            if type(eff_matched_step) is int:
                verification.remember_claim(session, eff_matched_step)
            if not results.is_prior_turn_activity(
                session, step=eff_step, start_step=call_start_step, seq=call_seq
            ):
                session["pauseRetries"] = True
            changed = True
            if eff_call_id and eff_call_id in session["pendingBreakerUnlockCallIds"]:
                session["pendingBreakerUnlockCallIds"].remove(eff_call_id)
            return changed
        if in_progress or defer_unverified_pass:
            results.finish_command(
                session,
                config,
                cmd_text,
                revision,
                "",
                None,
                "unknown",
                is_readonly_shell_command(cmd_text),
                step=step_int,
                start_step=call_start_step,
                call_id=eff_call_id,
                has_call_id=has_eff_id,
                min_step=min_step,
                seq=call_seq,
                sub=call_sub,
                from_anon=call_from_anon,
                event_key=eff_event_key,
                claimed_step=eff_matched_step,
                exec_dir=exec_dir,
                override_dir_fp=dir_fp,
                anchor_fp=anchor_fp,
                fallback_key=known_key,
                fallback_members=known_members,
                fallback_label=known_label,
                fallback_member_pairs=known_mpairs if known_key else None,
                unverified_launch=(not has_open_invocation or defer_unverified_pass),
            )
            return True
        if session["pauseRetries"] and tool_name in FILE_WRITE_TOOLS.union({"run_command"}):
            session["pauseRetries"] = False
            changed = True
        rejected_breaker_ask = False

        # 若处于熔断状态且本次工具通过弹窗确认放行，则当场解除熔断锁并清零历史失败计数
        if session.get("circuitBreakerTripped"):
            if breaker_mode == "off":
                clear_breaker_state(session)
                changed = True
            else:
                pending_ids = [
                    str(cid)
                    for cid in (session.get("pendingBreakerUnlockCallIds") or [])
                    if str(cid)
                ]
                matched_pending = bool(tool_call_id and tool_call_id in pending_ids)
                if matched_pending or (not tool_call_id and session["breakerAskTriggered"]
                                       and breaker_mode == "force_ask" and is_write_action):
                    if _is_user_rejection_error(error):
                        rejected_breaker_ask = True
                        if matched_pending:
                            session["pendingBreakerUnlockCallIds"] = [
                                cid for cid in pending_ids if cid != tool_call_id
                            ]
                            changed = True
                    else:
                        clear_breaker_state(session)
                        breaker_unlocked = True
                        changed = True

        if rejected_breaker_ask:
            return changed

        if tool_name in FILE_WRITE_TOOLS or tool_name == "run_command" or tool_name == "invoke_subagent":
            session["totalActionCount"] = int(session.get("totalActionCount") or 0) + 1
            changed = True

        if tool_name == "invoke_subagent" and not error:
            sub_type = str(args.get("TypeName") or args.get("typeName") or "").strip().lower()
            if sub_type in ("research", "pilot-reviewer"):
                session["postPlanReviewDone"] = True
                changed = True

        if tool_name in FILE_WRITE_TOOLS and not error:
            edited = list(session.get("editedSourceFiles") or [])
            sess_edited = list(session.get("sessionEditedFiles") or [])
            paths = extract_file_paths(args)
            if any(is_source_file(p) for p in paths):
                verification.edited(session, config)
                # 记录本次修改的步号水位：此前启动的后台任务不得为新版本作证。
                # 除已落盘步号外，还纳入待对账队列中已知的调用步号（其日志可能尚未落盘）
                known_steps = [
                    s for s in (
                        step_int,
                        latest_step_index(transcript_path) if transcript_path else None,
                        *(it.get("step") for it in session.get("pendingReconciles") or []),
                    ) if type(s) is int
                ]
                if known_steps:
                    verification.record_revision_step(
                        session, session["revision"], max(known_steps), explicit_edit_step=step_int
                    )
                session["postPlanReviewDone"] = False
                if len(args) > 1:
                    failure_tracker.patch(session, json.dumps(args, sort_keys=True))
            edit_steps = session.get("turnEditSteps")
            if not isinstance(edit_steps, dict):
                edit_steps = session["turnEditSteps"] = {}
            if step_int is not None:
                edit_step: int | None = step_int
            else:
                # 无显式 stepIdx 时记录会话内单调递增的编辑序号，回溯重置时按真实发生顺序（而非推算步号）判定归属
                session["editSeq"] = int(session.get("editSeq") or 0) + 1
                edit_order = session.get("turnEditOrder")
                if not isinstance(edit_order, dict):
                    edit_order = session["turnEditOrder"] = {}
                for p in paths:
                    if is_source_file(p):
                        edit_order[p if safe_path(p) else "__hidden__"] = session["editSeq"]
                if len(edit_order) > 64:
                    session["turnEditOrder"] = dict(sorted(edit_order.items(), key=lambda kv: kv[1])[-64:])
                # 无显式 stepIdx 时，以已观测的步号水位（当前日志末步或最近 PreInvocation 起始步号）加 1 作为下界，
                # 确保新回合启动后的无 stepIdx 编辑在晚落盘回溯重置中得以保留，而旧回合编辑仍被准确清除。
                step_bases = [
                    s for s in (
                        latest_step_index(transcript_path) if transcript_path else None,
                        session.get("lastTurnInitialSteps"),
                    ) if type(s) is int
                ]
                edit_step = (max(step_bases) + 1) if step_bases else None
            for p in paths:
                if is_source_file(p):
                    if p not in edited:
                        edited.append(p)
                    # 会话级累计触达文件（跨轮保留，供交接卡使用）
                    if p in sess_edited:
                        sess_edited.remove(p)
                    sess_edited.append(p)
                    if edit_step is not None:
                        step_key = p if safe_path(p) else "__hidden__"
                        prev_s = edit_steps.get(step_key)
                        if type(prev_s) is not int or edit_step > prev_s:
                            edit_steps[step_key] = edit_step
                    session["dirtySinceLastTest"] = True
                    session["sessionDirtySinceLastTest"] = True
                    changed = True
            if len(edit_steps) > 64:
                session["turnEditSteps"] = dict(
                    sorted(((k, v) for k, v in edit_steps.items() if type(v) is int), key=lambda kv: kv[1])[-64:]
                )
            session["editedSourceFiles"] = edited
            session["sessionEditedFiles"] = sess_edited[-SESSION_EDITED_FILES_CAP:]

            if weakening_audit and not overrides.get("allowTestWeakening"):
                session["assertionFindings"] = (session["assertionFindings"] + [weakening_audit])[-10:]
                if weakening_audit["level"] != "unknown":
                    session["testWeakeningEvents"] = (session["testWeakeningEvents"] + [weakening_audit])[-10:]
                    session["testWeakeningPrompted"] = False
                    weakening_recorded = True
                changed = True

        elif tool_name == "run_command":
            was_tripped = bool(session.get("circuitBreakerTripped"))
            results.finish_command(
                session,
                config,
                cmd_text,
                revision,
                error,
                code,
                status,
                is_readonly_shell_command(cmd_text),
                step=step_int,
                start_step=call_start_step,
                call_id=eff_call_id,
                has_call_id=has_eff_id,
                min_step=min_step,
                seq=call_seq,
                sub=call_sub,
                from_anon=call_from_anon,
                event_key=eff_event_key,
                claimed_step=eff_matched_step,
                exec_dir=exec_dir,
                override_dir_fp=dir_fp,
                anchor_fp=anchor_fp,
                fallback_key=known_key,
                fallback_members=known_members,
                fallback_label=known_label,
                fallback_member_pairs=known_mpairs if known_key else None,
                unverified_launch=not has_open_invocation,
            )
            changed = True

            results.trip_breaker_if_needed(session, config)
            if not was_tripped and session.get("circuitBreakerTripped"):
                breaker_triggered = True
                changed = True

        return changed

    update_session(conv_id, _mutate, data_dir=data_dir)
    if breaker_unlocked:
        append_audit(
            "PostToolUse",
            "breaker_unlocked",
            "用户通过弹窗确认放行，已自动解除熔断锁",
            conv_id,
            tool_name,
            data_dir,
        )
    if weakening_recorded and weakening_audit:
        files_str = ", ".join(weakening_audit.get("files") or [])
        append_audit(
            "PostToolUse",
            "ask",
            f"[AGY Pilot 反削弱断言审计] 检测到测试文件 ({files_str}) 新增跳过 {weakening_audit['addedSkip']} · 减少断言 {weakening_audit['droppedAssert']} · 预期变化 {weakening_audit.get('changedExpectations', 0)}",
            conv_id,
            tool_name,
            data_dir,
        )
    if breaker_triggered:
        _audit_breaker_trip("PostToolUse", config, conv_id, tool_name, data_dir)
    return {}


def _handle_stop(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """在 Agent 准备结束当前回合时，执行安全刹车、反削弱核验、自动重试、交付门禁与独立盲审核验。"""
    if detect_subagent_or_swarm_worker(payload):
        return {}
    termination_reason = str(payload.get("terminationReason") or "")
    if termination_reason in STOP_ALLOW_REASONS:
        return {}

    if payload.get("fullyIdle") is False:
        return {}

    conv_id = payload.get("conversationId")
    transcript_path = resolve_transcript_path(payload)
    brakes = inspect_stop_brakes(transcript_path)
    # 刹车 1：命中 429 / RESOURCE_EXHAUSTED 限流时立刻放行，绝不火上浇油重试
    if brakes.get("rateLimited"):
        append_audit("Stop", "allow", "[AGY Pilot 限流刹车] 检测到 429 / RESOURCE_EXHAUSTED，停止自动拉回", conv_id, "", data_dir)
        return {}
    # 刹车 2：原生 /goal 或 /swarm 自治循环活跃时让位，不与宿主抢控制权
    if brakes.get("nativeGoalActive") or brakes.get("nativeSwarmActive"):
        return {}

    continuation_active = bool(
        payload.get("continuation_active") or payload.get("continuationActive")
    )
    decision_payload: dict[str, Any] = {}
    audit_reason: str | None = None
    breaker_triggered = False

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal decision_payload, audit_reason, breaker_triggered
        decision_payload = {}
        audit_reason = None
        breaker_triggered = False
        # 若当前回合（或连续多个待补回合）的显式 USER_INPUT 行在 Stop 前刚落盘，先补齐边界链并重分账，再回填待对账调用
        caught_up_user_row = False
        stop_pending_k = len(_pending_boundary_chain(session))
        if stop_pending_k > 0 and transcript_path is not None:
            u_rows_stop, _, _ = inspect_wakeup_user_rows(transcript_path)
            last_u_stop = session.get("lastUserInputStep")
            last_init_stop = session.get("lastTurnInitialSteps")
            u_cur_stop = (
                last_u_stop
                if type(last_u_stop) is int
                else (last_init_stop if type(last_init_stop) is int else None)
            )
            new_u_rows_stop = (
                [(s, h) for s, h in u_rows_stop if s > u_cur_stop]
                if u_cur_stop is not None
                else u_rows_stop
            )
            cur_hash_stop = str(session.get("lastTurnInputHash") or "")
            if new_u_rows_stop:
                catch_rows_stop = new_u_rows_stop[:stop_pending_k]
                if (
                    len(catch_rows_stop) < stop_pending_k
                    or not catch_rows_stop[-1][1]
                    or catch_rows_stop[-1][1] == cur_hash_stop
                ):
                    _catchup_pending_user_boundaries(session, config, [s for s, _ in catch_rows_stop])
                    caught_up_user_row = True
        # 先使用已落盘的 transcript.jsonl 回填延迟确认的检查项，再评估门禁与自动重试
        reconciled, breaker_triggered = _reconcile_and_trip(session, config, transcript_path)
        if caught_up_user_row:
            reconciled = True
        pending_confirm_active = bool(session.get("turnPendingConfirm"))
        if pending_confirm_active:
            u_steps, _, _ = inspect_wakeup_details(transcript_path)
            latest_u = u_steps[-1] if u_steps else None
            last_u = session.get("lastUserInputStep")
            last_init = session.get("lastTurnInitialSteps")
            u_cursor = (
                last_u
                if type(last_u) is int
                else (last_init if type(last_init) is int else None)
            )
            new_u_steps = [s for s in u_steps if s > u_cursor] if u_cursor is not None else []
            has_late_user = bool(new_u_steps)
            if has_late_user and type(latest_u) is int:
                prev_u: int | None = None
                for idx_u, u_step in enumerate(new_u_steps):
                    s_seq, s_edit, mark_tripped = _resolve_turn_floor(
                        session, u_step, min_init_exclusive=prev_u
                    )
                    new_stop_seq = s_seq if type(s_seq) is int else int(session.get("checkSeq") or 0)
                    _reset_turn_state(
                        session,
                        config,
                        cutoff_step=u_step,
                        stepless_floor_seq=s_seq,
                        stepless_edit_floor=s_edit,
                        allow_untrip_on_reset=(s_seq is not None and (not mark_tripped or idx_u > 0)),
                        new_turn_start_step=u_step,
                        new_turn_start_seq=new_stop_seq,
                        archive_previous=True,
                    )
                    session["turnStartStep"] = u_step
                    session["turnStartSeq"] = new_stop_seq
                    prev_u = u_step
                session["turnPendingConfirm"] = False
                session["turnPendingMarks"] = []
                pending_confirm_active = False
                session["lastUserInputStep"] = latest_u
                session["userRowPending"] = False
                reconciled = True
        overrides = session.get("turnOverrides") or {}

        def allow_stop() -> bool:
            """允许结束回合时清除尚未落定的歧义待确认标记；若拉回继续则保留，待后续事件或晚到用户行确认。"""
            if pending_confirm_active:
                session["turnPendingConfirm"] = False
                session["turnPendingMarks"] = []
                return True
            return reconciled

        # 版本跟踪独立于可展示路径。旧会话仍可由可见文件或未验证标记恢复。
        has_source_edits = bool(session["turnSourceEdited"] or session["editedSourceFiles"] or session["dirtySinceLastTest"])
        if (overrides.get("isReadOnlyPrompt") or overrides.get("planRequested")) and not has_source_edits:
            return allow_stop()
        if session["pauseRetries"] or overrides.get("skipTests") or overrides.get("readOnlyOnly"):
            return allow_stop()
        total_actions = int(session.get("totalActionCount") or 0)

        def pull_back(reason: str, *, audit: bool = True, audit_text: str | None = None) -> bool:
            """拉回模型继续处理，并记录本次拉回时的动作数供无进展刹车使用（audit_text 仅落盘脱敏短标签）。"""
            nonlocal decision_payload, audit_reason
            session["lastStopActionCount"] = total_actions
            decision_payload = {"decision": "continue", "reason": reason}
            audit_reason = (audit_text if audit_text is not None else reason) if audit else None
            return True

        # 1. 若触发熔断：弹窗确认模式下若已弹过框（用户拒绝）则直接放行汇报；否则首次拉回提示确认/诊断
        breaker_mode = _breaker_mode(config)
        if session.get("circuitBreakerTripped") and breaker_mode != "off":
            if (breaker_mode == "force_ask" and session.get("breakerAskTriggered")) or session.get("breakerPrompted"):
                return allow_stop()
            session["breakerPrompted"] = True
            if _plan_locked(session, config):
                return pull_back(
                    "[AGY Pilot] 当前计划待批准，且熔断已触发。请只读排查后提交方案，分别等待批准和解除熔断。",
                    audit=False,
                )
            if breaker_mode == "force_ask":
                return pull_back(
                    "[AGY Pilot 熔断确认] 连续失败次数已触及阈值。"
                    "请先只读定位真实根因：若已有明确修复方案，可直接发起修改调用触发原生弹窗由用户当场确认解除熔断"
                    "（无需结束对话等待二次会话）；若无法定位或需用户选型，请清晰汇报诊断与方案后再结束。",
                    audit=False,
                )
            return pull_back(
                "[AGY Pilot 卡死熔断] 连续失败次数已触及阈值，写操作已被锁定。"
                "请切换只读视角梳理根因与失败点，向用户清晰汇报问题原因和可选方案。",
                audit=False,
            )

        # 刹车 3（无进展刹车）：上一次 Stop 拉回后未产生任何新编辑或命令动作，说明模型可能在向用户提问，直接放行
        last_stop = session.get("lastStopActionCount")
        last_stop_actions = int(last_stop if last_stop is not None else -1)
        if last_stop_actions >= 0 and total_actions <= last_stop_actions:
            return allow_stop()

        # 2. Hunk 级反削弱断言审计：检测到未豁免的 skip 净增或断言净减 -> 拉回质询一次
        weak_events = list(session.get("testWeakeningEvents") or [])
        if weak_events and not overrides.get("allowTestWeakening") and not session.get("testWeakeningPrompted"):
            session["testWeakeningPrompted"] = True
            files = list(dict.fromkeys(fn for item in weak_events for fn in item.get("files") or []))

            def total(field: str) -> int:
                return sum(int(item.get(field) or 0) for item in weak_events)

            return pull_back(
                f"[AGY Pilot 反削弱断言核验] 检测到对测试文件（{', '.join(files[:5])}）的修改存在"
                f"净增跳过标记 {total('addedSkip')} 处、净减少断言 {total('droppedAssert')} 处。"
                f"移除用例 {total('removedTests')} 处、预期或比较条件变化 {total('changedExpectations')} 处。"
                "请核对最终差异和修改依据。"
            )

        carryover_dirty = bool(session.get("compactCarryoverDirty"))

        # 仅在当前回合确实修改了源码（或存在跨 /compact 延续的未验证源码修改）时触发测试门禁
        if not has_source_edits and not carryover_dirty:
            return allow_stop()

        effective_max = int(overrides["maxRetries"] if "maxRetries" in overrides else config.get("maxRetries", 3))
        current_retries = int(session.get("retryCount") or 0)
        if current_retries >= effective_max or (continuation_active and effective_max <= 0):
            return allow_stop()

        rows = verification.snapshot(session)
        blocking = [row["name"] for row in rows if row["blocking"]]
        readable_req = _readable_required_map(config)
        # 3. 最近一次测试失败 -> 拉回自动修复
        if session.get("lastTestPassed") is False or any(
            row["status"] == "failed" or row.get("priorFailure") for row in rows
        ):
            session["retryCount"] = current_retries + 1
            # 优先展示明确失败/此前失败项，避免被多条未执行必需检查截断遮挡
            blocking_rows = sorted(
                (row for row in rows if row["blocking"]),
                key=lambda r: (0 if (r["status"] == "failed" or r.get("priorFailure")) else 1),
            )
            blocking_readable = [
                readable_req.get(row["name"], row["name"]) if row["required"] else row["name"]
                for row in blocking_rows
            ]
            has_req_hint = any(row["blocking"] and row["required"] for row in rows)
            cfg_tip = "（必需检查可在 `.agents/agy-pilot.json` 或面板核对）" if has_req_hint else ""
            prefix = (
                f"[AGY Pilot 自动重试 {session['retryCount']}/{effective_max}] "
                "仍有测试/校验尚未通过，请定位失败项并复验。"
                + failure_tracker.guidance(session)
            )
            detail_readable = _clip_cmd_text("；".join(blocking_readable[:5]), 360)
            return pull_back(
                prefix + detail_readable + cfg_tip,
                audit_text=prefix + " ".join(blocking)[:180],
            )

        # 4. 开启交付测试门禁且改完源码（含跨 /compact 延续）后尚未跑通验证 -> 拉回补跑验证
        if config.get("deliveryTestGate") and (
            session.get("dirtySinceLastTest") or carryover_dirty or verification.verdict(session) is not True
        ):
            session["retryCount"] = current_retries + 1
            req_blocking = [row["name"] for row in rows if row["blocking"] and row["required"]]
            other_blocking = [row["name"] for row in rows if row["blocking"] and not row["required"]]
            # 模型运行期提示使用经 redact 脱敏后的可读命令；落盘审计严格保持短哈希标签
            req_readable = [readable_req.get(name, name) for name in req_blocking[:5]]
            model_parts: list[str] = []
            audit_parts: list[str] = []
            has_cfg_req = False
            if req_blocking:
                model_parts.append(f"必需检查：{'、'.join(req_readable)}")
                audit_parts.append(f"必需检查：{'、'.join(req_blocking[:5])}")
                has_cfg_req = True
            if other_blocking:
                model_parts.append(f"待确认项：{'、'.join(other_blocking[:5])}")
                audit_parts.append(f"待确认项：{'、'.join(other_blocking[:5])}")
            if not audit_parts:
                raw_fallback = str(config.get("deliveryTestCmd") or "").strip()
                fallback_label = command_label(raw_fallback)
                fallback_readable = _clip_cmd_text(redact(raw_fallback), 120)
                if fallback_label:
                    model_parts.append(f"必需检查：{fallback_readable or fallback_label}")
                    audit_parts.append(f"必需检查：{fallback_label}")
                    has_cfg_req = True
            model_hint = f"（{'；'.join(model_parts)}）" if model_parts else ""
            audit_hint = f"（{'；'.join(audit_parts)}）" if audit_parts else ""
            cfg_note = "可在 `.agents/agy-pilot.json` 或面板核对必需检查；" if has_cfg_req else ""
            return pull_back(
                f"[AGY Pilot 交付测试门禁 {session['retryCount']}/{effective_max}] "
                f"检测到本轮修改了源码但尚未在最终修改后跑通测试验证{model_hint}，"
                f"{cfg_note}请补跑验证或仅简要说明无法执行的客观原因，无需重复输出此前已完整的交付总结。",
                audit_text=(
                    f"[AGY Pilot 交付测试门禁 {session['retryCount']}/{effective_max}] "
                    f"检测到本轮修改了源码但尚未在最终修改后跑通测试验证{audit_hint}，"
                    "请补跑验证或仅简要说明无法执行的客观原因，无需重复输出此前已完整的交付总结。"
                ),
            )

        # 5. 开启完工独立盲审且本轮在已批准计划下修改了源码、但尚未调起内置 research -> 最多补拉 1 次
        if (
            config.get("postPlanBlindReview")
            and session.get("planApproved")
            and has_source_edits
            and not session.get("postPlanReviewDone")
            and not session.get("postPlanReviewPrompted")
            and not overrides.get("skipPlanReview")
            and not overrides.get("noAgents")
        ):
            session["postPlanReviewPrompted"] = True
            return pull_back(
                "[AGY Pilot 完工独立盲审] 已开启批准计划完工独立盲审：请先派发 1 轮内置只读 1× `research` 子 Agent，"
                "对照已批准计划条款与当前 Git Diff 逐条核销防跑偏（优先核查测试断言变更、跨文件引用方、计划遗漏、行为回退与边界风险；无问题时说明剩余验证风险），再向用户汇报最终结果。"
            )

        return allow_stop()

    update_session(conv_id, _mutate, data_dir=data_dir)
    if breaker_triggered:
        _audit_breaker_trip("Stop", config, conv_id, "", data_dir)
    if audit_reason:
        append_audit("Stop", "continue", audit_reason, conv_id, "", data_dir)
    return decision_payload


def process_hook_event(
    payload: dict[str, Any], data_dir: str | Path | None = None
) -> dict[str, Any]:
    """统一分发处理 Hook 事件（便于单测直接调用或 CLI stdin 执行）。"""
    resolved_data = resolve_data_dir(data_dir)
    workspace_paths = payload.get("workspacePaths")
    if not isinstance(workspace_paths, list):
        cwd = payload.get("cwd")
        workspace_paths = [cwd] if isinstance(cwd, str) and cwd else []

    config = load_config(workspace_paths=workspace_paths, data_dir=resolved_data)
    event = str(payload.get("hookEventName") or "")

    if event == "SessionStart":
        return _handle_session_start(payload, config, resolved_data)
    if event == "PreInvocation":
        return _handle_pre_invocation(payload, config, resolved_data)
    if event == "PreToolUse":
        return _handle_pre_tool_use(payload, config, resolved_data)
    if event == "PostToolUse":
        return _handle_post_tool_use(payload, config, resolved_data)
    if event == "Stop":
        return _handle_stop(payload, config, resolved_data)
    return {}


def main() -> int:
    payload: dict[str, Any] = {}
    try:
        raw = sys.stdin.read()
        parsed = json.loads(raw) if raw.strip() else {}
        if isinstance(parsed, dict):
            payload = parsed
        result = process_hook_event(payload)
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        return 0
    except Exception as exc:  # noqa: BLE001
        # PreToolUse 异常时绝不返回空对象（fail-closed 会误杀工具），回退为 ask 由宿主处理
        sys.stderr.write(f"[agy-pilot hook error] {type(exc).__name__}\n")
        if str(payload.get("hookEventName") or "") == "PreToolUse":
            fallback = {
                "decision": "ask",
                "reason": "AGY Pilot Hook 异常，已回退至宿主默认审批",
            }
            sys.stdout.write(json.dumps(fallback, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write("{}\n")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
