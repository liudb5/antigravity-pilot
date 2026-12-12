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
from core.redaction import command_label, fingerprint  # noqa: E402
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
    load_session,
    update_session,
)
from hooks.transcript_tail import (  # noqa: E402
    detect_subagent_or_swarm_worker,
    inspect_stop_brakes,
    is_host_idle_notice,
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
    mode = str(config.get("circuitBreakerMode") or "force_ask")
    return mode if mode in ("force_ask", "deny", "off") else "force_ask"


def _clear_breaker_state(session: dict[str, Any]) -> None:
    """统一重置熔断锁状态与失败计数。"""
    session["circuitBreakerTripped"] = False
    session["breakerPrompted"] = False
    session["breakerAskTriggered"] = False
    failure_tracker.reset(session)
    session["pendingBreakerUnlockCallIds"] = []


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
    policy_key = (
        f"{routing_mode}|{badge_mode}|{account_tier}|quiet={int(config.get('hookNoticeMode') == 'off')}|pred={int(pred_on)}|quota={int(quota_on)}"
        f"|builtin={int(prefer_builtin)}|preplan={int(pre_plan_rev)}|postrev={int(post_plan_rev)}"
    )
    policy_key += f"|solo={int(bool((session or {}).get('turnOverrides', {}).get('noAgents')))}"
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

    if pred_on:
        msgs.append(
            "[AGY Pilot 下一条消息预测] 已开启：请在每次正式回复正文末尾，结合当前线程上下文附带 2–3 条具体可执行的下一条消息建议（编号 1/2/3，用户可直接回复数字执行）。"
        )
    elif "pred=1" in last_tokens:
        msgs.append(
            "[AGY Pilot 下一条消息预测] 已关闭：请停止在回复末尾附加下一条消息建议。"
        )

    if quota_on:
        msgs.append(
            "[AGY Pilot 省额保缓存] 已开启：优先在当前单主模型会话内按需加载 Skills（如 release-check）完成任务以吃满 Prompt Cache；避免自动派发子 Agent（规避冷启动与高倍率扣额），仅在用户显式要求或大规模独立并行任务时启用多 Agent / /swarm。"
        )
    elif "quota=1" in last_tokens:
        msgs.append(
            "[AGY Pilot 省额保缓存] 已关闭：恢复按任务规模自动路由与按需派发子 Agent（仍优先保护长上下文 Prompt Cache）。"
        )

    if not prefer_builtin:
        msgs.append("[AGY Pilot 子 Agent 路由] 已关闭内置角色优先。")
    elif "builtin=0" in last_tokens:
        msgs.append(
            "[AGY Pilot 子 Agent 路由] 已恢复内置角色优先。"
        )

    no_agents = (session or {}).get("turnOverrides", {}).get("noAgents", False)
    if pre_plan_rev and not no_agents:
        msgs.append(
            "[AGY Pilot 写前计划冷审] 已开启：提交实施计划等待用户审批前，最多先派 1 轮内置只读 research 核查跨文件引用方与遗漏点（用户说“跳过计划审查”可豁免）。"
        )
    elif "preplan=1" in last_tokens:
        msgs.append("[AGY Pilot 写前计划冷审] 已关闭。")

    if post_plan_rev and not no_agents:
        msgs.append(
            "[AGY Pilot 完工独立盲审] 已开启：按已批准计划完成源码改动并跑通测试后，请派 1 轮内置只读 research 对照批准计划条款与实际 Git Diff 逐条核销防跑偏。"
        )
    elif "postrev=1" in last_tokens:
        msgs.append("[AGY Pilot 完工独立盲审] 已关闭。")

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
    tags: list[str] = []
    has_special_event = False

    if directives.get("skipTests"):
        tags.append("⏭️ 本轮跳过测试门禁")
        has_special_event = True
    if "maxRetries" in directives:
        tags.append(f"🔁 重试上限={directives['maxRetries']}")
        has_special_event = True
    if directives.get("readOnlyOnly"):
        tags.append("🔒 只读锁定")
        has_special_event = True
    if directives.get("skipApproval"):
        tags.append("⚡ 跳过审批")
        has_special_event = True
    if directives.get("isApproval"):
        tags.append("✅ 已批准执行")
        has_special_event = True
    if directives.get("nextPromptPredictions") is True:
        tags.append("💡 已开启下一条预测")
        has_special_event = True
    elif directives.get("nextPromptPredictions") is False:
        tags.append("💡 已关闭下一条预测")
        has_special_event = True
    if directives.get("quotaSaverMode") is True:
        tags.append("💰 已开启省额保缓存")
        has_special_event = True
    elif directives.get("quotaSaverMode") is False:
        tags.append("💰 已关闭省额保缓存")
        has_special_event = True

    breaker_mode = _breaker_mode(config)
    if directives.get("breakerUnlocked"):
        tags.append("🔓 已解除熔断锁")
        has_special_event = True
    if session.get("circuitBreakerTripped") and breaker_mode != "off":
        if breaker_mode == "force_ask":
            tags.append("🛡️ 熔断待确认（下次写操作将弹窗确认解锁，也可回复「解除熔断」）")
        else:
            tags.append("🛡️ 熔断锁激活（回复「解除熔断」或在面板解锁）")
        has_special_event = True
    elif session.get("planLockActive") and not session.get("planApproved"):
        tags.append("🗺️ Plan 锁等待批准")
        has_special_event = True

    if directives.get("noAgents"):
        tags.append("仅主会话")
        has_special_event = True

    # 基于 Hook 原生 modelName 字段的零 Token 缓存与档位预警
    if prev_model_name and model_name and model_name != prev_model_name:
        tags.append(f"⚠️ 中途切模型 `{prev_model_name}` → `{model_name}`（可能重置缓存）")
        has_special_event = True
    if mode_key == "L0" and model_name and "xhigh" in model_name.lower():
        tags.append("💡 L0 任务挂着 xhigh，日常可切 Medium/Orchestrator 省额")
        has_special_event = True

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
    input_hash = _hash_input(user_input)
    inject_steps: list[dict[str, Any]] = []

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal inject_steps
        inject_steps = []
        last_invocation = session.get("lastInvocationNum")
        last_initial_steps = session.get("lastTurnInitialSteps")
        prev_model = str(session.get("lastModelName") or "").strip()
        model_switched = bool(prev_model and model_name and model_name != prev_model)
        # 同一用户回合内多次模型调用会递增 invocationNum 与 initialNumSteps；
        # 仅当输入内容变化，或同一输入下 invocationNum 重启且步数变化时才视为新一轮
        same_input_new_round = (
            isinstance(invocation_num, int)
            and isinstance(last_invocation, int)
            and invocation_num <= last_invocation
            and (
                invocation_num < last_invocation
                or (isinstance(initial_steps, int) and initial_steps != last_initial_steps)
            )
        )
        is_new_turn = bool(user_input) and (
            input_hash != session.get("lastTurnInputHash") or same_input_new_round
        )
        session_dirty = False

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
            session["lastTurnInputHash"] = input_hash
            if isinstance(initial_steps, int):
                session["lastTurnInitialSteps"] = initial_steps
            if isinstance(invocation_num, int):
                session["lastInvocationNum"] = invocation_num
            verification.sync_requirements(session, config)
            session["retryCount"] = 0
            session["turnOverrides"] = directives
            session["pendingBreakerUnlockCallIds"] = []
            if "nextPromptPredictions" in directives:
                session["sessionPredictionsOverride"] = directives["nextPromptPredictions"]
            if "quotaSaverMode" in directives:
                session["sessionQuotaSaverOverride"] = directives["quotaSaverMode"]
            # 若上一轮修改了源码尚未验证且期间触发了 /compact，跨压缩延续交付测试门禁状态
            is_compact_turn = bool(
                re.search(r"(?:^|\s)/compact\b", user_input.lower())
                or inspect_stop_brakes(transcript_path).get("compactDetected")
            )
            if is_compact_turn and (
                session.get("dirtySinceLastTest") or session.get("sessionDirtySinceLastTest")
            ):
                session["compactCarryoverDirty"] = True
            session["editedSourceFiles"] = []
            session["dirtySinceLastTest"] = False
            session["lastTestPassed"] = None
            session["testWeakeningEvents"] = []
            session["testWeakeningPrompted"] = False
            session["lastStopActionCount"] = -1
            session["pauseRetries"] = False
            session["postPlanReviewDone"] = False
            session["postPlanReviewPrompted"] = False
            # 熔断锁仅在用户显式解锁（解除熔断 / 批准方案 / 跳过审批）或模式关闭时于新回合解除，普通“继续”不会自动解锁
            breaker_mode = _breaker_mode(config)
            explicit_unlock = bool(
                directives.get("unlockBreaker")
                or directives.get("isApproval")
                or directives.get("skipApproval")
            )
            if session.get("circuitBreakerTripped"):
                if breaker_mode == "off":
                    _clear_breaker_state(session)
                elif explicit_unlock:
                    _clear_breaker_state(session)
                    directives["breakerUnlocked"] = True
                else:
                    # 仍处于熔断状态的新回合：重置本回合级弹窗/Stop 提示标记，避免上一轮拒绝残留跳过本轮引导
                    session["breakerAskTriggered"] = False
                    session["breakerPrompted"] = False
            else:
                _clear_breaker_state(session)

            if directives.get("planRequested"):
                session["planApproved"] = False
                session["planLockActive"] = True
            elif directives.get("isApproval") or directives.get("skipApproval"):
                session["planApproved"] = True
                session["planLockActive"] = False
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
                    session["planApproved"] = False
                    session["planLockActive"] = True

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
            # 同一回合内不重置源码编辑/失败计数，仅同步推进调用游标；若中途切模型则补发零 Token 预警
            if isinstance(invocation_num, int) and invocation_num != last_invocation:
                session["lastInvocationNum"] = invocation_num
                session_dirty = True
            if isinstance(initial_steps, int) and initial_steps != last_initial_steps:
                session["lastTurnInitialSteps"] = initial_steps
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
        plan_active = bool(session.get("planLockActive") and not session.get("planApproved"))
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
                if breaker_mode == "force_ask":
                    messages.append(
                        "[AGY Pilot 熔断确认] 连续失败已达阈值：请先简短只读核查真实根因（切忌盲猜乱改），"
                        "明确修复方案后请直接发起修改/写入工具调用——本地 Hook 会自动弹出确认框由用户当场决定是否解除熔断并继续"
                        "（切勿为此提前结束对话等待二次会话）；仅当用户在弹窗中明确拒绝或需多方案选型时，才停写并汇报诊断报告。"
                    )
                else:
                    messages.append(
                        "[AGY Pilot 熔断中] 写操作（含终端写入命令）已锁定，请切只读视角排查根因并向用户汇报方案；"
                        "告知用户确认方案后可回复「解除熔断」或「同意，按计划执行」，或在控制面板解锁。"
                    )
            elif plan_active:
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
    threshold = int(config.get("circuitBreakerThreshold") or 3)
    fail_count = max(
        int(session.get("consecutiveCmdFailures") or 0),
        int(session.get("editFailCycles") or 0),
    )

    # 1. 隐私敏感路径防泄密守卫
    privacy_mode = config.get("privacyGuardMode", "deny")
    if privacy_mode != "off":
        if tool_name in FILE_READ_TOOLS or tool_name in FILE_WRITE_TOOLS:
            for path_str in extract_file_paths(args):
                if is_sensitive_path(path_str, config):
                    reason = "[AGY Pilot 隐私守卫] 目标路径命中敏感凭据保护规则，已禁止访问。"
                    append_audit("PreToolUse", privacy_mode, reason, conv_id, tool_name, data_dir)
                    return {"decision": privacy_mode, "reason": reason}
        elif tool_name in FILE_SEARCH_TOOLS:
            for target in extract_search_targets(args):
                if is_sensitive_path(target, config):
                    reason = "[AGY Pilot 隐私守卫] 检索范围命中敏感凭据保护规则，已禁止检索。"
                    append_audit("PreToolUse", privacy_mode, reason, conv_id, tool_name, data_dir)
                    return {"decision": privacy_mode, "reason": reason}
        elif tool_name == "run_command":
            cmd = extract_command_line(args)
            cmd_reason = check_command_sensitive_read(cmd, config)
            if cmd_reason:
                reason = f"[AGY Pilot 隐私守卫] {cmd_reason}，已拦截以防凭据泄露。"
                append_audit("PreToolUse", privacy_mode, reason, conv_id, tool_name, data_dir)
                return {"decision": privacy_mode, "reason": reason}
            env_reason = check_env_dump(cmd)
            if env_reason:
                # 环境变量排查在调试中较常见，统一强制确认而非硬拦截
                reason = f"[AGY Pilot 隐私守卫] {env_reason}，请确认是否执行（建议改为只读取所需的单个非敏感变量）。"
                append_audit("PreToolUse", "force_ask", reason, conv_id, tool_name, data_dir)
                return {"decision": "force_ask", "reason": reason}

    # 2. 外传网络与高危命令守卫
    if tool_name == "run_command":
        cmd = extract_command_line(args)
        net_mode = config.get("outboundNetworkGuard", "force_ask")
        if net_mode != "off":
            net_reason = check_outbound_network(cmd)
            if net_reason:
                reason = f"[AGY Pilot 零外联守卫] {net_reason}。"
                append_audit("PreToolUse", net_mode, reason, conv_id, tool_name, data_dir)
                return {"decision": net_mode, "reason": reason}

        danger_mode = config.get("dangerousCommandGuard", "force_ask")
        if danger_mode != "off":
            danger_reason = check_dangerous_command(cmd)
            if danger_reason:
                reason = f"[AGY Pilot 高危命令守卫] {danger_reason}。"
                append_audit("PreToolUse", danger_mode, reason, conv_id, tool_name, data_dir)
                return {"decision": danger_mode, "reason": reason}

        # 只读覆写 / 熔断锁 / Plan 锁生效时（仅主会话），终端仅放行只读排查与测试验证命令
        plan_locked = bool(
            not is_subagent
            and config.get("planApprovalGuard", True)
            and session.get("planLockActive")
            and not session.get("planApproved")
            and not overrides.get("skipApproval")
        )
        if (
            not is_subagent
            and (overrides.get("readOnlyOnly") or breaker_active or plan_locked)
            and not is_lock_safe_command(cmd, config)
        ):
            if overrides.get("readOnlyOnly"):
                reason = "[AGY Pilot 只读守卫] 用户要求本轮“只看别改”，终端仅允许只读排查或测试命令。"
                decision = "deny"
            elif breaker_active:
                if breaker_mode == "force_ask":
                    extras: list[str] = []
                    if plan_locked:
                        extras.append("当前 Plan 计划亦尚未获批")
                    if args.get("BypassSandbox") is True or args.get("bypassSandbox") is True:
                        extras.append("该命令请求出沙箱执行")
                    extra_hint = f"（注意：{'；'.join(extras)}）" if extras else ""
                    reason = (
                        f"[AGY Pilot 熔断确认] 连续失败已达阈值 ({fail_count}/{threshold})，该终端命令可能产生写入或副作用。"
                        f"点击「允许」将立即解除熔断并继续执行；点击「拒绝」则保持锁定。{extra_hint}"
                    )
                    decision = "force_ask"
                    _record_breaker_ask(conv_id, tool_call_id, data_dir)
                else:
                    reason = (
                        "[AGY Pilot 熔断锁] 当前仅允许只读排查或测试复现命令，"
                        "请先向用户汇报根因与方案（用户可回复“解除熔断”后继续）。"
                    )
                    decision = "deny"
            else:
                reason = "[AGY Pilot Plan 守卫] 计划尚未获批，该终端命令可能修改文件，请确认是否执行。"
                decision = "ask"
            append_audit("PreToolUse", decision, reason, conv_id, tool_name, data_dir)
            return {"decision": decision, "reason": reason}

    # 2.5 硬拦截 exit_plan_mode 防只读 Plan Mode 偷跑（仅主会话）
    if tool_name == "exit_plan_mode" and not is_subagent:
        if (
            config.get("planApprovalGuard", True)
            and session.get("planLockActive")
            and not session.get("planApproved")
            and not overrides.get("skipApproval")
        ):
            reason = (
                "[AGY Pilot Plan 守卫] 计划尚未获得用户明确批准，已禁止调用 exit_plan_mode 跳过审批。"
                "请先在对话正文中输出完整计划并等待用户回复批准。"
            )
            append_audit("PreToolUse", "deny", reason, conv_id, tool_name, data_dir)
            return {"decision": "deny", "reason": reason}

    # 3. 写文件工具的只读覆写 / Plan 审批锁 / 熔断守卫（主会话）与自保护 / 工作区边界守卫（全会话）
    if tool_name in FILE_WRITE_TOOLS:
        paths = extract_file_paths(args)
        if not is_subagent and overrides.get("readOnlyOnly"):
            reason = "[AGY Pilot 只读守卫] 用户要求本轮“只看别改”，已拦截文件写入。"
            append_audit("PreToolUse", "deny", reason, conv_id, tool_name, data_dir)
            return {"decision": "deny", "reason": reason}

        if (
            not is_subagent
            and config.get("planApprovalGuard", True)
            and session.get("planLockActive")
            and not session.get("planApproved")
            and not overrides.get("skipApproval")
        ):
            # 仅在修改非纯文档的源码时强拦截（优先级高于熔断弹窗，防止弹窗放行绕过 Plan 锁）
            if any(is_source_file(p) for p in paths):
                reason = (
                    "[AGY Pilot Plan 守卫] 计划尚未获得用户批准，已拦截修改源码。"
                    "请先在对话中输出完整计划等待确认（或由用户在提示中加上“跳过审批”）。"
                )
                append_audit("PreToolUse", "deny", reason, conv_id, tool_name, data_dir)
                return {"decision": "deny", "reason": reason}

        workspace_paths = payload.get("workspacePaths")
        cwd_val = payload.get("cwd")
        if not isinstance(workspace_paths, list):
            workspace_paths = [cwd_val] if isinstance(cwd_val, str) and cwd_val else []
        artifact_dir = payload.get("artifactDirectoryPath")
        artifact_str = artifact_dir if isinstance(artifact_dir, str) else None
        cwd_str = cwd_val if isinstance(cwd_val, str) else None

        if breaker_active:
            if breaker_mode == "force_ask":
                extras = []
                if any(is_protected_guard_config_path(p) for p in paths):
                    extras.append("目标含护栏或 MCP 配置文件")
                if any(
                    is_outside_workspace(p, workspace_paths, artifact_str, cwd=cwd_str)
                    for p in paths
                ):
                    extras.append("目标文件位于当前工作区之外")
                extra_hint = f"（注意：{'；'.join(extras)}）" if extras else ""
                reason = (
                    f"[AGY Pilot 熔断确认] 连续失败已达阈值 ({fail_count}/{threshold})，写文件操作已触发熔断保护。"
                    f"点击「允许」将立即解除熔断并继续执行；点击「拒绝」则保持锁定。{extra_hint}"
                )
                _record_breaker_ask(conv_id, tool_call_id, data_dir)
                append_audit("PreToolUse", "force_ask", reason, conv_id, tool_name, data_dir)
                return {"decision": "force_ask", "reason": reason}
            reason = (
                "[AGY Pilot 熔断锁] 连续失败次数已达上限，当前禁止继续盲改代码。"
                "请先只读排查根因并向用户汇报方案。"
            )
            append_audit("PreToolUse", "deny", reason, conv_id, tool_name, data_dir)
            return {"decision": "deny", "reason": reason}

        for path_str in paths:
            if is_protected_guard_config_path(path_str):
                reason = "[AGY Pilot 自保护守卫] 目标文件属于护栏或 MCP 配置文件，请确认是否允许修改。"
                append_audit("PreToolUse", "ask", reason, conv_id, tool_name, data_dir)
                return {"decision": "ask", "reason": reason}

        for path_str in paths:
            if is_outside_workspace(path_str, workspace_paths, artifact_str, cwd=cwd_str):
                reason = (
                    "[AGY Pilot 边界守卫] 目标文件位于当前工作区之外，请确认是否允许写入"
                    "（常用跨仓目录建议加入 Antigravity Multi-folder Project）。"
                )
                append_audit("PreToolUse", "ask", reason, conv_id, tool_name, data_dir)
                return {"decision": "ask", "reason": reason}

    if not is_subagent and tool_name in SUBAGENT_DISPATCH_TOOLS and overrides.get("noAgents"):
        reason = "[AGY Pilot] 本轮用户已明确禁用多 Agent。"
        append_audit("PreToolUse", "deny", reason, conv_id, tool_name, data_dir)
        return {"decision": "deny", "reason": reason}

    # 3.5 省额保缓存模式下对自动派发子 Agent / 工作流执行确定性确认门禁（仅主会话）
    if not is_subagent and tool_name in SUBAGENT_DISPATCH_TOOLS and _effective_quota_saver(config, session):
        reason = (
            "[AGY Pilot 省额保缓存] 当前已开启省额保缓存模式，派发子 Agent/工作流将触发独立冷启动与更高配额消耗，请确认是否继续。"
        )
        append_audit("PreToolUse", "ask", reason, conv_id, tool_name, data_dir)
        return {"decision": "ask", "reason": reason}

    if tool_name == "run_command" and tool_call_id and not is_subagent:
        if results.check_parts(extract_command_line(args), config)[0]:
            update_session(conv_id, lambda current: results.begin(current, tool_call_id), data_dir=data_dir)

    # 4. 未命中拦截规则时的精确放行：出沙箱提权命令交由宿主审批("ask")，其余安全操作明确放行("allow")
    if tool_name == "run_command" and (
        args.get("BypassSandbox") is True or args.get("bypassSandbox") is True
    ):
        return {"decision": "ask"}

    return {"decision": "allow"}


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
    error, code, status = results.outcome(payload, transcript_path, tool_call_id)
    host_status = results.host_status(payload)
    in_progress = host_status in results.IN_PROGRESS and not error
    if in_progress and tool_name != "run_command":
        return {}
    step = payload.get("stepIdx", payload.get("step_idx"))
    event_key = fingerprint(tool_call_id) if tool_call_id else (
        fingerprint(f"{step}:{tool_name}") if type(step) is int else ""
    )

    weakening_audit: dict[str, Any] | None = None
    if tool_name in FILE_WRITE_TOOLS and not error:
        # 懒加载：断言审计依赖 ast/textwrap，仅写文件时需要
        from hooks.test_audit import detect_test_assertion_weakening  # noqa: PLC0415

        weakening_audit = detect_test_assertion_weakening(tool_name, args)

    breaker_mode = _breaker_mode(config)
    breaker_triggered = False
    breaker_unlocked = False
    weakening_recorded = False
    threshold = int(config.get("circuitBreakerThreshold") or 3)
    cmd_text = extract_command_line(args) if tool_name == "run_command" else ""
    is_write_action = (tool_name in FILE_WRITE_TOOLS) or (
        tool_name == "run_command" and not is_lock_safe_command(cmd_text, config)
    )

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal breaker_triggered, breaker_unlocked, weakening_recorded
        changed = False
        overrides = session.get("turnOverrides") or {}
        revision = session["revision"]
        if event_key:
            if event_key in session["recentCalls"]:
                return False
            if in_progress:
                pending = session["pendingChecks"]
                if event_key not in pending and len(pending) >= 128:
                    pending.pop(next(iter(pending)))
                revision = pending.setdefault(event_key, revision)
            else:
                session["recentCalls"] = (session["recentCalls"] + [event_key])[-128:]
                revision = session["pendingChecks"].pop(event_key, revision)
            changed = True
        if (failure_tracker.cancelled(error) or failure_tracker.limited(error)
                or host_status in ("CANCELLED", "CANCELED")):
            session["pauseRetries"] = True
            changed = True
            if tool_call_id in session["pendingBreakerUnlockCallIds"]:
                session["pendingBreakerUnlockCallIds"].remove(tool_call_id)
            return changed
        if in_progress:
            results.finish_command(session, config, cmd_text, revision, "", None, "unknown",
                                   is_readonly_shell_command(cmd_text))
            return True
        if session["pauseRetries"] and tool_name in FILE_WRITE_TOOLS.union({"run_command"}):
            session["pauseRetries"] = False
            changed = True
        rejected_breaker_ask = False

        # 若处于熔断状态且本次工具通过弹窗确认放行，则当场解除熔断锁并清零历史失败计数
        if session.get("circuitBreakerTripped"):
            if breaker_mode == "off":
                _clear_breaker_state(session)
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
                        _clear_breaker_state(session)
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
                session["postPlanReviewDone"] = False
                if len(args) > 1:
                    failure_tracker.patch(session, json.dumps(args, sort_keys=True))
            for p in paths:
                if is_source_file(p):
                    if p not in edited:
                        edited.append(p)
                    # 会话级累计触达文件（跨轮保留，供交接卡使用）
                    if p in sess_edited:
                        sess_edited.remove(p)
                    sess_edited.append(p)
                    session["dirtySinceLastTest"] = True
                    session["sessionDirtySinceLastTest"] = True
                    changed = True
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
            results.finish_command(session, config, cmd_text, revision, error, code, status,
                                   is_readonly_shell_command(cmd_text))
            changed = True

            if (
                breaker_mode != "off"
                and (
                    session["consecutiveCmdFailures"] >= threshold
                    or session["editFailCycles"] >= threshold
                    or session["repeatedFailures"] >= threshold
                )
                and not session.get("circuitBreakerTripped")
            ):
                session["circuitBreakerTripped"] = True
                session["breakerAskTriggered"] = False
                session["breakerPrompted"] = False
                session["pendingBreakerUnlockCallIds"] = []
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
        trigger_msg = (
            f"连续失败达到阈值 ({threshold})，已触发熔断（下次写操作将弹窗确认解锁）"
            if breaker_mode == "force_ask"
            else f"连续失败达到阈值 ({threshold})，已触发只读熔断锁"
        )
        append_audit(
            "PostToolUse",
            "circuit_breaker",
            trigger_msg,
            conv_id,
            tool_name,
            data_dir,
        )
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

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal decision_payload, audit_reason
        decision_payload = {}
        audit_reason = None
        overrides = session.get("turnOverrides") or {}

        if (overrides.get("isReadOnlyPrompt") or overrides.get("planRequested")) and not session["editedSourceFiles"]:
            return False
        if session["pauseRetries"] or overrides.get("skipTests") or overrides.get("readOnlyOnly"):
            return False

        # 1. 若触发熔断：弹窗确认模式下若已弹过框（用户拒绝）则直接放行汇报；否则首次拉回提示确认/诊断
        breaker_mode = _breaker_mode(config)
        if session.get("circuitBreakerTripped") and breaker_mode != "off":
            if breaker_mode == "force_ask" and session.get("breakerAskTriggered"):
                return False
            if not session.get("breakerPrompted"):
                session["breakerPrompted"] = True
                session["lastStopActionCount"] = int(session.get("totalActionCount") or 0)
                if breaker_mode == "force_ask":
                    stop_reason = (
                        "[AGY Pilot 熔断确认] 连续失败次数已触及阈值。"
                        "请先只读定位真实根因：若已有明确修复方案，可直接发起修改调用触发原生弹窗由用户当场确认解除熔断"
                        "（无需结束对话等待二次会话）；若无法定位或需用户选型，请清晰汇报诊断与方案后再结束。"
                    )
                else:
                    stop_reason = (
                        "[AGY Pilot 卡死熔断] 连续失败次数已触及阈值，写操作已被锁定。"
                        "请切换只读视角梳理根因与失败点，向用户清晰汇报问题原因和可选方案。"
                    )
                decision_payload = {
                    "decision": "continue",
                    "reason": stop_reason,
                }
                return True
            return False

        # 刹车 3（无进展刹车）：上一次 Stop 拉回后未产生任何新编辑或命令动作，说明模型可能在向用户提问，直接放行
        total_actions = int(session.get("totalActionCount") or 0)
        last_stop_actions = int(session.get("lastStopActionCount") if session.get("lastStopActionCount") is not None else -1)
        if last_stop_actions >= 0 and total_actions <= last_stop_actions:
            return False

        # 2. Hunk 级反削弱断言审计：检测到未豁免的 skip 净增或断言净减 -> 拉回质询一次
        weak_events = list(session.get("testWeakeningEvents") or [])
        if weak_events and not overrides.get("allowTestWeakening") and not session.get("testWeakeningPrompted"):
            session["testWeakeningPrompted"] = True
            session["lastStopActionCount"] = total_actions
            files_set: list[str] = []
            total_skip = 0
            total_drop = 0
            total_removed = total_review = 0
            for item in weak_events:
                total_skip += int(item.get("addedSkip") or 0)
                total_removed += int(item.get("removedTests") or 0)
                total_review += int(item.get("changedExpectations") or 0)
                total_drop += int(item.get("droppedAssert") or 0)
                for fn in item.get("files") or []:
                    if fn not in files_set:
                        files_set.append(fn)
            reason = (
                f"[AGY Pilot 反削弱断言核验] 检测到对测试文件（{', '.join(files_set[:5])}）的修改存在"
                f"净增跳过标记 {total_skip} 处、净减少断言 {total_drop} 处。"
                f"移除用例 {total_removed} 处、预期或比较条件变化 {total_review} 处。请核对最终差异和修改依据。"
            )
            decision_payload = {"decision": "continue", "reason": reason}
            audit_reason = reason
            return True

        has_source_edits = bool(session.get("editedSourceFiles") or session["dirtySinceLastTest"])
        carryover_dirty = bool(session.get("compactCarryoverDirty"))

        # 仅在当前回合确实修改了源码（或存在跨 /compact 延续的未验证源码修改）时触发测试门禁
        if not has_source_edits and not carryover_dirty:
            return False

        effective_max = int(
            overrides["maxRetries"]
            if "maxRetries" in overrides
            else config.get("maxRetries", 3)
        )
        current_retries = int(session.get("retryCount") or 0)

        if current_retries >= effective_max:
            return False
        if continuation_active and effective_max <= 0:
            return False

        # 3. 最近一次测试失败 -> 拉回自动修复
        if session.get("lastTestPassed") is False or any(
            row["status"] == "failed" or row.get("priorFailure") for row in verification.snapshot(session)
        ):
            session["retryCount"] = current_retries + 1
            session["lastStopActionCount"] = total_actions
            reason = (
                f"[AGY Pilot 自动重试 {session['retryCount']}/{effective_max}] "
                "仍有测试/校验尚未通过，请定位失败项并复验。"
                + failure_tracker.guidance(session)
                + " ".join(row["name"] for row in verification.snapshot(session) if row["blocking"])[:180]
            )
            decision_payload = {"decision": "continue", "reason": reason}
            audit_reason = reason
            return True

        # 4. 开启交付测试门禁且改完源码（含跨 /compact 延续）后尚未跑通验证 -> 拉回补跑验证
        if config.get("deliveryTestGate") and (
            session.get("dirtySinceLastTest") or carryover_dirty or verification.verdict(session) is not True
        ):
            session["retryCount"] = current_retries + 1
            session["lastStopActionCount"] = total_actions
            pending = [row["name"] for row in verification.snapshot(session) if row["blocking"]]
            custom_cmd = "、".join(pending[:5]) or command_label(config.get("deliveryTestCmd") or "")
            cmd_hint = f"（待核对 {custom_cmd}）" if custom_cmd else ""
            reason = (
                f"[AGY Pilot 交付测试门禁 {session['retryCount']}/{effective_max}] "
                f"检测到本轮修改了源码但尚未在最终修改后跑通测试验证{cmd_hint}，请补跑验证后再交付。"
            )
            decision_payload = {"decision": "continue", "reason": reason}
            audit_reason = reason
            return True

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
            session["lastStopActionCount"] = total_actions
            reason = (
                "[AGY Pilot 完工独立盲审] 已开启批准计划完工独立盲审：请先派发 1 轮内置只读 1× `research` 子 Agent，"
                "对照已批准计划条款与当前 Git Diff 逐条核销防跑偏（含跨文件引用方核查），再向用户汇报最终结果。"
            )
            decision_payload = {"decision": "continue", "reason": reason}
            audit_reason = reason
            return True

        return False

    update_session(conv_id, _mutate, data_dir=data_dir)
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
