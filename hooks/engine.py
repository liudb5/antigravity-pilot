#!/usr/bin/env python3
"""AGY Pilot 统一生命周期 Hook 入口（支持 SessionStart/PreInvocation/PreToolUse/PostToolUse/Stop）。"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sys
import time
from pathlib import Path
from typing import Any

# 确保无论宿主以何种工作目录调用，都能正确导入同仓库下的 hooks 包
_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core import failure_tracker, verification  # noqa: E402
from core.redaction import command_label, fingerprint, redact, safe_path  # noqa: E402
from hooks.config import load_config, resolve_data_dir  # noqa: E402


class _LazyModule:
    """纯静态按需懒加载代理，避免高频只读 PreToolUse 冷启动加载非必要重模块。"""

    __slots__ = ("_loader", "_mod")

    def __init__(self, loader: Any) -> None:
        self._loader = loader
        self._mod: Any = None

    def __getattr__(self, name: str) -> Any:
        mod = self._mod
        if mod is None:
            mod = self._mod = self._loader()
        return getattr(mod, name)


def _load_diagnostics() -> Any:
    from core import diagnostics as mod  # noqa: PLC0415

    return mod


def _load_execution_receipt() -> Any:
    from core import execution_receipt as mod  # noqa: PLC0415

    return mod


def _load_handoff() -> Any:
    from core import handoff as mod  # noqa: PLC0415

    return mod


def _load_worktree() -> Any:
    from core import worktree as mod  # noqa: PLC0415

    return mod


def _load_results() -> Any:
    from hooks import results as mod  # noqa: PLC0415

    return mod


diagnostics: Any = _LazyModule(_load_diagnostics)
execution_receipt: Any = _LazyModule(_load_execution_receipt)
handoff: Any = _LazyModule(_load_handoff)
worktree: Any = _LazyModule(_load_worktree)
results: Any = _LazyModule(_load_results)
from hooks.guards import (  # noqa: E402
    FILE_READ_TOOLS,
    FILE_WRITE_TOOLS,
    SUBAGENT_DEFINE_TOOLS,
    SUBAGENT_DISPATCH_TOOLS,
    check_command_sensitive_read,
    check_dangerous_command,
    check_env_dump,
    check_outbound_network,
    extract_command_line,
    extract_file_paths,
    is_artifact_only_path,
    is_define_subagent_writable,
    is_outside_workspace,
    is_protected_guard_config_path,
    is_lock_safe_command,
    is_readonly_shell_command,
    is_release_input_file,
    is_sensitive_path,
    is_source_file,
    is_swarm_destructive,
    is_swarm_dispatch,
    normalize_tool_name,
    swarm_action,
)
from hooks.state import (  # noqa: E402
    SESSION_ADVICE_TURN_LIMIT,
    append_audit,
    build_receipt_summary,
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
    lookup_result_text,
    inspect_stop_brakes,
    inspect_wakeup_details,
    inspect_wakeup_user_rows,
    is_host_idle_notice,
    is_trusted_transcript_against_anchors,
    is_trusted_transcript_for_read,
    is_verified_main_session_transcript_file,
    latest_step_index,
    lookup_last_assistant_reply,
    lookup_planner_launch_call_id,
    lookup_planner_step_bounds,
    lookup_planner_step_calls,
    lookup_step_call_info,
    lookup_subagent_launch_cancellation,
    lookup_subagent_launch_receipt,
    lookup_subagent_messages,
    lookup_tool_call_text,
    lookup_verified_subagent_launch_via_inbox,
    parse_subagent_launch_receipt,
    read_transcript_tail,
    resolve_transcript_path,
)


def _session_active_tx_anchors(session: dict[str, Any] | None) -> list[dict[str, int]]:
    """收集会话当前活跃或本修订相关的 transcript 本地位置锚点（用于 Stop/Pre/Post 零打开防替换与防缩小校验）。"""
    if not isinstance(session, dict):
        return []
    # 无活跃/待对账/已结算命令记录时跳过加载 6K 行 hooks.results，保持与 collect_tx_anchors 严格等价
    has_result_records = bool(
        session.get("calls")
        or session.get("pendingReconciles")
        or session.get("pendingPlainOutcomes")
        or session.get("settledCalls")
    )
    anchors = results.collect_tx_anchors(session, current_rev_only=True) if has_result_records else []
    seen: set[tuple[tuple[str, int], ...]] = {tuple(sorted(a.items())) for a in anchors}

    def _add(raw_pos: Any) -> None:
        if not isinstance(raw_pos, dict):
            return
        clean = {
            k: raw_pos[k]
            for k in ("fileDev", "fileIno", "fileSize", "offset")
            if type(raw_pos.get(k)) is int and raw_pos[k] >= 0
        }
        if not clean:
            return
        sig = tuple(sorted(clean.items()))
        if sig not in seen:
            seen.add(sig)
            anchors.append(clean)

    cur_rev = session.get("revision")
    for p_ent in (session.get("pendingBlindReviews") or {}).values():
        if isinstance(p_ent, dict):
            _add(p_ent.get("lastCheckedPosition"))
    for d_ent in (session.get("dispatchLedger") or {}).values():
        if isinstance(d_ent, dict) and (d_ent.get("active") is True or d_ent.get("revision") == cur_rev):
            _add(d_ent.get("lastCheckedPosition"))
    return anchors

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
    "turnMutatingAction": False,
    "dirtySinceLastTest": False, "lastTestPassed": None, "testWeakeningPrompted": False,
    "lastStopActionCount": -1, "pauseRetries": False, "pauseRetriesStep": None, "pauseRetriesSeq": 0,
    "postPlanReviewDone": False,
    "postPlanReviewPrompted": False,
    "hadTurnFailureRecovery": False,
}

# 纯只读或独立沙箱/桌面型子代理：不直接修改项目仓库源码，返回后不置本轮写操作标记
_NON_MUTATING_SUBAGENT_TYPES: frozenset[str] = frozenset({
    "research",
    "pilot-explorer",
    "pilot-scout",
    "pilot-architect",
    "pilot-reviewer",
    "browser",
    "cua-desktop-operator",
    "image-generator",
})


def _has_turn_mutation_context(session: dict[str, Any]) -> bool:
    """判断当前回合是否已发生源码修改、跨 /compact 未验脏延续或非只读/可写派发动作。"""
    return bool(
        session.get("turnSourceEdited")
        or session.get("editedSourceFiles")
        or session.get("dirtySinceLastTest")
        or session.get("compactCarryoverDirty")
        or session.get("turnMutatingAction")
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


_BLIND_REVIEW_INTENT_RE = re.compile(
    r"(?:盲审|完工复核|完工独立|独立盲审|独立复核|对照[^\n。；;]{0,24}计划|核销[^\n。；;]{0,24}计划|核查[^\n。；;]{0,24}diff|diff\s*审查|代码审查|验收复核|变更审计)"
    r"|\b(?:blind\s+review|post[- ]?plan\s+review|review\s+(?:the\s+)?(?:git\s+)?diff|verify\s+against\s+(?:the\s+)?plan|audit\s+(?:the\s+)?diff)\b",
    re.IGNORECASE,
)
_EXPLICIT_BLIND_REVIEW_ACTION_RE = re.compile(
    r"(?:执行|开展|进行|完成|做|补做|启动)\s*(?:1\s*轮)?[^\n。；;]{0,16}(?:盲审|完工独立|独立复核|完工复核|代码审查|验收复核|变更审计)"
    r"|(?:完工独立盲审|完工盲审|独立盲审|完工复核|验收复核|变更审计)"
    r"|(?:对照[^\n。；;]{0,24}计划[^\n。；;]{0,24}(?:盲审|复核|审查|核销|核对|审阅))"
    r"|(?:核销[^\n。；;]{0,24}计划)"
    r"|(?:核查[^\n。；;]{0,24}diff|diff\s*审查)"
    r"|\b(?:post[- ]?plan\s+review|blind\s+review\s+(?:the\s+|against\s+)?(?:plan|diff|changes?)|review\s+(?:the\s+)?(?:git\s+)?diff|verify\s+against\s+(?:the\s+)?plan|audit\s+(?:the\s+)?diff)\b",
    re.IGNORECASE,
)
_INVESTIGATION_ROLE_RE = re.compile(
    r"(?:代码库(?:探索|调研|检索)|调研员|侦察员|排查|探索者)"
    r"|\b(?:codebase\s+)?(?:explorer|researcher|scout|investigator|archaeologist)\b",
    re.IGNORECASE,
)
_REVIEW_ROLE_RE = re.compile(
    r"(?:盲审|复核|审查|审计|验收)|\b(?:reviewer|auditor|blind\s+review|post[- ]?plan\s+review)\b",
    re.IGNORECASE,
)
_INVESTIGATION_INTENT_RE = re.compile(
    r"(?:^|\s)(?:搜一下|搜索|查一下|查看|排查|探索|调研|梳理|了解|看看|找一下|读取|代码库检索)"
    r"|\b(?:explore|explorer|search|investigat|lookup|inspect\s+docs?|read\s+readme|codebase\s+research)\b",
    re.IGNORECASE,
)
_REVIEW_VERDICT_LINE_RE = re.compile(
    r"^\s*(?:VERDICT|CONCLUSION|盲审结论|复核结论)\s*[:：]\s*"
    r"(PASS|PASSED|READY|APPROVED|BLOCKED|FAIL|FAILED|REJECTED|INCOMPLETE|UNKNOWN|NEEDS_HUMAN_REVIEW|通过|无阻塞|阻塞|不通过|未通过|待人工核对|无法确认|不确定)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_REVIEW_UNRESOLVED_LINE_RE = re.compile(
    r"^\s*(?:未决(?:项|问题)|阻塞(?:项|问题)|unresolved(?:_?count)?|blocking_?issues?)\s*[:：=]\s*([^\n]+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_PASS_VERDICT_TOKENS = frozenset({"PASS", "PASSED", "READY", "APPROVED", "通过", "无阻塞"})
_BLOCK_VERDICT_TOKENS = frozenset({"BLOCKED", "FAIL", "FAILED", "REJECTED", "阻塞", "不通过", "未通过"})
_INCONCLUSIVE_VERDICT_TOKENS = frozenset({"INCOMPLETE", "UNKNOWN", "NEEDS_HUMAN_REVIEW", "待人工核对", "无法确认", "不确定"})
_ISSUE_LIST_KEYS = ("issues", "unresolved", "unresolvedIssues", "blockers", "findings")


def _metrics_enabled(config: dict[str, Any] | None) -> bool:
    if not isinstance(config, dict):
        return True
    val = config.get("metricsEnabled", True)
    return val is not False


def _bump_runtime_metric(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    field: str,
    delta: int = 1,
) -> None:
    """在指标采集开启时递增脱敏运行计次；关闭时保持静默且不影响任何判定。"""
    if not _metrics_enabled(config) or delta <= 0:
        return
    rm = session.get("runtimeMetrics")
    if not isinstance(rm, dict):
        from hooks.state import DEFAULT_RUNTIME_METRICS  # noqa: PLC0415

        rm = session["runtimeMetrics"] = {**DEFAULT_RUNTIME_METRICS, "worktreeSamplesMs": []}
    if field in rm and type(rm[field]) is int:
        rm[field] = int(rm[field]) + delta


def _record_worktree_sample(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    snap: dict[str, Any] | None,
) -> None:
    """仅在指标采集开启且实际发生工作树扫描时记录非负毫秒耗时样本。"""
    if not _metrics_enabled(config) or not isinstance(snap, dict):
        return
    if str(snap.get("status") or "") in ("", "none"):
        return
    elapsed = snap.get("elapsedMs")
    if type(elapsed) is not int or elapsed < 0:
        return
    rm = session.get("runtimeMetrics")
    if not isinstance(rm, dict):
        from hooks.state import DEFAULT_RUNTIME_METRICS  # noqa: PLC0415

        rm = session["runtimeMetrics"] = {**DEFAULT_RUNTIME_METRICS, "worktreeSamplesMs": []}
    samples = list(rm.get("worktreeSamplesMs") or [])
    samples.append(elapsed)
    rm["worktreeSamplesMs"] = samples[-64:]


def _record_diagnostic_event(
    session: dict[str, Any],
    *,
    post_is_check: bool,
    final_status: str,
    final_reason: str,
    error: str,
    code: int | None,
    cmd_text: str,
    post_tree_raw: dict[str, Any],
    mid_test_changed: bool,
    revision: int,
    step: int | None,
    seq: int | None,
    is_in_progress: bool = False,
) -> None:
    """仅记录脱敏诊断归因与阶段耗时（不改变任何既有门禁或通过规则，不删除历史修订记录）。"""
    wt = post_tree_raw if isinstance(post_tree_raw, dict) else {}
    wt_status = str(wt.get("status") or "")
    if not post_is_check and wt_status not in ("truncated", "unreadable", "unstable"):
        return
    if is_in_progress:
        return
    if final_status == "passed" and not mid_test_changed and wt_status in ("", "none", "ok"):
        return
    err_low = str(error or "").lower()
    is_assert = "assertionerror" in err_low or "assert " in err_low or (
        post_is_check and final_status == "failed" and type(code) is int and code != 0 and "timeout" not in err_low
    )
    is_timeout = "timeout" in err_low or "time_limit" in str(final_reason) or wt.get("reason") == "time_limit"
    is_cancel = "cancel" in err_low or final_status == "cancelled"
    stage = (
        "git_snapshot"
        if wt_status in ("truncated", "unreadable", "unstable") or final_reason in ("time_limit", "concurrent_change", "scope_changed")
        else "assertion"
    )
    elapsed_ms = wt.get("elapsedMs") if stage == "git_snapshot" and type(wt.get("elapsedMs")) is int else None
    limit_ms = wt.get("maxMs") if stage == "git_snapshot" and type(wt.get("maxMs")) is int else (
        worktree.DEFAULT_MAX_MS if stage == "git_snapshot" else None
    )
    rec = diagnostics.classify_failure(
        stage=stage,
        raw_status=final_status or wt_status or "unknown",
        exit_code=code,
        command=cmd_text,
        elapsed_ms=elapsed_ms,
        limit_ms=limit_ms,
        reason=final_reason or str(wt.get("reason") or ""),
        snapshot_status=wt_status,
        file_count=wt.get("fileCount") if type(wt.get("fileCount")) is int else 0,
        total_bytes=wt.get("totalBytes") if type(wt.get("totalBytes")) is int else 0,
        access_errors=wt.get("accessErrors") if type(wt.get("accessErrors")) is int else 0,
        concurrent_changes=wt.get("concurrentChanges") if type(wt.get("concurrentChanges")) is int else 0,
        truncated_reason=str(wt.get("truncatedReason") or ""),
        assertion_mismatch=is_assert and not mid_test_changed,
        timed_out=is_timeout,
        input_changed=mid_test_changed or wt_status == "unstable" or final_reason in ("concurrent_change", "scope_changed"),
        missing_evidence=(final_status == "unknown" and code is None and not error and wt_status in ("", "none", "ok")),
        cancelled=is_cancel,
        log_text=error or cmd_text,
        source_label="hook_run_command",
    )
    rec["revision"] = max(0, int(revision))
    if type(step) is int and step >= 0:
        rec["step"] = step
    if type(seq) is int and seq >= 0:
        rec["seq"] = seq
    session["diagnostics"] = rec
    hist = list(session.get("diagnosticHistory") or [])
    hist.append(rec)
    session["diagnosticHistory"] = hist[-128:]


def _current_build_identity() -> dict[str, Any]:
    return execution_receipt.compute_build_identity(_PLUGIN_ROOT)


def _upsert_dispatch_ledger(
    session: dict[str, Any],
    key: str,
    *,
    seq: int | None = None,
    revision: int | None = None,
    plan_id: str | None = None,
    target_digest: str | None = None,
    role: str | None = None,
    subagent_id: str | None = None,
    step: int | None = None,
    offset: int | None = None,
    file_dev: int | None = None,
    file_ino: int | None = None,
    file_size: int | None = None,
    cancelled: bool | None = None,
    conflict: bool | None = None,
    active: bool | None = None,
    post_seen: bool | None = None,
    interrupted: bool | None = None,
    reconciled_after_restart: bool | None = None,
    receipt_state: str | None = None,
    reason: str | None = None,
    transcript_path: Path | None = None,
    preserve_existing_pos: bool = False,
) -> None:
    """维护派发恢复账本（保存身份、序号、目标、角色、子代理、最后核对位置、取消/冲突与三态）。"""
    safe_key = str(key or "").strip()[:64]
    if not safe_key:
        return
    ledger = session.get("dispatchLedger")
    if not isinstance(ledger, dict):
        ledger = session["dispatchLedger"] = {}
    prev = dict(ledger.get(safe_key) or {})
    prev_pos = dict(prev.get("lastCheckedPosition") or {}) if isinstance(prev.get("lastCheckedPosition"), dict) else {}
    tx_replaced = False
    keep_prev_pos = bool(
        preserve_existing_pos
        or (active is True and receipt_state == "not_received" and prev.get("active") is True and prev.get("receiptState") == "not_received")
    )
    if transcript_path is not None:
        from hooks.transcript_tail import probe_transcript_position  # noqa: PLC0415

        tx_probe = probe_transcript_position(
            transcript_path,
            prev_dev=prev_pos.get("fileDev") if type(prev_pos.get("fileDev")) is int else None,
            prev_ino=prev_pos.get("fileIno") if type(prev_pos.get("fileIno")) is int else None,
            prev_size=prev_pos.get("fileSize") if type(prev_pos.get("fileSize")) is int else None,
            prev_offset=prev_pos.get("offset") if type(prev_pos.get("offset")) is int else None,
        )
        tx_replaced = bool(tx_probe.get("replaced"))
        if offset is None and tx_probe.get("offset") is not None and not (keep_prev_pos and type(prev_pos.get("offset")) is int):
            offset = tx_probe["offset"]
        if file_dev is None and tx_probe.get("fileDev") is not None and not (keep_prev_pos and type(prev_pos.get("fileDev")) is int):
            file_dev = tx_probe["fileDev"]
        if file_ino is None and tx_probe.get("fileIno") is not None and not (keep_prev_pos and type(prev_pos.get("fileIno")) is int):
            file_ino = tx_probe["fileIno"]
        if file_size is None and tx_probe.get("fileSize") is not None and not (keep_prev_pos and type(prev_pos.get("fileSize")) is int):
            file_size = tx_probe["fileSize"]
    cur_pos = {
        "step": step if (type(step) is int and step >= 0) else prev_pos.get("step"),
        "seq": seq if (type(seq) is int and seq >= 0) else prev_pos.get("seq"),
        "offset": offset if (type(offset) is int and offset >= 0) else prev_pos.get("offset"),
        "fileDev": file_dev if (type(file_dev) is int and file_dev >= 0) else prev_pos.get("fileDev"),
        "fileIno": file_ino if (type(file_ino) is int and file_ino >= 0) else prev_pos.get("fileIno"),
        "fileSize": file_size if (type(file_size) is int and file_size >= 0) else prev_pos.get("fileSize"),
    }
    entry: dict[str, Any] = {
        "dispatchId": safe_key,
        "seq": int(seq) if (type(seq) is int and seq >= 0) else int(prev.get("seq") or 0),
        "revision": int(revision) if (type(revision) is int and revision >= 0) else int(prev.get("revision") or 0),
        "planId": str(plan_id if plan_id is not None else (prev.get("planId") or ""))[:32],
        "targetDigest": str(target_digest if target_digest is not None else (prev.get("targetDigest") or ""))[:32],
        "role": redact(str(role if role is not None else (prev.get("role") or "")))[:64],
        "subagentId": str(subagent_id if subagent_id is not None else (prev.get("subagentId") or ""))[:128],
        "lastCheckedPosition": cur_pos,
        "cancelled": bool(prev.get("cancelled")) or bool(cancelled is True),
        "conflict": bool(prev.get("conflict")) or bool(conflict is True),
        "active": bool(active) if active is not None else bool(prev.get("active", True)),
        "postSeen": bool(post_seen) if post_seen is not None else bool(prev.get("postSeen")),
        "interrupted": bool(interrupted) if interrupted is not None else bool(prev.get("interrupted")),
        "reconciledAfterRestart": bool(reconciled_after_restart) if reconciled_after_restart is not None else bool(prev.get("reconciledAfterRestart")),
        "receiptState": str(receipt_state if receipt_state is not None else (prev.get("receiptState") or "not_received")),
        "reason": redact(str(reason if reason is not None else (prev.get("reason") or "")))[:48],
    }
    if tx_replaced and entry["receiptState"] == "certified":
        entry["receiptState"] = "unknown"
        entry["reason"] = "transcript_replaced"
    if entry["cancelled"] or entry["conflict"]:
        entry["receiptState"] = "reconciled_with_issue"
    ledger[safe_key] = entry
    if len(ledger) > 64:
        for old_k in sorted(ledger, key=lambda k: int((ledger.get(k) or {}).get("seq") or 0))[:-64]:
            ledger.pop(old_k, None)


def _record_command_execution_receipt(
    session: dict[str, Any],
    config: dict[str, Any],
    *,
    payload: dict[str, Any] | None = None,
    workspace_dir: str | Path | None = None,
    post_is_check: bool,
    in_progress: bool,
    event_key: str,
    cmd_text: str,
    final_status: str,
    code: int | None,
    error: str,
    revision: int,
    step: int | None,
    seq: int | None,
    final_tree: dict[str, Any] | None,
    post_tree_raw: dict[str, Any],
    mid_test_changed: bool,
    evidence_source: str,
    launch_plan_id: str = "",
    launch_plan_bound: bool = False,
    launch_build_identity: dict[str, Any] | None = None,
    transcript_path: Path | None = None,
    tx_pos: dict[str, Any] | None = None,
    call_id: str = "",
) -> None:
    """记录绑定真实有界证据的独立执行记录（严禁占位伪造），并并行计算复用建议（不跳过检查）。"""
    if not post_is_check or in_progress:
        return
    bi = _current_build_identity()
    session["buildIdentity"] = bi
    env_ver = execution_receipt.compute_env_identity()
    launch_bi_clean = execution_receipt.sanitize_build_identity(launch_build_identity)
    bi_mismatch = bool(
        launch_bi_clean
        and bi.get("buildDigest")
        and launch_bi_clean.get("buildDigest") != bi.get("buildDigest")
    )
    eff_bi = launch_bi_clean if bi_mismatch else bi
    rt_id = (
        {
            "version": str(launch_bi_clean.get("version") or "")[:32],
            "buildDigest": str(launch_bi_clean.get("buildDigest") or "")[:64],
            "python": str(env_ver.get("python") or "")[:24],
            "pythonExecDigest": "",
            "platform": str(env_ver.get("platform") or "")[:24],
            "machine": str(env_ver.get("machine") or "")[:24],
            "pluginRootDigest": "",
        }
        if bi_mismatch
        else execution_receipt.compute_runtime_identity(_PLUGIN_ROOT, build_identity=bi, env_version=env_ver)
    )
    eff_plan_id = str(launch_plan_id) if launch_plan_bound else str(launch_plan_id or session.get("planId") or "")
    wt_use = final_tree if isinstance(final_tree, dict) and final_tree else worktree.compact_snapshot(post_tree_raw)
    if not wt_use:
        wt_use = worktree.compact_snapshot(session.get("worktree"))
    pol_d = execution_receipt.compute_policy_digest(config)
    # 仅使用真实工作区快照 digest 与真实有界文件摘要；缺失/截断保持为空并记缺口，绝不伪造
    inputs_d = str(wt_use.get("digest") or "") if wt_use.get("status") == "ok" else ""
    eff_ws = workspace_dir or _workspace_dir_from_payload(payload or {})
    art = execution_receipt.compute_workspace_artifact_digests(eff_ws)
    raw_output = execution_receipt.extract_raw_output_from_payload(payload)
    # 宿主可能先返回步骤预览，随后才写入 SYSTEM_MESSAGE。预览本身绝不充当执行日志。
    pending_preview = ""
    if (transcript_path and transcript_path.is_absolute() and len(transcript_path.parents) >= 2
            and tx_pos and type(step) is int and step >= 0 and cmd_text.strip()
            and len(raw_output.encode("utf-8", "replace")) <= execution_receipt.MAX_LOG_EVIDENCE_BYTES
            and raw_output.startswith("The tool's output was truncated due to being too long. ")
            and (transcript_path.parents[1] / "steps" / str(step) / "output.txt").as_uri() in raw_output):
        preview_digest = hashlib.sha256(raw_output.encode("utf-8", "replace")).hexdigest()
        if final_status == "unknown" and code is None:
            # 保留缺日志的待对账记录，等待同一事件的真实终态。已落账的截断仍由合并规则保留。
            pending_preview = preview_digest
            raw_output = ""
        elif type(code) is int and final_status in ("passed", "failed"):
            full, gap = lookup_result_text(
                transcript_path, step=step, call_id=call_id, expected_exit=code,
                preview_digest=preview_digest, parent_session=str(session.get("conversationId") or ""),
                command_hash=fingerprint(cmd_text.strip()), max_bytes=execution_receipt.MAX_LOG_EVIDENCE_BYTES,
                prev_dev=tx_pos.get("fileDev"), prev_ino=tx_pos.get("fileIno"),
                prev_size=tx_pos.get("fileSize"), prev_offset=tx_pos.get("offset"),
            )
            if full and not gap:
                raw_output = full
    real_ev = execution_receipt.extract_real_execution_evidence(raw_output)
    if pending_preview:
        real_ev["logDigest"] = pending_preview
        real_ev["evidenceGaps"].append("awaiting_task_log")
    all_gaps = list(dict.fromkeys([*(real_ev.get("evidenceGaps") or []), *(art.get("evidenceGaps") or [])]))
    if not inputs_d and "missing_inputs_digest" not in all_gaps:
        all_gaps.append("missing_inputs_digest")
    if bi_mismatch and "build_changed_during_run" not in all_gaps:
        all_gaps.append("build_changed_during_run")
    parts = cmd_text.strip().split(None, 1)
    cmd_args = parts[1] if len(parts) > 1 else ""
    rec_status = "unknown" if mid_test_changed else str(final_status or "unknown")
    rec = execution_receipt.build_execution_receipt(
        execution_id=f"{event_key or 'anon'}:{revision}:{seq or 0}",
        event_key=event_key,
        project=str(session.get("projectName") or ""),
        parent_session=str(session.get("conversationId") or ""),
        plan_id=eff_plan_id,
        revision=revision,
        worktree=wt_use,
        build_identity=eff_bi,
        runtime_identity=rt_id,
        command=cmd_text,
        command_args=cmd_args,
        inputs_digest=inputs_d,
        dependencies_digest=art["dependenciesDigest"],
        tests_digest=art["testsDigest"],
        fixtures_digest=art["fixturesDigest"],
        env_version=env_ver,
        policy_digest=pol_d,
        test_cases=real_ev["testCases"],
        test_cases_complete=real_ev["testCasesComplete"],
        skipped_count=real_ev["skippedCount"],
        result_status=rec_status,
        exit_code=code,
        log_digest=real_ev["logDigest"],
        log_truncated=real_ev["logTruncated"],
        evidence_gaps=all_gaps,
        mid_run_input_changed=mid_test_changed,
        conflict=bi_mismatch,
        cancelled=failure_tracker.cancelled(error),
        step=step,
        seq=seq,
        source=evidence_source or "hook",
    )
    advice = execution_receipt.compute_reuse_advice(
        {
            "project": str(session.get("projectName") or ""),
            "parent_session": str(session.get("conversationId") or ""),
            "build_identity": bi,
            "runtime_identity": rt_id,
            "plan_id": str(session.get("planId") or ""),
            "revision": revision,
            "worktree": wt_use,
            "command": cmd_text,
            "command_args": cmd_args,
            "inputs_digest": inputs_d,
            "dependencies_digest": art["dependenciesDigest"],
            "tests_digest": art["testsDigest"],
            "fixtures_digest": art["fixturesDigest"],
            "env_version": env_ver,
            "policy_digest": pol_d,
        },
        session.get("executionReceipts") or [],
    )
    session["reuseAdvice"] = advice
    execution_receipt.record_execution_receipt_idempotent(session, rec)


def _attach_stop_receipt_summary(session: dict[str, Any], config: dict[str, Any]) -> bool:
    """在 Stop 结算出口同步写入与 CLI/面板/交接卡完全同源的 receiptSummary。"""
    has_ctx = bool(
        session.get("executionReceipts")
        or session.get("dispatchLedger")
        or session.get("blindReview")
        or session.get("stopSummary")
    )
    if not has_ctx:
        return False
    ss = dict(session.get("stopSummary") or {}) if isinstance(session.get("stopSummary"), dict) else {}
    ss["receiptSummary"] = build_receipt_summary(session, config)
    session["stopSummary"] = ss
    return True


def _extract_payload_tokens(payload: dict[str, Any] | None) -> int | None:
    """从宿主可选 payload 中提取非负整数 Token 数；缺失时返回 None（绝不编造 0）。"""
    if not isinstance(payload, dict):
        return None
    for key in ("totalTokens", "total_tokens"):
        val = payload.get(key)
        if type(val) is int and val >= 0:
            return val
    for box_key in ("usage", "tokenUsage", "token_usage"):
        box = payload.get(box_key)
        if not isinstance(box, dict):
            continue
        for k in ("totalTokens", "total_tokens"):
            val = box.get(k)
            if type(val) is int and val >= 0:
                return val
        inp = box.get("inputTokens", box.get("input_tokens"))
        out = box.get("outputTokens", box.get("output_tokens"))
        if type(inp) is int and inp >= 0 and type(out) is int and out >= 0:
            return inp + out
    return None


def _record_turn_tokens(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    payload: dict[str, Any] | None,
) -> bool:
    """记录本轮可获 Token 预算与脱敏统计样本；缺失时记 missingSamples 且预算不误触发。"""
    tok = _extract_payload_tokens(payload)
    changed = False
    if tok is not None:
        session["turnTokensObserved"] = int(session.get("turnTokensObserved") or 0) + tok
        changed = True
    if not _metrics_enabled(config):
        return changed
    rm = session.get("runtimeMetrics")
    if not isinstance(rm, dict):
        from hooks.state import DEFAULT_RUNTIME_METRICS  # noqa: PLC0415

        rm = session["runtimeMetrics"] = {**DEFAULT_RUNTIME_METRICS, "worktreeSamplesMs": []}
    if tok is not None:
        prev_total = rm.get("tokensObserved")
        rm["tokensObserved"] = (int(prev_total) if type(prev_total) is int else 0) + tok
        rm["tokenSamples"] = int(rm.get("tokenSamples") or 0) + 1
    else:
        rm["tokenMissingSamples"] = int(rm.get("tokenMissingSamples") or 0) + 1
    return True


def _issue_new_plan_id(session: dict[str, Any], seed_text: str = "") -> str:
    """为新一轮规划/批准生成唯一脱敏 planId，并使旧计划盲审与子任务范围授权失效。"""
    seq = int(session.get("planSeq") or 0) + 1
    session["planSeq"] = seq
    seed = f"{session.get('conversationId', 'default')}:{seq}:{fingerprint(seed_text)[:8]}"
    plan_id = f"plan-{seq}-{fingerprint(seed)[:8]}"
    session["planId"] = plan_id
    session["authorizedDelegationScopes"] = []
    session["pendingDelegationScopes"] = {}
    verification.invalidate_blind_review(session, reason="new_plan")
    return plan_id


def _classify_subagent_purpose(sub_type: str, args: dict[str, Any]) -> str:
    """结合角色与任务描述区分普通调研与明确完工盲审；优先排除普通调研角色/意图，避免调研提及“盲审”被误判。"""
    role = str(args.get("Role") or args.get("role") or "").strip()
    prompt = str(args.get("Prompt") or args.get("prompt") or "").strip()
    combined = f"{role}\n{prompt}".strip()
    if not combined:
        return "unknown"
    role_is_review = bool(role and _REVIEW_ROLE_RE.search(role))
    role_is_investigation = bool(role and _INVESTIGATION_ROLE_RE.search(role) and not role_is_review)
    if role_is_investigation:
        return "investigation"
    prompt_is_investigation = bool(prompt and _INVESTIGATION_INTENT_RE.search(prompt))
    prompt_has_explicit_review_action = bool(prompt and _EXPLICIT_BLIND_REVIEW_ACTION_RE.search(prompt))
    if prompt_is_investigation and not role_is_review and not prompt_has_explicit_review_action:
        return "investigation"
    if role_is_review or prompt_has_explicit_review_action or _BLIND_REVIEW_INTENT_RE.search(combined):
        return "blind_review"
    if sub_type == "pilot-reviewer" and not prompt_is_investigation:
        return "blind_review"
    return "investigation"


def _parse_subagent_dispatch_meta(
    tool_name: str, args: dict[str, Any]
) -> tuple[str, str, str, str, str]:
    """标准化提取子代理/工作流/Swarm 派发参数为 (sub_type, purpose, role, prompt, task_fp)。"""
    if tool_name == "swarm":
        sub_type = swarm_action(args)
        purpose = "swarm_add" if sub_type == "add" else "swarm"
        role_txt = str(args.get("name") or args.get("Name") or "").strip()
        prompt_txt = str(args.get("brief") or args.get("Brief") or "").strip()
    else:
        sub_type = str(args.get("TypeName") or args.get("typeName") or "").strip().lower()
        purpose = _classify_subagent_purpose(sub_type, args) if tool_name == "invoke_subagent" else "workflow"
        role_txt = str(args.get("Role") or args.get("role") or "").strip()
        prompt_txt = str(args.get("Prompt") or args.get("prompt") or "").strip()
    task_fp = (
        fingerprint(f"{sub_type}|{role_txt}|{prompt_txt}")[:16]
        if (sub_type or role_txt or prompt_txt)
        else ""
    )
    return sub_type, purpose, role_txt, prompt_txt, task_fp


def _pop_pending_blind_review_start(
    session: dict[str, Any],
    *,
    tool_name: str,
    tool_call_id: str,
    raw_sub_type: str,
    raw_task_fp: str,
) -> tuple[str, dict[str, Any] | None, bool]:
    """按 tool_call_id 或唯一匿名匹配找回并弹出 PreToolUse 登记的盲审起点快照。"""
    start_call_key = fingerprint(tool_call_id) if tool_call_id else ""
    start_entry: dict[str, Any] | None = None
    ambiguous_start = False
    pbr_map = session.get("pendingBlindReviews")
    if tool_name == "invoke_subagent" and isinstance(pbr_map, dict) and pbr_map:
        if start_call_key and start_call_key in pbr_map:
            start_entry = pbr_map.pop(start_call_key, None)
        elif not tool_call_id:
            anon_matches = [
                (k, v)
                for k, v in pbr_map.items()
                if isinstance(v, dict)
                and not v.get("hasId")
                and (not raw_sub_type or v.get("agentType") == raw_sub_type)
                and (not raw_task_fp or not v.get("taskFp") or v.get("taskFp") == raw_task_fp)
            ]
            if len(anon_matches) == 1:
                start_call_key, start_entry = anon_matches[0]
                pbr_map.pop(start_call_key, None)
            elif len(anon_matches) > 1:
                ambiguous_start = True
    return start_call_key, start_entry, ambiguous_start


def _is_prev_review_current(prev_review: dict[str, Any] | None, cur_plan: str, cur_rev: int) -> bool:
    """判断既有盲审记录是否仍对应当前计划与源码版本且未过期。"""
    return bool(
        prev_review
        and prev_review.get("planId") == cur_plan
        and prev_review.get("revision") == cur_rev
        and prev_review.get("status") not in ("stale", "")
    )


def _delegation_scope_key(
    session: dict[str, Any], tool_name: str, sub_type: str, purpose: str
) -> str:
    """计算子任务委派的脱敏授权范围键（绑定 planId、revision、工具、角色类型与任务目的）。"""
    plan_id = str(session.get("planId") or "")
    rev = int(session.get("revision") or 0)
    return fingerprint(f"deleg:{plan_id}:r{rev}:{tool_name}:{sub_type}:{purpose}")[:16]


def _extract_subagent_conclusion(
    payload: dict[str, Any],
    *,
    error: str,
    host_status: str,
    transcript_path: Path | None = None,
    tool_call_id: str = "",
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    max_bytes: int | None = None,
) -> tuple[str, str, int, list[str]]:
    """提取子 Agent 盲审的结构化结论，返回 (status, conclusion, unresolved_count, unresolved_summary)。"""
    if error or host_status in results.NOT_EXECUTED or host_status in ("ERROR", "FAILED", "FAILURE"):
        return "failed", "failed", 0, []

    raw_result: Any = None
    for key in ("reviewResult", "structuredOutput", "result", "toolResult", "output", "response"):
        val = payload.get(key)
        if val is not None and val != "":
            raw_result = val
            break

    if raw_result is None and tool_call_id and transcript_path:
        lk_kwargs: dict[str, Any] = {
            "prev_dev": prev_dev,
            "prev_ino": prev_ino,
            "prev_size": prev_size,
            "prev_offset": prev_offset,
        }
        if max_bytes is not None:
            lk_kwargs["max_bytes"] = max_bytes
        tx_text = lookup_tool_call_text(transcript_path, tool_call_id, **lk_kwargs)
        if tx_text:
            try:
                parsed = json.loads(tx_text)
                raw_result = parsed if isinstance(parsed, dict) else tx_text
            except ValueError:
                raw_result = tx_text

    # 直接传入严格纯 JSON 对象字符串时同样解析为 dict 走结构化校验（不剥离围栏、不从自由文本抠取）
    if isinstance(raw_result, str):
        stripped_raw = raw_result.strip()
        if stripped_raw.startswith("{") and stripped_raw.endswith("}"):
            try:
                parsed_direct = json.loads(stripped_raw)
                if isinstance(parsed_direct, dict):
                    raw_result = parsed_direct
            except ValueError:
                pass

    if isinstance(raw_result, dict):
        # 严格只接受显式审查结论字段（verdict / conclusion），绝不接受通用工具状态 status=OK / SUCCESS
        verdict_vals: list[str] = []
        for vk in ("verdict", "conclusion"):
            if vk not in raw_result or raw_result.get(vk) is None:
                continue
            v_raw = raw_result.get(vk)
            if not isinstance(v_raw, str) or not v_raw.strip():
                return "needs_human_review", "inconclusive", 0, []
            verdict_vals.append(v_raw.strip().upper())

        parsed_kinds: set[str] = set()
        for v_tok in verdict_vals:
            if v_tok in _PASS_VERDICT_TOKENS:
                parsed_kinds.add("passed")
            elif v_tok in _BLOCK_VERDICT_TOKENS:
                parsed_kinds.add("blocked")
            elif v_tok in _INCONCLUSIVE_VERDICT_TOKENS:
                parsed_kinds.add("needs_human_review")
            else:
                return "needs_human_review", "inconclusive", 0, []

        # 缺失明确 verdict/conclusion 或两字段互相矛盾 -> 保守判待人工核对
        if len(parsed_kinds) != 1:
            return "needs_human_review", "inconclusive", 0, []
        verdict_kind = next(iter(parsed_kinds))

        # 严格校验 unresolvedCount / unresolved_count：只要存在就必须为严格非负整型（排除 bool/str/负数/float/None）
        explicit_cnt: int | None = None
        for ck in ("unresolvedCount", "unresolved_count"):
            if ck not in raw_result:
                continue
            raw_cnt = raw_result.get(ck)
            if type(raw_cnt) is not int or raw_cnt < 0:
                return "needs_human_review", "inconclusive", 0, []
            if explicit_cnt is not None and explicit_cnt != raw_cnt:
                return "needs_human_review", "inconclusive", 0, []
            explicit_cnt = raw_cnt

        # 严格校验全部问题列表字段：只要非 None 必须是 list，绝不忽略字符串等非列表项；且仅存脱敏类别+指纹，绝不落盘原文
        issue_tokens: list[str] = []
        list_item_count = 0
        has_empty_list = False
        for lk in _ISSUE_LIST_KEYS:
            if lk not in raw_result:
                continue
            raw_list = raw_result.get(lk)
            if raw_list is None:
                continue
            if not isinstance(raw_list, list):
                return "needs_human_review", "inconclusive", 0, []
            if len(raw_list) == 0:
                has_empty_list = True
            list_item_count += len(raw_list)
            for item in raw_list[:5]:
                tok = verification.classify_review_issue_token(item)
                if tok and tok not in issue_tokens:
                    issue_tokens.append(tok)

        total_unresolved = max(explicit_cnt or 0, list_item_count)
        if verdict_kind == "blocked" or total_unresolved > 0:
            return "blocked", "blocked", max(total_unresolved, 1), issue_tokens[:5]
        if verdict_kind == "needs_human_review":
            return "needs_human_review", "inconclusive", 0, issue_tokens[:5]
        # verdict == passed：必须显式提供合法的 unresolvedCount == 0（或显式空列表 + 无矛盾计数）
        if explicit_cnt == 0 or (explicit_cnt is None and has_empty_list):
            return "passed", "passed", 0, []
        return "needs_human_review", "inconclusive", 0, []

    if isinstance(raw_result, str) and raw_result.strip():
        text = raw_result.strip()
        v_matches = [m.group(1).strip().upper() for m in _REVIEW_VERDICT_LINE_RE.finditer(text)]
        v_kinds: set[str] = set()
        for tok in v_matches:
            if tok in _PASS_VERDICT_TOKENS:
                v_kinds.add("passed")
            elif tok in _BLOCK_VERDICT_TOKENS:
                v_kinds.add("blocked")
            elif tok in _INCONCLUSIVE_VERDICT_TOKENS:
                v_kinds.add("needs_human_review")
        if len(v_kinds) != 1:
            return "needs_human_review", "inconclusive", 0, []
        text_kind = next(iter(v_kinds))

        u_matches = [m.group(1).strip() for m in _REVIEW_UNRESOLVED_LINE_RE.finditer(text)]
        parsed_u: int | None = None
        for u_raw in u_matches:
            if not re.fullmatch(r"\d+", u_raw):
                return "needs_human_review", "inconclusive", 0, []
            u_val = int(u_raw)
            if parsed_u is not None and parsed_u != u_val:
                return "needs_human_review", "inconclusive", 0, []
            parsed_u = u_val

        if text_kind == "blocked" or (parsed_u is not None and parsed_u > 0):
            return "blocked", "blocked", max(parsed_u or 0, 1), []
        if text_kind == "passed" and parsed_u == 0:
            return "passed", "passed", 0, []
        return "needs_human_review", "inconclusive", 0, []

    return "needs_human_review", "inconclusive", 0, []


def _effective_anchor_fp(session: dict[str, Any] | None, payload: dict[str, Any] | None) -> str:
    """无副作用预览当前会话执行目录锚点指纹（与 ensure_scope_anchor 的升格与锁定规则完全一致）。"""
    return results.resolve_scope_anchor(session, payload)[0]


def _has_reconcilable_settled_blind_review(session: dict[str, Any]) -> bool:
    """判断当前修订已结算的异步盲审是否携带 subagentId，需要复查分批追加/更正的 SYSTEM_MESSAGE。"""
    cur_plan = str(session.get("planId") or "")
    cur_rev = int(session.get("revision") or 0)
    cur_target = verification.current_review_target_digest(session)
    cur_review = verification.compact_blind_review(session.get("blindReview"))
    if not cur_review or cur_review.get("purpose") != "blind_review":
        return False
    if cur_review.get("status") in ("", "stale"):
        return False
    if not str(cur_review.get("subagentId") or "").strip():
        return False
    if not cur_plan or cur_review.get("planId") != cur_plan:
        return False
    if cur_review.get("revision") != cur_rev:
        return False
    if cur_review.get("targetDigest") and cur_target and cur_review.get("targetDigest") != cur_target:
        return False
    return True


def _has_pending_reconcilable_blind_review(session: dict[str, Any]) -> bool:
    """判断会话是否存在需要补查启动回执、核销权威取消预登记项或复查迟到 SYSTEM_MESSAGE 的盲审。"""
    pbr = session.get("pendingBlindReviews")
    if isinstance(pbr, dict) and pbr:
        for entry in pbr.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("purpose") != "blind_review":
                continue
            if entry.get("agentType") not in ("research", "pilot-reviewer"):
                continue
            if (
                (entry.get("launched") is True and entry.get("subagentId"))
                or entry.get("postSeen") is True
                or bool(str(entry.get("callId") or "").strip())
                or (type(entry.get("launchStep")) is int and entry["launchStep"] >= 0)
            ):
                return True
    return _has_reconcilable_settled_blind_review(session)


def _reconcile_pending_blind_reviews(
    session: dict[str, Any],
    config: dict[str, Any],
    transcript_path: Path | None,
    *,
    current_tree: dict[str, Any] | None = None,
    allow_unverified_wait: bool = False,
) -> tuple[bool, bool]:
    """对原生异步盲审执行晚落盘启动回执补查与原始可信 SYSTEM_MESSAGE 迟到核销。

    严格校验：本次派发、子身份(sender)、已完成态(DONE)、原始可信来源(SYSTEM_MESSAGE+SYSTEM)、
    步号顺序(不提前)、计划、修订、工作树与无冲突结论；缺证据或冲突一律保持未认证。
    返回 (changed, reconciled_unverified)。
    """
    pbr_map = session.get("pendingBlindReviews")
    has_pbr = isinstance(pbr_map, dict) and bool(pbr_map)
    has_settled_recheck = _has_reconcilable_settled_blind_review(session)
    if (not has_pbr and not has_settled_recheck) or not transcript_path:
        return False, False
    if not isinstance(pbr_map, dict):
        pbr_map = {}

    changed = False
    reconciled_unverified = False
    scanned_sub_ids: set[str] = set()
    cur_plan = str(session.get("planId") or "")
    cur_rev = int(session.get("revision") or 0)
    cur_target = verification.current_review_target_digest(session)
    # 若调用方显式传入了本次采样 current_tree（含 status="none" 失根或 unreadable/truncated/unstable），
    # 绝不静默回退读取陈旧的 session["worktree"]，避免失根回调借旧快照误认证已被外部暗改的工作树。
    has_explicit_tree = isinstance(current_tree, dict)
    if has_explicit_tree:
        eff_tree = (
            worktree.compact_snapshot(current_tree)
            if current_tree.get("status") not in ("", "none", None)
            else {}
        )
    else:
        eff_tree = worktree.compact_snapshot(session.get("worktree"))
    has_wt_baseline = verification.has_worktree_baseline(session)

    unlaunched_step_counts: dict[int, int] = {}
    for pv in pbr_map.values():
        if not isinstance(pv, dict):
            continue
        if pv.get("purpose") != "blind_review" or pv.get("launched") is True or pv.get("subagentId"):
            continue
        ls_val = pv.get("launchStep")
        if type(ls_val) is int and ls_val >= 0:
            unlaunched_step_counts[ls_val] = unlaunched_step_counts.get(ls_val, 0) + 1

    ordered_keys = sorted(
        list(pbr_map.keys()),
        key=lambda k: int((pbr_map.get(k) or {}).get("seq") or 0),
    )
    for p_key in ordered_keys:
        entry = pbr_map.get(p_key)
        if not isinstance(entry, dict):
            continue
        if entry.get("purpose") != "blind_review":
            continue
        sub_type = str(entry.get("agentType") or "")
        if sub_type not in ("research", "pilot-reviewer"):
            continue

        # 提取当前派发条目的已追踪启动位置，统一用于阶段 0 取消核验、阶段 1 启动回执与直返文本补查
        _p_led = (session.get("dispatchLedger") or {}).get(str(p_key)) or {}
        _p_lp = _p_led.get("lastCheckedPosition") if isinstance(_p_led.get("lastCheckedPosition"), dict) else {}
        _p_dev = _p_lp.get("fileDev") if type(_p_lp.get("fileDev")) is int else None
        _p_ino = _p_lp.get("fileIno") if type(_p_lp.get("fileIno")) is int else None
        _p_size = _p_lp.get("fileSize") if type(_p_lp.get("fileSize")) is int else None
        _p_off = _p_lp.get("offset") if type(_p_lp.get("offset")) is int else None

        # 阶段 0：跨修订自动退休已被权威日志明确取消的未启动预登记条目（绝不认证通过或抹除既有盲审结论）
        if entry.get("launched") is not True and not entry.get("subagentId"):
            raw_cid_c = str(entry.get("callId") or "").strip()
            ls_c = entry.get("launchStep") if type(entry.get("launchStep")) is int and entry["launchStep"] >= 0 else None
            ambiguous_ls = ls_c is not None and unlaunched_step_counts.get(ls_c, 0) > 1
            if raw_cid_c or (ls_c is not None and not ambiguous_ls):
                is_cancelled, _ = lookup_subagent_launch_cancellation(
                    transcript_path,
                    tool_call_id=raw_cid_c,
                    launch_step=(None if ambiguous_ls else ls_c),
                    sub_type=sub_type,
                    task_fp=str(entry.get("taskFp") or ""),
                    prev_dev=_p_dev,
                    prev_ino=_p_ino,
                    prev_size=_p_size,
                    prev_offset=_p_off,
                )
                if is_cancelled:
                    pbr_map.pop(p_key, None)
                    pend_scopes_c = session.get("pendingDelegationScopes")
                    if isinstance(pend_scopes_c, dict):
                        pend_scopes_c.pop(p_key, None)
                    changed = True
                    _upsert_dispatch_ledger(
                        session,
                        str(p_key),
                        seq=int(entry.get("seq") or 0),
                        revision=int(entry.get("revision") or 0),
                        plan_id=str(entry.get("planId") or ""),
                        target_digest=str(entry.get("targetDigest") or ""),
                        step=ls_c,
                        cancelled=True,
                        active=False,
                        receipt_state="reconciled_with_issue",
                        reason="launch_cancelled",
                        transcript_path=transcript_path,
                    )
                    continue

        # 阶段 1：PostToolUse 早于日志落盘时的安全补查（按 callId / postStep / launchStep + taskFp 严格匹配）
        need_inbox_fallback = False
        if entry.get("postSeen") is True and not (entry.get("launched") is True and entry.get("subagentId")):
            claimed_ids = {
                str(v.get("subagentId") or "").strip()
                for v in pbr_map.values()
                if isinstance(v, dict) and str(v.get("subagentId") or "").strip()
            }
            raw_cid = str(entry.get("callId") or "").strip()
            post_step = entry.get("postStep") if type(entry.get("postStep")) is int else None
            launch_step = entry.get("launchStep") if type(entry.get("launchStep")) is int else None
            task_fp = str(entry.get("taskFp") or "")
            found_sub_id, receipt_step = lookup_subagent_launch_receipt(
                transcript_path,
                tool_call_id=raw_cid,
                step_idx=post_step,
                launch_step=launch_step,
                sub_type=sub_type,
                task_fp=task_fp,
                claimed_subagent_ids=claimed_ids,
                prev_dev=_p_dev,
                prev_ino=_p_ino,
                prev_size=_p_size,
                prev_offset=_p_off,
            )
            if found_sub_id:
                entry["launched"] = True
                entry["subagentId"] = found_sub_id[:128]
                if type(receipt_step) is int and receipt_step >= 0:
                    prev_ls = entry.get("launchStep") if type(entry.get("launchStep")) is int else -1
                    entry["launchStep"] = max(prev_ls, receipt_step)
                changed = True
            else:
                # 仅在持有唯一 callId 且经追踪位置完整性校验的官方日志落盘非启动直返结论时，走结构化补证核销
                if raw_cid and transcript_path is not None:
                    from hooks.transcript_tail import (  # noqa: PLC0415
                        FALLBACK_TAIL_READ_BYTES as _FB_LD,
                        TAIL_READ_BYTES as _TAIL_LD,
                    )

                    try:
                        _ld_fsize = transcript_path.lstat().st_size
                    except OSError:
                        _ld_fsize = 0
                    _ld_limit = _FB_LD if (_p_off is not None and _ld_fsize > _TAIL_LD) else _TAIL_LD
                    direct_tx = lookup_tool_call_text(
                        transcript_path,
                        raw_cid,
                        max_bytes=_ld_limit,
                        prev_dev=_p_dev,
                        prev_ino=_p_ino,
                        prev_size=_p_size,
                        prev_offset=_p_off,
                    )
                    if direct_tx and not parse_subagent_launch_receipt(direct_tx):
                        entry["_lateDirectText"] = direct_tx
                if "_lateDirectText" not in entry:
                    need_inbox_fallback = True
        elif entry.get("launched") is not True and not entry.get("subagentId"):
            need_inbox_fallback = True

        if need_inbox_fallback:
            # 阶段 1b：缺失 PostToolUse 或空 PostToolUse 延迟补查未命中时，仅在 postStep 缺失或精确等于 launchStep 时凭子代理 inbox 联合验证
            parent_conv_id = str(session.get("conversationId") or "").strip()
            raw_cid_ib = str(entry.get("callId") or "").strip()
            launch_step_ib = entry.get("launchStep") if type(entry.get("launchStep")) is int else None
            task_fp_ib = str(entry.get("taskFp") or "").strip()
            if not (parent_conv_id and raw_cid_ib and launch_step_ib is not None and launch_step_ib >= 0 and task_fp_ib):
                continue
            if "postStep" in entry and entry.get("postStep") is not None:
                ps_raw = entry.get("postStep")
                if type(ps_raw) is not int or ps_raw != launch_step_ib:
                    continue
            claimed_ids_ib = {
                str(v.get("subagentId") or "").strip()
                for ok, v in pbr_map.items()
                if ok != p_key and isinstance(v, dict) and str(v.get("subagentId") or "").strip()
            }
            settled_br = session.get("blindReview")
            if isinstance(settled_br, dict):
                settled_sub = str(settled_br.get("subagentId") or "").strip()
                if settled_sub and str(settled_br.get("callKey") or "") != str(p_key):
                    claimed_ids_ib.add(settled_sub)
            found_sub_ib, receipt_step_ib = lookup_verified_subagent_launch_via_inbox(
                transcript_path,
                parent_conversation_id=parent_conv_id,
                tool_call_id=raw_cid_ib,
                launch_step=launch_step_ib,
                sub_type=sub_type,
                task_fp=task_fp_ib,
                claimed_subagent_ids=claimed_ids_ib,
                prev_dev=_p_dev,
                prev_ino=_p_ino,
                prev_size=_p_size,
                prev_offset=_p_off,
            )
            if not found_sub_ib:
                continue
            entry["launched"] = True
            entry["subagentId"] = found_sub_ib[:128]
            if type(receipt_step_ib) is int and receipt_step_ib >= 0:
                prev_ls_ib = entry.get("launchStep") if type(entry.get("launchStep")) is int else -1
                entry["launchStep"] = max(prev_ls_ib, receipt_step_ib)
            # 仅清理待确认作用域，未经完整 PostToolUse 绝不写入 authorizedDelegationScopes
            pend_scopes_ib = session.get("pendingDelegationScopes")
            if isinstance(pend_scopes_ib, dict):
                pend_scopes_ib.pop(p_key, None)
            changed = True

        late_direct = entry.pop("_lateDirectText", None)
        msgs: list[tuple[int | None, str]] = []
        entry_sub_id = ""
        entry_launch_step = entry.get("launchStep") if type(entry.get("launchStep")) is int else None
        if isinstance(late_direct, str):
            msgs = [(None, late_direct)]
        else:
            if entry.get("launched") is not True:
                continue
            sub_id = str(entry.get("subagentId") or "").strip()
            if not sub_id:
                continue
            entry_sub_id = sub_id
            _st_led = (session.get("dispatchLedger") or {}).get(str(p_key)) or {}
            _st_lp = _st_led.get("lastCheckedPosition") if isinstance(_st_led.get("lastCheckedPosition"), dict) else {}
            _st_dev = _st_lp.get("fileDev") if type(_st_lp.get("fileDev")) is int else None
            _st_ino = _st_lp.get("fileIno") if type(_st_lp.get("fileIno")) is int else None
            _st_size = _st_lp.get("fileSize") if type(_st_lp.get("fileSize")) is int else None
            _st_off = _st_lp.get("offset") if type(_st_lp.get("offset")) is int else None
            msgs = lookup_subagent_messages(
                transcript_path,
                sub_id,
                min_step=entry_launch_step,
                prev_dev=_st_dev,
                prev_ino=_st_ino,
                prev_size=_st_size,
                prev_offset=_st_off,
            )
            if not msgs:
                if transcript_path is not None:
                    from hooks.transcript_tail import (  # noqa: PLC0415
                        FALLBACK_TAIL_READ_BYTES as _FB_S1,
                        TAIL_READ_BYTES as _TAIL_S1,
                        probe_transcript_position as _probe_s1,
                    )

                    try:
                        _s1_fsize = transcript_path.lstat().st_size
                    except OSError:
                        _s1_fsize = 0
                    _s1_limit = _FB_S1 if (_st_off is not None and _s1_fsize > _TAIL_S1) else _TAIL_S1
                    _s1_chk = _probe_s1(
                        transcript_path,
                        prev_dev=_st_dev,
                        prev_ino=_st_ino,
                        prev_size=_st_size,
                        prev_offset=_st_off,
                        max_bytes=_s1_limit,
                    )
                    _s1_reason = str(_s1_chk.get("reason") or "")
                    # 尚无任何回执消息时，仅对明确篡改/非官方名/符号链接/文件替换进入阶段 2/3 告警；
                    # 对官方日志单纯超出尾窗且尚未收到回执的活跃等待项保持继续等待，绝不误踢或覆写既有 blindReview。
                    _s1_hard_tamper = bool(
                        _s1_chk.get("replaced") is True
                        or _s1_reason
                        in (
                            "unofficial_name",
                            "symlink_rejected",
                            "not_regular_file",
                            "transcript_replaced",
                        )
                    )
                    if not _s1_hard_tamper:
                        continue
                else:
                    continue
            scanned_sub_ids.add(sub_id)

        # 阶段 2：解析全部命中回执并执行严格冲突检测（多条矛盾结论一律保持未认证）
        parsed_outcomes: list[tuple[str, str, int, list[str]]] = []
        for _, body in msgs:
            parsed_outcomes.append(
                _extract_subagent_conclusion({"result": body}, error="", host_status="DONE")
            )

        seen_statuses = {st for st, _, _, _ in parsed_outcomes}
        merged_summary: list[str] = []
        max_u_cnt = 0
        for _, _, u_c, u_s in parsed_outcomes:
            if u_c > max_u_cnt:
                max_u_cnt = u_c
            for tok in u_s:
                if tok and tok not in merged_summary:
                    merged_summary.append(tok)

        conflict_detected = len(seen_statuses) > 1
        if conflict_detected:
            rev_status = "needs_human_review"
            rev_conclusion = "inconclusive"
            unresolved_cnt = max(max_u_cnt, 1) if "blocked" in seen_statuses else max_u_cnt
            unresolved_summary = merged_summary[:5]
        elif not seen_statuses:
            rev_status = "needs_human_review"
            rev_conclusion = "inconclusive"
            unresolved_cnt = 0
            unresolved_summary = []
        else:
            only_st = next(iter(seen_statuses))
            if only_st == "passed":
                rev_status, rev_conclusion, unresolved_cnt, unresolved_summary = "passed", "passed", 0, []
            elif only_st == "blocked":
                rev_status, rev_conclusion, unresolved_cnt, unresolved_summary = (
                    "blocked",
                    "blocked",
                    max(max_u_cnt, 1),
                    merged_summary[:5],
                )
            elif only_st == "failed":
                rev_status, rev_conclusion, unresolved_cnt, unresolved_summary = "failed", "failed", 0, []
            else:
                rev_status, rev_conclusion, unresolved_cnt, unresolved_summary = (
                    "needs_human_review",
                    "inconclusive",
                    0,
                    merged_summary[:5],
                )

        # 阶段 3：严格校验计划、修订、目标摘要与工作树基线（含外部暗改与不可读/失根降级）
        start_plan = str(entry.get("planId") or "")
        start_rev = int(entry.get("revision") or 0)
        start_target = str(entry.get("targetDigest") or "")
        start_seq = int(entry.get("seq") or 0)
        start_tree = worktree.compact_snapshot(entry.get("startTree"))
        entry_has_wt = bool(start_tree or has_wt_baseline)

        tree_changed = False
        tree_unverified = False
        if entry_has_wt:
            start_ok = bool(start_tree.get("status") == "ok" and start_tree.get("digest"))
            cur_ok = bool(eff_tree.get("status") == "ok" and eff_tree.get("digest"))
            if not cur_ok and allow_unverified_wait and current_tree is None:
                # 当前钩子未采样新鲜工作树时暂留待 Stop 采样核验，绝不跳过工作树检查提前认证
                continue
            if not start_ok or not cur_ok:
                tree_unverified = True
            else:
                scope_diff = bool(
                    start_tree.get("scopeId")
                    and eff_tree.get("scopeId")
                    and start_tree.get("scopeId") != eff_tree.get("scopeId")
                )
                if scope_diff or start_tree.get("digest") != eff_tree.get("digest"):
                    tree_changed = True
        elif isinstance(current_tree, dict) and current_tree.get("status") in (
            "unreadable",
            "truncated",
            "unstable",
        ):
            tree_unverified = True

        plan_changed = (not start_plan) or (start_plan != cur_plan)
        rev_changed = start_rev != cur_rev
        target_changed = bool(start_target and cur_target and start_target != cur_target)
        is_stale_origin = plan_changed or rev_changed or target_changed or tree_changed

        # 在接受 blindReview PASS 之前，先按启动 lastCheckedPosition 核验 transcript 是否被替换/缩小或存在未覆盖缺口
        tx_untrusted_reason = ""
        tx_replaced_now = False
        if transcript_path is not None:
            from hooks.transcript_tail import probe_transcript_position  # noqa: PLC0415

            _prev_led = (session.get("dispatchLedger") or {}).get(str(p_key)) or {}
            _prev_lp = _prev_led.get("lastCheckedPosition") if isinstance(_prev_led.get("lastCheckedPosition"), dict) else {}
            _lp_dev = _prev_lp.get("fileDev") if type(_prev_lp.get("fileDev")) is int else None
            _lp_ino = _prev_lp.get("fileIno") if type(_prev_lp.get("fileIno")) is int else None
            _lp_size = _prev_lp.get("fileSize") if type(_prev_lp.get("fileSize")) is int else None
            _lp_off = _prev_lp.get("offset") if type(_prev_lp.get("offset")) is int else None
            # 阶段 3 授信新 PASS 严守 256KiB 主窗位置核验，确保未覆盖前序字节（如 followup_m 296KiB 缺口）一律拒收
            _tx_chk = probe_transcript_position(
                transcript_path,
                prev_dev=_lp_dev,
                prev_ino=_lp_ino,
                prev_size=_lp_size,
                prev_offset=_lp_off,
            )
            _tx_chk_reason = str(_tx_chk.get("reason") or "")
            if _tx_chk.get("replaced") is True:
                tx_replaced_now = True
                tx_untrusted_reason = "transcript_replaced"
            elif _tx_chk.get("gap") is True:
                tx_untrusted_reason = _tx_chk_reason or "transcript_window_gap"
            elif _tx_chk_reason in (
                "missing_path",
                "unofficial_name",
                "symlink_rejected",
                "not_regular_file",
                "missing_file",
                "io_error",
                "transcript_replaced",
                "transcript_window_gap",
            ):
                tx_untrusted_reason = _tx_chk_reason

        prev_review = verification.compact_blind_review(session.get("blindReview"))
        prev_is_cur = bool(
            prev_review
            and prev_review.get("planId") == cur_plan
            and prev_review.get("revision") == cur_rev
            and prev_review.get("status") not in ("stale", "")
        )
        prev_seq = int(prev_review.get("seq") or 0) if prev_review else 0
        out_of_order_older = bool(prev_is_cur and (is_stale_origin or (prev_seq > start_seq)))

        keep_pending_untrusted = bool(
            tx_untrusted_reason and (rev_status == "passed" or not seen_statuses)
        )
        if not keep_pending_untrusted:
            pbr_map.pop(p_key, None)
            pend_scopes_done = session.get("pendingDelegationScopes")
            if isinstance(pend_scopes_done, dict):
                pend_scopes_done.pop(p_key, None)
            changed = True
        elif tx_untrusted_reason:
            # 不可信日志下保留待核销盲审与待确认作用域，同时绝不覆盖既有启动锚点
            changed = True
        if out_of_order_older:
            if tx_untrusted_reason:
                _upsert_dispatch_ledger(
                    session,
                    str(p_key),
                    active=keep_pending_untrusted,
                    receipt_state="unknown",
                    reason=tx_untrusted_reason,
                    transcript_path=None,
                    preserve_existing_pos=True,
                )
            continue

        if is_stale_origin:
            final_status = "stale"
            final_conclusion = rev_conclusion
            final_reason = (
                "plan_changed"
                if plan_changed
                else ("worktree_changed" if tree_changed else "revision_or_target_changed")
            )
        elif conflict_detected:
            final_status = "needs_human_review"
            final_conclusion = "inconclusive"
            final_reason = "conflicting_review_conclusions"
        elif tx_untrusted_reason and (rev_status == "passed" or not seen_statuses):
            final_status = "needs_human_review"
            final_conclusion = "inconclusive"
            final_reason = tx_untrusted_reason
        elif tree_unverified and rev_status == "passed":
            final_status = "needs_human_review"
            final_conclusion = "inconclusive"
            final_reason = "unverified_worktree"
        else:
            final_status = rev_status
            final_conclusion = rev_conclusion
            final_reason = (
                "unresolved_issues"
                if rev_status == "blocked"
                else (
                    "missing_structured_conclusion"
                    if rev_status == "needs_human_review"
                    else ("subagent_failed" if rev_status == "failed" else "")
                )
            )

        review_entry = verification.compact_blind_review(
            {
                "planId": start_plan,
                "revision": start_rev,
                "targetDigest": start_target,
                "purpose": "blind_review",
                "agentType": sub_type,
                "status": final_status,
                "conclusion": final_conclusion,
                "unresolvedCount": unresolved_cnt,
                "unresolvedSummary": unresolved_summary,
                "checkedAt": int(time.time()),
                "seq": start_seq,
                "callKey": str(p_key)[:64],
                "taskFp": str(entry.get("taskFp") or "")[:32],
                "reason": final_reason,
                **({"subagentId": entry_sub_id} if entry_sub_id else {}),
                **({"launchStep": entry_launch_step} if type(entry_launch_step) is int and entry_launch_step >= 0 else {}),
            }
        )
        session["blindReview"] = review_entry
        passed_now = bool(
            not is_stale_origin
            and not conflict_detected
            and not tree_unverified
            and not tx_untrusted_reason
            and final_status == "passed"
            and unresolved_cnt == 0
            and bool(start_plan)
            and bool(start_target)
        )
        session["postPlanReviewDone"] = passed_now
        _upsert_dispatch_ledger(
            session,
            str(p_key),
            seq=start_seq,
            revision=start_rev,
            plan_id=start_plan,
            target_digest=start_target,
            subagent_id=entry_sub_id,
            step=entry_launch_step,
            conflict=conflict_detected,
            active=keep_pending_untrusted,
            receipt_state=(
                "certified"
                if passed_now
                else (
                    "unknown"
                    if tx_untrusted_reason and (rev_status == "passed" or not seen_statuses)
                    else "reconciled_with_issue"
                )
            ),
            reason=final_reason,
            transcript_path=None if tx_untrusted_reason else transcript_path,
            preserve_existing_pos=bool(tx_untrusted_reason),
        )
        if not passed_now and not plan_changed and not rev_changed:
            reconciled_unverified = True
        else:
            if passed_now:
                session["postPlanReviewPrompted"] = False

    # 阶段 4：已结算的当前修订异步盲审分批复查（同子代理后续追加矛盾结论必须撤销旧认证并保留未决；重复同结论幂等；旧修订绝不污染新修订）
    if _has_reconcilable_settled_blind_review(session):
        cur_review = verification.compact_blind_review(session.get("blindReview"))
        cur_sub_id = str(cur_review.get("subagentId") or "").strip()
        if cur_sub_id and cur_sub_id not in scanned_sub_ids and transcript_path is not None:
            from hooks.transcript_tail import (  # noqa: PLC0415
                FALLBACK_TAIL_READ_BYTES as _FB_BYTES,
                TAIL_READ_BYTES as _TAIL_BYTES,
                probe_transcript_position as _probe_s4,
            )

            _s4_led = (session.get("dispatchLedger") or {}).get(str(cur_review.get("callKey") or cur_sub_id)) or {}
            _s4_lp = _s4_led.get("lastCheckedPosition") if isinstance(_s4_led.get("lastCheckedPosition"), dict) else {}
            _s4_dev = _s4_lp.get("fileDev") if type(_s4_lp.get("fileDev")) is int else None
            _s4_ino = _s4_lp.get("fileIno") if type(_s4_lp.get("fileIno")) is int else None
            _s4_size = _s4_lp.get("fileSize") if type(_s4_lp.get("fileSize")) is int else None
            _s4_off = _s4_lp.get("offset") if type(_s4_lp.get("offset")) is int else None
            try:
                _s4_fsize = transcript_path.lstat().st_size
            except OSError:
                _s4_fsize = 0
            # 阶段 4 复查已结算盲审时与 lookup_subagent_messages 实际 1MiB 读窗一致：<=1MiB 官方全文已完整覆盖可检出矛盾 BLOCKED，>1MiB 缺失/未覆盖 offset 仍严格拦截
            _s4_limit = _FB_BYTES if _s4_fsize > _TAIL_BYTES else _TAIL_BYTES
            _s4_chk = _probe_s4(
                transcript_path,
                prev_dev=_s4_dev,
                prev_ino=_s4_ino,
                prev_size=_s4_size,
                prev_offset=_s4_off,
                max_bytes=_s4_limit,
            )
            _s4_untrusted = bool(
                _s4_chk.get("replaced") is True
                or _s4_chk.get("gap") is True
                or str(_s4_chk.get("reason") or "")
                in (
                    "missing_path",
                    "unofficial_name",
                    "symlink_rejected",
                    "not_regular_file",
                    "missing_file",
                    "io_error",
                    "transcript_replaced",
                    "transcript_window_gap",
                )
            )
            cur_launch_step = cur_review.get("launchStep") if type(cur_review.get("launchStep")) is int else None
            if _s4_untrusted:
                _s4_reason = str(_s4_chk.get("reason") or "")
                _s4_call_key = str(cur_review.get("callKey") or cur_sub_id)
                _s4_same_scope = bool(
                    isinstance(_s4_led, dict)
                    and _s4_led
                    and int(_s4_led.get("revision") or 0) == int(session.get("revision") or 0)
                    and (
                        not str(_s4_led.get("planId") or "")
                        or str(_s4_led.get("planId") or "") == str(session.get("planId") or "")
                    )
                )
                # 保留 followup_r 2B 历史契约（绝不改写 blindReview / postPlanReviewDone，也不采信伪造消息）；
                # 仅当当前官方日志确有替换 inode（基于已追踪基线）或真实 >1MiB 窗口缺口时，将当前台账降级为 unknown 以阻断当前交付认证。
                _s4_real_gap = bool(
                    (_s4_reason == "transcript_replaced" and _s4_off is not None)
                    or (_s4_reason == "transcript_window_gap" and (_s4_off is not None or _s4_fsize > _FB_BYTES))
                )
                if (
                    _s4_same_scope
                    and _s4_real_gap
                    and _s4_led.get("active") is not True
                    and not _s4_led.get("conflict")
                    and not _s4_led.get("cancelled")
                    and str(_s4_led.get("receiptState") or "") == "certified"
                ):
                    _upsert_dispatch_ledger(
                        session,
                        _s4_call_key,
                        active=False,
                        receipt_state="unknown",
                        reason=_s4_reason,
                        transcript_path=None,
                        preserve_existing_pos=True,
                    )
                    changed = True
                    reconciled_unverified = True
                recheck_msgs = []
            else:
                recheck_msgs = lookup_subagent_messages(
                    transcript_path,
                    cur_sub_id,
                    min_step=cur_launch_step,
                    prev_dev=_s4_dev,
                    prev_ino=_s4_ino,
                    prev_size=_s4_size,
                    prev_offset=_s4_off,
                )
            if recheck_msgs:
                re_outcomes = [
                    _extract_subagent_conclusion({"result": body}, error="", host_status="DONE")
                    for _, body in recheck_msgs
                ]
                re_statuses = {st for st, _, _, _ in re_outcomes}
                re_summary: list[str] = list(cur_review.get("unresolvedSummary") or [])
                re_max_u = int(cur_review.get("unresolvedCount") or 0)
                for _, _, u_c, u_s in re_outcomes:
                    if u_c > re_max_u:
                        re_max_u = u_c
                    for tok in u_s:
                        if tok and tok not in re_summary:
                            re_summary.append(tok)
                re_summary = re_summary[:5]

                prev_st = str(cur_review.get("status") or "")
                prev_reason = str(cur_review.get("reason") or "")
                prev_unverified_wt = (
                    prev_st == "needs_human_review" and prev_reason == "unverified_worktree"
                )
                re_conflict = (
                    len(re_statuses) > 1
                    or (prev_st == "passed" and re_statuses != {"passed"})
                    or (prev_st == "needs_human_review" and prev_reason == "conflicting_review_conclusions")
                    or (
                        prev_st in ("blocked", "failed", "needs_human_review")
                        and not prev_unverified_wt
                        and "passed" in re_statuses
                    )
                )
                if re_conflict:
                    new_st = "needs_human_review"
                    new_concl = "inconclusive"
                    new_reason = "conflicting_review_conclusions"
                    new_u_cnt = max(re_max_u, 1) if ("blocked" in re_statuses or prev_st == "blocked") else re_max_u
                    new_u_sum = re_summary
                else:
                    only_re_st = next(iter(re_statuses))
                    if only_re_st == "passed":
                        if prev_unverified_wt:
                            # 原结论本为工作树不可核验降级的 PASS：无新消息/重复 PASS 时保持原状，绝不误判冲突或重置提示标志
                            new_st, new_concl, new_reason, new_u_cnt, new_u_sum = (
                                prev_st,
                                str(cur_review.get("conclusion") or "inconclusive"),
                                prev_reason,
                                int(cur_review.get("unresolvedCount") or 0),
                                list(cur_review.get("unresolvedSummary") or []),
                            )
                        else:
                            new_st, new_concl, new_reason, new_u_cnt, new_u_sum = "passed", "passed", "", 0, []
                    elif only_re_st == "blocked":
                        new_st, new_concl, new_reason, new_u_cnt, new_u_sum = (
                            "blocked",
                            "blocked",
                            "unresolved_issues",
                            max(re_max_u, 1),
                            re_summary,
                        )
                    elif only_re_st == "failed":
                        new_st, new_concl, new_reason, new_u_cnt, new_u_sum = (
                            "failed",
                            "failed",
                            "subagent_failed",
                            re_max_u,
                            re_summary,
                        )
                    else:
                        new_st, new_concl, new_reason, new_u_cnt, new_u_sum = (
                            "needs_human_review",
                            "inconclusive",
                            "missing_structured_conclusion",
                            re_max_u,
                            re_summary,
                        )

                state_changed = (
                    new_st != prev_st
                    or new_reason != prev_reason
                    or new_u_cnt != int(cur_review.get("unresolvedCount") or 0)
                    or new_u_sum != list(cur_review.get("unresolvedSummary") or [])
                )
                if state_changed:
                    updated_review = verification.compact_blind_review(
                        {
                            **cur_review,
                            "status": new_st,
                            "conclusion": new_concl,
                            "unresolvedCount": new_u_cnt,
                            "unresolvedSummary": new_u_sum,
                            "checkedAt": int(time.time()),
                            "reason": new_reason,
                        }
                    )
                    session["blindReview"] = updated_review
                    if new_st != "passed":
                        session["postPlanReviewDone"] = False
                        session["postPlanReviewPrompted"] = False
                        reconciled_unverified = True
                    _upsert_dispatch_ledger(
                        session,
                        str(cur_review.get("callKey") or cur_sub_id),
                        seq=int(cur_review.get("seq") or 0),
                        revision=int(cur_review.get("revision") or 0),
                        plan_id=str(cur_review.get("planId") or ""),
                        target_digest=str(cur_review.get("targetDigest") or ""),
                        subagent_id=cur_sub_id,
                        step=cur_launch_step,
                        conflict=re_conflict,
                        active=False,
                        receipt_state="certified" if new_st == "passed" else "reconciled_with_issue",
                        reason=new_reason,
                        transcript_path=transcript_path,
                    )
                    changed = True

    return changed, reconciled_unverified


def _breaker_mode(config: dict[str, Any]) -> str:
    """获取当前生效的熔断保护方式（force_ask 弹窗确认 / deny 硬锁写 / off 关闭）。"""
    return results.breaker_mode(config)


def _workspace_dir_from_payload(payload: dict[str, Any]) -> str:
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if isinstance(item, str) and item.strip():
                return item.strip()
    cwd = payload.get("cwd")
    return cwd.strip() if isinstance(cwd, str) and cwd.strip() else ""


def _declared_files_from_session(session: dict[str, Any]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for field in ("editedSourceFiles", "sessionEditedFiles"):
        for item in session.get(field) or ():
            if isinstance(item, str) and item.strip() and item not in seen:
                seen.add(item)
                out.append(item)
    return out


_EXEC_DIR_ARG_KEYS: tuple[str, ...] = ("Cwd", "cwd", "WorkingDirectory", "workingDirectory")


def _resolve_worktree_exec_dir(
    payload: dict[str, Any], args: dict[str, Any] | None
) -> tuple[str, str]:
    """严格解析工作树采样用命令执行目录，返回 (规范目录, 无效原因码)。

    若 args 显式携带目录键（即使为空串、空白、None 或非字符串），绝不静默回退到 payload.cwd 或工作区根目录。
    """
    if isinstance(args, dict):
        for key in _EXEC_DIR_ARG_KEYS:
            if key not in args:
                continue
            raw = args.get(key)
            if raw is None:
                return "", "empty_exec_dir"
            if not isinstance(raw, str) or "\x00" in raw:
                return "", "invalid_exec_dir"
            val = raw.strip()
            if not val:
                return "", "empty_exec_dir"
            if results._is_abs_path(val) or val.startswith("~"):
                try:
                    norm = results._norm_abs_dir(val)
                except (OSError, RuntimeError, ValueError):
                    return "", "invalid_exec_dir"
                return (norm, "") if norm else ("", "invalid_exec_dir")
            try:
                base_dir = results.resolve_exec_dir(payload, None)
            except (OSError, RuntimeError, ValueError):
                return "", "invalid_exec_dir"
            if not base_dir:
                return "", "no_root"
            try:
                norm = results._norm_abs_dir(posixpath.join(base_dir, val.replace("\\", "/")))
            except (OSError, RuntimeError, ValueError):
                return "", "invalid_exec_dir"
            return (norm, "") if norm else ("", "invalid_exec_dir")
    if "cwd" in payload and payload.get("cwd") is not None:
        cwd_raw = payload.get("cwd")
        if not isinstance(cwd_raw, str) or "\x00" in cwd_raw:
            return "", "invalid_exec_dir"
        if cwd_raw.strip():
            try:
                norm = results._norm_abs_dir(cwd_raw)
            except (OSError, RuntimeError, ValueError):
                return "", "invalid_exec_dir"
            return (norm, "") if norm else ("", "invalid_exec_dir")
    return _workspace_dir_from_payload(payload), ""


def _invalid_exec_dir_snapshot(
    payload: dict[str, Any],
    session_hint: dict[str, Any],
    data_dir: Path,
    reason: str,
) -> dict[str, Any]:
    """显式命令目录为空或非法时返回脱敏未核实结果，绝不回退或借用其他目录。"""
    ws_dir = _workspace_dir_from_payload(payload)
    prev_wt = session_hint.get("worktree") or {}
    verifiable = worktree.has_verifiable_workspace(
        ws_dir,
        declared_files=_declared_files_from_session(session_hint),
        exclude_dirs=[data_dir],
        require_files=(isinstance(prev_wt, dict) and prev_wt.get("kind") == "files"),
    )
    if verifiable or verification.has_worktree_baseline(session_hint):
        return {"status": "unreadable", "kind": "none", "reason": reason}
    return {"status": "none", "kind": "none", "reason": reason}


def _sample_worktree_unlocked(
    payload: dict[str, Any],
    session_hint: dict[str, Any],
    data_dir: Path,
    *,
    exec_dir: str = "",
    skip_transcript_verify: bool = False,
) -> dict[str, Any]:
    """在会话写锁外采集脱敏工作树摘要，排除插件自身 data_dir 及经严格核验的当前主会话未跟踪 transcript.jsonl。"""
    ws_dir = _workspace_dir_from_payload(payload)
    if not ws_dir and not exec_dir:
        return {"status": "none", "kind": "none", "reason": "no_root"}
    prev_wt = session_hint.get("worktree") or {}
    verified_tp = (
        None
        if skip_transcript_verify
        else is_verified_main_session_transcript_file(
            resolve_transcript_path(payload),
            payload=payload,
            tx_anchors=_session_active_tx_anchors(session_hint),
        )
    )
    return worktree.snapshot_worktree(
        ws_dir,
        exec_dir=exec_dir,
        declared_files=_declared_files_from_session(session_hint),
        exclude_dirs=[data_dir],
        exclude_untracked_files=[verified_tp] if verified_tp is not None else (),
        require_files=(isinstance(prev_wt, dict) and prev_wt.get("kind") == "files"),
    )


def _has_current_passed_check(session: dict[str, Any]) -> bool:
    rev = int(session.get("revision") or 0)
    return any(
        isinstance(entry, dict) and entry.get("status") == "passed" and entry.get("revision") == rev
        for entry in (session.get("checks") or {}).values()
    )


def _worktree_guard_state(session: dict[str, Any]) -> tuple[Any, ...]:
    """提取锁外工作树采样的乐观并发守卫键（覆盖 revision、checkSeq、worktree、当前 passed 快照及本轮写操作标志）。"""
    rev = int(session.get("revision") or 0)
    seq = int(session.get("checkSeq") or 0)
    wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
    wt_sig = (
        str(wt.get("status") or ""),
        str(wt.get("kind") or ""),
        str(wt.get("scopeId") or ""),
        str(wt.get("digest") or ""),
    )
    passed_sig = tuple(
        sorted(
            (
                str(k),
                int(e.get("revision") or 0),
                int(e.get("seq") or 0),
                int(e.get("sub") or 0),
                str(e.get("treeStatus") or ""),
                str(e.get("treeScope") or ""),
                str(e.get("treeDigest") or ""),
            )
            for k, e in (session.get("checks") or {}).items()
            if isinstance(e, dict) and e.get("status") == "passed" and e.get("revision") == rev
        )
    )
    return (rev, seq, wt_sig, passed_sig, bool(session.get("turnMutatingAction")))


def _effective_start_tree(
    open_start_tree: dict[str, Any] | None,
    post_tree_raw: dict[str, Any],
    session: dict[str, Any],
    post_is_check: bool,
) -> dict[str, Any] | None:
    """为待对账检查生成起点工作树摘要；Git/真实声明文件或已有基线缺失起点时填入不可核实占位。"""
    if open_start_tree:
        return open_start_tree
    if not post_is_check:
        return None
    pt_kind = str(post_tree_raw.get("kind") or "")
    if pt_kind in ("git", "files"):
        return {"status": "unreadable", "kind": pt_kind, "reason": "no_start_snapshot"}
    if str(post_tree_raw.get("status") or "") == "none" and verification.has_worktree_baseline(session):
        prev_wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
        out: dict[str, Any] = {"status": "unreadable", "reason": "no_start_snapshot"}
        if prev_wt.get("kind") in ("git", "files"):
            out["kind"] = prev_wt["kind"]
        return out
    return None


def _reconcile_and_trip(
    session: dict[str, Any],
    config: dict[str, Any],
    transcript_path: Any,
    *,
    workspace_dir: str | Path | None = None,
) -> tuple[bool, bool]:
    """逐条结算待对账调用并判定熔断，返回 (是否变更, 是否新触发熔断)。"""
    was_tripped = bool(session.get("circuitBreakerTripped"))
    pending_before = len(session.get("pendingReconciles") or []) if transcript_path else 0
    changed = results.reconcile_pending(
        session,
        config,
        transcript_path,
        workspace_dir=workspace_dir,
        plugin_root=_PLUGIN_ROOT,
    )
    untrusted_diag_changed = results.record_untrusted_pending_check_diagnostics(
        session,
        config,
        transcript_path,
        workspace_dir=workspace_dir,
        plugin_root=_PLUGIN_ROOT,
    )
    changed = changed or untrusted_diag_changed
    if pending_before > 0:
        pending_after = len(session.get("pendingReconciles") or [])
        resolved = max(0, pending_before - pending_after)
        _bump_runtime_metric(session, config, "reconcileAttempts", pending_before)
        if resolved > 0:
            _bump_runtime_metric(session, config, "reconcileSuccesses", resolved)
            session["consecutiveNoopRuns"] = 0
            session["lastStopEvidenceSig"] = ""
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


_SESSION_INTENT_PATTERNS = (
    ("new", re.compile(
        r"(?:新任务(?:$|[：:\s])|(?:开始|开启|换|切换到)(?:一个|个)?新任务|换个话题"
        r"|(?:另一个|下一个|切换到另一个)(?:独立)?(?:需求|功能|模块|项目)(?:$|[，。:：\s])"
        r"|(?:接下来|下一步|现在)(?:开始)?(?:开发|实现|做)(?:另一个|新的|独立的)(?:功能|模块|需求)"
        r"|(?:start|begin|switch to)\s+(?:a\s+)?(?:new|different)\s+task\b"
        r"|new task(?:$|\s*[:：]))", re.IGNORECASE,
    )),
    ("stage", re.compile(
        r"(?:(?:开始|进入|推进到|切换到|转到|转入)(?:下(?:一)?(?:个)?阶段|第[一二三四五六七八九十\d]+阶段)"
        r"|(?:下(?:一)?(?:个)?阶段|第[一二三四五六七八九十\d]+阶段)(?:$|[：:\s])"
        r"|(?:方案|设计|需求分析|调研)(?:已|已经)?(?:确认|完成|定稿)[，,。\s]+(?:现在|接下来|下一步)?(?:开始|进入)(?:开发|实现|编码)"
        r"|(?:start|begin|move (?:on )?to|switch to|proceed to)\s+(?:the\s+)?next\s+(?:phase|stage)\b"
        r"|next\s+(?:phase|stage)(?:$|\s*[:：]))", re.IGNORECASE,
    )),
    ("continue", re.compile(
        r"(?:继续(?:$|[，。！!\s]|验证|测试|检查|排查|核验|复验|跑|处理|修复|完成|执行|推进|跟进|当前|这一)"
        r"|接着(?:做|跑|查|验证|测试|复验|修复|处理)"
        r"|(?:continue|carry on|keep (?:going|checking|testing|verifying)|resume)\b"
        r"|(?:re[ -]?run|repeat)\s+(?:the\s+)?(?:checks|tests|verification)\b)", re.IGNORECASE,
    )),
)
_COMPACT_COMMAND_RE = re.compile(r"^/compact(?:\s|$)", re.IGNORECASE)
_COMPACT_EVENT_RE = re.compile(
    r"^\s*(?:conversation\s+compacted\b|compacted\s+summary\b|<compacted_conversation>)",
    re.IGNORECASE,
)
_SESSION_ADVICE_GUIDANCE = {
    "compact": "若下一步是独立需求，可改用新会话。",
    "handoff": "可先核对本地交接卡，再在面板为下一阶段发起新会话。",
    "new": "面板新会话建议仅用于下一次启动。已经发送的内容不会重复派发。",
}


def session_intent(text: str) -> str:
    """只识别用户消息开头的明确任务转换或继续指令。"""
    start = re.sub(r"^(?:<USER_REQUEST>\s*|请\s*|please\s+)+", "", text[:256].lstrip(), flags=re.IGNORECASE)
    return next((intent for intent, pattern in _SESSION_INTENT_PATTERNS if pattern.match(start)), "general")


def _compact_advice_step(transcript_path: Path | None, session: dict[str, Any]) -> int:
    if not transcript_path or not is_trusted_transcript_against_anchors(
        transcript_path, _session_active_tx_anchors(session), require_window_coverage=False
    ):
        return -1
    latest = -1
    for row in read_transcript_tail(transcript_path, max_records=40):
        step = row.get("step_index")
        if type(step) is not int or step < 0 or step > 2**31 - 1:
            continue
        kind = str(row.get("type") or "").upper()
        content = str(row.get("content") or "")
        if (
            kind == "USER_INPUT"
            and str(row.get("source") or "").upper() in ("", "USER_EXPLICIT")
            and _COMPACT_COMMAND_RE.match(content.strip())
        ) or (kind in ("SYSTEM_MESSAGE", "GENERIC") and _COMPACT_EVENT_RE.match(content)):
            latest = max(latest, step)
    return latest


def _set_session_advice_phase(session: dict[str, Any], phase: str) -> bool:
    if not session.get("lastTurnInputHash"):
        return False
    advice = session["sessionAdvice"]
    if advice["phase"] == phase:
        return False
    advice["phase"] = phase
    return True


def _session_advice_turn(
    session: dict[str, Any], user_input: str, user_steps: list[int | None], compact_step: int,
    config: dict[str, Any],
) -> str:
    advice = session["sessionAdvice"]
    is_command = bool(_COMPACT_COMMAND_RE.match(user_input.strip()))
    new_marker = compact_step > advice["compactStep"]
    if is_command or new_marker:
        advice.update(turns=0, lastLongNoticeTurn=0)
    if new_marker:
        advice["compactStep"] = compact_step
    if not is_command:
        turn_count = sum(step is None or step > advice["compactStep"] for step in user_steps)
        advice["turns"] = min(SESSION_ADVICE_TURN_LIMIT, advice["turns"] + turn_count)
    advice["intent"] = session_intent(user_input)
    suggestion = handoff.session_advice(session) if (
        not is_command
        and config.get("hookNoticeMode", "all") != "off"
        and config.get("routingMode") != "guard_only"
    ) else {"action": "stay"}
    advice["phase"] = "running"
    action = suggestion["action"]
    if action == "compact" or (action == "handoff" and advice["intent"] != "stage"):
        if advice["turns"] - advice["lastLongNoticeTurn"] < handoff.LONG_SESSION_TURNS:
            return ""
        advice["lastLongNoticeTurn"] = advice["turns"]
    guidance = _SESSION_ADVICE_GUIDANCE.get(action)
    return f"> 🛡️ **AGY Pilot · 会话建议** · {suggestion['reason']} {guidance}" if guidance else ""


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


def _nested_conversation(payload: dict[str, Any]) -> bool:
    root = payload.get("rootConversationId")
    return bool(root and root != payload.get("conversationId"))


def _auto_main_only(config: dict[str, Any], session: dict[str, Any], *, text_only: bool = False) -> bool:
    """Do not initiate a model handoff that would need an exception or confirmation."""
    overrides = session.get("turnOverrides") or {}
    limit = int(config.get("maxSubagentsPerTurn") or 0)
    return bool(
        config.get("routingMode") == "guard_only"
        or (config.get("autoModelRouting") and config.get("desktopMainRouting"))
        or not session.get("lastTurnInputHash")
        or any(overrides.get(key) for key in (
            "noAgents", "keepModel", "readOnlyOnly", "planRequested",
        ))
        or (not text_only and overrides.get("isReadOnlyPrompt"))
        or _plan_locked(session, config)
        or (session.get("circuitBreakerTripped") and _breaker_mode(config) != "off")
        or (text_only and str(session.get("lastModelName") or "").lower().endswith("xhigh"))
        or (session.get("sessionQuotaSaverOverride") is True if text_only else _effective_quota_saver(config, session))
        or (limit > 0 and int(session.get("turnSubagentCount") or 0) >= limit)
    )


def _claim_task_model(
    config: dict[str, Any], conv_id: str, args: dict[str, Any], data_dir: Path,
) -> bool:
    """Reserve one text-only executor atomically, including concurrent PreToolUse calls."""
    from hooks.routing import effective_account_tier, task_dispatch_matches

    tier = effective_account_tier(config)
    claimed = False

    def reserve(current: dict[str, Any]) -> bool:
        nonlocal claimed
        overrides = current.get("turnOverrides") or {}
        if (
            not config.get("autoModelRouting")
            or current["sessionAdvice"]["phase"] != "running"
            or current.get("turnSubagentCount")
            or _auto_main_only(config, current, text_only=True)
            or not task_dispatch_matches(
                args, overrides.get("taskModelTurn"), current.get("lastModelName", ""), account_tier=tier
            )
        ):
            return False
        del overrides["taskModelTurn"]
        claimed = True
        return True

    update_session(conv_id, reserve, data_dir=data_dir)
    return claimed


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
    auto_model = config.get("autoModelRouting") and routing_mode != "guard_only"
    child_only = config.get("subagentModelRouting") and not auto_model and routing_mode != "guard_only"
    prefer_builtin = bool(config.get("preferBuiltinSubagents", True))
    pre_plan_rev = bool(config.get("prePlanReview", False))
    post_plan_rev = bool(config.get("postPlanBlindReview", False))
    learn_suggested = bool((session or {}).get("learnSuggested"))
    gate_req_cmds = verification.required_commands(config) if config.get("deliveryTestGate") else []
    policy_key = (
        f"{routing_mode}|{badge_mode}|{account_tier}|quiet={int(config.get('hookNoticeMode') == 'off')}|pred={int(pred_on)}|quota={int(quota_on)}"
        f"|builtin={int(prefer_builtin)}|preplan={int(pre_plan_rev)}|postrev={int(post_plan_rev)}|learn={int(learn_suggested)}"
    )
    policy_key += f"|solo={int(bool((session or {}).get('turnOverrides', {}).get('noAgents')))}"
    if auto_model:
        policy_key += "|autoModel=desktop-main" if config.get("desktopMainRouting") else "|autoModel=effort4-compact"
    elif child_only:
        policy_key += "|autoModel=child-only"
    if gate_req_cmds:
        # 仅将必需检查列表的 8 位哈希编入策略指纹，绝不落盘原始命令文本
        policy_key += f"|gate={fingerprint(chr(10).join(gate_req_cmds))[:8]}"
    last_tokens = set(str((session or {}).get("lastInjectedPolicyKey") or "").split("|"))

    msgs: list[str] = []
    if child_only:
        msgs.append("[AGY Pilot 子 Agent] 保持主模型，不为选档派发任务。确需新建子 Agent 时，除非用户指定模型，否则省略 Model，由插件按子任务选档。")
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
            "[AGY Pilot 配额档位] 当前账号为 Pro/Ultra 档位：常规任务直接推进；仅遇死锁、竞态、复杂并发或连续排查受阻时，主动建议用户使用 /boost 深度攻坚。"
        )
    if pred_on and learn_suggested:
        msgs.append(
            "[AGY Pilot 经验沉淀提醒] 上轮经历了排坑/熔断恢复并已验绿：请在末尾下一条预测中优先包含一条 `/learn` 建议，方便用户沉淀排坑规则或 Skill。"
        )

    no_agents = (session or {}).get("turnOverrides", {}).get("noAgents", False)
    # (当前是否开启, 上次注入时开启状态的指纹, 开启文案, 关闭文案)：仅在开启或刚从开启翻转为关闭时注入
    toggles = (
        (pred_on, "pred=1",
         "[AGY Pilot 下一条消息预测] 已开启：请在每次正式回复正文末尾，结合当前线程上下文附带 2–3 条具体可执行的下一条消息建议（编号 1/2/3，用户可直接回复数字执行）；同一用户回合内若因 Stop Hook 拉回仅作补充执行或简要说明，且前一条回复已给出有效建议、无需更新时，请勿重复附带。",
         "[AGY Pilot 下一条消息预测] 已关闭：请停止在回复末尾附加下一条消息建议。"),
        (quota_on, "quota=1",
         "[AGY Pilot 省额保缓存] 优先最低足够档。本轮选型允许时可直接升到所需档一次，不逐级试跑。其他委派仍受限。"
         if auto_model and not config.get("desktopMainRouting") and (session or {}).get("sessionQuotaSaverOverride") is not True else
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
    user_input: str = "",
) -> tuple[str, bool]:
    """构建 PreInvocation 零 Token 实时提示文案，返回 (markdown, has_special_event)。"""
    on_off = {True: "开启", False: "关闭"}
    pred, quota = directives.get("nextPromptPredictions"), directives.get("quotaSaverMode")
    breaker_mode = _breaker_mode(config)
    breaker_on = bool(session.get("circuitBreakerTripped") and breaker_mode != "off")
    plan_on = _plan_locked(session, config)
    can_prompt = breaker_mode == "force_ask" and not plan_on and not directives.get("readOnlyOnly")
    approved_opt = directives.get("approvedByOptionNum")
    approval_tag = (
        f"✅ 已按选项 {approved_opt} 批准执行"
        if isinstance(approved_opt, int) and approved_opt >= 1
        else "✅ 已批准执行"
    )
    candidates = (
        (directives.get("skipTests"), "⏭️ 本轮跳过测试门禁"),
        ("maxRetries" in directives, f"🔁 重试上限={directives.get('maxRetries')}"),
        (directives.get("readOnlyOnly"), "🔒 只读锁定"),
        (directives.get("skipApproval"), "⚡ 跳过审批"),
        (directives.get("isApproval"), approval_tag),
        (isinstance(pred, bool), f"💡 已{on_off.get(pred)}下一条预测"),
        (isinstance(quota, bool), f"💰 已{on_off.get(quota)}省额保缓存"),
        (directives.get("breakerUnlocked"), "🔓 已解除熔断锁"),
        (breaker_on and can_prompt, "🛡️ 熔断待确认（下次写操作将弹窗确认解锁，也可回复「解除熔断」）"),
        (breaker_on and not can_prompt, "🛡️ 熔断锁激活（回复「解除熔断」或在面板解锁）"),
        (plan_on, "🗺️ Plan 锁等待批准"),
        (directives.get("noAgents"), "仅主会话"),
        # 只提示实际观测到的切换，不因当前档位要求用户手调。
        (prev_model_name and model_name and model_name != prev_model_name,
         f"⚠️ 中途切模型 `{prev_model_name}` → `{model_name}`（可能重置缓存）"),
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

    from core.intent_router import pre_invocation_command_hint  # noqa: PLC0415
    from hooks.routing import MODE_BADGES, effective_account_tier  # noqa: PLC0415

    badge = MODE_BADGES.get(mode_key, MODE_BADGES["L0"])["badge"]
    cmd_hint = pre_invocation_command_hint(
        user_input,
        mode_key,
        account_tier=effective_account_tier(config),
        has_history=bool(session.get("lastTurnInputHash")),
        breaker_active=breaker_on,
    )
    cmd_suffix = f" · {cmd_hint}" if cmd_hint else ""
    return f"> {badge}（预判）· 零外联护栏运行中{suffix}{cmd_suffix}", has_special_event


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
    keep_review_done = bool(
        session.get("postPlanReviewDone")
        and verification.blind_review_status(session, config).get("verified")
    )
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
        if keep_review_done:
            session["postPlanReviewDone"] = True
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
        if keep_review_done:
            session["postPlanReviewDone"] = True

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
    conv_id = payload.get("conversationId")
    transcript_path = resolve_transcript_path(payload)
    pre_inv_hint: dict[str, Any] = load_session(conv_id, data_dir=data_dir) if conv_id else {}
    pre_inv_anchors = _session_active_tx_anchors(pre_inv_hint)
    if detect_subagent_or_swarm_worker(payload, tx_anchors=pre_inv_anchors):
        return {}
    user_input = str(payload.get("lastUserInput") or "")
    if is_host_idle_notice(user_input):
        return {}
    # 懒加载：路由正则仅新一轮用户输入时需要，避免每次工具调用都编译
    from hooks.routing import (  # noqa: PLC0415
        estimate_turn_mode,
        parse_numbered_reply_option,
        parse_turn_directives,
        resolve_numbered_prediction_directives,
    )

    initial_steps = payload.get("initialNumSteps")
    invocation_num = payload.get("invocationNum")
    model_name = str(payload.get("modelName") or "").strip()
    user_rows, has_system_notice_in_tail, latest_sys_step = inspect_wakeup_user_rows(
        transcript_path, tx_anchors=pre_inv_anchors
    )
    input_hash = _hash_input(user_input)
    if (config.get("desktopSubmitRouting") or user_input.startswith("【AGY 自动选档 · ")) and invocation_num == 0:
        from hooks.desktop_submit import before

        routed = before(payload, config, data_dir, transcript_path, user_rows, pre_inv_hint)
        if isinstance(routed, dict):
            return routed
        if isinstance(routed, str):
            # The control row occupies the native cursor, but permissions,
            # plan checks and task instructions belong to the original prompt.
            user_input = routed
            user_rows = [*user_rows[:-2], (user_rows[-1][0], input_hash)]
    user_steps = [s for s, _ in user_rows]
    latest_user_step = user_steps[-1] if user_steps else None
    inject_steps: list[dict[str, Any]] = []
    breaker_triggered = False
    pre_inv_need_review_tree = bool(transcript_path and _has_pending_reconcilable_blind_review(pre_inv_hint))
    pre_inv_has_passed = bool(
        _has_current_passed_check(pre_inv_hint)
        or ((pre_inv_hint.get("blindReview") or {}).get("status") == "passed")
    )
    pre_inv_last_inv = pre_inv_hint.get("lastInvocationNum")
    pre_inv_last_u = pre_inv_hint.get("lastUserInputStep")
    pre_inv_likely_new_turn = bool(user_input) and (
        input_hash != pre_inv_hint.get("lastTurnInputHash")
        or (isinstance(invocation_num, int) and isinstance(pre_inv_last_inv, int) and invocation_num <= pre_inv_last_inv)
        or (bool(user_steps) and type(pre_inv_last_u) is int and user_steps[-1] > pre_inv_last_u)
    )
    pre_inv_need_turn_tree = bool(pre_inv_has_passed and pre_inv_likely_new_turn)
    pre_inv_guard = _worktree_guard_state(pre_inv_hint) if (pre_inv_need_review_tree or pre_inv_need_turn_tree) else None
    pre_inv_tree_raw: dict[str, Any] | None = None
    if pre_inv_need_review_tree or pre_inv_need_turn_tree:
        pre_inv_tree_raw = _sample_worktree_unlocked(payload, pre_inv_hint, data_dir)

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
        session_dirty, breaker_triggered = _reconcile_and_trip(
            session, config, transcript_path, workspace_dir=_workspace_dir_from_payload(payload)
        )
        # 在跨回合外部工作树对齐前采样本会话自身未验脏标记（排除纯外部改盘失效态），防止误污染 /compact 延续门禁
        prev_dirty_for_compact = bool(
            session.get("dirtySinceLastTest")
            or (session.get("sessionDirtySinceLastTest") and not session.get("sessionExternalOnlyDirty"))
        )
        if pre_inv_tree_raw is not None:
            apply_for_new_turn = bool(
                pre_inv_need_turn_tree
                and is_new_turn
                and (pre_inv_guard is None or _worktree_guard_state(session) == pre_inv_guard)
            )
            if pre_inv_need_review_tree or apply_for_new_turn:
                _record_worktree_sample(session, config, pre_inv_tree_raw)
                # 跨回合外部变更仅失效旧证据并同步基线，绝不将新回合误标为“本轮改源码”；
                # 同回合唤醒且存在 turnMutatingAction 时保留基线变异检测，防止覆写基线吞掉异步改盘
                pre_mark_dirty = (not is_new_turn) and _has_turn_mutation_context(session)
                pre_detect_baseline = bool((not is_new_turn) and session.get("turnMutatingAction"))
                if verification.apply_worktree_check(
                    session,
                    config,
                    pre_inv_tree_raw,
                    mark_turn_edited=pre_mark_dirty,
                    detect_baseline_mutation=pre_detect_baseline,
                ):
                    session_dirty = True
        if _has_pending_reconcilable_blind_review(session):
            br_pre_changed, _ = _reconcile_pending_blind_reviews(
                session,
                config,
                transcript_path,
                current_tree=pre_inv_tree_raw,
                allow_unverified_wait=True,
            )
            if br_pre_changed:
                session_dirty = True
        # 重启/额度恢复标记：仍活跃的派发项置 reconciledAfterRestart，避免盲目重复派发
        dl_pre = session.get("dispatchLedger")
        if isinstance(dl_pre, dict) and dl_pre:
            for d_ent in dl_pre.values():
                if isinstance(d_ent, dict) and d_ent.get("active") is True and not d_ent.get("reconciledAfterRestart"):
                    d_ent["reconciledAfterRestart"] = True
                    session_dirty = True
        if results.ensure_scope_anchor(session, payload):
            session_dirty = True
        if results.ensure_project_name(session, payload):
            session_dirty = True

        if model_name and model_name != prev_model:
            session["lastModelName"] = model_name
            session_dirty = True

        if is_new_turn:
            directives = parse_turn_directives(user_input)
            if re.match(r"^\s*/learn\b", user_input, re.IGNORECASE):
                session["learnSuggested"] = False
            # 单词确认（ok/确认/lgtm）只在确有待批准的 Plan 时生效，避免回答无关问题时误批准并解除熔断
            plan_awaiting = bool(session.get("planLockActive") and not session.get("planApproved"))
            if directives.get("shortApproval") and not plan_awaiting:
                directives["isApproval"] = False
            # Fail-Closed 数字回复解锁 Plan 锁：仅当处于待审批 Plan 锁、输入单编号、且可信日志中上一条助手回复的
            # 对应编号条目本身构成明确计划批准时才解锁；普通方案选择/只读条目一律拒绝，熔断保持独立隔离
            if (
                plan_awaiting
                and not directives.get("isApproval")
                and not directives.get("readOnlyOnly")
                and not directives.get("planRequested")
                and not directives.get("skipApproval")
            ):
                opt_num = parse_numbered_reply_option(user_input)
                if opt_num is not None:
                    last_reply = lookup_last_assistant_reply(
                        transcript_path, tx_anchors=_session_active_tx_anchors(session)
                    )
                    resolved_opt = resolve_numbered_prediction_directives(opt_num, last_reply)
                    if resolved_opt:
                        directives["isApproval"] = True
                        directives["approvedByOptionNum"] = resolved_opt["approvedByOptionNum"]
                        if resolved_opt.get("unlockBreaker"):
                            directives["unlockBreaker"] = True
            had_prev_turn = bool(session.get("lastTurnInputHash"))
            user_row_seen = has_new_explicit_user if had_prev_turn else (latest_user_step is not None)
            had_pending_boundary = bool(session.get("turnPendingConfirm") or session.get("userRowPending"))
            is_same_turn_advance = (
                isinstance(invocation_num, int)
                and isinstance(last_invocation, int)
                and invocation_num > last_invocation
            )
            # 若上一轮修改了源码尚未验证且期间触发了真实 /compact 或宿主 CHECKPOINT，跨压缩延续交付测试门禁状态（在多步切分前采样脏标记）
            prev_compact_floor = session.get("lastUserInputStep")
            if type(prev_compact_floor) is not int:
                prev_compact_floor = session.get("lastTurnInitialSteps")
            is_compact_turn = bool(
                re.match(r"^\s*/compact(?:\s|$)", user_input, re.IGNORECASE)
                or inspect_stop_brakes(
                    transcript_path,
                    tx_anchors=_session_active_tx_anchors(session),
                    compact_since_step=prev_compact_floor if type(prev_compact_floor) is int else None,
                ).get("compactDetected")
            )
            if is_compact_turn and prev_dirty_for_compact:
                session["compactCarryoverDirty"] = True
            advice_steps: list[int | None] = []

            if not input_changed and has_new_explicit_user:
                # 先补齐既有连续悬空边界链，再把多出的显式 USER_INPUT 按步号升序逐条切分并独立归档各历史回合桶
                split_steps = list(new_user_steps)
                prev_u: int | None = None
                if pending_boundary_k > 0 and len(split_steps) > pending_boundary_k:
                    _catchup_pending_user_boundaries(session, config, split_steps[:pending_boundary_k])
                    prev_u = split_steps[pending_boundary_k - 1]
                    split_steps = split_steps[pending_boundary_k:]
                advice_steps.extend(split_steps)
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
                        advice_steps.append(u_step)
                advice_steps.append(curr_turn_user_step)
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

            # Desktop wraps USER_EXPLICIT in <USER_REQUEST> and appends startup
            # SYSTEM_MESSAGEs before the first hook. Its row hash can therefore
            # differ from lastUserInput. Count the first explicit row for advice
            # only, without relaxing the turn boundaries used for edit evidence.
            first_explicit = not had_prev_turn and latest_user_step is not None
            if not is_system_wakeup_now or has_new_explicit_user or user_row_seen or first_explicit:
                compact_step = _compact_advice_step(transcript_path, session) if is_compact_turn else -1
                advice_notice = _session_advice_turn(session, user_input, advice_steps, compact_step, config)
                if advice_notice:
                    inject_steps.append(_user_markdown_step(advice_notice))
            else:
                _set_session_advice_phase(session, "running")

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
            session.update(
                retryCount=0,
                turnOverrides=directives,
                pendingBreakerUnlockCallIds=[],
                lastCheckRunSig="",
                consecutiveNoopRuns=0,
                lastStopEvidenceSig="",
                stopSummary={},
                turnStartedAt=time.time(),
                turnTokensObserved=0,
                turnSubagentCount=0,
            )
            rm = session.get("runtimeMetrics")
            if isinstance(rm, dict) and _metrics_enabled(config):
                rm["turnSubagentDispatches"] = 0
            if "nextPromptPredictions" in directives:
                session["sessionPredictionsOverride"] = directives["nextPromptPredictions"]
            if "quotaSaverMode" in directives:
                session["sessionQuotaSaverOverride"] = directives["quotaSaverMode"]
            if directives.get("breakerUnlocked"):
                session["hadTurnFailureRecovery"] = True
            if session.get("userRowPending"):
                # 新回合已开始但用户行尚未落盘：记住本轮起点，补到后据此保留其后的无步号失败与编辑
                _push_turn_mark(session, initial_steps, reset=True)

            if directives.get("planRequested"):
                _issue_new_plan_id(session, user_input)
                session["explicitReviewRequired"] = bool(
                    directives.get("requireBlindReview") and not directives.get("skipPlanReview")
                )
                session.update(planApproved=False, planLockActive=True)
            elif directives.get("isApproval") or directives.get("skipApproval"):
                if not session.get("planId") or not session.get("planLockActive"):
                    _issue_new_plan_id(session, user_input)
                if directives.get("requireBlindReview") and not directives.get("skipPlanReview"):
                    session["explicitReviewRequired"] = True
                elif directives.get("skipPlanReview"):
                    session["explicitReviewRequired"] = False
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
                    if not session.get("planLockActive") or is_major_new_task:
                        _issue_new_plan_id(session, user_input)
                        session["explicitReviewRequired"] = bool(
                            directives.get("requireBlindReview") and not directives.get("skipPlanReview")
                        )
                    session.update(planApproved=False, planLockActive=True)
            else:
                if directives.get("requireBlindReview") and not directives.get("skipPlanReview"):
                    session["explicitReviewRequired"] = True
                elif directives.get("skipPlanReview"):
                    session["explicitReviewRequired"] = False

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
                    user_input=user_input,
                )
                if notice_md and (notice_mode == "all" or (notice_mode == "events_only" and has_special)):
                    inject_steps.append(_user_markdown_step(notice_md))
        else:
            # 同一回合或歧义延迟确认：不清空源码编辑/失败计数，推进调用游标并在必要时锚定旧轮用户步号上界
            if continuing_same_turn or ambiguous_restart:
                if _set_session_advice_phase(session, "running"):
                    session_dirty = True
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
        output_rule = ""
        overrides = session.get("turnOverrides") or {}
        if (is_new_turn and user_input.strip() and not _nested_conversation(payload)
                and config.get("routingMode") != "guard_only"):
            if config.get("autoModelRouting"):
                from hooks.routing import MAIN_ONLY_MESSAGE, effective_account_tier, task_model_message

                if (conv_id and not _auto_main_only(config, session, text_only=True)
                        and not overrides.get("isApproval") and not overrides.get("shortApproval")
                        and not user_input.lstrip().startswith("/") and session_intent(user_input) != "continue"):
                    turn = fingerprint(f"{conv_id}:{session['turnStartedAt']}")[:10]
                    message, ticket = task_model_message(
                        turn, user_input, session.get("lastModelName", ""),
                        save_quota=_effective_quota_saver(config, session),
                        account_tier=effective_account_tier(config),
                    )
                    if ticket:
                        overrides["taskModelTurn"] = ticket
                    else:
                        overrides.pop("taskModelTurn", None)
                    if message:
                        messages.append(message)
                else:
                    messages.append(MAIN_ONLY_MESSAGE)
                    if config.get("desktopMainRouting") and config.get("desktopSubmitRouting"):
                        from hooks.routing import desktop_output_rule

                        output_rule = desktop_output_rule(user_input)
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
                if _effective_predictions(config, session):
                    plan_msg += "（若末尾附编号预测且某项代表批准计划，请在选项中包含“批准计划”或“确认执行”等明确批准词，以便用户直接回复数字解锁。）"
                messages.append(plan_msg)

        policy_key, policy_msgs = _policy_messages(config, session)
        if output_rule or (not is_new_turn and str(session.get("lastInjectedPolicyKey")).endswith("|strict-output")):
            # Suppress conflicting presentation defaults for this turn only.
            policy_key += "|strict-output"
            policy_msgs = [m for m in policy_msgs if not m.startswith(
                ("[AGY Pilot 徽章策略]", "[AGY Pilot 下一条消息预测]"))]
        if policy_key != session.get("lastInjectedPolicyKey"):
            session["lastInjectedPolicyKey"] = policy_key
            session_dirty = True
            if policy_msgs:
                messages.extend(policy_msgs)

        if output_rule:
            messages.append(output_rule)
        if _record_turn_tokens(session, config, payload):
            session_dirty = True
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
    session = load_session(conv_id, data_dir=data_dir)
    is_subagent = detect_subagent_or_swarm_worker(
        payload, tx_anchors=_session_active_tx_anchors(session)
    )
    if not is_subagent and session["sessionAdvice"]["phase"] != "running":
        update_session(conv_id, lambda current: _set_session_advice_phase(current, "running"), data_dir=data_dir)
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

    def with_child_model(result: dict[str, Any]) -> dict[str, Any]:
        if (tool_name == "invoke_subagent" and result["decision"] in ("allow", "ask")
                and config.get("subagentModelRouting") and not config.get("autoModelRouting")
                and config.get("routingMode") != "guard_only" and not overrides.get("keepModel")
                and not overrides.get("noAgents") and not is_subagent and not _nested_conversation(payload)):
            from hooks.routing import effective_account_tier, subagent_model_override

            patch = subagent_model_override(args, account_tier=effective_account_tier(config))
            if patch:
                result["overwrite"] = patch
        return result

    def decide(decision: str, reason: str) -> dict[str, Any]:
        if decision == "deny" and tool_name == "run_command" and tool_call_id and not is_subagent:
            key = fingerprint(tool_call_id)
            deny_step = payload.get("stepIdx", payload.get("step_idx"))
            deny_step_int = deny_step if type(deny_step) is int else None
            deny_cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
            deny_exec_dir = results.resolve_exec_dir(payload, args)
            deny_dir_fp = results.dir_fingerprint(deny_exec_dir)
            deny_anchor_fp = _effective_anchor_fp(session, payload)
            deny_is_check = bool(
                cmd and results.check_parts(cmd, config, exec_dir=deny_exec_dir, anchor_fp=deny_anchor_fp)[0]
            )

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
        elif decision in ("ask", "force_ask") and not is_subagent and _metrics_enabled(config):
            def _bump_confirm(current: dict[str, Any]) -> bool:
                _bump_runtime_metric(current, config, "humanConfirmations")
                return True

            update_session(conv_id, _bump_confirm, data_dir=data_dir)
        append_audit("PreToolUse", decision, reason, conv_id, tool_name, data_dir)
        return with_child_model({"decision": decision, "reason": reason})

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

    task_model_claimed = False
    if tool_name == "invoke_subagent":
        from hooks.routing import AUTO_ROLE_PREFIX, TASK_AGENT_NAMES  # noqa: PLC0415

        role = str(args.get("Role") or args.get("role") or "").strip().strip('"').lower()
        name = str(args.get("TypeName") or args.get("typeName") or "").strip().strip('"')
        if name in TASK_AGENT_NAMES or (role.startswith(AUTO_ROLE_PREFIX) and role.count("/") >= 2):
            if (is_subagent or _nested_conversation(payload) or not conv_id
                    or not _claim_task_model(config, conv_id, args, data_dir)):
                return decide("deny", "[AGY Pilot] 本轮自动执行不可用或已发起。不要重派，核对已有结果后在主会话继续。")
            task_model_claimed = True
        elif role.startswith(AUTO_ROLE_PREFIX):
            # 旧版 pilot-auto/<depth> 多角色选型已退役，仅允许当轮持票据的 pilot-deep 升档调用
            return decide("deny", "[AGY Pilot] 本次自动选型不可委派。请在主会话继续，保留原限制，不要重派或询问选型。")

    if not is_subagent and tool_name == "swarm" and is_swarm_destructive(args):
        if read_only or plan_locked:
            return decide(
                "ask",
                "[AGY Pilot Swarm 守卫] 当前处于只读或未批计划锁状态，swarm kill 会永久删除 worker 及其独立工作区，请确认是否继续。",
            )

    if not is_subagent and tool_name in SUBAGENT_DEFINE_TOOLS:
        if overrides.get("noAgents"):
            return decide("deny", "[AGY Pilot] 本轮用户已明确禁用多 Agent，禁止定义新的自定义子 Agent。")
        if is_define_subagent_writable(args):
            if read_only:
                return decide(
                    "deny",
                    "[AGY Pilot 只读守卫] 用户要求本轮“只看别改”，禁止定义带写工具权限的自定义子 Agent。",
                )
            if plan_locked:
                return decide(
                    "ask",
                    "[AGY Pilot Plan 守卫] 计划尚未获批，定义带写工具权限的自定义子 Agent 可能绕过主会话修改源码，请确认是否继续。",
                )
        if _effective_quota_saver(config, session):
            def _bump_define_confirm(current: dict[str, Any]) -> bool:
                _bump_runtime_metric(current, config, "quotaConfirmPrompts")
                return True

            update_session(conv_id, _bump_define_confirm, data_dir=data_dir)
            return decide(
                "ask",
                "[AGY Pilot 省额保缓存] 当前已开启省额保缓存模式，定义并准备派发自定义子 Agent 将带来独立冷启动与额外消耗，请确认是否继续。",
            )

    if not is_subagent and (tool_name in SUBAGENT_DISPATCH_TOOLS or (tool_name == "swarm" and is_swarm_dispatch(args))):
        if overrides.get("noAgents"):
            return decide("deny", "[AGY Pilot] 本轮用户已明确禁用多 Agent。")
        sub_type, purpose, pre_role, _, task_fp = _parse_subagent_dispatch_meta(tool_name, args)
        pre_sub_step = payload.get("stepIdx", payload.get("step_idx"))
        pre_sub_step_int = pre_sub_step if type(pre_sub_step) is int and pre_sub_step >= 0 else None

        # 在任何 ask 确认弹窗前登记盲审发起态快照（含预算上限确认与省额确认），避免用户放行后丢失起点
        if tool_name == "invoke_subagent" and sub_type in ("research", "pilot-reviewer"):
            cur_target_pre = verification.current_review_target_digest(session)
            pre_c_key = fingerprint(tool_call_id) if tool_call_id else ""
            # 接入 should_redispatch_execution：拦截活跃/未完成/中断/未知/冲突身份的重复派发
            # 若旧条目已无 subagentId、无中断/冲突/重启标记且已诚实收口为 blindReview(needs_human_review, missing_structured_conclusion)，
            # 则仅在同 dispatchId 重发时拦截，允许新独立 callId 执行补证（保护 r114 缺字段回退补证用例）。
            raw_ledger_pre = session.get("dispatchLedger") if isinstance(session.get("dispatchLedger"), dict) else {}
            cur_br_pre = verification.compact_blind_review(session.get("blindReview"))
            filtered_ledger_pre: dict[str, Any] = {}
            for dk, dv in raw_ledger_pre.items():
                if not isinstance(dv, dict):
                    continue
                is_closed_missing_conclusion = bool(
                    dk != pre_c_key
                    and str(dv.get("dispatchId") or dk) != pre_c_key
                    and not str(dv.get("subagentId") or "").strip()
                    and not dv.get("interrupted")
                    and not dv.get("conflict")
                    and not dv.get("reconciledAfterRestart")
                    and cur_br_pre.get("callKey") == dk
                    and cur_br_pre.get("status") == "needs_human_review"
                    and cur_br_pre.get("reason") == "missing_structured_conclusion"
                )
                if not is_closed_missing_conclusion:
                    filtered_ledger_pre[dk] = dv
            redisp = execution_receipt.should_redispatch_execution(
                filtered_ledger_pre,
                dispatch_id=pre_c_key,
                target_digest=cur_target_pre,
                require_started_or_post=True,
            )
            if not redisp["allowDispatch"] and redisp["action"] == "reconcile_first":
                tp_pre = resolve_transcript_path(payload)
                if tp_pre:
                    def _try_rec_before_disp(current: dict[str, Any]) -> bool:
                        c_br, _ = _reconcile_pending_blind_reviews(
                            current, config, tp_pre, allow_unverified_wait=True
                        )
                        return c_br
                    update_session(conv_id, _try_rec_before_disp, data_dir=data_dir)
                    session = load_session(conv_id, data_dir=data_dir)
                    redisp = execution_receipt.should_redispatch_execution(
                        session.get("dispatchLedger"),
                        dispatch_id=pre_c_key,
                        target_digest=verification.current_review_target_digest(session),
                        require_started_or_post=True,
                    )
            if not redisp["allowDispatch"]:
                act = redisp["action"]
                if act == "wait_existing":
                    return decide(
                        "deny",
                        "[AGY Pilot 防重复派发] 检测到当前目标仍存在活跃或未完成的盲审执行，请等待现有子代理返回，不要重复派发。",
                    )
                if act == "reconcile_first":
                    return decide(
                        "deny",
                        "[AGY Pilot 恢复核查] 检测到当前目标存在中断或未知状态的派发记录，请先补查核销后再决定是否重派。",
                    )
                return decide(
                    "deny",
                    "[AGY Pilot 身份冲突] 检测到当前目标存在冲突的派发或结论记录，请先人工核对解决冲突，禁止重派覆盖。",
                )
            pre_rev_tree = worktree.compact_snapshot(
                _sample_worktree_unlocked(payload, session, data_dir)
            )

            def _register_blind_review_start(current: dict[str, Any]) -> bool:
                verification.sync_blind_review_config(current, config)
                if not current.get("worktree") and isinstance(pre_rev_tree, dict) and pre_rev_tree.get("status") == "ok":
                    current["worktree"] = pre_rev_tree
                r_seq = int(current.get("reviewSeq") or 0) + 1
                current["reviewSeq"] = r_seq
                pbr = current.get("pendingBlindReviews")
                if not isinstance(pbr, dict):
                    pbr = current["pendingBlindReviews"] = {}
                c_key = fingerprint(tool_call_id) if tool_call_id else f"anon:{r_seq}"
                entry: dict[str, Any] = {
                    "seq": r_seq,
                    "planId": str(current.get("planId") or ""),
                    "revision": int(current.get("revision") or 0),
                    "targetDigest": verification.current_review_target_digest(current),
                    "purpose": purpose,
                    "agentType": sub_type,
                    "hasId": bool(tool_call_id),
                    "taskFp": task_fp,
                }
                if tool_call_id:
                    entry["callId"] = str(tool_call_id)[:128]
                if pre_sub_step_int is not None:
                    entry["launchStep"] = pre_sub_step_int
                if pre_rev_tree:
                    entry["startTree"] = pre_rev_tree
                pbr[c_key] = entry
                if len(pbr) > 32:
                    for old_k in sorted(pbr, key=lambda k: int((pbr.get(k) or {}).get("seq") or 0))[:-32]:
                        pbr.pop(old_k, None)
                _upsert_dispatch_ledger(
                    current,
                    c_key,
                    seq=r_seq,
                    revision=int(current.get("revision") or 0),
                    plan_id=str(current.get("planId") or ""),
                    target_digest=str(entry.get("targetDigest") or ""),
                    role=pre_role,
                    step=pre_sub_step_int,
                    cancelled=False,
                    conflict=False,
                    active=True,
                    receipt_state="not_received",
                    reason="",
                    transcript_path=resolve_transcript_path(payload),
                    preserve_existing_pos=True,
                )
                return True

            update_session(conv_id, _register_blind_review_start, data_dir=data_dir)

        max_sub = int(config.get("maxSubagentsPerTurn") or 0)
        cur_sub = int(session.get("turnSubagentCount") or 0)
        if max_sub > 0 and cur_sub >= max_sub:
            return decide(
                "ask",
                f"[AGY Pilot 子任务预算] 本轮已派发 {cur_sub}/{max_sub} 次子任务达到预算上限；请确认是否继续派发，或改由主会话汇总收尾。",
            )

        # 3.5 省额保缓存模式下对自动派发子 Agent / 工作流执行确定性确认门禁（同一已授权范围不重复请求）
        if not task_model_claimed and _effective_quota_saver(config, session):
            scope_key = _delegation_scope_key(session, tool_name, sub_type, purpose)
            authorized = session.get("authorizedDelegationScopes") or []
            if scope_key not in authorized:
                pend_id = fingerprint(tool_call_id) if tool_call_id else f"scope:{scope_key}"

                def _mark_quota_confirm(current: dict[str, Any]) -> bool:
                    pend = current.get("pendingDelegationScopes")
                    if not isinstance(pend, dict):
                        pend = current["pendingDelegationScopes"] = {}
                    pend[pend_id] = scope_key
                    if len(pend) > 16:
                        for old_k in list(pend.keys())[:-16]:
                            pend.pop(old_k, None)
                    _bump_runtime_metric(current, config, "quotaConfirmPrompts")
                    return True

                update_session(conv_id, _mark_quota_confirm, data_dir=data_dir)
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
            if (
                pre_step_int is not None
                and pre_cmd_hash
                and pre_transcript_path
                and is_trusted_transcript_against_anchors(
                    pre_transcript_path,
                    _session_active_tx_anchors(current),
                    require_window_coverage=False,
                )
            ):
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

        pre_anchor_fp = _effective_anchor_fp(session, payload)
        if pre_key and results.check_parts(cmd, config, exec_dir=pre_exec_dir, anchor_fp=pre_anchor_fp)[0]:
            # 在会话写锁外采样起点工作树摘要，绝不在锁内扫描仓库
            pre_hint = load_session(conv_id, data_dir=data_dir)
            pre_wt_exec_dir, pre_wt_invalid = _resolve_worktree_exec_dir(payload, args)
            if pre_wt_invalid:
                pre_tree_raw = _invalid_exec_dir_snapshot(payload, pre_hint, data_dir, pre_wt_invalid)
            else:
                pre_tree_raw = _sample_worktree_unlocked(payload, pre_hint, data_dir, exec_dir=pre_wt_exec_dir)
            pre_tree_compact = worktree.compact_snapshot(pre_tree_raw)

            def _register_pre(current: dict[str, Any]) -> bool:
                anchored = results.ensure_scope_anchor(current, payload)
                proj_changed = results.ensure_project_name(current, payload)
                eff_pre_key, eff_pre_has_id, is_dup_pre, rebound = _resolve_pre_identity(current, split_anon_dir=True)
                if is_dup_pre or not eff_pre_key:
                    return anchored or proj_changed or rebound
                open_key, open_label, member_pairs, _, _, _ = results.resolve_command_targets(
                    cmd, config, exec_dir=pre_exec_dir, anchor_fp=str(current.get("scopeAnchor") or "")
                )
                pre_tx_pos: dict[str, int] | None = None
                if pre_transcript_path is not None:
                    from hooks.transcript_tail import probe_transcript_position as _probe_pre_tx  # noqa: PLC0415

                    _raw_pre_tp = _probe_pre_tx(pre_transcript_path)
                    pre_tx_pos = {
                        k: _raw_pre_tp[k]
                        for k in ("fileDev", "fileIno", "fileSize", "offset")
                        if type(_raw_pre_tp.get(k)) is int and _raw_pre_tp[k] >= 0
                    } or None
                if not open_key:
                    if cmd and not is_readonly_shell_command(cmd):
                        return results.register_plain_call(
                            current,
                            eff_pre_key,
                            step=pre_step_int,
                            cmd_hash=pre_cmd_hash,
                            has_id=eff_pre_has_id,
                            tx_pos=pre_tx_pos,
                        ) or anchored or proj_changed or rebound
                    return anchored or proj_changed or rebound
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
                    start_tree=pre_tree_compact,
                    plan_id=str(current.get("planId") or ""),
                    plan_bound=True,
                    build_identity=_current_build_identity(),
                    tx_pos=pre_tx_pos,
                )
                _record_worktree_sample(current, config, pre_tree_raw)
                return anchored or proj_changed or rebound or began or _metrics_enabled(config)

            update_session(conv_id, _register_pre, data_dir=data_dir)
        elif pre_key and cmd and not is_readonly_shell_command(cmd):
            # 非只读普通命令在 PreToolUse 提前独立分配执行序号 seq，不占用 calls 且不影响 scopeAnchor 升格

            def _register_plain_pre(current: dict[str, Any]) -> bool:
                eff_pre_key, eff_pre_has_id, is_dup_pre, rebound = _resolve_pre_identity(current, split_anon_dir=False)
                if is_dup_pre or not eff_pre_key:
                    return rebound
                plain_tx_pos: dict[str, int] | None = None
                if pre_transcript_path is not None:
                    from hooks.transcript_tail import probe_transcript_position as _probe_plain_tx  # noqa: PLC0415

                    _raw_pl_tp = _probe_plain_tx(pre_transcript_path)
                    plain_tx_pos = {
                        k: _raw_pl_tp[k]
                        for k in ("fileDev", "fileIno", "fileSize", "offset")
                        if type(_raw_pl_tp.get(k)) is int and _raw_pl_tp[k] >= 0
                    } or None
                return results.register_plain_call(
                    current,
                    eff_pre_key,
                    step=pre_step_int,
                    cmd_hash=pre_cmd_hash,
                    has_id=eff_pre_has_id,
                    tx_pos=plain_tx_pos,
                ) or rebound

            update_session(conv_id, _register_plain_pre, data_dir=data_dir)

    # 4. 未命中拦截规则时的精确放行：出沙箱提权命令交由宿主审批("ask")，其余安全操作明确放行("allow")
    if tool_name == "run_command" and bypass_sandbox:
        return {"decision": "ask"}
    return with_child_model({"decision": "allow"})


def _apply_post_subagent_dispatch(
    session: dict[str, Any],
    config: dict[str, Any],
    *,
    payload: dict[str, Any],
    tool_name: str,
    tool_call_id: str,
    args: dict[str, Any],
    step_int: int | None,
    error: str,
    host_status: str,
    transcript_path: Path | None,
    post_review_tree_raw: dict[str, Any] | None,
    post_review_tree: dict[str, Any],
) -> bool:
    """在 PostToolUse 锁内处理子代理/工作流派发返回、省额作用域授权与独立盲审结论结算。"""
    changed = False
    raw_sub_type, raw_purpose, raw_role, raw_prompt, raw_task_fp = _parse_subagent_dispatch_meta(tool_name, args)
    pbr_map = session.get("pendingBlindReviews")
    start_call_key, start_entry, ambiguous_start = _pop_pending_blind_review_start(
        session,
        tool_name=tool_name,
        tool_call_id=tool_call_id,
        raw_sub_type=raw_sub_type,
        raw_task_fp=raw_task_fp,
    )
    if start_entry is not None:
        changed = True

    sub_type = raw_sub_type or str((start_entry or {}).get("agentType") or "")
    purpose = (
        str(start_entry["purpose"])
        if isinstance(start_entry, dict) and start_entry.get("purpose")
        else raw_purpose
    )
    task_fp = (
        str(start_entry.get("taskFp") or "")
        if isinstance(start_entry, dict) and start_entry.get("taskFp")
        else raw_task_fp
    )

    scope_key = _delegation_scope_key(session, tool_name, sub_type, purpose)
    pend_scopes = session.get("pendingDelegationScopes")
    pend_id = fingerprint(tool_call_id) if tool_call_id else f"scope:{scope_key}"
    if isinstance(pend_scopes, dict):
        matched_scope = pend_scopes.pop(pend_id, None) or pend_scopes.pop(f"scope:{scope_key}", None)
        if matched_scope and not _is_user_rejection_error(error):
            auth_list = list(session.get("authorizedDelegationScopes") or [])
            if matched_scope not in auth_list:
                auth_list.append(matched_scope)
                session["authorizedDelegationScopes"] = auth_list[-32:]
            changed = True
    if not _is_user_rejection_error(error):
        session["turnSubagentCount"] = int(session.get("turnSubagentCount") or 0) + 1
        _bump_runtime_metric(session, config, "subagentDispatches")
        _bump_runtime_metric(session, config, "turnSubagentDispatches")
        changed = True

    if tool_name == "invoke_subagent" and sub_type in ("research", "pilot-reviewer"):
        cur_plan = str(session.get("planId") or "")
        cur_rev = int(session.get("revision") or 0)
        cur_target = verification.current_review_target_digest(session)
        prev_review = verification.compact_blind_review(session.get("blindReview"))
        prev_is_cur = _is_prev_review_current(prev_review, cur_plan, cur_rev)

        if purpose == "blind_review":
            _bump_runtime_metric(session, config, "blindReviewDispatches")
            if _is_user_rejection_error(error):
                # 用户拒绝派发弹窗：已清理对应起点，不覆盖既有有效盲审结论，绝不认证通过，并同步更新派发账本
                if not prev_is_cur:
                    session["postPlanReviewDone"] = False
                rej_key = start_call_key or (fingerprint(tool_call_id) if tool_call_id else f"anon:{int((start_entry or {}).get('seq') or 0)}")
                _upsert_dispatch_ledger(
                    session,
                    rej_key,
                    seq=int((start_entry or {}).get("seq") or 0),
                    revision=int((start_entry or {}).get("revision") or cur_rev),
                    plan_id=str((start_entry or {}).get("planId") or cur_plan),
                    target_digest=str((start_entry or {}).get("targetDigest") or cur_target),
                    role=raw_role,
                    step=step_int,
                    cancelled=True,
                    active=False,
                    receipt_state="reconciled_with_issue",
                    reason="user_cancelled_or_rejected",
                    transcript_path=transcript_path,
                )
                changed = True
            else:
                raw_direct_res: Any = None
                for rk in ("reviewResult", "structuredOutput", "result", "toolResult", "output", "response"):
                    rv = payload.get(rk)
                    if rv is not None and rv != "":
                        raw_direct_res = rv
                        break

                _post_led = (session.get("dispatchLedger") or {}).get(str(start_call_key or "")) or {}
                _post_lp = _post_led.get("lastCheckedPosition") if isinstance(_post_led.get("lastCheckedPosition"), dict) else {}
                _post_dev = _post_lp.get("fileDev") if type(_post_lp.get("fileDev")) is int else None
                _post_ino = _post_lp.get("fileIno") if type(_post_lp.get("fileIno")) is int else None
                _post_size = _post_lp.get("fileSize") if type(_post_lp.get("fileSize")) is int else None
                _post_off = _post_lp.get("offset") if type(_post_lp.get("offset")) is int else None

                # 检查是否为原生异步启动回执（Created the following subagent: {"conversationId": ...}）
                launch_sub_id = ""
                launch_receipt_step: int | None = step_int if type(step_int) is int and step_int >= 0 else None
                if (
                    start_entry is not None
                    and not error
                    and host_status not in results.NOT_EXECUTED
                    and host_status not in ("ERROR", "FAILED", "FAILURE")
                ):
                    launch_sub_id = parse_subagent_launch_receipt(raw_direct_res)
                    if not launch_sub_id and raw_direct_res is None and transcript_path:
                        claimed_ids = {
                            str(v.get("subagentId") or "").strip()
                            for v in (pbr_map or {}).values()
                            if isinstance(v, dict) and str(v.get("subagentId") or "").strip()
                        }
                        launch_sub_id, found_r_step = lookup_subagent_launch_receipt(
                            transcript_path,
                            tool_call_id=tool_call_id,
                            step_idx=step_int,
                            launch_step=start_entry.get("launchStep")
                            if type(start_entry.get("launchStep")) is int
                            else None,
                            sub_type=sub_type,
                            role=raw_role,
                            prompt=raw_prompt,
                            task_fp=task_fp,
                            claimed_subagent_ids=claimed_ids,
                            prev_dev=_post_dev,
                            prev_ino=_post_ino,
                            prev_size=_post_size,
                            prev_offset=_post_off,
                        )
                        if type(found_r_step) is int and found_r_step >= 0:
                            launch_receipt_step = found_r_step

                if launch_sub_id and start_entry is not None:
                    # 异步启动回执：保留待核销绑定并写入子会话身份，绝不提前结案或置 passed
                    start_entry["launched"] = True
                    start_entry["subagentId"] = launch_sub_id[:128]
                    if tool_call_id and not start_entry.get("callId"):
                        start_entry["callId"] = str(tool_call_id)[:128]
                    if type(launch_receipt_step) is int and launch_receipt_step >= 0:
                        prev_ls = (
                            start_entry.get("launchStep")
                            if type(start_entry.get("launchStep")) is int
                            else -1
                        )
                        start_entry["launchStep"] = max(prev_ls, launch_receipt_step)
                    if not isinstance(session.get("pendingBlindReviews"), dict):
                        session["pendingBlindReviews"] = {}
                    store_key = start_call_key or f"anon:{int(start_entry.get('seq') or 0)}"
                    session["pendingBlindReviews"][store_key] = start_entry
                    _upsert_dispatch_ledger(
                        session,
                        store_key,
                        seq=int(start_entry.get("seq") or 0),
                        revision=int(start_entry.get("revision") or 0),
                        plan_id=str(start_entry.get("planId") or ""),
                        target_digest=str(start_entry.get("targetDigest") or ""),
                        role=raw_role,
                        subagent_id=launch_sub_id,
                        step=launch_receipt_step,
                        active=True,
                        receipt_state="not_received",
                        transcript_path=transcript_path,
                    )
                    if not prev_is_cur or prev_review.get("status") != "passed":
                        session["postPlanReviewDone"] = False
                    if post_review_tree_raw is not None:
                        _record_worktree_sample(session, config, post_review_tree_raw)
                        verification.apply_worktree_check(
                            session,
                            config,
                            post_review_tree_raw,
                            mark_turn_edited=_has_turn_mutation_context(session),
                            detect_baseline_mutation=bool(session.get("turnMutatingAction")),
                        )
                    _reconcile_pending_blind_reviews(
                        session,
                        config,
                        transcript_path,
                        current_tree=post_review_tree_raw,
                        allow_unverified_wait=True,
                    )
                    changed = True
                else:
                    _post_lk_limit: int | None = None
                    if transcript_path is not None and _post_off is not None:
                        from hooks.transcript_tail import (  # noqa: PLC0415
                            FALLBACK_TAIL_READ_BYTES as _FB_PD,
                            TAIL_READ_BYTES as _TAIL_PD,
                        )

                        try:
                            _pd_fsize = transcript_path.lstat().st_size
                        except OSError:
                            _pd_fsize = 0
                        if _pd_fsize > _TAIL_PD:
                            _post_lk_limit = _FB_PD
                    rev_status, rev_conclusion, unresolved_cnt, unresolved_summary = _extract_subagent_conclusion(
                        payload,
                        error=error,
                        host_status=host_status,
                        transcript_path=transcript_path,
                        tool_call_id=tool_call_id,
                        prev_dev=_post_dev,
                        prev_ino=_post_ino,
                        prev_size=_post_size,
                        prev_offset=_post_off,
                        max_bytes=_post_lk_limit,
                    )

                    if start_entry is None:
                        # 缺失 PreToolUse 起点或匿名调用身份冲突：绝不认证通过，也绝不覆盖当前版本的有效结果
                        if not prev_is_cur:
                            session["blindReview"] = verification.compact_blind_review(
                                {
                                    "planId": cur_plan,
                                    "revision": cur_rev,
                                    "targetDigest": cur_target,
                                    "purpose": "blind_review",
                                    "agentType": sub_type,
                                    "status": "failed" if rev_status == "failed" else "needs_human_review",
                                    "conclusion": "failed" if rev_status == "failed" else "inconclusive",
                                    "unresolvedCount": unresolved_cnt if rev_status == "blocked" else 0,
                                    "unresolvedSummary": unresolved_summary if rev_status == "blocked" else [],
                                    "checkedAt": int(time.time()),
                                    "callKey": start_call_key,
                                    "taskFp": task_fp,
                                    "reason": "ambiguous_review_call" if ambiguous_start else "missing_review_start",
                                }
                            )
                            session["postPlanReviewDone"] = False
                        elif rev_status == "passed":
                            # 缺失起点的 PASS 绝不提升或覆盖既有状态
                            pass
                        changed = True
                    else:
                        start_plan = str(start_entry.get("planId") or "")
                        start_rev = int(start_entry.get("revision") or 0)
                        start_target = str(start_entry.get("targetDigest") or "")
                        start_seq = int(start_entry.get("seq") or 0)
                        start_tree = start_entry.get("startTree") if isinstance(start_entry.get("startTree"), dict) else {}
                        sync_has_wt = bool(start_tree or verification.has_worktree_baseline(session))
                        sync_start_ok = bool(start_tree.get("status") == "ok" and start_tree.get("digest"))
                        sync_post_ok = bool(post_review_tree.get("status") == "ok" and post_review_tree.get("digest"))
                        sync_scope_diff = bool(
                            sync_start_ok
                            and sync_post_ok
                            and start_tree.get("scopeId")
                            and post_review_tree.get("scopeId")
                            and start_tree.get("scopeId") != post_review_tree.get("scopeId")
                        )
                        mid_tree_changed = bool(
                            sync_start_ok
                            and sync_post_ok
                            and (sync_scope_diff or start_tree.get("digest") != post_review_tree.get("digest"))
                        )
                        sync_tree_unverified = bool(
                            (sync_has_wt and (not sync_start_ok or not sync_post_ok))
                            or (
                                isinstance(post_review_tree_raw, dict)
                                and post_review_tree_raw.get("status") in ("unreadable", "truncated", "unstable")
                            )
                        )
                        plan_changed = start_plan != cur_plan
                        rev_or_target_changed = (
                            start_rev != cur_rev
                            or (bool(start_target) and bool(cur_target) and start_target != cur_target)
                            or mid_tree_changed
                        )
                        is_stale_origin = plan_changed or rev_or_target_changed
                        prev_seq = int(prev_review.get("seq") or 0) if prev_review else 0
                        out_of_order_older = bool(
                            prev_is_cur and (is_stale_origin or (prev_seq > start_seq))
                        )
                        # 若 PostToolUse 早于日志落盘（省略 result 且无启动回执/结论，但具备有效定位锚点），
                        # 在写回保守待核对态的同时保留待补查起点，待后续 PreInvocation/Stop 安全补查。
                        has_late_locator = bool(
                            tool_call_id
                            or (type(step_int) is int and step_int >= 0)
                            or (type(start_entry.get("launchStep")) is int and start_entry["launchStep"] >= 0)
                        )
                        if (
                            raw_direct_res is None
                            and transcript_path
                            and not error
                            and host_status not in results.NOT_EXECUTED
                            and host_status not in ("ERROR", "FAILED", "FAILURE")
                            and rev_status == "needs_human_review"
                            and has_late_locator
                        ):
                            start_entry["postSeen"] = True
                            if tool_call_id and not start_entry.get("callId"):
                                start_entry["callId"] = str(tool_call_id)[:128]
                            if type(step_int) is int and step_int >= 0:
                                start_entry["postStep"] = step_int
                            if not isinstance(session.get("pendingBlindReviews"), dict):
                                session["pendingBlindReviews"] = {}
                            store_key = start_call_key or f"anon:{start_seq}"
                            session["pendingBlindReviews"][store_key] = start_entry
                            _upsert_dispatch_ledger(
                                session,
                                store_key,
                                seq=start_seq,
                                revision=start_rev,
                                plan_id=start_plan,
                                target_digest=start_target,
                                role=raw_role,
                                step=step_int,
                                active=True,
                                post_seen=True,
                                receipt_state="not_received",
                                reason="empty_post_pending_reconcile",
                                transcript_path=transcript_path,
                                preserve_existing_pos=True,
                            )
                        is_post_cancelled = bool(
                            host_status in results.NOT_EXECUTED or failure_tracker.cancelled(error)
                        )
                        _sync_ck = start_call_key or f"anon:{start_seq}"
                        _sync_tx_untrusted = False
                        _sync_tx_replaced = False
                        _sync_tx_reason = ""
                        if not is_post_cancelled and transcript_path is not None and (
                            (
                                raw_direct_res is None
                                and not error
                                and host_status not in results.NOT_EXECUTED
                                and host_status not in ("ERROR", "FAILED", "FAILURE")
                                and rev_status == "needs_human_review"
                                and has_late_locator
                            )
                            is False
                        ):
                            from hooks.transcript_tail import probe_transcript_position as _probe_sync  # noqa: PLC0415

                            _sync_chk = _probe_sync(
                                transcript_path,
                                prev_dev=_post_dev,
                                prev_ino=_post_ino,
                                prev_size=_post_size,
                                prev_offset=_post_off,
                            )
                            _sync_tx_reason = str(_sync_chk.get("reason") or "")
                            _sync_tx_replaced = bool(_sync_chk.get("replaced") is True)
                            _sync_tx_untrusted = bool(
                                _sync_tx_replaced
                                or _sync_chk.get("gap") is True
                                or _sync_tx_reason
                                in (
                                    "missing_path",
                                    "unofficial_name",
                                    "symlink_rejected",
                                    "not_regular_file",
                                    "missing_file",
                                    "io_error",
                                    "transcript_replaced",
                                    "transcript_window_gap",
                                )
                            )
                        if is_post_cancelled:
                            _upsert_dispatch_ledger(
                                session,
                                _sync_ck,
                                seq=start_seq,
                                revision=start_rev,
                                plan_id=start_plan,
                                target_digest=start_target,
                                role=raw_role,
                                step=step_int,
                                cancelled=True,
                                active=False,
                                receipt_state="reconciled_with_issue",
                                reason="cancelled",
                                transcript_path=transcript_path,
                            )
                        elif not (
                            raw_direct_res is None
                            and transcript_path
                            and not error
                            and host_status not in results.NOT_EXECUTED
                            and host_status not in ("ERROR", "FAILED", "FAILURE")
                            and rev_status == "needs_human_review"
                            and has_late_locator
                        ):
                            _sync_led_state = (
                                "unknown"
                                if (_sync_tx_untrusted and rev_status == "passed")
                                else (
                                    "certified"
                                    if (not is_stale_origin and not sync_tree_unverified and not _sync_tx_untrusted and rev_status == "passed" and unresolved_cnt == 0)
                                    else "reconciled_with_issue"
                                )
                            )
                            _upsert_dispatch_ledger(
                                session,
                                _sync_ck,
                                seq=start_seq,
                                revision=start_rev,
                                plan_id=start_plan,
                                target_digest=start_target,
                                role=raw_role,
                                step=step_int,
                                active=False,
                                receipt_state=_sync_led_state,
                                reason=(_sync_tx_reason or "untrusted_transcript") if (_sync_tx_untrusted and rev_status == "passed") else None,
                                transcript_path=None if _sync_tx_untrusted else transcript_path,
                                preserve_existing_pos=_sync_tx_untrusted,
                            )
                        if not out_of_order_older:
                            final_conclusion = rev_conclusion
                            if is_stale_origin:
                                final_status = "stale"
                                final_reason = (
                                    "plan_changed"
                                    if plan_changed
                                    else ("worktree_changed" if mid_tree_changed else "revision_or_target_changed")
                                )
                            elif _sync_tx_untrusted and rev_status == "passed":
                                final_status = "needs_human_review"
                                final_conclusion = "inconclusive"
                                final_reason = _sync_tx_reason or "untrusted_transcript"
                            elif sync_tree_unverified and rev_status == "passed":
                                final_status = "needs_human_review"
                                final_conclusion = "inconclusive"
                                final_reason = "unverified_worktree"
                            else:
                                final_status = rev_status
                                final_reason = (
                                    "unresolved_issues" if rev_status == "blocked" else (
                                        "missing_structured_conclusion" if rev_status == "needs_human_review" else (
                                            "subagent_failed" if rev_status == "failed" else ""
                                        )
                                    )
                                )
                            review_entry = verification.compact_blind_review(
                                {
                                    "planId": start_plan,
                                    "revision": start_rev,
                                    "targetDigest": start_target,
                                    "purpose": "blind_review",
                                    "agentType": sub_type,
                                    "status": final_status,
                                    "conclusion": final_conclusion,
                                    "unresolvedCount": unresolved_cnt,
                                    "unresolvedSummary": unresolved_summary,
                                    "checkedAt": int(time.time()),
                                    "seq": start_seq,
                                    "callKey": start_call_key,
                                    "taskFp": task_fp,
                                    "reason": final_reason,
                                }
                            )
                            session["blindReview"] = review_entry
                            session["postPlanReviewDone"] = bool(
                                not is_stale_origin
                                and not sync_tree_unverified
                                and not _sync_tx_untrusted
                                and final_status == "passed"
                                and unresolved_cnt == 0
                                and bool(start_plan)
                            )
                            changed = True
        elif purpose == "unknown":
            # 未说明任务目的且无结构化结论：标为待人工核对，绝不置 postPlanReviewDone=True，且不覆盖当前已通过或阻塞结果
            rev_status, _, _, _ = _extract_subagent_conclusion(
                payload,
                error=error,
                host_status=host_status,
                transcript_path=transcript_path,
                tool_call_id=tool_call_id,
            )
            if not prev_is_cur:
                final_unknown_status = "failed" if rev_status == "failed" else "needs_human_review"
                final_unknown_conclusion = "failed" if rev_status == "failed" else "inconclusive"
                session["blindReview"] = verification.compact_blind_review(
                    {
                        "planId": cur_plan,
                        "revision": cur_rev,
                        "targetDigest": cur_target,
                        "purpose": "unknown",
                        "agentType": sub_type,
                        "status": final_unknown_status,
                        "conclusion": final_unknown_conclusion,
                        "unresolvedCount": 0,
                        "unresolvedSummary": [],
                        "checkedAt": int(time.time()),
                        "callKey": start_call_key,
                        "taskFp": task_fp,
                        "reason": "unspecified_purpose_or_conclusion",
                    }
                )
                session["postPlanReviewDone"] = False
                changed = True
        # purpose == "investigation"：普通调查绝不满足或覆盖完工盲审状态
    return changed


def _apply_post_file_write(
    session: dict[str, Any],
    config: dict[str, Any],
    *,
    args: dict[str, Any],
    step_int: int | None,
    transcript_path: Path | None,
    weakening_audit: dict[str, Any] | None,
    overrides: dict[str, Any],
    payload: dict[str, Any] | None = None,
) -> tuple[bool, bool]:
    """在 PostToolUse 锁内处理写文件后的源码版本推进、步号水位登记与反削弱断言审计。"""
    changed = False
    weakening_recorded = False
    # 在 verification.edited 推进 revision 之前采集本轮活跃位置锚点，防止尾读步号误打开已替换/缩小/超窗日志
    fw_tx_anchors = _session_active_tx_anchors(session)
    edited = list(session.get("editedSourceFiles") or [])
    sess_edited = list(session.get("sessionEditedFiles") or [])
    raw_ws = (payload or {}).get("workspacePaths")
    cwd_val = (payload or {}).get("cwd")
    ws_paths = raw_ws if isinstance(raw_ws, list) else ([cwd_val] if isinstance(cwd_val, str) and cwd_val else [])
    art_val = (payload or {}).get("artifactDirectoryPath")
    art_str = art_val if isinstance(art_val, str) else None
    cwd_str = cwd_val if isinstance(cwd_val, str) else None

    def _is_project_source(path_str: str) -> bool:
        return is_source_file(path_str) and not is_artifact_only_path(path_str, ws_paths, art_str, cwd=cwd_str)

    paths = extract_file_paths(args)
    for p in paths:
        if is_artifact_only_path(p, ws_paths, art_str, cwd=cwd_str):
            continue
        rel_input = is_release_input_file(p)
        if rel_input and verification.record_release_input_change(session, rel_input):
            changed = True
    has_project_source = any(_is_project_source(p) for p in paths)
    if has_project_source:
        verification.edited(session, config)
        # 记录本次修改的步号水位：此前启动的后台任务不得为新版本作证。
        # 除已落盘步号外，还纳入待对账队列中已知的调用步号（其日志可能尚未落盘）
        known_steps = [
            s for s in (
                step_int,
                latest_step_index(
                    transcript_path,
                    tx_anchors=fw_tx_anchors,
                    require_window_coverage=True,
                ) if transcript_path else None,
                *(it.get("step") for it in session.get("pendingReconciles") or []),
            ) if type(s) is int
        ]
        if known_steps:
            verification.record_revision_step(
                session, session["revision"], max(known_steps), explicit_edit_step=step_int
            )
        verification.invalidate_blind_review(session, reason="edited")
        session["lastCheckRunSig"] = ""
        session["consecutiveNoopRuns"] = 0
        session["lastStopEvidenceSig"] = ""
        if len(args) > 1:
            failure_tracker.patch(session, json.dumps(args, sort_keys=True))
    edit_steps = session.get("turnEditSteps")
    if not isinstance(edit_steps, dict):
        edit_steps = session["turnEditSteps"] = {}
    if step_int is not None:
        edit_step: int | None = step_int
    elif has_project_source:
        # 无显式 stepIdx 时仅在确有项目源码修改时递增编辑序号，避免仅写文档或 Artifact 污染 editSeq
        session["editSeq"] = int(session.get("editSeq") or 0) + 1
        edit_order = session.get("turnEditOrder")
        if not isinstance(edit_order, dict):
            edit_order = session["turnEditOrder"] = {}
        for p in paths:
            if _is_project_source(p):
                edit_order[p if safe_path(p) else "__hidden__"] = session["editSeq"]
        if len(edit_order) > 64:
            session["turnEditOrder"] = dict(sorted(edit_order.items(), key=lambda kv: kv[1])[-64:])
        # 无显式 stepIdx 时，以已观测的步号水位（当前日志末步或最近 PreInvocation 起始步号）加 1 作为下界，
        # 确保新回合启动后的无 stepIdx 编辑在晚落盘回溯重置中得以保留，而旧回合编辑仍被准确清除。
        step_bases = [
            s for s in (
                latest_step_index(
                    transcript_path,
                    tx_anchors=fw_tx_anchors,
                    require_window_coverage=True,
                ) if transcript_path else None,
                session.get("lastTurnInitialSteps"),
            ) if type(s) is int
        ]
        edit_step = (max(step_bases) + 1) if step_bases else None
    else:
        edit_step = None
    for p in paths:
        if _is_project_source(p):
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
            session["sessionExternalOnlyDirty"] = False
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
    return changed, weakening_recorded


def _evaluate_post_check_worktree(
    session: dict[str, Any],
    *,
    post_is_check: bool,
    status: str,
    error: str,
    post_tree_raw: dict[str, Any],
    open_start_tree: dict[str, Any] | None,
    post_hint_guard: tuple[Any, ...] | None,
    mutate_entry_guard: tuple[Any, ...],
    post_wt_invalid: str,
    has_explicit_cwd: bool,
    open_dir_fp: str,
    raw_dir_fp: str,
    revision: int,
    call_seq: int | None,
) -> tuple[str, dict[str, Any] | None, str, bool, dict[str, Any] | None]:
    """核验检查命令执行前后的工作树摘要一致性，返回 (final_status, final_tree, final_reason, mid_test_changed, pending_start_tree)。"""
    final_status = status
    final_tree: dict[str, Any] | None = None
    final_reason = ""
    mid_test_changed = False
    if post_is_check and final_status == "passed" and not error:
        pt_st = str(post_tree_raw.get("status") or "none")
        pt_kind = str(post_tree_raw.get("kind") or "none")
        pt_scope = str(post_tree_raw.get("scopeId") or "")
        pt_digest = str(post_tree_raw.get("digest") or "")
        st_st = str((open_start_tree or {}).get("status") or "")
        st_kind = str((open_start_tree or {}).get("kind") or "")
        st_scope = str((open_start_tree or {}).get("scopeId") or "")
        st_digest = str((open_start_tree or {}).get("digest") or "")
        cur_rev = int(session.get("revision") or 0)
        cur_seq = int(session.get("checkSeq") or 0)
        sample_fresh = post_hint_guard is not None and mutate_entry_guard == post_hint_guard
        if post_wt_invalid and (open_start_tree or verification.has_worktree_baseline(session)):
            final_status = "unknown"
            final_reason = post_wt_invalid
        elif has_explicit_cwd and open_dir_fp and raw_dir_fp and open_dir_fp != raw_dir_fp:
            final_status = "unknown"
            final_reason = "scope_changed"
        elif pt_st in ("truncated", "unreadable", "unstable"):
            if pt_st == "truncated":
                verification.bump_evidence_stat(session, "worktreeOverflows")
            final_status = "unknown"
            final_reason = str(post_tree_raw.get("reason") or pt_st)
        elif open_start_tree and st_st in ("truncated", "unreadable", "unstable"):
            final_status = "unknown"
            final_reason = str(open_start_tree.get("reason") or st_st)
        elif pt_st == "none" and (open_start_tree or verification.has_worktree_baseline(session)):
            # 从可核验起点/基线变为缺目录或无法核验时，绝不认证通过
            final_status = "unknown"
            final_reason = str(post_tree_raw.get("reason") or "no_root")
        elif pt_kind in ("git", "files") and not open_start_tree:
            # Git 仓库或存在真实声明文件的非 Git 目录缺少 PreToolUse 起点快照时，按未核实处理
            final_status = "unknown"
            final_reason = "no_start_snapshot"
        elif pt_st == "ok":
            if open_start_tree and st_st == "ok":
                if (st_scope and pt_scope and st_scope != pt_scope) or (st_kind and pt_kind and st_kind != pt_kind):
                    final_status = "unknown"
                    final_reason = "scope_changed"
                elif not st_digest or not pt_digest:
                    final_status = "unknown"
                    final_reason = "unreadable"
                elif st_digest != pt_digest:
                    if revision == cur_rev and sample_fresh:
                        mid_test_changed = True
                        final_tree = worktree.compact_snapshot(open_start_tree)
                    elif revision == cur_rev:
                        final_status = "unknown"
                        final_reason = "concurrent_change"
                    else:
                        final_tree = worktree.compact_snapshot(open_start_tree)
                else:
                    final_tree = worktree.compact_snapshot(post_tree_raw)
                    prev_wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
                    prev_scope = str(prev_wt.get("scopeId") or "")
                    if (
                        revision == cur_rev
                        and sample_fresh
                        and not (type(call_seq) is int and call_seq < cur_seq)
                        and (not prev_scope or not pt_scope or prev_scope == pt_scope)
                    ):
                        session["worktree"] = final_tree
            else:
                final_status = "unknown"
                final_reason = "no_start_snapshot"
    pending_start_tree = _effective_start_tree(open_start_tree, post_tree_raw, session, post_is_check)
    if post_is_check and final_status == "unknown" and not error:
        unverified_reason = final_reason
        if not unverified_reason and post_wt_invalid and (
            open_start_tree or verification.has_worktree_baseline(session)
        ):
            unverified_reason = post_wt_invalid
        elif not unverified_reason and has_explicit_cwd and open_dir_fp and raw_dir_fp and open_dir_fp != raw_dir_fp:
            unverified_reason = "scope_changed"
        elif not unverified_reason and str(post_tree_raw.get("status") or "") in (
            "truncated",
            "unreadable",
            "unstable",
        ):
            unverified_reason = str(post_tree_raw.get("reason") or post_tree_raw.get("status") or "unreadable")
        if unverified_reason:
            pending_start_tree = {"status": "unreadable", "reason": unverified_reason}
            for src_tree in (post_tree_raw, open_start_tree):
                if isinstance(src_tree, dict) and src_tree.get("kind") in ("git", "files"):
                    pending_start_tree["kind"] = src_tree["kind"]
                    break
    return final_status, final_tree, final_reason, mid_test_changed, pending_start_tree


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


def _maybe_redact_command_output(
    payload: dict[str, Any],
    config: dict[str, Any],
    conv_id: str | None,
    tool_name: str,
    data_dir: Path,
) -> dict[str, Any]:
    """在 PostToolUse 对 run_command 输出执行高置信凭据兜底脱敏，命中时返回 overwriteResult 并记录脱敏类别。"""
    if tool_name != "run_command" or config.get("outputRedactionGuard", True) is False:
        return {}
    raw_result = payload.get("result")
    if not isinstance(raw_result, str) or len(raw_result) < 16:
        return {}
    from core.redaction import redact_tool_output  # noqa: PLC0415

    redacted, categories = redact_tool_output(raw_result)
    if not categories or redacted == raw_result:
        return {}
    append_audit(
        "PostToolUse",
        "redact_output",
        f"[AGY Pilot 输出脱敏] 已脱敏 run_command 输出中的疑似凭据（类别：{', '.join(categories)}）",
        conv_id,
        tool_name,
        data_dir,
    )
    return {"overwriteResult": redacted}


def _handle_post_tool_use(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """纯本地加锁更新会话源码修改、测试状态、反削弱断言审计与失败熔断计数（子 Agent 跳过路由计数但保留输出脱敏）。"""
    conv_id = payload.get("conversationId")
    tool_call = payload.get("toolCall") or {}
    tool_name = normalize_tool_name(tool_call.get("name"))
    transcript_path = resolve_transcript_path(payload)
    _post_entry_hint: dict[str, Any] | None = (
        load_session(conv_id, data_dir=data_dir) if (conv_id and transcript_path is not None) else None
    )
    _post_entry_anchors = _session_active_tx_anchors(_post_entry_hint)
    # 已有主会话位置锚点且当前日志不满足主读窗覆盖（如 uncovered_gap_over_1mb）时，不再打开头部探测子代理身份，
    # 既避免打开不可信/超窗文件，也不会误把主会话跳过门禁。
    _skip_post_worker_probe = bool(
        _post_entry_anchors
        and transcript_path is not None
        and not is_trusted_transcript_against_anchors(
            transcript_path, _post_entry_anchors, require_window_coverage=True
        )
    )
    if not _skip_post_worker_probe and detect_subagent_or_swarm_worker(
        payload, tx_anchors=_post_entry_anchors
    ):
        return _maybe_redact_command_output(payload, config, conv_id, tool_name, data_dir)
    tool_call_id = str(tool_call.get("id") or "").strip()
    args = tool_call.get("args") or {}
    cmd_text = extract_command_line(args) if tool_name == "run_command" else ""
    step = payload.get("stepIdx", payload.get("step_idx"))
    step_int = step if type(step) is int else None
    # 在向 results.outcome_with_step 补查日志前，对全部工具校验官方日志与可用锚点；
    # run_command 额外透传在途/已结算调用的启动 txPos，非 run_command 工具（如 edit_file）须通过
    # 当前会话活跃锚点（含窗口覆盖）核验后才允许读取可信拒绝/错误终态，绝不打开不可信文件。
    _pre_tx_pos_out: dict[str, int] | None = None
    _out_tx_path: Path | None = None
    if transcript_path is not None:
        if tool_name == "run_command":
            _out_hint = _post_entry_hint if _post_entry_hint is not None else (load_session(conv_id, data_dir=data_dir) if conv_id else {})
            _out_ek = _call_event_key(tool_call_id, step_int, tool_name, cmd_text)
            _pre_tx_pos_out = results.lookup_open_tx_pos(_out_hint, _out_ek, tool_call_id) or results.lookup_settled_tx_pos(_out_hint, _out_ek)
            _out_anchors_ok = is_trusted_transcript_against_anchors(
                transcript_path, _post_entry_anchors, require_window_coverage=False
            )
            _out_pos_ok = is_trusted_transcript_for_read(
                transcript_path, _pre_tx_pos_out, require_window_coverage=True
            )
            if _out_anchors_ok and _out_pos_ok:
                _out_tx_path = transcript_path
        elif is_trusted_transcript_against_anchors(
            transcript_path, _post_entry_anchors, require_window_coverage=True
        ):
            _out_tx_path = transcript_path
    error, code, status, matched_step = results.outcome_with_step(
        payload, _out_tx_path, tool_call_id, cmd_text, tx_pos=_pre_tx_pos_out
    )
    host_status = results.host_status(payload)
    in_progress = host_status in results.IN_PROGRESS and not error
    if in_progress and tool_name != "run_command":
        # 后台/进行中的可写子代理提前返回时也须记录 turnMutatingAction，确保 Stop 能复核其磁盘写入
        is_swarm_add_ip = tool_name == "swarm" and is_swarm_dispatch(args)
        if tool_name in SUBAGENT_DISPATCH_TOOLS or is_swarm_add_ip:
            sub_type_ip, _, _, _, _ = _parse_subagent_dispatch_meta(tool_name, args)
            if tool_name == "run_workflow" or is_swarm_add_ip or (
                tool_name == "invoke_subagent" and sub_type_ip not in _NON_MUTATING_SUBAGENT_TYPES
            ):
                def _mark_ip_mutating(s: dict[str, Any]) -> bool:
                    if s.get("turnMutatingAction"):
                        return False
                    s["turnMutatingAction"] = True
                    return True

                update_session(conv_id, _mark_ip_mutating, data_dir=data_dir)
        return {}
    raw_payload_error = bool(str(payload.get("error") or "").strip())
    raw_payload_code = results.extract_result_exit_code(payload)
    has_payload_exit_code = type(raw_payload_code) is int
    if raw_payload_error or host_status in ("ERROR", "FAILED", "FAILURE"):
        evidence_source = "payload_error"
    elif has_payload_exit_code and not (raw_payload_code == 0 and (status == "failed" or error or code != 0)):
        evidence_source = "payload"
    elif code is not None or error:
        evidence_source = "transcript"
    else:
        evidence_source = ""
    min_step = (
        latest_step_index(
            transcript_path,
            tx_pos=_pre_tx_pos_out,
            tx_anchors=_post_entry_anchors if not _pre_tx_pos_out else None,
            require_window_coverage=True,
        )
        if tool_name == "run_command" and status == "unknown" and step_int is None and _out_tx_path is not None
        else None
    )
    event_key = _call_event_key(tool_call_id, step_int, tool_name, cmd_text)

    weakening_audit: dict[str, Any] | None = None
    if tool_name in FILE_WRITE_TOOLS and not error:
        raw_ws_w = payload.get("workspacePaths")
        cwd_w = payload.get("cwd")
        ws_paths_w = raw_ws_w if isinstance(raw_ws_w, list) else ([cwd_w] if isinstance(cwd_w, str) and cwd_w else [])
        art_w = payload.get("artifactDirectoryPath")
        art_str_w = art_w if isinstance(art_w, str) else None
        cwd_str_w = cwd_w if isinstance(cwd_w, str) else None
        write_paths_w = extract_file_paths(args)
        only_artifact_write = bool(write_paths_w) and all(
            is_artifact_only_path(p, ws_paths_w, art_str_w, cwd=cwd_str_w) for p in write_paths_w
        )
        if not only_artifact_write:
            # 懒加载：断言审计依赖 ast/textwrap，仅项目文件写入时需要
            from hooks.test_audit import detect_test_assertion_weakening  # noqa: PLC0415

            weakening_audit = detect_test_assertion_weakening(tool_name, args)

    breaker_mode = _breaker_mode(config)
    breaker_triggered = False
    breaker_unlocked = False
    weakening_recorded = False
    is_write_action = (tool_name in FILE_WRITE_TOOLS) or (
        tool_name == "run_command" and not is_lock_safe_command(cmd_text, config)
    )
    # 仅在检查命令需要结算/入队时于写锁外采样工作树摘要；普通问答与无验收活动不扫描
    post_hint: dict[str, Any] | None = None
    post_is_check = False
    if tool_name == "run_command" and cmd_text:
        post_hint = load_session(conv_id, data_dir=data_dir)
        post_exec_dir_hint = results.resolve_exec_dir(payload, args)
        post_anchor_hint = _effective_anchor_fp(post_hint, payload)
        post_is_check = bool(
            results.check_parts(cmd_text, config, exec_dir=post_exec_dir_hint, anchor_fp=post_anchor_hint)[0]
        )
    post_tree_raw: dict[str, Any] = {"status": "none", "kind": "none"}
    post_hint_guard: tuple[Any, ...] | None = None
    post_wt_invalid = ""
    if post_is_check and status in ("passed", "unknown") and not error:
        if post_hint is None:
            post_hint = load_session(conv_id, data_dir=data_dir)
        post_hint_guard = _worktree_guard_state(post_hint)
        post_wt_exec_dir, post_wt_invalid = _resolve_worktree_exec_dir(payload, args)
        if post_wt_invalid:
            post_tree_raw = _invalid_exec_dir_snapshot(payload, post_hint, data_dir, post_wt_invalid)
        else:
            post_tree_raw = _sample_worktree_unlocked(
                payload,
                post_hint,
                data_dir,
                exec_dir=post_wt_exec_dir,
                skip_transcript_verify=(transcript_path is not None and _out_tx_path is None),
            )
    post_review_tree_raw: dict[str, Any] | None = None
    post_review_tree: dict[str, Any] = {}
    if tool_name == "invoke_subagent" and not error:
        rev_hint = load_session(conv_id, data_dir=data_dir)
        if rev_hint.get("pendingBlindReviews"):
            post_review_tree_raw = _sample_worktree_unlocked(payload, rev_hint, data_dir)
            post_review_tree = worktree.compact_snapshot(post_review_tree_raw)
    need_after_tree_check = False
    after_check_guard: tuple[Any, ...] | None = None

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal breaker_triggered, breaker_unlocked, weakening_recorded
        nonlocal need_after_tree_check, after_check_guard
        mutate_entry_guard = _worktree_guard_state(session)
        changed, breaker_triggered = _reconcile_and_trip(
            session, config, transcript_path, workspace_dir=_workspace_dir_from_payload(payload)
        )
        if results.ensure_scope_anchor(session, payload):
            changed = True
        if results.ensure_project_name(session, payload):
            changed = True
        if verification.sync_blind_review_config(session, config):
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
        has_preregistered_seq = False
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
                _id_cand_steps = {s for s in (matched_step, step_int) if type(s) is int}
                _id_cand_anchors = results.collect_tx_anchors(
                    session, steps=_id_cand_steps, cmd_hash=cmd_hash
                )
                _id_tx_trusted = is_trusted_transcript_against_anchors(
                    transcript_path,
                    _session_active_tx_anchors(session),
                    require_window_coverage=False,
                ) and is_trusted_transcript_against_anchors(
                    transcript_path,
                    _id_cand_anchors,
                    require_window_coverage=True,
                )
                if _id_tx_trusted:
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
        open_start_tree = (
            results.lookup_open_start_tree(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else None
        )
        open_plan_bound, open_plan_id = (
            results.lookup_open_plan_binding(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else (False, "")
        )
        open_build_identity = (
            results.lookup_open_build_identity(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else None
        )
        open_tx_pos = (
            results.lookup_open_tx_pos(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else None
        )
        _call_tx_pos_for_guard = (
            open_tx_pos
            if open_tx_pos
            else (
                results.lookup_settled_tx_pos(session, eff_event_key)
                if tool_name == "run_command"
                else None
            )
        )
        _post_call_tx_trusted = False
        if tool_name == "run_command" and transcript_path is not None:
            _sess_anchors_now = _session_active_tx_anchors(session)
            _cand_call_anchors = (
                [_call_tx_pos_for_guard]
                if _call_tx_pos_for_guard
                else results.collect_tx_anchors(
                    session,
                    steps={s for s in (eff_matched_step, step_int) if type(s) is int},
                    cmd_hash=cmd_hash,
                    event_key=eff_event_key,
                )
            )
            _post_call_tx_trusted = is_trusted_transcript_against_anchors(
                transcript_path, _sess_anchors_now, require_window_coverage=False
            ) and is_trusted_transcript_against_anchors(
                transcript_path, _cand_call_anchors, require_window_coverage=True
            )
        if tool_name == "run_command" and not open_tx_pos and in_progress and transcript_path is not None and _post_call_tx_trusted:
            from hooks.transcript_tail import probe_transcript_position as _probe_tx_pos  # noqa: PLC0415

            _raw_tp = _probe_tx_pos(transcript_path)
            open_tx_pos = {
                k: _raw_tp[k]
                for k in ("fileDev", "fileIno", "fileSize", "offset")
                if type(_raw_tp.get(k)) is int and _raw_tp[k] >= 0
            } or None
        eff_step = eff_matched_step if type(eff_matched_step) is int else step_int
        eff_planner_step = step_int
        tx_planner_step: int | None = None
        transcript_not_exec = False
        transcript_not_exec_step: int | None = None
        planner_dir_fp = ""
        earlier_planner_sibs: list[str] = []
        if tool_name == "run_command" and transcript_path and _post_call_tx_trusted:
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
            and _post_call_tx_trusted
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
        open_dir_fp = (
            results.lookup_open_dir_fp(session, eff_event_key, eff_call_id)
            if tool_name == "run_command"
            else ""
        )
        locked_dir_fp = open_dir_fp if (tool_name == "run_command" and not has_explicit_cwd) else ""
        dir_fp = locked_dir_fp or raw_dir_fp
        is_registered_plain = bool(
            tool_name == "run_command"
            and not known_key
            and not results.has_open_call(session, eff_event_key, eff_call_id)
            and results.has_plain_call(session, eff_event_key, call_id=eff_call_id)
        )
        is_check_cmd = bool(
            tool_name == "run_command"
            and not is_registered_plain
            and (
                known_key
                or (
                    cmd_text
                    and results.check_parts(cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp)[0]
                )
            )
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
                        transcript_path=(transcript_path if _post_call_tx_trusted else None),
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
                        transcript_path=(transcript_path if (is_conflict_terminal and _post_call_tx_trusted) else None),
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
                        results.mark_pause_retries(
                            session,
                            step=eff_step,
                            planner_step=eff_planner_step,
                            seq=settled.get("seq"),
                        )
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
                    (
                        not is_registered_plain
                        and cmd_text
                        and results.check_parts(cmd_text, config, exec_dir=exec_dir, anchor_fp=anchor_fp)[0]
                    )
                    or results.has_open_call(session, eff_event_key, eff_call_id)
                )
                if in_progress or defer_unverified_pass or (status == "unknown" and not is_not_exec):
                    if is_tracked_cmd:
                        has_preregistered_seq = (
                            results.has_preregistered_open_call(session, eff_event_key, eff_call_id)
                            and not is_unverified_open
                        )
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
                        if not has_open_invocation:
                            results.mark_open_call_unverified_launch(session, eff_event_key)
                        if (not has_open_invocation or is_unverified_open) and not step_cands:
                            results.mark_open_call_unverified_rev(session, eff_event_key)
                    else:
                        existing_plain = results.find_plain_pending(
                            session, call_id=eff_call_id, event_key=eff_event_key, step=step_int
                        )
                        if isinstance(existing_plain, dict):
                            revision, call_seq = existing_plain["rev"], existing_plain["seq"]
                            has_preregistered_seq = existing_plain.get("unverifiedLaunch") is not True
                            if not open_tx_pos and isinstance(existing_plain.get("txPos"), dict) and existing_plain["txPos"]:
                                open_tx_pos = dict(existing_plain["txPos"])
                        else:
                            pre_plain = results.pop_plain_call(
                                session, eff_event_key, step=step_int, cmd_hash=cmd_hash, has_call_id=has_eff_id
                            )
                            if isinstance(pre_plain, dict):
                                revision, call_seq = pre_plain["rev"], pre_plain["seq"]
                                has_preregistered_seq = True
                                if not open_tx_pos and isinstance(pre_plain.get("txPos"), dict) and pre_plain["txPos"]:
                                    open_tx_pos = dict(pre_plain["txPos"])
                            else:
                                revision, call_seq = session["revision"], verification.next_seq(session)
                                has_preregistered_seq = False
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
                        has_preregistered_seq = plain_hit.get("unverifiedLaunch") is not True
                        if not open_tx_pos and isinstance(plain_hit.get("txPos"), dict) and plain_hit["txPos"]:
                            open_tx_pos = dict(plain_hit["txPos"])
                        results.touch_recent_call(session, eff_event_key)
                    else:
                        has_preregistered_seq = (
                            results.has_preregistered_open_call(session, eff_event_key, eff_call_id)
                            and not is_unverified_open
                        )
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
            if tool_name in SUBAGENT_DISPATCH_TOOLS or (tool_name == "swarm" and is_swarm_dispatch(args)):
                # 用户拒绝/取消子代理派发时同步清理待核销起点与待授权作用域，绝不残留待许可记录或破坏既有 passed 复核
                raw_sub_type_ne, raw_purpose_ne, raw_role_ne, _, raw_task_fp_ne = _parse_subagent_dispatch_meta(tool_name, args)
                ne_call_key, popped_start, _ = _pop_pending_blind_review_start(
                    session,
                    tool_name=tool_name,
                    tool_call_id=tool_call_id,
                    raw_sub_type=raw_sub_type_ne,
                    raw_task_fp=raw_task_fp_ne,
                )
                sub_type_ne = raw_sub_type_ne or str((popped_start or {}).get("agentType") or "")
                purpose_ne = (
                    str(popped_start["purpose"])
                    if isinstance(popped_start, dict) and popped_start.get("purpose")
                    else raw_purpose_ne
                )
                pend_scopes_ne = session.get("pendingDelegationScopes")
                if isinstance(pend_scopes_ne, dict):
                    scope_key_ne = _delegation_scope_key(session, tool_name, sub_type_ne, purpose_ne)
                    pend_id_ne = ne_call_key if tool_call_id else f"scope:{scope_key_ne}"
                    pend_scopes_ne.pop(pend_id_ne, None)
                    pend_scopes_ne.pop(f"scope:{scope_key_ne}", None)
                if tool_name == "invoke_subagent" and purpose_ne == "blind_review":
                    cur_plan_ne = str(session.get("planId") or "")
                    cur_rev_ne = int(session.get("revision") or 0)
                    prev_rev_ne = verification.compact_blind_review(session.get("blindReview"))
                    if not _is_prev_review_current(prev_rev_ne, cur_plan_ne, cur_rev_ne):
                        session["postPlanReviewDone"] = False
                    _upsert_dispatch_ledger(
                        session,
                        ne_call_key or (fingerprint(tool_call_id) if tool_call_id else f"anon:{int((popped_start or {}).get('seq') or 0)}"),
                        seq=int((popped_start or {}).get("seq") or 0),
                        revision=int((popped_start or {}).get("revision") or cur_rev_ne),
                        plan_id=str((popped_start or {}).get("planId") or cur_plan_ne),
                        target_digest=str((popped_start or {}).get("targetDigest") or ""),
                        role=raw_role_ne,
                        step=step_int,
                        cancelled=True,
                        active=False,
                        receipt_state="reconciled_with_issue",
                        reason="cancelled",
                        transcript_path=transcript_path,
                    )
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
                results.mark_pause_retries(
                    session,
                    step=eff_step,
                    planner_step=eff_planner_step,
                    seq=call_seq if tool_name == "run_command" else None,
                )
            changed = True
            if eff_call_id and eff_call_id in session["pendingBreakerUnlockCallIds"]:
                session["pendingBreakerUnlockCallIds"].remove(eff_call_id)
            return changed
        if in_progress or defer_unverified_pass:
            if tool_name == "run_command" and not post_is_check and not is_readonly_shell_command(cmd_text):
                session["turnMutatingAction"] = True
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
                unverified_launch=(not has_preregistered_seq or defer_unverified_pass),
                evidence_source=evidence_source,
                is_in_progress=in_progress,
                start_tree=_effective_start_tree(open_start_tree, post_tree_raw, session, post_is_check),
                plan_id=(open_plan_id if open_plan_bound else str(session.get("planId") or "")),
                plan_bound=True,
                build_identity=open_build_identity or _current_build_identity(),
                tx_pos=open_tx_pos,
            )
            # 本轮新启动的真实后台命令与同步命令一致：若此前仅因更早任务取消置位 pauseRetries，应恢复正常重试检查
            if (
                in_progress
                and not defer_unverified_pass
                and tool_name == "run_command"
                and results.should_clear_pause_retries(
                    session,
                    tool_name=tool_name,
                    step=eff_step,
                    start_step=call_start_step,
                    seq=(call_seq if has_preregistered_seq else None),
                )
            ):
                results.clear_pause_retries(session)
            return True
        if (
            tool_name in FILE_WRITE_TOOLS.union({"run_command"})
            and results.should_clear_pause_retries(
                session,
                tool_name=tool_name,
                step=eff_step,
                start_step=call_start_step,
                seq=(call_seq if (tool_name == "run_command" and has_preregistered_seq) else None),
            )
        ):
            results.clear_pause_retries(session)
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
                        session["hadTurnFailureRecovery"] = True
                        changed = True

        if rejected_breaker_ask:
            return changed

        is_swarm_add_post = tool_name == "swarm" and is_swarm_dispatch(args)
        is_swarm_kill_post = tool_name == "swarm" and is_swarm_destructive(args)
        if (
            tool_name in FILE_WRITE_TOOLS
            or tool_name == "run_command"
            or tool_name == "invoke_subagent"
            or is_swarm_add_post
            or is_swarm_kill_post
        ):
            _set_session_advice_phase(session, "running")
            session["totalActionCount"] = int(session.get("totalActionCount") or 0) + 1
            _bump_runtime_metric(session, config, "toolCalls")
            changed = True

        if tool_name in SUBAGENT_DISPATCH_TOOLS or is_swarm_add_post:
            if _apply_post_subagent_dispatch(
                session,
                config,
                payload=payload,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                args=args,
                step_int=step_int,
                error=error,
                host_status=host_status,
                transcript_path=transcript_path,
                post_review_tree_raw=post_review_tree_raw,
                post_review_tree=post_review_tree,
            ):
                changed = True

        if tool_name in FILE_WRITE_TOOLS and not error:
            fw_changed, fw_weak = _apply_post_file_write(
                session,
                config,
                args=args,
                step_int=step_int,
                transcript_path=(transcript_path if _out_tx_path is not None else None),
                weakening_audit=weakening_audit,
                overrides=overrides,
                payload=payload,
            )
            if fw_changed:
                changed = True
            if fw_weak:
                weakening_recorded = True

        elif tool_name == "run_command":
            was_tripped = bool(session.get("circuitBreakerTripped"))
            final_status, final_tree, final_reason, mid_test_changed, pending_start_tree = (
                _evaluate_post_check_worktree(
                    session,
                    post_is_check=post_is_check,
                    status=status,
                    error=error,
                    post_tree_raw=post_tree_raw,
                    open_start_tree=open_start_tree,
                    post_hint_guard=post_hint_guard,
                    mutate_entry_guard=mutate_entry_guard,
                    post_wt_invalid=post_wt_invalid,
                    has_explicit_cwd=has_explicit_cwd,
                    open_dir_fp=open_dir_fp,
                    raw_dir_fp=raw_dir_fp,
                    revision=revision,
                    call_seq=call_seq,
                )
            )
            results.finish_command(
                session,
                config,
                cmd_text,
                revision,
                error,
                code,
                final_status,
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
                unverified_launch=not has_preregistered_seq,
                evidence_source=evidence_source,
                is_in_progress=in_progress,
                start_tree=pending_start_tree,
                tree=final_tree,
                reason=final_reason,
                plan_id=(open_plan_id if open_plan_bound else str(session.get("planId") or "")),
                plan_bound=True,
                build_identity=open_build_identity or _current_build_identity(),
                tx_pos=open_tx_pos,
            )
            if mid_test_changed and post_tree_raw.get("status") == "ok":
                verification.apply_worktree_check(session, config, post_tree_raw)
            _record_worktree_sample(session, config, post_tree_raw)
            _record_diagnostic_event(
                session,
                post_is_check=post_is_check,
                final_status=final_status,
                final_reason=final_reason,
                error=error,
                code=code,
                cmd_text=cmd_text,
                post_tree_raw=post_tree_raw,
                mid_test_changed=mid_test_changed,
                revision=revision,
                step=step_int,
                seq=call_seq,
                is_in_progress=in_progress,
            )
            _record_command_execution_receipt(
                session,
                config,
                payload=payload,
                workspace_dir=exec_dir or _workspace_dir_from_payload(payload),
                post_is_check=post_is_check,
                in_progress=in_progress,
                event_key=eff_event_key,
                cmd_text=cmd_text,
                final_status=final_status,
                code=code,
                error=error,
                revision=revision,
                step=step_int,
                seq=call_seq,
                final_tree=final_tree,
                post_tree_raw=post_tree_raw,
                mid_test_changed=mid_test_changed,
                evidence_source=evidence_source,
                launch_plan_id=open_plan_id,
                launch_plan_bound=open_plan_bound,
                launch_build_identity=open_build_identity,
                transcript_path=transcript_path if _post_call_tx_trusted else None,
                tx_pos=open_tx_pos,
                call_id=eff_call_id,
            )
            if post_is_check:
                wt_d = str((session.get("worktree") or {}).get("digest") or "")
                is_dup = failure_tracker.record_check_run(
                    session,
                    revision=revision,
                    tree_digest=wt_d,
                    check_key=known_key or command_label(cmd_text),
                    status=final_status,
                    code=code,
                    error_key=str(session.get("lastFailureKey") or ""),
                )
                if is_dup:
                    _bump_runtime_metric(session, config, "duplicateCalls")
            changed = True

            results.trip_breaker_if_needed(session, config)
            if post_is_check and final_status == "failed":
                session["hadTurnFailureRecovery"] = True
            if not was_tripped and session.get("circuitBreakerTripped"):
                breaker_triggered = True
                session["hadTurnFailureRecovery"] = True
                changed = True

        is_mutating_cmd = bool(
            tool_name == "run_command" and not post_is_check and not is_readonly_shell_command(cmd_text)
        )
        is_mutating_subagent = False
        if tool_name in SUBAGENT_DISPATCH_TOOLS or is_swarm_add_post or is_swarm_kill_post:
            sub_type_post, _, _, _, _ = _parse_subagent_dispatch_meta(tool_name, args)
            is_mutating_subagent = (
                tool_name == "run_workflow"
                or is_swarm_add_post
                or is_swarm_kill_post
                or (tool_name == "invoke_subagent" and sub_type_post not in _NON_MUTATING_SUBAGENT_TYPES)
            )
        if is_mutating_cmd or is_mutating_subagent:
            session["turnMutatingAction"] = True
            changed = True

        # 终端非只读命令或可写子任务返回后，若当前仍有已通过检查、已通过盲审或已建立工作树基线，
        # 则排程锁外复核工作树以检测本次写入造成的源码变更
        if (is_mutating_cmd or is_mutating_subagent) and (
            _has_current_passed_check(session)
            or ((session.get("blindReview") or {}).get("status") == "passed")
            or verification.has_worktree_baseline(session)
        ):
            need_after_tree_check = True
            after_check_guard = _worktree_guard_state(session)

        return changed

    updated_session = update_session(conv_id, _mutate, data_dir=data_dir)
    if need_after_tree_check:
        after_tree = _sample_worktree_unlocked(payload, updated_session, data_dir)

        def _apply_after_tree(current: dict[str, Any]) -> bool:
            # 写回前核对会话版本、调用序号与当前 passed 快照，防止慢扫描/并发同序回调覆盖新状态
            if after_check_guard is None or _worktree_guard_state(current) != after_check_guard:
                return False
            return verification.apply_worktree_check(
                current,
                config,
                after_tree,
                mark_turn_edited=True,
                detect_baseline_mutation=True,
            )

        update_session(conv_id, _apply_after_tree, data_dir=data_dir)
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
    return _maybe_redact_command_output(payload, config, conv_id, tool_name, data_dir)


def _should_skip_repeated_unknown_gap(
    session: dict[str, Any],
    rows: list[dict[str, Any]],
    blocking: list[str],
    carryover_dirty: bool,
) -> tuple[bool, bool]:
    """核对当前阻塞项是否仅含相同 unknown 集合且此前已拉回过，返回 (should_skip, has_unknown)。"""
    has_unknown = any(row["blocking"] and row["status"] == "unknown" for row in rows)
    only_unknown = bool(blocking) and all(
        row["status"] == "unknown" for row in rows if row["blocking"]
    )
    if only_unknown and not carryover_dirty:
        gap_key = fingerprint(f"r{session['revision']}|" + "|".join(sorted(blocking)))
        if session.get("lastUnknownGapKey") == gap_key:
            return True, has_unknown
        session["lastUnknownGapKey"] = gap_key
    return False, has_unknown


def _build_blind_review_pullback_message(review_view: dict[str, Any]) -> str:
    """按完工盲审状态生成对应的拉回提示文案。"""
    r_status = review_view.get("status")
    if r_status == "blocked":
        cnt = int(review_view.get("unresolvedCount") or 0)
        items = review_view.get("unresolvedSummary") or []
        detail = f"（{'；'.join(items[:3])}）" if items else ""
        return (
            f"[AGY Pilot 完工独立盲审 · 未决阻塞] 上次完工盲审报告 {cnt} 项未决问题{detail}，"
            "请先解决未决阻塞项、重跑必需检查并重新执行带结构化结论的完工独立盲审。"
        )
    if r_status == "needs_human_review":
        legacy_tip = "历史布尔标记缺少计划与版本绑定" if review_view.get("legacy") else "上次审查调用缺少结构化通过结论"
        return (
            f"[AGY Pilot 完工独立盲审 · 待人工核对] {legacy_tip}，当前标为待人工核对，不能视为盲审通过。"
            "请补做 1 轮明确标注计划与 Diff 结论（PASS/BLOCKED 与未决项数）的独立盲审，或交由人工核对后再交付。"
        )
    if r_status == "failed":
        return (
            "[AGY Pilot 完工独立盲审 · 审查失败] 上次完工盲审调用未成功完成，请重试 1 轮内置只读 `research` 完工独立盲审并返回明确结论，或说明无法完成的客观原因交由人工核对。"
        )
    if r_status == "stale":
        return (
            "[AGY Pilot 完工独立盲审 · 证据已过期] 源码或计划已变更，旧版盲审结论不再适用于当前版本。"
            "请针对当前版本补做 1 轮内置只读 `research` 完工独立盲审并给出结构化结论。"
        )
    return (
        "[AGY Pilot 完工独立盲审] 已开启批准计划完工独立盲审：请先派发 1 轮内置只读 1× `research` 子 Agent，"
        "对照已批准计划条款与当前 Git Diff 逐条核销防跑偏（优先核查测试断言变更、跨文件引用方、计划遗漏、行为回退与边界风险，并返回明确结论与未决项数），再向用户汇报最终结果。"
    )


def _handle_stop(
    payload: dict[str, Any], config: dict[str, Any], data_dir: Path
) -> dict[str, Any]:
    """在 Agent 准备结束当前回合时，执行安全刹车、反削弱核验、自动重试、交付门禁与独立盲审核验。"""
    conv_id = payload.get("conversationId")
    transcript_path = resolve_transcript_path(payload)
    stop_entry_hint = load_session(conv_id, data_dir=data_dir)
    stop_entry_anchors = _session_active_tx_anchors(stop_entry_hint)
    if detect_subagent_or_swarm_worker(payload, tx_anchors=stop_entry_anchors):
        return {}
    termination_reason = str(payload.get("terminationReason") or "")
    stop_turn_fields = (
        "turnStartedAt", "lastTurnInputHash", "lastTurnInitialSteps", "lastInvocationNum",
        "totalActionCount", "checkSeq", "revision", "sessionLaunchTurn",
    )

    def same_stop_turn(session: dict[str, Any]) -> bool:
        return all(session.get(field) == stop_entry_hint.get(field) for field in stop_turn_fields)

    def set_stop_phase(session: dict[str, Any], phase: str) -> bool:
        return (
            same_stop_turn(session)
            and (phase != "running" or session["sessionAdvice"]["phase"] != "blocked")
            and _set_session_advice_phase(session, phase)
        )

    def record_abnormal_stop(phase: str) -> None:
        if stop_entry_hint.get("lastTurnInputHash"):
            update_session(conv_id, lambda session: set_stop_phase(session, phase), data_dir=data_dir)

    if termination_reason in STOP_ALLOW_REASONS:
        record_abnormal_stop("blocked")
        return {}

    if payload.get("fullyIdle") is False:
        record_abnormal_stop("running")
        return {}

    brakes = inspect_stop_brakes(transcript_path, tx_anchors=stop_entry_anchors)
    # 刹车 1：命中 429 / RESOURCE_EXHAUSTED 限流时立刻放行，绝不火上浇油重试
    if brakes.get("rateLimited"):
        record_abnormal_stop("blocked")
        append_audit("Stop", "allow", "[AGY Pilot 限流刹车] 检测到 429 / RESOURCE_EXHAUSTED，停止自动拉回", conv_id, "", data_dir)
        return {}
    # 刹车 2：原生 /goal 或 /swarm 自治循环活跃时让位，不与宿主抢控制权
    if brakes.get("nativeGoalActive") or brakes.get("nativeSwarmActive"):
        record_abnormal_stop("running")
        return {}

    continuation_active = bool(
        payload.get("continuation_active") or payload.get("continuationActive")
    )
    normal_stop = (
        termination_reason == "NO_TOOL_CALL"
        and payload.get("fullyIdle") is True
        and not continuation_active
        and not payload.get("error")
        and isinstance(payload.get("lastUserInput"), str)
        and _hash_input(payload["lastUserInput"]) == stop_entry_hint.get("lastTurnInputHash")
    )
    max_stop_tree_attempts = 3
    stop_hint_guard: tuple[Any, ...] = ()
    stop_needs_tree = False
    stop_tree_raw: dict[str, Any] = {"status": "none", "kind": "none"}
    attempt = 0
    retry_stop_tree = False
    decision_payload: dict[str, Any] = {}
    audit_reason: str | None = None
    breaker_triggered = False
    any_breaker_triggered = False

    def _mutate(session: dict[str, Any]) -> bool:
        nonlocal decision_payload, audit_reason, breaker_triggered, retry_stop_tree
        matches_stop_turn = same_stop_turn(session)
        decision_payload = {}
        audit_reason = None
        breaker_triggered = False
        retry_stop_tree = False
        # 若当前回合（或连续多个待补回合）的显式 USER_INPUT 行在 Stop 前刚落盘，先补齐边界链并重分账，再回填待对账调用
        caught_up_user_row = False
        stop_pending_k = len(_pending_boundary_chain(session))
        if stop_pending_k > 0 and transcript_path is not None:
            u_rows_stop, _, _ = inspect_wakeup_user_rows(
                transcript_path, tx_anchors=_session_active_tx_anchors(session)
            )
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
        reconciled, breaker_triggered = _reconcile_and_trip(
            session, config, transcript_path, workspace_dir=_workspace_dir_from_payload(payload)
        )
        if caught_up_user_row:
            reconciled = True
        pending_confirm_active = bool(session.get("turnPendingConfirm"))
        if pending_confirm_active:
            u_steps, _, _ = inspect_wakeup_details(
                transcript_path, tx_anchors=_session_active_tx_anchors(session)
            )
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
                if matches_stop_turn:
                    advice = session["sessionAdvice"]
                    advice["turns"] = min(
                        SESSION_ADVICE_TURN_LIMIT,
                        advice["turns"] + sum(step > advice["compactStep"] for step in new_u_steps),
                    )
                reconciled = True
        overrides = session.get("turnOverrides") or {}

        def allow_stop() -> bool:
            """允许结束回合时清除尚未落定的歧义待确认标记；若拉回继续则保留，待后续事件或晚到用户行确认。"""
            last_pullback_action = session.get("lastStopActionCount", -1)
            still_blocked = (
                pending_confirm_active
                or session["sessionAdvice"]["phase"] == "blocked"
                or _plan_locked(session, config)
                or (session.get("circuitBreakerTripped") and _breaker_mode(config) != "off")
                or session.get("pauseRetries")
                or session.get("lastTestPassed") is False
                or bool((session.get("stopSummary") or {}).get("reason"))
                or (last_pullback_action >= 0 and session["totalActionCount"] <= last_pullback_action)
                or (
                    config.get("deliveryTestGate")
                    and (session.get("dirtySinceLastTest") or session.get("compactCarryoverDirty"))
                )
            )
            route_closed = matches_stop_turn and overrides.pop("taskModelTurn", None) is not None
            phase_changed = matches_stop_turn and _set_session_advice_phase(
                session, "idle" if normal_stop and not still_blocked else "blocked"
            )
            learn_marked = False
            if (
                not still_blocked
                and not continuation_active
                and not payload.get("error")
                and bool(session.get("turnSourceEdited") or session.get("editedSourceFiles"))
                and verification.verdict(session) is True
                and (session.get("hadTurnFailureRecovery") or int(session.get("retryCount") or 0) >= 2)
            ):
                if not session.get("learnSuggested") or session.get("hadTurnFailureRecovery"):
                    session["learnSuggested"] = True
                    session["hadTurnFailureRecovery"] = False
                    learn_marked = True
            attached = _attach_stop_receipt_summary(session, config)
            if pending_confirm_active:
                session["turnPendingConfirm"] = False
                session["turnPendingMarks"] = []
                return True
            return reconciled or attached or phase_changed or route_closed or learn_marked

        # 最终复用通过记录前按工作树摘要核对实际文件：
        # 若采样期间或本次延迟补证改变了 revision / checkSeq / worktree / 当前 passed 快照（含同序写回），
        # 绝不拿旧采样覆盖回写；若仍有当前 passed 项则落盘补证后锁外重采，耗尽重试保守标 unstable。
        cur_stop_guard = _worktree_guard_state(session)
        stop_mark_turn_edited = _has_turn_mutation_context(session)
        stop_detect_baseline = bool(session.get("turnMutatingAction"))
        stop_tree_for_review: dict[str, Any] | None = None
        if cur_stop_guard != stop_hint_guard:
            if (
                _has_current_passed_check(session)
                or _has_pending_reconcilable_blind_review(session)
                or ((session.get("blindReview") or {}).get("status") == "passed")
                or (stop_detect_baseline and verification.has_worktree_baseline(session))
            ):
                if attempt + 1 < max_stop_tree_attempts:
                    retry_stop_tree = True
                    return reconciled
                if verification.apply_worktree_check(
                    session,
                    config,
                    {"status": "unstable", "reason": "concurrent_change"},
                    mark_turn_edited=stop_mark_turn_edited,
                    detect_baseline_mutation=stop_detect_baseline,
                    fail_closed_on_unverified=True,
                ):
                    reconciled = True
                stop_tree_for_review = {"status": "unstable", "reason": "concurrent_change"}
        elif stop_needs_tree:
            _record_worktree_sample(session, config, stop_tree_raw)
            if verification.apply_worktree_check(
                session,
                config,
                stop_tree_raw,
                mark_turn_edited=stop_mark_turn_edited,
                detect_baseline_mutation=stop_detect_baseline,
                fail_closed_on_unverified=True,
            ):
                reconciled = True
            stop_tree_for_review = stop_tree_raw

        br_stop_changed, br_stop_unverified = _reconcile_pending_blind_reviews(
            session,
            config,
            transcript_path,
            current_tree=stop_tree_for_review,
            allow_unverified_wait=False,
        )
        if br_stop_changed:
            reconciled = True

        if verification.sync_blind_review_config(session, config):
            reconciled = True
        # 版本跟踪独立于可展示路径。旧会话仍可由可见文件或未验证标记恢复。
        has_unverified_cur_review = bool(
            verification.has_current_unverified_blind_review(session)
            and not session.get("postPlanReviewPrompted")
        )
        has_active_pending_review = bool(
            br_stop_unverified
            or has_unverified_cur_review
            or verification.has_active_pending_blind_review(session)
        )
        has_source_edits = bool(session["turnSourceEdited"] or session["editedSourceFiles"] or session["dirtySinceLastTest"])
        if (overrides.get("isReadOnlyPrompt") or overrides.get("planRequested")) and not has_source_edits and not has_active_pending_review:
            return allow_stop()
        if session["pauseRetries"] or overrides.get("skipTests") or overrides.get("readOnlyOnly"):
            return allow_stop()
        total_actions = int(session.get("totalActionCount") or 0)

        def pull_back(
            reason: str,
            *,
            audit: bool = True,
            audit_text: str | None = None,
            is_retry: bool = False,
        ) -> bool:
            """拉回模型继续处理，并记录本次拉回时的动作数与证据签名供无进展/空转刹车使用（audit_text 仅落盘脱敏短标签）。"""
            nonlocal decision_payload, audit_reason
            session["lastStopActionCount"] = total_actions
            session["lastStopEvidenceSig"] = failure_tracker.evidence_signature(
                session, verification.snapshot(session)
            )
            _bump_runtime_metric(session, config, "pullBacks")
            if is_retry:
                _bump_runtime_metric(session, config, "retries")
            _attach_stop_receipt_summary(session, config)
            if matches_stop_turn:
                _set_session_advice_phase(session, "blocked")
            model_reason = reason
            if _effective_predictions(config, session):
                model_reason = (
                    f"{reason}（仅作补充执行或简要说明；若本回合前一条回复已附带有效「下一条建议」且无需更新，请勿重复总结或再次附带建议。）"
                )
            decision_payload = {"decision": "continue", "reason": model_reason}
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

        # 仅在当前回合确实修改了源码、存在跨 /compact 延续未验证改动、或存在待核销/未通过盲审时继续门禁检查
        if not has_source_edits and not carryover_dirty and not has_active_pending_review:
            return allow_stop()

        effective_max = int(overrides["maxRetries"] if "maxRetries" in overrides else config.get("maxRetries", 3))
        current_retries = int(session.get("retryCount") or 0)
        rows = verification.snapshot(session)
        has_open_gap = bool(
            session.get("lastTestPassed") is False
            or any(row["status"] == "failed" or row.get("priorFailure") or row["blocking"] for row in rows)
            or (config.get("deliveryTestGate") and (session.get("dirtySinceLastTest") or carryover_dirty or verification.verdict(session) is not True))
        )

        # 预算停止控制（仅明确配置正数上限时生效；绝不伪造通过或绕过熔断人工解锁）
        max_tok = int(config.get("maxTurnTokens") or 0)
        if has_open_gap and max_tok > 0 and int(session.get("turnTokensObserved") or 0) >= max_tok:
            session["stopSummary"] = failure_tracker.build_stop_summary(
                session,
                rows,
                "token_budget_exceeded",
                next_step="已达到本轮 Token 预算上限，请核对剩余缺口后由人工决定下一步。",
            )
            reconciled = True
            return allow_stop()

        max_dur = int(config.get("maxTurnDurationSec") or 0)
        turn_started = float(session.get("turnStartedAt") or 0.0)
        if has_open_gap and max_dur > 0 and turn_started > 0 and (time.time() - turn_started) >= max_dur:
            session["stopSummary"] = failure_tracker.build_stop_summary(
                session,
                rows,
                "duration_budget_exceeded",
                next_step="已达到本轮时长预算上限，请核对剩余缺口后由人工决定下一步。",
            )
            reconciled = True
            return allow_stop()

        if current_retries >= effective_max or (continuation_active and effective_max <= 0):
            if has_open_gap:
                session["stopSummary"] = failure_tracker.build_stop_summary(
                    session,
                    rows,
                    "max_retries_reached",
                    next_step="已达到自动重试上限，请结合失败项定位根因或由人工接管。",
                )
                reconciled = True
            return allow_stop()

        # 空转停止控制：已拉回至少一次后，若产生同输入无变化重跑且未产生任何新证据，停止继续空转并说明缺口
        cur_ev_sig = failure_tracker.evidence_signature(session, rows)
        if (
            has_open_gap
            and current_retries >= 1
            and (
                int(session.get("consecutiveNoopRuns") or 0) >= 1
                or (bool(session.get("lastStopEvidenceSig")) and cur_ev_sig == session.get("lastStopEvidenceSig"))
            )
        ):
            _bump_runtime_metric(session, config, "idleLoopStops")
            session["stopSummary"] = failure_tracker.build_stop_summary(
                session,
                rows,
                "idle_loop",
                next_step="检测到同输入无变化重复执行，已停止自动拉回；请定位根因修改代码后重跑。",
            )
            reconciled = True
            return allow_stop()

        blocking = [row["name"] for row in rows if row["blocking"]]
        readable_req = _readable_required_map(config)
        # 3. 最近一次测试失败 -> 拉回自动修复
        if session.get("lastTestPassed") is False or any(
            row["status"] == "failed" or row.get("priorFailure") for row in rows
        ):
            skip_unknown, _ = _should_skip_repeated_unknown_gap(session, rows, blocking, carryover_dirty)
            if skip_unknown:
                return allow_stop()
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
                is_retry=True,
            )

        # 4. 开启交付测试门禁且改完源码（含跨 /compact 延续）后尚未跑通验证 -> 拉回补跑验证
        if config.get("deliveryTestGate") and (
            session.get("dirtySinceLastTest") or carryover_dirty or verification.verdict(session) is not True
        ):
            skip_unknown, has_unknown = _should_skip_repeated_unknown_gap(
                session, rows, blocking, carryover_dirty
            )
            if skip_unknown:
                return allow_stop()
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
            ci_note = (
                f"若宿主无法补证，可在确认同一版本 r{session['revision']} 后附外部测试/CI 证据核实；"
                if has_unknown
                else ""
            )
            return pull_back(
                f"[AGY Pilot 交付测试门禁 {session['retryCount']}/{effective_max}] "
                f"检测到本轮修改了源码但尚未在最终修改后跑通测试验证{model_hint}，"
                f"{cfg_note}{ci_note}请补跑验证或仅简要说明无法执行的客观原因，无需重复输出此前已完整的交付总结。",
                audit_text=(
                    f"[AGY Pilot 交付测试门禁 {session['retryCount']}/{effective_max}] "
                    f"检测到本轮修改了源码但尚未在最终修改后跑通测试验证{audit_hint}，"
                    "请补跑验证或仅简要说明无法执行的客观原因，无需重复输出此前已完整的交付总结。"
                ),
                is_retry=True,
            )

        # 5. 开启完工独立盲审（或任务明确要求复核）且本轮在已批准计划/源码改动下未完成有效盲审 -> 最多补拉 1 次
        review_required = bool(
            (verification.effective_blind_review_enabled(session, config) and session.get("planApproved"))
            or session.get("explicitReviewRequired")
        )
        if (
            review_required
            and (has_source_edits or has_active_pending_review)
            and not overrides.get("skipPlanReview")
            and not overrides.get("noAgents")
        ):
            review_view = verification.blind_review_status(session, config)
            if not review_view.get("verified") and not session.get("postPlanReviewPrompted"):
                redisp_stop = execution_receipt.should_redispatch_execution(
                    session.get("dispatchLedger"),
                    target_digest=verification.current_review_target_digest(session),
                )
                session["postPlanReviewPrompted"] = True
                _bump_runtime_metric(session, config, "blindReviewPrompts")
                msg = _build_blind_review_pullback_message(review_view)
                if not redisp_stop["allowDispatch"]:
                    msg = f"{msg}（恢复动作：{redisp_stop['action']}，请勿重复派发活跃/未知/冲突子代理）"
                return pull_back(msg)

        return allow_stop()

    for attempt in range(max_stop_tree_attempts):
        # 仅在存在源码编辑或已通过检查/待对账检查时于写锁外采样工作树，普通问答不扫描仓库
        stop_hint = load_session(conv_id, data_dir=data_dir)
        stop_hint_guard = _worktree_guard_state(stop_hint)
        stop_needs_tree = bool(
            stop_hint.get("turnSourceEdited")
            or stop_hint.get("editedSourceFiles")
            or stop_hint.get("dirtySinceLastTest")
            or stop_hint.get("pendingReconciles")
            or _has_current_passed_check(stop_hint)
            or _has_pending_reconcilable_blind_review(stop_hint)
            or ((stop_hint.get("blindReview") or {}).get("status") == "passed")
            or (bool(stop_hint.get("turnMutatingAction")) and verification.has_worktree_baseline(stop_hint))
        )
        stop_tree_raw = (
            _sample_worktree_unlocked(payload, stop_hint, data_dir)
            if stop_needs_tree
            else {"status": "none", "kind": "none"}
        )
        retry_stop_tree = False
        update_session(conv_id, _mutate, data_dir=data_dir)
        if breaker_triggered:
            any_breaker_triggered = True
        if not retry_stop_tree:
            break
    if any_breaker_triggered:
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
