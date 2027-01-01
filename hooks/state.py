"""AGY Pilot 本地会话状态机与脱敏审计日志模块（纯本地文件存储）。"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from core.failure_tracker import reset as reset_failures
from core.redaction import command_label, redact, safe_path, safe_project_label
from core.verification import (
    DEFAULT_EVIDENCE_STATS,
    MAX_CHAIN_PASSES,
    MAX_CLAIMED_STEPS,
    MAX_EVIDENCE_LOG,
    MAX_EVIDENCE_FLOOR,
    FLOOR_KINDS,
    MAX_PENDING_RECONCILES,
    MAX_REVISION_STEPS,
    STATES,
    blind_review_status,
    clear_pending_meta,
    compact_blind_review,
    has_pending_checks,
    normalize_artifact_digest,
    normalize_release_commit,
    sanitize_check_scope,
    scope_summary,
    seed_evidence_floor,
    snapshot,
    verdict,
)
from hooks.config import atomic_write_json, file_lock, load_config, resolve_data_dir


def _lazy_compact_snapshot(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.worktree import compact_snapshot  # noqa: PLC0415

    return compact_snapshot(raw)


def _lazy_sanitize_diagnostics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.diagnostics import sanitize_diagnostics  # noqa: PLC0415

    return sanitize_diagnostics(raw)


def _lazy_sanitize_diagnostic_history(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        return []
    from core.diagnostics import sanitize_diagnostic_history  # noqa: PLC0415

    return sanitize_diagnostic_history(raw)


def _lazy_sanitize_execution_receipts(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        return []
    from core.execution_receipt import sanitize_execution_receipts  # noqa: PLC0415

    return sanitize_execution_receipts(raw)


def _lazy_sanitize_dispatch_ledger(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_dispatch_ledger  # noqa: PLC0415

    return sanitize_dispatch_ledger(raw)


def _lazy_sanitize_reuse_advice(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_reuse_advice  # noqa: PLC0415

    return sanitize_reuse_advice(raw)


def _lazy_sanitize_build_identity(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_build_identity  # noqa: PLC0415

    return sanitize_build_identity(raw)


def _lazy_sanitize_receipt_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_receipt_summary  # noqa: PLC0415

    return sanitize_receipt_summary(raw)


def _lazy_build_revision_diagnostics(session: dict[str, Any]) -> dict[str, Any]:
    from core.diagnostics import build_revision_diagnostics  # noqa: PLC0415

    return build_revision_diagnostics(session)

MAX_AUDIT_LINES = 100
SESSION_TTL_SECONDS = 7 * 24 * 3600
# 待对账非只读普通命令队列上限（独立于检查队列，静默 FIFO 淘汰，绝不触发检查溢出阻塞）
MAX_PENDING_PLAIN = 16
# 非只读普通命令启动顺序表上限（PreToolUse 占位 seq，独立于 calls 与检查表，静默 FIFO 淘汰）
MAX_PLAIN_CALL_ORDER = 64
# 上一回合脱敏失败流水快照上限（向后兼容镜像）
MAX_PRIOR_OUTCOMES = 16
# 历史回合分桶熔断流水上限（死回合自动保持精简，活跃在途回合最多保留 64 轮防漏熔断）
MAX_PRIOR_TURNS = 64
# 结构化终态取消记录上限（检查命令优先保留，普通命令取消绝不挤出检查命令取消记录）
MAX_CANCELLED_ENTRIES = 256

DEFAULT_HOST_PAYLOAD_STATS: dict[str, int] = {
    "runCommandTotal": 0,
    "withStepIdx": 0,
    "withoutStepIdx": 0,
    "withCallId": 0,
    "withError": 0,
    "withExitCode": 0,
}

# P1 脱敏运行开销指标（仅非负计次与毫秒样本，绝不保存源码、日志、凭据、提示词或内部推理）
MAX_WORKTREE_LATENCY_SAMPLES = 64
DEFAULT_RUNTIME_METRICS: dict[str, Any] = {
    "toolCalls": 0,
    "duplicateCalls": 0,
    "retries": 0,
    "pullBacks": 0,
    "humanConfirmations": 0,
    "quotaConfirmPrompts": 0,
    "subagentDispatches": 0,
    "turnSubagentDispatches": 0,
    "blindReviewDispatches": 0,
    "blindReviewPrompts": 0,
    "reconcileAttempts": 0,
    "reconcileSuccesses": 0,
    "worktreeSamplesMs": [],
    "tokensObserved": None,
    "tokenSamples": 0,
    "tokenMissingSamples": 0,
    "idleLoopStops": 0,
}

SESSION_ADVICE_TURN_LIMIT = 65_535
_DEFAULT_SESSION_ADVICE = {
    "turns": 0,
    "intent": "general",
    "phase": "running",
    "lastLongNoticeTurn": 0,
    "compactStep": -1,
}


DEFAULT_SESSION: dict[str, Any] = {
    "conversationId": "default",
    "updatedAt": 0.0,
    "revision": 0,
    # 最近一次源码修改时的 transcript 步号水位及其对应版本（-1 表示未知），用于后台任务归属判定
    "revisionStep": -1,
    "revisionStepRev": -1,
    # 按源码版本号记录的步号水位（str(revision) -> step），用于步号版本归属与区间约束
    "revisionSteps": {},
    # 源码修改调用自身显式携带的 stepIdx（str(revision) -> step），用于阻止同规划步旧测试误认证新版本
    "revisionEditSteps": {},
    # 会话内单调递增的检查序号，禁止延迟回填的旧结果覆盖更新的同版本证据
    "checkSeq": 0,
    # 调用级待对账队列：每次结果未知的可靠调用独立一条，按 seq 顺序结算
    "pendingReconciles": [],
    # 待对账队列超上限发生淘汰的次数（只读诊断计数，溢出时对应检查项保守保持 unknown）
    "pendingQueueOverflows": 0,
    # 已被调用认领的 transcript 结果行步号，防止旧版本结果被新版本重跑复用
    "claimedSteps": [],
    # 最近一次计入失败计数 / 清零计数的调用序号，保证延迟回填按执行顺序计数
    "lastFailSeq": 0,
    "lastPassSeq": 0,
    # 脱敏结算流水（最多 64 条），供乱序回填时按 seq 顺序重放失败与熔断计数
    "outcomeLog": [],
    # 当前回合结算流水是否曾发生容量裁剪（裁剪后禁止仅凭乱序插入自动解除熔断）
    "outcomeTrimmed": False,
    # 上一回合脱敏结算流水快照（兼容镜像，最多 16 条）
    "priorTurnOutcomes": [],
    # 按回合分桶的历史脱敏结算流水（最多 8 个历史回合，各自维护边界、流水与独立熔断状态）
    "priorTurns": [],
    # 无流水预置/旧版会话保留的粘性熔断标记（仅在明确解锁时清除）
    "breakerSticky": False,
    # 待对账非只读普通命令队列（独立于 pendingReconciles，仅用于真实宿主晚落盘时的失败与熔断回填，最多 16 条）
    "pendingPlainOutcomes": [],
    # 非只读普通命令启动顺序表（eventKey -> {"rev": int, "seq": int, "step"?: int}，独立于 calls，最多 64 条）
    "plainCallOrder": {},
    # 脱敏证据账本（最多 128 条，FIFO），供撤销或冲突改判时按 (rev, seq) 全序重算检查状态
    "evidenceLog": [],
    # 账本外证据水位（检查键 -> 最新已淘汰/迁移证据，最多 192 条），撤销重算时与账本共同按 (rev, seq) 比较
    "evidenceFloor": {},
    # 水位表溢出、状态降级或旧会话检查表曾满载时为 True：撤销重算一律保守，绝不恢复通过
    "evidenceTruncated": False,
    # 会话执行目录锚点的单向脱敏指纹（优先工作区根路径，缺省取首次 cwd），用于隔离不同执行目录的同名检查
    "scopeAnchor": "",
    # 锚点来源分级：""（未设或旧会话）、"cwd"（临时目录，无证据前可升格为工作区根）、"ws"（已确认工作区根，永久锁定）
    "scopeAnchorSource": "",
    # 脱敏后的工作区/项目短名（仅目录基名，多工作区记为 "projA +N"，不存完整绝对路径）
    "projectName": "",
    "checks": {},
    "checksOverflow": False,
    # 同一组合检查最近一次完整通过的版本与序号（comboKey -> {"rev": int, "seq": int}），供乱序组合失败判定
    "chainPasses": {},
    "requiredChecks": {},
    "pendingChecks": {},
    # 进行中调用的身份表（fingerprint(callId) -> {"rev": int, "seq": int}），确保同一次调用共享版本与序号
    "calls": {},
    # 调用表达到上限被迫淘汰的在途检查调用指纹（最多 64 条）及溢出计次，确保丢失身份时保守不认证新版本
    "evictedCalls": [],
    "callsOverflows": 0,
    # 已结算调用的脱敏摘要（eventKey -> {"rev": int, "seq": int, "ok": bool}），供冲突终态回调撤销认证
    "settledCalls": {},
    "recentCalls": [],
    # 已取消、被硬拒绝或冲突改判的调用键（最多 256 条，向后兼容旧版去重列表）
    "cancelledCalls": [],
    # 旧版（含经中间版本升级）cancelledCalls 是否已完整补迁入受检查池保护的 legacy 结构化条目
    "cancelledCallsMigrated": False,
    # 结构化终态取消/拒执行记录（含 hasId/isCheck/step/cmdHash/dirFp，区分独立 ID 与匿名调用，检查取消优先保留）
    "cancelledEntries": [],
    # 检查取消记录是否发生过容量溢出，以及被淘汰检查取消的最大步号（溢出时保守阻断无 PreToolUse 迟到成功）
    "cancelledCheckOverflow": False,
    "cancelledEvictedMaxStep": None,
    "lastFailureKey": "",
    "failureKind": "",
    "repeatedFailures": 0,
    "lastPatchKey": "",
    "repeatedPatches": 0,
    "lastCheckRunSig": "",
    "consecutiveNoopRuns": 0,
    "lastStopEvidenceSig": "",
    "turnStartedAt": 0.0,
    "turnTokensObserved": 0,
    "turnSubagentCount": 0,
    "stopSummary": {},
    "stateRecovered": False,
    "pauseRetries": False,
    "pauseRetriesStep": None,
    "pauseRetriesSeq": 0,
    "assertionFindings": [],
    "lastRoute": "",
    "editedSourceFiles": [],
    "turnSourceEdited": False,
    "turnMutatingAction": False,
    "hasHiddenEdits": False,
    "dirtySinceLastTest": False,
    "lastTestPassed": None,
    "lastTestCmd": "",
    "consecutiveCmdFailures": 0,
    "editFailCycles": 0,
    "retryCount": 0,
    "planLockActive": False,
    "planApproved": False,
    "circuitBreakerTripped": False,
    "breakerPrompted": False,
    "breakerAskTriggered": False,
    "pendingBreakerUnlockCallIds": [],
    "turnOverrides": {},
    "lastTurnInputHash": "",
    "lastTurnInitialSteps": None,
    "lastInvocationNum": None,
    # 最近一次已消费的显式用户输入步号，用于结合 transcript 区分同文案新回合与系统异步唤醒
    "lastUserInputStep": None,
    # 当前已确认回合的显式用户输入步号与调用序号边界，用于阻止旧轮迟到失败混入新轮计数
    "turnStartStep": None,
    "turnStartSeq": 0,
    # 因输入文本变化已启动新回合但对应显式 USER_INPUT 行尚未落盘，待补齐步号避免二次重置
    "userRowPending": False,
    # 同文案且调用序号重启时日志既无新 USER_INPUT 也无新 SYSTEM_MESSAGE，暂保留编辑等待后续事件确认
    "turnPendingConfirm": False,
    # 进入歧义待确认状态时的调用序号水位：确认新回合后，序号更大的无步号结算视为本回合
    "turnPendingSeq": 0,
    # 同一起点的编辑序号水位：确认新回合后，编辑序号更大的无步号编辑视为本回合
    "turnPendingEditSeq": 0,
    # 待确认/等待用户行期间记录的候选重启边界（最多 8 条：init/seq/editSeq/tripped），按晚到用户行步号精确归属
    "turnPendingMarks": [],
    # 会话内单调递增的无步号编辑序号，以及本回合无步号编辑的序号映射（安全路径或 "__hidden__" -> editSeq，最多 64 条）
    "editSeq": 0,
    "turnEditOrder": {},
    # 本回合每次源码修改对应的最近编辑步号（安全路径或 "__hidden__" -> stepIdx，最多 64 条），供晚落盘回溯重置
    "turnEditSteps": {},
    "sessionPredictionsOverride": None,
    "sessionQuotaSaverOverride": None,
    "lastInjectedPolicyKey": "",
    "lastInjectedLockKey": "",
    "lastModelName": "",
    # v1.3.0 确定性反削弱断言、无进展刹车、独立盲审与跨 compact 门禁延续状态
    "testWeakeningEvents": [],
    "testWeakeningPrompted": False,
    "totalActionCount": 0,
    "lastStopActionCount": -1,
    "postPlanReviewDone": False,
    "postPlanReviewPrompted": False,
    "planSeq": 0,
    "planId": "",
    "explicitReviewRequired": False,
    "reviewSeq": 0,
    "pendingBlindReviews": {},
    "blindReview": {},
    "authorizedDelegationScopes": [],
    "pendingDelegationScopes": {},
    "compactCarryoverDirty": False,
    "sessionAdvice": _DEFAULT_SESSION_ADVICE,
    "sessionLaunchTurn": "",
    # 会话级累计状态（不随新一轮用户消息重置，供交接卡与跨轮复盘使用）
    "sessionEditedFiles": [],
    "sessionLastTestCmd": "",
    "sessionLastTestPassed": None,
    "sessionDirtySinceLastTest": False,
    "sessionExternalOnlyDirty": False,
    # 只读脱敏诊断：统计 run_command 宿主回调的字段完整性（仅计次，不保存任何内容）
    "hostPayloadStats": DEFAULT_HOST_PAYLOAD_STATS.copy(),
    # 独立脱敏证据计次：缺回执、补证成功/失败、确认失败与工作树快照超限
    "evidenceStats": DEFAULT_EVIDENCE_STATS.copy(),
    # P1 脱敏运行指标：调用、重试、确认、盲审、补证、摘要耗时与可获 Token 样本数
    "runtimeMetrics": DEFAULT_RUNTIME_METRICS.copy(),
    # 最近一次已提示的纯 unknown 缺口签名（避免相同缺口重复拉回）
    "lastUnknownGapKey": "",
    # 最近一次观测到的工作树脱敏摘要（仅含指纹、状态、原因码与时间戳，不含正文与路径）
    "worktree": {},
    # P1 A4.2 三层验收范围脱敏配置、发布输入变动、独立当前发布目标与远端发布证据绑定
    "scopeConfig": {},
    "releaseInputsChanged": [],
    "releaseTarget": {},
    "releaseEvidence": {},
    # 新 P0 阶段 1 诊断与失败归因（仅记录事实与独立推测，不改变通过规则，兼容旧会话缺省）
    "diagnostics": {},
    "diagnosticHistory": [],
    # 新 P0 阶段 2 证据身份、独立执行记录、派发恢复账本与并行复用建议（暂不跳过任何检查，兼容旧会话缺省）
    "executionReceipts": [],
    "dispatchLedger": {},
    "reuseAdvice": {},
    "buildIdentity": {},
    # 排坑/熔断恢复并验绿后置位，驱动面板与预测提醒 /learn；使用 /learn 或忽略后清零
    "learnSuggested": False,
    "hadTurnFailureRecovery": False,
}


_CONTAINER_FIELDS = tuple(k for k, v in DEFAULT_SESSION.items() if isinstance(v, (list, dict)))


def _new_session(safe_id: str) -> dict:
    """默认状态只含标量和空容器，按会话隔离可变字段。"""
    session = DEFAULT_SESSION.copy()
    session["conversationId"] = safe_id
    for key in _CONTAINER_FIELDS:
        val = DEFAULT_SESSION[key]
        if key == "runtimeMetrics":
            rm = val.copy()
            rm["worktreeSamplesMs"] = []
            session[key] = rm
        else:
            session[key] = val.copy()
    return session


def sanitize_conv_id(conv_id: str | None) -> str:
    """清洗会话 ID，仅保留安全字符以防止路径穿越。"""
    raw = str(conv_id or "default").strip()
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "_", raw)
    return cleaned[:80] or "default"


def _session_path(data_dir: Path, conv_id: str) -> Path:
    """获取指定会话状态文件的安全路径。"""
    sessions_dir = data_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    return sessions_dir / f"{sanitize_conv_id(conv_id)}.json"


def _session_lock_path(data_dir: Path, conv_id: str) -> Path:
    """获取单个会话的锁文件路径。"""
    sessions_dir = data_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    return sessions_dir / f".{sanitize_conv_id(conv_id)}.lock"


def _sanitize_state(session: dict) -> None:
    raw_advice = session.get("sessionAdvice")
    advice = _DEFAULT_SESSION_ADVICE.copy()
    if isinstance(raw_advice, dict):
        for field, allowed in (
            ("intent", ("continue", "new", "stage", "general")),
            ("phase", ("running", "idle", "blocked")),
        ):
            value = raw_advice.get(field)
            if isinstance(value, str) and value in allowed:
                advice[field] = value
        for field, maximum in (
            ("turns", SESSION_ADVICE_TURN_LIMIT),
            ("lastLongNoticeTurn", SESSION_ADVICE_TURN_LIMIT),
            ("compactStep", 2**31 - 1),
        ):
            value = raw_advice.get(field)
            if type(value) is int and 0 <= value <= maximum:
                advice[field] = value
        advice["lastLongNoticeTurn"] = min(advice["lastLongNoticeTurn"], advice["turns"])
    session["sessionAdvice"] = advice
    launch_turn = session.get("sessionLaunchTurn")
    if not isinstance(launch_turn, str) or not re.fullmatch(r"[0-9a-f]{32}", launch_turn):
        if launch_turn != "":
            session["stateRecovered"] = True
        session["sessionLaunchTurn"] = ""
    session["projectName"] = safe_project_label(session.get("projectName", ""))
    for key in ("lastTestCmd", "sessionLastTestCmd"):
        session[key] = command_label(session.get(key, ""))
    for key in ("editedSourceFiles", "sessionEditedFiles"):
        paths = session.get(key, [])
        session[key] = [p for p in paths if isinstance(p, str) and safe_path(p)]
        if len(session[key]) < len(paths):
            session["hasHiddenEdits"] = True
            if key == "editedSourceFiles":
                session["turnSourceEdited"] = True
    raw_edit_steps = session.get("turnEditSteps")
    if isinstance(raw_edit_steps, dict):
        clean_edit_steps: dict[str, int] = {}
        for p, s in raw_edit_steps.items():
            if not (isinstance(p, str) and p and type(s) is int):
                continue
            target_k = p if (p == "__hidden__" or safe_path(p)) else "__hidden__"
            if target_k == "__hidden__" and p != "__hidden__":
                session["hasHiddenEdits"] = True
                session["turnSourceEdited"] = True
            prev_s = clean_edit_steps.get(target_k)
            if prev_s is None or s > prev_s:
                clean_edit_steps[target_k] = s
        if len(clean_edit_steps) > 64:
            ordered_steps = sorted(clean_edit_steps.items(), key=lambda kv: kv[1])[-64:]
            clean_edit_steps = dict(ordered_steps)
        session["turnEditSteps"] = clean_edit_steps
    for key in ("testWeakeningEvents", "assertionFindings"):
        for finding in session.get(key, []):
            if isinstance(finding, dict) and isinstance(finding.get("files"), list):
                finding["files"] = [f for f in finding["files"] if isinstance(f, str) and safe_path(f)]
    for flag in ("learnSuggested", "hadTurnFailureRecovery"):
        session[flag] = session[flag] if isinstance(session.get(flag), bool) else False
    _sanitize_release_fields(session)


def _sanitize_release_binding_dict(raw: Any, *, include_evidence_meta: bool) -> dict[str, Any]:
    """清洗 releaseTarget / releaseEvidence：仅落盘脱敏完整提交哈希或 SHA-256 摘要，非法值绝不留原文。"""
    if not isinstance(raw, dict) or not raw:
        return {}
    clean: dict[str, Any] = {}
    invalid = bool(raw.get("invalidBinding") is True)
    if include_evidence_meta:
        st = raw.get("status")
        if isinstance(st, str) and st in ("passed", "failed", "unknown"):
            clean["status"] = st
        src = raw.get("source")
        if isinstance(src, str) and src.strip():
            safe_src = re.sub(r"[^a-zA-Z0-9_.:/-]+", "_", src.strip())[:48]
            if safe_src:
                clean["source"] = safe_src
        checked_at = raw.get("checkedAt")
        if type(checked_at) is int and checked_at >= 0:
            clean["checkedAt"] = checked_at
        if raw.get("staleByInputs") is True:
            clean["staleByInputs"] = True
    rev = raw.get("revision")
    if type(rev) is int and rev >= 0:
        clean["revision"] = rev
    raw_commit = raw.get("commit")
    if raw_commit is not None and not (isinstance(raw_commit, str) and not raw_commit.strip()):
        norm_commit = normalize_release_commit(raw_commit)
        if norm_commit:
            clean["commit"] = norm_commit
        else:
            invalid = True
    raw_artifact = raw.get("artifactDigest")
    if raw_artifact is not None and not (isinstance(raw_artifact, str) and not raw_artifact.strip()):
        norm_artifact = normalize_artifact_digest(raw_artifact)
        if norm_artifact:
            clean["artifactDigest"] = norm_artifact
        else:
            invalid = True
    if invalid:
        clean["invalidBinding"] = True
    return clean


def _sanitize_release_fields(session: dict[str, Any]) -> None:
    raw_rel_in = session.get("releaseInputsChanged")
    if isinstance(raw_rel_in, list):
        session["releaseInputsChanged"] = [
            str(x).strip()[:80] for x in raw_rel_in if isinstance(x, str) and x.strip() and safe_path(x)
        ][-32:]
    else:
        session["releaseInputsChanged"] = []
    session["releaseTarget"] = _sanitize_release_binding_dict(
        session.get("releaseTarget"),
        include_evidence_meta=False,
    )
    session["releaseEvidence"] = _sanitize_release_binding_dict(
        session.get("releaseEvidence"),
        include_evidence_meta=True,
    )


def _copy_opt_int(src: dict[str, Any], dst: dict[str, Any], key: str, session: dict[str, Any]) -> None:
    """按原语义校验并复制可选整型字段，非法类型仅标记 stateRecovered。"""
    if key not in src:
        return
    if type(src[key]) is int:
        dst[key] = src[key]
    else:
        session["stateRecovered"] = True


def _copy_opt_pos_sub(src: dict[str, Any], dst: dict[str, Any], session: dict[str, Any]) -> None:
    """按原语义校验并复制可选非负 sub 序号（仅 > 0 时写入），非法类型或负值标记 stateRecovered。"""
    if "sub" not in src:
        return
    val = src["sub"]
    if type(val) is int and val >= 0:
        if val > 0:
            dst["sub"] = val
    else:
        session["stateRecovered"] = True


def _copy_opt_true_bool(src: dict[str, Any], dst: dict[str, Any], key: str, session: dict[str, Any]) -> None:
    """按原语义校验并复制可选布尔标志（仅 True 时写入），非 bool 标记 stateRecovered。"""
    if key not in src:
        return
    val = src[key]
    if type(val) is bool:
        if val:
            dst[key] = True
    else:
        session["stateRecovered"] = True


def _copy_opt_nonempty_str(
    src: dict[str, Any], dst: dict[str, Any], key: str, limit: int, session: dict[str, Any]
) -> None:
    """按原语义校验并截断复制可选非空字符串（空串或非字符串均标记 stateRecovered）。"""
    if key not in src:
        return
    val = src[key]
    if isinstance(val, str) and val:
        dst[key] = val[:limit]
    else:
        session["stateRecovered"] = True


def _copy_opt_bounded_str(
    src: dict[str, Any], dst: dict[str, Any], key: str, limit: int, session: dict[str, Any]
) -> None:
    """按原语义校验长度受限的可选字符串（空串忽略，超长或非字符串标记 stateRecovered）。"""
    if key not in src:
        return
    val = src[key]
    if isinstance(val, str) and len(val) <= limit:
        if val:
            dst[key] = val
    else:
        session["stateRecovered"] = True


def _sanitize_checks(session: dict[str, Any]) -> None:
    """净化检查项字典及其延迟对账可选元数据。"""
    for key, check in list(session["checks"].items()):
        if not (isinstance(check, dict) and isinstance(check.get("name"), str)
                and type(check.get("revision")) is int and isinstance(check.get("status"), str)
                and check["status"] in STATES and (check.get("exitCode") is None or type(check["exitCode"]) is int)):
            del session["checks"][key]
            session["checksOverflow"] = True
            session["stateRecovered"] = True
        else:
            check["name"] = command_label(check["name"])
            # 净化延迟对账可选元数据（类型非法时仅剔除辅助键，避免误判会话损坏）
            for int_key in ("pendingStep", "pendingMinStep", "pendingRevision",
                            "pendingLaunchFloor", "pendingSeq", "seq", "sub", "step", "startStep", "treeCheckedAt", "checkedAt"):
                if int_key in check and (type(check[int_key]) is not int or (int_key in ("sub", "treeCheckedAt", "checkedAt") and check[int_key] < 0)):
                    del check[int_key]
            for str_key in ("pendingCallId", "pendingCmdHash", "source", "reason", "treeDigest", "treeScope", "treeStatus", "semKey"):
                if str_key in check and not isinstance(check[str_key], str):
                    del check[str_key]
            if "checkScope" in check:
                clean_sc = sanitize_check_scope(check.get("checkScope"))
                if clean_sc:
                    check["checkScope"] = clean_sc
                else:
                    del check["checkScope"]
            if "unverifiedLaunch" in check and check["unverifiedLaunch"] is not True:
                del check["unverifiedLaunch"]
                session["stateRecovered"] = True
            if "hardBlock" in check:
                if check["status"] == "unknown":
                    if type(check["hardBlock"]) is not bool:
                        # Fail-closed：unknown 条目的 hardBlock 遭损坏或篡改时强制置 True，绝不降级放行
                        check["hardBlock"] = True
                        session["stateRecovered"] = True
                    elif not check["hardBlock"]:
                        del check["hardBlock"]
                else:
                    if check["hardBlock"] is not False:
                        session["stateRecovered"] = True
                    del check["hardBlock"]
            if "pendingMembers" in check:
                raw_members = check["pendingMembers"]
                if isinstance(raw_members, list) and all(
                    isinstance(m, list) and len(m) == 2
                    and isinstance(m[0], str) and isinstance(m[1], str)
                    for m in raw_members
                ):
                    check["pendingMembers"] = [[m[0], command_label(m[1])] for m in raw_members]
                else:
                    del check["pendingMembers"]


def _sanitize_call_ledgers(session: dict[str, Any]) -> None:
    """净化 calls、settledCalls 与 chainPasses 三个调用级台账。"""
    raw_calls = session.get("calls")
    if isinstance(raw_calls, dict):
        clean_calls: dict[str, dict[str, Any]] = {}
        for k, v in list(raw_calls.items())[-128:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int):
                entry: dict[str, Any] = {"rev": v["rev"], "seq": v["seq"]}
                if "ckey" in v:
                    if isinstance(v["ckey"], str):
                        if v["ckey"]:
                            entry["ckey"] = v["ckey"][:64]
                    else:
                        session["stateRecovered"] = True
                if "mkeys" in v:
                    raw_mk = v["mkeys"]
                    if isinstance(raw_mk, list) and all(isinstance(mk, str) for mk in raw_mk):
                        if raw_mk:
                            entry["mkeys"] = [mk[:64] for mk in raw_mk[:32]]
                    else:
                        session["stateRecovered"] = True
                if "mpairs" in v:
                    raw_mp = v["mpairs"]
                    if isinstance(raw_mp, list) and all(
                        isinstance(m, list) and len(m) == 2
                        and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                        for m in raw_mp
                    ):
                        if raw_mp:
                            entry["mpairs"] = [[m[0][:64], command_label(m[1])[:120]] for m in raw_mp[:32]]
                    else:
                        session["stateRecovered"] = True
                if "label" in v:
                    if isinstance(v["label"], str):
                        if v["label"]:
                            entry["label"] = command_label(v["label"])[:120]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_int(v, entry, "step", session)
                _copy_opt_int(v, entry, "startStep", session)
                _copy_opt_bounded_str(v, entry, "cmdHash", 64, session)
                _copy_opt_bounded_str(v, entry, "dirFp", 64, session)
                _copy_opt_bounded_str(v, entry, "planId", 32, session)
                _copy_opt_true_bool(v, entry, "planBound", session)
                _copy_opt_true_bool(v, entry, "anon", session)
                _copy_opt_true_bool(v, entry, "unverifiedRev", session)
                _copy_opt_true_bool(v, entry, "unverifiedLaunch", session)
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(v, entry, session)
                if "startTree" in v:
                    clean_st = _lazy_compact_snapshot(v["startTree"])
                    if clean_st:
                        entry["startTree"] = clean_st
                if "buildIdentity" in v:
                    clean_bi = _lazy_sanitize_build_identity(v["buildIdentity"])
                    if clean_bi:
                        entry["buildIdentity"] = clean_bi
                if "txPos" in v:
                    clean_tp = _clean_tx_pos(v["txPos"])
                    if clean_tp:
                        entry["txPos"] = clean_tp
                clean_calls[k] = entry
            else:
                session["stateRecovered"] = True
        session["calls"] = clean_calls
    else:
        session["calls"] = {}
        session["stateRecovered"] = True
    raw_settled = session.get("settledCalls")
    if isinstance(raw_settled, dict):
        clean_settled: dict[str, dict[str, Any]] = {}
        for k, v in list(raw_settled.items())[-MAX_EVIDENCE_FLOOR:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int
                    and type(v.get("ok")) is bool):
                entry: dict[str, Any] = {"rev": v["rev"], "seq": v["seq"], "ok": v["ok"]}
                raw_key = v.get("key", "")
                raw_label = v.get("label", "")
                raw_members = v.get("members", [])
                if isinstance(raw_key, str):
                    entry["key"] = raw_key[:64]
                else:
                    entry["key"] = ""
                    session["stateRecovered"] = True
                if isinstance(raw_label, str):
                    entry["label"] = command_label(raw_label)[:120]
                else:
                    entry["label"] = ""
                    session["stateRecovered"] = True
                if isinstance(raw_members, list) and all(isinstance(mk, str) for mk in raw_members):
                    entry["members"] = [mk[:64] for mk in raw_members[:32]]
                else:
                    entry["members"] = []
                    session["stateRecovered"] = True
                if "prior" in v:
                    raw_prior = v["prior"]
                    if isinstance(raw_prior, dict):
                        clean_prior: dict[str, dict[str, Any]] = {}
                        for pk, pv in list(raw_prior.items())[:8]:
                            if (isinstance(pk, str) and pk and isinstance(pv, dict)
                                    and type(pv.get("rev")) is int and type(pv.get("seq")) is int
                                    and isinstance(pv.get("status"), str) and pv["status"] in STATES
                                    and (pv.get("exitCode") is None or type(pv.get("exitCode")) is int)
                                    and isinstance(pv.get("name", ""), str)):
                                clean_prior[pk[:64]] = {
                                    "rev": pv["rev"],
                                    "seq": pv["seq"],
                                    "status": pv["status"],
                                    "exitCode": pv.get("exitCode"),
                                    "name": command_label(pv.get("name", ""))[:120],
                                }
                            else:
                                session["stateRecovered"] = True
                        if clean_prior:
                            entry["prior"] = clean_prior
                    else:
                        session["stateRecovered"] = True
                if "priorChainPass" in v:
                    raw_cp = v["priorChainPass"]
                    if (isinstance(raw_cp, dict) and type(raw_cp.get("rev")) is int
                            and type(raw_cp.get("seq")) is int):
                        entry["priorChainPass"] = {"rev": raw_cp["rev"], "seq": raw_cp["seq"]}
                    else:
                        session["stateRecovered"] = True
                _copy_opt_int(v, entry, "step", session)
                _copy_opt_int(v, entry, "startStep", session)
                _copy_opt_true_bool(v, entry, "anon", session)
                _copy_opt_true_bool(v, entry, "unverifiedLaunch", session)
                _copy_opt_bounded_str(v, entry, "dirFp", 64, session)
                _copy_opt_bounded_str(v, entry, "cmdHash", 64, session)
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(v, entry, session)
                if "txPos" in v:
                    clean_tp = _clean_tx_pos(v.get("txPos"))
                    if clean_tp:
                        entry["txPos"] = clean_tp
                clean_settled[k] = entry
            else:
                session["stateRecovered"] = True
        session["settledCalls"] = clean_settled
    else:
        session["settledCalls"] = {}
        session["stateRecovered"] = True
    raw_chain_passes = session.get("chainPasses")
    if isinstance(raw_chain_passes, dict):
        clean_chain_passes: dict[str, dict[str, int]] = {}
        for k, v in list(raw_chain_passes.items())[-MAX_CHAIN_PASSES:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int):
                cp_item: dict[str, int] = {"rev": v["rev"], "seq": v["seq"]}
                _copy_opt_pos_sub(v, cp_item, session)
                clean_chain_passes[k] = cp_item
            else:
                session["stateRecovered"] = True
        session["chainPasses"] = clean_chain_passes
    else:
        session["chainPasses"] = {}
        session["stateRecovered"] = True


def _sanitize_cancelled_and_turn_records(session: dict[str, Any], data: dict[str, Any]) -> None:
    """净化计数器、取消记录迁移池、轮次边界、普通调用序与项目锚点字段。"""
    for counter_key in (
        "pendingQueueOverflows",
        "callsOverflows",
        "turnPendingSeq",
        "turnPendingEditSeq",
        "editSeq",
    ):
        if session.get(counter_key, 0) < 0:
            session[counter_key] = 0
            session["stateRecovered"] = True
    raw_order = session.get("turnEditOrder")
    if isinstance(raw_order, dict):
        clean_order = {
            k: v for k, v in raw_order.items()
            if isinstance(k, str) and k and type(v) is int and v >= 0 and (k == "__hidden__" or safe_path(k))
        }
        if len(clean_order) != len(raw_order):
            session["stateRecovered"] = True
        session["turnEditOrder"] = dict(sorted(clean_order.items(), key=lambda kv: kv[1])[-64:])
    else:
        session["turnEditOrder"] = {}
        session["stateRecovered"] = True
    for list_key, cap in (("evictedCalls", 64), ("cancelledCalls", 256)):
        raw_ids = session.get(list_key)
        if isinstance(raw_ids, list):
            clean_ids = [k for k in raw_ids if isinstance(k, str) and k and len(k) <= 64]
            if len(clean_ids) != len(raw_ids):
                session["stateRecovered"] = True
            session[list_key] = clean_ids[-cap:]
        else:
            session[list_key] = []
            session["stateRecovered"] = True
    raw_c_entries = session.get("cancelledEntries")
    had_raw_c_entries = "cancelledEntries" in data and isinstance(data.get("cancelledEntries"), list)
    had_migrated_flag = data.get("cancelledCallsMigrated") is True
    if isinstance(raw_c_entries, list):
        clean_c_entries: list[dict[str, Any]] = []
        for item in raw_c_entries:
            if (
                isinstance(item, dict)
                and isinstance(item.get("ekey"), str) and item["ekey"] and len(item["ekey"]) <= 64
                and type(item.get("hasId", True)) is bool
                and type(item.get("isCheck", False)) is bool
                and type(item.get("legacy", False)) is bool
                and (item.get("count") is None or (type(item.get("count")) is int and item["count"] >= 1))
                and (item.get("step") is None or type(item.get("step")) is int)
                and (item.get("plannerStep") is None or type(item.get("plannerStep")) is int)
                and isinstance(item.get("cmdHash", ""), str) and len(item.get("cmdHash", "")) <= 64
                and isinstance(item.get("dirFp", ""), str) and len(item.get("dirFp", "")) <= 64
            ):
                ce: dict[str, Any] = {
                    "ekey": item["ekey"],
                    "hasId": bool(item.get("hasId", True)),
                    "isCheck": bool(item.get("isCheck", False)),
                }
                if item.get("legacy") is True:
                    ce["legacy"] = True
                if type(item.get("count")) is int and item["count"] > 1:
                    ce["count"] = item["count"]
                if type(item.get("step")) is int:
                    ce["step"] = item["step"]
                if type(item.get("plannerStep")) is int:
                    ce["plannerStep"] = item["plannerStep"]
                if item.get("cmdHash"):
                    ce["cmdHash"] = item["cmdHash"]
                if item.get("dirFp"):
                    ce["dirFp"] = item["dirFp"]
                clean_c_entries.append(ce)
            else:
                session["stateRecovered"] = True
        if (not had_raw_c_entries or not had_migrated_flag) and session["cancelledCalls"]:
            # 从第十四轮及更早版本（含经过未打标中间版本 045161b 升级）平滑幂等迁移：
            # 将所有尚未进入 cancelledEntries 的旧版 cancelledCalls 键迁入受检查池优先保护的 legacy 条目
            existing_eks = {e["ekey"] for e in clean_c_entries}
            for ck in session["cancelledCalls"]:
                if ck not in existing_eks:
                    clean_c_entries.append({"ekey": ck, "hasId": True, "isCheck": True, "legacy": True})
                    existing_eks.add(ck)
        session["cancelledCallsMigrated"] = True
        if len(clean_c_entries) > MAX_CANCELLED_ENTRIES:
            checks_only = [e for e in clean_c_entries if e.get("isCheck")]
            plains_only = [e for e in clean_c_entries if not e.get("isCheck")]
            keep_checks = checks_only[-MAX_CANCELLED_ENTRIES:]
            rem = MAX_CANCELLED_ENTRIES - len(keep_checks)
            keep_plains = plains_only[-rem:] if rem > 0 else []
            keep_set = {id(e) for e in keep_checks} | {id(e) for e in keep_plains}
            clean_c_entries = [e for e in clean_c_entries if id(e) in keep_set]
        session["cancelledEntries"] = clean_c_entries
    else:
        session["cancelledEntries"] = []
        session["stateRecovered"] = True
    raw_marks = session.get("turnPendingMarks")
    if isinstance(raw_marks, list):
        clean_marks: list[dict[str, Any]] = []
        for mk in raw_marks:
            if (
                isinstance(mk, dict)
                and (mk.get("init") is None or type(mk.get("init")) is int)
                and type(mk.get("seq")) is int and mk["seq"] >= 0
                and type(mk.get("editSeq")) is int and mk["editSeq"] >= 0
                and type(mk.get("tripped", False)) is bool
            ):
                clean_marks.append({
                    "init": mk.get("init"),
                    "seq": mk["seq"],
                    "editSeq": mk["editSeq"],
                    "tripped": bool(mk.get("tripped", False)),
                })
            else:
                session["stateRecovered"] = True
        session["turnPendingMarks"] = clean_marks[-8:]
    else:
        session["turnPendingMarks"] = []
        session["stateRecovered"] = True
    t_step = session.get("turnStartStep")
    if t_step is not None and type(t_step) is not int:
        session["turnStartStep"] = None
        session["stateRecovered"] = True
    t_seq = session.get("turnStartSeq", 0)
    if type(t_seq) is not int or t_seq < 0:
        session["turnStartSeq"] = 0
        session["stateRecovered"] = True
    raw_plain_order = session.get("plainCallOrder")
    if isinstance(raw_plain_order, dict):
        clean_porder: dict[str, dict[str, Any]] = {}
        for pk, pv in raw_plain_order.items():
            if (
                isinstance(pk, str) and pk and len(pk) <= 64
                and isinstance(pv, dict)
                and type(pv.get("rev")) is int and pv["rev"] >= 0
                and type(pv.get("seq")) is int and pv["seq"] > 0
            ):
                p_ent: dict[str, Any] = {"rev": pv["rev"], "seq": pv["seq"]}
                _copy_opt_int(pv, p_ent, "step", session)
                _copy_opt_nonempty_str(pv, p_ent, "cmdHash", 64, session)
                _copy_opt_true_bool(pv, p_ent, "anon", session)
                if "txPos" in pv:
                    clean_tp = _clean_tx_pos(pv.get("txPos"))
                    if clean_tp:
                        p_ent["txPos"] = clean_tp
                clean_porder[pk] = p_ent
            else:
                session["stateRecovered"] = True
        if len(clean_porder) > MAX_PLAIN_CALL_ORDER:
            clean_porder = dict(sorted(clean_porder.items(), key=lambda kv: kv[1]["seq"])[-MAX_PLAIN_CALL_ORDER:])
        session["plainCallOrder"] = clean_porder
    else:
        session["plainCallOrder"] = {}
        session["stateRecovered"] = True
    anchor = session.get("scopeAnchor", "")
    if not isinstance(anchor, str) or len(anchor) > 64 or any(c.isspace() for c in anchor):
        session["scopeAnchor"] = ""
        session["stateRecovered"] = True
    anchor_src = session.get("scopeAnchorSource", "")
    if anchor_src not in ("", "cwd", "ws"):
        session["scopeAnchorSource"] = ""
        session["stateRecovered"] = True
    raw_project = session.get("projectName", "")
    if raw_project:
        clean_project = safe_project_label(raw_project)
        if clean_project != raw_project:
            session["projectName"] = clean_project
            if not clean_project:
                session["stateRecovered"] = True
    raw_turn_steps = session.get("turnEditSteps")
    if isinstance(raw_turn_steps, dict):
        clean_turn_steps: dict[str, int] = {}
        for k, v in raw_turn_steps.items():
            if isinstance(k, str) and k and type(v) is int and (k == "__hidden__" or safe_path(k)):
                clean_turn_steps[k] = v
            else:
                session["stateRecovered"] = True
        if len(clean_turn_steps) > 64:
            clean_turn_steps = dict(sorted(clean_turn_steps.items(), key=lambda kv: kv[1])[-64:])
        session["turnEditSteps"] = clean_turn_steps
    else:
        session["turnEditSteps"] = {}
        session["stateRecovered"] = True


def _sanitize_stats_and_runtime_fields(session: dict[str, Any]) -> None:
    """净化统计、盲审、运行指标、Stop 摘要、范围配置、发布绑定与断言退化事件。"""
    raw_stats = session.get("hostPayloadStats")
    if isinstance(raw_stats, dict):
        clean_stats: dict[str, int] = {}
        for stat_key, stat_default in DEFAULT_HOST_PAYLOAD_STATS.items():
            stat_val = raw_stats.get(stat_key, stat_default)
            if type(stat_val) is int and stat_val >= 0:
                clean_stats[stat_key] = stat_val
            else:
                clean_stats[stat_key] = stat_default
                session["stateRecovered"] = True
        if any(stat_key not in DEFAULT_HOST_PAYLOAD_STATS for stat_key in raw_stats):
            session["stateRecovered"] = True
        session["hostPayloadStats"] = clean_stats
    else:
        session["hostPayloadStats"] = DEFAULT_HOST_PAYLOAD_STATS.copy()
        session["stateRecovered"] = True
    raw_ev_stats = session.get("evidenceStats")
    if isinstance(raw_ev_stats, dict):
        clean_ev_stats: dict[str, int] = {}
        for stat_key, stat_default in DEFAULT_EVIDENCE_STATS.items():
            stat_val = raw_ev_stats.get(stat_key, stat_default)
            if type(stat_val) is int and stat_val >= 0:
                clean_ev_stats[stat_key] = stat_val
            else:
                clean_ev_stats[stat_key] = stat_default
        session["evidenceStats"] = clean_ev_stats
    else:
        session["evidenceStats"] = DEFAULT_EVIDENCE_STATS.copy()
    session["worktree"] = _lazy_compact_snapshot(session.get("worktree"))
    session["diagnostics"] = _lazy_sanitize_diagnostics(session.get("diagnostics"))
    session["diagnosticHistory"] = _lazy_sanitize_diagnostic_history(session.get("diagnosticHistory"))
    session["executionReceipts"] = _lazy_sanitize_execution_receipts(session.get("executionReceipts"))
    session["dispatchLedger"] = _lazy_sanitize_dispatch_ledger(session.get("dispatchLedger"))
    session["reuseAdvice"] = _lazy_sanitize_reuse_advice(session.get("reuseAdvice"))
    session["buildIdentity"] = _lazy_sanitize_build_identity(session.get("buildIdentity"))
    session["blindReview"] = compact_blind_review(session.get("blindReview"))
    if type(session.get("reviewSeq")) is not int or session["reviewSeq"] < 0:
        session["reviewSeq"] = 0
    pr_step = session.get("pauseRetriesStep")
    if pr_step is not None and (type(pr_step) is not int or pr_step < 0):
        session["pauseRetriesStep"] = None
        session["stateRecovered"] = True
    pr_seq = session.get("pauseRetriesSeq")
    if type(pr_seq) is not int or pr_seq < 0:
        session["pauseRetriesSeq"] = 0
        session["stateRecovered"] = True
    raw_pbr = session.get("pendingBlindReviews")
    if isinstance(raw_pbr, dict):
        clean_pbr: dict[str, dict[str, Any]] = {}
        for pk, pv in list(raw_pbr.items())[-32:]:
            if (
                isinstance(pk, str) and pk and isinstance(pv, dict)
                and type(pv.get("seq")) is int and pv["seq"] > 0
                and type(pv.get("revision")) is int and pv["revision"] >= 0
            ):
                pbr_entry: dict[str, Any] = {
                    "seq": pv["seq"],
                    "planId": str(pv.get("planId") or "")[:32],
                    "revision": pv["revision"],
                    "targetDigest": str(pv.get("targetDigest") or "")[:32],
                    "purpose": str(pv.get("purpose") or "unknown")[:32],
                    "agentType": str(pv.get("agentType") or "")[:32],
                    "hasId": bool(pv.get("hasId", False)),
                    "taskFp": str(pv.get("taskFp") or "")[:32],
                }
                st_snap = _lazy_compact_snapshot(pv.get("startTree"))
                if st_snap:
                    pbr_entry["startTree"] = st_snap
                sub_id = pv.get("subagentId")
                if isinstance(sub_id, str) and sub_id.strip():
                    pbr_entry["subagentId"] = sub_id.strip()[:128]
                if pv.get("launched") is True:
                    pbr_entry["launched"] = True
                l_step = pv.get("launchStep")
                if type(l_step) is int and l_step >= 0:
                    pbr_entry["launchStep"] = l_step
                if pv.get("postSeen") is True:
                    pbr_entry["postSeen"] = True
                p_step = pv.get("postStep")
                if type(p_step) is int and p_step >= 0:
                    pbr_entry["postStep"] = p_step
                raw_cid = pv.get("callId")
                if isinstance(raw_cid, str) and raw_cid.strip():
                    pbr_entry["callId"] = raw_cid.strip()[:128]
                clean_pbr[pk[:64]] = pbr_entry
        session["pendingBlindReviews"] = clean_pbr
    else:
        session["pendingBlindReviews"] = {}
    if type(session.get("planSeq")) is not int or session["planSeq"] < 0:
        session["planSeq"] = 0
    if not isinstance(session.get("planId"), str):
        session["planId"] = ""
    else:
        session["planId"] = session["planId"][:32]
    raw_auth_scopes = session.get("authorizedDelegationScopes")
    if isinstance(raw_auth_scopes, list):
        session["authorizedDelegationScopes"] = [
            s[:64] for s in raw_auth_scopes if isinstance(s, str) and s
        ][-32:]
    else:
        session["authorizedDelegationScopes"] = []
    raw_pend_scopes = session.get("pendingDelegationScopes")
    if isinstance(raw_pend_scopes, dict):
        session["pendingDelegationScopes"] = {
            str(k)[:64]: str(v)[:64]
            for k, v in list(raw_pend_scopes.items())[-16:]
            if isinstance(k, str) and k and isinstance(v, str) and v
        }
    else:
        session["pendingDelegationScopes"] = {}
    raw_rm = session.get("runtimeMetrics")
    clean_rm = DEFAULT_RUNTIME_METRICS.copy()
    clean_rm["worktreeSamplesMs"] = []
    if isinstance(raw_rm, dict):
        for rm_key, rm_def in DEFAULT_RUNTIME_METRICS.items():
            val = raw_rm.get(rm_key, rm_def)
            if rm_key == "worktreeSamplesMs":
                if isinstance(val, list):
                    clean_rm[rm_key] = [x for x in val if type(x) is int and x >= 0][-MAX_WORKTREE_LATENCY_SAMPLES:]
            elif rm_key == "tokensObserved":
                if val is None or (type(val) is int and val >= 0):
                    clean_rm[rm_key] = val
            elif type(val) is int and val >= 0:
                clean_rm[rm_key] = val
    session["runtimeMetrics"] = clean_rm
    for sig_key in ("lastCheckRunSig", "lastStopEvidenceSig"):
        if not isinstance(session.get(sig_key), str):
            session[sig_key] = ""
        else:
            session[sig_key] = session[sig_key][:32]
    for int_k in ("consecutiveNoopRuns", "turnTokensObserved", "turnSubagentCount"):
        if type(session.get(int_k)) is not int or session[int_k] < 0:
            session[int_k] = 0
    raw_stop_sum = session.get("stopSummary")
    if isinstance(raw_stop_sum, dict) and raw_stop_sum:
        clean_ss: dict[str, Any] = {
            "reason": str(raw_stop_sum.get("reason") or "")[:48],
            "nextStep": redact(str(raw_stop_sum.get("nextStep") or ""))[:160],
        }
        raw_att = raw_stop_sum.get("attempted")
        if isinstance(raw_att, dict):
            clean_ss["attempted"] = {
                str(k)[:32]: int(v)
                for k, v in raw_att.items()
                if isinstance(k, str) and type(v) is int and v >= 0
            }
        raw_gaps = raw_stop_sum.get("remainingGaps")
        if isinstance(raw_gaps, list):
            clean_ss["remainingGaps"] = [redact(str(g))[:120] for g in raw_gaps[:8] if isinstance(g, str) and g]
        clean_rs = _lazy_sanitize_receipt_summary(raw_stop_sum.get("receiptSummary"))
        if clean_rs:
            clean_ss["receiptSummary"] = clean_rs
        session["stopSummary"] = clean_ss
    else:
        session["stopSummary"] = {}
    raw_sc_cfg = session.get("scopeConfig")
    if isinstance(raw_sc_cfg, dict):
        clean_sc: dict[str, Any] = {}
        for sk in ("devMode", "devSource", "deliverySource", "releaseSource"):
            if isinstance(raw_sc_cfg.get(sk), str):
                clean_sc[sk] = raw_sc_cfg[sk][:48]
        raw_dlv = raw_sc_cfg.get("deliveryChecks")
        if isinstance(raw_dlv, dict):
            clean_dlv: dict[str, dict[str, Any]] = {}
            for dk, dv in list(raw_dlv.items())[:32]:
                if isinstance(dk, str) and dk and isinstance(dv, dict):
                    clean_dlv[dk[:64]] = {
                        "tag": str(dv.get("tag") or "")[:48],
                        "label": command_label(str(dv.get("label") or ""))[:120],
                        "semKey": str(dv.get("semKey") or "")[:32],
                        "authorized": bool(dv.get("authorized", True)),
                    }
            clean_sc["deliveryChecks"] = clean_dlv
        raw_req_sem = raw_sc_cfg.get("requiredSemKeys")
        if isinstance(raw_req_sem, dict):
            clean_sc["requiredSemKeys"] = {
                str(rk)[:64]: str(sv)[:32]
                for rk, sv in list(raw_req_sem.items())[:32]
                if isinstance(rk, str) and rk and isinstance(sv, str) and sv
            }
        if isinstance(raw_sc_cfg.get("postPlanBlindReview"), bool):
            clean_sc["postPlanBlindReview"] = raw_sc_cfg["postPlanBlindReview"]
        raw_br_src = raw_sc_cfg.get("postPlanBlindReviewSource")
        if raw_br_src in ("workspace", "global", "default"):
            clean_sc["postPlanBlindReviewSource"] = raw_br_src
        session["scopeConfig"] = clean_sc
    else:
        session["scopeConfig"] = {}
    _sanitize_release_fields(session)
    for key in ("testWeakeningEvents", "assertionFindings"):
        sanitized = []
        for item in session[key][-10:]:
            if not isinstance(item, dict) or not isinstance(item.get("files"), list):
                session["stateRecovered"] = True
                continue
            raw_level = item.get("level")
            clean = {"files": item["files"],
                     "level": raw_level if raw_level in ("loss", "review", "unknown") else "review"}
            for field in ("addedSkip", "droppedAssert", "removedTests", "changedExpectations"):
                count = item.get(field, 0)
                if type(count) is not int or count < 0:
                    session["stateRecovered"] = True
                    count = 0
                clean[field] = count
            sanitized.append(clean)
        session[key] = sanitized


def _load(path: Path, safe_id: str) -> tuple[dict, str]:
    """同时返回本次读取的状态。历史 stateRecovered 标志不影响已修复的记录入选。"""
    session = _new_session(safe_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not any(
            k in DEFAULT_SESSION and k not in ("conversationId", "stateRecovered", "updatedAt") for k in data
        ):
            raise ValueError("invalid state")
    except FileNotFoundError:
        return session, "missing"
    except ValueError:
        session["stateRecovered"] = True
        return session, "damaged"
    previous_recovery = data.pop("stateRecovered", False)
    # 缺少账本外水位的旧会话（含无账本的更早版本与第九轮版本）需按原始账本完整度决定是否播种水位
    needs_floor_seed = "evidenceFloor" not in data
    had_raw_ledger = "evidenceLog" in data and isinstance(data.get("evidenceLog"), list)
    raw_ledger_len = len(data["evidenceLog"]) if had_raw_ledger else 0
    for key, default in DEFAULT_SESSION.items():
        if key == "conversationId" or key not in data:
            continue
        value = data[key]
        valid = type(value) is type(default)
        if default is None:
            valid = value is None or type(value) is (
                int if key in (
                    "lastTurnInitialSteps", "lastInvocationNum", "lastUserInputStep",
                    "turnStartStep", "cancelledEvictedMaxStep", "pauseRetriesStep",
                ) else bool
            )
        if key in ("updatedAt", "turnStartedAt"):
            valid = type(value) in (int, float)
        if valid:
            session[key] = value
        else:
            session["stateRecovered"] = True
    _sanitize_checks(session)
    _sanitize_pending_queue(session)
    if (not all(isinstance(v, str) for v in session["requiredChecks"].values())
            or not all(type(v) is int for v in session["pendingChecks"].values())):
        session["stateRecovered"] = True
    session["requiredChecks"] = {k: command_label(v) for k, v in session["requiredChecks"].items()
                                 if isinstance(v, str)}
    session["pendingChecks"] = {k: v for k, v in session["pendingChecks"].items() if type(v) is int}
    _sanitize_call_ledgers(session)
    _sanitize_cancelled_and_turn_records(session, data)
    _sanitize_stats_and_runtime_fields(session)
    if needs_floor_seed:
        session["evidenceFloor"] = {}
        seed_evidence_floor(session, had_ledger=had_raw_ledger, raw_ledger_len=raw_ledger_len)
    _sanitize_state(session)
    damaged = session["stateRecovered"] or not isinstance(previous_recovery, bool)
    session["stateRecovered"] = damaged or previous_recovery
    return session, "damaged" if damaged else "ok"


def load_session(conv_id: str | None, data_dir: str | Path | None = None) -> dict[str, Any]:
    """Read atomically replaced state, also accepting legacy 1.3 records."""
    safe_id = sanitize_conv_id(conv_id)
    return _load(_session_path(resolve_data_dir(data_dir), safe_id), safe_id)[0]


def save_session(session: dict[str, Any], data_dir: str | Path | None = None) -> dict[str, Any]:
    """更新时间戳并加锁原子保存会话状态。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(session.get("conversationId"))
    session["conversationId"] = safe_id
    session["updatedAt"] = time.time()
    with file_lock(_session_lock_path(resolved_dir, safe_id)):
        _sanitize_state(session)
        atomic_write_json(_session_path(resolved_dir, safe_id), session)
    return session


def update_session(
    conv_id: str | None,
    mutator: Callable[[dict[str, Any]], bool],
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """在同一把排他文件锁内完成 会话读取 -> 变更 -> 原子写回，避免并发工具调用丢更新。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(conv_id)
    path = _session_path(resolved_dir, safe_id)
    with file_lock(_session_lock_path(resolved_dir, safe_id)):
        session, _ = _load(path, safe_id)
        changed = bool(mutator(session))
        if changed:
            session["conversationId"] = safe_id
            session["updatedAt"] = time.time()
            _sanitize_state(session)
            atomic_write_json(path, session)
        return session


def record_run_command_payload(
    session: dict[str, Any],
    *,
    has_step_idx: bool,
    has_call_id: bool,
    has_error: bool,
    has_exit_code: bool,
) -> None:
    """只读脱敏计次：统计 run_command 宿主回调是否携带 stepIdx/callId/error/exitCode。"""
    stats = session.get("hostPayloadStats")
    if not isinstance(stats, dict):
        stats = session["hostPayloadStats"] = DEFAULT_HOST_PAYLOAD_STATS.copy()
    stats["runCommandTotal"] = int(stats.get("runCommandTotal") or 0) + 1
    step_key = "withStepIdx" if has_step_idx else "withoutStepIdx"
    stats[step_key] = int(stats.get(step_key) or 0) + 1
    if has_call_id:
        stats["withCallId"] = int(stats.get("withCallId") or 0) + 1
    if has_error:
        stats["withError"] = int(stats.get("withError") or 0) + 1
    if has_exit_code:
        stats["withExitCode"] = int(stats.get("withExitCode") or 0) + 1


def _percentile(values: list[int], pct: float) -> float | None:
    """复用 core.diagnostics.percentile，保持无样本时返回 None 的契约。"""
    if not values:
        return None
    from core.diagnostics import percentile  # noqa: PLC0415

    return percentile(values, pct)


def summarize_runtime_metrics(session: dict[str, Any]) -> dict[str, Any]:
    """汇总单会话的脱敏运行开销指标（含摘要耗时中位数/P95、补证成功率、重复调用、人工确认与可获 Token）。"""
    rm = session.get("runtimeMetrics") if isinstance(session.get("runtimeMetrics"), dict) else {}
    samples = [x for x in (rm.get("worktreeSamplesMs") or []) if type(x) is int and x >= 0]
    rec_att = int(rm.get("reconcileAttempts") or 0)
    rec_ok = int(rm.get("reconcileSuccesses") or 0)
    rec_rate = round(rec_ok / rec_att, 4) if rec_att > 0 else None
    tok_total = rm.get("tokensObserved")
    if not (tok_total is None or (type(tok_total) is int and tok_total >= 0)):
        tok_total = None
    return {
        "toolCalls": int(rm.get("toolCalls") or 0),
        "duplicateCalls": int(rm.get("duplicateCalls") or 0),
        "retries": int(rm.get("retries") or 0),
        "pullBacks": int(rm.get("pullBacks") or 0),
        "humanConfirmations": int(rm.get("humanConfirmations") or 0),
        "quotaConfirmPrompts": int(rm.get("quotaConfirmPrompts") or 0),
        "subagentDispatches": int(rm.get("subagentDispatches") or 0),
        "turnSubagentDispatches": int(rm.get("turnSubagentDispatches") or 0),
        "blindReviewDispatches": int(rm.get("blindReviewDispatches") or 0),
        "blindReviewPrompts": int(rm.get("blindReviewPrompts") or 0),
        "idleLoopStops": int(rm.get("idleLoopStops") or 0),
        "reconcileAttempts": rec_att,
        "reconcileSuccesses": rec_ok,
        "reconcileSuccessRate": rec_rate,
        "worktreeLatencyMs": {
            "count": len(samples),
            "median": _percentile(samples, 0.50),
            "p95": _percentile(samples, 0.95),
        },
        "tokens": {
            "total": tok_total,
            "availableSamples": int(rm.get("tokenSamples") or 0),
            "missingSamples": int(rm.get("tokenMissingSamples") or 0),
        },
    }


def clear_breaker_state(session: dict[str, Any]) -> None:
    """统一重置熔断锁状态、各回合失败流水与失败计数（仅在明确解锁或关闭熔断时调用）。"""
    session.update(
        circuitBreakerTripped=False,
        breakerSticky=False,
        breakerPrompted=False,
        breakerAskTriggered=False,
        pendingBreakerUnlockCallIds=[],
        outcomeLog=[],
        outcomeTrimmed=False,
        priorTurnOutcomes=[],
        priorTurns=[],
        pendingPlainOutcomes=[],
        lastFailSeq=0,
        lastPassSeq=0,
    )
    reset_failures(session)


def _mutate_sessions(
    data_dir: str | Path | None,
    mutator: Callable[[dict[str, Any]], bool],
    conv_id: str | None = None,
) -> int:
    """对指定会话（或全部会话）逐个加锁执行 读 -> 改 -> 原子写回；mutator 返回 False 表示无需写回。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0
    targets = (
        [_session_path(resolved_dir, sanitize_conv_id(conv_id))]
        if conv_id
        else list(sessions_dir.glob("*.json"))
    )
    count = 0
    for path in targets:
        if not path.is_file():
            continue
        with file_lock(_session_lock_path(resolved_dir, path.stem)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or mutator(data) is False:
                    continue
                data["updatedAt"] = time.time()
                atomic_write_json(path, data)
                count += 1
            except (OSError, ValueError):
                continue
    return count


def reset_session_locks(conv_id: str | None = None, data_dir: str | Path | None = None) -> int:
    """解除指定会话（或全部活跃会话）的熔断锁与 Plan 锁。"""

    def unlock(data: dict[str, Any]) -> bool:
        clear_breaker_state(data)
        data.update(planLockActive=False, planApproved=True, testWeakeningEvents=[],
                    testWeakeningPrompted=False, postPlanReviewPrompted=False, lastStopActionCount=-1)
        return True

    return _mutate_sessions(data_dir, unlock, conv_id)


def clear_circuit_breaker_locks(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的熔断锁状态（保留 Plan 锁），用于将 circuitBreakerMode 切换为 off 时同步生效。"""

    def clear(data: dict[str, Any]) -> bool:
        if not (data.get("circuitBreakerTripped") or data.get("breakerAskTriggered")
                or data.get("pendingBreakerUnlockCallIds")):
            return False
        clear_breaker_state(data)
        return True

    return _mutate_sessions(data_dir, clear)


def _clear_session_override_field(field_name: str, data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的指定口头覆写字段，使全局配置立即生效（保留 lastInjectedPolicyKey 以感知状态翻转）。"""

    def clear(data: dict[str, Any]) -> bool:
        if data.get(field_name) is None:
            return False
        data[field_name] = None
        return True

    return _mutate_sessions(data_dir, clear)


def clear_session_predictions_override(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的下一条消息预测口头覆写，使全局配置立即生效。"""
    return _clear_session_override_field("sessionPredictionsOverride", data_dir=data_dir)


def clear_session_quota_saver_override(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的省额保缓存口头覆写，使全局配置立即生效。"""
    return _clear_session_override_field("sessionQuotaSaverOverride", data_dir=data_dir)


def cleanup_old_sessions(
    data_dir: str | Path | None = None,
    max_age_seconds: int = SESSION_TTL_SECONDS,
) -> int:
    """清理超过保留期（默认 7 天）的历史会话文件。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0
    now = time.time()
    removed = 0
    for path in sessions_dir.glob("*.json"):
        try:
            if now - path.stat().st_mtime > max_age_seconds:
                with file_lock(_session_lock_path(resolved_dir, path.stem)):
                    if now - path.stat().st_mtime > max_age_seconds:
                        path.unlink(missing_ok=True)
                        removed += 1
        except OSError:
            continue
    return removed


_QUEUE_INT_FIELDS = ("step", "startStep", "minStep", "launchFloor")
_QUEUE_STR_FIELDS = {"callId": 128, "cmdHash": 64, "eventKey": 64, "dirFp": 64, "semKey": 32}


def _clean_tx_pos(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {
        k: raw[k]
        for k in ("fileDev", "fileIno", "fileSize", "offset")
        if type(raw.get(k)) is int and raw[k] >= 0
    }


def _clean_members(raw: Any) -> list[list[str]] | None:
    if isinstance(raw, list) and raw and all(
        isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and isinstance(m[1], str) for m in raw
    ):
        return [[m[0], command_label(m[1])] for m in raw]
    return None


def _sanitize_pending_reconciles(session: dict[str, Any]) -> None:
    """净化待对账检查队列、迁移旧版检查项上的 pending* 定位并净化已认领步号。"""
    queue: list[dict[str, Any]] = []
    for raw in session.get("pendingReconciles") or []:
        if not (isinstance(raw, dict) and type(raw.get("seq")) is int and type(raw.get("revision")) is int
                and isinstance(raw.get("key"), str) and raw["key"]):
            session["stateRecovered"] = True
            continue
        item: dict[str, Any] = {"seq": raw["seq"], "revision": raw["revision"], "key": raw["key"],
                                "label": command_label(str(raw.get("label") or ""))}
        for field in _QUEUE_INT_FIELDS:
            _copy_opt_int(raw, item, field, session)
        for field, limit in _QUEUE_STR_FIELDS.items():
            _copy_opt_nonempty_str(raw, item, field, limit, session)
        _copy_opt_bounded_str(raw, item, "planId", 32, session)
        if "members" in raw:
            members = _clean_members(raw.get("members"))
            if members:
                item["members"] = members
            else:
                session["stateRecovered"] = True
        _copy_opt_true_bool(raw, item, "unverifiedLaunch", session)
        _copy_opt_true_bool(raw, item, "planBound", session)
        _copy_opt_pos_sub(raw, item, session)
        if "startTree" in raw:
            clean_st = _lazy_compact_snapshot(raw.get("startTree"))
            if clean_st:
                item["startTree"] = clean_st
        if "buildIdentity" in raw:
            clean_bi = _lazy_sanitize_build_identity(raw.get("buildIdentity"))
            if clean_bi:
                item["buildIdentity"] = clean_bi
        if "txPos" in raw:
            clean_tp = _clean_tx_pos(raw.get("txPos"))
            if clean_tp:
                item["txPos"] = clean_tp
        if "checkScope" in raw:
            clean_qsc = sanitize_check_scope(raw.get("checkScope"))
            if clean_qsc:
                item["checkScope"] = clean_qsc
        if "memberScopes" in raw and isinstance(raw.get("memberScopes"), dict):
            clean_ms: dict[str, dict[str, Any]] = {}
            for mk, mv in list(raw["memberScopes"].items())[:32]:
                if isinstance(mk, str) and mk:
                    cm = sanitize_check_scope(mv)
                    if cm:
                        clean_ms[mk[:64]] = cm
            if clean_ms:
                item["memberScopes"] = clean_ms
        if "step" in item or "callId" in item or "cmdHash" in item:
            queue.append(item)
        else:
            session["stateRecovered"] = True
    # 旧版会话迁移：缺少序号的旧记录视为最早，任何带序号的新证据都优先
    for key, check in session["checks"].items():
        step, call_id, cmd_hash = check.get("pendingStep"), check.get("pendingCallId"), check.get("pendingCmdHash")
        if type(step) is int or call_id or cmd_hash:
            p_seq, p_rev = check.get("pendingSeq"), check.get("pendingRevision")
            item = {"seq": p_seq if type(p_seq) is int else 0,
                    "revision": p_rev if type(p_rev) is int else check["revision"],
                    "key": key, "label": check["name"]}
            if type(step) is int:
                item["step"] = step
            if call_id:
                item["callId"] = call_id
            if cmd_hash:
                item["cmdHash"] = cmd_hash
            for old_field, field in (("pendingMinStep", "minStep"), ("pendingLaunchFloor", "launchFloor")):
                if type(check.get(old_field)) is int:
                    item[field] = check[old_field]
            members = _clean_members(check.get("pendingMembers"))
            if members:
                item["members"] = members
            queue.append(item)
        clear_pending_meta(check)
    queue.sort(key=lambda it: (it["seq"], int(it.get("sub") or 0)))
    session["pendingReconciles"] = queue[-MAX_PENDING_RECONCILES:]
    raw_claimed = session.get("claimedSteps") or []
    clean_claimed = [s for s in raw_claimed if type(s) is int]
    if len(clean_claimed) != len(raw_claimed):
        session["stateRecovered"] = True
    session["claimedSteps"] = clean_claimed[-MAX_CLAIMED_STEPS:]


def _sanitize_outcome_histories(session: dict[str, Any]) -> None:
    """净化 outcomeLog、priorTurnOutcomes、priorTurns 与 pendingPlainOutcomes。"""
    def _clean_outcome_list(raw_list: Any, cap: int) -> list[dict[str, Any]]:
        if not isinstance(raw_list, list):
            session["stateRecovered"] = True
            return []
        cleaned: list[dict[str, Any]] = []
        for rec in raw_list:
            if (isinstance(rec, dict) and type(rec.get("seq")) is int and type(rec.get("rev")) is int
                    and type(rec.get("ok")) is bool and isinstance(rec.get("key"), str)
                    and isinstance(rec.get("kind"), str) and type(rec.get("test")) is bool
                    and type(rec.get("dirty")) is bool and isinstance(rec.get("ckey"), str)
                    and isinstance(rec.get("mkeys"), list)
                    and all(isinstance(mk, str) for mk in rec["mkeys"])):
                item_out: dict[str, Any] = {
                    "seq": rec["seq"], "rev": rec["rev"], "ok": rec["ok"],
                    "key": rec["key"][:64], "kind": rec["kind"][:32], "test": rec["test"],
                    "dirty": rec["dirty"], "ckey": rec["ckey"][:64],
                    "mkeys": [mk[:64] for mk in rec["mkeys"][:32]],
                }
                _copy_opt_int(rec, item_out, "step", session)
                _copy_opt_int(rec, item_out, "startStep", session)
                _copy_opt_nonempty_str(rec, item_out, "ekey", 64, session)
                _copy_opt_nonempty_str(rec, item_out, "cmdHash", 64, session)
                _copy_opt_true_bool(rec, item_out, "anon", session)
                _copy_opt_true_bool(rec, item_out, "unverifiedLaunch", session)
                _copy_opt_bounded_str(rec, item_out, "dirFp", 64, session)
                _copy_opt_pos_sub(rec, item_out, session)
                cleaned.append(item_out)
            else:
                session["stateRecovered"] = True
        cleaned.sort(key=lambda it: (it["seq"], int(it.get("sub") or 0)))
        return cleaned[-cap:]

    session["outcomeLog"] = _clean_outcome_list(session.get("outcomeLog") if "outcomeLog" in session else [], 64)
    session["priorTurnOutcomes"] = _clean_outcome_list(
        session.get("priorTurnOutcomes") if "priorTurnOutcomes" in session else [], MAX_PRIOR_OUTCOMES
    )
    raw_prior_turns = session.get("priorTurns")
    if isinstance(raw_prior_turns, list):
        clean_turns: list[dict[str, Any]] = []
        for turn in raw_prior_turns:
            if (
                isinstance(turn, dict)
                and (turn.get("startStep") is None or type(turn.get("startStep")) is int)
                and (turn.get("endStep") is None or type(turn.get("endStep")) is int)
                and type(turn.get("startSeq", 0)) is int and turn.get("startSeq", 0) >= 0
                and type(turn.get("endSeq", 0)) is int and turn.get("endSeq", 0) >= 0
                and type(turn.get("trimmed", False)) is bool
                and type(turn.get("tripped", False)) is bool
                and isinstance(turn.get("outcomes", []), list)
            ):
                t_outcomes = _clean_outcome_list(turn.get("outcomes") or [], 64)
                clean_turns.append({
                    "startStep": turn.get("startStep"),
                    "endStep": turn.get("endStep"),
                    "startSeq": int(turn.get("startSeq", 0)),
                    "endSeq": int(turn.get("endSeq", 0)),
                    "outcomes": t_outcomes,
                    "trimmed": bool(turn.get("trimmed", False)),
                    "tripped": bool(turn.get("tripped", False)),
                })
            else:
                session["stateRecovered"] = True
        if not clean_turns and session["priorTurnOutcomes"]:
            # 从第十四轮会话平滑迁移：仅含 priorTurnOutcomes 无 priorTurns 时构造单历史桶
            clean_turns.append({
                "startStep": None,
                "endStep": session.get("turnStartStep") if type(session.get("turnStartStep")) is int else None,
                "startSeq": 0,
                "endSeq": int(session.get("turnStartSeq") or 0),
                "outcomes": list(session["priorTurnOutcomes"]),
                "trimmed": False,
                "tripped": False,
            })
        session["priorTurns"] = clean_turns[-MAX_PRIOR_TURNS:]
    else:
        session["priorTurns"] = []
        session["stateRecovered"] = True
    raw_plain = session.get("pendingPlainOutcomes")
    if isinstance(raw_plain, list):
        clean_plain: list[dict[str, Any]] = []
        for rec in raw_plain:
            step_val = rec.get("step") if isinstance(rec, dict) else None
            cid_val = rec.get("callId") if isinstance(rec, dict) else None
            has_step = type(step_val) is int
            has_cid = isinstance(cid_val, str) and bool(cid_val) and len(cid_val) <= 64
            if (
                isinstance(rec, dict)
                and type(rec.get("seq")) is int and rec["seq"] > 0
                and type(rec.get("rev")) is int and rec["rev"] >= 0
                and isinstance(rec.get("label", ""), str)
                and type(rec.get("dirty", False)) is bool
                and (has_step or has_cid)
            ):
                p_item: dict[str, Any] = {
                    "seq": rec["seq"],
                    "rev": rec["rev"],
                    "label": command_label(rec.get("label", ""))[:120],
                    "dirty": bool(rec.get("dirty", False)),
                }
                if has_step:
                    p_item["step"] = step_val
                _copy_opt_int(rec, p_item, "startStep", session)
                if has_cid:
                    p_item["callId"] = cid_val
                _copy_opt_nonempty_str(rec, p_item, "eventKey", 64, session)
                _copy_opt_nonempty_str(rec, p_item, "cmdHash", 64, session)
                _copy_opt_true_bool(rec, p_item, "unverifiedLaunch", session)
                if "txPos" in rec:
                    clean_tp = _clean_tx_pos(rec.get("txPos"))
                    if clean_tp:
                        p_item["txPos"] = clean_tp
                clean_plain.append(p_item)
            else:
                session["stateRecovered"] = True
        clean_plain.sort(key=lambda it: it["seq"])
        session["pendingPlainOutcomes"] = clean_plain[-MAX_PENDING_PLAIN:]
    else:
        session["pendingPlainOutcomes"] = []
        session["stateRecovered"] = True


def _sanitize_evidence_ledgers(session: dict[str, Any]) -> None:
    """净化 evidenceLog、evidenceFloor 与 revisionSteps/revisionEditSteps。"""
    raw_evidence = session.get("evidenceLog") or []
    clean_evidence: list[dict[str, Any]] = []
    for rec in raw_evidence:
        if not (
            isinstance(rec, dict)
            and type(rec.get("seq")) is int and rec["seq"] > 0
            and type(rec.get("rev")) is int and rec["rev"] >= 0
            and isinstance(rec.get("key"), str) and rec["key"]
            and rec.get("status") in ("passed", "failed")
            and (rec.get("code") is None or type(rec.get("code")) is int)
            and isinstance(rec.get("label", ""), str)
            and type(rec.get("cancelled", False)) is bool
        ):
            session["stateRecovered"] = True
            continue
        raw_members = rec.get("members", [])
        if not (
            isinstance(raw_members, list)
            and all(
                isinstance(m, list) and len(m) == 2
                and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                for m in raw_members
            )
        ):
            session["stateRecovered"] = True
            continue
        ev_item: dict[str, Any] = {
            "seq": rec["seq"],
            "rev": rec["rev"],
            "key": rec["key"][:64],
            "status": rec["status"],
            "code": rec.get("code"),
            "label": command_label(rec.get("label", ""))[:120],
            "members": [[m[0][:64], command_label(m[1])[:120]] for m in raw_members[:32]],
            "cancelled": bool(rec.get("cancelled", False)),
        }
        _copy_opt_nonempty_str(rec, ev_item, "ekey", 64, session)
        _copy_opt_int(rec, ev_item, "step", session)
        _copy_opt_true_bool(rec, ev_item, "anon", session)
        _copy_opt_true_bool(rec, ev_item, "unverifiedLaunch", session)
        _copy_opt_pos_sub(rec, ev_item, session)
        clean_evidence.append(ev_item)
        # 跨版本升级兼容：旧版 evidenceLog 中已取消且带 ekey 的调用在加载时同步补入 cancelledCalls 与 cancelledEntries，
        # 避免升级后账本淘汰该取消记录时迟到 DONE/0 重新复活
        if ev_item["cancelled"] and "ekey" in ev_item:
            cancelled = session.get("cancelledCalls")
            if isinstance(cancelled, list) and ev_item["ekey"] not in cancelled:
                cancelled.append(ev_item["ekey"])
                if len(cancelled) > 256:
                    del cancelled[:-256]
            c_entries = session.get("cancelledEntries")
            if isinstance(c_entries, list) and not any(
                isinstance(e, dict) and e.get("ekey") == ev_item["ekey"] for e in c_entries
            ):
                ce_item: dict[str, Any] = {
                    "ekey": ev_item["ekey"],
                    "hasId": not bool(ev_item.get("anon")),
                    "isCheck": True,
                }
                if "step" in ev_item:
                    ce_item["step"] = ev_item["step"]
                c_entries.append(ce_item)
    session["evidenceLog"] = clean_evidence[-MAX_EVIDENCE_LOG:]
    raw_floor = session.get("evidenceFloor")
    clean_floor: dict[str, dict[str, Any]] = {}
    if isinstance(raw_floor, dict):
        for fk, fv in raw_floor.items():
            if (isinstance(fk, str) and fk and len(fk) <= 64 and isinstance(fv, dict)
                    and type(fv.get("rev")) is int and fv["rev"] >= 0
                    and type(fv.get("seq")) is int and fv["seq"] >= 0
                    and fv.get("kind") in FLOOR_KINDS
                    and (fv.get("code") is None or type(fv.get("code")) is int)
                    and isinstance(fv.get("label", ""), str)):
                fl_item: dict[str, Any] = {
                    "rev": fv["rev"], "seq": fv["seq"], "kind": fv["kind"],
                    "code": fv.get("code"), "label": command_label(fv.get("label", ""))[:120],
                }
                _copy_opt_nonempty_str(fv, fl_item, "ekey", 64, session)
                _copy_opt_int(fv, fl_item, "step", session)
                _copy_opt_true_bool(fv, fl_item, "anon", session)
                if "members" in fv:
                    raw_fm = fv["members"]
                    if isinstance(raw_fm, list) and all(isinstance(mk, str) and mk for mk in raw_fm):
                        if raw_fm:
                            fl_item["members"] = [mk[:64] for mk in raw_fm[:32]]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(fv, fl_item, session)
                clean_floor[fk] = fl_item
            else:
                session["stateRecovered"] = True
    else:
        session["stateRecovered"] = True
    if len(clean_floor) > MAX_EVIDENCE_FLOOR:
        clean_floor = dict(
            sorted(clean_floor.items(), key=lambda kv: (kv[1]["rev"], kv[1]["seq"], int(kv[1].get("sub") or 0)))[-MAX_EVIDENCE_FLOOR:]
        )
        session["evidenceTruncated"] = True
    session["evidenceFloor"] = clean_floor
    for map_key in ("revisionSteps", "revisionEditSteps"):
        raw_rev_steps = session.get(map_key)
        if isinstance(raw_rev_steps, dict):
            clean_rev_steps: dict[str, int] = {}
            for k, v in raw_rev_steps.items():
                if isinstance(k, str) and k.isdigit() and type(v) is int:
                    clean_rev_steps[k] = v
                else:
                    session["stateRecovered"] = True
            ordered = sorted(clean_rev_steps.items(), key=lambda kv: int(kv[0]))[-MAX_REVISION_STEPS:]
            session[map_key] = dict(ordered)
        else:
            session[map_key] = {}
            session["stateRecovered"] = True


def _sanitize_pending_queue(session: dict[str, Any]) -> None:
    """净化调用级待对账队列、历史结果栈与证据账本，并迁移旧版检查项上的 pending* 定位。"""
    _sanitize_pending_reconciles(session)
    _sanitize_outcome_histories(session)
    _sanitize_evidence_ledgers(session)


def _downgrade_damaged(session: dict[str, Any]) -> None:
    """保留可恢复的信息，但损坏记录不能证明验收通过。"""
    session["pendingReconciles"] = []
    session["chainPasses"] = {}
    session["settledCalls"] = {}
    session["evidenceLog"] = []
    # 损坏记录无法证明完整历史：清空水位并标记截断，后续撤销重算一律保守
    session["evidenceFloor"] = {}
    session["evidenceTruncated"] = True
    for check in session["checks"].values():
        clear_pending_meta(check)
        if check["status"] in ("passed", "unknown"):
            check["status"] = "unknown"
            check["hardBlock"] = True
    session["lastTestPassed"] = session["sessionLastTestPassed"] = None


def _reconcile_readonly(session: dict[str, Any]) -> None:
    """在只读视图（面板/报告/交接卡）中按需用本地已落盘日志补全待对账检查并核验已通过项的日志冲突。"""
    if session.get("stateRecovered"):
        return
    settled = session.get("settledCalls")
    has_settled_passed = isinstance(settled, dict) and any(
        isinstance(item, dict) and item.get("ok") is True and str(item.get("key") or "")
        for item in settled.values()
    )
    if not has_pending_checks(session) and not has_settled_passed:
        return
    # 懒加载避免循环导入与日常读盘开销
    from hooks import results  # noqa: PLC0415
    from hooks.transcript_tail import find_conversation_transcript  # noqa: PLC0415

    tpath = find_conversation_transcript(session.get("conversationId"))
    if tpath:
        results.reconcile_pending(session, None, tpath, update_failures=False)


def list_recent_sessions(
    data_dir: str | Path | None = None,
    limit: int = 10,
    *,
    include_damaged: bool = False,
) -> list[dict[str, Any]]:
    """按最近更新时间倒序列出本地会话摘要；默认跳过损坏记录，面板与统计可传入 include_damaged=True 保留可见性。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if limit <= 0 or not sessions_dir.is_dir():
        return []
    cfg = load_config(data_dir=resolved_dir)
    entries: list[dict[str, Any]] = []

    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    # 达到上限即停；默认跳过损坏或并发删除的记录，避免默认导出被损坏文件带偏。
    for path in sorted(sessions_dir.glob("*.json"), key=_mtime, reverse=True):
        try:
            data, status = _load(path, path.stem)
            if status == "missing" or (status != "ok" and not include_damaged):
                continue
            if status == "damaged":
                _downgrade_damaged(data)
            else:
                _reconcile_readonly(data)
            data["verification"] = snapshot(data)
            if data["verification"]:
                data["lastTestPassed"] = verdict(data)
            data["scopes"] = scope_summary(data, cfg)
            data["blindReview"] = blind_review_status(data, cfg)
            entries.append(data)
            if len(entries) >= limit:
                break
        except (OSError, ValueError):
            continue
    return entries


def _audit_path(data_dir: Path) -> Path:
    return data_dir / "audit.jsonl"


def _audit_lock_path(data_dir: Path) -> Path:
    return data_dir / ".audit.lock"


def append_audit(
    event: str,
    action: str,
    reason: str,
    conversation_id: str | None = None,
    tool: str = "",
    data_dir: str | Path | None = None,
) -> None:
    """加锁记录一条脱敏审计日志（仅保存事件类型、动作与脱敏摘要，绝不存文件内容或敏感值）。"""
    from datetime import datetime, timezone  # noqa: PLC0415  懒加载：仅写审计时需要

    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conversationId": sanitize_conv_id(conversation_id),
        "event": str(event),
        "tool": str(tool),
        "action": str(action),
        "reason": redact(str(reason))[:240],
    }

    with file_lock(_audit_lock_path(resolved_dir)):
        records = _audit_records(resolved_dir)
        _write_audit(path, [*records, record][-MAX_AUDIT_LINES:])


def _audit_records(directory: Path) -> list[dict]:
    path = _audit_path(directory)
    if not path.is_file():
        return []
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415

    days = load_config(data_dir=directory)["auditRetentionDays"]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        timestamp = item.get("ts")
        if (not isinstance(timestamp, str) or timestamp < cutoff
                or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", timestamp)):
            continue
        records.append({
            "ts": timestamp,
            "conversationId": sanitize_conv_id(item.get("conversationId")),
            "reason": redact(str(item.get("reason", "")))[:240],
            **{key: str(item.get(key, ""))[:80] for key in ("event", "tool", "action")},
        })
    return records[-MAX_AUDIT_LINES:]


def _write_audit(path: Path, records: list[dict]) -> None:
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with tmp_path.open("w", encoding="utf-8") as fp:
        os.chmod(tmp_path, 0o600)
        for row in records:
            fp.write(json.dumps(row, ensure_ascii=False) + "\n")
    os.replace(tmp_path, path)


def read_audit(data_dir: str | Path | None = None, limit: int = 30) -> list[dict[str, Any]]:
    """Read newest entries first, skipping a damaged row independently."""
    return _audit_records(resolve_data_dir(data_dir))[::-1][:limit]


def clear_session_history(conv_id: str, data_dir: str | Path | None = None) -> bool:
    """Only remove an explicitly selected session and its Pilot audit rows."""
    directory = resolve_data_dir(data_dir)
    if not conv_id or conv_id != sanitize_conv_id(conv_id):
        raise ValueError("请指定有效会话")
    path = _session_path(directory, conv_id)
    with file_lock(_session_lock_path(directory, conv_id)):
        if not path.is_file():
            return False
        with file_lock(_audit_lock_path(directory)):
            _write_audit(_audit_path(directory), [row for row in _audit_records(directory)
                                                 if row.get("conversationId") != conv_id])
        path.unlink()
    return True


def clear_audit(data_dir: str | Path | None = None) -> None:
    """清空本地审计日志。"""
    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    with file_lock(_audit_lock_path(resolved_dir)):
        if path.exists():
            path.unlink(missing_ok=True)


def compute_stats(
    data_dir: str | Path | None = None,
    *,
    sessions: list[dict[str, Any]] | None = None,
    records: list[dict[str, Any]] | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, int]:
    """汇总本地审计与会话统计指标（可传入已加载的数据，避免重复读盘）。"""
    if records is None:
        records = read_audit(data_dir=data_dir, limit=MAX_AUDIT_LINES)
    if sessions is None:
        sessions = list_recent_sessions(data_dir=data_dir, limit=50, include_damaged=True)
    if config is None:
        config = load_config(data_dir=data_dir)
    stats = {
        "sessionCount": len(sessions),
        "blockedCount": 0,
        "retryCount": 0,
        "breakerCount": 0,
        "lockedSessions": 0,
    }
    for rec in records:
        action = rec.get("action", "")
        if action in ("deny", "force_ask"):
            stats["blockedCount"] += 1
        elif action == "continue":
            stats["retryCount"] += 1
        elif action == "circuit_breaker":
            stats["breakerCount"] += 1
    breaker_enabled = config.get("circuitBreakerMode", "force_ask") != "off"
    for sess in sessions:
        breaker_locked = bool(breaker_enabled and sess.get("circuitBreakerTripped"))
        plan_locked = bool(sess.get("planLockActive") and not sess.get("planApproved"))
        if breaker_locked or plan_locked:
            stats["lockedSessions"] += 1
    return stats


def _export_target(conv_id: str | None, directory: Path) -> tuple[dict, bool, str]:
    """默认导出选择最新有效会话。显式目标即使损坏也不切换到其他会话。"""
    if not conv_id:
        recent = list_recent_sessions(directory, 1)
        if not recent:
            return _new_session("none"), False, "无可用的本地会话记录"
        session = recent[0]
    else:
        safe_id = sanitize_conv_id(conv_id)
        try:
            session, status = _load(_session_path(directory, safe_id), safe_id)
        except OSError:
            return _new_session(safe_id), False, "无法读取指定会话"
        if status == "missing":
            return session, False, "未找到对应的本地会话记录"
        if status == "damaged":
            _downgrade_damaged(session)
            return session, True, "会话状态损坏，请核对恢复的记录并重新验证"
        _reconcile_readonly(session)
    return session, True, "此会话曾出现状态损坏，需人工核对" if session["stateRecovered"] else ""


def build_receipt_summary(session: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stop / CLI / 面板 / 交接卡四端共用的唯一回执与构建身份摘要真源。"""
    from core.execution_receipt import (  # noqa: PLC0415
        WAIT_LIMIT_STOP_REASONS,
        classify_receipt_state,
        compute_build_identity,
        compute_runtime_identity,
        sanitize_build_identity,
        sanitize_dispatch_ledger,
        sanitize_execution_receipts,
        sanitize_reuse_advice,
        should_redispatch_execution,
    )

    receipts = sanitize_execution_receipts(session.get("executionReceipts"))
    ledger = sanitize_dispatch_ledger(session.get("dispatchLedger"))
    dispatches = sorted(ledger.values(), key=lambda d: int(d.get("seq") or 0))
    stop_sum = session.get("stopSummary") if isinstance(session.get("stopSummary"), dict) else {}
    wait_exhausted = bool(
        str(stop_sum.get("reason") or "") in WAIT_LIMIT_STOP_REASONS
        or any(bool(r.get("waitExhausted")) for r in receipts)
    )
    active_cnt = sum(1 for d in dispatches if d.get("active") is True)
    unknown_cnt = sum(1 for d in dispatches if str(d.get("receiptState") or "") == "unknown")
    conflict_cnt = sum(1 for d in dispatches if d.get("conflict") is True) + sum(
        1 for r in receipts if r.get("conflict") is True
    )
    cancelled_cnt = sum(1 for d in dispatches if d.get("cancelled") is True) + sum(
        1 for r in receipts if r.get("cancelled") is True
    )
    query_only_cnt = sum(1 for r in receipts if r.get("queryOnly") is True)
    window_gap = bool(
        session.get("evidenceTruncated")
        or session.get("checksOverflow")
        or session.get("cancelledCheckOverflow")
        or int(session.get("pendingQueueOverflows") or 0) > 0
        or int(session.get("callsOverflows") or 0) > 0
    )
    v = verdict(session)
    br = blind_review_status(session, config)
    br_status = str(br.get("status") or "not_applicable")
    br_unresolved = int(br.get("unresolvedCount") or 0)
    br_issue = br_status in ("blocked", "failed", "needs_human_review", "stale") or br_unresolved > 0
    br_required = br_status != "not_applicable"
    br_passed = (not br_required) or (
        br_status == "passed" and br_unresolved == 0 and bool(session.get("postPlanReviewDone"))
    )
    cur_rev = int(session.get("revision") or 0)
    cur_plan = str(session.get("planId") or "")
    cur_dispatches = [
        d
        for d in dispatches
        if int(d.get("revision") or 0) == cur_rev
        and (not cur_plan or not str(d.get("planId") or "") or str(d.get("planId") or "") == cur_plan)
    ]
    cur_receipts = [
        r
        for r in receipts
        if int(r.get("revision") or 0) == cur_rev
        and (not cur_plan or str(r.get("planId") or "") == cur_plan)
    ]
    cur_wait_exhausted = bool(
        str(stop_sum.get("reason") or "") in WAIT_LIMIT_STOP_REASONS
        or any(bool(r.get("waitExhausted")) for r in cur_receipts)
    )
    cur_active_cnt = sum(1 for d in cur_dispatches if d.get("active") is True)
    cur_unknown_cnt = sum(1 for d in cur_dispatches if str(d.get("receiptState") or "") == "unknown")
    cur_conflict_cnt = sum(1 for d in cur_dispatches if d.get("conflict") is True) + sum(
        1 for r in cur_receipts if r.get("conflict") is True
    )
    cur_cancelled_cnt = sum(1 for d in cur_dispatches if d.get("cancelled") is True) + sum(
        1 for r in cur_receipts if r.get("cancelled") is True
    )
    has_dispatch_issue = any(
        str(d.get("receiptState") or "") in ("reconciled_with_issue", "unknown")
        or d.get("conflict") is True
        or d.get("cancelled") is True
        for d in cur_dispatches
    )
    # 同一当前修订+计划内：同命令（含参数摘要）若后续已有干净 passed/0，则较早的 failed/unknown/midRunInputChanged 视为已解决
    ordered_cur = sorted(
        enumerate(cur_receipts),
        key=lambda pair: (int(pair[1].get("seq") or 0), pair[0]),
    )
    last_clean_order: dict[tuple[str, str], int] = {}
    for ord_idx, (_, r_item) in enumerate(ordered_cur):
        r_res = r_item.get("result") if isinstance(r_item.get("result"), dict) else {}
        is_clean_pass = bool(
            r_res.get("status") == "passed"
            and r_res.get("exitCode") == 0
            and not r_item.get("conflict")
            and not r_item.get("cancelled")
            and not r_item.get("midRunInputChanged")
            and not r_item.get("waitExhausted")
            and not r_item.get("logTruncated")
            and not r_item.get("queryOnly")
            and not (r_item.get("evidenceGaps") or [])
        )
        if is_clean_pass:
            ck = (str(r_item.get("command") or ""), str(r_item.get("commandArgsDigest") or ""))
            last_clean_order[ck] = ord_idx
    has_cur_receipt_issue = False
    for ord_idx, (_, r_item) in enumerate(ordered_cur):
        if r_item.get("conflict") is True or r_item.get("cancelled") is True or r_item.get("waitExhausted") is True:
            has_cur_receipt_issue = True
            break
        r_status = str((r_item.get("result") or {}).get("status") or "unknown")
        if r_item.get("midRunInputChanged") is True or r_status in ("failed", "unknown"):
            ck = (str(r_item.get("command") or ""), str(r_item.get("commandArgsDigest") or ""))
            if last_clean_order.get(ck, -1) <= ord_idx:
                has_cur_receipt_issue = True
                break
    has_cur_passed_receipt = any(
        (r.get("result") or {}).get("status") == "passed"
        and (r.get("result") or {}).get("exitCode") == 0
        and not r.get("conflict")
        and not r.get("cancelled")
        and not r.get("midRunInputChanged")
        and not r.get("waitExhausted")
        and not r.get("logTruncated")
        and not r.get("queryOnly")
        and not (r.get("evidenceGaps") or [])
        for r in cur_receipts
    )
    received = bool(cur_receipts or (br_required and br_status != "pending") or has_dispatch_issue or has_cur_receipt_issue)
    if br_required and br_status == "pending" and cur_active_cnt > 0 and not has_dispatch_issue and not cur_conflict_cnt and not cur_wait_exhausted:
        received = False
    passed_all = bool(
        not cur_wait_exhausted
        and not window_gap
        and cur_active_cnt == 0
        and cur_unknown_cnt == 0
        and cur_conflict_cnt == 0
        and cur_cancelled_cnt == 0
        and not has_dispatch_issue
        and not has_cur_receipt_issue
        and not br_issue
        and br_passed
        and (v is True or (v is None and not session.get("requiredChecks") and has_cur_passed_receipt))
    )
    receipt_state = classify_receipt_state(
        received=received,
        passed=passed_all,
        identity_verified=not window_gap,
        unresolved_count=br_unresolved,
        conflict=(cur_conflict_cnt > 0),
        cancelled=(cur_cancelled_cnt > 0),
        wait_exhausted=cur_wait_exhausted,
        window_gap=window_gap,
    )
    delivery_passed = bool(receipt_state == "certified" and v is True and not cur_wait_exhausted)
    bi = sanitize_build_identity(session.get("buildIdentity")) or compute_build_identity()
    rt = compute_runtime_identity(build_identity=bi)
    advice = sanitize_reuse_advice(session.get("reuseAdvice")) or {
        "skipEnforced": False,
        "advice": "rerun",
        "matchedReceiptId": "",
        "reasons": ["no_prior_receipt"],
        "sameVersionDifferentPackage": False,
    }
    recovery_action = "allow_new"
    recovery_reasons: list[str] = []
    for d in dispatches:
        chk = should_redispatch_execution(
            ledger,
            dispatch_id=str(d.get("dispatchId") or ""),
            target_digest=str(d.get("targetDigest") or ""),
        )
        if not chk["allowDispatch"]:
            act = str(chk["action"])
            if act == "resolve_conflict" or recovery_action == "allow_new":
                recovery_action = act
            elif act == "reconcile_first" and recovery_action == "wait_existing":
                recovery_action = act
            if chk.get("reason") and chk["reason"] not in recovery_reasons:
                recovery_reasons.append(str(chk["reason"]))
    return {
        "receiptState": receipt_state,
        "deliveryPassed": delivery_passed,
        "waitExhausted": wait_exhausted,
        "executionCount": len(receipts),
        "queryOnlyCount": query_only_cnt,
        "dispatchCount": len(dispatches),
        "activeDispatchCount": active_cnt,
        "unknownDispatchCount": unknown_cnt,
        "conflictCount": conflict_cnt,
        "cancelledCount": cancelled_cnt,
        "recoveryAction": recovery_action,
        "recoveryReasons": recovery_reasons,
        "buildIdentity": bi,
        "runtimeIdentity": rt,
        "reuseAdvice": advice,
        "dispatches": dispatches,
    }


def build_verification_report(conv_id: str | None, data_dir: str | Path | None = None) -> dict:
    from core.handoff import report

    resolved_dir = resolve_data_dir(data_dir)
    session, found, warning = _export_target(conv_id, resolved_dir)
    cfg = load_config(data_dir=resolved_dir)
    project_name = safe_project_label(session.get("projectName", ""))
    notice = f"> {warning}。\n\n" if warning else ""
    proj_line = f"**项目** `{project_name}`\n\n" if project_name else ""
    scopes = scope_summary(session, cfg)
    br = blind_review_status(session, cfg)
    return {
        "conversationId": session["conversationId"], "revision": session["revision"],
        "projectName": project_name,
        "found": found, "recovered": session["stateRecovered"],
        "checks": snapshot(session), "passed": verdict(session),
        "scopes": scopes,
        "blindReview": br,
        "diagnostics": _lazy_build_revision_diagnostics(session),
        "receiptSummary": build_receipt_summary(session, cfg),
        "findings": session["assertionFindings"],
        "markdown": f"# 交付验收 · {session['conversationId']}\n\n" + notice + proj_line + report(session, cfg) + "\n",
    }


def build_session_handoff_markdown(
    conv_id: str | None = None,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """基于本地会话状态与脱敏审计记录生成零敏感信息的 Markdown 交接卡骨架。"""
    from core.handoff import next_step, report

    resolved_dir = resolve_data_dir(data_dir)
    session, found, warning = _export_target(conv_id, resolved_dir)

    edited_raw = session.get("sessionEditedFiles") or session.get("editedSourceFiles") or []
    edited_files = [str(p) for p in edited_raw if isinstance(p, str) and safe_path(p)]
    shown_files = edited_files[:30]
    cfg = load_config(data_dir=resolved_dir)
    breaker_enabled = cfg.get("circuitBreakerMode", "force_ask") != "off"
    breaker_locked = bool(breaker_enabled and session.get("circuitBreakerTripped"))
    plan_locked = bool(session.get("planLockActive") and not session.get("planApproved"))
    locked = bool(breaker_locked or plan_locked)
    lock_desc = warning or "正常"
    if breaker_locked:
        lock_desc = "熔断锁定（待弹窗确认或手动解锁）"
    elif plan_locked:
        lock_desc = "Plan 待审批锁"

    # 优先读取会话级累计测试状态，兼容旧版本仅有单轮字段的会话文件
    has_session_test = bool(str(session.get("sessionLastTestCmd") or "").strip()) or isinstance(
        session.get("sessionLastTestPassed"), bool
    )
    if has_session_test:
        last_test_passed = session.get("sessionLastTestPassed")
        last_test_cmd = str(session.get("sessionLastTestCmd") or "").strip()
        dirty = bool(session.get("sessionDirtySinceLastTest"))
    else:
        last_test_passed = session.get("lastTestPassed")
        last_test_cmd = str(session.get("lastTestCmd") or "").strip()
        dirty = bool(session.get("dirtySinceLastTest") or session.get("sessionDirtySinceLastTest"))

    passed_line = failed_line = "无"
    if last_test_passed is True:
        passed_line = f"`{last_test_cmd}`（通过）" if last_test_cmd else "最近测试通过"
        untested_line = "存在测试通过后的新增源码修改，交付前需重跑校验" if dirty else "无"
    elif last_test_passed is False:
        failed_line = f"`{last_test_cmd}`（最近一次失败）" if last_test_cmd else "最近一次校验失败"
        untested_line = "无"
    else:
        untested_line = "本会话尚未记录到真实测试命令执行"

    all_audits = read_audit(data_dir=resolved_dir, limit=MAX_AUDIT_LINES)
    sess_audits = [
        rec for rec in all_audits if rec.get("conversationId") == session["conversationId"]
    ][:5]

    verified = bool(session["checks"] or session["requiredChecks"])
    if verified:
        last_test_passed = verdict(session)
    approval = "本会话记录了计划批准" if session["planApproved"] else "未记录计划批准"
    project_name = safe_project_label(session.get("projectName", ""))
    lines = [
        f"# Session Handoff（{session['conversationId']}）", "",
        "## 1. 目标与已批准计划", f"- {approval}。具体目标与计划内容待补充。", "",
        "## 2. 当前进度",
        *( [f"- 项目：`{project_name}`"] if project_name else [] ),
        f"- 状态：{lock_desc} · 自动重试 {session['retryCount']} 次 · 连续失败 {session['consecutiveCmdFailures']} 次",
        f"- 源码版本 r{session['revision']} · 最近路由 {session['lastRoute'] or '未记录'}", "",
        f"## 3. 已修改文件（{len(edited_files)} 个）",
    ]
    lines += [f"  - `{fpath}`" for fpath in shown_files]
    if session["hasHiddenEdits"]:
        lines.append("  - 部分修改的路径已隐藏，仍计入源码版本和验收。")
    elif not shown_files:
        lines.append("  - 暂无记录")
    if len(edited_files) > len(shown_files):
        lines.append(f"  - … 其余 {len(edited_files) - len(shown_files)} 个文件已省略")

    lines.extend(["", "## 4. 已确认的重要决策", "- 待补充，插件不保存原始对话。", "",
                  "## 5. 测试与验收结果"])
    scopes = scope_summary(session, cfg)
    br = blind_review_status(session, cfg)
    if verified:
        lines.append(report(session, cfg))
    else:
        lines.extend([f"- **Passed** {passed_line}", f"- **Failed** {failed_line}",
                      f"- **Untested** {untested_line}"])
        lines.append("")
        lines.append(report(session, cfg))
    receipt = build_receipt_summary(session, cfg)
    lines.extend([
        f"- 回执状态 {receipt['receiptState']}，交付通过 {receipt['deliveryPassed']}，等待耗尽 {receipt['waitExhausted']}",
        f"- 执行 {receipt['executionCount']}，仅查询 {receipt['queryOnlyCount']}，冲突 {receipt['conflictCount']}，取消 {receipt['cancelledCount']}",
        f"- 派发 {receipt['dispatchCount']}，活动 {receipt['activeDispatchCount']}，未知 {receipt['unknownDispatchCount']}",
        f"- 恢复操作 {receipt['recoveryAction']}",
    ])
    lines.extend(["", "## 6. 未解决问题与近期审计"])
    if warning and lock_desc != warning:
        lines.append(f"- {warning}。")
    lines += [
        f"- [{rec.get('ts') or ''}] `{rec.get('event') or ''}/{rec.get('action') or ''}`: {rec.get('reason') or ''}"
        for rec in sess_audits
    ] or ["- 本会话暂无拦截或熔断事件"]
    lines += ["", "## 7. 新会话首步指令", "- " + next_step(session), ""]

    return {
        "conversationId": session["conversationId"],
        "projectName": project_name,
        "found": found,
        "recovered": session["stateRecovered"],
        "editedCount": len(edited_files),
        "lastTestPassed": last_test_passed,
        "locked": locked,
        "scopes": scopes,
        "blindReview": br,
        "diagnostics": _lazy_build_revision_diagnostics(session),
        "receiptSummary": receipt,
        "markdown": "\n".join(lines),
    }
