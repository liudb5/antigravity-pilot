"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core import failure_tracker, verification
from core.redaction import fingerprint
from hooks.guards import is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import lookup_evidence, lookup_result


def check_parts(cmd: str, config: dict) -> tuple[list[str], bool]:
    # 先剥离 `2>&1`、`>/dev/null` 等不影响退出码的重定向，再切分并判定可靠性
    cmd = verification.normalize_check_command(cmd)
    parts = verification.split_chain(cmd)
    required = verification.required_commands(config)

    def tracked(value: str) -> bool:
        return value in required or is_test_or_verify_command(value, config)

    if not parts or has_masked_exit_code(cmd):
        # A pipeline may report the exit of its last command. Never grant a pass.
        first = re.split(r"[;|&\n]", cmd, maxsplit=1)[0].strip()
        return ([first] if tracked(first) else []), False
    return [part for part in parts if tracked(part)], True


IN_PROGRESS = frozenset({"RUNNING", "PENDING", "IN_PROGRESS", "QUEUED"})
NOT_EXECUTED = frozenset({"CANCELLED", "CANCELED", "REJECTED", "DENIED", "SKIPPED", "BLOCKED", "ABORTED"})


def host_status(payload: dict) -> str:
    return str(payload.get("status") or "").strip().upper()


def outcome(
    payload: dict, path: Path | None, call_id: str, cmd: str = ""
) -> tuple[str, int | None, str]:
    """Host success without a log is valid for legacy synchronous PostToolUse."""
    state = host_status(payload)
    error = str(payload.get("error") or "").strip()
    code = payload.get("exitCode", payload.get("exit_code"))
    if type(code) is not int:
        code = None
    step = payload.get("stepIdx", payload.get("step_idx"))
    step_int = step if type(step) is int else None
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    if not error and code is None and path:
        # 仅在传入 stepIdx 时尝试用命令指纹对齐 PLANNER_RESPONSE 步号，避免未落盘时误中历史步骤
        lookup_hash = cmd_hash if step_int is not None else ""
        error, code = lookup_result(path, step_int, call_id, cmd_hash=lookup_hash)
    if state in ("ERROR", "FAILED", "FAILURE") and not error:
        error = "tool execution failed"
    if code and not error:
        error = f"exit status {code}"
    if error:
        match = re.search(r"(?:exit status|exited with code|exit code)\s+(-?\d+)", error, re.I)
        if code is None and match:
            code = int(match[1])
        return error, code, "failed"
    if state in IN_PROGRESS or state in NOT_EXECUTED or (
        state not in ("", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED", "DONE") and code is None
    ) or (
        code is None and ((path and not payload.get("error")) or "exitCode" in payload or "exit_code" in payload)
    ):
        return "", None, "unknown"
    return "", code, "passed"


def begin(session: dict, call_id: str) -> bool:
    key = fingerprint(call_id)
    pending = session["pendingChecks"]
    if key in pending or key in session["recentCalls"]:
        return False
    if len(pending) >= 128:
        pending.pop(next(iter(pending)))
    pending[key] = session["revision"]
    return True


def close_call(session: dict, key: str) -> int:
    """Finish or deny a call once. Delayed duplicate completions cannot certify an edit."""
    session["recentCalls"] = (session["recentCalls"] + [key])[-128:]
    return session["pendingChecks"].pop(key, session["revision"])


def finish_command(
    session: dict,
    config: dict,
    cmd: str,
    revision: int,
    error: str,
    code: int | None,
    status: str,
    readonly: bool,
    *,
    step: int | None = None,
    call_id: str = "",
    min_step: int | None = None,
) -> None:
    parts, reliable = check_parts(cmd, config)
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    if parts:
        verification.record(
            session,
            cmd,
            status if reliable or error else "unknown",
            code if reliable else None,
            revision,
            config,
            parts,
            step=step,
            call_id=call_id,
            cmd_hash=cmd_hash,
            min_step=min_step,
            reliable=reliable,
        )
    if error and not readonly:
        failure_tracker.failed(session, cmd, error, bool(parts))
        session["lastFailSeq"] = int(session.get("checkSeq") or 0)
    elif not error and reliable and status == "passed" and not readonly:
        session["consecutiveCmdFailures"] = 0
        session["lastPassSeq"] = int(session.get("checkSeq") or 0)
        if parts and session["lastTestPassed"] is True:
            failure_tracker.reset(session)


def breaker_mode(config: dict[str, Any] | None) -> str:
    """获取当前生效的熔断保护方式（force_ask 弹窗确认 / deny 硬锁写 / off 关闭）。"""
    mode = str((config or {}).get("circuitBreakerMode") or "force_ask")
    return mode if mode in ("force_ask", "deny", "off") else "force_ask"


def trip_breaker_if_needed(session: dict[str, Any], config: dict[str, Any] | None) -> bool:
    """统一的熔断判定：即时结果与延迟回填共用，返回本次是否新触发熔断。"""
    if config is None or breaker_mode(config) == "off" or session.get("circuitBreakerTripped"):
        return False
    threshold = int(config.get("circuitBreakerThreshold") or 3)
    if not (
        int(session.get("consecutiveCmdFailures") or 0) >= threshold
        or int(session.get("editFailCycles") or 0) >= threshold
        or int(session.get("repeatedFailures") or 0) >= threshold
    ):
        return False
    session["circuitBreakerTripped"] = True
    session["breakerAskTriggered"] = False
    session["breakerPrompted"] = False
    session["pendingBreakerUnlockCallIds"] = []
    return True


def reconcile_pending(
    session: dict,
    config: dict | None,
    path: Path | None,
    *,
    update_failures: bool = True,
) -> bool:
    """按调用执行顺序逐条用已落盘的 transcript.jsonl 结算待对账调用。

    每条结算出的结果都按即时路径的语义更新失败计数并判定熔断，
    使集中回填与逐次回填得到相同的计数与熔断结论。
    """
    if not path or not verification.has_pending_checks(session):
        return False
    queue = session["pendingReconciles"]
    changed = False
    # 已认领的结果行：历史已结算调用的步号 + 仍在队列中绑定了步号的调用
    claimed = verification.claimed_steps(session)
    for item in sorted(list(queue), key=lambda it: it["seq"]):
        if item not in queue:
            continue
        own_step = item.get("step")
        err, code, matched = lookup_evidence(
            path,
            own_step,
            str(item.get("callId") or ""),
            cmd_hash=str(item.get("cmdHash") or ""),
            min_step=item.get("minStep"),
            launch_floor=item.get("launchFloor"),
            exclude_steps=claimed - {own_step},
        )
        if type(matched) is int:
            # 命中结果行（哪怕仍在 RUNNING）即绑定并认领，执行更晚的调用不得再用
            if matched != own_step:
                item["step"] = matched
                changed = True
            claimed.add(matched)
        if failure_tracker.cancelled(err):
            queue.remove(item)
            verification.remember_claim(session, item.get("step"))
            if update_failures:
                session["pauseRetries"] = True
            changed = True
            continue
        if err or (code is not None and code != 0):
            status = "failed"
        elif code == 0:
            status = "passed"
        else:
            continue
        queue.remove(item)
        verification.remember_claim(session, item.get("step"))
        verification.settle(session, item, status, code, config)
        changed = True
        if not update_failures:
            continue
        # 按执行顺序计数：早于最近一次通过的失败不再计入，早于最近一次失败的通过不清零
        seq = item["seq"]
        if status == "failed":
            if seq > int(session.get("lastPassSeq") or 0):
                failure_tracker.failed(session, str(item.get("label") or ""), err or f"exit status {code}", True)
                session["lastFailSeq"] = max(int(session.get("lastFailSeq") or 0), seq)
        elif seq > int(session.get("lastFailSeq") or 0):
            session["consecutiveCmdFailures"] = 0
            session["lastPassSeq"] = max(int(session.get("lastPassSeq") or 0), seq)
            if session.get("lastTestPassed") is True:
                failure_tracker.reset(session)
        trip_breaker_if_needed(session, config)
    return changed
