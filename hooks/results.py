"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import re
from pathlib import Path

from core import failure_tracker, verification
from core.redaction import fingerprint
from hooks.guards import is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import lookup_result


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
    elif not error and reliable and status == "passed" and not readonly:
        session["consecutiveCmdFailures"] = 0
        if parts and session["lastTestPassed"] is True:
            failure_tracker.reset(session)


def reconcile_pending(
    session: dict,
    config: dict | None,
    path: Path | None,
    *,
    update_failures: bool = True,
) -> bool:
    """使用已落盘的 transcript.jsonl 回填之前因刷盘延迟或后台执行标记为 unknown 的检查项。"""
    if not path or not verification.has_pending_checks(session):
        return False
    changed = False
    for key, entry in list((session.get("checks") or {}).items()):
        if not isinstance(entry, dict):
            continue
        p_step = entry.get("pendingStep")
        p_step_int = p_step if type(p_step) is int else None
        p_call = str(entry.get("pendingCallId") or "")
        p_hash = str(entry.get("pendingCmdHash") or "")
        p_min = entry.get("pendingMinStep")
        p_min_int = p_min if type(p_min) is int else None
        p_floor = entry.get("pendingLaunchFloor")
        p_floor_int = p_floor if type(p_floor) is int else None
        if p_step_int is None and not p_call and not p_hash:
            continue
        err, code = lookup_result(
            path,
            p_step_int,
            p_call,
            cmd_hash=p_hash,
            min_step=p_min_int,
            launch_floor=p_floor_int,
        )
        if failure_tracker.cancelled(err):
            verification.clear_pending_meta(entry)
            if update_failures:
                session["pauseRetries"] = True
            changed = True
            continue
        entry_name = str(entry.get("name") or "")
        p_rev = entry.get("pendingRevision")
        target_rev = p_rev if type(p_rev) is int else entry.get("revision")
        if err or (code is not None and code != 0):
            if verification.apply_reconciled(session, key, "failed", code, config):
                changed = True
                if update_failures and target_rev == session.get("revision"):
                    failure_tracker.failed(
                        session, entry_name, err or f"exit status {code}", True
                    )
        elif code == 0 and not err:
            if verification.apply_reconciled(session, key, "passed", 0, config):
                changed = True
                if update_failures and session.get("lastTestPassed") is True:
                    session["consecutiveCmdFailures"] = 0
                    failure_tracker.reset(session)
    return changed
