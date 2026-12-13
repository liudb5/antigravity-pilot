"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import re
from pathlib import Path

from core import failure_tracker, verification
from core.redaction import fingerprint
from hooks.guards import is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import lookup_result


def check_parts(cmd: str, config: dict) -> tuple[list[str], bool]:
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


def outcome(payload: dict, path: Path | None, call_id: str) -> tuple[str, int | None, str]:
    """Host success without a log is valid for legacy synchronous PostToolUse."""
    state = host_status(payload)
    error = str(payload.get("error") or "").strip()
    code = payload.get("exitCode", payload.get("exit_code"))
    if type(code) is not int:
        code = None
    step = payload.get("stepIdx", payload.get("step_idx"))
    if not error and code is None and path:
        error, code = lookup_result(path, step if type(step) is int else None, call_id)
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


def finish_command(session: dict, config: dict, cmd: str, revision: int,
                   error: str, code: int | None, status: str, readonly: bool) -> None:
    parts, reliable = check_parts(cmd, config)
    if parts:
        verification.record(session, cmd, status if reliable or error else "unknown",
                            code if reliable else None, revision, config, parts)
    if error and not readonly:
        failure_tracker.failed(session, cmd, error, bool(parts))
    elif not error and reliable and status == "passed" and not readonly:
        session["consecutiveCmdFailures"] = 0
        if parts and session["lastTestPassed"] is True:
            failure_tracker.reset(session)
