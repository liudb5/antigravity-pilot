"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core import failure_tracker, verification
from core.redaction import command_label, fingerprint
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


def _calls(session: dict) -> dict[str, dict[str, int]]:
    calls = session.get("calls")
    if not isinstance(calls, dict):
        calls = session["calls"] = {}
    return calls


def begin(session: dict, call_id: str) -> bool:
    key = fingerprint(call_id)
    pending = session["pendingChecks"]
    if key in pending or key in session["recentCalls"]:
        return False
    if len(pending) >= 128:
        pending.pop(next(iter(pending)))
    rev = session["revision"]
    pending[key] = rev
    calls = _calls(session)
    if key not in calls:
        if len(calls) >= 128:
            calls.pop(next(iter(calls)))
        calls[key] = {"rev": rev, "seq": verification.next_seq(session)}
    return True


def call_identity(session: dict, key: str) -> tuple[int, int]:
    """查询或首次分配进行中调用的 (源码版本, 执行序号)，同一次调用的所有回调共享同一身份。"""
    if not key:
        return session["revision"], verification.next_seq(session)
    calls = _calls(session)
    info = calls.get(key)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        return info["rev"], info["seq"]
    pending = session["pendingChecks"]
    if key not in pending and len(pending) >= 128:
        pending.pop(next(iter(pending)))
    rev = pending.setdefault(key, session["revision"])
    seq = verification.next_seq(session)
    if len(calls) >= 128:
        calls.pop(next(iter(calls)))
    calls[key] = {"rev": rev, "seq": seq}
    return rev, seq


def close_call(session: dict, key: str) -> int:
    """Finish or deny a call once. Delayed duplicate completions cannot certify an edit."""
    if key and key not in session["recentCalls"]:
        session["recentCalls"] = (session["recentCalls"] + [key])[-128:]
    info = _calls(session).pop(key, None) if key else None
    rev = session["pendingChecks"].pop(key, None) if key else None
    if isinstance(info, dict) and type(info.get("rev")) is int:
        return info["rev"]
    return rev if type(rev) is int else session["revision"]


def close_call_identity(session: dict, key: str) -> tuple[int, int]:
    """关闭调用并返回其首次分配的 (源码版本, 执行序号)；若未登记过则即时分配。"""
    if not key:
        return session["revision"], verification.next_seq(session)
    if key not in session["recentCalls"]:
        session["recentCalls"] = (session["recentCalls"] + [key])[-128:]
    info = _calls(session).pop(key, None)
    rev = session["pendingChecks"].pop(key, None)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        return info["rev"], info["seq"]
    return (rev if type(rev) is int else session["revision"]), verification.next_seq(session)


def _item_event_key(item: dict[str, Any]) -> str:
    """从待对账记录还原其去重事件键（与 PostToolUse 的 event_key 一致）。"""
    ev = str(item.get("eventKey") or "")
    if ev:
        return ev
    cid = str(item.get("callId") or "")
    if cid:
        return fingerprint(cid)
    step = item.get("step")
    if type(step) is int:
        return fingerprint(f"{step}:run_command")
    return ""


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
    seq: int | None = None,
    event_key: str = "",
) -> None:
    parts, reliable = check_parts(cmd, config)
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    if type(seq) is not int or seq <= 0:
        seq = verification.next_seq(session)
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
            seq=seq,
            event_key=event_key,
        )
    if error and not readonly:
        label = command_label(" && ".join(parts)) if parts else command_label(cmd)
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        account_outcome(
            session,
            config,
            seq=seq,
            ok=False,
            command=label,
            error=error,
            test=bool(parts),
            all_passed=False,
            dirty=dirty,
        )
    elif not error and reliable and status == "passed" and not readonly:
        label = command_label(" && ".join(parts)) if parts else command_label(cmd)
        all_passed = False
        if parts:
            passed_keys = [verification.identity(p) for p in parts]
            clear_keys = [verification.identity(" && ".join(parts))] if len(parts) > 1 else ()
            all_passed = verification.verdict_as_of(
                session, revision, seq, passed_keys, clear_keys=clear_keys
            ) is True
        account_outcome(
            session,
            config,
            seq=seq,
            ok=True,
            command=label,
            test=bool(parts),
            all_passed=all_passed,
            dirty=False,
        )


def _apply_outcome_step(session: dict[str, Any], config: dict[str, Any] | None, entry: dict[str, Any]) -> None:
    """按单条脱敏结算记录推进失败统计与熔断判定。"""
    seq = entry["seq"]
    if not entry["ok"]:
        failure_tracker.apply_failed(session, entry["key"], entry["kind"], entry["test"], entry["dirty"])
        session["lastFailSeq"] = max(int(session.get("lastFailSeq") or 0), seq)
        trip_breaker_if_needed(session, config)
    else:
        session["consecutiveCmdFailures"] = 0
        session["lastPassSeq"] = max(int(session.get("lastPassSeq") or 0), seq)
        if entry["test"] and entry["allPassed"]:
            failure_tracker.reset(session)


def account_outcome(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    *,
    seq: int,
    ok: bool,
    command: str,
    error: str = "",
    test: bool = False,
    all_passed: bool = False,
    dirty: bool = False,
) -> None:
    """即时结果与延迟回填共用的失败/通过统计入口。

    顺序到达时直接增量更新（兼容旧会话与单测预置计数）；乱序迟到时按 seq 升序重放
    outcomeLog，确保任意到达顺序得到与逐条即时返回一致的失败计数与熔断结论。
    """
    if ok:
        entry = {"seq": seq, "ok": True, "key": "", "kind": "",
                 "test": bool(test), "allPassed": bool(all_passed), "dirty": False}
    else:
        key, kind = failure_tracker.signature(command, error, bool(test))
        entry = {"seq": seq, "ok": False, "key": key, "kind": kind,
                 "test": bool(test), "allPassed": False, "dirty": bool(dirty)}
    log = session.get("outcomeLog")
    if not isinstance(log, list):
        log = session["outcomeLog"] = []
    # 同 seq 去重；判断是否为严格顺序追加
    log[:] = [rec for rec in log if rec.get("seq") != seq]
    in_order = not log or seq > log[-1]["seq"]
    log.append(entry)
    if not in_order:
        log.sort(key=lambda rec: rec["seq"])
    if len(log) > 64:
        del log[:-64]
    if in_order:
        _apply_outcome_step(session, config, entry)
        return
    # 乱序迟到：按执行顺序从头重放失败计数与熔断判定
    session.update(lastFailureKey="", failureKind="", repeatedFailures=0,
                   editFailCycles=0, consecutiveCmdFailures=0, lastFailSeq=0, lastPassSeq=0)
    for rec in log:
        _apply_outcome_step(session, config, rec)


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
            max_planner_step=verification.planner_ceiling(
                session, item["revision"], item.get("launchFloor")
            ),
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
            close_call(session, _item_event_key(item))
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
        # 日志回填结算后立即关闭该调用身份，防止随后到达的最终回调重复计数
        close_call(session, _item_event_key(item))
        verification.settle(session, item, status, code, config)
        changed = True
        if not update_failures:
            continue
        if status == "failed":
            dirty = bool(
                session.get("dirtySinceLastTest")
                or session.get("turnSourceEdited")
                or session.get("editedSourceFiles")
            )
            account_outcome(
                session,
                config,
                seq=item["seq"],
                ok=False,
                command=str(item.get("label") or ""),
                error=err or f"exit status {code}",
                test=True,
                all_passed=False,
                dirty=dirty,
            )
        else:
            members = item.get("members") or []
            passed_keys = [m[0] for m in members] if len(members) > 1 else [item["key"]]
            clear_keys = [item["key"]] if len(members) > 1 else ()
            all_passed = verification.verdict_as_of(
                session, item["revision"], item["seq"], passed_keys, clear_keys=clear_keys
            ) is True
            account_outcome(
                session,
                config,
                seq=item["seq"],
                ok=True,
                command=str(item.get("label") or ""),
                test=True,
                all_passed=all_passed,
                dirty=False,
            )
    return changed
