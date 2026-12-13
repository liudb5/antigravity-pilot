"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core import failure_tracker, verification
from core.redaction import command_label, fingerprint
from hooks.guards import is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import NOT_EXECUTED_STATUSES, lookup_evidence, lookup_result


def command_scope(cmd: str, config: dict) -> tuple[list[str], list[str], bool]:
    """拆分命令的完整规范化执行范围（保留 cd 等前置/后置子命令）与其中可识别的检查成员。"""
    # 先剥离 `2>&1`、`>/dev/null` 等不影响退出码的重定向，再切分并判定可靠性
    cmd = verification.normalize_check_command(cmd)
    all_parts = verification.split_chain(cmd)
    required = verification.required_commands(config)

    def tracked(value: str) -> bool:
        return value in required or is_test_or_verify_command(value, config)

    if not all_parts or has_masked_exit_code(cmd):
        # A pipeline may report the exit of its last command. Never grant a pass.
        first = re.split(r"[;|&\n]", cmd, maxsplit=1)[0].strip()
        members = [first] if tracked(first) else []
        return list(members), members, False
    members = [part for part in all_parts if tracked(part)]
    return (all_parts if members else []), members, True


def check_parts(cmd: str, config: dict) -> tuple[list[str], bool]:
    _, members, reliable = command_scope(cmd, config)
    return members, reliable


IN_PROGRESS = frozenset({"RUNNING", "PENDING", "IN_PROGRESS", "QUEUED"})
NOT_EXECUTED = NOT_EXECUTED_STATUSES


def host_status(payload: dict) -> str:
    return str(payload.get("status") or "").strip().upper()


def outcome_with_step(
    payload: dict, path: Path | None, call_id: str, cmd: str = ""
) -> tuple[str, int | None, str, int | None]:
    """解析宿主回调结果，同时返回本次实际消耗的结果行步号供即时认领。"""
    state = host_status(payload)
    step = payload.get("stepIdx", payload.get("step_idx"))
    step_int = step if type(step) is int else None
    if state in NOT_EXECUTED:
        return "", None, "unknown", step_int
    error = str(payload.get("error") or "").strip()
    code = payload.get("exitCode", payload.get("exit_code"))
    if type(code) is not int:
        code = None
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    matched_step = step_int
    if not error and code is None and path:
        # 仅在传入 stepIdx 时尝试用命令指纹对齐 PLANNER_RESPONSE 步号，避免未落盘时误中历史步骤
        lookup_hash = cmd_hash if step_int is not None else ""
        error, code, found_step = lookup_evidence(path, step_int, call_id, cmd_hash=lookup_hash)
        if type(found_step) is int:
            matched_step = found_step
    if state in ("ERROR", "FAILED", "FAILURE"):
        if not error:
            error = "tool execution failed"
        # 明确失败态下不采纳来自日志的矛盾退出码 0
        if code == 0 and "exitCode" not in payload and "exit_code" not in payload:
            code = None
    if code and not error:
        error = f"exit status {code}"
    if error:
        match = re.search(r"(?:exit status|exited with code|exit code)\s+(-?\d+)", error, re.I)
        if code is None and match:
            code = int(match[1])
        return error, code, "failed", matched_step
    if state in IN_PROGRESS or state in NOT_EXECUTED or (
        state not in ("", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED", "DONE") and code is None
    ) or (
        code is None and ((path and not payload.get("error")) or "exitCode" in payload or "exit_code" in payload)
    ):
        return "", None, "unknown", matched_step
    return "", code, "passed", matched_step


def outcome(
    payload: dict, path: Path | None, call_id: str, cmd: str = ""
) -> tuple[str, int | None, str]:
    """Host success without a log is valid for legacy synchronous PostToolUse."""
    error, code, status, _ = outcome_with_step(payload, path, call_id, cmd)
    return error, code, status


def _calls(session: dict) -> dict[str, dict[str, int]]:
    calls = session.get("calls")
    if not isinstance(calls, dict):
        calls = session["calls"] = {}
    return calls


def begin_key(session: dict, key: str) -> bool:
    """以脱敏事件键登记启动中检查调用的源码版本与执行序号（支持有 ID 与无 ID 带步号调用）。"""
    if not key:
        return False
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


def begin(session: dict, call_id: str) -> bool:
    return begin_key(session, fingerprint(call_id)) if call_id else False


def call_identity(session: dict, key: str, *, step: int | None = None) -> tuple[int, int]:
    """查询或首次分配进行中调用的 (源码版本, 执行序号)，同一次调用的所有回调共享同一身份。"""
    if not key:
        return verification.revision_for_step(session, step), verification.next_seq(session)
    calls = _calls(session)
    info = calls.get(key)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        return info["rev"], info["seq"]
    pending = session["pendingChecks"]
    if key not in pending and len(pending) >= 128:
        pending.pop(next(iter(pending)))
    default_rev = verification.revision_for_step(session, step)
    rev = pending.setdefault(key, default_rev)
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


def close_call_identity(session: dict, key: str, *, step: int | None = None) -> tuple[int, int]:
    """关闭调用并返回其首次分配的 (源码版本, 执行序号)；未预先登记时结合步号水位推断版本。"""
    if not key:
        return verification.revision_for_step(session, step), verification.next_seq(session)
    if key not in session["recentCalls"]:
        session["recentCalls"] = (session["recentCalls"] + [key])[-128:]
    info = _calls(session).pop(key, None)
    rev = session["pendingChecks"].pop(key, None)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        return info["rev"], info["seq"]
    resolved_rev = rev if type(rev) is int else verification.revision_for_step(session, step)
    return resolved_rev, verification.next_seq(session)


def _settled_calls(session: dict) -> dict[str, dict[str, Any]]:
    settled = session.get("settledCalls")
    if not isinstance(settled, dict):
        settled = session["settledCalls"] = {}
    return settled


def remember_settled(
    session: dict,
    event_key: str,
    revision: int,
    seq: int,
    ok: bool,
    *,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    label: str = "",
) -> None:
    """登记已结算调用的脱敏结论摘要与检查键，供冲突终态回调（即使省略 args）撤销认证。"""
    if not event_key:
        return
    settled = _settled_calls(session)
    if event_key not in settled and len(settled) >= 128:
        settled.pop(next(iter(settled)))
    settled[event_key] = {
        "rev": revision,
        "seq": seq,
        "ok": bool(ok),
        "key": str(check_key)[:64],
        "members": [str(mk)[:64] for mk in member_keys[:32]],
        "label": command_label(label)[:120],
    }


def _resolve_settled_target(
    settled: dict[str, Any], cmd: str, config: dict | None
) -> tuple[str, list[str], str]:
    """优先取 settledCalls 已存脱敏检查目标，旧会话缺省时回退解析当前命令参数。"""
    key = str(settled.get("key") or "")
    members = [str(mk) for mk in (settled.get("members") or []) if isinstance(mk, str) and mk]
    label = str(settled.get("label") or "")
    if key:
        return key, members, label or (command_label(cmd) if cmd else "")
    scope, parts, _ = command_scope(cmd, config or {})
    if not parts:
        return "", [], command_label(cmd) if cmd else ""
    is_group = len(scope) > 1
    open_cmd = " && ".join(scope) if is_group else parts[0]
    return (
        verification.identity(open_cmd),
        [verification.identity(p) for p in parts] if is_group else [],
        command_label(open_cmd),
    )


def revoke_passed_call(
    session: dict,
    config: dict | None,
    *,
    event_key: str,
    settled: dict[str, Any],
    cmd: str,
    remove_outcome: bool,
) -> tuple[str, list[str], str]:
    """当已认证通过的调用收到冲突的失败或未执行终态回调时，撤销通过并恢复同版本仍有效的先前结果。"""
    revision, seq = settled["rev"], settled["seq"]
    check_key, member_keys, label = _resolve_settled_target(settled, cmd, config)
    log = session.get("outcomeLog")
    if isinstance(log, list) and remove_outcome:
        log[:] = [rec for rec in log if rec.get("seq") != seq]
    fallback_chain_pass: dict[str, int] | None = None
    restore_failure: dict[str, Any] | None = None
    if check_key and isinstance(log, list):
        for rec in reversed(log):
            if rec.get("seq") == seq or rec.get("ckey") != check_key or rec.get("rev") != revision:
                continue
            if rec.get("ok") is True:
                if member_keys and bool(rec.get("mkeys")):
                    fallback_chain_pass = {"rev": rec["rev"], "seq": rec["seq"]}
            elif remove_outcome:
                # 取消撤销后，若该检查在同版本中先前仍有未消除的失败，恢复原失败记录
                restore_failure = {"rev": rec["rev"], "seq": rec["seq"], "label": label}
            break
    verification.revoke_pass(
        session,
        check_key=check_key,
        member_keys=member_keys,
        revision=revision,
        seq=seq,
        config=config,
        fallback_chain_pass=fallback_chain_pass,
        restore_failure=restore_failure,
    )
    if remove_outcome:
        _settled_calls(session).pop(event_key, None)
        if isinstance(log, list):
            _replay_outcomes(session, config, log, allow_untrip=False)
    return check_key, member_keys, label


def override_settled_failure(
    session: dict,
    config: dict | None,
    *,
    event_key: str,
    settled: dict[str, Any],
    cmd: str,
    error: str,
    code: int | None,
    readonly: bool,
    claimed_step: int | None = None,
) -> None:
    """已认证通过的调用收到冲突明确失败回调时，撤销原通过并以原 (rev, seq) 改写失败（不依赖 args）。"""
    revision, seq = settled["rev"], settled["seq"]
    check_key, member_keys, label = revoke_passed_call(
        session, config, event_key=event_key, settled=settled, cmd=cmd, remove_outcome=False
    )
    if type(claimed_step) is int:
        verification.remember_claim(session, claimed_step)
    remember_settled(
        session,
        event_key,
        revision,
        seq,
        ok=False,
        check_key=check_key,
        member_keys=member_keys,
        label=label,
    )
    if check_key:
        verification.apply_settled_failure(
            session,
            key=check_key,
            label=label,
            revision=revision,
            seq=seq,
            code=code,
            config=config,
        )
    if check_key or not readonly:
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        account_outcome(
            session,
            config,
            seq=seq,
            revision=revision,
            ok=False,
            command=label or command_label(cmd),
            error=error or (f"exit status {code}" if code is not None else "tool execution failed"),
            test=bool(check_key),
            dirty=dirty,
            check_key=check_key,
            member_keys=member_keys,
        )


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
        cmd_hash = str(item.get("cmdHash") or "")
        if cmd_hash:
            return fingerprint(f"{step}:run_command:{cmd_hash}")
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
    claimed_step: int | None = None,
) -> None:
    scope, parts, reliable = command_scope(cmd, config)
    is_group = len(scope) > 1
    open_cmd = " && ".join(scope) if is_group else (parts[0] if parts else "")
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    if type(seq) is not int or seq <= 0:
        seq = verification.next_seq(session)
    if status in ("passed", "failed"):
        # 即时结算时同步登记已消耗的结果行步号，防止后续调用重复认领
        used_step = claimed_step if type(claimed_step) is int else step
        if type(used_step) is int:
            verification.remember_claim(session, used_step)
    effective_status = status if reliable or error else "unknown"
    open_key = verification.identity(open_cmd) if open_cmd else ""
    open_members = [verification.identity(p) for p in parts] if is_group else []
    open_label = command_label(open_cmd) if parts else command_label(cmd)
    if effective_status in ("passed", "failed") and event_key:
        remember_settled(
            session,
            event_key,
            revision,
            seq,
            ok=(effective_status == "passed"),
            check_key=open_key,
            member_keys=open_members,
            label=open_label,
        )
    if parts:
        verification.record(
            session,
            cmd,
            effective_status,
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
            scope_commands=scope,
        )
    if error and not readonly:
        label = command_label(open_cmd) if parts else command_label(cmd)
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        account_outcome(
            session,
            config,
            seq=seq,
            revision=revision,
            ok=False,
            command=label,
            error=error,
            test=bool(parts),
            dirty=dirty,
            check_key=verification.identity(open_cmd) if open_cmd else "",
            member_keys=[verification.identity(p) for p in parts] if is_group else [],
        )
    elif not error and reliable and status == "passed" and not readonly:
        label = command_label(open_cmd) if parts else command_label(cmd)
        account_outcome(
            session,
            config,
            seq=seq,
            revision=revision,
            ok=True,
            command=label,
            test=bool(parts),
            dirty=False,
            check_key=verification.identity(open_cmd) if open_cmd else "",
            member_keys=[verification.identity(p) for p in parts] if is_group else [],
        )


def _apply_virtual_check(virtual_checks: dict[str, dict[str, Any]], rec: dict[str, Any]) -> None:
    """在重放虚拟快照上应用单条脱敏结算结果，与 record() 规则同构。"""
    ckey = rec.get("ckey") or ""
    if not rec["test"] or not ckey:
        return
    mkeys = rec.get("mkeys") or []
    rev, seq = rec["rev"], rec["seq"]
    if rec["ok"] and mkeys:
        virtual_checks.pop(ckey, None)
        for mk in mkeys:
            virtual_checks[mk] = {"name": mk, "revision": rev, "exitCode": 0, "status": "passed", "seq": seq}
    else:
        virtual_checks[ckey] = {
            "name": ckey,
            "revision": rev,
            "exitCode": 0 if rec["ok"] else 1,
            "status": "passed" if rec["ok"] else "failed",
            "seq": seq,
        }


def _replay_outcomes(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    log: list[dict[str, Any]],
    *,
    allow_untrip: bool,
) -> bool:
    """按执行序号 seq 从头重放脱敏结算流水，精确还原失败历史与熔断状态，且不抹除重复修改计数。

    返回流水最后一条是否达成整体验收通过（供调用方决定是否顺带清零 repeatedPatches）。
    """
    was_tripped = bool(session.get("circuitBreakerTripped"))
    session.update(
        lastFailureKey="", failureKind="", repeatedFailures=0,
        editFailCycles=0, consecutiveCmdFailures=0, lastFailSeq=0, lastPassSeq=0,
    )
    if allow_untrip and not session.get("breakerAskTriggered"):
        session["circuitBreakerTripped"] = False
    virtual_checks: dict[str, dict[str, Any]] = {}
    required = session.get("requiredChecks") or {}
    overflow = bool(session.get("checksOverflow"))
    latest_full_pass = False
    for idx, rec in enumerate(log):
        _apply_virtual_check(virtual_checks, rec)
        seq = rec["seq"]
        is_last = idx == len(log) - 1
        if not rec["ok"]:
            failure_tracker.apply_failed(session, rec["key"], rec["kind"], rec["test"], rec["dirty"])
            session["lastFailSeq"] = max(int(session.get("lastFailSeq") or 0), seq)
            trip_breaker_if_needed(session, config)
            if is_last:
                latest_full_pass = False
        else:
            session["consecutiveCmdFailures"] = 0
            session["lastPassSeq"] = max(int(session.get("lastPassSeq") or 0), seq)
            if rec["test"]:
                v = verification.verdict({
                    "revision": rec["rev"], "requiredChecks": required,
                    "checks": virtual_checks, "checksOverflow": overflow,
                })
                if v is True:
                    # 历史重放仅清零失败计数，避免擦除其后发生的重复修改跟踪状态
                    failure_tracker.reset_failures(session)
                    if is_last:
                        latest_full_pass = True
    if not allow_untrip and was_tripped:
        session["circuitBreakerTripped"] = True
    return latest_full_pass


def account_outcome(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    *,
    seq: int,
    revision: int,
    ok: bool,
    command: str,
    error: str = "",
    test: bool = False,
    dirty: bool = False,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
) -> None:
    """即时结果与延迟回填共用的失败/通过统计入口。

    记录脱敏结算流水 outcomeLog 并按 seq 顺序重放，使任意到达顺序、集中回填或
    混合回调都得到与逐条即时返回一致的失败计数与熔断结论；若会话存在无流水的
    外部预置计数（兼容旧会话与单测手动预置），则退回顺序增量更新。
    """
    if ok:
        entry = {
            "seq": seq, "rev": revision, "ok": True, "key": "", "kind": "",
            "test": bool(test), "dirty": False,
            "ckey": check_key[:64], "mkeys": [mk[:64] for mk in member_keys],
        }
    else:
        key, kind = failure_tracker.signature(command, error, bool(test))
        entry = {
            "seq": seq, "rev": revision, "ok": False, "key": key, "kind": kind,
            "test": bool(test), "dirty": bool(dirty),
            "ckey": check_key[:64], "mkeys": [mk[:64] for mk in member_keys],
        }
    log = session.get("outcomeLog")
    if not isinstance(log, list):
        log = session["outcomeLog"] = []
    # 若旧会话或单测在无流水时手动预置了失败计数/熔断锁，走增量分支避免抹掉预置状态
    if not log and (
        int(session.get("consecutiveCmdFailures") or 0) > 0
        or int(session.get("editFailCycles") or 0) > 0
        or int(session.get("repeatedFailures") or 0) > 0
        or bool(session.get("circuitBreakerTripped"))
    ):
        if not entry["ok"]:
            failure_tracker.apply_failed(session, entry["key"], entry["kind"], entry["test"], entry["dirty"])
            session["lastFailSeq"] = max(int(session.get("lastFailSeq") or 0), seq)
            trip_breaker_if_needed(session, config)
        else:
            session["consecutiveCmdFailures"] = 0
            session["lastPassSeq"] = max(int(session.get("lastPassSeq") or 0), seq)
            if entry["test"] and session.get("lastTestPassed") is True:
                failure_tracker.reset(session)
        return
    log[:] = [rec for rec in log if rec.get("seq") != seq]
    in_order = not log or seq > log[-1]["seq"]
    log.append(entry)
    if not in_order:
        log.sort(key=lambda rec: rec["seq"])
    trimmed = len(log) > 64
    if trimmed:
        del log[:-64]
    # 乱序插入且未裁剪流水时允许纠正因中间通过迟到造成的假阳性误熔断
    latest_full_pass = _replay_outcomes(session, config, log, allow_untrip=(not in_order and not trimmed))
    # 仅当本次新到达的结果本身是当前版本的最新通过且整体验收通过时，才顺带清零重复修改计数
    if (latest_full_pass and entry["ok"] and log and log[-1]["seq"] == seq
            and revision == session.get("revision")):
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
        # 日志回填结算后立即关闭该调用身份并登记结论摘要与检查键，供冲突终态回调核对
        ev_key = _item_event_key(item)
        close_call(session, ev_key)
        members = item.get("members") or []
        mkeys = [m[0] for m in members] if members else []
        remember_settled(
            session,
            ev_key,
            item["revision"],
            item["seq"],
            ok=(status == "passed"),
            check_key=str(item.get("key") or ""),
            member_keys=mkeys,
            label=str(item.get("label") or ""),
        )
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
                revision=item["revision"],
                ok=False,
                command=str(item.get("label") or ""),
                error=err or f"exit status {code}",
                test=True,
                dirty=dirty,
                check_key=item["key"],
                member_keys=mkeys,
            )
        else:
            account_outcome(
                session,
                config,
                seq=item["seq"],
                revision=item["revision"],
                ok=True,
                command=str(item.get("label") or ""),
                test=True,
                dirty=False,
                check_key=item["key"],
                member_keys=mkeys,
            )
    return changed
