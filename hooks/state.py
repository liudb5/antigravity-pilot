"""AGY Pilot 本地会话状态机与脱敏审计日志模块（纯本地文件存储）。"""

from __future__ import annotations

import copy
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from core.failure_tracker import reset as reset_failures
from core.handoff import next_step, report
from core.redaction import command_label, redact, safe_path
from core.verification import STATES, snapshot, verdict
from hooks.config import atomic_write_json, file_lock, load_config, resolve_data_dir

MAX_AUDIT_LINES = 100
SESSION_TTL_SECONDS = 7 * 24 * 3600

DEFAULT_SESSION: dict[str, Any] = {
    "conversationId": "default",
    "updatedAt": 0.0,
    "revision": 0,
    "checks": {},
    "checksOverflow": False,
    "requiredChecks": {},
    "pendingChecks": {},
    "recentCalls": [],
    "lastFailureKey": "",
    "failureKind": "",
    "repeatedFailures": 0,
    "lastPatchKey": "",
    "repeatedPatches": 0,
    "stateRecovered": False,
    "pauseRetries": False,
    "assertionFindings": [],
    "lastRoute": "",
    "editedSourceFiles": [],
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
    "compactCarryoverDirty": False,
    # 会话级累计状态（不随新一轮用户消息重置，供交接卡与跨轮复盘使用）
    "sessionEditedFiles": [],
    "sessionLastTestCmd": "",
    "sessionLastTestPassed": None,
    "sessionDirtySinceLastTest": False,
}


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
    for key in ("lastTestCmd", "sessionLastTestCmd"):
        session[key] = command_label(session.get(key, ""))
    for key in ("editedSourceFiles", "sessionEditedFiles"):
        session[key] = [p for p in session.get(key, []) if isinstance(p, str) and safe_path(p)]


def _load(path: Path, safe_id: str) -> dict:
    session = copy.deepcopy(DEFAULT_SESSION)
    session["conversationId"] = safe_id
    if not path.is_file():
        return session
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("invalid state")
    except ValueError:
        session["stateRecovered"] = True
        return session
    for key, default in DEFAULT_SESSION.items():
        if key == "conversationId" or key not in data:
            continue
        value = data[key]
        valid = type(value) is type(default)
        if default is None:
            valid = value is None or type(value) is (int if key in ("lastTurnInitialSteps", "lastInvocationNum") else bool)
        if key == "updatedAt":
            valid = type(value) in (int, float)
        if valid:
            session[key] = value
        else:
            session["stateRecovered"] = True
    for key, check in list(session["checks"].items()):
        if not (isinstance(check, dict) and isinstance(check.get("name"), str)
                and type(check.get("revision")) is int and isinstance(check.get("status"), str)
                and check["status"] in STATES and (check.get("exitCode") is None or type(check["exitCode"]) is int)):
            del session["checks"][key]
            session["checksOverflow"] = True
            session["stateRecovered"] = True
        else:
            check["name"] = command_label(check["name"])
    session["requiredChecks"] = {k: command_label(v) for k, v in session["requiredChecks"].items()
                                 if isinstance(v, str)}
    session["pendingChecks"] = {k: v for k, v in session["pendingChecks"].items() if type(v) is int}
    for key in ("testWeakeningEvents", "assertionFindings"):
        sanitized = []
        for item in session[key][-10:]:
            if not isinstance(item, dict) or not isinstance(item.get("files"), list):
                session["stateRecovered"] = True
                continue
            clean = {"files": [f for f in item["files"] if isinstance(f, str) and safe_path(f)],
                     "level": "unknown" if item.get("level") == "unknown" else "review"}
            for field in ("addedSkip", "droppedAssert", "removedTests", "changedExpectations"):
                count = item.get(field, 0)
                if type(count) is not int or count < 0:
                    session["stateRecovered"] = True
                    count = 0
                clean[field] = count
            sanitized.append(clean)
        session[key] = sanitized
    _sanitize_state(session)
    return session


def load_session(conv_id: str | None, data_dir: str | Path | None = None) -> dict[str, Any]:
    """Read atomically replaced state, also accepting legacy 1.3 records."""
    safe_id = sanitize_conv_id(conv_id)
    return _load(_session_path(resolve_data_dir(data_dir), safe_id), safe_id)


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
        session = _load(path, safe_id)
        changed = bool(mutator(session))
        if changed:
            session["conversationId"] = safe_id
            session["updatedAt"] = time.time()
            _sanitize_state(session)
            atomic_write_json(path, session)
        return session


def reset_session_locks(conv_id: str | None = None, data_dir: str | Path | None = None) -> int:
    """解除指定会话（或全部活跃会话）的熔断锁与 Plan 锁。"""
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
                if not isinstance(data, dict):
                    continue
                data["circuitBreakerTripped"] = False
                data["breakerPrompted"] = False
                data["breakerAskTriggered"] = False
                data["pendingBreakerUnlockCallIds"] = []
                reset_failures(data)
                data["planLockActive"] = False
                data["planApproved"] = True
                data["testWeakeningEvents"] = []
                data["testWeakeningPrompted"] = False
                data["postPlanReviewPrompted"] = False
                data["lastStopActionCount"] = -1
                data["updatedAt"] = time.time()
                atomic_write_json(path, data)
                count += 1
            except (OSError, ValueError):
                continue
    return count


def clear_circuit_breaker_locks(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的熔断锁状态（保留 Plan 锁），用于将 circuitBreakerMode 切换为 off 时同步生效。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0

    count = 0
    for path in sessions_dir.glob("*.json"):
        if not path.is_file():
            continue
        with file_lock(_session_lock_path(resolved_dir, path.stem)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                if not (
                    data.get("circuitBreakerTripped")
                    or data.get("breakerAskTriggered")
                    or data.get("pendingBreakerUnlockCallIds")
                ):
                    continue
                data["circuitBreakerTripped"] = False
                data["breakerPrompted"] = False
                data["breakerAskTriggered"] = False
                data["pendingBreakerUnlockCallIds"] = []
                reset_failures(data)
                data["updatedAt"] = time.time()
                atomic_write_json(path, data)
                count += 1
            except (OSError, ValueError):
                continue
    return count


def _clear_session_override_field(field_name: str, data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的指定口头覆写字段，使全局配置立即生效。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0

    count = 0
    for path in sessions_dir.glob("*.json"):
        if not path.is_file():
            continue
        with file_lock(_session_lock_path(resolved_dir, path.stem)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                if data.get(field_name) is None:
                    continue
                # 仅清除口头覆写并保留 lastInjectedPolicyKey，确保下一轮能感知状态翻转
                data[field_name] = None
                data["updatedAt"] = time.time()
                atomic_write_json(path, data)
                count += 1
            except (OSError, ValueError):
                continue
    return count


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


def list_recent_sessions(
    data_dir: str | Path | None = None, limit: int = 10
) -> list[dict[str, Any]]:
    """按最近更新时间倒序列出本地会话摘要。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return []
    entries: list[dict[str, Any]] = []

    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    # 先按文件修改时间（与 updatedAt 同步写入）粗排，只解析校验最近 limit 个会话，避免面板每次全量扫描
    for path in sorted(sessions_dir.glob("*.json"), key=_mtime, reverse=True)[:max(0, limit)]:
        try:
            data = _load(path, path.stem)
            data["verification"] = snapshot(data)
            if data["verification"]:
                data["lastTestPassed"] = verdict(data)
            entries.append(data)
        except (OSError, ValueError):
            continue
    entries.sort(key=lambda item: float(item.get("updatedAt") or 0.0), reverse=True)
    return entries[:limit]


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
        sessions = list_recent_sessions(data_dir=data_dir, limit=50)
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


def build_verification_report(conv_id: str | None, data_dir: str | Path | None = None) -> dict:
    if conv_id:
        session = load_session(conv_id, data_dir)
    else:
        sessions = list_recent_sessions(data_dir, 1)
        session = sessions[0] if sessions else load_session(None, data_dir)
    return {
        "conversationId": session["conversationId"], "revision": session["revision"],
        "checks": snapshot(session), "passed": verdict(session),
        "findings": session["assertionFindings"],
        "markdown": f"# 交付验收 · {session['conversationId']}\n\n" + report(session) + "\n",
    }


def build_session_handoff_markdown(
    conv_id: str | None = None,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """基于本地会话状态与脱敏审计记录生成零敏感信息的 Markdown 交接卡骨架。"""
    resolved_dir = resolve_data_dir(data_dir)
    target_id = sanitize_conv_id(conv_id) if conv_id else ""
    session: dict[str, Any] | None = None

    if target_id:
        path = _session_path(resolved_dir, target_id)
        if path.is_file():
            session = load_session(target_id, data_dir=resolved_dir)
    else:
        recent = list_recent_sessions(data_dir=resolved_dir, limit=1)
        if recent:
            session = load_session(str(recent[0].get("conversationId") or "default"), data_dir=resolved_dir)
            target_id = session["conversationId"]

    found = session is not None
    if not found:
        session = copy.deepcopy(DEFAULT_SESSION)
        session["conversationId"] = target_id or "none"

    edited_raw = session.get("sessionEditedFiles") or session.get("editedSourceFiles") or []
    edited_files = [str(p) for p in edited_raw if isinstance(p, str) and safe_path(p)]
    shown_files = edited_files[:30]
    breaker_enabled = load_config(data_dir=resolved_dir).get("circuitBreakerMode", "force_ask") != "off"
    breaker_locked = bool(breaker_enabled and session.get("circuitBreakerTripped"))
    plan_locked = bool(session.get("planLockActive") and not session.get("planApproved"))
    locked = bool(breaker_locked or plan_locked)
    lock_desc = "正常" if found else "未找到对应的本地会话记录"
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

    if last_test_passed is True:
        passed_line = f"`{last_test_cmd}`（通过）" if last_test_cmd else "最近测试通过"
        failed_line = "无"
        untested_line = "存在测试通过后的新增源码修改，交付前需重跑校验" if dirty else "无"
    elif last_test_passed is False:
        passed_line = "无"
        failed_line = f"`{last_test_cmd}`（最近一次失败）" if last_test_cmd else "最近一次校验失败"
        untested_line = "无"
    else:
        passed_line = "无"
        failed_line = "无"
        untested_line = "本会话尚未记录到真实测试命令执行"

    all_audits = read_audit(data_dir=resolved_dir, limit=MAX_AUDIT_LINES)
    sess_audits = [
        rec for rec in all_audits if rec.get("conversationId") == session["conversationId"]
    ][:5]

    verified = bool(session["checks"] or session["requiredChecks"])
    if verified:
        last_test_passed = verdict(session)
    approval = "本会话记录了计划批准" if session["planApproved"] else "未记录计划批准"
    lines = [
        f"# Session Handoff（{session['conversationId']}）", "",
        "## 1. 目标与已批准计划", f"- {approval}。具体目标与计划内容待补充。", "",
        "## 2. 当前进度",
        f"- 状态：{lock_desc} · 自动重试 {session['retryCount']} 次 · 连续失败 {session['consecutiveCmdFailures']} 次",
        f"- 源码版本 r{session['revision']} · 最近路由 {session['lastRoute'] or '未记录'}", "",
        f"## 3. 已修改文件（{len(edited_files)} 个）",
    ]
    if shown_files:
        for fpath in shown_files:
            lines.append(f"  - `{fpath}`")
        if len(edited_files) > len(shown_files):
            lines.append(f"  - … 其余 {len(edited_files) - len(shown_files)} 个文件已省略")
    else:
        lines.append("  - 暂无记录")

    lines.extend(["", "## 4. 已确认的重要决策", "- 待补充，插件不保存原始对话。", "",
                  "## 5. 测试与验收结果"])
    if verified:
        lines.append(report(session))
    else:
        lines.extend([f"- **Passed** {passed_line}", f"- **Failed** {failed_line}",
                      f"- **Untested** {untested_line}"])
    lines.extend(["", "## 6. 未解决问题与近期审计"])
    if session["stateRecovered"]:
        lines.append("- 此会话曾出现状态损坏，需人工核对。")
    if sess_audits:
        for rec in sess_audits:
            ts = str(rec.get("ts") or "")
            action = str(rec.get("action") or "")
            event = str(rec.get("event") or "")
            reason = str(rec.get("reason") or "")
            lines.append(f"- [{ts}] `{event}/{action}`: {reason}")
    else:
        lines.append("- 本会话暂无拦截或熔断事件")

    lines.extend(
        [
            "",
            "## 7. 新会话首步指令",
            "- " + next_step(session),
            "",
        ]
    )

    return {
        "conversationId": session["conversationId"],
        "found": found,
        "editedCount": len(edited_files),
        "lastTestPassed": last_test_passed,
        "locked": locked,
        "markdown": "\n".join(lines),
    }
