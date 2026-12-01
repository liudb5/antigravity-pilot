"""AGY Pilot 本地会话状态机与脱敏审计日志模块（纯本地文件存储）。"""

from __future__ import annotations

import copy
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from hooks.config import atomic_write_json, file_lock, resolve_data_dir

MAX_AUDIT_LINES = 100
SESSION_TTL_SECONDS = 7 * 24 * 3600

DEFAULT_SESSION: dict[str, Any] = {
    "conversationId": "default",
    "updatedAt": 0.0,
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
    "turnOverrides": {},
    "lastTurnInputHash": "",
    "lastTurnInitialSteps": None,
    "lastInvocationNum": None,
    "sessionPredictionsOverride": None,
    "sessionQuotaSaverOverride": None,
    "lastInjectedPolicyKey": "",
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


def load_session(conv_id: str | None, data_dir: str | Path | None = None) -> dict[str, Any]:
    """加载或初始化单个会话状态。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(conv_id)
    path = _session_path(resolved_dir, safe_id)
    session = copy.deepcopy(DEFAULT_SESSION)
    session["conversationId"] = safe_id
    if not path.is_file():
        return session
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in DEFAULT_SESSION:
                if key in data:
                    session[key] = data[key]
    except (OSError, ValueError):
        return session
    return session


def save_session(session: dict[str, Any], data_dir: str | Path | None = None) -> dict[str, Any]:
    """更新时间戳并加锁原子保存会话状态。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(session.get("conversationId"))
    session["conversationId"] = safe_id
    session["updatedAt"] = time.time()
    with file_lock(_session_lock_path(resolved_dir, safe_id)):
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
        session = copy.deepcopy(DEFAULT_SESSION)
        session["conversationId"] = safe_id
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for key in DEFAULT_SESSION:
                        if key in data:
                            session[key] = data[key]
            except (OSError, ValueError):
                pass
        changed = bool(mutator(session))
        if changed:
            session["conversationId"] = safe_id
            session["updatedAt"] = time.time()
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
                data["consecutiveCmdFailures"] = 0
                data["editFailCycles"] = 0
                data["planLockActive"] = False
                data["planApproved"] = True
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
            mtime = path.stat().st_mtime
            if now - mtime > max_age_seconds:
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
    for path in sessions_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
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
    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conversationId": sanitize_conv_id(conversation_id),
        "event": str(event),
        "tool": str(tool),
        "action": str(action),
        "reason": str(reason)[:240],
    }

    with file_lock(_audit_lock_path(resolved_dir)):
        lines: list[str] = []
        if path.is_file():
            try:
                lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            except OSError:
                lines = []
        lines.append(json.dumps(record, ensure_ascii=False))
        if len(lines) > MAX_AUDIT_LINES:
            lines = lines[-MAX_AUDIT_LINES:]

        tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)


def read_audit(data_dir: str | Path | None = None, limit: int = 30) -> list[dict[str, Any]]:
    """倒序读取最近的脱敏审计记录。"""
    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if isinstance(item, dict):
                records.append(item)
    except (OSError, ValueError):
        return []
    records.reverse()
    return records[:limit]


def clear_audit(data_dir: str | Path | None = None) -> None:
    """清空本地审计日志。"""
    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    with file_lock(_audit_lock_path(resolved_dir)):
        if path.exists():
            path.unlink(missing_ok=True)


def compute_stats(data_dir: str | Path | None = None) -> dict[str, int]:
    """汇总本地审计与会话统计指标。"""
    records = read_audit(data_dir=data_dir, limit=MAX_AUDIT_LINES)
    sessions = list_recent_sessions(data_dir=data_dir, limit=50)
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
    for sess in sessions:
        if sess.get("circuitBreakerTripped") or sess.get("planLockActive"):
            stats["lockedSessions"] += 1
    return stats
