"""AGY Pilot 高速只读 Transcript 尾读对账与宿主状态识别模块（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterator

# 限制单次读取体积，确保毫秒级返回、绝不加载超大完整日志
HEAD_READ_BYTES = 64 * 1024
TAIL_READ_BYTES = 256 * 1024

_CMD_EXIT_RE = re.compile(r"Command exited with code (-?\d+)")
_RATE_LIMIT_RE = re.compile(
    r"\bRESOURCE_EXHAUSTED\b|\(code 429\)|\bHTTP\s*429\b|No capacity available|would have ended on a model turn",
    re.IGNORECASE,
)
_SWARM_WORKER_MARKER_RE = re.compile(
    r"(?:swarm\s+worker|shared\s+message\s+board|you\s+are\s+a\s+subagent|subagent\s+worker|@coordinator)",
    re.IGNORECASE,
)
_GOAL_SLASH_RE = re.compile(r"(?:^|\s)/goal\b", re.IGNORECASE)
_GOAL_DONE_RE = re.compile(r"(?:goal\s+(?:completed|ended|stopped|cancelled)|已结束\s*/goal)", re.IGNORECASE)
_COMPACT_MARKER_RE = re.compile(
    r"(?:^|\s)/compact\b|conversation\s+compacted|compacted\s+summary|<compacted_conversation>",
    re.IGNORECASE,
)
_HOST_IDLE_NOTICE_RE = re.compile(
    r"^\s*<SYSTEM_MESSAGE>|sender\s*=\s*system\b|\[Notice\]\s+All\s+your\s+subagents|background\s+task\s+completed|idle\s+wakeup",
    re.IGNORECASE,
)


def resolve_transcript_path(payload: dict[str, Any] | None) -> Path | None:
    """从 Hook payload 中提取并展开 transcript.jsonl 路径。"""
    if not isinstance(payload, dict):
        return None
    raw = payload.get("transcriptPath") or payload.get("transcript_path")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return Path(raw.strip()).expanduser()
    except OSError:
        return None


def _iter_jsonl_dicts(
    raw_text: str, *, drop_first_partial: bool = False, reverse: bool = False
) -> Iterator[dict[str, Any]]:
    """容错惰性解析 JSONL 文本片段，跳过被字节截断的首/尾残行。"""
    lines = raw_text.splitlines()
    if drop_first_partial and lines:
        lines = lines[1:]
    for line in (reversed(lines) if reverse else lines):
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                yield obj
        except ValueError:
            continue


def _read_tail_chunk(path: Path | None, max_bytes: int) -> tuple[str, bool] | None:
    if not path or not path.is_file():
        return None
    try:
        size = path.stat().st_size
        drop_first = size > max_bytes
        with path.open("rb") as fp:
            if drop_first:
                fp.seek(max(0, size - max_bytes))
            chunk = fp.read(max_bytes)
        return chunk.decode("utf-8", errors="replace"), drop_first
    except OSError:
        return None


def _iter_tail_records(path: Path | None, max_bytes: int = TAIL_READ_BYTES) -> Iterator[dict[str, Any]]:
    """从 transcript.jsonl 尾部倒序惰性产出合法记录，匹配后可立刻停止解析。"""
    loaded = _read_tail_chunk(path, max_bytes)
    if loaded is None:
        return
    raw_text, drop_first = loaded
    yield from _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True)


def read_transcript_head(
    path: Path | None, max_bytes: int = HEAD_READ_BYTES, max_records: int | None = None
) -> list[dict[str, Any]]:
    """只读读取 transcript.jsonl 开头片段（指定 max_records 时解析满即停）。"""
    if not path or not path.is_file():
        return []
    try:
        with path.open("rb") as fp:
            chunk = fp.read(max_bytes)
        records: list[dict[str, Any]] = []
        for obj in _iter_jsonl_dicts(chunk.decode("utf-8", errors="replace")):
            records.append(obj)
            if max_records is not None and len(records) >= max_records:
                break
        return records
    except OSError:
        return []


def read_transcript_tail(
    path: Path | None, max_bytes: int = TAIL_READ_BYTES, max_records: int | None = None
) -> list[dict[str, Any]]:
    """只读读取 transcript.jsonl 尾部片段，大文件从末尾定位避免全量读盘。"""
    loaded = _read_tail_chunk(path, max_bytes)
    if loaded is None:
        return []
    raw_text, drop_first = loaded
    if max_records is not None:
        records: list[dict[str, Any]] = []
        for obj in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True):
            records.append(obj)
            if len(records) >= max_records:
                break
        records.reverse()
        return records
    return list(_iter_jsonl_dicts(raw_text, drop_first_partial=drop_first))


def detect_subagent_or_swarm_worker(
    payload: dict[str, Any] | None,
    *,
    env: dict[str, str] | None = None,
    transcript_path: Path | None = None,
) -> bool:
    """判定当前 Hook 事件是否来自子 Agent 或 Swarm Worker 会话（fail-open：无法判定时视为普通主会话）。"""
    if isinstance(payload, dict):
        for flag_key in ("isSubagent", "is_subagent", "isSwarmWorker", "is_swarm_worker"):
            if payload.get(flag_key) is True:
                return True
        for parent_key in ("parentConversationId", "parent_conversation_id", "subagentRole", "swarmWorkerName"):
            val = payload.get(parent_key)
            if isinstance(val, str) and val.strip():
                return True

    env_map = env if env is not None else os.environ
    for env_key in ("ANTIGRAVITY_IS_SUBAGENT", "AGY_SUBAGENT", "ANTIGRAVITY_PARENT_CONVERSATION_ID"):
        val = str(env_map.get(env_key, "")).strip().lower()
        if val and val not in ("0", "false", "no"):
            return True

    tpath = transcript_path if transcript_path is not None else resolve_transcript_path(payload)
    if not tpath:
        return False

    head = read_transcript_head(tpath, max_records=20)
    if not head:
        return False

    has_explicit_user = False
    has_planner_or_tool = False
    for rec in head:
        rec_type = str(rec.get("type") or "").upper()
        source = str(rec.get("source") or "").upper()
        content = str(rec.get("content") or "")

        if rec_type == "USER_INPUT" and source in ("", "USER_EXPLICIT"):
            has_explicit_user = True
        if rec_type in ("PLANNER_RESPONSE", "TOOL_CALL", "GENERIC"):
            has_planner_or_tool = True
        if rec_type in ("SYSTEM_MESSAGE", "USER_INPUT") and source != "USER_EXPLICIT":
            if _SWARM_WORKER_MARKER_RE.search(content):
                return True

    # 已有模型/工具步骤但完全没有显式用户输入，判定为后台子 Agent 会话
    if has_planner_or_tool and not has_explicit_user:
        return True
    return False


def lookup_result(path: Path, step: int | None, call_id: str) -> tuple[str, int | None]:
    """Match a call ID or an exact step. Never borrow a neighbouring tool's error."""
    for rec in _iter_tail_records(path):
        if str(rec.get("type", "")).upper() in ("USER_INPUT", "PLANNER_RESPONSE", "TOOL_CALL"):
            continue
        actual_id = rec.get("tool_call_id") or rec.get("toolCallId")
        if actual_id and call_id:
            if actual_id != call_id:
                continue
        elif step is None or rec.get("step_index") != step:
            continue
        content = str(rec.get("content") or "")
        error = str(rec.get("error") or "")
        status = str(rec.get("status") or "").upper()
        match = _CMD_EXIT_RE.search(content)
        code = rec.get("exitCode", rec.get("exit_code"))
        if type(code) is not int:
            code = int(match[1]) if match else None
        if status in ("ERROR", "FAILED", "FAILURE") and not error:
            error = content[:200] or "tool execution failed"
        if status in ("CANCELLED", "CANCELED"):
            return "User cancelled", None
        if status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS") and not error:
            return "", None
        if code and not error:
            error = f"Command exited with code {code}"
        return error, code
    return "", None


def inspect_stop_brakes(transcript_path: Path | None) -> dict[str, bool]:
    """单次尾读检测 429 限流、原生 /goal 或 /swarm 活跃态以及 /compact 发生痕迹。"""
    result = {
        "rateLimited": False,
        "nativeGoalActive": False,
        "nativeSwarmActive": False,
        "compactDetected": False,
    }
    if not transcript_path:
        return result
    tail = read_transcript_tail(transcript_path, max_records=40)
    if not tail:
        return result

    # 1. 最近 6 步内出现 429 / RESOURCE_EXHAUSTED -> 立刻停手，不火上浇油重试
    for rec in tail[-6:]:
        content = str(rec.get("content") or "")
        err_text = str(rec.get("error") or "")
        if _RATE_LIMIT_RE.search(content) or _RATE_LIMIT_RE.search(err_text):
            result["rateLimited"] = True
            break

    # 2. 扫描尾部窗口判定原生 /goal、/swarm 活跃态与 /compact
    goal_active = False
    swarm_active = False
    compact_seen = False

    for rec in tail[-40:]:
        rec_type = str(rec.get("type") or "").upper()
        content = str(rec.get("content") or "")

        if rec_type == "USER_INPUT":
            if _GOAL_SLASH_RE.search(content):
                goal_active = True
            if _COMPACT_MARKER_RE.search(content):
                compact_seen = True
        elif rec_type in ("SYSTEM_MESSAGE", "GENERIC"):
            if _GOAL_DONE_RE.search(content):
                goal_active = False
            if _COMPACT_MARKER_RE.search(content):
                compact_seen = True
        elif rec_type == "PLANNER_RESPONSE":
            tool_calls = rec.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or "").lower()
                    if tname == "swarm":
                        args = tc.get("args")
                        args_str = json.dumps(args, ensure_ascii=False).lower() if args else ""
                        if '"add"' in args_str or "'add'" in args_str:
                            swarm_active = True
                        elif '"kill"' in args_str and "all" in args_str:
                            swarm_active = False

    result["nativeGoalActive"] = goal_active
    result["nativeSwarmActive"] = swarm_active
    result["compactDetected"] = compact_seen
    return result


def is_host_idle_notice(user_input: str | None) -> bool:
    """判定文本是否为宿主系统异步派发的空闲/通知消息，而非真实用户输入。"""
    text = str(user_input or "").strip()
    if not text:
        return False
    # 若包含显式用户请求标签，不视为纯空闲通知
    if "<USER_REQUEST>" in text:
        return False
    return bool(_HOST_IDLE_NOTICE_RE.search(text))
