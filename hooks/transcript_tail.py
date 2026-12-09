"""AGY Pilot 高速只读 Transcript 尾读对账与宿主状态识别模块（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

# 限制单次读取体积，确保毫秒级返回、绝不加载超大完整日志
HEAD_READ_BYTES = 64 * 1024
TAIL_READ_BYTES = 256 * 1024

_CMD_EXIT_FAIL_RE = re.compile(r"Command exited with code ([1-9]\d*)")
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


def _parse_jsonl_chunk(raw_text: str, *, drop_first_partial: bool = False) -> list[dict[str, Any]]:
    """容错解析 JSONL 文本片段，跳过被字节截断的首/尾残行。"""
    lines = raw_text.splitlines()
    if drop_first_partial and lines:
        lines = lines[1:]
    records: list[dict[str, Any]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                records.append(obj)
        except ValueError:
            continue
    return records


def read_transcript_head(path: Path | None, max_bytes: int = HEAD_READ_BYTES) -> list[dict[str, Any]]:
    """只读读取 transcript.jsonl 开头片段。"""
    if not path or not path.is_file():
        return []
    try:
        with path.open("rb") as fp:
            chunk = fp.read(max_bytes)
        return _parse_jsonl_chunk(chunk.decode("utf-8", errors="replace"), drop_first_partial=False)
    except OSError:
        return []


def read_transcript_tail(path: Path | None, max_bytes: int = TAIL_READ_BYTES) -> list[dict[str, Any]]:
    """只读读取 transcript.jsonl 尾部片段，大文件从末尾定位避免全量读盘。"""
    if not path or not path.is_file():
        return []
    try:
        size = path.stat().st_size
        drop_first = size > max_bytes
        with path.open("rb") as fp:
            if drop_first:
                fp.seek(max(0, size - max_bytes))
            chunk = fp.read(max_bytes)
        return _parse_jsonl_chunk(chunk.decode("utf-8", errors="replace"), drop_first_partial=drop_first)
    except OSError:
        return []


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

    head = read_transcript_head(tpath)
    if not head:
        return False

    has_explicit_user = False
    has_planner_or_tool = False
    for rec in head[:20]:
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


def resolve_tool_outcome_from_transcript(
    transcript_path: Path | None,
    step_idx: int | None,
) -> str | None:
    """当 PostToolUse 省略 error 字段时，从 transcript 尾部按 stepIdx 反查真实失败摘要。"""
    if not transcript_path:
        return None
    tail = read_transcript_tail(transcript_path)
    if not tail:
        return None

    candidates: list[dict[str, Any]] = []
    if isinstance(step_idx, int) and step_idx >= 0:
        for rec in tail:
            r_idx = rec.get("step_index")
            if isinstance(r_idx, int) and r_idx in (step_idx, step_idx + 1):
                candidates.append(rec)
    if not candidates:
        candidates = tail[-4:]

    for rec in reversed(candidates):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type in ("USER_INPUT", "PLANNER_RESPONSE"):
            continue
        status = str(rec.get("status") or "").upper()
        content = str(rec.get("content") or "")
        err_field = str(rec.get("error") or "").strip()
        if err_field:
            return err_field[:200]
        exit_m = _CMD_EXIT_FAIL_RE.search(content)
        if exit_m:
            return f"Command exited with code {exit_m.group(1)}"
        if status == "ERROR":
            snippet = " ".join(content.split()).strip()
            return snippet[:200] if snippet else "tool execution failed (transcript status=ERROR)"
    return None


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
    tail = read_transcript_tail(transcript_path)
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
