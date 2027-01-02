"""AGY Pilot 高速只读 Transcript 尾读对账与宿主状态识别模块（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Iterator

from core.redaction import fingerprint

# 限制单次读取体积，确保毫秒级返回、绝不加载超大完整日志；待对账兜底时按需扩大至 1MB
HEAD_READ_BYTES = 64 * 1024
TAIL_READ_BYTES = 256 * 1024
FALLBACK_TAIL_READ_BYTES = 1024 * 1024

_CMD_EXIT_RE = re.compile(r"Command exited with code (-?\d+)")
_BG_TASK_ID_RE = re.compile(r"background\s+task\s+with\s+task\s+id:\s*([^\s\"'<>]+)", re.IGNORECASE)
_BG_TASK_DONE_RE = re.compile(r'Task\s+id\s+"([^"]+)"\s+finished\s+with\s+result:', re.IGNORECASE)
_BG_TASK_DONE_HEAD_RE = re.compile(r'^Task\s+id\s+"([^"\s]+)"\s+finished\s+with\s+result:', re.IGNORECASE)
_BG_TASK_CANCELED_HEAD_RE = re.compile(r'^Task\s+id\s+"([^"\s]+)"\s+was\s+cancell?ed\s+with\s+result:', re.IGNORECASE)
_SUBAGENT_LAUNCH_MARKER_RE = re.compile(r"Created\s+the\s+following\s+subagent\s*:", re.IGNORECASE)
_SUBAGENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{4,128}$")
_SUBAGENT_MSG_HEADER_RE = re.compile(
    r"^\[Message\]\s+(?:timestamp=\S+\s+)?sender=([^\s]+)\s+(?:priority=\S+\s+)?content=(.*)$",
    re.DOTALL,
)
_OPEN_ENVELOPE_LINE_RE = re.compile(r"^[ \t]*<SYSTEM_MESSAGE>[ \t]*$", re.MULTILINE)
_CLOSE_ENVELOPE_LINE_RE = re.compile(r"^[ \t]*</SYSTEM_MESSAGE>[ \t]*$", re.MULTILINE)
_NESTED_MESSAGE_LINE_RE = re.compile(r"^[ \t]*\[Message\]\s+", re.MULTILINE)
# 未实际执行完毕的宿主/日志状态（与直接 Hook 回调共享同一集合，优先于退出码判定）
NOT_EXECUTED_STATUSES = frozenset({
    "CANCELLED",
    "CANCELED",
    "REJECTED",
    "DENIED",
    "SKIPPED",
    "BLOCKED",
    "ABORTED",
})
_NOT_EXEC_RAW_RE = re.compile(
    r"\b(?:CANCELLED|CANCELED|REJECTED|DENIED|SKIPPED|BLOCKED|ABORTED)\b",
    re.IGNORECASE,
)
# 不得作为普通命令结果行的日志记录类型（SYSTEM_MESSAGE 仅用于按任务 ID 匹配后台完成通知）
_NON_RESULT_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "TOOL_CALL", "SYSTEM_MESSAGE"})
# 工具结果行可采信的显式类型、来源与成功状态白名单（fail-closed：未知 type/source 绝不放行判绿）
# 注：Antigravity 宿主真实工具执行结果行为 GENERIC + MODEL（或 SYSTEM/TOOL/HOST）；
# 省略 source（空串）仅兼容既有极简历史结果行；省略 type（空串）不得判绿，仅保留兼容历史错误行；
# SYSTEM_MESSAGE 后台回执另由 _parse_trusted_bg_task_message 强制要求 source=SYSTEM 且 status=DONE。
_TRUSTED_RESULT_TYPES = frozenset({"GENERIC", "TOOL_RESULT", "CORTEX_STEP_TYPE_RUN_COMMAND"})
_TRUSTED_RESULT_SOURCES = frozenset({"", "MODEL", "SYSTEM", "TOOL", "HOST"})
_TRUSTED_SUCCESS_STATUSES = frozenset({"", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED", "DONE"})
_FAIL_RESULT_STATUSES = frozenset({"ERROR", "FAILED", "FAILURE"})


def _is_trusted_result_record(
    rec: dict[str, Any], *, allow_empty_type: bool = True
) -> bool:
    """判定日志记录的 type 与 source 是否属于可信工具结果白名单（未知来源或非结果类型一律拒绝）。"""
    rec_type = str(rec.get("type") or "").strip().upper()
    if rec_type in _NON_RESULT_TYPES:
        return False
    if rec_type:
        if rec_type not in _TRUSTED_RESULT_TYPES:
            return False
    elif not allow_empty_type:
        return False
    source = str(rec.get("source") or "").strip().upper()
    if source not in _TRUSTED_RESULT_SOURCES:
        return False
    return True
_BRAIN_SUBDIRS: tuple[str, ...] = (
    "antigravity",
    "antigravity-cli",
    "antigravity-ide",
)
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
_COMPACT_USER_SLASH_RE = re.compile(r"^\s*/compact(?:\s|$)", re.IGNORECASE)
_COMPACT_SYSTEM_MARKER_RE = re.compile(
    r"(?:^|\n)\s*#\s*Resuming\s+from\s+a\s+compaction\b|<compacted_conversation>|\bconversation\s+compacted\b|\bcompacted\s+summary\b",
    re.IGNORECASE,
)
_USER_REQUEST_BLOCK_RE = re.compile(r"<USER_REQUEST>(.*?)</USER_REQUEST>", re.IGNORECASE | re.DOTALL)
_ASYNC_TASK_NOTICE_RE = re.compile(
    r"(?:^|\n)\s*\[Message\]\s+timestamp=|\bsender\s*=\s*[^\s]+\s+priority=|\bTask\s+id\s+\"",
    re.IGNORECASE,
)
_HOST_IDLE_NOTICE_RE = re.compile(
    r"^\s*<SYSTEM_MESSAGE>|sender\s*=\s*system\b|\[Notice\]\s+All\s+your\s+subagents|background\s+task\s+completed|idle\s+wakeup",
    re.IGNORECASE,
)


_TRANSCRIPT_HEADER_TYPES = frozenset(
    {"USER_INPUT", "SYSTEM_MESSAGE", "PLANNER_RESPONSE", "GENERIC", "TOOL_CALL"}
)


def is_verified_main_session_transcript_file(
    path: Path | None,
    *,
    payload: dict[str, Any] | None = None,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> Path | None:
    """严格校验单文件确为当前主会话正在追加的真实 transcript.jsonl，任一校验失败返回 None。

    校验项：
    1. 精确双官方文件名（不按目录或通配符泛化）；
    2. 非符号链接、非目录、普通正则文件（lstat 与 resolve 后 dev/ino 一致，且通过可用位置锚点校验）；
    3. 非子代理 / Swarm Worker 会话；
    4. 头部首条非空行即合法 JSON 对象（含非负整数 step_index 与已知宿主事件类型），
       且前 8 条记录内包含主会话 USER_INPUT (source=USER_EXPLICIT)。
    """
    if not path or not isinstance(path, Path):
        return None
    if not is_trusted_transcript_against_anchors(
        path, tx_anchors, require_window_coverage=False
    ):
        return None
    if isinstance(payload, dict) and detect_subagent_or_swarm_worker(
        payload, transcript_path=path, tx_anchors=tx_anchors
    ):
        return None
    try:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            return None
        resolved = path.resolve(strict=True)
        if resolved.name not in _OFFICIAL_TRANSCRIPT_NAMES:
            return None
        rst = os.stat(resolved)
        if (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino):
            return None
        read_limit = min(HEAD_READ_BYTES, 16 * 1024)
        with resolved.open("rb") as fp:
            raw_head = fp.read(read_limit + 1)
    except OSError:
        return None

    hit_cap = len(raw_head) > read_limit
    if hit_cap:
        raw_head = raw_head[:read_limit]
    text = raw_head.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # 若因读窗上限物理截断末尾半行，仅安全丢弃该被截断的最后残片；未达上限时坏行绝不宽容
    if hit_cap and lines and not text.endswith(("\n", "\r")):
        lines = lines[:-1]
    records: list[dict[str, Any]] = []
    for line in lines:
        s = line.strip()
        if not s:
            continue
        if not s.startswith("{"):
            return None
        try:
            obj = json.loads(s)
        except ValueError:
            return None
        if not isinstance(obj, dict):
            return None
        rec_type = str(obj.get("type") or "").upper()
        step_idx = obj.get("step_index")
        if rec_type not in _TRANSCRIPT_HEADER_TYPES or type(step_idx) is not int or step_idx < 0:
            return None
        records.append(obj)
        if len(records) >= 8:
            break

    if not records:
        return None
    has_main_user = any(
        str(r.get("type") or "").upper() == "USER_INPUT"
        and str(r.get("source") or "").upper() == "USER_EXPLICIT"
        for r in records
    )
    if not has_main_user:
        return None
    if detect_subagent_or_swarm_worker({"transcriptPath": str(resolved)}, tx_anchors=tx_anchors):
        return None
    return resolved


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


def _read_tail_chunk_cached(
    path: Path | None,
    max_bytes: int,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
) -> tuple[str, bool] | None:
    """按窗口字节数读取尾部块并在单次对账周期内按需缓存，避免队列逐项重复 I/O。"""
    if tail_cache is not None and max_bytes in tail_cache:
        return tail_cache[max_bytes]
    loaded = _read_tail_chunk(path, max_bytes)
    if tail_cache is not None:
        tail_cache[max_bytes] = loaded
    return loaded


def _iter_tail_records(
    path: Path | None,
    max_bytes: int = TAIL_READ_BYTES,
    *,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
) -> Iterator[dict[str, Any]]:
    """从 transcript.jsonl 尾部倒序惰性产出合法记录，匹配后可立刻停止解析。"""
    loaded = _read_tail_chunk_cached(path, max_bytes, tail_cache)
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
    tx_pos: dict[str, Any] | None = None,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> bool:
    """判定当前 Hook 事件是否来自子 Agent 或 Swarm Worker 会话（fail-open：无法判定时视为普通主会话）。"""
    if isinstance(payload, dict):
        # 优先采用官方标准公共字段 rootConversationId（主会话等于 conversationId，子会话不等）
        root_cid = payload.get("rootConversationId")
        conv_cid = payload.get("conversationId")
        if isinstance(root_cid, str) and root_cid.strip() and isinstance(conv_cid, str) and conv_cid.strip():
            if root_cid.strip() != conv_cid.strip():
                return True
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

    anchors = tx_anchors if tx_anchors is not None else ([tx_pos] if isinstance(tx_pos, dict) else None)
    if not is_trusted_transcript_against_anchors(tpath, anchors, require_window_coverage=False):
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


def find_conversation_transcript(conv_id: str | None) -> Path | None:
    """按 Antigravity 标准目录推导指定会话的本地只读官方日志路径（支持双官方文件名）。"""
    raw = str(conv_id or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        return None
    gemini_dir = Path.home() / ".gemini"
    for subdir in _BRAIN_SUBDIRS:
        logs_dir = gemini_dir / subdir / "brain" / raw / ".system_generated" / "logs"
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            candidate = logs_dir / fname
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    return candidate
            except OSError:
                continue
    return None


def _probe_official_transcript_stat(
    path: Path | None,
) -> tuple[os.stat_result | None, dict[str, Any] | None]:
    """对官方日志路径执行单次安全探针（官方名、非 symlink、正则文件、resolve 后 dev/ino 一致），零 open。"""
    if not path or not isinstance(path, Path):
        return None, {"status": "unknown", "reason": "missing_path", "replaced": False, "truncated": False, "gap": True}
    if path.name not in _OFFICIAL_TRANSCRIPT_NAMES:
        return None, {"status": "unknown", "reason": "unofficial_name", "replaced": False, "truncated": False, "gap": True}
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            return None, {"status": "unknown", "reason": "symlink_rejected", "replaced": False, "truncated": False, "gap": True}
        if not stat.S_ISREG(lst.st_mode):
            return None, {"status": "unknown", "reason": "not_regular_file", "replaced": False, "truncated": False, "gap": True}
        resolved = path.resolve(strict=True)
        if resolved.name not in _OFFICIAL_TRANSCRIPT_NAMES:
            return None, {"status": "unknown", "reason": "unofficial_name", "replaced": False, "truncated": False, "gap": True}
        rst = os.stat(resolved)
        if (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino):
            return None, {"status": "unknown", "reason": "symlink_rejected", "replaced": True, "truncated": False, "gap": True}
    except FileNotFoundError:
        return None, {"status": "unknown", "reason": "missing_file", "replaced": False, "truncated": False, "gap": True}
    except OSError:
        return None, {"status": "unknown", "reason": "io_error", "replaced": False, "truncated": False, "gap": True}
    return rst, None


def _evaluate_integrity_from_stat(
    rst: os.stat_result,
    *,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    max_bytes: int = TAIL_READ_BYTES,
) -> dict[str, Any]:
    """基于已校验的 os.stat_result 在纯内存中比对锚点与读窗覆盖（零额外系统调用）。"""
    replaced = False
    if prev_dev is not None and prev_ino is not None and (rst.st_dev != prev_dev or rst.st_ino != prev_ino):
        replaced = True
    if prev_size is not None and rst.st_size < prev_size:
        replaced = True
    if prev_offset is not None and rst.st_size < prev_offset:
        replaced = True
    if replaced:
        return {
            "status": "unknown",
            "reason": "transcript_replaced",
            "replaced": True,
            "truncated": False,
            "gap": True,
            "fileDev": rst.st_dev,
            "fileIno": rst.st_ino,
            "fileSize": rst.st_size,
        }

    eff_cap = max(1, int(max_bytes))
    truncated = rst.st_size > eff_cap
    window_start = max(0, rst.st_size - eff_cap)
    gap = bool(truncated and (prev_offset is None or window_start > prev_offset))
    if gap:
        return {
            "status": "unknown",
            "reason": "transcript_window_gap",
            "replaced": False,
            "truncated": truncated,
            "gap": True,
            "fileDev": rst.st_dev,
            "fileIno": rst.st_ino,
            "fileSize": rst.st_size,
            "windowStart": window_start,
        }
    return {
        "status": "ok",
        "reason": "",
        "replaced": False,
        "truncated": truncated,
        "gap": False,
        "fileDev": rst.st_dev,
        "fileIno": rst.st_ino,
        "fileSize": rst.st_size,
        "windowStart": window_start,
    }


def inspect_transcript_integrity(
    path: Path | None,
    *,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    max_bytes: int = TAIL_READ_BYTES,
) -> dict[str, Any]:
    """统一校验双官方日志名完整性：检测符号链接、文件替换、读窗上限截断与日志缺口。"""
    rst, err_integ = _probe_official_transcript_stat(path)
    if rst is None:
        return err_integ or {"status": "unknown", "reason": "io_error", "replaced": False, "truncated": False, "gap": True}
    return _evaluate_integrity_from_stat(
        rst,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=max_bytes,
    )


_UNTRUSTED_INTEGRITY_REASONS = frozenset(
    {
        "missing_path",
        "unofficial_name",
        "symlink_rejected",
        "not_regular_file",
        "missing_file",
        "io_error",
        "transcript_replaced",
        "transcript_window_gap",
    }
)


def _is_untrusted_integrity(integ: dict[str, Any]) -> bool:
    """统一判断 inspect_transcript_integrity 结果是否不可信（替换/缩小/缺口/非官方名/symlink/IO 错误）。"""
    return bool(
        integ.get("replaced") is True
        or integ.get("gap") is True
        or str(integ.get("reason") or "") in _UNTRUSTED_INTEGRITY_REASONS
    )


def is_safe_official_transcript_path(path: Path | None) -> bool:
    """在任何打开操作之前校验双官方日志名、非符号链接且为普通正则文件（零 open）。"""
    rst, _ = _probe_official_transcript_stat(path)
    return rst is not None


def _is_anchor_trusted_for_stat(
    rst: os.stat_result,
    tx_pos: dict[str, Any] | None,
    *,
    max_bytes: int,
    require_window_coverage: bool,
) -> bool:
    """基于已通过安全探针的 stat，在纯内存中判定单条位置锚点是否可信。"""
    tp = tx_pos if isinstance(tx_pos, dict) else {}
    prev_dev = tp.get("fileDev") if type(tp.get("fileDev")) is int else None
    prev_ino = tp.get("fileIno") if type(tp.get("fileIno")) is int else None
    prev_size = tp.get("fileSize") if type(tp.get("fileSize")) is int else None
    prev_off = tp.get("offset") if type(tp.get("offset")) is int else None
    if require_window_coverage:
        integ = _evaluate_integrity_from_stat(
            rst,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_off,
            max_bytes=max_bytes,
        )
        return not _is_untrusted_integrity(integ)
    if prev_dev is None and prev_ino is None and prev_size is None and prev_off is None:
        return True
    integ = _evaluate_integrity_from_stat(
        rst,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_off,
        max_bytes=max_bytes,
    )
    return not (
        integ.get("replaced") is True
        or str(integ.get("reason") or "") in (_UNTRUSTED_INTEGRITY_REASONS - {"transcript_window_gap"})
    )


def is_trusted_transcript_for_read(
    path: Path | None,
    tx_pos: dict[str, Any] | None = None,
    *,
    max_bytes: int = TAIL_READ_BYTES,
    require_window_coverage: bool = True,
) -> bool:
    """在打开前校验双官方名、非 symlink、正则文件、未替换/未缩小及可选窗口覆盖。"""
    rst, _ = _probe_official_transcript_stat(path)
    if rst is None:
        return False
    return _is_anchor_trusted_for_stat(
        rst,
        tx_pos,
        max_bytes=max_bytes,
        require_window_coverage=require_window_coverage,
    )


def is_trusted_transcript_against_anchors(
    path: Path | None,
    anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    *,
    max_bytes: int = TAIL_READ_BYTES,
    require_window_coverage: bool = False,
) -> bool:
    """在打开前针对一组可用本地位置锚点统一核验官方日志完整性（单次安全探针，零 open）。"""
    rst, _ = _probe_official_transcript_stat(path)
    if rst is None:
        return False
    valid_anchors = [
        a
        for a in (anchors or ())
        if isinstance(a, dict)
        and any(type(a.get(k)) is int for k in ("fileDev", "fileIno", "fileSize", "offset"))
    ]
    if not valid_anchors:
        return _is_anchor_trusted_for_stat(
            rst,
            None,
            max_bytes=max_bytes,
            require_window_coverage=require_window_coverage,
        )
    for anc in valid_anchors:
        if not _is_anchor_trusted_for_stat(
            rst,
            anc,
            max_bytes=max_bytes,
            require_window_coverage=require_window_coverage,
        ):
            return False
    return True


def latest_step_index(
    path: Path | None,
    *,
    tx_pos: dict[str, Any] | None = None,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    require_window_coverage: bool = False,
) -> int | None:
    """快速读取 transcript.jsonl 尾部最新一条带 step_index 记录的步号（打开前校验官方路径与可用锚点）。"""
    anchors = tx_anchors if tx_anchors is not None else ([tx_pos] if isinstance(tx_pos, dict) else None)
    if not is_trusted_transcript_against_anchors(
        path, anchors, require_window_coverage=require_window_coverage
    ):
        return None
    for rec in _iter_tail_records(path):
        idx = rec.get("step_index")
        if type(idx) is int:
            return idx
    return None


def lookup_tool_call_text(
    path: Path | None,
    tool_call_id: str,
    *,
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> str | None:
    """按唯一 tool_call_id 从 transcript 尾部读取最新已完成可信工具结果文本，拒绝未完成/已取消/失败/不可信记录。"""
    cid = str(tool_call_id or "").strip()
    if not cid or not path or not isinstance(path, Path):
        return None
    # 严格校验双官方日志名、非符号链接、未替换/未缩小及无未覆盖读窗缺口
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=max_bytes,
    )
    if _is_untrusted_integrity(integ):
        return None
    for rec in _iter_tail_records(path, max_bytes=max_bytes):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type in _NON_RESULT_TYPES:
            continue
        if not _is_trusted_result_record(rec, allow_empty_type=False):
            continue
        rec_cid, rec_cid_err = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
        if rec_cid_err:
            if _has_id_alias_value(rec, _REC_CALL_ID_KEYS, cid):
                return None
            continue
        if rec_cid != cid:
            continue
        rec_status = str(rec.get("status") or "").upper()
        if (
            rec_status in NOT_EXECUTED_STATUSES
            or rec_status in ("ERROR", "FAILED", "FAILURE", "RUNNING", "PENDING", "QUEUED", "IN_PROGRESS")
            or (rec_status and rec_status not in ("DONE", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED"))
        ):
            # 最新记录为未完成、已取消或失败态，立即停止绝不回退采信更早旧记录
            return None
        for field in ("content", "output", "result", "response"):
            val = rec.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
            if isinstance(val, dict):
                return json.dumps(val, ensure_ascii=False)
        return None
    return None


def parse_subagent_launch_receipt(raw: Any) -> str:
    """从原生 invoke_subagent 异步启动回执中提取脱敏子会话 conversationId；非启动回执一律返回空串。"""
    if isinstance(raw, dict):
        # 含结构化审查结论字段的字典绝不视为异步启动回执
        if any(k in raw for k in ("verdict", "conclusion", "unresolvedCount", "unresolved_count")):
            return ""
        if not any(k in raw for k in ("logAbsoluteUri", "workspaceUris", "createdSubagent")):
            return ""
        cid = str(raw.get("conversationId") or "").strip()
        return cid if _SUBAGENT_ID_RE.fullmatch(cid) else ""
    if not isinstance(raw, str) or not raw.strip():
        return ""
    marker = _SUBAGENT_LAUNCH_MARKER_RE.search(raw)
    if not marker:
        return ""
    tail = raw[marker.end():]
    brace = tail.find("{")
    if brace < 0:
        return ""
    try:
        obj, _ = json.JSONDecoder().raw_decode(tail[brace:])
    except ValueError:
        return ""
    if not isinstance(obj, dict):
        return ""
    if any(k in obj for k in ("verdict", "conclusion")):
        return ""
    cid = str(obj.get("conversationId") or "").strip()
    return cid if _SUBAGENT_ID_RE.fullmatch(cid) else ""


def _planner_subagent_call_matches(
    tc: dict[str, Any],
    *,
    sub_type: str = "",
    role: str = "",
    prompt: str = "",
    task_fp: str = "",
) -> bool:
    """核对 PLANNER_RESPONSE 中的 tool_call 是否匹配本次 invoke_subagent 派发参数或脱敏任务指纹。

    兼容紧凑 transcript 中各字符串字段为单独 JSON 编码字符串（如 '"research"'）与已解码原始字符串。
    """
    if str(tc.get("name") or "").strip().lower() != "invoke_subagent":
        return False
    args = tc.get("args")
    if not isinstance(args, dict):
        return not (sub_type or role or prompt or task_fp)
    tc_type = _decode_planner_cmd(args.get("TypeName") or args.get("typeName")).lower()
    tc_role = _decode_planner_cmd(args.get("Role") or args.get("role"))
    tc_prompt = _decode_planner_cmd(args.get("Prompt") or args.get("prompt"))
    if sub_type and tc_type and tc_type != sub_type.strip().lower():
        return False
    if role and tc_role and tc_role != role.strip():
        return False
    if prompt and tc_prompt and tc_prompt != prompt.strip():
        return False
    if task_fp:
        if not (tc_type or tc_role or tc_prompt):
            return False
        if fingerprint(f"{tc_type}|{tc_role}|{tc_prompt}")[:16] != task_fp:
            return False
    return True


def _extract_receipt_from_record(rec: dict[str, Any]) -> str:
    """仅从已完成且非不可信/非未执行工具结果行提取子代理启动回执 ID。"""
    rec_type = str(rec.get("type") or "").upper()
    if rec_type in _NON_RESULT_TYPES:
        return ""
    rec_status = str(rec.get("status") or "").upper()
    if rec_status in NOT_EXECUTED_STATUSES or rec_status in ("ERROR", "FAILED", "FAILURE"):
        return ""
    if rec_status and rec_status not in ("DONE", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED"):
        return ""
    for field in ("content", "output", "result", "response"):
        cid = parse_subagent_launch_receipt(rec.get(field))
        if cid:
            return cid
    return ""


def lookup_subagent_launch_receipt(
    path: Path | None,
    *,
    tool_call_id: str = "",
    step_idx: int | None = None,
    launch_step: int | None = None,
    sub_type: str = "",
    role: str = "",
    prompt: str = "",
    task_fp: str = "",
    claimed_subagent_ids: set[str] | frozenset[str] = frozenset(),
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> tuple[str, int | None]:
    """在宿主省略 PostToolUse result 时，严格按最新记录优先通过 callId / stepIdx / 唯一规划步偏移定位本次派发启动回执。

    同轮有多个工具时绝不将其他工具返回归给盲审；256KB 窗口未命中目标时仅在可完整覆盖（有 prev_offset 或 <=1MB）时扩窗至 1MB 兜底。
    """
    if not path or not isinstance(path, Path):
        return "", None
    cid_clean = str(tool_call_id or "").strip()
    try:
        file_size = os.lstat(path).st_size
    except OSError:
        return "", None
    # 先校验主读窗完整性；仅纯粹 transcript_window_gap 且可升级覆盖（带 prev_offset 或 <=1MB 全文）时改用 1MB 重验
    eff_limit = max_bytes
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=eff_limit,
    )
    if _is_untrusted_integrity(integ):
        can_upgrade = (
            str(integ.get("reason") or "") == "transcript_window_gap"
            and integ.get("replaced") is not True
            and eff_limit < FALLBACK_TAIL_READ_BYTES
            and (prev_offset is not None or file_size <= FALLBACK_TAIL_READ_BYTES)
        )
        if not can_upgrade:
            return "", None
        eff_limit = FALLBACK_TAIL_READ_BYTES
        integ_fb = inspect_transcript_integrity(
            path,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_offset,
            max_bytes=eff_limit,
        )
        if _is_untrusted_integrity(integ_fb):
            return "", None

    def _search(limit_bytes: int) -> tuple[str, int | None, bool]:
        # _iter_tail_records 按新到旧倒序产出，首次遇到即最新状态，绝不被更旧记录覆盖
        records = list(_iter_tail_records(path, max_bytes=limit_bytes))
        if not records:
            return "", None, False
        by_step: dict[int, dict[str, Any]] = {}
        for rec in records:
            si = rec.get("step_index")
            if type(si) is int and si not in by_step:
                by_step[si] = rec

        # 通道 1：唯一 tool_call_id 最新记录精确匹配（最新记录取消/未完成/非启动回执直接终结，绝不回采旧 DONE）
        if cid_clean:
            for rec in records:
                rec_type = str(rec.get("type") or "").upper()
                if rec_type in _NON_RESULT_TYPES:
                    continue
                rec_cid = str(rec.get("tool_call_id") or rec.get("toolCallId") or "").strip()
                if rec_cid != cid_clean:
                    continue
                si = rec.get("step_index")
                si_int = si if type(si) is int else None
                sub_id = _extract_receipt_from_record(rec)
                if sub_id and sub_id not in claimed_subagent_ids:
                    return sub_id, si_int, True
                return "", si_int, True

        # 通道 2：显式 step_idx 精确匹配 + 同轮 PLANNER_RESPONSE 防串号核验
        if type(step_idx) is int:
            rec = by_step.get(step_idx)
            if isinstance(rec, dict):
                rec_cid = str(rec.get("tool_call_id") or rec.get("toolCallId") or "").strip()
                if cid_clean and rec_cid and rec_cid != cid_clean:
                    return "", None, True
                sub_id = _extract_receipt_from_record(rec)
                if sub_id and sub_id not in claimed_subagent_ids:
                    # 核查紧邻前序 PLANNER_RESPONSE：若 step_idx 落在 tool_calls 偏移范围内，该槽位必须是匹配的 invoke_subagent
                    planner_steps = [
                        s for s, r in by_step.items()
                        if s < step_idx and str(r.get("type") or "").upper() == "PLANNER_RESPONSE"
                    ]
                    if planner_steps:
                        p_step = max(planner_steps)
                        p_calls = by_step[p_step].get("tool_calls")
                        if isinstance(p_calls, list) and p_calls:
                            offset = step_idx - p_step - 1
                            if 0 <= offset < len(p_calls):
                                tc = p_calls[offset]
                                if not isinstance(tc, dict) or not _planner_subagent_call_matches(
                                    tc, sub_type=sub_type, role=role, prompt=prompt, task_fp=task_fp
                                ):
                                    return "", None, True
                            else:
                                # 若单测仅保留关键 tool_calls 省略无关槽位，仍要求规划步确含匹配的 invoke_subagent
                                if not any(
                                    isinstance(tc, dict)
                                    and _planner_subagent_call_matches(
                                        tc, sub_type=sub_type, role=role, prompt=prompt, task_fp=task_fp
                                    )
                                    for tc in p_calls
                                ):
                                    return "", None, True
                    return sub_id, step_idx, True
                return "", step_idx, True

        # 通道 3：省略 result 且省略 stepIdx 时，仅允许按 PreToolUse 规划步的唯一匹配偏移定位
        if type(launch_step) is int:
            p_rec = by_step.get(launch_step)
            if isinstance(p_rec, dict) and str(p_rec.get("type") or "").upper() == "PLANNER_RESPONSE":
                p_calls = p_rec.get("tool_calls")
                if isinstance(p_calls, list) and p_calls:
                    matches = [
                        idx
                        for idx, tc in enumerate(p_calls)
                        if isinstance(tc, dict)
                        and _planner_subagent_call_matches(
                            tc, sub_type=sub_type, role=role, prompt=prompt, task_fp=task_fp
                        )
                    ]
                    if len(matches) == 1:
                        target_step = launch_step + 1 + matches[0]
                        t_rec = by_step.get(target_step)
                        if isinstance(t_rec, dict):
                            t_cid = str(t_rec.get("tool_call_id") or t_rec.get("toolCallId") or "").strip()
                            if cid_clean and t_cid and t_cid != cid_clean:
                                return "", None, True
                            sub_id = _extract_receipt_from_record(t_rec)
                            if sub_id and sub_id not in claimed_subagent_ids:
                                return sub_id, target_step, True
                            return "", target_step, True
        return "", None, False

    sub_id, found_step, matched_target = _search(eff_limit)
    if not sub_id and not matched_target and eff_limit < FALLBACK_TAIL_READ_BYTES:
        if prev_offset is not None or file_size <= FALLBACK_TAIL_READ_BYTES:
            integ_fb2 = inspect_transcript_integrity(
                path,
                prev_dev=prev_dev,
                prev_ino=prev_ino,
                prev_size=prev_size,
                prev_offset=prev_offset,
                max_bytes=FALLBACK_TAIL_READ_BYTES,
            )
            if not _is_untrusted_integrity(integ_fb2):
                sub_id, found_step, _ = _search(FALLBACK_TAIL_READ_BYTES)
    return sub_id, found_step


_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_OFFICIAL_TRANSCRIPT_NAMES = frozenset({"transcript.jsonl", "transcript_full.jsonl"})
_MAX_INBOX_FILES = 256
_MAX_INBOX_FILE_BYTES = 256 * 1024


def _safe_dir_no_symlink(path: Path) -> tuple[Path, os.stat_result] | None:
    """校验路径组件自身非符号链接且为真实目录，并返回 (resolved_path, lstat)。"""
    try:
        lst = os.lstat(path)
        if not stat.S_ISDIR(lst.st_mode):
            return None
        resolved = path.resolve(strict=True)
        rst = os.stat(resolved)
        if (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino):
            return None
        return resolved, lst
    except OSError:
        return None


def _safe_read_json_no_symlink(path: Path, max_bytes: int) -> tuple[bool, Any]:
    """以 O_NOFOLLOW 安全有界读取单个正则 JSON 文件；symlink/超限/IO 异常返回 (False, None)。"""
    try:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode) or lst.st_size > max_bytes:
            return False, None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
    except OSError:
        return False, None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino) or fst.st_size > max_bytes:
            return False, None
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            buf = os.read(fd, min(65536, max_bytes + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        if total > max_bytes:
            return False, None
        raw = b"".join(chunks).decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return False, None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        return True, json.loads(raw)
    except (ValueError, RecursionError):
        return True, None


_PLANNER_CALL_ID_KEYS: tuple[str, ...] = ("id", "call_id", "callId", "tool_call_id", "toolCallId")
_REC_CALL_ID_KEYS: tuple[str, ...] = ("tool_call_id", "toolCallId")


def _extract_strict_id_aliases(obj: dict[str, Any], keys: tuple[str, ...]) -> tuple[str, bool]:
    """严格提取多别名调用 ID；出现非 str 或任两别名去除空白后不一致时返回 ('', True)。"""
    seen: list[str] = []
    for k in keys:
        if k not in obj:
            continue
        val = obj[k]
        if not isinstance(val, str):
            return "", True
        seen.append(val.strip())
    if not seen:
        return "", False
    if len(set(seen)) > 1:
        return "", True
    return seen[0], False


def _has_id_alias_value(obj: dict[str, Any], keys: tuple[str, ...], target: str) -> bool:
    """判定对象任一调用 ID 别名是否匹配 target（用于捕获携带冲突别名的目标记录）。"""
    for k in keys:
        val = obj.get(k)
        if isinstance(val, str) and val.strip() == target:
            return True
    return False


def _has_other_planner_call_id(
    planners_by_step: dict[int, list[dict[str, Any]]],
    target_step: int,
    cid_clean: str,
    *,
    allowed_step: int | None = None,
    allowed_offset: int | None = None,
) -> bool:
    """检查整个规划集合中是否存在其他规划步（含同/未来步）或其他槽位携带相同 call_id（含任一别名）。"""
    if not cid_clean:
        return False
    for p_s, p_recs in planners_by_step.items():
        for p_r in p_recs:
            p_calls = p_r.get("tool_calls")
            if not isinstance(p_calls, list):
                continue
            for idx, p_tc in enumerate(p_calls):
                if not isinstance(p_tc, dict):
                    continue
                if allowed_step is not None and p_s == allowed_step and idx == allowed_offset:
                    continue
                if _has_id_alias_value(p_tc, _PLANNER_CALL_ID_KEYS, cid_clean):
                    return True
    return False


def _has_event_key_alias(obj: dict[str, Any], keys: tuple[str, ...], event_key: str) -> bool:
    """判定对象任一调用 ID 别名去除空白后的指纹是否等于 event_key（用于捕获跨步/跨槽位重复或冲突别名）。"""
    if not event_key:
        return False
    for k in keys:
        val = obj.get(k)
        if isinstance(val, str):
            cleaned = val.strip()
            if cleaned and fingerprint(cleaned) == event_key:
                return True
    return False


def _has_other_planner_event_key(
    planners_by_step: dict[int, list[dict[str, Any]]],
    target_step: int,
    event_key: str,
    *,
    allowed_step: int | None = None,
    allowed_offset: int | None = None,
) -> bool:
    """检查目标步号之前是否存在其他规划步或其他槽位携带与 event_key 匹配的 call_id（含任一别名）。"""
    if not event_key:
        return False
    for p_s, p_recs in planners_by_step.items():
        if p_s >= target_step:
            continue
        for p_r in p_recs:
            p_calls = p_r.get("tool_calls")
            if not isinstance(p_calls, list):
                continue
            for idx, p_tc in enumerate(p_calls):
                if not isinstance(p_tc, dict):
                    continue
                if p_s == allowed_step and idx == allowed_offset:
                    continue
                if _has_event_key_alias(p_tc, _PLANNER_CALL_ID_KEYS, event_key):
                    return True
    return False


def _extract_strict_arg_str(args: dict[str, Any], primary: str, alt: str) -> str | None:
    """严格提取单个字符串参数，大小写变体同时存在且不一致或类型非 str 时一律拒绝。"""
    has_p = primary in args
    has_a = alt in args
    if has_p and has_a:
        vp, va = args[primary], args[alt]
        if not isinstance(vp, str) or not isinstance(va, str) or vp != va:
            return None
        return vp
    if has_p:
        return args[primary] if isinstance(args[primary], str) else None
    if has_a:
        return args[alt] if isinstance(args[alt], str) else None
    return None


def _decode_planner_arg_checked(
    args: dict[str, Any],
    primary: str,
    alt: str,
    *,
    allow_truncation: bool = False,
) -> tuple[str, bool, bool, bool]:
    """解析 PLANNER_RESPONSE 槽位参数，返回 (decoded_value, is_truncated, is_present, has_conflict)。"""
    has_p = primary in args
    has_a = alt in args
    if not has_p and not has_a:
        return "", False, False, False
    raw_vals: list[Any] = []
    if has_p:
        raw_vals.append(args[primary])
    if has_a:
        raw_vals.append(args[alt])
    if len(raw_vals) == 2 and raw_vals[0] != raw_vals[1]:
        return "", False, True, True
    raw = raw_vals[0]
    if not isinstance(raw, str):
        return "", False, True, True
    # 仅在规划步本身携带 truncated_fields=['tool_calls'] 且标记严格位于参数末尾时才视为宿主真实截断
    if allow_truncation and _is_terminal_truncated_arg(raw):
        return "", True, True, False
    return _decode_planner_cmd(raw), False, True, False


def _verify_subagent_inbox_launch(
    resolved_brain_root: Path,
    *,
    parent_id: str,
    sub_id: str,
    cid_clean: str,
    launch_step: int,
    sub_type_clean: str,
    task_fp_clean: str,
    planner_slot_tc: dict[str, Any] | None,
    allow_truncation: bool = False,
) -> bool:
    """安全只读核验子代理 inbox 中唯一匹配的 sourceMetadata.tool 启动信函并交叉校验未截断规划参数。"""
    child_info = _safe_dir_no_symlink(resolved_brain_root / sub_id)
    if child_info is None:
        return False
    child_dir, _ = child_info
    sysgen_info = _safe_dir_no_symlink(child_dir / ".system_generated")
    if sysgen_info is None:
        return False
    sysgen_dir, _ = sysgen_info
    msg_info = _safe_dir_no_symlink(sysgen_dir / "messages")
    if msg_info is None:
        return False
    msg_dir, _ = msg_info
    try:
        msg_dir.relative_to(resolved_brain_root)
    except ValueError:
        return False

    candidates: list[dict[str, Any]] = []
    try:
        with os.scandir(msg_dir) as it:
            entry_count = 0
            for de in it:
                entry_count += 1
                if entry_count > _MAX_INBOX_FILES:
                    return False
                if not de.name.endswith(".json"):
                    continue
                ok_read, obj = _safe_read_json_no_symlink(Path(de.path), _MAX_INBOX_FILE_BYTES)
                if not ok_read:
                    return False
                if not isinstance(obj, dict):
                    continue
                sm = obj.get("sourceMetadata")
                sm_tool = sm.get("tool") if isinstance(sm, dict) else None
                tc = sm_tool.get("toolCall") if isinstance(sm_tool, dict) else None
                matches_cid = isinstance(tc, dict) and str(tc.get("id") or "").strip() == cid_clean
                sm_step_raw = sm_tool.get("stepIndex") if isinstance(sm_tool, dict) else None
                matches_step = (
                    isinstance(sm_tool, dict)
                    and sm_tool.get("conversationId") == parent_id
                    and (
                        (type(sm_step_raw) is int and sm_step_raw == launch_step)
                        or (isinstance(sm_step_raw, bool) and int(sm_step_raw) == launch_step)
                    )
                )
                if matches_cid or matches_step:
                    candidates.append(obj)
    except OSError:
        return False

    if len(candidates) != 1:
        return False
    letter = candidates[0]
    if letter.get("sender") != parent_id or letter.get("recipient") != sub_id:
        return False
    sm = letter.get("sourceMetadata")
    if not isinstance(sm, dict):
        return False
    if "conversationId" in sm and sm.get("conversationId") not in (None, "", parent_id):
        return False
    if "stepIndex" in sm and sm.get("stepIndex") is not None:
        if type(sm.get("stepIndex")) is not int or sm.get("stepIndex") != launch_step:
            return False
    sm_tool = sm.get("tool")
    if not isinstance(sm_tool, dict):
        return False
    if sm_tool.get("conversationId") != parent_id:
        return False
    if type(sm_tool.get("stepIndex")) is not int or sm_tool.get("stepIndex") != launch_step:
        return False
    tc = sm_tool.get("toolCall")
    if not isinstance(tc, dict):
        return False
    if tc.get("id") != cid_clean or tc.get("name") != "invoke_subagent":
        return False
    args_raw = tc.get("argumentsJson")
    if not isinstance(args_raw, str) or not args_raw.strip():
        return False
    try:
        args_obj = json.loads(args_raw)
    except (ValueError, RecursionError):
        return False
    if not isinstance(args_obj, dict):
        return False

    raw_type = _extract_strict_arg_str(args_obj, "TypeName", "typeName")
    raw_role = _extract_strict_arg_str(args_obj, "Role", "role")
    raw_prompt = _extract_strict_arg_str(args_obj, "Prompt", "prompt")
    if raw_type is None or raw_role is None or raw_prompt is None:
        return False
    type_norm = raw_type.strip().lower()
    role_norm = raw_role.strip()
    prompt_norm = raw_prompt.strip()
    if not type_norm or type_norm != sub_type_clean:
        return False
    if not isinstance(letter.get("content"), str) or letter["content"] != raw_prompt:
        return False
    if fingerprint(f"{type_norm}|{role_norm}|{prompt_norm}")[:16] != task_fp_clean:
        return False

    if planner_slot_tc is not None:
        p_args = planner_slot_tc.get("args")
        if not isinstance(p_args, dict):
            return False
        pt_val, pt_trunc, pt_present, pt_err = _decode_planner_arg_checked(
            p_args, "TypeName", "typeName", allow_truncation=allow_truncation
        )
        pr_val, pr_trunc, pr_present, pr_err = _decode_planner_arg_checked(
            p_args, "Role", "role", allow_truncation=allow_truncation
        )
        pp_val, pp_trunc, pp_present, pp_err = _decode_planner_arg_checked(
            p_args, "Prompt", "prompt", allow_truncation=allow_truncation
        )
        if pt_err or pr_err or pp_err:
            return False
        if pt_present and not pt_trunc and pt_val.strip().lower() != type_norm:
            return False
        if pr_present and not pr_trunc and pr_val.strip() != role_norm:
            return False
        if pp_present and not pp_trunc and pp_val.strip() != prompt_norm:
            return False
    return True


def lookup_verified_subagent_launch_via_inbox(
    path: Path | None,
    *,
    parent_conversation_id: str,
    tool_call_id: str,
    launch_step: int | None,
    sub_type: str,
    task_fp: str,
    claimed_subagent_ids: set[str] | frozenset[str] = frozenset(),
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> tuple[str, int | None]:
    """在宿主缺失 PostToolUse 且规划行被截断、回执无 callId 时，凭父日志 launchStep 回执与子代理 inbox sourceMetadata.tool 联合验证真实启动身份。

    严格 fail-closed：绝不采信截断前缀、松散文本、符号链接、越界路径、超上限目录、冲突记录或已认领子会话。
    """
    parent_id = str(parent_conversation_id or "").strip()
    cid_clean = str(tool_call_id or "").strip()
    sub_type_clean = str(sub_type or "").strip().lower()
    task_fp_clean = str(task_fp or "").strip()
    if (
        not path
        or not isinstance(path, Path)
        or not _SAFE_CONV_ID_RE.fullmatch(parent_id)
        or not cid_clean
        or type(launch_step) is not int
        or launch_step < 0
        or not sub_type_clean
        or not task_fp_clean
    ):
        return "", None

    # 校验官方 transcript 文件名、文件自身及父会话目录层级均非符号链接且确属 parent_id 所在 brain 根目录
    try:
        if path.name not in _OFFICIAL_TRANSCRIPT_NAMES:
            return "", None
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            return "", None
        resolved_tp = path.resolve(strict=True)
        rst = os.stat(resolved_tp)
        if (
            resolved_tp.name not in _OFFICIAL_TRANSCRIPT_NAMES
            or resolved_tp.name != path.name
            or (lst.st_dev, lst.st_ino) != (rst.st_dev, rst.st_ino)
        ):
            return "", None
    except OSError:
        return "", None

    logs_info = _safe_dir_no_symlink(path.parent)
    sysgen_info = _safe_dir_no_symlink(path.parents[1]) if len(path.parents) > 1 else None
    parent_info = _safe_dir_no_symlink(path.parents[2]) if len(path.parents) > 2 else None
    brain_info = _safe_dir_no_symlink(path.parents[3]) if len(path.parents) > 3 else None
    if not (logs_info and sysgen_info and parent_info and brain_info):
        return "", None
    logs_dir, _ = logs_info
    sysgen_dir, _ = sysgen_info
    parent_dir, _ = parent_info
    resolved_brain_root, _ = brain_info
    if logs_dir.name != "logs" or sysgen_dir.name != ".system_generated" or parent_dir.name != parent_id:
        return "", None
    try:
        parent_dir.relative_to(resolved_brain_root)
    except ValueError:
        return "", None

    def _search(limit_bytes: int) -> tuple[str, int | None, bool]:
        records = list(_iter_tail_records(resolved_tp, max_bytes=limit_bytes))
        if not records:
            return "", None, False

        planners_by_step: dict[int, list[dict[str, Any]]] = {}
        invalid_planner_cid_conflict = False
        step_receipts: list[dict[str, Any]] = []
        other_result_records: list[dict[str, Any]] = []
        for rec in records:
            rec_type = str(rec.get("type") or "").strip().upper()
            si = rec.get("step_index")
            si_int = si if type(si) is int else None
            if rec_type == "PLANNER_RESPONSE":
                if si_int is not None and si_int >= 0:
                    planners_by_step.setdefault(si_int, []).append(rec)
                else:
                    p_calls_inv = rec.get("tool_calls")
                    if isinstance(p_calls_inv, list) and any(
                        isinstance(p_tc, dict) and _has_id_alias_value(p_tc, _PLANNER_CALL_ID_KEYS, cid_clean)
                        for p_tc in p_calls_inv
                    ):
                        invalid_planner_cid_conflict = True
                continue
            if rec_type in _NON_RESULT_TYPES:
                continue
            rec_cid, rec_cid_err = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
            if si_int != launch_step and (
                rec_cid == cid_clean or (rec_cid_err and _has_id_alias_value(rec, _REC_CALL_ID_KEYS, cid_clean))
            ):
                # 同一 callId 出现在其他步号（含取消/冲突/重复启动），一律拒绝
                return "", None, True
            if si_int == launch_step:
                step_receipts.append(rec)
            else:
                other_result_records.append(rec)

        if not step_receipts:
            return "", None, False

        receipt_ids: set[str] = set()
        for rec in step_receipts:
            rec_type = str(rec.get("type") or "").strip().upper()
            rec_src = str(rec.get("source") or "").strip().upper()
            rec_status = str(rec.get("status") or "").strip().upper()
            if rec_type not in _SUBAGENT_RESULT_TYPES or rec_src not in _TRUSTED_RESULT_SOURCES:
                return "", None, True
            if rec_status not in ("DONE", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED"):
                return "", None, True
            if _contains_cmd_exit(rec):
                return "", None, True
            rec_cid, rec_cid_err = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
            if rec_cid_err or (rec_cid and rec_cid != cid_clean):
                return "", None, True
            sid = _extract_receipt_from_record(rec)
            if not sid or not _SAFE_CONV_ID_RE.fullmatch(sid):
                return "", None, True
            receipt_ids.add(sid)

        if len(receipt_ids) != 1:
            return "", None, True
        sub_id = next(iter(receipt_ids))
        if sub_id == parent_id or sub_id in claimed_subagent_ids:
            return "", None, True

        for other in other_result_records:
            for field in ("content", "output", "result", "response"):
                if parse_subagent_launch_receipt(other.get(field)) == sub_id:
                    return "", None, True

        # 核验紧邻前序 PLANNER_RESPONSE（若存在且偏移命中），并全量排查全部规划步（含同/未来/无效步号）及其他槽位重复 call_id
        if invalid_planner_cid_conflict:
            return "", None, True
        planner_slot_tc: dict[str, Any] | None = None
        planner_allow_truncation = False
        prior_p_steps = [s for s in planners_by_step if s < launch_step]
        if prior_p_steps:
            p_step = max(prior_p_steps)
            p_recs = planners_by_step[p_step]
            if any(str(r.get("source") or "").strip().upper() not in ("", "MODEL") for r in p_recs):
                return "", None, True
            if len(p_recs) != 1:
                first_calls = p_recs[0].get("tool_calls")
                if any(r.get("tool_calls") != first_calls for r in p_recs[1:]):
                    return "", None, True
            p_calls = p_recs[0].get("tool_calls")
            if not isinstance(p_calls, list) or not p_calls:
                return "", None, True
            offset = launch_step - p_step - 1
            if not (0 <= offset < len(p_calls)):
                return "", None, True
            slot = p_calls[offset]
            if not isinstance(slot, dict) or str(slot.get("name") or "").strip().lower() != "invoke_subagent":
                return "", None, True
            slot_cid, slot_cid_err = _extract_strict_id_aliases(slot, _PLANNER_CALL_ID_KEYS)
            if slot_cid_err or (slot_cid and slot_cid != cid_clean):
                return "", None, True
            if _has_other_planner_call_id(
                planners_by_step,
                launch_step,
                cid_clean,
                allowed_step=p_step,
                allowed_offset=offset,
            ):
                return "", None, True
            planner_slot_tc = slot
            planner_allow_truncation = all(
                isinstance(r.get("truncated_fields"), list) and "tool_calls" in r["truncated_fields"]
                for r in p_recs
            )
        elif _has_other_planner_call_id(planners_by_step, launch_step, cid_clean):
            return "", None, True

        if _verify_subagent_inbox_launch(
            resolved_brain_root,
            parent_id=parent_id,
            sub_id=sub_id,
            cid_clean=cid_clean,
            launch_step=launch_step,
            sub_type_clean=sub_type_clean,
            task_fp_clean=task_fp_clean,
            planner_slot_tc=planner_slot_tc,
            allow_truncation=planner_allow_truncation,
        ):
            return sub_id, launch_step, True
        return "", None, True

    try:
        file_size = resolved_tp.stat().st_size
    except OSError:
        return "", None
    eff_limit = max_bytes
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=eff_limit,
    )
    if _is_untrusted_integrity(integ):
        can_upgrade = (
            str(integ.get("reason") or "") == "transcript_window_gap"
            and integ.get("replaced") is not True
            and eff_limit < FALLBACK_TAIL_READ_BYTES
            and (prev_offset is not None or file_size <= FALLBACK_TAIL_READ_BYTES)
        )
        if not can_upgrade:
            return "", None
        eff_limit = FALLBACK_TAIL_READ_BYTES
        integ_fb = inspect_transcript_integrity(
            path,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_offset,
            max_bytes=eff_limit,
        )
        if _is_untrusted_integrity(integ_fb):
            return "", None
    sub_id, found_step, matched_target = _search(eff_limit)
    if eff_limit < FALLBACK_TAIL_READ_BYTES and file_size > eff_limit:
        # 大日志即使 256KB 内已命中回执与本地规划步，也必须先核验 1MB 扩窗完整性再排查更早冲突规划步/取消/重复启动回执
        if sub_id or not matched_target:
            if prev_offset is None and file_size > FALLBACK_TAIL_READ_BYTES:
                return "", None
            integ_fb2 = inspect_transcript_integrity(
                path,
                prev_dev=prev_dev,
                prev_ino=prev_ino,
                prev_size=prev_size,
                prev_offset=prev_offset,
                max_bytes=FALLBACK_TAIL_READ_BYTES,
            )
            if _is_untrusted_integrity(integ_fb2):
                return "", None
            sub_id, found_step, _ = _search(FALLBACK_TAIL_READ_BYTES)
    return sub_id, found_step


_SUBAGENT_RESULT_TYPES = frozenset({"GENERIC", "TOOL_RESULT"})
_SUBAGENT_TRUNCATED_ARG_RE = re.compile(r"<truncated\s+\d+\s+bytes>\Z")


def _is_terminal_truncated_arg(raw: str) -> bool:
    """判定参数末尾是否为真实截断标记（拒绝中嵌字面量与尾随正文/空白/换行，兼容历史闭合 JSON 末尾形态）。"""
    if not isinstance(raw, str):
        return False
    if _SUBAGENT_TRUNCATED_ARG_RE.search(raw):
        return True
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        try:
            decoded = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        if isinstance(decoded, str) and _SUBAGENT_TRUNCATED_ARG_RE.search(decoded):
            return True
    return False


_CMD_EXIT_KEYS = frozenset({"exitcode", "returncode", "exitstatus"})


def _has_cmd_exit_value(val: Any) -> bool:
    """判定归一化退出码键对应的值是否为可疑载荷（仅放行 None 与纯空白字符串，拒绝 bool/数字/容器/非空字符串）。"""
    return val is not None and not (isinstance(val, str) and not val.strip())


def _contains_cmd_exit(val: Any, depth: int = 0) -> bool:
    """递归检查结果载荷（含多重编码 JSON 字符串、dict/list 嵌套及归一化退出码键）；超深嵌套 fail-closed 视为可疑。"""
    if depth > 8:
        return True
    if isinstance(val, str):
        if _CMD_EXIT_RE.search(val):
            return True
        s = val.strip()
        if (
            (s.startswith("{") and s.endswith("}"))
            or (s.startswith("[") and s.endswith("]"))
            or (s.startswith('"') and s.endswith('"') and len(s) >= 2)
        ):
            try:
                parsed = json.loads(s)
            except RecursionError:
                return True
            except (ValueError, TypeError):
                return False
            if isinstance(parsed, (dict, list, str)) and parsed != val:
                return _contains_cmd_exit(parsed, depth + 1)
        return False
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and k.strip().lower().replace("_", "").replace("-", "") in _CMD_EXIT_KEYS:
                if _has_cmd_exit_value(v):
                    return True
            if _contains_cmd_exit(v, depth + 1):
                return True
        return False
    if isinstance(val, (list, tuple)):
        return any(_contains_cmd_exit(v, depth + 1) for v in val)
    return False


def _is_trusted_subagent_cancel_record(rec: dict[str, Any]) -> bool:
    """判定记录是否为可信的非命令专用子代理结果行（拒绝矛盾类型及全字段范围内的顶层/嵌套退出码、多重编码 JSON 与退出文本）。"""
    rec_type = str(rec.get("type") or "").strip().upper()
    if rec_type not in _SUBAGENT_RESULT_TYPES:
        return False
    if not _is_trusted_result_record(rec, allow_empty_type=False):
        return False
    if _contains_cmd_exit(rec):
        return False
    return True


def _is_truncated_planner_subagent_call(tc: dict[str, Any], planner_rec: dict[str, Any]) -> bool:
    """仅当规划步 truncated_fields 含 'tool_calls' 且目标 invoke_subagent 自身参数含 <truncated N bytes> 时判定截断。"""
    trunc_fields = planner_rec.get("truncated_fields")
    if not isinstance(trunc_fields, list) or "tool_calls" not in trunc_fields:
        return False
    args = tc.get("args")
    if not isinstance(args, dict):
        return False
    for key in ("TypeName", "typeName", "Role", "role", "Prompt", "prompt"):
        val = args.get(key)
        if isinstance(val, str) and _is_terminal_truncated_arg(val):
            return True
    return False


def _has_any_launch_receipt_payload(rec: dict[str, Any]) -> bool:
    """判断单条记录是否包含子代理启动回执（包括已损坏或非 DONE 记录，防止误删可能已启动条目）。"""
    for field in ("content", "output", "result", "response"):
        val = rec.get(field)
        if parse_subagent_launch_receipt(val):
            return True
        if isinstance(val, str) and _SUBAGENT_LAUNCH_MARKER_RE.search(val):
            return True
    return False


def lookup_subagent_launch_cancellation(
    path: Path | None,
    *,
    tool_call_id: str = "",
    launch_step: int | None = None,
    sub_type: str = "",
    task_fp: str = "",
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> tuple[bool, int | None]:
    """有界核验仅 PreToolUse 预登记、尚未启动的 invoke_subagent 是否在权威日志中明确被取消/未执行。

    严格原则（fail-closed）：
    - 经 inspect_transcript_integrity 核验双官方日志名、非符号链接、未替换/未缩小及无未覆盖读窗缺口；
    - 仅采信 type 属于 _SUBAGENT_RESULT_TYPES（GENERIC/TOOL_RESULT，拒绝 CORTEX_STEP_TYPE_RUN_COMMAND 等命令专用类型）、
      source 属于 _TRUSTED_RESULT_SOURCES、status 属于 NOT_EXECUTED_STATUSES 的记录；
    - 任一活跃、完成、已含启动回执、矛盾、缺失、不可信、规划槽位不匹配、TypeName 不匹配或存在歧义的情形均返回 (False, None)；
    - 仅当目标 invoke_subagent 自身参数实际含 <truncated N bytes> 标记时才豁免 task_fp 校验（兄弟调用触发的
      truncated_fields 绝不豁免目标）；仍强制校验紧邻前序 PLANNER_RESPONSE 精确偏移槽位为 invoke_subagent 且 TypeName 匹配；
    - 默认 256KB 尾读未命中目标时仅在可完整覆盖（有 prev_offset 或 <=1MB）时扩窗至 1MB 兜底，绝不加载完整超大日志。
    """
    if not path or not isinstance(path, Path):
        return False, None
    cid_clean = str(tool_call_id or "").strip()
    sub_type_norm = str(sub_type or "").strip().lower()
    if not cid_clean and not (type(launch_step) is int and launch_step >= 0):
        return False, None

    def _search(limit_bytes: int) -> tuple[bool, int | None, bool]:
        records = list(_iter_tail_records(path, max_bytes=limit_bytes))
        if not records:
            return False, None, False
        planners_by_step: dict[int, list[dict[str, Any]]] = {}
        invalid_planner_cid_conflict = False
        for rec in records:
            if str(rec.get("type") or "").upper() != "PLANNER_RESPONSE":
                continue
            si = rec.get("step_index")
            if type(si) is int and si >= 0:
                planners_by_step.setdefault(si, []).append(rec)
            elif cid_clean:
                p_calls_inv = rec.get("tool_calls")
                if isinstance(p_calls_inv, list) and any(
                    isinstance(p_tc, dict) and _has_id_alias_value(p_tc, _PLANNER_CALL_ID_KEYS, cid_clean)
                    for p_tc in p_calls_inv
                ):
                    invalid_planner_cid_conflict = True

        def _validate_planner_subagent_call(p_tc: dict[str, Any], p_rec: dict[str, Any]) -> bool:
            if str(p_rec.get("source") or "").strip().upper() not in ("", "MODEL"):
                return False
            tc_cid, tc_cid_err = _extract_strict_id_aliases(p_tc, _PLANNER_CALL_ID_KEYS)
            if tc_cid_err or (cid_clean and tc_cid and tc_cid != cid_clean):
                return False
            if str(p_tc.get("name") or "").strip().lower() != "invoke_subagent":
                return False
            p_args = p_tc.get("args")
            if not isinstance(p_args, dict):
                return False
            tc_type_raw = _extract_strict_arg_str(p_args, "TypeName", "typeName") if ("TypeName" in p_args or "typeName" in p_args) else ""
            tc_role_raw = _extract_strict_arg_str(p_args, "Role", "role") if ("Role" in p_args or "role" in p_args) else ""
            tc_prompt_raw = _extract_strict_arg_str(p_args, "Prompt", "prompt") if ("Prompt" in p_args or "prompt" in p_args) else ""
            if tc_type_raw is None or tc_role_raw is None or tc_prompt_raw is None:
                return False
            tc_type = _decode_planner_cmd(tc_type_raw).lower()
            tc_role = _decode_planner_cmd(tc_role_raw)
            tc_prompt = _decode_planner_cmd(tc_prompt_raw)
            if not tc_type or (sub_type_norm and tc_type != sub_type_norm):
                return False
            is_truncated = _is_truncated_planner_subagent_call(p_tc, p_rec)
            if not is_truncated and task_fp:
                if fingerprint(f"{tc_type}|{tc_role}|{tc_prompt}")[:16] != task_fp:
                    return False
            return True

        def _resolve_planner_slot(target_step: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
            """按紧邻前序且唯一的 PLANNER_RESPONSE 精确偏移槽位解析目标规划项；返回 (tc, planner_rec, matched_target)。"""
            planner_steps = [s for s in planners_by_step if s < target_step]
            if not planner_steps:
                # 取消行位于 256KB 内但规划步可能落在 1MB 扩窗区：返回 matched_target=False 触发扩窗，扩窗后仍缺失则保守保留
                return None, None, False
            p_step = max(planner_steps)
            p_recs = planners_by_step[p_step]
            if len(p_recs) != 1:
                return None, None, True
            p_rec = p_recs[0]
            p_calls = p_rec.get("tool_calls")
            if not isinstance(p_calls, list) or not p_calls:
                return None, None, True
            offset = target_step - p_step - 1
            if not (0 <= offset < len(p_calls)) or not isinstance(p_calls[offset], dict):
                return None, None, True
            return p_calls[offset], p_rec, True

        # 通道 1：唯一 tool_call_id 匹配（与通道 2 共享不变量：必须有合法非负整型 step_index、同 step 全部结果行一致可信取消及无歧义前序规划匹配）
        if cid_clean:
            cid_recs = [
                rec
                for rec in records
                if str(rec.get("type") or "").upper() not in _NON_RESULT_TYPES
                and _has_id_alias_value(rec, _REC_CALL_ID_KEYS, cid_clean)
            ]
            if cid_recs:
                seen_steps: set[int] = set()
                for r in cid_recs:
                    r_si = r.get("step_index")
                    if type(r_si) is not int or r_si < 0:
                        return False, None, True
                    seen_steps.add(r_si)
                if len(seen_steps) > 1:
                    return False, None, True
                r_step = cid_recs[0]["step_index"]
                if type(launch_step) is int and launch_step >= 0 and r_step != launch_step:
                    # 通道 1 命中步号与传入 launch_step 不一致时，若 launch_step 上存在任何非控制结果/启动回执则一律拒绝
                    if any(
                        type(rec.get("step_index")) is int
                        and rec.get("step_index") == launch_step
                        and str(rec.get("type") or "").upper() not in _NON_RESULT_TYPES
                        for rec in records
                    ):
                        return False, None, True
                step_recs_c1 = [
                    rec
                    for rec in records
                    if type(rec.get("step_index")) is int
                    and rec.get("step_index") == r_step
                    and str(rec.get("type") or "").upper() not in _NON_RESULT_TYPES
                ]
                for r in step_recs_c1:
                    r_cid, r_cid_err = _extract_strict_id_aliases(r, _REC_CALL_ID_KEYS)
                    if r_cid_err or (r_cid and r_cid != cid_clean):
                        return False, None, True
                    if not _is_trusted_subagent_cancel_record(r):
                        return False, None, True
                    if _has_any_launch_receipt_payload(r):
                        return False, None, True
                    r_st = str(r.get("status") or "").strip().upper()
                    if r_st not in NOT_EXECUTED_STATUSES:
                        return False, None, True
                if invalid_planner_cid_conflict:
                    return False, None, True
                hits_c1a: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
                for p_s in sorted(planners_by_step, reverse=True):
                    for p_r in planners_by_step[p_s]:
                        p_calls = p_r.get("tool_calls")
                        if not isinstance(p_calls, list):
                            continue
                        for p_tc in p_calls:
                            if not isinstance(p_tc, dict):
                                continue
                            if _has_id_alias_value(p_tc, _PLANNER_CALL_ID_KEYS, cid_clean):
                                hits_c1a.append((p_s, p_tc, p_r))
                if len(hits_c1a) > 1:
                    return False, None, True
                if hits_c1a and len(planners_by_step[hits_c1a[0][0]]) != 1:
                    return False, None, True
                matched_p_tc: dict[str, Any] | None = hits_c1a[0][1] if hits_c1a else None
                matched_p_rec: dict[str, Any] | None = hits_c1a[0][2] if hits_c1a else None
                if hits_c1a:
                    prior_p_steps_c1 = [s for s in planners_by_step if s < r_step]
                    if not prior_p_steps_c1 or hits_c1a[0][0] != max(prior_p_steps_c1):
                        return False, None, True
                    hit_p_calls = matched_p_rec.get("tool_calls") if isinstance(matched_p_rec, dict) else None
                    hit_offset = r_step - hits_c1a[0][0] - 1
                    if (
                        not isinstance(hit_p_calls, list)
                        or not (0 <= hit_offset < len(hit_p_calls))
                        or hit_p_calls[hit_offset] is not matched_p_tc
                    ):
                        return False, None, True
                if matched_p_tc is None:
                    matched_p_tc, matched_p_rec, slot_matched = _resolve_planner_slot(r_step)
                    if matched_p_tc is None or matched_p_rec is None:
                        return False, None, slot_matched
                if not _validate_planner_subagent_call(matched_p_tc, matched_p_rec):
                    return False, None, True
                return True, r_step, True

        # 通道 2：精确 launch_step 匹配 + 共享紧邻前序 PLANNER_RESPONSE 槽位核验（兼容无 tool_call_id 与目标参数截断）
        if type(launch_step) is int and launch_step >= 0:
            step_recs = [
                rec
                for rec in records
                if type(rec.get("step_index")) is int
                and rec.get("step_index") == launch_step
                and str(rec.get("type") or "").upper() not in _NON_RESULT_TYPES
            ]
            if not step_recs:
                return False, None, False
            for r in step_recs:
                r_cid, r_cid_err = _extract_strict_id_aliases(r, _REC_CALL_ID_KEYS)
                if r_cid_err or (cid_clean and r_cid and r_cid != cid_clean):
                    return False, None, True
                if not _is_trusted_subagent_cancel_record(r):
                    return False, None, True
                if _has_any_launch_receipt_payload(r):
                    return False, None, True
                r_st = str(r.get("status") or "").strip().upper()
                if r_st not in NOT_EXECUTED_STATUSES:
                    return False, None, True

            if invalid_planner_cid_conflict:
                return False, None, True
            p_tc_c2, p_rec_c2, slot_matched_c2 = _resolve_planner_slot(launch_step)
            if p_tc_c2 is None or p_rec_c2 is None:
                return False, None, slot_matched_c2
            p_step_c2 = p_rec_c2.get("step_index")
            if cid_clean and type(p_step_c2) is int and _has_other_planner_call_id(
                planners_by_step,
                launch_step,
                cid_clean,
                allowed_step=p_step_c2,
                allowed_offset=launch_step - p_step_c2 - 1,
            ):
                return False, None, True
            if not _validate_planner_subagent_call(p_tc_c2, p_rec_c2):
                return False, None, True
            return True, launch_step, True

        return False, None, False

    try:
        file_size = os.lstat(path).st_size
    except OSError:
        return False, None
    eff_limit = max_bytes
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=eff_limit,
    )
    if _is_untrusted_integrity(integ):
        can_upgrade = (
            str(integ.get("reason") or "") == "transcript_window_gap"
            and integ.get("replaced") is not True
            and eff_limit < FALLBACK_TAIL_READ_BYTES
            and (prev_offset is not None or file_size <= FALLBACK_TAIL_READ_BYTES)
        )
        if not can_upgrade:
            return False, None
        eff_limit = FALLBACK_TAIL_READ_BYTES
        integ_fb = inspect_transcript_integrity(
            path,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_offset,
            max_bytes=eff_limit,
        )
        if _is_untrusted_integrity(integ_fb):
            return False, None
    cancelled, matched_step, matched_target = _search(eff_limit)
    if eff_limit < FALLBACK_TAIL_READ_BYTES and file_size > eff_limit:
        # 大日志即使末尾 256KB 已命中 CANCELED，也必须扩窗至 1MB 核验更早冲突 DONE 回执或重复规划 call_id
        if cancelled or not matched_target:
            if prev_offset is None and file_size > FALLBACK_TAIL_READ_BYTES:
                return False, None
            integ_fb2 = inspect_transcript_integrity(
                path,
                prev_dev=prev_dev,
                prev_ino=prev_ino,
                prev_size=prev_size,
                prev_offset=prev_offset,
                max_bytes=FALLBACK_TAIL_READ_BYTES,
            )
            if _is_untrusted_integrity(integ_fb2):
                return False, None
            cancelled, matched_step, _ = _search(FALLBACK_TAIL_READ_BYTES)
    return cancelled, matched_step


def _extract_trusted_subagent_message_body(content: str, expected_sender: str) -> str | None:
    """从宿主原始 SYSTEM_MESSAGE 独立信封中提取匹配 expected_sender 的 [Message] content 载荷。

    严格校验完整独立信封边界：
    - 独立 <SYSTEM_MESSAGE> 行与独立 </SYSTEM_MESSAGE> 行必须各恰好出现 1 次（排除前言字面量、重复伪造与嵌套信封）；
    - 前缀不得含闭合标签或伪造 [Message] 行；闭合行之后不得有任何非空尾随内容；
    - 载荷内部不得出现第二条独立 [Message] 行；非 JSON 载荷内严禁夹带嵌套标签。
    """
    if not isinstance(content, str) or not content.strip():
        return None
    open_matches = list(_OPEN_ENVELOPE_LINE_RE.finditer(content))
    close_matches = list(_CLOSE_ENVELOPE_LINE_RE.finditer(content))
    if len(open_matches) != 1 or len(close_matches) != 1:
        return None
    open_m = open_matches[0]
    close_m = close_matches[0]
    if open_m.end() >= close_m.start():
        return None
    prefix = content[:open_m.start()]
    suffix = content[close_m.end():].strip()
    if suffix:
        return None
    if "</SYSTEM_MESSAGE>" in prefix or _NESTED_MESSAGE_LINE_RE.search(prefix):
        return None
    inner = content[open_m.end():close_m.start()].strip()
    m = _SUBAGENT_MSG_HEADER_RE.match(inner)
    if not m:
        return None
    sender = m.group(1).strip()
    if sender != expected_sender:
        return None
    body = m.group(2).strip()
    if not body:
        return None
    if _NESTED_MESSAGE_LINE_RE.search(body):
        return None
    if "<SYSTEM_MESSAGE>" in body or "</SYSTEM_MESSAGE>" in body:
        # 仅当整段 body 本身是单一合法 JSON 对象（字符串值中引用标签名）时允许；其他情况视为嵌套标签拒绝
        if not (body.startswith("{") and body.endswith("}")):
            return None
        try:
            parsed = json.loads(body)
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
    return body


def lookup_subagent_messages(
    path: Path | None,
    sender_id: str,
    *,
    min_step: int | None = None,
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> list[tuple[int | None, str]]:
    """收集 transcript 中匹配 sender_id 的全部原始可信已完成 SYSTEM_MESSAGE 载荷（按步号升序，供冲突校验）。

    严格要求：
    - 经 inspect_transcript_integrity 核验双官方日志名、非符号链接、未替换/未缩小、无未覆盖读窗缺口
    - type == "SYSTEM_MESSAGE"
    - source == "SYSTEM"（绝不采信 USER_EXPLICIT / MODEL / SYSTEM_SDK 等）
    - status == "DONE"（绝不采信 RUNNING / PENDING / 缺失 status 等）
    - 当提供 min_step 时，step_index 必须为 int 且严格大于 min_step（排除提前/陈旧回执）
    - sender 必须精确等于本次派发的 subagentId
    """
    sid = str(sender_id or "").strip()
    if not sid or not _SUBAGENT_ID_RE.fullmatch(sid) or not path or not isinstance(path, Path):
        return []
    try:
        file_size = os.lstat(path).st_size
    except OSError:
        return []
    eff_limit = FALLBACK_TAIL_READ_BYTES if (max_bytes < FALLBACK_TAIL_READ_BYTES and file_size > max_bytes) else max_bytes
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=eff_limit,
    )
    if (
        integ.get("replaced") is True
        or integ.get("gap") is True
        or str(integ.get("reason") or "")
        in (
            "missing_path",
            "unofficial_name",
            "symlink_rejected",
            "not_regular_file",
            "missing_file",
            "io_error",
            "transcript_replaced",
            "transcript_window_gap",
        )
    ):
        return []

    def _scan(limit_bytes: int) -> list[tuple[int | None, str]]:
        loaded = _read_tail_chunk(path, limit_bytes)
        if loaded is None:
            return []
        raw_text, drop_first = loaded
        hits: list[tuple[int | None, str]] = []
        for rec in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=False):
            if str(rec.get("type") or "").upper() != "SYSTEM_MESSAGE":
                continue
            if str(rec.get("source") or "").upper() != "SYSTEM":
                continue
            if str(rec.get("status") or "").upper() != "DONE":
                continue
            rec_step = rec.get("step_index")
            rec_step_int = rec_step if type(rec_step) is int else None
            if type(min_step) is int:
                if rec_step_int is None or rec_step_int <= min_step:
                    continue
            body = _extract_trusted_subagent_message_body(str(rec.get("content") or ""), sid)
            if body is not None:
                hits.append((rec_step_int, body))
        return hits

    # 大日志无论末尾 256KB 是否已命中结论，均须在固定 1MB 上限内扫描全尾窗以检出更早矛盾回执
    return _scan(eff_limit)


def _decode_planner_cmd(raw_val: Any) -> str:
    """兼容紧凑 transcript（JSON 双引号编码）与原始字符串形式的 CommandLine。"""
    if not isinstance(raw_val, str):
        return ""
    text = raw_val.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        try:
            decoded = json.loads(text)
            if isinstance(decoded, str):
                return decoded.strip()
        except ValueError:
            pass
    return text


def _extract_result_from_record(
    rec: dict[str, Any], bg_results: dict[str, list[tuple[str, int | None, str]]]
) -> tuple[str, int | None]:
    """从单条工具结果记录（含已完成的异步后台任务通知）提取错误摘要与退出码。"""
    if not _is_trusted_result_record(rec):
        return "", None
    content = str(rec.get("content") or "")
    error = str(rec.get("error") or "")
    status = str(rec.get("status") or "").upper()
    if status in NOT_EXECUTED_STATUSES:
        if status in ("CANCELLED", "CANCELED"):
            return "User cancelled", None
        return f"Tool not executed ({status.lower()})", None
    if status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS") and not error:
        # 若命令因超时转为后台任务，按 task_id 匹配后续已落盘的可信后台任务取消/完成通知
        bg_match = _BG_TASK_ID_RE.search(content)
        if bg_match:
            task_id = bg_match.group(1).strip()
            run_step_raw = rec.get("step_index")
            run_step = run_step_raw if type(run_step_raw) is int else None
            events = bg_results.get(task_id) or []
            # 1) 取消终态优先级最高：只要存在时序合法的可信取消通知，无论是否存在矛盾 finished(code 0) 一律判取消
            for ev_kind, ev_step, _ in events:
                if ev_kind != "canceled":
                    continue
                if run_step is not None and (type(ev_step) is not int or ev_step <= run_step):
                    continue
                return "User cancelled", None
            # 2) 再解析可信完成通知：若同 task_id 出现矛盾退出码（同时含 0 与非 0），优先保留失败绝不放行通过
            done_codes: list[int] = []
            for ev_kind, ev_step, ev_body in events:
                if ev_kind != "finished":
                    continue
                if run_step is not None and type(ev_step) is int and ev_step <= run_step:
                    continue
                done_exit = _CMD_EXIT_RE.search(ev_body)
                if done_exit:
                    done_codes.append(int(done_exit.group(1)))
            if done_codes:
                non_zero = [c for c in done_codes if c != 0]
                if non_zero and 0 in done_codes:
                    fail_code = non_zero[0]
                    return f"Command exited with code {fail_code}", fail_code
                done_code = done_codes[0]
                if done_code == 0 and not _is_trusted_result_record(rec, allow_empty_type=False):
                    return "", None
                done_err = f"Command exited with code {done_code}" if done_code else ""
                return done_err, done_code
        return "", None
    match = _CMD_EXIT_RE.search(content)
    code = rec.get("exitCode", rec.get("exit_code"))
    if type(code) is not int:
        code = int(match[1]) if match else None
    if status in _FAIL_RESULT_STATUSES and not error:
        error = content[:200] or "tool execution failed"
    if code and not error:
        error = f"Command exited with code {code}"
    # 不明/非法状态或缺失显式可信类型的记录，即使携带退出码 0 也不得判绿（明确失败仍保留）
    if not error and code == 0 and (
        status not in _TRUSTED_SUCCESS_STATUSES
        or not _is_trusted_result_record(rec, allow_empty_type=False)
    ):
        return "", None
    return error, code


_CMD_TOOL_NAMES = frozenset({"run_command", "run_shell_command", "bash", "execute_command"})
_CWD_ARG_KEYS = ("Cwd", "cwd", "WorkingDirectory", "workingDirectory")


def _extract_planner_cwd(args: dict[str, Any]) -> str:
    """提取首个非空白字符串目录别名并解码（供 inspect_call_in_transcript 保持原语义）。"""
    for cwd_k in _CWD_ARG_KEYS:
        raw_cwd = args.get(cwd_k)
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            return _decode_planner_cmd(raw_cwd)
    return ""


def _extract_first_truthy_planner_cwd(args: dict[str, Any]) -> str:
    """按首个 truthy 目录别名提取并解码（供 inspect_step_results_window 保持原短路语义）。"""
    raw_cwd = (
        args.get("Cwd")
        or args.get("cwd")
        or args.get("WorkingDirectory")
        or args.get("workingDirectory")
    )
    return _decode_planner_cmd(raw_cwd) if isinstance(raw_cwd, str) else ""


def _resolve_planner_dir_fp(args: dict[str, Any], dir_fp_resolver: Any) -> str:
    """按调用方提供的指纹函数计算规划调用目录指纹（命中非空白字符串别名即调用 resolver）。"""
    if not callable(dir_fp_resolver):
        return ""
    for cwd_k in _CWD_ARG_KEYS:
        raw_cwd = args.get(cwd_k)
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            return str(dir_fp_resolver(_decode_planner_cmd(raw_cwd)) or "")
    return ""


def _parse_planner_command_call(
    tc: Any, *, require_cmd_tool: bool = True
) -> tuple[str, str, str] | None:
    """标准化解析 PLANNER_RESPONSE.tool_calls 中的单条命令调用为 (call_id, cmd, cmd_fp)。"""
    if not isinstance(tc, dict):
        return None
    if require_cmd_tool:
        tname = str(tc.get("name") or "").strip().lower()
        if tname not in _CMD_TOOL_NAMES:
            return None
    args = tc.get("args")
    if not isinstance(args, dict):
        return None
    present_cmds: list[Any] = [args[k] for k in ("CommandLine", "commandLine", "command") if k in args]
    if present_cmds:
        if any(not isinstance(v, str) for v in present_cmds) or len(set(present_cmds)) > 1:
            return None
        raw_cmd = present_cmds[0]
    else:
        raw_cmd = ""
    decoded_cmd = _decode_planner_cmd(raw_cmd)
    cmd_fp = fingerprint(decoded_cmd) if decoded_cmd else ""
    tc_id, tc_id_err = _extract_strict_id_aliases(tc, _PLANNER_CALL_ID_KEYS)
    if tc_id_err:
        return None
    return tc_id, decoded_cmd, cmd_fp


def _parse_trusted_bg_task_message(rec: dict[str, Any]) -> tuple[str, str, int | None, str] | None:
    """严格解析 SYSTEM_MESSAGE 中的后台任务取消/完成回执，返回 (task_id, kind, step_index, body)。

    安全与防伪造规则：
    - 取消通知（was canceled/cancelled with result:）强制要求：
      1) type == "SYSTEM_MESSAGE"、source == "SYSTEM"、status == "DONE"；
      2) 严格单一独立 <SYSTEM_MESSAGE>...</SYSTEM_MESSAGE> 信封（无尾随、无嵌套信封、无第二条 [Message]）；
      3) [Message] 的 sender 精确等于正文开头 Task id "<task_id>" 中的 task_id。
    - 完成通知（finished with result:）：
      - 带宿主信封/[Message] 时同样强制要求 source == "SYSTEM"、status == "DONE" 且 sender == task_id；
      - 无信封简化格式仅保留给历史测试兼容（且要求非空 source 为 SYSTEM、非空 status 为 DONE），绝不放宽取消通知。
    """
    if str(rec.get("type") or "").upper() != "SYSTEM_MESSAGE":
        return None
    source = str(rec.get("source") or "").upper()
    status = str(rec.get("status") or "").upper()
    content = str(rec.get("content") or "")
    if not content.strip():
        return None
    rec_idx = rec.get("step_index")
    step_int = rec_idx if type(rec_idx) is int else None

    has_envelope_or_msg = (
        "<SYSTEM_MESSAGE>" in content
        or "</SYSTEM_MESSAGE>" in content
        or bool(_NESTED_MESSAGE_LINE_RE.search(content))
    )
    if has_envelope_or_msg:
        if source != "SYSTEM" or status != "DONE":
            return None
        open_matches = list(_OPEN_ENVELOPE_LINE_RE.finditer(content))
        close_matches = list(_CLOSE_ENVELOPE_LINE_RE.finditer(content))
        if not open_matches or not close_matches:
            return None
        open_m = open_matches[0]
        close_m = close_matches[-1]
        if open_m.end() >= close_m.start():
            return None
        prefix = content[:open_m.start()]
        suffix = content[close_m.end():].strip()
        if suffix or "</SYSTEM_MESSAGE>" in prefix or _NESTED_MESSAGE_LINE_RE.search(prefix):
            return None
        inner = content[open_m.end():close_m.start()].strip()
        hdr = _SUBAGENT_MSG_HEADER_RE.match(inner)
        if not hdr:
            return None
        sender = hdr.group(1).strip()
        body = hdr.group(2).strip()
        if not sender or not body:
            return None

        cancel_m = _BG_TASK_CANCELED_HEAD_RE.match(body)
        if cancel_m:
            # 取消通知强制单一干净信封，拒绝任何嵌套标签或第二条 [Message] 行
            if (
                len(open_matches) != 1
                or len(close_matches) != 1
                or _NESTED_MESSAGE_LINE_RE.search(body)
                or "<SYSTEM_MESSAGE>" in body
                or "</SYSTEM_MESSAGE>" in body
            ):
                return None
            task_id = cancel_m.group(1).strip()
            if task_id != sender or not _SUBAGENT_ID_RE.fullmatch(task_id):
                return None
            return task_id, "canceled", step_int, body

        done_m = _BG_TASK_DONE_HEAD_RE.match(body)
        if done_m:
            task_id = done_m.group(1).strip()
            if task_id != sender or not _SUBAGENT_ID_RE.fullmatch(task_id):
                return None
            return task_id, "finished", step_int, body
        return None

    # 无信封简化格式仅兼容历史 finished 测试；取消通知绝不走此宽松分支
    if source and source != "SYSTEM":
        return None
    if status and status != "DONE":
        return None
    done_m = _BG_TASK_DONE_HEAD_RE.match(content.lstrip())
    if not done_m:
        return None
    task_id = done_m.group(1).strip()
    if not task_id:
        return None
    return task_id, "finished", step_int, content


def _record_bg_task_done(
    rec: dict[str, Any],
    bg_results: dict[str, list[tuple[str, int | None, str]]],
    *,
    keep_first: bool = False,
) -> None:
    """从可信 SYSTEM_MESSAGE 记录中提取后台任务取消/完成回执并按扫描序累积供合并与冲突校验。"""
    parsed = _parse_trusted_bg_task_message(rec)
    if parsed is None:
        return
    task_id, kind, step_int, body = parsed
    bucket = bg_results.setdefault(task_id, [])
    if keep_first:
        bucket.append((kind, step_int, body))
    else:
        bucket.insert(0, (kind, step_int, body))


def _match_planner_tool_offset(rec: dict[str, Any], cmd_hash: str) -> int | None:
    """在 PLANNER_RESPONSE 的 tool_calls 中寻找唯一匹配命令指纹的调用偏移量。"""
    tool_calls = rec.get("tool_calls")
    if not isinstance(tool_calls, list) or not cmd_hash:
        return None
    matches: list[int] = []
    for offset, tc in enumerate(tool_calls):
        parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
        if parsed and parsed[2] == cmd_hash:
            matches.append(offset)
    # 仅在唯一命中时返回偏移量，避免同批并发执行相同命令时串号
    return matches[0] if len(matches) == 1 else None


def lookup_result(
    path: Path,
    step: int | None,
    call_id: str,
    *,
    cmd_hash: str = "",
    min_step: int | None = None,
    launch_floor: int | None = None,
) -> tuple[str, int | None]:
    """按 call ID、精确步号或唯一命令指纹偏移定位结果（兼容旧接口，不返回命中步号）。"""
    error, code, _ = lookup_evidence(
        path, step, call_id, cmd_hash=cmd_hash, min_step=min_step, launch_floor=launch_floor
    )
    return error, code


def probe_transcript_position(
    path: Path | None,
    *,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    max_bytes: int = TAIL_READ_BYTES,
) -> dict[str, Any]:
    """统一调用完整性检查并返回可用于派发恢复账本的真实文件位置与替换/缺口标记。"""
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=max_bytes,
    )
    f_size = integ.get("fileSize") if type(integ.get("fileSize")) is int and integ["fileSize"] >= 0 else None
    return {
        "fileDev": integ.get("fileDev") if type(integ.get("fileDev")) is int and integ["fileDev"] >= 0 else None,
        "fileIno": integ.get("fileIno") if type(integ.get("fileIno")) is int and integ["fileIno"] >= 0 else None,
        "fileSize": f_size,
        "offset": f_size,
        "replaced": bool(integ.get("replaced")),
        "truncated": bool(integ.get("truncated")),
        "gap": bool(integ.get("gap")),
        "status": str(integ.get("status") or "unknown"),
        "reason": str(integ.get("reason") or ""),
    }


def _read_bound_task_file(path: Path, max_bytes: int) -> tuple[str, os.stat_result]:
    """只读宿主派生的普通文件。拒绝链接、越界、替换与读取中的变更，保留原始换行。"""
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= max_bytes or path.resolve(strict=True) != path):
        raise ValueError("invalid task output")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(str(path), flags), "rb") as fp:
        if not _same_task_file(before, os.fstat(fp.fileno())):
            raise ValueError("task file replaced")
        data = fp.read(max_bytes + 1)
        after = os.fstat(fp.fileno())
    if not _same_task_file(before, after) or len(data) != before.st_size:
        raise ValueError("task file changed")
    return data.decode("utf-8"), after


def _same_task_file(before: os.stat_result, after: os.stat_result) -> bool:
    return (os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)


def _bound_background_output(
    path: Path, running: dict[str, Any], messages: list[dict[str, Any]], *,
    parent_session: str | None, expected_exit: int | None, max_bytes: int,
    preview_digest: str = "", command_hash: str = "",
) -> str:
    """RUNNING 只有预览。仅凭同会话、同步号的唯一可信终态与宿主文件交叉核对完整正文。"""
    step = running.get("step_index")
    if type(step) is not int or step < 0 or len(path.parents) < 4:
        return ""
    root = path.parents[1]
    session = root.parent.name
    if parent_session is not None and parent_session != session:
        return ""
    if not re.fullmatch(r"[a-zA-Z0-9_-]{4,128}", session) or root.name != ".system_generated":
        return ""
    home = Path.home() / ".gemini"
    if path.parent != root / "logs" or not any(root.parent == home / sub / "brain" / session for sub in _BRAIN_SUBDIRS):
        return ""
    task = f"{session}/task-{step}"
    log = root / "tasks" / f"task-{step}.log"
    output = root / "steps" / str(step) / "output.txt"
    header = str(running.get("content") or "").partition("\nLog output:")[0]
    if (_BG_TASK_ID_RE.findall(header) != [task]
            or header.splitlines().count(f"Task logs are available at: {log.as_uri()}") != 1):
        return ""

    if command_hash:
        descriptions = re.findall(r"^Task Description: (.+)$", header, re.MULTILINE)
        if len(descriptions) != 1 or hashlib.sha256(descriptions[0].strip().encode()).hexdigest()[:20] != command_hash:
            return ""
    terminals = []
    for msg in messages:
        parsed = _parse_trusted_bg_task_message(msg)
        if not parsed or parsed[0] != task:
            continue
        _, kind, idx, body = parsed
        content = str(msg.get("content") or "")
        if (kind != "finished" or idx is None or idx <= step or msg.get("source") != "SYSTEM"
                or msg.get("status") != "DONE" or len(_OPEN_ENVELOPE_LINE_RE.findall(content)) != 1
                or len(_CLOSE_ENVELOPE_LINE_RE.findall(content)) != 1
                or len(_NESTED_MESSAGE_LINE_RE.findall(content)) != 1
                or "<SYSTEM_MESSAGE>" in body or "</SYSTEM_MESSAGE>" in body):
            return ""
        if body not in terminals:
            terminals.append(body)
    if len(terminals) != 1:
        return ""
    prefix = f'Task id "{task}" finished with result:\n'
    suffix = f"\nLog: {log.as_uri()}"
    if not terminals[0].startswith(prefix) or not terminals[0].endswith(suffix):
        return ""
    preview = terminals[0][len(prefix):-len(suffix)]
    if preview_digest and preview_digest != hashlib.sha256(preview.encode()).hexdigest():
        return ""
    notice = ("The tool's output was truncated due to being too long. "
              f"You can find the full output in a file at {output.as_uri()}.\n\n"
              "Here is a preview with the middle of the output truncated:\n")
    shortened = preview.startswith(notice)
    if shortened:
        preview = preview[len(notice):]
    meta = re.match(r"Duration: [^\r\n]+\nCommand exited with code (-?\d{1,9})\.\n\nCommand output:\n", preview)
    if not meta or (expected_exit is not None and int(meta[1]) != expected_exit):
        return ""
    # 路径只由可信根、会话和步号推导。消息中的 URI 仅作比对，绝不作为读文件的输入。
    try:
        if path.resolve(strict=True) != path:
            return ""
        raw, log_stat = _read_bound_task_file(log, max_bytes)
        full, step_stat = _read_bound_task_file(output, max_bytes)
        if (full != meta[0] + raw or not _same_task_file(log_stat, log.lstat())
                or not _same_task_file(step_stat, output.lstat())):
            return ""
    except (OSError, ValueError, RuntimeError):
        return ""
    if not shortened:
        return raw if preview == full else ""
    markers = list(re.finditer(
        r"\n<truncated (\d{1,9})(?: bytes| of (\d{1,9}) bytes from the middle of the output)>\n", preview
    ))
    if len(markers) != 1:
        return ""
    marker = markers[0]
    head, tail = preview[:marker.start()], preview[marker.end():]
    if (not head[meta.end():] or not tail or len(head) + len(tail) >= len(full)
            or not full.startswith(head) or not full.endswith(tail)):
        return ""
    # 短日志的字节数是二次压缩预览的差值；只有带总数的原始标记按完整文件字节核对。
    omitted = int(marker[1])
    if omitted <= 0 or omitted > step_stat.st_size - len(head.encode()) - len(tail.encode()):
        return ""
    if marker[2] and (int(marker[2]) != step_stat.st_size
                      or len(head.encode()) + omitted + len(tail.encode()) != step_stat.st_size):
        return ""
    return raw


def lookup_result_text(
    path: Path | None,
    *,
    step: int | None = None,
    call_id: str = "",
    max_bytes: int = TAIL_READ_BYTES,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    parent_session: str | None = None,
    expected_exit: int | None = None,
    preview_digest: str = "",
    command_hash: str = "",
) -> tuple[str, bool]:
    """只读提取真实可信工具结果行或后台完成消息的正文文本（供真实回执日志摘要使用）。

    返回 (text, truncated)。严格校验双官方日志名、符号链接、文件替换（dev/ino/size 缩小）、
    未知来源与非结果类型；超出 max_bytes 且无匹配或遭遇不可信日志返回 ("", True)。
    """
    if not path or not isinstance(path, Path) or (not call_id and type(step) is not int):
        return "", False
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=max_bytes,
    )
    reason = str(integ.get("reason") or "")
    if integ.get("replaced") is True or integ.get("gap") is True or reason in (
        "missing_path",
        "unofficial_name",
        "symlink_rejected",
        "not_regular_file",
        "missing_file",
        "io_error",
        "transcript_replaced",
        "transcript_window_gap",
    ):
        return "", True
    try:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            return "", True
        if lst.st_size > max_bytes:
            loaded = _read_tail_chunk(path, max_bytes)
            if loaded is None:
                return "", True
            raw_text, drop_first = loaded
            hit_cap = True
        else:
            raw_text = path.read_bytes().decode("utf-8", "replace")
            drop_first = False
            hit_cap = False
    except OSError:
        return "", True

    target_cid = str(call_id or "").strip()
    messages = []
    for rec in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True):
        if rec.get("type") == "SYSTEM_MESSAGE":
            messages.append(rec)
            continue
        if not _is_trusted_result_record(rec, allow_empty_type=False):
            continue
        rec_cid, invalid = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
        rec_step = rec.get("step_index")
        if invalid:
            if rec_step == step or (target_cid and _has_id_alias_value(rec, _REC_CALL_ID_KEYS, target_cid)):
                return "", True
            continue
        matched = False
        if target_cid and rec_cid == target_cid:
            matched = True
        elif not target_cid and type(step) is int and rec_step == step and not rec_cid:
            matched = True
        if not matched:
            continue
        if str(rec.get("status") or "").upper() in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS"):
            if (rec.get("status") != "RUNNING" or rec.get("error") or not rec.get("source")
                    or (step is not None and rec_step != step)):
                return "", True
            body = _bound_background_output(
                path, rec, messages, parent_session=parent_session, expected_exit=expected_exit,
                max_bytes=min(max_bytes, TAIL_READ_BYTES), preview_digest=preview_digest, command_hash=command_hash,
            )
            try:
                if not _same_task_file(lst, path.lstat()):
                    return "", True
            except OSError:
                return "", True
            return body, not body
        if preview_digest:
            return "", True
        chunks: list[str] = []
        for k in ("output", "stdout", "result", "content", "text", "error"):
            val = rec.get(k)
            if isinstance(val, str) and val:
                chunks.append(val)
        body = "\n".join(chunks)
        if len(body.encode("utf-8", "replace")) > max_bytes:
            return "", True
        return body, False
    return "", hit_cap


def lookup_evidence(
    path: Path,
    step: int | None,
    call_id: str,
    *,
    cmd_hash: str = "",
    min_step: int | None = None,
    launch_floor: int | None = None,
    max_planner_step: int | None = None,
    exclude_steps: frozenset[int] | set[int] = frozenset(),
    max_bytes: int = TAIL_READ_BYTES,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
) -> tuple[str, int | None, int | None]:
    """按 call ID、精确步号或显式规划步加唯一命令指纹偏移定位结果，绝不借用相邻或归属不明的结果。

    返回 (错误摘要, 退出码, 命中的结果行步号)。命中尚未完成的 RUNNING 行或尚未落盘的
    显式规划结果行时也返回步号，供调用方先占位认领。
    exclude_steps 为已被其他调用认领的步号，规划偏移匹配时一律跳过。
    当宿主既未提供 stepIdx 且日志又无匹配的 tool_call_id 时，无法确认归属，一律返回空并保持 unknown。
    """
    loaded = _read_tail_chunk_cached(path, max_bytes, tail_cache)
    if loaded is None:
        return "", None, None
    raw_text, drop_first = loaded
    has_any_not_exec = bool(_NOT_EXEC_RAW_RE.search(raw_text))

    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    scanned: list[dict[str, Any]] = []
    deferred_hit: tuple[dict[str, Any], int | None] | None = None
    first_terminal: tuple[str, int | None, int | None] | None = None
    first_failure: tuple[str, int | None, int | None] | None = None
    terminal_match_step: int | None = None
    earlier_bg_runs: list[tuple[dict[str, Any], int | None]] = []
    for rec in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True):
        rec_type = str(rec.get("type", "")).upper()
        if rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=True)
            # SYSTEM_MESSAGE 仅用于按任务 ID 匹配后台取消/完成通知，绝不作为普通命令结果行候选
            continue
        if (
            step is not None
            and cmd_hash
            and deferred_hit is None
            and first_terminal is None
            and first_failure is None
        ):
            scanned.append(rec)
        if not _is_trusted_result_record(rec):
            continue
        actual_id = rec.get("tool_call_id") or rec.get("toolCallId")
        rec_step = rec.get("step_index")
        rec_step_int = rec_step if type(rec_step) is int else None
        rec_status = str(rec.get("status") or "").upper()

        # 已命中终态或 RUNNING 后，继续扫描尾部核对同调用是否更早落盘取消终态、后台取消或明确失败终态
        if first_terminal is not None or first_failure is not None or deferred_hit is not None:
            is_not_exec = rec_status in NOT_EXECUTED_STATUSES
            is_bg_run = rec_status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS")
            same_call = False
            if call_id:
                if actual_id:
                    same_call = actual_id == call_id
                elif terminal_match_step is not None and rec_step_int == terminal_match_step:
                    same_call = True
            elif terminal_match_step is not None and rec_step_int == terminal_match_step:
                same_call = True
            if same_call:
                err, code = _extract_result_from_record(rec, bg_results)
                if is_not_exec:
                    return err, code, rec_step_int
                if is_bg_run:
                    if err == "User cancelled" and code is None:
                        return err, code, rec_step_int
                    if first_failure is None and (err or (code is not None and code != 0)):
                        first_failure = (err or f"Command exited with code {code}", code, rec_step_int)
                    earlier_bg_runs.append((rec, rec_step_int))
                elif first_failure is None and (err or (code is not None and code != 0)):
                    first_failure = (err or f"Command exited with code {code}", code, rec_step_int)
            continue

        if actual_id and call_id:
            if actual_id != call_id:
                continue
        elif step is None or rec_step != step:
            continue
        err, code = _extract_result_from_record(rec, bg_results)
        # 未执行/取消终态优先级最高，命中即返回
        if rec_status in NOT_EXECUTED_STATUSES:
            return err, code, rec_step_int
        # 后台任务 RUNNING 行：
        # - 已由可信取消通知结算为取消时立即返回；
        # - 暂未见到通知或尾部可能存在更早取消/失败终态时，继续扫完窗口再统一求值，防止乱序漏判冲突
        if rec_status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS"):
            if err == "User cancelled" and code is None:
                return err, code, rec_step_int
            if (err or (code is not None and code != 0)) and not has_any_not_exec:
                return err or f"Command exited with code {code}", code, rec_step_int
            deferred_hit = (rec, rec_step_int)
            terminal_match_step = rec_step_int
            if err or (code is not None and code != 0):
                first_failure = (err or f"Command exited with code {code}", code, rec_step_int)
            continue
        # 明确失败终态：尾部无任何未执行字样时可安全早停；否则继续扫完确认无取消终态
        if err or (code is not None and code != 0):
            fail_err = err or f"Command exited with code {code}"
            if not has_any_not_exec:
                return fail_err, code, rec_step_int
            first_failure = (fail_err, code, rec_step_int)
            terminal_match_step = rec_step_int
            continue
        # 普通成功或无码记录绝不早停：必须扫完窗口排除同调用更早的矛盾失败/取消终态
        first_terminal = (err, code, rec_step_int)
        terminal_match_step = rec_step_int

    for bg_rec, bg_step in earlier_bg_runs:
        bg_err, bg_code = _extract_result_from_record(bg_rec, bg_results)
        if bg_err == "User cancelled" and bg_code is None:
            return bg_err, bg_code, bg_step
        if first_failure is None and (bg_err or (bg_code is not None and bg_code != 0)):
            first_failure = (bg_err or f"Command exited with code {bg_code}", bg_code, bg_step)
    if first_failure is not None:
        return first_failure
    if deferred_hit is not None:
        def_err, def_code = _extract_result_from_record(deferred_hit[0], bg_results)
        if def_err or (def_code is not None and def_code != 0):
            return def_err or f"Command exited with code {def_code}", def_code, deferred_hit[1]
        if first_terminal is not None:
            return first_terminal
        return def_err, def_code, deferred_hit[1]
    if first_terminal is not None:
        return first_terminal

    # 方案 A：仅当宿主显式传入规划步号 step 时，才允许按唯一命令指纹偏移定位结果行；
    # 既无 stepIdx 又无匹配 tool_call_id 时无法确认归属，绝不凭指纹猜认结果。
    if step is None or not cmd_hash or not scanned:
        return "", None, None
    return _lookup_evidence_by_planner_offset(
        scanned, step, call_id, cmd_hash, exclude_steps, bg_results
    )


def _lookup_evidence_by_planner_offset(
    scanned: list[dict[str, Any]],
    step: int,
    call_id: str,
    cmd_hash: str,
    exclude_steps: frozenset[int] | set[int],
    bg_results: dict[str, list[tuple[str, int | None, str]]],
) -> tuple[str, int | None, int | None]:
    """按显式规划步号与唯一命令指纹偏移定位目标结果行（取消 > 明确失败 > 同位矛盾成功）。"""
    def _record_priority(record: dict[str, Any]) -> int:
        if not _is_trusted_result_record(record):
            return 0
        r_status = str(record.get("status") or "").upper()
        r_err, r_code = _extract_result_from_record(record, bg_results)
        if r_status in NOT_EXECUTED_STATUSES or (r_err == "User cancelled" and r_code is None):
            return 3
        if r_err or (r_code is not None and r_code != 0):
            return 2
        if r_code == 0:
            return 1
        return 0

    by_step: dict[int, dict[str, Any]] = {}
    planner_rec: dict[str, Any] | None = None
    for rec in scanned:
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        rec_type = str(rec.get("type", "")).upper()
        if idx == step and rec_type == "PLANNER_RESPONSE":
            planner_rec = rec
        if not _is_trusted_result_record(rec):
            continue
        if idx not in by_step:
            by_step[idx] = rec
        else:
            rec_cid = rec.get("tool_call_id") or rec.get("toolCallId")
            if not (rec_cid and call_id and rec_cid != call_id):
                if _record_priority(rec) > _record_priority(by_step[idx]):
                    by_step[idx] = rec

    if planner_rec is None:
        return "", None, None
    offset = _match_planner_tool_offset(planner_rec, cmd_hash)
    if offset is None:
        return "", None, None
    target_step = step + 1 + offset
    if target_step in exclude_steps:
        return "", None, None
    target = by_step.get(target_step)
    if not target:
        # 显式规划步对应的结果行尚未落盘：先占位认领该步号，等待落盘后结算
        return "", None, target_step
    if not _is_trusted_result_record(target):
        return "", None, None
    actual_id = target.get("tool_call_id") or target.get("toolCallId")
    if actual_id and call_id and actual_id != call_id:
        return "", None, None
    return (*_extract_result_from_record(target, bg_results), target_step)


def lookup_orphan_command_cancellation(
    path: Path | None,
    *,
    event_key: str,
    step: int,
    cmd_hash: str,
    is_anon: bool = False,
    dir_fp: str = "",
    dir_fp_resolver: Any = None,
    max_bytes: int = TAIL_READ_BYTES,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
) -> tuple[bool, int | None, bool]:
    """有界核验仅 PreToolUse 登记、无 PostToolUse 的孤立检查调用是否已收到可信取消回执。

    返回 (is_cancelled, planner_step, matched_target)。仅在满足全部肯定匹配条件时返回 True：
    - 经 inspect_transcript_integrity 核验双官方日志名、非符号链接、未替换/未缩小、无未覆盖读窗缺口；
    - 精确 step_index 命中的全部非 _NON_RESULT_TYPES 记录均属可信工具结果白名单且无多 ID 歧义；
    - 任一非空结果 tool_call_id 或前序规划槽位显式 id 均须与 event_key（非匿名）严格一致；
    - 同一尾窗内紧邻前序 PLANNER_RESPONSE 精确偏移槽位须为命令工具且命令指纹（及显式 Cwd 指纹）严格一致；
    - 仅采信 NOT_EXECUTED_STATUSES 或可信 SYSTEM_MESSAGE 后台取消回执（User cancelled / code is None）。
    """
    if not path or not event_key or not cmd_hash or type(step) is not int or step < 0:
        return False, None, True
    if not isinstance(path, Path):
        return False, None, False
    integ = inspect_transcript_integrity(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_offset,
        max_bytes=max_bytes,
    )
    if (
        integ.get("replaced") is True
        or integ.get("gap") is True
        or str(integ.get("reason") or "")
        in (
            "missing_path",
            "unofficial_name",
            "symlink_rejected",
            "not_regular_file",
            "missing_file",
            "io_error",
            "transcript_replaced",
            "transcript_window_gap",
        )
    ):
        return False, None, False
    loaded = _read_tail_chunk_cached(path, max_bytes, tail_cache)
    if loaded is None:
        return False, None, False
    raw_text, drop_first = loaded

    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    step_recs: list[dict[str, Any]] = []
    planners_by_step: dict[int, list[dict[str, Any]]] = {}
    other_step_ek_conflict = False
    future_planner_ek_conflict = False
    for rec in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=True)
            continue
        r_step = rec.get("step_index")
        if rec_type == "PLANNER_RESPONSE":
            if type(r_step) is int and 0 <= r_step < step:
                planners_by_step.setdefault(r_step, []).append(rec)
            elif not is_anon:
                p_calls_raw = rec.get("tool_calls")
                if isinstance(p_calls_raw, list) and any(
                    isinstance(p_tc, dict) and _has_event_key_alias(p_tc, _PLANNER_CALL_ID_KEYS, event_key)
                    for p_tc in p_calls_raw
                ):
                    future_planner_ek_conflict = True
            continue
        if rec_type in _NON_RESULT_TYPES:
            continue
        if type(r_step) is int and r_step == step:
            step_recs.append(rec)
        elif not is_anon and _has_event_key_alias(rec, _REC_CALL_ID_KEYS, event_key):
            other_step_ek_conflict = True

    if not step_recs:
        return False, None, False
    if other_step_ek_conflict or future_planner_ek_conflict:
        return False, None, True

    distinct_cids: set[str] = set()
    distinct_task_ids: set[str] = set()
    for rec in step_recs:
        if not _is_trusted_result_record(rec):
            return False, None, True
        rec_cid, rec_cid_err = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
        if rec_cid_err:
            return False, None, True
        if rec_cid:
            if is_anon or fingerprint(rec_cid) != event_key:
                return False, None, True
            distinct_cids.add(rec_cid)
        for tid in _BG_TASK_ID_RE.findall(str(rec.get("content") or "")):
            tid_clean = tid.strip()
            if tid_clean:
                distinct_task_ids.add(tid_clean)
    if len(distinct_cids) > 1 or len(distinct_task_ids) > 1:
        return False, None, True

    if not planners_by_step:
        return False, None, False
    p_step = max(planners_by_step.keys())
    p_recs = planners_by_step[p_step]
    if len(p_recs) != 1:
        return False, None, True
    p_rec = p_recs[0]
    if str(p_rec.get("source") or "").strip().upper() not in ("", "MODEL"):
        return False, None, True
    p_calls = p_rec.get("tool_calls")
    if not isinstance(p_calls, list) or not p_calls:
        return False, None, True
    offset = step - p_step - 1
    if not (0 <= offset < len(p_calls)):
        return False, None, True
    tc = p_calls[offset]
    parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
    if parsed is None:
        return False, None, True
    tc_id, _, p_cmd_fp = parsed
    if not p_cmd_fp or p_cmd_fp != cmd_hash:
        return False, None, True
    if tc_id and (is_anon or fingerprint(tc_id) != event_key):
        return False, None, True
    if not is_anon and _has_other_planner_event_key(
        planners_by_step,
        step,
        event_key,
        allowed_step=p_step,
        allowed_offset=offset,
    ):
        return False, None, True
    if dir_fp and callable(dir_fp_resolver) and isinstance(tc, dict):
        p_args = tc.get("args")
        if isinstance(p_args, dict):
            p_dir_fp = _resolve_planner_dir_fp(p_args, dir_fp_resolver)
            if p_dir_fp and p_dir_fp != dir_fp:
                return False, None, True

    saw_cancel = False
    for rec in step_recs:
        rec_status = str(rec.get("status") or "").upper()
        err, code = _extract_result_from_record(rec, bg_results)
        if rec_status in NOT_EXECUTED_STATUSES or (err == "User cancelled" and code is None):
            saw_cancel = True
        else:
            return False, None, True
    if not saw_cancel:
        return False, None, True
    return True, p_step, True


def _build_settled_conflict_index(
    raw_text: str,
    drop_first: bool,
) -> tuple[
    dict[str, list[tuple[int, int | None, str, int | None, bool]]],
    dict[int, list[tuple[int, int | None, str, int | None, bool]]],
]:
    """单趟解析尾窗 JSONL，仅索引可能触发冲突的取消或明确失败终态，避免对 128 条已结算记录重复解析。"""
    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    records: list[dict[str, Any]] = []
    for rec in _iter_jsonl_dicts(raw_text, drop_first_partial=drop_first, reverse=True):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=True)
            continue
        if not _is_trusted_result_record(rec):
            continue
        records.append(rec)

    if not records:
        return {}, {}

    exact_id_steps: set[int] = set()
    parsed_meta: list[tuple[str, bool, int | None]] = []
    for rec in records:
        rec_cid, rec_cid_err = _extract_strict_id_aliases(rec, _REC_CALL_ID_KEYS)
        has_any_alias = bool(rec_cid or rec_cid_err or any(rec.get(k) not in (None, "") for k in _REC_CALL_ID_KEYS))
        r_step = rec.get("step_index")
        r_step_int = r_step if type(r_step) is int else None
        if has_any_alias and r_step_int is not None:
            exact_id_steps.add(r_step_int)
        parsed_meta.append((rec_cid, rec_cid_err, r_step_int))

    by_ekey: dict[str, list[tuple[int, int | None, str, int | None, bool]]] = {}
    by_step_anon: dict[int, list[tuple[int, int | None, str, int | None, bool]]] = {}
    for order_idx, (rec, (rec_cid, rec_cid_err, r_step_int)) in enumerate(zip(records, parsed_meta)):
        rec_status = str(rec.get("status") or "").upper()
        err, code = _extract_result_from_record(rec, bg_results)
        is_cancel = bool(
            rec_status in NOT_EXECUTED_STATUSES or (err == "User cancelled" and code is None)
        )
        if not is_cancel and not err and (code is None or code == 0):
            continue
        entry = (order_idx, r_step_int, err, code, is_cancel)
        if rec_cid_err:
            seen_cand: set[str] = set()
            for alias_k in _REC_CALL_ID_KEYS:
                raw_av = rec.get(alias_k)
                if isinstance(raw_av, str) and raw_av.strip():
                    cand_ek = fingerprint(raw_av.strip())
                    if cand_ek not in seen_cand:
                        seen_cand.add(cand_ek)
                        by_ekey.setdefault(cand_ek, []).append(entry)
        elif rec_cid:
            by_ekey.setdefault(fingerprint(rec_cid), []).append(entry)
        elif r_step_int is not None and r_step_int not in exact_id_steps:
            by_step_anon.setdefault(r_step_int, []).append(entry)
    return by_ekey, by_step_anon


def lookup_settled_call_conflicts(
    path: Path | None,
    targets: dict[str, dict[str, Any]],
    *,
    max_bytes: int = TAIL_READ_BYTES,
    tail_cache: dict[Any, Any] | None = None,
    prev_dev: int | None = None,
    prev_ino: int | None = None,
    prev_size: int | None = None,
    prev_offset: int | None = None,
    _prechecked_stat: os.stat_result | None = None,
) -> dict[str, tuple[str, int | None, int | None, bool]]:
    """单次尾读 transcript，核查已结算为 passed 的检查调用是否在日志中存在矛盾的取消或明确失败终态。

    返回 {ekey: (error, code, result_step, is_cancelled)}；取消优先于明确失败，不修改任何无冲突调用。
    内部严格经 inspect_transcript_integrity 校验双官方名、非 symlink、未替换/缩小及无未覆盖读窗缺口。
    """
    if not path or not isinstance(path, Path) or not targets:
        return {}
    if _prechecked_stat is not None:
        integ = _evaluate_integrity_from_stat(
            _prechecked_stat,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_offset,
            max_bytes=max_bytes,
        )
    else:
        integ = inspect_transcript_integrity(
            path,
            prev_dev=prev_dev,
            prev_ino=prev_ino,
            prev_size=prev_size,
            prev_offset=prev_offset,
            max_bytes=max_bytes,
        )
    if _is_untrusted_integrity(integ):
        return {}
    loaded = _read_tail_chunk_cached(path, max_bytes, tail_cache)
    if loaded is None:
        return {}
    raw_text, drop_first = loaded

    idx_key = ("_settled_idx", max_bytes)
    cached_idx = tail_cache.get(idx_key) if tail_cache is not None else None
    if (
        isinstance(cached_idx, tuple)
        and len(cached_idx) == 3
        and cached_idx[0] is raw_text
        and cached_idx[1] == drop_first
    ):
        by_ekey, by_step_anon = cached_idx[2]
    else:
        by_ekey, by_step_anon = _build_settled_conflict_index(raw_text, drop_first)
        if tail_cache is not None:
            tail_cache[idx_key] = (raw_text, drop_first, (by_ekey, by_step_anon))

    if not by_ekey and not by_step_anon:
        return {}

    matched_events: list[tuple[int, str, int | None, str, int | None, bool]] = []
    if by_ekey:
        for ekey in targets:
            hits = by_ekey.get(ekey)
            if hits:
                for order_idx, r_step_int, err, code, is_cancel in hits:
                    matched_events.append((order_idx, ekey, r_step_int, err, code, is_cancel))

    if by_step_anon:
        step_to_ekeys: dict[int, list[str]] = {}
        for ekey, meta in targets.items():
            st = meta.get("step")
            if type(st) is int:
                step_to_ekeys.setdefault(st, []).append(ekey)
        for st, cands in step_to_ekeys.items():
            if len(cands) != 1:
                continue
            hits = by_step_anon.get(st)
            if hits:
                sole_ekey = cands[0]
                for order_idx, r_step_int, err, code, is_cancel in hits:
                    matched_events.append((order_idx, sole_ekey, r_step_int, err, code, is_cancel))

    if not matched_events:
        return {}
    if len(matched_events) > 1:
        matched_events.sort(key=lambda item: item[0])

    conflicts: dict[str, tuple[str, int | None, int | None, bool]] = {}
    for _, matched_ekey, r_step_int, err, code, is_cancel in matched_events:
        if is_cancel:
            conflicts[matched_ekey] = (err or "User cancelled", None, r_step_int, True)
            continue
        prev = conflicts.get(matched_ekey)
        if prev is None or not prev[3]:
            conflicts[matched_ekey] = (
                err or f"Command exited with code {code}",
                code,
                r_step_int,
                False,
            )
    return conflicts


def inspect_stop_brakes(
    transcript_path: Path | None,
    *,
    tx_pos: dict[str, Any] | None = None,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    compact_since_step: int | None = None,
) -> dict[str, bool]:
    """单次尾读检测 429 限流、原生 /goal 或 /swarm 活跃态以及 /compact 发生痕迹（打开前校验官方路径与锚点）。"""
    result = {
        "rateLimited": False,
        "nativeGoalActive": False,
        "nativeSwarmActive": False,
        "compactDetected": False,
    }
    if not transcript_path:
        return result
    anchors = tx_anchors if tx_anchors is not None else ([tx_pos] if isinstance(tx_pos, dict) else None)
    if not is_trusted_transcript_against_anchors(
        transcript_path, anchors, require_window_coverage=False
    ):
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

    # 2. 扫描尾部窗口判定原生 /goal、/swarm 活跃态与真实 /compact / CHECKPOINT 压缩事件
    goal_active = False
    swarm_active = False
    compact_seen = False
    has_compact_floor = type(compact_since_step) is int

    def _after_compact_floor(step_val: Any) -> bool:
        if not has_compact_floor:
            return True
        if type(step_val) is not int:
            return True
        return step_val > compact_since_step  # type: ignore[operator]

    for rec in tail[-40:]:
        rec_type = str(rec.get("type") or "").upper()
        content = str(rec.get("content") or "")
        rec_step = rec.get("step_index")

        if rec_type == "USER_INPUT":
            if _GOAL_SLASH_RE.search(content):
                goal_active = True
            req_match = _USER_REQUEST_BLOCK_RE.search(content)
            user_body = req_match.group(1) if req_match else content
            if _COMPACT_USER_SLASH_RE.match(user_body) and _after_compact_floor(rec_step):
                compact_seen = True
        elif rec_type == "CHECKPOINT":
            # 宿主自动上下文压缩落盘为 CHECKPOINT 节点，按步号去重避免跨轮反复重触发
            rec_source = str(rec.get("source") or "").upper()
            if rec_source in ("", "SYSTEM", "SYSTEM_SDK") and _after_compact_floor(rec_step):
                compact_seen = True
        elif rec_type == "SYSTEM_MESSAGE":
            if _GOAL_DONE_RE.search(content):
                goal_active = False
            # 排除后台任务通知正文（如单测日志 docstring 中的 /compact），仅认系统级压缩标记
            if (
                not _ASYNC_TASK_NOTICE_RE.search(content)
                and _COMPACT_SYSTEM_MARKER_RE.search(content)
                and _after_compact_floor(rec_step)
            ):
                compact_seen = True
        elif rec_type == "GENERIC":
            # 工具输出与文件读取正文绝不参与 /compact 判定，仅保留 /goal 结束标记检测
            if _GOAL_DONE_RE.search(content):
                goal_active = False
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


def inspect_wakeup_user_rows(
    path: Path | None,
    *,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> tuple[list[tuple[int, str]], bool, int | None]:
    """扫描 transcript.jsonl 尾部窗口，返回 (按步号升序去重的 (用户输入步号, 16位内容哈希) 列表, 是否存在系统通知, 最新系统通知步号)。"""
    if not path:
        return [], False, None
    if not is_trusted_transcript_against_anchors(
        path, tx_anchors, require_window_coverage=False
    ):
        return [], False, None
    user_map: dict[int, str] = {}
    has_system_msg = False
    latest_sys_step: int | None = None
    for rec in _iter_tail_records(path):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "SYSTEM_MESSAGE":
            has_system_msg = True
            idx = rec.get("step_index")
            if type(idx) is int and (latest_sys_step is None or idx > latest_sys_step):
                latest_sys_step = idx
        elif rec_type == "USER_INPUT":
            source = str(rec.get("source") or "").upper()
            idx = rec.get("step_index")
            if source in ("", "USER_EXPLICIT") and type(idx) is int and idx not in user_map:
                raw_text = str(rec.get("content") or "")
                text_hash = (
                    hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()[:16]
                    if raw_text
                    else ""
                )
                user_map[idx] = text_hash
    ordered = sorted(user_map.items(), key=lambda kv: kv[0])
    return ordered, has_system_msg, latest_sys_step


def inspect_wakeup_details(
    path: Path | None,
    *,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> tuple[list[int], bool, int | None]:
    """扫描 transcript.jsonl 尾部窗口，返回 (升序去重的显式用户输入步号列表, 是否存在系统通知, 最新系统通知步号)。"""
    rows, has_system_msg, latest_sys_step = inspect_wakeup_user_rows(path, tx_anchors=tx_anchors)
    return [s for s, _ in rows], has_system_msg, latest_sys_step


def inspect_wakeup_steps(path: Path | None) -> tuple[int | None, bool, int | None]:
    """扫描 transcript.jsonl 尾部窗口，返回 (最新显式用户输入步号, 是否存在系统通知, 最新系统通知步号)。"""
    user_steps, has_system_msg, latest_sys_step = inspect_wakeup_details(path)
    return (user_steps[-1] if user_steps else None), has_system_msg, latest_sys_step


def inspect_wakeup_context(path: Path | None) -> tuple[int | None, bool]:
    """兼容接口：返回 (最新显式用户输入步号, 尾部窗口是否存在系统通知)。"""
    latest_user_step, has_system_msg, _ = inspect_wakeup_steps(path)
    return latest_user_step, has_system_msg


def lookup_step_call_info(
    path: Path | None,
    step: int | None,
    *,
    cmd_hash: str = "",
    not_executed_only: bool = False,
) -> tuple[str, int | None]:
    """只读查找 transcript.jsonl 尾部窗口中指定步号对应的 (tool_call_id, 关联结果步号)。

    优先读取精确结果行（step_index == step）的 tool_call_id；若未命中再结合 PLANNER_RESPONSE：
    1) step 为规划步且唯一匹配 cmd_hash 时返回该调用 ID 及规划偏移结果步号；
    2) not_executed_only=True 且同规划步存在多条同名调用时，若尾部结果行中仅唯一一条处于未执行终态（CANCELLED 等），精准返回其 ID 与结果步号；
    3) step 为结果步号（p_step + 1 + offset == step，且校验 cmd_hash）时精准还原对应规划调用 ID。
    """
    if not path or type(step) is not int:
        return "", None
    planners: list[dict[str, Any]] = []
    result_by_cid: dict[str, tuple[int | None, str]] = {}
    result_by_step: dict[int, tuple[str, str]] = {}
    for rec in _iter_tail_records(path):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "PLANNER_RESPONSE":
            planners.append(rec)
            continue
        if not _is_trusted_result_record(rec):
            continue
        r_step = rec.get("step_index")
        r_status = str(rec.get("status") or "").upper()
        actual_id = rec.get("tool_call_id") or rec.get("toolCallId")
        cid_str = actual_id.strip() if isinstance(actual_id, str) and actual_id.strip() else ""
        if cid_str and cid_str not in result_by_cid:
            result_by_cid[cid_str] = (r_step if type(r_step) is int else None, r_status)
        if type(r_step) is int and r_step not in result_by_step:
            result_by_step[r_step] = (cid_str, r_status)
        if r_step == step and cid_str:
            return cid_str, step
    for rec in planners:
        p_step = rec.get("step_index")
        tool_calls = rec.get("tool_calls")
        if type(p_step) is not int or not isinstance(tool_calls, list):
            continue
        if p_step == step and cmd_hash:
            offset = _match_planner_tool_offset(rec, cmd_hash)
            if offset is not None and 0 <= offset < len(tool_calls):
                tc = tool_calls[offset]
                tc_id = str(tc.get("id") or "").strip() if isinstance(tc, dict) else ""
                if tc_id:
                    return tc_id, p_step + 1 + offset
            if not_executed_only:
                not_exec_hits: list[tuple[str, int]] = []
                for idx_off, tc in enumerate(tool_calls):
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or "").strip().lower()
                    if tname not in ("run_command", "run_shell_command", "bash", "execute_command"):
                        continue
                    args = tc.get("args")
                    if not isinstance(args, dict):
                        continue
                    raw_cmd = args.get("CommandLine") or args.get("commandLine") or args.get("command")
                    decoded = _decode_planner_cmd(raw_cmd)
                    if not decoded or fingerprint(decoded) != cmd_hash:
                        continue
                    tc_id = str(tc.get("id") or "").strip()
                    cand_rstep = p_step + 1 + idx_off
                    if tc_id and tc_id in result_by_cid:
                        hit_step, hit_status = result_by_cid[tc_id]
                        if hit_status in NOT_EXECUTED_STATUSES:
                            not_exec_hits.append((tc_id, hit_step if type(hit_step) is int else cand_rstep))
                    elif cand_rstep in result_by_step:
                        row_cid, hit_status = result_by_step[cand_rstep]
                        if hit_status in NOT_EXECUTED_STATUSES and (not row_cid or row_cid == tc_id) and tc_id:
                            not_exec_hits.append((tc_id, cand_rstep))
                if len(not_exec_hits) == 1:
                    return not_exec_hits[0]
        offset = step - p_step - 1
        if 0 <= offset < len(tool_calls):
            tc = tool_calls[offset]
            if not isinstance(tc, dict):
                continue
            tname = str(tc.get("name") or "").strip().lower()
            if tname not in ("run_command", "run_shell_command", "bash", "execute_command"):
                continue
            args = tc.get("args")
            if cmd_hash:
                if not isinstance(args, dict):
                    continue
                raw_cmd = args.get("CommandLine") or args.get("commandLine") or args.get("command")
                decoded = _decode_planner_cmd(raw_cmd)
                if not decoded or fingerprint(decoded) != cmd_hash:
                    continue
            tc_id = str(tc.get("id") or "").strip()
            if tc_id:
                return tc_id, step
    return "", None


def lookup_step_call_id(path: Path | None, step: int | None, *, cmd_hash: str = "") -> str:
    """兼容接口：只读查找指定步号对应的 tool_call_id。"""
    return lookup_step_call_info(path, step, cmd_hash=cmd_hash)[0]


def lookup_planner_step_bounds(
    path: Path | None,
    step: int | None,
    *,
    call_id: str = "",
    cmd_hash: str = "",
    max_bytes: int = TAIL_READ_BYTES,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
) -> tuple[int | None, int | None]:
    """双向关联 PLANNER_RESPONSE 规划步号与结果步号，返回 (规划步号, 结果步号上界/精确结果步号)。"""
    if not path or (type(step) is not int and not call_id):
        return None, None
    for rec in _iter_tail_records(path, max_bytes=max_bytes, tail_cache=tail_cache):
        if str(rec.get("type") or "").upper() != "PLANNER_RESPONSE":
            continue
        p_step = rec.get("step_index")
        tool_calls = rec.get("tool_calls")
        if type(p_step) is not int or not isinstance(tool_calls, list) or not tool_calls:
            continue
        if call_id:
            for idx_off, tc in enumerate(tool_calls):
                if isinstance(tc, dict) and str(tc.get("id") or "").strip() == call_id:
                    return p_step, p_step + 1 + idx_off
        if type(step) is not int:
            continue
        if p_step == step:
            if cmd_hash:
                offset = _match_planner_tool_offset(rec, cmd_hash)
                if offset is not None:
                    return p_step, p_step + 1 + offset
            return p_step, p_step + len(tool_calls)
        offset = step - p_step - 1
        if 0 <= offset < len(tool_calls):
            tc = tool_calls[offset]
            if isinstance(tc, dict):
                if cmd_hash:
                    args = tc.get("args")
                    if not isinstance(args, dict):
                        continue
                    raw_cmd = args.get("CommandLine") or args.get("commandLine") or args.get("command")
                    decoded = _decode_planner_cmd(raw_cmd)
                    if not decoded or fingerprint(decoded) != cmd_hash:
                        continue
                return p_step, step
    return None, None


def inspect_call_in_transcript(
    path: Path | None,
    call_id: str,
    *,
    max_bytes: int = TAIL_READ_BYTES,
    tail_cache: dict[int, tuple[str, bool] | None] | None = None,
) -> dict[str, Any]:
    """按精确 tool_call_id 单次尾读 transcript，还原规划步、结果步、规划目录、前排同批兄弟及取消终态。"""
    info: dict[str, Any] = {
        "plannerStep": None,
        "plannedResultStep": None,
        "actualResultStep": None,
        "plannedCwd": "",
        "earlierSiblingIds": [],
        "notExecuted": False,
        "notExecutedStep": None,
    }
    cid = str(call_id or "").strip()
    if not path or not cid:
        return info

    def _tc_cmd_and_cwd(tc: dict[str, Any]) -> tuple[str, str]:
        parsed = _parse_planner_command_call(tc, require_cmd_tool=False)
        if not parsed:
            return "", ""
        return parsed[2], _extract_planner_cwd(tc["args"])

    anon_not_exec_steps: set[int] = set()
    anon_bg_runs: dict[int, str] = {}
    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    target_bg_runs: list[tuple[str, int | None]] = []
    planned_slot_steps: list[int] = []
    planned_ids: list[str] = []
    exact_id_result_steps: dict[int, str] = {}
    exact_ids_with_result: set[str] = set()
    for rec in _iter_tail_records(path, max_bytes=max_bytes, tail_cache=tail_cache):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=True)
            continue
        if rec_type == "PLANNER_RESPONSE":
            if info["plannerStep"] is not None:
                continue
            p_step = rec.get("step_index")
            tool_calls = rec.get("tool_calls")
            if type(p_step) is not int or not isinstance(tool_calls, list):
                continue
            for idx_off, tc in enumerate(tool_calls):
                if isinstance(tc, dict) and str(tc.get("id") or "").strip() == cid:
                    info["plannerStep"] = p_step
                    info["plannedResultStep"] = p_step + 1 + idx_off
                    planned_slot_steps = [p_step + 1 + off for off in range(len(tool_calls))]
                    planned_ids = [
                        str(t.get("id") or "").strip()
                        for t in tool_calls
                        if isinstance(t, dict) and str(t.get("id") or "").strip()
                    ]
                    own_cmd_fp, own_cwd = _tc_cmd_and_cwd(tc)
                    info["plannedCwd"] = own_cwd
                    earlier_sibs: list[str] = []
                    if own_cmd_fp:
                        for prev_tc in tool_calls[:idx_off]:
                            if not isinstance(prev_tc, dict):
                                continue
                            prev_id = str(prev_tc.get("id") or "").strip()
                            if not prev_id or prev_id == cid:
                                continue
                            prev_cmd_fp, prev_cwd = _tc_cmd_and_cwd(prev_tc)
                            if prev_cmd_fp == own_cmd_fp and (
                                not prev_cwd or not own_cwd or prev_cwd == own_cwd
                            ):
                                earlier_sibs.append(prev_id)
                    info["earlierSiblingIds"] = earlier_sibs
                    break
            continue
        if not _is_trusted_result_record(rec):
            continue
        actual_id = str(rec.get("tool_call_id") or rec.get("toolCallId") or "").strip()
        r_step = rec.get("step_index")
        r_step_int = r_step if type(r_step) is int else None
        r_status = str(rec.get("status") or "").upper()
        bg_m = (
            _BG_TASK_ID_RE.search(str(rec.get("content") or ""))
            if r_status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS")
            else None
        )
        if not actual_id:
            # 记录无 tool_call_id 的未执行结果步与后台 RUNNING 行，待关联到无冲突归属的规划槽位时核验
            if r_step_int is not None and r_status in NOT_EXECUTED_STATUSES:
                anon_not_exec_steps.add(r_step_int)
            if r_step_int is not None and bg_m is not None:
                anon_bg_runs[r_step_int] = bg_m.group(1).strip()
            continue
        exact_ids_with_result.add(actual_id)
        if r_step_int is not None and r_status not in NOT_EXECUTED_STATUSES:
            exact_id_result_steps[r_step_int] = actual_id
        if actual_id != cid:
            continue
        if info["actualResultStep"] is None and r_step_int is not None:
            info["actualResultStep"] = r_step_int
        if bg_m is not None:
            target_bg_runs.append((bg_m.group(1).strip(), r_step_int))
        if r_status in NOT_EXECUTED_STATUSES:
            info["notExecuted"] = True
            if info["notExecutedStep"] is None and r_step_int is not None:
                info["notExecutedStep"] = r_step_int
    if not info["notExecuted"] and bg_results:
        # 协同识别可信后台任务取消通知，防止已取消异步任务因迟到 PostToolUse(exitCode=0) 复活
        candidate_bg_runs = list(target_bg_runs)
        if not candidate_bg_runs and info.get("actualResultStep") is None:
            planned_r = info.get("plannedResultStep")
            if type(planned_r) is int and planned_r in anon_bg_runs and planned_r not in exact_id_result_steps:
                candidate_bg_runs.append((anon_bg_runs[planned_r], planned_r))
        for task_id, run_step in candidate_bg_runs:
            for ev_kind, ev_step, _ in bg_results.get(task_id) or []:
                if ev_kind != "canceled":
                    continue
                if run_step is not None and (type(ev_step) is not int or ev_step <= run_step):
                    continue
                info["notExecuted"] = True
                if info["notExecutedStep"] is None:
                    info["notExecutedStep"] = run_step if run_step is not None else ev_step
                break
            if info["notExecuted"]:
                break
    if not info["notExecuted"] and anon_not_exec_steps:
        actual_r = info.get("actualResultStep")
        planned_r = info.get("plannedResultStep")
        if type(actual_r) is int:
            # 该精确 ID 已有明确非取消结果行时，仅当同一步号同时落盘匿名取消行（矛盾日志）才判取消；
            # 绝不因实际结果步与规划偏移互换而将另一位置的匿名取消行误扣到本调用。
            if actual_r in anon_not_exec_steps:
                info["notExecuted"] = True
                info["notExecutedStep"] = actual_r
        elif type(planned_r) is int:
            # 该精确 ID 无独立结果行：若规划结果步未被其他精确 ID 占用且落盘匿名取消，直接判取消；
            # 若批次结果步互换，扣除已被其他精确 ID 明确占用的槽位后，剩余全部空槽均为匿名取消且数量与未落盘 ID 一致时同样判取消。
            if planned_r in anon_not_exec_steps and planned_r not in exact_id_result_steps:
                info["notExecuted"] = True
                info["notExecutedStep"] = planned_r
            elif planned_slot_steps and planned_ids:
                unclaimed_slots = [s for s in planned_slot_steps if s not in exact_id_result_steps]
                unmatched_ids = [pid for pid in planned_ids if pid not in exact_ids_with_result]
                if (
                    unclaimed_slots
                    and len(unclaimed_slots) == len(unmatched_ids)
                    and cid in unmatched_ids
                    and all(s in anon_not_exec_steps for s in unclaimed_slots)
                ):
                    info["notExecuted"] = True
                    info["notExecutedStep"] = min(unclaimed_slots)
    return info


def has_not_executed_in_transcript(
    path: Path | None,
    *,
    call_id: str = "",
    step: int | None = None,
    planner_step: int | None = None,
    cmd_hash: str = "",
) -> tuple[bool, int | None]:
    """核验 transcript 尾部窗口中目标调用是否已明确落盘为未执行/取消终态，返回 (是否已取消, 取消步号)。"""
    if not path:
        return False, None
    cid = str(call_id or "").strip()
    if cid:
        info = inspect_call_in_transcript(path, cid)
        return bool(info["notExecuted"]), info["notExecutedStep"]
    if type(step) is not int and type(planner_step) is not int:
        return False, None
    planners: dict[int, list[Any]] = {}
    not_exec_cids: dict[str, int | None] = {}
    not_exec_steps: set[int] = set()
    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    bg_runs: list[tuple[str, int | None, str]] = []
    for rec in _iter_tail_records(path):
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=True)
            continue
        r_step = rec.get("step_index")
        r_step_int = r_step if type(r_step) is int else None
        if rec_type == "PLANNER_RESPONSE":
            tool_calls = rec.get("tool_calls")
            if r_step_int is not None and isinstance(tool_calls, list) and r_step_int not in planners:
                planners[r_step_int] = tool_calls
            continue
        if not _is_trusted_result_record(rec):
            continue
        r_status = str(rec.get("status") or "").upper()
        r_cid = str(rec.get("tool_call_id") or rec.get("toolCallId") or "").strip()
        if r_status in NOT_EXECUTED_STATUSES:
            if r_cid and r_cid not in not_exec_cids:
                not_exec_cids[r_cid] = r_step_int
            if r_step_int is not None:
                not_exec_steps.add(r_step_int)
        elif r_status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS"):
            bg_m = _BG_TASK_ID_RE.search(str(rec.get("content") or ""))
            if bg_m is not None:
                bg_runs.append((r_cid, r_step_int, bg_m.group(1).strip()))
    if bg_results and bg_runs:
        # 关联可信后台取消通知至对应 RUNNING 步与 call_id（要求严格晚于启动步），覆盖无 call_id 路径防复活
        for r_cid, r_step_int, task_id in bg_runs:
            for ev_kind, ev_step, _ in bg_results.get(task_id) or []:
                if ev_kind != "canceled":
                    continue
                if r_step_int is not None and (type(ev_step) is not int or ev_step <= r_step_int):
                    continue
                if r_cid and r_cid not in not_exec_cids:
                    not_exec_cids[r_cid] = r_step_int
                if r_step_int is not None:
                    not_exec_steps.add(r_step_int)
                break
    # 精确结果步号（非规划步）直接存在未执行行
    if type(step) is int and step not in planners and step in not_exec_steps:
        return True, step
    # 规划步号下，若匹配 cmd_hash 的所有规划调用全部已在日志中落盘为未执行，则该批次已全部取消
    target_p = planner_step if (type(planner_step) is int and planner_step in planners) else (
        step if (type(step) is int and step in planners) else None
    )
    if target_p is not None and cmd_hash:
        matched_tcs: list[tuple[str, int]] = []
        for idx_off, tc in enumerate(planners[target_p]):
            parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
            if not parsed or parsed[2] != cmd_hash:
                continue
            matched_tcs.append((parsed[0], target_p + 1 + idx_off))
        if matched_tcs and all(
            (tc_id and tc_id in not_exec_cids) or (r_step in not_exec_steps)
            for tc_id, r_step in matched_tcs
        ):
            return True, target_p
    return False, None


def lookup_planner_step_calls(
    path: Path | None,
    step: int | None,
    *,
    cmd_hash: str,
    dir_fp_resolver: Any = None,
    include_offsets: bool = False,
) -> tuple[bool, list[tuple[Any, ...]]]:
    """查找指定步号关联的 PLANNER_RESPONSE 中匹配 cmd_hash 的规划调用列表。

    返回 (是否精确结果步偏移命中, 按规划顺序排列的 [(tool_call_id, dir_fp), ...])；
    当 include_offsets=True 时，每项附带该调用在原始 tool_calls 中的 0-based 下标 (tool_call_id, dir_fp, orig_idx)。
    """
    if not path or type(step) is not int or not cmd_hash:
        return False, []

    for rec in _iter_tail_records(path):
        if str(rec.get("type") or "").upper() != "PLANNER_RESPONSE":
            continue
        p_step = rec.get("step_index")
        tool_calls = rec.get("tool_calls")
        if type(p_step) is not int or not isinstance(tool_calls, list) or not tool_calls:
            continue
        if p_step == step:
            out: list[tuple[Any, ...]] = []
            for idx_off, tc in enumerate(tool_calls):
                parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
                if not parsed or parsed[2] != cmd_hash or not parsed[0]:
                    continue
                dfp = _resolve_planner_dir_fp(tc["args"], dir_fp_resolver)
                out.append((parsed[0], dfp, idx_off) if include_offsets else (parsed[0], dfp))
            return False, out
        offset = step - p_step - 1
        if 0 <= offset < len(tool_calls):
            tc = tool_calls[offset]
            parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
            if not parsed or parsed[2] != cmd_hash or not parsed[0]:
                continue
            dfp = _resolve_planner_dir_fp(tc["args"], dir_fp_resolver)
            return True, [(parsed[0], dfp, offset) if include_offsets else (parsed[0], dfp)]
    return False, []


def lookup_planner_launch_call_id(
    path: Path | None,
    step: int | None,
    *,
    cmd_hash: str,
    exec_dir_fp: str = "",
    dir_fp_resolver: Any = None,
    known_ekeys: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, bool]:
    """在 PreToolUse 省略 toolCall.id 时，从已落盘 PLANNER_RESPONSE 按命令指纹、目录与规划顺序还原未登记调用 ID。

    返回 (还原出的 tool_call_id, 是否全部兼容规划调用均已登记)。
    """
    if not path or type(step) is not int or not cmd_hash:
        return "", False

    def _dir_ok(a: str, b: str) -> bool:
        return not (a and b and a != b)

    for rec in _iter_tail_records(path):
        if str(rec.get("type") or "").upper() != "PLANNER_RESPONSE":
            continue
        p_step = rec.get("step_index")
        tool_calls = rec.get("tool_calls")
        if type(p_step) is not int or not isinstance(tool_calls, list) or not tool_calls:
            continue
        if p_step == step:
            compat_all: list[tuple[str, str]] = []
            for tc in tool_calls:
                parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
                if not parsed or parsed[2] != cmd_hash or not parsed[0]:
                    continue
                tc_dfp = _resolve_planner_dir_fp(tc["args"], dir_fp_resolver)
                if _dir_ok(exec_dir_fp, tc_dfp):
                    compat_all.append((parsed[0], tc_dfp))
            if not compat_all:
                return "", False
            unreg = [(cid, dfp) for cid, dfp in compat_all if fingerprint(cid) not in known_ekeys]
            if not unreg:
                return "", True
            if exec_dir_fp:
                exact_dir = [cid for cid, dfp in unreg if dfp and dfp == exec_dir_fp]
                if exact_dir:
                    return exact_dir[0], False
            no_dir = [cid for cid, dfp in unreg if not dfp]
            if no_dir:
                return no_dir[0], False
            return unreg[0][0], False
        offset = step - p_step - 1
        if 0 <= offset < len(tool_calls):
            tc = tool_calls[offset]
            parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
            if not parsed or parsed[2] != cmd_hash or not parsed[0]:
                continue
            tc_dfp = _resolve_planner_dir_fp(tc["args"], dir_fp_resolver)
            if not _dir_ok(exec_dir_fp, tc_dfp):
                continue
            if fingerprint(parsed[0]) in known_ekeys:
                return "", True
            return parsed[0], False
    return "", False


def inspect_step_results_window(
    path: Path | None, step: int | None
) -> tuple[bool, bool, list[dict[str, Any]]]:
    """扫描 transcript.jsonl 尾部窗口，提取全部有效结果行及可关联的规划命令/目录信息。

    返回 (是否覆盖到 <= step 的锚点, 尾读是否截断了文件头部, 按步号升序排列的结果行列表)。
    每行包含 step/callId/failed/passed/code/cmd/cwd，供旧会话升级撤销精准排除无关命令失败。
    """
    if not path or type(step) is not int:
        return False, True, []
    loaded = _read_tail_chunk(path, TAIL_READ_BYTES)
    if loaded is None:
        return False, True, []
    raw_text, drop_first = loaded
    records = list(_iter_jsonl_dicts(raw_text, drop_first_partial=drop_first))
    planner_specs: dict[str, tuple[str, str]] = {}
    bg_results: dict[str, list[tuple[str, int | None, str]]] = {}
    for rec in records:
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "PLANNER_RESPONSE":
            tool_calls = rec.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            for tc in tool_calls:
                parsed = _parse_planner_command_call(tc, require_cmd_tool=True)
                if parsed and parsed[0] and parsed[1]:
                    planner_specs[parsed[0]] = (
                        parsed[1],
                        _extract_first_truthy_planner_cwd(tc["args"]),
                    )
        elif rec_type == "SYSTEM_MESSAGE":
            _record_bg_task_done(rec, bg_results, keep_first=False)
    saw_anchor = False
    rows: list[dict[str, Any]] = []
    for rec in records:
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        if idx <= step:
            saw_anchor = True
        if not _is_trusted_result_record(rec):
            continue
        status = str(rec.get("status") or "").upper()
        if status in NOT_EXECUTED_STATUSES:
            continue
        err, code = _extract_result_from_record(rec, bg_results)
        failed = bool((code is not None and code != 0) or (err and status in ("ERROR", "FAILED", "FAILURE")))
        passed = bool(code == 0 and not err)
        if not failed and not passed:
            continue
        cid = str(rec.get("tool_call_id") or rec.get("toolCallId") or "").strip()
        cmd_str, cwd_str = planner_specs.get(cid, ("", "")) if cid else ("", "")
        rows.append({
            "step": idx,
            "callId": cid,
            "failed": failed,
            "passed": passed,
            "code": code,
            "cmd": cmd_str,
            "cwd": cwd_str,
        })
    rows.sort(key=lambda r: r["step"])
    return saw_anchor, drop_first, rows


def has_failure_after_step(path: Path | None, step: int | None) -> bool | None:
    """扫描 transcript.jsonl 尾部窗口，判断 step 之后是否存在明确命令失败结果行。

    返回 True 表示明确看到晚于 step 的失败行；
    返回 False 表示窗口覆盖了 step 且其后无失败行；
    返回 None 表示日志缺失或窗口未覆盖到 step，无法确定。
    """
    if not path or type(step) is not int:
        return None
    saw_anchor = False
    for rec in _iter_tail_records(path):
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        if idx <= step:
            saw_anchor = True
            continue
        if not _is_trusted_result_record(rec):
            continue
        status = str(rec.get("status") or "").upper()
        if status in NOT_EXECUTED_STATUSES:
            continue
        err, code = _extract_result_from_record(rec, {})
        if (code is not None and code != 0) or (err and status in ("ERROR", "FAILED", "FAILURE")):
            return True
    return False if saw_anchor else None


def lookup_last_assistant_reply(
    path: Path | None,
    *,
    tx_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    max_scan: int = 64,
) -> str:
    """只读读取紧邻本轮之前的最近一条可见助手回复文本（fail-closed：不可信日志或跨多条用户消息返回空串）。

    用于核验用户回复单个数字（如 `1`）所指代的编号建议原文，严禁把无关历史消息错当上一条回复。
    """
    if not path or not isinstance(path, Path):
        return ""
    if not is_trusted_transcript_against_anchors(path, tx_anchors, require_window_coverage=False):
        return ""

    skipped_current_user = False
    scanned = 0
    for rec in _iter_tail_records(path):
        scanned += 1
        if scanned > max_scan:
            break
        rec_type = str(rec.get("type") or "").upper()
        source = str(rec.get("source") or "").upper()
        if rec_type == "USER_INPUT" and source in ("", "USER_EXPLICIT"):
            if skipped_current_user:
                # 连续多条用户输入且期间无助手回复，拒绝匹配更早历史回复
                return ""
            skipped_current_user = True
            continue
        if rec_type != "PLANNER_RESPONSE":
            continue
        for field in ("content", "response", "text"):
            val = rec.get(field)
            if isinstance(val, str) and val.strip():
                return val
    return ""
