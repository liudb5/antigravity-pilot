"""AGY Pilot 高速只读 Transcript 尾读对账与宿主状态识别模块（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Iterator

from core.redaction import fingerprint

# 限制单次读取体积，确保毫秒级返回、绝不加载超大完整日志
HEAD_READ_BYTES = 64 * 1024
TAIL_READ_BYTES = 256 * 1024

_CMD_EXIT_RE = re.compile(r"Command exited with code (-?\d+)")
_BG_TASK_ID_RE = re.compile(r"background\s+task\s+with\s+task\s+id:\s*([^\s\"'<>]+)", re.IGNORECASE)
_BG_TASK_DONE_RE = re.compile(r'Task\s+id\s+"([^"]+)"\s+finished\s+with\s+result:', re.IGNORECASE)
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
# 不得作为普通命令结果行的日志记录类型（SYSTEM_MESSAGE 仅用于按任务 ID 匹配后台完成通知）
_NON_RESULT_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "TOOL_CALL", "SYSTEM_MESSAGE"})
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


def find_conversation_transcript(conv_id: str | None) -> Path | None:
    """按 Antigravity 标准目录推导指定会话的本地只读 transcript.jsonl 路径。"""
    raw = str(conv_id or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        return None
    gemini_dir = Path.home() / ".gemini"
    for subdir in _BRAIN_SUBDIRS:
        candidate = gemini_dir / subdir / "brain" / raw / ".system_generated" / "logs" / "transcript.jsonl"
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def latest_step_index(path: Path | None) -> int | None:
    """快速读取 transcript.jsonl 尾部最新一条带 step_index 记录的步号。"""
    for rec in _iter_tail_records(path):
        idx = rec.get("step_index")
        if type(idx) is int:
            return idx
    return None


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
    rec: dict[str, Any], bg_results: dict[str, tuple[int | None, str]]
) -> tuple[str, int | None]:
    """从单条工具结果记录（含已完成的异步后台任务通知）提取错误摘要与退出码。"""
    content = str(rec.get("content") or "")
    error = str(rec.get("error") or "")
    status = str(rec.get("status") or "").upper()
    if status in NOT_EXECUTED_STATUSES:
        if status in ("CANCELLED", "CANCELED"):
            return "User cancelled", None
        return f"Tool not executed ({status.lower()})", None
    if status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS") and not error:
        # 若命令因超时转为后台任务，尝试匹配后续已落盘的后台任务完成消息
        bg_match = _BG_TASK_ID_RE.search(content)
        if bg_match:
            done_entry = bg_results.get(bg_match.group(1))
            if done_entry is not None:
                done_exit = _CMD_EXIT_RE.search(done_entry[1])
                if done_exit:
                    done_code = int(done_exit.group(1))
                    done_err = f"Command exited with code {done_code}" if done_code else ""
                    return done_err, done_code
        return "", None
    match = _CMD_EXIT_RE.search(content)
    code = rec.get("exitCode", rec.get("exit_code"))
    if type(code) is not int:
        code = int(match[1]) if match else None
    if status in ("ERROR", "FAILED", "FAILURE") and not error:
        error = content[:200] or "tool execution failed"
    if code and not error:
        error = f"Command exited with code {code}"
    return error, code


def _match_planner_tool_offset(rec: dict[str, Any], cmd_hash: str) -> int | None:
    """在 PLANNER_RESPONSE 的 tool_calls 中寻找唯一匹配命令指纹的调用偏移量。"""
    tool_calls = rec.get("tool_calls")
    if not isinstance(tool_calls, list) or not cmd_hash:
        return None
    matches: list[int] = []
    for offset, tc in enumerate(tool_calls):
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
        if decoded and fingerprint(decoded) == cmd_hash:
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
) -> tuple[str, int | None, int | None]:
    """按 call ID、精确步号或显式规划步加唯一命令指纹偏移定位结果，绝不借用相邻或归属不明的结果。

    返回 (错误摘要, 退出码, 命中的结果行步号)。命中尚未完成的 RUNNING 行或尚未落盘的
    显式规划结果行时也返回步号，供调用方先占位认领。
    exclude_steps 为已被其他调用认领的步号，规划偏移匹配时一律跳过。
    当宿主既未提供 stepIdx 且日志又无匹配的 tool_call_id 时，无法确认归属，一律返回空并保持 unknown。
    """
    bg_results: dict[str, tuple[int | None, str]] = {}
    scanned: list[dict[str, Any]] = []
    deferred_hit: tuple[dict[str, Any], int | None] | None = None
    for rec in _iter_tail_records(path):
        rec_type = str(rec.get("type", "")).upper()
        if rec_type == "SYSTEM_MESSAGE":
            sys_content = str(rec.get("content") or "")
            done_m = _BG_TASK_DONE_RE.search(sys_content)
            if done_m and done_m.group(1) not in bg_results:
                rec_idx = rec.get("step_index")
                bg_results[done_m.group(1)] = (
                    rec_idx if type(rec_idx) is int else None,
                    sys_content,
                )
            # SYSTEM_MESSAGE 仅用于按任务 ID 匹配后台完成通知，绝不作为普通命令结果行候选
            continue
        if step is not None and cmd_hash and deferred_hit is None:
            scanned.append(rec)
        if deferred_hit is not None or rec_type in _NON_RESULT_TYPES:
            continue
        actual_id = rec.get("tool_call_id") or rec.get("toolCallId")
        if actual_id and call_id:
            if actual_id != call_id:
                continue
        elif step is None or rec.get("step_index") != step:
            continue
        rec_step = rec.get("step_index")
        matched_step = rec_step if type(rec_step) is int else None
        err, code = _extract_result_from_record(rec, bg_results)
        # 若命中后台任务 RUNNING 行但暂未在更晚位置见到完成通知，继续扫完尾部以防完成通知先于 RUNNING 落盘
        if not err and code is None and str(rec.get("status") or "").upper() in (
            "RUNNING", "PENDING", "QUEUED", "IN_PROGRESS"
        ):
            deferred_hit = (rec, matched_step)
            continue
        return err, code, matched_step

    if deferred_hit is not None:
        return (*_extract_result_from_record(deferred_hit[0], bg_results), deferred_hit[1])

    # 方案 A：仅当宿主显式传入规划步号 step 时，才允许按唯一命令指纹偏移定位结果行；
    # 既无 stepIdx 又无匹配 tool_call_id 时无法确认归属，绝不凭指纹猜认结果。
    if step is None or not cmd_hash or not scanned:
        return "", None, None

    by_step: dict[int, dict[str, Any]] = {}
    planner_rec: dict[str, Any] | None = None
    for rec in scanned:
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        if idx not in by_step:
            by_step[idx] = rec
        if idx == step and str(rec.get("type", "")).upper() == "PLANNER_RESPONSE":
            planner_rec = rec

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
    if str(target.get("type", "")).upper() in _NON_RESULT_TYPES:
        return "", None, None
    actual_id = target.get("tool_call_id") or target.get("toolCallId")
    if actual_id and call_id and actual_id != call_id:
        return "", None, None
    return (*_extract_result_from_record(target, bg_results), target_step)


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


def inspect_wakeup_user_rows(path: Path | None) -> tuple[list[tuple[int, str]], bool, int | None]:
    """扫描 transcript.jsonl 尾部窗口，返回 (按步号升序去重的 (用户输入步号, 16位内容哈希) 列表, 是否存在系统通知, 最新系统通知步号)。"""
    if not path:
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


def inspect_wakeup_details(path: Path | None) -> tuple[list[int], bool, int | None]:
    """扫描 transcript.jsonl 尾部窗口，返回 (升序去重的显式用户输入步号列表, 是否存在系统通知, 最新系统通知步号)。"""
    rows, has_system_msg, latest_sys_step = inspect_wakeup_user_rows(path)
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
        if rec_type in _NON_RESULT_TYPES:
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
) -> tuple[int | None, int | None]:
    """双向关联 PLANNER_RESPONSE 规划步号与结果步号，返回 (规划步号, 结果步号上界/精确结果步号)。"""
    if not path or type(step) is not int:
        return None, None
    for rec in _iter_tail_records(path):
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
    bg_results: dict[str, tuple[int | None, str]] = {}
    for rec in records:
        rec_type = str(rec.get("type") or "").upper()
        if rec_type == "PLANNER_RESPONSE":
            tool_calls = rec.get("tool_calls")
            if not isinstance(tool_calls, list):
                continue
            for tc in tool_calls:
                if not isinstance(tc, dict):
                    continue
                tc_id = str(tc.get("id") or "").strip()
                tname = str(tc.get("name") or "").strip().lower()
                args = tc.get("args")
                if not tc_id or tname not in ("run_command", "run_shell_command", "bash", "execute_command") or not isinstance(args, dict):
                    continue
                raw_cmd = args.get("CommandLine") or args.get("commandLine") or args.get("command")
                decoded = _decode_planner_cmd(raw_cmd)
                raw_cwd = args.get("Cwd") or args.get("cwd") or args.get("WorkingDirectory") or args.get("workingDirectory")
                cwd_val = _decode_planner_cmd(raw_cwd) if isinstance(raw_cwd, str) else ""
                if decoded:
                    planner_specs[tc_id] = (decoded, cwd_val)
        elif rec_type == "SYSTEM_MESSAGE":
            sys_content = str(rec.get("content") or "")
            done_m = _BG_TASK_DONE_RE.search(sys_content)
            if done_m:
                rec_idx = rec.get("step_index")
                bg_results[done_m.group(1)] = (
                    rec_idx if type(rec_idx) is int else None,
                    sys_content,
                )
    saw_anchor = False
    rows: list[dict[str, Any]] = []
    for rec in records:
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        if idx <= step:
            saw_anchor = True
        rec_type = str(rec.get("type") or "").upper()
        if rec_type in _NON_RESULT_TYPES:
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
        rec_type = str(rec.get("type") or "").upper()
        if rec_type in _NON_RESULT_TYPES or rec_type == "SYSTEM_MESSAGE":
            continue
        status = str(rec.get("status") or "").upper()
        if status in NOT_EXECUTED_STATUSES:
            continue
        err, code = _extract_result_from_record(rec, {})
        if (code is not None and code != 0) or (err and status in ("ERROR", "FAILED", "FAILURE")):
            return True
    return False if saw_anchor else None
