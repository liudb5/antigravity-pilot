"""AGY Pilot 高速只读 Transcript 尾读对账与宿主状态识别模块（纯 Python 标准库，零外联）。"""

from __future__ import annotations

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
    """按 call ID、精确步号或唯一命令指纹偏移定位结果，绝不借用相邻其他工具的结果。

    返回 (错误摘要, 退出码, 命中的结果行步号)。命中尚未完成的 RUNNING 行或尚未落盘的
    合法候选结果行时也返回步号，供调用方先占位认领，避免日志乱序落盘时串号。
    exclude_steps 为已被其他调用认领的步号，指纹回退匹配时一律跳过。
    无步号回退按规划步从早到晚查找，要求规划步严格晚于本版本水位 launch_floor，且不超过
    后续版本水位 max_planner_step；水位未知时不做无步号指纹匹配。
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
        if cmd_hash and deferred_hit is None:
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

    if not cmd_hash or not scanned:
        return "", None, None

    # 回退：当 step 指向 PLANNER_RESPONSE 或宿主省略 stepIdx 时，按唯一命令指纹从早到晚定位对应结果行
    by_step: dict[int, dict[str, Any]] = {}
    planners: list[tuple[int, dict[str, Any]]] = []
    for rec in scanned:
        idx = rec.get("step_index")
        if type(idx) is not int:
            continue
        if idx not in by_step:
            by_step[idx] = rec
        if str(rec.get("type", "")).upper() == "PLANNER_RESPONSE":
            planners.append((idx, rec))
    # 按规划步升序（从早到晚）匹配，避免较早的待对账调用倒序抢走较晚版本的结果行
    planners.sort(key=lambda pair: pair[0])

    for pidx, rec in planners:
        if step is not None and pidx != step:
            continue
        if step is None:
            # 无步号指纹匹配必须具备明确的版本水位下界；水位未知或规划步早于修改则拒绝归属
            if min_step is None or launch_floor is None or pidx <= launch_floor:
                continue
            if max_planner_step is not None and pidx > max_planner_step:
                continue
        offset = _match_planner_tool_offset(rec, cmd_hash)
        if offset is None:
            continue
        target_step = pidx + 1 + offset
        # 已被其他调用（含旧版本调用）认领的结果行不得复用
        if target_step in exclude_steps:
            continue
        target = by_step.get(target_step)
        if not target:
            # 候选结果行尚未落盘时先占位认领，防止较早调用跳过该槽位误抢更晚候选的结果
            if step is not None or (min_step is not None and target_step > min_step):
                return "", None, target_step
            continue
        if str(target.get("type", "")).upper() in _NON_RESULT_TYPES:
            continue
        actual_id = target.get("tool_call_id") or target.get("toolCallId")
        if actual_id and call_id and actual_id != call_id:
            continue
        if step is None and min_step is not None and target_step <= min_step:
            # 快照前已落盘的结果行：仅放行后台任务 RUNNING 行（已完成于快照前的历史任务排除）
            t_status = str(target.get("status") or "").upper()
            bg_m = (
                _BG_TASK_ID_RE.search(str(target.get("content") or ""))
                if t_status in ("RUNNING", "PENDING", "QUEUED", "IN_PROGRESS")
                else None
            )
            if not bg_m:
                continue
            done_entry = bg_results.get(bg_m.group(1))
            if done_entry is not None:
                if not (type(done_entry[0]) is int and done_entry[0] > min_step):
                    continue
            else:
                # 仍在运行的合法后台任务行：先占位认领，等待完成通知落盘
                return "", None, target_step
        return (*_extract_result_from_record(target, bg_results), target_step)
    return "", None, None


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
