"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import os
import posixpath
import re
import shlex
from pathlib import Path
from typing import Any

from core import failure_tracker, verification
from core.redaction import command_label, fingerprint
from hooks.guards import _strip_env_prefix, is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import NOT_EXECUTED_STATUSES, lookup_evidence, lookup_result


_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _is_abs_path(path_str: str) -> bool:
    return os.path.isabs(path_str) or bool(_WIN_ABS_RE.match(path_str))


def _norm_abs_dir(raw: Any) -> str:
    """规范化绝对目录路径（不落盘，仅用于内存比较与单向指纹计算）。"""
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith("~/") or cleaned == "~":
        cleaned = str(Path(cleaned).expanduser())
    norm = cleaned.replace("\\", "/")
    if os.path.isabs(cleaned):
        try:
            norm = os.path.realpath(cleaned).replace("\\", "/")
        except OSError:
            pass
    norm = posixpath.normpath(norm)
    if norm.startswith("//"):
        norm = re.sub(r"^/+", "/", norm)
    return norm


def ensure_scope_anchor(session: dict[str, Any], payload: dict[str, Any] | None) -> bool:
    """初始化会话执行目录锚点指纹（仅存单向指纹，不存原始路径）；锚点一旦确立在会话内保持稳定。"""
    if not isinstance(payload, dict):
        return False
    if str(session.get("scopeAnchor") or ""):
        return False
    ws_paths = payload.get("workspacePaths")
    ws_root = ""
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if isinstance(item, str) and item.strip():
                ws_root = _norm_abs_dir(item)
                if ws_root:
                    break
    if ws_root:
        session["scopeAnchor"] = fingerprint(ws_root)
        return True
    cwd_norm = _norm_abs_dir(payload.get("cwd"))
    if cwd_norm:
        session["scopeAnchor"] = fingerprint(cwd_norm)
        return True
    return False


def resolve_exec_dir(payload: dict[str, Any] | None, args: dict[str, Any] | None = None) -> str:
    """提取命令实际启动目录：优先 toolCall.args.Cwd，缺省取 Hook payload 的 cwd 或 workspacePaths[0]。"""
    if not isinstance(payload, dict):
        payload = {}
    ws_paths = payload.get("workspacePaths")
    ws_root = ""
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if isinstance(item, str) and item.strip():
                ws_root = _norm_abs_dir(item)
                if ws_root:
                    break
    base_dir = _norm_abs_dir(payload.get("cwd")) or ws_root
    if isinstance(args, dict):
        for key in ("Cwd", "cwd", "WorkingDirectory", "workingDirectory"):
            raw = args.get(key)
            if isinstance(raw, str) and raw.strip():
                val = raw.strip()
                if _is_abs_path(val) or val.startswith("~"):
                    return _norm_abs_dir(val)
                if base_dir:
                    return _norm_abs_dir(posixpath.join(base_dir, val.replace("\\", "/")))
                return ""
    return base_dir


def _apply_dir_change(
    part: str,
    cur_dir: str,
    cur_rel: str,
    opaque_dir: str,
    dir_stack: list[tuple[str, str, str]],
) -> tuple[str, str, str]:
    """追踪单个 && 子命令（cd/pushd/popd）对执行目录的影响，无法静态解析时转入不透明范围。"""
    clean = _strip_env_prefix(part)
    try:
        tokens = shlex.split(clean)
    except ValueError:
        return cur_dir, cur_rel, opaque_dir
    if not tokens:
        return cur_dir, cur_rel, opaque_dir
    prog = tokens[0].lower()
    args = tokens[1:]
    if prog == "popd":
        no_cd = False
        end_opts = False
        bad_pop = False
        for a in args:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a == "-n":
                no_cd = True
                continue
            bad_pop = True
            break
        if bad_pop or not dir_stack:
            return cur_dir, cur_rel, fingerprint(f"{opaque_dir}:{cur_dir or cur_rel}:popd")
        popped = dir_stack.pop()
        # popd -n 仅从目录栈移除项而不切换当前工作目录（本机 bash 实测语义）
        return (cur_dir, cur_rel, opaque_dir) if no_cd else popped
    if prog not in ("cd", "pushd"):
        return cur_dir, cur_rel, opaque_dir

    prev_state = (cur_dir, cur_rel, opaque_dir)
    end_opts = False
    targets: list[str] = []
    bad_opt = False
    no_cd = False
    for a in args:
        if not end_opts and a == "--":
            end_opts = True
            continue
        if not end_opts and a.startswith("-") and a != "-":
            allowed = r"-[LPn]+" if prog == "pushd" else r"-[LP]+"
            if not re.fullmatch(allowed, a):
                bad_opt = True
                break
            if prog == "pushd" and "n" in a:
                no_cd = True
            continue
        if not end_opts and prog == "pushd" and a.startswith("+"):
            bad_opt = True
            break
        targets.append(a)

    def _finish_dir_op(next_state: tuple[str, str, str]) -> tuple[str, str, str]:
        if prog == "pushd":
            if no_cd:
                # pushd -n 仅把目标压入目录栈，当前工作目录保持不变
                dir_stack.append(next_state)
                return prev_state
            dir_stack.append(prev_state)
        return next_state

    def _make_opaque() -> tuple[str, str, str]:
        tok = fingerprint(f"{opaque_dir}:{cur_dir or cur_rel}:{clean}")
        return _finish_dir_op((cur_dir, cur_rel, tok))

    if bad_opt or len(targets) != 1:
        return _make_opaque()
    target = targets[0]
    if (
        not target
        or target == "-"
        or target.startswith(("~", "$"))
        or any(ch in target for ch in ("$", "`", "*", "?", "[", "{"))
    ):
        return _make_opaque()
    target_norm = target.replace("\\", "/")
    if opaque_dir:
        if _is_abs_path(target) and cur_dir:
            next_state = (_norm_abs_dir(target), ".", "")
        else:
            next_state = (cur_dir, cur_rel, fingerprint(f"{opaque_dir}:{target_norm}"))
    elif cur_dir:
        if _is_abs_path(target):
            next_state = (_norm_abs_dir(target), ".", "")
        else:
            next_state = (_norm_abs_dir(posixpath.join(cur_dir, target_norm)), ".", "")
    elif _is_abs_path(target):
        next_state = ("", ".", fingerprint(f"abs:{_norm_abs_dir(target)}"))
    else:
        next_state = ("", posixpath.normpath(posixpath.join(cur_rel, target_norm)), "")
    return _finish_dir_op(next_state)


def _dir_scope_token(cur_dir: str, cur_rel: str, opaque_dir: str, anchor_fp: str) -> str:
    """生成当前目录相对于锚点的脱敏作用域标识；在锚点根目录时返回空串。"""
    if opaque_dir:
        return f"opaque:{opaque_dir}"
    if cur_dir:
        if anchor_fp and fingerprint(cur_dir) != anchor_fp:
            return f"dir:{fingerprint(cur_dir)}"
        return ""
    if cur_rel and cur_rel != ".":
        return f"rel:{cur_rel}"
    return ""


def resolve_command_targets(
    cmd: str,
    config: dict,
    *,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[str, str, list[list[str]], list[str], list[str], bool]:
    """结合执行目录上下文解析检查命令的 (完整范围键, 展示标签, 成员键标签对, 范围段, 成员段, 是否可靠)。"""
    norm_cmd = verification.normalize_check_command(cmd)
    all_parts = verification.split_chain(norm_cmd)
    required = verification.required_commands(config)

    def tracked(value: str) -> bool:
        return value in required or is_test_or_verify_command(value, config)

    init_dir = _norm_abs_dir(exec_dir) if exec_dir else ""
    init_tok = _dir_scope_token(init_dir, ".", "", anchor_fp)

    def _scoped(part: str, tok: str) -> list[str]:
        if not tok:
            return [verification.identity(part), command_label(part)]
        return [verification.identity(f"{tok}::{part}"), command_label(f"{part} @{tok}")]

    if not all_parts or has_masked_exit_code(norm_cmd):
        first = re.split(r"[;|&\n]", norm_cmd, maxsplit=1)[0].strip()
        if not tracked(first):
            return "", command_label(cmd), [], [], [], False
        key, label = _scoped(first, init_tok)
        return key, label, [], [first], [first], False

    cur_dir, cur_rel, opaque_dir = init_dir, ".", ""
    dir_stack: list[tuple[str, str, str]] = []
    members: list[str] = []
    member_pairs: list[list[str]] = []
    for part in all_parts:
        cur_dir, cur_rel, opaque_dir = _apply_dir_change(part, cur_dir, cur_rel, opaque_dir, dir_stack)
        if tracked(part):
            tok = _dir_scope_token(cur_dir, cur_rel, opaque_dir, anchor_fp)
            members.append(part)
            member_pairs.append(_scoped(part, tok))

    if not members:
        return "", command_label(cmd), [], [], [], True
    if len(all_parts) > 1:
        open_cmd = " && ".join(all_parts)
        open_key, open_label = _scoped(open_cmd, init_tok)
        return open_key, open_label, member_pairs, all_parts, members, True
    open_key, open_label = member_pairs[0]
    return open_key, open_label, [], all_parts, members, True


def command_scope(cmd: str, config: dict) -> tuple[list[str], list[str], bool]:
    """拆分命令的完整规范化执行范围（保留 cd 等前置/后置子命令）与其中可识别的检查成员。"""
    _, _, _, scope, members, reliable = resolve_command_targets(cmd, config)
    return scope, members, reliable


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


def _calls(session: dict) -> dict[str, dict[str, Any]]:
    calls = session.get("calls")
    if not isinstance(calls, dict):
        calls = session["calls"] = {}
    return calls


def _active_pending_event_keys(session: dict) -> set[str]:
    """返回待对账队列中所有仍在等待日志结算的调用事件键集合。"""
    keys: set[str] = set()
    for it in session.get("pendingReconciles") or []:
        if isinstance(it, dict):
            ev = _item_event_key(it)
            if ev:
                keys.add(ev)
    return keys


def _remember_evicted_call(session: dict, key: str) -> None:
    """记录被迫从调用表淘汰的在途检查调用，后续若该 ID 再次返回则保守不认证新源码版本。"""
    if not key:
        return
    evicted = session.get("evictedCalls")
    if not isinstance(evicted, list):
        evicted = session["evictedCalls"] = []
    if key not in evicted:
        evicted.append(key[:64])
        if len(evicted) > 64:
            del evicted[:-64]
    session["callsOverflows"] = int(session.get("callsOverflows") or 0) + 1


def _evict_call_slot(session: dict, table: dict[str, Any], *, track_eviction: bool = False) -> None:
    """容量达 128 时优先淘汰已不在待对账队列中的旧条目；若仍淘汰在途调用则登记溢出保护。"""
    if len(table) < 128:
        return
    active = _active_pending_event_keys(session)
    victim = next((k for k in table if k not in active), None)
    if victim is None:
        victim = next(iter(table))
    table.pop(victim, None)
    if track_eviction:
        _remember_evicted_call(session, victim)


def _find_pending_identity(
    session: dict, key: str, call_id: str = ""
) -> tuple[int, int] | None:
    """重建调用身份前，先在待对账队列中按事件键或调用 ID 找回原 (源码版本, 执行序号)。"""
    for it in session.get("pendingReconciles") or []:
        if not isinstance(it, dict):
            continue
        if (key and _item_event_key(it) == key) or (call_id and str(it.get("callId") or "") == call_id):
            rev, seq = it.get("revision"), it.get("seq")
            if type(rev) is int and type(seq) is int:
                return rev, seq
    return None


def has_open_call(session: dict, event_key: str, call_id: str = "") -> bool:
    """判断给定调用是否已在开放检查身份表、待对账队列或溢出淘汰记录中。"""
    if not event_key and not call_id:
        return False
    if event_key:
        if event_key in _calls(session) or event_key in (session.get("pendingChecks") or {}):
            return True
        if event_key in (session.get("evictedCalls") or []):
            return True
    return _find_pending_identity(session, event_key, call_id) is not None


def _attach_call_target(
    info: dict[str, Any],
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    label: str = "",
    member_pairs: list[list[str]] | tuple[list[str], ...] = (),
) -> None:
    """为进行中调用附着脱敏检查目标（仅当尚无检查目标时锁定启动身份）。"""
    if check_key and not info.get("ckey"):
        info["ckey"] = str(check_key)[:64]
    if member_pairs and not info.get("mpairs"):
        info["mpairs"] = [[str(m[0])[:64], command_label(str(m[1]))[:120]] for m in member_pairs[:32]]
        if not info.get("mkeys"):
            info["mkeys"] = [m[0] for m in info["mpairs"]]
    elif member_keys and not info.get("mkeys"):
        info["mkeys"] = [str(mk)[:64] for mk in member_keys[:32]]
    if label and not info.get("label"):
        info["label"] = command_label(label)[:120]


def lookup_open_spec(
    session: dict, event_key: str, call_id: str = ""
) -> tuple[str, list[list[str]], str]:
    """按 calls 启动登记 -> 待对账队列项 的顺序还原在途检查的锁定目标 (check_key, member_pairs, label)。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and isinstance(info.get("ckey"), str) and info["ckey"]:
            label = str(info.get("label") or "")
            raw_mp = info.get("mpairs")
            if isinstance(raw_mp, list) and raw_mp:
                mpairs = [
                    [str(m[0]), str(m[1])]
                    for m in raw_mp
                    if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                ]
                return info["ckey"], mpairs, label
            mkeys = [str(mk) for mk in (info.get("mkeys") or []) if isinstance(mk, str) and mk]
            return info["ckey"], [[mk, label] for mk in mkeys], label
    for it in session.get("pendingReconciles") or []:
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            key = str(it.get("key") or "")
            if key:
                members = it.get("members") or []
                mpairs = [
                    [str(m[0]), str(m[1])]
                    for m in members
                    if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                ]
                return key, mpairs, str(it.get("label") or "")
    return "", [], ""


def lookup_open_target(
    session: dict, event_key: str, call_id: str = ""
) -> tuple[str, list[str], str]:
    """按 calls 登记 -> 待对账队列项 的顺序还原在途检查的脱敏目标，供无参数终态回调结算。"""
    key, mpairs, label = lookup_open_spec(session, event_key, call_id)
    return key, [m[0] for m in mpairs], label


def begin_key(
    session: dict,
    key: str,
    *,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    label: str = "",
    member_pairs: list[list[str]] | tuple[list[str], ...] = (),
) -> bool:
    """以脱敏事件键登记启动中检查调用的源码版本、执行序号与启动锁定的脱敏检查目标。"""
    if not key:
        return False
    pending = session["pendingChecks"]
    if key in pending or key in session["recentCalls"]:
        return False
    _evict_call_slot(session, pending, track_eviction=False)
    rev = session["revision"]
    pending[key] = rev
    calls = _calls(session)
    if key not in calls:
        _evict_call_slot(session, calls, track_eviction=True)
        entry: dict[str, Any] = {"rev": rev, "seq": verification.next_seq(session)}
        _attach_call_target(entry, check_key, member_keys, label, member_pairs)
        calls[key] = entry
    else:
        _attach_call_target(calls[key], check_key, member_keys, label, member_pairs)
    return True


def begin(session: dict, call_id: str) -> bool:
    return begin_key(session, fingerprint(call_id)) if call_id else False


def _resolve_missing_call_revision(
    session: dict[str, Any], step: int | None, verify_step: int | None
) -> int:
    """当调用不在 calls/pendingChecks/pendingReconciles 中时推断版本；发生过调用表淘汰溢出时按步号保守核验。"""
    if int(session.get("callsOverflows") or 0) <= 0:
        return verification.revision_for_step(session, step)
    check_step = step if type(step) is int else verify_step
    if type(check_step) is not int:
        # 发生过调用表淘汰且缺少步号，无法证明归属当前源码版本，保守返回 -1
        return -1
    cur_rev = int(session.get("revision") or 0)
    inferred = verification.revision_for_step(session, check_step)
    if inferred < cur_rev:
        return inferred
    if cur_rev > 0:
        edit_steps = session.get("revisionEditSteps") or {}
        edit_s = edit_steps.get(str(cur_rev)) if isinstance(edit_steps, dict) else None
        floor = verification.launch_floor(session, cur_rev)
        if type(edit_s) is int:
            return cur_rev if check_step > edit_s else -1
        if type(floor) is int:
            return cur_rev if check_step >= floor else -1
        return -1
    return cur_rev


def call_identity(
    session: dict,
    key: str,
    *,
    step: int | None = None,
    call_id: str = "",
    verify_step: int | None = None,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    label: str = "",
    member_pairs: list[list[str]] | tuple[list[str], ...] = (),
) -> tuple[int, int]:
    """查询或首次分配进行中检查调用的 (源码版本, 执行序号)，同一次调用的所有回调共享同一身份。"""
    if not key:
        return verification.revision_for_step(session, step), verification.next_seq(session)
    calls = _calls(session)
    info = calls.get(key)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        _attach_call_target(info, check_key, member_keys, label, member_pairs)
        return info["rev"], info["seq"]
    pending_hit = _find_pending_identity(session, key, call_id)
    if pending_hit is not None:
        rev, seq = pending_hit
        pending = session["pendingChecks"]
        if key not in pending:
            _evict_call_slot(session, pending, track_eviction=False)
            pending[key] = rev
        _evict_call_slot(session, calls, track_eviction=True)
        entry: dict[str, Any] = {"rev": rev, "seq": seq}
        _attach_call_target(entry, check_key, member_keys, label, member_pairs)
        calls[key] = entry
        return rev, seq
    if key in (session.get("evictedCalls") or []):
        # 该调用身份因容量溢出丢失原版本，保守返回 -1 避免认证当前源码版本
        return -1, verification.next_seq(session)
    pending = session["pendingChecks"]
    if key not in pending:
        _evict_call_slot(session, pending, track_eviction=False)
    default_rev = _resolve_missing_call_revision(session, step, verify_step)
    if default_rev < 0:
        return -1, verification.next_seq(session)
    rev = pending.setdefault(key, default_rev)
    seq = verification.next_seq(session)
    _evict_call_slot(session, calls, track_eviction=True)
    entry = {"rev": rev, "seq": seq}
    _attach_call_target(entry, check_key, member_keys, label, member_pairs)
    calls[key] = entry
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


def close_call_identity(
    session: dict,
    key: str,
    *,
    step: int | None = None,
    call_id: str = "",
    verify_step: int | None = None,
) -> tuple[int, int]:
    """关闭调用并返回其首次分配的 (源码版本, 执行序号)；未预先登记时先回查队列与淘汰表再保守推断版本。"""
    if not key:
        return verification.revision_for_step(session, step), verification.next_seq(session)
    if key not in session["recentCalls"]:
        session["recentCalls"] = (session["recentCalls"] + [key])[-128:]
    info = _calls(session).pop(key, None)
    rev = session["pendingChecks"].pop(key, None)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        return info["rev"], info["seq"]
    pending_hit = _find_pending_identity(session, key, call_id)
    if pending_hit is not None:
        return pending_hit
    evicted = session.get("evictedCalls")
    if isinstance(evicted, list) and key in evicted:
        evicted.remove(key)
        return -1, verification.next_seq(session)
    resolved_rev = rev if type(rev) is int else _resolve_missing_call_revision(session, step, verify_step)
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
    prior: dict[str, dict[str, Any]] | None = None,
    prior_chain_pass: dict[str, int] | None = None,
) -> None:
    """登记已结算调用的脱敏结论摘要、检查键与替换前证据快照，供跨回合冲突终态回调撤销恢复。"""
    if not event_key:
        return
    settled = _settled_calls(session)
    if event_key not in settled and len(settled) >= 128:
        settled.pop(next(iter(settled)))
    entry: dict[str, Any] = {
        "rev": revision,
        "seq": seq,
        "ok": bool(ok),
        "key": str(check_key)[:64],
        "members": [str(mk)[:64] for mk in member_keys[:32]],
        "label": command_label(label)[:120],
    }
    if prior:
        entry["prior"] = prior
    if isinstance(prior_chain_pass, dict):
        entry["priorChainPass"] = prior_chain_pass
    settled[event_key] = entry


def _resolve_settled_target(
    settled: dict[str, Any],
    cmd: str,
    config: dict | None,
    *,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[str, list[str], str]:
    """优先取 settledCalls 已存脱敏检查目标，旧会话缺省时回退按执行目录上下文解析当前命令参数。"""
    key = str(settled.get("key") or "")
    members = [str(mk) for mk in (settled.get("members") or []) if isinstance(mk, str) and mk]
    label = str(settled.get("label") or "")
    if key:
        return key, members, label or (command_label(cmd) if cmd else "")
    open_key, open_label, member_pairs, _, parts, _ = resolve_command_targets(
        cmd, config or {}, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    if not parts:
        return "", [], command_label(cmd) if cmd else ""
    return open_key, [m[0] for m in member_pairs], open_label


def _cascade_settled_priors(
    session: dict,
    *,
    seq: int,
    check_key: str,
    label: str,
    prior: dict[str, dict[str, Any]] | None,
    prior_chain_pass: dict[str, int] | None,
    is_cancel: bool,
    failed_code: int | None = None,
) -> None:
    """撤销或改判某次已结算调用后，级联更新其他 settledCalls 指向该 seq 的 prior 快照与 priorChainPass，
    保证连续多次撤销按任意顺序执行均等价且绝不复活已失效的通过记录。"""
    settled_map = _settled_calls(session)
    for entry in settled_map.values():
        if not isinstance(entry, dict) or entry.get("seq") == seq:
            continue
        other_prior = entry.get("prior")
        if isinstance(other_prior, dict):
            for k, snap in list(other_prior.items()):
                if not (isinstance(snap, dict) and snap.get("seq") == seq):
                    continue
                if is_cancel:
                    if isinstance(prior, dict) and k in prior:
                        other_prior[k] = prior[k]
                    else:
                        other_prior.pop(k, None)
                elif k == check_key:
                    other_prior[k] = {
                        "rev": snap["rev"],
                        "seq": seq,
                        "status": "failed",
                        "exitCode": failed_code if failed_code is not None else 1,
                        "name": command_label(label or str(snap.get("name") or ""))[:120],
                    }
                elif isinstance(prior, dict) and k in prior:
                    other_prior[k] = prior[k]
                else:
                    other_prior.pop(k, None)
            if not other_prior:
                entry.pop("prior", None)
        other_cp = entry.get("priorChainPass")
        if isinstance(other_cp, dict) and other_cp.get("seq") == seq:
            if isinstance(prior_chain_pass, dict):
                entry["priorChainPass"] = prior_chain_pass
            else:
                entry.pop("priorChainPass", None)


def revoke_passed_call(
    session: dict,
    config: dict | None,
    *,
    event_key: str,
    settled: dict[str, Any],
    cmd: str,
    remove_outcome: bool,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[str, list[str], str]:
    """当已认证通过的调用收到冲突的失败或未执行终态回调时，撤销通过并恢复仍有效的先前结果。"""
    revision, seq = settled["rev"], settled["seq"]
    check_key, member_keys, label = _resolve_settled_target(
        settled, cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    log = session.get("outcomeLog")
    if isinstance(log, list) and remove_outcome:
        log[:] = [rec for rec in log if rec.get("seq") != seq]
    fallback_chain_pass: dict[str, int] | None = (
        settled.get("priorChainPass") if isinstance(settled.get("priorChainPass"), dict) else None
    )
    restore_failure: dict[str, Any] | None = None
    if check_key and isinstance(log, list):
        for rec in reversed(log):
            if rec.get("seq") == seq or rec.get("ckey") != check_key or rec.get("rev", -1) > revision:
                continue
            if rec.get("ok") is True:
                if fallback_chain_pass is None and member_keys and bool(rec.get("mkeys")):
                    fallback_chain_pass = {"rev": rec["rev"], "seq": rec["seq"]}
            elif remove_outcome:
                # 取消撤销后，若该检查在同版本或更早版本仍有未消除的失败，恢复原失败记录
                restore_failure = {"rev": rec["rev"], "seq": rec["seq"], "label": label}
            break
    prior_snapshot = settled.get("prior") if isinstance(settled.get("prior"), dict) else None
    verification.revoke_pass(
        session,
        check_key=check_key,
        member_keys=member_keys,
        revision=revision,
        seq=seq,
        config=config,
        fallback_chain_pass=fallback_chain_pass,
        restore_failure=restore_failure,
        prior_snapshot=prior_snapshot,
    )
    if remove_outcome:
        _cascade_settled_priors(
            session,
            seq=seq,
            check_key=check_key,
            label=label,
            prior=prior_snapshot,
            prior_chain_pass=fallback_chain_pass,
            is_cancel=True,
        )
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
    exec_dir: str = "",
    anchor_fp: str = "",
) -> None:
    """已认证通过的调用收到冲突明确失败回调时，撤销原通过并以原 (rev, seq) 改写失败（不依赖 args）。"""
    revision, seq = settled["rev"], settled["seq"]
    prior_snapshot = settled.get("prior") if isinstance(settled.get("prior"), dict) else None
    prior_cp = settled.get("priorChainPass") if isinstance(settled.get("priorChainPass"), dict) else None
    check_key, member_keys, label = revoke_passed_call(
        session,
        config,
        event_key=event_key,
        settled=settled,
        cmd=cmd,
        remove_outcome=False,
        exec_dir=exec_dir,
        anchor_fp=anchor_fp,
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
    _cascade_settled_priors(
        session,
        seq=seq,
        check_key=check_key,
        label=label,
        prior=prior_snapshot,
        prior_chain_pass=prior_cp,
        is_cancel=False,
        failed_code=code,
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
    exec_dir: str = "",
    anchor_fp: str = "",
    fallback_key: str = "",
    fallback_members: list[str] | tuple[str, ...] = (),
    fallback_label: str = "",
    fallback_member_pairs: list[list[str]] | None = None,
) -> None:
    open_key, open_label, member_pairs, scope, parts, reliable = resolve_command_targets(
        cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    # 若该调用在 PreToolUse / 先前回调已锁定启动时的目录与检查身份，始终沿用启动身份，
    # 不受 PostToolUse 省略 args.Cwd、切换 cwd 或重排 workspacePaths 影响。
    if parts and fallback_key:
        open_key = fallback_key
        if fallback_label:
            open_label = command_label(fallback_label)
        if fallback_member_pairs is not None:
            member_pairs = [[m[0], command_label(m[1])] for m in fallback_member_pairs]
        elif fallback_members:
            member_pairs = [[mk, open_label] for mk in fallback_members]
        else:
            member_pairs = []
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    if type(seq) is not int or seq <= 0:
        seq = verification.next_seq(session)
    if status in ("passed", "failed"):
        # 即时结算时同步登记已消耗的结果行步号，防止后续调用重复认领
        used_step = claimed_step if type(claimed_step) is int else step
        if type(used_step) is int:
            verification.remember_claim(session, used_step)
    effective_status = status if reliable or error else "unknown"
    open_members = [m[0] for m in member_pairs]
    # 无命令参数的明确失败终态：按登记的检查目标直接结算并清理待对账队列，防止迟到成功日志翻盘；
    # 无参数的成功终态绝不直接认证通过，保持保守。
    settled_via_fallback = (
        not parts
        and bool(fallback_key)
        and (effective_status == "failed" or bool(error))
    )
    if settled_via_fallback:
        open_key = fallback_key
        open_members = list(fallback_members)
        open_label = command_label(fallback_label) if fallback_label else command_label(cmd)
        verification.drop_pending_call(session, str(call_id or ""), str(event_key or ""))
        if event_key:
            remember_settled(
                session,
                event_key,
                revision,
                seq,
                ok=False,
                check_key=open_key,
                member_keys=open_members,
                label=open_label,
            )
        verification.apply_settled_failure(
            session,
            key=open_key,
            label=open_label,
            revision=revision,
            seq=seq,
            code=code,
            config=config,
        )
    else:
        prior_snap: dict[str, dict[str, Any]] | None = None
        prior_cp: dict[str, int] | None = None
        if parts and effective_status == "passed" and event_key:
            prior_snap, prior_cp = verification.capture_prior_evidence(
                session, key=open_key, revision=revision, seq=seq, member_keys=open_members
            )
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
                prior=prior_snap,
                prior_chain_pass=prior_cp,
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
                check_key=open_key,
                check_label=open_label,
                member_pairs=member_pairs,
            )
    is_test_outcome = bool(parts) or settled_via_fallback
    if error and (is_test_outcome or not readonly):
        label = open_label if is_test_outcome else command_label(cmd)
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
            test=is_test_outcome,
            dirty=dirty,
            check_key=open_key,
            member_keys=open_members,
        )
    elif not error and reliable and status == "passed" and not readonly:
        label = open_label if parts else command_label(cmd)
        account_outcome(
            session,
            config,
            seq=seq,
            revision=revision,
            ok=True,
            command=label,
            test=bool(parts),
            dirty=False,
            check_key=open_key,
            member_keys=open_members,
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
        prior_snap: dict[str, dict[str, Any]] | None = None
        prior_cp: dict[str, int] | None = None
        if status == "passed" and ev_key:
            prior_snap, prior_cp = verification.capture_prior_evidence(
                session,
                key=str(item.get("key") or ""),
                revision=item["revision"],
                seq=item["seq"],
                member_keys=mkeys,
            )
        remember_settled(
            session,
            ev_key,
            item["revision"],
            item["seq"],
            ok=(status == "passed"),
            check_key=str(item.get("key") or ""),
            member_keys=mkeys,
            label=str(item.get("label") or ""),
            prior=prior_snap,
            prior_chain_pass=prior_cp,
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
