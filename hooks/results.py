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
from hooks.transcript_tail import (
    NOT_EXECUTED_STATUSES,
    has_failure_after_step,
    lookup_evidence,
    lookup_result,
)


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


def _has_check_evidence(session: dict[str, Any]) -> bool:
    """判断会话是否已产生与检查目标关联的证据（普通命令如 pwd、git status 的调用/结算记录不计入）。

    - checks / pendingReconciles / evidenceLog 只会由检查命令写入，任一非空即视为已有证据；
    - calls 仅统计已锁定检查目标（ckey）的在途调用，保护已登记检查的启动目录；
    - settledCalls 仅统计关联了检查键（key）的结算摘要。
    """
    if (
        session.get("checks")
        or session.get("pendingReconciles")
        or session.get("evidenceLog")
        or session.get("evidenceFloor")
        or session.get("chainPasses")
    ):
        return True
    calls = session.get("calls")
    if isinstance(calls, dict) and any(
        isinstance(info, dict) and isinstance(info.get("ckey"), str) and info["ckey"]
        for info in calls.values()
    ):
        return True
    settled = session.get("settledCalls")
    if isinstance(settled, dict) and any(
        isinstance(info, dict) and isinstance(info.get("key"), str) and info["key"]
        for info in settled.values()
    ):
        return True
    return False


def ensure_scope_anchor(session: dict[str, Any], payload: dict[str, Any] | None) -> bool:
    """初始化或按来源分级升级会话执行目录锚点指纹（仅存单向指纹，不存原始路径）。

    - 来源为 workspacePaths（"ws"）的锚点永久锁定不漂移；
    - 仅由首次 cwd 建立的临时锚点（"cwd"），在尚无任何检查证据前遇到明确 workspacePaths 时自动升级为工作区根路径。
    """
    if not isinstance(payload, dict):
        return False
    existing = str(session.get("scopeAnchor") or "")
    source = str(session.get("scopeAnchorSource") or "")
    ws_paths = payload.get("workspacePaths")
    ws_root = ""
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if isinstance(item, str) and item.strip():
                ws_root = _norm_abs_dir(item)
                if ws_root:
                    break
    if existing:
        has_evidence = _has_check_evidence(session)
        if source == "cwd" and ws_root and not has_evidence:
            session["scopeAnchor"] = fingerprint(ws_root)
            session["scopeAnchorSource"] = "ws"
            return True
        if source == "" and ws_root and not has_evidence:
            # 旧版本会话只保存锚点指纹、未记录来源（可能来自首次子目录 cwd，也可能本来就是某工作区根）。
            # 若旧指纹匹配任一当前根，保持原根并锁定为 "ws"；否则旧指纹只是子目录，尚无检查证据前统一升格为工作区根。
            distinct_roots = {
                _norm_abs_dir(item) for item in ws_paths
                if isinstance(item, str) and item.strip() and _norm_abs_dir(item)
            } if isinstance(ws_paths, list) else set()
            root_fps = {fingerprint(r) for r in distinct_roots}
            if existing in root_fps:
                session["scopeAnchorSource"] = "ws"
                return True
            if distinct_roots:
                session["scopeAnchor"] = fingerprint(ws_root)
                session["scopeAnchorSource"] = "ws"
                return True
        return False
    if ws_root:
        session["scopeAnchor"] = fingerprint(ws_root)
        session["scopeAnchorSource"] = "ws"
        return True
    cwd_norm = _norm_abs_dir(payload.get("cwd"))
    if cwd_norm:
        session["scopeAnchor"] = fingerprint(cwd_norm)
        session["scopeAnchorSource"] = "cwd"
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


def _step_to_target(
    target: str, cur_dir: str, cur_rel: str, opaque_dir: str
) -> tuple[str, str, str]:
    """基于当前目录状态执行一次静态目标目录切换（供 cd、pushd 与 popd 原样相对路径求值共用）。"""
    target_norm = target.replace("\\", "/")
    if opaque_dir:
        if _is_abs_path(target) and cur_dir:
            return (_norm_abs_dir(target), ".", "")
        return (cur_dir, cur_rel, fingerprint(f"{opaque_dir}:{target_norm}"))
    if cur_dir:
        if _is_abs_path(target):
            return (_norm_abs_dir(target), ".", "")
        return (_norm_abs_dir(posixpath.join(cur_dir, target_norm)), ".", "")
    if _is_abs_path(target):
        return ("", ".", fingerprint(f"abs:{_norm_abs_dir(target)}"))
    return ("", posixpath.normpath(posixpath.join(cur_rel, target_norm)), "")


def _apply_dir_change(
    part: str,
    cur_dir: str,
    cur_rel: str,
    opaque_dir: str,
    dir_stack: list[tuple[Any, ...]],
) -> tuple[str, str, str]:
    """追踪单个 && 子命令（cd/pushd/popd）对执行目录的影响，无法静态解析时转入不透明范围。

    按 bash 目录栈真实语义：普通 pushd 压入切换前目录快照，pushd -n 原样保存目标路径待 popd 时相对届时 cwd 求值。
    """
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
        if no_cd:
            return cur_dir, cur_rel, opaque_dir
        kind = popped[0]
        if kind == "abs":
            return popped[1], popped[2], popped[3]
        if kind == "raw":
            return _step_to_target(popped[1], cur_dir, cur_rel, opaque_dir)
        return cur_dir, cur_rel, popped[1]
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

    if bad_opt or len(targets) != 1:
        tok = fingerprint(f"{opaque_dir}:{cur_dir or cur_rel}:{clean}")
        if prog == "pushd" and not no_cd:
            dir_stack.append(("abs", *prev_state))
        elif prog == "pushd":
            dir_stack.append(("opaque", tok))
        return cur_dir, cur_rel, tok
    target = targets[0]
    if (
        not target
        or target == "-"
        or target.startswith(("~", "$"))
        or any(ch in target for ch in ("$", "`", "*", "?", "[", "{"))
    ):
        tok = fingerprint(f"{opaque_dir}:{cur_dir or cur_rel}:{clean}")
        if prog == "pushd":
            if no_cd:
                # pushd -n 不切换当前目录，但弹出该不可静态解析项时转入不透明范围
                dir_stack.append(("opaque", tok))
                return prev_state
            dir_stack.append(("abs", *prev_state))
        return cur_dir, cur_rel, tok

    if prog == "pushd" and no_cd:
        # pushd -n 原样保存路径（含相对路径），不提前求值，当前工作目录不变
        dir_stack.append(("raw", target))
        return prev_state
    next_state = _step_to_target(target, cur_dir, cur_rel, opaque_dir)
    if prog == "pushd":
        dir_stack.append(("abs", *prev_state))
    return next_state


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
    dir_stack: list[tuple[Any, ...]] = []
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
        # 明确失败态下不采纳来自日志的矛盾退出码 0
        if code == 0 and "exitCode" not in payload and "exit_code" not in payload:
            code = None
    if code and not error:
        error = f"exit status {code}"
    if state in ("ERROR", "FAILED", "FAILURE") and not error:
        error = "tool execution failed"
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


def touch_recent_call(session: dict, key: str) -> None:
    """将调用键刷新到最近 128 个已终结调用去重窗口末尾，阻止冲突撤销/改判后旧成功回调重放为新执行。"""
    if not key:
        return
    recent = session.get("recentCalls")
    if not isinstance(recent, list):
        recent = session["recentCalls"] = []
    if key in recent:
        recent.remove(key)
    recent.append(key)
    if len(recent) > 128:
        del recent[:-128]


def step_event_key(step: int | None, cmd: str = "", cmd_hash: str = "") -> str:
    """生成 run_command 的步号+命令指纹伴生键，用于有 ID 与省略 ID 回调之间的统一幂等与取消阻断。"""
    if type(step) is not int:
        return ""
    ch = cmd_hash or (fingerprint(cmd.strip()) if cmd and cmd.strip() else "")
    if ch:
        return fingerprint(f"{step}:run_command:{ch}")
    return fingerprint(f"{step}:run_command")


def remember_cancelled_call(session: dict, key: str) -> None:
    """登记已取消、被硬拒绝或冲突改判失败的调用键（最多 256 条），不受普通成功调用滚动挤出，永久阻断迟到 DONE/0 重放。"""
    if not key:
        return
    cancelled = session.get("cancelledCalls")
    if not isinstance(cancelled, list):
        cancelled = session["cancelledCalls"] = []
    if key in cancelled:
        cancelled.remove(key)
    cancelled.append(key[:64])
    if len(cancelled) > 256:
        del cancelled[:-256]


def is_cancelled_call(session: dict, key: str) -> bool:
    """判断调用键是否已处于取消/硬拒绝/冲突改判终态。"""
    return bool(key and key in (session.get("cancelledCalls") or ()))


def _settled_calls(session: dict) -> dict[str, dict[str, Any]]:
    settled = session.get("settledCalls")
    if not isinstance(settled, dict):
        settled = session["settledCalls"] = {}
    return settled


def _settled_victim(session: dict, settled: dict[str, Any]) -> str:
    """结算摘要满载时选择淘汰项：优先淘汰无检查键/失败项，其次淘汰既不支撑当前检查行/组合通过也不在账本有效通过中的项。"""
    checks = session.get("checks") or {}
    chain_passes = session.get("chainPasses") or {}
    active_ledger_seqs = {
        (rec.get("rev"), rec.get("seq"))
        for rec in (session.get("evidenceLog") or [])
        if isinstance(rec, dict) and rec.get("status") == "passed" and not rec.get("cancelled")
    }

    def supports_active_pass(info: Any) -> bool:
        if not isinstance(info, dict) or info.get("ok") is not True or not info.get("key"):
            return False
        rev, seq = info.get("rev"), info.get("seq")
        cpass = chain_passes.get(info.get("key"))
        if isinstance(cpass, dict) and cpass.get("rev") == rev and cpass.get("seq") == seq:
            return True
        for k in [info.get("key"), *(info.get("members") or [])]:
            row = checks.get(k) if isinstance(k, str) else None
            if (isinstance(row, dict) and row.get("status") == "passed"
                    and row.get("seq") == seq and row.get("revision") == rev):
                return True
        return False

    for k, info in settled.items():
        if not isinstance(info, dict) or not info.get("key") or info.get("ok") is not True:
            return k
    for k, info in settled.items():
        if not supports_active_pass(info) and (info.get("rev"), info.get("seq")) not in active_ledger_seqs:
            return k
    for k, info in settled.items():
        if not supports_active_pass(info):
            return k
    return next(iter(settled))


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
    step: int | None = None,
) -> None:
    """登记已结算检查调用的脱敏结论摘要与检查键，供跨回合冲突终态回调撤销或改判（普通非检查命令不占用摘要表）。"""
    if not event_key or not check_key:
        return
    settled = _settled_calls(session)
    if event_key not in settled and len(settled) >= verification.MAX_EVIDENCE_FLOOR:
        settled.pop(_settled_victim(session, settled))
    item: dict[str, Any] = {
        "rev": revision,
        "seq": seq,
        "ok": bool(ok),
        "key": str(check_key)[:64],
        "members": [str(mk)[:64] for mk in member_keys[:32]],
        "label": command_label(label)[:120],
    }
    if type(step) is int:
        item["step"] = step
    settled[event_key] = item


def lookup_settled_call(session: dict, event_key: str) -> dict[str, Any] | None:
    """按调用键查找已结算摘要：先查检查摘要表、账本与水位，再回查普通命令结算流水 outcomeLog。"""
    if not event_key:
        return None
    hit = (session.get("settledCalls") or {}).get(event_key)
    if isinstance(hit, dict):
        return hit
    ev_hit = verification.find_evidence_by_event_key(session, event_key)
    if isinstance(ev_hit, dict):
        return ev_hit
    for rec in reversed(session.get("outcomeLog") or []):
        if isinstance(rec, dict) and rec.get("ekey") == event_key and type(rec.get("rev")) is int and type(rec.get("seq")) is int:
            return {
                "rev": rec["rev"],
                "seq": rec["seq"],
                "ok": bool(rec.get("ok")),
                "key": str(rec.get("ckey") or ""),
                "members": [str(mk) for mk in (rec.get("mkeys") or []) if isinstance(mk, str) and mk],
                "label": "",
            }
    return None


def lookup_conflict_target(
    session: dict,
    *,
    step: int | None,
    check_key: str,
    member_keys: list[str] | tuple[str, ...],
    label: str,
    event_key: str,
    has_call_id: bool,
    transcript_path: Path | None = None,
    allow_legacy_fallback: bool = True,
) -> dict[str, Any] | None:
    """按精确结果步号或旧会话兼容规则定位目标检查记录（供冲突撤销/改判与无 ID 重复回调幂等使用）。

    1. 精确 (step, check_key) 匹配：依次查 settledCalls、evidenceLog/evidenceFloor、outcomeLog；
       缺 callId 时直接命中（同时涵盖 ok=True 与 ok=False，阻断已失败调用省略 ID 重放成功）；
       带 callId 时要求原记录未绑定其他不同 ekey。
    2. 旧会话无 ekey/无 step 兼容（仅 allow_legacy_fallback=True 时启用）：
       - 带 callId 时定位同检查键下未认领且无 ekey 的旧版通过，多候选结合 transcript 失败时序消歧，不可消歧保守降级；
       - 缺 callId 时核对 step 冲突与 (checkSeq - seq) 后续步数上界，并结合 transcript 失败时序避免旧步号误撤最新通过。
    """
    if not check_key:
        return None
    # 1. 精确步号匹配
    if type(step) is int:
        for ev_k, info in (session.get("settledCalls") or {}).items():
            if (
                isinstance(info, dict)
                and info.get("key") == check_key
                and info.get("step") == step
                and (not has_call_id or ev_k == event_key)
            ):
                return {**info, "ekey": ev_k}
        ev_hit = verification.find_evidence_by_step(
            session,
            step=step,
            check_key=check_key,
            event_key=event_key,
            require_unclaimed_ekey=has_call_id,
        )
        if isinstance(ev_hit, dict):
            return ev_hit
        for rec in reversed(session.get("outcomeLog") or []):
            if (
                isinstance(rec, dict)
                and (not has_call_id or rec.get("ok") is True)
                and rec.get("step") == step
                and rec.get("ckey") == check_key
                and type(rec.get("rev")) is int
                and type(rec.get("seq")) is int
                and (not has_call_id or not verification.has_other_ekey_for_seq(session, rec["seq"], event_key))
            ):
                mkeys = [str(mk) for mk in (rec.get("mkeys") or []) if isinstance(mk, str) and mk] or list(member_keys)
                out: dict[str, Any] = {
                    "rev": rec["rev"],
                    "seq": rec["seq"],
                    "ok": bool(rec.get("ok")),
                    "key": check_key,
                    "members": mkeys,
                    "label": label,
                }
                if isinstance(rec.get("ekey"), str) and rec["ekey"]:
                    out["ekey"] = rec["ekey"]
                return out
    if not allow_legacy_fallback:
        return None
    # 2. 旧会话无 ekey / 无 step 兼容
    claimed = verification.claimed_steps(session)
    later_fail = has_failure_after_step(transcript_path, step)
    if has_call_id:
        # 若本次冲突回调步号严格晚于全部历史已结算步号，必属全新未执行调用，绝不误撤旧版已通过检查
        if type(step) is int and claimed and step > max(claimed):
            return None
        claimed_seqs = {
            (info["rev"], info["seq"])
            for ev_k, info in (session.get("settledCalls") or {}).items()
            if ev_k != event_key and isinstance(info, dict)
            and type(info.get("rev")) is int and type(info.get("seq")) is int
        }
        return verification.find_unclaimed_legacy_pass(
            session,
            check_key=check_key,
            member_keys=member_keys,
            label=label,
            event_key=event_key,
            claimed_seqs=claimed_seqs,
            has_later_failure=later_fail,
        )
    # 缺 callId 且历史未记录 step（含从 8168cf9/2bf9eaf 升级）：
    # 允许原记录带旧版 ekey（只要未明确绑定其他不同 step），同时用后续步数上界与日志失败时序排除旧步号误撤最新通过
    if type(step) is int and step in claimed:
        later_steps = sum(1 for s in claimed if s > step)
        ev_log = session.get("evidenceLog") or []
        ledger_full = bool(session.get("evidenceTruncated")) or len(ev_log) >= verification.MAX_EVIDENCE_LOG
        cur_seq = int(session.get("checkSeq") or 0)

        def _step_matches_seq(target_seq: int) -> bool:
            if verification.has_other_step_for_seq(session, target_seq, step):
                return False
            # 若同检查键在 target_seq 之前存在失败记录，且日志证明 step 之后有失败行，则 step 必早于该失败，绝非 target_seq
            has_prior_key_fail = any(
                isinstance(r, dict)
                and r.get("key") == check_key
                and r.get("status") == "failed"
                and not r.get("cancelled")
                and type(r.get("seq")) is int
                and r["seq"] < target_seq
                for r in ev_log
            )
            if has_prior_key_fail and later_fail is True:
                return False
            if later_steps == 0:
                return True
            if ledger_full:
                return False
            later_ev = sum(
                1 for r in ev_log
                if isinstance(r, dict) and type(r.get("seq")) is int and r["seq"] > target_seq
            )
            # 兼容 8168cf9/2bf9eaf：pwd 等普通命令也会递增 checkSeq 与 claimedSteps 但不写 evidenceLog
            max_later = max(later_ev, max(cur_seq - target_seq, 0))
            return later_steps <= max_later

        def _ekey_for_seq(target_seq: int) -> str:
            for r in reversed(ev_log):
                if isinstance(r, dict) and r.get("seq") == target_seq and isinstance(r.get("ekey"), str) and r["ekey"]:
                    return r["ekey"]
            for ev_k, info in (session.get("settledCalls") or {}).items():
                if isinstance(info, dict) and info.get("seq") == target_seq:
                    return ev_k
            return ""

        row = (session.get("checks") or {}).get(check_key)
        if (
            isinstance(row, dict)
            and row.get("status") == "passed"
            and type(row.get("revision")) is int
            and type(row.get("seq")) is int
            and row["seq"] > 0
            and _step_matches_seq(row["seq"])
        ):
            out = {
                "rev": row["revision"],
                "seq": row["seq"],
                "ok": True,
                "key": check_key,
                "members": list(member_keys),
                "label": str(row.get("name") or label),
            }
            orig_ek = _ekey_for_seq(row["seq"])
            if orig_ek:
                out["ekey"] = orig_ek
            return out
        cpass = (session.get("chainPasses") or {}).get(check_key)
        if (
            isinstance(cpass, dict)
            and type(cpass.get("rev")) is int
            and type(cpass.get("seq")) is int
            and cpass["seq"] > 0
            and _step_matches_seq(cpass["seq"])
        ):
            out = {
                "rev": cpass["rev"],
                "seq": cpass["seq"],
                "ok": True,
                "key": check_key,
                "members": list(member_keys),
                "label": label,
            }
            orig_ek = _ekey_for_seq(cpass["seq"])
            if orig_ek:
                out["ekey"] = orig_ek
            return out
    return None


def lookup_plain_by_step(
    session: dict,
    *,
    step: int | None,
    event_key: str,
    has_call_id: bool,
    cmd_hash: str = "",
) -> dict[str, Any] | None:
    """普通非检查命令按精确步号（及可选命令指纹）回查 outcomeLog 与 priorTurnOutcomes 既有结算记录（覆盖通过与失败，防省略 callId 重复计次或覆写）。"""
    if type(step) is not int:
        return None
    for bucket in (session.get("outcomeLog") or [], session.get("priorTurnOutcomes") or []):
        for rec in reversed(bucket):
            if (
                isinstance(rec, dict)
                and (not has_call_id or rec.get("ok") is True)
                and not rec.get("ckey")
                and rec.get("step") == step
                and type(rec.get("rev")) is int
                and type(rec.get("seq")) is int
            ):
                rec_hash = rec.get("cmdHash")
                if cmd_hash and isinstance(rec_hash, str) and rec_hash and rec_hash != cmd_hash:
                    continue
                ek = rec.get("ekey")
                if has_call_id and isinstance(ek, str) and ek and ek != event_key:
                    continue
                out: dict[str, Any] = {
                    "rev": rec["rev"],
                    "seq": rec["seq"],
                    "ok": bool(rec.get("ok")),
                    "key": "",
                    "members": [],
                    "label": "",
                }
                if isinstance(ek, str) and ek:
                    out["ekey"] = ek
                return out
    return None


def lookup_plain_conflict_by_step(
    session: dict,
    *,
    step: int | None,
    event_key: str,
    has_call_id: bool,
    cmd_hash: str = "",
) -> dict[str, Any] | None:
    """兼容封装：按步号回查普通非检查命令既有结算记录。"""
    return lookup_plain_by_step(
        session, step=step, event_key=event_key, has_call_id=has_call_id, cmd_hash=cmd_hash
    )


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


def revoke_passed_call(
    session: dict,
    config: dict | None,
    *,
    event_key: str,
    settled: dict[str, Any],
    cmd: str,
    remove_outcome: bool,
    step: int | None = None,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[str, list[str], str]:
    """当已认证通过的调用收到未执行终态回调时，标记账本取消并基于证据账本重算受影响检查项。"""
    revision, seq = settled["rev"], settled["seq"]
    check_key, member_keys, label = _resolve_settled_target(
        settled, cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    log = session.get("outcomeLog")
    if isinstance(log, list) and remove_outcome:
        log[:] = [rec for rec in log if rec.get("seq") != seq]
    verification.revoke_pass(
        session,
        check_key=check_key,
        member_keys=member_keys,
        revision=revision,
        seq=seq,
        label=label,
        event_key=event_key,
        config=config,
        ambiguous=bool(settled.get("ambiguous")),
    )
    touch_recent_call(session, event_key)
    remember_cancelled_call(session, event_key)
    eff_step = step if type(step) is int else (settled.get("step") if type(settled.get("step")) is int else None)
    s_key = step_event_key(eff_step, cmd=cmd)
    if s_key and s_key != event_key:
        remember_cancelled_call(session, s_key)
    orig_ekey = str(settled.get("ekey") or "")
    if orig_ekey and orig_ekey != event_key:
        touch_recent_call(session, orig_ekey)
        remember_cancelled_call(session, orig_ekey)
    if remove_outcome:
        _settled_calls(session).pop(event_key, None)
        if orig_ekey and orig_ekey != event_key:
            _settled_calls(session).pop(orig_ekey, None)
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
    """已认证通过的调用收到冲突明确失败回调时，在证据账本改写为失败并重算组合键与全部成员键。"""
    revision, seq = settled["rev"], settled["seq"]
    check_key, member_keys, label = _resolve_settled_target(
        settled, cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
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
        step=claimed_step,
    )
    touch_recent_call(session, event_key)
    remember_cancelled_call(session, event_key)
    eff_step = claimed_step if type(claimed_step) is int else (settled.get("step") if type(settled.get("step")) is int else None)
    s_key = step_event_key(eff_step, cmd=cmd)
    if s_key and s_key != event_key:
        remember_cancelled_call(session, s_key)
    orig_ekey = str(settled.get("ekey") or "")
    if orig_ekey and orig_ekey != event_key:
        touch_recent_call(session, orig_ekey)
        remember_cancelled_call(session, orig_ekey)
        remember_settled(
            session,
            orig_ekey,
            revision,
            seq,
            ok=False,
            check_key=check_key,
            member_keys=member_keys,
            label=label,
            step=claimed_step,
        )
    if check_key:
        verification.apply_settled_failure(
            session,
            key=check_key,
            label=label,
            revision=revision,
            seq=seq,
            code=code,
            member_keys=member_keys,
            replace_pass=True,
            event_key=event_key,
            result_step=claimed_step,
            config=config,
        )
    if check_key or not readonly:
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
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
            step=claimed_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
        )


MAX_PENDING_PLAIN = 16
MAX_PLAIN_CALL_ORDER = 64
MAX_PRIOR_OUTCOMES = 16


def _plain_order(session: dict) -> dict[str, dict[str, Any]]:
    order = session.get("plainCallOrder")
    if not isinstance(order, dict):
        order = session["plainCallOrder"] = {}
    return order


def register_plain_call(
    session: dict, event_key: str, *, step: int | None = None, cmd_hash: str = ""
) -> bool:
    """在 PreToolUse 阶段为非只读普通命令提前分配执行序号 seq，独立于 calls 与检查表防同批乱序误熔断。"""
    if not event_key:
        return False
    order = _plain_order(session)
    if event_key in order:
        changed = False
        if type(step) is int and type(order[event_key].get("step")) is not int:
            order[event_key]["step"] = step
            changed = True
        if cmd_hash and not order[event_key].get("cmdHash"):
            order[event_key]["cmdHash"] = str(cmd_hash)[:64]
            changed = True
        return changed
    if len(order) >= MAX_PLAIN_CALL_ORDER:
        oldest = min(order.items(), key=lambda kv: kv[1].get("seq", 0))[0]
        order.pop(oldest, None)
    ent: dict[str, Any] = {
        "rev": int(session.get("revision") or 0),
        "seq": verification.next_seq(session),
    }
    if type(step) is int:
        ent["step"] = step
    if cmd_hash:
        ent["cmdHash"] = str(cmd_hash)[:64]
    order[event_key] = ent
    return True


def pop_plain_call(
    session: dict,
    event_key: str,
    *,
    step: int | None = None,
    cmd_hash: str = "",
    has_call_id: bool = True,
) -> dict[str, Any] | None:
    """取出并移除 PreToolUse 为普通命令预分配的执行顺序记录（省略 callId 时支持按 step + cmdHash 兜底匹配）。"""
    order = _plain_order(session)
    if event_key:
        ent = order.pop(event_key, None)
        if isinstance(ent, dict):
            return ent
    if not has_call_id and type(step) is int:
        for pk, pv in list(order.items()):
            if (
                isinstance(pv, dict)
                and pv.get("step") == step
                and (not cmd_hash or not pv.get("cmdHash") or pv.get("cmdHash") == cmd_hash)
            ):
                return order.pop(pk, None)
    return None


def _plain_queue(session: dict) -> list[dict[str, Any]]:
    queue = session.get("pendingPlainOutcomes")
    if not isinstance(queue, list):
        queue = session["pendingPlainOutcomes"] = []
    return queue


def _plain_matches(
    item: dict[str, Any], *, call_id: str = "", event_key: str = "", step: int | None = None
) -> bool:
    if event_key and item.get("eventKey") == event_key:
        return True
    if call_id and item.get("callId") == call_id:
        return True
    if not call_id and type(step) is int and item.get("step") == step:
        return True
    return False


def find_plain_pending(
    session: dict, *, call_id: str = "", event_key: str = "", step: int | None = None
) -> dict[str, Any] | None:
    """在独立普通命令待回填队列中查找匹配调用（不触碰检查队列与 calls 表）。"""
    for item in _plain_queue(session):
        if isinstance(item, dict) and _plain_matches(item, call_id=call_id, event_key=event_key, step=step):
            return item
    return None


def pop_plain_pending(
    session: dict, *, call_id: str = "", event_key: str = "", step: int | None = None
) -> dict[str, Any] | None:
    """弹出并归还匹配中的普通命令待回填记录，供显式终态回调复用其原序号防重复计次。"""
    queue = _plain_queue(session)
    for idx, item in enumerate(queue):
        if isinstance(item, dict) and _plain_matches(item, call_id=call_id, event_key=event_key, step=step):
            return queue.pop(idx)
    return None


def enqueue_plain_pending(
    session: dict,
    *,
    seq: int,
    revision: int,
    label: str,
    step: int | None = None,
    call_id: str = "",
    event_key: str = "",
    dirty: bool = False,
    cmd_hash: str = "",
) -> None:
    """登记结果未确认的非只读普通命令（须具备精确 step 或 callId），独立于检查队列静默 FIFO 淘汰。"""
    if type(step) is not int and not call_id:
        return
    queue = _plain_queue(session)
    for item in queue:
        if isinstance(item, dict) and _plain_matches(item, call_id=call_id, event_key=event_key, step=step):
            if type(step) is int and type(item.get("step")) is not int:
                item["step"] = step
            if event_key and not item.get("eventKey"):
                item["eventKey"] = str(event_key)[:64]
            if cmd_hash and not item.get("cmdHash"):
                item["cmdHash"] = str(cmd_hash)[:64]
            return
    entry: dict[str, Any] = {
        "seq": seq,
        "rev": revision,
        "label": command_label(label)[:120],
        "dirty": bool(dirty),
    }
    if type(step) is int:
        entry["step"] = step
    if call_id:
        entry["callId"] = str(call_id)[:64]
    if event_key:
        entry["eventKey"] = str(event_key)[:64]
    if cmd_hash:
        entry["cmdHash"] = str(cmd_hash)[:64]
    queue.append(entry)
    if len(queue) > MAX_PENDING_PLAIN:
        del queue[:-MAX_PENDING_PLAIN]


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
    used_step = claimed_step if type(claimed_step) is int else step
    if status in ("passed", "failed"):
        # 即时结算时同步登记已消耗的结果行步号，防止后续调用重复认领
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
                step=used_step,
            )
        verification.apply_settled_failure(
            session,
            key=open_key,
            label=open_label,
            revision=revision,
            seq=seq,
            code=code,
            event_key=event_key,
            result_step=used_step,
            config=config,
        )
    else:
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
                step=used_step,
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
                step=used_step,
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
            step=used_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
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
            step=used_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
        )
    elif (
        not parts
        and not settled_via_fallback
        and not error
        and not readonly
        and not has_masked_exit_code(cmd)
        and status == "unknown"
        and (type(used_step) is int or bool(call_id))
    ):
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        enqueue_plain_pending(
            session,
            seq=seq,
            revision=revision,
            label=command_label(cmd),
            step=used_step,
            call_id=call_id,
            event_key=event_key,
            dirty=dirty,
            cmd_hash=cmd_hash,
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


def replay_outcomes(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    log: list[dict[str, Any]],
    *,
    allow_untrip: bool = False,
) -> bool:
    """公开重放入口，供晚落盘新回合回溯保留该回合后续失败记录时重算计数与熔断状态。"""
    return _replay_outcomes(session, config, log, allow_untrip=allow_untrip)


def outcomes_would_trip(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    outcomes: list[dict[str, Any]],
) -> bool:
    """在独立临时副本上重放给定脱敏失败流水，只读判定该子集是否独自触发熔断（区分真实旧轮熔断与跨轮混算）。"""
    if not outcomes or config is None or breaker_mode(config) == "off":
        return False
    ordered = sorted((rec for rec in outcomes if isinstance(rec, dict) and type(rec.get("seq")) is int), key=lambda r: r["seq"])
    if not ordered:
        return False
    sim: dict[str, Any] = {
        "requiredChecks": session.get("requiredChecks") or {},
        "checksOverflow": bool(session.get("checksOverflow")),
        "circuitBreakerTripped": False,
        "breakerAskTriggered": False,
        "breakerPrompted": False,
        "pendingBreakerUnlockCallIds": [],
    }
    _replay_outcomes(sim, config, ordered, allow_untrip=True)
    return bool(sim.get("circuitBreakerTripped"))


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
    step: int | None = None,
    event_key: str = "",
    cmd_hash: str = "",
) -> None:
    """即时结果与延迟回填共用的失败/通过统计入口。

    记录脱敏结算流水 outcomeLog 并按 seq 顺序重放，使任意到达顺序、集中回填或
    混合回调都得到与逐条即时返回一致的失败计数与熔断结论；明确早于当前已确认
    回合边界（turnStartStep / turnStartSeq）的旧轮迟到结果仅记入 priorTurnOutcomes
    独立检测旧轮真实熔断，绝不混入本轮 outcomeLog 造成误熔断。
    """
    if ok:
        entry: dict[str, Any] = {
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
    if type(step) is int:
        entry["step"] = step
    if event_key:
        entry["ekey"] = str(event_key)[:64]
    if cmd_hash:
        entry["cmdHash"] = str(cmd_hash)[:64]

    # 跨回合分账：已确认新回合（非歧义待确认）后才到达的旧轮结果不进入本回合计数，仅独立核验旧轮是否独自触发真实熔断
    if not session.get("turnPendingConfirm"):
        turn_step = session.get("turnStartStep")
        turn_seq = int(session.get("turnStartSeq") or 0)
        is_pre_turn = (
            (type(turn_step) is int and type(step) is int and step <= turn_step)
            or (type(step) is not int and turn_seq > 0 and seq <= turn_seq)
            or (type(turn_step) is not int and turn_seq > 0 and seq <= turn_seq)
        )
        if is_pre_turn:
            prior = session.get("priorTurnOutcomes")
            if not isinstance(prior, list):
                prior = session["priorTurnOutcomes"] = []
            prior[:] = [rec for rec in prior if rec.get("seq") != seq]
            prior.append(entry)
            prior.sort(key=lambda rec: rec["seq"])
            if len(prior) > MAX_PRIOR_OUTCOMES:
                del prior[:-MAX_PRIOR_OUTCOMES]
            if not session.get("circuitBreakerTripped") and outcomes_would_trip(session, config, prior):
                session["circuitBreakerTripped"] = True
                session["breakerAskTriggered"] = False
                session["breakerPrompted"] = False
                session["pendingBreakerUnlockCallIds"] = []
            return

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
    has_checks = verification.has_pending_checks(session)
    has_plain = bool(update_failures and session.get("pendingPlainOutcomes"))
    if not path or (not has_checks and not has_plain):
        return False
    changed = False
    if has_checks:
        queue = session["pendingReconciles"]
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
                ev_key = _item_event_key(item)
                close_call(session, ev_key)
                remember_cancelled_call(session, ev_key)
                s_key = step_event_key(item.get("step"), cmd_hash=str(item.get("cmdHash") or ""))
                if s_key and s_key != ev_key:
                    remember_cancelled_call(session, s_key)
                verification.cancel_pending_call(
                    session,
                    check_key=str(item.get("key") or ""),
                    member_keys=[m[0] for m in (item.get("members") or [])],
                    revision=item["revision"],
                    seq=item["seq"],
                    config=config,
                )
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
            item_step = item.get("step") if type(item.get("step")) is int else None
            verification.remember_claim(session, item_step)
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
                step=item_step,
            )
            verification.settle(session, item, status, code, config, event_key=ev_key)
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
                    step=item_step,
                    event_key=ev_key,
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
                    step=item_step,
                    event_key=ev_key,
                )
    if has_plain:
        plain_queue = _plain_queue(session)
        settled_ekeys = {
            str(rec.get("ekey") or "")
            for rec in (session.get("outcomeLog") or [])
            if isinstance(rec, dict) and rec.get("ekey")
        }
        for item in sorted(list(plain_queue), key=lambda it: it["seq"]):
            if item not in plain_queue:
                continue
            ev_key = _item_event_key(item)
            if ev_key and (is_cancelled_call(session, ev_key) or ev_key in settled_ekeys):
                plain_queue.remove(item)
                changed = True
                continue
            own_step = item.get("step") if type(item.get("step")) is int else None
            err, code, matched = lookup_evidence(
                path,
                own_step,
                str(item.get("callId") or ""),
            )
            if type(matched) is int and matched != own_step:
                item["step"] = matched
                own_step = matched
                changed = True
            if failure_tracker.cancelled(err):
                plain_queue.remove(item)
                if ev_key:
                    touch_recent_call(session, ev_key)
                    remember_cancelled_call(session, ev_key)
                s_key = step_event_key(own_step, cmd_hash=str(item.get("cmdHash") or ""))
                if s_key and s_key != ev_key:
                    remember_cancelled_call(session, s_key)
                session["pauseRetries"] = True
                changed = True
                continue
            if err or (code is not None and code != 0):
                status = "failed"
            elif code == 0:
                status = "passed"
            else:
                continue
            plain_queue.remove(item)
            if ev_key:
                touch_recent_call(session, ev_key)
                settled_ekeys.add(ev_key)
            account_outcome(
                session,
                config,
                seq=item["seq"],
                revision=item["rev"],
                ok=(status == "passed"),
                command=str(item.get("label") or ""),
                error=(err or f"exit status {code}") if status == "failed" else "",
                test=False,
                dirty=bool(item.get("dirty")) if status == "failed" else False,
                check_key="",
                member_keys=(),
                step=own_step,
                event_key=ev_key,
                cmd_hash=str(item.get("cmdHash") or ""),
            )
            changed = True
    return changed
