"""Adapt Antigravity tool lifecycle events to the offline verification model."""
from __future__ import annotations

import os
import posixpath
import re
import shlex
import stat
from pathlib import Path
from typing import Any

from core import failure_tracker, verification
from core.redaction import command_label, fingerprint, safe_project_label, safe_project_name
from hooks.guards import _strip_env_prefix, is_test_or_verify_command, has_masked_exit_code
from hooks.transcript_tail import (
    FALLBACK_TAIL_READ_BYTES,
    NOT_EXECUTED_STATUSES,
    TAIL_READ_BYTES,
    _evaluate_integrity_from_stat,
    _probe_official_transcript_stat,
    has_failure_after_step,
    inspect_call_in_transcript,
    inspect_step_results_window,
    is_safe_official_transcript_path,
    is_trusted_transcript_against_anchors,
    lookup_evidence,
    lookup_orphan_command_cancellation,
    lookup_planner_step_bounds,
    lookup_result,
    lookup_settled_call_conflicts,
    lookup_step_call_id,
)


_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _is_abs_path(path_str: str) -> bool:
    return os.path.isabs(path_str) or bool(_WIN_ABS_RE.match(path_str))


def has_explicit_exec_dir(args: dict[str, Any] | None) -> bool:
    """判断工具调用参数是否显式指定了执行目录（Cwd/WorkingDirectory），用于区分显式目录与回退 payload.cwd。"""
    if not isinstance(args, dict):
        return False
    for key in ("Cwd", "cwd", "WorkingDirectory", "workingDirectory"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            return True
    return False


def dir_fingerprint(exec_dir: str) -> str:
    """计算规范化执行目录的单向脱敏指纹（不落盘原始路径）。"""
    norm = _norm_abs_dir(exec_dir)
    return fingerprint(norm) if norm else ""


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


def resolve_scope_anchor(session: dict[str, Any] | None, payload: dict[str, Any] | None) -> tuple[str, str]:
    """无副作用推算会话执行目录锚点指纹与来源（供锁外预览与锁内落盘共享同一升格与锁定规则）。"""
    existing = str(session.get("scopeAnchor") or "") if isinstance(session, dict) else ""
    source = str(session.get("scopeAnchorSource") or "") if isinstance(session, dict) else ""
    if not isinstance(payload, dict):
        return existing, source
    ws_paths = payload.get("workspacePaths")
    ws_root = ""
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if isinstance(item, str) and item.strip():
                ws_root = _norm_abs_dir(item)
                if ws_root:
                    break
    if existing:
        has_evidence = _has_check_evidence(session) if isinstance(session, dict) else False
        if source == "cwd" and ws_root and not has_evidence:
            return fingerprint(ws_root), "ws"
        if source == "" and ws_root and not has_evidence:
            # 旧版本会话只保存锚点指纹、未记录来源（可能来自首次子目录 cwd，也可能本来就是某工作区根）。
            # 若旧指纹匹配任一当前根，保持原根并锁定为 "ws"；否则旧指纹只是子目录，尚无检查证据前统一升格为工作区根。
            distinct_roots = (
                {
                    _norm_abs_dir(item)
                    for item in ws_paths
                    if isinstance(item, str) and item.strip() and _norm_abs_dir(item)
                }
                if isinstance(ws_paths, list)
                else set()
            )
            root_fps = {fingerprint(r) for r in distinct_roots}
            if existing in root_fps:
                return existing, "ws"
            if distinct_roots:
                return fingerprint(ws_root), "ws"
        return existing, source
    if ws_root:
        return fingerprint(ws_root), "ws"
    cwd_norm = _norm_abs_dir(payload.get("cwd"))
    if cwd_norm:
        return fingerprint(cwd_norm), "cwd"
    return "", ""


def ensure_scope_anchor(session: dict[str, Any], payload: dict[str, Any] | None) -> bool:
    """初始化或按来源分级升级会话执行目录锚点指纹（仅存单向指纹，不存原始路径）。

    - 来源为 workspacePaths（"ws"）的锚点永久锁定不漂移；
    - 仅由首次 cwd 建立的临时锚点（"cwd"），在尚无任何检查证据前遇到明确 workspacePaths 时自动升级为工作区根路径。
    """
    if not isinstance(payload, dict):
        return False
    existing = str(session.get("scopeAnchor") or "")
    source = str(session.get("scopeAnchorSource") or "")
    next_anchor, next_source = resolve_scope_anchor(session, payload)
    if not next_anchor or (next_anchor == existing and next_source == source):
        return False
    session["scopeAnchor"] = next_anchor
    session["scopeAnchorSource"] = next_source
    return True


def _project_name_from_dir(norm_dir: str) -> str:
    """从规范化目录路径提取脱敏项目基名（主目录映射为 ~，根路径返回空）。"""
    if not norm_dir or norm_dir == "/":
        return ""
    try:
        home_norm = _norm_abs_dir(str(Path.home()))
    except OSError:
        home_norm = ""
    if home_norm and norm_dir == home_norm:
        return "~"
    base = posixpath.basename(norm_dir.rstrip("/"))
    return safe_project_name(base)


def _find_git_root_project_name(norm_dir: str) -> str:
    """仅当目录本地存在时，向上有限层查找最近 .git 仓库名（排除根与主目录）。"""
    if not norm_dir or not os.path.isabs(norm_dir):
        return ""
    try:
        cur = Path(norm_dir)
        if not cur.exists():
            return ""
        home_path = Path.home().resolve()
    except OSError:
        return ""
    for _ in range(7):
        if cur == cur.parent or cur == home_path:
            break
        try:
            if (cur / ".git").exists():
                return safe_project_name(cur.name)
        except OSError:
            break
        cur = cur.parent
    return ""


def extract_project_name(payload: dict[str, Any] | None) -> tuple[str, str]:
    """从 Hook payload 提取脱敏项目标签与来源（'ws' 优先于 'cwd'，绝不保存完整绝对路径）。"""
    if not isinstance(payload, dict):
        return "", ""
    ws_paths = payload.get("workspacePaths")
    ws_names: list[str] = []
    seen: set[str] = set()
    if isinstance(ws_paths, list):
        for item in ws_paths:
            if not isinstance(item, str) or not item.strip():
                continue
            norm = _norm_abs_dir(item)
            name = _project_name_from_dir(norm)
            if name and name not in seen:
                seen.add(name)
                ws_names.append(name)
    if ws_names:
        label = ws_names[0] if len(ws_names) == 1 else f"{ws_names[0]} +{len(ws_names) - 1}"
        return safe_project_label(label), "ws"

    cwd_norm = _norm_abs_dir(payload.get("cwd"))
    if cwd_norm:
        name = _find_git_root_project_name(cwd_norm) or _project_name_from_dir(cwd_norm)
        if name:
            return safe_project_label(name), "cwd"
    return "", ""


def ensure_project_name(session: dict[str, Any], payload: dict[str, Any] | None) -> bool:
    """按来源优先级记录或升级会话的脱敏项目短名（ws 可覆盖 cwd/空值，cwd 仅在空值时补齐）。"""
    name, source = extract_project_name(payload)
    if not name:
        return False
    existing = str(session.get("projectName") or "")
    if source == "ws":
        if existing != name:
            session["projectName"] = name
            return True
        return False
    if source == "cwd" and not existing:
        session["projectName"] = name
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
        joined = " && ".join(all_parts) if len(all_parts) > 1 else ""
        # 整条含目录/环境前置段的自定义脚本链若精确命中必需检查，整体记为单条可靠检查（保持目录作用域隔离）
        if joined and joined in required:
            open_key, open_label = _scoped(joined, init_tok)
            return open_key, open_label, [], all_parts, [joined], True
        # 仅在项目根（无子目录切换且未偏离工作区锚点）被动识别与本地清单精确匹配的检查命令；
        # 绝不拆链、绝不跨目录、绝不放宽 is_lock_safe_command 或任何执行权限。
        final_tok = _dir_scope_token(cur_dir, cur_rel, opaque_dir, anchor_fp)
        in_project_root = (
            bool(anchor_fp)
            and not init_tok
            and not final_tok
            and (not init_dir or fingerprint(init_dir) == anchor_fp)
        )
        if in_project_root:
            exact_cmd = joined if len(all_parts) > 1 else all_parts[0]
            exact_sem = verification.semantic_identity(exact_cmd) if len(all_parts) == 1 else ""
            manifest_cmds = verification.delivery_manifest_commands(config)
            matched_manifest = ""
            for m_cmd in manifest_cmds:
                if has_masked_exit_code(m_cmd):
                    continue
                if exact_cmd == m_cmd:
                    matched_manifest = m_cmd
                    break
                if (
                    exact_sem
                    and len(all_parts) == 1
                    and len(verification.split_chain(m_cmd)) == 1
                    and verification.semantic_identity(m_cmd) == exact_sem
                ):
                    matched_manifest = m_cmd
                    break
            if matched_manifest:
                open_key, open_label = _scoped(matched_manifest, "")
                return open_key, open_label, [], all_parts, [matched_manifest], True
        return "", command_label(cmd), [], [], [], True
    if len(all_parts) > 1:
        open_cmd = " && ".join(all_parts)
        open_key, open_label = _scoped(open_cmd, init_tok)
        return open_key, open_label, member_pairs, all_parts, members, True
    open_key, open_label = member_pairs[0]
    return open_key, open_label, [], all_parts, members, True


def command_scope(
    cmd: str,
    config: dict,
    *,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[list[str], list[str], bool]:
    """拆分命令的完整规范化执行范围（保留 cd 等前置/后置子命令）与其中可识别的检查成员。"""
    _, _, _, scope, members, reliable = resolve_command_targets(
        cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    return scope, members, reliable


def check_parts(
    cmd: str,
    config: dict,
    *,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[list[str], bool]:
    _, members, reliable = command_scope(cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp)
    return members, reliable


IN_PROGRESS = frozenset({"RUNNING", "PENDING", "IN_PROGRESS", "QUEUED"})
NOT_EXECUTED = NOT_EXECUTED_STATUSES
# 仅锚定官方 PostToolUse.result 头部（可选 Duration 前缀），防止命令输出正文伪造退出码 0
_RESULT_HEAD_EXIT_RE = re.compile(
    r"^(?:Duration:\s*[^\r\n]+\r?\n)?Command exited with code (-?\d{1,9})\.(?:\r?\n|$)"
)


def extract_result_exit_code(payload: dict[str, Any] | None) -> int | None:
    """从 PostToolUse 载荷优先读取显式 exitCode，否则解析官方标准 result 头部的退出码。"""
    if not isinstance(payload, dict):
        return None
    raw_code = payload.get("exitCode", payload.get("exit_code"))
    if type(raw_code) is int:
        return raw_code
    raw_result = payload.get("result")
    if isinstance(raw_result, str) and raw_result:
        match = _RESULT_HEAD_EXIT_RE.match(raw_result)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
    return None


def host_status(payload: dict) -> str:
    return str(payload.get("status") or "").strip().upper()


def _is_untrusted_tx_for_outcome(
    path: Path | None,
    tx_pos: dict[str, Any] | None,
    *,
    max_bytes: int = TAIL_READ_BYTES,
) -> bool:
    """在 outcome_with_step 读取日志证据前校验双官方名、symlink、替换 inode/缩小与读窗缺口。"""
    if path is None:
        return True
    _, untrusted, _ = _check_tx_pos_integrity(
        path,
        tx_pos,
        used_fallback=False,
        base_max_bytes=max_bytes,
    )
    return untrusted


def outcome_with_step(
    payload: dict,
    path: Path | None,
    call_id: str,
    cmd: str = "",
    *,
    tx_pos: dict[str, Any] | None = None,
) -> tuple[str, int | None, str, int | None]:
    """解析宿主回调结果，同时返回本次实际消耗的结果行步号供即时认领。"""
    state = host_status(payload)
    step = payload.get("stepIdx", payload.get("step_idx"))
    step_int = step if type(step) is int else None
    if state in NOT_EXECUTED:
        return "", None, "unknown", step_int
    error = str(payload.get("error") or "").strip()
    explicit_code = extract_result_exit_code(payload)
    code = explicit_code
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    matched_step = step_int
    tx_trusted = bool(path and not _is_untrusted_tx_for_outcome(path, tx_pos))
    if not error and code is None and tx_trusted and path is not None:
        # 仅在传入 stepIdx 时尝试用命令指纹对齐 PLANNER_RESPONSE 步号，避免未落盘时误中历史步骤
        lookup_hash = cmd_hash if step_int is not None else ""
        error, code, found_step = lookup_evidence(path, step_int, call_id, cmd_hash=lookup_hash)
        if type(found_step) is int:
            matched_step = found_step
    if state in ("ERROR", "FAILED", "FAILURE"):
        # 明确失败态下不采纳来自日志的矛盾退出码 0
        if code == 0 and explicit_code is None:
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
    if code is None:
        return "", None, "unknown", matched_step
    if state in IN_PROGRESS or state in NOT_EXECUTED or (
        state not in ("", "OK", "SUCCESS", "SUCCEEDED", "COMPLETED", "DONE")
    ):
        return "", None, "unknown", matched_step
    # 直接回调声明通过（exitCode=0）时，若可定位可信同调用日志，必须核查日志是否已落盘矛盾失败或取消终态（明确失败优先）
    if code == 0 and tx_trusted and path is not None and (call_id or step_int is not None):
        lookup_hash = cmd_hash if step_int is not None else ""
        tx_err, tx_code, tx_step = lookup_evidence(path, step_int, call_id, cmd_hash=lookup_hash)
        if type(tx_step) is int and matched_step is None:
            matched_step = tx_step
        if failure_tracker.cancelled(tx_err) or (
            tx_err and tx_err.startswith("Tool not executed")
        ):
            return tx_err, None, "unknown", matched_step
        if tx_err or (tx_code is not None and tx_code != 0):
            fail_err = tx_err or f"exit status {tx_code}"
            fail_code = tx_code
            if fail_code is None:
                m_tx = re.search(r"(?:exit status|exited with code|exit code)\s+(-?\d+)", fail_err, re.I)
                if m_tx:
                    fail_code = int(m_tx[1])
            return fail_err, fail_code, "failed", matched_step
    return "", code, "passed", matched_step


def outcome(
    payload: dict, path: Path | None, call_id: str, cmd: str = ""
) -> tuple[str, int | None, str]:
    """解析宿主回调结果：缺少明确退出码 0 时一律返回 unknown，不再默认通过。"""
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


def _pending_identity_unverified(session: dict, key: str, call_id: str = "") -> bool:
    """检查待对账队列中匹配调用身份的条目是否带有 unverifiedLaunch 标记（任一命中即保守返回 True）。"""
    for it in session.get("pendingReconciles") or []:
        if not isinstance(it, dict):
            continue
        if (key and _item_event_key(it) == key) or (call_id and str(it.get("callId") or "") == call_id):
            if it.get("unverifiedLaunch") is True:
                return True
    return False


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


def has_preregistered_open_call(session: dict, event_key: str, call_id: str = "") -> bool:
    """判断给定检查调用是否具备来自 PreToolUse（非 unverifiedRev/unverifiedLaunch）的真实预登记启动序号。"""
    if not event_key and not call_id:
        return False
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict):
            if info.get("unverifiedRev") is True or info.get("unverifiedLaunch") is True:
                return False
            for it in session.get("pendingReconciles") or ():
                if not isinstance(it, dict):
                    continue
                if (_item_event_key(it) == event_key) or (call_id and str(it.get("callId") or "") == call_id):
                    if it.get("unverifiedLaunch") is True:
                        return False
            return True
    matched_pending = False
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (call_id and str(it.get("callId") or "") == call_id):
            if it.get("unverifiedLaunch") is True:
                return False
            matched_pending = True
    return matched_pending


def has_plain_call(session: dict, event_key: str, *, call_id: str = "") -> bool:
    """判断给定非检查调用是否已有独立的 PreToolUse 顺序占位或待回填记录。"""
    if event_key and event_key in _plain_order(session):
        return True
    if not event_key and not call_id:
        return False
    for item in _plain_queue(session):
        if not isinstance(item, dict):
            continue
        if (event_key and item.get("eventKey") == event_key) or (call_id and item.get("callId") == call_id):
            return True
    return False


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


def lookup_open_dir_fp(session: dict, event_key: str, call_id: str = "") -> str:
    """还原已登记在途检查调用锁定的启动目录指纹，防止 PostToolUse 省略 args.Cwd 时回退到当前 cwd。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and isinstance(info.get("dirFp"), str) and info["dirFp"]:
            return info["dirFp"]
    for it in session.get("pendingReconciles") or []:
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            dfp = it.get("dirFp")
            if isinstance(dfp, str) and dfp:
                return dfp
    return ""


def lookup_open_sub(session: dict, event_key: str, call_id: str = "") -> int:
    """还原已登记在途检查调用的子序号 sub（缺省为 0）。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and type(info.get("sub")) is int and info["sub"] > 0:
            return info["sub"]
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if type(it.get("sub")) is int and it["sub"] > 0:
                return it["sub"]
    return 0


def lookup_open_from_anon(session: dict, event_key: str, call_id: str = "") -> bool:
    """判断在途检查调用是否由匿名 PreToolUse 槽位回绑/派生而来。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and (info.get("fromAnon") is True or info.get("anon") is True):
            return True
    return False


def lookup_open_start_tree(session: dict, event_key: str, call_id: str = "") -> dict[str, Any] | None:
    """还原已登记在途检查调用启动时记录的工作树脱敏摘要。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and isinstance(info.get("startTree"), dict) and info["startTree"]:
            return dict(info["startTree"])
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if isinstance(it.get("startTree"), dict) and it["startTree"]:
                return dict(it["startTree"])
    return None


def lookup_open_plan_binding(session: dict, event_key: str, call_id: str = "") -> tuple[bool, str]:
    """区分「启动时已显式绑定（含空串无计划）」与「未知未记录」的 planId。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and (info.get("planBound") is True or (isinstance(info.get("planId"), str) and info["planId"].strip())):
            return True, str(info.get("planId") or "").strip()[:32]
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if it.get("planBound") is True or (isinstance(it.get("planId"), str) and it["planId"].strip()):
                return True, str(it.get("planId") or "").strip()[:32]
    return False, ""


def lookup_open_plan_id(session: dict, event_key: str, call_id: str = "") -> str:
    """还原已登记在途检查调用启动时绑定的 planId（避免运行中切换计划污染旧执行归属）。"""
    bound, plan_id = lookup_open_plan_binding(session, event_key, call_id)
    return plan_id if bound else ""


def lookup_open_build_identity(session: dict, event_key: str, call_id: str = "") -> dict[str, Any] | None:
    """还原已登记在途检查调用启动时绑定的 buildIdentity（避免跨同版本升级误归因给新构建）。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and isinstance(info.get("buildIdentity"), dict) and info["buildIdentity"]:
            return dict(info["buildIdentity"])
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if isinstance(it.get("buildIdentity"), dict) and it["buildIdentity"]:
                return dict(it["buildIdentity"])
    return None


def lookup_open_tx_pos(session: dict, event_key: str, call_id: str = "") -> dict[str, int] | None:
    """还原已登记在途调用（检查或普通命令）启动时记录的 transcript 位置快照。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and isinstance(info.get("txPos"), dict) and info["txPos"]:
            return dict(info["txPos"])
        p_info = _plain_order(session).get(event_key)
        if isinstance(p_info, dict) and isinstance(p_info.get("txPos"), dict) and p_info["txPos"]:
            return dict(p_info["txPos"])
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if isinstance(it.get("txPos"), dict) and it["txPos"]:
                return dict(it["txPos"])
    for it in _plain_queue(session):
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            if isinstance(it.get("txPos"), dict) and it["txPos"]:
                return dict(it["txPos"])
    return None


def lookup_settled_tx_pos(session: dict | None, event_key: str) -> dict[str, int] | None:
    """读取已结算调用记录中保留的启动 transcript 位置快照。"""
    if not isinstance(session, dict) or not event_key:
        return None
    hit = (session.get("settledCalls") or {}).get(event_key)
    if isinstance(hit, dict) and isinstance(hit.get("txPos"), dict):
        clean = _clean_local_tx_pos(hit["txPos"])
        return clean or None
    return None


def collect_tx_anchors(
    session: dict | None,
    *,
    steps: set[int] | tuple[int, ...] = (),
    cmd_hash: str = "",
    check_key: str = "",
    event_key: str = "",
    current_rev_only: bool = False,
) -> list[dict[str, int]]:
    """收集会话中匹配的可用本地 transcript 位置锚点（去重且仅保留合法非负整型字段）。"""
    if not isinstance(session, dict):
        return []
    cur_rev = session.get("revision")
    step_set = {s for s in steps if type(s) is int}
    has_filter = bool(step_set or cmd_hash or check_key or event_key)
    out: list[dict[str, int]] = []
    seen: set[tuple[tuple[str, int], ...]] = set()

    def _add(raw_pos: Any) -> None:
        clean = _clean_local_tx_pos(raw_pos)
        if not clean:
            return
        sig = tuple(sorted(clean.items()))
        if sig not in seen:
            seen.add(sig)
            out.append(clean)

    def _match(rec: dict[str, Any], rec_ek: str = "", key_field: str = "key", rev_field: str = "rev") -> bool:
        if current_rev_only and type(cur_rev) is int and rec.get(rev_field) != cur_rev:
            return False
        if not has_filter:
            return True
        if event_key and rec_ek == event_key:
            return True
        if check_key and str(rec.get(key_field) or "") == check_key:
            return True
        if cmd_hash and str(rec.get("cmdHash") or "") == cmd_hash:
            return True
        if step_set and type(rec.get("step")) is int and rec["step"] in step_set:
            return True
        return False

    for ek, info in _calls(session).items():
        if isinstance(info, dict) and _match(info, rec_ek=str(ek), key_field="ckey", rev_field="rev"):
            _add(info.get("txPos"))
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict) and _match(it, rec_ek=_item_event_key(it), key_field="key", rev_field="revision"):
            _add(it.get("txPos"))
    for it in _plain_queue(session):
        if isinstance(it, dict) and _match(it, rec_ek=_item_event_key(it), key_field="key", rev_field="rev"):
            _add(it.get("txPos"))
    for ek, info in (session.get("settledCalls") or {}).items():
        if isinstance(info, dict) and _match(info, rec_ek=str(ek), key_field="key", rev_field="rev"):
            _add(info.get("txPos"))
    return out


def lookup_open_start_step(session: dict, event_key: str, call_id: str = "") -> int | None:
    """还原已登记在途调用（检查或普通命令）的原始启动步号，用于跨用户输入边界的回合归属判定。"""
    steps: list[int] = []
    if event_key:
        c_info = _calls(session).get(event_key)
        if isinstance(c_info, dict) and type(c_info.get("step")) is int:
            steps.append(c_info["step"])
        p_info = _plain_order(session).get(event_key)
        if isinstance(p_info, dict) and type(p_info.get("step")) is int:
            steps.append(p_info["step"])
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            for f in ("startStep", "step"):
                if type(it.get(f)) is int:
                    steps.append(it[f])
    for it in _plain_queue(session):
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            for f in ("startStep", "step"):
                if type(it.get(f)) is int:
                    steps.append(it[f])
    return min(steps) if steps else None


def known_call_event_keys(session: dict) -> set[str]:
    """收集当前会话所有已登记/已结算/已取消调用的事件键，供 PreToolUse 从 PLANNER_RESPONSE 按序绑定未登记调用。"""
    keys: set[str] = set()
    for tbl in (_calls(session), session.get("pendingChecks"), session.get("settledCalls"), _plain_order(session)):
        if isinstance(tbl, dict):
            for k in tbl:
                if isinstance(k, str) and k:
                    keys.add(k)
    for lst in (session.get("recentCalls"), session.get("cancelledCalls")):
        if isinstance(lst, list):
            for k in lst:
                if isinstance(k, str) and k:
                    keys.add(k)
    for ce in session.get("cancelledEntries") or ():
        if isinstance(ce, dict) and isinstance(ce.get("ekey"), str) and ce["ekey"]:
            keys.add(ce["ekey"])
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict):
            ek = _item_event_key(it)
            if ek:
                keys.add(ek)
    for it in _plain_queue(session):
        if isinstance(it, dict):
            ek = _item_event_key(it)
            if ek:
                keys.add(ek)
    for bucket in _iter_all_outcome_lists(session):
        for rec in bucket:
            if isinstance(rec, dict) and isinstance(rec.get("ekey"), str) and rec["ekey"]:
                keys.add(rec["ekey"])
    return keys


def resolve_anonymous_pre_key(
    session: dict,
    base_key: str,
    *,
    step: int | None,
    tool_name: str,
    cmd_hash: str,
    dir_fp: str,
    is_check: bool = True,
) -> str:
    """匿名 PreToolUse 同规划步多次启动时分配独立槽位键，防止同目录或跨目录启动互相覆盖丢弃。"""
    if not base_key or type(step) is not int:
        return base_key
    table = _calls(session) if is_check else _plain_order(session)
    pending = session.get("pendingChecks") if is_check else {}
    recent = session.get("recentCalls") or ()

    def _occupied(k: str) -> bool:
        return k in table or (isinstance(pending, dict) and k in pending) or k in recent

    if not _occupied(base_key):
        return base_key
    existing = table.get(base_key)
    if is_check and dir_fp and isinstance(existing, dict) and existing.get("anon") is True:
        ex_dir = str(existing.get("dirFp") or "")
        if ex_dir and ex_dir != dir_fp:
            dir_key = fingerprint(f"{step}:{tool_name}:{cmd_hash}:{dir_fp}")
            if not _occupied(dir_key):
                return dir_key
    # 同规划步多次匿名启动（PLANNER_RESPONSE 尚未落盘）：为每次启动分配独立槽位，保留真实启动顺序与计数
    for slot in range(2, 65):
        cand = fingerprint(f"{step}:{tool_name}:{cmd_hash}:{dir_fp}#slot:{slot}")
        if not _occupied(cand):
            return cand
    return base_key


def _rename_open_call_key(
    session: dict,
    old_ek: str,
    new_ek: str,
    *,
    call_id: str = "",
    is_check: bool = True,
    mark_from_anon: bool = False,
) -> None:
    """将尚未终结的匿名在途记录原地改键绑定到明确规划 ID（保留原版本、序号与锁定目录，不污染 recentCalls）。"""
    if not old_ek or not new_ek or old_ek == new_ek:
        return
    if is_check:
        calls = _calls(session)
        if old_ek in calls:
            ent = calls.pop(old_ek)
            was_anon = ent.pop("anon", None) is True
            if mark_from_anon or was_anon:
                ent["fromAnon"] = True
            calls[new_ek] = ent
        pending = session.get("pendingChecks")
        if isinstance(pending, dict) and old_ek in pending:
            pending[new_ek] = pending.pop(old_ek)
        for it in session.get("pendingReconciles") or ():
            if isinstance(it, dict) and _item_event_key(it) == old_ek:
                it["eventKey"] = new_ek
                if call_id:
                    it["callId"] = str(call_id)[:128]
    else:
        p_order = _plain_order(session)
        if old_ek in p_order:
            pent = p_order.pop(old_ek)
            pent.pop("anon", None)
            p_order[new_ek] = pent
        for it in _plain_queue(session):
            if isinstance(it, dict) and _item_event_key(it) == old_ek:
                it["eventKey"] = new_ek
                if call_id:
                    it["callId"] = str(call_id)[:64]


def _normalize_planned_calls(
    planned_calls: list[tuple[Any, ...]],
) -> list[tuple[str, str, int]]:
    """统一规整规划调用列表为 (tool_call_id, dir_fp, orig_idx)，兼容旧 2-tuple 与含原始偏移的 3-tuple。"""
    normalized: list[tuple[str, str, int]] = []
    for idx_fallback, item in enumerate(planned_calls):
        if not isinstance(item, tuple) or len(item) < 2:
            continue
        cid = str(item[0] or "")
        dfp = str(item[1] or "")
        orig_idx = item[2] if (len(item) >= 3 and type(item[2]) is int and item[2] >= 0) else idx_fallback
        normalized.append((cid, dfp, orig_idx))
    return normalized


def _pick_planned_call_for_dir(
    planned_calls: list[tuple[Any, ...]],
    known_ekeys: set[str],
    dir_fp: str,
) -> str:
    """按规划顺序与目录兼容性从 planned_calls 中挑选首个未登记的 tool_call_id。"""
    unreg = [
        (cid, dfp)
        for cid, dfp, _ in _normalize_planned_calls(planned_calls)
        if cid and fingerprint(cid) not in known_ekeys and _dir_compatible(dir_fp, dfp)
    ]
    if not unreg:
        return ""
    if dir_fp:
        exact = [cid for cid, dfp in unreg if dfp and dfp == dir_fp]
        if exact:
            return exact[0]
    no_dir = [cid for cid, dfp in unreg if not dfp]
    if no_dir:
        return no_dir[0]
    return unreg[0][0]


def rebind_anonymous_pre_calls(
    session: dict,
    *,
    step: int,
    cmd_hash: str,
    planned_calls: list[tuple[Any, ...]],
    is_check: bool = True,
    planner_exact_offset: bool = False,
) -> bool:
    """当 PLANNER_RESPONSE 在多次匿名 PreToolUse 中间首次可见时，按原始偏移与 seq 升序将既有匿名启动记录就地回绑至规划调用。"""
    normalized = _normalize_planned_calls(planned_calls)
    if not normalized or not cmd_hash:
        return False
    table = _calls(session) if is_check else _plain_order(session)
    # 若 step 为规划步（非精确结果步），先用原始 tool_calls 下标回绑已按结果步号登记的匿名启动
    result_step_targets: dict[int, list[tuple[str, str]]] = {}
    if not planner_exact_offset:
        for cid, dfp, orig_idx in normalized:
            if cid:
                result_step_targets.setdefault(step + 1 + orig_idx, []).append((cid, dfp))
    anon_items: list[tuple[tuple[int, int], str, str]] = []
    result_step_anons: dict[int, list[tuple[tuple[int, int], str, str]]] = {}
    for ek, info in table.items():
        if not isinstance(info, dict):
            continue
        i_step = info.get("step")
        if i_step != step and i_step not in result_step_targets:
            continue
        i_cmd = str(info.get("cmdHash") or "")
        is_anon = info.get("anon") is True or (
            type(i_step) is int and ek in (step_event_key(i_step, cmd_hash=i_cmd), step_event_key(i_step))
        )
        if not is_anon or not _cmd_compatible(cmd_hash, i_cmd):
            continue
        if type(info.get("seq")) is int:
            entry_t = (verification.rec_seq_key(info), ek, str(info.get("dirFp") or ""))
            if i_step == step:
                anon_items.append(entry_t)
            else:
                result_step_anons.setdefault(i_step, []).append(entry_t)
    if not anon_items and not result_step_anons:
        return False
    anon_items.sort(key=lambda item: item[0])
    known = known_call_event_keys(session)
    changed = False
    for r_step, r_anons in sorted(result_step_anons.items()):
        r_anons.sort(key=lambda item: item[0])
        cands = result_step_targets.get(r_step) or []
        for _, anon_ek, anon_dir in r_anons:
            chosen_cid = _pick_planned_call_for_dir(cands, known, anon_dir)
            if not chosen_cid:
                continue
            target_ek = fingerprint(chosen_cid)
            _rename_open_call_key(
                session, anon_ek, target_ek, call_id=chosen_cid, is_check=is_check, mark_from_anon=True
            )
            known.add(target_ek)
            changed = True
    for _, anon_ek, anon_dir in anon_items:
        chosen_cid = _pick_planned_call_for_dir(normalized, known, anon_dir)
        if not chosen_cid:
            continue
        target_ek = fingerprint(chosen_cid)
        _rename_open_call_key(
            session, anon_ek, target_ek, call_id=chosen_cid, is_check=is_check, mark_from_anon=True
        )
        known.add(target_ek)
        changed = True
    return changed


def _find_batch_anchor(
    session: dict,
    *,
    planner_step: int,
    cmd_hash: str,
    group_ids: list[str],
    dir_fp: str = "",
) -> dict[str, Any] | None:
    """查找同规划步同目录批次已建立的最早锚定身份（来自 calls 或 settledCalls），供旧版升级缺失兄弟派生 (rev, seq, sub)。"""
    group_eks = {fingerprint(cid) for cid in group_ids if cid}
    best_rank: tuple[int, int] | None = None
    best_meta: dict[str, Any] | None = None

    def _consider(meta: dict[str, Any], rev: int, seq: int) -> None:
        nonlocal best_rank, best_meta
        cand_rank = (rev, seq)
        if best_rank is None or cand_rank < best_rank:
            best_rank = cand_rank
            best_meta = meta

    for ek, info in _calls(session).items():
        if ek not in group_eks or not isinstance(info, dict):
            continue
        rev, seq = info.get("rev"), info.get("seq")
        if type(rev) is not int or type(seq) is not int or seq <= 0:
            continue
        if info.get("step") != planner_step:
            continue
        if not _cmd_compatible(cmd_hash, str(info.get("cmdHash") or "")):
            continue
        if not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
            continue
        _consider(dict(info), rev, seq)

    for ek, info in (session.get("settledCalls") or {}).items():
        if ek not in group_eks or not isinstance(info, dict):
            continue
        rev, seq = info.get("rev"), info.get("seq")
        if type(rev) is not int or type(seq) is not int or seq <= 0:
            continue
        s_start = info.get("startStep")
        s_step = info.get("step")
        if s_start != planner_step and s_step != planner_step:
            continue
        if not _cmd_compatible(cmd_hash, str(info.get("cmdHash") or "")):
            continue
        if not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
            continue
        anchor: dict[str, Any] = {
            "rev": rev,
            "seq": seq,
            "step": planner_step,
            "ckey": str(info.get("key") or ""),
            "label": str(info.get("label") or ""),
            "cmdHash": str(info.get("cmdHash") or cmd_hash),
            "dirFp": str(info.get("dirFp") or dir_fp),
            "fromAnon": bool(info.get("fromAnon")),
        }
        if isinstance(info.get("members"), list) and info["members"]:
            anchor["mkeys"] = list(info["members"])
        _consider(anchor, rev, seq)

    return best_meta


def _lookup_known_call_dir(session: dict, call_id: str) -> str:
    """从已登记在途调用、已结算摘要或待对账队列中读取指定 call_id 已确认的执行目录指纹。"""
    if not call_id:
        return ""
    ek = fingerprint(call_id)
    for tbl in (_calls(session), session.get("settledCalls")):
        if isinstance(tbl, dict):
            info = tbl.get(ek)
            if isinstance(info, dict) and info.get("dirFp"):
                return str(info["dirFp"])
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict) and _item_event_key(it) == ek and it.get("dirFp"):
            return str(it["dirFp"])
    return ""


def materialize_anonymous_planner_batch(
    session: dict,
    *,
    planner_step: int,
    cmd_hash: str,
    planned_calls: list[tuple[Any, ...]],
    target_call_id: str,
    dir_fp: str = "",
) -> bool:
    """规划行晚于匿名 PreToolUse 落盘时，按原始偏移与目录守恒回绑真实匿名槽位（不建僵尸），对多目录无规划目录批次仅按序认领目标自身槽位，并对旧版升级缺失兄弟按需派生同批 (rev, seq, sub)。"""
    normalized = _normalize_planned_calls(planned_calls)
    if len(normalized) < 2 or not cmd_hash or not target_call_id:
        return False
    own_match = [dfp for cid, dfp, _ in normalized if cid == target_call_id]
    if not own_match:
        return False
    own_pdir = own_match[0]
    eff_dir = own_pdir or dir_fp

    calls = _calls(session)
    # 收集规划步与精确结果步偏移对应的全部匿名启动记录（严格使用原始 tool_calls 下标，避免混合命令穿插导致错位）
    planned_offset_by_id: dict[str, int] = {
        cid: planner_step + 1 + orig_idx for cid, _, orig_idx in normalized if cid
    }
    valid_result_steps = set(planned_offset_by_id.values())
    all_anons: list[tuple[tuple[int, int], str, dict[str, Any]]] = []
    result_step_anons: dict[int, list[tuple[tuple[int, int], str, dict[str, Any]]]] = {}
    for ek, info in calls.items():
        if not isinstance(info, dict):
            continue
        i_step = info.get("step")
        if i_step != planner_step and i_step not in valid_result_steps:
            continue
        i_cmd = str(info.get("cmdHash") or "")
        is_anon = info.get("anon") is True or (
            type(i_step) is int and ek in (step_event_key(i_step, cmd_hash=i_cmd), step_event_key(i_step))
        )
        if not is_anon or not _cmd_compatible(cmd_hash, i_cmd):
            continue
        if type(info.get("seq")) is not int:
            continue
        item_tuple = (verification.rec_seq_key(info), ek, info)
        if i_step == planner_step:
            all_anons.append(item_tuple)
        else:
            result_step_anons.setdefault(i_step, []).append(item_tuple)
    all_anons.sort(key=lambda item: item[0])
    for lst in result_step_anons.values():
        lst.sort(key=lambda item: item[0])

    known = known_call_event_keys(session)
    known_dir_by_id: dict[str, str] = {}
    for cid, dfp, _ in normalized:
        if not cid:
            continue
        if dfp:
            known_dir_by_id[cid] = dfp
        else:
            settled_dir = _lookup_known_call_dir(session, cid)
            if settled_dir:
                known_dir_by_id[cid] = settled_dir
    if eff_dir:
        known_dir_by_id[target_call_id] = eff_dir

    changed = False

    # 阶段 A1：优先按精确结果步偏移 (planner_step + 1 + orig_idx) 回绑带各自结果步号的匿名启动（不受多目录规划省略 Cwd 影响）
    for sib_id, sib_pdir, _ in normalized:
        sib_ek = fingerprint(sib_id)
        if sib_ek in known:
            continue
        r_step = planned_offset_by_id.get(sib_id)
        cand_list = result_step_anons.get(r_step) if type(r_step) is int else None
        if not cand_list:
            continue
        sib_dir_hint = known_dir_by_id.get(sib_id, sib_pdir)
        matched_idx = next(
            (
                i for i, (_, _, info) in enumerate(cand_list)
                if _dir_compatible(sib_dir_hint, str(info.get("dirFp") or ""))
            ),
            None,
        )
        if matched_idx is not None:
            _, anon_ek, anon_info = cand_list.pop(matched_idx)
            bound_dir = str(anon_info.get("dirFp") or "")
            _rename_open_call_key(session, anon_ek, sib_ek, call_id=sib_id, is_check=True, mark_from_anon=True)
            known.add(sib_ek)
            if bound_dir and not known_dir_by_id.get(sib_id):
                known_dir_by_id[sib_id] = bound_dir
            changed = True

    # 基于规划目录与已登记兄弟真实目录构造当前目录兼容组（规划省略 Cwd 不视为异目录，但已确认异目录兄弟自动剔除）
    if eff_dir:
        compat_ids = [
            cid for cid, dfp, _ in normalized
            if _dir_compatible(eff_dir, known_dir_by_id.get(cid, dfp))
        ]
        dir_anons = [
            (ord_v, ek, info)
            for ord_v, ek, info in all_anons
            if _dir_compatible(eff_dir, str(info.get("dirFp") or ""))
        ]
        # 目录守恒判定：仅当规划步上存在无法被已标注其他目录的未登记规划项消化的异目录匿名槽时，
        # 说明省略 Cwd 的规划项中混有异目录调用（跨目录歧义），禁止提前替其他未到兄弟写死绑定
        other_anon_cnt: dict[str, int] = {}
        for _, _, info in all_anons:
            a_dir = str(info.get("dirFp") or "")
            if a_dir and a_dir != eff_dir:
                other_anon_cnt[a_dir] = other_anon_cnt.get(a_dir, 0) + 1
        explicit_other_cnt: dict[str, int] = {}
        for cid, dfp, _ in normalized:
            c_dir = known_dir_by_id.get(cid, dfp)
            if c_dir and c_dir != eff_dir and fingerprint(cid) not in known:
                explicit_other_cnt[c_dir] = explicit_other_cnt.get(c_dir, 0) + 1
        has_cross_dir_ambiguity = any(
            cnt > explicit_other_cnt.get(d, 0) for d, cnt in other_anon_cnt.items()
        )
    else:
        known_dirs = {
            *(d for d in known_dir_by_id.values() if d),
            *(str(info.get("dirFp") or "") for _, _, info in all_anons if info.get("dirFp")),
        }
        has_cross_dir_ambiguity = len(known_dirs) > 1
        compat_ids = (
            [cid for cid, dfp, _ in normalized if not dfp]
            if has_cross_dir_ambiguity
            else [cid for cid, _, _ in normalized]
        )
        dir_anons = list(all_anons)

    if target_call_id not in compat_ids:
        return changed

    target_ek = fingerprint(target_call_id)
    own_idx = compat_ids.index(target_call_id)

    if not has_cross_dir_ambiguity:
        # 阶段 A2（目录无歧义）：按原始启动顺序将真实存在的 K 条同目录规划步匿名槽位逐一回绑给最靠前的未登记兼容 ID，不伪造未启动兄弟
        remaining_anons = list(dir_anons)
        for sib_id in compat_ids:
            if not remaining_anons:
                break
            sib_ek = fingerprint(sib_id)
            if sib_ek in known:
                continue
            _, anon_ek, _ = remaining_anons.pop(0)
            _rename_open_call_key(session, anon_ek, sib_ek, call_id=sib_id, is_check=True, mark_from_anon=True)
            known.add(sib_ek)
            changed = True
    elif eff_dir and target_ek not in known and dir_anons:
        # 阶段 A2'（跨目录规划缺 Cwd）：不替未到兄弟盲猜目录，但当前目标已明确真实目录 eff_dir，
        # 按其在剩余兼容规划项中的前后位置双端认领同目录匿名槽，既严守启动顺序又彻底防止分配晚于独立重跑的新 seq 或残留匿名槽
        earlier_unreg = [cid for cid in compat_ids[:own_idx] if fingerprint(cid) not in known]
        later_unreg = [cid for cid in compat_ids[own_idx + 1:] if fingerprint(cid) not in known]
        if not earlier_unreg:
            pick_idx = 0
        elif not later_unreg:
            pick_idx = -1
        elif len(dir_anons) == 1:
            pick_idx = 0
        else:
            pick_idx = min(len(earlier_unreg), len(dir_anons) - 1)
        _, anon_ek, _ = dir_anons[pick_idx]
        _rename_open_call_key(session, anon_ek, target_ek, call_id=target_call_id, is_check=True, mark_from_anon=True)
        known.add(target_ek)
        changed = True

    # 阶段 B：若目标调用自身经阶段 A 仍未登记（例如旧版升级仅留 1 条匿名记录，或逆序回调中前排槽位已归前排兄弟），
    # 仅从规划顺序严格靠前的同目录兼容兄弟（compat_ids[:own_idx]）锚点派生 (anchor_rev, anchor_seq, sub=own_idx)，
    # 保证严格单调递增、早于后续独立重跑且绝不把靠前调用排到靠后兄弟之后。
    if target_ek not in known and own_idx > 0:
        anchor = _find_batch_anchor(
            session,
            planner_step=planner_step,
            cmd_hash=cmd_hash,
            group_ids=compat_ids[:own_idx],
            dir_fp=eff_dir,
        )
        if isinstance(anchor, dict):
            anchor_rev = int(anchor["rev"])
            anchor_seq = int(anchor["seq"])
            derived_sub = own_idx
            pending = session["pendingChecks"]
            _evict_call_slot(session, pending, track_eviction=False)
            pending[target_ek] = anchor_rev
            _evict_call_slot(session, calls, track_eviction=True)
            entry: dict[str, Any] = {
                "rev": anchor_rev,
                "seq": anchor_seq,
                "sub": derived_sub,
                "step": planner_step,
                "fromAnon": True,
            }
            for copy_k in ("ckey", "label", "cmdHash", "dirFp"):
                if anchor.get(copy_k):
                    entry[copy_k] = anchor[copy_k]
            if isinstance(anchor.get("mkeys"), list) and anchor["mkeys"]:
                entry["mkeys"] = list(anchor["mkeys"])
            if isinstance(anchor.get("mpairs"), list) and anchor["mpairs"]:
                entry["mpairs"] = [list(m) for m in anchor["mpairs"]]
            calls[target_ek] = entry
            changed = True
    return changed


def has_older_revision_anonymous_open_call(
    session: dict,
    *,
    cmd_hash: str = "",
    dir_fp: str = "",
    cur_rev: int | None = None,
    allow_legacy_unknown: bool = False,
) -> bool:
    """判断是否存在更早源码版本的同命令同目录匿名检查启动（含未认领匿名槽、匿名晋升记录或旧版未标来源记录），阻断无步号旧回调误认证新版本。"""
    ref_rev = int(session.get("revision") or 0) if cur_rev is None else int(cur_rev)
    if ref_rev <= 0:
        return False
    for ek, info in _calls(session).items():
        if not isinstance(info, dict):
            continue
        rev = info.get("rev")
        if type(rev) is not int or rev >= ref_rev:
            continue
        i_step = info.get("step")
        i_cmd = str(info.get("cmdHash") or "")
        is_anon_origin = (
            info.get("anon") is True
            or info.get("fromAnon") is True
            or (type(i_step) is int and ek in (step_event_key(i_step, cmd_hash=i_cmd), step_event_key(i_step)))
        )
        if not is_anon_origin:
            continue
        if not _cmd_compatible(cmd_hash, i_cmd) or not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
            continue
        return True
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        rev = it.get("revision")
        if type(rev) is not int or rev >= ref_rev:
            continue
        if str(it.get("callId") or "").strip():
            continue
        if not _cmd_compatible(cmd_hash, str(it.get("cmdHash") or "")) or not _dir_compatible(dir_fp, str(it.get("dirFp") or "")):
            continue
        return True
    for info in (session.get("settledCalls") or {}).values():
        if not isinstance(info, dict):
            continue
        from_anon_flag = info.get("fromAnon")
        has_legacy_step_ctx = (
            type(info.get("step")) is int
            or type(info.get("startStep")) is int
            or bool(session.get("revisionEditSteps"))
            or bool(session.get("revisionSteps"))
        )
        is_anon_settled = (
            from_anon_flag is True
            or info.get("anon") is True
            or (allow_legacy_unknown and from_anon_flag is None and has_legacy_step_ctx)
        )
        if not is_anon_settled:
            continue
        rev = info.get("rev")
        if type(rev) is not int or rev >= ref_rev:
            continue
        if not _cmd_compatible(cmd_hash, str(info.get("cmdHash") or "")) or not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
            continue
        return True
    return False


def is_open_call_unverified_rev(session: dict, event_key: str, call_id: str = "") -> bool:
    """判断在途检查调用的 revision 是否仅为缺少步号时的暂估值（尚未由 PreToolUse 或明确步号核实）。"""
    if event_key:
        info = _calls(session).get(event_key)
        if isinstance(info, dict) and info.get("unverifiedRev") is True:
            return True
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        if (event_key and _item_event_key(it) == event_key) or (call_id and str(it.get("callId") or "") == call_id):
            if it.get("unverifiedLaunch") is True and type(it.get("step")) is not int:
                return True
    return False


def mark_open_call_unverified_rev(session: dict, event_key: str) -> None:
    """将无 PreToolUse 且无步号建槽的在途检查标记为未核实版本，允许后续补齐步号时向下修正 revision。"""
    if not event_key:
        return
    info = _calls(session).get(event_key)
    if isinstance(info, dict):
        info["unverifiedRev"] = True


def mark_open_call_unverified_launch(session: dict, event_key: str) -> None:
    """将缺少 PreToolUse 启动记录的在途检查在 calls 台账中持久化标记为 unverifiedLaunch，防队列淘汰后丢失。"""
    if not event_key:
        return
    info = _calls(session).get(event_key)
    if isinstance(info, dict):
        info["unverifiedLaunch"] = True


def _consume_matching_anonymous_open_call(
    session: dict,
    *,
    steps: set[int],
    cmd_hash: str = "",
    dir_fp: str = "",
    exclude_ekey: str = "",
) -> dict[str, Any] | None:
    """按步号/命令/目录查找并弹出唯一或同批对称匿名检查启动记录（多条同版本同步同目录槽位时按序弹最早一条，跨目录/跨版本歧义返回 None）。"""
    if not steps:
        return None
    calls = _calls(session)
    hits: list[tuple[tuple[int, int], str, tuple[Any, ...]]] = []
    for ek, info in calls.items():
        if not isinstance(info, dict) or ek == exclude_ekey:
            continue
        i_step = info.get("step")
        i_cmd = str(info.get("cmdHash") or "")
        is_anon = info.get("anon") is True or (
            type(i_step) is int and ek in (step_event_key(i_step, cmd_hash=i_cmd), step_event_key(i_step))
        )
        if not is_anon or type(i_step) is not int or i_step not in steps:
            continue
        i_dir = str(info.get("dirFp") or "")
        if not _cmd_compatible(cmd_hash, i_cmd) or not _dir_compatible(dir_fp, i_dir):
            continue
        hits.append((verification.rec_seq_key(info), ek, (info.get("rev"), i_step, i_cmd, i_dir)))
    if not hits:
        return None
    if len(hits) > 1:
        sigs = {sig for _, _, sig in hits}
        if len(sigs) > 1:
            return None
        hits.sort(key=lambda item: item[0])
    anon_ek = hits[0][1]
    ent = calls.pop(anon_ek, None)
    pending = session.get("pendingChecks")
    if isinstance(pending, dict):
        pending.pop(anon_ek, None)
    return ent if isinstance(ent, dict) else None


def rebind_unverified_open_rev(
    session: dict,
    *,
    event_key: str,
    call_id: str,
    steps: set[int],
    cmd_hash: str = "",
    dir_fp: str = "",
    config: dict | None = None,
) -> bool:
    """当先前无步号中间态暂估了 revision 的在途调用补齐真实步号后，向下修正 revision 并从证据账本恢复原版本检查状态。"""
    if not event_key or not steps:
        return False
    calls = _calls(session)
    info = calls.get(event_key)
    if not isinstance(info, dict):
        return False
    cur_rev = info.get("rev")
    cur_seq = info.get("seq")
    cur_sub = int(info.get("sub") or 0)
    if type(cur_rev) is not int:
        return False
    new_rev = cur_rev
    new_seq = cur_seq if type(cur_seq) is int else 0
    new_sub = cur_sub
    matched_anon = _consume_matching_anonymous_open_call(
        session, steps=steps, cmd_hash=cmd_hash, dir_fp=dir_fp, exclude_ekey=event_key
    )
    if isinstance(matched_anon, dict) and type(matched_anon.get("rev")) is int:
        if matched_anon["rev"] < new_rev:
            new_rev = matched_anon["rev"]
            if type(matched_anon.get("seq")) is int:
                new_seq = matched_anon["seq"]
                new_sub = int(matched_anon.get("sub") or 0)
            info["fromAnon"] = True
    inferred_rev = verification.revision_for_step(session, min(steps))
    if inferred_rev < new_rev:
        new_rev = inferred_rev
    changed = False
    if new_rev < cur_rev:
        info["rev"] = new_rev
        if new_seq > 0:
            info["seq"] = new_seq
        if new_sub > 0:
            info["sub"] = new_sub
        else:
            info.pop("sub", None)
        pending = session.get("pendingChecks")
        if isinstance(pending, dict) and event_key in pending:
            pending[event_key] = new_rev
        ckey = str(info.get("ckey") or "")
        mkeys = [str(mk) for mk in (info.get("mkeys") or []) if isinstance(mk, str) and mk]
        if not ckey:
            ckey, mkeys, _ = lookup_open_target(session, event_key, call_id)
        verification.rebind_pending_revision(
            session,
            check_key=ckey,
            member_keys=mkeys,
            old_rev=cur_rev,
            old_seq=cur_seq if type(cur_seq) is int else 0,
            old_sub=cur_sub,
            new_rev=new_rev,
            new_seq=new_seq if new_seq > 0 else None,
            new_sub=new_sub,
            event_key=event_key,
            call_id=call_id,
            config=config,
        )
        changed = True
    if info.pop("unverifiedRev", None) is not None:
        changed = True
    return changed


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
    step: int | None = None,
    cmd_hash: str = "",
    dir_fp: str = "",
    has_id: bool = True,
    start_tree: dict[str, Any] | None = None,
    plan_id: str = "",
    plan_bound: bool = False,
    build_identity: dict[str, Any] | None = None,
    tx_pos: dict[str, Any] | None = None,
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
        if type(step) is int:
            entry["step"] = step
        if cmd_hash:
            entry["cmdHash"] = str(cmd_hash)[:64]
        if dir_fp:
            entry["dirFp"] = str(dir_fp)[:64]
        if not has_id:
            entry["anon"] = True
        if isinstance(start_tree, dict) and start_tree:
            entry["startTree"] = dict(start_tree)
        if plan_bound or plan_id:
            entry["planId"] = str(plan_id)[:32]
            entry["planBound"] = True
        if isinstance(build_identity, dict) and build_identity:
            from core.execution_receipt import sanitize_build_identity  # noqa: PLC0415

            clean_bi = sanitize_build_identity(build_identity)
            if clean_bi:
                entry["buildIdentity"] = clean_bi
        if isinstance(tx_pos, dict) and tx_pos:
            clean_tp = {
                k: int(tx_pos[k])
                for k in ("fileDev", "fileIno", "fileSize", "offset")
                if type(tx_pos.get(k)) is int and tx_pos[k] >= 0
            }
            if clean_tp:
                entry["txPos"] = clean_tp
        calls[key] = entry
    else:
        _attach_call_target(calls[key], check_key, member_keys, label, member_pairs)
        if type(step) is int and type(calls[key].get("step")) is not int:
            calls[key]["step"] = step
        if cmd_hash and not calls[key].get("cmdHash"):
            calls[key]["cmdHash"] = str(cmd_hash)[:64]
        if dir_fp and not calls[key].get("dirFp"):
            calls[key]["dirFp"] = str(dir_fp)[:64]
        if isinstance(start_tree, dict) and start_tree and not calls[key].get("startTree"):
            calls[key]["startTree"] = dict(start_tree)
        if (plan_bound or plan_id) and calls[key].get("planBound") is not True and not calls[key].get("planId"):
            calls[key]["planId"] = str(plan_id)[:32]
            calls[key]["planBound"] = True
        if isinstance(build_identity, dict) and build_identity and not calls[key].get("buildIdentity"):
            from core.execution_receipt import sanitize_build_identity  # noqa: PLC0415

            clean_bi = sanitize_build_identity(build_identity)
            if clean_bi:
                calls[key]["buildIdentity"] = clean_bi
        if isinstance(tx_pos, dict) and tx_pos and not calls[key].get("txPos"):
            clean_tp = {
                k: int(tx_pos[k])
                for k in ("fileDev", "fileIno", "fileSize", "offset")
                if type(tx_pos.get(k)) is int and tx_pos[k] >= 0
            }
            if clean_tp:
                calls[key]["txPos"] = clean_tp
    return True


def begin(session: dict, call_id: str) -> bool:
    return begin_key(session, fingerprint(call_id)) if call_id else False


def find_unique_open_call(
    session: dict,
    *,
    step: int | None,
    planner_step: int | None = None,
    cmd_hash: str = "",
    dir_fp: str = "",
    check_key: str = "",
    require_step_match: bool = False,
) -> dict[str, Any] | None:
    """在所有在途调用表中寻找唯一匹配 (step/planner_step, cmdHash/check_key, dirFp) 的原调用（多条同名兄弟调用时返回 None 绝不误伤）。"""
    matches: dict[str, dict[str, Any]] = {}
    fallback_stepless: dict[str, dict[str, Any]] = {}
    step_set = {s for s in (step, planner_step) if type(s) is int}

    def _consider(ek: str, info: dict[str, Any], has_matching_step: bool) -> None:
        if not ek:
            return
        bucket = matches if has_matching_step else fallback_stepless
        prev = bucket.get(ek)
        if prev is None:
            bucket[ek] = info
        else:
            if not prev.get("callId") and info.get("callId"):
                prev["callId"] = info["callId"]
            if not prev.get("checkKey") and info.get("checkKey"):
                prev["checkKey"] = info["checkKey"]
                prev["memberKeys"] = info.get("memberKeys") or []
            if not prev.get("dirFp") and info.get("dirFp"):
                prev["dirFp"] = info["dirFp"]

    for ek, info in _calls(session).items():
        if not isinstance(info, dict):
            continue
        i_cmd = str(info.get("cmdHash") or "")
        i_ckey = str(info.get("ckey") or "")
        i_dir = str(info.get("dirFp") or "")
        if not _dir_compatible(dir_fp, i_dir):
            continue
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        if check_key and i_ckey and i_ckey != check_key:
            continue
        if not (i_cmd or i_ckey):
            continue
        i_step = info.get("step")
        rec = {
            "ekey": ek,
            "callId": "",
            "isCheck": True,
            "rev": info.get("rev"),
            "seq": info.get("seq"),
            "checkKey": i_ckey,
            "memberKeys": [str(mk) for mk in (info.get("mkeys") or []) if isinstance(mk, str) and mk],
            "dirFp": i_dir,
        }
        if step_set and type(i_step) is int and i_step in step_set:
            _consider(ek, rec, True)
        elif type(i_step) is not int and not require_step_match:
            _consider(ek, rec, False)

    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        ek = _item_event_key(it)
        i_cmd = str(it.get("cmdHash") or "")
        i_ckey = str(it.get("key") or "")
        i_dir = str(it.get("dirFp") or "")
        if not _dir_compatible(dir_fp, i_dir):
            continue
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        if check_key and i_ckey and i_ckey != check_key:
            continue
        i_step = it.get("step")
        members = it.get("members") or []
        mkeys = [str(m[0]) for m in members if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]]
        rec = {
            "ekey": ek,
            "callId": str(it.get("callId") or ""),
            "isCheck": True,
            "rev": it.get("revision"),
            "seq": it.get("seq"),
            "checkKey": i_ckey,
            "memberKeys": mkeys,
            "dirFp": i_dir,
        }
        if step_set and type(i_step) is int and i_step in step_set:
            _consider(ek, rec, True)
        elif type(i_step) is not int and not require_step_match:
            _consider(ek, rec, False)

    for ek, info in _plain_order(session).items():
        if not isinstance(info, dict):
            continue
        i_cmd = str(info.get("cmdHash") or "")
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        i_step = info.get("step")
        rec = {
            "ekey": ek, "callId": "", "isCheck": False,
            "rev": info.get("rev"), "seq": info.get("seq"), "checkKey": "", "memberKeys": [], "dirFp": "",
        }
        if step_set and type(i_step) is int and i_step in step_set:
            _consider(ek, rec, True)
        elif type(i_step) is not int and not require_step_match:
            _consider(ek, rec, False)

    for it in _plain_queue(session):
        if not isinstance(it, dict):
            continue
        ek = _item_event_key(it)
        i_cmd = str(it.get("cmdHash") or "")
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        i_step = it.get("step")
        rec = {
            "ekey": ek, "callId": str(it.get("callId") or ""), "isCheck": False,
            "rev": it.get("rev"), "seq": it.get("seq"), "checkKey": "", "memberKeys": [], "dirFp": "",
        }
        if step_set and type(i_step) is int and i_step in step_set:
            _consider(ek, rec, True)
        elif type(i_step) is not int and not require_step_match:
            _consider(ek, rec, False)

    if len(matches) == 1 and (require_step_match or not fallback_stepless):
        return next(iter(matches.values()))
    if not require_step_match and not matches and len(fallback_stepless) == 1:
        return next(iter(fallback_stepless.values()))
    return None


def has_sibling_open_call(
    session: dict,
    event_key: str,
    *,
    step: int | None = None,
    planner_step: int | None = None,
    cmd_hash: str = "",
    dir_fp: str = "",
    check_key: str = "",
) -> bool:
    """判断是否存在除 event_key 之外共享同规划步/同结果步/同命令/同目录的其他在途调用（用于匿名取消不误伤同批兄弟调用）。"""
    step_set = {s for s in (step, planner_step) if type(s) is int}
    for ek, info in _calls(session).items():
        if not isinstance(info, dict) or ek == event_key:
            continue
        if not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
            continue
        i_cmd = str(info.get("cmdHash") or "")
        i_ckey = str(info.get("ckey") or "")
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        if check_key and i_ckey and i_ckey != check_key:
            continue
        i_step = info.get("step")
        if step_set and type(i_step) is int and i_step not in step_set:
            continue
        return True
    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        ek = _item_event_key(it)
        if ek == event_key:
            continue
        if not _dir_compatible(dir_fp, str(it.get("dirFp") or "")):
            continue
        i_cmd = str(it.get("cmdHash") or "")
        i_ckey = str(it.get("key") or "")
        if cmd_hash and i_cmd and i_cmd != cmd_hash:
            continue
        if check_key and i_ckey and i_ckey != check_key:
            continue
        i_step = it.get("step")
        if step_set and type(i_step) is int and i_step not in step_set:
            continue
        return True
    return False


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
    cmd_hash: str = "",
    dir_fp: str = "",
) -> tuple[int, int]:
    """查询或首次分配进行中检查调用的 (源码版本, 执行序号)，同一次调用的所有回调共享同一身份。"""
    if not key:
        return verification.revision_for_step(session, step), verification.next_seq(session)
    calls = _calls(session)
    meta_step = verify_step if type(verify_step) is int else (step if type(step) is int else None)

    def _fill_meta(ent: dict[str, Any]) -> None:
        if meta_step is not None and type(ent.get("step")) is not int:
            ent["step"] = meta_step
        if cmd_hash and not ent.get("cmdHash"):
            ent["cmdHash"] = str(cmd_hash)[:64]
        if dir_fp and not ent.get("dirFp"):
            ent["dirFp"] = str(dir_fp)[:64]

    info = calls.get(key)
    if isinstance(info, dict) and type(info.get("rev")) is int and type(info.get("seq")) is int:
        if _pending_identity_unverified(session, key, call_id):
            info["unverifiedLaunch"] = True
        _attach_call_target(info, check_key, member_keys, label, member_pairs)
        _fill_meta(info)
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
        if _pending_identity_unverified(session, key, call_id):
            entry["unverifiedLaunch"] = True
        _attach_call_target(entry, check_key, member_keys, label, member_pairs)
        _fill_meta(entry)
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
    _fill_meta(entry)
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


MAX_CANCELLED_ENTRIES = 256
MAX_PRIOR_TURNS = 64
SOFT_PRIOR_TURNS = 8


def step_event_key(step: int | None, cmd: str = "", cmd_hash: str = "") -> str:
    """生成 run_command 的步号+命令指纹伴生键，用于无 ID 回调的脱敏事件键计算。"""
    if type(step) is not int:
        return ""
    ch = cmd_hash or (fingerprint(cmd.strip()) if cmd and cmd.strip() else "")
    if ch:
        return fingerprint(f"{step}:run_command:{ch}")
    return fingerprint(f"{step}:run_command")


def _cancelled_entries(session: dict) -> list[dict[str, Any]]:
    entries = session.get("cancelledEntries")
    if not isinstance(entries, list):
        entries = session["cancelledEntries"] = []
    return entries


def remember_cancelled_call(
    session: dict,
    key: str,
    *,
    has_id: bool = True,
    is_check: bool = False,
    step: int | None = None,
    planner_step: int | None = None,
    cmd_hash: str = "",
    dir_fp: str = "",
) -> None:
    """登记已取消、被硬拒绝或冲突改判失败的调用（单条占一槽，区分明确 ID 与匿名调用，检查取消优先留存）。"""
    if not key:
        return
    ek = str(key)[:64]
    cancelled = session.get("cancelledCalls")
    if not isinstance(cancelled, list):
        cancelled = session["cancelledCalls"] = []

    entries = _cancelled_entries(session)
    existing: dict[str, Any] | None = None
    for idx, item in enumerate(entries):
        if isinstance(item, dict) and item.get("ekey") == ek and bool(item.get("hasId", True)) == bool(has_id):
            existing = entries.pop(idx)
            break
    merged: dict[str, Any] = {
        "ekey": ek,
        "hasId": bool(has_id),
        "isCheck": bool(is_check or (existing.get("isCheck") if existing else False)),
    }
    eff_step = step if type(step) is int else (existing.get("step") if existing and type(existing.get("step")) is int else None)
    if eff_step is not None:
        merged["step"] = eff_step
    eff_planner = planner_step if type(planner_step) is int else (
        existing.get("plannerStep") if existing and type(existing.get("plannerStep")) is int else None
    )
    if eff_planner is not None and eff_planner != eff_step:
        merged["plannerStep"] = eff_planner
    eff_cmd = str(cmd_hash or (existing.get("cmdHash") if existing else "") or "")[:64]
    if eff_cmd:
        merged["cmdHash"] = eff_cmd
    eff_dir = str(dir_fp or (existing.get("dirFp") if existing else "") or "")[:64]
    if eff_dir:
        merged["dirFp"] = eff_dir

    # 容量上限 256：普通命令取消绝不挤出检查命令取消；检查取消溢出时综合 step 与 plannerStep 记录最大被淘汰步号供保守兜底
    if len(entries) >= MAX_CANCELLED_ENTRIES:
        plain_idx = next((i for i, e in enumerate(entries) if isinstance(e, dict) and not e.get("isCheck")), None)
        if plain_idx is not None:
            popped_plain = entries.pop(plain_idx)
            popped_ek = str(popped_plain.get("ekey") or "") if isinstance(popped_plain, dict) else ""
            if popped_ek and popped_ek in cancelled and not any(
                isinstance(e, dict) and e.get("ekey") == popped_ek for e in entries
            ):
                cancelled.remove(popped_ek)
        elif not merged["isCheck"]:
            # 池中全部为检查命令取消，普通命令取消直接不挤占检查槽位也不挤出 cancelledCalls 中的检查键
            return
        else:
            victim = entries.pop(0)
            session["cancelledCheckOverflow"] = True
            v_steps = (
                [s for s in (victim.get("step"), victim.get("plannerStep")) if type(s) is int]
                if isinstance(victim, dict)
                else []
            )
            prev_max = session.get("cancelledEvictedMaxStep")
            if v_steps:
                v_max = max(v_steps)
                if prev_max != -1 and (type(prev_max) is not int or v_max > prev_max):
                    session["cancelledEvictedMaxStep"] = v_max
            else:
                # 被淘汰的检查取消缺少步号：记为 -1 表示上界未知，凡无 PreToolUse 证据的迟到通过一律保守拦截
                session["cancelledEvictedMaxStep"] = -1
    entries.append(merged)
    if ek in cancelled:
        cancelled.remove(ek)
    cancelled.append(ek)
    if len(cancelled) > 256:
        del cancelled[:-256]


def promote_anonymous_open_call(
    session: dict,
    *,
    target_ekey: str,
    call_id: str,
    steps: set[int],
    cmd_hash: str = "",
    dir_fp: str = "",
) -> bool:
    """当启动事件省略 callId（以匿名步号键登记），而后续回调或日志补出明确 callId 时，唯一绑定并迁转原启动身份（保留版本、序号与锁定目录）。"""
    if not target_ekey:
        return False

    def _is_anon_open(ek: str, meta: dict[str, Any], i_step: Any, i_cmd: str, is_queue: bool) -> bool:
        if meta.get("anon") is True:
            return True
        if is_queue and not str(meta.get("callId") or "").strip():
            return True
        if type(i_step) is int and ek in (step_event_key(i_step, cmd_hash=i_cmd), step_event_key(i_step)):
            return True
        return False

    step_hits: dict[str, tuple[tuple[int, int], tuple[Any, ...]]] = {}
    stepless_hits: dict[str, tuple[tuple[int, int], tuple[Any, ...]]] = {}

    for ek, info in _calls(session).items():
        if not isinstance(info, dict) or ek == target_ekey:
            continue
        i_step = info.get("step")
        i_cmd = str(info.get("cmdHash") or "")
        i_dir = str(info.get("dirFp") or "")
        if not _is_anon_open(ek, info, i_step, i_cmd, False):
            continue
        if not _cmd_compatible(cmd_hash, i_cmd) or not _dir_compatible(dir_fp, i_dir):
            continue
        meta_val = (verification.rec_seq_key(info), ("check", info.get("rev"), i_step, i_cmd, i_dir))
        if steps and type(i_step) is int and i_step in steps:
            step_hits[ek] = meta_val
        elif type(i_step) is not int:
            stepless_hits[ek] = meta_val

    for it in session.get("pendingReconciles") or ():
        if not isinstance(it, dict):
            continue
        ek = _item_event_key(it)
        if not ek or ek == target_ekey:
            continue
        i_step = it.get("step")
        i_cmd = str(it.get("cmdHash") or "")
        i_dir = str(it.get("dirFp") or "")
        if not _is_anon_open(ek, it, i_step, i_cmd, True):
            continue
        if not _cmd_compatible(cmd_hash, i_cmd) or not _dir_compatible(dir_fp, i_dir):
            continue
        meta_val = (verification.rec_seq_key(it), ("check", it.get("revision"), i_step, i_cmd, i_dir))
        if steps and type(i_step) is int and i_step in steps:
            step_hits.setdefault(ek, meta_val)
        elif type(i_step) is not int:
            stepless_hits.setdefault(ek, meta_val)

    for ek, info in _plain_order(session).items():
        if not isinstance(info, dict) or ek == target_ekey:
            continue
        i_step = info.get("step")
        i_cmd = str(info.get("cmdHash") or "")
        if not _is_anon_open(ek, info, i_step, i_cmd, False):
            continue
        if not _cmd_compatible(cmd_hash, i_cmd):
            continue
        meta_val = (verification.rec_seq_key(info), ("plain", info.get("rev"), i_step, i_cmd, ""))
        if steps and type(i_step) is int and i_step in steps:
            step_hits[ek] = meta_val
        elif type(i_step) is not int:
            stepless_hits[ek] = meta_val

    for it in _plain_queue(session):
        if not isinstance(it, dict):
            continue
        ek = _item_event_key(it)
        if not ek or ek == target_ekey:
            continue
        i_step = it.get("step")
        i_cmd = str(it.get("cmdHash") or "")
        if not _is_anon_open(ek, it, i_step, i_cmd, True):
            continue
        if not _cmd_compatible(cmd_hash, i_cmd):
            continue
        meta_val = (verification.rec_seq_key(it), ("plain", it.get("rev"), i_step, i_cmd, ""))
        if steps and type(i_step) is int and i_step in steps:
            step_hits.setdefault(ek, meta_val)
        elif type(i_step) is not int:
            stepless_hits.setdefault(ek, meta_val)

    anon_ek = ""
    multi_sym_slots = False
    if step_hits and not stepless_hits:
        if len(step_hits) == 1:
            anon_ek = next(iter(step_hits))
        else:
            # 同步号多条匿名槽位：仅当全部属于同一批次（同类型/同版本/同步号/同命令/同目录）时按序认领最早一条，
            # 留下其余槽位供同批兄弟调用继续认领；跨目录或跨版本歧义绝不乱领。
            sigs = {sig for _, sig in step_hits.values()}
            if len(sigs) == 1:
                anon_ek = min(step_hits.items(), key=lambda kv: kv[1][0])[0]
                multi_sym_slots = True
    elif not step_hits and len(stepless_hits) == 1:
        anon_ek = next(iter(stepless_hits))
    if not anon_ek:
        return False

    calls = _calls(session)
    if anon_ek in calls:
        ent = calls.pop(anon_ek)
        ent.pop("anon", None)
        ent["fromAnon"] = True
        calls[target_ekey] = ent
    pending = session.get("pendingChecks")
    if isinstance(pending, dict) and anon_ek in pending:
        pending[target_ekey] = pending.pop(anon_ek)
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict) and _item_event_key(it) == anon_ek:
            it["eventKey"] = target_ekey
            if call_id:
                it["callId"] = str(call_id)[:128]
    p_order = _plain_order(session)
    if anon_ek in p_order:
        pent = p_order.pop(anon_ek)
        pent.pop("anon", None)
        p_order[target_ekey] = pent
    for it in _plain_queue(session):
        if isinstance(it, dict) and _item_event_key(it) == anon_ek:
            it["eventKey"] = target_ekey
            if call_id:
                it["callId"] = str(call_id)[:64]
    if not multi_sym_slots:
        touch_recent_call(session, anon_ek)
    return True


def is_cancelled_call(session: dict, key: str) -> bool:
    """判断精确调用键是否已处于取消/硬拒绝/冲突改判终态（向后兼容接口）。"""
    if not key:
        return False
    for item in session.get("cancelledEntries") or ():
        if isinstance(item, dict) and item.get("ekey") == key:
            return True
    return key in (session.get("cancelledCalls") or ())


def _dir_compatible(a: str, b: str) -> bool:
    """比较两个脱敏执行目录指纹是否兼容：均非空时必须相等，任一方缺省时通配。"""
    return not (a and b and a != b)


def _cmd_compatible(a: str, b: str) -> bool:
    return not (a and b and a != b)


def is_ekey_cmd_compatible(session: dict, ekey: str, cmd_hash: str) -> bool:
    """核验从日志步号还原的调用键在会话已知表中是否不与当前 cmd_hash 冲突（防 GENERIC 无命令文本结果行误配同规划步不同命令）。"""
    if not ekey or not cmd_hash:
        return True
    c_info = _calls(session).get(ekey)
    if isinstance(c_info, dict) and not _cmd_compatible(cmd_hash, str(c_info.get("cmdHash") or "")):
        return False
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict) and _item_event_key(it) == ekey and not _cmd_compatible(cmd_hash, str(it.get("cmdHash") or "")):
            return False
    s_info = (session.get("settledCalls") or {}).get(ekey)
    if isinstance(s_info, dict) and not _cmd_compatible(cmd_hash, str(s_info.get("cmdHash") or "")):
        return False
    for bucket in _iter_all_outcome_lists(session):
        for rec in bucket:
            if isinstance(rec, dict) and rec.get("ekey") == ekey and not _cmd_compatible(cmd_hash, str(rec.get("cmdHash") or "")):
                return False
    p_info = _plain_order(session).get(ekey)
    if isinstance(p_info, dict) and not _cmd_compatible(cmd_hash, str(p_info.get("cmdHash") or "")):
        return False
    for it in _plain_queue(session):
        if isinstance(it, dict) and _item_event_key(it) == ekey and not _cmd_compatible(cmd_hash, str(it.get("cmdHash") or "")):
            return False
    for ce in session.get("cancelledEntries") or ():
        if isinstance(ce, dict) and ce.get("ekey") == ekey and not _cmd_compatible(cmd_hash, str(ce.get("cmdHash") or "")):
            return False
    return True


def is_cancelled_invocation(
    session: dict,
    *,
    event_key: str,
    has_call_id: bool,
    step: int | None = None,
    planner_step: int | None = None,
    cmd_hash: str = "",
    dir_fp: str = "",
    has_open_call_flag: bool = False,
    has_sibling_open: bool = False,
    has_explicit_cwd: bool = True,
    is_passed: bool = False,
    is_terminal_fail: bool = False,
    is_check: bool = False,
) -> bool:
    """按结构化身份判定当前回调是否命中已取消/拒执行终态，彻底隔离同批不同 ID 调用。

    - 带明确 callId：匹配同 callId 终态，或在不存在同批兄弟在途调用时匹配同步号/同命令/同目录的匿名终态；
      绝不被同规划步另一明确 ID 的取消记录误伤。
    - 省略 callId：匹配同匿名键、匹配同有效步号/规划步号的已取消调用（省略 args.Cwd 时不因回退 cwd 误逃目录匹配），
      并逐条兼容旧会话 cancelledCalls（不被后续新增的结构化记录一刀切屏蔽）。
    - 检查取消池溢出时：对无 PreToolUse 启动证据且非明确失败（含即时通过与企图入队 unknown）的旧步回调保守拦截。
    """
    entries = session.get("cancelledEntries") or ()
    cancelled_list = session.get("cancelledCalls") or ()
    candidate_steps = [s for s in (step, planner_step) if type(s) is int]

    def _entry_dir_ok(e: dict[str, Any]) -> bool:
        if not has_call_id and not has_explicit_cwd:
            return True
        return _dir_compatible(dir_fp, str(e.get("dirFp") or ""))

    def _entry_step_matches(e: dict[str, Any]) -> bool:
        if not candidate_steps:
            return False
        e_steps = {s for s in (e.get("step"), e.get("plannerStep")) if type(s) is int}
        return any(cs in e_steps for cs in candidate_steps)

    if has_call_id:
        for e in entries:
            if not isinstance(e, dict):
                continue
            if e.get("hasId", True) and e.get("ekey") == event_key and _cmd_compatible(cmd_hash, str(e.get("cmdHash") or "")):
                return True
            if (
                not is_terminal_fail
                and not has_sibling_open
                and not e.get("hasId", True)
                and _entry_step_matches(e)
                and _cmd_compatible(cmd_hash, str(e.get("cmdHash") or ""))
                and _dir_compatible(dir_fp, str(e.get("dirFp") or ""))
            ):
                return True
        if event_key and event_key in cancelled_list:
            return True
    else:
        for e in entries:
            if not isinstance(e, dict):
                continue
            if e.get("ekey") == event_key and _entry_dir_ok(e):
                return True
            if (
                _entry_step_matches(e)
                and _cmd_compatible(cmd_hash, str(e.get("cmdHash") or ""))
                and _entry_dir_ok(e)
            ):
                return True
        # 逐条兼容旧会话 cancelledCalls 与迁移后的 legacy 条目：
        # 即使升级后新增或经历了 256+ 次普通命令取消，仍不得失效旧版遗留取消键
        structured_non_legacy = {
            str(e.get("ekey") or "")
            for e in entries
            if isinstance(e, dict) and e.get("ekey") and not e.get("legacy")
        }
        legacy_ekeys = {
            str(e.get("ekey") or "")
            for e in entries
            if isinstance(e, dict) and e.get("ekey") and e.get("legacy")
        }
        compat_keys = [event_key] + [step_event_key(cs, cmd_hash=cmd_hash) for cs in candidate_steps]
        for ck in compat_keys:
            if not ck:
                continue
            if ck in legacy_ekeys:
                return True
            if ck in cancelled_list and ck not in structured_non_legacy:
                return True

    if (
        is_check
        and not is_terminal_fail
        and not has_open_call_flag
        and session.get("cancelledCheckOverflow")
    ):
        evicted_max = session.get("cancelledEvictedMaxStep")
        if (
            not candidate_steps
            or evicted_max == -1
            or (type(evicted_max) is int and any(cs <= evicted_max for cs in candidate_steps))
        ):
            return True
    return False


def has_settled_step_any_dir(session: dict, *, step: int | None, cmd_hash: str = "") -> bool:
    """判断指定结果步号是否已被任意目录的同命令检查结算（防止省略 ID 与 Cwd 的重复回调跨目录冒充通过，不误杀同规划步其他命令）。"""
    if type(step) is not int:
        return False
    for info in (session.get("settledCalls") or {}).values():
        if not (isinstance(info, dict) and info.get("step") == step and info.get("key")):
            continue
        i_hash = str(info.get("cmdHash") or "")
        if cmd_hash and i_hash and i_hash != cmd_hash:
            continue
        return True
    for bucket in _iter_all_outcome_lists(session):
        for rec in bucket:
            if not (isinstance(rec, dict) and rec.get("step") == step and rec.get("ckey")):
                continue
            r_hash = str(rec.get("cmdHash") or "")
            if cmd_hash and r_hash and r_hash != cmd_hash:
                continue
            return True
    return False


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
        (rec.get("rev"), *verification.rec_seq_key(rec))
        for rec in (session.get("evidenceLog") or [])
        if isinstance(rec, dict) and rec.get("status") == "passed" and not rec.get("cancelled")
    }

    def supports_active_pass(info: Any) -> bool:
        if not isinstance(info, dict) or info.get("ok") is not True or not info.get("key"):
            return False
        rev = info.get("rev")
        ord_key = verification.rec_seq_key(info)
        cpass = chain_passes.get(info.get("key"))
        if isinstance(cpass, dict) and cpass.get("rev") == rev and verification.rec_seq_key(cpass) == ord_key:
            return True
        for k in [info.get("key"), *(info.get("members") or [])]:
            row = checks.get(k) if isinstance(k, str) else None
            if (isinstance(row, dict) and row.get("status") == "passed"
                    and verification.rec_seq_key(row) == ord_key and row.get("revision") == rev):
                return True
        return False

    for k, info in settled.items():
        if not isinstance(info, dict) or not info.get("key") or info.get("ok") is not True:
            return k
    for k, info in settled.items():
        if not supports_active_pass(info) and (info.get("rev"), *verification.rec_seq_key(info)) not in active_ledger_seqs:
            return k
    for k, info in settled.items():
        if not supports_active_pass(info):
            return k
    return next(iter(settled))


def _tag_settled_unverified_and_step(
    session: dict,
    *,
    seq: int,
    sub: int = 0,
    event_key: str = "",
    check_keys: list[str] | tuple[str, ...] = (),
    step: int | None = None,
    start_step: int | None = None,
    unverified_launch: bool = False,
) -> None:
    """将启动归属标记（unverifiedLaunch）与步号元数据同步写入刚落盘的 checks 与 evidenceLog，防伪到达序抑制取消暂停。"""
    if type(seq) is not int or seq <= 0:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    ord_key = verification.seq_key(seq, eff_sub)
    if check_keys:
        checks = session.get("checks")
        if isinstance(checks, dict):
            seen: set[str] = set()
            for ck in check_keys:
                if not ck or ck in seen:
                    continue
                seen.add(ck)
                entry = checks.get(ck)
                if not isinstance(entry, dict) or verification.rec_seq_key(entry) != ord_key:
                    continue
                if unverified_launch:
                    entry["unverifiedLaunch"] = True
                else:
                    entry.pop("unverifiedLaunch", None)
                if type(step) is int:
                    entry["step"] = step
                else:
                    entry.pop("step", None)
                if type(start_step) is int:
                    entry["startStep"] = start_step
                else:
                    entry.pop("startStep", None)
    if unverified_launch:
        ev_log = session.get("evidenceLog")
        if isinstance(ev_log, list):
            for rec in reversed(ev_log):
                if not isinstance(rec, dict) or verification.rec_seq_key(rec) != ord_key:
                    continue
                if event_key and rec.get("ekey") and rec.get("ekey") != event_key:
                    continue
                rec["unverifiedLaunch"] = True


def _clean_local_tx_pos(raw: Any) -> dict[str, int]:
    """仅保留合法非负整数 transcript 位置基线字段，供逐项完整性校验使用。"""
    if not isinstance(raw, dict):
        return {}
    return {
        k: raw[k]
        for k in ("fileDev", "fileIno", "fileSize", "offset")
        if type(raw.get(k)) is int and raw[k] >= 0
    }


_UNTRUSTED_TX_REASONS = frozenset(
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


def _check_tx_pos_integrity(
    path: Path,
    raw_tx_pos: Any,
    *,
    used_fallback: bool = False,
    base_max_bytes: int,
) -> tuple[dict[str, Any], bool, str]:
    """按单条记录启动 txPos 及本次真实读取窗口核验 transcript 完整性（绝不凭允许上限放宽）。"""
    from hooks.transcript_tail import inspect_transcript_integrity as _inspect_tx  # noqa: PLC0415

    tx_pos = raw_tx_pos if isinstance(raw_tx_pos, dict) else {}
    prev_dev = tx_pos.get("fileDev") if type(tx_pos.get("fileDev")) is int else None
    prev_ino = tx_pos.get("fileIno") if type(tx_pos.get("fileIno")) is int else None
    prev_size = tx_pos.get("fileSize") if type(tx_pos.get("fileSize")) is int else None
    prev_off = tx_pos.get("offset") if type(tx_pos.get("offset")) is int else None
    eff_limit = FALLBACK_TAIL_READ_BYTES if used_fallback else base_max_bytes
    integ = _inspect_tx(
        path,
        prev_dev=prev_dev,
        prev_ino=prev_ino,
        prev_size=prev_size,
        prev_offset=prev_off,
        max_bytes=eff_limit,
    )
    reason = str(integ.get("reason") or "")
    untrusted = bool(
        integ.get("replaced") is True
        or integ.get("gap") is True
        or reason in _UNTRUSTED_TX_REASONS
    )
    return integ, untrusted, reason


def remember_settled(
    session: dict,
    event_key: str,
    revision: int,
    seq: int,
    ok: bool,
    *,
    sub: int = 0,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    label: str = "",
    step: int | None = None,
    start_step: int | None = None,
    anon: bool = False,
    from_anon: bool | None = False,
    dir_fp: str = "",
    cmd_hash: str = "",
    unverified_launch: bool = False,
    tx_pos: dict[str, Any] | None = None,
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
    if type(sub) is int and sub > 0:
        item["sub"] = sub
    if type(step) is int:
        item["step"] = step
    if type(start_step) is int:
        item["startStep"] = start_step
    if anon:
        item["anon"] = True
    if type(from_anon) is bool:
        item["fromAnon"] = from_anon
    if dir_fp:
        item["dirFp"] = str(dir_fp)[:64]
    if cmd_hash:
        item["cmdHash"] = str(cmd_hash)[:64]
    if unverified_launch:
        item["unverifiedLaunch"] = True
    clean_tp = _clean_local_tx_pos(tx_pos)
    if clean_tp:
        item["txPos"] = clean_tp
    settled[event_key] = item


def _iter_all_outcome_lists(session: dict) -> list[list[dict[str, Any]]]:
    """按从新到旧返回当前轮及所有历史回合桶的结算流水列表。"""
    lists: list[list[dict[str, Any]]] = []
    cur = session.get("outcomeLog")
    if isinstance(cur, list) and cur:
        lists.append(cur)
    prior_turns = session.get("priorTurns")
    if isinstance(prior_turns, list) and prior_turns:
        for turn in reversed(prior_turns):
            if isinstance(turn, dict) and isinstance(turn.get("outcomes"), list) and turn["outcomes"]:
                lists.append(turn["outcomes"])
    else:
        legacy_prior = session.get("priorTurnOutcomes")
        if isinstance(legacy_prior, list) and legacy_prior:
            lists.append(legacy_prior)
    return lists


def lookup_settled_call(session: dict, event_key: str) -> dict[str, Any] | None:
    """按调用键查找已结算摘要：依次查检查摘要表、账本与水位、当前轮及全部历史回合桶结算流水。"""
    if not event_key:
        return None
    hit = (session.get("settledCalls") or {}).get(event_key)
    if isinstance(hit, dict):
        return hit
    ev_hit = verification.find_evidence_by_event_key(session, event_key)
    if isinstance(ev_hit, dict):
        return ev_hit
    for bucket in _iter_all_outcome_lists(session):
        for rec in reversed(bucket):
            if isinstance(rec, dict) and rec.get("ekey") == event_key and type(rec.get("rev")) is int and type(rec.get("seq")) is int:
                out: dict[str, Any] = {
                    "rev": rec["rev"],
                    "seq": rec["seq"],
                    "ok": bool(rec.get("ok")),
                    "key": str(rec.get("ckey") or ""),
                    "members": [str(mk) for mk in (rec.get("mkeys") or []) if isinstance(mk, str) and mk],
                    "label": "",
                }
                if type(rec.get("sub")) is int and rec["sub"] > 0:
                    out["sub"] = rec["sub"]
                if type(rec.get("step")) is int:
                    out["step"] = rec["step"]
                if type(rec.get("startStep")) is int:
                    out["startStep"] = rec["startStep"]
                if rec.get("anon") is True:
                    out["anon"] = True
                if isinstance(rec.get("dirFp"), str) and rec["dirFp"]:
                    out["dirFp"] = rec["dirFp"]
                if isinstance(rec.get("cmdHash"), str) and rec["cmdHash"]:
                    out["cmdHash"] = rec["cmdHash"]
                return out
    return None


def _classify_later_check_failures(
    session: dict,
    config: dict | None,
    *,
    transcript_path: Path | None,
    step: int | None,
    check_key: str,
    anchor_fp: str = "",
) -> bool | None:
    """判定 transcript 中 step 之后是否存在属于同一检查 check_key 的失败行，排除无关命令/其他检查失败。

    - 返回 True：明确证明 step 之后存在同检查失败（直接关联到 check_key，或窗口完整覆盖日志开头且 step 之前无任何候选失败行而 step 之后存在候选失败行）；
    - 返回 False：窗口覆盖到 step，排除已知无关命令与其他检查后 step 之后不存在任何可能属于 check_key 的失败行；
    - 返回 None：日志缺失、窗口未覆盖到 step，或前后均存在无法归属的未知失败行（真歧义，调用方须保守降级）。
    """
    if not transcript_path or type(step) is not int or not check_key:
        return None
    fb_anchors = collect_tx_anchors(session, check_key=check_key, steps={step}) or collect_tx_anchors(
        session, current_rev_only=True
    )
    if not is_trusted_transcript_against_anchors(
        transcript_path, fb_anchors, require_window_coverage=True
    ):
        return None
    saw_anchor, truncated_head, rows = inspect_step_results_window(transcript_path, step)
    if not saw_anchor:
        return None

    # 从会话已知摘要与账本建立 ekey -> check_key 映射（普通命令为 ""）
    ekey_to_ckey: dict[str, str] = {}
    for ev_k, info in (session.get("settledCalls") or {}).items():
        if isinstance(ev_k, str) and ev_k and isinstance(info, dict):
            ekey_to_ckey[ev_k] = str(info.get("key") or "")
    for rec in session.get("evidenceLog") or ():
        if isinstance(rec, dict) and isinstance(rec.get("ekey"), str) and rec["ekey"]:
            ekey_to_ckey.setdefault(rec["ekey"], str(rec.get("key") or ""))
    for fk, ent in (session.get("evidenceFloor") or {}).items():
        if isinstance(ent, dict) and isinstance(ent.get("ekey"), str) and ent["ekey"]:
            ekey_to_ckey.setdefault(ent["ekey"], str(fk))
    for bucket in _iter_all_outcome_lists(session):
        for rec in bucket:
            if isinstance(rec, dict) and isinstance(rec.get("ekey"), str) and rec["ekey"]:
                ekey_to_ckey.setdefault(rec["ekey"], str(rec.get("ckey") or ""))

    # 收集同检查在账本中无 ekey 的遗留失败退出码集合，用于过滤退出码明显不符的未知失败行
    legacy_fail_codes: set[int] = set()
    has_untyped_legacy_fail = False
    for rec in session.get("evidenceLog") or ():
        if (
            isinstance(rec, dict)
            and rec.get("key") == check_key
            and rec.get("status") == "failed"
            and not rec.get("cancelled")
            and not rec.get("ekey")
        ):
            c = rec.get("code")
            if type(c) is int:
                legacy_fail_codes.add(c)
            else:
                has_untyped_legacy_fail = True

    def _row_relation(row: dict[str, Any]) -> str:
        cid = str(row.get("callId") or "")
        if cid:
            rk = fingerprint(cid)
            if rk in ekey_to_ckey:
                return "same" if ekey_to_ckey[rk] == check_key else "other"
        raw_cmd = str(row.get("cmd") or "")
        if raw_cmd and config is not None:
            row_cwd = str(row.get("cwd") or "")
            r_key, _, _, _, r_parts, _ = resolve_command_targets(
                raw_cmd, config, exec_dir=row_cwd, anchor_fp=anchor_fp
            )
            if not r_parts:
                return "other"
            if r_key == check_key:
                return "same"
            if row_cwd:
                return "other"
            # PLANNER_RESPONSE 省略 Cwd 时，若 check_key 属于某子目录（与无目录键不同），保守留作 unknown 绝不误排
            return "unknown"
        if row.get("failed") and not has_untyped_legacy_fail and legacy_fail_codes:
            r_code = row.get("code")
            if type(r_code) is int and r_code not in legacy_fail_codes:
                return "other"
        return "unknown"

    after_same_fails = 0
    after_unknown_fails = 0
    before_cand_fails = 0
    for row in rows:
        if not row.get("failed"):
            continue
        rel = _row_relation(row)
        if rel == "other":
            continue
        if row["step"] > step:
            if rel == "same":
                after_same_fails += 1
            else:
                after_unknown_fails += 1
        elif row["step"] < step:
            before_cand_fails += 1

    if after_same_fails > 0:
        return True
    if after_unknown_fails == 0:
        return False
    if not truncated_head and before_cand_fails == 0:
        return True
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
    config: dict | None = None,
    anchor_fp: str = "",
    anon_only: bool = False,
    dir_fp: str = "",
) -> dict[str, Any] | None:
    """按精确结果步号、transcript 还原 ID 或旧会话兼容规则定位目标检查记录。

    1. 精确 (step, check_key) 匹配：依次查 settledCalls、evidenceLog/evidenceFloor、各回合流水；
       - anon_only=True（带 ID 但无独立在途启动记录的反向查重）：仅匹配匿名 (anon=True) 且目录兼容的记录；
       - 缺 callId 时直接命中（涵括 ok=True/False）；带 callId 时匹配同 ekey 或匿名记录。
    2. 省略 callId 升级兼容：优先从 transcript 对应 step 结果行还原 tool_call_id 并核验 check_key 一致。
    3. 旧会话无 ekey/无 step 兼容（仅 allow_legacy_fallback=True 且 not anon_only）：
       - 使用 _classify_later_check_failures 排除无关命令与其他检查失败，无法唯一区分时保守标为 ambiguous。
    """
    if not check_key:
        return None
    # 1. 精确步号匹配
    if type(step) is int:
        for ev_k, info in (session.get("settledCalls") or {}).items():
            if not (isinstance(info, dict) and info.get("key") == check_key and info.get("step") == step):
                continue
            is_anon = info.get("anon") is True
            if anon_only and not is_anon:
                continue
            if not _dir_compatible(dir_fp, str(info.get("dirFp") or "")):
                continue
            if not has_call_id or ev_k == event_key or is_anon:
                return {**info, "ekey": ev_k}
        ev_hit = verification.find_evidence_by_step(
            session,
            step=step,
            check_key=check_key,
            event_key=event_key,
            require_unclaimed_ekey=has_call_id,
            anon_only=anon_only,
        )
        if isinstance(ev_hit, dict):
            return ev_hit
        for bucket in _iter_all_outcome_lists(session):
            for rec in reversed(bucket):
                if not (
                    isinstance(rec, dict)
                    and rec.get("step") == step
                    and rec.get("ckey") == check_key
                    and type(rec.get("rev")) is int
                    and type(rec.get("seq")) is int
                ):
                    continue
                is_anon = rec.get("anon") is True
                if anon_only and not is_anon:
                    continue
                if not _dir_compatible(dir_fp, str(rec.get("dirFp") or "")):
                    continue
                if has_call_id and not anon_only and not is_anon and rec.get("ok") is not True:
                    continue
                if has_call_id and not is_anon and verification.has_other_ekey_for_seq(session, rec["seq"], event_key):
                    continue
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
                if is_anon:
                    out["anon"] = True
                return out
    if anon_only or not allow_legacy_fallback:
        return None
    # 2. 省略 callId 时先从 transcript 对应步号结果行精确还原 tool_call_id，彻底避免旧会话升级受无关失败干扰
    if not has_call_id and type(step) is int and transcript_path:
        cf_anchors = collect_tx_anchors(session, steps={step}, check_key=check_key) or collect_tx_anchors(
            session, current_rev_only=True
        )
        row_cid = (
            lookup_step_call_id(transcript_path, step)
            if is_trusted_transcript_against_anchors(
                transcript_path, cf_anchors, require_window_coverage=True
            )
            else ""
        )
        if row_cid:
            row_ekey = fingerprint(row_cid)
            hit = lookup_settled_call(session, row_ekey)
            if isinstance(hit, dict) and hit.get("key") == check_key:
                return {**hit, "ekey": row_ekey}
    # 3. 旧会话无 ekey / 无 step 兼容（仅计入同检查失败关系）
    claimed = verification.claimed_steps(session)
    later_fail = _classify_later_check_failures(
        session,
        config,
        transcript_path=transcript_path,
        step=step,
        check_key=check_key,
        anchor_fp=anchor_fp,
    )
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
    # 缺 callId 且历史未记录 step（且 transcript 中也未找到可还原的 tool_call_id）：
    # 仅在数学上确定 step 之后存在同检查失败时跳过最新通过；存在不可归属失败歧义时保守标为 ambiguous 待复验
    if type(step) is int and step in claimed:
        later_steps = sum(1 for s in claimed if s > step)
        ev_log = session.get("evidenceLog") or []
        ledger_full = bool(session.get("evidenceTruncated")) or len(ev_log) >= verification.MAX_EVIDENCE_LOG
        cur_seq = int(session.get("checkSeq") or 0)

        def _step_match_status(target_seq: int) -> tuple[bool, bool]:
            if verification.has_other_step_for_seq(session, target_seq, step):
                return False, False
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
                return False, False
            ambiguous = bool(has_prior_key_fail and later_fail is None)
            if later_steps == 0:
                return True, ambiguous
            if ledger_full:
                return False, False
            later_ev = sum(
                1 for r in ev_log
                if isinstance(r, dict) and type(r.get("seq")) is int and r["seq"] > target_seq
            )
            max_later = max(later_ev, max(cur_seq - target_seq, 0))
            return (later_steps <= max_later), ambiguous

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
        ):
            matched, is_ambig = _step_match_status(row["seq"])
            if matched:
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
                if is_ambig:
                    out["ambiguous"] = True
                return out
        cpass = (session.get("chainPasses") or {}).get(check_key)
        if (
            isinstance(cpass, dict)
            and type(cpass.get("rev")) is int
            and type(cpass.get("seq")) is int
            and cpass["seq"] > 0
        ):
            matched, is_ambig = _step_match_status(cpass["seq"])
            if matched:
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
                if is_ambig:
                    out["ambiguous"] = True
                return out
    return None


def lookup_plain_by_step(
    session: dict,
    *,
    step: int | None,
    event_key: str,
    has_call_id: bool,
    cmd_hash: str = "",
    transcript_path: Path | None = None,
    anon_only: bool = False,
    dir_fp: str = "",
) -> dict[str, Any] | None:
    """普通非检查命令按精确步号（及可选命令指纹/目录）回查当前轮与全部历史回合桶既有结算记录。"""
    if type(step) is not int:
        return None
    for bucket in _iter_all_outcome_lists(session):
        for rec in reversed(bucket):
            if not (
                isinstance(rec, dict)
                and not rec.get("ckey")
                and rec.get("step") == step
                and type(rec.get("rev")) is int
                and type(rec.get("seq")) is int
            ):
                continue
            is_anon = rec.get("anon") is True
            if anon_only and not is_anon:
                continue
            if has_call_id and not anon_only and not is_anon and rec.get("ok") is not True:
                continue
            rec_hash = rec.get("cmdHash")
            if cmd_hash and isinstance(rec_hash, str) and rec_hash and rec_hash != cmd_hash:
                continue
            if not _dir_compatible(dir_fp, str(rec.get("dirFp") or "")):
                continue
            ek = rec.get("ekey")
            if has_call_id and not is_anon and isinstance(ek, str) and ek and ek != event_key:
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
            if is_anon:
                out["anon"] = True
            return out
    if not has_call_id and not anon_only and transcript_path:
        pl_anchors = collect_tx_anchors(session, steps={step}, cmd_hash=cmd_hash) or collect_tx_anchors(
            session, current_rev_only=True
        )
        row_cid = (
            lookup_step_call_id(transcript_path, step)
            if is_trusted_transcript_against_anchors(
                transcript_path, pl_anchors, require_window_coverage=True
            )
            else ""
        )
        if row_cid:
            row_ekey = fingerprint(row_cid)
            hit = lookup_settled_call(session, row_ekey)
            if isinstance(hit, dict) and not hit.get("key"):
                return {**hit, "ekey": row_ekey}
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
    planner_step: int | None = None,
    has_call_id: bool = True,
    exec_dir: str = "",
    anchor_fp: str = "",
) -> tuple[str, list[str], str]:
    """当已认证通过的调用收到未执行终态回调时，标记账本取消、清理所属回合流水并重算受影响检查项与熔断状态。"""
    revision, seq = settled["rev"], settled["seq"]
    sub = int(settled.get("sub") or 0)
    target_ord = verification.seq_key(seq, sub)
    check_key, member_keys, label = _resolve_settled_target(
        settled, cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    cmd_hash = fingerprint(cmd.strip()) if cmd and cmd.strip() else ""
    dir_fp = dir_fingerprint(exec_dir) or str(settled.get("dirFp") or "")
    eff_step = step if type(step) is int else (settled.get("step") if type(settled.get("step")) is int else None)

    removed_in_current = False
    log = session.get("outcomeLog")
    if isinstance(log, list) and remove_outcome:
        before = len(log)
        log[:] = [rec for rec in log if verification.rec_seq_key(rec) != target_ord]
        removed_in_current = len(log) != before

    removed_in_prior = False
    if remove_outcome:
        for bucket in session.get("priorTurns") or []:
            if not isinstance(bucket, dict) or not isinstance(bucket.get("outcomes"), list):
                continue
            outs = bucket["outcomes"]
            before = len(outs)
            outs[:] = [rec for rec in outs if verification.rec_seq_key(rec) != target_ord]
            if len(outs) != before:
                removed_in_prior = True
                if not bucket.get("tripped") and outcomes_would_trip(session, config, outs):
                    bucket["tripped"] = True
        if removed_in_prior:
            _sync_prior_mirror(session)

    verification.revoke_pass(
        session,
        check_key=check_key,
        member_keys=member_keys,
        revision=revision,
        seq=seq,
        sub=sub,
        label=label,
        event_key=event_key,
        config=config,
        ambiguous=bool(settled.get("ambiguous")),
    )
    touch_recent_call(session, event_key)
    remember_cancelled_call(
        session,
        event_key,
        has_id=has_call_id,
        is_check=bool(check_key),
        step=eff_step,
        planner_step=planner_step,
        cmd_hash=cmd_hash,
        dir_fp=dir_fp,
    )
    orig_ekey = str(settled.get("ekey") or "")
    if orig_ekey and orig_ekey != event_key:
        touch_recent_call(session, orig_ekey)
        remember_cancelled_call(
            session,
            orig_ekey,
            has_id=not bool(settled.get("anon")),
            is_check=bool(check_key),
            step=eff_step,
            planner_step=planner_step,
            cmd_hash=cmd_hash,
            dir_fp=dir_fp,
        )
    if remove_outcome:
        _settled_calls(session).pop(event_key, None)
        if orig_ekey and orig_ekey != event_key:
            _settled_calls(session).pop(orig_ekey, None)
        if removed_in_current and isinstance(log, list):
            _replay_outcomes(session, config, log, allow_untrip=False)
        if removed_in_prior:
            sync_breaker_state(session, config)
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
    planner_step: int | None = None,
    start_step: int | None = None,
    has_call_id: bool = True,
    exec_dir: str = "",
    anchor_fp: str = "",
    update_failures: bool = True,
) -> None:
    """已认证通过的调用收到冲突明确失败回调时，在证据账本改写为失败并重算组合键、成员键及所属回合熔断。"""
    revision, seq = settled["rev"], settled["seq"]
    sub = int(settled.get("sub") or 0)
    check_key, member_keys, label = _resolve_settled_target(
        settled, cmd, config, exec_dir=exec_dir, anchor_fp=anchor_fp
    )
    eff_step = claimed_step if type(claimed_step) is int else (
        settled.get("step") if type(settled.get("step")) is int else None
    )
    # 仅汇总确凿的启动/规划步（不混入可能跨界的结果步号），供跨回合桶纠偏使用
    start_cands = [
        s for s in (start_step, settled.get("startStep"), planner_step) if type(s) is int
    ]
    eff_start_step = min(start_cands) if start_cands else None
    cmd_hash = (fingerprint(cmd.strip()) if cmd and cmd.strip() else "") or str(settled.get("cmdHash") or "")
    dir_fp = dir_fingerprint(exec_dir) or str(settled.get("dirFp") or "")
    raw_from_anon = settled.get("fromAnon")
    from_anon: bool | None = raw_from_anon if type(raw_from_anon) is bool else None
    if type(eff_step) is int:
        verification.remember_claim(session, eff_step)
    settled_unverified = bool(settled.get("unverifiedLaunch") or settled.get("unverifiedRev"))
    remember_settled(
        session,
        event_key,
        revision,
        seq,
        ok=False,
        sub=sub,
        check_key=check_key,
        member_keys=member_keys,
        label=label,
        step=eff_step,
        start_step=eff_start_step,
        anon=not has_call_id,
        from_anon=from_anon,
        dir_fp=dir_fp,
        cmd_hash=cmd_hash,
        unverified_launch=settled_unverified,
        tx_pos=settled.get("txPos"),
    )
    touch_recent_call(session, event_key)
    remember_cancelled_call(
        session,
        event_key,
        has_id=has_call_id,
        is_check=bool(check_key),
        step=eff_step,
        planner_step=planner_step,
        cmd_hash=cmd_hash,
        dir_fp=dir_fp,
    )
    orig_ekey = str(settled.get("ekey") or "")
    if orig_ekey and orig_ekey != event_key:
        touch_recent_call(session, orig_ekey)
        remember_cancelled_call(
            session,
            orig_ekey,
            has_id=not bool(settled.get("anon")),
            is_check=bool(check_key),
            step=eff_step,
            planner_step=planner_step,
            cmd_hash=cmd_hash,
            dir_fp=dir_fp,
        )
        remember_settled(
            session,
            orig_ekey,
            revision,
            seq,
            ok=False,
            sub=sub,
            check_key=check_key,
            member_keys=member_keys,
            label=label,
            step=eff_step,
            start_step=eff_start_step,
            anon=bool(settled.get("anon")),
            from_anon=from_anon,
            dir_fp=dir_fp,
            cmd_hash=cmd_hash,
            unverified_launch=settled_unverified,
            tx_pos=settled.get("txPos"),
        )
    if check_key:
        verification.apply_settled_failure(
            session,
            key=check_key,
            label=label,
            revision=revision,
            seq=seq,
            sub=sub,
            code=code,
            member_keys=member_keys,
            replace_pass=True,
            event_key=event_key,
            result_step=eff_step,
            config=config,
            anon=not has_call_id,
        )
        _tag_settled_unverified_and_step(
            session,
            seq=seq,
            sub=sub,
            event_key=event_key,
            check_keys=[check_key, *member_keys],
            step=eff_step,
            start_step=eff_start_step,
            unverified_launch=settled_unverified,
        )
    if update_failures and (check_key or not readonly):
        dirty = bool(
            session.get("dirtySinceLastTest")
            or session.get("turnSourceEdited")
            or session.get("editedSourceFiles")
        )
        account_outcome(
            session,
            config,
            seq=seq,
            sub=sub,
            revision=revision,
            ok=False,
            command=label or command_label(cmd),
            error=error or (f"exit status {code}" if code is not None else "tool execution failed"),
            test=bool(check_key),
            dirty=dirty,
            check_key=check_key,
            member_keys=member_keys,
            step=eff_step,
            start_step=eff_start_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
            anon=not has_call_id,
            dir_fp=dir_fp,
            verified_start_step=eff_start_step,
            unverified_launch=settled_unverified,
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
    session: dict,
    event_key: str,
    *,
    step: int | None = None,
    cmd_hash: str = "",
    has_id: bool = True,
    tx_pos: dict[str, Any] | None = None,
) -> bool:
    """在 PreToolUse 阶段为非只读普通命令提前分配执行序号 seq，独立于 calls 与检查表防同批乱序误熔断。"""
    if not event_key:
        return False
    clean_tp = _clean_local_tx_pos(tx_pos)
    order = _plain_order(session)
    if event_key in order:
        changed = False
        if type(step) is int and type(order[event_key].get("step")) is not int:
            order[event_key]["step"] = step
            changed = True
        if cmd_hash and not order[event_key].get("cmdHash"):
            order[event_key]["cmdHash"] = str(cmd_hash)[:64]
            changed = True
        # 重复 PreToolUse 绝不覆盖或 rebase 已记录的启动 txPos
        if clean_tp and not order[event_key].get("txPos"):
            order[event_key]["txPos"] = clean_tp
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
    if not has_id:
        ent["anon"] = True
    if clean_tp:
        ent["txPos"] = clean_tp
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
    start_step: int | None = None,
    call_id: str = "",
    event_key: str = "",
    dirty: bool = False,
    cmd_hash: str = "",
    unverified_launch: bool = False,
    tx_pos: dict[str, Any] | None = None,
) -> None:
    """登记结果未确认的非只读普通命令（须具备精确 step 或 callId），独立于检查队列静默 FIFO 淘汰。"""
    if type(step) is not int and not call_id:
        return
    clean_tp = _clean_local_tx_pos(tx_pos)
    eff_start = start_step if type(start_step) is int else (step if type(step) is int else None)
    queue = _plain_queue(session)
    for item in queue:
        if isinstance(item, dict) and _plain_matches(item, call_id=call_id, event_key=event_key, step=step):
            if type(step) is int and type(item.get("step")) is not int:
                item["step"] = step
            if eff_start is not None and type(item.get("startStep")) is not int:
                item["startStep"] = eff_start
            if event_key and not item.get("eventKey"):
                item["eventKey"] = str(event_key)[:64]
            if cmd_hash and not item.get("cmdHash"):
                item["cmdHash"] = str(cmd_hash)[:64]
            if unverified_launch and item.get("unverifiedLaunch") is not True:
                item["unverifiedLaunch"] = True
            if clean_tp and not item.get("txPos"):
                item["txPos"] = clean_tp
            return
    entry: dict[str, Any] = {
        "seq": seq,
        "rev": revision,
        "label": command_label(label)[:120],
        "dirty": bool(dirty),
    }
    if type(step) is int:
        entry["step"] = step
    if eff_start is not None:
        entry["startStep"] = eff_start
    if call_id:
        entry["callId"] = str(call_id)[:64]
    if event_key:
        entry["eventKey"] = str(event_key)[:64]
    if cmd_hash:
        entry["cmdHash"] = str(cmd_hash)[:64]
    if unverified_launch:
        entry["unverifiedLaunch"] = True
    if clean_tp:
        entry["txPos"] = clean_tp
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


def _is_session_dirty(session: dict) -> bool:
    """判断会话当前是否存在未验证的源码改动脏标记。"""
    return bool(
        session.get("dirtySinceLastTest")
        or session.get("turnSourceEdited")
        or session.get("editedSourceFiles")
    )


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
    start_step: int | None = None,
    call_id: str = "",
    has_call_id: bool | None = None,
    min_step: int | None = None,
    seq: int | None = None,
    sub: int = 0,
    from_anon: bool = False,
    event_key: str = "",
    claimed_step: int | None = None,
    exec_dir: str = "",
    override_dir_fp: str = "",
    anchor_fp: str = "",
    fallback_key: str = "",
    fallback_members: list[str] | tuple[str, ...] = (),
    fallback_label: str = "",
    fallback_member_pairs: list[list[str]] | None = None,
    unverified_launch: bool = False,
    evidence_source: str = "",
    is_in_progress: bool = False,
    start_tree: dict[str, Any] | None = None,
    tree: dict[str, Any] | None = None,
    reason: str = "",
    plan_id: str = "",
    plan_bound: bool = False,
    build_identity: dict[str, Any] | None = None,
    tx_pos: dict[str, Any] | None = None,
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
    dir_fp = override_dir_fp or dir_fingerprint(exec_dir)
    is_anon = (not has_call_id) if isinstance(has_call_id, bool) else (not bool(call_id))
    if type(seq) is not int or seq <= 0:
        seq = verification.next_seq(session)
        sub = 0
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    used_step = claimed_step if type(claimed_step) is int else step
    if status in ("passed", "failed"):
        # 即时结算时同步登记已消耗的结果行步号，防止后续调用重复认领
        if type(used_step) is int:
            verification.remember_claim(session, used_step)
    effective_status = status if reliable or error else "unknown"
    # 防御性兜底：任何绕过 outcome_with_step 的调用若无明确退出码 0，绝不得记为 passed
    if effective_status == "passed" and code != 0:
        effective_status = "unknown"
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
                sub=eff_sub,
                check_key=open_key,
                member_keys=open_members,
                label=open_label,
                step=used_step,
                start_step=start_step,
                anon=is_anon,
                from_anon=from_anon,
                dir_fp=dir_fp,
                unverified_launch=unverified_launch,
                tx_pos=tx_pos,
            )
        verification.apply_settled_failure(
            session,
            key=open_key,
            label=open_label,
            revision=revision,
            seq=seq,
            sub=eff_sub,
            code=code,
            event_key=event_key,
            result_step=used_step,
            config=config,
            anon=is_anon,
        )
        _tag_settled_unverified_and_step(
            session,
            seq=seq,
            sub=eff_sub,
            event_key=event_key,
            check_keys=[open_key, *open_members],
            step=used_step,
            start_step=start_step,
            unverified_launch=unverified_launch,
        )
    else:
        if effective_status in ("passed", "failed") and event_key:
            remember_settled(
                session,
                event_key,
                revision,
                seq,
                ok=(effective_status == "passed"),
                sub=eff_sub,
                check_key=open_key,
                member_keys=open_members,
                label=open_label,
                step=used_step,
                start_step=start_step,
                anon=is_anon,
                from_anon=from_anon,
                dir_fp=dir_fp,
                cmd_hash=cmd_hash,
                unverified_launch=unverified_launch,
                tx_pos=tx_pos,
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
                start_step=start_step,
                call_id=call_id,
                cmd_hash=cmd_hash,
                min_step=min_step,
                reliable=reliable,
                seq=seq,
                sub=eff_sub,
                event_key=event_key,
                scope_commands=scope,
                check_key=open_key,
                check_label=open_label,
                member_pairs=member_pairs,
                anon=is_anon,
                dir_fp=dir_fp,
                unverified_launch=unverified_launch,
                source=evidence_source,
                start_tree=start_tree,
                tree=tree,
                reason=reason,
                plan_id=plan_id,
                plan_bound=plan_bound,
                build_identity=build_identity,
                tx_pos=tx_pos,
            )
            _tag_settled_unverified_and_step(
                session,
                seq=seq,
                sub=eff_sub,
                event_key=event_key,
                check_keys=[open_key, *open_members],
                step=used_step,
                start_step=start_step,
                unverified_launch=unverified_launch,
            )
    is_test_outcome = bool(parts) or settled_via_fallback
    if is_test_outcome:
        if effective_status == "failed" or bool(error):
            verification.bump_evidence_stat(session, "confirmedFail")
        elif effective_status == "unknown" and reliable and not is_in_progress:
            verification.bump_evidence_stat(session, "missingReceipt")
    if error and (is_test_outcome or not readonly):
        label = open_label if is_test_outcome else command_label(cmd)
        dirty = _is_session_dirty(session)
        account_outcome(
            session,
            config,
            seq=seq,
            sub=eff_sub,
            revision=revision,
            ok=False,
            command=label,
            error=error,
            test=is_test_outcome,
            dirty=dirty,
            check_key=open_key,
            member_keys=open_members,
            step=used_step,
            start_step=start_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
            anon=is_anon,
            dir_fp=dir_fp,
            unverified_launch=unverified_launch,
        )
    elif not error and reliable and effective_status == "passed" and not readonly:
        label = open_label if parts else command_label(cmd)
        account_outcome(
            session,
            config,
            seq=seq,
            sub=eff_sub,
            revision=revision,
            ok=True,
            command=label,
            test=bool(parts),
            dirty=False,
            check_key=open_key,
            member_keys=open_members,
            step=used_step,
            start_step=start_step,
            event_key=event_key,
            cmd_hash=cmd_hash,
            anon=is_anon,
            dir_fp=dir_fp,
            unverified_launch=unverified_launch,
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
        dirty = _is_session_dirty(session)
        enqueue_plain_pending(
            session,
            seq=seq,
            revision=revision,
            label=command_label(cmd),
            step=used_step,
            start_step=start_step,
            call_id=call_id,
            event_key=event_key,
            dirty=dirty,
            cmd_hash=cmd_hash,
            unverified_launch=unverified_launch,
            tx_pos=tx_pos,
        )


def _apply_virtual_check(
    virtual_checks: dict[str, dict[str, Any]],
    rec: dict[str, Any],
    required: dict[str, Any] | set[str] | frozenset[str] = frozenset(),
) -> None:
    """在重放虚拟快照上应用单条脱敏结算结果，与 record() 规则同构。"""
    ckey = rec.get("ckey") or ""
    if not rec["test"] or not ckey:
        return
    mkeys = rec.get("mkeys") or []
    rev, seq = rec["rev"], rec["seq"]
    if rec["ok"] and mkeys:
        if ckey in required:
            virtual_checks[ckey] = {"name": ckey, "revision": rev, "exitCode": 0, "status": "passed", "seq": seq}
        else:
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


def _prior_turns(session: dict[str, Any]) -> list[dict[str, Any]]:
    turns = session.get("priorTurns")
    if not isinstance(turns, list):
        turns = session["priorTurns"] = []
    return turns


def _any_prior_tripped(session: dict[str, Any]) -> bool:
    return any(isinstance(t, dict) and bool(t.get("tripped")) for t in _prior_turns(session))


def _sync_prior_mirror(session: dict[str, Any]) -> None:
    """将最新非空历史回合桶同步到兼容镜像字段 priorTurnOutcomes。"""
    turns = _prior_turns(session)
    mirror: list[dict[str, Any]] = []
    for t in reversed(turns):
        if isinstance(t, dict) and isinstance(t.get("outcomes"), list) and t["outcomes"]:
            mirror = list(t["outcomes"][-MAX_PRIOR_OUTCOMES:])
            break
    session["priorTurnOutcomes"] = mirror


def sync_breaker_state(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    *,
    current_tripped: bool | None = None,
    allow_untrip: bool = True,
) -> bool:
    """按 粘性预置 ∨ 任一历史回合桶 ∨ 当前回合 合成最终 circuitBreakerTripped 状态。"""
    if config is None or breaker_mode(config) == "off":
        return False
    was_tripped = bool(session.get("circuitBreakerTripped"))
    prior_trip = _any_prior_tripped(session)
    sticky = bool(session.get("breakerSticky"))
    if current_tripped is None:
        cur_log = session.get("outcomeLog") if isinstance(session.get("outcomeLog"), list) else []
        cur_trip = outcomes_would_trip(session, config, cur_log)
        if not cur_trip and session.get("outcomeTrimmed") and was_tripped and not prior_trip and not sticky:
            cur_trip = True
    else:
        cur_trip = bool(current_tripped)
    effective = sticky or prior_trip or cur_trip
    if not allow_untrip and was_tripped:
        effective = True
    if effective:
        if not was_tripped:
            session["circuitBreakerTripped"] = True
            session["breakerAskTriggered"] = False
            session["breakerPrompted"] = False
            session["pendingBreakerUnlockCallIds"] = []
        else:
            session["circuitBreakerTripped"] = True
    elif was_tripped and not session.get("breakerAskTriggered"):
        session["circuitBreakerTripped"] = False
        session["breakerPrompted"] = False
        session["pendingBreakerUnlockCallIds"] = []
        if not (session.get("outcomeLog") or []):
            failure_tracker.reset_failures(session)
    return bool(session.get("circuitBreakerTripped"))


def _bucket_has_inflight(session: dict[str, Any], start_seq: int, end_seq: int) -> bool:
    """检查是否存在启动序号落在该历史回合桶 (start_seq, end_seq] 内的未结在途调用。"""
    if end_seq <= start_seq:
        return False
    for info in _calls(session).values():
        if isinstance(info, dict) and type(info.get("seq")) is int and start_seq < info["seq"] <= end_seq:
            return True
    for it in session.get("pendingReconciles") or ():
        if isinstance(it, dict) and type(it.get("seq")) is int and start_seq < it["seq"] <= end_seq:
            return True
    for info in _plain_order(session).values():
        if isinstance(info, dict) and type(info.get("seq")) is int and start_seq < info["seq"] <= end_seq:
            return True
    for it in _plain_queue(session):
        if isinstance(it, dict) and type(it.get("seq")) is int and start_seq < it["seq"] <= end_seq:
            return True
    return False


def archive_turn_outcomes(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    *,
    outcomes: list[dict[str, Any]],
    start_step: int | None,
    end_step: int | None,
    start_seq: int,
    end_seq: int,
    trimmed: bool = False,
    force_tripped: bool = False,
) -> None:
    """将即将封口的回合归档进按回合隔离的 priorTurns 桶，支持跨三轮以上延迟结算与独立熔断重算。"""
    ordered = sorted(
        (rec for rec in outcomes if isinstance(rec, dict) and type(rec.get("seq")) is int),
        key=verification.rec_seq_key,
    )
    was_trimmed = bool(trimmed or len(ordered) > 64)
    if len(ordered) > 64:
        ordered = ordered[-64:]
    tripped = bool(force_tripped) or outcomes_would_trip(session, config, ordered)
    bucket: dict[str, Any] = {
        "startStep": start_step if type(start_step) is int else None,
        "endStep": end_step if type(end_step) is int else None,
        "startSeq": max(0, int(start_seq)),
        "endSeq": max(0, int(end_seq)),
        "outcomes": ordered,
        "trimmed": was_trimmed,
        "tripped": tripped,
    }
    turns = _prior_turns(session)
    turns.append(bucket)

    threshold = max(1, int((config or {}).get("circuitBreakerThreshold") or 3))

    def _can_trip_on_correction(t: dict[str, Any]) -> bool:
        outs = [r for r in (t.get("outcomes") or []) if isinstance(r, dict)]
        pass_count = sum(1 for r in outs if r.get("ok"))
        if pass_count <= 0:
            return False
        # 只要回合内存在可被后续终态失败更正的通过记录且总记录数不少于熔断阈值，全部/部分更正就可能触发熔断，软上限下必须保留
        if len(outs) >= threshold:
            return True
        fails_only = [r for r in outs if not r.get("ok")]
        return outcomes_would_trip(session, config, fails_only)

    # 超过软上限 8 时优先清理已无在途调用、未熔断且撤销/改判通过也不可能触发熔断的死回合，保持常规状态精简；
    # 超过硬上限 64 时按最小信息损失顺序淘汰：空流水 -> 无失败记录 -> 失败数最少
    while len(turns) > SOFT_PRIOR_TURNS:
        dead_idx = next(
            (
                i for i, t in enumerate(turns)
                if not t.get("tripped")
                and not _bucket_has_inflight(session, int(t.get("startSeq") or 0), int(t.get("endSeq") or 0))
                and not _can_trip_on_correction(t)
            ),
            None,
        )
        if dead_idx is not None:
            turns.pop(dead_idx)
            continue
        if len(turns) <= MAX_PRIOR_TURNS:
            break
        empty_idx = next(
            (i for i, t in enumerate(turns) if not t.get("tripped") and not (t.get("outcomes") or [])),
            None,
        )
        if empty_idx is not None:
            turns.pop(empty_idx)
            continue
        no_fail_idx = next(
            (
                i for i, t in enumerate(turns)
                if not t.get("tripped") and all(r.get("ok") for r in (t.get("outcomes") or []) if isinstance(r, dict))
            ),
            None,
        )
        if no_fail_idx is not None:
            turns.pop(no_fail_idx)
            continue
        untripped = [i for i, t in enumerate(turns) if not t.get("tripped")]
        if untripped:
            victim_idx = min(
                untripped,
                key=lambda i: (
                    sum(1 for r in (turns[i].get("outcomes") or []) if isinstance(r, dict) and not r.get("ok")),
                    i,
                ),
            )
            turns.pop(victim_idx)
        else:
            turns.pop(0)
    _sync_prior_mirror(session)


def _has_prior_turn_outcome(
    session: dict[str, Any], *, seq: int, sub: int = 0, event_key: str = ""
) -> bool:
    """判断给定调用（按 (seq, sub) 或非空 event_key）是否已归档存在于任一历史回合桶中。"""
    target_ord = verification.seq_key(seq, sub)
    for t in _prior_turns(session):
        if not isinstance(t, dict):
            continue
        for rec in t.get("outcomes") or ():
            if not isinstance(rec, dict):
                continue
            if verification.rec_seq_key(rec) == target_ord or (event_key and rec.get("ekey") == event_key):
                return True
    return False


def _bucket_step_matches(bucket: dict[str, Any], step: int) -> bool:
    s_lo, s_hi = bucket.get("startStep"), bucket.get("endStep")
    return (s_lo is None or step > s_lo) and (s_hi is None or step <= s_hi)


def _find_prior_turn_bucket(
    session: dict[str, Any],
    *,
    step: int | None,
    seq: int,
    sub: int = 0,
    event_key: str = "",
    prefer_existing: bool = True,
) -> dict[str, Any]:
    """按步号区间 (startStep, endStep] 与序号区间 (startSeq, endSeq] 定位所属历史回合桶；无冲突时优先原地命中既有记录所在桶。"""
    turns = _prior_turns(session)
    target_ord = verification.seq_key(seq, sub)
    if prefer_existing:
        for t in reversed(turns):
            if not isinstance(t, dict):
                continue
            for rec in t.get("outcomes") or ():
                if isinstance(rec, dict) and (
                    verification.rec_seq_key(rec) == target_ord or (event_key and rec.get("ekey") == event_key)
                ):
                    return t
    if type(step) is int:
        step_matches: list[dict[str, Any]] = []
        for t in turns:
            if not isinstance(t, dict):
                continue
            if _bucket_step_matches(t, step):
                step_matches.append(t)
        if len(step_matches) == 1:
            return step_matches[0]
        if len(step_matches) > 1:
            for t in reversed(step_matches):
                if int(t.get("startSeq") or 0) < seq <= int(t.get("endSeq") or 0):
                    return t
            return step_matches[-1]
    for t in reversed(turns):
        if not isinstance(t, dict):
            continue
        if int(t.get("startSeq") or 0) < seq <= int(t.get("endSeq") or 0):
            return t
    # 找不到已存历史桶时创建独立隔离桶，绝不混入不相干回合
    isolated: dict[str, Any] = {
        "startStep": (step - 1) if type(step) is int else None,
        "endStep": step if type(step) is int else None,
        "startSeq": max(0, seq - 1),
        "endSeq": max(0, seq),
        "outcomes": [],
        "trimmed": False,
        "tripped": False,
    }
    turns.insert(0, isolated)
    if len(turns) > MAX_PRIOR_TURNS:
        victim_idx = next((i for i, t in enumerate(turns) if t is not isolated and not t.get("tripped")), None)
        if victim_idx is not None:
            turns.pop(victim_idx)
    return isolated


def _recompute_prior_bucket_tripped(
    session: dict[str, Any], config: dict[str, Any] | None, bucket: dict[str, Any]
) -> None:
    """按历史桶内当前脱敏流水重算该桶熔断状态（未裁剪且未弹熔断确认时允许纠正误熔断）。"""
    outs = bucket.get("outcomes")
    if not isinstance(outs, list):
        outs = bucket["outcomes"] = []
    if outcomes_would_trip(session, config, outs):
        bucket["tripped"] = True
    elif not bucket.get("trimmed") and not session.get("breakerAskTriggered"):
        bucket["tripped"] = False


def _record_prior_turn_outcome(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    entry: dict[str, Any],
    *,
    bucket_step: int | None = None,
    verified_start_step: int | None = None,
) -> None:
    """把迟到的旧回合结算结果写入其真实所属历史桶；升级后更正若发现旧桶与精确启动步或启动序号冲突，迁移唯一记录并双桶重算。"""
    entry_start = entry.get("startStep") if type(entry.get("startStep")) is int else None
    entry_step = entry.get("step") if type(entry.get("step")) is int else None
    step_cands = [s for s in (verified_start_step, bucket_step, entry_start, entry_step) if type(s) is int]
    lookup_step = min(step_cands) if step_cands else None
    seq = entry["seq"]
    sub = int(entry.get("sub") or 0)
    target_ord = verification.seq_key(seq, sub)
    ev_key = str(entry.get("ekey") or "")

    turns = _prior_turns(session)
    existing_bucket: dict[str, Any] | None = None
    for t in reversed(turns):
        if not isinstance(t, dict):
            continue
        if any(
            isinstance(rec, dict)
            and (verification.rec_seq_key(rec) == target_ord or (ev_key and rec.get("ekey") == ev_key))
            for rec in (t.get("outcomes") or ())
        ):
            existing_bucket = t
            break

    migrated = False
    if existing_bucket is not None:
        conflict_step = type(verified_start_step) is int and not _bucket_step_matches(existing_bucket, verified_start_step)
        conflict_seq = (
            verified_start_step is None
            and int(existing_bucket.get("startSeq") or 0) > 0
            and seq <= int(existing_bucket.get("startSeq") or 0)
            and any(
                isinstance(alt, dict)
                and alt is not existing_bucket
                and int(alt.get("startSeq") or 0) < seq <= int(alt.get("endSeq") or 0)
                for alt in turns
            )
        )
        if conflict_step or conflict_seq:
            target_step = verified_start_step if conflict_step else None
            bucket = _find_prior_turn_bucket(
                session,
                step=target_step,
                seq=seq,
                sub=sub,
                event_key=ev_key,
                prefer_existing=False,
            )
            if bucket is not existing_bucket:
                old_outs = existing_bucket.get("outcomes")
                if isinstance(old_outs, list):
                    old_outs[:] = [
                        rec for rec in old_outs
                        if isinstance(rec, dict)
                        and verification.rec_seq_key(rec) != target_ord
                        and not (ev_key and rec.get("ekey") == ev_key)
                    ]
                _recompute_prior_bucket_tripped(session, config, existing_bucket)
                migrated = True
        else:
            bucket = existing_bucket
    else:
        bucket = _find_prior_turn_bucket(
            session, step=lookup_step, seq=seq, sub=sub, event_key=ev_key, prefer_existing=True
        )

    outs = bucket.get("outcomes")
    if not isinstance(outs, list):
        outs = bucket["outcomes"] = []
    replaced = any(
        isinstance(rec, dict)
        and (verification.rec_seq_key(rec) == target_ord or (ev_key and rec.get("ekey") == ev_key))
        for rec in outs
    )
    outs[:] = [
        rec for rec in outs
        if isinstance(rec, dict)
        and verification.rec_seq_key(rec) != target_ord
        and not (ev_key and rec.get("ekey") == ev_key)
    ]
    in_order = (not outs or target_ord > verification.rec_seq_key(outs[-1])) and not replaced and not migrated
    outs.append(entry)
    if not in_order:
        outs.sort(key=verification.rec_seq_key)
    if len(outs) > 64:
        del outs[:-64]
        bucket["trimmed"] = True
    _recompute_prior_bucket_tripped(session, config, bucket)
    _sync_prior_mirror(session)
    sync_breaker_state(
        session, config, allow_untrip=(migrated or (not in_order and not bucket.get("trimmed")))
    )


def _replay_outcomes(
    session: dict[str, Any],
    config: dict[str, Any] | None,
    log: list[dict[str, Any]],
    *,
    allow_untrip: bool,
) -> bool:
    """按执行序号 seq 从头重放当前回合脱敏结算流水，精确还原失败历史与熔断状态，且不抹除旧回合真实熔断或重复修改计数。

    返回流水最后一条是否达成整体验收通过（供调用方决定是否顺带清零 repeatedPatches）。
    """
    was_tripped = bool(session.get("circuitBreakerTripped"))
    session.update(
        lastFailureKey="", failureKind="", repeatedFailures=0,
        editFailCycles=0, consecutiveCmdFailures=0, lastFailSeq=0, lastPassSeq=0,
    )
    virtual_checks: dict[str, dict[str, Any]] = {}
    required = session.get("requiredChecks") or {}
    overflow = bool(session.get("checksOverflow"))
    latest_full_pass = False
    cur_tripped = False
    threshold = int((config or {}).get("circuitBreakerThreshold") or 3)
    breaker_enabled = config is not None and breaker_mode(config) != "off"
    for idx, rec in enumerate(log):
        _apply_virtual_check(virtual_checks, rec, required)
        seq = rec["seq"]
        is_last = idx == len(log) - 1
        if not rec["ok"]:
            failure_tracker.apply_failed(session, rec["key"], rec["kind"], rec["test"], rec["dirty"])
            session["lastFailSeq"] = max(int(session.get("lastFailSeq") or 0), seq)
            if breaker_enabled and (
                int(session.get("consecutiveCmdFailures") or 0) >= threshold
                or int(session.get("editFailCycles") or 0) >= threshold
                or int(session.get("repeatedFailures") or 0) >= threshold
            ):
                cur_tripped = True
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
    if config is not None and breaker_mode(config) != "off":
        sync_breaker_state(
            session,
            config,
            current_tripped=cur_tripped,
            allow_untrip=allow_untrip,
        )
    elif not allow_untrip and was_tripped:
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
    ordered = sorted(
        (rec for rec in outcomes if isinstance(rec, dict) and type(rec.get("seq")) is int),
        key=verification.rec_seq_key,
    )
    if not ordered:
        return False
    sim: dict[str, Any] = {
        "requiredChecks": session.get("requiredChecks") or {},
        "checksOverflow": bool(session.get("checksOverflow")),
        "circuitBreakerTripped": False,
        "breakerSticky": False,
        "priorTurns": [],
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
    sub: int = 0,
    revision: int,
    ok: bool,
    command: str,
    error: str = "",
    test: bool = False,
    dirty: bool = False,
    check_key: str = "",
    member_keys: list[str] | tuple[str, ...] = (),
    step: int | None = None,
    start_step: int | None = None,
    event_key: str = "",
    cmd_hash: str = "",
    anon: bool = False,
    dir_fp: str = "",
    verified_start_step: int | None = None,
    unverified_launch: bool = False,
) -> None:
    """即时结果与延迟回填共用的失败/通过统计入口。

    记录脱敏结算流水并按回合分桶、按 (seq, sub) 顺序重放，使任意到达顺序、跨多轮迟到结算或
    撤销重算都与逐条即时返回严格一致；早于当前已确认回合边界（turnStartStep / turnStartSeq）
    的旧轮结果精准归属原历史回合桶独立计算，绝不跨轮合并或覆盖其他回合的真实熔断。
    """
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    target_ord = verification.seq_key(seq, eff_sub)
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
    if eff_sub > 0:
        entry["sub"] = eff_sub
    if type(step) is int:
        entry["step"] = step
    if type(start_step) is int:
        entry["startStep"] = start_step
    if event_key:
        entry["ekey"] = str(event_key)[:64]
    if cmd_hash:
        entry["cmdHash"] = str(cmd_hash)[:64]
    if anon:
        entry["anon"] = True
    if dir_fp:
        entry["dirFp"] = str(dir_fp)[:64]
    if unverified_launch:
        entry["unverifiedLaunch"] = True

    # 跨回合分账：凡已在历史桶中存在原记录，或严格早于已确认边界（turnStartStep / turnStartSeq）的结果，
    # 均精准归属原历史桶独立计算，绝不跨轮混账或一单两记。
    is_pre_turn = (
        _has_prior_turn_outcome(session, seq=seq, sub=eff_sub, event_key=event_key)
        or is_prior_turn_activity(session, step=step, start_step=start_step, seq=seq)
    )
    if is_pre_turn:
        b_steps = [s for s in (verified_start_step, start_step, step) if type(s) is int]
        _record_prior_turn_outcome(
            session,
            config,
            entry,
            bucket_step=(min(b_steps) if b_steps else None),
            verified_start_step=verified_start_step,
        )
        return

    log = session.get("outcomeLog")
    if not isinstance(log, list):
        log = session["outcomeLog"] = []
    # 若旧会话或单测在无流水且无历史熔断桶时手动预置了失败计数/熔断锁，走增量分支避免抹掉预置状态
    if not log and not _any_prior_tripped(session) and (
        int(session.get("consecutiveCmdFailures") or 0) > 0
        or int(session.get("editFailCycles") or 0) > 0
        or int(session.get("repeatedFailures") or 0) > 0
        or bool(session.get("circuitBreakerTripped"))
    ):
        if bool(session.get("circuitBreakerTripped")):
            session["breakerSticky"] = True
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
    replaced = any(isinstance(rec, dict) and verification.rec_seq_key(rec) == target_ord for rec in log)
    log[:] = [rec for rec in log if verification.rec_seq_key(rec) != target_ord]
    in_order = (not log or target_ord > verification.rec_seq_key(log[-1])) and not replaced
    log.append(entry)
    if not in_order:
        log.sort(key=verification.rec_seq_key)
    if len(log) > 64:
        del log[:-64]
        session["outcomeTrimmed"] = True
    # 乱序插入且当前轮流水未裁剪时允许纠正当前轮因中间通过迟到造成的误熔断，同时绝不解除其他历史回合的真实熔断
    latest_full_pass = _replay_outcomes(
        session, config, log, allow_untrip=(not in_order and not session.get("outcomeTrimmed"))
    )
    # 仅当本次新到达的结果本身是当前版本的最新通过且整体验收通过时，才顺带清零重复修改计数
    if (latest_full_pass and entry["ok"] and log and verification.rec_seq_key(log[-1]) == target_ord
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


def is_prior_turn_activity(
    session: dict[str, Any],
    *,
    step: int | None = None,
    start_step: int | None = None,
    seq: int | None = None,
) -> bool:
    """判断给定调用是否归属已封口的历史用户回合（区分启动/规划步号与结果落盘步号，旧轮迟到取消不得暂停当前轮自动重试）。"""
    turn_step = session.get("turnStartStep")
    turn_seq = int(session.get("turnStartSeq") or 0)
    if type(turn_step) is int:
        known_steps = [s for s in (start_step, step) if type(s) is int]
        if known_steps and min(known_steps) <= turn_step:
            return True
        if type(start_step) is int and start_step > turn_step:
            return False
        if type(seq) is int and seq > 0 and turn_seq > 0 and seq <= turn_seq:
            return True
        return False
    if type(seq) is int and seq > 0 and turn_seq > 0:
        return seq <= turn_seq
    return False


def _lookup_evidence_with_fallback(
    path: Path,
    own_step: int | None,
    call_id: str,
    *,
    allow_fallback_tail: bool,
    lookup_kw: dict[str, Any],
) -> tuple[str, int | None, int | None, bool]:
    """按默认 256KB 尾窗查找证据；未命中或仅命中 code=0 且大日志允许时再以 1MB 尾窗排查更早失败/取消。"""
    err, code, matched = lookup_evidence(path, own_step, call_id, **lookup_kw)
    used_fallback = False
    if allow_fallback_tail and (not err and code is None):
        fb_err, fb_code, fb_matched = lookup_evidence(
            path, own_step, call_id, max_bytes=FALLBACK_TAIL_READ_BYTES, **lookup_kw
        )
        if fb_err or fb_code is not None or (matched is None and type(fb_matched) is int):
            err, code, matched = fb_err, fb_code, fb_matched
            used_fallback = True
    elif allow_fallback_tail and not err and code == 0:
        # 256KiB 主窗仅命中成功退出码时仍扫 1MiB 兜底窗，防止更早的明确失败或取消终态被遮蔽
        fb_err, fb_code, fb_matched = lookup_evidence(
            path, own_step, call_id, max_bytes=FALLBACK_TAIL_READ_BYTES, **lookup_kw
        )
        if fb_err or (fb_code is not None and fb_code != 0):
            err, code, matched = fb_err, fb_code, fb_matched
            used_fallback = True
    return err, code, matched, used_fallback


def _lookup_call_planner_step(
    path: Path,
    call_id: str,
    *,
    used_fallback: bool,
    allow_fallback_tail: bool,
    tail_cache: dict[int, tuple[str, bool] | None],
    tx_pos: dict[str, Any] | None = None,
) -> int | None:
    """按精确 call_id 反查其规划步号（必要时校验 1MB 兜底窗完整性后再扩窗）。"""
    if not call_id:
        return None
    inspect_bytes = FALLBACK_TAIL_READ_BYTES if used_fallback else TAIL_READ_BYTES
    c_info = inspect_call_in_transcript(path, call_id, max_bytes=inspect_bytes, tail_cache=tail_cache)
    if c_info.get("plannerStep") is None and allow_fallback_tail and inspect_bytes < FALLBACK_TAIL_READ_BYTES:
        _, fb_untrusted, _ = _check_tx_pos_integrity(
            path,
            tx_pos,
            used_fallback=True,
            base_max_bytes=TAIL_READ_BYTES,
        )
        if not fb_untrusted:
            c_info = inspect_call_in_transcript(
                path, call_id, max_bytes=FALLBACK_TAIL_READ_BYTES, tail_cache=tail_cache
            )
    pstep = c_info.get("plannerStep")
    return pstep if type(pstep) is int else None


def _has_newer_active_check_in_queue(session: dict, queue: list[dict[str, Any]], cancel_seq: int | None) -> bool:
    """判断待对账检查队列中是否已有严格晚于当前取消项发起的当轮在途检查（排除 unverifiedLaunch 伪序号）。"""
    if type(cancel_seq) is not int or cancel_seq <= 0:
        return False
    for other in queue:
        if not isinstance(other, dict):
            continue
        if other.get("unverifiedLaunch") is True:
            continue
        other_seq = other.get("seq")
        if type(other_seq) is not int or other_seq <= cancel_seq:
            continue
        other_step = other.get("step") if type(other.get("step")) is int else None
        other_start = other.get("startStep") if type(other.get("startStep")) is int else other_step
        if not is_prior_turn_activity(session, step=other_step, start_step=other_start, seq=other_seq):
            return True
    return False


def _has_newer_active_check_in_session(
    session: dict,
    queue: list[dict[str, Any]],
    cancel_seq: int | None,
    *,
    exclude_ekey: str = "",
) -> bool:
    """判断会话中是否存在严格晚于当前取消项发起的当轮在途或已结算检查（防止旧取消误暂停更晚重试）。"""
    if type(cancel_seq) is not int or cancel_seq <= 0:
        return False
    if _has_newer_active_check_in_queue(session, queue, cancel_seq):
        return True
    cancelled_set = {str(x) for x in (session.get("cancelledCalls") or ()) if isinstance(x, str) and x}
    unverified_ekeys: set[str] = set()
    unverified_ords: set[tuple[int, int]] = set()
    for other in queue:
        if isinstance(other, dict) and other.get("unverifiedLaunch") is True:
            o_ek = _item_event_key(other)
            if o_ek:
                unverified_ekeys.add(o_ek)
            if type(other.get("seq")) is int and other["seq"] > 0:
                unverified_ords.add(verification.rec_seq_key(other))
    for ek, info in _calls(session).items():
        if not isinstance(info, dict):
            continue
        if info.get("unverifiedLaunch") is True or info.get("unverifiedRev") is True:
            unverified_ekeys.add(ek)
            if type(info.get("seq")) is int and info["seq"] > 0:
                unverified_ords.add(verification.rec_seq_key(info))
            continue
        if ek == exclude_ekey or ek in cancelled_set:
            continue
        other_seq = info.get("seq")
        if type(other_seq) is not int or other_seq <= cancel_seq:
            continue
        other_step = info.get("step") if type(info.get("step")) is int else None
        other_start = info.get("startStep") if type(info.get("startStep")) is int else other_step
        if not is_prior_turn_activity(session, step=other_step, start_step=other_start, seq=other_seq):
            return True
    settled = session.get("settledCalls")
    if isinstance(settled, dict):
        for ek, info in settled.items():
            if not isinstance(info, dict):
                continue
            if info.get("unverifiedLaunch") is True or info.get("unverifiedRev") is True:
                unverified_ekeys.add(ek)
                if type(info.get("seq")) is int and info["seq"] > 0:
                    unverified_ords.add(verification.rec_seq_key(info))
                continue
            if ek == exclude_ekey or ek in cancelled_set:
                continue
            other_seq = info.get("seq")
            if type(other_seq) is not int or other_seq <= cancel_seq:
                continue
            other_step = info.get("step") if type(info.get("step")) is int else None
            other_start = info.get("startStep") if type(info.get("startStep")) is int else other_step
            if not is_prior_turn_activity(session, step=other_step, start_step=other_start, seq=other_seq):
                return True
    for rec in session.get("evidenceLog") or ():
        if not isinstance(rec, dict) or rec.get("cancelled") is True or rec.get("unverifiedLaunch") is True:
            continue
        r_ek = str(rec.get("ekey") or "")
        if r_ek and (r_ek == exclude_ekey or r_ek in cancelled_set or r_ek in unverified_ekeys):
            continue
        if verification.rec_seq_key(rec) in unverified_ords:
            continue
        other_seq = rec.get("seq")
        if type(other_seq) is not int or other_seq <= cancel_seq:
            continue
        other_step = rec.get("step") if type(rec.get("step")) is int else None
        if not is_prior_turn_activity(session, step=other_step, start_step=other_step, seq=other_seq):
            return True
    for rec in session.get("outcomeLog") or ():
        if not isinstance(rec, dict) or rec.get("test") is not True or rec.get("unverifiedLaunch") is True:
            continue
        r_ek = str(rec.get("ekey") or "")
        if r_ek and (r_ek == exclude_ekey or r_ek in cancelled_set or r_ek in unverified_ekeys):
            continue
        if verification.rec_seq_key(rec) in unverified_ords:
            continue
        other_seq = rec.get("seq")
        if type(other_seq) is not int or other_seq <= cancel_seq:
            continue
        other_step = rec.get("step") if type(rec.get("step")) is int else None
        other_start = rec.get("startStep") if type(rec.get("startStep")) is int else other_step
        if not is_prior_turn_activity(session, step=other_step, start_step=other_start, seq=other_seq):
            return True
    checks = session.get("checks")
    if isinstance(checks, dict):
        for entry in checks.values():
            if not isinstance(entry, dict) or entry.get("status") not in ("passed", "failed"):
                continue
            if entry.get("unverifiedLaunch") is True or verification.rec_seq_key(entry) in unverified_ords:
                continue
            other_seq = entry.get("seq")
            if type(other_seq) is not int or other_seq <= cancel_seq:
                continue
            other_step = entry.get("step") if type(entry.get("step")) is int else None
            other_start = entry.get("startStep") if type(entry.get("startStep")) is int else other_step
            if not is_prior_turn_activity(session, step=other_step, start_step=other_start, seq=other_seq):
                return True
    return False


def _orphan_open_check_keys(session: dict) -> list[str]:
    """返回仅 PreToolUse 登记（在 calls 中且不在 pendingReconciles 中）且具备严格步号与命令指纹的孤立检查键列表。"""
    calls = _calls(session)
    if not calls:
        return []
    queued_ekeys = {
        _item_event_key(it)
        for it in (session.get("pendingReconciles") or ())
        if isinstance(it, dict)
    }
    candidates: list[tuple[tuple[int, int], str]] = []
    for ek, info in calls.items():
        if not isinstance(ek, str) or not ek or ek in queued_ekeys or not isinstance(info, dict):
            continue
        if info.get("unverifiedRev") is True or info.get("unverifiedLaunch") is True:
            continue
        rev, seq, step = info.get("rev"), info.get("seq"), info.get("step")
        cmd_hash = info.get("cmdHash")
        if (
            type(rev) is not int or rev < 0
            or type(seq) is not int or seq <= 0
            or type(step) is not int or step < 0
            or not isinstance(cmd_hash, str) or not cmd_hash
        ):
            continue
        sub = int(info.get("sub") or 0)
        candidates.append(((seq, sub), ek))
    candidates.sort(key=lambda pair: pair[0])
    return [ek for _, ek in candidates]


def _reconcile_orphan_cancelled_calls(
    session: dict,
    config: dict | None,
    path: Path,
    *,
    orphan_keys: list[str],
    allow_fallback_tail: bool,
    tail_cache: dict[int, tuple[str, bool] | None],
    update_failures: bool,
) -> bool:
    """精确退休已收到权威取消回执的 PreToolUse-only 孤立检查调用（零 pass/fail 记账、幂等、跨修订且不误伤在途重试）。"""
    if not orphan_keys:
        return False
    calls = _calls(session)
    step_counts: dict[int, int] = {}
    for info in calls.values():
        if isinstance(info, dict) and type(info.get("step")) is int:
            step_counts[info["step"]] = step_counts.get(info["step"], 0) + 1
    claimed = verification.claimed_steps(session)
    queued_steps = {
        it["step"]
        for it in (session.get("pendingReconciles") or ())
        if isinstance(it, dict) and type(it.get("step")) is int
    }
    changed = False
    for ek in orphan_keys:
        info = calls.get(ek)
        if not isinstance(info, dict):
            continue
        step = info.get("step")
        rev = info.get("rev")
        seq = info.get("seq")
        cmd_hash = str(info.get("cmdHash") or "")
        if type(step) is not int or step < 0 or type(rev) is not int or type(seq) is not int or not cmd_hash:
            continue
        if step_counts.get(step, 0) > 1 or step in claimed or step in queued_steps:
            continue
        is_anon = info.get("anon") is True
        dir_fp = str(info.get("dirFp") or "")
        tx_pos = info.get("txPos") if isinstance(info.get("txPos"), dict) else {}
        prev_dev = tx_pos.get("fileDev") if type(tx_pos.get("fileDev")) is int else None
        prev_ino = tx_pos.get("fileIno") if type(tx_pos.get("fileIno")) is int else None
        prev_size = tx_pos.get("fileSize") if type(tx_pos.get("fileSize")) is int else None
        prev_off = tx_pos.get("offset") if type(tx_pos.get("offset")) is int else None
        _, prim_untrusted, _ = _check_tx_pos_integrity(
            path,
            tx_pos,
            used_fallback=False,
            base_max_bytes=TAIL_READ_BYTES,
        )
        cancelled, p_step, matched_target = (
            (False, None, False)
            if prim_untrusted
            else lookup_orphan_command_cancellation(
                path,
                event_key=ek,
                step=step,
                cmd_hash=cmd_hash,
                is_anon=is_anon,
                dir_fp=dir_fp,
                dir_fp_resolver=dir_fingerprint,
                max_bytes=TAIL_READ_BYTES,
                tail_cache=tail_cache,
                prev_dev=prev_dev,
                prev_ino=prev_ino,
                prev_size=prev_size,
                prev_offset=prev_off,
            )
        )
        # 大日志即使末尾 256KB 已命中取消，仍须扩窗至 1MB 排查同 step DONE/冲突回执（且先校验 1MB 窗口完整性）
        if (cancelled or not matched_target) and allow_fallback_tail:
            _, fb_untrusted, _ = _check_tx_pos_integrity(
                path,
                tx_pos,
                used_fallback=True,
                base_max_bytes=TAIL_READ_BYTES,
            )
            if fb_untrusted:
                cancelled = False
            else:
                cancelled, p_step, _ = lookup_orphan_command_cancellation(
                    path,
                    event_key=ek,
                    step=step,
                    cmd_hash=cmd_hash,
                    is_anon=is_anon,
                    dir_fp=dir_fp,
                    dir_fp_resolver=dir_fingerprint,
                    max_bytes=FALLBACK_TAIL_READ_BYTES,
                    tail_cache=tail_cache,
                    prev_dev=prev_dev,
                    prev_ino=prev_ino,
                    prev_size=prev_size,
                    prev_offset=prev_off,
                )
        if not cancelled:
            continue
        # PreToolUse-only 孤立调用从未产生 PostToolUse unknown 占位或证据记录，
        # 仅精准移出 calls/pendingChecks 并登记取消指纹，绝不调用 cancel_pending_call 重算或剥离既有/更晚成功证据元数据。
        verification.remember_claim(session, step)
        claimed.add(step)
        close_call(session, ek)
        remember_cancelled_call(
            session,
            ek,
            has_id=not is_anon,
            is_check=True,
            step=step,
            planner_step=p_step,
            cmd_hash=cmd_hash,
            dir_fp=dir_fp,
        )
        eff_start = p_step if type(p_step) is int else step
        if (
            update_failures
            and not is_prior_turn_activity(session, step=step, start_step=eff_start, seq=seq)
            and not _has_newer_active_check_in_session(
                session, session.get("pendingReconciles") or [], seq, exclude_ekey=ek
            )
        ):
            mark_pause_retries(session, step=step, planner_step=p_step, seq=seq)
        changed = True
    return changed


def has_newer_cancel_than(session: dict, *, step: int | None = None) -> bool:
    """判断会话取消记录中是否存在步号严格晚于当前新执行命令的取消项，防止迟到回调误清更晚无关取消。"""
    if type(step) is not int:
        return False
    for ce in session.get("cancelledEntries") or ():
        if not isinstance(ce, dict):
            continue
        ce_step = ce.get("step")
        ce_pstep = ce.get("plannerStep")
        if (type(ce_step) is int and ce_step > step) or (type(ce_pstep) is int and ce_pstep > step):
            return True
    return False


def mark_pause_retries(
    session: dict,
    *,
    step: int | None = None,
    planner_step: int | None = None,
    seq: int | None = None,
) -> None:
    """置位 pauseRetries 并同步记录取消水位（步号与调用序号），防止更早命令迟到终态误清暂停。"""
    session["pauseRetries"] = True
    step_cands = [s for s in (step, planner_step) if type(s) is int and s >= 0]
    if step_cands:
        max_step = max(step_cands)
        cur_step = session.get("pauseRetriesStep")
        session["pauseRetriesStep"] = max(cur_step, max_step) if type(cur_step) is int else max_step
    cur_seq = int(session.get("pauseRetriesSeq") or 0)
    cand_seq = seq if (type(seq) is int and seq > 0) else int(session.get("checkSeq") or 0)
    if cand_seq > cur_seq:
        session["pauseRetriesSeq"] = cand_seq


def clear_pause_retries(session: dict) -> None:
    """清除 pauseRetries 及其取消水位。"""
    session["pauseRetries"] = False
    session["pauseRetriesStep"] = None
    session["pauseRetriesSeq"] = 0


def should_clear_pause_retries(
    session: dict,
    *,
    tool_name: str,
    step: int | None = None,
    start_step: int | None = None,
    seq: int | None = None,
) -> bool:
    """判断本次工具活动是否属于取消之后新启动的当轮动作，仅在确认新启动时才允许解除 pauseRetries。"""
    if not session.get("pauseRetries"):
        return False
    if is_prior_turn_activity(session, step=step, start_step=start_step, seq=seq):
        return False
    pause_seq = int(session.get("pauseRetriesSeq") or 0)
    if tool_name == "run_command" and pause_seq > 0 and type(seq) is int and seq > 0:
        # 具备来自 PreToolUse/预登记记录的单调调用序号时以真实事件序为准：取消前发起的迟到命令必满足 seq <= pause_seq，
        # 取消后新启动的命令必满足 seq > pause_seq（避免被无 Pre 乱序高步号如 stepIdx=99 永久锁住暂停）。
        return seq > pause_seq
    anchor_step = start_step if type(start_step) is int else (step if type(step) is int else None)
    if type(anchor_step) is int and has_newer_cancel_than(session, step=anchor_step):
        return False
    if type(step) is int and has_newer_cancel_than(session, step=step):
        return False
    pause_step = session.get("pauseRetriesStep")
    if tool_name == "run_command" and not (type(seq) is int and seq > 0):
        # 无有效预登记启动序号（含 None/0/负数/布尔）的 run_command 回落严格步号校验：
        # 仅当取消水位步号与当前启动步号均为整数且严格晚于取消水位时才允许解除暂停。
        return type(pause_step) is int and type(anchor_step) is int and anchor_step > pause_step
    if type(pause_step) is int and type(anchor_step) is int and anchor_step <= pause_step:
        return False
    return True


def _cancel_pending_check_item(
    session: dict,
    config: dict | None,
    queue: list[dict[str, Any]],
    item: dict[str, Any],
    *,
    ev_key: str,
    has_id: bool,
    step: int | None,
    planner_step: int | None,
    eff_start_step: int | None,
    update_failures: bool,
) -> None:
    """将已取消/被拦截的待对账检查项统一移出队列、登记取消记录并撤销占位。"""
    queue.remove(item)
    verification.remember_claim(session, step)
    close_call(session, ev_key)
    remember_cancelled_call(
        session,
        ev_key,
        has_id=has_id,
        is_check=True,
        step=step,
        planner_step=planner_step,
        cmd_hash=str(item.get("cmdHash") or ""),
        dir_fp=str(item.get("dirFp") or ""),
    )
    verification.cancel_pending_call(
        session,
        check_key=str(item.get("key") or ""),
        member_keys=[m[0] for m in (item.get("members") or [])],
        revision=item["revision"],
        seq=item["seq"],
        sub=int(item.get("sub") or 0),
        config=config,
    )
    if (
        update_failures
        and not is_prior_turn_activity(
            session, step=step, start_step=eff_start_step, seq=item.get("seq")
        )
        and not _has_newer_active_check_in_session(session, queue, item.get("seq"), exclude_ekey=ev_key)
    ):
        mark_pause_retries(session, step=step, planner_step=planner_step, seq=item.get("seq"))


def _cancel_pending_plain_item(
    session: dict,
    plain_queue: list[dict[str, Any]],
    item: dict[str, Any],
    *,
    ev_key: str,
    has_id: bool,
    step: int | None,
    planner_step: int | None,
    eff_start_step: int | None,
) -> None:
    """将已取消的普通待对账命令统一移出队列、登记取消记录并按当轮归属暂停重试。"""
    plain_queue.remove(item)
    if ev_key:
        touch_recent_call(session, ev_key)
        remember_cancelled_call(
            session,
            ev_key,
            has_id=has_id,
            is_check=False,
            step=step,
            planner_step=planner_step,
            cmd_hash=str(item.get("cmdHash") or ""),
        )
    if (
        not is_prior_turn_activity(session, step=step, start_step=eff_start_step, seq=item.get("seq"))
        and not _has_newer_active_check_in_session(
            session, session.get("pendingReconciles") or [], item.get("seq"), exclude_ekey=ev_key
        )
    ):
        mark_pause_retries(session, step=step, planner_step=planner_step, seq=item.get("seq"))


def _reconcile_check_queue(
    session: dict,
    config: dict | None,
    path: Path,
    *,
    allow_fallback_tail: bool,
    tail_cache: dict[int, tuple[str, bool] | None],
    update_failures: bool,
    workspace_dir: str | Path | None = None,
    plugin_root: Path | None = None,
) -> bool:
    """按执行序逐条结算待对账检查项（含无起点版本回溯、取消阻断与结果记账）。"""
    changed = False
    queue = session["pendingReconciles"]
    # 跟踪本次对账中由旧项取消新置位的 pauseRetries 最高序号，防止同轮更晚的真实重跑被旧取消误放行
    paused_by_cancel_seq: int | None = None
    # 已认领的结果行：历史已结算调用的步号 + 仍在队列中绑定了步号的调用
    claimed = verification.claimed_steps(session)
    for item in sorted(list(queue), key=verification.rec_seq_key):
        if item not in queue:
            continue
        own_step = item.get("step")
        orig_start_step = (
            item.get("startStep")
            if type(item.get("startStep")) is int
            else (own_step if type(own_step) is int else None)
        )
        item_cid = str(item.get("callId") or "").strip()
        lookup_kw = dict(
            cmd_hash=str(item.get("cmdHash") or ""),
            min_step=item.get("minStep"),
            launch_floor=item.get("launchFloor"),
            max_planner_step=verification.planner_ceiling(
                session, item["revision"], item.get("launchFloor")
            ),
            exclude_steps=claimed - {own_step},
            tail_cache=tail_cache,
        )
        _tx_pos = item.get("txPos") if isinstance(item.get("txPos"), dict) else {}
        _prev_dev = _tx_pos.get("fileDev") if type(_tx_pos.get("fileDev")) is int else None
        _prev_ino = _tx_pos.get("fileIno") if type(_tx_pos.get("fileIno")) is int else None
        _prev_size = _tx_pos.get("fileSize") if type(_tx_pos.get("fileSize")) is int else None
        _prev_off = _tx_pos.get("offset") if type(_tx_pos.get("offset")) is int else None
        # 在执行任何证据读取、步号认领、rebind_pending_revision、取消退休或 pauseRetries 置位之前，
        # 先按本项启动 txPos 核验主读窗完整性（纯 window_gap 且可安全扩窗时再按 1MiB 兜底窗复核）
        _tx_integ_pre, _tx_untrusted_pre, _tx_reason_pre = _check_tx_pos_integrity(
            path,
            _tx_pos,
            used_fallback=False,
            base_max_bytes=TAIL_READ_BYTES,
        )
        _item_allow_fb = bool(allow_fallback_tail)
        _pre_fb_ok = False
        if _tx_untrusted_pre:
            _can_fb_pre = (
                _item_allow_fb
                and _tx_reason_pre == "transcript_window_gap"
                and _tx_integ_pre.get("replaced") is not True
            )
            if _can_fb_pre:
                _, _tx_untrusted_fb, _ = _check_tx_pos_integrity(
                    path,
                    _tx_pos,
                    used_fallback=True,
                    base_max_bytes=TAIL_READ_BYTES,
                )
                _pre_fb_ok = not _tx_untrusted_fb
            if not _pre_fb_ok:
                # 不可信日志（非官方名/symlink/替换 inode/缩小/无法覆盖缺口）：
                # 绝对禁止打开或解析该文件，也不得修改 step/startStep/revision、写入 claimedSteps、
                # 退休 pendingReconciles/calls 或触碰 pauseRetries。
                # Stop 路径的 unknown 诊断与 queryOnly 独立回执由 record_untrusted_pending_check_diagnostics
                # 仅基于可信启动元数据落盘。
                continue
        err, code, matched, used_fallback = _lookup_evidence_with_fallback(
            path, own_step, item_cid, allow_fallback_tail=_item_allow_fb, lookup_kw=lookup_kw
        )
        # 若实际动用了 1MiB 兜底窗，再次核验兜底窗完整性（杜绝主窗放行但扩窗读入未覆盖/已替换内容）
        if used_fallback:
            _, _tx_untrusted_used_fb, _ = _check_tx_pos_integrity(
                path,
                _tx_pos,
                used_fallback=True,
                base_max_bytes=TAIL_READ_BYTES,
            )
            if _tx_untrusted_used_fb:
                continue
        if type(matched) is int:
            # 命中结果行（哪怕仍在 RUNNING）即绑定并认领，同时保留原始启动步号防跨轮越界误判
            if orig_start_step is not None and type(item.get("startStep")) is not int:
                item["startStep"] = orig_start_step
                changed = True
            if matched != own_step:
                item["step"] = matched
                changed = True
            claimed.add(matched)
        item_pstep = _lookup_call_planner_step(
            path,
            item_cid,
            used_fallback=used_fallback,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
            tx_pos=_tx_pos,
        )
        start_cands = [s for s in (orig_start_step, item_pstep) if type(s) is int]
        eff_start_step = min(start_cands) if start_cands else None
        # 若入队时缺乏 PreToolUse 启动记录且原本无步号，找回真实规划/结果步号后向下修正所属源码版本并从账本恢复原版本状态
        rebound_from_anon = False
        if item.get("unverifiedLaunch") and own_step is None:
            rev_cands = [s for s in (eff_start_step, matched) if type(s) is int]
            if rev_cands:
                old_item_rev = item["revision"]
                old_item_seq = item["seq"]
                old_item_sub = int(item.get("sub") or 0)
                matched_anon = _consume_matching_anonymous_open_call(
                    session,
                    steps=set(rev_cands),
                    cmd_hash=str(item.get("cmdHash") or ""),
                    dir_fp=str(item.get("dirFp") or ""),
                    exclude_ekey=_item_event_key(item),
                )
                inferred_rev = verification.revision_for_step(session, min(rev_cands))
                new_item_seq = old_item_seq
                new_item_sub = old_item_sub
                if isinstance(matched_anon, dict) and type(matched_anon.get("rev")) is int:
                    if matched_anon["rev"] < inferred_rev:
                        inferred_rev = matched_anon["rev"]
                    if matched_anon["rev"] < old_item_rev and type(matched_anon.get("seq")) is int:
                        new_item_seq = matched_anon["seq"]
                        new_item_sub = int(matched_anon.get("sub") or 0)
                    rebound_from_anon = True
                if inferred_rev < old_item_rev:
                    item["revision"] = inferred_rev
                    item["seq"] = new_item_seq
                    if new_item_sub > 0:
                        item["sub"] = new_item_sub
                    else:
                        item.pop("sub", None)
                    ev_rebind = _item_event_key(item)
                    if ev_rebind:
                        c_ent = _calls(session).get(ev_rebind)
                        if isinstance(c_ent, dict):
                            c_ent["rev"] = inferred_rev
                            c_ent["seq"] = new_item_seq
                            if new_item_sub > 0:
                                c_ent["sub"] = new_item_sub
                            else:
                                c_ent.pop("sub", None)
                            if rebound_from_anon:
                                c_ent["fromAnon"] = True
                        if ev_rebind in (session.get("pendingChecks") or {}):
                            session["pendingChecks"][ev_rebind] = inferred_rev
                    verification.rebind_pending_revision(
                        session,
                        check_key=str(item.get("key") or ""),
                        member_keys=[m[0] for m in (item.get("members") or [])],
                        old_rev=old_item_rev,
                        old_seq=old_item_seq,
                        old_sub=old_item_sub,
                        new_rev=inferred_rev,
                        new_seq=new_item_seq,
                        new_sub=new_item_sub,
                        event_key=ev_rebind,
                        call_id=item_cid,
                        config=config,
                    )
                    changed = True
        if failure_tracker.cancelled(err):
            step_now = item.get("step") if type(item.get("step")) is int else None
            was_paused = bool(session.get("pauseRetries"))
            _cancel_pending_check_item(
                session,
                config,
                queue,
                item,
                ev_key=_item_event_key(item),
                has_id=bool(item_cid),
                step=step_now,
                planner_step=item_pstep,
                eff_start_step=eff_start_step,
                update_failures=update_failures,
            )
            if not was_paused and session.get("pauseRetries"):
                item_seq = int(item.get("seq") or 0)
                if paused_by_cancel_seq is None or item_seq > paused_by_cancel_seq:
                    paused_by_cancel_seq = item_seq
            changed = True
            continue
        if err or (code is not None and code != 0):
            status = "failed"
        elif code == 0:
            status = "passed"
        else:
            continue
        item_step = item.get("step") if type(item.get("step")) is int else None
        item_anon = not bool(item_cid)
        item_dir_fp = str(item.get("dirFp") or "")
        item_cmd_hash = str(item.get("cmdHash") or "")
        ev_key = _item_event_key(item)
        eff_pstep: int | None = item_pstep if type(item_pstep) is int else (
            orig_start_step if (type(orig_start_step) is int and orig_start_step != item_step) else None
        )
        if eff_pstep is None and (type(item_step) is int or item_cid):
            bounds_bytes = FALLBACK_TAIL_READ_BYTES if used_fallback else TAIL_READ_BYTES
            eff_pstep, _ = lookup_planner_step_bounds(
                path,
                item_step,
                call_id=item_cid,
                cmd_hash=item_cmd_hash,
                max_bytes=bounds_bytes,
                tail_cache=tail_cache,
            )
            if eff_pstep is None and allow_fallback_tail and bounds_bytes < FALLBACK_TAIL_READ_BYTES:
                _, _pb_fb_untrusted, _ = _check_tx_pos_integrity(
                    path,
                    _tx_pos,
                    used_fallback=True,
                    base_max_bytes=TAIL_READ_BYTES,
                )
                if not _pb_fb_untrusted:
                    eff_pstep, _ = lookup_planner_step_bounds(
                        path,
                        item_step,
                        call_id=item_cid,
                        cmd_hash=item_cmd_hash,
                        max_bytes=FALLBACK_TAIL_READ_BYTES,
                        tail_cache=tail_cache,
                    )
        # 提交端取消与溢出双保险：若结果行落盘前该调用已被匿名取消，或入队缺乏 PreToolUse 启动证据且命中检查取消溢出区，
        # 绝不将延迟日志结算为通过，直接按取消收尾。
        if is_cancelled_invocation(
            session,
            event_key=ev_key,
            has_call_id=not item_anon,
            step=item_step,
            planner_step=eff_pstep,
            cmd_hash=item_cmd_hash,
            dir_fp=item_dir_fp,
            has_open_call_flag=not bool(item.get("unverifiedLaunch")),
            has_sibling_open=has_sibling_open_call(
                session,
                ev_key,
                step=item_step,
                planner_step=eff_pstep,
                cmd_hash=item_cmd_hash,
                dir_fp=item_dir_fp,
                check_key=str(item.get("key") or ""),
            ),
            is_passed=(status == "passed"),
            is_terminal_fail=(status == "failed"),
            is_check=True,
        ):
            _cancel_pending_check_item(
                session,
                config,
                queue,
                item,
                ev_key=ev_key,
                has_id=not item_anon,
                step=item_step,
                planner_step=eff_pstep,
                eff_start_step=eff_start_step,
                update_failures=update_failures,
            )
            changed = True
            continue
        queue.remove(item)
        verification.remember_claim(session, item_step)
        # 核验实际读取窗口下回执日志完整性（保留既有 MAX_LOG_EVIDENCE_BYTES 语义，替换/缩小/未覆盖缺口一律降级 unknown）
        from core import execution_receipt as _er  # noqa: PLC0415
        from hooks.transcript_tail import lookup_result_text as _lookup_rt  # noqa: PLC0415

        _tx_integ, _tx_untrusted, _tx_reason = _check_tx_pos_integrity(
            path,
            _tx_pos,
            used_fallback=used_fallback,
            base_max_bytes=_er.MAX_LOG_EVIDENCE_BYTES,
        )
        eff_status = "unknown" if _tx_untrusted else status
        eff_code = None if _tx_untrusted else code
        # 日志回填结算后立即关闭该调用身份并登记结论摘要与检查键，供冲突终态回调核对
        item_from_anon = rebound_from_anon or lookup_open_from_anon(session, ev_key, item_cid)
        item_sub = int(item.get("sub") or 0)
        close_call(session, ev_key)
        members = item.get("members") or []
        mkeys = [m[0] for m in members] if members else []
        item_unverified = item.get("unverifiedLaunch") is True
        remember_settled(
            session,
            ev_key,
            item["revision"],
            item["seq"],
            ok=(eff_status == "passed"),
            sub=item_sub,
            check_key=str(item.get("key") or ""),
            member_keys=mkeys,
            label=str(item.get("label") or ""),
            step=item_step,
            start_step=eff_start_step,
            anon=item_anon,
            from_anon=item_from_anon,
            dir_fp=item_dir_fp,
            cmd_hash=item_cmd_hash,
            unverified_launch=item_unverified,
            tx_pos=_tx_pos,
        )
        verification.settle(session, item, eff_status, eff_code, config, event_key=ev_key, source="transcript")
        if eff_status in ("passed", "failed", "unknown"):
            _old_rec = next(
                (
                    r
                    for r in reversed(session.get("executionReceipts") or [])
                    if isinstance(r, dict) and ev_key and str(r.get("eventKey") or "") == ev_key
                ),
                None,
            )
            preview_digest = ""
            if _old_rec and "awaiting_task_log" in (_old_rec.get("evidenceGaps") or []):
                preview_digest = str(_old_rec.get("logDigest") or "missing")
            if _tx_untrusted:
                _raw_tx, _tx_trunc = "", True
            else:
                _raw_tx, _tx_trunc = _lookup_rt(
                    path,
                    step=item_step,
                    call_id=item_cid,
                    parent_session=str(session.get("conversationId") or ""),
                    expected_exit=eff_code,
                    command_hash=item_cmd_hash,
                    preview_digest=preview_digest,
                    max_bytes=_er.MAX_LOG_EVIDENCE_BYTES,
                    prev_dev=_prev_dev,
                    prev_ino=_prev_ino,
                    prev_size=_prev_size,
                    prev_offset=_prev_off,
                )
            _ev_real = _er.extract_real_execution_evidence(_raw_tx, already_truncated=_tx_trunc)
            _eff_ws = workspace_dir or item.get("execDir") or ""
            _art = _er.compute_workspace_artifact_digests(_eff_ws)
            _bi = _er.compute_build_identity(plugin_root)
            _env_v = _er.compute_env_identity()
            _rt_id = _er.compute_runtime_identity(plugin_root, build_identity=_bi, env_version=_env_v)
            _wt_snap = item.get("startTree") if isinstance(item.get("startTree"), dict) else {}
            if not _wt_snap and isinstance(_old_rec, dict) and isinstance(_old_rec.get("worktree"), dict):
                _wt_snap = _old_rec["worktree"]
            if not _wt_snap:
                _wt_snap = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
            _inputs_d = str(_wt_snap.get("digest") or "") if _wt_snap.get("status") == "ok" else ""
            _all_gaps = list(dict.fromkeys([*(_ev_real.get("evidenceGaps") or []), *(_art.get("evidenceGaps") or [])]))
            if not _inputs_d and "missing_inputs_digest" not in _all_gaps:
                _all_gaps.append("missing_inputs_digest")
            if _tx_integ.get("replaced") is True and "transcript_replaced" not in _all_gaps:
                _all_gaps.append("transcript_replaced")
            if _tx_integ.get("gap") is True and "transcript_window_gap" not in _all_gaps:
                _all_gaps.append("transcript_window_gap")
            if _tx_untrusted and _tx_reason and _tx_reason not in _all_gaps:
                _all_gaps.append(_tx_reason)
            _cmd_lbl = str(item.get("label") or "")
            if item.get("planBound") is True:
                _eff_plan_id = str(item.get("planId") or "")
            elif item.get("planId"):
                _eff_plan_id = str(item["planId"])
            elif isinstance(_old_rec, dict) and "planId" in _old_rec:
                _eff_plan_id = str(_old_rec.get("planId") or "")
            else:
                _eff_plan_id = ""
            _eff_project = str((_old_rec or {}).get("project") or session.get("projectName") or "")
            _eff_parent = str((_old_rec or {}).get("parentSession") or session.get("conversationId") or "")
            _launch_bi = _er.sanitize_build_identity(item.get("buildIdentity")) or _er.sanitize_build_identity(
                (_old_rec or {}).get("buildIdentity")
            )
            _bi_mismatch = bool(
                _launch_bi
                and _bi.get("buildDigest")
                and _launch_bi.get("buildDigest") != _bi.get("buildDigest")
            )
            if _bi_mismatch and "build_changed_during_run" not in _all_gaps:
                _all_gaps.append("build_changed_during_run")
            _eff_bi = _launch_bi if _bi_mismatch else _bi
            _eff_rt = (
                {
                    "version": str(_launch_bi.get("version") or "")[:32],
                    "buildDigest": str(_launch_bi.get("buildDigest") or "")[:64],
                    "python": str(_env_v.get("python") or "")[:24],
                    "pythonExecDigest": "",
                    "platform": str(_env_v.get("platform") or "")[:24],
                    "machine": str(_env_v.get("machine") or "")[:24],
                    "pluginRootDigest": "",
                }
                if _bi_mismatch
                else _rt_id
            )
            _pol_d = _er.compute_policy_digest(config)
            _rec = _er.build_execution_receipt(
                execution_id=f"{ev_key or 'anon'}:{item.get('revision', 0)}:{item.get('seq', 0)}",
                event_key=ev_key,
                project=_eff_project,
                parent_session=_eff_parent,
                plan_id=_eff_plan_id,
                revision=int(item.get("revision") or 0),
                worktree=_wt_snap,
                build_identity=_eff_bi,
                runtime_identity=_eff_rt,
                command=_cmd_lbl,
                command_args="",
                inputs_digest=_inputs_d,
                dependencies_digest=_art["dependenciesDigest"],
                tests_digest=_art["testsDigest"],
                fixtures_digest=_art["fixturesDigest"],
                env_version=_env_v,
                policy_digest=_pol_d,
                test_cases=_ev_real["testCases"],
                test_cases_complete=_ev_real["testCasesComplete"],
                skipped_count=_ev_real["skippedCount"],
                result_status=eff_status,
                exit_code=eff_code,
                log_digest=_ev_real["logDigest"],
                log_truncated=_ev_real["logTruncated"],
                evidence_gaps=_all_gaps,
                conflict=_bi_mismatch,
                step=item_step,
                seq=int(item.get("seq") or 0),
                source="transcript_async",
            )
            _er.record_execution_receipt_idempotent(session, _rec)
            session["buildIdentity"] = _bi
            session["reuseAdvice"] = _er.compute_reuse_advice(
                {
                    "project": _eff_project,
                    "parent_session": _eff_parent,
                    "build_identity": _bi,
                    "runtime_identity": _rt_id,
                    "plan_id": str(session.get("planId") or ""),
                    "revision": int(session.get("revision") or 0),
                    "worktree": session.get("worktree") if isinstance(session.get("worktree"), dict) else _wt_snap,
                    "command": _cmd_lbl,
                    "command_args": "",
                    "inputs_digest": _inputs_d,
                    "dependencies_digest": _art["dependenciesDigest"],
                    "tests_digest": _art["testsDigest"],
                    "fixtures_digest": _art["fixturesDigest"],
                    "env_version": _env_v,
                    "policy_digest": _pol_d,
                },
                session.get("executionReceipts") or [],
            )
        eff_err = "" if _tx_untrusted else err
        if eff_status != "passed":
            from core import diagnostics as _diagnostics  # noqa: PLC0415

            _d_rec = _diagnostics.classify_failure(
                stage="assertion",
                raw_status=eff_status,
                exit_code=eff_code,
                command=str(item.get("label") or ""),
                reason=(_tx_reason if _tx_untrusted else str(eff_err or ""))[:48],
                assertion_mismatch=(eff_status == "failed" and type(eff_code) is int and eff_code != 0),
                missing_evidence=(eff_status == "unknown" and eff_code is None and not eff_err),
                log_text=(_tx_reason or "untrusted_transcript") if _tx_untrusted else (eff_err or str(item.get("label") or "")),
                source_label="transcript_reconcile",
            )
            _d_rec["revision"] = max(0, int(item.get("revision") or 0))
            if type(item_step) is int and item_step >= 0:
                _d_rec["step"] = item_step
            if type(item.get("seq")) is int and int(item["seq"]) >= 0:
                _d_rec["seq"] = int(item["seq"])
            session["diagnostics"] = _d_rec
            _d_hist = list(session.get("diagnosticHistory") or [])
            _d_hist.append(_d_rec)
            session["diagnosticHistory"] = _d_hist[-128:]
        _tag_settled_unverified_and_step(
            session,
            seq=item["seq"],
            sub=item_sub,
            event_key=ev_key,
            check_keys=[str(item.get("key") or ""), *mkeys],
            step=item_step,
            start_step=eff_start_step,
            unverified_launch=item_unverified,
        )
        if (
            not _tx_untrusted
            and paused_by_cancel_seq is not None
            and not item_unverified
            and int(item.get("seq") or 0) > paused_by_cancel_seq
            and should_clear_pause_retries(
                session,
                tool_name="run_command",
                step=item_step,
                start_step=eff_start_step,
                seq=item.get("seq"),
            )
        ):
            clear_pause_retries(session)
            paused_by_cancel_seq = None
        if eff_status == "passed" and eff_code == 0:
            verification.bump_evidence_stat(session, "reconciledPass")
        elif eff_status == "failed":
            verification.bump_evidence_stat(session, "reconciledFail")
            verification.bump_evidence_stat(session, "confirmedFail")
        changed = True
        if not update_failures or eff_status not in ("passed", "failed"):
            continue
        is_failed = eff_status == "failed"
        account_outcome(
            session,
            config,
            seq=item["seq"],
            sub=item_sub,
            revision=item["revision"],
            ok=not is_failed,
            command=str(item.get("label") or ""),
            error=(eff_err or f"exit status {eff_code}") if is_failed else "",
            test=True,
            dirty=_is_session_dirty(session) if is_failed else False,
            check_key=item["key"],
            member_keys=mkeys,
            step=item_step,
            start_step=eff_start_step,
            event_key=ev_key,
            cmd_hash=item_cmd_hash,
            anon=item_anon,
            dir_fp=item_dir_fp,
            unverified_launch=item_unverified,
        )
    return changed


def _reconcile_plain_queue(
    session: dict,
    config: dict | None,
    path: Path,
    *,
    allow_fallback_tail: bool,
    tail_cache: dict[int, tuple[str, bool] | None],
) -> bool:
    """按执行序逐条结算普通非检查命令的待对账结果，保持失败计数与熔断等价。"""
    changed = False
    plain_queue = _plain_queue(session)
    settled_ekeys = {
        str(rec.get("ekey") or "")
        for bucket in _iter_all_outcome_lists(session)
        for rec in bucket
        if isinstance(rec, dict) and rec.get("ekey")
    }
    for item in sorted(list(plain_queue), key=lambda it: it["seq"]):
        if item not in plain_queue:
            continue
        ev_key = _item_event_key(item)
        own_step = item.get("step") if type(item.get("step")) is int else None
        orig_start_step = (
            item.get("startStep")
            if type(item.get("startStep")) is int
            else own_step
        )
        p_cid = str(item.get("callId") or "").strip()
        p_tx_pos = item.get("txPos") if isinstance(item.get("txPos"), dict) else {}
        p_integ_pre, p_untrusted_pre, p_reason_pre = _check_tx_pos_integrity(
            path,
            p_tx_pos,
            used_fallback=False,
            base_max_bytes=TAIL_READ_BYTES,
        )
        p_allow_fb = bool(allow_fallback_tail)
        if p_untrusted_pre:
            p_can_fb = (
                p_allow_fb
                and p_reason_pre == "transcript_window_gap"
                and p_integ_pre.get("replaced") is not True
            )
            if not p_can_fb:
                continue
            _, p_untrusted_fb, _ = _check_tx_pos_integrity(
                path,
                p_tx_pos,
                used_fallback=True,
                base_max_bytes=TAIL_READ_BYTES,
            )
            if p_untrusted_fb:
                continue
        err, code, matched, p_used_fallback = _lookup_evidence_with_fallback(
            path,
            own_step,
            p_cid,
            allow_fallback_tail=p_allow_fb,
            lookup_kw={"tail_cache": tail_cache},
        )
        # 逐项按启动 txPos 及本次真实读取窗口（used_fallback）核验 transcript 完整性
        _, _item_tx_untrusted, _ = _check_tx_pos_integrity(
            path,
            p_tx_pos,
            used_fallback=p_used_fallback,
            base_max_bytes=TAIL_READ_BYTES,
        )
        if _item_tx_untrusted:
            continue
        if ev_key and (is_cancelled_call(session, ev_key) or ev_key in settled_ekeys):
            plain_queue.remove(item)
            changed = True
            continue
        if type(matched) is int:
            if orig_start_step is not None and type(item.get("startStep")) is not int:
                item["startStep"] = orig_start_step
                changed = True
            if matched != own_step:
                item["step"] = matched
                own_step = matched
                changed = True
        p_pstep = _lookup_call_planner_step(
            path,
            p_cid,
            used_fallback=p_used_fallback,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
            tx_pos=p_tx_pos,
        )
        p_start_cands = [s for s in (orig_start_step, p_pstep) if type(s) is int]
        p_eff_start = min(p_start_cands) if p_start_cands else None
        p_has_id = bool(p_cid)
        if failure_tracker.cancelled(err):
            _cancel_pending_plain_item(
                session,
                plain_queue,
                item,
                ev_key=ev_key,
                has_id=p_has_id,
                step=own_step,
                planner_step=p_pstep,
                eff_start_step=p_eff_start,
            )
            changed = True
            continue
        if err or (code is not None and code != 0):
            status = "failed"
        elif code == 0:
            status = "passed"
        else:
            continue
        p_cmd_hash = str(item.get("cmdHash") or "")
        if is_cancelled_invocation(
            session,
            event_key=ev_key,
            has_call_id=p_has_id,
            step=own_step,
            planner_step=p_pstep,
            cmd_hash=p_cmd_hash,
            has_open_call_flag=True,
            has_sibling_open=False,
            is_passed=(status == "passed"),
            is_terminal_fail=(status == "failed"),
            is_check=False,
        ):
            _cancel_pending_plain_item(
                session,
                plain_queue,
                item,
                ev_key=ev_key,
                has_id=p_has_id,
                step=own_step,
                planner_step=p_pstep,
                eff_start_step=p_eff_start,
            )
            changed = True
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
            start_step=p_eff_start,
            event_key=ev_key,
            cmd_hash=p_cmd_hash,
            anon=not p_has_id,
            unverified_launch=bool(item.get("unverifiedLaunch")),
        )
        changed = True
    return changed


def _active_settled_passed_checks(session: dict) -> dict[str, dict[str, Any]]:
    """提取已结算为 passed 的检查调用摘要，供延迟落盘日志做跨来源矛盾终态核验。"""
    settled = session.get("settledCalls")
    if not isinstance(settled, dict) or not settled:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for ekey, item in settled.items():
        if (
            isinstance(ekey, str)
            and ekey
            and isinstance(item, dict)
            and item.get("ok") is True
            and str(item.get("key") or "")
        ):
            out[ekey] = item
    return out


def _reconcile_settled_conflicts(
    session: dict,
    config: dict | None,
    path: Path,
    settled_passed: dict[str, dict[str, Any]],
    *,
    allow_fallback_tail: bool,
    tail_cache: dict[Any, Any],
    update_failures: bool,
) -> bool:
    """核查已直接结算为 passed 的调用是否在延迟落盘日志中出现取消或明确失败终态，命中时立即撤销或改判失败。"""
    if not settled_passed:
        return False
    # 顶部仅执行单次安全探针，纯内存逐条校验各记录独立 txPos，彻底避免 128 条循环触发数百次 realpath()
    probed_stat, _ = _probe_official_transcript_stat(path)
    if probed_stat is None:
        return False

    def _is_tx_pos_trusted(raw_tx_pos: Any, limit: int) -> bool:
        tx_pos = raw_tx_pos if isinstance(raw_tx_pos, dict) else {}
        integ = _evaluate_integrity_from_stat(
            probed_stat,
            prev_dev=tx_pos.get("fileDev") if type(tx_pos.get("fileDev")) is int else None,
            prev_ino=tx_pos.get("fileIno") if type(tx_pos.get("fileIno")) is int else None,
            prev_size=tx_pos.get("fileSize") if type(tx_pos.get("fileSize")) is int else None,
            prev_offset=tx_pos.get("offset") if type(tx_pos.get("offset")) is int else None,
            max_bytes=limit,
        )
        reason = str(integ.get("reason") or "")
        return not (
            integ.get("replaced") is True
            or integ.get("gap") is True
            or reason in _UNTRUSTED_TX_REASONS
        )

    # 先按 256KiB 主窗逐项校验完整性；仅对未在主窗命中的剩余项在真实执行 1MiB 兜底读取时按兜底窗复核
    primary_trusted: dict[str, dict[str, Any]] = {}
    for ekey, meta in settled_passed.items():
        if not isinstance(meta, dict):
            continue
        if _is_tx_pos_trusted(meta.get("txPos"), TAIL_READ_BYTES):
            primary_trusted[ekey] = meta
    conflicts: dict[str, tuple[str, int | None, int | None, bool]] = {}
    if primary_trusted:
        for _pk, _pm in primary_trusted.items():
            _ptp = _pm.get("txPos") if isinstance(_pm.get("txPos"), dict) else {}
            conflicts.update(
                lookup_settled_call_conflicts(
                    path,
                    {_pk: _pm},
                    max_bytes=TAIL_READ_BYTES,
                    tail_cache=tail_cache,
                    prev_dev=_ptp.get("fileDev") if type(_ptp.get("fileDev")) is int else None,
                    prev_ino=_ptp.get("fileIno") if type(_ptp.get("fileIno")) is int else None,
                    prev_size=_ptp.get("fileSize") if type(_ptp.get("fileSize")) is int else None,
                    prev_offset=_ptp.get("offset") if type(_ptp.get("offset")) is int else None,
                    _prechecked_stat=probed_stat,
                )
            )
    if allow_fallback_tail and len(conflicts) < len(settled_passed):
        fb_trusted: dict[str, dict[str, Any]] = {}
        for ekey, meta in settled_passed.items():
            if ekey in conflicts or not isinstance(meta, dict):
                continue
            if _is_tx_pos_trusted(meta.get("txPos"), FALLBACK_TAIL_READ_BYTES):
                fb_trusted[ekey] = meta
        if fb_trusted:
            for _fk, _fm in fb_trusted.items():
                _ftp = _fm.get("txPos") if isinstance(_fm.get("txPos"), dict) else {}
                conflicts.update(
                    lookup_settled_call_conflicts(
                        path,
                        {_fk: _fm},
                        max_bytes=FALLBACK_TAIL_READ_BYTES,
                        tail_cache=tail_cache,
                        prev_dev=_ftp.get("fileDev") if type(_ftp.get("fileDev")) is int else None,
                        prev_ino=_ftp.get("fileIno") if type(_ftp.get("fileIno")) is int else None,
                        prev_size=_ftp.get("fileSize") if type(_ftp.get("fileSize")) is int else None,
                        prev_offset=_ftp.get("offset") if type(_ftp.get("offset")) is int else None,
                        _prechecked_stat=probed_stat,
                    )
                )
    if not conflicts:
        return False

    ordered = sorted(
        conflicts.items(),
        key=lambda kv: (
            int(settled_passed[kv[0]].get("seq") or 0),
            int(settled_passed[kv[0]].get("sub") or 0),
        ),
    )
    changed = False
    for ekey, (err, code, r_step, is_cancel) in ordered:
        settled = settled_passed.get(ekey)
        if not isinstance(settled, dict) or settled.get("ok") is not True:
            continue
        has_id = not bool(settled.get("anon"))
        if is_cancel:
            revoke_passed_call(
                session,
                config,
                event_key=ekey,
                settled=settled,
                cmd="",
                remove_outcome=update_failures,
                step=r_step,
                has_call_id=has_id,
            )
            if type(r_step) is int:
                verification.remember_claim(session, r_step)
            changed = True
            continue
        override_settled_failure(
            session,
            config,
            event_key=ekey,
            settled=settled,
            cmd="",
            error=err,
            code=code,
            readonly=False,
            claimed_step=r_step,
            has_call_id=has_id,
            update_failures=update_failures,
        )
        if update_failures:
            verification.bump_evidence_stat(session, "reconciledFail")
            verification.bump_evidence_stat(session, "confirmedFail")
        changed = True
    return changed


def reconcile_pending(
    session: dict,
    config: dict | None,
    path: Path | None,
    *,
    update_failures: bool = True,
    workspace_dir: str | Path | None = None,
    plugin_root: Path | None = None,
) -> bool:
    """按调用执行顺序逐条用已落盘的 transcript.jsonl 结算待对账调用，并核查已通过调用的延迟日志冲突。

    每条结算出的结果都按即时路径的语义更新失败计数并判定熔断，
    使集中回填与逐次回填得到相同的计数与熔断结论。
    """
    has_checks = verification.has_pending_checks(session)
    orphan_keys = _orphan_open_check_keys(session)
    has_plain = bool(update_failures and session.get("pendingPlainOutcomes"))
    settled_passed = _active_settled_passed_checks(session)
    if not path or (not has_checks and not orphan_keys and not has_plain and not settled_passed):
        return False
    try:
        if is_safe_official_transcript_path(path):
            _st = os.lstat(path)
            allow_fallback_tail = stat.S_ISREG(_st.st_mode) and _st.st_size > TAIL_READ_BYTES
        else:
            allow_fallback_tail = False
    except OSError:
        allow_fallback_tail = False
    # 单次对账周期内按窗口字节数缓存尾块，兼顾大日志 1MB 兜底一致性与 I/O 性能
    tail_cache: dict[int, tuple[str, bool] | None] = {}
    changed = False
    if has_checks:
        changed = _reconcile_check_queue(
            session,
            config,
            path,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
            update_failures=update_failures,
            workspace_dir=workspace_dir,
            plugin_root=plugin_root,
        ) or changed
    if orphan_keys:
        changed = _reconcile_orphan_cancelled_calls(
            session,
            config,
            path,
            orphan_keys=orphan_keys,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
            update_failures=update_failures,
        ) or changed
    if settled_passed:
        changed = _reconcile_settled_conflicts(
            session,
            config,
            path,
            settled_passed,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
            update_failures=update_failures,
        ) or changed
    if has_plain:
        changed = _reconcile_plain_queue(
            session,
            config,
            path,
            allow_fallback_tail=allow_fallback_tail,
            tail_cache=tail_cache,
        ) or changed
    return changed


def record_untrusted_pending_check_diagnostics(
    session: dict,
    config: dict | None,
    path: Path | None,
    *,
    workspace_dir: str | Path | None = None,
    plugin_root: Path | None = None,
) -> bool:
    """Stop 对账路径专用的零读取不可信日志记录器。

    当 pendingReconciles 存在已绑定启动锚点的项且当前 transcript 无法通过完整性校验时：
    - 绝不打开/解析该不可信文件；
    - 绝不修改 item.step/startStep/revision、绝不写入 claimedSteps、绝不退休 pendingReconciles/calls、绝不触碰 pauseRetries；
    - 仅凭可信启动元数据幂等将 checks 置为 unknown（exitCode=None）、写出 queryOnly=True/reusable=False 回执与 unknown 诊断。
    """
    if not path or not verification.has_pending_checks(session):
        return False
    try:
        if is_safe_official_transcript_path(path):
            _st = os.lstat(path)
            allow_fallback_tail = stat.S_ISREG(_st.st_mode) and _st.st_size > TAIL_READ_BYTES
        else:
            allow_fallback_tail = False
    except OSError:
        allow_fallback_tail = False
    queue = session.get("pendingReconciles")
    if not isinstance(queue, list) or not queue:
        return False

    from core import diagnostics as _diag  # noqa: PLC0415
    from core import execution_receipt as _er  # noqa: PLC0415
    from core import worktree as _wt_mod  # noqa: PLC0415

    changed = False
    for item in sorted(list(queue), key=verification.rec_seq_key):
        own_step = item.get("step") if type(item.get("step")) is int else None
        if item.get("unverifiedLaunch") and own_step is None:
            continue
        _tx_pos = item.get("txPos") if isinstance(item.get("txPos"), dict) else {}
        _tx_integ_pre, _tx_untrusted_pre, _tx_reason_pre = _check_tx_pos_integrity(
            path,
            _tx_pos,
            used_fallback=False,
            base_max_bytes=TAIL_READ_BYTES,
        )
        if not _tx_untrusted_pre:
            continue
        _can_fb_pre = (
            bool(allow_fallback_tail)
            and _tx_reason_pre == "transcript_window_gap"
            and _tx_integ_pre.get("replaced") is not True
        )
        if _can_fb_pre:
            _, _tx_untrusted_fb, _ = _check_tx_pos_integrity(
                path,
                _tx_pos,
                used_fallback=True,
                base_max_bytes=TAIL_READ_BYTES,
            )
            if not _tx_untrusted_fb:
                continue

        ev_key = _item_event_key(item)
        chk_key = str(item.get("key") or "")
        cur_chk = (session.get("checks") or {}).get(chk_key)
        if not isinstance(cur_chk, dict) or cur_chk.get("status") != "unknown" or cur_chk.get("exitCode") is not None:
            verification.settle(session, item, "unknown", None, config, event_key=ev_key, source="transcript")
            changed = True

        _eff_ws = workspace_dir or item.get("execDir") or ""
        _art = _er.compute_workspace_artifact_digests(_eff_ws)
        _bi = _er.compute_build_identity(plugin_root)
        _env_v = _er.compute_env_identity()
        _rt_id = _er.compute_runtime_identity(plugin_root, build_identity=_bi, env_version=_env_v)
        _old_rec = next(
            (
                r
                for r in reversed(session.get("executionReceipts") or [])
                if isinstance(r, dict) and ev_key and str(r.get("eventKey") or "") == ev_key
            ),
            {},
        )
        _wt_snap = _wt_mod.compact_snapshot(session.get("worktree"))
        _launch_plan_bound = item.get("planBound") is True
        _launch_plan_id = str(item.get("planId") or "")
        _eff_plan_id = (
            _launch_plan_id
            if _launch_plan_bound
            else str((_old_rec or {}).get("planId") or _launch_plan_id or session.get("planId") or "")
        )
        _launch_bi = _er.sanitize_build_identity(item.get("buildIdentity")) or _er.sanitize_build_identity(
            (_old_rec or {}).get("buildIdentity")
        )
        _bi_mismatch = bool(
            _launch_bi and _bi.get("buildDigest") and _launch_bi.get("buildDigest") != _bi.get("buildDigest")
        )
        _eff_bi = _launch_bi if _bi_mismatch else _bi
        _eff_rt = (
            {
                "version": str(_launch_bi.get("version") or "")[:32],
                "buildDigest": str(_launch_bi.get("buildDigest") or "")[:64],
                "python": str(_env_v.get("python") or "")[:24],
                "pythonExecDigest": "",
                "platform": str(_env_v.get("platform") or "")[:24],
                "machine": str(_env_v.get("machine") or "")[:24],
                "pluginRootDigest": "",
            }
            if _bi_mismatch
            else _rt_id
        )
        _raw_lbl = str(item.get("label") or "")
        _lbl_parts = _raw_lbl.strip().split(None, 1)
        _cmd_args_str = _lbl_parts[1] if len(_lbl_parts) > 1 else ""
        _gaps = list(
            dict.fromkeys(["missing_test_cases", "missing_skipped_count", "log_truncated", *(_art.get("evidenceGaps") or [])])
        )
        if _tx_reason_pre and _tx_reason_pre not in _gaps:
            _gaps.append(_tx_reason_pre)
        if _bi_mismatch and "build_changed_during_run" not in _gaps:
            _gaps.append("build_changed_during_run")
        _rec_u = _er.build_execution_receipt(
            execution_id=f"{ev_key or 'anon'}:{item['revision']}:{item['seq']}",
            event_key=ev_key,
            project=str(session.get("projectName") or ""),
            parent_session=str(session.get("conversationId") or ""),
            plan_id=_eff_plan_id,
            revision=int(item["revision"]),
            worktree=_wt_snap,
            build_identity=_eff_bi,
            runtime_identity=_eff_rt,
            command=_raw_lbl,
            command_args=_cmd_args_str,
            inputs_digest=str(_wt_snap.get("digest") or "") if _wt_snap.get("status") == "ok" else "",
            dependencies_digest=_art["dependenciesDigest"],
            tests_digest=_art["testsDigest"],
            fixtures_digest=_art["fixturesDigest"],
            env_version=_env_v,
            policy_digest=_er.compute_policy_digest(config or {}),
            test_cases=[],
            test_cases_complete=False,
            skipped_count=None,
            result_status="unknown",
            exit_code=None,
            log_digest="",
            log_truncated=True,
            evidence_gaps=_gaps,
            mid_run_input_changed=False,
            conflict=_bi_mismatch,
            cancelled=False,
            step=own_step,
            seq=int(item["seq"]),
            source="transcript_async",
        )
        if isinstance(_old_rec, dict) and _old_rec.get("commandArgsDigest"):
            _rec_u["commandArgsDigest"] = str(_old_rec["commandArgsDigest"])
            _rec_val = _er.validate_execution_receipt(_rec_u)
            _rec_u["queryOnly"] = _rec_val["queryOnly"]
            _rec_u["reusable"] = _rec_val["reusable"]
        rec_changed, _ = _er.record_execution_receipt_idempotent(session, _rec_u)
        if rec_changed:
            changed = True

        _d_reason = _tx_reason_pre or "untrusted_transcript"
        _d_rev = max(0, int(item.get("revision") or 0))
        _d_seq = int(item["seq"]) if type(item.get("seq")) is int and int(item["seq"]) >= 0 else None
        _d_hist = list(session.get("diagnosticHistory") or [])
        _last_d = _d_hist[-1] if (_d_hist and isinstance(_d_hist[-1], dict)) else {}
        _same_diag = (
            _last_d.get("revision") == _d_rev
            and _last_d.get("step") == own_step
            and _last_d.get("seq") == _d_seq
            and ((_last_d.get("fact") or {}).get("reason") == _d_reason)
            and ((_last_d.get("fact") or {}).get("rawStatus") == "unknown")
        )
        if not _same_diag:
            _d_rec = _diag.classify_failure(
                stage="assertion",
                raw_status="unknown",
                exit_code=None,
                command=_raw_lbl,
                reason=_d_reason,
                missing_evidence=True,
                log_text=_d_reason,
                source_label="transcript_reconcile",
            )
            _d_rec["revision"] = _d_rev
            if type(own_step) is int and own_step >= 0:
                _d_rec["step"] = own_step
            if _d_seq is not None:
                _d_rec["seq"] = _d_seq
            session["diagnostics"] = _d_rec
            _d_hist.append(_d_rec)
            session["diagnosticHistory"] = _d_hist[-128:]
            changed = True
    return changed
