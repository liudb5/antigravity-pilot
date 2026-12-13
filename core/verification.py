"""Per-revision evidence. Only exact reruns can resolve an open failure."""
from __future__ import annotations

import re
import shlex
from typing import Any

from core.redaction import command_label, fingerprint

MAX_CHECKS = 96
STATES = frozenset({"passed", "failed", "unknown", "untested", "stale"})
# 不影响退出码的输出重定向（文件描述符复制与丢弃到 /dev/null），须以空白与前文分隔
_EXIT_NEUTRAL_REDIRECT_RE = re.compile(
    r"\s+(?:&>\s*/dev/null|\d*>&\d+|\d*>\s*/dev/null)(?=$|\s|[;|&)])"
)
PENDING_META_KEYS = (
    "pendingStep",
    "pendingCallId",
    "pendingCmdHash",
    "pendingMinStep",
    "pendingRevision",
    "pendingMembers",
    "pendingLaunchFloor",
    "pendingSeq",
)


def normalize_check_command(command: str) -> str:
    """剥离不影响退出码的重定向，使 `pytest 2>&1` 与 `pytest` 归为同一检查项，
    且管道回退切分时不会把 `2>&1` 从中间断开成无法重跑的残缺命令。"""
    pieces: list[str] = []
    last = 0
    for match in _EXIT_NEUTRAL_REDIRECT_RE.finditer(command):
        before = command[:match.start()]
        # 位于引号内的文本属于参数值，保持原样（宁可按不可靠命令保守处理）
        if before.count("'") % 2 or before.count('"') % 2:
            continue
        pieces.append(command[last:match.start()])
        last = match.end()
    pieces.append(command[last:])
    return "".join(pieces).strip()


def split_chain(command: str) -> list[str]:
    """Only infer component success for a simple short-circuit AND chain."""
    # Quoted shell operators or redirections are intentionally treated conservatively.
    pieces = re.split(r"\s*&&\s*", command.strip())
    if any(not p or re.search(r"[;&|\n]", p) for p in pieces):
        return []
    try:
        for piece in pieces:
            shlex.split(piece)
    except ValueError:
        return []
    return pieces


def identity(command: str) -> str:
    return fingerprint(command.strip())


def required_commands(config: dict) -> list[str]:
    explicit = config.get("requiredChecks") or []
    legacy = normalize_check_command(config.get("deliveryTestCmd") or "")
    return list(dict.fromkeys(explicit or (split_chain(legacy) or ([legacy] if legacy else []))))


def sync_requirements(session: dict, config: dict) -> None:
    session["requiredChecks"] = {identity(cmd): command_label(cmd) for cmd in required_commands(config)}


def edited(session: dict, config: dict) -> None:
    session["revision"] += 1
    session["turnSourceEdited"] = True
    sync_requirements(session, config)
    session["dirtySinceLastTest"] = session["sessionDirtySinceLastTest"] = True
    session["lastTestPassed"] = session["sessionLastTestPassed"] = None


def snapshot(session: dict) -> list[dict[str, Any]]:
    """Use the same projection for the gate, reports and user interfaces."""
    rev = session["revision"]
    required = session["requiredChecks"]
    rows = []
    for key in dict.fromkeys([*required, *session["checks"]]):
        entry = session["checks"].get(key)
        if not entry:
            rows.append({"name": required[key], "status": "untested", "required": True,
                         "revision": None, "exitCode": None, "blocking": True})
            continue
        status = entry["status"] if entry["revision"] == rev else "stale"
        needs_rerun = entry["status"] in ("failed", "unknown")
        rows.append({"name": entry["name"], "status": status, "revision": entry["revision"],
                     "exitCode": entry.get("exitCode"), "required": key in required,
                     "priorFailure": status == "stale" and entry["status"] == "failed",
                     "blocking": status != "passed" and (key in required or needs_rerun)})
    if session.get("checksOverflow"):
        rows.append({"name": "校验记录达到上限，请新建会话复核", "status": "unknown",
                     "required": True, "revision": rev, "exitCode": None, "blocking": True})
    return rows


def verdict(session: dict) -> bool | None:
    rows = snapshot(session)
    if any(r["status"] == "failed" for r in rows):
        return False
    if any(r["blocking"] for r in rows) or not any(r["status"] == "passed" for r in rows):
        return None
    return True


def launch_floor(session: dict[str, Any], revision: int) -> int | None:
    """返回指定版本可接受的后台任务最早启动步号水位（不含），无法确定时返回 None。"""
    if revision == 0:
        return -1
    step = session.get("revisionStep")
    if session.get("revisionStepRev") == revision and type(step) is int:
        return step
    return None


def clear_pending_meta(entry: dict[str, Any]) -> None:
    """移除单条检查记录上的延迟对账元数据。"""
    for meta_key in PENDING_META_KEYS:
        entry.pop(meta_key, None)


def has_pending_checks(session: dict[str, Any]) -> bool:
    """快速判断会话中是否存在待从 transcript.jsonl 延迟回填的检查项。"""
    for entry in (session.get("checks") or {}).values():
        if not isinstance(entry, dict):
            continue
        if (
            type(entry.get("pendingStep")) is int
            or bool(entry.get("pendingCallId"))
            or bool(entry.get("pendingCmdHash"))
        ):
            return True
    return False


def _sync_verdict(session: dict[str, Any]) -> bool | None:
    """根据当前检查快照重算最终验收结论与脏标记。"""
    result = verdict(session)
    session["lastTestPassed"] = session["sessionLastTestPassed"] = result
    if result is True:
        session["dirtySinceLastTest"] = session["sessionDirtySinceLastTest"] = False
        session["compactCarryoverDirty"] = False
    elif session["revision"] or session["editedSourceFiles"] or session["sessionEditedFiles"]:
        session["sessionDirtySinceLastTest"] = True
        if session.get("turnSourceEdited") or session["editedSourceFiles"]:
            session["dirtySinceLastTest"] = True
    return result


def record(
    session: dict,
    command: str,
    status: str,
    code: int | None,
    revision: int,
    config: dict,
    commands: list[str],
    *,
    step: int | None = None,
    call_id: str = "",
    cmd_hash: str = "",
    min_step: int | None = None,
    reliable: bool = True,
) -> None:
    sync_requirements(session, config)
    checks = session["checks"]
    # A job started before a write cannot certify the new revision or erase newer evidence.
    if revision != session["revision"]:
        return
    # 同一版本内按执行先后分配序号，延迟回填时据此拒绝旧结果覆盖新证据
    seq = int(session.get("checkSeq") or 0) + 1
    session["checkSeq"] = seq
    if not commands:
        commands = [command]
    original_commands = list(commands)
    # A failed AND chain does not establish which member failed. Keep one open
    # result for the chain, resolved only by a full successful rerun.
    group = len(commands) > 1
    if group:
        group_id = identity(" && ".join(commands))
        if status == "passed":
            checks.pop(group_id, None)
        else:
            commands = [" && ".join(commands)]

    # 仅对可靠命令的 unknown 状态记录脱敏定位元数据，供后续日志落盘后回填
    pending_meta: dict[str, Any] = {}
    if status == "unknown" and reliable and (
        type(step) is int or bool(call_id) or bool(cmd_hash)
    ):
        if type(step) is int:
            pending_meta["pendingStep"] = step
        if call_id:
            pending_meta["pendingCallId"] = str(call_id)[:128]
        if cmd_hash:
            pending_meta["pendingCmdHash"] = str(cmd_hash)[:64]
        if type(min_step) is int:
            pending_meta["pendingMinStep"] = min_step
            floor = launch_floor(session, revision)
            if floor is not None:
                pending_meta["pendingLaunchFloor"] = floor
        pending_meta["pendingRevision"] = revision
        pending_meta["pendingSeq"] = seq
        if group:
            pending_meta["pendingMembers"] = [
                [identity(part), command_label(part)] for part in original_commands
            ]

    for part in commands:
        key = identity(part)
        old = checks.get(key, {})
        if status == "unknown" and old.get("status") == "failed":
            # 保留既有失败状态不被 unknown 覆盖，清理旧定位后仅附加新一次重跑的待回填定位信息
            if pending_meta:
                clear_pending_meta(old)
                old.update(pending_meta)
            continue
        if key not in checks and len(checks) >= MAX_CHECKS:
            discard = next((k for k, row in checks.items() if row["status"] == "passed"
                            and k not in session["requiredChecks"]), None)
            if not discard:
                session["checksOverflow"] = True
                break
            del checks[discard]
        entry: dict[str, Any] = {
            "name": command_label(part),
            "revision": revision,
            "exitCode": code,
            "status": status,
            "seq": seq,
        }
        if pending_meta:
            entry.update(pending_meta)
        checks[key] = entry
    session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    _sync_verdict(session)


def apply_reconciled(
    session: dict[str, Any],
    key: str,
    status: str,
    code: int | None,
    config: dict[str, Any] | None = None,
) -> bool:
    """将延迟从 transcript.jsonl 确认的真实结果写回对应检查项（不跨版本伪造通过）。"""
    if status not in ("passed", "failed"):
        return False
    checks = session["checks"]
    entry = checks.get(key)
    if not isinstance(entry, dict):
        return False
    if not (
        type(entry.get("pendingStep")) is int
        or bool(entry.get("pendingCallId"))
        or bool(entry.get("pendingCmdHash"))
    ):
        return False

    pending_rev = entry.get("pendingRevision")
    target_rev = pending_rev if type(pending_rev) is int else entry["revision"]
    pending_seq = entry.get("pendingSeq")
    # 旧版会话缺少序号时视为最早，任何带序号的新证据都优先
    target_seq = pending_seq if type(pending_seq) is int else 0
    members = entry.get("pendingMembers")
    clear_pending_meta(entry)

    if config is not None:
        sync_requirements(session, config)

    # 若期间已有更新版本的记录写入，放弃旧结果回填
    if entry["revision"] > target_rev:
        return True

    if status == "passed" and isinstance(members, list) and len(members) > 1:
        checks.pop(key, None)
        for member in members:
            if not (isinstance(member, list) and len(member) == 2
                    and isinstance(member[0], str) and isinstance(member[1], str)):
                continue
            m_key, m_label = member
            old_m = checks.get(m_key)
            if isinstance(old_m, dict) and old_m.get("revision", -1) > target_rev:
                continue
            # 同版本内更晚执行的单项证据（如明确失败）不得被早先组合检查的延迟结果覆盖
            if (isinstance(old_m, dict) and old_m.get("revision") == target_rev
                    and type(old_m.get("seq")) is int and old_m["seq"] > target_seq):
                continue
            if m_key not in checks and len(checks) >= MAX_CHECKS:
                discard = next((k for k, row in checks.items() if row["status"] == "passed"
                                and k not in session["requiredChecks"]), None)
                if not discard:
                    session["checksOverflow"] = True
                    break
                del checks[discard]
            checks[m_key] = {
                "name": command_label(m_label),
                "revision": target_rev,
                "exitCode": code,
                "status": "passed",
                "seq": target_seq,
            }
    else:
        entry["revision"] = target_rev
        entry["exitCode"] = code
        entry["status"] = status
        if type(pending_seq) is int:
            entry["seq"] = pending_seq

    _sync_verdict(session)
    return True
