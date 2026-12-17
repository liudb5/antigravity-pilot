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
# 旧版会话把待对账定位写在检查项上，新版统一迁移到调用级队列 pendingReconciles
MAX_PENDING_RECONCILES = 64
# 已被调用认领的 transcript 结果行步号（仅存数字），防止旧版本结果被新版本复用
MAX_CLAIMED_STEPS = 128
# 按源码版本保存的最大水位记录数，供步号版本归属与区间计算使用
MAX_REVISION_STEPS = 32
# 组合检查完整通过记录上限（与待对账队列容量对齐，淘汰时优先避开仍有在途调用的组合键）
MAX_CHAIN_PASSES = MAX_PENDING_RECONCILES
# 脱敏证据账本上限（先进先出）：撤销或改判时按 (rev, seq) 全序重算受影响检查项
MAX_EVIDENCE_LOG = 128
# 账本外证据水位上限：记录被淘汰出账本（或旧会话迁移时既有）的每个检查键最新有效证据，撤销重算时一并参与比较
MAX_EVIDENCE_FLOOR = 192
FLOOR_KINDS = frozenset({"direct_fail", "direct_pass", "chain_pass", "member_pass", "unknown"})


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


# 会改变目录或 shell 执行环境的控制命令：含此类前置段的 && 链不得拆分为彼此独立的根目录必需检查
_CONTEXT_CHAIN_COMMANDS: frozenset[str] = frozenset({
    "cd", "pushd", "popd", "export", "unset", "set", "source", ".",
    "shopt", "umask", "ulimit", "eval", "declare", "typeset", "readonly", "alias",
})
_ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_CMD_MODIFIER_TOKENS: frozenset[str] = frozenset({"env", "time", "nice", "command", "builtin"})


def _has_context_segment(parts: list[str]) -> bool:
    """判断 && 链片段中是否包含目录切换、环境导出或纯赋值等上下文依赖段。"""
    if len(parts) <= 1:
        return False
    for part in parts:
        try:
            tokens = shlex.split(part)
        except ValueError:
            return True
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if _ENV_ASSIGN_TOKEN_RE.match(tok):
                idx += 1
                continue
            if tok.lower() in _CMD_MODIFIER_TOKENS:
                idx += 1
                # 跳过修饰符自身的短选项或 `--`（如 `command -p cd a`、`builtin -- cd a`）
                while idx < len(tokens) and (tokens[idx] == "--" or (tokens[idx].startswith("-") and len(tokens[idx]) > 1)):
                    is_end = tokens[idx] == "--"
                    idx += 1
                    if is_end:
                        break
                continue
            break
        # 纯变量赋值段（无后续可执行命令）或命中目录/环境控制命令均视为上下文依赖段
        if idx >= len(tokens) or tokens[idx].lower() in _CONTEXT_CHAIN_COMMANDS:
            return True
    return False


def required_commands(config: dict) -> list[str]:
    # 必需检查与实际执行命令走同一规范化，`npm test >/dev/null` 与 `npm test` 视为同一检查项
    explicit: list[str] = []
    for raw_cmd in config.get("requiredChecks") or []:
        norm = normalize_check_command(str(raw_cmd))
        if not norm:
            continue
        sp = split_chain(norm)
        explicit.append(" && ".join(sp) if len(sp) > 1 else norm)
    if explicit:
        return list(dict.fromkeys(explicit))
    legacy = normalize_check_command(config.get("deliveryTestCmd") or "")
    if not legacy:
        return []
    parts = split_chain(legacy)
    if not parts:
        return [legacy]
    if _has_context_segment(parts):
        # 含 cd/export 等上下文前置段的链条必须作为整体必需检查，与 resolve_command_targets 保持同一规范化格式
        return [" && ".join(parts)]
    return list(dict.fromkeys(parts))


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
    truncated = bool(session.get("evidenceTruncated"))
    rows = []
    for key in dict.fromkeys([*required, *session["checks"]]):
        entry = session["checks"].get(key)
        if not entry:
            rows.append({"name": required[key], "status": "untested", "required": True,
                         "revision": None, "exitCode": None, "blocking": True})
            continue
        status = entry["status"] if entry["revision"] == rev else "stale"
        # 仅安全降级/截断产生的硬阻塞 unknown 跨版本延续阻塞；旧版本普通非必需 unknown 仅保留可见 stale 记录
        hard_block = entry["status"] == "unknown" and (bool(entry.get("hardBlock")) or truncated)
        if status == "stale":
            needs_rerun = entry["status"] == "failed" or hard_block
        else:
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


def record_revision_step(
    session: dict[str, Any],
    revision: int,
    step: int,
    *,
    explicit_edit_step: int | None = None,
) -> None:
    """记录指定源码版本开始时的日志步号水位，并按版本号保留最近记录（显式编辑步号单独记录）。"""
    session["revisionStep"] = step
    session["revisionStepRev"] = revision
    for field, val in (("revisionSteps", step), ("revisionEditSteps", explicit_edit_step)):
        if type(val) is not int:
            continue
        rev_map = session.get(field)
        if not isinstance(rev_map, dict):
            rev_map = session[field] = {}
        rev_map[str(revision)] = val
        if len(rev_map) > MAX_REVISION_STEPS:
            ordered = sorted(
                ((k, v) for k, v in rev_map.items() if isinstance(k, str) and k.isdigit() and type(v) is int),
                key=lambda kv: int(kv[0]),
            )[-MAX_REVISION_STEPS:]
            session[field] = dict(ordered)


def launch_floor(session: dict[str, Any], revision: int) -> int | None:
    """返回指定版本可接受的最早规划步号水位（不含），无法确定时返回 None。"""
    if revision == 0:
        return -1
    rev_steps = session.get("revisionSteps")
    if isinstance(rev_steps, dict):
        val = rev_steps.get(str(revision))
        if type(val) is int:
            return val
    step = session.get("revisionStep")
    if session.get("revisionStepRev") == revision and type(step) is int:
        return step
    return None


def revision_for_step(session: dict[str, Any], step: int | None) -> int:
    """结合各源码版本修改时的步号水位与编辑自身步号，推断未预先登记且无调用 ID 的调用所属源码版本。

    若编辑自身显式携带 stepIdx，则 step <= edit_step（含同规划步无法证明先后）保守归到更早版本；
    仅有日志估算水位 floor 时，step < floor 归到更早版本，step >= floor 归属当前版本。
    """
    cur_rev = int(session.get("revision") or 0)
    if type(step) is not int or cur_rev <= 0:
        return cur_rev
    known: dict[int, int] = {}
    rev_steps = session.get("revisionSteps")
    if isinstance(rev_steps, dict):
        for k, v in rev_steps.items():
            if isinstance(k, str) and k.isdigit() and type(v) is int:
                known[int(k)] = v
    rs, rsr = session.get("revisionStep"), session.get("revisionStepRev")
    if type(rs) is int and type(rsr) is int and rs >= 0 and rsr not in known:
        known[rsr] = rs
    explicit: dict[int, int] = {}
    rev_edit_steps = session.get("revisionEditSteps")
    if isinstance(rev_edit_steps, dict):
        for k, v in rev_edit_steps.items():
            if isinstance(k, str) and k.isdigit() and type(v) is int:
                explicit[int(k)] = v
    if not known and not explicit:
        return cur_rev
    rev = cur_rev
    while rev > 0:
        edit_step = explicit.get(rev)
        if edit_step is not None:
            if step > edit_step:
                return rev
            rev -= 1
            continue
        floor = known.get(rev)
        if floor is None:
            break
        if step >= floor:
            return rev
        rev -= 1
    return rev


def planner_ceiling(session: dict[str, Any], revision: int, floor: int | None) -> int | None:
    """返回指定版本在无步号指纹回填时的规划步号上界（含）：取后续最近一次有效推进的版本水位。"""
    rev_steps = session.get("revisionSteps")
    if not isinstance(rev_steps, dict):
        return None
    next_steps = sorted(
        (int(k), v) for k, v in rev_steps.items()
        if isinstance(k, str) and k.isdigit() and int(k) > revision and type(v) is int
    )
    for _, step in next_steps:
        # 仅当新版本开始时水位严格推进才作为上界，避免日志停滞时把旧版本挡在外面反被新版本抢领
        if floor is None or step > floor:
            return step
    return None


def clear_pending_meta(entry: dict[str, Any]) -> None:
    """移除单条检查记录上的旧版延迟对账元数据。"""
    for meta_key in PENDING_META_KEYS:
        entry.pop(meta_key, None)


def has_pending_checks(session: dict[str, Any]) -> bool:
    """快速判断会话中是否存在待从 transcript.jsonl 延迟回填的调用。"""
    return bool(session.get("pendingReconciles"))


def _queue(session: dict[str, Any]) -> list[dict[str, Any]]:
    queue = session.get("pendingReconciles")
    if not isinstance(queue, list):
        queue = session["pendingReconciles"] = []
    return queue


def next_seq(session: dict[str, Any]) -> int:
    """分配会话内单调递增的调用执行序号。"""
    seq = int(session.get("checkSeq") or 0) + 1
    session["checkSeq"] = seq
    return seq


def seq_key(seq: int, sub: int = 0) -> tuple[int, int]:
    """生成规范化的双级顺序键 (seq, sub)，支持同规划步派生兄弟保持严格全序。"""
    return (int(seq), int(sub) if type(sub) is int and sub > 0 else 0)


def rec_seq_key(rec: dict[str, Any]) -> tuple[int, int]:
    """从状态记录中提取双级顺序键 (seq, sub)，缺省 sub 视为 0。"""
    raw_seq = rec.get("seq")
    raw_sub = rec.get("sub")
    return (
        raw_seq if type(raw_seq) is int else 0,
        raw_sub if type(raw_sub) is int and raw_sub > 0 else 0,
    )


def _set_sub(target: dict[str, Any], sub: int) -> None:
    """仅当 sub > 0 时写入子序号字段，保持常规单调用状态结构完全兼容。"""
    if type(sub) is int and sub > 0:
        target["sub"] = sub
    else:
        target.pop("sub", None)


def drop_pending_call(session: dict[str, Any], call_id: str, event_key: str = "") -> None:
    """同一调用后续收到即时最终结果或被取消时，移除其待对账记录，避免重复计次。"""
    if not call_id and not event_key:
        return
    queue = _queue(session)
    queue[:] = [
        item for item in queue
        if not ((call_id and item.get("callId") == call_id)
                or (event_key and item.get("eventKey") == event_key))
    ]


def enqueue_pending(session: dict[str, Any], item: dict[str, Any]) -> None:
    """按调用独立入队；超出上限时淘汰最早的记录，认领其步号并对未覆盖检查项保守置 hardBlock unknown。"""
    queue = _queue(session)
    queue.append(item)
    queue.sort(key=rec_seq_key)
    while len(queue) > MAX_PENDING_RECONCILES:
        evicted = queue.pop(0)
        remember_claim(session, evicted.get("step"))
        session["pendingQueueOverflows"] = int(session.get("pendingQueueOverflows") or 0) + 1
        ev_rev, ev_seq = evicted["revision"], evicted["seq"]
        ev_sub = int(evicted.get("sub") or 0)
        ev_key = evicted["key"]
        ev_label = evicted.get("label") or ""
        if type(ev_rev) is not int or ev_rev < 0:
            continue
        checks = session["checks"]
        # 无论当前版本还是旧版本延迟入队调用被队列提前淘汰并失去对账机会，只要未被更新证据覆盖均须保守保留 hardBlock 与水位
        for k in item_keys(evicted):
            if _superseded(session, k, ev_rev, ev_seq, sub=ev_sub):
                continue
            entry = checks.get(k)
            if isinstance(entry, dict):
                if (
                    entry.get("status") in ("passed", "unknown")
                    and (entry.get("revision", -1) < ev_rev
                         or (entry.get("revision") == ev_rev and rec_seq_key(entry) <= (ev_seq, ev_sub)))
                ):
                    entry.update(revision=ev_rev, exitCode=None, status="unknown", seq=ev_seq, hardBlock=True)
                    _set_sub(entry, ev_sub)
                    _floor_merge(session, k, {
                        "rev": ev_rev, "seq": ev_seq, "sub": ev_sub,
                        "kind": "unknown", "code": None, "label": entry.get("name") or ev_label,
                    })
            elif k == ev_key and _reserve_slot(session, k):
                row: dict[str, Any] = {
                    "name": ev_label,
                    "revision": ev_rev,
                    "exitCode": None,
                    "status": "unknown",
                    "seq": ev_seq,
                    "hardBlock": True,
                }
                _set_sub(row, ev_sub)
                checks[k] = row
                _floor_merge(session, k, {
                    "rev": ev_rev, "seq": ev_seq, "sub": ev_sub,
                    "kind": "unknown", "code": None, "label": ev_label,
                })


def remember_claim(session: dict[str, Any], step: Any) -> None:
    """记录已被某次调用认领的结果行步号。"""
    if type(step) is not int:
        return
    steps = session.get("claimedSteps")
    if not isinstance(steps, list):
        steps = session["claimedSteps"] = []
    if step not in steps:
        steps.append(step)
        del steps[:-MAX_CLAIMED_STEPS]


def claimed_steps(session: dict[str, Any]) -> set[int]:
    """已认领步号：历史已结算调用的步号 + 仍在队列中绑定了步号的调用。"""
    steps = {s for s in (session.get("claimedSteps") or []) if type(s) is int}
    steps.update(it["step"] for it in _queue(session) if type(it.get("step")) is int)
    return steps


def item_keys(item: dict[str, Any]) -> list[str]:
    """队列记录覆盖的全部检查项：占位键以及组合检查的各成员。"""
    keys = [item["key"]]
    for member in item.get("members") or []:
        keys.append(member[0])
    return keys


def newer_pending_covers(
    session: dict[str, Any],
    key: str,
    seq: int,
    *,
    revision: int | None = None,
    sub: int = 0,
) -> bool:
    """是否存在直接指向该检查项且版本/顺序更晚的未结算调用。

    仅比较 item["key"]（不拿组合检查的 members 去阻塞较早单项写入自身键）：
    组合检查若后续通过会按更大 (rev, seq, sub) 覆盖成员，若后续失败则只更新组合占位键，
    不应让更早的单项结果永久卡在 unknown；更早源码版本的待对账项绝不阻塞新版本有效通过。
    """
    cur_seq = seq_key(seq, sub)
    for item in _queue(session):
        if item["key"] != key:
            continue
        it_seq = rec_seq_key(item)
        if revision is None:
            if it_seq > cur_seq:
                return True
        else:
            it_rev = int(item.get("revision") or 0)
            if it_rev > revision or (it_rev == revision and it_seq > cur_seq):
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


def _reserve_slot(session: dict[str, Any], key: str) -> bool:
    """检查项达到上限时淘汰一条非必需的通过记录；无可淘汰项时标记溢出并返回 False。"""
    checks = session["checks"]
    if key in checks or len(checks) < MAX_CHECKS:
        return True
    discard = next((k for k, row in checks.items() if row["status"] == "passed"
                    and k not in session["requiredChecks"]), None)
    if not discard:
        session["checksOverflow"] = True
        return False
    del checks[discard]
    return True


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
    start_step: int | None = None,
    call_id: str = "",
    cmd_hash: str = "",
    min_step: int | None = None,
    reliable: bool = True,
    seq: int | None = None,
    sub: int = 0,
    event_key: str = "",
    scope_commands: list[str] | None = None,
    check_key: str = "",
    check_label: str = "",
    member_pairs: list[list[str]] | None = None,
    anon: bool = False,
    dir_fp: str = "",
    unverified_launch: bool = False,
) -> None:
    sync_requirements(session, config)
    checks = session["checks"]
    # 同一调用的最终结果到达时，移除其此前的待对账记录（结果以本次为准，避免重复计次）
    drop_pending_call(session, str(call_id or ""), str(event_key or ""))
    # 沿用该调用首次分配的序号；若调用方未预分配（如直接调用单测）则即时分配新序号
    if type(seq) is int and seq > 0:
        if seq > int(session.get("checkSeq") or 0):
            session["checkSeq"] = seq
    else:
        seq = next_seq(session)
        sub = 0
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    if not commands:
        commands = [command]
    original_commands = list(commands)
    scope = list(scope_commands) if scope_commands else list(commands)
    # 完整执行范围含多个子命令时按组合记录（保留 cd 等前置/后置范围），成员仅用于通过时分配证据
    group = len(scope) > 1
    open_command = " && ".join(scope) if group else commands[0]
    resolved_key = check_key or identity(open_command)
    resolved_label = command_label(check_label) if check_label else command_label(open_command)
    if member_pairs is not None:
        members_pairs = [[m[0], command_label(m[1])] for m in member_pairs] if group else []
    else:
        members_pairs = [[identity(part), command_label(part)] for part in original_commands] if group else []

    # 仅对可靠命令的 unknown 状态按调用独立入队，供后续日志落盘后逐条回填
    item: dict[str, Any] | None = None
    if status == "unknown" and reliable and (
        type(step) is int or bool(call_id) or bool(cmd_hash)
    ):
        item = {"seq": seq, "revision": revision, "key": resolved_key,
                "label": resolved_label}
        _set_sub(item, eff_sub)
        if type(step) is int:
            item["step"] = step
        eff_start = start_step if type(start_step) is int else (step if type(step) is int else None)
        if eff_start is not None:
            item["startStep"] = eff_start
        if call_id:
            item["callId"] = str(call_id)[:128]
        if event_key:
            item["eventKey"] = str(event_key)[:64]
        if cmd_hash:
            item["cmdHash"] = str(cmd_hash)[:64]
        if dir_fp:
            item["dirFp"] = str(dir_fp)[:64]
        if unverified_launch:
            item["unverifiedLaunch"] = True
        if type(min_step) is int:
            item["minStep"] = min_step
            floor = launch_floor(session, revision)
            if floor is not None:
                item["launchFloor"] = floor
        if group:
            item["members"] = members_pairs

    # A job started before a write cannot certify the new revision or erase newer evidence.
    if revision != session["revision"]:
        # 旧版本调用仍入队认领步号；若为有效旧版本的确定结果（且未被新版本覆盖），按其真实旧版本号记录，
        # 使延迟晚到的旧失败在当前版本保持 stale(priorFailure) 阻塞，与同步执行严格一致且绝不认证新版本。
        if item is not None:
            enqueue_pending(session, item)
        if status in ("passed", "failed") and revision >= 0:
            _apply_result(
                session,
                key=resolved_key,
                label=resolved_label,
                revision=revision,
                seq=seq,
                sub=eff_sub,
                status=status,
                code=code,
                members=members_pairs,
                event_key=event_key,
                result_step=step,
                anon=anon,
            )
            _sync_verdict(session)
        return
    updated_cmd_label = True
    if status in ("passed", "failed"):
        _apply_result(
            session,
            key=resolved_key,
            label=resolved_label,
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status=status,
            code=code,
            members=members_pairs,
            event_key=event_key,
            result_step=step,
            anon=anon,
        )
    else:
        target_entries = [(resolved_key, resolved_label)] if (group or check_key) else [
            (identity(part), command_label(part)) for part in commands
        ]
        # 全部条目均为被跳过的不可靠非必需 unknown 时，不覆写先前可靠通过记录的 lastTestCmd
        handled_any = False
        for key, label in target_entries:
            # 非必需检查以管道/分号/掩盖退出码等不可靠形式运行且未报错时，拒绝认证通过但不写入永久阻塞债
            if not reliable and status == "unknown" and key not in session["requiredChecks"]:
                continue
            handled_any = True
            # 较早调用的回调晚于更新的调用到达时，绝不覆盖更新证据
            if _superseded(session, key, revision, seq, sub=eff_sub):
                continue
            old = checks.get(key, {})
            if old.get("status") == "failed":
                # 保留既有失败状态（含跨版本先前的失败提示）不被 unknown 覆盖；新一次重跑由队列在落盘后通过 settle 覆盖
                continue
            if not _reserve_slot(session, key):
                break
            row_out: dict[str, Any] = {
                "name": label,
                "revision": revision,
                "exitCode": code,
                "status": status,
                "seq": seq,
            }
            if old.get("status") == "unknown" and old.get("hardBlock") is True:
                # 既有安全降级硬阻塞标记不得被普通 unknown 覆写抹除，仅可靠重跑拿到确定结果才清零
                row_out["hardBlock"] = True
            _set_sub(row_out, eff_sub)
            checks[key] = row_out
        if not handled_any:
            updated_cmd_label = False
    if item is not None:
        enqueue_pending(session, item)
    if updated_cmd_label:
        session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    _sync_verdict(session)


def _record_chain_pass(session: dict[str, Any], key: str, revision: int, seq: int, sub: int = 0) -> None:
    """记录同一组合检查在某源码版本下的最近一次完整通过序号。"""
    passes = session.get("chainPasses")
    if not isinstance(passes, dict):
        passes = session["chainPasses"] = {}
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    prev = passes.get(key)
    if isinstance(prev, dict):
        prev_rev = prev.get("rev", -1)
        prev_ord = rec_seq_key(prev) if type(prev.get("seq")) is int else (-1, 0)
        if prev_rev > revision or (prev_rev == revision and prev_ord >= (seq, eff_sub)):
            return
    if key not in passes and len(passes) >= MAX_CHAIN_PASSES:
        # 优先淘汰已无在途待对账或启动登记调用的旧组合，避免仍有旧调用未结算的组合通过记录被提前挤出
        active_keys = {
            it.get("key") for it in _queue(session) if isinstance(it, dict) and isinstance(it.get("key"), str)
        }
        for info in (session.get("calls") or {}).values():
            if isinstance(info, dict) and isinstance(info.get("ckey"), str) and info["ckey"]:
                active_keys.add(info["ckey"])
        victim = next((k for k in passes if k not in active_keys), None)
        passes.pop(victim if victim is not None else next(iter(passes)), None)
    cp: dict[str, Any] = {"rev": revision, "seq": seq}
    _set_sub(cp, eff_sub)
    passes[key] = cp


def _superseded(
    session: dict[str, Any],
    key: str,
    revision: int,
    seq: int,
    *,
    sub: int = 0,
    ignore_seq: int | None = None,
    ignore_sub: int = 0,
) -> bool:
    """判断检查项是否已有比该调用更新的证据：更新版本、同版本更晚结果、同组合更晚完整通过或更晚未结算调用。"""
    cur_ord = seq_key(seq, sub)
    ignore_ord = seq_key(ignore_seq, ignore_sub) if ignore_seq is not None else None
    old = session["checks"].get(key)
    if isinstance(old, dict):
        old_seq = old.get("seq")
        old_ord = rec_seq_key(old)
        # 撤销后无其他候选留下的 unknown(seq=0) 保守占位行，绝不压制后续到达的任意真实证据
        if not (old.get("status") == "unknown" and old_seq == 0):
            if old.get("revision", -1) > revision:
                return True
            if (
                old.get("revision") == revision
                and type(old_seq) is int
                and old_ord != ignore_ord
                and old_ord > cur_ord
            ):
                return True
    cpass = (session.get("chainPasses") or {}).get(key)
    if isinstance(cpass, dict):
        c_rev, c_seq = cpass.get("rev", -1), cpass.get("seq", -1)
        c_ord = rec_seq_key(cpass)
        if c_rev > revision or (
            c_rev == revision and type(c_seq) is int and c_ord != ignore_ord and c_ord > cur_ord
        ):
            return True
    # 账本外水位（含被撤销后降级的 unknown）同样是顺序下界：更早的迟到结果不得覆盖它
    ent = (session.get("evidenceFloor") or {}).get(key)
    if isinstance(ent, dict) and type(ent.get("rev")) is int and type(ent.get("seq")) is int:
        f_rev = ent["rev"]
        f_ord = rec_seq_key(ent)
        if f_rev > revision or (f_rev == revision and f_ord != ignore_ord and f_ord > cur_ord):
            return True
    return newer_pending_covers(session, key, seq, revision=revision, sub=sub)


def _evidence_log(session: dict[str, Any]) -> list[dict[str, Any]]:
    log = session.get("evidenceLog")
    if not isinstance(log, list):
        log = session["evidenceLog"] = []
    return log


def _evidence_floor(session: dict[str, Any]) -> dict[str, dict[str, Any]]:
    floor = session.get("evidenceFloor")
    if not isinstance(floor, dict):
        floor = session["evidenceFloor"] = {}
    return floor


def _floor_merge(session: dict[str, Any], key: str, cand: dict[str, Any]) -> None:
    """把账本外证据并入指定检查键的水位：按 (rev, seq, sub) 取较新者，同序号以后到者为准（改判/撤销后的再淘汰）。"""
    if not key:
        return
    floor = _evidence_floor(session)
    c_sub = int(cand.get("sub") or 0) if type(cand.get("sub")) is int and cand["sub"] > 0 else 0
    rank = (cand["rev"], cand["seq"], c_sub)
    prev = floor.get(key)
    if isinstance(prev, dict) and (prev.get("rev", -1), prev.get("seq", -1), int(prev.get("sub") or 0)) > rank:
        return
    floor.pop(key, None)
    entry: dict[str, Any] = {
        "rev": cand["rev"],
        "seq": cand["seq"],
        "kind": cand["kind"],
        "code": cand.get("code") if type(cand.get("code")) is int else None,
        "label": command_label(str(cand.get("label") or ""))[:120],
    }
    _set_sub(entry, c_sub)
    ekey = cand.get("ekey")
    if isinstance(ekey, str) and ekey:
        entry["ekey"] = ekey[:64]
    step_val = cand.get("step")
    if type(step_val) is int:
        entry["step"] = step_val
    if cand.get("anon") is True:
        entry["anon"] = True
    raw_members = cand.get("members")
    if isinstance(raw_members, (list, tuple)):
        mkeys = [str(mk)[:64] for mk in raw_members[:32] if isinstance(mk, str) and mk]
        if mkeys:
            entry["members"] = mkeys
    floor[key] = entry
    while len(floor) > MAX_EVIDENCE_FLOOR:
        # 水位表溢出：丢弃最旧的一条并标记历史不完整，此后撤销重算一律保守（绝不恢复通过）
        victim = min(floor, key=lambda k: (floor[k].get("rev", -1), floor[k].get("seq", -1), int(floor[k].get("sub") or 0)))
        floor.pop(victim, None)
        session["evidenceTruncated"] = True


def _record_candidates(rec: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """把一条账本记录展开为 (检查键, 候选证据)：自身键按状态/组合区分并保留调用键，组合通过另为每个成员生成成员通过。"""
    r_rev, r_seq = rec.get("rev"), rec.get("seq")
    if type(r_rev) is not int or type(r_seq) is not int or r_rev < 0 or r_seq <= 0:
        return []
    r_sub = rec.get("sub") if type(rec.get("sub")) is int and rec["sub"] > 0 else 0
    status = rec.get("status")
    members = rec.get("members") or []
    base: dict[str, Any] = {"rev": r_rev, "seq": r_seq, "sub": r_sub, "code": rec.get("code")}
    ekey = str(rec.get("ekey") or "")[:64]
    r_step = rec.get("step") if type(rec.get("step")) is int else None
    is_anon = rec.get("anon") is True
    out: list[tuple[str, dict[str, Any]]] = []
    key = rec.get("key")
    if isinstance(key, str) and key:
        if status == "failed":
            cand: dict[str, Any] = {**base, "kind": "direct_fail", "label": str(rec.get("label") or "")}
            if ekey:
                cand["ekey"] = ekey
            if r_step is not None:
                cand["step"] = r_step
            if is_anon:
                cand["anon"] = True
            out.append((key, cand))
        elif status == "passed":
            kind = "chain_pass" if members else "direct_pass"
            cand = {**base, "kind": kind, "label": str(rec.get("label") or "")}
            if ekey:
                cand["ekey"] = ekey
            if r_step is not None:
                cand["step"] = r_step
            if is_anon:
                cand["anon"] = True
            if members:
                cand["members"] = [m[0] for m in members if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]]
            out.append((key, cand))
    if status == "passed":
        for m in members:
            if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0] and m[0] != key:
                out.append((m[0], {**base, "kind": "member_pass", "label": str(m[1] or "")}))
    return out


def find_evidence_by_event_key(session: dict[str, Any], event_key: str) -> dict[str, Any] | None:
    """按脱敏调用键回查证据账本与账本外水位：无论是否滚出 settledCalls，均能定位原调用及其是否已终结。"""
    if not event_key:
        return None
    for rec in reversed(_evidence_log(session)):
        if isinstance(rec, dict) and rec.get("ekey") == event_key:
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ]
            out: dict[str, Any] = {
                "rev": rec["rev"],
                "seq": rec["seq"],
                "ok": rec.get("status") == "passed" and not rec.get("cancelled"),
                "key": str(rec.get("key") or ""),
                "members": members,
                "label": str(rec.get("label") or ""),
            }
            if type(rec.get("sub")) is int and rec["sub"] > 0:
                out["sub"] = rec["sub"]
            return out
    for key, ent in _evidence_floor(session).items():
        if isinstance(ent, dict) and ent.get("ekey") == event_key:
            out = {
                "rev": ent["rev"],
                "seq": ent["seq"],
                "ok": ent.get("kind") in ("direct_pass", "chain_pass"),
                "key": str(key),
                "members": [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk],
                "label": str(ent.get("label") or ""),
            }
            if type(ent.get("sub")) is int and ent["sub"] > 0:
                out["sub"] = ent["sub"]
            return out
    return None


def find_evidence_by_step(
    session: dict[str, Any],
    *,
    step: int,
    check_key: str,
    event_key: str = "",
    require_unclaimed_ekey: bool = False,
    anon_only: bool = False,
) -> dict[str, Any] | None:
    """按精确结果步号与检查键回查证据账本和账本外水位（用于省略 callId、反向补 ID 或旧会话精确步号定位）。"""
    if type(step) is not int or not check_key:
        return None
    for rec in reversed(_evidence_log(session)):
        if (
            isinstance(rec, dict)
            and rec.get("key") == check_key
            and rec.get("step") == step
        ):
            rec_anon = rec.get("anon") is True
            if anon_only and not rec_anon:
                continue
            ek = rec.get("ekey")
            if require_unclaimed_ekey and not rec_anon and isinstance(ek, str) and ek and ek != event_key:
                continue
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ]
            out: dict[str, Any] = {
                "rev": rec["rev"],
                "seq": rec["seq"],
                "ok": rec.get("status") == "passed" and not rec.get("cancelled"),
                "key": check_key,
                "members": members,
                "label": str(rec.get("label") or ""),
            }
            if type(rec.get("sub")) is int and rec["sub"] > 0:
                out["sub"] = rec["sub"]
            if isinstance(ek, str) and ek:
                out["ekey"] = ek
            if rec_anon:
                out["anon"] = True
            return out
    ent = _evidence_floor(session).get(check_key)
    if isinstance(ent, dict) and ent.get("step") == step:
        ent_anon = ent.get("anon") is True
        if anon_only and not ent_anon:
            return None
        ek = ent.get("ekey")
        if not (require_unclaimed_ekey and not ent_anon and isinstance(ek, str) and ek and ek != event_key):
            out = {
                "rev": ent["rev"],
                "seq": ent["seq"],
                "ok": ent.get("kind") in ("direct_pass", "chain_pass"),
                "key": check_key,
                "members": [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk],
                "label": str(ent.get("label") or ""),
            }
            if type(ent.get("sub")) is int and ent["sub"] > 0:
                out["sub"] = ent["sub"]
            if isinstance(ek, str) and ek:
                out["ekey"] = ek
            if ent_anon:
                out["anon"] = True
            return out
    return None


def find_unclaimed_legacy_pass(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...],
    label: str,
    event_key: str,
    claimed_seqs: set[tuple[int, int]],
    has_later_failure: bool | None = None,
) -> dict[str, Any] | None:
    """旧会话升级兼容：定位同检查键下未绑定任何 ekey 且未被其他调用认领的旧版通过证据，绝不误伤新版带 ekey 记录。

    存在多条候选时结合账本失败位置与 transcript 失败顺序消歧；仍不可唯一区分时保守返回最新候选并标记 ambiguous，
    由撤销逻辑将其降级为待复验，绝不凭先后猜选最早一条导致已取消测试错误放行。
    """
    if not check_key:
        return None
    candidates: dict[tuple[int, int], dict[str, Any]] = {}
    fail_ranks: list[tuple[int, int]] = []
    for rec in _evidence_log(session):
        if not (isinstance(rec, dict) and rec.get("key") == check_key and not rec.get("cancelled")):
            continue
        if type(rec.get("rev")) is not int or type(rec.get("seq")) is not int:
            continue
        rank = (rec["rev"], rec["seq"])
        if rec.get("status") == "failed":
            fail_ranks.append(rank)
            continue
        if rec.get("status") == "passed" and not rec.get("ekey"):
            if rank in claimed_seqs:
                continue
            members = [
                m[0] for m in (rec.get("members") or [])
                if isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and m[0]
            ] or list(member_keys)
            candidates[rank] = {
                "rev": rec["rev"], "seq": rec["seq"], "ok": True,
                "key": check_key, "members": members, "label": str(rec.get("label") or label),
            }
    ent = _evidence_floor(session).get(check_key)
    if (
        isinstance(ent, dict)
        and ent.get("kind") in ("direct_pass", "chain_pass")
        and not ent.get("ekey")
        and type(ent.get("rev")) is int
        and type(ent.get("seq")) is int
    ):
        rank = (ent["rev"], ent["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            members = [str(mk) for mk in (ent.get("members") or []) if isinstance(mk, str) and mk] or list(member_keys)
            candidates[rank] = {
                "rev": ent["rev"], "seq": ent["seq"], "ok": True,
                "key": check_key, "members": members, "label": str(ent.get("label") or label),
            }
    row = (session.get("checks") or {}).get(check_key)
    if (
        isinstance(row, dict)
        and row.get("status") == "passed"
        and type(row.get("revision")) is int
        and type(row.get("seq")) is int
        and row["seq"] > 0
        and not has_other_ekey_for_seq(session, row["seq"], event_key)
    ):
        rank = (row["revision"], row["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            candidates[rank] = {
                "rev": row["revision"], "seq": row["seq"], "ok": True,
                "key": check_key, "members": list(member_keys), "label": str(row.get("name") or label),
            }
    cpass = (session.get("chainPasses") or {}).get(check_key)
    if (
        isinstance(cpass, dict)
        and type(cpass.get("rev")) is int
        and type(cpass.get("seq")) is int
        and cpass["seq"] > 0
        and not has_other_ekey_for_seq(session, cpass["seq"], event_key)
    ):
        rank = (cpass["rev"], cpass["seq"])
        if rank not in claimed_seqs and rank not in candidates:
            candidates[rank] = {
                "rev": cpass["rev"], "seq": cpass["seq"], "ok": True,
                "key": check_key, "members": list(member_keys), "label": label,
            }
    if not candidates:
        return None
    if len(candidates) == 1:
        return next(iter(candidates.values()))
    # 多条旧通过候选：结合同检查键夹心失败记录与日志时序消歧
    if fail_ranks and has_later_failure is not None:
        if has_later_failure is False:
            # 取消步号之后无任何失败行：必然晚于最近失败记录
            max_fail = max(fail_ranks)
            filtered = {r: v for r, v in candidates.items() if r > max_fail}
            if len(filtered) == 1:
                return next(iter(filtered.values()))
            if filtered:
                candidates = filtered
        else:
            # 取消步号之后明确存在失败行：必然早于失败记录
            min_fail = min(fail_ranks)
            filtered = {r: v for r, v in candidates.items() if r < min_fail}
            if len(filtered) == 1:
                return next(iter(filtered.values()))
            if filtered:
                candidates = filtered
    # 仍有多条无法唯一区分：保守选择最新候选并标记 ambiguous，由撤销流程降级为待复验
    picked = max(candidates)
    out = dict(candidates[picked])
    if len(candidates) > 1:
        out["ambiguous"] = True
    return out


def has_other_ekey_for_seq(
    session: dict[str, Any], seq: int, event_key: str, *, sub: int = 0
) -> bool:
    """判断指定序号是否已明确绑定了另一个不同的调用键（用于旧会话无 ekey 匹配时避免误伤新版同名记录）。"""
    if type(seq) is not int or seq <= 0:
        return False
    target_ord = seq_key(seq, sub)
    for rec in _evidence_log(session):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            ek = rec.get("ekey")
            return bool(isinstance(ek, str) and ek and ek != event_key)
    for ent in _evidence_floor(session).values():
        if isinstance(ent, dict) and rec_seq_key(ent) == target_ord:
            ek = ent.get("ekey")
            if isinstance(ek, str) and ek and ek != event_key:
                return True
    return False


def has_other_step_for_seq(
    session: dict[str, Any], seq: int, step: int, *, sub: int = 0
) -> bool:
    """判断指定序号是否已明确绑定了另一个不同的结果步号（用于省略 callId 回调时不误撤不同步号记录）。"""
    if type(seq) is not int or seq <= 0 or type(step) is not int:
        return False
    target_ord = seq_key(seq, sub)
    for rec in _evidence_log(session):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            rs = rec.get("step")
            return type(rs) is int and rs != step
    for ent in _evidence_floor(session).values():
        if isinstance(ent, dict) and rec_seq_key(ent) == target_ord:
            rs = ent.get("step")
            if type(rs) is int and rs != step:
                return True
    return False


def _evict_to_floor(session: dict[str, Any], rec: Any) -> None:
    """账本淘汰记录时把其有效证据并入账本外水位；已取消记录不再构成证据，但同步保留其调用键防迟到重放。"""
    if not isinstance(rec, dict):
        return
    if rec.get("cancelled"):
        ekey = rec.get("ekey")
        if isinstance(ekey, str) and ekey:
            cancelled = session.get("cancelledCalls")
            if not isinstance(cancelled, list):
                cancelled = session["cancelledCalls"] = []
            ek = ekey[:64]
            if ek in cancelled:
                cancelled.remove(ek)
            cancelled.append(ek)
            if len(cancelled) > 256:
                del cancelled[:-256]
            c_entries = session.get("cancelledEntries")
            if not isinstance(c_entries, list):
                c_entries = session["cancelledEntries"] = []
            if not any(isinstance(e, dict) and e.get("ekey") == ek for e in c_entries):
                ce: dict[str, Any] = {
                    "ekey": ek,
                    "hasId": rec.get("anon") is not True,
                    "isCheck": True,
                }
                if type(rec.get("step")) is int:
                    ce["step"] = rec["step"]
                c_entries.append(ce)
        return
    for key, cand in _record_candidates(rec):
        _floor_merge(session, key, cand)


def _taint_floor(
    session: dict[str, Any], keys: list[str] | tuple[str, ...], revision: int, seq: int, sub: int = 0
) -> bool:
    """被撤销或改判的调用若正是某键的账本外水位，则该键已无法证明次新证据：水位降级为 unknown。"""
    floor = _evidence_floor(session)
    target_ord = seq_key(seq, sub)
    hit = False
    for key in keys:
        ent = floor.get(key)
        if isinstance(ent, dict) and ent.get("rev") == revision and rec_seq_key(ent) == target_ord:
            ent.update(kind="unknown", code=None)
            hit = True
    return hit


def seed_evidence_floor(
    session: dict[str, Any],
    *,
    had_ledger: bool = False,
    raw_ledger_len: int = 0,
) -> None:
    """旧会话迁移：以未进入证据账本的既有确定检查行与组合通过水位播种账本外水位，保证升级后撤销可恢复原状态。

    - 已存在于 evidenceLog 中的 (key, rev, seq) 不重复播种，避免第九轮升级后污染水位遮蔽账本内更早记录；
    - 对应在途 pendingReconciles 的 unknown 检查项不视为确定证据，避免取消在途调用时残留幽灵 unknown；
    - 旧会话曾满载（账本/检查表/组合通过表触顶或溢出）时标记 evidenceTruncated，撤销重算保持保守。
    """
    in_ledger: set[tuple[str, int, int]] = set()
    for rec in _evidence_log(session):
        if not isinstance(rec, dict) or rec.get("cancelled"):
            continue
        for c_key, cand in _record_candidates(rec):
            in_ledger.add((c_key, cand["rev"], cand["seq"]))
    pending_pairs = {
        (it.get("key"), it.get("seq"))
        for it in _queue(session)
        if isinstance(it, dict) and isinstance(it.get("key"), str) and type(it.get("seq")) is int
    }
    for key, entry in (session.get("checks") or {}).items():
        if not (isinstance(key, str) and key and isinstance(entry, dict)):
            continue
        rev = entry.get("revision")
        if type(rev) is not int or rev < 0:
            continue
        seq = entry.get("seq")
        seq = seq if type(seq) is int and seq >= 0 else 0
        if (key, rev, seq) in in_ledger:
            continue
        status = entry.get("status")
        if status == "unknown" and (key, seq) in pending_pairs:
            continue
        kind = {"failed": "direct_fail", "passed": "direct_pass"}.get(status, "unknown")
        _floor_merge(session, key, {"rev": rev, "seq": seq, "kind": kind,
                                    "code": entry.get("exitCode"), "label": entry.get("name") or ""})
    for key, cpass in (session.get("chainPasses") or {}).items():
        if (isinstance(key, str) and key and isinstance(cpass, dict)
                and type(cpass.get("rev")) is int and type(cpass.get("seq")) is int and cpass["rev"] >= 0):
            if (key, cpass["rev"], cpass["seq"]) in in_ledger:
                continue
            prev = _evidence_floor(session).get(key)
            if isinstance(prev, dict) and (prev["rev"], prev["seq"]) >= (cpass["rev"], cpass["seq"]):
                continue
            _floor_merge(session, key, {"rev": cpass["rev"], "seq": cpass["seq"], "kind": "chain_pass",
                                        "code": None, "label": ""})
    if (
        len(session.get("checks") or {}) >= MAX_CHECKS
        or session.get("checksOverflow")
        or len(session.get("chainPasses") or {}) >= MAX_CHAIN_PASSES
        or (had_ledger and raw_ledger_len >= MAX_EVIDENCE_LOG)
    ):
        # 旧会话检查表、组合通过表或账本曾满载时，无法证明历史未丢失过被覆盖的失败
        session["evidenceTruncated"] = True


def _record_evidence(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    status: str,
    code: int | None,
    members: list[list[str]] | tuple[list[str], ...] = (),
    cancelled: bool = False,
    event_key: str = "",
    result_step: int | None = None,
    anon: bool = False,
) -> None:
    """将脱敏确定结果写入证据账本（即便当前被更新证据覆盖也记录，供后续撤销/改判重算）。"""
    if revision < 0 or type(seq) is not int or seq <= 0 or not key or status not in ("passed", "failed"):
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    clean_members = (
        [[str(m[0])[:64], command_label(str(m[1]))[:120]] for m in members[:32]]
        if status == "passed" and members
        else []
    )
    entry: dict[str, Any] = {
        "seq": seq,
        "rev": revision,
        "key": str(key)[:64],
        "status": status,
        "code": code if (code is None or type(code) is int) else None,
        "label": command_label(label)[:120],
        "members": clean_members,
        "cancelled": bool(cancelled),
    }
    _set_sub(entry, eff_sub)
    if event_key:
        entry["ekey"] = str(event_key)[:64]
    if type(result_step) is int:
        entry["step"] = result_step
    if anon:
        entry["anon"] = True
    log = _evidence_log(session)
    target_ord = (seq, eff_sub)
    for idx, rec in enumerate(log):
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            if "ekey" not in entry and isinstance(rec.get("ekey"), str) and rec["ekey"]:
                entry["ekey"] = rec["ekey"][:64]
            if "step" not in entry and type(rec.get("step")) is int:
                entry["step"] = rec["step"]
            if "anon" not in entry and rec.get("anon") is True:
                entry["anon"] = True
            log[idx] = entry
            return
    log.append(entry)
    if len(log) > MAX_EVIDENCE_LOG:
        for old in log[:-MAX_EVIDENCE_LOG]:
            _evict_to_floor(session, old)
        del log[:-MAX_EVIDENCE_LOG]


def _apply_result(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    status: str,
    code: int | None,
    members: list[list[str]] | tuple[list[str], ...] = (),
    event_key: str = "",
    result_step: int | None = None,
    anon: bool = False,
) -> None:
    """即时回调与日志延迟回填共用的确定结果写回逻辑：有效版本按 (revision, seq, sub) 全序竞争，旧版通过不补建检查项但记录通过水位。"""
    if revision < 0:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    _record_evidence(
        session,
        key=key,
        label=label,
        revision=revision,
        seq=seq,
        sub=eff_sub,
        status=status,
        code=code,
        members=members,
        event_key=event_key,
        result_step=result_step,
        anon=anon,
    )
    checks = session["checks"]
    if status == "passed" and members:
        # 组合检查完整通过：若组合键本身是必需检查则保留通过行（不移除）；否则仅在无更新证据且不覆盖更新版硬阻塞时移除占位
        old_grp = checks.get(key)
        grp_newer_hard = (
            isinstance(old_grp, dict)
            and old_grp.get("status") == "unknown"
            and old_grp.get("hardBlock") is True
            and old_grp.get("revision", -1) > revision
        )
        if not grp_newer_hard and not _superseded(session, key, revision, seq, sub=eff_sub):
            if key in session["requiredChecks"]:
                if revision == session["revision"] or (
                    isinstance(old_grp, dict)
                    and (
                        old_grp.get("revision", -1) <= revision
                        or (old_grp.get("status") == "unknown" and old_grp.get("seq") == 0 and not old_grp.get("hardBlock"))
                    )
                ):
                    if _reserve_slot(session, key):
                        g_row: dict[str, Any] = {
                            "name": label or (old_grp.get("name") if isinstance(old_grp, dict) else "") or "",
                            "revision": revision,
                            "exitCode": code,
                            "status": "passed",
                            "seq": seq,
                        }
                        _set_sub(g_row, eff_sub)
                        checks[key] = g_row
            else:
                checks.pop(key, None)
        _record_chain_pass(session, key, revision, seq, eff_sub)
        for m_key, m_label in members:
            if _superseded(session, m_key, revision, seq, sub=eff_sub):
                continue
            old_m = checks.get(m_key)
            if revision != session["revision"] and not (
                isinstance(old_m, dict)
                and (old_m.get("revision", -1) <= revision
                     or (old_m.get("status") == "unknown" and old_m.get("seq") == 0 and not old_m.get("hardBlock")))
            ):
                # 旧版通过不为当前版本补建成员条目（保持 untested），也不覆盖更新版本的硬阻塞占位
                _record_chain_pass(session, m_key, revision, seq, eff_sub)
                continue
            if not _reserve_slot(session, m_key):
                continue
            m_row: dict[str, Any] = {
                "name": command_label(m_label),
                "revision": revision,
                "exitCode": code,
                "status": "passed",
                "seq": seq,
            }
            _set_sub(m_row, eff_sub)
            checks[m_key] = m_row
    elif not _superseded(session, key, revision, seq, sub=eff_sub):
        entry = checks.get(key)
        if isinstance(entry, dict) and (
            entry.get("revision", -1) <= revision
            or (entry.get("status") == "unknown" and entry.get("seq") == 0
                and (status == "failed" or not entry.get("hardBlock")))
        ):
            # 有效较新版本（如 r2 覆写 r1）、同版本更新或撤销兜底占位均直接覆盖；当前版本投影层会将其隔离为 stale
            entry.update(name=label or entry.get("name") or "",
                         revision=revision, exitCode=code, status=status, seq=seq)
            entry.pop("hardBlock", None)
            _set_sub(entry, eff_sub)
        elif entry is None:
            if revision == session["revision"] or status == "failed":
                # 当前版本结果及有效旧版本延迟失败均按真实版本号落盘（旧版本失败显示为 stale + priorFailure）
                if _reserve_slot(session, key):
                    c_row: dict[str, Any] = {
                        "name": label,
                        "revision": revision,
                        "exitCode": code,
                        "status": status,
                        "seq": seq,
                    }
                    _set_sub(c_row, eff_sub)
                    checks[key] = c_row
            else:
                # 旧版本单项通过无既有条目时不补建 checks（避免把 untested 改成 stale），仅登记通过水位抵消更早的旧失败
                _record_chain_pass(session, key, revision, seq, eff_sub)


def _best_evidence_for_key(session: dict[str, Any], key: str) -> dict[str, Any] | None:
    """在脱敏证据账本中检索指定检查键的最新有效（未取消）候选，按 (rev, seq, sub) 取最大者。"""
    best: dict[str, Any] | None = None
    best_rank = (-1, -1, -1)
    for rec in _evidence_log(session):
        if not isinstance(rec, dict) or rec.get("cancelled"):
            continue
        for c_key, cand in _record_candidates(rec):
            if c_key != key:
                continue
            rank = (cand["rev"], cand["seq"], int(cand.get("sub") or 0))
            if rank > best_rank:
                best = cand
                best_rank = rank
    # 账本外水位（已淘汰或迁移自旧会话的证据）仅在严格更新时胜出；同序号以账本内记录为准
    ent = _evidence_floor(session).get(key)
    if (isinstance(ent, dict) and type(ent.get("rev")) is int and type(ent.get("seq")) is int
            and ent.get("kind") in FLOOR_KINDS
            and (ent["rev"], ent["seq"], int(ent.get("sub") or 0)) > best_rank):
        best = {"kind": ent["kind"], "rev": ent["rev"], "seq": ent["seq"], "sub": int(ent.get("sub") or 0),
                "code": ent.get("code"), "label": str(ent.get("label") or "")}
    return best


def _recompute_keys(
    session: dict[str, Any],
    keys: list[str] | tuple[str, ...],
    *,
    revoked_rev: int | None = None,
    revoked_seq: int | None = None,
    revoked_sub: int = 0,
    ledger_complete: bool = False,
    fallback_labels: dict[str, str] | None = None,
    revoked_key: str = "",
    revoked_ekey: str = "",
) -> None:
    """撤销、改判或改绑后，基于证据账本按 (rev, seq, sub) 全序重算受影响检查键（组合键 ∪ 成员键）的最终状态与通过水位。"""
    checks = session["checks"]
    passes = session.get("chainPasses")
    if not isinstance(passes, dict):
        passes = session["chainPasses"] = {}
    cur_rev = session["revision"]
    revoked_ord = seq_key(revoked_seq, revoked_sub) if revoked_seq is not None else None
    for key in dict.fromkeys(k for k in keys if isinstance(k, str) and k):
        winner = _best_evidence_for_key(session, key)
        old = checks.get(key)
        is_revoked_entry = (
            isinstance(old, dict)
            and revoked_rev is not None
            and revoked_ord is not None
            and old.get("revision") == revoked_rev
            and rec_seq_key(old) == revoked_ord
        )
        old_is_placeholder = isinstance(old, dict) and old.get("status") == "unknown" and old.get("seq") == 0
        old_hard_block = isinstance(old, dict) and old.get("status") == "unknown" and old.get("hardBlock") is True
        pending_for_key = [
            it for it in _queue(session)
            if isinstance(it, dict) and it.get("key") == key and type(it.get("seq")) is int
        ]
        latest_pending = (
            max(pending_for_key, key=lambda it: (int(it.get("revision") or 0), *rec_seq_key(it)))
            if pending_for_key
            else None
        )
        if winner is not None and session.get("evidenceTruncated") and winner["kind"] != "direct_fail":
            # 历史已截断：无法证明已丢弃的水位中没有更新失败，通过类候选一律按 unknown 保守处理
            winner = {**winner, "kind": "unknown"}
        if winner is not None and winner["kind"] == "unknown":
            # 账本外水位已失效（被撤销/改判）或历史截断：保持阻塞的 unknown，直至同范围重跑
            passes.pop(key, None)
            w_rank = (winner["rev"], winner["seq"], int(winner.get("sub") or 0))
            replaceable = (
                old is None
                or is_revoked_entry
                or old_is_placeholder
                or (isinstance(old, dict)
                    and (old.get("revision", -1), *rec_seq_key(old)) <= w_rank)
            )
            fb_label = command_label(str((fallback_labels or {}).get(key) or ""))
            req_label = command_label(str((session.get("requiredChecks") or {}).get(key) or ""))
            if latest_pending is not None and (
                is_revoked_entry
                or old is None
                or old_is_placeholder
                or (replaceable and (int(latest_pending.get("revision") or cur_rev), *rec_seq_key(latest_pending)) >= w_rank)
            ):
                if _reserve_slot(session, key):
                    p_row: dict[str, Any] = {
                        "name": command_label(str(latest_pending.get("label") or ""))
                        or (old.get("name") if isinstance(old, dict) else "")
                        or fb_label
                        or req_label
                        or "",
                        "revision": int(latest_pending.get("revision") or cur_rev),
                        "exitCode": None,
                        "status": "unknown",
                        "seq": latest_pending["seq"],
                        "hardBlock": True,
                    }
                    _set_sub(p_row, int(latest_pending.get("sub") or 0))
                    checks[key] = p_row
                continue
            if replaceable and _reserve_slot(session, key):
                checks[key] = {
                    "name": command_label(winner["label"])
                    or (old.get("name") if isinstance(old, dict) else "")
                    or fb_label
                    or req_label
                    or (command_label(str(latest_pending.get("label") or "")) if latest_pending else "")
                    or "",
                    "revision": max(int(winner["rev"]), int(old.get("revision", -1)) if isinstance(old, dict) else -1),
                    "exitCode": None,
                    "status": "unknown",
                    "seq": 0,
                    "hardBlock": True,
                }
            continue
        if winner is None:
            passes.pop(key, None)
            if latest_pending is not None and (is_revoked_entry or old is None or old_is_placeholder):
                if _reserve_slot(session, key):
                    p_row = {
                        "name": command_label(str(latest_pending.get("label") or ""))
                        or (old.get("name") if isinstance(old, dict) else "")
                        or "",
                        "revision": int(latest_pending.get("revision") or cur_rev),
                        "exitCode": None,
                        "status": "unknown",
                        "seq": latest_pending["seq"],
                    }
                    if old_hard_block or not ledger_complete:
                        p_row["hardBlock"] = True
                    _set_sub(p_row, int(latest_pending.get("sub") or 0))
                    checks[key] = p_row
            elif is_revoked_entry and old.get("status") in ("passed", "unknown"):
                if ledger_complete and not old_hard_block:
                    # 账本未满、无待对账项且完整包含被撤销记录：无候选等价于该调用从未生效，移除撤销行（必需项回到 untested）
                    checks.pop(key, None)
                else:
                    # 账本满载、旧会话缺历史或原本已处硬阻塞降级态：保守退化为 unknown(seq=0, hardBlock=True)
                    old.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
                    old.pop("sub", None)
                    if type(revoked_rev) is int and revoked_rev >= 0 and type(revoked_seq) is int and revoked_seq > 0:
                        floor_cand: dict[str, Any] = {
                            "rev": revoked_rev, "seq": revoked_seq, "sub": revoked_sub, "kind": "unknown",
                            "code": None, "label": old.get("name") or "",
                        }
                        if revoked_ekey and (not revoked_key or key == revoked_key):
                            floor_cand["ekey"] = revoked_ekey
                        _floor_merge(session, key, floor_cand)
            elif old is None and not ledger_complete and revoked_key and key == revoked_key:
                # 被撤销的整组通过曾移除组合行，而历史不完整无法找回原组合证据：
                # 保留组合键的阻塞 unknown 并记录 (revoked_rev, revoked_seq, revoked_sub) 下界，拒绝更早成功，仅允许更新的同目录整组复验解除
                blocked_name = (
                    command_label(str((fallback_labels or {}).get(key) or ""))
                    or command_label(str((session.get("requiredChecks") or {}).get(key) or ""))
                )
                blocked_rev = revoked_rev if type(revoked_rev) is int else cur_rev
                if _reserve_slot(session, key):
                    checks[key] = {
                        "name": blocked_name,
                        "revision": blocked_rev,
                        "exitCode": None,
                        "status": "unknown",
                        "seq": 0,
                        "hardBlock": True,
                    }
                if type(revoked_rev) is int and revoked_rev >= 0 and type(revoked_seq) is int and revoked_seq > 0:
                    floor_cand = {
                        "rev": revoked_rev, "seq": revoked_seq, "sub": revoked_sub, "kind": "unknown",
                        "code": None, "label": blocked_name,
                    }
                    if revoked_ekey:
                        floor_cand["ekey"] = revoked_ekey
                    _floor_merge(session, key, floor_cand)
            continue

        w_kind = winner["kind"]
        w_rev = winner["rev"]
        w_seq = winner["seq"]
        w_sub = int(winner.get("sub") or 0)
        w_code = winner["code"]
        w_label = command_label(winner["label"])
        can_replace_old = (
            old is None
            or is_revoked_entry
            or old_is_placeholder
            or (isinstance(old, dict) and (old.get("revision", -1), *rec_seq_key(old)) <= (w_rev, w_seq, w_sub))
        )
        if w_kind == "direct_fail":
            passes.pop(key, None)
            if can_replace_old and _reserve_slot(session, key):
                f_row: dict[str, Any] = {
                    "name": w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                    "revision": w_rev,
                    "exitCode": w_code,
                    "status": "failed",
                    "seq": w_seq,
                }
                _set_sub(f_row, w_sub)
                checks[key] = f_row
            continue

        if newer_pending_covers(session, key, w_seq, revision=w_rev, sub=w_sub):
            passes.pop(key, None)
            if latest_pending is not None and (is_revoked_entry or old is None or old_is_placeholder):
                if _reserve_slot(session, key):
                    p_row = {
                        "name": command_label(str(latest_pending.get("label") or ""))
                        or (old.get("name") if isinstance(old, dict) else "")
                        or "",
                        "revision": int(latest_pending.get("revision") or cur_rev),
                        "exitCode": None,
                        "status": "unknown",
                        "seq": latest_pending["seq"],
                    }
                    if old_hard_block or not ledger_complete:
                        p_row["hardBlock"] = True
                    _set_sub(p_row, int(latest_pending.get("sub") or 0))
                    checks[key] = p_row
            elif is_revoked_entry and old.get("status") in ("passed", "unknown"):
                old_rev = old.get("revision", -1)
                old_seq, old_sub = rec_seq_key(old)
                old.update(exitCode=None, status="unknown", seq=0)
                if old_hard_block or not ledger_complete:
                    old["hardBlock"] = True
                    f_rev = revoked_rev if (type(revoked_rev) is int and revoked_rev >= 0) else old_rev
                    f_seq = revoked_seq if (type(revoked_seq) is int and revoked_seq > 0) else old_seq
                    f_sub = revoked_sub if (type(revoked_seq) is int and revoked_seq > 0) else old_sub
                    if type(f_rev) is int and f_rev >= 0 and type(f_seq) is int and f_seq > 0:
                        _floor_merge(session, key, {
                            "rev": f_rev, "seq": f_seq, "sub": f_sub, "kind": "unknown",
                            "code": None, "label": old.get("name") or "",
                        })
                old.pop("sub", None)
            continue

        # 既有硬阻塞占位（含 seq=0 降级占位）不得被不晚于它的历史通过记录覆盖恢复
        if old_hard_block and isinstance(old, dict) and (
            (old_is_placeholder and w_rev <= old.get("revision", -1))
            or (w_rev, w_seq, w_sub) <= (old.get("revision", -1), *rec_seq_key(old))
        ):
            passes.pop(key, None)
            if is_revoked_entry:
                old_rev = old.get("revision", -1)
                old_seq, old_sub = rec_seq_key(old)
                old.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
                old.pop("sub", None)
                if type(old_rev) is int and old_rev >= 0 and old_seq > 0:
                    _floor_merge(session, key, {
                        "rev": old_rev, "seq": old_seq, "sub": old_sub, "kind": "unknown",
                        "code": None, "label": old.get("name") or "",
                    })
            continue

        if w_kind == "chain_pass":
            if key in session["requiredChecks"]:
                if can_replace_old:
                    if w_rev == cur_rev and _reserve_slot(session, key):
                        g_ok: dict[str, Any] = {
                            "name": w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                            "revision": w_rev,
                            "exitCode": w_code,
                            "status": "passed",
                            "seq": w_seq,
                        }
                        _set_sub(g_ok, w_sub)
                        checks[key] = g_ok
                    elif w_rev != cur_rev and isinstance(old, dict):
                        g_ok = {
                            "name": w_label or old.get("name") or "",
                            "revision": w_rev,
                            "exitCode": w_code,
                            "status": "passed",
                            "seq": w_seq,
                        }
                        _set_sub(g_ok, w_sub)
                        checks[key] = g_ok
            elif can_replace_old:
                checks.pop(key, None)
            passes.pop(key, None)
            _record_chain_pass(session, key, w_rev, w_seq, w_sub)
            continue

        # 单项通过或组合成员通过
        if w_rev == cur_rev:
            passes.pop(key, None)
            if can_replace_old and _reserve_slot(session, key):
                ok_row: dict[str, Any] = {
                    "name": w_label or (old.get("name") if isinstance(old, dict) else "") or "",
                    "revision": w_rev,
                    "exitCode": w_code,
                    "status": "passed",
                    "seq": w_seq,
                }
                _set_sub(ok_row, w_sub)
                checks[key] = ok_row
        else:
            # 旧版本通过：原本已有检查项被撤销时回退显示为 stale，从未建行时仅写通过水位不凭空新建
            if isinstance(old, dict) and can_replace_old:
                passes.pop(key, None)
                ok_row = {
                    "name": w_label or old.get("name") or "",
                    "revision": w_rev,
                    "exitCode": w_code,
                    "status": "passed",
                    "seq": w_seq,
                }
                _set_sub(ok_row, w_sub)
                checks[key] = ok_row
            elif old is None:
                passes.pop(key, None)
                _record_chain_pass(session, key, w_rev, w_seq, w_sub)


def settle(
    session: dict[str, Any],
    item: dict[str, Any],
    status: str,
    code: int | None,
    config: dict[str, Any] | None = None,
    *,
    event_key: str = "",
) -> None:
    """把单条已从 transcript.jsonl 确认的调用结果写回检查项，遵守新证据优先规则（不跨版本伪造通过）。"""
    if config is not None:
        sync_requirements(session, config)
    item_step = item.get("step") if type(item.get("step")) is int else None
    item_anon = not bool(str(item.get("callId") or "").strip())
    _apply_result(
        session,
        key=item["key"],
        label=item.get("label") or "",
        revision=item["revision"],
        seq=item["seq"],
        sub=int(item.get("sub") or 0),
        status=status,
        code=code,
        members=item.get("members") or (),
        event_key=event_key or str(item.get("eventKey") or ""),
        result_step=item_step,
        anon=item_anon,
    )
    _sync_verdict(session)


def apply_settled_failure(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    sub: int = 0,
    code: int | None,
    member_keys: list[str] | tuple[str, ...] = (),
    replace_pass: bool = False,
    event_key: str = "",
    result_step: int | None = None,
    config: dict[str, Any] | None = None,
    anon: bool = False,
) -> None:
    """按已脱敏检查键写入或改判失败结果；改判既有通过时同步更新账本并重算组合键与所有成员键。"""
    if config is not None:
        sync_requirements(session, config)
    if not key:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    target_ord = (seq, eff_sub)
    if replace_pass:
        log = _evidence_log(session)
        had_seq = any(isinstance(rec, dict) and rec_seq_key(rec) == target_ord for rec in log)
        tainted = _taint_floor(session, [key, *member_keys], revision, seq, eff_sub)
        _record_evidence(
            session,
            key=key,
            label=command_label(label),
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status="failed",
            code=code,
            members=(),
            cancelled=False,
            event_key=event_key,
            result_step=result_step,
            anon=anon,
        )
        _recompute_keys(
            session,
            [key, *member_keys],
            revoked_rev=revision,
            revoked_seq=seq,
            revoked_sub=eff_sub,
            ledger_complete=(had_seq or tainted) and _history_intact(session),
            fallback_labels={key: label} if label else None,
            revoked_ekey=event_key,
        )
    else:
        _apply_result(
            session,
            key=key,
            label=command_label(label),
            revision=revision,
            seq=seq,
            sub=eff_sub,
            status="failed",
            code=code,
            members=(),
            event_key=event_key,
            result_step=result_step,
            anon=anon,
        )
    _sync_verdict(session)


def revoke_pass(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    revision: int,
    seq: int,
    sub: int = 0,
    label: str = "",
    event_key: str = "",
    config: dict[str, Any] | None = None,
    ambiguous: bool = False,
) -> None:
    """撤销指定 (revision, seq, sub) 曾认证的通过结果：在账本中标记取消并按全序重算组合键与所有成员键。"""
    if config is not None:
        sync_requirements(session, config)
    if not check_key:
        return
    eff_sub = sub if (type(sub) is int and sub > 0) else 0
    target_ord = (seq, eff_sub)
    log = _evidence_log(session)
    found = False
    for rec in log:
        if isinstance(rec, dict) and rec_seq_key(rec) == target_ord:
            rec["cancelled"] = True
            if event_key and not rec.get("ekey"):
                rec["ekey"] = str(event_key)[:64]
            found = True
            break
    # 该调用若已被淘汰为账本外水位（或为迁移种子），同步降级为 unknown，避免撤销后仍按水位恢复通过
    tainted = _taint_floor(session, [check_key, *member_keys], revision, seq, eff_sub)
    _recompute_keys(
        session,
        [check_key, *member_keys],
        revoked_rev=revision,
        revoked_seq=seq,
        revoked_sub=eff_sub,
        ledger_complete=(not ambiguous) and (found or tainted) and _history_intact(session),
        fallback_labels={check_key: label} if label else None,
        revoked_key=check_key if member_keys else "",
        revoked_ekey=event_key,
    )
    if ambiguous:
        # 旧会话存在多条不可区分的同名通过候选：仅将受影响目标保守置为待复验，绝不凭先后猜选导致误绿
        checks = session["checks"]
        cur = checks.get(check_key)
        if isinstance(cur, dict) and cur.get("status") == "passed" and rec_seq_key(cur) <= target_ord:
            cur.update(exitCode=None, status="unknown", seq=0, hardBlock=True)
            cur.pop("sub", None)
        if type(revision) is int and revision >= 0 and type(seq) is int and seq > 0:
            # 同步写入未知水位下界，确保后续重跑取消或重算绝不倒退恢复更早的歧义通过
            _floor_merge(session, check_key, {
                "rev": revision, "seq": seq, "sub": eff_sub, "kind": "unknown",
                "code": None, "label": (cur.get("name") if isinstance(cur, dict) else "") or label,
            })
    _sync_verdict(session)


def cancel_pending_call(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    revision: int,
    seq: int,
    sub: int = 0,
    config: dict[str, Any] | None = None,
) -> None:
    """在途 RUNNING/unknown 调用被取消或未执行时，清理其遗留的 unknown 占位并基于证据账本重算受影响检查项。"""
    if config is not None:
        sync_requirements(session, config)
    if not check_key or type(seq) is not int or seq <= 0:
        return
    _recompute_keys(
        session,
        [check_key, *member_keys],
        revoked_rev=revision,
        revoked_seq=seq,
        revoked_sub=sub if (type(sub) is int and sub > 0) else 0,
        ledger_complete=_history_intact(session),
    )
    _sync_verdict(session)


def rebind_pending_revision(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    old_rev: int,
    old_seq: int,
    old_sub: int = 0,
    new_rev: int,
    new_seq: int | None = None,
    new_sub: int | None = None,
    event_key: str = "",
    call_id: str = "",
    config: dict[str, Any] | None = None,
) -> None:
    """将无步号暂估版本的在途/待对账调用向下改绑至真实旧版本，并基于证据账本恢复原版本有效检查状态。"""
    if config is not None:
        sync_requirements(session, config)
    eff_seq = new_seq if (type(new_seq) is int and new_seq > 0) else old_seq
    eff_sub = new_sub if (type(new_sub) is int and new_sub >= 0) else old_sub
    queue = _queue(session)
    for it in queue:
        if not isinstance(it, dict):
            continue
        if (event_key and str(it.get("eventKey") or "") == event_key) or (
            call_id and str(it.get("callId") or "") == call_id
        ):
            it["revision"] = new_rev
            it["seq"] = eff_seq
            _set_sub(it, eff_sub)
    queue.sort(key=rec_seq_key)
    if check_key and type(old_seq) is int and old_seq > 0:
        _recompute_keys(
            session,
            [check_key, *member_keys],
            revoked_rev=old_rev,
            revoked_seq=old_seq,
            revoked_sub=old_sub if (type(old_sub) is int and old_sub > 0) else 0,
            ledger_complete=_history_intact(session),
        )
    _sync_verdict(session)


def _history_intact(session: dict[str, Any]) -> bool:
    """账本与账本外水位共同覆盖全部历史时为真；水位表溢出或旧会话无法证明完整时为假。"""
    return not session.get("evidenceTruncated")
