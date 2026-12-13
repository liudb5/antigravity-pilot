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
    # 必需检查与实际执行命令走同一规范化，`npm test >/dev/null` 与 `npm test` 视为同一检查项
    explicit = [c for c in (normalize_check_command(str(cmd)) for cmd in config.get("requiredChecks") or []) if c]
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
    """按调用独立入队；超出上限时淘汰最早的记录，认领其步号并对当前版本未覆盖检查项保守置 unknown。"""
    queue = _queue(session)
    queue.append(item)
    queue.sort(key=lambda it: it["seq"])
    while len(queue) > MAX_PENDING_RECONCILES:
        evicted = queue.pop(0)
        remember_claim(session, evicted.get("step"))
        session["pendingQueueOverflows"] = int(session.get("pendingQueueOverflows") or 0) + 1
        if evicted.get("revision") != session["revision"]:
            continue
        # 当前版本被淘汰的调用若仍为对应检查项最新证据，宁可保守保持 unknown 要求重跑，绝不误放行
        checks = session["checks"]
        ev_rev, ev_seq = evicted["revision"], evicted["seq"]
        ev_key = evicted["key"]
        for k in item_keys(evicted):
            if _superseded(session, k, ev_rev, ev_seq):
                continue
            entry = checks.get(k)
            if isinstance(entry, dict):
                if entry.get("status") == "passed":
                    entry.update(revision=ev_rev, exitCode=None, status="unknown", seq=ev_seq)
            elif k == ev_key and _reserve_slot(session, k):
                checks[k] = {
                    "name": evicted.get("label") or "",
                    "revision": ev_rev,
                    "exitCode": None,
                    "status": "unknown",
                    "seq": ev_seq,
                }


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


def newer_pending_covers(session: dict[str, Any], key: str, seq: int) -> bool:
    """是否存在直接指向该检查项且执行更晚的未结算调用。

    仅比较 item["key"]（不拿组合检查的 members 去阻塞较早单项写入自身键）：
    组合检查若后续通过会按更大 seq 覆盖成员，若后续失败则只更新组合占位键，
    不应让更早的单项结果永久卡在 unknown。
    """
    return any(item["seq"] > seq and item["key"] == key for item in _queue(session))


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
    call_id: str = "",
    cmd_hash: str = "",
    min_step: int | None = None,
    reliable: bool = True,
    seq: int | None = None,
    event_key: str = "",
    scope_commands: list[str] | None = None,
    check_key: str = "",
    check_label: str = "",
    member_pairs: list[list[str]] | None = None,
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
        if type(step) is int:
            item["step"] = step
        if call_id:
            item["callId"] = str(call_id)[:128]
        if event_key:
            item["eventKey"] = str(event_key)[:64]
        if cmd_hash:
            item["cmdHash"] = str(cmd_hash)[:64]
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
                status=status,
                code=code,
                members=members_pairs,
            )
            _sync_verdict(session)
        return
    if status in ("passed", "failed"):
        _apply_result(
            session,
            key=resolved_key,
            label=resolved_label,
            revision=revision,
            seq=seq,
            status=status,
            code=code,
            members=members_pairs,
        )
    else:
        target_entries = [(resolved_key, resolved_label)] if (group or check_key) else [
            (identity(part), command_label(part)) for part in commands
        ]
        for key, label in target_entries:
            # 较早调用的回调晚于更新的调用到达时，绝不覆盖更新证据
            if _superseded(session, key, revision, seq):
                continue
            old = checks.get(key, {})
            if old.get("status") == "failed":
                # 保留既有失败状态（含跨版本先前的失败提示）不被 unknown 覆盖；新一次重跑由队列在落盘后通过 settle 覆盖
                continue
            if not _reserve_slot(session, key):
                break
            checks[key] = {
                "name": label,
                "revision": revision,
                "exitCode": code,
                "status": status,
                "seq": seq,
            }
    if item is not None:
        enqueue_pending(session, item)
    session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    _sync_verdict(session)


def _record_chain_pass(session: dict[str, Any], key: str, revision: int, seq: int) -> None:
    """记录同一组合检查在某源码版本下的最近一次完整通过序号。"""
    passes = session.get("chainPasses")
    if not isinstance(passes, dict):
        passes = session["chainPasses"] = {}
    prev = passes.get(key)
    if isinstance(prev, dict):
        prev_rev, prev_seq = prev.get("rev", -1), prev.get("seq", -1)
        if prev_rev > revision or (prev_rev == revision and type(prev_seq) is int and prev_seq >= seq):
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
    passes[key] = {"rev": revision, "seq": seq}


def _superseded(
    session: dict[str, Any],
    key: str,
    revision: int,
    seq: int,
    *,
    ignore_seq: int | None = None,
) -> bool:
    """判断检查项是否已有比该调用更新的证据：更新版本、同版本更晚结果、同组合更晚完整通过或更晚未结算调用。"""
    old = session["checks"].get(key)
    if isinstance(old, dict):
        if old.get("revision", -1) > revision:
            return True
        old_seq = old.get("seq")
        if (
            old.get("revision") == revision
            and type(old_seq) is int
            and old_seq != ignore_seq
            and old_seq > seq
        ):
            return True
    cpass = (session.get("chainPasses") or {}).get(key)
    if isinstance(cpass, dict):
        c_rev, c_seq = cpass.get("rev", -1), cpass.get("seq", -1)
        if c_rev > revision or (
            c_rev == revision and type(c_seq) is int and c_seq != ignore_seq and c_seq > seq
        ):
            return True
    return newer_pending_covers(session, key, seq)


def _apply_result(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    status: str,
    code: int | None,
    members: list[list[str]] | tuple[list[str], ...] = (),
) -> None:
    """即时回调与日志延迟回填共用的确定结果写回逻辑：有效版本按 (revision, seq) 全序竞争，旧版通过不补建检查项但记录通过水位。"""
    if revision < 0:
        return
    checks = session["checks"]
    if status == "passed" and members:
        # 组合检查完整通过：仅在没有更新证据时移除占位，并记录同组合完整通过序号供晚到旧失败比对
        if not _superseded(session, key, revision, seq):
            checks.pop(key, None)
        _record_chain_pass(session, key, revision, seq)
        for m_key, m_label in members:
            if _superseded(session, m_key, revision, seq):
                continue
            old_m = checks.get(m_key)
            if revision != session["revision"] and not (
                isinstance(old_m, dict) and old_m.get("revision", -1) <= revision
            ):
                # 旧版通过不为当前版本补建成员条目（保持 untested），仅记录通过水位抵消更早的同范围失败
                _record_chain_pass(session, m_key, revision, seq)
                continue
            if not _reserve_slot(session, m_key):
                continue
            checks[m_key] = {"name": command_label(m_label), "revision": revision,
                             "exitCode": code, "status": "passed", "seq": seq}
    elif not _superseded(session, key, revision, seq):
        entry = checks.get(key)
        if isinstance(entry, dict) and entry.get("revision", -1) <= revision:
            # 有效较新版本（如 r2 覆写 r1）或同版本更新直接覆盖；当前版本投影层会将其隔离为 stale
            entry.update(name=label or entry.get("name") or "",
                         revision=revision, exitCode=code, status=status, seq=seq)
        elif entry is None:
            if revision == session["revision"] or status == "failed":
                # 当前版本结果及有效旧版本延迟失败均按真实版本号落盘（旧版本失败显示为 stale + priorFailure）
                if _reserve_slot(session, key):
                    checks[key] = {"name": label, "revision": revision,
                                   "exitCode": code, "status": status, "seq": seq}
            else:
                # 旧版本单项通过无既有条目时不补建 checks（避免把 untested 改成 stale），仅登记通过水位抵消更早的旧失败
                _record_chain_pass(session, key, revision, seq)


def settle(
    session: dict[str, Any],
    item: dict[str, Any],
    status: str,
    code: int | None,
    config: dict[str, Any] | None = None,
) -> None:
    """把单条已从 transcript.jsonl 确认的调用结果写回检查项，遵守新证据优先规则（不跨版本伪造通过）。"""
    if config is not None:
        sync_requirements(session, config)
    _apply_result(
        session,
        key=item["key"],
        label=item.get("label") or "",
        revision=item["revision"],
        seq=item["seq"],
        status=status,
        code=code,
        members=item.get("members") or (),
    )
    _sync_verdict(session)


def apply_settled_failure(
    session: dict[str, Any],
    *,
    key: str,
    label: str,
    revision: int,
    seq: int,
    code: int | None,
    config: dict[str, Any] | None = None,
) -> None:
    """按已脱敏检查键写入冲突终态的失败结果，不依赖终态回调重复携带原始命令参数。"""
    if config is not None:
        sync_requirements(session, config)
    if not key:
        return
    _apply_result(
        session,
        key=key,
        label=command_label(label),
        revision=revision,
        seq=seq,
        status="failed",
        code=code,
        members=(),
    )
    _sync_verdict(session)


def capture_prior_evidence(
    session: dict[str, Any],
    *,
    key: str,
    revision: int,
    seq: int | None = None,
    member_keys: list[str] | tuple[str, ...] = (),
) -> tuple[dict[str, dict[str, Any]], dict[str, int] | None]:
    """在写入通过认证前，抓拍将被本次通过替换的既有脱敏证据快照（含跨版本旧失败）与先前通过水位，供撤销恢复。"""
    checks = session.get("checks") or {}
    candidates = [key, *[mk for mk in member_keys if mk != key]] if member_keys else [key]
    prior: dict[str, dict[str, Any]] = {}
    # 优先保留主检查键与既有失败项，总计最多 8 条避免会话体积膨胀
    ordered = sorted(
        (k for k in dict.fromkeys(candidates) if k),
        key=lambda k: (0 if k == key else 1, 0 if (checks.get(k) or {}).get("status") == "failed" else 1),
    )
    for k in ordered:
        if len(prior) >= 8:
            break
        entry = checks.get(k)
        if (isinstance(entry, dict) and type(entry.get("revision")) is int
                and 0 <= entry["revision"] <= revision
                and type(entry.get("seq")) is int and entry["seq"] != seq
                and entry.get("status") in ("passed", "failed", "unknown")):
            prior[k[:64]] = {
                "rev": entry["revision"],
                "seq": entry["seq"],
                "status": entry["status"],
                "exitCode": entry.get("exitCode"),
                "name": command_label(entry.get("name") or "")[:120],
            }
    prior_cp: dict[str, int] | None = None
    if key:
        cp = (session.get("chainPasses") or {}).get(key)
        if (isinstance(cp, dict) and type(cp.get("rev")) is int and type(cp.get("seq")) is int
                and 0 <= cp["rev"] <= revision and cp["seq"] != seq):
            prior_cp = {"rev": cp["rev"], "seq": cp["seq"]}
    return prior, prior_cp


def _is_pass_invalidated(session: dict[str, Any], r_rev: int, r_seq: int) -> bool:
    """核验待恢复的 passed 快照对应调用是否已被改判为失败（第二道防御，避免复活失效绿色）。"""
    settled = session.get("settledCalls")
    if not isinstance(settled, dict):
        return False
    for entry in settled.values():
        if isinstance(entry, dict) and entry.get("rev") == r_rev and entry.get("seq") == r_seq:
            return entry.get("ok") is not True
    return False


def revoke_pass(
    session: dict[str, Any],
    *,
    check_key: str,
    member_keys: list[str] | tuple[str, ...] = (),
    revision: int,
    seq: int,
    config: dict[str, Any] | None = None,
    fallback_chain_pass: dict[str, int] | None = None,
    restore_failure: dict[str, Any] | None = None,
    prior_snapshot: dict[str, dict[str, Any]] | None = None,
) -> None:
    """撤销指定 (revision, seq) 曾认证的通过结果，并在排除刚撤销记录后恢复仍有效的同版本或跨版本先前证据。"""
    if config is not None:
        sync_requirements(session, config)
    if not check_key:
        return
    checks = session["checks"]
    passes = session.get("chainPasses")
    if isinstance(passes, dict):
        prev = passes.get(check_key)
        if isinstance(prev, dict) and prev.get("rev") == revision and prev.get("seq") == seq:
            if fallback_chain_pass is not None:
                passes[check_key] = fallback_chain_pass
            else:
                passes.pop(check_key, None)
    target_keys = list(member_keys) if member_keys else [check_key]
    for key in target_keys:
        entry = checks.get(key)
        if (isinstance(entry, dict) and entry.get("revision") == revision
                and entry.get("seq") == seq and entry.get("status") == "passed"):
            entry.update(exitCode=None, status="unknown")

    restored_keys: set[str] = set()
    cur_rev = session["revision"]
    if isinstance(prior_snapshot, dict):
        for p_key, snap in prior_snapshot.items():
            if not (isinstance(p_key, str) and p_key and isinstance(snap, dict)):
                continue
            r_rev = snap.get("rev")
            r_seq = snap.get("seq")
            r_status = snap.get("status")
            r_code = snap.get("exitCode")
            r_name = str(snap.get("name") or "")
            if not (type(r_rev) is int and type(r_seq) is int
                    and 0 <= r_rev <= cur_rev
                    and r_status in ("passed", "failed", "unknown")
                    and (r_code is None or type(r_code) is int)):
                continue
            if r_status == "passed" and _is_pass_invalidated(session, r_rev, r_seq):
                continue
            if _superseded(session, p_key, r_rev, r_seq, ignore_seq=seq):
                continue
            cur = checks.get(p_key)
            can_replace = cur is None or (
                isinstance(cur, dict) and cur.get("revision") == revision and cur.get("seq") == seq
            )
            if can_replace and _reserve_slot(session, p_key):
                checks[p_key] = {
                    "name": command_label(r_name),
                    "revision": r_rev,
                    "exitCode": r_code,
                    "status": r_status,
                    "seq": r_seq,
                }
                restored_keys.add(p_key)

    if isinstance(restore_failure, dict) and check_key not in restored_keys:
        r_rev = restore_failure.get("rev")
        r_seq = restore_failure.get("seq")
        r_label = str(restore_failure.get("label") or "")
        if (type(r_rev) is int and type(r_seq) is int
                and 0 <= r_rev <= cur_rev
                and not _superseded(session, check_key, r_rev, r_seq, ignore_seq=seq)):
            cur = checks.get(check_key)
            can_replace = cur is None or (
                isinstance(cur, dict) and cur.get("revision") == revision and cur.get("seq") == seq
            )
            if can_replace and _reserve_slot(session, check_key):
                checks[check_key] = {
                    "name": command_label(r_label),
                    "revision": r_rev,
                    "exitCode": 1,
                    "status": "failed",
                    "seq": r_seq,
                }
    _sync_verdict(session)
