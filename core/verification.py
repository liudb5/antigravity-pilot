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
# 按源码版本保存的最大水位记录数，供无步号指纹回填计算版本区间上下界
MAX_REVISION_STEPS = 32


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


def record_revision_step(session: dict[str, Any], revision: int, step: int) -> None:
    """记录指定源码版本开始时的日志步号水位，并按版本号保留最近记录。"""
    session["revisionStep"] = step
    session["revisionStepRev"] = revision
    rev_steps = session.get("revisionSteps")
    if not isinstance(rev_steps, dict):
        rev_steps = session["revisionSteps"] = {}
    rev_steps[str(revision)] = step
    if len(rev_steps) > MAX_REVISION_STEPS:
        ordered = sorted(
            ((k, v) for k, v in rev_steps.items() if isinstance(k, str) and k.isdigit() and type(v) is int),
            key=lambda kv: int(kv[0]),
        )[-MAX_REVISION_STEPS:]
        session["revisionSteps"] = dict(ordered)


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
    """按调用独立入队；超出上限时淘汰最早的记录，其已绑定的步号仍保留为认领。"""
    queue = _queue(session)
    queue.append(item)
    queue.sort(key=lambda it: it["seq"])
    while len(queue) > MAX_PENDING_RECONCILES:
        remember_claim(session, queue.pop(0).get("step"))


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
    """是否存在覆盖该检查项且执行更晚的未结算调用。"""
    return any(item["seq"] > seq and key in item_keys(item) for item in _queue(session))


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
    # A failed AND chain does not establish which member failed. Keep one open
    # result for the chain, resolved only by a full successful rerun.
    group = len(commands) > 1
    open_command = " && ".join(commands) if group else commands[0]

    # 仅对可靠命令的 unknown 状态按调用独立入队，供后续日志落盘后逐条回填
    item: dict[str, Any] | None = None
    if status == "unknown" and reliable and (
        type(step) is int or bool(call_id) or bool(cmd_hash)
    ):
        item = {"seq": seq, "revision": revision, "key": identity(open_command),
                "label": command_label(open_command)}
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
            item["members"] = [[identity(part), command_label(part)] for part in original_commands]

    # A job started before a write cannot certify the new revision or erase newer evidence.
    if revision != session["revision"]:
        # 旧版本调用仍入队：结果不认证当前版本，但须认领其日志步号，防止被新版本重跑复用
        if item is not None:
            enqueue_pending(session, item)
        return
    if group:
        group_id = identity(open_command)
        if status == "passed":
            if not _superseded(session, group_id, revision, seq):
                checks.pop(group_id, None)
        else:
            commands = [open_command]

    for part in commands:
        key = identity(part)
        # 较早调用的最终回调晚于更新的调用到达时，绝不覆盖更新证据
        if _superseded(session, key, revision, seq):
            continue
        old = checks.get(key, {})
        if status == "unknown" and old.get("status") == "failed":
            # 保留既有失败状态（含跨版本先前的失败提示）不被 unknown 覆盖；新一次重跑由队列在落盘后通过 settle 覆盖
            continue
        if not _reserve_slot(session, key):
            break
        checks[key] = {
            "name": command_label(part),
            "revision": revision,
            "exitCode": code,
            "status": status,
            "seq": seq,
        }
    if item is not None:
        enqueue_pending(session, item)
    session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    _sync_verdict(session)


def _superseded(session: dict[str, Any], key: str, revision: int, seq: int) -> bool:
    """判断检查项是否已有比该调用更新的证据：更新版本、同版本更晚执行的结果或更晚的未结算调用。"""
    old = session["checks"].get(key)
    if isinstance(old, dict):
        if old.get("revision", -1) > revision:
            return True
        old_seq = old.get("seq")
        if old.get("revision") == revision and type(old_seq) is int and old_seq > seq:
            return True
    return newer_pending_covers(session, key, seq)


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
    checks = session["checks"]
    key, revision, seq = item["key"], item["revision"], item["seq"]
    members = item.get("members") or []
    if status == "passed" and len(members) > 1:
        # 组合检查通过：占位记录仅在没有更新证据时移除，各成员逐一按新证据优先规则展开
        if not _superseded(session, key, revision, seq):
            checks.pop(key, None)
        for m_key, m_label in members:
            if _superseded(session, m_key, revision, seq):
                continue
            old_m = checks.get(m_key)
            # 旧版本调用只更新同版本的既有记录，不为当前版本补建成员结果
            if revision != session["revision"] and not (
                    isinstance(old_m, dict) and old_m.get("revision") == revision):
                continue
            if not _reserve_slot(session, m_key):
                continue
            checks[m_key] = {"name": command_label(m_label), "revision": revision,
                             "exitCode": code, "status": "passed", "seq": seq}
    elif not _superseded(session, key, revision, seq):
        entry = checks.get(key)
        if isinstance(entry, dict) and entry.get("revision", -1) <= revision:
            # 同版本更新或新版本覆盖旧版本残留（旧版本调用不跨版本改写其他版本记录）
            if revision == session["revision"] or entry.get("revision") == revision:
                entry.update(name=item.get("label") or entry.get("name") or "",
                             revision=revision, exitCode=code, status=status, seq=seq)
        elif entry is None and revision == session["revision"] and _reserve_slot(session, key):
            # 占位记录已被淘汰时仅为当前版本补建；旧版本调用的结果只用于认领与计数
            checks[key] = {"name": item.get("label") or "", "revision": revision,
                           "exitCode": code, "status": status, "seq": seq}
    _sync_verdict(session)


def verdict_as_of(
    session: dict[str, Any],
    revision: int,
    seq: int,
    passed_keys: list[str],
    clear_keys: list[str] | tuple[str, ...] = (),
) -> bool | None:
    """计算“在调用 seq 通过那一刻”版本 revision 的验收结论，不受更晚未结算调用压制展示表的影响。"""
    virtual_checks: dict[str, dict[str, Any]] = {}
    clear_set = set(clear_keys)
    for k, entry in (session.get("checks") or {}).items():
        if k in clear_set or not isinstance(entry, dict):
            continue
        e_rev = entry.get("revision", -1)
        e_seq = entry.get("seq")
        # 跳过更晚版本，或同版本内更晚尚未落盘的 unknown 占位（在 seq 那一刻尚未发生）
        if e_rev > revision:
            continue
        if e_rev == revision and entry.get("status") == "unknown" and type(e_seq) is int and e_seq > seq:
            continue
        virtual_checks[k] = dict(entry)
    for k in passed_keys:
        virtual_checks[k] = {"name": k, "revision": revision, "exitCode": 0, "status": "passed", "seq": seq}
    virtual_session = {
        "revision": revision,
        "requiredChecks": session.get("requiredChecks") or {},
        "checks": virtual_checks,
        "checksOverflow": bool(session.get("checksOverflow")),
    }
    return verdict(virtual_session)
