"""AGY Pilot 本地会话状态机与脱敏审计日志模块（纯本地文件存储）。"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from core.failure_tracker import reset as reset_failures
from core.redaction import command_label, redact, safe_path, safe_project_label
from core.verification import (
    MAX_CHAIN_PASSES,
    MAX_CLAIMED_STEPS,
    MAX_EVIDENCE_LOG,
    MAX_EVIDENCE_FLOOR,
    FLOOR_KINDS,
    MAX_PENDING_RECONCILES,
    MAX_REVISION_STEPS,
    STATES,
    clear_pending_meta,
    has_pending_checks,
    seed_evidence_floor,
    snapshot,
    verdict,
)
from hooks.config import atomic_write_json, file_lock, load_config, resolve_data_dir

MAX_AUDIT_LINES = 100
SESSION_TTL_SECONDS = 7 * 24 * 3600
# 待对账非只读普通命令队列上限（独立于检查队列，静默 FIFO 淘汰，绝不触发检查溢出阻塞）
MAX_PENDING_PLAIN = 16
# 非只读普通命令启动顺序表上限（PreToolUse 占位 seq，独立于 calls 与检查表，静默 FIFO 淘汰）
MAX_PLAIN_CALL_ORDER = 64
# 上一回合脱敏失败流水快照上限（向后兼容镜像）
MAX_PRIOR_OUTCOMES = 16
# 历史回合分桶熔断流水上限（死回合自动保持精简，活跃在途回合最多保留 64 轮防漏熔断）
MAX_PRIOR_TURNS = 64
# 结构化终态取消记录上限（检查命令优先保留，普通命令取消绝不挤出检查命令取消记录）
MAX_CANCELLED_ENTRIES = 256

DEFAULT_HOST_PAYLOAD_STATS: dict[str, int] = {
    "runCommandTotal": 0,
    "withStepIdx": 0,
    "withoutStepIdx": 0,
    "withCallId": 0,
    "withError": 0,
    "withExitCode": 0,
}

DEFAULT_SESSION: dict[str, Any] = {
    "conversationId": "default",
    "updatedAt": 0.0,
    "revision": 0,
    # 最近一次源码修改时的 transcript 步号水位及其对应版本（-1 表示未知），用于后台任务归属判定
    "revisionStep": -1,
    "revisionStepRev": -1,
    # 按源码版本号记录的步号水位（str(revision) -> step），用于步号版本归属与区间约束
    "revisionSteps": {},
    # 源码修改调用自身显式携带的 stepIdx（str(revision) -> step），用于阻止同规划步旧测试误认证新版本
    "revisionEditSteps": {},
    # 会话内单调递增的检查序号，禁止延迟回填的旧结果覆盖更新的同版本证据
    "checkSeq": 0,
    # 调用级待对账队列：每次结果未知的可靠调用独立一条，按 seq 顺序结算
    "pendingReconciles": [],
    # 待对账队列超上限发生淘汰的次数（只读诊断计数，溢出时对应检查项保守保持 unknown）
    "pendingQueueOverflows": 0,
    # 已被调用认领的 transcript 结果行步号，防止旧版本结果被新版本重跑复用
    "claimedSteps": [],
    # 最近一次计入失败计数 / 清零计数的调用序号，保证延迟回填按执行顺序计数
    "lastFailSeq": 0,
    "lastPassSeq": 0,
    # 脱敏结算流水（最多 64 条），供乱序回填时按 seq 顺序重放失败与熔断计数
    "outcomeLog": [],
    # 当前回合结算流水是否曾发生容量裁剪（裁剪后禁止仅凭乱序插入自动解除熔断）
    "outcomeTrimmed": False,
    # 上一回合脱敏结算流水快照（兼容镜像，最多 16 条）
    "priorTurnOutcomes": [],
    # 按回合分桶的历史脱敏结算流水（最多 8 个历史回合，各自维护边界、流水与独立熔断状态）
    "priorTurns": [],
    # 无流水预置/旧版会话保留的粘性熔断标记（仅在明确解锁时清除）
    "breakerSticky": False,
    # 待对账非只读普通命令队列（独立于 pendingReconciles，仅用于真实宿主晚落盘时的失败与熔断回填，最多 16 条）
    "pendingPlainOutcomes": [],
    # 非只读普通命令启动顺序表（eventKey -> {"rev": int, "seq": int, "step"?: int}，独立于 calls，最多 64 条）
    "plainCallOrder": {},
    # 脱敏证据账本（最多 128 条，FIFO），供撤销或冲突改判时按 (rev, seq) 全序重算检查状态
    "evidenceLog": [],
    # 账本外证据水位（检查键 -> 最新已淘汰/迁移证据，最多 192 条），撤销重算时与账本共同按 (rev, seq) 比较
    "evidenceFloor": {},
    # 水位表溢出、状态降级或旧会话检查表曾满载时为 True：撤销重算一律保守，绝不恢复通过
    "evidenceTruncated": False,
    # 会话执行目录锚点的单向脱敏指纹（优先工作区根路径，缺省取首次 cwd），用于隔离不同执行目录的同名检查
    "scopeAnchor": "",
    # 锚点来源分级：""（未设或旧会话）、"cwd"（临时目录，无证据前可升格为工作区根）、"ws"（已确认工作区根，永久锁定）
    "scopeAnchorSource": "",
    # 脱敏后的工作区/项目短名（仅目录基名，多工作区记为 "projA +N"，不存完整绝对路径）
    "projectName": "",
    "checks": {},
    "checksOverflow": False,
    # 同一组合检查最近一次完整通过的版本与序号（comboKey -> {"rev": int, "seq": int}），供乱序组合失败判定
    "chainPasses": {},
    "requiredChecks": {},
    "pendingChecks": {},
    # 进行中调用的身份表（fingerprint(callId) -> {"rev": int, "seq": int}），确保同一次调用共享版本与序号
    "calls": {},
    # 调用表达到上限被迫淘汰的在途检查调用指纹（最多 64 条）及溢出计次，确保丢失身份时保守不认证新版本
    "evictedCalls": [],
    "callsOverflows": 0,
    # 已结算调用的脱敏摘要（eventKey -> {"rev": int, "seq": int, "ok": bool}），供冲突终态回调撤销认证
    "settledCalls": {},
    "recentCalls": [],
    # 已取消、被硬拒绝或冲突改判的调用键（最多 256 条，向后兼容旧版去重列表）
    "cancelledCalls": [],
    # 旧版（含经中间版本升级）cancelledCalls 是否已完整补迁入受检查池保护的 legacy 结构化条目
    "cancelledCallsMigrated": False,
    # 结构化终态取消/拒执行记录（含 hasId/isCheck/step/cmdHash/dirFp，区分独立 ID 与匿名调用，检查取消优先保留）
    "cancelledEntries": [],
    # 检查取消记录是否发生过容量溢出，以及被淘汰检查取消的最大步号（溢出时保守阻断无 PreToolUse 迟到成功）
    "cancelledCheckOverflow": False,
    "cancelledEvictedMaxStep": None,
    "lastFailureKey": "",
    "failureKind": "",
    "repeatedFailures": 0,
    "lastPatchKey": "",
    "repeatedPatches": 0,
    "stateRecovered": False,
    "pauseRetries": False,
    "assertionFindings": [],
    "lastRoute": "",
    "editedSourceFiles": [],
    "turnSourceEdited": False,
    "hasHiddenEdits": False,
    "dirtySinceLastTest": False,
    "lastTestPassed": None,
    "lastTestCmd": "",
    "consecutiveCmdFailures": 0,
    "editFailCycles": 0,
    "retryCount": 0,
    "planLockActive": False,
    "planApproved": False,
    "circuitBreakerTripped": False,
    "breakerPrompted": False,
    "breakerAskTriggered": False,
    "pendingBreakerUnlockCallIds": [],
    "turnOverrides": {},
    "lastTurnInputHash": "",
    "lastTurnInitialSteps": None,
    "lastInvocationNum": None,
    # 最近一次已消费的显式用户输入步号，用于结合 transcript 区分同文案新回合与系统异步唤醒
    "lastUserInputStep": None,
    # 当前已确认回合的显式用户输入步号与调用序号边界，用于阻止旧轮迟到失败混入新轮计数
    "turnStartStep": None,
    "turnStartSeq": 0,
    # 因输入文本变化已启动新回合但对应显式 USER_INPUT 行尚未落盘，待补齐步号避免二次重置
    "userRowPending": False,
    # 同文案且调用序号重启时日志既无新 USER_INPUT 也无新 SYSTEM_MESSAGE，暂保留编辑等待后续事件确认
    "turnPendingConfirm": False,
    # 进入歧义待确认状态时的调用序号水位：确认新回合后，序号更大的无步号结算视为本回合
    "turnPendingSeq": 0,
    # 同一起点的编辑序号水位：确认新回合后，编辑序号更大的无步号编辑视为本回合
    "turnPendingEditSeq": 0,
    # 待确认/等待用户行期间记录的候选重启边界（最多 8 条：init/seq/editSeq/tripped），按晚到用户行步号精确归属
    "turnPendingMarks": [],
    # 会话内单调递增的无步号编辑序号，以及本回合无步号编辑的序号映射（安全路径或 "__hidden__" -> editSeq，最多 64 条）
    "editSeq": 0,
    "turnEditOrder": {},
    # 本回合每次源码修改对应的最近编辑步号（安全路径或 "__hidden__" -> stepIdx，最多 64 条），供晚落盘回溯重置
    "turnEditSteps": {},
    "sessionPredictionsOverride": None,
    "sessionQuotaSaverOverride": None,
    "lastInjectedPolicyKey": "",
    "lastInjectedLockKey": "",
    "lastModelName": "",
    # v1.3.0 确定性反削弱断言、无进展刹车、独立盲审与跨 compact 门禁延续状态
    "testWeakeningEvents": [],
    "testWeakeningPrompted": False,
    "totalActionCount": 0,
    "lastStopActionCount": -1,
    "postPlanReviewDone": False,
    "postPlanReviewPrompted": False,
    "compactCarryoverDirty": False,
    # 会话级累计状态（不随新一轮用户消息重置，供交接卡与跨轮复盘使用）
    "sessionEditedFiles": [],
    "sessionLastTestCmd": "",
    "sessionLastTestPassed": None,
    "sessionDirtySinceLastTest": False,
    # 只读脱敏诊断：统计 run_command 宿主回调的字段完整性（仅计次，不保存任何内容）
    "hostPayloadStats": DEFAULT_HOST_PAYLOAD_STATS.copy(),
}


_CONTAINER_FIELDS = tuple(k for k, v in DEFAULT_SESSION.items() if isinstance(v, (list, dict)))


def _new_session(safe_id: str) -> dict:
    """默认状态只含标量和空容器，按会话隔离可变字段。"""
    session = DEFAULT_SESSION.copy()
    session["conversationId"] = safe_id
    for key in _CONTAINER_FIELDS:
        session[key] = DEFAULT_SESSION[key].copy()
    return session


def sanitize_conv_id(conv_id: str | None) -> str:
    """清洗会话 ID，仅保留安全字符以防止路径穿越。"""
    raw = str(conv_id or "default").strip()
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "_", raw)
    return cleaned[:80] or "default"


def _session_path(data_dir: Path, conv_id: str) -> Path:
    """获取指定会话状态文件的安全路径。"""
    sessions_dir = data_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    return sessions_dir / f"{sanitize_conv_id(conv_id)}.json"


def _session_lock_path(data_dir: Path, conv_id: str) -> Path:
    """获取单个会话的锁文件路径。"""
    sessions_dir = data_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    return sessions_dir / f".{sanitize_conv_id(conv_id)}.lock"


def _sanitize_state(session: dict) -> None:
    session["projectName"] = safe_project_label(session.get("projectName", ""))
    for key in ("lastTestCmd", "sessionLastTestCmd"):
        session[key] = command_label(session.get(key, ""))
    for key in ("editedSourceFiles", "sessionEditedFiles"):
        paths = session.get(key, [])
        session[key] = [p for p in paths if isinstance(p, str) and safe_path(p)]
        if len(session[key]) < len(paths):
            session["hasHiddenEdits"] = True
            if key == "editedSourceFiles":
                session["turnSourceEdited"] = True
    raw_edit_steps = session.get("turnEditSteps")
    if isinstance(raw_edit_steps, dict):
        clean_edit_steps: dict[str, int] = {}
        for p, s in raw_edit_steps.items():
            if not (isinstance(p, str) and p and type(s) is int):
                continue
            target_k = p if (p == "__hidden__" or safe_path(p)) else "__hidden__"
            if target_k == "__hidden__" and p != "__hidden__":
                session["hasHiddenEdits"] = True
                session["turnSourceEdited"] = True
            prev_s = clean_edit_steps.get(target_k)
            if prev_s is None or s > prev_s:
                clean_edit_steps[target_k] = s
        if len(clean_edit_steps) > 64:
            ordered_steps = sorted(clean_edit_steps.items(), key=lambda kv: kv[1])[-64:]
            clean_edit_steps = dict(ordered_steps)
        session["turnEditSteps"] = clean_edit_steps
    for key in ("testWeakeningEvents", "assertionFindings"):
        for finding in session.get(key, []):
            if isinstance(finding, dict) and isinstance(finding.get("files"), list):
                finding["files"] = [f for f in finding["files"] if isinstance(f, str) and safe_path(f)]


def _load(path: Path, safe_id: str) -> tuple[dict, str]:
    """同时返回本次读取的状态。历史 stateRecovered 标志不影响已修复的记录入选。"""
    session = _new_session(safe_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not any(
            k in DEFAULT_SESSION and k not in ("conversationId", "stateRecovered", "updatedAt") for k in data
        ):
            raise ValueError("invalid state")
    except FileNotFoundError:
        return session, "missing"
    except ValueError:
        session["stateRecovered"] = True
        return session, "damaged"
    previous_recovery = data.pop("stateRecovered", False)
    # 缺少账本外水位的旧会话（含无账本的更早版本与第九轮版本）需按原始账本完整度决定是否播种水位
    needs_floor_seed = "evidenceFloor" not in data
    had_raw_ledger = "evidenceLog" in data and isinstance(data.get("evidenceLog"), list)
    raw_ledger_len = len(data["evidenceLog"]) if had_raw_ledger else 0
    for key, default in DEFAULT_SESSION.items():
        if key == "conversationId" or key not in data:
            continue
        value = data[key]
        valid = type(value) is type(default)
        if default is None:
            valid = value is None or type(value) is (
                int if key in (
                    "lastTurnInitialSteps", "lastInvocationNum", "lastUserInputStep",
                    "turnStartStep", "cancelledEvictedMaxStep",
                ) else bool
            )
        if key == "updatedAt":
            valid = type(value) in (int, float)
        if valid:
            session[key] = value
        else:
            session["stateRecovered"] = True
    for key, check in list(session["checks"].items()):
        if not (isinstance(check, dict) and isinstance(check.get("name"), str)
                and type(check.get("revision")) is int and isinstance(check.get("status"), str)
                and check["status"] in STATES and (check.get("exitCode") is None or type(check["exitCode"]) is int)):
            del session["checks"][key]
            session["checksOverflow"] = True
            session["stateRecovered"] = True
        else:
            check["name"] = command_label(check["name"])
            # 净化延迟对账可选元数据（类型非法时仅剔除辅助键，避免误判会话损坏）
            for int_key in ("pendingStep", "pendingMinStep", "pendingRevision",
                            "pendingLaunchFloor", "pendingSeq", "seq", "sub"):
                if int_key in check and (type(check[int_key]) is not int or (int_key == "sub" and check[int_key] < 0)):
                    del check[int_key]
            for str_key in ("pendingCallId", "pendingCmdHash"):
                if str_key in check and not isinstance(check[str_key], str):
                    del check[str_key]
            if "hardBlock" in check:
                if check["status"] == "unknown":
                    if type(check["hardBlock"]) is not bool:
                        # Fail-closed：unknown 条目的 hardBlock 遭损坏或篡改时强制置 True，绝不降级放行
                        check["hardBlock"] = True
                        session["stateRecovered"] = True
                    elif not check["hardBlock"]:
                        del check["hardBlock"]
                else:
                    if check["hardBlock"] is not False:
                        session["stateRecovered"] = True
                    del check["hardBlock"]
            if "pendingMembers" in check:
                raw_members = check["pendingMembers"]
                if isinstance(raw_members, list) and all(
                    isinstance(m, list) and len(m) == 2
                    and isinstance(m[0], str) and isinstance(m[1], str)
                    for m in raw_members
                ):
                    check["pendingMembers"] = [[m[0], command_label(m[1])] for m in raw_members]
                else:
                    del check["pendingMembers"]
    _sanitize_pending_queue(session)
    if (not all(isinstance(v, str) for v in session["requiredChecks"].values())
            or not all(type(v) is int for v in session["pendingChecks"].values())):
        session["stateRecovered"] = True
    session["requiredChecks"] = {k: command_label(v) for k, v in session["requiredChecks"].items()
                                 if isinstance(v, str)}
    session["pendingChecks"] = {k: v for k, v in session["pendingChecks"].items() if type(v) is int}
    raw_calls = session.get("calls")
    if isinstance(raw_calls, dict):
        clean_calls: dict[str, dict[str, Any]] = {}
        for k, v in list(raw_calls.items())[-128:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int):
                entry: dict[str, Any] = {"rev": v["rev"], "seq": v["seq"]}
                if "ckey" in v:
                    if isinstance(v["ckey"], str):
                        if v["ckey"]:
                            entry["ckey"] = v["ckey"][:64]
                    else:
                        session["stateRecovered"] = True
                if "mkeys" in v:
                    raw_mk = v["mkeys"]
                    if isinstance(raw_mk, list) and all(isinstance(mk, str) for mk in raw_mk):
                        if raw_mk:
                            entry["mkeys"] = [mk[:64] for mk in raw_mk[:32]]
                    else:
                        session["stateRecovered"] = True
                if "mpairs" in v:
                    raw_mp = v["mpairs"]
                    if isinstance(raw_mp, list) and all(
                        isinstance(m, list) and len(m) == 2
                        and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                        for m in raw_mp
                    ):
                        if raw_mp:
                            entry["mpairs"] = [[m[0][:64], command_label(m[1])[:120]] for m in raw_mp[:32]]
                    else:
                        session["stateRecovered"] = True
                if "label" in v:
                    if isinstance(v["label"], str):
                        if v["label"]:
                            entry["label"] = command_label(v["label"])[:120]
                    else:
                        session["stateRecovered"] = True
                if "step" in v:
                    if type(v["step"]) is int:
                        entry["step"] = v["step"]
                    else:
                        session["stateRecovered"] = True
                if "startStep" in v:
                    if type(v["startStep"]) is int:
                        entry["startStep"] = v["startStep"]
                    else:
                        session["stateRecovered"] = True
                if "cmdHash" in v:
                    if isinstance(v["cmdHash"], str) and len(v["cmdHash"]) <= 64:
                        if v["cmdHash"]:
                            entry["cmdHash"] = v["cmdHash"]
                    else:
                        session["stateRecovered"] = True
                if "dirFp" in v:
                    if isinstance(v["dirFp"], str) and len(v["dirFp"]) <= 64:
                        if v["dirFp"]:
                            entry["dirFp"] = v["dirFp"]
                    else:
                        session["stateRecovered"] = True
                if "anon" in v:
                    if type(v["anon"]) is bool:
                        if v["anon"]:
                            entry["anon"] = True
                    else:
                        session["stateRecovered"] = True
                if "unverifiedRev" in v:
                    if type(v["unverifiedRev"]) is bool:
                        if v["unverifiedRev"]:
                            entry["unverifiedRev"] = True
                    else:
                        session["stateRecovered"] = True
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                if "sub" in v:
                    if type(v["sub"]) is int and v["sub"] >= 0:
                        if v["sub"] > 0:
                            entry["sub"] = v["sub"]
                    else:
                        session["stateRecovered"] = True
                clean_calls[k] = entry
            else:
                session["stateRecovered"] = True
        session["calls"] = clean_calls
    else:
        session["calls"] = {}
        session["stateRecovered"] = True
    raw_settled = session.get("settledCalls")
    if isinstance(raw_settled, dict):
        clean_settled: dict[str, dict[str, Any]] = {}
        for k, v in list(raw_settled.items())[-MAX_EVIDENCE_FLOOR:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int
                    and type(v.get("ok")) is bool):
                entry: dict[str, Any] = {"rev": v["rev"], "seq": v["seq"], "ok": v["ok"]}
                raw_key = v.get("key", "")
                raw_label = v.get("label", "")
                raw_members = v.get("members", [])
                if isinstance(raw_key, str):
                    entry["key"] = raw_key[:64]
                else:
                    entry["key"] = ""
                    session["stateRecovered"] = True
                if isinstance(raw_label, str):
                    entry["label"] = command_label(raw_label)[:120]
                else:
                    entry["label"] = ""
                    session["stateRecovered"] = True
                if isinstance(raw_members, list) and all(isinstance(mk, str) for mk in raw_members):
                    entry["members"] = [mk[:64] for mk in raw_members[:32]]
                else:
                    entry["members"] = []
                    session["stateRecovered"] = True
                if "prior" in v:
                    raw_prior = v["prior"]
                    if isinstance(raw_prior, dict):
                        clean_prior: dict[str, dict[str, Any]] = {}
                        for pk, pv in list(raw_prior.items())[:8]:
                            if (isinstance(pk, str) and pk and isinstance(pv, dict)
                                    and type(pv.get("rev")) is int and type(pv.get("seq")) is int
                                    and isinstance(pv.get("status"), str) and pv["status"] in STATES
                                    and (pv.get("exitCode") is None or type(pv.get("exitCode")) is int)
                                    and isinstance(pv.get("name", ""), str)):
                                clean_prior[pk[:64]] = {
                                    "rev": pv["rev"],
                                    "seq": pv["seq"],
                                    "status": pv["status"],
                                    "exitCode": pv.get("exitCode"),
                                    "name": command_label(pv.get("name", ""))[:120],
                                }
                            else:
                                session["stateRecovered"] = True
                        if clean_prior:
                            entry["prior"] = clean_prior
                    else:
                        session["stateRecovered"] = True
                if "priorChainPass" in v:
                    raw_cp = v["priorChainPass"]
                    if (isinstance(raw_cp, dict) and type(raw_cp.get("rev")) is int
                            and type(raw_cp.get("seq")) is int):
                        entry["priorChainPass"] = {"rev": raw_cp["rev"], "seq": raw_cp["seq"]}
                    else:
                        session["stateRecovered"] = True
                if "step" in v:
                    if type(v["step"]) is int:
                        entry["step"] = v["step"]
                    else:
                        session["stateRecovered"] = True
                if "startStep" in v:
                    if type(v["startStep"]) is int:
                        entry["startStep"] = v["startStep"]
                    else:
                        session["stateRecovered"] = True
                if "anon" in v:
                    if type(v["anon"]) is bool:
                        if v["anon"]:
                            entry["anon"] = True
                    else:
                        session["stateRecovered"] = True
                if "dirFp" in v:
                    if isinstance(v["dirFp"], str) and len(v["dirFp"]) <= 64:
                        if v["dirFp"]:
                            entry["dirFp"] = v["dirFp"]
                    else:
                        session["stateRecovered"] = True
                if "cmdHash" in v:
                    if isinstance(v["cmdHash"], str) and len(v["cmdHash"]) <= 64:
                        if v["cmdHash"]:
                            entry["cmdHash"] = v["cmdHash"]
                    else:
                        session["stateRecovered"] = True
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                if "sub" in v:
                    if type(v["sub"]) is int and v["sub"] >= 0:
                        if v["sub"] > 0:
                            entry["sub"] = v["sub"]
                    else:
                        session["stateRecovered"] = True
                clean_settled[k] = entry
            else:
                session["stateRecovered"] = True
        session["settledCalls"] = clean_settled
    else:
        session["settledCalls"] = {}
        session["stateRecovered"] = True
    raw_chain_passes = session.get("chainPasses")
    if isinstance(raw_chain_passes, dict):
        clean_chain_passes: dict[str, dict[str, int]] = {}
        for k, v in list(raw_chain_passes.items())[-MAX_CHAIN_PASSES:]:
            if (isinstance(k, str) and k and isinstance(v, dict)
                    and type(v.get("rev")) is int and type(v.get("seq")) is int):
                cp_item: dict[str, int] = {"rev": v["rev"], "seq": v["seq"]}
                if "sub" in v:
                    if type(v["sub"]) is int and v["sub"] >= 0:
                        if v["sub"] > 0:
                            cp_item["sub"] = v["sub"]
                    else:
                        session["stateRecovered"] = True
                clean_chain_passes[k] = cp_item
            else:
                session["stateRecovered"] = True
        session["chainPasses"] = clean_chain_passes
    else:
        session["chainPasses"] = {}
        session["stateRecovered"] = True
    if session.get("pendingQueueOverflows", 0) < 0:
        session["pendingQueueOverflows"] = 0
        session["stateRecovered"] = True
    if session.get("callsOverflows", 0) < 0:
        session["callsOverflows"] = 0
        session["stateRecovered"] = True
    if session.get("turnPendingSeq", 0) < 0:
        session["turnPendingSeq"] = 0
        session["stateRecovered"] = True
    for counter_key in ("turnPendingEditSeq", "editSeq"):
        if session.get(counter_key, 0) < 0:
            session[counter_key] = 0
            session["stateRecovered"] = True
    raw_order = session.get("turnEditOrder")
    if isinstance(raw_order, dict):
        clean_order = {
            k: v for k, v in raw_order.items()
            if isinstance(k, str) and k and type(v) is int and v >= 0 and (k == "__hidden__" or safe_path(k))
        }
        if len(clean_order) != len(raw_order):
            session["stateRecovered"] = True
        session["turnEditOrder"] = dict(sorted(clean_order.items(), key=lambda kv: kv[1])[-64:])
    else:
        session["turnEditOrder"] = {}
        session["stateRecovered"] = True
    raw_evicted = session.get("evictedCalls")
    if isinstance(raw_evicted, list):
        clean_evicted = [k for k in raw_evicted if isinstance(k, str) and k and len(k) <= 64]
        if len(clean_evicted) != len(raw_evicted):
            session["stateRecovered"] = True
        session["evictedCalls"] = clean_evicted[-64:]
    else:
        session["evictedCalls"] = []
        session["stateRecovered"] = True
    raw_cancelled = session.get("cancelledCalls")
    if isinstance(raw_cancelled, list):
        clean_cancelled = [k for k in raw_cancelled if isinstance(k, str) and k and len(k) <= 64]
        if len(clean_cancelled) != len(raw_cancelled):
            session["stateRecovered"] = True
        session["cancelledCalls"] = clean_cancelled[-256:]
    else:
        session["cancelledCalls"] = []
        session["stateRecovered"] = True
    raw_c_entries = session.get("cancelledEntries")
    had_raw_c_entries = "cancelledEntries" in data and isinstance(data.get("cancelledEntries"), list)
    had_migrated_flag = data.get("cancelledCallsMigrated") is True
    if isinstance(raw_c_entries, list):
        clean_c_entries: list[dict[str, Any]] = []
        for item in raw_c_entries:
            if (
                isinstance(item, dict)
                and isinstance(item.get("ekey"), str) and item["ekey"] and len(item["ekey"]) <= 64
                and type(item.get("hasId", True)) is bool
                and type(item.get("isCheck", False)) is bool
                and type(item.get("legacy", False)) is bool
                and (item.get("count") is None or (type(item.get("count")) is int and item["count"] >= 1))
                and (item.get("step") is None or type(item.get("step")) is int)
                and (item.get("plannerStep") is None or type(item.get("plannerStep")) is int)
                and isinstance(item.get("cmdHash", ""), str) and len(item.get("cmdHash", "")) <= 64
                and isinstance(item.get("dirFp", ""), str) and len(item.get("dirFp", "")) <= 64
            ):
                ce: dict[str, Any] = {
                    "ekey": item["ekey"],
                    "hasId": bool(item.get("hasId", True)),
                    "isCheck": bool(item.get("isCheck", False)),
                }
                if item.get("legacy") is True:
                    ce["legacy"] = True
                if type(item.get("count")) is int and item["count"] > 1:
                    ce["count"] = item["count"]
                if type(item.get("step")) is int:
                    ce["step"] = item["step"]
                if type(item.get("plannerStep")) is int:
                    ce["plannerStep"] = item["plannerStep"]
                if item.get("cmdHash"):
                    ce["cmdHash"] = item["cmdHash"]
                if item.get("dirFp"):
                    ce["dirFp"] = item["dirFp"]
                clean_c_entries.append(ce)
            else:
                session["stateRecovered"] = True
        if (not had_raw_c_entries or not had_migrated_flag) and session["cancelledCalls"]:
            # 从第十四轮及更早版本（含经过未打标中间版本 045161b 升级）平滑幂等迁移：
            # 将所有尚未进入 cancelledEntries 的旧版 cancelledCalls 键迁入受检查池优先保护的 legacy 条目
            existing_eks = {e["ekey"] for e in clean_c_entries}
            for ck in session["cancelledCalls"]:
                if ck not in existing_eks:
                    clean_c_entries.append({"ekey": ck, "hasId": True, "isCheck": True, "legacy": True})
                    existing_eks.add(ck)
        session["cancelledCallsMigrated"] = True
        if len(clean_c_entries) > MAX_CANCELLED_ENTRIES:
            checks_only = [e for e in clean_c_entries if e.get("isCheck")]
            plains_only = [e for e in clean_c_entries if not e.get("isCheck")]
            keep_checks = checks_only[-MAX_CANCELLED_ENTRIES:]
            rem = MAX_CANCELLED_ENTRIES - len(keep_checks)
            keep_plains = plains_only[-rem:] if rem > 0 else []
            keep_set = {id(e) for e in keep_checks} | {id(e) for e in keep_plains}
            clean_c_entries = [e for e in clean_c_entries if id(e) in keep_set]
        session["cancelledEntries"] = clean_c_entries
    else:
        session["cancelledEntries"] = []
        session["stateRecovered"] = True
    raw_marks = session.get("turnPendingMarks")
    if isinstance(raw_marks, list):
        clean_marks: list[dict[str, Any]] = []
        for mk in raw_marks:
            if (
                isinstance(mk, dict)
                and (mk.get("init") is None or type(mk.get("init")) is int)
                and type(mk.get("seq")) is int and mk["seq"] >= 0
                and type(mk.get("editSeq")) is int and mk["editSeq"] >= 0
                and type(mk.get("tripped", False)) is bool
            ):
                clean_marks.append({
                    "init": mk.get("init"),
                    "seq": mk["seq"],
                    "editSeq": mk["editSeq"],
                    "tripped": bool(mk.get("tripped", False)),
                })
            else:
                session["stateRecovered"] = True
        session["turnPendingMarks"] = clean_marks[-8:]
    else:
        session["turnPendingMarks"] = []
        session["stateRecovered"] = True
    t_step = session.get("turnStartStep")
    if t_step is not None and type(t_step) is not int:
        session["turnStartStep"] = None
        session["stateRecovered"] = True
    t_seq = session.get("turnStartSeq", 0)
    if type(t_seq) is not int or t_seq < 0:
        session["turnStartSeq"] = 0
        session["stateRecovered"] = True
    raw_plain_order = session.get("plainCallOrder")
    if isinstance(raw_plain_order, dict):
        clean_porder: dict[str, dict[str, Any]] = {}
        for pk, pv in raw_plain_order.items():
            if (
                isinstance(pk, str) and pk and len(pk) <= 64
                and isinstance(pv, dict)
                and type(pv.get("rev")) is int and pv["rev"] >= 0
                and type(pv.get("seq")) is int and pv["seq"] > 0
            ):
                p_ent: dict[str, Any] = {"rev": pv["rev"], "seq": pv["seq"]}
                if "step" in pv:
                    if type(pv["step"]) is int:
                        p_ent["step"] = pv["step"]
                    else:
                        session["stateRecovered"] = True
                if "cmdHash" in pv:
                    if isinstance(pv["cmdHash"], str) and pv["cmdHash"]:
                        p_ent["cmdHash"] = pv["cmdHash"][:64]
                    else:
                        session["stateRecovered"] = True
                if "anon" in pv:
                    if type(pv["anon"]) is bool:
                        if pv["anon"]:
                            p_ent["anon"] = True
                    else:
                        session["stateRecovered"] = True
                clean_porder[pk] = p_ent
            else:
                session["stateRecovered"] = True
        if len(clean_porder) > MAX_PLAIN_CALL_ORDER:
            clean_porder = dict(sorted(clean_porder.items(), key=lambda kv: kv[1]["seq"])[-MAX_PLAIN_CALL_ORDER:])
        session["plainCallOrder"] = clean_porder
    else:
        session["plainCallOrder"] = {}
        session["stateRecovered"] = True
    anchor = session.get("scopeAnchor", "")
    if not isinstance(anchor, str) or len(anchor) > 64 or any(c.isspace() for c in anchor):
        session["scopeAnchor"] = ""
        session["stateRecovered"] = True
    anchor_src = session.get("scopeAnchorSource", "")
    if anchor_src not in ("", "cwd", "ws"):
        session["scopeAnchorSource"] = ""
        session["stateRecovered"] = True
    raw_project = session.get("projectName", "")
    if raw_project:
        clean_project = safe_project_label(raw_project)
        if clean_project != raw_project:
            session["projectName"] = clean_project
            if not clean_project:
                session["stateRecovered"] = True
    raw_turn_steps = session.get("turnEditSteps")
    if isinstance(raw_turn_steps, dict):
        clean_turn_steps: dict[str, int] = {}
        for k, v in raw_turn_steps.items():
            if isinstance(k, str) and k and type(v) is int and (k == "__hidden__" or safe_path(k)):
                clean_turn_steps[k] = v
            else:
                session["stateRecovered"] = True
        if len(clean_turn_steps) > 64:
            clean_turn_steps = dict(sorted(clean_turn_steps.items(), key=lambda kv: kv[1])[-64:])
        session["turnEditSteps"] = clean_turn_steps
    else:
        session["turnEditSteps"] = {}
        session["stateRecovered"] = True
    raw_stats = session.get("hostPayloadStats")
    if isinstance(raw_stats, dict):
        clean_stats: dict[str, int] = {}
        for stat_key, stat_default in DEFAULT_HOST_PAYLOAD_STATS.items():
            stat_val = raw_stats.get(stat_key, stat_default)
            if type(stat_val) is int and stat_val >= 0:
                clean_stats[stat_key] = stat_val
            else:
                clean_stats[stat_key] = stat_default
                session["stateRecovered"] = True
        if any(stat_key not in DEFAULT_HOST_PAYLOAD_STATS for stat_key in raw_stats):
            session["stateRecovered"] = True
        session["hostPayloadStats"] = clean_stats
    else:
        session["hostPayloadStats"] = DEFAULT_HOST_PAYLOAD_STATS.copy()
        session["stateRecovered"] = True
    for key in ("testWeakeningEvents", "assertionFindings"):
        sanitized = []
        for item in session[key][-10:]:
            if not isinstance(item, dict) or not isinstance(item.get("files"), list):
                session["stateRecovered"] = True
                continue
            raw_level = item.get("level")
            clean = {"files": item["files"],
                     "level": raw_level if raw_level in ("loss", "review", "unknown") else "review"}
            for field in ("addedSkip", "droppedAssert", "removedTests", "changedExpectations"):
                count = item.get(field, 0)
                if type(count) is not int or count < 0:
                    session["stateRecovered"] = True
                    count = 0
                clean[field] = count
            sanitized.append(clean)
        session[key] = sanitized
    if needs_floor_seed:
        session["evidenceFloor"] = {}
        seed_evidence_floor(session, had_ledger=had_raw_ledger, raw_ledger_len=raw_ledger_len)
    _sanitize_state(session)
    damaged = session["stateRecovered"] or not isinstance(previous_recovery, bool)
    session["stateRecovered"] = damaged or previous_recovery
    return session, "damaged" if damaged else "ok"


def load_session(conv_id: str | None, data_dir: str | Path | None = None) -> dict[str, Any]:
    """Read atomically replaced state, also accepting legacy 1.3 records."""
    safe_id = sanitize_conv_id(conv_id)
    return _load(_session_path(resolve_data_dir(data_dir), safe_id), safe_id)[0]


def save_session(session: dict[str, Any], data_dir: str | Path | None = None) -> dict[str, Any]:
    """更新时间戳并加锁原子保存会话状态。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(session.get("conversationId"))
    session["conversationId"] = safe_id
    session["updatedAt"] = time.time()
    with file_lock(_session_lock_path(resolved_dir, safe_id)):
        _sanitize_state(session)
        atomic_write_json(_session_path(resolved_dir, safe_id), session)
    return session


def update_session(
    conv_id: str | None,
    mutator: Callable[[dict[str, Any]], bool],
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """在同一把排他文件锁内完成 会话读取 -> 变更 -> 原子写回，避免并发工具调用丢更新。"""
    resolved_dir = resolve_data_dir(data_dir)
    safe_id = sanitize_conv_id(conv_id)
    path = _session_path(resolved_dir, safe_id)
    with file_lock(_session_lock_path(resolved_dir, safe_id)):
        session, _ = _load(path, safe_id)
        changed = bool(mutator(session))
        if changed:
            session["conversationId"] = safe_id
            session["updatedAt"] = time.time()
            _sanitize_state(session)
            atomic_write_json(path, session)
        return session


def record_run_command_payload(
    session: dict[str, Any],
    *,
    has_step_idx: bool,
    has_call_id: bool,
    has_error: bool,
    has_exit_code: bool,
) -> None:
    """只读脱敏计次：统计 run_command 宿主回调是否携带 stepIdx/callId/error/exitCode。"""
    stats = session.get("hostPayloadStats")
    if not isinstance(stats, dict):
        stats = session["hostPayloadStats"] = DEFAULT_HOST_PAYLOAD_STATS.copy()
    stats["runCommandTotal"] = int(stats.get("runCommandTotal") or 0) + 1
    step_key = "withStepIdx" if has_step_idx else "withoutStepIdx"
    stats[step_key] = int(stats.get(step_key) or 0) + 1
    if has_call_id:
        stats["withCallId"] = int(stats.get("withCallId") or 0) + 1
    if has_error:
        stats["withError"] = int(stats.get("withError") or 0) + 1
    if has_exit_code:
        stats["withExitCode"] = int(stats.get("withExitCode") or 0) + 1


def clear_breaker_state(session: dict[str, Any]) -> None:
    """统一重置熔断锁状态、各回合失败流水与失败计数（仅在明确解锁或关闭熔断时调用）。"""
    session.update(
        circuitBreakerTripped=False,
        breakerSticky=False,
        breakerPrompted=False,
        breakerAskTriggered=False,
        pendingBreakerUnlockCallIds=[],
        outcomeLog=[],
        outcomeTrimmed=False,
        priorTurnOutcomes=[],
        priorTurns=[],
        pendingPlainOutcomes=[],
        lastFailSeq=0,
        lastPassSeq=0,
    )
    reset_failures(session)


def _mutate_sessions(
    data_dir: str | Path | None,
    mutator: Callable[[dict[str, Any]], bool],
    conv_id: str | None = None,
) -> int:
    """对指定会话（或全部会话）逐个加锁执行 读 -> 改 -> 原子写回；mutator 返回 False 表示无需写回。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0
    targets = (
        [_session_path(resolved_dir, sanitize_conv_id(conv_id))]
        if conv_id
        else list(sessions_dir.glob("*.json"))
    )
    count = 0
    for path in targets:
        if not path.is_file():
            continue
        with file_lock(_session_lock_path(resolved_dir, path.stem)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or mutator(data) is False:
                    continue
                data["updatedAt"] = time.time()
                atomic_write_json(path, data)
                count += 1
            except (OSError, ValueError):
                continue
    return count


def reset_session_locks(conv_id: str | None = None, data_dir: str | Path | None = None) -> int:
    """解除指定会话（或全部活跃会话）的熔断锁与 Plan 锁。"""

    def unlock(data: dict[str, Any]) -> bool:
        clear_breaker_state(data)
        data.update(planLockActive=False, planApproved=True, testWeakeningEvents=[],
                    testWeakeningPrompted=False, postPlanReviewPrompted=False, lastStopActionCount=-1)
        return True

    return _mutate_sessions(data_dir, unlock, conv_id)


def clear_circuit_breaker_locks(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的熔断锁状态（保留 Plan 锁），用于将 circuitBreakerMode 切换为 off 时同步生效。"""

    def clear(data: dict[str, Any]) -> bool:
        if not (data.get("circuitBreakerTripped") or data.get("breakerAskTriggered")
                or data.get("pendingBreakerUnlockCallIds")):
            return False
        clear_breaker_state(data)
        return True

    return _mutate_sessions(data_dir, clear)


def _clear_session_override_field(field_name: str, data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的指定口头覆写字段，使全局配置立即生效（保留 lastInjectedPolicyKey 以感知状态翻转）。"""

    def clear(data: dict[str, Any]) -> bool:
        if data.get(field_name) is None:
            return False
        data[field_name] = None
        return True

    return _mutate_sessions(data_dir, clear)


def clear_session_predictions_override(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的下一条消息预测口头覆写，使全局配置立即生效。"""
    return _clear_session_override_field("sessionPredictionsOverride", data_dir=data_dir)


def clear_session_quota_saver_override(data_dir: str | Path | None = None) -> int:
    """清除全部活跃会话的省额保缓存口头覆写，使全局配置立即生效。"""
    return _clear_session_override_field("sessionQuotaSaverOverride", data_dir=data_dir)


def cleanup_old_sessions(
    data_dir: str | Path | None = None,
    max_age_seconds: int = SESSION_TTL_SECONDS,
) -> int:
    """清理超过保留期（默认 7 天）的历史会话文件。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if not sessions_dir.is_dir():
        return 0
    now = time.time()
    removed = 0
    for path in sessions_dir.glob("*.json"):
        try:
            if now - path.stat().st_mtime > max_age_seconds:
                with file_lock(_session_lock_path(resolved_dir, path.stem)):
                    if now - path.stat().st_mtime > max_age_seconds:
                        path.unlink(missing_ok=True)
                        removed += 1
        except OSError:
            continue
    return removed


_QUEUE_INT_FIELDS = ("step", "startStep", "minStep", "launchFloor")
_QUEUE_STR_FIELDS = {"callId": 128, "cmdHash": 64, "eventKey": 64, "dirFp": 64}


def _clean_members(raw: Any) -> list[list[str]] | None:
    if isinstance(raw, list) and raw and all(
        isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and isinstance(m[1], str) for m in raw
    ):
        return [[m[0], command_label(m[1])] for m in raw]
    return None


def _sanitize_pending_queue(session: dict[str, Any]) -> None:
    """净化调用级待对账队列，并把旧版写在检查项上的 pending* 定位迁移为队列记录。"""
    queue: list[dict[str, Any]] = []
    for raw in session.get("pendingReconciles") or []:
        if not (isinstance(raw, dict) and type(raw.get("seq")) is int and type(raw.get("revision")) is int
                and isinstance(raw.get("key"), str) and raw["key"]):
            session["stateRecovered"] = True
            continue
        item: dict[str, Any] = {"seq": raw["seq"], "revision": raw["revision"], "key": raw["key"],
                                "label": command_label(str(raw.get("label") or ""))}
        for field in _QUEUE_INT_FIELDS:
            if field in raw:
                if type(raw.get(field)) is int:
                    item[field] = raw[field]
                else:
                    session["stateRecovered"] = True
        for field, limit in _QUEUE_STR_FIELDS.items():
            if field in raw:
                if isinstance(raw.get(field), str) and raw[field]:
                    item[field] = raw[field][:limit]
                else:
                    session["stateRecovered"] = True
        if "members" in raw:
            members = _clean_members(raw.get("members"))
            if members:
                item["members"] = members
            else:
                session["stateRecovered"] = True
        if "unverifiedLaunch" in raw:
            if type(raw.get("unverifiedLaunch")) is bool:
                if raw["unverifiedLaunch"]:
                    item["unverifiedLaunch"] = True
            else:
                session["stateRecovered"] = True
        if "sub" in raw:
            if type(raw.get("sub")) is int and raw["sub"] >= 0:
                if raw["sub"] > 0:
                    item["sub"] = raw["sub"]
            else:
                session["stateRecovered"] = True
        if "step" in item or "callId" in item or "cmdHash" in item:
            queue.append(item)
        else:
            session["stateRecovered"] = True
    # 旧版会话迁移：缺少序号的旧记录视为最早，任何带序号的新证据都优先
    for key, check in session["checks"].items():
        step, call_id, cmd_hash = check.get("pendingStep"), check.get("pendingCallId"), check.get("pendingCmdHash")
        if type(step) is int or call_id or cmd_hash:
            p_seq, p_rev = check.get("pendingSeq"), check.get("pendingRevision")
            item = {"seq": p_seq if type(p_seq) is int else 0,
                    "revision": p_rev if type(p_rev) is int else check["revision"],
                    "key": key, "label": check["name"]}
            if type(step) is int:
                item["step"] = step
            if call_id:
                item["callId"] = call_id
            if cmd_hash:
                item["cmdHash"] = cmd_hash
            for old_field, field in (("pendingMinStep", "minStep"), ("pendingLaunchFloor", "launchFloor")):
                if type(check.get(old_field)) is int:
                    item[field] = check[old_field]
            members = _clean_members(check.get("pendingMembers"))
            if members:
                item["members"] = members
            queue.append(item)
        clear_pending_meta(check)
    queue.sort(key=lambda it: (it["seq"], int(it.get("sub") or 0)))
    session["pendingReconciles"] = queue[-MAX_PENDING_RECONCILES:]
    raw_claimed = session.get("claimedSteps") or []
    clean_claimed = [s for s in raw_claimed if type(s) is int]
    if len(clean_claimed) != len(raw_claimed):
        session["stateRecovered"] = True
    session["claimedSteps"] = clean_claimed[-MAX_CLAIMED_STEPS:]
    def _clean_outcome_list(raw_list: Any, cap: int) -> list[dict[str, Any]]:
        if not isinstance(raw_list, list):
            session["stateRecovered"] = True
            return []
        cleaned: list[dict[str, Any]] = []
        for rec in raw_list:
            if (isinstance(rec, dict) and type(rec.get("seq")) is int and type(rec.get("rev")) is int
                    and type(rec.get("ok")) is bool and isinstance(rec.get("key"), str)
                    and isinstance(rec.get("kind"), str) and type(rec.get("test")) is bool
                    and type(rec.get("dirty")) is bool and isinstance(rec.get("ckey"), str)
                    and isinstance(rec.get("mkeys"), list)
                    and all(isinstance(mk, str) for mk in rec["mkeys"])):
                item_out: dict[str, Any] = {
                    "seq": rec["seq"], "rev": rec["rev"], "ok": rec["ok"],
                    "key": rec["key"][:64], "kind": rec["kind"][:32], "test": rec["test"],
                    "dirty": rec["dirty"], "ckey": rec["ckey"][:64],
                    "mkeys": [mk[:64] for mk in rec["mkeys"][:32]],
                }
                if "step" in rec:
                    if type(rec["step"]) is int:
                        item_out["step"] = rec["step"]
                    else:
                        session["stateRecovered"] = True
                if "startStep" in rec:
                    if type(rec["startStep"]) is int:
                        item_out["startStep"] = rec["startStep"]
                    else:
                        session["stateRecovered"] = True
                if "ekey" in rec:
                    if isinstance(rec["ekey"], str) and rec["ekey"]:
                        item_out["ekey"] = rec["ekey"][:64]
                    else:
                        session["stateRecovered"] = True
                if "cmdHash" in rec:
                    if isinstance(rec["cmdHash"], str) and rec["cmdHash"]:
                        item_out["cmdHash"] = rec["cmdHash"][:64]
                    else:
                        session["stateRecovered"] = True
                if "anon" in rec:
                    if type(rec["anon"]) is bool:
                        if rec["anon"]:
                            item_out["anon"] = True
                    else:
                        session["stateRecovered"] = True
                if "dirFp" in rec:
                    if isinstance(rec["dirFp"], str) and len(rec["dirFp"]) <= 64:
                        if rec["dirFp"]:
                            item_out["dirFp"] = rec["dirFp"]
                    else:
                        session["stateRecovered"] = True
                if "sub" in rec:
                    if type(rec["sub"]) is int and rec["sub"] >= 0:
                        if rec["sub"] > 0:
                            item_out["sub"] = rec["sub"]
                    else:
                        session["stateRecovered"] = True
                cleaned.append(item_out)
            else:
                session["stateRecovered"] = True
        cleaned.sort(key=lambda it: (it["seq"], int(it.get("sub") or 0)))
        return cleaned[-cap:]

    session["outcomeLog"] = _clean_outcome_list(session.get("outcomeLog") if "outcomeLog" in session else [], 64)
    session["priorTurnOutcomes"] = _clean_outcome_list(
        session.get("priorTurnOutcomes") if "priorTurnOutcomes" in session else [], MAX_PRIOR_OUTCOMES
    )
    raw_prior_turns = session.get("priorTurns")
    if isinstance(raw_prior_turns, list):
        clean_turns: list[dict[str, Any]] = []
        for turn in raw_prior_turns:
            if (
                isinstance(turn, dict)
                and (turn.get("startStep") is None or type(turn.get("startStep")) is int)
                and (turn.get("endStep") is None or type(turn.get("endStep")) is int)
                and type(turn.get("startSeq", 0)) is int and turn.get("startSeq", 0) >= 0
                and type(turn.get("endSeq", 0)) is int and turn.get("endSeq", 0) >= 0
                and type(turn.get("trimmed", False)) is bool
                and type(turn.get("tripped", False)) is bool
                and isinstance(turn.get("outcomes", []), list)
            ):
                t_outcomes = _clean_outcome_list(turn.get("outcomes") or [], 64)
                clean_turns.append({
                    "startStep": turn.get("startStep"),
                    "endStep": turn.get("endStep"),
                    "startSeq": int(turn.get("startSeq", 0)),
                    "endSeq": int(turn.get("endSeq", 0)),
                    "outcomes": t_outcomes,
                    "trimmed": bool(turn.get("trimmed", False)),
                    "tripped": bool(turn.get("tripped", False)),
                })
            else:
                session["stateRecovered"] = True
        if not clean_turns and session["priorTurnOutcomes"]:
            # 从第十四轮会话平滑迁移：仅含 priorTurnOutcomes 无 priorTurns 时构造单历史桶
            clean_turns.append({
                "startStep": None,
                "endStep": session.get("turnStartStep") if type(session.get("turnStartStep")) is int else None,
                "startSeq": 0,
                "endSeq": int(session.get("turnStartSeq") or 0),
                "outcomes": list(session["priorTurnOutcomes"]),
                "trimmed": False,
                "tripped": False,
            })
        session["priorTurns"] = clean_turns[-MAX_PRIOR_TURNS:]
    else:
        session["priorTurns"] = []
        session["stateRecovered"] = True
    raw_plain = session.get("pendingPlainOutcomes")
    if isinstance(raw_plain, list):
        clean_plain: list[dict[str, Any]] = []
        for rec in raw_plain:
            step_val = rec.get("step") if isinstance(rec, dict) else None
            cid_val = rec.get("callId") if isinstance(rec, dict) else None
            has_step = type(step_val) is int
            has_cid = isinstance(cid_val, str) and bool(cid_val) and len(cid_val) <= 64
            if (
                isinstance(rec, dict)
                and type(rec.get("seq")) is int and rec["seq"] > 0
                and type(rec.get("rev")) is int and rec["rev"] >= 0
                and isinstance(rec.get("label", ""), str)
                and type(rec.get("dirty", False)) is bool
                and (has_step or has_cid)
            ):
                p_item: dict[str, Any] = {
                    "seq": rec["seq"],
                    "rev": rec["rev"],
                    "label": command_label(rec.get("label", ""))[:120],
                    "dirty": bool(rec.get("dirty", False)),
                }
                if has_step:
                    p_item["step"] = step_val
                if "startStep" in rec:
                    if type(rec["startStep"]) is int:
                        p_item["startStep"] = rec["startStep"]
                    else:
                        session["stateRecovered"] = True
                if has_cid:
                    p_item["callId"] = cid_val
                if "eventKey" in rec:
                    if isinstance(rec["eventKey"], str) and rec["eventKey"]:
                        p_item["eventKey"] = rec["eventKey"][:64]
                    else:
                        session["stateRecovered"] = True
                if "cmdHash" in rec:
                    if isinstance(rec["cmdHash"], str) and rec["cmdHash"]:
                        p_item["cmdHash"] = rec["cmdHash"][:64]
                    else:
                        session["stateRecovered"] = True
                clean_plain.append(p_item)
            else:
                session["stateRecovered"] = True
        clean_plain.sort(key=lambda it: it["seq"])
        session["pendingPlainOutcomes"] = clean_plain[-MAX_PENDING_PLAIN:]
    else:
        session["pendingPlainOutcomes"] = []
        session["stateRecovered"] = True
    raw_evidence = session.get("evidenceLog") or []
    clean_evidence: list[dict[str, Any]] = []
    for rec in raw_evidence:
        if not (
            isinstance(rec, dict)
            and type(rec.get("seq")) is int and rec["seq"] > 0
            and type(rec.get("rev")) is int and rec["rev"] >= 0
            and isinstance(rec.get("key"), str) and rec["key"]
            and rec.get("status") in ("passed", "failed")
            and (rec.get("code") is None or type(rec.get("code")) is int)
            and isinstance(rec.get("label", ""), str)
            and type(rec.get("cancelled", False)) is bool
        ):
            session["stateRecovered"] = True
            continue
        raw_members = rec.get("members", [])
        if not (
            isinstance(raw_members, list)
            and all(
                isinstance(m, list) and len(m) == 2
                and isinstance(m[0], str) and m[0] and isinstance(m[1], str)
                for m in raw_members
            )
        ):
            session["stateRecovered"] = True
            continue
        ev_item: dict[str, Any] = {
            "seq": rec["seq"],
            "rev": rec["rev"],
            "key": rec["key"][:64],
            "status": rec["status"],
            "code": rec.get("code"),
            "label": command_label(rec.get("label", ""))[:120],
            "members": [[m[0][:64], command_label(m[1])[:120]] for m in raw_members[:32]],
            "cancelled": bool(rec.get("cancelled", False)),
        }
        if "ekey" in rec:
            if isinstance(rec["ekey"], str) and rec["ekey"]:
                ev_item["ekey"] = rec["ekey"][:64]
            else:
                session["stateRecovered"] = True
        if "step" in rec:
            if type(rec["step"]) is int:
                ev_item["step"] = rec["step"]
            else:
                session["stateRecovered"] = True
        if "anon" in rec:
            if type(rec["anon"]) is bool:
                if rec["anon"]:
                    ev_item["anon"] = True
            else:
                session["stateRecovered"] = True
        if "sub" in rec:
            if type(rec["sub"]) is int and rec["sub"] >= 0:
                if rec["sub"] > 0:
                    ev_item["sub"] = rec["sub"]
            else:
                session["stateRecovered"] = True
        clean_evidence.append(ev_item)
        # 跨版本升级兼容：旧版 evidenceLog 中已取消且带 ekey 的调用在加载时同步补入 cancelledCalls 与 cancelledEntries，
        # 避免升级后账本淘汰该取消记录时迟到 DONE/0 重新复活
        if ev_item["cancelled"] and "ekey" in ev_item:
            cancelled = session.get("cancelledCalls")
            if isinstance(cancelled, list) and ev_item["ekey"] not in cancelled:
                cancelled.append(ev_item["ekey"])
                if len(cancelled) > 256:
                    del cancelled[:-256]
            c_entries = session.get("cancelledEntries")
            if isinstance(c_entries, list) and not any(
                isinstance(e, dict) and e.get("ekey") == ev_item["ekey"] for e in c_entries
            ):
                ce_item: dict[str, Any] = {
                    "ekey": ev_item["ekey"],
                    "hasId": not bool(ev_item.get("anon")),
                    "isCheck": True,
                }
                if "step" in ev_item:
                    ce_item["step"] = ev_item["step"]
                c_entries.append(ce_item)
    session["evidenceLog"] = clean_evidence[-MAX_EVIDENCE_LOG:]
    raw_floor = session.get("evidenceFloor")
    clean_floor: dict[str, dict[str, Any]] = {}
    if isinstance(raw_floor, dict):
        for fk, fv in raw_floor.items():
            if (isinstance(fk, str) and fk and len(fk) <= 64 and isinstance(fv, dict)
                    and type(fv.get("rev")) is int and fv["rev"] >= 0
                    and type(fv.get("seq")) is int and fv["seq"] >= 0
                    and fv.get("kind") in FLOOR_KINDS
                    and (fv.get("code") is None or type(fv.get("code")) is int)
                    and isinstance(fv.get("label", ""), str)):
                fl_item: dict[str, Any] = {
                    "rev": fv["rev"], "seq": fv["seq"], "kind": fv["kind"],
                    "code": fv.get("code"), "label": command_label(fv.get("label", ""))[:120],
                }
                if "ekey" in fv:
                    if isinstance(fv["ekey"], str) and fv["ekey"]:
                        fl_item["ekey"] = fv["ekey"][:64]
                    else:
                        session["stateRecovered"] = True
                if "step" in fv:
                    if type(fv["step"]) is int:
                        fl_item["step"] = fv["step"]
                    else:
                        session["stateRecovered"] = True
                if "anon" in fv:
                    if type(fv["anon"]) is bool:
                        if fv["anon"]:
                            fl_item["anon"] = True
                    else:
                        session["stateRecovered"] = True
                if "members" in fv:
                    raw_fm = fv["members"]
                    if isinstance(raw_fm, list) and all(isinstance(mk, str) and mk for mk in raw_fm):
                        if raw_fm:
                            fl_item["members"] = [mk[:64] for mk in raw_fm[:32]]
                    else:
                        session["stateRecovered"] = True
                if "sub" in fv:
                    if type(fv["sub"]) is int and fv["sub"] >= 0:
                        if fv["sub"] > 0:
                            fl_item["sub"] = fv["sub"]
                    else:
                        session["stateRecovered"] = True
                clean_floor[fk] = fl_item
            else:
                session["stateRecovered"] = True
    else:
        session["stateRecovered"] = True
    if len(clean_floor) > MAX_EVIDENCE_FLOOR:
        clean_floor = dict(
            sorted(clean_floor.items(), key=lambda kv: (kv[1]["rev"], kv[1]["seq"], int(kv[1].get("sub") or 0)))[-MAX_EVIDENCE_FLOOR:]
        )
        session["evidenceTruncated"] = True
    session["evidenceFloor"] = clean_floor
    for map_key in ("revisionSteps", "revisionEditSteps"):
        raw_rev_steps = session.get(map_key)
        if isinstance(raw_rev_steps, dict):
            clean_rev_steps: dict[str, int] = {}
            for k, v in raw_rev_steps.items():
                if isinstance(k, str) and k.isdigit() and type(v) is int:
                    clean_rev_steps[k] = v
                else:
                    session["stateRecovered"] = True
            ordered = sorted(clean_rev_steps.items(), key=lambda kv: int(kv[0]))[-MAX_REVISION_STEPS:]
            session[map_key] = dict(ordered)
        else:
            session[map_key] = {}
            session["stateRecovered"] = True


def _downgrade_damaged(session: dict[str, Any]) -> None:
    """保留可恢复的信息，但损坏记录不能证明验收通过。"""
    session["pendingReconciles"] = []
    session["chainPasses"] = {}
    session["settledCalls"] = {}
    session["evidenceLog"] = []
    # 损坏记录无法证明完整历史：清空水位并标记截断，后续撤销重算一律保守
    session["evidenceFloor"] = {}
    session["evidenceTruncated"] = True
    for check in session["checks"].values():
        clear_pending_meta(check)
        if check["status"] in ("passed", "unknown"):
            check["status"] = "unknown"
            check["hardBlock"] = True
    session["lastTestPassed"] = session["sessionLastTestPassed"] = None


def _reconcile_readonly(session: dict[str, Any]) -> None:
    """在只读视图（面板/报告/交接卡）中按需用本地已落盘日志补全仍待对账的检查项。"""
    if session.get("stateRecovered") or not has_pending_checks(session):
        return
    # 懒加载避免循环导入与日常读盘开销
    from hooks import results  # noqa: PLC0415
    from hooks.transcript_tail import find_conversation_transcript  # noqa: PLC0415

    tpath = find_conversation_transcript(session.get("conversationId"))
    if tpath:
        results.reconcile_pending(session, None, tpath, update_failures=False)


def list_recent_sessions(
    data_dir: str | Path | None = None,
    limit: int = 10,
    *,
    include_damaged: bool = False,
) -> list[dict[str, Any]]:
    """按最近更新时间倒序列出本地会话摘要；默认跳过损坏记录，面板与统计可传入 include_damaged=True 保留可见性。"""
    resolved_dir = resolve_data_dir(data_dir)
    sessions_dir = resolved_dir / "sessions"
    if limit <= 0 or not sessions_dir.is_dir():
        return []
    entries: list[dict[str, Any]] = []

    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    # 达到上限即停；默认跳过损坏或并发删除的记录，避免默认导出被损坏文件带偏。
    for path in sorted(sessions_dir.glob("*.json"), key=_mtime, reverse=True):
        try:
            data, status = _load(path, path.stem)
            if status == "missing" or (status != "ok" and not include_damaged):
                continue
            if status == "damaged":
                _downgrade_damaged(data)
            else:
                _reconcile_readonly(data)
            data["verification"] = snapshot(data)
            if data["verification"]:
                data["lastTestPassed"] = verdict(data)
            entries.append(data)
            if len(entries) >= limit:
                break
        except (OSError, ValueError):
            continue
    return entries


def _audit_path(data_dir: Path) -> Path:
    return data_dir / "audit.jsonl"


def _audit_lock_path(data_dir: Path) -> Path:
    return data_dir / ".audit.lock"


def append_audit(
    event: str,
    action: str,
    reason: str,
    conversation_id: str | None = None,
    tool: str = "",
    data_dir: str | Path | None = None,
) -> None:
    """加锁记录一条脱敏审计日志（仅保存事件类型、动作与脱敏摘要，绝不存文件内容或敏感值）。"""
    from datetime import datetime, timezone  # noqa: PLC0415  懒加载：仅写审计时需要

    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conversationId": sanitize_conv_id(conversation_id),
        "event": str(event),
        "tool": str(tool),
        "action": str(action),
        "reason": redact(str(reason))[:240],
    }

    with file_lock(_audit_lock_path(resolved_dir)):
        records = _audit_records(resolved_dir)
        _write_audit(path, [*records, record][-MAX_AUDIT_LINES:])


def _audit_records(directory: Path) -> list[dict]:
    path = _audit_path(directory)
    if not path.is_file():
        return []
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415

    days = load_config(data_dir=directory)["auditRetentionDays"]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        timestamp = item.get("ts")
        if (not isinstance(timestamp, str) or timestamp < cutoff
                or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", timestamp)):
            continue
        records.append({
            "ts": timestamp,
            "conversationId": sanitize_conv_id(item.get("conversationId")),
            "reason": redact(str(item.get("reason", "")))[:240],
            **{key: str(item.get(key, ""))[:80] for key in ("event", "tool", "action")},
        })
    return records[-MAX_AUDIT_LINES:]


def _write_audit(path: Path, records: list[dict]) -> None:
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with tmp_path.open("w", encoding="utf-8") as fp:
        os.chmod(tmp_path, 0o600)
        for row in records:
            fp.write(json.dumps(row, ensure_ascii=False) + "\n")
    os.replace(tmp_path, path)


def read_audit(data_dir: str | Path | None = None, limit: int = 30) -> list[dict[str, Any]]:
    """Read newest entries first, skipping a damaged row independently."""
    return _audit_records(resolve_data_dir(data_dir))[::-1][:limit]


def clear_session_history(conv_id: str, data_dir: str | Path | None = None) -> bool:
    """Only remove an explicitly selected session and its Pilot audit rows."""
    directory = resolve_data_dir(data_dir)
    if not conv_id or conv_id != sanitize_conv_id(conv_id):
        raise ValueError("请指定有效会话")
    path = _session_path(directory, conv_id)
    with file_lock(_session_lock_path(directory, conv_id)):
        if not path.is_file():
            return False
        with file_lock(_audit_lock_path(directory)):
            _write_audit(_audit_path(directory), [row for row in _audit_records(directory)
                                                 if row.get("conversationId") != conv_id])
        path.unlink()
    return True


def clear_audit(data_dir: str | Path | None = None) -> None:
    """清空本地审计日志。"""
    resolved_dir = resolve_data_dir(data_dir)
    path = _audit_path(resolved_dir)
    with file_lock(_audit_lock_path(resolved_dir)):
        if path.exists():
            path.unlink(missing_ok=True)


def compute_stats(
    data_dir: str | Path | None = None,
    *,
    sessions: list[dict[str, Any]] | None = None,
    records: list[dict[str, Any]] | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, int]:
    """汇总本地审计与会话统计指标（可传入已加载的数据，避免重复读盘）。"""
    if records is None:
        records = read_audit(data_dir=data_dir, limit=MAX_AUDIT_LINES)
    if sessions is None:
        sessions = list_recent_sessions(data_dir=data_dir, limit=50, include_damaged=True)
    if config is None:
        config = load_config(data_dir=data_dir)
    stats = {
        "sessionCount": len(sessions),
        "blockedCount": 0,
        "retryCount": 0,
        "breakerCount": 0,
        "lockedSessions": 0,
    }
    for rec in records:
        action = rec.get("action", "")
        if action in ("deny", "force_ask"):
            stats["blockedCount"] += 1
        elif action == "continue":
            stats["retryCount"] += 1
        elif action == "circuit_breaker":
            stats["breakerCount"] += 1
    breaker_enabled = config.get("circuitBreakerMode", "force_ask") != "off"
    for sess in sessions:
        breaker_locked = bool(breaker_enabled and sess.get("circuitBreakerTripped"))
        plan_locked = bool(sess.get("planLockActive") and not sess.get("planApproved"))
        if breaker_locked or plan_locked:
            stats["lockedSessions"] += 1
    return stats


def _export_target(conv_id: str | None, directory: Path) -> tuple[dict, bool, str]:
    """默认导出选择最新有效会话。显式目标即使损坏也不切换到其他会话。"""
    if not conv_id:
        recent = list_recent_sessions(directory, 1)
        if not recent:
            return _new_session("none"), False, "无可用的本地会话记录"
        session = recent[0]
    else:
        safe_id = sanitize_conv_id(conv_id)
        try:
            session, status = _load(_session_path(directory, safe_id), safe_id)
        except OSError:
            return _new_session(safe_id), False, "无法读取指定会话"
        if status == "missing":
            return session, False, "未找到对应的本地会话记录"
        if status == "damaged":
            _downgrade_damaged(session)
            return session, True, "会话状态损坏，请核对恢复的记录并重新验证"
        _reconcile_readonly(session)
    return session, True, "此会话曾出现状态损坏，需人工核对" if session["stateRecovered"] else ""


def build_verification_report(conv_id: str | None, data_dir: str | Path | None = None) -> dict:
    from core.handoff import report

    session, found, warning = _export_target(conv_id, resolve_data_dir(data_dir))
    project_name = safe_project_label(session.get("projectName", ""))
    notice = f"> {warning}。\n\n" if warning else ""
    proj_line = f"**项目** `{project_name}`\n\n" if project_name else ""
    return {
        "conversationId": session["conversationId"], "revision": session["revision"],
        "projectName": project_name,
        "found": found, "recovered": session["stateRecovered"],
        "checks": snapshot(session), "passed": verdict(session),
        "findings": session["assertionFindings"],
        "markdown": f"# 交付验收 · {session['conversationId']}\n\n" + notice + proj_line + report(session) + "\n",
    }


def build_session_handoff_markdown(
    conv_id: str | None = None,
    data_dir: str | Path | None = None,
) -> dict[str, Any]:
    """基于本地会话状态与脱敏审计记录生成零敏感信息的 Markdown 交接卡骨架。"""
    from core.handoff import next_step, report

    resolved_dir = resolve_data_dir(data_dir)
    session, found, warning = _export_target(conv_id, resolved_dir)

    edited_raw = session.get("sessionEditedFiles") or session.get("editedSourceFiles") or []
    edited_files = [str(p) for p in edited_raw if isinstance(p, str) and safe_path(p)]
    shown_files = edited_files[:30]
    breaker_enabled = load_config(data_dir=resolved_dir).get("circuitBreakerMode", "force_ask") != "off"
    breaker_locked = bool(breaker_enabled and session.get("circuitBreakerTripped"))
    plan_locked = bool(session.get("planLockActive") and not session.get("planApproved"))
    locked = bool(breaker_locked or plan_locked)
    lock_desc = warning or "正常"
    if breaker_locked:
        lock_desc = "熔断锁定（待弹窗确认或手动解锁）"
    elif plan_locked:
        lock_desc = "Plan 待审批锁"

    # 优先读取会话级累计测试状态，兼容旧版本仅有单轮字段的会话文件
    has_session_test = bool(str(session.get("sessionLastTestCmd") or "").strip()) or isinstance(
        session.get("sessionLastTestPassed"), bool
    )
    if has_session_test:
        last_test_passed = session.get("sessionLastTestPassed")
        last_test_cmd = str(session.get("sessionLastTestCmd") or "").strip()
        dirty = bool(session.get("sessionDirtySinceLastTest"))
    else:
        last_test_passed = session.get("lastTestPassed")
        last_test_cmd = str(session.get("lastTestCmd") or "").strip()
        dirty = bool(session.get("dirtySinceLastTest") or session.get("sessionDirtySinceLastTest"))

    passed_line = failed_line = "无"
    if last_test_passed is True:
        passed_line = f"`{last_test_cmd}`（通过）" if last_test_cmd else "最近测试通过"
        untested_line = "存在测试通过后的新增源码修改，交付前需重跑校验" if dirty else "无"
    elif last_test_passed is False:
        failed_line = f"`{last_test_cmd}`（最近一次失败）" if last_test_cmd else "最近一次校验失败"
        untested_line = "无"
    else:
        untested_line = "本会话尚未记录到真实测试命令执行"

    all_audits = read_audit(data_dir=resolved_dir, limit=MAX_AUDIT_LINES)
    sess_audits = [
        rec for rec in all_audits if rec.get("conversationId") == session["conversationId"]
    ][:5]

    verified = bool(session["checks"] or session["requiredChecks"])
    if verified:
        last_test_passed = verdict(session)
    approval = "本会话记录了计划批准" if session["planApproved"] else "未记录计划批准"
    project_name = safe_project_label(session.get("projectName", ""))
    lines = [
        f"# Session Handoff（{session['conversationId']}）", "",
        "## 1. 目标与已批准计划", f"- {approval}。具体目标与计划内容待补充。", "",
        "## 2. 当前进度",
        *( [f"- 项目：`{project_name}`"] if project_name else [] ),
        f"- 状态：{lock_desc} · 自动重试 {session['retryCount']} 次 · 连续失败 {session['consecutiveCmdFailures']} 次",
        f"- 源码版本 r{session['revision']} · 最近路由 {session['lastRoute'] or '未记录'}", "",
        f"## 3. 已修改文件（{len(edited_files)} 个）",
    ]
    lines += [f"  - `{fpath}`" for fpath in shown_files]
    if session["hasHiddenEdits"]:
        lines.append("  - 部分修改的路径已隐藏，仍计入源码版本和验收。")
    elif not shown_files:
        lines.append("  - 暂无记录")
    if len(edited_files) > len(shown_files):
        lines.append(f"  - … 其余 {len(edited_files) - len(shown_files)} 个文件已省略")

    lines.extend(["", "## 4. 已确认的重要决策", "- 待补充，插件不保存原始对话。", "",
                  "## 5. 测试与验收结果"])
    if verified:
        lines.append(report(session))
    else:
        lines.extend([f"- **Passed** {passed_line}", f"- **Failed** {failed_line}",
                      f"- **Untested** {untested_line}"])
    lines.extend(["", "## 6. 未解决问题与近期审计"])
    if warning and lock_desc != warning:
        lines.append(f"- {warning}。")
    lines += [
        f"- [{rec.get('ts') or ''}] `{rec.get('event') or ''}/{rec.get('action') or ''}`: {rec.get('reason') or ''}"
        for rec in sess_audits
    ] or ["- 本会话暂无拦截或熔断事件"]
    lines += ["", "## 7. 新会话首步指令", "- " + next_step(session), ""]

    return {
        "conversationId": session["conversationId"],
        "projectName": project_name,
        "found": found,
        "recovered": session["stateRecovered"],
        "editedCount": len(edited_files),
        "lastTestPassed": last_test_passed,
        "locked": locked,
        "markdown": "\n".join(lines),
    }
