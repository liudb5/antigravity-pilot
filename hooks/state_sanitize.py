"""AGY Pilot 会话状态净化与历史版本迁移模块（从 hooks.state 拆分，按需加载）。"""

from __future__ import annotations

import re
from typing import Any

from core.redaction import command_label, redact, safe_path, safe_project_label
from core.verification import (
    DEFAULT_EVIDENCE_STATS,
    FLOOR_KINDS,
    MAX_CHAIN_PASSES,
    MAX_CLAIMED_STEPS,
    MAX_EVIDENCE_FLOOR,
    MAX_EVIDENCE_LOG,
    MAX_PENDING_RECONCILES,
    MAX_REVISION_STEPS,
    STATES,
    clear_pending_meta,
    compact_blind_review,
    normalize_artifact_digest,
    normalize_release_commit,
    sanitize_check_scope,
)
from hooks.state import (
    DEFAULT_HOST_PAYLOAD_STATS,
    DEFAULT_RUNTIME_METRICS,
    MAX_CANCELLED_ENTRIES,
    MAX_PENDING_PLAIN,
    MAX_PLAIN_CALL_ORDER,
    MAX_PRIOR_OUTCOMES,
    MAX_PRIOR_TURNS,
    MAX_WORKTREE_LATENCY_SAMPLES,
    SESSION_ADVICE_TURN_LIMIT,
    _DEFAULT_SESSION_ADVICE,
)


def _lazy_compact_snapshot(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.worktree import compact_snapshot  # noqa: PLC0415

    return compact_snapshot(raw)


def _lazy_sanitize_diagnostics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.diagnostics import sanitize_diagnostics  # noqa: PLC0415

    return sanitize_diagnostics(raw)


def _lazy_sanitize_diagnostic_history(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        return []
    from core.diagnostics import sanitize_diagnostic_history  # noqa: PLC0415

    return sanitize_diagnostic_history(raw)


def _lazy_sanitize_execution_receipts(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        return []
    from core.execution_receipt import sanitize_execution_receipts  # noqa: PLC0415

    return sanitize_execution_receipts(raw)


def _lazy_sanitize_dispatch_ledger(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_dispatch_ledger  # noqa: PLC0415

    return sanitize_dispatch_ledger(raw)


def _lazy_sanitize_reuse_advice(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_reuse_advice  # noqa: PLC0415

    return sanitize_reuse_advice(raw)


def _lazy_sanitize_build_identity(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_build_identity  # noqa: PLC0415

    return sanitize_build_identity(raw)


def _lazy_sanitize_receipt_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    from core.execution_receipt import sanitize_receipt_summary  # noqa: PLC0415

    return sanitize_receipt_summary(raw)



def _sanitize_state(session: dict) -> None:
    raw_advice = session.get("sessionAdvice")
    advice = _DEFAULT_SESSION_ADVICE.copy()
    if isinstance(raw_advice, dict):
        for field, allowed in (
            ("intent", ("continue", "new", "stage", "general")),
            ("phase", ("running", "idle", "blocked")),
        ):
            value = raw_advice.get(field)
            if isinstance(value, str) and value in allowed:
                advice[field] = value
        for field, maximum in (
            ("turns", SESSION_ADVICE_TURN_LIMIT),
            ("lastLongNoticeTurn", SESSION_ADVICE_TURN_LIMIT),
            ("compactStep", 2**31 - 1),
        ):
            value = raw_advice.get(field)
            if type(value) is int and 0 <= value <= maximum:
                advice[field] = value
        advice["lastLongNoticeTurn"] = min(advice["lastLongNoticeTurn"], advice["turns"])
    session["sessionAdvice"] = advice
    launch_turn = session.get("sessionLaunchTurn")
    if not isinstance(launch_turn, str) or not re.fullmatch(r"[0-9a-f]{32}", launch_turn):
        if launch_turn != "":
            session["stateRecovered"] = True
        session["sessionLaunchTurn"] = ""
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
    for flag in ("learnSuggested", "hadTurnFailureRecovery"):
        session[flag] = session[flag] if isinstance(session.get(flag), bool) else False
    _sanitize_release_fields(session)


def _sanitize_release_binding_dict(raw: Any, *, include_evidence_meta: bool) -> dict[str, Any]:
    """清洗 releaseTarget / releaseEvidence：仅落盘脱敏完整提交哈希或 SHA-256 摘要，非法值绝不留原文。"""
    if not isinstance(raw, dict) or not raw:
        return {}
    clean: dict[str, Any] = {}
    invalid = bool(raw.get("invalidBinding") is True)
    if include_evidence_meta:
        st = raw.get("status")
        if isinstance(st, str) and st in ("passed", "failed", "unknown"):
            clean["status"] = st
        src = raw.get("source")
        if isinstance(src, str) and src.strip():
            safe_src = re.sub(r"[^a-zA-Z0-9_.:/-]+", "_", src.strip())[:48]
            if safe_src:
                clean["source"] = safe_src
        checked_at = raw.get("checkedAt")
        if type(checked_at) is int and checked_at >= 0:
            clean["checkedAt"] = checked_at
        if raw.get("staleByInputs") is True:
            clean["staleByInputs"] = True
    rev = raw.get("revision")
    if type(rev) is int and rev >= 0:
        clean["revision"] = rev
    raw_commit = raw.get("commit")
    if raw_commit is not None and not (isinstance(raw_commit, str) and not raw_commit.strip()):
        norm_commit = normalize_release_commit(raw_commit)
        if norm_commit:
            clean["commit"] = norm_commit
        else:
            invalid = True
    raw_artifact = raw.get("artifactDigest")
    if raw_artifact is not None and not (isinstance(raw_artifact, str) and not raw_artifact.strip()):
        norm_artifact = normalize_artifact_digest(raw_artifact)
        if norm_artifact:
            clean["artifactDigest"] = norm_artifact
        else:
            invalid = True
    if invalid:
        clean["invalidBinding"] = True
    return clean


def _sanitize_release_fields(session: dict[str, Any]) -> None:
    raw_rel_in = session.get("releaseInputsChanged")
    if isinstance(raw_rel_in, list):
        session["releaseInputsChanged"] = [
            str(x).strip()[:80] for x in raw_rel_in if isinstance(x, str) and x.strip() and safe_path(x)
        ][-32:]
    else:
        session["releaseInputsChanged"] = []
    session["releaseTarget"] = _sanitize_release_binding_dict(
        session.get("releaseTarget"),
        include_evidence_meta=False,
    )
    session["releaseEvidence"] = _sanitize_release_binding_dict(
        session.get("releaseEvidence"),
        include_evidence_meta=True,
    )


def _copy_opt_int(src: dict[str, Any], dst: dict[str, Any], key: str, session: dict[str, Any]) -> None:
    """按原语义校验并复制可选整型字段，非法类型仅标记 stateRecovered。"""
    if key not in src:
        return
    if type(src[key]) is int:
        dst[key] = src[key]
    else:
        session["stateRecovered"] = True


def _copy_opt_pos_sub(src: dict[str, Any], dst: dict[str, Any], session: dict[str, Any]) -> None:
    """按原语义校验并复制可选非负 sub 序号（仅 > 0 时写入），非法类型或负值标记 stateRecovered。"""
    if "sub" not in src:
        return
    val = src["sub"]
    if type(val) is int and val >= 0:
        if val > 0:
            dst["sub"] = val
    else:
        session["stateRecovered"] = True


def _copy_opt_true_bool(src: dict[str, Any], dst: dict[str, Any], key: str, session: dict[str, Any]) -> None:
    """按原语义校验并复制可选布尔标志（仅 True 时写入），非 bool 标记 stateRecovered。"""
    if key not in src:
        return
    val = src[key]
    if type(val) is bool:
        if val:
            dst[key] = True
    else:
        session["stateRecovered"] = True


def _copy_opt_nonempty_str(
    src: dict[str, Any], dst: dict[str, Any], key: str, limit: int, session: dict[str, Any]
) -> None:
    """按原语义校验并截断复制可选非空字符串（空串或非字符串均标记 stateRecovered）。"""
    if key not in src:
        return
    val = src[key]
    if isinstance(val, str) and val:
        dst[key] = val[:limit]
    else:
        session["stateRecovered"] = True


def _copy_opt_bounded_str(
    src: dict[str, Any], dst: dict[str, Any], key: str, limit: int, session: dict[str, Any]
) -> None:
    """按原语义校验长度受限的可选字符串（空串忽略，超长或非字符串标记 stateRecovered）。"""
    if key not in src:
        return
    val = src[key]
    if isinstance(val, str) and len(val) <= limit:
        if val:
            dst[key] = val
    else:
        session["stateRecovered"] = True


def _sanitize_checks(session: dict[str, Any]) -> None:
    """净化检查项字典及其延迟对账可选元数据。"""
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
                            "pendingLaunchFloor", "pendingSeq", "seq", "sub", "step", "startStep", "treeCheckedAt", "checkedAt"):
                if int_key in check and (type(check[int_key]) is not int or (int_key in ("sub", "treeCheckedAt", "checkedAt") and check[int_key] < 0)):
                    del check[int_key]
            for str_key in ("pendingCallId", "pendingCmdHash", "source", "reason", "treeDigest", "treeScope", "treeStatus", "semKey"):
                if str_key in check and not isinstance(check[str_key], str):
                    del check[str_key]
            if "checkScope" in check:
                clean_sc = sanitize_check_scope(check.get("checkScope"))
                if clean_sc:
                    check["checkScope"] = clean_sc
                else:
                    del check["checkScope"]
            if "unverifiedLaunch" in check and check["unverifiedLaunch"] is not True:
                del check["unverifiedLaunch"]
                session["stateRecovered"] = True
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


def _sanitize_call_ledgers(session: dict[str, Any]) -> None:
    """净化 calls、settledCalls 与 chainPasses 三个调用级台账。"""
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
                _copy_opt_int(v, entry, "step", session)
                _copy_opt_int(v, entry, "startStep", session)
                _copy_opt_bounded_str(v, entry, "cmdHash", 64, session)
                _copy_opt_bounded_str(v, entry, "dirFp", 64, session)
                _copy_opt_bounded_str(v, entry, "planId", 32, session)
                _copy_opt_true_bool(v, entry, "planBound", session)
                _copy_opt_true_bool(v, entry, "anon", session)
                _copy_opt_true_bool(v, entry, "unverifiedRev", session)
                _copy_opt_true_bool(v, entry, "unverifiedLaunch", session)
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(v, entry, session)
                if "startTree" in v:
                    clean_st = _lazy_compact_snapshot(v["startTree"])
                    if clean_st:
                        entry["startTree"] = clean_st
                if "buildIdentity" in v:
                    clean_bi = _lazy_sanitize_build_identity(v["buildIdentity"])
                    if clean_bi:
                        entry["buildIdentity"] = clean_bi
                if "txPos" in v:
                    clean_tp = _clean_tx_pos(v["txPos"])
                    if clean_tp:
                        entry["txPos"] = clean_tp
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
                _copy_opt_int(v, entry, "step", session)
                _copy_opt_int(v, entry, "startStep", session)
                _copy_opt_true_bool(v, entry, "anon", session)
                _copy_opt_true_bool(v, entry, "unverifiedLaunch", session)
                _copy_opt_bounded_str(v, entry, "dirFp", 64, session)
                _copy_opt_bounded_str(v, entry, "cmdHash", 64, session)
                if "fromAnon" in v:
                    if type(v["fromAnon"]) is bool:
                        entry["fromAnon"] = v["fromAnon"]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(v, entry, session)
                if "txPos" in v:
                    clean_tp = _clean_tx_pos(v.get("txPos"))
                    if clean_tp:
                        entry["txPos"] = clean_tp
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
                _copy_opt_pos_sub(v, cp_item, session)
                clean_chain_passes[k] = cp_item
            else:
                session["stateRecovered"] = True
        session["chainPasses"] = clean_chain_passes
    else:
        session["chainPasses"] = {}
        session["stateRecovered"] = True


def _sanitize_cancelled_and_turn_records(session: dict[str, Any], data: dict[str, Any]) -> None:
    """净化计数器、取消记录迁移池、轮次边界、普通调用序与项目锚点字段。"""
    for counter_key in (
        "pendingQueueOverflows",
        "callsOverflows",
        "turnPendingSeq",
        "turnPendingEditSeq",
        "editSeq",
    ):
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
    for list_key, cap in (("evictedCalls", 64), ("cancelledCalls", 256)):
        raw_ids = session.get(list_key)
        if isinstance(raw_ids, list):
            clean_ids = [k for k in raw_ids if isinstance(k, str) and k and len(k) <= 64]
            if len(clean_ids) != len(raw_ids):
                session["stateRecovered"] = True
            session[list_key] = clean_ids[-cap:]
        else:
            session[list_key] = []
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
                _copy_opt_int(pv, p_ent, "step", session)
                _copy_opt_nonempty_str(pv, p_ent, "cmdHash", 64, session)
                _copy_opt_true_bool(pv, p_ent, "anon", session)
                if "txPos" in pv:
                    clean_tp = _clean_tx_pos(pv.get("txPos"))
                    if clean_tp:
                        p_ent["txPos"] = clean_tp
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


def _sanitize_stats_and_runtime_fields(session: dict[str, Any]) -> None:
    """净化统计、盲审、运行指标、Stop 摘要、范围配置、发布绑定与断言退化事件。"""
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
    raw_ev_stats = session.get("evidenceStats")
    if isinstance(raw_ev_stats, dict):
        clean_ev_stats: dict[str, int] = {}
        for stat_key, stat_default in DEFAULT_EVIDENCE_STATS.items():
            stat_val = raw_ev_stats.get(stat_key, stat_default)
            if type(stat_val) is int and stat_val >= 0:
                clean_ev_stats[stat_key] = stat_val
            else:
                clean_ev_stats[stat_key] = stat_default
        session["evidenceStats"] = clean_ev_stats
    else:
        session["evidenceStats"] = DEFAULT_EVIDENCE_STATS.copy()
    session["worktree"] = _lazy_compact_snapshot(session.get("worktree"))
    session["diagnostics"] = _lazy_sanitize_diagnostics(session.get("diagnostics"))
    session["diagnosticHistory"] = _lazy_sanitize_diagnostic_history(session.get("diagnosticHistory"))
    session["executionReceipts"] = _lazy_sanitize_execution_receipts(session.get("executionReceipts"))
    session["dispatchLedger"] = _lazy_sanitize_dispatch_ledger(session.get("dispatchLedger"))
    session["reuseAdvice"] = _lazy_sanitize_reuse_advice(session.get("reuseAdvice"))
    session["buildIdentity"] = _lazy_sanitize_build_identity(session.get("buildIdentity"))
    session["blindReview"] = compact_blind_review(session.get("blindReview"))
    if type(session.get("reviewSeq")) is not int or session["reviewSeq"] < 0:
        session["reviewSeq"] = 0
    pr_step = session.get("pauseRetriesStep")
    if pr_step is not None and (type(pr_step) is not int or pr_step < 0):
        session["pauseRetriesStep"] = None
        session["stateRecovered"] = True
    pr_seq = session.get("pauseRetriesSeq")
    if type(pr_seq) is not int or pr_seq < 0:
        session["pauseRetriesSeq"] = 0
        session["stateRecovered"] = True
    raw_pbr = session.get("pendingBlindReviews")
    if isinstance(raw_pbr, dict):
        clean_pbr: dict[str, dict[str, Any]] = {}
        for pk, pv in list(raw_pbr.items())[-32:]:
            if (
                isinstance(pk, str) and pk and isinstance(pv, dict)
                and type(pv.get("seq")) is int and pv["seq"] > 0
                and type(pv.get("revision")) is int and pv["revision"] >= 0
            ):
                pbr_entry: dict[str, Any] = {
                    "seq": pv["seq"],
                    "planId": str(pv.get("planId") or "")[:32],
                    "revision": pv["revision"],
                    "targetDigest": str(pv.get("targetDigest") or "")[:32],
                    "purpose": str(pv.get("purpose") or "unknown")[:32],
                    "agentType": str(pv.get("agentType") or "")[:32],
                    "hasId": bool(pv.get("hasId", False)),
                    "taskFp": str(pv.get("taskFp") or "")[:32],
                }
                st_snap = _lazy_compact_snapshot(pv.get("startTree"))
                if st_snap:
                    pbr_entry["startTree"] = st_snap
                sub_id = pv.get("subagentId")
                if isinstance(sub_id, str) and sub_id.strip():
                    pbr_entry["subagentId"] = sub_id.strip()[:128]
                if pv.get("launched") is True:
                    pbr_entry["launched"] = True
                l_step = pv.get("launchStep")
                if type(l_step) is int and l_step >= 0:
                    pbr_entry["launchStep"] = l_step
                if pv.get("postSeen") is True:
                    pbr_entry["postSeen"] = True
                p_step = pv.get("postStep")
                if type(p_step) is int and p_step >= 0:
                    pbr_entry["postStep"] = p_step
                raw_cid = pv.get("callId")
                if isinstance(raw_cid, str) and raw_cid.strip():
                    pbr_entry["callId"] = raw_cid.strip()[:128]
                clean_pbr[pk[:64]] = pbr_entry
        session["pendingBlindReviews"] = clean_pbr
    else:
        session["pendingBlindReviews"] = {}
    if type(session.get("planSeq")) is not int or session["planSeq"] < 0:
        session["planSeq"] = 0
    if not isinstance(session.get("planId"), str):
        session["planId"] = ""
    else:
        session["planId"] = session["planId"][:32]
    raw_auth_scopes = session.get("authorizedDelegationScopes")
    if isinstance(raw_auth_scopes, list):
        session["authorizedDelegationScopes"] = [
            s[:64] for s in raw_auth_scopes if isinstance(s, str) and s
        ][-32:]
    else:
        session["authorizedDelegationScopes"] = []
    raw_pend_scopes = session.get("pendingDelegationScopes")
    if isinstance(raw_pend_scopes, dict):
        session["pendingDelegationScopes"] = {
            str(k)[:64]: str(v)[:64]
            for k, v in list(raw_pend_scopes.items())[-16:]
            if isinstance(k, str) and k and isinstance(v, str) and v
        }
    else:
        session["pendingDelegationScopes"] = {}
    raw_rm = session.get("runtimeMetrics")
    clean_rm = DEFAULT_RUNTIME_METRICS.copy()
    clean_rm["worktreeSamplesMs"] = []
    if isinstance(raw_rm, dict):
        for rm_key, rm_def in DEFAULT_RUNTIME_METRICS.items():
            val = raw_rm.get(rm_key, rm_def)
            if rm_key == "worktreeSamplesMs":
                if isinstance(val, list):
                    clean_rm[rm_key] = [x for x in val if type(x) is int and x >= 0][-MAX_WORKTREE_LATENCY_SAMPLES:]
            elif rm_key == "tokensObserved":
                if val is None or (type(val) is int and val >= 0):
                    clean_rm[rm_key] = val
            elif type(val) is int and val >= 0:
                clean_rm[rm_key] = val
    session["runtimeMetrics"] = clean_rm
    for sig_key in ("lastCheckRunSig", "lastStopEvidenceSig"):
        if not isinstance(session.get(sig_key), str):
            session[sig_key] = ""
        else:
            session[sig_key] = session[sig_key][:32]
    for int_k in ("consecutiveNoopRuns", "turnTokensObserved", "turnSubagentCount"):
        if type(session.get(int_k)) is not int or session[int_k] < 0:
            session[int_k] = 0
    raw_stop_sum = session.get("stopSummary")
    if isinstance(raw_stop_sum, dict) and raw_stop_sum:
        clean_ss: dict[str, Any] = {
            "reason": str(raw_stop_sum.get("reason") or "")[:48],
            "nextStep": redact(str(raw_stop_sum.get("nextStep") or ""))[:160],
        }
        raw_att = raw_stop_sum.get("attempted")
        if isinstance(raw_att, dict):
            clean_ss["attempted"] = {
                str(k)[:32]: int(v)
                for k, v in raw_att.items()
                if isinstance(k, str) and type(v) is int and v >= 0
            }
        raw_gaps = raw_stop_sum.get("remainingGaps")
        if isinstance(raw_gaps, list):
            clean_ss["remainingGaps"] = [redact(str(g))[:120] for g in raw_gaps[:8] if isinstance(g, str) and g]
        clean_rs = _lazy_sanitize_receipt_summary(raw_stop_sum.get("receiptSummary"))
        if clean_rs:
            clean_ss["receiptSummary"] = clean_rs
        session["stopSummary"] = clean_ss
    else:
        session["stopSummary"] = {}
    raw_sc_cfg = session.get("scopeConfig")
    if isinstance(raw_sc_cfg, dict):
        clean_sc: dict[str, Any] = {}
        for sk in ("devMode", "devSource", "deliverySource", "releaseSource"):
            if isinstance(raw_sc_cfg.get(sk), str):
                clean_sc[sk] = raw_sc_cfg[sk][:48]
        raw_dlv = raw_sc_cfg.get("deliveryChecks")
        if isinstance(raw_dlv, dict):
            clean_dlv: dict[str, dict[str, Any]] = {}
            for dk, dv in list(raw_dlv.items())[:32]:
                if isinstance(dk, str) and dk and isinstance(dv, dict):
                    clean_dlv[dk[:64]] = {
                        "tag": str(dv.get("tag") or "")[:48],
                        "label": command_label(str(dv.get("label") or ""))[:120],
                        "semKey": str(dv.get("semKey") or "")[:32],
                        "authorized": bool(dv.get("authorized", True)),
                    }
            clean_sc["deliveryChecks"] = clean_dlv
        raw_req_sem = raw_sc_cfg.get("requiredSemKeys")
        if isinstance(raw_req_sem, dict):
            clean_sc["requiredSemKeys"] = {
                str(rk)[:64]: str(sv)[:32]
                for rk, sv in list(raw_req_sem.items())[:32]
                if isinstance(rk, str) and rk and isinstance(sv, str) and sv
            }
        if isinstance(raw_sc_cfg.get("postPlanBlindReview"), bool):
            clean_sc["postPlanBlindReview"] = raw_sc_cfg["postPlanBlindReview"]
        raw_br_src = raw_sc_cfg.get("postPlanBlindReviewSource")
        if raw_br_src in ("workspace", "global", "default"):
            clean_sc["postPlanBlindReviewSource"] = raw_br_src
        session["scopeConfig"] = clean_sc
    else:
        session["scopeConfig"] = {}
    _sanitize_release_fields(session)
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



_QUEUE_INT_FIELDS = ("step", "startStep", "minStep", "launchFloor")
_QUEUE_STR_FIELDS = {"callId": 128, "cmdHash": 64, "eventKey": 64, "dirFp": 64, "semKey": 32}


def _clean_tx_pos(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {
        k: raw[k]
        for k in ("fileDev", "fileIno", "fileSize", "offset")
        if type(raw.get(k)) is int and raw[k] >= 0
    }


def _clean_members(raw: Any) -> list[list[str]] | None:
    if isinstance(raw, list) and raw and all(
        isinstance(m, list) and len(m) == 2 and isinstance(m[0], str) and isinstance(m[1], str) for m in raw
    ):
        return [[m[0], command_label(m[1])] for m in raw]
    return None


def _sanitize_pending_reconciles(session: dict[str, Any]) -> None:
    """净化待对账检查队列、迁移旧版检查项上的 pending* 定位并净化已认领步号。"""
    queue: list[dict[str, Any]] = []
    for raw in session.get("pendingReconciles") or []:
        if not (isinstance(raw, dict) and type(raw.get("seq")) is int and type(raw.get("revision")) is int
                and isinstance(raw.get("key"), str) and raw["key"]):
            session["stateRecovered"] = True
            continue
        item: dict[str, Any] = {"seq": raw["seq"], "revision": raw["revision"], "key": raw["key"],
                                "label": command_label(str(raw.get("label") or ""))}
        for field in _QUEUE_INT_FIELDS:
            _copy_opt_int(raw, item, field, session)
        for field, limit in _QUEUE_STR_FIELDS.items():
            _copy_opt_nonempty_str(raw, item, field, limit, session)
        _copy_opt_bounded_str(raw, item, "planId", 32, session)
        if "members" in raw:
            members = _clean_members(raw.get("members"))
            if members:
                item["members"] = members
            else:
                session["stateRecovered"] = True
        _copy_opt_true_bool(raw, item, "unverifiedLaunch", session)
        _copy_opt_true_bool(raw, item, "planBound", session)
        _copy_opt_pos_sub(raw, item, session)
        if "startTree" in raw:
            clean_st = _lazy_compact_snapshot(raw.get("startTree"))
            if clean_st:
                item["startTree"] = clean_st
        if "buildIdentity" in raw:
            clean_bi = _lazy_sanitize_build_identity(raw.get("buildIdentity"))
            if clean_bi:
                item["buildIdentity"] = clean_bi
        if "txPos" in raw:
            clean_tp = _clean_tx_pos(raw.get("txPos"))
            if clean_tp:
                item["txPos"] = clean_tp
        if "checkScope" in raw:
            clean_qsc = sanitize_check_scope(raw.get("checkScope"))
            if clean_qsc:
                item["checkScope"] = clean_qsc
        if "memberScopes" in raw and isinstance(raw.get("memberScopes"), dict):
            clean_ms: dict[str, dict[str, Any]] = {}
            for mk, mv in list(raw["memberScopes"].items())[:32]:
                if isinstance(mk, str) and mk:
                    cm = sanitize_check_scope(mv)
                    if cm:
                        clean_ms[mk[:64]] = cm
            if clean_ms:
                item["memberScopes"] = clean_ms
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


def _sanitize_outcome_histories(session: dict[str, Any]) -> None:
    """净化 outcomeLog、priorTurnOutcomes、priorTurns 与 pendingPlainOutcomes。"""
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
                _copy_opt_int(rec, item_out, "step", session)
                _copy_opt_int(rec, item_out, "startStep", session)
                _copy_opt_nonempty_str(rec, item_out, "ekey", 64, session)
                _copy_opt_nonempty_str(rec, item_out, "cmdHash", 64, session)
                _copy_opt_true_bool(rec, item_out, "anon", session)
                _copy_opt_true_bool(rec, item_out, "unverifiedLaunch", session)
                _copy_opt_bounded_str(rec, item_out, "dirFp", 64, session)
                _copy_opt_pos_sub(rec, item_out, session)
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
                _copy_opt_int(rec, p_item, "startStep", session)
                if has_cid:
                    p_item["callId"] = cid_val
                _copy_opt_nonempty_str(rec, p_item, "eventKey", 64, session)
                _copy_opt_nonempty_str(rec, p_item, "cmdHash", 64, session)
                _copy_opt_true_bool(rec, p_item, "unverifiedLaunch", session)
                if "txPos" in rec:
                    clean_tp = _clean_tx_pos(rec.get("txPos"))
                    if clean_tp:
                        p_item["txPos"] = clean_tp
                clean_plain.append(p_item)
            else:
                session["stateRecovered"] = True
        clean_plain.sort(key=lambda it: it["seq"])
        session["pendingPlainOutcomes"] = clean_plain[-MAX_PENDING_PLAIN:]
    else:
        session["pendingPlainOutcomes"] = []
        session["stateRecovered"] = True


def _sanitize_evidence_ledgers(session: dict[str, Any]) -> None:
    """净化 evidenceLog、evidenceFloor 与 revisionSteps/revisionEditSteps。"""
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
        _copy_opt_nonempty_str(rec, ev_item, "ekey", 64, session)
        _copy_opt_int(rec, ev_item, "step", session)
        _copy_opt_true_bool(rec, ev_item, "anon", session)
        _copy_opt_true_bool(rec, ev_item, "unverifiedLaunch", session)
        _copy_opt_pos_sub(rec, ev_item, session)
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
                _copy_opt_nonempty_str(fv, fl_item, "ekey", 64, session)
                _copy_opt_int(fv, fl_item, "step", session)
                _copy_opt_true_bool(fv, fl_item, "anon", session)
                if "members" in fv:
                    raw_fm = fv["members"]
                    if isinstance(raw_fm, list) and all(isinstance(mk, str) and mk for mk in raw_fm):
                        if raw_fm:
                            fl_item["members"] = [mk[:64] for mk in raw_fm[:32]]
                    else:
                        session["stateRecovered"] = True
                _copy_opt_pos_sub(fv, fl_item, session)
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


def _sanitize_pending_queue(session: dict[str, Any]) -> None:
    """净化调用级待对账队列、历史结果栈与证据账本，并迁移旧版检查项上的 pending* 定位。"""
    _sanitize_pending_reconciles(session)
    _sanitize_outcome_histories(session)
    _sanitize_evidence_ledgers(session)

