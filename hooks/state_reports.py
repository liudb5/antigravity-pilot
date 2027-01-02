"""AGY Pilot 验收报告、回执摘要与 Markdown 交接卡渲染模块（按需懒加载）。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.redaction import safe_path, safe_project_label
from core.verification import blind_review_status, scope_summary, snapshot, verdict
from hooks import state as _state
from hooks.config import load_config, resolve_data_dir


def _lazy_build_revision_diagnostics(session: dict[str, Any]) -> dict[str, Any]:
    from core.diagnostics import build_revision_diagnostics  # noqa: PLC0415

    return build_revision_diagnostics(session)



def _export_target(conv_id: str | None, directory: Path) -> tuple[dict, bool, str]:
    """默认导出选择最新有效会话。显式目标即使损坏也不切换到其他会话。"""
    if not conv_id:
        recent = _state.list_recent_sessions(directory, 1)
        if not recent:
            return _state._new_session("none"), False, "无可用的本地会话记录"
        session = recent[0]
    else:
        safe_id = _state.sanitize_conv_id(conv_id)
        try:
            session, status = _state._load(_state._session_path(directory, safe_id), safe_id)
        except OSError:
            return _state._new_session(safe_id), False, "无法读取指定会话"
        if status == "missing":
            return session, False, "未找到对应的本地会话记录"
        if status == "damaged":
            _state._downgrade_damaged(session)
            return session, True, "会话状态损坏，请核对恢复的记录并重新验证"
        _state._reconcile_readonly(session)
    return session, True, "此会话曾出现状态损坏，需人工核对" if session["stateRecovered"] else ""



def build_receipt_summary(session: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stop / CLI / 面板 / 交接卡四端共用的唯一回执与构建身份摘要真源。"""
    from core.execution_receipt import (  # noqa: PLC0415
        WAIT_LIMIT_STOP_REASONS,
        classify_receipt_state,
        compute_build_identity,
        compute_runtime_identity,
        sanitize_build_identity,
        sanitize_dispatch_ledger,
        sanitize_execution_receipts,
        sanitize_reuse_advice,
        should_redispatch_execution,
    )

    receipts = sanitize_execution_receipts(session.get("executionReceipts"))
    ledger = sanitize_dispatch_ledger(session.get("dispatchLedger"))
    dispatches = sorted(ledger.values(), key=lambda d: int(d.get("seq") or 0))
    stop_sum = session.get("stopSummary") if isinstance(session.get("stopSummary"), dict) else {}
    wait_exhausted = bool(
        str(stop_sum.get("reason") or "") in WAIT_LIMIT_STOP_REASONS
        or any(bool(r.get("waitExhausted")) for r in receipts)
    )
    active_cnt = sum(1 for d in dispatches if d.get("active") is True)
    unknown_cnt = sum(1 for d in dispatches if str(d.get("receiptState") or "") == "unknown")
    conflict_cnt = sum(1 for d in dispatches if d.get("conflict") is True) + sum(
        1 for r in receipts if r.get("conflict") is True
    )
    cancelled_cnt = sum(1 for d in dispatches if d.get("cancelled") is True) + sum(
        1 for r in receipts if r.get("cancelled") is True
    )
    query_only_cnt = sum(1 for r in receipts if r.get("queryOnly") is True)
    window_gap = bool(
        session.get("evidenceTruncated")
        or session.get("checksOverflow")
        or session.get("cancelledCheckOverflow")
        or int(session.get("pendingQueueOverflows") or 0) > 0
        or int(session.get("callsOverflows") or 0) > 0
    )
    v = verdict(session)
    br = blind_review_status(session, config)
    br_status = str(br.get("status") or "not_applicable")
    br_unresolved = int(br.get("unresolvedCount") or 0)
    br_issue = br_status in ("blocked", "failed", "needs_human_review", "stale") or br_unresolved > 0
    br_required = br_status != "not_applicable"
    br_passed = (not br_required) or (
        br_status == "passed" and br_unresolved == 0 and bool(session.get("postPlanReviewDone"))
    )
    cur_rev = int(session.get("revision") or 0)
    cur_plan = str(session.get("planId") or "")
    cur_dispatches = [
        d
        for d in dispatches
        if int(d.get("revision") or 0) == cur_rev
        and (not cur_plan or not str(d.get("planId") or "") or str(d.get("planId") or "") == cur_plan)
    ]
    cur_receipts = [
        r
        for r in receipts
        if int(r.get("revision") or 0) == cur_rev
        and (not cur_plan or str(r.get("planId") or "") == cur_plan)
    ]
    cur_wait_exhausted = bool(
        str(stop_sum.get("reason") or "") in WAIT_LIMIT_STOP_REASONS
        or any(bool(r.get("waitExhausted")) for r in cur_receipts)
    )
    cur_active_cnt = sum(1 for d in cur_dispatches if d.get("active") is True)
    cur_unknown_cnt = sum(1 for d in cur_dispatches if str(d.get("receiptState") or "") == "unknown")
    cur_conflict_cnt = sum(1 for d in cur_dispatches if d.get("conflict") is True) + sum(
        1 for r in cur_receipts if r.get("conflict") is True
    )
    cur_cancelled_cnt = sum(1 for d in cur_dispatches if d.get("cancelled") is True) + sum(
        1 for r in cur_receipts if r.get("cancelled") is True
    )
    has_dispatch_issue = any(
        str(d.get("receiptState") or "") in ("reconciled_with_issue", "unknown")
        or d.get("conflict") is True
        or d.get("cancelled") is True
        for d in cur_dispatches
    )
    # 同一当前修订+计划内：同命令（含参数摘要）若后续已有干净 passed/0，则较早的 failed/unknown/midRunInputChanged 视为已解决
    ordered_cur = sorted(
        enumerate(cur_receipts),
        key=lambda pair: (int(pair[1].get("seq") or 0), pair[0]),
    )
    last_clean_order: dict[tuple[str, str], int] = {}
    for ord_idx, (_, r_item) in enumerate(ordered_cur):
        r_res = r_item.get("result") if isinstance(r_item.get("result"), dict) else {}
        is_clean_pass = bool(
            r_res.get("status") == "passed"
            and r_res.get("exitCode") == 0
            and not r_item.get("conflict")
            and not r_item.get("cancelled")
            and not r_item.get("midRunInputChanged")
            and not r_item.get("waitExhausted")
            and not r_item.get("logTruncated")
            and not r_item.get("queryOnly")
            and not (r_item.get("evidenceGaps") or [])
        )
        if is_clean_pass:
            ck = (str(r_item.get("command") or ""), str(r_item.get("commandArgsDigest") or ""))
            last_clean_order[ck] = ord_idx
    has_cur_receipt_issue = False
    for ord_idx, (_, r_item) in enumerate(ordered_cur):
        if r_item.get("conflict") is True or r_item.get("cancelled") is True or r_item.get("waitExhausted") is True:
            has_cur_receipt_issue = True
            break
        r_status = str((r_item.get("result") or {}).get("status") or "unknown")
        if r_item.get("midRunInputChanged") is True or r_status in ("failed", "unknown"):
            ck = (str(r_item.get("command") or ""), str(r_item.get("commandArgsDigest") or ""))
            if last_clean_order.get(ck, -1) <= ord_idx:
                has_cur_receipt_issue = True
                break
    has_cur_passed_receipt = any(
        (r.get("result") or {}).get("status") == "passed"
        and (r.get("result") or {}).get("exitCode") == 0
        and not r.get("conflict")
        and not r.get("cancelled")
        and not r.get("midRunInputChanged")
        and not r.get("waitExhausted")
        and not r.get("logTruncated")
        and not r.get("queryOnly")
        and not (r.get("evidenceGaps") or [])
        for r in cur_receipts
    )
    received = bool(cur_receipts or (br_required and br_status != "pending") or has_dispatch_issue or has_cur_receipt_issue)
    if br_required and br_status == "pending" and cur_active_cnt > 0 and not has_dispatch_issue and not cur_conflict_cnt and not cur_wait_exhausted:
        received = False
    passed_all = bool(
        not cur_wait_exhausted
        and not window_gap
        and cur_active_cnt == 0
        and cur_unknown_cnt == 0
        and cur_conflict_cnt == 0
        and cur_cancelled_cnt == 0
        and not has_dispatch_issue
        and not has_cur_receipt_issue
        and not br_issue
        and br_passed
        and (v is True or (v is None and not session.get("requiredChecks") and has_cur_passed_receipt))
    )
    receipt_state = classify_receipt_state(
        received=received,
        passed=passed_all,
        identity_verified=not window_gap,
        unresolved_count=br_unresolved,
        conflict=(cur_conflict_cnt > 0),
        cancelled=(cur_cancelled_cnt > 0),
        wait_exhausted=cur_wait_exhausted,
        window_gap=window_gap,
    )
    delivery_passed = bool(receipt_state == "certified" and v is True and not cur_wait_exhausted)
    bi = sanitize_build_identity(session.get("buildIdentity")) or compute_build_identity()
    rt = compute_runtime_identity(build_identity=bi)
    advice = sanitize_reuse_advice(session.get("reuseAdvice")) or {
        "skipEnforced": False,
        "advice": "rerun",
        "matchedReceiptId": "",
        "reasons": ["no_prior_receipt"],
        "sameVersionDifferentPackage": False,
    }
    recovery_action = "allow_new"
    recovery_reasons: list[str] = []
    for d in dispatches:
        chk = should_redispatch_execution(
            ledger,
            dispatch_id=str(d.get("dispatchId") or ""),
            target_digest=str(d.get("targetDigest") or ""),
        )
        if not chk["allowDispatch"]:
            act = str(chk["action"])
            if act == "resolve_conflict" or recovery_action == "allow_new":
                recovery_action = act
            elif act == "reconcile_first" and recovery_action == "wait_existing":
                recovery_action = act
            if chk.get("reason") and chk["reason"] not in recovery_reasons:
                recovery_reasons.append(str(chk["reason"]))
    return {
        "receiptState": receipt_state,
        "deliveryPassed": delivery_passed,
        "waitExhausted": wait_exhausted,
        "executionCount": len(receipts),
        "queryOnlyCount": query_only_cnt,
        "dispatchCount": len(dispatches),
        "activeDispatchCount": active_cnt,
        "unknownDispatchCount": unknown_cnt,
        "conflictCount": conflict_cnt,
        "cancelledCount": cancelled_cnt,
        "recoveryAction": recovery_action,
        "recoveryReasons": recovery_reasons,
        "buildIdentity": bi,
        "runtimeIdentity": rt,
        "reuseAdvice": advice,
        "dispatches": dispatches,
    }


def build_verification_report(conv_id: str | None, data_dir: str | Path | None = None) -> dict:
    from core.handoff import report

    resolved_dir = resolve_data_dir(data_dir)
    session, found, warning = _export_target(conv_id, resolved_dir)
    cfg = load_config(data_dir=resolved_dir)
    project_name = safe_project_label(session.get("projectName", ""))
    notice = f"> {warning}。\n\n" if warning else ""
    proj_line = f"**项目** `{project_name}`\n\n" if project_name else ""
    scopes = scope_summary(session, cfg)
    br = blind_review_status(session, cfg)
    return {
        "conversationId": session["conversationId"], "revision": session["revision"],
        "projectName": project_name,
        "found": found, "recovered": session["stateRecovered"],
        "checks": snapshot(session), "passed": verdict(session),
        "scopes": scopes,
        "blindReview": br,
        "diagnostics": _lazy_build_revision_diagnostics(session),
        "receiptSummary": build_receipt_summary(session, cfg),
        "findings": session["assertionFindings"],
        "markdown": f"# 交付验收 · {session['conversationId']}\n\n" + notice + proj_line + report(session, cfg) + "\n",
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
    cfg = load_config(data_dir=resolved_dir)
    breaker_enabled = cfg.get("circuitBreakerMode", "force_ask") != "off"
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

    all_audits = _state.read_audit(data_dir=resolved_dir, limit=_state.MAX_AUDIT_LINES)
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
    scopes = scope_summary(session, cfg)
    br = blind_review_status(session, cfg)
    if verified:
        lines.append(report(session, cfg))
    else:
        lines.extend([f"- **Passed** {passed_line}", f"- **Failed** {failed_line}",
                      f"- **Untested** {untested_line}"])
        lines.append("")
        lines.append(report(session, cfg))
    receipt = build_receipt_summary(session, cfg)
    lines.extend([
        f"- 回执状态 {receipt['receiptState']}，交付通过 {receipt['deliveryPassed']}，等待耗尽 {receipt['waitExhausted']}",
        f"- 执行 {receipt['executionCount']}，仅查询 {receipt['queryOnlyCount']}，冲突 {receipt['conflictCount']}，取消 {receipt['cancelledCount']}",
        f"- 派发 {receipt['dispatchCount']}，活动 {receipt['activeDispatchCount']}，未知 {receipt['unknownDispatchCount']}",
        f"- 恢复操作 {receipt['recoveryAction']}",
    ])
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
        "scopes": scopes,
        "blindReview": br,
        "diagnostics": _lazy_build_revision_diagnostics(session),
        "receiptSummary": receipt,
        "markdown": "\n".join(lines),
    }
