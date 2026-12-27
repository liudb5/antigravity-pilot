"""Human-readable output derived from the same evidence as the delivery gate."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from core.diagnostics import build_revision_diagnostics, render_diagnostics_markdown
from core.execution_receipt import compute_build_identity
from core.verification import blind_review_status, scope_summary, snapshot, verdict

LONG_SESSION_TURNS = 12

_STATUS_ZH = {
    "passed": "通过",
    "failed": "失败",
    "stale": "已过期",
    "unknown": "结果不明",
    "untested": "未执行",
    "blocked": "阻塞",
    "needs_human_review": "待人工核对",
    "pending": "待执行",
    "not_applicable": "不适用",
}


def _fmt_ts(ts: Any) -> str:
    if type(ts) is not int or ts <= 0:
        return "无证据时间"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def report(session: dict, config: dict | None = None) -> str:
    rows = snapshot(session)
    state = verdict(session)
    scopes = scope_summary(session, config)
    br = blind_review_status(session, config)
    summary = "有失败项" if state is False else "当前范围已记录检查通过（不含未验证的交付/发布项）" if state else "尚未验证完整"
    findings = session["assertionFindings"]
    lines = [f"**校验结果** {summary} · 源码版本 r{session['revision']}"]
    groups = {"Passed": [], "Failed": [], "Untested": []}
    for item in rows:
        name = chr(96) + item["name"] + chr(96)
        code = item["exitCode"]
        exit_info = f" · 退出码 {code}" if code is not None else ""
        status = item["status"]
        if status == "passed":
            groups["Passed"].append(f"{name}（通过）{exit_info}")
        elif status == "failed":
            groups["Failed"].append(f"{name}（失败）{exit_info}")
        else:
            desc = {"untested": "未执行", "stale": "源码已变更，需复验", "unknown": "结果不明"}[status]
            if item.get("priorFailure"):
                desc += "，上次失败"
            groups["Untested"].append(f"{name}（{desc}）")
    if not rows:
        groups["Untested"].append("无可核对的独立校验记录")
    for label, values in groups.items():
        lines.append(f"- **{label}** " + ("、".join(values) or "无"))

    lines.append("")
    lines.append("**验收范围分层（开发 / 交付 / 发布）**")
    for key in ("development", "delivery", "release"):
        layer = scopes[key]
        st_zh = _STATUS_ZH.get(layer["status"], layer["status"])
        gap_txt = f" · 缺口：{'；'.join(layer['gaps'][:4])}" if layer.get("gaps") else ""
        lines.append(
            f"- **{layer['label']}** [{st_zh}] {layer['summaryText']}"
            f" · 来源 `{layer['configSource']}` · 版本 r{layer['revision']}"
            f" · 时效 {_fmt_ts(layer.get('checkedAt'))}{gap_txt}"
        )

    br_st = _STATUS_ZH.get(br.get("status", ""), br.get("status", ""))
    br_extra: list[str] = []
    if br.get("planId"):
        br_extra.append(f"计划 `{br['planId']}`")
    if br.get("legacy"):
        br_extra.append("仅历史布尔标记，需人工核对")
    if int(br.get("unresolvedCount") or 0) > 0:
        br_extra.append(f"未决项 {br['unresolvedCount']}")
    br_suffix = f"（{' · '.join(br_extra)}）" if br_extra else ""
    lines.append(f"- **完工独立盲审** [{br_st}] 目的 `{br.get('purpose', 'unknown')}`{br_suffix}")

    lines.append("")
    lines.append("**测试完整性**")
    for finding in findings:
        files = "、".join(finding["files"])
        if finding.get("level") == "unknown":
            lines.append(f"- {files} 缺少旧内容，无法比较。")
        else:
            lines.append(f"- {files} · 断言减少 {finding['droppedAssert']} · 新增跳过 {finding['addedSkip']}"
                         f" · 移除用例 {finding.get('removedTests', 0)} · 预期变化 {finding.get('changedExpectations', 0)}")
    if not findings:
        lines.append("- 未记录需复核的变更。")
    else:
        lines.append("- 以上为历史提示，交付前请对照最终差异复核。")
    lines.append("")
    lines.append(render_diagnostics_markdown(build_revision_diagnostics(session)))
    bi = session.get("buildIdentity") if isinstance(session.get("buildIdentity"), dict) else {}
    if not bi:
        bi = compute_build_identity()
    lines.append("")
    lines.append(
        f"**构建与回执身份** 版本 `{bi.get('version', '0.0.0')}`"
        f" · 摘要 `{(bi.get('buildDigest') or '')[:12] or '未知'}`"
        f" · 复用策略 `建议并行计算，未跳过检查`"
    )
    return "\n".join(lines)


def next_step(session: dict) -> str:
    rows = snapshot(session)
    pending = [r["name"] for r in rows if r["blocking"]]
    if pending:
        lead = "先确认失败原因并复验 " if any(
            r["status"] == "failed" or r.get("priorFailure") for r in rows
        ) else "运行并核对 "
        return lead + "、".join(pending[:5])
    if session["assertionFindings"]:
        return "核对测试变更是否仍符合原验收条件。"
    if session["sessionDirtySinceLastTest"]:
        return "按仓库配置复验最终改动。"
    return "待补充下一步操作。"


def session_hold(session: dict) -> str:
    """Shared reasons to keep work in its current thread. No check is run here."""
    if session.get("stateRecovered") or session.get("evidenceTruncated"):
        return "会话记录不完整，请先核对当前进度。"
    if session.get("planLockActive") or session.get("circuitBreakerTripped"):
        return "审批或熔断尚未处理，请留在当前会话。"
    if (session.get("pendingBlindReviews") or session.get("pendingDelegationScopes")
            or any(isinstance(d, dict) and d.get("active") for d in (session.get("dispatchLedger") or {}).values())):
        return "仍有子任务或复核待处理，请先核对结果。"
    # A configured suite is listed even in a fresh conversation. It remains
    # untested for delivery, but by itself is not unfinished work to hand off.
    has_work_to_verify = any(session.get(key) for key in (
        "revision", "turnSourceEdited", "editedSourceFiles", "sessionEditedFiles",
        "hasHiddenEdits", "compactCarryoverDirty", "checks",
    ))
    if (session.get("dirtySinceLastTest") or session.get("sessionDirtySinceLastTest")
            or session.get("pendingChecks") or session.get("pendingReconciles")
            or session.get("lastTestPassed") is False or session.get("consecutiveCmdFailures")
            or any(row["blocking"] and (has_work_to_verify or row["status"] != "untested")
                   for row in snapshot(session))):
        return "还有失败或待验证的改动，先在当前会话完成复验。"
    return ""


def session_advice(session: dict) -> dict[str, str]:
    """Use observed user boundaries, never cumulative token samples as context occupancy."""
    stats = session.get("sessionAdvice") or {}
    turns = stats.get("turns", 0)
    intent = stats.get("intent")
    hold = session_hold(session)
    if hold:
        if turns >= LONG_SESSION_TURNS:
            return {"action": "compact", "reason": hold + "可先用 /compact 保留目标和未完成项。"}
        return {"action": "stay", "reason": hold}
    if turns >= 2 and intent == "new":
        return {"action": "new", "reason": "任务相互独立，建议用空白会话，避免带入旧记录。"}
    if turns >= 2 and intent == "stage":
        return {"action": "handoff", "reason": "进入下一阶段，建议只带目标、约束和验收摘要。"}
    if turns >= LONG_SESSION_TURNS:
        if (intent != "continue" and stats.get("phase") == "idle"
                and session.get("sessionEditedFiles") and verdict(session) is True):
            return {"action": "handoff", "reason": "已记录检查通过。下一阶段可用简短交接替代长历史。"}
        return {"action": "compact", "reason": "已积累多轮上下文，仍在处理同一任务时可用 /compact 保留关键进度。"}
    if intent == "continue":
        return {"action": "stay", "reason": "追问、调试和复验需要前面的细节，建议留在这里。"}
    return {"action": "stay", "reason": "暂未发现明确的任务切换。独立需求可另开会话。"}
