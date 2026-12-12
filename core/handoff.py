"""Human-readable output derived from the same evidence as the delivery gate."""
from __future__ import annotations

from core.verification import snapshot, verdict


def report(session: dict) -> str:
    rows = snapshot(session)
    state = verdict(session)
    summary = "有失败项" if state is False else "已记录检查通过" if state else "尚未验证完整"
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
