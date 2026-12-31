"""Track progress without retaining console output or the patch itself."""
from __future__ import annotations

import re

from core.redaction import command_label, fingerprint

# 统一即时路径 ("exit status N") 与日志回填 ("Command exited with code N") 的退出码文案
_EXIT_PHRASE_RE = re.compile(
    r"(?i)(?:\bcommand\s+)?(?:exited\s+with\s+code|exit\s+status|exit\s+code)\s+(-?\d+)\.?"
)


def cancelled(error: str) -> bool:
    return bool(re.search(
        r"(?i)\buser (?:denied|declined|rejected|cancell?ed|aborted|skipped|blocked)\b|"
        r"cancell?ed by (?:the )?user|tool not executed|"
        r"\btool execution was cancell?ed\b|"
        r"\btask\b[^.\n]{0,120}\bwas cancell?ed\b|"
        r"用户(?:已)?(?:取消|拒绝|跳过)",
        error,
    ))


def limited(error: str) -> bool:
    return bool(re.search(r"(?i)RESOURCE_EXHAUSTED|HTTP\s*429|rate limit|限流", error))


def reset_failures(session: dict) -> None:
    """仅重置命令失败与循环计数，不清空重复修改跟踪状态（供历史结算流水重放使用）。"""
    session.update(lastFailureKey="", failureKind="", repeatedFailures=0,
                   editFailCycles=0, consecutiveCmdFailures=0)


def reset(session: dict) -> None:
    reset_failures(session)
    session.update(lastPatchKey="", repeatedPatches=0)


def patch(session: dict, change: str) -> None:
    key = fingerprint(change)
    repeated = session["lastPatchKey"] == key and session["repeatedFailures"] > 0
    session["repeatedPatches"] = session["repeatedPatches"] + 1 if repeated else 1
    session["lastPatchKey"] = key


def signature(command: str, error: str, test: bool) -> tuple[str, str]:
    """计算脱敏的失败指纹与分类，使即时回调与日志回填对同一次失败产生一致签名。"""
    normalized = re.sub(r"\b\d+(?:\.\d+)?\s*(?:ms|seconds?|sec)\b", "", error[:1000])
    normalized = _EXIT_PHRASE_RE.sub(r"exit status \1", normalized).strip()
    label = command_label(command) or command.strip()
    key = fingerprint(label + "\n" + normalized)
    kind = ("environment" if re.search(
        r"(?i)command not found|no such file|not installed|module.*not found|no module named|EADDRINUSE|permission denied",
        error) else "test" if test else "command")
    return key, kind


def apply_failed(session: dict, key: str, kind: str, test: bool, dirty: bool) -> None:
    """按已脱敏的失败签名推进连续失败、重复失败与编辑-失败循环计数。"""
    same = key == session["lastFailureKey"]
    session["repeatedFailures"] = session["repeatedFailures"] + 1 if same else 1
    session["lastFailureKey"] = key
    session["failureKind"] = kind
    session["consecutiveCmdFailures"] += 1
    if test and dirty:
        session["editFailCycles"] += 1


def failed(session: dict, command: str, error: str, test: bool) -> None:
    key, kind = signature(command, error, test)
    apply_failed(session, key, kind, test, bool(session["dirtySinceLastTest"]))


def guidance(session: dict) -> str:
    if session["failureKind"] == "environment":
        return "先核查依赖、路径、端口与运行权限。"
    if session["repeatedPatches"] >= 2:
        return "已重复同一修改，请核对真正执行的代码路径。"
    if session["repeatedFailures"] >= 2:
        return "相同检查重复失败，请先核对根因与失败用例，避免反复尝试同一补丁。"
    return ""


def record_check_run(
    session: dict,
    *,
    revision: int,
    tree_digest: str,
    check_key: str,
    status: str,
    code: int | None,
    error_key: str = "",
) -> bool:
    """区分同输入无变化重跑（空转）与产生新证据的复跑，返回本次是否属于无变化重复调用。"""
    sig = fingerprint(
        f"r{revision}|t={tree_digest}|k={check_key}|st={status}|c={code}|e={error_key}"
    )[:16]
    prev_sig = str(session.get("lastCheckRunSig") or "")
    session["lastCheckRunSig"] = sig
    if status in ("failed", "unknown") and prev_sig and prev_sig == sig:
        session["consecutiveNoopRuns"] = int(session.get("consecutiveNoopRuns") or 0) + 1
        return True
    session["consecutiveNoopRuns"] = 0
    return False


def evidence_signature(session: dict, rows: list[dict]) -> str:
    """计算当前版本、工作树、检查快照、失败指纹与盲审状态的脱敏签名，用于判定两次拉回间有无新证据。"""
    wt = session.get("worktree") if isinstance(session.get("worktree"), dict) else {}
    wt_d = str(wt.get("digest") or "") if wt.get("status") == "ok" else str(wt.get("status") or "")
    row_parts = sorted(
        f"{r.get('name', '')}:{r.get('status', '')}:{r.get('exitCode')}:{int(bool(r.get('blocking')))}"
        for r in rows
    )
    br = session.get("blindReview") if isinstance(session.get("blindReview"), dict) else {}
    br_sig = f"{br.get('status', '')}:{br.get('unresolvedCount', 0)}:{br.get('revision', '')}"
    raw = (
        f"r{int(session.get('revision') or 0)}|wt={wt_d}"
        f"|f={session.get('lastFailureKey', '')}|br={br_sig}|rows={'|'.join(row_parts)}"
    )
    return fingerprint(raw)[:16]


def build_stop_summary(
    session: dict,
    rows: list[dict],
    reason: str,
    *,
    next_step: str,
) -> dict:
    """构造达到空转/重试/预算上限时的脱敏停止摘要（说明已尝试、剩余缺口与下一步，绝不伪造通过）。"""
    blocking = [
        f"{r.get('name', '')} ({r.get('status', 'unknown')})"
        for r in rows
        if r.get("blocking")
    ][:8]
    if not blocking and session.get("dirtySinceLastTest"):
        blocking = ["存在未验证的源码修改"]
    return {
        "reason": str(reason)[:48],
        "attempted": {
            "retries": int(session.get("retryCount") or 0),
            "consecutiveFailures": int(session.get("consecutiveCmdFailures") or 0),
            "noopRuns": int(session.get("consecutiveNoopRuns") or 0),
            "subagents": int(session.get("turnSubagentCount") or 0),
            "tokensObserved": int(session.get("turnTokensObserved") or 0),
        },
        "remainingGaps": blocking,
        "nextStep": str(next_step)[:160],
    }
