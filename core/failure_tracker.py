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
        r"cancell?ed by (?:the )?user|tool not executed|用户(?:已)?(?:取消|拒绝|跳过)",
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
