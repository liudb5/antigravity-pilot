"""Track progress without retaining console output or the patch itself."""
from __future__ import annotations

import re

from core.redaction import fingerprint


def cancelled(error: str) -> bool:
    return bool(re.search(r"(?i)\buser (?:denied|declined|rejected|cancell?ed|aborted)\b|"
                          r"cancell?ed by (?:the )?user|用户(?:已)?(?:取消|拒绝)", error))


def limited(error: str) -> bool:
    return bool(re.search(r"(?i)RESOURCE_EXHAUSTED|HTTP\s*429|rate limit|限流", error))


def reset(session: dict) -> None:
    session.update(lastFailureKey="", failureKind="", repeatedFailures=0,
                   lastPatchKey="", repeatedPatches=0, editFailCycles=0,
                   consecutiveCmdFailures=0)


def patch(session: dict, change: str) -> None:
    key = fingerprint(change)
    repeated = session["lastPatchKey"] == key and session["repeatedFailures"] > 0
    session["repeatedPatches"] = session["repeatedPatches"] + 1 if repeated else 1
    session["lastPatchKey"] = key


def failed(session: dict, command: str, error: str, test: bool) -> None:
    normalized = re.sub(r"\b\d+(?:\.\d+)?\s*(?:ms|seconds?|sec)\b", "", error[:1000])
    key = fingerprint(command + "\n" + normalized.strip())
    same = key == session["lastFailureKey"]
    session["repeatedFailures"] = session["repeatedFailures"] + 1 if same else 1
    session["lastFailureKey"] = key
    session["failureKind"] = ("environment" if re.search(
        r"(?i)command not found|no such file|not installed|module.*not found|no module named|EADDRINUSE|permission denied",
        error) else "test" if test else "command")
    session["consecutiveCmdFailures"] += 1
    if test and session["dirtySinceLastTest"]:
        session["editFailCycles"] += 1


def guidance(session: dict) -> str:
    if session["failureKind"] == "environment":
        return "先核查依赖、路径、端口与运行权限。"
    if session["repeatedPatches"] >= 2:
        return "已重复同一修改，请核对真正执行的代码路径。"
    if session["repeatedFailures"] >= 2:
        return "相同检查重复失败，请先核对根因与失败用例，避免反复尝试同一补丁。"
    return ""
