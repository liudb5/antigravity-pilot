"""Per-revision evidence. Only exact reruns can resolve an open failure."""
from __future__ import annotations

import re
import shlex
from typing import Any

from core.redaction import command_label, fingerprint

MAX_CHECKS = 96
STATES = frozenset({"passed", "failed", "unknown", "untested", "stale"})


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
    explicit = config.get("requiredChecks") or []
    legacy = config.get("deliveryTestCmd") or ""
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


def record(session: dict, command: str, status: str, code: int | None, revision: int,
           config: dict, commands: list[str]) -> None:
    sync_requirements(session, config)
    checks = session["checks"]
    # A job started before a write cannot certify the new revision or erase newer evidence.
    if revision != session["revision"]:
        return
    if not commands:
        commands = [command]
    # A failed AND chain does not establish which member failed. Keep one open
    # result for the chain, resolved only by a full successful rerun.
    group = len(commands) > 1
    if group:
        group_id = identity(" && ".join(commands))
        if status == "passed":
            checks.pop(group_id, None)
        else:
            commands = [" && ".join(commands)]
    for part in commands:
        key = identity(part)
        old = checks.get(key, {})
        if status == "unknown" and old.get("status") == "failed":
            continue
        if key not in checks and len(checks) >= MAX_CHECKS:
            discard = next((k for k, row in checks.items() if row["status"] == "passed"
                            and k not in session["requiredChecks"]), None)
            if not discard:
                session["checksOverflow"] = True
                break
            del checks[discard]
        checks[key] = {"name": command_label(part), "revision": revision,
                       "exitCode": code, "status": status}
    result = verdict(session)
    session["lastTestPassed"] = session["sessionLastTestPassed"] = result
    session["lastTestCmd"] = session["sessionLastTestCmd"] = command_label(command)
    if result is True:
        session["dirtySinceLastTest"] = session["sessionDirtySinceLastTest"] = False
        session["compactCarryoverDirty"] = False
    elif session["revision"] or session["editedSourceFiles"] or session["sessionEditedFiles"]:
        session["sessionDirtySinceLastTest"] = True
        if session.get("turnSourceEdited") or session["editedSourceFiles"]:
            session["dirtySinceLastTest"] = True
