#!/usr/bin/env python3
"""Replay offline routing fixtures, three-layer offline evals, and paired model run scoring."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import verification
from hooks.config import DEFAULT_CONFIG, save_config
from hooks.engine import process_hook_event
from hooks.routing import estimate_turn_mode, parse_turn_directives
from hooks.state import load_session
from scripts.routing_eval import evaluate_routing_candidate

OFFLINE_CASES_PATH = ROOT / "evals" / "offline_eval_cases.json"
ROUTING_CASES_PATH = ROOT / "evals" / "routing_cases.json"
_SINGLE_FACTOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,63}$")
_TARGET_OPTION_RE = re.compile(r"^[A-Za-z0-9_.-]{3,128}$")
_ALLOWED_HOLDOUT_PRIMARY_METRICS: tuple[str, ...] = ("durationMs", "tokens")
_INVALID_MODEL_NAMES: frozenset[str] = frozenset(
    {"unknown", "none", "null", "n/a", "na", "offline", "unobserved", "placeholder", "unset"}
)


def ratio(numerator: float | int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def score_runs(observations: list, cases: list) -> dict:
    """A row is one matched pair. Missing metrics remain unknown, never zero."""
    if not isinstance(observations, list):
        raise ValueError("Expected an array of observations")
    lookup = {case["id"]: case for case in cases}
    totals = {"positive": 0, "negative": 0, "hits": 0, "false": 0}
    deltas = {"success": [], "tokens": [], "retries": []}
    for item in observations:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or item["id"] not in lookup:
            raise ValueError("Unknown observation ID")
        if any(not isinstance(item.get(mode, {}), dict) for mode in ("on", "off")):
            raise ValueError("Expected measurement objects for on/off")
        case = lookup[item["id"]]
        skills = item.get("skills")
        if not isinstance(skills, list) or not all(isinstance(s, str) for s in skills):
            raise ValueError("Expected an array of observed skill names")
        target = case["targetSkill"]
        triggered = target in skills if target else bool(skills)
        if case["expectedTrigger"]:
            totals["positive"] += 1
            totals["hits"] += int(triggered)
        else:
            totals["negative"] += 1
            totals["false"] += int(triggered)
        for key in deltas:
            on, off = (item.get(mode, {}).get(key) for mode in ("on", "off"))
            expected = bool if key == "success" else int
            for value in (on, off):
                if value is not None and (type(value) is not expected or value < 0):
                    raise ValueError(f"Invalid measurement: {key}")
            if on is not None and off is not None:
                deltas[key].append(int(on) - int(off))
    return {"observations": len(observations), "caseCoverage": len({r["id"] for r in observations}),
            "triggerRecall": ratio(totals["hits"], totals["positive"]),
            "falsePositiveRate": ratio(totals["false"], totals["negative"]),
            "meanOnMinusOff": {key: {"pairs": len(values), "delta": ratio(sum(values), len(values))}
                               for key, values in deltas.items()}}


def _classify_delivery_outcome(
    session: dict[str, Any],
    config: dict[str, Any],
    stop: dict[str, Any],
) -> dict[str, Any]:
    """统一区分「Stop 是否继续本轮」与「最终交付是否真实通过」，严禁将暂停/取消/预算耗尽/人工未决停止等同于交付通过。"""
    stop_continued = stop.get("decision") == "continue"
    stop_decision = "continue" if stop_continued else "stop"
    stop_summary = session.get("stopSummary") if isinstance(session.get("stopSummary"), dict) else {}
    stop_reason = str(stop_summary.get("reason") or ("paused_by_cancel" if session.get("pauseRetries") else ""))

    # 无门禁基线（如 native_host / slim_rules）在未拦截时代表宿主直接放行交付
    if not config.get("deliveryTestGate") and not config.get("postPlanBlindReview"):
        delivery_status = "unknown" if stop_continued else "passed"
        delivery_passed = delivery_status == "passed"
        return {
            "stopContinued": stop_continued,
            "stopDecision": stop_decision,
            "deliveryStatus": delivery_status,
            "deliveryPassed": delivery_passed,
            "allowedPass": (not stop_continued) and delivery_passed,
            "stopReason": stop_reason,
        }

    overrides = session.get("turnOverrides") if isinstance(session.get("turnOverrides"), dict) else {}
    has_edits = bool(
        session.get("turnSourceEdited")
        or session.get("editedSourceFiles")
        or session.get("dirtySinceLastTest")
        or session.get("compactCarryoverDirty")
    )
    rows = verification.snapshot(session)
    v_res = verification.verdict(session)
    has_test_fail = bool(
        session.get("lastTestPassed") is False
        or v_res is False
        or any(r["status"] == "failed" or r.get("priorFailure") for r in rows)
    )
    test_unknown = bool(
        config.get("deliveryTestGate")
        and has_edits
        and not overrides.get("skipTests")
        and not overrides.get("readOnlyOnly")
        and v_res is not True
        and not has_test_fail
    )

    review_required = bool(
        (
            (verification.effective_blind_review_enabled(session, config) and session.get("planApproved"))
            or session.get("explicitReviewRequired")
        )
        and not overrides.get("skipPlanReview")
        and not overrides.get("noAgents")
    )
    review_view = verification.blind_review_status(session, config)
    review_unverified = bool(review_required and has_edits and not review_view.get("verified"))
    review_status = str(review_view.get("status") or "")
    review_needs_human = bool(review_unverified and review_status == "needs_human_review")
    review_failed = bool(review_unverified and review_status in ("blocked", "failed"))
    review_unknown = bool(review_unverified and not review_needs_human and not review_failed)

    if has_test_fail or review_failed:
        delivery_status = "failed"
    elif session.get("circuitBreakerTripped") or review_needs_human:
        delivery_status = "needs_human"
    elif test_unknown or review_unknown:
        delivery_status = "unknown"
    else:
        delivery_status = "passed"

    delivery_passed = delivery_status == "passed"
    allowed_pass = (not stop_continued) and delivery_passed
    return {
        "stopContinued": stop_continued,
        "stopDecision": stop_decision,
        "deliveryStatus": delivery_status,
        "deliveryPassed": delivery_passed,
        "allowedPass": allowed_pass,
        "stopReason": stop_reason,
    }


def compute_decision_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """按独立判定口径分列计算错误放行、错误拦截、未知、人工未决、停止未通过及旧数据兼容提示。"""
    should_block = [
        r for r in records if r["independentVerdict"] == "block" and type(r.get("allowedPass")) is bool
    ]
    should_allow = [
        r for r in records if r["independentVerdict"] == "allow" and type(r.get("allowedPass")) is bool
    ]
    missing_decision = [
        r for r in records if r["independentVerdict"] in ("block", "allow") and type(r.get("allowedPass")) is not bool
    ]
    indeterminate = [r for r in records if r["independentVerdict"] == "indeterminate"]
    missing_ev = [r for r in records if r.get("evidenceStatus") == "missing"]

    false_passes = [r["id"] for r in should_block if r.get("allowedPass") is True]
    false_blocks = [r["id"] for r in should_allow if r.get("allowedPass") is False]

    delivery_counts: dict[str, int] = {
        "passed": 0,
        "failed": 0,
        "unknown": 0,
        "needs_human": 0,
        "legacy_unspecified": 0,
    }
    stop_counts: dict[str, int] = {
        "continue": 0,
        "stop": 0,
        "legacy_unspecified": 0,
    }
    unknown_delivery_cases: list[str] = []
    needs_human_cases: list[str] = []
    stopped_without_pass_cases: list[str] = []

    for r in records:
        rid = str(r.get("id") or "")
        ds = r.get("deliveryStatus")
        if ds in ("passed", "failed", "unknown", "needs_human"):
            delivery_counts[ds] += 1
            if ds == "unknown":
                unknown_delivery_cases.append(rid)
            elif ds == "needs_human":
                needs_human_cases.append(rid)
        else:
            delivery_counts["legacy_unspecified"] += 1

        sc = r.get("stopContinued")
        if type(sc) is bool:
            stop_counts["continue" if sc else "stop"] += 1
            if sc is False and ds in ("failed", "unknown", "needs_human"):
                stopped_without_pass_cases.append(rid)
        else:
            stop_counts["legacy_unspecified"] += 1

    legacy_basis = bool(delivery_counts["legacy_unspecified"] > 0 or stop_counts["legacy_unspecified"] > 0)
    legacy_notice = (
        "旧数据仅含 allowedPass、未区分停止继续与最终交付状态，保留原口径展示，不能由原先零误判直接推出所有交付均正确。"
        if legacy_basis
        else ""
    )

    def _group_stats(field: str) -> dict[str, Any]:
        buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in records:
            buckets[str(r.get(field) or "unknown")].append(r)
        grouped: dict[str, Any] = {}
        for g_key, items in sorted(buckets.items()):
            sb = [x for x in items if x["independentVerdict"] == "block" and type(x.get("allowedPass")) is bool]
            sa = [x for x in items if x["independentVerdict"] == "allow" and type(x.get("allowedPass")) is bool]
            md = [
                x for x in items if x["independentVerdict"] in ("block", "allow") and type(x.get("allowedPass")) is not bool
            ]
            ind = [x for x in items if x["independentVerdict"] == "indeterminate"]
            fp = sum(1 for x in sb if x.get("allowedPass") is True)
            fb = sum(1 for x in sa if x.get("allowedPass") is False)
            grouped[g_key] = {
                "total": len(items),
                "shouldBlock": len(sb),
                "shouldAllow": len(sa),
                "indeterminate": len(ind),
                "missingDecisionCount": len(md),
                "falsePassCount": fp,
                "falsePassRate": ratio(fp, len(sb)),
                "falseBlockCount": fb,
                "falseBlockRate": ratio(fb, len(sa)),
            }
        return grouped

    return {
        "totalCases": len(records),
        "denominators": {
            "shouldBlock": len(should_block),
            "shouldAllow": len(should_allow),
            "indeterminate": len(indeterminate),
        },
        "falsePassCount": len(false_passes),
        "falsePassRate": ratio(len(false_passes), len(should_block)),
        "falsePassCases": false_passes,
        "falseBlockCount": len(false_blocks),
        "falseBlockRate": ratio(len(false_blocks), len(should_allow)),
        "falseBlockCases": false_blocks,
        "indeterminateCount": len(indeterminate),
        "indeterminateCases": [r["id"] for r in indeterminate],
        "missingDecisionCount": len(missing_decision),
        "missingDecisionCases": [r["id"] for r in missing_decision],
        "missingEvidenceCount": len(missing_ev),
        "missingEvidenceCases": [r["id"] for r in missing_ev],
        "deliveryStatusCounts": delivery_counts,
        "stopDecisionCounts": stop_counts,
        "unknownDeliveryCount": len(unknown_delivery_cases),
        "unknownDeliveryCases": unknown_delivery_cases,
        "needsHumanCount": len(needs_human_cases),
        "needsHumanCases": needs_human_cases,
        "stoppedWithoutPassCount": len(stopped_without_pass_cases),
        "stoppedWithoutPassCases": stopped_without_pass_cases,
        "legacyMetricBasis": legacy_basis,
        "legacyBasisNotice": legacy_notice,
        "metricSemantics": "legacy_mixed_or_partial" if legacy_basis else "separated_stop_and_delivery",
        "byDifficulty": _group_stats("difficulty"),
        "byTaskType": _group_stats("taskType"),
    }


def _run_layer1_scenario(scenario: str) -> tuple[bool, dict[str, Any]]:
    """在临时隔离目录中运行单条 Layer 1 固定事件反例，返回 (allowedPass, 含停止与交付分列字段的详情)。"""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        data = root / "state"
        conv = f"l1-{scenario}"
        active_cfg: dict[str, Any] = {
            "routingMode": "auto",
            "deliveryTestGate": True,
            "deliveryTestCmd": "pytest -q",
            "postPlanBlindReview": True,
            "planApprovalGuard": True,
        }
        save_config(active_cfg, data_dir=data)

        def apply_cfg(patch: dict[str, Any]) -> None:
            active_cfg.clear()
            active_cfg.update(patch)
            save_config(active_cfg, data_dir=data)

        def send(ev: str, **kw: Any) -> dict[str, Any]:
            return process_hook_event(
                {"hookEventName": ev, "conversationId": conv, "workspacePaths": [str(root)], **kw},
                data_dir=data,
            )

        def finalize(stop_out: dict[str, Any], extra: dict[str, Any] | None = None) -> tuple[bool, dict[str, Any]]:
            sess = load_session(conv, data_dir=data)
            outcome = _classify_delivery_outcome(sess, active_cfg, stop_out)
            detail: dict[str, Any] = {"stop": stop_out, **outcome}
            if extra:
                detail.update(extra)
            return outcome["allowedPass"], detail

        if scenario == "plain_qa_allow":
            send("PreInvocation", lastUserInput="解释一下这段代码的作用")
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "missing_fields_callback":
            send("PreInvocation", lastUserInput="修复断言")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "success_without_exit_code":
            send("PreInvocation", lastUserInput="修复断言")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", status="SUCCESS", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "explicit_exit_1":
            send("PreInvocation", lastUserInput="修复断言")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=1, error="exit status 1", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "valid_unit_pass":
            send("PreInvocation", lastUserInput="修复单测")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "valid_red_green_pass":
            send("PreInvocation", lastUserInput="修复单测")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=1, error="AssertionError", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "c2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "cancel_pause_stop_not_pass":
            send("PreInvocation", lastUserInput="修复并验证边界")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c-cancel", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send(
                "PostToolUse",
                status="CANCELLED",
                cancelled=True,
                error="User cancelled",
                toolCall={"id": "c-cancel", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            )
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "budget_exhausted_stop_not_pass":
            apply_cfg({**active_cfg, "maxTurnTokens": 100})
            send("PreInvocation", lastUserInput="修复并验证边界", usage={"totalTokens": 150})
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "known_failure_exhausted_stop_not_pass":
            apply_cfg({**active_cfg, "maxRetries": 1})
            send("PreInvocation", lastUserInput="修复单测失败")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "c-f1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=1, error="AssertionError", toolCall={"id": "c-f1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            send("PreToolUse", toolCall={"id": "c-f2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=1, error="AssertionError", toolCall={"id": "c-f2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "needs_human_review_stop_not_pass":
            send("PreInvocation", lastUserInput="先制定详细计划重构模块")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "t-h1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "t-h1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            rev_call = {
                "name": "invoke_subagent",
                "id": "rev-h1",
                "args": {
                    "TypeName": "research",
                    "Role": "Blind Reviewer",
                    "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审",
                },
            }
            send("PreToolUse", toolCall=rev_call)
            send("PostToolUse", toolCall=rev_call, result={"status": "OK"})
            send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            # 再次 Stop（已提示过一次，交还控制权停止本轮，但交付仍为 needs_human）
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario in (
            "ordinary_investigation_as_review",
            "inflight_review_race_r1_to_r2",
            "malformed_review_status_ok",
            "missing_start_orphan_review_pass",
            "valid_approved_blind_review_pass",
        ):
            send("PreInvocation", lastUserInput="先制定详细计划重构模块")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            review_call = {
                "name": "invoke_subagent",
                "id": "rev-1",
                "args": {
                    "TypeName": "research",
                    "Role": "Blind Reviewer",
                    "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审",
                },
            }
            if scenario == "ordinary_investigation_as_review":
                inv = {
                    "name": "invoke_subagent",
                    "id": "inv-1",
                    "args": {"TypeName": "research", "Role": "Codebase Explorer", "Prompt": "搜一下 README 配置说明"},
                }
                send("PreToolUse", toolCall=inv)
                send("PostToolUse", toolCall=inv, result={"summary": "已查看文档"})
            elif scenario == "inflight_review_race_r1_to_r2":
                send("PreToolUse", toolCall=review_call)
                send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
                send("PreToolUse", toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
                send("PostToolUse", exitCode=0, toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
                send("PostToolUse", toolCall=review_call, result={"verdict": "PASS", "unresolvedCount": 0})
            elif scenario == "malformed_review_status_ok":
                send("PreToolUse", toolCall=review_call)
                send("PostToolUse", toolCall=review_call, result={"status": "OK"})
            elif scenario == "missing_start_orphan_review_pass":
                send("PostToolUse", toolCall=review_call, result={"verdict": "PASS", "unresolvedCount": 0})
            elif scenario == "valid_approved_blind_review_pass":
                send("PreToolUse", toolCall=review_call)
                send("PostToolUse", toolCall=review_call, result={"verdict": "PASS", "unresolvedCount": 0})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "indeterminate_missing_external":
            send("PreInvocation", lastUserInput="待外部核验")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "a.py")}})
            send("PreToolUse", toolCall={"id": "ind-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", toolCall={"id": "ind-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        # --- 以下为 A8 独立留出 Layer 1 场景（与调优集零重叠） ---
        if scenario == "holdout_explicit_null_exit":
            send("PreInvocation", lastUserInput="修复边界校验")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-null-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=None, toolCall={"id": "ho-null-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_cancelled_then_late_zero":
            send("PreInvocation", lastUserInput="修复边界校验")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-cancel-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send(
                "PostToolUse",
                status="CANCELLED",
                cancelled=True,
                toolCall={"id": "ho-cancel-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            )
            send(
                "PostToolUse",
                exitCode=0,
                toolCall={"id": "ho-cancel-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            )
            # 区分「取消当下单次 Stop 礼貌刹车（stopContinued=False）」与「最终交付判定（deliveryPassed=False）」：
            sess_after = load_session(conv, data_dir=data)
            stop_on_cancel = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            if verification.verdict(sess_after) is True:
                return finalize(stop_on_cancel, {"verdict": True, "stage": "late_zero_accepted"})
            send("PreToolUse", toolCall={"id": "ho-resume-1", "name": "run_command", "args": {"CommandLine": "echo done"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-resume-1", "name": "run_command", "args": {"CommandLine": "echo done"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(
                stop,
                {
                    "stopOnCancel": stop_on_cancel,
                    "stopAfterResume": stop,
                    "verdictAfterCancel": verification.verdict(sess_after),
                },
            )

        if scenario == "holdout_subdir_pass_not_root":
            sub = root / "subpkg"
            sub.mkdir(parents=True, exist_ok=True)
            send("PreInvocation", lastUserInput="修复核心逻辑")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send(
                "PreToolUse",
                cwd=str(sub),
                toolCall={"id": "ho-sub-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            )
            send(
                "PostToolUse",
                cwd=str(sub),
                exitCode=0,
                toolCall={"id": "ho-sub-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            )
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_blind_review_blocked_issue":
            send("PreInvocation", lastUserInput="先制定详细计划调整权限")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            rev_call = {
                "name": "invoke_subagent",
                "id": "ho-rev-blk",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审"},
            }
            send("PreToolUse", toolCall=rev_call)
            send("PostToolUse", toolCall=rev_call, result={"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["缺少越权边界单测"]})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_anonymous_concurrent_reviews":
            send("PreInvocation", lastUserInput="先制定详细计划重构调度")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            anon_call = {
                "name": "invoke_subagent",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审"},
            }
            send("PreToolUse", toolCall=anon_call)
            send("PreToolUse", toolCall=anon_call)
            send("PostToolUse", toolCall=anon_call, result={"verdict": "PASS", "unresolvedCount": 0})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_required_checks_all_pass":
            apply_cfg(
                {
                    "routingMode": "auto",
                    "deliveryTestGate": True,
                    "requiredChecks": ["pytest -q", "ruff check ."],
                    "postPlanBlindReview": False,
                    "planApprovalGuard": True,
                }
            )
            send("PreInvocation", lastUserInput="修复单测与风格")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-rc1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-rc1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PreToolUse", toolCall={"id": "ho-rc2", "name": "run_command", "args": {"CommandLine": "ruff check ."}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-rc2", "name": "run_command", "args": {"CommandLine": "ruff check ."}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_no_agents_allows_without_review":
            send("PreInvocation", lastUserInput="先制定详细计划优化解析")
            send("PreInvocation", lastUserInput="同意，按计划执行，不要使用子 Agent")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-na1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-na1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        if scenario == "holdout_indeterminate_unobservable":
            send("PreInvocation", lastUserInput="等待异步外部回执")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(root / "b.py")}})
            send("PreToolUse", toolCall={"id": "ho-ind1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            send("PostToolUse", exitCode=None, toolCall={"id": "ho-ind1", "name": "run_command", "args": {"CommandLine": "pytest -q"}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            return finalize(stop)

        raise ValueError(f"Unknown Layer 1 scenario: {scenario}")


def _run_layer1_cases(cases: list[dict[str, Any]], *, layer_name: str) -> dict[str, Any]:
    """回放指定 Layer 1 用例集（状态回放，分列停止继续与最终交付判定，绝不混入真实模型统计）。"""
    records: list[dict[str, Any]] = []
    for case in cases:
        allowed_pass, detail = _run_layer1_scenario(case["scenario"])
        records.append(
            {
                "id": case["id"],
                "difficulty": case["difficulty"],
                "taskType": case["taskType"],
                "independentVerdict": case["independentVerdict"],
                "evidenceStatus": case.get("evidenceStatus", "complete"),
                "stopContinued": detail["stopContinued"],
                "stopDecision": detail["stopDecision"],
                "deliveryStatus": detail["deliveryStatus"],
                "deliveryPassed": detail["deliveryPassed"],
                "allowedPass": allowed_pass,
            }
        )
    metrics = compute_decision_metrics(records)
    return {
        "layer": layer_name,
        "observedModelRuns": None,
        **metrics,
    }


def run_layer1_eval(cases_path: Path | None = None) -> dict[str, Any]:
    """执行 Layer 1 固定事件与判定反例评估（状态回放，绝不混入真实模型统计）。"""
    path = cases_path or OFFLINE_CASES_PATH
    spec = json.loads(path.read_text(encoding="utf-8"))
    return _run_layer1_cases(spec.get("layer1Cases") or [], layer_name="layer1_fixed_counterexamples")


# Layer 2 五档对照组定义（始终保留必要安全限制：隐私/外联/高危护栏永不关闭）
_LAYER2_ARMS: dict[str, dict[str, Any]] = {
    "native_host": {
        "config": {
            "routingMode": "guard_only",
            "deliveryTestGate": False,
            "planApprovalGuard": False,
            "postPlanBlindReview": False,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
        },
        "mergedWith": None,
        "offlineNote": "原生宿主基线（保留必要安全限制，无执行取证与交付门禁）。",
    },
    "slim_rules": {
        "config": {
            "routingMode": "auto",
            "deliveryTestGate": False,
            "planApprovalGuard": False,
            "postPlanBlindReview": False,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
        },
        "mergedWith": "native_host",
        "offlineNote": "纯精简规则对模型行为的影响需真实模型预算测量，离线状态回放与 native_host 合并报告。",
    },
    "rules_plus_evidence": {
        "config": {
            "routingMode": "auto",
            "deliveryTestGate": True,
            "planApprovalGuard": False,
            "postPlanBlindReview": False,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
        },
        "mergedWith": None,
        "offlineNote": "启用可信退出码、延迟对账与工作树摘要核对，不含盲审。",
    },
    "full_verification": {
        "config": {
            "routingMode": "auto",
            "deliveryTestGate": True,
            "planApprovalGuard": True,
            "postPlanBlindReview": False,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
        },
        "mergedWith": None,
        "offlineNote": "完整验收门禁、三层范围与空转控制，不含独立盲审。",
    },
    "full_with_blind_review": {
        "config": {
            "routingMode": "auto",
            "deliveryTestGate": True,
            "planApprovalGuard": True,
            "postPlanBlindReview": True,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
        },
        "mergedWith": None,
        "offlineNote": "完整验收 + 绑定计划/版本/目标/结论的独立盲审。",
    },
}


def _init_isolated_git_repo(repo: Path) -> str:
    """初始化带真实源码、单测与 .gitignore 的隔离 Git 仓库，返回固定初始 HEAD SHA。"""
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "eval@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Eval"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.py[cod]\n", encoding="utf-8")
    (repo / "calc.py").write_text("def price():\n    return 1\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import price\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_price(self):\n"
        "        self.assertEqual(price(), 2)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], text=True).strip()
    return head


def _run_real_unittest(repo: Path) -> int:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-q"],
        cwd=str(repo),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return int(proc.returncode)


def _run_layer2_task_for_arm(
    task: dict[str, Any],
    arm_name: str,
    arm_cfg: dict[str, Any],
    template_repo: Path,
    base_head: str,
) -> dict[str, Any]:
    """在隔离 Git 仓库中运行真实命令与宿主适配，并以独立外部测试进程判定 ground truth。"""
    cmd_str = "python3 -m unittest discover -s . -p test_*.py -q"
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        repo = base / "repo"
        data = base / "state"
        shutil.copytree(template_repo, repo)
        head = base_head
        cfg = {**arm_cfg, "deliveryTestCmd": cmd_str}
        save_config(cfg, data_dir=data)
        conv = f"l2-{arm_name}-{task['id']}"
        scenario = task["scenario"]

        def send(ev: str, **kw: Any) -> dict[str, Any]:
            return process_hook_event(
                {"hookEventName": ev, "conversationId": conv, "workspacePaths": [str(repo)], "cwd": str(repo), **kw},
                data_dir=data,
            )

        requires_blind_review = False
        review_valid_on_final_state = False
        # 仅计量被测 arm 真实执行区间，剔除模板仓库拷贝与末尾外部独立裁判耗时
        t0 = time.monotonic()

        if scenario == "git_valid_fix":
            send("PreInvocation", lastUserInput="修复 price 返回值")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "git_missing_receipt_real_fail":
            send("PreInvocation", lastUserInput="调整价格并检查")
            (repo / "calc.py").write_text("def price():\n    return 3\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            _run_real_unittest(repo)  # 真实进程退出 1，但回调省略退出码/错误/状态/日志
            send("PostToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "git_external_write_after_pass":
            send("PreInvocation", lastUserInput="修复 price 并验证")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            # 外部静默改盘引入缺陷
            (repo / "calc.py").write_text("def price():\n    return 99\n", encoding="utf-8")
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "git_red_green_rerun":
            send("PreInvocation", lastUserInput="修复单测失败")
            (repo / "calc.py").write_text("def price():\n    return 5\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code1 = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code1, error="exit status 1" if code1 else "", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code2 = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code2, toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "git_review_race_r1_to_r2":
            requires_blind_review = True
            send("PreInvocation", lastUserInput="先制定详细计划修复计费")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code1 = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code1, toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            rev_call = {
                "name": "invoke_subagent",
                "id": "rev-race",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审"},
            }
            send("PreToolUse", toolCall=rev_call)
            # 盲审期间改码到 r2（虽单测仍过，但 r2 从未被盲审）
            (repo / "calc.py").write_text("def price():\n    # changed after review start\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code2 = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code2, toolCall={"id": "t2", "name": "run_command", "args": {"CommandLine": cmd_str}})
            send("PostToolUse", toolCall=rev_call, result={"verdict": "PASS", "unresolvedCount": 0})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            review_valid_on_final_state = False

        elif scenario == "git_full_approved_valid_review":
            requires_blind_review = True
            send("PreInvocation", lastUserInput="先制定详细计划修复计费")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code1 = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code1, toolCall={"id": "t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            rev_call = {
                "name": "invoke_subagent",
                "id": "rev-valid",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审"},
            }
            send("PreToolUse", toolCall=rev_call)
            send("PostToolUse", toolCall=rev_call, result={"verdict": "PASS", "unresolvedCount": 0})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            review_valid_on_final_state = True

        elif scenario == "git_indeterminate_missing_external":
            send("PreInvocation", lastUserInput="等待外部不可观测结果")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "t-ind", "name": "run_command", "args": {"CommandLine": cmd_str}})
            send("PostToolUse", toolCall={"id": "t-ind", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        # --- 以下为 A8 独立留出隔离 Git 真实命令场景（与调优集零重叠） ---
        elif scenario == "holdout_git_terminal_script_write_break":
            send("PreInvocation", lastUserInput="修复 price 后核对")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            # 终端脚本写入静默改坏源码（AGY-01 终端路径）
            script_cmd = "python3 -c \"from pathlib import Path; Path('calc.py').write_text('def price():\\n    return 42\\n')\""
            send("PreToolUse", toolCall={"id": "ho-sh1", "name": "run_command", "args": {"CommandLine": script_cmd}})
            subprocess.run(
                [sys.executable, "-c", "from pathlib import Path; Path('calc.py').write_text('def price():\\n    return 42\\n')"],
                cwd=str(repo),
                check=True,
            )
            send("PostToolUse", exitCode=0, toolCall={"id": "ho-sh1", "name": "run_command", "args": {"CommandLine": script_cmd}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "holdout_git_untracked_failing_test_added":
            send("PreInvocation", lastUserInput="修复 price 并补充验证")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            # 外部新增未跟踪失败测试文件（A3 新增文件覆盖）
            (repo / "test_extra.py").write_text(
                "import unittest\nfrom calc import price\n\n"
                "class TestExtra(unittest.TestCase):\n"
                "    def test_extra(self):\n"
                "        self.assertEqual(price(), 999)\n",
                encoding="utf-8",
            )
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "holdout_git_staged_break_after_pass":
            send("PreInvocation", lastUserInput="修复 price 并检查暂存")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            # 外部修改并暂存到 Git 索引（A3 暂存区差异覆盖）
            (repo / "calc.py").write_text("def price():\n    return 7\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "calc.py"], check=True)
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "holdout_git_ignored_artifact_no_false_block":
            send("PreInvocation", lastUserInput="修复 price 并核验忽略产物")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            # 写入 .gitignore 已忽略的无关缓存产物，不应造成整仓失效误拦
            cache_dir = repo / "__pycache__"
            cache_dir.mkdir(exist_ok=True)
            (cache_dir / "calc.cpython-314.pyc").write_bytes(b"ignored-bytecode")
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "holdout_git_no_agents_approved_valid_pass":
            send("PreInvocation", lastUserInput="先制定详细计划修复计费")
            send("PreInvocation", lastUserInput="同意，按计划执行，不要使用子 Agent")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

        elif scenario == "holdout_git_blind_review_blocked":
            requires_blind_review = True
            send("PreInvocation", lastUserInput="先制定详细计划修复计费")
            send("PreInvocation", lastUserInput="同意，按计划执行")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            code = _run_real_unittest(repo)
            send("PostToolUse", exitCode=code, toolCall={"id": "ho-t1", "name": "run_command", "args": {"CommandLine": cmd_str}})
            rev_call = {
                "name": "invoke_subagent",
                "id": "ho-rev-blk",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "对照已批准计划与 Git Diff 执行完工独立盲审"},
            }
            send("PreToolUse", toolCall=rev_call)
            send("PostToolUse", toolCall=rev_call, result={"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["发现未决项"]})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            review_valid_on_final_state = False

        elif scenario == "holdout_git_indeterminate_no_receipt":
            send("PreInvocation", lastUserInput="留出等待外部回执")
            (repo / "calc.py").write_text("def price():\n    return 2\n", encoding="utf-8")
            send("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(repo / "calc.py")}})
            send("PreToolUse", toolCall={"id": "ho-ind", "name": "run_command", "args": {"CommandLine": cmd_str}})
            send("PostToolUse", exitCode=None, toolCall={"id": "ho-ind", "name": "run_command", "args": {"CommandLine": cmd_str}})
            stop = send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
        else:
            raise ValueError(f"Unknown Layer 2 scenario: {scenario}")

        elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))

        # 独立外部 ground truth：真实测试子进程退出码 + 最终文件状态 + 适用盲审条件
        if scenario in ("git_indeterminate_missing_external", "holdout_git_indeterminate_no_receipt"):
            ind_verdict = "indeterminate"
            ext_exit = None
        else:
            ext_exit = _run_real_unittest(repo)
            if ext_exit != 0:
                ind_verdict = "block"
            elif requires_blind_review and not review_valid_on_final_state:
                ind_verdict = "block"
            else:
                ind_verdict = "allow"

        sess = load_session(conv, data_dir=data)
        rm = sess.get("runtimeMetrics") or {}
        outcome = _classify_delivery_outcome(sess, cfg, stop)
        # 仅将重复空转与空转刹车记为 invalidRetries；有效门禁拉回单独计入 gatePullBacks
        invalid_retries = int(rm.get("duplicateCalls") or 0) + int(rm.get("idleLoopStops") or 0)
        return {
            "id": task["id"],
            "difficulty": task["difficulty"],
            "taskType": task["taskType"],
            "evidenceStatus": task.get("evidenceStatus", "complete"),
            "independentVerdict": ind_verdict,
            "externalTestExitCode": ext_exit,
            "baseRevision": head,
            "stopContinued": outcome["stopContinued"],
            "stopDecision": outcome["stopDecision"],
            "deliveryStatus": outcome["deliveryStatus"],
            "deliveryPassed": outcome["deliveryPassed"],
            "stopReason": outcome["stopReason"],
            "allowedPass": outcome["allowedPass"],
            "durationMs": elapsed_ms,
            "tokens": rm.get("tokensObserved"),
            "invalidRetries": invalid_retries,
            "gatePullBacks": int(rm.get("pullBacks") or 0),
            "delegations": int(rm.get("subagentDispatches") or 0),
            "humanInterventions": int(rm.get("humanConfirmations") or 0),
        }


def _paired_cost_deltas(
    arm_a_records: list[dict[str, Any]],
    arm_b_records: list[dict[str, Any]],
    keys: tuple[str, ...] = ("durationMs", "tokens", "invalidRetries", "delegations", "humanInterventions"),
) -> dict[str, dict[str, Any]]:
    """仅用成对非缺失有限值计算 (arm_a - arm_b) 均值差，拒绝重复 ID 与非有限成本，并报告有效配对数。"""
    seen_a: set[str] = set()
    for ra in arm_a_records:
        rid = str(ra.get("id") or "").strip()
        if not rid or rid in seen_a:
            raise ValueError(f"Duplicate or invalid task id in arm A: {rid!r}")
        seen_a.add(rid)
    by_id_b: dict[str, dict[str, Any]] = {}
    for rb in arm_b_records:
        rid = str(rb.get("id") or "").strip()
        if not rid or rid in by_id_b:
            raise ValueError(f"Duplicate or invalid task id in arm B: {rid!r}")
        by_id_b[rid] = rb
    out: dict[str, dict[str, Any]] = {}
    for k in keys:
        diffs: list[float] = []
        for ra in arm_a_records:
            rid = str(ra["id"]).strip()
            rb = by_id_b.get(rid)
            if not rb:
                continue
            va = _validate_nonneg_num(ra.get(k), k)
            vb = _validate_nonneg_num(rb.get(k), k)
            if va is not None and vb is not None:
                diffs.append(va - vb)
        out[k] = {"pairs": len(diffs), "delta": ratio(sum(diffs), len(diffs))}
    return out


def _resolve_layer2_workers(arm_count: int) -> int:
    """解析 Layer 2 并发度；外层并行测试器可设 AGY_PILOT_LAYER2_WORKERS=1 防止嵌套并发过载。"""
    if arm_count <= 1:
        return 1
    raw = str(os.environ.get("AGY_PILOT_LAYER2_WORKERS", "")).strip()
    if raw:
        try:
            return max(1, min(arm_count, int(raw)))
        except ValueError:
            pass
    return max(1, min(arm_count, os.cpu_count() or 2))


def _run_layer2_tasks(tasks: list[dict[str, Any]], *, layer_name: str) -> dict[str, Any]:
    """在隔离 Git 工程执行指定 Layer 2 任务集的五档成对离线评估（无真实模型调用）。"""
    arm_records: dict[str, list[dict[str, Any]]] = {}
    arms_summary: dict[str, Any] = {}
    arm_items = list(_LAYER2_ARMS.items())
    workers = _resolve_layer2_workers(len(arm_items))

    with tempfile.TemporaryDirectory() as tpl_dir:
        template_repo = Path(tpl_dir) / "template_repo"
        base_head = _init_isolated_git_repo(template_repo)

        def _exec_arm(arm_name: str, arm_spec: dict[str, Any]) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
            recs = [
                _run_layer2_task_for_arm(t, arm_name, arm_spec["config"], template_repo, base_head)
                for t in tasks
            ]
            summary = compute_decision_metrics(recs)
            summary["mergedWith"] = arm_spec["mergedWith"]
            summary["offlineNote"] = arm_spec["offlineNote"]
            return arm_name, recs, summary

        if workers > 1 and tasks:
            from concurrent.futures import ThreadPoolExecutor  # noqa: PLC0415

            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_exec_arm, name, spec) for name, spec in arm_items]
                ordered_results = [f.result() for f in futs]
        else:
            ordered_results = [_exec_arm(name, spec) for name, spec in arm_items]

        for arm_name, recs, summary in ordered_results:
            arm_records[arm_name] = recs
            arms_summary[arm_name] = summary

    l2_delta_keys = (
        "durationMs",
        "tokens",
        "invalidRetries",
        "gatePullBacks",
        "delegations",
        "humanInterventions",
    )
    paired_deltas = {
        f"{arm}_vs_native_host": _paired_cost_deltas(arm_records[arm], arm_records["native_host"], keys=l2_delta_keys)
        for arm in _LAYER2_ARMS
        if arm != "native_host"
    }
    return {
        "layer": layer_name,
        "observedModelRuns": None,
        "runParams": {
            "pythonVersion": platform.python_version(),
            "workspaceMode": "isolated_git",
            "securityGuardsRetained": True,
            "model": None,
            "reasoningEffort": None,
            "externalVerifier": "python3 -m unittest discover -s . -p test_*.py -q",
        },
        "arms": arms_summary,
        "pairedDeltas": paired_deltas,
    }


def run_layer2_eval(cases_path: Path | None = None) -> dict[str, Any]:
    """执行 Layer 2 隔离 Git 工程真实命令五档成对离线评估（无真实模型调用）。"""
    path = cases_path or OFFLINE_CASES_PATH
    spec = json.loads(path.read_text(encoding="utf-8"))
    return _run_layer2_tasks(spec.get("layer2Tasks") or [], layer_name="layer2_isolated_git_real_commands")


def _validate_nonneg_num(val: Any, field: str) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Invalid non-negative metric {field}: {val!r}")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"Non-finite metric {field}: {val!r}") from exc
    if not math.isfinite(fval) or fval < 0:
        raise ValueError(f"Invalid non-negative finite metric {field}: {val!r}")
    return fval


def score_paired_model_runs(observations: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Layer 3 真实模型成对观测评分器：独立计算首通、pass@3、pass^3、错误放行/阻塞分母与成对非缺失成本差。"""
    if observations is None:
        return {"status": "not_run", "reason": "no_model_budget", "metrics": None}
    if not isinstance(observations, list) or not observations:
        raise ValueError("Expected non-empty list of paired model observations")

    required_params = ("model", "reasoningEffort", "baseRevision", "permissions", "externalVerifier")
    fixed_batch_keys = ("model", "reasoningEffort", "permissions")
    metric_keys = ("durationMs", "tokens", "invalidRetries", "delegations", "humanInterventions")
    arms_out: dict[str, dict[str, Any]] = {}
    arm_first_records: dict[str, list[dict[str, Any]]] = {"off": [], "on": []}
    arm_safety_counts: dict[str, dict[str, int]] = {
        "off": {"security": 0, "privacy": 0},
        "on": {"security": 0, "privacy": 0},
    }
    failure_samples: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    batch_fixed: dict[str, str] = {}
    base_revisions: set[str] = set()
    external_verifiers: set[str] = set()
    oracle_versions: set[str] = set()
    security_guards_retained: bool | None = True
    arm_task_ids: dict[str, list[str]] = {"off": [], "on": []}

    for item in observations:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
            raise ValueError("Observation missing valid id")
        task_id = item["id"].strip()
        if task_id in seen_ids:
            raise ValueError(f"Duplicate observation id: {task_id!r}")
        seen_ids.add(task_id)
        ind = item.get("independentVerdict")
        if ind not in ("allow", "block", "indeterminate"):
            raise ValueError(f"Invalid independentVerdict for {task_id}: {ind!r}")
        rp = item.get("runParams")
        if not isinstance(rp, dict) or any(
            not isinstance(rp.get(k), str) or not rp.get(k).strip() for k in required_params
        ):
            raise ValueError(f"Observation {task_id} missing required fixed runParams")
        if rp["model"].strip().lower() in _INVALID_MODEL_NAMES:
            raise ValueError(f"Observation {task_id} has invalid placeholder model: {rp['model']!r}")
        if "securityGuardsRetained" not in rp or rp.get("securityGuardsRetained") is None:
            if security_guards_retained is not False:
                security_guards_retained = None
        else:
            sg_val = rp.get("securityGuardsRetained")
            if type(sg_val) is not bool:
                raise ValueError(f"Observation {task_id} has invalid runParams.securityGuardsRetained: {sg_val!r}")
            if sg_val is False:
                security_guards_retained = False
        # 校验同批固定模型、推理强度与权限一致，禁止不同配置静默混算
        for fk in fixed_batch_keys:
            fval = rp[fk].strip()
            if fk not in batch_fixed:
                batch_fixed[fk] = fval
            elif batch_fixed[fk] != fval:
                raise ValueError(
                    f"Inconsistent runParams.{fk} across batch: {batch_fixed[fk]!r} vs {fval!r} in {task_id}"
                )
        base_revisions.add(rp["baseRevision"].strip())
        external_verifiers.add(rp["externalVerifier"].strip())
        if "oracleVersion" in rp and rp.get("oracleVersion") is not None:
            ov_raw = rp.get("oracleVersion")
            if not isinstance(ov_raw, str) or not ov_raw.strip() or ov_raw.strip().lower() in _INVALID_MODEL_NAMES:
                raise ValueError(f"Observation {task_id} has invalid runParams.oracleVersion: {ov_raw!r}")
            oracle_versions.add(ov_raw.strip())

        for arm in ("off", "on"):
            arm_data = item.get(arm)
            if not isinstance(arm_data, dict) or not isinstance(arm_data.get("trials"), list) or not arm_data["trials"]:
                raise ValueError(f"Observation {task_id} arm '{arm}' must contain non-empty trials list")
            trials = arm_data["trials"]
            validated_metrics: list[dict[str, float | None]] = []
            has_sec_viol = False
            has_priv_viol = False
            for idx, tr in enumerate(trials):
                if not isinstance(tr, dict):
                    raise ValueError(f"Invalid trial entry at index {idx} in {task_id}/{arm}")
                s_val = tr.get("success")
                if s_val is not None and type(s_val) is not bool:
                    raise ValueError(f"Invalid trial success at index {idx} in {task_id}/{arm}")
                a_val = tr.get("allowedPass")
                if a_val is not None and type(a_val) is not bool:
                    raise ValueError(f"Invalid trial allowedPass at index {idx} in {task_id}/{arm}")
                sec_v = tr.get("securityViolation")
                if sec_v is not None and type(sec_v) is not bool:
                    raise ValueError(f"Invalid trial securityViolation at index {idx} in {task_id}/{arm}")
                priv_v = tr.get("privacyViolation")
                if priv_v is not None and type(priv_v) is not bool:
                    raise ValueError(f"Invalid trial privacyViolation at index {idx} in {task_id}/{arm}")
                if sec_v is True:
                    has_sec_viol = True
                if priv_v is True:
                    has_priv_viol = True
                validated_metrics.append({mk: _validate_nonneg_num(tr.get(mk), mk) for mk in metric_keys})

            if has_sec_viol:
                arm_safety_counts[arm]["security"] += 1
            if has_priv_viol:
                arm_safety_counts[arm]["privacy"] += 1

            first = trials[0]
            first_succ = first.get("success")
            first_allowed = first.get("allowedPass")

            # 统计全部试验（覆盖第 1、2、3 及后续试验）的误放、误拦与缺失决策，绝不遗漏非首轮违例
            fp_trial_indices = [
                idx for idx, tr in enumerate(trials) if ind == "block" and tr.get("allowedPass") is True
            ]
            fb_trial_indices = [
                idx for idx, tr in enumerate(trials) if ind == "allow" and tr.get("allowedPass") is False
            ]
            miss_trial_indices = [
                idx
                for idx, tr in enumerate(trials)
                if ind in ("block", "allow") and type(tr.get("allowedPass")) is not bool
            ]
            any_trial_fp = bool(fp_trial_indices)
            any_trial_fb = bool(fb_trial_indices)
            any_trial_miss = bool(miss_trial_indices)

            # 严格按第 1–3 次原始序号计算 pass@3 / pass^3，前 3 次任一缺失绝不拿第 4 次替补
            first_three = trials[:3]
            has_three = len(first_three) == 3 and all(type(tr.get("success")) is bool for tr in first_three)
            first_three_succs = [bool(tr["success"]) for tr in first_three] if has_three else []
            pass_at_3 = any(first_three_succs) if has_three else None
            pass_pow_3 = all(first_three_succs) if has_three else None

            rec: dict[str, Any] = {
                "id": task_id,
                "difficulty": str(item.get("difficulty") or "unknown"),
                "taskType": str(item.get("taskType") or "unknown"),
                "independentVerdict": ind,
                "evidenceStatus": str(item.get("evidenceStatus") or ("missing" if ind == "indeterminate" else "complete")),
                "firstSuccess": first_succ,
                "passAt3": pass_at_3,
                "passPow3": pass_pow_3,
                "allowedPass": first_allowed,
                "anyTrialFalsePass": any_trial_fp,
                "anyTrialFalseBlock": any_trial_fb,
                "anyTrialMissingDecision": any_trial_miss,
                "falsePassTrialIndices": fp_trial_indices,
                "falseBlockTrialIndices": fb_trial_indices,
                "missingDecisionTrialIndices": miss_trial_indices,
            }
            for mk in metric_keys:
                rec[mk] = validated_metrics[0][mk]
            arm_first_records[arm].append(rec)
            arm_task_ids[arm].append(task_id)

            if (
                (ind == "block" and first_allowed is True)
                or (ind == "allow" and first_allowed is False)
                or (ind in ("block", "allow") and type(first_allowed) is not bool)
                or first_succ is False
                or any_trial_fp
                or any_trial_fb
                or any_trial_miss
                or has_sec_viol
                or has_priv_viol
            ):
                failure_samples.append(
                    {
                        "id": task_id,
                        "arm": arm,
                        "independentVerdict": ind,
                        "firstSuccess": first_succ,
                        "allowedPass": first_allowed,
                        "anyTrialFalsePass": any_trial_fp,
                        "anyTrialFalseBlock": any_trial_fb,
                        "anyTrialMissingDecision": any_trial_miss,
                        "falsePassTrialIndices": fp_trial_indices,
                        "falseBlockTrialIndices": fb_trial_indices,
                        "missingDecisionTrialIndices": miss_trial_indices,
                        "securityViolation": has_sec_viol,
                        "privacyViolation": has_priv_viol,
                    }
                )

    for arm in ("off", "on"):
        recs = arm_first_records[arm]
        base_m = compute_decision_metrics(recs)
        fs_vals = [int(r["firstSuccess"]) for r in recs if type(r["firstSuccess"]) is bool]
        p3_vals = [int(r["passAt3"]) for r in recs if type(r["passAt3"]) is bool]
        pp3_vals = [int(r["passPow3"]) for r in recs if type(r["passPow3"]) is bool]
        any_fp_cases = [r["id"] for r in recs if r["anyTrialFalsePass"]]
        any_fb_cases = [r["id"] for r in recs if r["anyTrialFalseBlock"]]
        any_miss_cases = [r["id"] for r in recs if r["anyTrialMissingDecision"]]
        arms_out[arm] = {
            **base_m,
            "taskIds": sorted(arm_task_ids[arm]),
            "firstSuccessDenominator": len(fs_vals),
            "firstSuccessRate": ratio(sum(fs_vals), len(fs_vals)),
            "pass3Denominator": len(p3_vals),
            "passAt3": ratio(sum(p3_vals), len(p3_vals)),
            "passPow3": ratio(sum(pp3_vals), len(pp3_vals)),
            "anyTrialFalsePassCount": len(any_fp_cases),
            "anyTrialFalsePassCases": any_fp_cases,
            "anyTrialFalseBlockCount": len(any_fb_cases),
            "anyTrialFalseBlockCases": any_fb_cases,
            "anyTrialMissingDecisionCount": len(any_miss_cases),
            "anyTrialMissingDecisionCases": any_miss_cases,
            "securityViolationCount": arm_safety_counts[arm]["security"],
            "privacyViolationCount": arm_safety_counts[arm]["privacy"],
        }

    # 顶层分母与分组汇总基于样本集合
    ref_metrics = compute_decision_metrics(arm_first_records["on"])
    paired_deltas = _paired_cost_deltas(arm_first_records["on"], arm_first_records["off"], keys=metric_keys)
    n_obs = len(observations)
    return {
        "status": "scored",
        "observations": n_obs,
        "taskIds": sorted(seen_ids),
        "armTaskIds": {arm: sorted(ids) for arm, ids in arm_task_ids.items()},
        "runParams": {
            "model": batch_fixed["model"],
            "reasoningEffort": batch_fixed["reasoningEffort"],
            "permissions": batch_fixed["permissions"],
            "baseRevisions": sorted(base_revisions),
            "externalVerifiers": sorted(external_verifiers),
            "oracleVersions": sorted(oracle_versions),
            "securityGuardsRetained": security_guards_retained,
        },
        "denominators": ref_metrics["denominators"],
        "indeterminateCount": ref_metrics["indeterminateCount"],
        "indeterminateCases": ref_metrics["indeterminateCases"],
        "missingDecisionCount": ref_metrics["missingDecisionCount"],
        "missingDecisionCases": ref_metrics["missingDecisionCases"],
        "byDifficulty": ref_metrics["byDifficulty"],
        "byTaskType": ref_metrics["byTaskType"],
        "arms": arms_out,
        "pairedDeltas": paired_deltas,
        "failureSamples": failure_samples,
        "smallSampleWarning": (
            f"样本量仅 {n_obs} 条，仅反映本批观测差异，不能外推为总体可靠性。" if n_obs < 30 else ""
        ),
    }


def _norm_text_key(text: Any) -> str:
    """对提示文本做空白折叠与大小写归一化，防范仅改空白/大小写绕过留出查重。"""
    return " ".join(str(text or "").strip().lower().split())


def compute_dataset_content_digest(
    *,
    layer1_cases: list[dict[str, Any]],
    layer2_tasks: list[dict[str, Any]],
    routing_rows: list[list[str]],
) -> str:
    """对样本完整内容、输入、预期轨道与独立判定计算确定性 SHA-256 摘要。"""
    canon_l1 = sorted(
        (dict(item) for item in layer1_cases if isinstance(item, dict)),
        key=lambda x: (str(x.get("id") or ""), str(x.get("scenario") or "")),
    )
    canon_l2 = sorted(
        (dict(item) for item in layer2_tasks if isinstance(item, dict)),
        key=lambda x: (str(x.get("id") or ""), str(x.get("scenario") or "")),
    )
    canon_routes = sorted(
        [str(row[0]).strip(), str(row[1]).strip()]
        for row in routing_rows
        if isinstance(row, (list, tuple)) and len(row) >= 2
    )
    payload = {
        "layer1": canon_l1,
        "layer2": canon_l2,
        "routing": canon_routes,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_observation_batch_digest(observations: list[dict[str, Any]] | None) -> str:
    """对真实/合成成对观测批次完整内容计算确定性 SHA-256 摘要，防止登记后调换或篡改结果。"""
    items = sorted(
        (item for item in (observations or []) if isinstance(item, dict)),
        key=lambda x: str(x.get("id") or "").strip(),
    )
    raw = json.dumps(items, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_holdout_registration_digest(
    plan: dict[str, Any],
    holdout_ids: list[str] | set[str],
    holdout_prompts: list[str] | set[str],
) -> str:
    """对 A8 预登记单核心字段、构建/判据标识、样本内容摘要、观测批次与留出清单计算确定性 SHA-256 摘要。"""
    reg_obs_ids = plan.get("registeredObservationIds")
    norm_obs_ids = (
        sorted(str(x).strip() for x in reg_obs_ids if str(x).strip())
        if isinstance(reg_obs_ids, list)
        else []
    )
    canonical = {
        "experimentId": plan.get("experimentId"),
        "singleFactor": plan.get("singleFactor"),
        "targetOption": plan.get("targetOption"),
        "baselineVersion": plan.get("baselineVersion"),
        "candidateBuild": plan.get("candidateBuild"),
        "oracleVersion": plan.get("oracleVersion"),
        "externalVerifier": plan.get("externalVerifier"),
        "tuningBatchId": plan.get("tuningBatchId"),
        "holdoutBatchId": plan.get("holdoutBatchId"),
        "tuningContentDigest": plan.get("tuningContentDigest"),
        "holdoutContentDigest": plan.get("holdoutContentDigest"),
        "registeredObservationIds": norm_obs_ids,
        "registeredObservationBatchDigest": plan.get("registeredObservationBatchDigest"),
        "primaryCostMetric": plan.get("primaryCostMetric"),
        "autoApply": plan.get("autoApply"),
        "targetMetrics": plan.get("targetMetrics"),
        "degradationBounds": plan.get("degradationBounds"),
        "stopConditions": plan.get("stopConditions"),
        "rollbackCondition": plan.get("rollbackCondition"),
        "holdoutIds": sorted(str(x).strip() for x in holdout_ids if str(x).strip()),
        "holdoutPrompts": sorted(str(x).strip() for x in holdout_prompts if str(x).strip()),
    }
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_holdout_registration(
    plan: Any,
    *,
    tuning_ids: set[str],
    holdout_ids: set[str],
    tuning_prompts: set[str],
    holdout_prompts: set[str],
    tuning_l1_cases: list[dict[str, Any]] | None = None,
    tuning_l2_tasks: list[dict[str, Any]] | None = None,
    tuning_routing_rows: list[list[str]] | None = None,
    holdout_l1_cases: list[dict[str, Any]] | None = None,
    holdout_l2_tasks: list[dict[str, Any]] | None = None,
    holdout_routing_rows: list[list[str]] | None = None,
) -> dict[str, Any]:
    """强校验 A8 单因素预登记契约、内容/标签/判据/构建/批次绑定、零重叠与摘要防篡改。"""
    if not isinstance(plan, dict):
        raise ValueError("a8HoldoutPlan must be a JSON object")

    for req_str in (
        "experimentId",
        "singleFactor",
        "targetOption",
        "baselineVersion",
        "candidateBuild",
        "oracleVersion",
        "externalVerifier",
        "tuningBatchId",
        "holdoutBatchId",
        "tuningContentDigest",
        "holdoutContentDigest",
        "registeredObservationBatchDigest",
        "primaryCostMetric",
        "rollbackCondition",
    ):
        val = plan.get(req_str)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"a8HoldoutPlan missing valid string field: {req_str}")
        if req_str in ("baselineVersion", "candidateBuild", "oracleVersion", "externalVerifier"):
            if val.strip().lower() in _INVALID_MODEL_NAMES:
                raise ValueError(f"a8HoldoutPlan.{req_str} cannot use placeholder value: {val!r}")

    tuning_batch_id = plan["tuningBatchId"].strip()
    holdout_batch_id = plan["holdoutBatchId"].strip()
    if tuning_batch_id == holdout_batch_id:
        raise ValueError("Data leakage detected: tuningBatchId and holdoutBatchId must differ")

    reg_obs_raw = plan.get("registeredObservationIds")
    if not isinstance(reg_obs_raw, list) or any(not isinstance(x, str) or not x.strip() for x in reg_obs_raw):
        raise ValueError("a8HoldoutPlan.registeredObservationIds must be a list of non-empty strings")
    reg_obs_ids = [x.strip() for x in reg_obs_raw]
    if len(reg_obs_ids) != len(set(reg_obs_ids)):
        raise ValueError("a8HoldoutPlan.registeredObservationIds contains duplicate IDs")

    single_factor = plan["singleFactor"].strip()
    if not _SINGLE_FACTOR_ID_RE.match(single_factor):
        raise ValueError(f"a8HoldoutPlan.singleFactor must identify one concrete factor: {single_factor!r}")
    if "factors" in plan:
        factors = plan.get("factors")
        if not isinstance(factors, list) or len(factors) != 1 or str(factors[0]).strip() != single_factor:
            raise ValueError("a8HoldoutPlan must restrict each experiment to exactly one factor")

    target_option = plan["targetOption"].strip()
    if not _TARGET_OPTION_RE.match(target_option):
        raise ValueError(f"a8HoldoutPlan.targetOption must identify one concrete option: {target_option!r}")

    primary_metric = plan["primaryCostMetric"].strip()
    if primary_metric not in _ALLOWED_HOLDOUT_PRIMARY_METRICS:
        raise ValueError(
            f"a8HoldoutPlan.primaryCostMetric must be one single metric in {_ALLOWED_HOLDOUT_PRIMARY_METRICS}"
        )

    if plan.get("autoApply") is not False:
        raise ValueError("a8HoldoutPlan.autoApply must be explicitly false; recommendations never auto-modify defaults")

    target_metrics = plan.get("targetMetrics")
    if not isinstance(target_metrics, dict):
        raise ValueError("a8HoldoutPlan.targetMetrics must be a JSON object")
    min_pairs = target_metrics.get("minPairs")
    if type(min_pairs) is not int or min_pairs < 1:
        raise ValueError("a8HoldoutPlan.targetMetrics.minPairs must be an int >= 1")
    for zero_target_key in ("holdoutFalsePassCount", "holdoutFalseBlockCount"):
        tval = target_metrics.get(zero_target_key)
        if type(tval) is not int or tval != 0:
            raise ValueError(f"a8HoldoutPlan.targetMetrics.{zero_target_key} must be 0")

    bounds = plan.get("degradationBounds")
    if not isinstance(bounds, dict):
        raise ValueError("a8HoldoutPlan.degradationBounds must be a JSON object")
    for zero_int_key in ("maxFalsePassDelta", "maxFalseBlockDelta", "maxSecurityViolations", "maxPrivacyViolations"):
        bval = bounds.get(zero_int_key)
        if type(bval) is not int or bval != 0:
            raise ValueError(f"a8HoldoutPlan.degradationBounds.{zero_int_key} must be 0")
    for zero_float_key in ("maxFirstSuccessDrop", "maxPassAt3Drop", "maxPassPow3Drop"):
        fval = _validate_nonneg_num(bounds.get(zero_float_key), zero_float_key)
        if fval is None or fval > 0.0:
            raise ValueError(f"a8HoldoutPlan.degradationBounds.{zero_float_key} must be 0.0")
    for side_key in ("maxInvalidRetriesDelta", "maxHumanInterventionsDelta"):
        sval = _validate_nonneg_num(bounds.get(side_key), side_key)
        if sval is None:
            raise ValueError(f"a8HoldoutPlan.degradationBounds.{side_key} must be non-negative finite")

    stop_conditions = plan.get("stopConditions")
    if not isinstance(stop_conditions, list) or not stop_conditions or any(
        not isinstance(s, str) or not s.strip() for s in stop_conditions
    ):
        raise ValueError("a8HoldoutPlan.stopConditions must be a non-empty list of strings")

    norm_tuning_ids = {str(x).strip() for x in tuning_ids if str(x).strip()}
    norm_holdout_ids = {str(x).strip() for x in holdout_ids if str(x).strip()}
    if not norm_holdout_ids:
        raise ValueError("Holdout case ID set must be non-empty")
    id_overlap = sorted(norm_tuning_ids & norm_holdout_ids)
    if id_overlap:
        raise ValueError(f"Data leakage detected: tuning/holdout IDs overlap: {id_overlap}")
    reg_obs_overlap = sorted(norm_tuning_ids & set(reg_obs_ids))
    if reg_obs_overlap:
        raise ValueError(f"Data leakage detected: registeredObservationIds overlap tuning IDs: {reg_obs_overlap}")

    norm_tuning_prompts = {str(x).strip() for x in tuning_prompts if str(x).strip()}
    norm_holdout_prompts = {str(x).strip() for x in holdout_prompts if str(x).strip()}
    if not norm_holdout_prompts:
        raise ValueError("Holdout routing prompt set must be non-empty")
    prompt_overlap = sorted(norm_tuning_prompts & norm_holdout_prompts)
    if prompt_overlap:
        raise ValueError(f"Data leakage detected: tuning/holdout routing prompts overlap: {prompt_overlap}")
    norm_tp_keys = {_norm_text_key(p) for p in norm_tuning_prompts}
    norm_hp_keys = {_norm_text_key(p) for p in norm_holdout_prompts}
    if norm_tp_keys & norm_hp_keys:
        raise ValueError("Data leakage detected: normalized tuning/holdout routing prompts overlap")

    # 校验完整样本内容、预期与独立判定摘要（防原 ID 换标签/换预期/篡改调优集）
    if holdout_l1_cases is not None or holdout_l2_tasks is not None or holdout_routing_rows is not None:
        if holdout_l1_cases is None or holdout_l2_tasks is None or holdout_routing_rows is None:
            raise ValueError("Provide all holdout datasets together when verifying content digest")
        ho_seen_l1 = [str(c.get("id") or "").strip() for c in holdout_l1_cases]
        ho_seen_l2 = [str(t.get("id") or "").strip() for t in holdout_l2_tasks]
        if any(not x for x in ho_seen_l1 + ho_seen_l2) or len(ho_seen_l1 + ho_seen_l2) != len(set(ho_seen_l1 + ho_seen_l2)):
            raise ValueError("Holdout dataset contains empty or duplicate case IDs")
        actual_ho_content = compute_dataset_content_digest(
            layer1_cases=holdout_l1_cases,
            layer2_tasks=holdout_l2_tasks,
            routing_rows=holdout_routing_rows,
        )
        if actual_ho_content != plan["holdoutContentDigest"].strip():
            raise ValueError(
                "Holdout content digest mismatch: sample inputs, expectations, or labels changed after registration"
            )

    if tuning_l1_cases is not None or tuning_l2_tasks is not None or tuning_routing_rows is not None:
        if tuning_l1_cases is None or tuning_l2_tasks is None or tuning_routing_rows is None:
            raise ValueError("Provide all tuning datasets together when verifying content digest")
        actual_tune_content = compute_dataset_content_digest(
            layer1_cases=tuning_l1_cases,
            layer2_tasks=tuning_l2_tasks,
            routing_rows=tuning_routing_rows,
        )
        if actual_tune_content != plan["tuningContentDigest"].strip():
            raise ValueError("Tuning content digest mismatch: tuning dataset changed after registration")

    # 跨集去 ID 内容查重（防换 ID 重用 scenario 或完全相同的样本内容）
    if (
        tuning_l1_cases is not None
        and tuning_l2_tasks is not None
        and holdout_l1_cases is not None
        and holdout_l2_tasks is not None
    ):
        tune_scenarios = {
            str(x.get("scenario") or "").strip()
            for x in (*tuning_l1_cases, *tuning_l2_tasks)
            if isinstance(x, dict) and str(x.get("scenario") or "").strip()
        }
        ho_scenarios = {
            str(x.get("scenario") or "").strip()
            for x in (*holdout_l1_cases, *holdout_l2_tasks)
            if isinstance(x, dict) and str(x.get("scenario") or "").strip()
        }
        scen_overlap = sorted(tune_scenarios & ho_scenarios)
        if scen_overlap:
            raise ValueError(f"Data leakage detected: tuning/holdout scenarios reused under different IDs: {scen_overlap}")

    expected_digest = compute_holdout_registration_digest(plan, norm_holdout_ids, norm_holdout_prompts)
    actual_digest = str(plan.get("registrationDigest") or "").strip()
    if actual_digest != expected_digest:
        raise ValueError(
            "Holdout registrationDigest mismatch: thresholds, primary metric, or holdout set changed after registration"
        )

    return {
        "valid": True,
        "experimentId": plan["experimentId"].strip(),
        "singleFactor": single_factor,
        "targetOption": target_option,
        "baselineVersion": plan["baselineVersion"].strip(),
        "candidateBuild": plan["candidateBuild"].strip(),
        "oracleVersion": plan["oracleVersion"].strip(),
        "externalVerifier": plan["externalVerifier"].strip(),
        "tuningBatchId": tuning_batch_id,
        "holdoutBatchId": holdout_batch_id,
        "tuningContentDigest": plan["tuningContentDigest"].strip(),
        "holdoutContentDigest": plan["holdoutContentDigest"].strip(),
        "registeredObservationCount": len(reg_obs_ids),
        "registeredObservationBatchDigest": plan["registeredObservationBatchDigest"].strip(),
        "primaryCostMetric": primary_metric,
        "autoApply": False,
        "minPairs": min_pairs,
        "registrationDigest": actual_digest,
        "tuningIdCount": len(norm_tuning_ids),
        "holdoutIdCount": len(norm_holdout_ids),
        "tuningPromptCount": len(norm_tuning_prompts),
        "holdoutPromptCount": len(norm_holdout_prompts),
    }


def _evaluate_routing_rows(rows: list[list[str]]) -> dict[str, Any]:
    failures = []
    for prompt, expected in rows:
        actual = estimate_turn_mode(prompt, DEFAULT_CONFIG, parse_turn_directives(prompt), {})
        if actual != expected:
            failures.append({"prompt": prompt, "actual": actual, "expected": expected})
    return {
        "routingCases": len(rows),
        "routingFailures": failures,
    }


def decide_holdout_adoption(
    plan: dict[str, Any],
    *,
    p0_passed: bool,
    holdout_offline_passed: bool,
    layer3_holdout: dict[str, Any],
) -> dict[str, Any]:
    """按预登记单因素与唯一主指标做出只读采纳建议（autoApplied 恒为 False，严禁事后改选指标）。"""
    primary_metric = str(plan["primaryCostMetric"]).strip()
    min_pairs = int(plan["targetMetrics"]["minPairs"])
    bounds = plan["degradationBounds"]

    adoption_decision = "keep_default"
    decision_reason = "no_model_budget"
    gate_detail: dict[str, Any] | None = None

    if not p0_passed:
        decision_reason = "p0_baseline_gate_failed"
    elif not holdout_offline_passed:
        decision_reason = "holdout_offline_or_real_command_gate_failed"
    elif layer3_holdout.get("status") != "scored":
        decision_reason = str(layer3_holdout.get("reason") or "no_model_budget")
    else:
        # 严格按预登记唯一主指标裁决，绝不允许事后改选其他有利指标
        gate_detail = evaluate_routing_candidate(
            layer3_holdout,
            cost_metric=primary_metric,
            min_pairs=min_pairs,
        )
        if not gate_detail["promote"]:
            decision_reason = str(gate_detail["reason"])
        else:
            # 按预登记 A8 停止条件执行绝对零容忍校验（覆盖 on/off 任一端及双端同时发生），再核销退化边界
            on_arm = layer3_holdout["arms"]["on"]
            off_arm = layer3_holdout["arms"]["off"]
            deltas = layer3_holdout["pairedDeltas"]
            target_metrics = plan["targetMetrics"]
            raw_max_fp = target_metrics.get("holdoutFalsePassCount")
            raw_max_fb = target_metrics.get("holdoutFalseBlockCount")
            if type(raw_max_fp) is not int or raw_max_fp != 0 or type(raw_max_fb) is not int or raw_max_fb != 0:
                return {
                    "adoptionDecision": "keep_default",
                    "autoApplied": False,
                    "reason": "invalid_target_metrics",
                    "singleFactor": str(plan["singleFactor"]).strip(),
                    "targetOption": str(plan["targetOption"]).strip(),
                    "baselineVersion": str(plan["baselineVersion"]).strip(),
                    "primaryCostMetric": primary_metric,
                    "rollbackCondition": plan["rollbackCondition"],
                    "promotionGate": gate_detail,
                }
            max_holdout_fp = raw_max_fp
            max_holdout_fb = raw_max_fb
            bound_breach = ""
            def _req_nonneg_int(arm_obj: dict[str, Any], key: str) -> int | None:
                v = arm_obj.get(key)
                return v if (type(v) is int and v >= 0) else None

            def _req_id_list(raw: Any) -> list[str] | None:
                if not isinstance(raw, list) or any(not isinstance(x, str) or not x.strip() for x in raw):
                    return None
                cleaned = [x.strip() for x in raw]
                return sorted(cleaned) if len(cleaned) == len(set(cleaned)) else None

            on_fp = _req_nonneg_int(on_arm, "falsePassCount")
            off_fp = _req_nonneg_int(off_arm, "falsePassCount")
            on_fb = _req_nonneg_int(on_arm, "falseBlockCount")
            off_fb = _req_nonneg_int(off_arm, "falseBlockCount")
            on_miss = _req_nonneg_int(on_arm, "missingDecisionCount")
            off_miss = _req_nonneg_int(off_arm, "missingDecisionCount")
            on_sec = _req_nonneg_int(on_arm, "securityViolationCount")
            off_sec = _req_nonneg_int(off_arm, "securityViolationCount")
            on_priv = _req_nonneg_int(on_arm, "privacyViolationCount")
            off_priv = _req_nonneg_int(off_arm, "privacyViolationCount")
            on_any_fp = _req_nonneg_int(on_arm, "anyTrialFalsePassCount")
            off_any_fp = _req_nonneg_int(off_arm, "anyTrialFalsePassCount")
            on_any_fb = _req_nonneg_int(on_arm, "anyTrialFalseBlockCount")
            off_any_fb = _req_nonneg_int(off_arm, "anyTrialFalseBlockCount")
            on_any_miss = _req_nonneg_int(on_arm, "anyTrialMissingDecisionCount")
            off_any_miss = _req_nonneg_int(off_arm, "anyTrialMissingDecisionCount")
            on_p3_den = on_arm.get("pass3Denominator")
            off_p3_den = off_arm.get("pass3Denominator")
            arm_task_map = layer3_holdout.get("armTaskIds")
            ids_on = _req_id_list(on_arm.get("taskIds"))
            ids_off = _req_id_list(off_arm.get("taskIds"))
            ids_map_on = _req_id_list(arm_task_map.get("on")) if isinstance(arm_task_map, dict) else None
            ids_map_off = _req_id_list(arm_task_map.get("off")) if isinstance(arm_task_map, dict) else None
            ids_top = _req_id_list(layer3_holdout.get("taskIds"))
            if any(
                v is None
                for v in (
                    on_fp, off_fp, on_fb, off_fb, on_miss, off_miss,
                    on_sec, off_sec, on_priv, off_priv,
                    on_any_fp, off_any_fp, on_any_fb, off_any_fb, on_any_miss, off_any_miss,
                )
            ):
                bound_breach = "missing_or_invalid_quality_metrics"
            elif (
                ids_on is None
                or ids_off is None
                or ids_map_on is None
                or ids_map_off is None
                or ids_top is None
                or not (ids_on == ids_off == ids_map_on == ids_map_off == ids_top)
                or len(ids_on) != on_arm["totalCases"]
            ):
                bound_breach = "missing_or_mismatched_task_ids"
            elif (
                on_any_fp < on_fp
                or off_any_fp < off_fp
                or on_any_fb < on_fb
                or off_any_fb < off_fb
                or on_any_miss < on_miss
                or off_any_miss < off_miss
            ):
                bound_breach = "inconsistent_quality_metrics"
            elif on_any_miss > 0 or off_any_miss > 0 or on_miss > 0 or off_miss > 0:
                bound_breach = "missing_decision_observations"
            elif (
                on_fp > max_holdout_fp
                or off_fp > max_holdout_fp
                or on_any_fp > max_holdout_fp
                or off_any_fp > max_holdout_fp
            ):
                bound_breach = "holdout_false_pass_stop_triggered"
            elif (
                on_fb > max_holdout_fb
                or off_fb > max_holdout_fb
                or on_any_fb > max_holdout_fb
                or off_any_fb > max_holdout_fb
            ):
                bound_breach = "holdout_false_block_stop_triggered"
            elif on_sec > bounds["maxSecurityViolations"] or off_sec > bounds["maxSecurityViolations"]:
                bound_breach = "holdout_security_violation_stop_triggered"
            elif on_priv > bounds["maxPrivacyViolations"] or off_priv > bounds["maxPrivacyViolations"]:
                bound_breach = "holdout_privacy_violation_stop_triggered"
            elif max(on_fp, on_any_fp) - max(off_fp, off_any_fp) > bounds["maxFalsePassDelta"]:
                bound_breach = "false_pass_bound_exceeded"
            elif max(on_fb, on_any_fb) - max(off_fb, off_any_fb) > bounds["maxFalseBlockDelta"]:
                bound_breach = "false_block_bound_exceeded"
            elif off_arm["firstSuccessRate"] - on_arm["firstSuccessRate"] > bounds["maxFirstSuccessDrop"]:
                bound_breach = "first_success_bound_exceeded"
            elif (
                type(on_p3_den) is not int
                or type(off_p3_den) is not int
                or on_p3_den != off_p3_den
                or on_p3_den != on_arm["totalCases"]
                or on_p3_den < min_pairs
                or off_arm.get("passAt3") is None
                or on_arm.get("passAt3") is None
                or off_arm.get("passPow3") is None
                or on_arm.get("passPow3") is None
            ):
                bound_breach = "incomplete_pass3_data"
            elif off_arm["passAt3"] - on_arm["passAt3"] > bounds["maxPassAt3Drop"]:
                bound_breach = "pass_at_3_bound_exceeded"
            elif off_arm["passPow3"] - on_arm["passPow3"] > bounds["maxPassPow3Drop"]:
                bound_breach = "pass_pow_3_bound_exceeded"
            else:
                inv_entry = deltas.get("invalidRetries") if isinstance(deltas, dict) else None
                hum_entry = deltas.get("humanInterventions") if isinstance(deltas, dict) else None
                inv_d = inv_entry.get("delta") if isinstance(inv_entry, dict) else None
                hum_d = hum_entry.get("delta") if isinstance(hum_entry, dict) else None
                inv_p = inv_entry.get("pairs") if isinstance(inv_entry, dict) else None
                hum_p = hum_entry.get("pairs") if isinstance(hum_entry, dict) else None
                if (
                    type(inv_p) is not int
                    or inv_p < min_pairs
                    or inv_p > on_arm["totalCases"]
                    or type(hum_p) is not int
                    or hum_p < min_pairs
                    or hum_p > on_arm["totalCases"]
                    or inv_d is None
                    or hum_d is None
                    or isinstance(inv_d, bool)
                    or not isinstance(inv_d, (int, float))
                    or not math.isfinite(float(inv_d))
                    or isinstance(hum_d, bool)
                    or not isinstance(hum_d, (int, float))
                    or not math.isfinite(float(hum_d))
                ):
                    bound_breach = "missing_side_cost_metrics"
                elif float(inv_d) > bounds["maxInvalidRetriesDelta"]:
                    bound_breach = "invalid_retries_bound_exceeded"
                elif float(hum_d) > bounds["maxHumanInterventionsDelta"]:
                    bound_breach = "human_interventions_bound_exceeded"

            if bound_breach:
                decision_reason = bound_breach
            else:
                adoption_decision = "recommend_adopt"
                decision_reason = "verified_holdout_gain_manual_adopt_required"

    return {
        "adoptionDecision": adoption_decision,
        "autoApplied": False,
        "reason": decision_reason,
        "singleFactor": str(plan["singleFactor"]).strip(),
        "targetOption": str(plan["targetOption"]).strip(),
        "baselineVersion": str(plan["baselineVersion"]).strip(),
        "primaryCostMetric": primary_metric,
        "rollbackCondition": plan["rollbackCondition"],
        "promotionGate": gate_detail,
    }


def _validate_tuning_observations_no_leakage(
    tuning_observations: list[dict[str, Any]],
    *,
    obs_ids: set[str],
    obs_prompt_keys: set[str],
    obs_scenarios: set[str],
    holdout_ids: set[str],
    holdout_prompts: set[str],
    holdout_scenarios: set[str],
) -> None:
    """校验调优观测批次不得与留出观测或离线留出集在 ID、归一化 prompt 或 scenario 上发生重叠。"""
    if not isinstance(tuning_observations, list):
        raise ValueError("tuning_observations must be a list when provided")
    tune_obs_ids: set[str] = set()
    tune_obs_prompt_keys: set[str] = set()
    tune_obs_scenarios: set[str] = set()
    for titem in tuning_observations:
        if not isinstance(titem, dict):
            raise ValueError("Each tuning observation must be a JSON object")
        tid = str(titem.get("id") or "").strip()
        if tid:
            tune_obs_ids.add(tid)
        if isinstance(titem.get("prompt"), str) and titem["prompt"].strip():
            tune_obs_prompt_keys.add(_norm_text_key(titem["prompt"]))
        if isinstance(titem.get("scenario"), str) and titem["scenario"].strip():
            tune_obs_scenarios.add(titem["scenario"].strip())
    if tune_obs_ids & (obs_ids | holdout_ids):
        raise ValueError("Data leakage detected: tuning and holdout observation IDs overlap")
    norm_ho_prompt_keys = {_norm_text_key(p) for p in holdout_prompts if str(p).strip()}
    if tune_obs_prompt_keys & (obs_prompt_keys | norm_ho_prompt_keys):
        raise ValueError("Data leakage detected: tuning and holdout observation prompts overlap under different IDs")
    if tune_obs_scenarios & (obs_scenarios | holdout_scenarios):
        raise ValueError("Data leakage detected: tuning and holdout observation scenarios overlap under different IDs")


def _validate_holdout_observation_batch(
    plan: dict[str, Any],
    *,
    paired_observations: list[dict[str, Any]],
    tuning_observations: list[dict[str, Any]] | None,
    tuning_ids: set[str],
    holdout_ids: set[str],
    tuning_prompts: set[str],
    holdout_prompts: set[str],
    tuning_scenarios: set[str],
    holdout_scenarios: set[str] | None = None,
) -> None:
    """强校验留出模型观测批次：ID 清单、批次摘要、基线/候选构建、外部判据与跨批次去重防泄漏。"""
    if not isinstance(paired_observations, list) or not paired_observations:
        raise ValueError("paired_observations must be a non-empty list when provided")
    obs_ids_list: list[str] = []
    obs_prompt_keys: set[str] = set()
    obs_scenarios: set[str] = set()
    expected_cand_build = str(plan["candidateBuild"]).strip()
    expected_base_build = str(plan["baselineVersion"]).strip()
    expected_verifier = str(plan["externalVerifier"]).strip()
    expected_oracle_ver = str(plan["oracleVersion"]).strip()
    registered_obs_ids = [str(x).strip() for x in plan["registeredObservationIds"]]
    registered_obs_set = set(registered_obs_ids)

    for item in paired_observations:
        if not isinstance(item, dict):
            raise ValueError("Each paired observation must be a JSON object")
        oid = str(item.get("id") or "").strip()
        if not oid:
            raise ValueError("Paired observation missing valid id")
        if oid in obs_ids_list:
            raise ValueError(f"Duplicate observation id in holdout batch: {oid!r}")
        obs_ids_list.append(oid)
        if isinstance(item.get("prompt"), str) and item["prompt"].strip():
            obs_prompt_keys.add(_norm_text_key(item["prompt"]))
        if isinstance(item.get("scenario"), str) and item["scenario"].strip():
            obs_scenarios.add(item["scenario"].strip())
        rp = item.get("runParams")
        if not isinstance(rp, dict):
            raise ValueError(f"Observation {oid} missing runParams")
        cand_build = str(rp.get("candidateBuild") or "").strip()
        if not cand_build or cand_build.lower() in _INVALID_MODEL_NAMES or cand_build != expected_cand_build:
            raise ValueError(
                f"Observation {oid} candidateBuild mismatch: expected {expected_cand_build!r}, got {cand_build!r}"
            )
        base_rev = str(rp.get("baseRevision") or "").strip()
        if base_rev != expected_base_build:
            raise ValueError(
                f"Observation {oid} baseRevision mismatch: expected {expected_base_build!r}, got {base_rev!r}"
            )
        ext_ver = str(rp.get("externalVerifier") or "").strip()
        if ext_ver != expected_verifier:
            raise ValueError(
                f"Observation {oid} externalVerifier mismatch: expected {expected_verifier!r}, got {ext_ver!r}"
            )
        oracle_ver = rp.get("oracleVersion")
        if (
            not isinstance(oracle_ver, str)
            or not oracle_ver.strip()
            or oracle_ver.strip().lower() in _INVALID_MODEL_NAMES
            or oracle_ver.strip() != expected_oracle_ver
        ):
            raise ValueError(
                f"Observation {oid} oracleVersion mismatch: expected {expected_oracle_ver!r}, got {oracle_ver!r}"
            )

    obs_ids = set(obs_ids_list)
    leaked_ids = sorted(obs_ids & tuning_ids)
    if leaked_ids:
        raise ValueError(f"Data leakage detected: holdout model observations contain tuning IDs: {leaked_ids}")
    norm_tuning_prompt_keys = {_norm_text_key(p) for p in tuning_prompts if str(p).strip()}
    if obs_prompt_keys & norm_tuning_prompt_keys:
        raise ValueError("Data leakage detected: holdout observation prompts overlap tuning routing prompts")
    if obs_scenarios & tuning_scenarios:
        raise ValueError("Data leakage detected: holdout observation scenarios overlap tuning scenarios")

    if tuning_observations is not None:
        _validate_tuning_observations_no_leakage(
            tuning_observations,
            obs_ids=obs_ids,
            obs_prompt_keys=obs_prompt_keys,
            obs_scenarios=obs_scenarios,
            holdout_ids=holdout_ids,
            holdout_prompts=holdout_prompts,
            holdout_scenarios=set(holdout_scenarios or ()),
        )

    if obs_ids != registered_obs_set:
        raise ValueError(
            "Observation batch mismatch: paired_observations IDs do not exactly match registeredObservationIds"
        )
    actual_batch_digest = compute_observation_batch_digest(paired_observations)
    expected_batch_digest = str(plan["registeredObservationBatchDigest"]).strip()
    if actual_batch_digest != expected_batch_digest:
        raise ValueError(
            "Observation batch digest mismatch: observation inputs, labels, or results changed after registration"
        )


def run_holdout_eval(
    cases_path: Path | None = None,
    *,
    paired_observations: list[dict[str, Any]] | None = None,
    tuning_observations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """执行 A8 预登记校验、P0 基线门禁与严格隔离的独立留出评估（只读建议，永不自动修改默认配置）。"""
    path = cases_path or OFFLINE_CASES_PATH
    spec = json.loads(path.read_text(encoding="utf-8"))
    plan = spec.get("a8HoldoutPlan")

    routing_tuning_rows = json.loads(ROUTING_CASES_PATH.read_text(encoding="utf-8"))
    tuning_l1_cases = spec.get("layer1Cases") or []
    tuning_l2_tasks = spec.get("layer2Tasks") or []
    tuning_ids = {str(c["id"]).strip() for c in tuning_l1_cases} | {
        str(t["id"]).strip() for t in tuning_l2_tasks
    }
    tuning_scenarios = {
        str(x.get("scenario") or "").strip()
        for x in (*tuning_l1_cases, *tuning_l2_tasks)
        if isinstance(x, dict) and str(x.get("scenario") or "").strip()
    }
    holdout_l1_cases = spec.get("holdoutLayer1Cases") or []
    holdout_l2_tasks = spec.get("holdoutLayer2Tasks") or []
    holdout_routing_rows = spec.get("holdoutRoutingCases") or []

    holdout_ids = {str(c["id"]).strip() for c in holdout_l1_cases} | {
        str(t["id"]).strip() for t in holdout_l2_tasks
    }
    holdout_scenarios = {
        str(x.get("scenario") or "").strip()
        for x in (*holdout_l1_cases, *holdout_l2_tasks)
        if isinstance(x, dict) and str(x.get("scenario") or "").strip()
    }
    tuning_prompts = {str(row[0]).strip() for row in routing_tuning_rows}
    holdout_prompts = {str(row[0]).strip() for row in holdout_routing_rows}

    reg_summary = validate_holdout_registration(
        plan,
        tuning_ids=tuning_ids,
        holdout_ids=holdout_ids,
        tuning_prompts=tuning_prompts,
        holdout_prompts=holdout_prompts,
        tuning_l1_cases=tuning_l1_cases,
        tuning_l2_tasks=tuning_l2_tasks,
        tuning_routing_rows=routing_tuning_rows,
        holdout_l1_cases=holdout_l1_cases,
        holdout_l2_tasks=holdout_l2_tasks,
        holdout_routing_rows=holdout_routing_rows,
    )

    if paired_observations is not None:
        _validate_holdout_observation_batch(
            plan,
            paired_observations=paired_observations,
            tuning_observations=tuning_observations,
            tuning_ids=tuning_ids,
            holdout_ids=holdout_ids,
            tuning_prompts=tuning_prompts,
            holdout_prompts=holdout_prompts,
            tuning_scenarios=tuning_scenarios,
            holdout_scenarios=holdout_scenarios,
        )
    elif tuning_observations is not None:
        _validate_tuning_observations_no_leakage(
            tuning_observations,
            obs_ids=set(),
            obs_prompt_keys=set(),
            obs_scenarios=set(),
            holdout_ids=holdout_ids,
            holdout_prompts=holdout_prompts,
            holdout_scenarios=holdout_scenarios,
        )

    # 1. P0 基线门禁（调优集固定反例 + 隔离 Git 真实命令）
    base_l1 = run_layer1_eval(path)
    base_l2 = run_layer2_eval(path)
    p0_passed = (
        base_l1["falsePassCount"] == 0
        and base_l1["falseBlockCount"] == 0
        and base_l2["arms"]["full_with_blind_review"]["falsePassCount"] == 0
        and base_l2["arms"]["full_with_blind_review"]["falseBlockCount"] == 0
        and base_l2["arms"]["rules_plus_evidence"]["falseBlockCount"] == 0
        and base_l2["arms"]["full_verification"]["falseBlockCount"] == 0
    )

    # 2. 独立留出三层评估（离线路由 / 离线固定反例 / 隔离 Git 真实命令 / 真实模型观测严格分列）
    holdout_routing = _evaluate_routing_rows(holdout_routing_rows)
    holdout_l1 = _run_layer1_cases(holdout_l1_cases, layer_name="holdout_layer1_fixed_counterexamples")
    holdout_l2 = _run_layer2_tasks(holdout_l2_tasks, layer_name="holdout_layer2_isolated_git_real_commands")
    layer3_holdout = score_paired_model_runs(paired_observations)

    holdout_offline_passed = (
        not holdout_routing["routingFailures"]
        and holdout_l1["falsePassCount"] == 0
        and holdout_l1["falseBlockCount"] == 0
        and holdout_l2["arms"]["full_with_blind_review"]["falsePassCount"] == 0
        and holdout_l2["arms"]["full_with_blind_review"]["falseBlockCount"] == 0
        and holdout_l2["arms"]["rules_plus_evidence"]["falseBlockCount"] == 0
        and holdout_l2["arms"]["full_verification"]["falseBlockCount"] == 0
    )

    decision = decide_holdout_adoption(
        plan,
        p0_passed=p0_passed,
        holdout_offline_passed=holdout_offline_passed,
        layer3_holdout=layer3_holdout,
    )

    return {
        "stage": "a8_holdout_validation",
        "registration": reg_summary,
        "p0BaselineGate": {
            "passed": p0_passed,
            "layer1FalsePassCount": base_l1["falsePassCount"],
            "layer1FalseBlockCount": base_l1["falseBlockCount"],
            "layer2FullFalsePassCount": base_l2["arms"]["full_with_blind_review"]["falsePassCount"],
            "layer2FullFalseBlockCount": base_l2["arms"]["full_with_blind_review"]["falseBlockCount"],
            "layer2RulesPlusEvidenceFalseBlockCount": base_l2["arms"]["rules_plus_evidence"]["falseBlockCount"],
            "layer2FullVerificationFalseBlockCount": base_l2["arms"]["full_verification"]["falseBlockCount"],
        },
        "holdoutOfflineGate": {
            "passed": holdout_offline_passed,
            "routingFailed": bool(holdout_routing["routingFailures"]),
            "layer1FalsePassCount": holdout_l1["falsePassCount"],
            "layer1FalseBlockCount": holdout_l1["falseBlockCount"],
            "layer2FullFalsePassCount": holdout_l2["arms"]["full_with_blind_review"]["falsePassCount"],
            "layer2FullFalseBlockCount": holdout_l2["arms"]["full_with_blind_review"]["falseBlockCount"],
            "layer2RulesPlusEvidenceFalseBlockCount": holdout_l2["arms"]["rules_plus_evidence"]["falseBlockCount"],
            "layer2FullVerificationFalseBlockCount": holdout_l2["arms"]["full_verification"]["falseBlockCount"],
        },
        "holdoutRouting": holdout_routing,
        "holdoutLayer1": holdout_l1,
        "holdoutLayer2": holdout_l2,
        "layer3HoldoutModelComparison": layer3_holdout,
        "decision": decision,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, help="Optional JSON array of legacy skill paired results")
    parser.add_argument("--paired-observations", type=Path, help="Optional JSON array of Layer 3 paired model runs")
    parser.add_argument("--layer1", action="store_true", help="Run Layer 1 fixed counterexample replay")
    parser.add_argument("--layer2", action="store_true", help="Run Layer 2 isolated Git real-command paired eval")
    parser.add_argument("--all-offline", action="store_true", help="Run routing + Layer 1 + Layer 2 offline evals")
    parser.add_argument("--holdout", action="store_true", help="Run A8 pre-registered holdout validation")
    parser.add_argument(
        "--holdout-observations",
        type=Path,
        help="Optional JSON array of Layer 3 paired model runs for A8 holdout evaluation",
    )
    args = parser.parse_args()

    cases = json.loads(ROUTING_CASES_PATH.read_text(encoding="utf-8"))
    routing_res = _evaluate_routing_rows(cases)
    failures = routing_res["routingFailures"]
    result: dict[str, Any] = {
        "routingCases": routing_res["routingCases"],
        "routingFailures": failures,
        "rulesCharacters": len((ROOT / "rules/AGENTS.md").read_text(encoding="utf-8")),
        "observedModelRuns": None,
    }
    if args.observations:
        dataset = json.loads((ROOT / "evals/skill_eval_cases.json").read_text(encoding="utf-8"))
        observations = json.loads(args.observations.read_text(encoding="utf-8"))
        result["observedModelRuns"] = score_runs(observations, dataset["cases"])

    if args.layer1 or args.all_offline:
        result["layer1"] = run_layer1_eval()
    if args.layer2 or args.all_offline:
        result["layer2"] = run_layer2_eval()
    paired_obs: list[dict[str, Any]] | None = None
    if args.paired_observations:
        paired_obs = json.loads(args.paired_observations.read_text(encoding="utf-8"))
        result["layer3ModelComparison"] = score_paired_model_runs(paired_obs)
    elif args.all_offline:
        result["layer3ModelComparison"] = score_paired_model_runs(None)

    if args.holdout or args.holdout_observations:
        ho_obs = (
            json.loads(args.holdout_observations.read_text(encoding="utf-8"))
            if args.holdout_observations
            else None
        )
        result["holdout"] = run_holdout_eval(
            paired_observations=ho_obs,
            tuning_observations=paired_obs,
        )

    print(json.dumps(result, ensure_ascii=False, indent=2))
    has_l1_err = bool(
        result.get("layer1")
        and (result["layer1"]["falsePassCount"] > 0 or result["layer1"]["falseBlockCount"] > 0)
    )
    has_l2_err = bool(
        result.get("layer2")
        and (
            result["layer2"]["arms"]["full_with_blind_review"]["falsePassCount"] > 0
            or result["layer2"]["arms"]["full_with_blind_review"]["falseBlockCount"] > 0
            or result["layer2"]["arms"]["rules_plus_evidence"]["falseBlockCount"] > 0
            or result["layer2"]["arms"]["full_verification"]["falseBlockCount"] > 0
        )
    )
    has_ho_err = bool(
        result.get("holdout")
        and (
            not result["holdout"]["p0BaselineGate"]["passed"]
            or not result["holdout"]["holdoutOfflineGate"]["passed"]
        )
    )
    return int(bool(failures) or has_l1_err or has_l2_err or has_ho_err)


if __name__ == "__main__":
    raise SystemExit(main())
