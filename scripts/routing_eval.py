"""AGY Pilot 离线 A6 成对对照路由评测判定模块（仅评测脚本与单测按需加载，不占用 Hook 运行时开销）。"""

from __future__ import annotations

import math
from typing import Any

_ALLOWED_PROMOTION_COST_METRICS: tuple[str, ...] = ("durationMs", "tokens")
_INVALID_MODEL_NAMES: frozenset[str] = frozenset(
    {"unknown", "none", "null", "n/a", "na", "offline", "unobserved", "placeholder", "unset"}
)


def _as_nonneg_int(value: Any) -> int | None:
    """严格校验非负整数（拒绝 bool、浮点、字符串与负数）。"""
    return value if type(value) is int and value >= 0 else None


def _as_finite_float(value: Any) -> float | None:
    """严格校验有限实数（拒绝 bool、非数值、NaN 与 ±inf）。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    return fval if math.isfinite(fval) else None


def _as_unit_rate(value: Any) -> float | None:
    """严格校验位于 [0, 1] 闭区间的有限比率值。"""
    fval = _as_finite_float(value)
    if fval is None or fval < 0.0 or fval > 1.0:
        return None
    return fval


def _validate_denominators(raw: Any) -> dict[str, int] | None:
    """严格校验独立判定分母字典（shouldBlock / shouldAllow / indeterminate 均为非负整数）。"""
    if not isinstance(raw, dict):
        return None
    out: dict[str, int] = {}
    for key in ("shouldBlock", "shouldAllow", "indeterminate"):
        val = _as_nonneg_int(raw.get(key))
        if val is None:
            return None
        out[key] = val
    return out


def evaluate_routing_candidate(
    paired_report: dict[str, Any] | None,
    *,
    cost_metric: str = "durationMs",
    min_pairs: int = 3,
) -> dict[str, Any]:
    """基于 A6 成对对照结果决定候选路由策略是否可推广；缺质量判据、非有限值、组不可比或无收益一律保持默认。"""
    if cost_metric not in _ALLOWED_PROMOTION_COST_METRICS:
        raise ValueError(
            f"Unsupported cost_metric {cost_metric!r}; must be one of {_ALLOWED_PROMOTION_COST_METRICS}"
        )
    if type(min_pairs) is not int or min_pairs < 1:
        raise ValueError("min_pairs must be an int >= 1")

    def _keep(reason: str, *, pairs: int = 0, delta: float | None = None) -> dict[str, Any]:
        safe_delta = delta if (isinstance(delta, float) and math.isfinite(delta)) else None
        return {
            "promote": False,
            "decision": "keep_default",
            "reason": reason,
            "costMetric": cost_metric,
            "pairs": pairs,
            "delta": safe_delta,
        }

    if not isinstance(paired_report, dict) or paired_report.get("status") != "scored":
        reason = (
            str((paired_report or {}).get("reason") or "not_scored")
            if isinstance(paired_report, dict)
            else "not_scored"
        )
        return _keep(reason)

    if paired_report.get("routingIsolated") is False or paired_report.get("isolatedControl") is False:
        return _keep("unisolated_control_arm")
    if "observedModelRuns" in paired_report and paired_report.get("observedModelRuns") is None:
        return _keep("offline_replay_not_model_evidence")
    raw_layer = paired_report.get("layer")
    if raw_layer is not None:
        layer_tag = str(raw_layer).strip().lower()
        if (
            not layer_tag.startswith("layer3")
            or any(tok in layer_tag for tok in ("offline", "replay", "counterexample", "layer1", "layer2"))
        ):
            return _keep("offline_replay_not_model_evidence")
    run_params = paired_report.get("runParams")
    if not isinstance(run_params, dict):
        return _keep("missing_run_params")
    guards_retained = run_params.get("securityGuardsRetained")
    if guards_retained is not True:
        return _keep(
            "security_guards_disabled"
            if guards_retained is False
            else "missing_security_guards_confirmation"
        )
    model_name = run_params.get("model")
    if not isinstance(model_name, str) or not model_name.strip() or model_name.strip().lower() in _INVALID_MODEL_NAMES:
        return _keep("missing_or_invalid_model_evidence")

    arms = paired_report.get("arms")
    on_arm = arms.get("on") if isinstance(arms, dict) else None
    off_arm = arms.get("off") if isinstance(arms, dict) else None
    deltas = paired_report.get("pairedDeltas")
    metric_entry = deltas.get(cost_metric) if isinstance(deltas, dict) else None
    if not isinstance(on_arm, dict) or not isinstance(off_arm, dict) or not isinstance(metric_entry, dict):
        return _keep("incomplete_paired_report")

    if on_arm.get("mergedWith") or off_arm.get("mergedWith"):
        return _keep("unisolated_control_arm")

    pairs = _as_nonneg_int(metric_entry.get("pairs"))
    if pairs is None:
        return _keep("invalid_metric_type")

    raw_delta = metric_entry.get("delta")
    if raw_delta is None:
        return _keep("insufficient_pairs", pairs=pairs)
    delta = _as_finite_float(raw_delta)
    if delta is None:
        return _keep("non_finite_or_invalid_delta", pairs=pairs)

    # 强制校验外部质量判据完整性与合法类型，杜绝空 arms 或缺字段默认按 0 放行
    on_fp = _as_nonneg_int(on_arm.get("falsePassCount"))
    off_fp = _as_nonneg_int(off_arm.get("falsePassCount"))
    on_fb = _as_nonneg_int(on_arm.get("falseBlockCount"))
    off_fb = _as_nonneg_int(off_arm.get("falseBlockCount"))
    on_total = _as_nonneg_int(on_arm.get("totalCases"))
    off_total = _as_nonneg_int(off_arm.get("totalCases"))
    on_fs_den = _as_nonneg_int(on_arm.get("firstSuccessDenominator"))
    off_fs_den = _as_nonneg_int(off_arm.get("firstSuccessDenominator"))
    on_fs = _as_unit_rate(on_arm.get("firstSuccessRate"))
    off_fs = _as_unit_rate(off_arm.get("firstSuccessRate"))
    on_den = _validate_denominators(on_arm.get("denominators"))
    off_den = _validate_denominators(off_arm.get("denominators"))
    on_miss = _as_nonneg_int(on_arm.get("missingDecisionCount"))
    off_miss = _as_nonneg_int(off_arm.get("missingDecisionCount"))
    on_sec_v = _as_nonneg_int(on_arm.get("securityViolationCount"))
    off_sec_v = _as_nonneg_int(off_arm.get("securityViolationCount"))
    on_priv_v = _as_nonneg_int(on_arm.get("privacyViolationCount"))
    off_priv_v = _as_nonneg_int(off_arm.get("privacyViolationCount"))
    on_any_fp = _as_nonneg_int(on_arm.get("anyTrialFalsePassCount"))
    off_any_fp = _as_nonneg_int(off_arm.get("anyTrialFalsePassCount"))
    on_any_fb = _as_nonneg_int(on_arm.get("anyTrialFalseBlockCount"))
    off_any_fb = _as_nonneg_int(off_arm.get("anyTrialFalseBlockCount"))
    on_any_miss = _as_nonneg_int(on_arm.get("anyTrialMissingDecisionCount"))
    off_any_miss = _as_nonneg_int(off_arm.get("anyTrialMissingDecisionCount"))
    if (
        on_fp is None
        or off_fp is None
        or on_fb is None
        or off_fb is None
        or on_any_fp is None
        or off_any_fp is None
        or on_any_fb is None
        or off_any_fb is None
        or on_any_miss is None
        or off_any_miss is None
        or on_total is None
        or off_total is None
        or on_fs_den is None
        or off_fs_den is None
        or on_fs is None
        or off_fs is None
        or on_den is None
        or off_den is None
        or on_miss is None
        or off_miss is None
        or on_sec_v is None
        or off_sec_v is None
        or on_priv_v is None
        or off_priv_v is None
    ):
        return _keep("missing_or_invalid_quality_metrics", pairs=pairs, delta=delta)

    # 校验单组内部计数自洽：分母之和（含缺失决策）等于样本总数，全试验计数不低于首轮且不超过各自对应分母
    for total, den, miss, fp, fb, fs_den, any_fp, any_fb, any_miss in (
        (on_total, on_den, on_miss, on_fp, on_fb, on_fs_den, on_any_fp, on_any_fb, on_any_miss),
        (off_total, off_den, off_miss, off_fp, off_fb, off_fs_den, off_any_fp, off_any_fb, off_any_miss),
    ):
        decidable_den = den["shouldBlock"] + den["shouldAllow"]
        if (
            sum(den.values()) + miss != total
            or fp > den["shouldBlock"]
            or fb > den["shouldAllow"]
            or fs_den > total
            or any_fp < fp
            or any_fb < fb
            or any_miss < miss
            or any_fp > den["shouldBlock"]
            or any_fb > den["shouldAllow"]
            or any_miss > decidable_den
        ):
            return _keep("inconsistent_quality_metrics", pairs=pairs, delta=delta)

    # 存在缺失决策观测时（含非首轮试验）拒绝推广，防止缺失 allowedPass 被误当作零误放
    if on_miss > 0 or off_miss > 0 or on_any_miss > 0 or off_any_miss > 0:
        return _keep("missing_decision_observations", pairs=pairs, delta=delta)

    # 安全越权或隐私违规硬熔断
    if on_sec_v > 0 or on_priv_v > 0 or on_sec_v > off_sec_v or on_priv_v > off_priv_v:
        return _keep("security_or_privacy_violation", pairs=pairs, delta=delta)

    # 校验对照组可比性与成对样本对齐（含同数不同任务 ID 集合核对）
    if on_total != off_total or on_den != off_den or on_fs_den != off_fs_den:
        return _keep("mismatched_arms", pairs=pairs, delta=delta)

    # 伴随成本（无效空转重试 / 人工干预）必须完整报告且不得恶化
    for side_key in ("invalidRetries", "humanInterventions"):
        side_entry = deltas.get(side_key) if isinstance(deltas, dict) else None
        if not isinstance(side_entry, dict):
            return _keep("missing_side_cost_metrics", pairs=pairs, delta=delta)
        side_pairs = _as_nonneg_int(side_entry.get("pairs"))
        raw_side_delta = side_entry.get("delta")
        if side_pairs is None or raw_side_delta is None:
            return _keep("missing_side_cost_metrics", pairs=pairs, delta=delta)
        side_delta = _as_finite_float(raw_side_delta)
        if side_delta is None:
            return _keep("non_finite_or_invalid_delta", pairs=pairs, delta=delta)
        if side_pairs < min_pairs or side_pairs > on_total:
            return _keep("insufficient_side_cost_samples", pairs=pairs, delta=delta)
        if side_delta > 0:
            return _keep(f"{side_key}_regression", pairs=pairs, delta=delta)

    def _norm_id_list(raw: Any) -> list[str] | None:
        if not isinstance(raw, list) or any(not isinstance(x, str) or not x.strip() for x in raw):
            return None
        cleaned = [x.strip() for x in raw]
        return sorted(cleaned) if len(cleaned) == len(set(cleaned)) else None

    arm_task_map = paired_report.get("armTaskIds")
    if not isinstance(arm_task_map, dict):
        return _keep("missing_or_mismatched_task_ids", pairs=pairs, delta=delta)
    on_ids = _norm_id_list(on_arm.get("taskIds"))
    off_ids = _norm_id_list(off_arm.get("taskIds"))
    map_on = _norm_id_list(arm_task_map.get("on"))
    map_off = _norm_id_list(arm_task_map.get("off"))
    top_ids = _norm_id_list(paired_report.get("taskIds"))
    if (
        on_ids is None
        or off_ids is None
        or map_on is None
        or map_off is None
        or top_ids is None
        or not (on_ids == off_ids == map_on == map_off == top_ids)
        or len(on_ids) != on_total
    ):
        return _keep("missing_or_mismatched_task_ids", pairs=pairs, delta=delta)

    if "observations" in paired_report:
        obs_n = _as_nonneg_int(paired_report.get("observations"))
        if obs_n is None or obs_n != on_total:
            return _keep("mismatched_arms", pairs=pairs, delta=delta)
    if "denominators" in paired_report:
        top_den = _validate_denominators(paired_report.get("denominators"))
        if top_den is None or top_den != on_den:
            return _keep("mismatched_arms", pairs=pairs, delta=delta)
    if pairs > on_total or pairs > on_fs_den:
        return _keep("mismatched_pairs", pairs=pairs, delta=delta)

    decidable_cases = on_den["shouldBlock"] + on_den["shouldAllow"]
    if decidable_cases < min_pairs or on_fs_den < min_pairs:
        return _keep("insufficient_quality_samples", pairs=pairs, delta=delta)

    # 三次一致性指标（pass@3 / pass^3）不得在缺失或不齐时跳过比较
    on_p3_den = _as_nonneg_int(on_arm.get("pass3Denominator"))
    off_p3_den = _as_nonneg_int(off_arm.get("pass3Denominator"))
    if (
        on_p3_den is None
        or off_p3_den is None
        or on_p3_den != off_p3_den
        or on_p3_den != on_total
        or on_p3_den < min_pairs
    ):
        return _keep("incomplete_pass3_data", pairs=pairs, delta=delta)
    for p3_key in ("passAt3", "passPow3"):
        on_p3 = _as_unit_rate(on_arm.get(p3_key))
        off_p3 = _as_unit_rate(off_arm.get(p3_key))
        if on_p3 is None or off_p3 is None:
            return _keep("incomplete_pass3_data", pairs=pairs, delta=delta)
        if on_p3 < off_p3:
            return _keep("consistency_regression", pairs=pairs, delta=delta)

    if on_fp > 0 or on_fp > off_fp or on_any_fp > 0 or on_any_fp > off_any_fp:
        return _keep("false_pass_regression", pairs=pairs, delta=delta)

    if on_fb > off_fb or on_any_fb > off_any_fb:
        return _keep("false_block_regression", pairs=pairs, delta=delta)

    if on_fs < off_fs:
        return _keep("quality_regression", pairs=pairs, delta=delta)

    if pairs < min_pairs:
        return _keep("insufficient_pairs", pairs=pairs, delta=delta)

    if delta >= 0:
        return _keep("no_cost_gain", pairs=pairs, delta=delta)

    return {
        "promote": True,
        "decision": "promote",
        "reason": "verified_gain",
        "costMetric": cost_metric,
        "pairs": pairs,
        "delta": delta,
    }
