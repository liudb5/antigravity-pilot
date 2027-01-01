"""AGY Pilot 环境预检、阶段耗时拆解、失败归因与修订分列诊断模块（纯标准库，零外联）。

设计原则：
1. 仅记录与解释诊断事实，暂不改变任何交付门禁或通过规则。
2. 保留现有正式硬限制（快照 1500ms、面板等待 6000ms、MCP 子进程 15000ms），绝不放宽。
3. 将客观失败事实与推测原因严格分离；CPU 负载仅作辅助信号，仅有负载相关性时原因保持待定。
4. 诊断与预检样本永不计入正式通过（countsAsFormalPass 恒为 False）。
5. 所有输出均脱敏（命令标签、日志摘要 SHA-256、受控原因码），绝不保存敏感正文或凭据。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    import subprocess


def __getattr__(name: str) -> Any:
    """PEP 562 按需延迟暴露重型标准库，兼顾冷启动提速与外部/测试对 diagnostics.shutil 等属性访问。"""
    if name == "shutil":
        import shutil as mod  # noqa: PLC0415

        globals()["shutil"] = mod
        return mod
    if name == "subprocess":
        import subprocess as mod  # noqa: PLC0415

        globals()["subprocess"] = mod
        return mod
    if name == "tempfile":
        import tempfile as mod  # noqa: PLC0415

        globals()["tempfile"] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

from core.redaction import command_label, redact

# 官方正式限制（与既有模块/脚本一致，仅只读引用，绝不放宽）
WORKTREE_SNAPSHOT_LIMIT_MS = 1500
PANEL_WAIT_LIMIT_MS = 6000
MCP_SUBPROCESS_LIMIT_MS = 15000
PREFLIGHT_WAIT_LIMIT_S = 900  # 15 分钟等待上限

# 初始试点探针参数
DEFAULT_SNAPSHOT_PROBES = 5
DEFAULT_COLD_START_PROBES = 3
DEFAULT_FIRST_SCREEN_PROBES = 1

# 标准耗时阶段枚举
TIMING_STAGES: tuple[str, ...] = (
    "queue",
    "git_snapshot",
    "mcp_cold_start",
    "browser_launch",
    "first_screen_rpc",
    "render",
    "assertion",
)

# 客观失败事实分类枚举
FACT_KINDS: tuple[str, ...] = (
    "assertion_mismatch",
    "direct_timeout",
    "env_fault",
    "input_changed",
    "missing_evidence",
    "suspected_flaky",
    "unknown",
)

_MAX_DIAGNOSTIC_HISTORY = 128
_SAFE_SOURCE_RE = re.compile(r"[^a-zA-Z0-9_.:/-]+")


def _safe_int(val: Any, default: int = 0) -> int:
    return val if type(val) is int and val >= 0 else default


def _safe_opt_int(val: Any) -> int | None:
    return val if type(val) is int else None


def percentile(values: list[int], pct: float) -> float | None:
    """线性插值计算非负数值样本分位数，无样本时返回 None。"""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    pos = (len(ordered) - 1) * pct
    lo = int(pos)
    hi = min(len(ordered) - 1, lo + 1)
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo), 2)


def _percentile(values: list[int], pct: float) -> float:
    val = percentile(values, pct)
    return 0.0 if val is None else val


def make_log_ref(log_text: str | bytes | None = None, source_label: str = "") -> dict[str, Any]:
    """生成零敏感正文的脱敏日志引用（仅含来源短标签、字节数与 SHA-256 摘要）。"""
    safe_src = _SAFE_SOURCE_RE.sub("_", str(source_label or "").strip())[:64]
    if log_text is None:
        return {"source": safe_src, "bytes": 0, "sha256": ""}
    raw = log_text if isinstance(log_text, bytes) else str(log_text).encode("utf-8", "replace")
    return {
        "source": safe_src,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def _normalize_stages(raw_stages: dict[str, Any] | None) -> dict[str, int | None]:
    out: dict[str, int | None] = {k: None for k in TIMING_STAGES}
    if not isinstance(raw_stages, dict):
        return out
    for k in TIMING_STAGES:
        v = raw_stages.get(k)
        if type(v) is int and v >= 0:
            out[k] = v
    return out


def classify_failure(
    *,
    stage: str = "assertion",
    raw_status: str = "unknown",
    exit_code: int | None = None,
    command: str = "",
    elapsed_ms: int | None = None,
    limit_ms: int | None = None,
    reason: str = "",
    snapshot_status: str = "",
    access_errors: int = 0,
    concurrent_changes: int = 0,
    assertion_mismatch: bool = False,
    timed_out: bool = False,
    budget_exhausted: bool = False,
    slow_disk: bool = False,
    input_changed: bool = False,
    missing_evidence: bool = False,
    flaky_observed: bool = False,
    cancelled: bool = False,
    paused: bool = False,
    cpu_load: float | None = None,
    log_text: str | bytes | None = None,
    source_label: str = "",
    recorded_at: int | None = None,
    stages: dict[str, Any] | None = None,
    file_count: int = 0,
    total_bytes: int = 0,
    truncated_reason: str = "",
) -> dict[str, Any]:
    """将客观失败事实与推测原因严格分离，生成可落盘的脱敏诊断归因记录。"""
    eff_stage = stage if stage in TIMING_STAGES else "assertion"
    eff_raw = str(raw_status or "unknown").strip()[:32]
    eff_reason = str(reason or "").strip()[:48]
    eff_trunc = str(truncated_reason or "").strip()[:48]
    cmd_lbl = command_label(command)[:120] if command else ""
    now_ts = int(recorded_at) if type(recorded_at) is int and recorded_at >= 0 else int(time.time())
    load_val = float(cpu_load) if isinstance(cpu_load, (int, float)) and not isinstance(cpu_load, bool) else None
    high_load = load_val is not None and load_val >= 8.0
    over_limit = (
        type(elapsed_ms) is int
        and type(limit_ms) is int
        and limit_ms > 0
        and elapsed_ms > limit_ms
    )

    # 客观事实判定优先级：真实断言不符 > 输入已变 > 直接超时/预算耗尽 > 明确环境故障 > 缺证 > 疑似不稳定 > 未知
    # 注：高负载绝不能覆盖真实的 assertion_mismatch。
    if assertion_mismatch:
        fact_kind = "assertion_mismatch"
        fact_summary = "客观观测到断言结果不符"
    elif input_changed or concurrent_changes > 0 or snapshot_status == "unstable" or eff_reason in (
        "concurrent_change",
        "scope_changed",
        "candidate_changed",
    ):
        fact_kind = "input_changed"
        fact_summary = "执行期间或核验前后输入/工作树发生变化"
    elif timed_out or budget_exhausted or (
        eff_reason in ("time_limit", "preflight_budget_exhausted", "mcp_timeout")
    ) or (over_limit and eff_raw in ("timeout", "truncated", "blocked", "failed", "over_limit")):
        fact_kind = "direct_timeout"
        fact_summary = "超过正式或预检时限触发直接超时/预算耗尽"
    elif slow_disk or access_errors > 0 or snapshot_status == "unreadable" or eff_reason in (
        "io_error",
        "no_git",
        "git_error",
        "mcp_launch_failed",
        "browser_launch_failed",
        "unverified_browser_dependency",
    ):
        fact_kind = "env_fault"
        fact_summary = "客观观测到访问失败或运行环境故障"
    elif missing_evidence or (
        exit_code is None
        and eff_raw in ("unknown", "untested")
        and not cancelled
        and not paused
        and snapshot_status != "truncated"
    ):
        fact_kind = "missing_evidence"
        fact_summary = "缺少明确退出码或可核验证据回执"
    elif flaky_observed:
        fact_kind = "suspected_flaky"
        fact_summary = "同版本同输入观测到相反结果，疑似不稳定"
    else:
        fact_kind = "unknown"
        if cancelled:
            fact_summary = "用户或宿主取消执行"
        elif paused:
            fact_summary = "用户暂停执行"
        elif snapshot_status == "truncated":
            fact_summary = f"快照触发上限截断（{eff_trunc or eff_reason or 'truncated'}）"
        else:
            fact_summary = "客观事实尚不足以确定根因"

    # 推测原因与事实严格分开：仅有 CPU 负载相关性时必须保持待定
    if fact_kind == "assertion_mismatch":
        suspected_status = "not_env_cause" if high_load else "none"
        suspected_cause = "高负载仅作辅助信号，不能解释或豁免断言失败" if high_load else ""
        suspected_basis = "cpu_load_auxiliary_only" if high_load else "direct_assertion_fact"
    elif fact_kind in ("direct_timeout", "env_fault", "input_changed", "missing_evidence"):
        suspected_status = "correlated_load" if high_load else "none"
        suspected_cause = "存在高 CPU 负载相关性，仍需结合阶段耗时独立复核" if high_load else ""
        suspected_basis = "cpu_load_auxiliary_only" if high_load else "direct_fact_only"
    elif high_load:
        suspected_status = "pending_correlation_only"
        suspected_cause = "仅观测到高 CPU 负载相关性，原因仍待定"
        suspected_basis = "cpu_load_correlation_only"
    elif fact_kind == "suspected_flaky":
        suspected_status = "pending"
        suspected_cause = "可能涉及时序竞争、共享状态或环境波动，待稳定复现"
        suspected_basis = "divergent_outcomes"
    else:
        suspected_status = "pending"
        suspected_cause = ""
        suspected_basis = "insufficient_fact"

    # 仅记录脱敏事实字段；诊断本身不放行任何错误
    norm_stages = _normalize_stages(stages)
    if type(elapsed_ms) is int and elapsed_ms >= 0 and norm_stages.get(eff_stage) is None:
        norm_stages[eff_stage] = elapsed_ms

    return {
        "factKind": fact_kind,
        "blocking": True,
        "sampleKind": "diagnostic",
        "countsAsFormalPass": False,
        "fact": {
            "stage": eff_stage,
            "rawStatus": eff_raw,
            "exitCode": _safe_opt_int(exit_code),
            "commandLabel": cmd_lbl,
            "recordedAt": now_ts,
            "elapsedMs": _safe_opt_int(elapsed_ms),
            "limitMs": _safe_opt_int(limit_ms),
            "reason": redact(eff_reason)[:48] if eff_reason else "",
            "snapshotStatus": snapshot_status[:24] if snapshot_status else "",
            "fileCount": _safe_int(file_count),
            "totalBytes": _safe_int(total_bytes),
            "accessErrors": _safe_int(access_errors),
            "concurrentChanges": _safe_int(concurrent_changes),
            "truncatedReason": redact(eff_trunc)[:48] if eff_trunc else "",
            "summary": fact_summary,
            "logRef": make_log_ref(log_text, source_label=source_label),
            "stages": norm_stages,
        },
        "suspected": {
            "status": suspected_status,
            "cause": suspected_cause,
            "basis": suspected_basis,
            "cpuLoad": round(load_val, 2) if load_val is not None else None,
        },
    }


def parse_first_screen_diagnostic_log(
    raw_text: str | bytes,
    *,
    source_label: str = "first-screen-diagnostic",
    limit_ms: int = PANEL_WAIT_LIMIT_MS,
    exit_code: int | None = None,
) -> dict[str, Any]:
    """解析真实首屏 NDJSON 诊断日志（兼容 LF/CRLF），精确拆分各阶段耗时。"""
    text = raw_text.decode("utf-8", "replace") if isinstance(raw_text, bytes) else str(raw_text or "")
    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("k"), str):
            events.append(obj)

    by_key: dict[str, dict[str, Any]] = {}
    for ev in events:
        by_key[ev["k"]] = ev

    def _t(key: str) -> int | None:
        ev = by_key.get(key)
        if not ev:
            return None
        val = ev.get("t")
        return val if type(val) is int and val >= 0 else None

    t_mcp = _t("mcp_init")
    t_html = _t("read_html")
    t_chrome = _t("chrome_launch")
    t_page = _t("new_page")
    t_iframe = _t("iframe_ui_init")
    t_rpc_start = _t("rpc_start")
    t_rpc_end = _t("rpc_end")
    t_wait_done = _t("wait_done")

    mcp_cold_start = t_html if t_html is not None else t_mcp
    browser_launch = (
        max(0, t_page - t_html)
        if (t_page is not None and t_html is not None)
        else (max(0, t_chrome - t_html) if (t_chrome is not None and t_html is not None) else None)
    )
    rpc_ev = by_key.get("rpc_end") or {}
    first_screen_rpc = (
        rpc_ev["ms"]
        if type(rpc_ev.get("ms")) is int and rpc_ev["ms"] >= 0
        else (max(0, t_rpc_end - t_rpc_start) if (t_rpc_end is not None and t_rpc_start is not None) else None)
    )
    iframe_init_ms = max(0, t_iframe - t_page) if (t_iframe is not None and t_page is not None) else None
    wait_tail_ms = max(0, t_wait_done - t_rpc_end) if (t_wait_done is not None and t_rpc_end is not None) else None
    if iframe_init_ms is not None and wait_tail_ms is not None:
        render_ms: int | None = iframe_init_ms + wait_tail_ms
    elif iframe_init_ms is not None:
        render_ms = iframe_init_ms
    elif wait_tail_ms is not None:
        render_ms = wait_tail_ms
    else:
        render_ms = None

    wait_ev = by_key.get("wait_done") or {}
    open_ms = wait_ev.get("open_ms") if type(wait_ev.get("open_ms")) is int and wait_ev["open_ms"] >= 0 else None
    if open_ms is None and t_wait_done is not None and t_page is not None:
        open_ms = max(0, t_wait_done - t_page)

    eff_limit = int(limit_ms) if type(limit_ms) is int and limit_ms > 0 else PANEL_WAIT_LIMIT_MS
    over_limit = open_ms is not None and open_ms > eff_limit
    exceeded_by = max(0, open_ms - eff_limit) if (open_ms is not None and over_limit) else 0
    html_ev = by_key.get("read_html") or {}
    html_bytes = _safe_int(html_ev.get("bytes"))

    stages: dict[str, int | None] = {
        "queue": 0 if events else None,
        "git_snapshot": None,
        "mcp_cold_start": mcp_cold_start,
        "browser_launch": browser_launch,
        "first_screen_rpc": first_screen_rpc,
        "render": render_ms,
        "assertion": None,
    }
    log_ref = make_log_ref(text, source_label=source_label)

    error_ev = by_key.get("preflight_error")
    stage = "first_screen_rpc"
    reason = ""
    raw_status = "error"
    elapsed_ms = open_ms
    if error_ev is not None:
        error_stage = error_ev.get("stage")
        message = str(error_ev.get("message") or "")
        if error_stage in ("mcp_cold_start", "browser_launch", "first_screen_rpc", "render"):
            stage = error_stage
        elif t_page is not None:
            stage = "first_screen_rpc" if t_rpc_start is not None and t_rpc_end is None else "render"
        else:
            stage = "browser_launch" if t_html is not None else "mcp_cold_start"
        legacy_render_timeout = (
            stage == "render" and re.match(r"locator\.waitFor: Timeout \d+ms exceeded\.(?:\r?\n|$)", message)
        )
        if error_ev.get("timedOut") is True or legacy_render_timeout or message == "mcp_rpc_timeout":
            raw_status = "timeout"
            reason = "mcp_timeout" if stage == "mcp_cold_start" else "first_screen_timeout"
        else:
            reason = {
                "mcp_cold_start": "mcp_cold_start_failed",
                "browser_launch": "browser_launch_failed",
                "first_screen_rpc": "first_screen_rpc_failed",
                "render": "first_screen_render_failed",
            }[stage]
        t_error = _t("preflight_error")
        if elapsed_ms is None and t_error is not None and t_page is not None:
            elapsed_ms = max(0, t_error - t_page)
    elif rpc_ev.get("ok") is False:
        reason = "first_screen_rpc_failed"
    elif over_limit:
        stage = "first_screen_rpc" if (first_screen_rpc or 0) >= (render_ms or 0) else "render"
        raw_status = "over_limit"
        reason = "first_screen_timeout"
    elif t_rpc_end is None or open_ms is None:
        if t_rpc_end is not None:
            stage = "render"
        raw_status = "unknown"
        reason = "incomplete_diagnostic_log"
    elif exit_code not in (0, None):
        reason = "first_screen_probe_failed"

    if reason:
        attr = classify_failure(
            stage=stage,
            raw_status=raw_status,
            exit_code=exit_code,
            elapsed_ms=elapsed_ms,
            limit_ms=eff_limit,
            reason=reason,
            command=str(rpc_ev.get("name") or "pilot_get_dashboard"),
            timed_out=raw_status in ("timeout", "over_limit"),
            missing_evidence=reason == "incomplete_diagnostic_log",
            log_text=text,
            source_label=source_label,
            stages=stages,
        )
        fact_kind = attr["factKind"]
        fact = attr["fact"]
        suspected = attr["suspected"]
    else:
        fact_kind = "none"
        fact = {
            "stage": "first_screen_rpc",
            "rawStatus": "ok",
            "exitCode": 0,
            "commandLabel": command_label(str(rpc_ev.get("name") or "pilot_get_dashboard"))[:120],
            "recordedAt": int(time.time()),
            "elapsedMs": open_ms,
            "limitMs": eff_limit,
            "reason": "",
            "summary": "首屏诊断处于正式时限内（健康对照，不计正式通过）",
            "logRef": log_ref,
            "stages": stages,
        }
        suspected = {"status": "none", "cause": "", "basis": "healthy_control", "cpuLoad": None}

    return {
        "sampleKind": "diagnostic",
        "countsAsFormalPass": False,
        "ready": not reason,
        "overLimit": over_limit,
        "limitMs": eff_limit,
        "openMs": open_ms,
        "limitExceededByMs": exceeded_by,
        "htmlBytes": html_bytes,
        "iframeInitMs": iframe_init_ms,
        "waitTailMs": wait_tail_ms,
        "stages": stages,
        "eventCount": len(events),
        "logRef": log_ref,
        "factKind": fact_kind,
        "fact": fact,
        "suspected": suspected,
    }


def calibrate_margins(healthy_samples: list[dict[str, Any]]) -> dict[str, Any]:
    """基于健康样本校准预警余量，绝不放宽官方正式上限。"""
    formal_limits = {
        "git_snapshot": WORKTREE_SNAPSHOT_LIMIT_MS,
        "first_screen_open": PANEL_WAIT_LIMIT_MS,
        "first_screen_rpc": PANEL_WAIT_LIMIT_MS,
        "mcp_subprocess": MCP_SUBPROCESS_LIMIT_MS,
        "mcp_cold_start": MCP_SUBPROCESS_LIMIT_MS,
    }
    stats: dict[str, dict[str, Any]] = {}
    recommended: dict[str, int] = {}
    for key, formal_ms in formal_limits.items():
        vals = [
            s[key]
            for s in healthy_samples
            if isinstance(s, dict) and type(s.get(key)) is int and s[key] >= 0
        ]
        if key == "first_screen_open" and not vals:
            vals = [
                s["open_ms"]
                for s in healthy_samples
                if isinstance(s, dict) and type(s.get("open_ms")) is int and s["open_ms"] >= 0
            ]
        if not vals:
            recommended[key] = formal_ms
            continue
        med = _percentile(vals, 0.50)
        p95 = _percentile(vals, 0.95)
        # 预警线取 P95 的 1.5 倍（至少 P95 + 100ms），但严格封顶于官方正式硬上限
        warn_ms = min(formal_ms, max(int(p95 + 100), int(p95 * 1.5)))
        stats[key] = {"count": len(vals), "median": med, "p95": p95}
        recommended[key] = warn_ms
    return {
        "sampleCount": len(healthy_samples),
        "formalLimitsMs": formal_limits,
        "stats": stats,
        "recommendedWarnMs": recommended,
        "sampleKind": "diagnostic",
        "countsAsFormalPass": False,
    }


def terminate_process_cleanly(proc: subprocess.Popen[Any] | None, *, grace_s: float = 0.5) -> bool:
    """安全终止探测子进程并回收，防止到期/取消遗留孤儿进程。"""
    if proc is None:
        return True
    import subprocess  # noqa: PLC0415

    try:
        if proc.poll() is not None:
            return True
        proc.terminate()
        try:
            proc.wait(timeout=max(0.05, grace_s))
            return True
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=max(0.5, grace_s * 2))
            return proc.poll() is not None
    except OSError:
        return proc.poll() is not None


def run_bounded_preflight(
    *,
    snapshot_probe: Callable[[], dict[str, Any]],
    cold_start_probe: Callable[[], dict[str, Any]],
    first_screen_probe: Callable[[], dict[str, Any]],
    snapshot_probes: int = DEFAULT_SNAPSHOT_PROBES,
    cold_start_probes: int = DEFAULT_COLD_START_PROBES,
    first_screen_probes: int = DEFAULT_FIRST_SCREEN_PROBES,
    allow_without_first_screen: bool = False,
    candidate_fingerprint_fn: Callable[[], str] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    cancel_check: Callable[[], bool] | None = None,
    pause_check: Callable[[], bool] | None = None,
    cleanup_fn: Callable[[], Any] | None = None,
    max_wait_s: float = PREFLIGHT_WAIT_LIMIT_S,
    retry_interval_s: float = 10.0,
    max_attempts: int | None = None,
    formal_started_at: float | None = None,
    preflight_started_at: float | None = None,
    cpu_load: float | None = None,
) -> dict[str, Any]:
    """执行有界预检（5 次快照 + 3 次独立冷启动 + 1 次真实首屏），探针间/返回前/异常时强制检查取消、超时并清理。"""
    start_t = float(clock() if preflight_started_at is None else preflight_started_at)
    eff_formal_start = float(formal_started_at) if formal_started_at is not None else start_t
    eff_max_wait = max(0.0, float(max_wait_s))
    eff_interval = max(0.0, float(retry_interval_s))
    screen_count = int(first_screen_probes)
    eff_max_attempts = max(1, int(max_attempts)) if (type(max_attempts) is int and max_attempts > 0) else None
    initial_candidate_meta: dict[str, Any] = {}
    if candidate_fingerprint_fn is not None:
        raw_init_cand = candidate_fingerprint_fn()
        initial_candidate_meta = _extract_candidate_meta(raw_init_cand)
        initial_candidate = initial_candidate_meta["fingerprint"]
    else:
        initial_candidate = ""
    attempts = 0

    def _run_cleanup() -> None:
        if cleanup_fn is not None:
            cleanup_fn()

    def _finish(
        status: str,
        *,
        reason: str = "",
        fact_kind: str = "none",
        blocking: bool = True,
        restart_allowed: bool = True,
        candidate_reconfirmed: bool = False,
        attempts_exhausted: bool = False,
        stage_results: dict[str, Any] | None = None,
        failure_detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now_t = float(clock())
        wait_ms = max(0, int((now_t - start_t) * 1000))
        # 正式执行计时严格不受预检或等待影响，绝不扣减预检等待耗时
        formal_ms = max(0, int((now_t - eff_formal_start) * 1000))
        return {
            "status": status,
            "blocking": blocking,
            "reason": reason,
            "factKind": fact_kind,
            "restartAllowed": restart_allowed,
            "sampleKind": "diagnostic",
            "countsAsFormalPass": False,
            "attempts": attempts,
            "maxAttempts": eff_max_attempts,
            "attemptsExhausted": bool(attempts_exhausted),
            "preflightWaitMs": wait_ms,
            "formalElapsedMs": formal_ms,
            "preflightPausedFormalTimer": False,
            "candidateReconfirmed": candidate_reconfirmed,
            "firstScreenProbed": any(
                probe.get("status") == "ok" and probe.get("cachedRpcOnly") is not True
                for probe in (stage_results or {}).get("firstScreens", [])
            ),
            "initialCandidate": initial_candidate[:64],
            "formalLimitsMs": {
                "git_snapshot": WORKTREE_SNAPSHOT_LIMIT_MS,
                "first_screen_open": PANEL_WAIT_LIMIT_MS,
                "mcp_subprocess": MCP_SUBPROCESS_LIMIT_MS,
                "preflight_wait_s": PREFLIGHT_WAIT_LIMIT_S,
            },
            "probes": stage_results or {},
            "failure": failure_detail,
        }

    def _abort_if_needed(stage_results: dict[str, Any] | None = None, *, stage: str = "queue") -> dict[str, Any] | None:
        if cancel_check and cancel_check():
            _run_cleanup()
            detail = classify_failure(
                stage=stage,
                raw_status="cancelled",
                cancelled=True,
                reason="user_cancelled",
                cpu_load=cpu_load,
            )
            return _finish(
                "cancelled",
                reason="user_cancelled",
                fact_kind=detail["factKind"],
                blocking=True,
                restart_allowed=False,
                stage_results=stage_results,
                failure_detail=detail,
            )
        if pause_check and pause_check():
            _run_cleanup()
            detail = classify_failure(
                stage=stage,
                raw_status="paused",
                paused=True,
                reason="user_paused",
                cpu_load=cpu_load,
            )
            return _finish(
                "paused",
                reason="user_paused",
                fact_kind=detail["factKind"],
                blocking=True,
                restart_allowed=False,
                stage_results=stage_results,
                failure_detail=detail,
            )
        if eff_max_wait > 0.0:
            elapsed_now = float(clock()) - start_t
            if elapsed_now >= eff_max_wait:
                _run_cleanup()
                budget_detail = classify_failure(
                    stage=stage,
                    raw_status="blocked",
                    elapsed_ms=int(elapsed_now * 1000),
                    limit_ms=int(eff_max_wait * 1000),
                    budget_exhausted=True,
                    reason="preflight_budget_exhausted",
                    cpu_load=cpu_load,
                )
                return _finish(
                    "blocked",
                    reason="preflight_budget_exhausted",
                    fact_kind="direct_timeout",
                    blocking=True,
                    restart_allowed=True,
                    stage_results=stage_results,
                    failure_detail=budget_detail,
                )
        return None

    try:
        while True:
            aborted = _abort_if_needed(stage="queue")
            if aborted is not None:
                return aborted

            attempts += 1
            snap_results: list[dict[str, Any]] = []
            cold_results: list[dict[str, Any]] = []
            screen_results: list[dict[str, Any]] = []
            seen_instances: set[str] = set()
            fatal_reason = ""
            fatal_detail: dict[str, Any] | None = None
            retryable = False
            unready_reason = ""
            unready_detail: dict[str, Any] | None = None

            def _cur_summary() -> dict[str, Any]:
                return {
                    "snapshots": snap_results,
                    "coldStarts": cold_results,
                    "firstScreens": screen_results,
                }

            # 1. 连续快照探测（默认 5 次；每次探针前/后检查取消与截止）
            for _ in range(max(1, int(snapshot_probes))):
                aborted = _abort_if_needed(_cur_summary(), stage="git_snapshot")
                if aborted is not None:
                    return aborted
                res = snapshot_probe() or {}
                snap_results.append(res)
                aborted = _abort_if_needed(_cur_summary(), stage="git_snapshot")
                if aborted is not None:
                    return aborted
                st = str(res.get("status") or "unknown")
                el = res.get("elapsedMs")
                lim = int(res.get("maxMs") or WORKTREE_SNAPSHOT_LIMIT_MS)
                if st != "ok" or (type(el) is int and el > lim):
                    retryable = True
                    unready_reason = str(res.get("reason") or ("time_limit" if (type(el) is int and el > lim) else st))
                    unready_detail = classify_failure(
                        stage="git_snapshot",
                        raw_status=st,
                        elapsed_ms=el if type(el) is int else None,
                        limit_ms=lim,
                        reason=unready_reason,
                        snapshot_status=st,
                        access_errors=_safe_int(res.get("accessErrors")),
                        concurrent_changes=_safe_int(res.get("concurrentChanges")),
                        file_count=_safe_int(res.get("fileCount")),
                        total_bytes=_safe_int(res.get("totalBytes")),
                        truncated_reason=str(res.get("truncatedReason") or ""),
                        cpu_load=cpu_load,
                    )
                    break

            # 2. 独立冷启动探测（默认 3 次，禁止复用同一实例 ID；每次探针前/后检查取消与截止）
            if not retryable:
                for _ in range(max(1, int(cold_start_probes))):
                    aborted = _abort_if_needed(_cur_summary(), stage="mcp_cold_start")
                    if aborted is not None:
                        return aborted
                    res = cold_start_probe() or {}
                    cold_results.append(res)
                    aborted = _abort_if_needed(_cur_summary(), stage="mcp_cold_start")
                    if aborted is not None:
                        return aborted
                    inst_id = str(res.get("instanceId") or "").strip()
                    if inst_id:
                        if inst_id in seen_instances:
                            fatal_reason = "cold_start_not_independent"
                            fatal_detail = classify_failure(
                                stage="mcp_cold_start",
                                raw_status="invalid_probe",
                                reason=fatal_reason,
                                missing_evidence=True,
                                cpu_load=cpu_load,
                            )
                            break
                        seen_instances.add(inst_id)
                    st = str(res.get("status") or "unknown")
                    el = res.get("elapsedMs")
                    lim = int(res.get("maxMs") or MCP_SUBPROCESS_LIMIT_MS)
                    if st != "ok" or (type(el) is int and el > lim):
                        retryable = True
                        unready_reason = str(res.get("reason") or ("mcp_timeout" if (type(el) is int and el > lim) else st))
                        unready_detail = classify_failure(
                            stage="mcp_cold_start",
                            raw_status=st,
                            elapsed_ms=el if type(el) is int else None,
                            limit_ms=lim,
                            reason=unready_reason,
                            timed_out=bool(type(el) is int and el > lim),
                            slow_disk=st in ("error", "unreadable"),
                            cpu_load=cpu_load,
                        )
                        break

            # 3. 真实 Chrome 首屏探测（默认 1 次，拒绝热缓存 RPC 冒充；每次探针前/后检查取消与截止）
            if not fatal_reason and not retryable:
                if screen_count < 0 or (screen_count == 0 and not allow_without_first_screen):
                    fatal_reason = "first_screen_probe_required"
                    fatal_detail = classify_failure(
                        stage="first_screen_rpc",
                        raw_status="invalid_probe",
                        reason=fatal_reason,
                        missing_evidence=True,
                        cpu_load=cpu_load,
                    )
                for _ in range(screen_count):
                    aborted = _abort_if_needed(_cur_summary(), stage="first_screen_rpc")
                    if aborted is not None:
                        return aborted
                    res = first_screen_probe() or {}
                    screen_results.append(res)
                    aborted = _abort_if_needed(_cur_summary(), stage="first_screen_rpc")
                    if aborted is not None:
                        return aborted
                    if res.get("cachedRpcOnly") is True:
                        fatal_reason = "cached_rpc_probe_rejected"
                        fatal_detail = classify_failure(
                            stage="first_screen_rpc",
                            raw_status="invalid_probe",
                            reason=fatal_reason,
                            missing_evidence=True,
                            cpu_load=cpu_load,
                        )
                        break
                    st = str(res.get("status") or "unknown")
                    open_ms = res.get("openMs")
                    lim = int(res.get("maxMs") or PANEL_WAIT_LIMIT_MS)
                    if st != "ok" or (type(open_ms) is int and open_ms > lim):
                        retryable = True
                        unready_reason = str(res.get("reason") or ("first_screen_timeout" if (type(open_ms) is int and open_ms > lim) else st))
                        probe_fact = res.get("fact") if isinstance(res.get("fact"), dict) else {}
                        probe_kind = res.get("factKind")
                        unready_detail = classify_failure(
                            stage=probe_fact.get("stage") or "first_screen_rpc",
                            raw_status=probe_fact.get("rawStatus") or st,
                            exit_code=_safe_opt_int(res.get("exitCode")),
                            elapsed_ms=_safe_opt_int(probe_fact.get("elapsedMs", open_ms)),
                            limit_ms=lim,
                            reason=unready_reason,
                            timed_out=probe_kind == "direct_timeout" or st == "timeout" or (
                                probe_kind is None and type(open_ms) is int and open_ms > lim
                            ),
                            slow_disk=probe_kind == "env_fault" or (probe_kind is None and st in ("error", "unreadable")),
                            missing_evidence=probe_kind == "missing_evidence",
                            stages=res.get("stages") if isinstance(res.get("stages"), dict) else None,
                            cpu_load=cpu_load,
                        )
                        if probe_fact.get("logRef"):
                            unready_detail["fact"]["logRef"] = probe_fact["logRef"]
                        break

            probe_summary = _cur_summary()
            if fatal_reason:
                _run_cleanup()
                return _finish(
                    "blocked",
                    reason=fatal_reason,
                    fact_kind=(fatal_detail or {}).get("factKind", "missing_evidence"),
                    blocking=True,
                    restart_allowed=False,
                    stage_results=probe_summary,
                    failure_detail=fatal_detail,
                )

            if not retryable:
                # 准备返回 ready 前再次强制核查取消、暂停与 deadline
                aborted = _abort_if_needed(probe_summary, stage="queue")
                if aborted is not None:
                    return aborted
                # 恢复后重新确认候选指纹（覆盖 build 与 workspace 摘要）；基线或末次无效/变更均不得静默放行
                if candidate_fingerprint_fn is not None:
                    raw_cur_cand = candidate_fingerprint_fn()
                    aborted = _abort_if_needed(probe_summary, stage="queue")
                    if aborted is not None:
                        return aborted
                    cur_cand_meta = _extract_candidate_meta(raw_cur_cand)
                    cur_cand = cur_cand_meta["fingerprint"]
                    # 1. 基线或末次采样本身无效（truncated / unreadable / unstable / 缺 buildDigest / 缺 digest）优先按真实采样原因阻断，
                    # 既不误报 input_changed/candidate_changed，也不静默采用新基线或放行“两次同无效快照”。
                    bad_cand_meta: dict[str, Any] | None = None
                    if not initial_candidate_meta.get("valid", False):
                        bad_cand_meta = initial_candidate_meta
                    elif not cur_cand_meta.get("valid", False):
                        bad_cand_meta = cur_cand_meta
                    if bad_cand_meta is not None:
                        _run_cleanup()
                        b_reason, detail = _classify_invalid_candidate_sample(bad_cand_meta, cpu_load=cpu_load)
                        return _finish(
                            "blocked",
                            reason=b_reason,
                            fact_kind=str(detail.get("factKind") or "unknown"),
                            blocking=True,
                            restart_allowed=True,
                            candidate_reconfirmed=False,
                            stage_results=probe_summary,
                            failure_detail=detail,
                        )
                    # 2. 初始与末次均为合法采样但指纹不一致 -> 确认真实构建或工作树变更
                    if cur_cand != initial_candidate:
                        _run_cleanup()
                        detail = classify_failure(
                            stage="queue",
                            raw_status="candidate_changed",
                            input_changed=True,
                            reason="candidate_changed",
                            cpu_load=cpu_load,
                        )
                        return _finish(
                            "blocked",
                            reason="candidate_changed",
                            fact_kind="input_changed",
                            blocking=True,
                            restart_allowed=True,
                            candidate_reconfirmed=False,
                            stage_results=probe_summary,
                            failure_detail=detail,
                        )
                return _finish(
                    "ready",
                    reason="",
                    fact_kind="none",
                    blocking=False,
                    restart_allowed=True,
                    candidate_reconfirmed=candidate_fingerprint_fn is not None,
                    stage_results=probe_summary,
                    failure_detail=None,
                )

            elapsed_wait = float(clock()) - start_t
            hit_attempts = bool(eff_max_attempts is not None and attempts >= eff_max_attempts)
            if elapsed_wait >= eff_max_wait:
                _run_cleanup()
                budget_detail = classify_failure(
                    stage=(unready_detail or {}).get("fact", {}).get("stage", "queue"),
                    raw_status="blocked",
                    elapsed_ms=int(elapsed_wait * 1000),
                    limit_ms=int(eff_max_wait * 1000),
                    budget_exhausted=True,
                    reason="preflight_budget_exhausted",
                    cpu_load=cpu_load,
                )
                return _finish(
                    "blocked",
                    reason="preflight_budget_exhausted",
                    fact_kind="direct_timeout",
                    blocking=True,
                    restart_allowed=True,
                    attempts_exhausted=hit_attempts,
                    stage_results=probe_summary,
                    failure_detail=budget_detail,
                )
            if hit_attempts:
                _run_cleanup()
                eff_detail = unready_detail or classify_failure(
                    stage="queue",
                    raw_status="unknown",
                    reason=unready_reason or "max_attempts_reached",
                    cpu_load=cpu_load,
                )
                eff_reason = str(unready_reason or (eff_detail.get("fact") or {}).get("reason") or "max_attempts_reached")
                return _finish(
                    "blocked",
                    reason=eff_reason,
                    fact_kind=str(eff_detail.get("factKind") or "unknown"),
                    blocking=True,
                    restart_allowed=True,
                    attempts_exhausted=True,
                    stage_results=probe_summary,
                    failure_detail=eff_detail,
                )

            step_sleep = min(eff_interval, max(0.0, eff_max_wait - elapsed_wait))
            if step_sleep > 0:
                sleep_fn(step_sleep)
                aborted = _abort_if_needed(probe_summary, stage="queue")
                if aborted is not None:
                    return aborted
            elif eff_interval <= 0.0:
                # 零重试间隔且尚未超时：立即止步，既不忙等死循环也不伪造 direct_timeout
                _run_cleanup()
                eff_detail = unready_detail or classify_failure(
                    stage="queue",
                    raw_status="unknown",
                    reason=unready_reason or "preflight_unready",
                    cpu_load=cpu_load,
                )
                eff_reason = str(unready_reason or (eff_detail.get("fact") or {}).get("reason") or "preflight_unready")
                return _finish(
                    "blocked",
                    reason=eff_reason,
                    fact_kind=str(eff_detail.get("factKind") or "unknown"),
                    blocking=True,
                    restart_allowed=True,
                    attempts_exhausted=hit_attempts,
                    stage_results=probe_summary,
                    failure_detail=eff_detail,
                )
            else:
                _run_cleanup()
                budget_detail = classify_failure(
                    stage=(unready_detail or {}).get("fact", {}).get("stage", "queue"),
                    raw_status="blocked",
                    elapsed_ms=int(elapsed_wait * 1000),
                    limit_ms=int(eff_max_wait * 1000),
                    budget_exhausted=True,
                    reason="preflight_budget_exhausted",
                    cpu_load=cpu_load,
                )
                return _finish(
                    "blocked",
                    reason="preflight_budget_exhausted",
                    fact_kind="direct_timeout",
                    blocking=True,
                    restart_allowed=True,
                    attempts_exhausted=hit_attempts,
                    stage_results=probe_summary,
                    failure_detail=budget_detail,
                )
    except BaseException:
        _run_cleanup()
        raise


def sanitize_diagnostic_record(raw: Any) -> dict[str, Any]:
    """净化单条诊断记录，严格保证类型安全与脱敏。"""
    if not isinstance(raw, dict):
        return {}
    fk = str(raw.get("factKind") or "unknown")
    if fk not in FACT_KINDS and fk != "none":
        fk = "unknown"
    raw_fact = raw.get("fact") if isinstance(raw.get("fact"), dict) else {}
    raw_susp = raw.get("suspected") if isinstance(raw.get("suspected"), dict) else {}
    raw_log = raw_fact.get("logRef") if isinstance(raw_fact.get("logRef"), dict) else {}
    stage = str(raw_fact.get("stage") or "assertion")
    if stage not in TIMING_STAGES:
        stage = "assertion"
    clean_fact: dict[str, Any] = {
        "stage": stage,
        "rawStatus": str(raw_fact.get("rawStatus") or "")[:32],
        "exitCode": _safe_opt_int(raw_fact.get("exitCode")),
        "commandLabel": command_label(str(raw_fact.get("commandLabel") or ""))[:120],
        "recordedAt": _safe_int(raw_fact.get("recordedAt")),
        "elapsedMs": _safe_opt_int(raw_fact.get("elapsedMs")),
        "limitMs": _safe_opt_int(raw_fact.get("limitMs")),
        "reason": redact(str(raw_fact.get("reason") or ""))[:48],
        "snapshotStatus": str(raw_fact.get("snapshotStatus") or "")[:24],
        "fileCount": _safe_int(raw_fact.get("fileCount")),
        "totalBytes": _safe_int(raw_fact.get("totalBytes")),
        "accessErrors": _safe_int(raw_fact.get("accessErrors")),
        "concurrentChanges": _safe_int(raw_fact.get("concurrentChanges")),
        "truncatedReason": redact(str(raw_fact.get("truncatedReason") or ""))[:48],
        "summary": redact(str(raw_fact.get("summary") or ""))[:160],
        "logRef": {
            "source": _SAFE_SOURCE_RE.sub("_", str(raw_log.get("source") or ""))[:64],
            "bytes": _safe_int(raw_log.get("bytes")),
            "sha256": str(raw_log.get("sha256") or "")[:64]
            if re.fullmatch(r"[0-9a-f]{0,64}", str(raw_log.get("sha256") or ""))
            else "",
        },
        "stages": _normalize_stages(raw_fact.get("stages")),
    }
    raw_load = raw_susp.get("cpuLoad")
    clean_load = float(raw_load) if isinstance(raw_load, (int, float)) and not isinstance(raw_load, bool) else None
    clean_susp: dict[str, Any] = {
        "status": str(raw_susp.get("status") or "none")[:32],
        "cause": redact(str(raw_susp.get("cause") or ""))[:160],
        "basis": str(raw_susp.get("basis") or "")[:40],
        "cpuLoad": round(clean_load, 2) if clean_load is not None else None,
    }
    out: dict[str, Any] = {
        "factKind": fk,
        "blocking": bool(raw.get("blocking", True)),
        "sampleKind": "diagnostic",
        "countsAsFormalPass": False,
        "fact": clean_fact,
        "suspected": clean_susp,
    }
    rev = raw.get("revision")
    if type(rev) is int and rev >= 0:
        out["revision"] = rev
    step = raw.get("step")
    if type(step) is int and step >= 0:
        out["step"] = step
    seq = raw.get("seq")
    if type(seq) is int and seq >= 0:
        out["seq"] = seq
    return out


def sanitize_diagnostics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    return sanitize_diagnostic_record(raw)


def sanitize_diagnostic_history(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[-_MAX_DIAGNOSTIC_HISTORY:]:
        clean = sanitize_diagnostic_record(item)
        if clean:
            out.append(clean)
    return out


def _collect_window_gaps(session: dict[str, Any]) -> list[str]:
    gaps: list[str] = []
    if session.get("evidenceTruncated"):
        gaps.append("evidence_truncated")
    if _safe_int(session.get("pendingQueueOverflows")) > 0:
        gaps.append("pending_queue_overflow")
    if _safe_int(session.get("callsOverflows")) > 0:
        gaps.append("calls_overflow")
    if session.get("cancelledCheckOverflow"):
        gaps.append("cancelled_check_overflow")
    if session.get("checksOverflow"):
        gaps.append("checks_overflow")
    if session.get("outcomeTrimmed"):
        gaps.append("outcome_trimmed")
    return gaps


def _last_checked_position(
    rev: int,
    history: list[dict[str, Any]],
    session: dict[str, Any],
    *,
    is_current: bool,
) -> dict[str, Any]:
    rev_recs = [r for r in history if r.get("revision") == rev]
    steps = [r["step"] for r in rev_recs if type(r.get("step")) is int and r["step"] >= 0]
    seqs = [r["seq"] for r in rev_recs if type(r.get("seq")) is int and r["seq"] >= 0]
    for ev in session.get("evidenceLog") or []:
        if isinstance(ev, dict) and ev.get("revision") == rev:
            if type(ev.get("step")) is int and ev["step"] >= 0:
                steps.append(ev["step"])
            if type(ev.get("seq")) is int and ev["seq"] >= 0:
                seqs.append(ev["seq"])
    if is_current:
        rev_step = session.get("revisionStep")
        if type(rev_step) is int and rev_step >= 0 and session.get("revisionStepRev") == rev:
            steps.append(rev_step)
        cur_seq = session.get("checkSeq")
        if type(cur_seq) is int and cur_seq >= 0:
            seqs.append(cur_seq)
    return {
        "revision": rev,
        "step": max(steps) if steps else None,
        "seq": max(seqs) if seqs else None,
        "offset": None,
    }


def _todo_item_from_diag(rec: dict[str, Any]) -> dict[str, Any]:
    fact = rec.get("fact") or {}
    susp = rec.get("suspected") or {}
    return {
        "kind": str(rec.get("factKind") or "unknown"),
        "stage": str(fact.get("stage") or "assertion"),
        "rawStatus": str(fact.get("rawStatus") or ""),
        "commandLabel": str(fact.get("commandLabel") or ""),
        "reason": str(fact.get("reason") or ""),
        "exitCode": fact.get("exitCode"),
        "elapsedMs": fact.get("elapsedMs"),
        "limitMs": fact.get("limitMs"),
        "suspectedStatus": str(susp.get("status") or "none"),
        "suspectedCause": str(susp.get("cause") or ""),
        "step": rec.get("step"),
        "seq": rec.get("seq"),
    }


def build_revision_diagnostics(session: dict[str, Any]) -> dict[str, Any]:
    """按当前修订与历史修订分列生成诊断待办、最后核对位置与窗口缺口，绝不删除历史记录。"""
    cur_rev = _safe_int(session.get("revision"))
    history = sanitize_diagnostic_history(session.get("diagnosticHistory"))
    latest = sanitize_diagnostics(session.get("diagnostics"))
    window_gaps = _collect_window_gaps(session)

    # 汇总涉及到的全部修订号（不删除任何历史修订）
    all_revs: set[int] = set()
    for rec in history:
        if type(rec.get("revision")) is int and rec["revision"] >= 0:
            all_revs.add(rec["revision"])
    for entry in (session.get("checks") or {}).values():
        if isinstance(entry, dict) and type(entry.get("revision")) is int and entry["revision"] >= 0:
            all_revs.add(entry["revision"])
    for ev in session.get("evidenceLog") or []:
        if isinstance(ev, dict) and type(ev.get("revision")) is int and ev["revision"] >= 0:
            all_revs.add(ev["revision"])
    for p in session.get("pendingReconciles") or []:
        if isinstance(p, dict) and type(p.get("revision")) is int and p["revision"] >= 0:
            all_revs.add(p["revision"])

    def _build_bucket(rev: int, *, is_current: bool) -> dict[str, Any]:
        todos: list[dict[str, Any]] = []
        rev_diags = [r for r in history if r.get("revision") == rev]
        for rec in rev_diags:
            if rec.get("factKind") not in ("", "none"):
                todos.append(_todo_item_from_diag(rec))
        # 同时纳入 checks 中非通过的项（确保无 diagnosticHistory 的旧记录也可溯源）
        for entry in (session.get("checks") or {}).values():
            if not isinstance(entry, dict) or entry.get("revision") != rev:
                continue
            st = str(entry.get("status") or "")
            if st in ("failed", "unknown"):
                todos.append(
                    {
                        "kind": "assertion_mismatch" if st == "failed" else "missing_evidence",
                        "stage": "assertion",
                        "rawStatus": st,
                        "commandLabel": command_label(str(entry.get("name") or ""))[:120],
                        "reason": str(entry.get("reason") or "")[:48],
                        "exitCode": _safe_opt_int(entry.get("exitCode")),
                        "elapsedMs": None,
                        "limitMs": None,
                        "suspectedStatus": "none",
                        "suspectedCause": "",
                        "step": _safe_opt_int(entry.get("step")),
                        "seq": _safe_opt_int(entry.get("seq")),
                    }
                )
        rev_gaps = list(window_gaps)
        for rec in rev_diags:
            trunc_r = str((rec.get("fact") or {}).get("truncatedReason") or "")
            if trunc_r and f"snapshot_{trunc_r}" not in rev_gaps:
                rev_gaps.append(f"snapshot_{trunc_r}")
        return {
            "revision": rev,
            "todos": todos,
            "todoCount": len(todos),
            "lastCheckedPosition": _last_checked_position(rev, history, session, is_current=is_current),
            "windowGaps": rev_gaps,
        }

    current_bucket = _build_bucket(cur_rev, is_current=True)
    historical_buckets = [
        _build_bucket(rev, is_current=False)
        for rev in sorted((r for r in all_revs if r != cur_rev), reverse=True)
    ]
    return {
        "latest": latest,
        "current": current_bucket,
        "historical": historical_buckets,
        "historyCount": len(history),
        "sampleKind": "diagnostic",
        "countsAsFormalPass": False,
        "formalLimitsMs": {
            "git_snapshot": WORKTREE_SNAPSHOT_LIMIT_MS,
            "first_screen_open": PANEL_WAIT_LIMIT_MS,
            "mcp_subprocess": MCP_SUBPROCESS_LIMIT_MS,
            "preflight_wait_s": PREFLIGHT_WAIT_LIMIT_S,
        },
    }


def render_diagnostics_markdown(diag_view: dict[str, Any]) -> str:
    """将诊断视图渲染为简洁脱敏 Markdown 段落，严格区分事实与推测。"""
    if not isinstance(diag_view, dict):
        return ""
    cur = diag_view.get("current") or {}
    hist = diag_view.get("historical") or []
    latest = diag_view.get("latest") or {}
    pos = cur.get("lastCheckedPosition") or {}
    gaps = cur.get("windowGaps") or []
    lines = [
        "**诊断与失败归因（事实与推测分列，诊断样本不计正式通过）**",
        f"- 当前修订 r{cur.get('revision', 0)}：待办 {cur.get('todoCount', 0)} 项"
        f" · 最后核对 step={pos.get('step') if pos.get('step') is not None else '未知'}"
        f" seq={pos.get('seq') if pos.get('seq') is not None else '未知'}"
        f" · 窗口缺口：{'、'.join(gaps) if gaps else '无'}",
        f"- 历史修订保留：{len(hist)} 个修订（累计诊断记录 {diag_view.get('historyCount', 0)} 条，不删除历史）",
    ]
    if latest and latest.get("factKind"):
        fact = latest.get("fact") or {}
        susp = latest.get("suspected") or {}
        lines.append(
            f"- 最近事实：`{latest.get('factKind')}` · 阶段 `{fact.get('stage') or ''}`"
            f" · 原始状态 `{fact.get('rawStatus') or ''}`"
            f" · 退出码 {fact.get('exitCode') if fact.get('exitCode') is not None else '无'}"
        )
        susp_txt = susp.get("cause") or "无额外推测"
        lines.append(f"- 推测原因（独立于事实）：`{susp.get('status') or 'none'}` · {susp_txt}")
    return "\n".join(lines)


# 真实 Chrome 首屏预检内嵌 ESM 脚本（复用本机 playwright-core，零外联：全部 http/https 请求直接 abort）
_CHROME_FIRST_SCREEN_MJS = r"""
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

const pluginRoot = process.argv[1];
const pythonBin = process.argv[2];
const limitMs = Number(process.argv[3] || 6000);
const require = createRequire(import.meta.url);
const pwPath = resolve(pluginRoot, 'ui-src', 'node_modules', 'playwright-core');
const { chromium } = require(pwPath);

const t0 = Date.now();
const emit = (obj) => process.stdout.write(JSON.stringify({ ...obj, t: Date.now() - t0 }) + '\n');
const scratch = mkdtempSync(join(tmpdir(), 'pilot-preflight-'));
const host = spawn(pythonBin, ['-B', resolve(pluginRoot, 'mcp', 'server.py'), '--data-dir', scratch], {
  cwd: pluginRoot,
  env: { ...process.env, HOME: scratch, PYTHONDONTWRITEBYTECODE: '1' },
});
const calls = new Map();
let serial = 0;
let browser = null;
let stage = 'mcp_cold_start';
const cleanup = async () => {
  try { await browser?.close(); } catch {}
  try { host.stdin.end(); } catch {}
  try { if (host.exitCode === null) host.kill('SIGTERM'); } catch {}
  try { rmSync(scratch, { recursive: true, force: true }); } catch {}
};
process.on('SIGTERM', async () => { await cleanup(); process.exit(143); });
process.on('SIGINT', async () => { await cleanup(); process.exit(130); });

createInterface({ input: host.stdout }).on('line', (line) => {
  try {
    const resp = JSON.parse(line);
    calls.get(resp.id)?.(resp);
    calls.delete(resp.id);
  } catch {}
});
const rpc = (method, params) => new Promise((res, rej) => {
  const id = ++serial;
  const timer = setTimeout(() => { calls.delete(id); rej(new Error('mcp_rpc_timeout')); }, 15000);
  calls.set(id, (resp) => { clearTimeout(timer); res(resp); });
  host.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
});

try {
  await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'preflight', version: '1.0' } });
  emit({ k: 'mcp_init' });
  const htmlResp = await rpc('resources/read', { uri: 'ui://agy-pilot/panel.html' });
  const html = htmlResp?.result?.contents?.[0]?.text || '';
  if (!html) throw new Error('empty_panel_html');
  emit({ k: 'read_html', bytes: Buffer.byteLength(html, 'utf-8') });
  stage = 'browser_launch';
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  emit({ k: 'chrome_launch' });
  const page = await browser.newPage({ viewport: { width: 420, height: 860 }, colorScheme: 'light', reducedMotion: 'reduce' });
  page.setDefaultTimeout(limitMs);
  await page.route(/^https?:/, (route) => route.abort());
  await page.exposeFunction('pilotTestRpc', async (params) => rpc('tools/call', params));
  const openStart = Date.now();
  emit({ k: 'new_page' });
  stage = 'render';
  await page.setContent('<style>body{margin:0}iframe{width:100%;height:100%;border:0;display:block}</style><iframe title="Pilot"></iframe>');
  await page.evaluate(({ html }) => {
    const frame = document.querySelector('iframe');
    window.onmessage = async ({ source, data }) => {
      if (source !== frame.contentWindow || data.id === undefined) return;
      const base = { jsonrpc: '2.0', id: data.id };
      if (data.method === 'ui/initialize') {
        source.postMessage({ ...base, result: { protocolVersion: data.params.protocolVersion,
          hostInfo: { name: 'pilot-preflight', version: '1.0' }, hostCapabilities: { serverTools: {} },
          hostContext: { theme: 'light', displayMode: 'inline' } } }, '*');
      } else if (data.method === 'tools/call') {
        const response = await window.pilotTestRpc(data.params);
        source.postMessage({ ...response, id: data.id }, '*');
      } else {
        source.postMessage({ ...base, result: {} }, '*');
      }
    };
    frame.srcdoc = html;
  }, { html });
  const view = page.frameLocator('iframe');
  await view.locator('#privacy-status-text').filter({ hasText: /已审/ }).waitFor({ timeout: limitMs });
  emit({ k: 'iframe_ui_init' });
  stage = 'first_screen_rpc';
  const rpcStart = Date.now();
  emit({ k: 'rpc_start', name: 'pilot_get_dashboard' });
  const dashResp = await rpc('tools/call', { name: 'pilot_get_dashboard', arguments: {} });
  const rpcMs = Date.now() - rpcStart;
  emit({ k: 'rpc_end', name: 'pilot_get_dashboard', ms: rpcMs,
    ok: Boolean(dashResp?.result?.structuredContent) && !dashResp.error && dashResp.result.isError !== true });
  stage = 'render';
  await view.locator('#btn-refresh').click();
  await view.locator('#home-proof').waitFor({ timeout: limitMs });
  const openMs = Date.now() - openStart;
  emit({ k: 'wait_done', open_ms: openMs });
  await cleanup();
  process.exit(openMs <= limitMs ? 0 : 1);
} catch (err) {
  emit({ k: 'preflight_error', stage, timedOut: err?.name === 'TimeoutError' || err?.message === 'mcp_rpc_timeout',
    message: String(err?.message || err).slice(0, 140) });
  await cleanup();
  process.exit(2);
}
"""


def run_real_snapshot_probe(workspace_dir: Path | str | None, *, deadline: float | None = None) -> dict[str, Any]:
    """执行单次真实工作树快照探测（绝不使用缓存），严守 1500ms 正式上限。"""
    from core import worktree  # noqa: PLC0415

    if deadline is None:
        return worktree.snapshot_worktree(workspace_dir, max_ms=WORKTREE_SNAPSHOT_LIMIT_MS)
    budget_ms = int((deadline - time.monotonic()) * 1000)
    if budget_ms <= 0:
        return {"status": "truncated", "reason": "time_limit", "maxMs": WORKTREE_SNAPSHOT_LIMIT_MS}
    return worktree.snapshot_worktree(workspace_dir, max_ms=min(WORKTREE_SNAPSHOT_LIMIT_MS, budget_ms))


def run_real_mcp_cold_start_probe(
    plugin_root: Path,
    *,
    active_procs: list[subprocess.Popen[Any]] | None = None,
    timeout_s: float = MCP_SUBPROCESS_LIMIT_MS / 1000.0,
    deadline: float | None = None,
) -> dict[str, Any]:
    """启动全新独立 MCP 子进程执行真实 initialize + resources/read 冷启动探测并干净回收。"""
    import shutil  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import tempfile  # noqa: PLC0415

    started = time.monotonic()
    proc: subprocess.Popen[str] | None = None
    tmp_dir = tempfile.mkdtemp(prefix="pilot-mcp-cold-")
    try:
        if deadline is not None and time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired("mcp_cold_start", 0)
        env = {**os.environ, "HOME": tmp_dir, "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.Popen(
            [sys.executable, "-B", str(plugin_root / "mcp" / "server.py"), "--data-dir", tmp_dir],
            cwd=str(plugin_root),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if active_procs is not None:
            active_procs.append(proc)
        reqs = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "ui://agy-pilot/panel.html"}})
            + "\n"
        )
        timeout = max(0.5, float(timeout_s))
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                raise subprocess.TimeoutExpired("mcp_cold_start", 0)
        out, err = proc.communicate(input=reqs, timeout=timeout)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        lines = [ln for ln in (out or "").splitlines() if ln.strip()]
        ok_init = ok_html = False
        html_bytes = 0
        for ln in lines:
            try:
                obj = json.loads(ln)
            except ValueError:
                continue
            if obj.get("id") == 1 and "result" in obj:
                ok_init = True
            elif obj.get("id") == 2 and "result" in obj:
                html_txt = (((obj.get("result") or {}).get("contents") or [{}])[0]).get("text") or ""
                if html_txt:
                    ok_html = True
                    html_bytes = len(html_txt.encode("utf-8"))
        ok = ok_init and ok_html and proc.returncode == 0
        return {
            "status": "ok" if ok else "error",
            "reason": "" if ok else ("mcp_cold_start_failed" if not err else redact(err)[:48]),
            "elapsedMs": elapsed_ms,
            "maxMs": MCP_SUBPROCESS_LIMIT_MS,
            "pid": proc.pid,
            "instanceId": f"mcp-pid-{proc.pid}-{time.monotonic_ns()}",
            "htmlBytes": html_bytes,
            "exitCode": proc.returncode,
        }
    except subprocess.TimeoutExpired:
        terminate_process_cleanly(proc)
        return {
            "status": "timeout",
            "reason": "mcp_timeout",
            "elapsedMs": int((time.monotonic() - started) * 1000),
            "maxMs": MCP_SUBPROCESS_LIMIT_MS,
            "pid": proc.pid if proc else 0,
            "instanceId": f"mcp-timeout-{time.monotonic_ns()}",
        }
    except OSError:
        terminate_process_cleanly(proc)
        return {
            "status": "unreadable",
            "reason": "mcp_launch_failed",
            "elapsedMs": int((time.monotonic() - started) * 1000),
            "maxMs": MCP_SUBPROCESS_LIMIT_MS,
            "pid": proc.pid if proc else 0,
            "instanceId": f"mcp-err-{time.monotonic_ns()}",
        }
    finally:
        terminate_process_cleanly(proc)
        if active_procs is not None and proc in active_procs:
            active_procs.remove(proc)
        shutil.rmtree(tmp_dir, ignore_errors=True)


# 候选指纹自描述无损编码协议（Z2 轮）：
# - 有效 ok 样本返回纯 64 位小写 hex sha256(AGY_CAND_V1...)，与历史基准字节完全一致；
# - 无效采样（truncated/unreadable/unstable/missing）编码为 48 字符可逆信封：
#   "<prefix><base64url_nopad(32B_digest)>"（prefix ∈ {invt:, inve:, invu:, invm:}），
#   完整无损保留全部 256 bit（<=64 chars 公共上限），跨进程/淘汰/并发及 dict(valid=True) 包裹下均保持 blocked。
#   _CANDIDATE_SAMPLE_CACHE 仅作为线程安全（Lock）的 64 项 OrderedDict LRU 补充详情表（含 elapsedMs/fileCount 等）。
_INVALID_FP_PREFIXES: dict[str, tuple[str, str, str]] = {
    "invt:": ("direct_timeout", "truncated", "time_limit"),
    "inve:": ("env_fault", "unreadable", "io_error"),
    "invu:": ("input_changed", "unstable", "concurrent_change"),
    "invm:": ("missing_evidence", "unknown", "candidate_unavailable"),
}
_CANDIDATE_SAMPLE_LOCK = threading.Lock()
_CANDIDATE_SAMPLE_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_MAX_CANDIDATE_SAMPLE_CACHE = 64


def decode_candidate_fingerprint(fp: str) -> tuple[str, str]:
    """无损解码候选指纹信封，返回 (kind, raw_64_hex_digest)。

    有效纯 64 位 hex 返回 ("ok", fp)；无损无效信封返回 ("invt"|"inve"|"invu"|"invm", raw_64_hex)；
    其他自定义或非标准字符串原样返回 ("custom", fp)。
    """
    fp_str = str(fp or "").strip()
    if not fp_str:
        return "invm", ""
    for pref in _INVALID_FP_PREFIXES:
        if fp_str.startswith(pref):
            body = fp_str[len(pref):]
            if len(body) == 43 and re.fullmatch(r"[A-Za-z0-9_-]{43}", body):
                try:
                    raw = base64.urlsafe_b64decode(body + "=")
                    if len(raw) == 32:
                        return pref[:-1], raw.hex()
                except ValueError:
                    pass
            return pref[:-1], body
    if len(fp_str) == 64 and re.fullmatch(r"[0-9a-f]{64}", fp_str):
        return "ok", fp_str
    return "custom", fp_str


def _invalid_meta_from_prefix(fp_str: str) -> dict[str, Any] | None:
    for pref, (_, snap_st, def_reason) in _INVALID_FP_PREFIXES.items():
        if fp_str.startswith(pref):
            return {
                "fingerprint": fp_str,
                "valid": False,
                "reason": def_reason,
                "rawStatus": snap_st if snap_st != "unknown" else "missing_digest",
                "snapshotStatus": snap_st if snap_st != "unknown" else "",
                "truncatedReason": "time_limit" if pref == "invt:" else "",
                "elapsedMs": None,
                "limitMs": WORKTREE_SNAPSHOT_LIMIT_MS,
                "fileCount": 0,
                "totalBytes": 0,
                "accessErrors": 1 if pref == "inve:" else 0,
                "concurrentChanges": 1 if pref == "invu:" else 0,
            }
    return None


def _invalid_fp_prefix_for_meta(meta: dict[str, Any]) -> str:
    snap_st = str(meta.get("snapshotStatus") or "")
    raw_st = str(meta.get("rawStatus") or "")
    reason = str(meta.get("reason") or "")
    trunc_r = str(meta.get("truncatedReason") or "")
    if trunc_r == "time_limit" or reason == "time_limit":
        return "invt:"
    if snap_st == "unstable" or reason == "concurrent_change" or _safe_int(meta.get("concurrentChanges")) > 0:
        return "invu:"
    if snap_st == "unreadable" or reason in ("io_error", "no_git", "git_error") or _safe_int(meta.get("accessErrors")) > 0:
        return "inve:"
    if raw_st in ("missing_build_digest", "missing_digest") or reason in ("missing_build_digest", "candidate_unavailable") or not snap_st:
        return "invm:"
    return "invm:"


def _build_candidate_sample_meta(
    fp: str,
    *,
    bi: dict[str, Any],
    wt: dict[str, Any],
) -> dict[str, Any]:
    bi_ok = bool(isinstance(bi, dict) and str(bi.get("buildDigest") or "").strip())
    wt_status = str(wt.get("status") or "unknown") if isinstance(wt, dict) else "unknown"
    wt_digest = str(wt.get("digest") or "").strip() if isinstance(wt, dict) else ""
    wt_ok = bool(wt_status == "ok" and wt_digest)
    valid = bool(fp and bi_ok and wt_ok)
    if not bi_ok:
        inv_reason = "missing_build_digest"
        inv_raw = "missing_build_digest"
    elif not wt_ok:
        inv_reason = str(wt.get("reason") or (wt_status if wt_status != "ok" else "candidate_unavailable")).strip()
        inv_raw = wt_status if wt_status != "ok" else "missing_digest"
    else:
        inv_reason = ""
        inv_raw = "ok"
    return {
        "fingerprint": fp,
        "valid": valid,
        "reason": inv_reason,
        "rawStatus": inv_raw,
        "snapshotStatus": wt_status,
        "truncatedReason": str(wt.get("truncatedReason") or "") if isinstance(wt, dict) else "",
        "elapsedMs": wt.get("elapsedMs") if isinstance(wt, dict) and type(wt.get("elapsedMs")) is int else None,
        "limitMs": int(wt.get("maxMs") or WORKTREE_SNAPSHOT_LIMIT_MS) if isinstance(wt, dict) else WORKTREE_SNAPSHOT_LIMIT_MS,
        "fileCount": _safe_int(wt.get("fileCount")) if isinstance(wt, dict) else 0,
        "totalBytes": _safe_int(wt.get("totalBytes")) if isinstance(wt, dict) else 0,
        "accessErrors": _safe_int(wt.get("accessErrors")) if isinstance(wt, dict) else 0,
        "concurrentChanges": _safe_int(wt.get("concurrentChanges")) if isinstance(wt, dict) else 0,
    }


def _extract_candidate_meta(raw: Any) -> dict[str, Any]:
    """兼容 str（含 compute_candidate_fingerprint 产出的无损信封与纯自定义字符串）与 dict 两种回调返回值。

    安全铁律：即使外部 dict 显式声称 valid=True，若指纹本身携带自描述无效信封前缀，仍强制判无效。
    """
    if isinstance(raw, dict):
        fp = str(raw.get("fingerprint") or "").strip()
        if "valid" in raw:
            pref_bad = _invalid_meta_from_prefix(fp)
            if pref_bad is not None:
                return pref_bad
            return {
                "fingerprint": fp,
                "valid": bool(raw.get("valid") and fp),
                "reason": str(raw.get("reason") or ("" if fp else "candidate_unavailable")),
                "rawStatus": str(raw.get("rawStatus") or raw.get("snapshotStatus") or ("ok" if fp else "unknown")),
                "snapshotStatus": str(raw.get("snapshotStatus") or ""),
                "truncatedReason": str(raw.get("truncatedReason") or ""),
                "elapsedMs": raw.get("elapsedMs") if type(raw.get("elapsedMs")) is int else None,
                "limitMs": int(raw.get("limitMs") or WORKTREE_SNAPSHOT_LIMIT_MS),
                "fileCount": _safe_int(raw.get("fileCount")),
                "totalBytes": _safe_int(raw.get("totalBytes")),
                "accessErrors": _safe_int(raw.get("accessErrors")),
                "concurrentChanges": _safe_int(raw.get("concurrentChanges")),
            }
        raw = fp
    fp_str = str(raw or "").strip()
    if not fp_str:
        return {
            "fingerprint": "",
            "valid": False,
            "reason": "candidate_unavailable",
            "rawStatus": "unknown",
            "snapshotStatus": "",
            "truncatedReason": "",
            "elapsedMs": None,
            "limitMs": WORKTREE_SNAPSHOT_LIMIT_MS,
            "fileCount": 0,
            "totalBytes": 0,
            "accessErrors": 0,
            "concurrentChanges": 0,
        }
    with _CANDIDATE_SAMPLE_LOCK:
        cached = _CANDIDATE_SAMPLE_CACHE.get(fp_str)
        if cached is not None:
            _CANDIDATE_SAMPLE_CACHE.move_to_end(fp_str)
            return dict(cached)
    pref_bad = _invalid_meta_from_prefix(fp_str)
    if pref_bad is not None:
        return pref_bad
    return {
        "fingerprint": fp_str,
        "valid": True,
        "reason": "",
        "rawStatus": "ok",
        "snapshotStatus": "",
        "truncatedReason": "",
        "elapsedMs": None,
        "limitMs": WORKTREE_SNAPSHOT_LIMIT_MS,
        "fileCount": 0,
        "totalBytes": 0,
        "accessErrors": 0,
        "concurrentChanges": 0,
    }


def _classify_invalid_candidate_sample(
    meta: dict[str, Any],
    *,
    cpu_load: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """对无效候选采样（基线或末次）按真实快照/构建状态归因，绝不误报 candidate_changed。"""
    snap_st = str(meta.get("snapshotStatus") or "")
    raw_st = str(meta.get("rawStatus") or snap_st or "unknown")
    reason = str(meta.get("reason") or "")
    trunc_r = str(meta.get("truncatedReason") or "")
    missing_ev = bool(
        not str(meta.get("fingerprint") or "").strip()
        or reason in ("candidate_unavailable", "missing_build_digest", "missing_digest")
        or (snap_st == "ok" and raw_st == "missing_digest")
    )
    eff_reason = reason or (trunc_r if trunc_r else (snap_st if snap_st and snap_st != "ok" else "candidate_unavailable"))
    if raw_st == "missing_digest":
        eff_reason = "candidate_unavailable"
    detail = classify_failure(
        stage="git_snapshot" if snap_st else "queue",
        raw_status=raw_st,
        elapsed_ms=meta.get("elapsedMs") if type(meta.get("elapsedMs")) is int else None,
        limit_ms=int(meta.get("limitMs") or WORKTREE_SNAPSHOT_LIMIT_MS),
        reason=eff_reason,
        snapshot_status=snap_st,
        missing_evidence=missing_ev,
        slow_disk=bool(snap_st == "unreadable" or eff_reason in ("io_error", "no_git", "git_error")),
        timed_out=bool(trunc_r == "time_limit" or eff_reason == "time_limit"),
        access_errors=_safe_int(meta.get("accessErrors")),
        concurrent_changes=_safe_int(meta.get("concurrentChanges")),
        file_count=_safe_int(meta.get("fileCount")),
        total_bytes=_safe_int(meta.get("totalBytes")),
        truncated_reason=trunc_r,
        cpu_load=cpu_load,
    )
    return eff_reason, detail


def compute_candidate_fingerprint(
    plugin_root: Path, workspace_dir: Path | str | None, *, deadline: float | None = None,
) -> str:
    """计算同时绑定构建摘要（buildDigest）与真实工作区摘要（worktree.digest）的候选指纹。"""
    from core import execution_receipt  # noqa: PLC0415

    bi = execution_receipt.compute_build_identity(plugin_root)
    wt = run_real_snapshot_probe(workspace_dir, deadline=deadline)
    wt_sig = (
        f"{wt.get('status')}:{wt.get('kind')}:{wt.get('scopeId')}:{wt.get('digest')}"
        if wt.get("status") == "ok"
        else f"{wt.get('status')}:{wt.get('reason')}:{wt.get('fileCount')}:{wt.get('totalBytes')}"
    )
    material = f"AGY_CAND_V1\0{bi.get('version', '')}\0{bi.get('buildDigest', '')}\0{wt_sig}"
    raw_fp = hashlib.sha256(material.encode("utf-8")).hexdigest()
    meta = _build_candidate_sample_meta(raw_fp, bi=bi, wt=wt)
    # 无效采样使用 48 字符无损可逆信封（前缀 + base64url(32B_digest)），完整保留全部 256 bit 且 <=64 字符上限
    if not meta.get("valid", False):
        pref = _invalid_fp_prefix_for_meta(meta)
        enc = base64.urlsafe_b64encode(bytes.fromhex(raw_fp)).decode("ascii").rstrip("=")
        fp = f"{pref}{enc}"
        meta["fingerprint"] = fp
    else:
        fp = raw_fp
    with _CANDIDATE_SAMPLE_LOCK:
        if fp in _CANDIDATE_SAMPLE_CACHE:
            _CANDIDATE_SAMPLE_CACHE.move_to_end(fp)
        elif len(_CANDIDATE_SAMPLE_CACHE) >= _MAX_CANDIDATE_SAMPLE_CACHE:
            _CANDIDATE_SAMPLE_CACHE.popitem(last=False)
        _CANDIDATE_SAMPLE_CACHE[fp] = meta
    return fp


def _verify_local_browser_dependency(plugin_root: Path) -> tuple[bool, str]:
    """严格校验浏览器探针依赖：安装态插件或未锁/版本不符/符号链接依赖一律拒绝加载。"""
    parts = set(plugin_root.parts)
    if ".gemini" in parts and "plugins" in parts:
        return False, "unverified_browser_dependency"
    ui_dir = plugin_root / "ui-src"
    nm_dir = ui_dir / "node_modules"
    pw_dir = nm_dir / "playwright-core"
    pw_pkg = pw_dir / "package.json"
    lock_file = ui_dir / "package-lock.json"
    for p in (ui_dir, nm_dir, pw_dir, pw_pkg, lock_file):
        try:
            if not os.path.lexists(p):
                return False, "unverified_browser_dependency"
            if os.path.islink(p):
                return False, "unverified_browser_dependency"
        except OSError:
            return False, "unverified_browser_dependency"
    try:
        lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
        pkg_data = json.loads(pw_pkg.read_text(encoding="utf-8"))
        locked_ver = str((((lock_data.get("packages") or {}).get("node_modules/playwright-core")) or {}).get("version") or "").strip()
        actual_ver = str(pkg_data.get("version") or "").strip()
    except (OSError, ValueError, AttributeError):
        return False, "unverified_browser_dependency"
    if not locked_ver or not actual_ver or locked_ver != actual_ver:
        return False, "unverified_browser_dependency"
    return True, ""


def run_real_first_screen_probe(
    plugin_root: Path,
    *,
    active_procs: list[subprocess.Popen[Any]] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    timeout_s: float = MCP_SUBPROCESS_LIMIT_MS / 1000.0,
    deadline: float | None = None,
) -> dict[str, Any]:
    """启动真实 Chrome + 独立 MCP 执行首屏请求与渲染探测（绝不信任安装态未验证依赖或热缓存 RPC）。"""
    import shutil  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    dep_ok, dep_reason = _verify_local_browser_dependency(plugin_root)
    if not dep_ok:
        return {
            "status": "unreadable",
            "reason": dep_reason,
            "cachedRpcOnly": False,
            "maxMs": PANEL_WAIT_LIMIT_MS,
        }
    node_bin = shutil.which("node")
    if not node_bin:
        return {
            "status": "unreadable",
            "reason": "browser_probe_unavailable",
            "cachedRpcOnly": False,
            "maxMs": PANEL_WAIT_LIMIT_MS,
        }
    started = time.monotonic()
    probe_deadline = started + max(2.0, float(timeout_s) + float(PANEL_WAIT_LIMIT_MS) / 1000.0)
    if deadline is not None:
        probe_deadline = min(probe_deadline, deadline)
    proc: subprocess.Popen[str] | None = None
    clean_env = {k: v for k, v in os.environ.items() if k != "NODE_PATH"}
    try:
        if time.monotonic() >= probe_deadline:
            raise subprocess.TimeoutExpired("first_screen", 0)
        proc = subprocess.Popen(
            [node_bin, "--input-type=module", "-e", _CHROME_FIRST_SCREEN_MJS, str(plugin_root), sys.executable, str(PANEL_WAIT_LIMIT_MS)],
            cwd=str(plugin_root),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if active_procs is not None:
            active_procs.append(proc)
        while proc.poll() is None:
            if cancel_check and cancel_check():
                terminate_process_cleanly(proc)
                return {
                    "status": "cancelled",
                    "reason": "user_cancelled",
                    "cachedRpcOnly": False,
                    "maxMs": PANEL_WAIT_LIMIT_MS,
                }
            remaining = probe_deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired("first_screen", 0)
            time.sleep(min(0.05, remaining))
        remaining = probe_deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired("first_screen", 0)
        out, _ = proc.communicate(timeout=min(2.0, remaining))
        replayed = parse_first_screen_diagnostic_log(
            out or "", source_label="preflight-first-screen", limit_ms=PANEL_WAIT_LIMIT_MS, exit_code=proc.returncode,
        )
        ok = proc.returncode == 0 and replayed["ready"]
        fact = replayed["fact"]
        fact_kind = replayed["factKind"]
        return {
            "status": "ok" if ok else ("timeout" if fact_kind == "direct_timeout" else "error"),
            "reason": fact["reason"],
            "factKind": fact_kind,
            "fact": fact,
            "cachedRpcOnly": False,
            "pid": proc.pid,
            "openMs": replayed["openMs"],
            "maxMs": PANEL_WAIT_LIMIT_MS,
            "limitExceededByMs": replayed["limitExceededByMs"],
            "htmlBytes": replayed["htmlBytes"],
            "iframeInitMs": replayed["iframeInitMs"],
            "waitTailMs": replayed["waitTailMs"],
            "stages": replayed["stages"],
            "logRef": replayed["logRef"],
            "exitCode": proc.returncode,
            "countsAsFormalPass": False,
        }
    except subprocess.TimeoutExpired:
        terminate_process_cleanly(proc)
        return {
            "status": "timeout",
            "reason": "first_screen_timeout",
            "cachedRpcOnly": False,
            "openMs": int((time.monotonic() - started) * 1000),
            "maxMs": PANEL_WAIT_LIMIT_MS,
            "exitCode": proc.returncode if proc is not None else None,
        }
    except OSError:
        terminate_process_cleanly(proc)
        return {
            "status": "unreadable",
            "reason": "browser_launch_failed",
            "cachedRpcOnly": False,
            "maxMs": PANEL_WAIT_LIMIT_MS,
        }
    finally:
        terminate_process_cleanly(proc)
        if active_procs is not None and proc in active_procs:
            active_procs.remove(proc)
