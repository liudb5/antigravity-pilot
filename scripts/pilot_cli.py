#!/usr/bin/env python3
"""AGY Pilot 本地配置与隐私审计命令行工具（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core.redaction import public_config  # noqa: E402
from hooks.config import (  # noqa: E402
    DEFAULT_CONFIG,
    load_config,
    resolve_data_dir,
    save_config,
    validate_config_patch,
)
from hooks.privacy_scanner import run_privacy_audit  # noqa: E402
from hooks.state import (  # noqa: E402
    build_session_handoff_markdown,
    build_verification_report,
    clear_session_history,
    clear_audit,
    clear_circuit_breaker_locks,
    clear_session_predictions_override,
    clear_session_quota_saver_override,
    compute_stats,
    list_recent_sessions,
    reset_session_locks,
)
from hooks.transcript_audit import (  # noqa: E402
    collect_transcript_audit,
    render_audit_markdown,
)


def _parse_value(key: str, raw_val: str) -> Any:
    """按 DEFAULT_CONFIG 类型安全解析 CLI 赋值。"""
    template = DEFAULT_CONFIG.get(key)
    if isinstance(template, bool):
        lower = raw_val.strip().lower()
        if lower in ("true", "1", "on", "yes"):
            return True
        if lower in ("false", "0", "off", "no"):
            return False
        raise ValueError(f"{key} 需要布尔值 (true/false/on/off)")
    if isinstance(template, int):
        return int(raw_val.strip())
    if isinstance(template, list):
        return [item.strip() for item in raw_val.split(",") if item.strip()]
    return raw_val.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY Pilot 本地管理工具（100% 离线零外联）")
    parser.add_argument("--data-dir", default=None, help="指定本地数据目录")
    parser.add_argument("--status", action="store_true", help="查看当前配置、统计与会话锁状态")
    parser.add_argument("--set", dest="set_expr", default=None, help="更新配置项，格式 key=value")
    parser.add_argument("--privacy-audit", action="store_true", help="执行零外联静态隐私自检")
    parser.add_argument("--export-team-config", action="store_true", help="输出工作区 .agents/agy-pilot.json 模板")
    parser.add_argument("--unlock", action="store_true", help="解除全部会话熔断锁与 Plan 锁")
    parser.add_argument("--reset-audit", action="store_true", help="清空本地脱敏审计日志")
    parser.add_argument(
        "--export-handoff",
        nargs="?",
        const="",
        default=None,
        metavar="CONV_ID",
        help="导出最近或指定会话的结构化 Markdown 交接卡骨架",
    )
    parser.add_argument("--verification", nargs="?", const="", metavar="CONV_ID", help="输出会话交付验收报告")
    parser.add_argument("--clear-session", metavar="CONV_ID", help="清理指定会话的 Pilot 状态和审计记录")
    parser.add_argument("--weekly-audit", action="store_true", help="离线扫描近 N 天本地会话日志并输出周度体检报告")
    parser.add_argument("--replay-diagnostic", default=None, metavar="LOG", help="离线回放首屏诊断 NDJSON 日志并拆解阶段耗时")
    parser.add_argument("--preflight", action="store_true", help="运行高成本任务前真实有界预检（连续快照 + 独立冷启动 MCP + 真 Chrome 首屏）")
    parser.add_argument("--workspace", default=".", metavar="DIR", help="配合 --preflight 指定待预检工作区目录")
    parser.add_argument("--snapshot-probes", type=int, default=5, help="配合 --preflight 指定连续快照次数（默认 5）")
    parser.add_argument("--cold-start-probes", type=int, default=3, help="配合 --preflight 指定独立冷启动 MCP 次数（默认 3）")
    parser.add_argument(
        "--first-screen-probes", type=int, default=1,
        help="配合 --preflight 指定真实 Chrome 首屏次数（默认 1，显式 0 仅探测快照和冷启动）",
    )
    parser.add_argument("--max-wait", type=float, default=900.0, help="配合 --preflight 指定等待上限秒数（默认 900，即 15 分钟）")
    parser.add_argument("--max-attempts", type=int, default=None, help="配合 --preflight 指定最大尝试轮次（默认按等待上限重试，单轮可传 1 且保留 900s 截止）")
    parser.add_argument("--retry-interval", type=float, default=10.0, help="配合 --preflight 指定未就绪重试间隔秒数（默认 10）")
    parser.add_argument("--cancel-file", default=None, metavar="FILE", help="配合 --preflight 指定取消标志文件路径，文件存在即中止并清理子进程")
    parser.add_argument("--days", type=int, default=7, help="配合 --weekly-audit 使用，回溯天数（默认 7，范围 1–90）")
    parser.add_argument("--top", type=int, default=5, help="配合 --weekly-audit 使用，展示热点会话数量（默认 5）")
    parser.add_argument("--json", dest="as_json", action="store_true", help="配合 --weekly-audit 或 --verification 使用，以 JSON 格式输出")
    args = parser.parse_args()

    data_dir = resolve_data_dir(args.data_dir)

    if args.preflight:
        import signal
        from core.diagnostics import (
            compute_candidate_fingerprint,
            run_bounded_preflight,
            run_real_first_screen_probe,
            run_real_mcp_cold_start_probe,
            run_real_snapshot_probe,
            terminate_process_cleanly,
        )
        from core.execution_receipt import compute_build_identity

        ws_dir = Path(args.workspace).resolve()
        cancel_path = Path(args.cancel_file) if args.cancel_file else None
        active_procs: list[Any] = []
        sig_cancelled = {"flag": False}

        def _cleanup_all() -> None:
            for p in list(active_procs):
                terminate_process_cleanly(p)

        def _on_signal(_signum: int, _frame: Any) -> None:
            sig_cancelled["flag"] = True
            _cleanup_all()

        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)

        def _is_cancelled() -> bool:
            return bool(sig_cancelled["flag"] or (cancel_path is not None and cancel_path.exists()))

        max_wait = max(0.0, float(args.max_wait))
        preflight_started_at = time.monotonic()
        deadline = preflight_started_at + max_wait if max_wait > 0.0 else None
        build_id = compute_build_identity(_PLUGIN_ROOT)
        result = run_bounded_preflight(
            snapshot_probe=lambda: run_real_snapshot_probe(ws_dir, deadline=deadline),
            cold_start_probe=lambda: run_real_mcp_cold_start_probe(
                _PLUGIN_ROOT, active_procs=active_procs, deadline=deadline,
            ),
            first_screen_probe=lambda: run_real_first_screen_probe(
                _PLUGIN_ROOT, active_procs=active_procs, cancel_check=_is_cancelled, deadline=deadline,
            ),
            snapshot_probes=max(1, int(args.snapshot_probes)),
            cold_start_probes=max(1, int(args.cold_start_probes)),
            first_screen_probes=args.first_screen_probes,
            allow_without_first_screen=args.first_screen_probes == 0,
            candidate_fingerprint_fn=lambda: compute_candidate_fingerprint(_PLUGIN_ROOT, ws_dir, deadline=deadline),
            cancel_check=_is_cancelled,
            cleanup_fn=_cleanup_all,
            clock=time.monotonic,
            max_wait_s=max_wait,
            preflight_started_at=preflight_started_at,
            retry_interval_s=max(0.0, float(args.retry_interval)),
            max_attempts=args.max_attempts,
        )
        result["buildIdentity"] = build_id
        result["command"] = " ".join(sys.argv)
        if args.as_json:
            sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(
                f"有界预检（样本不计正式通过）: status={result['status']} blocking={result['blocking']} "
                f"reason={result['reason']} attempts={result['attempts']} "
                f"firstScreenProbed={result['firstScreenProbed']} "
                f"wait_ms={result['preflightWaitMs']} build={build_id['version']}:{build_id['buildDigest'][:12]}\n"
            )
        return 0 if result["status"] == "ready" else 1

    if args.replay_diagnostic is not None:
        from core.diagnostics import parse_first_screen_diagnostic_log

        log_path = Path(args.replay_diagnostic)
        if not log_path.is_file():
            sys.stderr.write(f"错误: 诊断日志不存在 {log_path}\n")
            return 2
        replayed = parse_first_screen_diagnostic_log(
            log_path.read_bytes(), source_label=log_path.name
        )
        if args.as_json:
            sys.stdout.write(json.dumps(replayed, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(
                f"首屏诊断回放（样本不计正式通过）: open_ms={replayed['openMs']} "
                f"limit_ms={replayed['limitMs']} over_limit={replayed['overLimit']} "
                f"fact={replayed['factKind']}\n"
            )
        return 0

    if args.verification is not None:
        review = build_verification_report(args.verification or None, data_dir)
        sys.stdout.write(json.dumps(review, ensure_ascii=False, indent=2) + "\n" if args.as_json else review["markdown"])
        return 0

    if args.clear_session is not None:
        try:
            cleared = clear_session_history(args.clear_session, data_dir)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps({"cleared": cleared}))
        return 0 if cleared else 1

    if args.privacy_audit:
        report = run_privacy_audit(_PLUGIN_ROOT)
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 0 if report["passed"] else 1

    if args.export_team_config:
        # 仅导出工作区 .agents/agy-pilot.json 实际允许覆写的安全协作项（全局隐私/外传/高危开关不可由仓库静默降级）
        team_template = {
            "routingMode": "auto",
            "accountTier": "free",
            "routingBadgeMode": "non_trivial",
            "hookNoticeMode": "all",
            "nextPromptPredictions": False,
            "quotaSaverMode": False,
            "preferBuiltinSubagents": True,
            "prePlanReview": False,
            "postPlanBlindReview": False,
            "maxRetries": 3,
            "deliveryTestGate": True,
            "deliveryTestCmd": "npm test",
            "requiredChecks": [],
            "planApprovalGuard": True,
            "circuitBreakerThreshold": 3,
            "circuitBreakerMode": "force_ask",
            "sensitivePathAllowlist": [".env.example"],
        }
        sys.stdout.write(json.dumps(team_template, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.set_expr:
        if "=" not in args.set_expr:
            sys.stderr.write("错误: --set 格式必须为 key=value\n")
            return 2
        key, val_str = args.set_expr.split("=", 1)
        key = key.strip()
        if key not in DEFAULT_CONFIG:
            sys.stderr.write(f"错误: 未知配置项 {key}\n")
            return 2
        try:
            parsed = _parse_value(key, val_str)
        except ValueError as exc:
            sys.stderr.write(f"错误: {exc}\n")
            return 2
        cleaned, errors = validate_config_patch({key: parsed})
        if errors:
            sys.stderr.write("错误: " + "; ".join(errors) + "\n")
            return 2
        updated = save_config(cleaned, data_dir=data_dir)
        if "nextPromptPredictions" in cleaned:
            clear_session_predictions_override(data_dir=data_dir)
        if "quotaSaverMode" in cleaned:
            clear_session_quota_saver_override(data_dir=data_dir)
        if cleaned.get("circuitBreakerMode") == "off":
            clear_circuit_breaker_locks(data_dir=data_dir)
        sys.stdout.write(json.dumps(public_config(updated), ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.unlock:
        count = reset_session_locks(data_dir=data_dir)
        sys.stdout.write(json.dumps({"unlockedSessions": count}, ensure_ascii=False) + "\n")
        return 0

    if args.reset_audit:
        clear_audit(data_dir=data_dir)
        sys.stdout.write(json.dumps({"auditCleared": True}, ensure_ascii=False) + "\n")
        return 0

    if args.export_handoff is not None:
        conv_id = args.export_handoff.strip() or None
        handoff = build_session_handoff_markdown(conv_id=conv_id, data_dir=data_dir)
        sys.stdout.write(handoff["markdown"])
        return 0

    if args.weekly_audit:
        report = collect_transcript_audit(days=args.days, top_n=args.top, data_dir=data_dir)
        if args.as_json:
            sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(render_audit_markdown(report))
        return 0

    # 默认展示 --status 完整信息（复用单次加载的配置与会话列表，避免重复读盘）
    config = load_config(data_dir=data_dir)
    sessions = list_recent_sessions(data_dir=data_dir, limit=50, include_damaged=True)
    status = {
        "pluginRoot": str(_PLUGIN_ROOT),
        "dataDir": str(data_dir),
        "config": public_config(config),
        "stats": compute_stats(data_dir=data_dir, sessions=sessions, config=config),
        "recentSessions": sessions[:5],
    }
    sys.stdout.write(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
