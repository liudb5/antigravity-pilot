#!/usr/bin/env python3
"""AGY Pilot 本地配置与隐私审计命令行工具（纯 Python 标准库，零外联）。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from hooks.config import (  # noqa: E402
    DEFAULT_CONFIG,
    load_config,
    resolve_data_dir,
    save_config,
    validate_config_patch,
)
from hooks.privacy_scanner import run_privacy_audit  # noqa: E402
from hooks.state import (  # noqa: E402
    clear_audit,
    clear_session_predictions_override,
    clear_session_quota_saver_override,
    compute_stats,
    list_recent_sessions,
    reset_session_locks,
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
    args = parser.parse_args()

    data_dir = resolve_data_dir(args.data_dir)

    if args.privacy_audit:
        report = run_privacy_audit(_PLUGIN_ROOT)
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 0 if report["passed"] else 1

    if args.export_team_config:
        team_template = {
            "routingMode": "auto",
            "accountTier": "free",
            "routingBadgeMode": "all",
            "hookNoticeMode": "all",
            "nextPromptPredictions": False,
            "quotaSaverMode": False,
            "maxRetries": 3,
            "deliveryTestGate": True,
            "deliveryTestCmd": "npm test",
            "planApprovalGuard": True,
            "circuitBreakerThreshold": 3,
            "privacyGuardMode": "deny",
            "outboundNetworkGuard": "force_ask",
            "dangerousCommandGuard": "force_ask",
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
        sys.stdout.write(json.dumps(updated, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.unlock:
        count = reset_session_locks(data_dir=data_dir)
        sys.stdout.write(json.dumps({"unlockedSessions": count}, ensure_ascii=False) + "\n")
        return 0

    if args.reset_audit:
        clear_audit(data_dir=data_dir)
        sys.stdout.write(json.dumps({"auditCleared": True}, ensure_ascii=False) + "\n")
        return 0

    # 默认展示 --status 完整信息
    status = {
        "pluginRoot": str(_PLUGIN_ROOT),
        "dataDir": str(data_dir),
        "config": load_config(data_dir=data_dir),
        "stats": compute_stats(data_dir=data_dir),
        "recentSessions": list_recent_sessions(data_dir=data_dir, limit=5),
    }
    sys.stdout.write(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
