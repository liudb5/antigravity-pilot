#!/usr/bin/env python3
"""AGY Pilot 零端口本地 MCP App 服务器（纯 Python 标准库 stdio JSON-RPC 2.0）。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core.redaction import public_config  # noqa: E402
from hooks.config import (  # noqa: E402
    load_config,
    reset_sensitive_patterns,
    resolve_data_dir,
    save_config,
    validate_config_patch,
)
from hooks.privacy_scanner import read_plugin_version, run_privacy_audit  # noqa: E402
from hooks.state import (  # noqa: E402
    MAX_AUDIT_LINES,
    build_session_handoff_markdown,
    build_verification_report,
    clear_session_history,
    clear_audit,
    clear_circuit_breaker_locks,
    clear_session_predictions_override,
    clear_session_quota_saver_override,
    compute_stats,
    list_recent_sessions,
    read_audit,
    reset_session_locks,
    sanitize_conv_id,
)
from hooks.transcript_audit import (  # noqa: E402
    collect_transcript_audit,
    render_audit_markdown,
)

SERVER_INFO = {"name": "agy-pilot", "version": read_plugin_version(_PLUGIN_ROOT)}
PANEL_RESOURCE_URI = "ui://agy-pilot/panel.html"
PANEL_MIME_TYPE = "text/html;profile=mcp-app"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"


class PilotMcpServer:
    """实现 MCP 2024-11-05 + SEP-1865 MCP App 扩展的无状态 stdio 服务端。"""

    def __init__(self, data_dir: str | Path | None = None, plugin_root: Path | None = None):
        self.plugin_root = plugin_root or _PLUGIN_ROOT
        self.data_dir = resolve_data_dir(data_dir)
        self._cached_privacy: dict[str, Any] | None = None
        self._active_conv_id: str | None = None

    def build_dashboard(self, refresh_privacy: bool = False) -> dict[str, Any]:
        """聚合面板渲染所需的全部纯本地数据（默认复用已缓存的静态隐私审计结果）。"""
        config = load_config(data_dir=self.data_dir)
        # 会话与审计各读一次，统计复用同一份数据（此前 compute_stats 会再完整扫描一遍）
        sessions = list_recent_sessions(data_dir=self.data_dir, limit=50)
        records = read_audit(data_dir=self.data_dir, limit=MAX_AUDIT_LINES)
        stats = compute_stats(data_dir=self.data_dir, sessions=sessions, records=records, config=config)
        if self._active_conv_id:
            sessions.sort(
                key=lambda s: 0 if s.get("conversationId") == self._active_conv_id else 1
            )
        audit_logs = records[:30]
        if self._cached_privacy is None or refresh_privacy:
            self._cached_privacy = run_privacy_audit(self.plugin_root)
        privacy = self._cached_privacy
        breaker_enabled = config.get("circuitBreakerMode", "force_ask") != "off"
        return {
            "config": public_config(config),
            "stats": stats,
            "activeConversationId": self._active_conv_id,
            "sessions": [
                {
                    "conversationId": s.get("conversationId"),
                    "updatedAt": s.get("updatedAt"),
                    "editedCount": len(s.get("sessionEditedFiles") or s.get("editedSourceFiles") or []),
                    "verification": s["verification"],
                    "findings": s["assertionFindings"],
                    "revision": s["revision"],
                    "route": s["lastRoute"],
                    "recovered": s["stateRecovered"],
                    "failureKind": s["failureKind"],
                    "retryCount": s.get("retryCount", 0),
                    "lastTestPassed": s.get("lastTestPassed"),
                    "planLockActive": bool(s.get("planLockActive")),
                    "planApproved": bool(s.get("planApproved")),
                    "circuitBreakerTripped": bool(breaker_enabled and s.get("circuitBreakerTripped")),
                }
                for s in sessions[:12]
            ],
            "auditLogs": audit_logs,
            "privacy": privacy,
            "dataDir": str(self.data_dir),
            "version": SERVER_INFO["version"],
        }

    def _read_panel_html(self) -> str:
        panel_path = self.plugin_root / "mcp" / "panel" / "panel.html"
        if not panel_path.is_file():
            raise FileNotFoundError(f"面板 HTML 不存在: {panel_path}")
        return panel_path.read_text(encoding="utf-8")

    def _tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "open_control_panel",
                "title": "AGY Pilot 控制面板",
                "description": "打开 AGY Pilot 本地面板，查看交付验收、路由、锁和隐私审计。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "_meta": {
                    "ui": {"resourceUri": PANEL_RESOURCE_URI},
                    "com.google.antigravity/ui": {
                        "entrypoints": [
                            {"type": "aux_pane", "title": "AGY Pilot"},
                            {"type": "global", "title": "AGY Pilot"},
                        ]
                    },
                },
            },
            {
                "name": "pilot_get_dashboard",
                "title": "读取控制面板数据",
                "description": "读取 AGY Pilot 本地配置、统计数据、会话锁状态与脱敏审计日志。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "_meta": {"ui": {"visibility": ["app"]}},
            },
            {
                "name": "pilot_update_config",
                "title": "更新 AGY Pilot 配置",
                "description": "原子更新 AGY Pilot 本地护栏与路由配置。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "patch": {
                            "type": "object",
                            "description": "需要更新的配置键值对",
                        }
                    },
                    "required": ["patch"],
                },
                "_meta": {"ui": {"visibility": ["app"]}},
            },
            {
                "name": "pilot_reset_session",
                "title": "重置会话锁或默认规则",
                "description": "解除本地会话熔断锁/Plan 锁、清空脱敏审计日志或恢复默认敏感路径规则。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["unlock_sessions", "clear_session", "clear_audit", "reset_sensitive_patterns"],
                        },
                        "conversationId": {"type": "string"},
                    },
                    "required": ["action"],
                },
                "_meta": {"ui": {"visibility": ["app"]}},
            },
            {
                "name": "pilot_check_privacy",
                "title": "离线零外联隐私自检",
                "description": "执行 100% 离线零外联静态安全审计（AST 检查全部 Python 模块无网络库导入，检查面板无外部资源或请求）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "_meta": {"ui": {"visibility": ["app", "model"]}},
            },
            {
                "name": "pilot_export_verification",
                "title": "导出交付验收报告",
                "description": "读取指定会话的脱敏检查结果和测试变更。",
                "inputSchema": {"type": "object", "properties": {"conversationId": {"type": "string"}},
                                "additionalProperties": False},
                "_meta": {"ui": {"visibility": ["app"]}},
            },
            {
                "name": "pilot_export_handoff",
                "title": "导出会话结构化交接卡",
                "description": "基于本地脱敏会话状态导出 Markdown 交接卡骨架，便于新会话无损续接（仅控制面板可见，不占模型上下文）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "conversationId": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "_meta": {"ui": {"visibility": ["app"]}},
            },
            {
                "name": "pilot_weekly_audit",
                "title": "离线会话日志周度体检",
                "description": "纯本地扫描近 N 天 Antigravity 会话日志与 AGY Pilot 审计日志，统计缓存命中率、首轮基线、xhigh 占比与热点异常（仅控制面板可见，不占模型上下文）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "days": {"type": "integer", "minimum": 1, "maximum": 90},
                        "top": {"type": "integer", "minimum": 1, "maximum": 20},
                    },
                    "additionalProperties": False,
                },
                "_meta": {"ui": {"visibility": ["app"]}},
            },
        ]

    def _call_tool(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}

        if name == "open_control_panel":
            dashboard = self.build_dashboard(refresh_privacy=True)
            summary = {
                "status": "ready",
                "routingMode": dashboard["config"]["routingMode"],
                "accountTier": dashboard["config"]["accountTier"],
                "nextPromptPredictions": dashboard["config"]["nextPromptPredictions"],
                "quotaSaverMode": dashboard["config"]["quotaSaverMode"],
                "preferBuiltinSubagents": dashboard["config"]["preferBuiltinSubagents"],
                "prePlanReview": dashboard["config"]["prePlanReview"],
                "postPlanBlindReview": dashboard["config"]["postPlanBlindReview"],
                "maxRetries": dashboard["config"]["maxRetries"],
                "circuitBreakerMode": dashboard["config"]["circuitBreakerMode"],
                "privacyPassed": dashboard["privacy"]["passed"],
            }
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(summary, ensure_ascii=False),
                    }
                ],
                "structuredContent": dashboard,
            }

        if name == "pilot_get_dashboard":
            dashboard = self.build_dashboard(refresh_privacy=False)
            return {
                "content": [{"type": "text", "text": "dashboard_loaded"}],
                "structuredContent": dashboard,
            }

        if name == "pilot_update_config":
            patch = args["patch"] if "patch" in args else args
            cleaned, errors = validate_config_patch(patch)
            if errors:
                return {
                    "isError": True,
                    "content": [{"type": "text", "text": "配置校验失败: " + "; ".join(errors)}],
                }
            save_config(cleaned, data_dir=self.data_dir)
            if "nextPromptPredictions" in cleaned:
                clear_session_predictions_override(data_dir=self.data_dir)
            if "quotaSaverMode" in cleaned:
                clear_session_quota_saver_override(data_dir=self.data_dir)
            if cleaned.get("circuitBreakerMode") == "off":
                clear_circuit_breaker_locks(data_dir=self.data_dir)
            dashboard = self.build_dashboard(refresh_privacy=False)
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"updatedKeys": sorted(cleaned.keys())}, ensure_ascii=False
                        ),
                    }
                ],
                "structuredContent": dashboard,
            }

        if name == "pilot_reset_session":
            action = str(args.get("action") or "")
            if action == "unlock_sessions":
                conv_id = args.get("conversationId")
                unlocked = reset_session_locks(conv_id=conv_id, data_dir=self.data_dir)
                dashboard = self.build_dashboard(refresh_privacy=False)
                dashboard["actionResult"] = f"已解锁 {unlocked} 个本地会话锁"
                return {
                    "content": [{"type": "text", "text": dashboard["actionResult"]}],
                    "structuredContent": dashboard,
                }
            if action == "clear_session":
                conv_id = args.get("conversationId")
                if not isinstance(conv_id, str) or not conv_id or conv_id != sanitize_conv_id(conv_id):
                    return {"isError": True, "content": [{"type": "text", "text": "请指定有效会话"}]}
                removed = clear_session_history(conv_id, data_dir=self.data_dir)
                dashboard = self.build_dashboard()
                dashboard["actionResult"] = "已清理该会话的本地记录" if removed else "会话已不存在"
                return {"content": [{"type": "text", "text": dashboard["actionResult"]}],
                        "structuredContent": dashboard}
            if action == "clear_audit":
                clear_audit(data_dir=self.data_dir)
                dashboard = self.build_dashboard(refresh_privacy=False)
                dashboard["actionResult"] = "已清空本地脱敏审计日志"
                return {
                    "content": [{"type": "text", "text": dashboard["actionResult"]}],
                    "structuredContent": dashboard,
                }
            if action == "reset_sensitive_patterns":
                reset_sensitive_patterns(data_dir=self.data_dir)
                dashboard = self.build_dashboard(refresh_privacy=False)
                dashboard["actionResult"] = "已恢复默认敏感路径规则"
                return {
                    "content": [{"type": "text", "text": dashboard["actionResult"]}],
                    "structuredContent": dashboard,
                }
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"不支持的操作: {action}"}],
            }

        if name == "pilot_check_privacy":
            report = run_privacy_audit(self.plugin_root)
            self._cached_privacy = report
            return {
                "content": [
                    {"type": "text", "text": json.dumps(report, ensure_ascii=False)}
                ],
                "structuredContent": report,
            }

        if name == "pilot_export_verification":
            review = build_verification_report(args.get("conversationId") or self._active_conv_id, self.data_dir)
            return {"content": [{"type": "text", "text": review["markdown"]}], "structuredContent": review}

        if name == "pilot_export_handoff":
            raw_conv = args.get("conversationId")
            conv_id = str(raw_conv).strip() if isinstance(raw_conv, str) and raw_conv.strip() else self._active_conv_id
            handoff = build_session_handoff_markdown(conv_id=conv_id, data_dir=self.data_dir)
            return {
                "content": [{"type": "text", "text": handoff["markdown"]}],
                "structuredContent": handoff,
            }

        if name == "pilot_weekly_audit":
            raw_days = args.get("days", 7)
            raw_top = args.get("top", 5)
            try:
                days = max(1, min(90, int(raw_days)))
                top_n = max(1, min(20, int(raw_top)))
            except (TypeError, ValueError):
                return {
                    "isError": True,
                    "content": [{"type": "text", "text": "days 与 top 必须是合法整数"}],
                }
            report = collect_transcript_audit(
                days=days,
                top_n=top_n,
                data_dir=self.data_dir,
                exclude_conv_id=self._active_conv_id,
            )
            markdown = render_audit_markdown(report)
            payload = {"report": report, "markdown": markdown}
            return {
                "content": [{"type": "text", "text": markdown}],
                "structuredContent": payload,
            }

        return {
            "isError": True,
            "content": [{"type": "text", "text": f"未知工具: {name}"}],
        }

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """处理单条 JSON-RPC 2.0 消息；通知类消息返回 None。"""
        method = str(msg.get("method") or "")
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # 通知类消息无需响应
        if msg_id is None:
            return None

        try:
            if method == "initialize":
                client_ver = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
                result = {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                    },
                    "serverInfo": SERVER_INFO,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self._tool_definitions()}
            elif method == "tools/call":
                meta = params.get("_meta")
                if isinstance(meta, dict):
                    root_cid = meta.get("antigravity.google/root_conversation_id")
                    if isinstance(root_cid, str) and root_cid.strip():
                        self._active_conv_id = sanitize_conv_id(root_cid)
                tool_name = str(params.get("name") or "")
                tool_args = params.get("arguments")
                result = self._call_tool(tool_name, tool_args)
            elif method == "resources/list":
                result = {
                    "resources": [
                        {
                            "uri": PANEL_RESOURCE_URI,
                            "name": "AGY Pilot Control Panel",
                            "description": "AGY Pilot 离线安全护栏与模式路由控制面板",
                            "mimeType": PANEL_MIME_TYPE,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                }
            elif method == "resources/read":
                uri = str(params.get("uri") or "")
                if uri != PANEL_RESOURCE_URI:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": f"未找到资源: {uri}"},
                    }
                html_text = self._read_panel_html()
                result = {
                    "contents": [
                        {
                            "uri": PANEL_RESOURCE_URI,
                            "mimeType": PANEL_MIME_TYPE,
                            "text": html_text,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"未实现的方法: {method}"},
                }

            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": str(exc)},
            }


def serve_stdio(data_dir: str | None = None) -> int:
    """运行标准输入/输出 JSON-RPC 2.0 事件循环。"""
    server = PilotMcpServer(data_dir=data_dir)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"JSON 解析失败: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(msg, dict):
            continue
        response = server.handle_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY Pilot 本地零端口 MCP App 服务器")
    parser.add_argument("--data-dir", default=None, help="持久化数据目录路径")
    args = parser.parse_args()
    return serve_stdio(data_dir=args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
