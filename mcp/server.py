#!/usr/bin/env python3
"""AGY Pilot 零端口本地 MCP App 服务器（纯 Python 标准库 stdio JSON-RPC 2.0）。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core.diagnostics import build_revision_diagnostics  # noqa: E402
from core.handoff import session_advice, session_hold  # noqa: E402
from core.intent_router import advise_task  # noqa: E402
from core.model_catalog import effective_account_tier  # noqa: E402
from core.redaction import public_config, redact, safe_path  # noqa: E402
from core.verification import blind_review_status, snapshot, verdict  # noqa: E402
from hooks.config import (  # noqa: E402
    LIST_OP_ACTIONS,
    LIST_OP_FIELDS,
    apply_list_op,
    load_config,
    reset_sensitive_patterns,
    resolve_data_dir,
    save_config,
    validate_config_patch,
    validate_list_op,
)
from hooks.privacy_scanner import read_plugin_version, run_privacy_audit  # noqa: E402
from hooks.session_meta import resolve_sessions_meta  # noqa: E402
from hooks.state import (  # noqa: E402
    MAX_AUDIT_LINES,
    build_receipt_summary,
    build_session_handoff_markdown,
    build_verification_report,
    clear_session_history,
    clear_audit,
    clear_circuit_breaker_locks,
    clear_session_predictions_override,
    clear_session_quota_saver_override,
    compute_stats,
    list_recent_sessions,
    load_session,
    read_audit,
    reset_session_locks,
    sanitize_conv_id,
    update_session,
)
from hooks.transcript_audit import (  # noqa: E402
    collect_transcript_audit,
    render_audit_markdown,
)

SERVER_INFO = {"name": "agy-pilot", "version": read_plugin_version(_PLUGIN_ROOT)}
PANEL_RESOURCE_URI = "ui://agy-pilot/panel.html"
PANEL_MIME_TYPE = "text/html;profile=mcp-app"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
_RESET_ACTIONS = ("unlock_sessions", "clear_session", "clear_audit", "reset_sensitive_patterns", "dismiss_learn")
_PANEL_SUMMARY_KEYS = (
    "routingMode", "accountTier", "modelRoutingMode", "nextPromptPredictions", "quotaSaverMode",
    "preferBuiltinSubagents", "prePlanReview", "postPlanBlindReview", "maxRetries", "circuitBreakerMode",
)
_CUA_DRIVER_BIN = Path("/Applications/CuaDriver.app/Contents/MacOS/cua-driver")


def _read_small_json_dict(path: Path) -> dict[str, Any]:
    """仅读取小型状态文件，失败或畸形时静默返回空字典。"""
    try:
        if not path.is_file() or path.is_symlink():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _desktop_routing_status(data_dir: Path) -> dict[str, Any]:
    """汇总只读脱敏的 macOS 桌面选型就绪状态（绝不包含用户路径、命令或文本）。"""
    is_macos = sys.platform == "darwin"
    driver_installed = bool(is_macos and _CUA_DRIVER_BIN.is_file())
    access = _read_small_json_dict(data_dir / ".picker-access")
    trusted = access.get("trusted") if isinstance(access.get("trusted"), bool) else None
    preselect = _read_small_json_dict(data_dir / ".preselect-last")
    submit = _read_small_json_dict(data_dir / ".submit-last")

    def _safe_status(raw: dict[str, Any]) -> str:
        val = raw.get("status")
        return val if isinstance(val, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", val) else ""

    def _safe_ms(raw: dict[str, Any]) -> int | None:
        val = raw.get("elapsedMs")
        return val if type(val) is int and 0 <= val <= 600_000 else None

    return {
        "platform": sys.platform,
        "supported": is_macos,
        "driverInstalled": driver_installed,
        "accessibilityTrusted": trusted,
        "lastPreselectStatus": _safe_status(preselect),
        "lastPreselectMs": _safe_ms(preselect),
        "lastSubmitStatus": _safe_status(submit),
        "lastSubmitMs": _safe_ms(submit),
    }


def _result(text: str, structured: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "structuredContent": structured}


def _error(text: str) -> dict[str, Any]:
    return {"isError": True, "content": [{"type": "text", "text": text}]}


_MIN_DESKTOP_VERSION = (2, 43, 1)
_MAX_DESKTOP_MAJOR = 3


def _is_supported_desktop_version(version: Any) -> bool:
    """仅接受严格 X.Y.Z 三段版本号且落在 [2.43.1, 3.0.0) 区间内。"""
    if not isinstance(version, str):
        return False
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version)
    if not match:
        return False
    parsed = tuple(int(part) for part in match.groups())
    return _MIN_DESKTOP_VERSION <= parsed < (_MAX_DESKTOP_MAJOR, 0, 0)


def _verified_desktop_version() -> str | None:
    """Identify the signed macOS app that launched this server, never an installed copy by name."""
    if sys.platform != "darwin":
        return None

    def output(*args: str) -> str:
        return subprocess.check_output(list(args), text=True, stderr=subprocess.DEVNULL, timeout=2)

    def process(pid: int) -> tuple[int, Path]:
        parent, path = output("/bin/ps", "-ww", "-p", str(pid), "-o", "ppid=,comm=").strip().split(None, 1)
        return int(parent), Path(path)

    try:
        pid = os.getppid()
        app_pid, agent = process(pid)
        if not agent.is_absolute() or agent.parts[-4:] != ("Contents", "Resources", "bin", "language_server"):
            return None
        bundle = agent.parents[3]
        contents = bundle / "Contents"
        _, executable = process(app_pid)
        if bundle.suffix != ".app" or executable != contents / "MacOS/Antigravity":
            return None
        # A renamed executable or edited plist must not authorize targeted messaging.
        for path, identifier in ((bundle, "com.google.antigravity"), (agent, "language_server")):
            requirement = (f'anchor apple generic and identifier "{identifier}" and '
                           'certificate leaf[subject.OU] = "EQHXZ8M8AV"')
            output("/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, str(path))
        with (contents / "Info.plist").open("rb") as stream:
            info = plistlib.load(stream)
        raw_ver = info.get("CFBundleShortVersionString") if isinstance(info, dict) else None
        if (isinstance(info, dict) and info.get("CFBundleIdentifier") == "com.google.antigravity"
                and info.get("CFBundleExecutable") == "Antigravity" and os.getppid() == pid
                and _is_supported_desktop_version(raw_ver)):
            return raw_ver
    except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException):
        return None
    return None


def _turn_key(session: dict) -> str:
    # Stable across tool calls and Stop, distinct even for consecutive identical inputs.
    if not session["lastTurnInputHash"] or not session["turnStartedAt"]:
        return ""
    fields = [session[k] for k in ("conversationId", "scopeAnchor", "turnStartedAt", "lastTurnInputHash")]
    # A late same-text USER_INPUT can first be confirmed at Stop.
    fields.extend([session["sessionAdvice"]["turns"], session["turnStartStep"]])
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()[:32]


def _launch_block(session: dict, config: dict, turn: str) -> str:
    if not turn or not session["scopeAnchor"] or not session["projectName"]:
        return "无法核对当前项目或回合，请手动交接。"
    if session["sessionLaunchTurn"] == turn:
        return "本轮已登记发送请求，请先核对项目侧栏，避免重复派发。"
    if session["sessionAdvice"]["phase"] != "idle":
        return "尚未收到本轮正常结束且完全空闲的回执。"
    hold = session_hold(session)
    if hold:
        return hold
    if (session["pendingPlainOutcomes"] or session["calls"] or session["turnPendingConfirm"]
            or session["pauseRetries"] or session["assertionFindings"] or session["stopSummary"].get("reason")):
        return "仍有待核对的运行记录或测试变更，请手动复核。"
    if (session["sessionEditedFiles"] or session["hasHiddenEdits"] or session["revision"]) and verdict(session) is not True:
        return "改动缺少当前版本的有效验证。"
    review = blind_review_status(session, config)
    if review["status"] != "not_applicable" and not review.get("verified"):
        return "请先完成当前会话的独立复核。"
    receipt = build_receipt_summary(session, config)
    if receipt["recoveryAction"] != "allow_new" or any(receipt[key] for key in (
            "activeDispatchCount", "unknownDispatchCount", "conflictCount", "waitExhausted")):
        return "有进行中、未知或冲突的派发，请先核对。"
    return ""


def _brief_context(session: dict) -> str:
    """Small, inspectable evidence only. No transcript, commands, approvals or raw audit records."""
    files = []
    for value in session["sessionEditedFiles"] or session["editedSourceFiles"]:
        path = value.replace(chr(92), "/")
        if path.startswith("/") or ":" in path:
            path = path.split("/")[-1]
        if (safe_path(path) and re.fullmatch(r"[\w./-]{1,100}", path)
                and ".." not in path.split("/") and redact(path) == path):
            files.append(path)
    rows = snapshot(session)
    counts = "、".join(f"{_label} {sum(r['status'] == key for r in rows)}" for key, _label in (
        ("passed", "通过"), ("failed", "失败"), ("stale", "过期"), ("unknown", "不明"), ("untested", "未跑")))
    lines = [
        "以下仅供参考。请核对当前项目、分支和实际差异，旧会话审批不延续。",
        f"来源项目 {session['projectName']} · 源码版本 r{session['revision']}",
        "可展示的修改文件（至多 6 个） " + ("、".join(files[:6]) or "暂无"),
        "已记录检查 " + (counts if rows else "暂无，尚未验证"),
    ]
    limits = session["turnOverrides"]
    if limits.get("readOnlyOnly") or limits.get("isReadOnlyPrompt"):
        lines.append("原任务为只读，未获新授权前保持只读。")
    if limits.get("noAgents"):
        lines.append("原任务禁止委派，继续遵守。")
    return "\n".join(lines)


class PilotMcpServer:
    """实现 MCP 2024-11-05 + SEP-1865 MCP App 扩展的无状态 stdio 服务端。"""

    def __init__(
        self,
        data_dir: str | Path | None = None,
        plugin_root: Path | None = None,
        brain_sources: list[tuple[str, Path]] | tuple[tuple[str, Path], ...] | None = None,
    ):
        self.plugin_root = plugin_root or _PLUGIN_ROOT
        self.data_dir = resolve_data_dir(data_dir)
        self._brain_sources = brain_sources
        self._meta_cache: dict[str, tuple[str, int, int, dict[str, Any]]] = {}
        self._cached_privacy: dict[str, Any] | None = None
        self._active_conv_id: str | None = None
        self._root_supplied = False
        self._panel_bindings: dict[str, tuple[str, str]] = {}

    def build_dashboard(self, refresh_privacy: bool = False) -> dict[str, Any]:
        """聚合面板渲染所需的全部纯本地数据（默认复用已缓存的静态隐私审计结果）。"""
        config = load_config(data_dir=self.data_dir)
        # 会话与审计各读一次，统计复用同一份数据（此前 compute_stats 会再完整扫描一遍）
        sessions = list_recent_sessions(data_dir=self.data_dir, limit=50, include_damaged=True)
        records = read_audit(data_dir=self.data_dir, limit=MAX_AUDIT_LINES)
        stats = compute_stats(data_dir=self.data_dir, sessions=sessions, records=records, config=config)
        if self._active_conv_id:
            sessions.sort(
                key=lambda s: 0 if s.get("conversationId") == self._active_conv_id else 1
            )
        visible_sessions = sessions[:30]
        meta_by_id = resolve_sessions_meta(
            sessions,
            visible_sessions,
            brain_sources=self._brain_sources,
            cache=self._meta_cache,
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
                    "projectName": meta_by_id.get(str(s.get("conversationId") or ""), {}).get("projectName", ""),
                    "title": meta_by_id.get(str(s.get("conversationId") or ""), {}).get("title", ""),
                    "titleFull": meta_by_id.get(str(s.get("conversationId") or ""), {}).get("titleFull", ""),
                    "surface": meta_by_id.get(str(s.get("conversationId") or ""), {}).get("surface", ""),
                    "editedPreview": meta_by_id.get(str(s.get("conversationId") or ""), {}).get("editedPreview", []),
                    "updatedAt": s.get("updatedAt"),
                    "sessionAdvice": {**session_advice(s), "turns": s["sessionAdvice"]["turns"],
                                      "phase": s["sessionAdvice"]["phase"], "turnKey": _turn_key(s)},
                    "editedCount": len(s.get("sessionEditedFiles") or s.get("editedSourceFiles") or []),
                    "verification": s["verification"],
                    "scopes": s["scopes"],
                    "blindReview": s["blindReview"],
                    "diagnostics": build_revision_diagnostics(s),
                    "receiptSummary": build_receipt_summary(s, config),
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
                    "learnSuggested": bool(s.get("learnSuggested")),
                }
                for s in visible_sessions
            ],
            "desktopStatus": _desktop_routing_status(self.data_dir),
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
        def tool(name: str, title: str, description: str, properties: dict[str, Any] | None = None,
                 visibility: tuple[str, ...] = ("app",), required: list[str] | None = None,
                 strict: bool = True, meta: dict[str, Any] | None = None) -> dict[str, Any]:
            schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
            if required:
                schema["required"] = required
            if strict:
                schema["additionalProperties"] = False
            return {"name": name, "title": title, "description": description, "inputSchema": schema,
                    "_meta": meta or {"ui": {"visibility": list(visibility)}}}

        conversation = {"conversationId": {"type": "string"}}
        return [
            tool("open_control_panel", "AGY Pilot 控制面板",
                 "打开 AGY Pilot 本地面板，查看交付验收、路由、锁和隐私审计。",
                 meta={
                     "ui": {"resourceUri": PANEL_RESOURCE_URI},
                     "com.google.antigravity/ui": {"entrypoints": [
                         {"type": "aux_pane", "title": "AGY Pilot", "tabKey": "resourceUri"},
                         {"type": "global", "title": "AGY Pilot"},
                     ]},
                 }),
            tool("pilot_get_dashboard", "读取控制面板数据",
                 "读取 AGY Pilot 本地配置、统计数据、会话锁状态与脱敏审计日志。"),
            tool("pilot_update_config", "更新 AGY Pilot 配置",
                 "原子更新 AGY Pilot 本地护栏与路由配置；传入 listOp 时在服务端持锁增删单条敏感路径规则。",
                 {"patch": {"type": "object", "description": "需要更新的配置键值对"},
                  "listOp": {"type": "object", "description": "单条列表规则增删，与 patch 互斥",
                             "properties": {
                                 "key": {"type": "string", "enum": sorted(LIST_OP_FIELDS)},
                                 "op": {"type": "string", "enum": list(LIST_OP_ACTIONS)},
                                 "value": {"type": "string"},
                             },
                             "required": ["key", "op", "value"]}},
                 strict=False),
            tool("pilot_reset_session", "重置会话锁或默认规则",
                 "解除本地会话熔断锁/Plan 锁、清空脱敏审计日志或恢复默认敏感路径规则。",
                 {"action": {"type": "string", "enum": list(_RESET_ACTIONS)}, **conversation},
                 required=["action"], strict=False),
            tool("pilot_check_privacy", "离线零外联隐私自检",
                 "执行 100% 离线零外联静态安全审计（AST 检查全部 Python 模块无网络库导入，检查面板无外部资源或请求）。",
                 visibility=("app", "model")),
            tool("pilot_export_verification", "导出交付验收报告", "读取指定会话的脱敏检查结果和测试变更。",
                 conversation),
            tool("pilot_export_handoff", "导出会话结构化交接卡",
                 "基于本地脱敏会话状态导出 Markdown 交接卡骨架，便于新会话无损续接（仅控制面板可见，不占模型上下文）。",
                 conversation),
            tool("pilot_session_transition", "核对下一步会话",
                 "在当前会话本地预览、查询或一次性登记续接。此工具不能向宿主发送任务。",
                 {**conversation, "operation": {"type": "string", "enum": ["preview", "status", "claim"]},
                  "turnKey": {"type": "string"}, "panelBinding": {"type": "string", "maxLength": 64},
                  "desktopBridge": {"type": "boolean"},
                  "mode": {"type": "string", "enum": ["remind", "assist", "auto"]},
                  "draft": {"type": "string", "maxLength": 2000}, "updatedAt": {"type": "number"}},
                 required=["conversationId", "turnKey", "operation", "mode"]),
            tool("pilot_weekly_audit", "离线会话日志周度体检",
                 "纯本地扫描近 N 天 Antigravity 会话日志与 AGY Pilot 审计日志，统计缓存命中率、首轮基线、xhigh 占比与热点异常（仅控制面板可见，不占模型上下文）。",
                 {"days": {"type": "integer", "minimum": 1, "maximum": 90},
                  "top": {"type": "integer", "minimum": 1, "maximum": 20}}),
            tool("pilot_advise_task", "发前任务命令与模型导航",
                 "在发送任务前，纯本地分析推荐的 Antigravity 官方斜杠命令、方案 A1 模型与思考力度及快捷前缀提示（无需已有会话，绝不外联）。",
                 {"draft": {"type": "string", "maxLength": 2000}, **conversation},
                 required=["draft"]),
        ]

    def _transition(self, args: dict) -> dict[str, Any]:
        """Require a host root or the same view's host-confirmed, turn-bound handle."""
        cid = self._active_conv_id
        binding = args.get("panelBinding")
        if binding is not None:
            bound = self._panel_bindings.get(binding) if isinstance(binding, str) else None
            if not bound or bound != (args.get("conversationId"), args.get("turnKey")):
                return _error("面板授权已失效，请在当前对话重新打开 AGY Pilot 面板。")
            # An explicit root, even malformed, always takes precedence.
            if not self._root_supplied:
                cid = bound[0]
        if not cid or cid == "default" or cid != args.get("conversationId"):
            return _error("宿主未确认当前会话或会话已切换，请重新打开项目侧栏。")
        operation = args.get("operation")
        config = load_config(data_dir=self.data_dir)
        mode = config["sessionMode"]
        if args.get("mode") != mode or operation not in ("preview", "status", "claim"):
            return _error("会话模式或操作已变化，请刷新后重试。")
        turn = args.get("turnKey")
        if not turn:
            return _error("缺少有效回合，请先在当前项目完成一轮对话。")
        # Bridge 1.0.0 does not report the desktop version. Only a host-opened
        # panel qualifies, and a preview never serves as proof at claim time.
        desktop = {}
        if args.get("desktopBridge") is True and operation in ("preview", "claim"):
            verified = _verified_desktop_version() if binding else None
            if verified:
                desktop["desktopVersion"] = verified
            elif operation == "claim":
                return _error("无法重新确认桌面宿主版本，未发送。")
        if operation == "claim":
            rejection = "本轮状态已变化，请刷新后重新预览。"

            def reserve(session: dict) -> bool:
                nonlocal rejection
                if (_turn_key(session) != turn or session["updatedAt"] != args.get("updatedAt")
                        or mode == "remind" or session["sessionLaunchTurn"] == turn):
                    return False
                rejection = _launch_block(session, config, turn)
                if rejection:
                    return False
                # Reserve before the host request. Unknown transport outcomes must not be retried.
                session["sessionLaunchTurn"] = turn
                return True

            update_session(cid, reserve, data_dir=self.data_dir)
            return _error(rejection) if rejection else _result("reserved", {"reserved": True, "turnKey": turn, **desktop})

        session = load_session(cid, self.data_dir)
        if _turn_key(session) != turn or session["stateRecovered"]:
            return _error("回合已切换或记录不完整，请刷新面板。")
        stats = session["sessionAdvice"]
        block = _launch_block(session, config, turn)
        response = {
            **desktop,
            "turnKey": turn, "updatedAt": session["updatedAt"], "phase": stats["phase"],
            "block": block, "project": session["projectName"],
            "canWait": bool(mode == "auto" and stats["phase"] == "running" and session["scopeAnchor"]
                            and session["projectName"] and session["sessionLaunchTurn"] != turn
                            and not session["turnPendingConfirm"] and not session["planLockActive"]
                            and not session["circuitBreakerTripped"]),
        }
        if operation == "preview":
            from hooks.engine import session_intent

            draft = args.get("draft")
            if not isinstance(draft, str) or not draft.strip() or len(draft) > 2000:
                return _error("请填写 1–2000 字的下一步任务。")
            if "[已隐藏]" in redact(draft):
                return _error("检测到疑似敏感内容、网址或赋值，请精简后再预览。")
            future = {**stats, "intent": session_intent(draft), "turns": stats["turns"] + 1}
            advice = session_advice({**session, "sessionAdvice": future})
            model_advice = advise_task(
                draft,
                account_tier=effective_account_tier(config),
                has_history=bool(session.get("lastTurnInputHash")),
                turns=int(stats.get("turns") or 0),
                learn_suggested=bool(session.get("learnSuggested")),
                model_routing_mode=str(config.get("modelRoutingMode") or "off"),
                breaker_active=bool(
                    session.get("circuitBreakerTripped") and config.get("circuitBreakerMode", "force_ask") != "off"
                ),
            )
            response.update(
                advice=advice,
                summary=_brief_context(session),
                advisor={
                    "model": model_advice["model"],
                    "effort": model_advice["effort"],
                    "mode": model_advice["commandLabel"],
                    "command": model_advice["command"],
                    "source": "本地意图路由 · 方案 A1",
                    "warning": model_advice["warning"],
                },
            )
        return _result("ok", response)

    def _call_tool(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}

        if name == "open_control_panel":
            dashboard = self.build_dashboard(refresh_privacy=True)
            # Desktop supplies the root on the agent's tool call, but can omit
            # it on subsequent app-only calls. Never use a last-seen root.
            cid = self._active_conv_id
            turn = next((row["sessionAdvice"]["turnKey"] for row in dashboard["sessions"]
                         if row["conversationId"] == cid), None)
            if cid and cid != "default" and turn:
                binding = secrets.token_hex(24)
                if len(self._panel_bindings) >= 32:
                    self._panel_bindings.pop(next(iter(self._panel_bindings)))
                self._panel_bindings[binding] = (cid, turn)
                dashboard["panelBinding"] = binding
            summary = {"status": "ready", **{key: dashboard["config"][key] for key in _PANEL_SUMMARY_KEYS},
                       "privacyPassed": dashboard["privacy"]["passed"]}
            return _result(json.dumps(summary, ensure_ascii=False), dashboard)

        if name == "pilot_get_dashboard":
            return _result("dashboard_loaded", self.build_dashboard(refresh_privacy=False))

        if name == "pilot_session_transition":
            return self._transition(args)

        if name == "pilot_update_config":
            if "listOp" in args:
                if "patch" in args:
                    return _error("listOp 与 patch 不能同时提供")
                list_op, errors = validate_list_op(args["listOp"])
                if errors:
                    return _error("配置校验失败: " + "; ".join(errors))
                _, changed = apply_list_op(list_op["key"], list_op["op"], list_op["value"],
                                           data_dir=self.data_dir)
                summary = {"updatedKeys": [list_op["key"]] if changed else [], "changed": changed}
                return _result(json.dumps(summary, ensure_ascii=False),
                               self.build_dashboard(refresh_privacy=False))
            cleaned, errors = validate_config_patch(args["patch"] if "patch" in args else args)
            if errors:
                return _error("配置校验失败: " + "; ".join(errors))
            save_config(cleaned, data_dir=self.data_dir)
            if "nextPromptPredictions" in cleaned:
                clear_session_predictions_override(data_dir=self.data_dir)
            if "quotaSaverMode" in cleaned:
                clear_session_quota_saver_override(data_dir=self.data_dir)
            if cleaned.get("circuitBreakerMode") == "off":
                clear_circuit_breaker_locks(data_dir=self.data_dir)
            return _result(json.dumps({"updatedKeys": sorted(cleaned.keys())}, ensure_ascii=False),
                           self.build_dashboard(refresh_privacy=False))

        if name == "pilot_reset_session":
            action = str(args.get("action") or "")
            conv_id = args.get("conversationId")
            if action == "unlock_sessions":
                message = f"已解锁 {reset_session_locks(conv_id=conv_id, data_dir=self.data_dir)} 个本地会话锁"
            elif action == "clear_session":
                if not isinstance(conv_id, str) or not conv_id or conv_id != sanitize_conv_id(conv_id):
                    return _error("请指定有效会话")
                removed = clear_session_history(conv_id, data_dir=self.data_dir)
                message = "已清理该会话的本地记录" if removed else "会话已不存在"
            elif action == "clear_audit":
                clear_audit(data_dir=self.data_dir)
                message = "已清空本地脱敏审计日志"
            elif action == "reset_sensitive_patterns":
                reset_sensitive_patterns(data_dir=self.data_dir)
                message = "已恢复默认敏感路径规则"
            elif action == "dismiss_learn":
                target_cid = (
                    conv_id.strip()
                    if isinstance(conv_id, str) and conv_id.strip() and conv_id.strip() == sanitize_conv_id(conv_id.strip())
                    else self._active_conv_id
                )
                if not target_cid:
                    return _error("请指定有效会话")

                def _clear_learn(sess: dict[str, Any]) -> bool:
                    if not sess.get("learnSuggested"):
                        return False
                    sess["learnSuggested"] = False
                    return True

                update_session(target_cid, _clear_learn, data_dir=self.data_dir)
                message = "已关闭本会话 /learn 沉淀提醒"
            else:
                return _error(f"不支持的操作: {action}")
            dashboard = self.build_dashboard(refresh_privacy=False)
            dashboard["actionResult"] = message
            return _result(message, dashboard)

        if name == "pilot_advise_task":
            draft = args.get("draft")
            if not isinstance(draft, str) or not draft.strip() or len(draft) > 2000:
                return _error("请填写 1–2000 字的任务描述。")
            if "[已隐藏]" in redact(draft):
                return _error("检测到疑似敏感内容、网址或赋值，请精简后再分析。")
            config = load_config(data_dir=self.data_dir)
            tier = effective_account_tier(config)
            routing_mode_cfg = str(config.get("modelRoutingMode") or "off")
            raw_cid = args.get("conversationId")
            cid = (
                raw_cid.strip()
                if isinstance(raw_cid, str) and raw_cid.strip() and raw_cid.strip() == sanitize_conv_id(raw_cid.strip())
                else self._active_conv_id
            )
            has_history = False
            turns = 0
            learn_suggested = False
            breaker_active = False
            if cid:
                sess = load_session(cid, data_dir=self.data_dir)
                has_history = bool(sess.get("lastTurnInputHash"))
                turns = int((sess.get("sessionAdvice") or {}).get("turns") or 0)
                learn_suggested = bool(sess.get("learnSuggested"))
                breaker_active = bool(
                    sess.get("circuitBreakerTripped") and config.get("circuitBreakerMode", "force_ask") != "off"
                )
            advice = advise_task(
                draft,
                account_tier=tier,
                has_history=has_history,
                turns=turns,
                learn_suggested=learn_suggested,
                model_routing_mode=routing_mode_cfg,
                breaker_active=breaker_active,
            )
            cmd = str(advice.get("command") or "")
            trimmed = draft.strip()
            prefixed = (
                f"{cmd} {trimmed}"
                if cmd and not trimmed.startswith("/")
                else trimmed
            )
            structured = {
                **advice,
                "modelRoutingMode": routing_mode_cfg,
                "prefixedPrompt": prefixed,
            }
            return _result(
                f"{advice['commandLabel']} · {advice['model']} ({advice['effort']})",
                structured,
            )

        if name == "pilot_check_privacy":
            self._cached_privacy = run_privacy_audit(self.plugin_root)
            return _result(json.dumps(self._cached_privacy, ensure_ascii=False), self._cached_privacy)

        if name == "pilot_export_verification":
            review = build_verification_report(args.get("conversationId") or self._active_conv_id, self.data_dir)
            return _result(review["markdown"], review)

        if name == "pilot_export_handoff":
            raw_conv = args.get("conversationId")
            conv_id = raw_conv.strip() if isinstance(raw_conv, str) and raw_conv.strip() else self._active_conv_id
            handoff = build_session_handoff_markdown(conv_id=conv_id, data_dir=self.data_dir)
            return _result(handoff["markdown"], handoff)

        if name == "pilot_weekly_audit":
            try:
                days = max(1, min(90, int(args.get("days", 7))))
                top_n = max(1, min(20, int(args.get("top", 5))))
            except (TypeError, ValueError):
                return _error("days 与 top 必须是合法整数")
            report = collect_transcript_audit(days=days, top_n=top_n, data_dir=self.data_dir,
                                              exclude_conv_id=self._active_conv_id)
            markdown = render_audit_markdown(report)
            return _result(markdown, {"report": report, "markdown": markdown})

        return _error(f"未知工具: {name}")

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
                self._active_conv_id = None
                self._root_supplied = isinstance(meta, dict) and "antigravity.google/root_conversation_id" in meta
                if isinstance(meta, dict):
                    root_cid = meta.get("antigravity.google/root_conversation_id")
                    if isinstance(root_cid, str) and root_cid == sanitize_conv_id(root_cid) and root_cid not in (".", ".."):
                        self._active_conv_id = root_cid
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
