"""AGY Pilot 零端口 MCP App stdio 协议端到端单元测试。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))

from hooks.state import load_session, save_session  # noqa: E402


class TestMcpStdioServer(unittest.TestCase):
    """通过真实子进程 stdio 通信验证 MCP 协议与 MCP App 资源/工具契约。"""

    def test_dashboard_loads_only_recent_sessions_once(self) -> None:
        """面板只加载最近 N 个会话并复用于统计，结果与逐项统计一致。"""
        import os  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        sys.path.insert(0, str(PLUGIN_ROOT / "mcp"))
        import server  # noqa: PLC0415
        from hooks import state  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            for idx in range(60):
                sess = load_session(f"s{idx}", data_dir=tmpdir)
                sess["circuitBreakerTripped"] = idx >= 58
                save_session(sess, data_dir=tmpdir)
                path = Path(tmpdir) / "sessions" / f"s{idx}.json"
                os.utime(path, (1_000_000 + idx, 1_000_000 + idx))

            recent = state.list_recent_sessions(data_dir=tmpdir, limit=3)
            self.assertEqual([s["conversationId"] for s in recent], ["s59", "s58", "s57"])

            with mock.patch.object(server, "list_recent_sessions", wraps=state.list_recent_sessions) as spy, \
                    mock.patch.object(state, "_load", wraps=state._load) as load_spy:
                dashboard = server.PilotMcpServer(data_dir=tmpdir).build_dashboard()
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(load_spy.call_count, 50)
            self.assertEqual(dashboard["stats"]["sessionCount"], 50)
            self.assertEqual(dashboard["stats"]["lockedSessions"], 2)
            self.assertEqual(dashboard["stats"], state.compute_stats(data_dir=tmpdir))
            self.assertEqual(dashboard["sessions"][0]["conversationId"], "s59")

    def test_mcp_stdio_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "resources/read",
                    "params": {"uri": "ui://agy-pilot/panel.html"},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "open_control_panel", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "pilot_update_config",
                        "arguments": {
                            "patch": {
                                "maxRetries": 7,
                                "deliveryTestGate": True,
                                "nextPromptPredictions": True,
                                "quotaSaverMode": True,
                                "circuitBreakerMode": "deny",
                            }
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "pilot_check_privacy", "arguments": {}},
                },
            ]
            stdin_payload = "\n".join(json.dumps(req) for req in requests) + "\n"

            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input=stdin_payload,
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )

            responses = [
                json.loads(line) for line in proc.stdout.splitlines() if line.strip()
            ]
            by_id = {resp["id"]: resp for resp in responses}

            self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "agy-pilot")
            tool_names = [t["name"] for t in by_id[2]["result"]["tools"]]
            self.assertIn("open_control_panel", tool_names)
            self.assertIn("pilot_check_privacy", tool_names)

            open_tool = next(
                t for t in by_id[2]["result"]["tools"] if t["name"] == "open_control_panel"
            )
            entrypoints = open_tool["_meta"]["com.google.antigravity/ui"]["entrypoints"]
            self.assertEqual(entrypoints[0]["type"], "aux_pane")
            self.assertEqual(entrypoints[0].get("tabKey"), "resourceUri")

            res_item = by_id[3]["result"]["resources"][0]
            self.assertEqual(res_item["mimeType"], "text/html;profile=mcp-app")

            html_content = by_id[4]["result"]["contents"][0]["text"]
            self.assertIn("AGY Pilot", html_content)
            self.assertIn("cfg-nextPromptPredictions", html_content)
            self.assertIn("cfg-quotaSaverMode", html_content)
            self.assertIn("cfg-circuitBreakerMode", html_content)
            self.assertIn("breaker_unlocked", html_content)

            open_summary = json.loads(by_id[5]["result"]["content"][0]["text"])
            self.assertIn("quotaSaverMode", open_summary)
            self.assertFalse(open_summary["quotaSaverMode"])
            self.assertEqual(open_summary["circuitBreakerMode"], "force_ask")

            open_res = by_id[5]["result"]["structuredContent"]
            self.assertEqual(open_res["config"]["maxRetries"], 3)
            self.assertEqual(open_res["config"]["circuitBreakerMode"], "force_ask")
            self.assertFalse(open_res["config"]["nextPromptPredictions"])
            self.assertFalse(open_res["config"]["quotaSaverMode"])

            upd_res = by_id[6]["result"]["structuredContent"]
            self.assertEqual(upd_res["config"]["maxRetries"], 7)
            self.assertEqual(upd_res["config"]["circuitBreakerMode"], "deny")
            self.assertTrue(upd_res["config"]["deliveryTestGate"])
            self.assertTrue(upd_res["config"]["nextPromptPredictions"])
            self.assertTrue(upd_res["config"]["quotaSaverMode"])

            priv_res = by_id[7]["result"]["structuredContent"]
            self.assertTrue(priv_res["passed"])

    def test_invalid_config_rejected_and_reset_sensitive_patterns(self) -> None:
        """非法配置变更必须返回 isError；恢复默认敏感规则及 CLI 校验非法参数返回退出码 2。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "pilot_update_config",
                        "arguments": {"patch": {"routingMode": "invalid_mode", "maxRetries": 999}},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "pilot_update_config",
                        "arguments": {"patch": {"sensitivePathPatterns": ["*.custom"]}},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "pilot_reset_session",
                        "arguments": {"action": "reset_sensitive_patterns"},
                    },
                },
            ]
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input="\n".join(json.dumps(r) for r in requests) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            by_id = {
                json.loads(line)["id"]: json.loads(line)
                for line in proc.stdout.splitlines()
                if line.strip()
            }
            self.assertTrue(by_id[1]["result"].get("isError"))
            self.assertEqual(by_id[2]["result"]["structuredContent"]["config"]["sensitivePathPatterns"], ["*.custom"])
            reset_patterns = by_id[3]["result"]["structuredContent"]["config"]["sensitivePathPatterns"]
            self.assertIn(".env", reset_patterns)
            self.assertIn("~/.ssh/", reset_patterns)

            bad_cli = subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--set",
                    "routingMode=bad_value",
                ],
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(bad_cli.returncode, 2)

            ok_cli = subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--set",
                    "maxRetries=5",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertEqual(json.loads(ok_cli.stdout)["maxRetries"], 5)

    def test_panel_and_cli_override_clears_session_predictions(self) -> None:
        """验证 MCP 面板与 CLI 修改 nextPromptPredictions 时会清理会话级口头覆写。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            sess = load_session("c-override", data_dir=tmpdir)
            sess["sessionPredictionsOverride"] = True
            save_session(sess, data_dir=tmpdir)

            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "pilot_update_config",
                    "arguments": {"patch": {"nextPromptPredictions": False}},
                },
            }
            subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input=json.dumps(req) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertIsNone(
                load_session("c-override", data_dir=tmpdir)["sessionPredictionsOverride"]
            )

            sess2 = load_session("c-override", data_dir=tmpdir)
            sess2["sessionPredictionsOverride"] = False
            save_session(sess2, data_dir=tmpdir)

            subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--set",
                    "nextPromptPredictions=true",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertIsNone(
                load_session("c-override", data_dir=tmpdir)["sessionPredictionsOverride"]
            )

    def test_panel_and_cli_override_clears_session_quota_saver(self) -> None:
        """验证 MCP 面板与 CLI 修改 quotaSaverMode 时会清理会话级口头覆写。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            sess = load_session("c-quota-override", data_dir=tmpdir)
            sess["sessionQuotaSaverOverride"] = True
            save_session(sess, data_dir=tmpdir)

            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "pilot_update_config",
                    "arguments": {"patch": {"quotaSaverMode": False}},
                },
            }
            subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input=json.dumps(req) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertIsNone(
                load_session("c-quota-override", data_dir=tmpdir)["sessionQuotaSaverOverride"]
            )

            sess2 = load_session("c-quota-override", data_dir=tmpdir)
            sess2["sessionQuotaSaverOverride"] = False
            save_session(sess2, data_dir=tmpdir)

            subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--set",
                    "quotaSaverMode=true",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertIsNone(
                load_session("c-quota-override", data_dir=tmpdir)["sessionQuotaSaverOverride"]
            )

    def test_mcp_active_conversation_id_from_meta(self) -> None:
        """验证 tools/call 传入 _meta['antigravity.google/root_conversation_id'] 时返回 activeConversationId 且置顶会话。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            s_old = load_session("conv-older", data_dir=tmpdir)
            save_session(s_old, data_dir=tmpdir)
            s_cur = load_session("conv-active", data_dir=tmpdir)
            save_session(s_cur, data_dir=tmpdir)
            s_new = load_session("conv-newest", data_dir=tmpdir)
            save_session(s_new, data_dir=tmpdir)

            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "open_control_panel",
                    "arguments": {},
                    "_meta": {"antigravity.google/root_conversation_id": "conv-active"},
                },
            }
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input=json.dumps(req) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            resp = json.loads(proc.stdout.strip())
            sc = resp["result"]["structuredContent"]
            self.assertEqual(sc["activeConversationId"], "conv-active")
            self.assertEqual(sc["sessions"][0]["conversationId"], "conv-active")
            self.assertIn("pill-current", (PLUGIN_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8"))

    def test_mcp_export_handoff_app_only_and_cli(self) -> None:
        """验证 pilot_export_handoff 仅对面板可见（不占模型上下文），且 MCP 与 CLI 均可导出交接卡。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            sess = load_session("conv-h1", data_dir=tmpdir)
            sess["editedSourceFiles"] = ["/repo/hooks/state.py"]
            sess["lastTestCmd"] = "pytest -q"
            sess["lastTestPassed"] = False
            sess["circuitBreakerTripped"] = True
            save_session(sess, data_dir=tmpdir)

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "pilot_export_handoff",
                        "arguments": {"conversationId": "conv-h1"},
                    },
                },
            ]
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()}

            handoff_tool = next(
                t for t in by_id[1]["result"]["tools"] if t["name"] == "pilot_export_handoff"
            )
            self.assertEqual(handoff_tool["_meta"]["ui"]["visibility"], ["app"])

            sc = by_id[2]["result"]["structuredContent"]
            self.assertTrue(sc["found"])
            self.assertTrue(sc["locked"])
            self.assertIn("/repo/hooks/state.py", sc["markdown"])
            self.assertIn("熔断锁定", sc["markdown"])

            cli_proc = subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--export-handoff",
                    "conv-h1",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertIn("# Session Handoff（conv-h1）", cli_proc.stdout)
            self.assertIn("pytest -q", cli_proc.stdout)
            self.assertIn(
                "handoff-preview-box",
                (PLUGIN_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8"),
            )

    def test_export_team_config_excludes_global_guard_modes(self) -> None:
        """--export-team-config 不得导出被 WORKSPACE_SAFE_OVERRIDE_KEYS 静默忽略的全局安全护栏开关。"""
        cli_proc = subprocess.run(
            [sys.executable, str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"), "--export-team-config"],
            text=True,
            capture_output=True,
            check=True,
            timeout=15,
        )
        tpl = json.loads(cli_proc.stdout)
        self.assertNotIn("privacyGuardMode", tpl)
        self.assertNotIn("outboundNetworkGuard", tpl)
        self.assertNotIn("dangerousCommandGuard", tpl)
        self.assertIn("deliveryTestCmd", tpl)
        self.assertIn("sensitivePathAllowlist", tpl)
        self.assertEqual(tpl["circuitBreakerMode"], "force_ask")
        self.assertTrue(tpl["preferBuiltinSubagents"])
        self.assertFalse(tpl["prePlanReview"])
        self.assertFalse(tpl["postPlanBlindReview"])

    def test_weekly_audit_module_mcp_and_cli(self) -> None:
        """验证离线会话日志体检模块、MCP app-only 工具、CLI 参数与面板卡片端到端可用。"""
        from hooks.state import append_audit  # noqa: PLC0415
        from hooks.transcript_audit import collect_transcript_audit, render_audit_markdown  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            brain_root = root / "brain"
            data_dir = root / "pilot_data"
            data_dir.mkdir(parents=True, exist_ok=True)

            # 1. 造一条含模型切换、xhigh、命令报错、截断输出与疑似密钥的主会话日志
            main_log = brain_root / "conv-main-001" / ".system_generated" / "logs" / "transcript.jsonl"
            main_log.parent.mkdir(parents=True, exist_ok=True)
            main_records = [
                {
                    "step_index": 0,
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST>\n帮我排查问题 api_key=sk-1234567890abcdef123456\n</USER_REQUEST>",
                },
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-neon-xhigh",
                    "input_tokens": 20000,
                    "cache_read_tokens": 0,
                    "output_tokens": 500,
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest tests/"}}],
                },
                {
                    "step_index": 2,
                    "type": "GENERIC",
                    "content": "Command exited with code 1\n<truncated 1200 bytes>",
                    "truncated_fields": ["content"],
                },
                {
                    "step_index": 3,
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-hydrogen-high",
                    "input_tokens": 5000,
                    "cache_read_tokens": 20000,
                    "output_tokens": 300,
                    "tool_calls": [{"name": "read_file", "args": {"Path": "/repo/app.py"}}],
                },
            ]
            main_log.write_text("\n".join(json.dumps(r) for r in main_records) + "\n", encoding="utf-8")

            # 2. 造一条后台子 Agent 会话日志（无 USER_INPUT）
            sub_log = brain_root / "conv-sub-002" / ".system_generated" / "logs" / "transcript.jsonl"
            sub_log.parent.mkdir(parents=True, exist_ok=True)
            sub_records = [
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-hydrogen-tiered-high",
                    "input_tokens": 4000,
                    "cache_read_tokens": 6000,
                    "output_tokens": 200,
                    "tool_calls": [{"name": "webview_browser", "args": {}}],
                }
            ]
            sub_log.write_text("\n".join(json.dumps(r) for r in sub_records) + "\n", encoding="utf-8")

            # 3. 写入一条本地脱敏审计记录
            append_audit("PreToolUse", "ask", "[AGY Pilot 边界守卫] 越界写入", "conv-main-001", "write_file", data_dir)

            report = collect_transcript_audit(
                days=7,
                top_n=5,
                brain_sources=[("App", brain_root)],
                data_dir=data_dir,
                exclude_conv_id="",
            )
            summary = report["summary"]
            self.assertEqual(summary["activeSessions"], 2)
            self.assertEqual(summary["mainSessions"], 1)
            self.assertEqual(summary["subagentSessions"], 1)
            self.assertEqual(summary["avgFirstTurnBaselineTokens"], 20000)
            self.assertEqual(summary["midSessionModelSwitches"], 1)
            self.assertEqual(summary["failedCommandEvents"], 1)
            self.assertEqual(summary["truncatedToolOutputs"], 1)
            self.assertAlmostEqual(summary["xhighCallSharePct"], 33.3, places=1)
            self.assertEqual(report["pilotAudit"]["totalEvents"], 1)
            self.assertIn("PreToolUse:ask (write_file)", report["pilotAudit"]["byEventAction"])

            md = render_audit_markdown(report)
            self.assertNotIn("sk-1234567890abcdef123456", md)
            self.assertIn("[REDACTED]", md)
            self.assertIn("conv-main-001", md)

            # 4. 验证 MCP 工具定义（仅面板可见）与非法参数校验
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "pilot_weekly_audit", "arguments": {"days": 7, "top": 3}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "pilot_weekly_audit", "arguments": {"days": "bad"}},
                },
            ]
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", str(data_dir)],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()}
            wa_tool = next(t for t in by_id[1]["result"]["tools"] if t["name"] == "pilot_weekly_audit")
            self.assertEqual(wa_tool["_meta"]["ui"]["visibility"], ["app"])
            self.assertIn("report", by_id[2]["result"]["structuredContent"])
            self.assertIn("markdown", by_id[2]["result"]["structuredContent"])
            self.assertTrue(by_id[3]["result"].get("isError"))

            # 5. 验证 CLI --weekly-audit --json 与面板 HTML 控件存在
            cli_wa = subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    str(data_dir),
                    "--weekly-audit",
                    "--json",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            cli_payload = json.loads(cli_wa.stdout)
            self.assertIn("summary", cli_payload)
            panel_html = (PLUGIN_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8")
            self.assertIn("weekly-audit-card", panel_html)
            self.assertIn("btn-run-weekly-audit", panel_html)
            self.assertIn("cfg-preferBuiltinSubagents", panel_html)
            self.assertIn("cfg-prePlanReview", panel_html)
            self.assertIn("cfg-postPlanBlindReview", panel_html)

    def test_circuit_breaker_mode_off_clears_breaker_locks_preserves_plan_lock(self) -> None:
        """MCP 面板与 CLI 将 circuitBreakerMode 切换为 off 时应同步清理熔断锁并保留 Plan 锁。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            s1 = load_session("conv-brk-only", data_dir=tmpdir)
            s1["circuitBreakerTripped"] = True
            s1["breakerAskTriggered"] = True
            save_session(s1, data_dir=tmpdir)

            s2 = load_session("conv-plan-and-brk", data_dir=tmpdir)
            s2["circuitBreakerTripped"] = True
            s2["planLockActive"] = True
            s2["planApproved"] = False
            save_session(s2, data_dir=tmpdir)

            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "pilot_update_config",
                    "arguments": {"patch": {"circuitBreakerMode": "off"}},
                },
            }
            proc = subprocess.run(
                [sys.executable, str(PLUGIN_ROOT / "mcp" / "server.py"), "--data-dir", tmpdir],
                input=json.dumps(req) + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            sc = json.loads(proc.stdout.strip())["result"]["structuredContent"]
            self.assertEqual(sc["config"]["circuitBreakerMode"], "off")
            # 仅剩 conv-plan-and-brk 的 Plan 锁计入 lockedSessions
            self.assertEqual(sc["stats"]["lockedSessions"], 1)
            self.assertFalse(load_session("conv-brk-only", data_dir=tmpdir)["circuitBreakerTripped"])
            s2_after = load_session("conv-plan-and-brk", data_dir=tmpdir)
            self.assertFalse(s2_after["circuitBreakerTripped"])
            self.assertTrue(s2_after["planLockActive"])

            # 再验证 CLI --set circuitBreakerMode=off 同步清理熔断锁
            s1_again = load_session("conv-brk-only", data_dir=tmpdir)
            s1_again["circuitBreakerTripped"] = True
            save_session(s1_again, data_dir=tmpdir)
            subprocess.run(
                [
                    sys.executable,
                    str(PLUGIN_ROOT / "scripts" / "pilot_cli.py"),
                    "--data-dir",
                    tmpdir,
                    "--set",
                    "circuitBreakerMode=off",
                ],
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )
            self.assertFalse(load_session("conv-brk-only", data_dir=tmpdir)["circuitBreakerTripped"])


class TestSessionTransition(unittest.TestCase):
    def setUp(self):
        from hooks.engine import process_hook_event
        from mcp.server import PilotMcpServer
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.server = PilotMcpServer(self.data, brain_sources=[])
        self.event = {"conversationId": "main-a", "workspacePaths": [str(self.data / "shop")],
                      "lastUserInput": "看看旧任务 private-old-goal"}
        process_hook_event({**self.event, "hookEventName": "PreInvocation"}, data_dir=self.data)
        process_hook_event({**self.event, "hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL",
                            "fullyIdle": True}, data_dir=self.data)
        self.session = load_session("main-a", self.data)
        self.key = self.server.build_dashboard()["sessions"][0]["sessionAdvice"]["turnKey"]
        self.assertTrue(self.key)

    def call(self, operation, *, root="main-a", **options):
        params = {"name": "pilot_session_transition", "arguments": {
            "conversationId": "main-a", "turnKey": self.key, "mode": "assist", "operation": operation, **options}}
        if root:
            params["_meta"] = {"antigravity.google/root_conversation_id": root}
        return self.server.handle_message({"id": 1, "method": "tools/call", "params": params})["result"]

    def test_preview_is_private_dedicated_to_this_root_and_does_not_send(self):
        tools = self.server.handle_message({"id": 2, "method": "tools/list"})["result"]["tools"]
        tool = next(t for t in tools if t["name"] == "pilot_session_transition")
        self.assertEqual(tool["_meta"]["ui"]["visibility"], ["app"])
        for root in (None, "other", "main/a", "main-a "):
            self.assertTrue(self.call("status", root=root)["isError"])
        self.session.update(sessionEditedFiles=["src/main.py", "/Users/example/.env", "secrets.pem"],
                            turnOverrides={"noAgents": True, "readOnlyOnly": True}, planApproved=True)
        save_session(self.session, self.data)
        for draft, action in [("新任务：开发排行榜 draft-only", "new"), ("继续验证", "stay"),
                              ("进入下一阶段，设计界面", "handoff")]:
            with self.subTest(action=action):
                data = self.call("preview", draft=draft)["structuredContent"]
                self.assertEqual(data["advice"]["action"], action)
                self.assertIn("src/main.py", data["summary"])
                self.assertIn("只读", data["summary"])
                self.assertIn("禁止委派", data["summary"])
                self.assertIn("审批不延续", data["summary"])
                self.assertIn("方案 A1", data["advisor"]["source"])
                self.assertIn("command", data["advisor"])
                for marker in ("private-old-goal", "draft-only", ".env", "secrets.pem", "/Users/example"):
                    self.assertNotIn(marker, json.dumps(data, ensure_ascii=False))
        self.assertNotIn("draft-only", (self.data / "sessions/main-a.json").read_text())
        self.assertEqual(load_session("main-a", self.data)["sessionLaunchTurn"], "")
        for draft in ("", "x"*2001, "token=private-test-value", "读取 .env"):
            self.assertTrue(self.call("preview", draft=draft)["isError"])
        self.assertTrue(self.call("status", root=None)["isError"])

    def test_desktop_bridge_uses_verified_parent_version(self):
        import os
        import plistlib
        from unittest import mock

        bundle = self.data / "Apps With Spaces" / "Antigravity.app"
        contents = bundle / "Contents"
        agent = contents / "Resources/bin/language_server"
        app = contents / "MacOS/Antigravity"
        for exe in (agent, app):
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.touch()
        plist = contents / "Info.plist"
        metadata = {"CFBundleIdentifier": "com.google.antigravity", "CFBundleExecutable": "Antigravity",
                    "CFBundleShortVersionString": "2.43.1"}
        plist.write_bytes(plistlib.dumps(metadata))
        processes = {"201": f"  200 {agent}", "200": f"  1 {app}"}
        signed = []

        def probe(argv, **kwargs):
            if argv[0] == "/bin/ps":
                return processes[argv[argv.index("-p") + 1]]
            self.assertEqual(argv[0], "/usr/bin/codesign")
            self.assertIn("--verify", argv)
            self.assertIn("EQHXZ8M8AV", " ".join(argv))
            signed.append(argv[-1])
            return ""

        opened = self.server.handle_message({"id": 3, "method": "tools/call", "params": {
            "name": "open_control_panel", "arguments": {},
            "_meta": {"antigravity.google/root_conversation_id": "main-a"},
        }})["result"]["structuredContent"]
        options = dict(root=None, panelBinding=opened["panelBinding"], desktopBridge=True)

        def preview():
            return self.call("preview", draft="新任务：验证桌面版本", **options)["structuredContent"]

        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(os, "getppid", return_value=201), \
                mock.patch.object(subprocess, "check_output", side_effect=probe) as command:
            result = preview()
            self.assertEqual(result.get("desktopVersion"), "2.43.1")
            self.assertCountEqual(signed, [str(bundle), str(agent)])
            self.assertNotIn(str(bundle), json.dumps(result))
            self.assertFalse(self.call("preview", draft="新任务：未绑定", desktopBridge=True)
                             ["structuredContent"].get("desktopVersion"))
            with mock.patch.dict(processes, {"200": f" 1 {self.data}/Other.app/Contents/MacOS/Antigravity"}):
                self.assertFalse(preview().get("desktopVersion"))
            with mock.patch.dict(processes, {"201": f" 200 {agent}-other"}):
                self.assertFalse(preview().get("desktopVersion"))
            with mock.patch.object(sys, "platform", "linux"):
                self.assertFalse(preview().get("desktopVersion"))
            for field, wrong in (
                ("CFBundleIdentifier", "other"),
                ("CFBundleShortVersionString", ""),
                ("CFBundleShortVersionString", "1.0.0"),
                ("CFBundleShortVersionString", "2.42.9"),
                ("CFBundleShortVersionString", "2.43.0"),
                ("CFBundleShortVersionString", "3.0.0"),
                ("CFBundleShortVersionString", "2.43.1-beta"),
            ):
                plist.write_bytes(plistlib.dumps({**metadata, field: wrong}))
                self.assertFalse(preview().get("desktopVersion"), (field, wrong))
            for ok_ver in ("2.43.1", "2.43.2", "2.43.10", "2.44.0"):
                plist.write_bytes(plistlib.dumps({**metadata, "CFBundleShortVersionString": ok_ver}))
                self.assertEqual(preview().get("desktopVersion"), ok_ver)
            plist.write_bytes(plistlib.dumps(metadata))
            for failure in (PermissionError(), subprocess.TimeoutExpired("ps", 1),
                            subprocess.CalledProcessError(1, "codesign")):
                command.side_effect = failure
                self.assertFalse(preview().get("desktopVersion"))
                self.assertTrue(self.call("claim", updatedAt=result["updatedAt"], **options)["isError"])
                self.assertEqual(load_session("main-a", self.data)["sessionLaunchTurn"], "")
            command.side_effect = probe
            signed.clear()
            claimed = self.call("claim", updatedAt=result["updatedAt"], **options)["structuredContent"]
            self.assertTrue(claimed["reserved"])
            self.assertEqual(claimed["desktopVersion"], "2.43.1")
            self.assertCountEqual(signed, [str(bundle), str(agent)])
            self.assertTrue(self.call("claim", updatedAt=result["updatedAt"], **options)["isError"])

    def test_opened_panel_binds_only_the_confirmed_root_and_turn(self):
        def opened(root=None):
            params = {"name": "open_control_panel", "arguments": {}}
            if root is not None:
                params["_meta"] = {"antigravity.google/root_conversation_id": root}
            return self.server.handle_message({"id": 1, "method": "tools/call", "params": params})["result"]

        self.assertFalse(opened()["structuredContent"].get("panelBinding"))
        panel = opened("main-a")
        binding = panel["structuredContent"].get("panelBinding")
        self.assertTrue(binding, "An agent-opened desktop panel must retain its host-confirmed turn")
        self.assertNotIn(binding, json.dumps(panel["content"]))
        self.assertNotIn(binding, json.dumps(self.server.build_dashboard()))
        options = {"root": None, "panelBinding": binding}
        preview = self.call("preview", draft="新任务：检查库存", **options)
        self.assertEqual(preview["structuredContent"]["advice"]["action"], "new")
        for root in ("different", "main/a", "main-a "):
            self.assertTrue(self.call("status", root=root, panelBinding=binding)["isError"])
        self.assertTrue(self.call("status", root=None, panelBinding="forged")["isError"])
        self.assertTrue(self.call("status", root=None)["isError"])
        self.assertTrue(self.call("status", conversationId="other", **options)["isError"])
        at = self.call("status", **options)["structuredContent"]["updatedAt"]
        self.assertTrue(self.call("claim", updatedAt=at, **options)["structuredContent"]["reserved"])
        self.assertTrue(self.call("claim", updatedAt=at, **options)["isError"])
        from hooks.engine import process_hook_event
        process_hook_event({**self.event, "lastUserInput": "另一个回合", "hookEventName": "PreInvocation"},
                           data_dir=self.data)
        self.key = self.server.build_dashboard()["sessions"][0]["sessionAdvice"]["turnKey"]
        self.assertTrue(self.call("status", **options)["isError"])

    def test_claim_is_atomic_and_consumed_before_unknown_transport_result(self):
        from concurrent.futures import ThreadPoolExecutor
        from mcp.server import PilotMcpServer
        at = self.session["updatedAt"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.call("claim", updatedAt=at), range(2)))
        self.assertEqual(sum(bool(x.get("structuredContent", {}).get("reserved")) for x in results), 1)
        self.assertEqual(sum(bool(x.get("isError")) for x in results), 1)
        self.server = PilotMcpServer(self.data)
        now = self.call("status")["structuredContent"]
        self.assertIn("已登记", now["block"])
        self.assertTrue(self.call("claim", updatedAt=now["updatedAt"])["isError"])
        self.assertEqual(load_session("main-a", self.data)["sessionLaunchTurn"], self.key)

    def test_ineligible_or_outdated_turns_cannot_be_claimed(self):
        for blocker in ({"planLockActive": True}, {"circuitBreakerTripped": True}, {"revision": 1},
                        {"dirtySinceLastTest": True}, {"lastTestPassed": False}, {"turnPendingConfirm": True},
                        {"stopSummary": {"reason": "max_retries_reached"}}, {"stateRecovered": True}):
            with self.subTest(blocker=blocker):
                change = save_session({**self.session, **blocker}, self.data)
                self.assertTrue(self.call("claim", updatedAt=change["updatedAt"])["isError"])
        same_text = save_session({**self.session, "turnStartStep": 7}, self.data)
        self.assertTrue(self.call("status")["isError"])
        self.assertTrue(self.call("claim", updatedAt=same_text["updatedAt"])["isError"])
        old = self.session["updatedAt"]
        save_session(self.session, self.data)
        self.assertTrue(self.call("claim", updatedAt=old - 10)["isError"])
        self.assertEqual(load_session("main-a", self.data)["sessionLaunchTurn"], "")

    def test_readonly_session_with_required_check_can_handoff(self):
        from core.handoff import session_hold
        from core.verification import snapshot, verdict
        from hooks.config import save_config
        from hooks.engine import process_hook_event

        project = self.data / "shop"
        (project / ".agents").mkdir(parents=True)
        (project / ".agents/agy-pilot.json").write_text(json.dumps({
            "deliveryTestGate": True, "deliveryTestCmd": "python3 -m unittest discover -s tests -v",
        }))
        save_config({"sessionMode": "auto", "hookNoticeMode": "events_only"}, data_dir=self.data)
        # Prime the session with this workspace's requirement before the task changes.
        for i, message in enumerate(("只读查看进度", "新任务：只读核对库存")):
            event = {**self.event, "lastUserInput": message, "initialNumSteps": 5 * i + 1, "invocationNum": 0}
            notice = process_hook_event({**event, "hookEventName": "PreInvocation"}, data_dir=self.data)
            self.key = self.server.build_dashboard()["sessions"][0]["sessionAdvice"]["turnKey"]
            wait = self.call("status", mode="auto")["structuredContent"]
            self.assertTrue(wait["canWait"])
            self.assertTrue(wait["block"])
            process_hook_event({**event, "hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL",
                                "fullyIdle": True}, data_dir=self.data)
        state = load_session("main-a", self.data)
        self.assertEqual(state["revision"], 0)
        self.assertEqual([(row["status"], row["blocking"]) for row in snapshot(state)], [("untested", True)])
        self.assertIsNone(verdict(state))
        for changed in ({"revision": 1}, {"hasHiddenEdits": True}, {"turnSourceEdited": True},
                        {"sessionEditedFiles": ["src/item.py"]}, {"editedSourceFiles": ["src/item.py"]},
                        {"compactCarryoverDirty": True}, {"lastTestPassed": False},
                        {"planLockActive": True}, {"circuitBreakerTripped": True}):
            self.assertTrue(session_hold({**state, **changed}), changed)
        status = self.call("status", mode="auto")["structuredContent"]
        self.assertEqual(status["phase"], "idle")
        self.assertEqual(status["block"], "")
        self.assertIn("会话建议", str(notice))
        self.assertEqual(self.server.build_dashboard()["sessions"][0]["sessionAdvice"]["action"], "new")
        result = self.call("claim", mode="auto", updatedAt=status["updatedAt"])
        self.assertTrue(result["structuredContent"]["reserved"])
        self.assertEqual(snapshot(load_session("main-a", self.data)), snapshot(state))

    def test_auto_requires_explicit_global_setting_and_an_idle_turn(self):
        from hooks.config import load_config, save_config
        project = self.data / "shop"
        (project / ".agents").mkdir(parents=True)
        (project / ".agents/agy-pilot.json").write_text('{"sessionMode":"auto"}')
        self.assertEqual(load_config([str(project)], self.data)["sessionMode"], "assist")
        self.assertTrue(self.call("status", mode="auto")["isError"])
        save_config({"sessionMode": "remind"}, data_dir=self.data)
        self.assertTrue(self.call("claim", mode="remind", updatedAt=self.session["updatedAt"])["isError"])
        save_config({"sessionMode": "auto"}, data_dir=self.data)
        for phase in ("running", "blocked"):
            self.session["sessionAdvice"]["phase"] = phase
            save_session(self.session, self.data)
            result = self.call("status", mode="auto")["structuredContent"]
            self.assertEqual(result["canWait"], phase == "running")
            self.assertTrue(result["block"])
            self.assertTrue(self.call("claim", mode="auto", updatedAt=result["updatedAt"])["isError"])

    def test_pilot_advise_task_desktop_status_and_dismiss_learn(self):
        from hooks.config import save_config
        from hooks.state import update_session

        # 1. 无活跃会话时也能直接调用 pilot_advise_task
        res = self.server.handle_message({
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "pilot_advise_task",
                "arguments": {"draft": "重构结算模块架构并给出回滚方案"},
            },
        })["result"]
        self.assertFalse(res.get("isError"))
        sc = res["structuredContent"]
        self.assertEqual(sc["command"], "/plan")
        self.assertEqual(sc["model"], "Gemini Helium")
        self.assertEqual(sc["effort"], "高")
        self.assertTrue(sc["prefixedPrompt"].startswith("/plan "))

        # 敏感内容必须被脱敏拦截
        bad = self.server.handle_message({
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "pilot_advise_task",
                "arguments": {"draft": "使用 token=secret-value-123 重构登录"},
            },
        })["result"]
        self.assertTrue(bad.get("isError"))

        # 2. desktopStatus 只返回脱敏状态字段，且不暴露敏感路径或畸形字段
        (self.data / ".picker-access").write_text(json.dumps({"trusted": True}), encoding="utf-8")
        (self.data / ".preselect-last").write_text(
            json.dumps({"status": "selected", "elapsedMs": 145, "secretLeak": "/Users/alice/private"}),
            encoding="utf-8",
        )
        save_config({"modelRoutingMode": "desktop_auto"}, data_dir=self.data)
        dash = self.server.build_dashboard()
        self.assertEqual(dash["config"]["modelRoutingMode"], "desktop_auto")
        ds = dash["desktopStatus"]
        self.assertIn("platform", ds)
        self.assertTrue(ds["accessibilityTrusted"])
        self.assertEqual(ds["lastPreselectStatus"], "selected")
        self.assertEqual(ds["lastPreselectMs"], 145)
        self.assertNotIn("secretLeak", json.dumps(ds, ensure_ascii=False))

        # 3. dismiss_learn 清除指定会话的 learnSuggested 标记
        update_session("main-a", lambda s: (s.__setitem__("learnSuggested", True) or True), data_dir=self.data)
        dash2 = self.server.build_dashboard()
        row = next(s for s in dash2["sessions"] if s["conversationId"] == "main-a")
        self.assertTrue(row["learnSuggested"])
        dismiss = self.server.handle_message({
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "pilot_reset_session",
                "arguments": {"action": "dismiss_learn", "conversationId": "main-a"},
            },
        })["result"]
        self.assertFalse(dismiss.get("isError"))
        self.assertFalse(load_session("main-a", self.data)["learnSuggested"])


if __name__ == "__main__":
    unittest.main()
