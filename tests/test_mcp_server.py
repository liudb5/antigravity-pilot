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

            res_item = by_id[3]["result"]["resources"][0]
            self.assertEqual(res_item["mimeType"], "text/html;profile=mcp-app")

            html_content = by_id[4]["result"]["contents"][0]["text"]
            self.assertIn("AGY Pilot", html_content)
            self.assertIn("cfg-nextPromptPredictions", html_content)
            self.assertIn("cfg-quotaSaverMode", html_content)

            open_summary = json.loads(by_id[5]["result"]["content"][0]["text"])
            self.assertIn("quotaSaverMode", open_summary)
            self.assertFalse(open_summary["quotaSaverMode"])

            open_res = by_id[5]["result"]["structuredContent"]
            self.assertEqual(open_res["config"]["maxRetries"], 3)
            self.assertFalse(open_res["config"]["nextPromptPredictions"])
            self.assertFalse(open_res["config"]["quotaSaverMode"])

            upd_res = by_id[6]["result"]["structuredContent"]
            self.assertEqual(upd_res["config"]["maxRetries"], 7)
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


if __name__ == "__main__":
    unittest.main()
