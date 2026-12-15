"""AGY Pilot 会话项目归属与离线脱敏对话摘要单元测试。"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))

from core.redaction import fingerprint, safe_project_label, safe_project_name  # noqa: E402
from hooks import session_meta  # noqa: E402
from hooks.engine import process_hook_event  # noqa: E402
from hooks.results import _norm_abs_dir  # noqa: E402
from hooks.state import (  # noqa: E402
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
    save_session,
)


def _load_mcp_server_module():
    spec = importlib.util.spec_from_file_location("agy_pilot_mcp_server_id", PLUGIN_ROOT / "mcp" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


class TestSessionProjectAndSummary(unittest.TestCase):
    """覆盖项目短名脱敏持久化、历史老会话指纹反推及 transcript 头部内存摘要。"""

    def test_safe_project_name_and_label_reject_sensitive_or_paths(self) -> None:
        self.assertEqual(safe_project_name("agy-pilot"), "agy-pilot")
        self.assertEqual(safe_project_label("agy-pilot +2"), "agy-pilot +2")
        for bad in (
            "",
            ".",
            "..",
            "a/b",
            r"a\b",
            ".ssh",
            ".env",
            "my-secrets-vault",
            "token=abcd1234",
            "sk-1234567890abcdefghij",
            "line1\nline2",
            "C:",
        ):
            self.assertEqual(safe_project_name(bad), "", f"不应放行: {bad!r}")
        self.assertEqual(safe_project_label("/etc/passwd"), "")
        self.assertEqual(safe_project_label("agy-pilot +0"), "")

    def test_hook_persists_short_project_name_without_raw_abs_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            data_dir = root / "data"
            ws_a = root / "ws" / "order-service"
            ws_b = root / "ws" / "billing-web"
            sub = ws_a / "packages" / "api"
            sub.mkdir(parents=True)
            ws_b.mkdir(parents=True)

            # 1. 仅收到 cwd 时记录短项目名；随后收到 workspacePaths 自动升格
            process_hook_event(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": "conv-ws-upgrade",
                    "lastUserInput": "排查订单接口",
                    "cwd": str(sub),
                },
                data_dir=data_dir,
            )
            self.assertEqual(load_session("conv-ws-upgrade", data_dir=data_dir)["projectName"], "api")

            process_hook_event(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": "conv-ws-upgrade",
                    "lastUserInput": "继续排查",
                    "workspacePaths": [str(ws_a)],
                    "cwd": str(sub),
                },
                data_dir=data_dir,
            )
            st = load_session("conv-ws-upgrade", data_dir=data_dir)
            self.assertEqual(st["projectName"], "order-service")
            raw_json = (data_dir / "sessions" / "conv-ws-upgrade.json").read_text(encoding="utf-8")
            self.assertNotIn(str(ws_a), raw_json)

            # 2. 后续单传 cwd 不会把已确认的工作区项目名降级为子目录名
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "conv-ws-upgrade",
                    "cwd": str(sub),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest"}},
                    "exitCode": 0,
                },
                data_dir=data_dir,
            )
            self.assertEqual(load_session("conv-ws-upgrade", data_dir=data_dir)["projectName"], "order-service")

            # 3. 多工作区记为 "projA +1"
            process_hook_event(
                {
                    "hookEventName": "SessionStart",
                    "conversationId": "conv-multi-ws",
                    "workspacePaths": [str(ws_a), str(ws_b)],
                },
                data_dir=data_dir,
            )
            self.assertEqual(load_session("conv-multi-ws", data_dir=data_dir)["projectName"], "order-service +1")

            # 4. 敏感目录名绝不落盘
            secret_ws = root / "ws" / "prod-secrets"
            secret_ws.mkdir(parents=True)
            process_hook_event(
                {
                    "hookEventName": "SessionStart",
                    "conversationId": "conv-secret-ws",
                    "workspacePaths": [str(secret_ws)],
                },
                data_dir=data_dir,
            )
            self.assertEqual(load_session("conv-secret-ws", data_dir=data_dir)["projectName"], "")

            # 5. 交接卡与验收报告附带项目名且保留既有标题格式
            handoff = build_session_handoff_markdown("conv-ws-upgrade", data_dir=data_dir)
            self.assertIn("# Session Handoff（conv-ws-upgrade）", handoff["markdown"])
            self.assertIn("`order-service`", handoff["markdown"])
            report = build_verification_report("conv-ws-upgrade", data_dir=data_dir)
            self.assertIn("# 交付验收 · conv-ws-upgrade", report["markdown"])
            self.assertIn("`order-service`", report["markdown"])

    def test_corrupted_project_name_is_sanitized_on_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sess = load_session("conv-bad-proj", data_dir=tmpdir)
            save_session(sess, data_dir=tmpdir)
            path = Path(tmpdir) / "sessions" / "conv-bad-proj.json"
            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["projectName"] = "/Users/alice/.ssh"
            path.write_text(json.dumps(raw), encoding="utf-8")

            loaded = load_session("conv-bad-proj", data_dir=tmpdir)
            self.assertEqual(loaded["projectName"], "")
            self.assertTrue(loaded["stateRecovered"])

    def test_legacy_sessions_anchor_inference_and_nested_git_priority(self) -> None:
        """老会话无 projectName 时通过 scopeAnchor 精确反推项目名，且 .git 严格优先于子目录 package.json。"""
        server_mod = _load_mcp_server_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            data_dir = root / "data"
            brain_dir = root / "brain"

            # 构造一个含 .git 和子目录 ui-src/package.json 的真实嵌套仓库
            repo_a = root / "work" / "alpha-app"
            (repo_a / ".git").mkdir(parents=True)
            (repo_a / "ui-src").mkdir(parents=True)
            (repo_a / "ui-src" / "package.json").write_text("{}", encoding="utf-8")
            edited_ui = repo_a / "ui-src" / "styles.css"
            edited_ui.write_text("body{}\n", encoding="utf-8")

            repo_b = root / "work" / "beta-api"
            (repo_b / "core").mkdir(parents=True)
            edited_b = repo_b / "core" / "handler.py"
            edited_b.write_text("pass\n", encoding="utf-8")

            anchor_b = fingerprint(_norm_abs_dir(str(repo_b)))

            # 老会话 1：无 projectName、无 anchor，仅编辑了嵌套 ui-src 下的文件 -> 应归为 alpha-app 而非 ui-src
            s1 = load_session("legacy-alpha", data_dir=data_dir)
            s1["sessionEditedFiles"] = [str(edited_ui)]
            save_session(s1, data_dir=data_dir)

            # 老会话 2：有 anchor_b 与已编辑文件 -> 应通过祖先指纹精确还原 beta-api
            s2 = load_session("legacy-beta-edit", data_dir=data_dir)
            s2["scopeAnchor"] = anchor_b
            s2["scopeAnchorSource"] = "ws"
            s2["sessionEditedFiles"] = [str(edited_b)]
            save_session(s2, data_dir=data_dir)

            # 老会话 3：同项目但未改任何文件，仅有相同 anchor_b -> 应通过映射关联还原 beta-api
            s3 = load_session("legacy-beta-read", data_dir=data_dir)
            s3["scopeAnchor"] = anchor_b
            s3["scopeAnchorSource"] = "ws"
            save_session(s3, data_dir=data_dir)

            p3 = data_dir / "sessions" / "legacy-beta-read.json"
            before_bytes = p3.read_bytes()

            srv = server_mod.PilotMcpServer(data_dir=data_dir, brain_sources=[("App", brain_dir)])
            dash = srv.build_dashboard()
            by_id = {s["conversationId"]: s for s in dash["sessions"]}

            self.assertEqual(by_id["legacy-alpha"]["projectName"], "alpha-app")
            self.assertEqual(by_id["legacy-alpha"]["editedPreview"], ["styles.css"])
            self.assertEqual(by_id["legacy-beta-edit"]["projectName"], "beta-api")
            self.assertEqual(by_id["legacy-beta-read"]["projectName"], "beta-api")
            # 纯只读富化，绝不改写磁盘上的老会话文件
            self.assertEqual(p3.read_bytes(), before_bytes)

    def test_transcript_head_redacted_summary_and_cache(self) -> None:
        """从本地 transcript.jsonl 头部提取脱敏首句，支持子 Agent 识别与 mtime/size 内存缓存。"""
        server_mod = _load_mcp_server_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            data_dir = root / "data"
            brain_dir = root / "brain"

            # 会话 A：带敏感密钥与路径的中文首句
            cid_a = "2edc429e-a82d-493f-9000-000000000001"
            s_a = load_session(cid_a, data_dir=data_dir)
            s_a["projectName"] = "agy-pilot"
            save_session(s_a, data_dir=data_dir)

            tp_a = brain_dir / cid_a / ".system_generated" / "logs" / "transcript.jsonl"
            tp_a.parent.mkdir(parents=True)
            tp_a.write_text(
                json.dumps(
                    {
                        "step_index": 0,
                        "type": "USER_INPUT",
                        "content": (
                            "<USER_REQUEST>\n帮我排查登录接口报错，token=mysecret999 和 "
                            "sk-1234567890abcdefghij 以及 /Users/alice/.env 配置\n</USER_REQUEST>\n"
                            "<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>"
                        ),
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            # 会话 B：仅 PLANNER_RESPONSE 的子 Agent 会话
            cid_b = "51d5c107-25fb-4929-8000-000000000002"
            s_b = load_session(cid_b, data_dir=data_dir)
            save_session(s_b, data_dir=data_dir)
            tp_b = brain_dir / cid_b / ".system_generated" / "logs" / "transcript.jsonl"
            tp_b.parent.mkdir(parents=True)
            tp_b.write_text(
                json.dumps(
                    {
                        "step_index": 0,
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "run_command", "args": {"Cwd": "/Users/alice/WorkSpace/gamma-svc"}}
                        ],
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            srv = server_mod.PilotMcpServer(data_dir=data_dir, brain_sources=[("App", brain_dir)])
            with mock.patch.object(
                session_meta, "read_transcript_head", wraps=session_meta.read_transcript_head
            ) as head_spy:
                d1 = srv.build_dashboard()
                self.assertEqual(head_spy.call_count, 2)
                # 第二次未改动文件应 100% 命中缓存
                d2 = srv.build_dashboard()
                self.assertEqual(head_spy.call_count, 2)

            by_id = {s["conversationId"]: s for s in d2["sessions"]}
            a_item = by_id[cid_a]
            self.assertEqual(a_item["projectName"], "agy-pilot")
            self.assertEqual(a_item["surface"], "App")
            self.assertIn("帮我排查登录接口报错", a_item["title"])
            self.assertNotIn("mysecret999", a_item["titleFull"])
            self.assertNotIn("sk-1234567890abcdefghij", a_item["titleFull"])
            self.assertNotIn(".env", a_item["titleFull"])
            self.assertIn("[已隐藏]", a_item["titleFull"])

            b_item = by_id[cid_b]
            self.assertEqual(b_item["title"], "子 Agent 会话")
            self.assertEqual(b_item["projectName"], "gamma-svc")

            # 更新 transcript 后缓存自动失效
            tp_a.write_text(
                json.dumps(
                    {"step_index": 0, "type": "USER_INPUT", "content": "<USER_REQUEST>更新后的对话标题</USER_REQUEST>"},
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            os.utime(tp_a, (tp_a.stat().st_atime + 5, tp_a.stat().st_mtime + 5))
            d3 = srv.build_dashboard()
            by_id_3 = {s["conversationId"]: s for s in d3["sessions"]}
            self.assertEqual(by_id_3[cid_a]["title"], "更新后的对话标题")
            self.assertEqual(len(d1["sessions"]), 2)


if __name__ == "__main__":
    unittest.main()
