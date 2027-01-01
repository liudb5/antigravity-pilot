"""AGY Pilot v1.3.0 深度护栏单元测试：子 Agent 隔离、日志尾读对账、Hunk 反削弱、Stop 刹车与盲审核验。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hooks.config import save_config  # noqa: E402
from hooks.engine import process_hook_event  # noqa: E402
from hooks.state import load_session  # noqa: E402
from hooks.test_audit import detect_test_assertion_weakening  # noqa: E402


class TestV13DeepGuards(unittest.TestCase):
    """覆盖 v1.3.0 新增的全部 P0/P1 防坑护栏与进阶工作流闭环。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data_dir = self.root / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_transcript(self, name: str, records: list[dict]) -> str:
        tp = self.root / name / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        tp.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
        return str(tp)

    def test_subagent_isolation_skips_routing_but_keeps_security_guards(self) -> None:
        """子 Agent / Swarm Worker 跳过路由徽章、Plan 锁与 Stop 重试，但隐私防泄密与高危拦截依然生效。"""
        save_config({"routingMode": "plan_first", "planApprovalGuard": True}, data_dir=self.data_dir)
        sub_tp = self._write_transcript(
            "subagent",
            [
                {"step_index": 0, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "You are a Swarm Worker on shared message board."},
                {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "working"},
            ],
        )

        # 1. SessionStart / PreInvocation / PostToolUse / Stop 均跳过
        self.assertEqual(
            process_hook_event({"hookEventName": "SessionStart", "conversationId": "sub1", "transcriptPath": sub_tp}, data_dir=self.data_dir),
            {},
        )
        self.assertEqual(
            process_hook_event({"hookEventName": "PreInvocation", "conversationId": "sub1", "lastUserInput": "重构整个模块", "transcriptPath": sub_tp}, data_dir=self.data_dir),
            {},
        )
        self.assertEqual(
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": "sub1", "transcriptPath": sub_tp, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
                data_dir=self.data_dir,
            ),
            {},
        )

        # 2. 安全底线护栏仍严格拦截子 Agent 读取 .env 与高危删除
        env_deny = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": "sub1",
                "isSubagent": True,
                "toolCall": {"name": "read_file", "args": {"Path": "/repo/.env"}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(env_deny.get("decision"), "deny")

        rm_ask = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": "sub1",
                "isSubagent": True,
                "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /"}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(rm_ask.get("decision"), "force_ask")

    def test_post_tool_use_transcript_reconciliation_catches_omitted_error(self) -> None:
        """当宿主省略 PostToolUse 的 error 字段时，应通过 transcriptPath 尾部反查真实非零退出码并触发 Stop 重试。"""
        conv = "c-reconcile"
        tp = self._write_transcript(
            "reconcile",
            [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复测试"},
                {"step_index": 3, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "running pytest"},
                {"step_index": 4, "source": "MODEL", "type": "GENERIC", "content": "FAILED tests/test_a.py\nCommand exited with code 1"},
            ],
        )
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "修复测试", "transcriptPath": tp},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "transcriptPath": tp,
                "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}},
            },
            data_dir=self.data_dir,
        )
        # 故意不传 error 字段，模拟宿主省略 error
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "transcriptPath": tp,
                "stepIdx": 4,
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest tests/test_a.py"}},
            },
            data_dir=self.data_dir,
        )
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertFalse(sess["lastTestPassed"])
        stop = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "transcriptPath": tp, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop.get("decision"), "continue")

    def test_hunk_test_assertion_weakening_and_comment_masking(self) -> None:
        """验证 Hunk 级反削弱断言：精准抓断言删减与 skip 净增（含 JS skip 翻转与 edit_file Edits），遮蔽注释防误报。"""
        # 1. 仅修改注释与字符串中的关键词不得误报
        safe = detect_test_assertion_weakening(
            "edit_file",
            {
                "Path": "/repo/tests/test_auth.py",
                "Target": "# assert old\nmsg = 'assertEqual(1, 1)'\nself.assertEqual(a, b)\n",
                "Replacement": "# updated note\nmsg = 'test.skip(x)'\nself.assertEqual(a, b)\n",
            },
        )
        self.assertIsNone(safe)

        # 2. 删减真实断言 + 新增 @unittest.skip 必须检出
        bad_py = detect_test_assertion_weakening(
            "edit_file",
            {
                "Path": "/repo/tests/test_auth.py",
                "Target": "def test_ok(self):\n    self.assertEqual(a, 1)\n    self.assertTrue(b)\n",
                "Replacement": "@unittest.skip('later')\ndef test_ok(self):\n    self.assertEqual(a, 1)\n",
            },
        )
        self.assertIsNotNone(bad_py)
        self.assertEqual(bad_py["addedSkip"], 1)
        self.assertEqual(bad_py["droppedAssert"], 1)

        # 3. JS/TS edit_file 多处 Edits 翻转 skip: false -> skip: true 必须检出
        bad_js = detect_test_assertion_weakening(
            "edit_file",
            {
                "Path": "src/auth.test.ts",
                "Edits": [{"Target": "skip: false,", "Replacement": "skip: true,"}],
            },
        )
        self.assertIsNotNone(bad_js)
        self.assertEqual(bad_js["addedSkip"], 1)

        # 4. 端到端 Stop 核验：未豁免时拉回质询一次；允许删改断言时直接豁免放行
        conv = "c-weak-stop"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "修一下 auth 测试"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": "/repo/tests/test_auth.py",
                        "Edits": [
                            {
                                "Target": "self.assertEqual(x, 1)\nself.assertEqual(y, 2)",
                                "Replacement": "self.assertEqual(x, 1)",
                            }
                        ],
                    },
                },
            },
            data_dir=self.data_dir,
        )
        stop_q = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_q.get("decision"), "continue")
        self.assertIn("反削弱断言核验", stop_q.get("reason", ""))

        # 新回合显式豁免
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "允许删改断言，清理废弃用例"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": "/repo/tests/test_auth.py",
                        "Target": "self.assertEqual(x, 1)\nself.assertEqual(y, 2)",
                        "Replacement": "self.assertEqual(x, 1)",
                    },
                },
            },
            data_dir=self.data_dir,
        )
        stop_ok = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_ok, {})

    def test_stop_four_safety_brakes_and_host_idle_notice(self) -> None:
        """验证无进展刹车、429 限流刹车、原生 /goal & /swarm 退让与宿主空闲通知过滤。"""
        save_config({"deliveryTestGate": True, "maxRetries": 5}, data_dir=self.data_dir)
        conv = "c-brakes"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "改 app.py"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}}},
            data_dir=self.data_dir,
        )

        # 宿主空闲通知不得重置 editedSourceFiles
        idle_res = process_hook_event(
            {
                "hookEventName": "PreInvocation",
                "conversationId": conv,
                "lastUserInput": "<SYSTEM_MESSAGE>\n[Message] sender=system [Notice] All your subagents and background tasks have been stopped.\n</SYSTEM_MESSAGE>",
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(idle_res, {})
        self.assertEqual(load_session(conv, data_dir=self.data_dir)["editedSourceFiles"], ["/repo/app.py"])

        # 1. 无进展刹车：首次 Stop 拉回；中间无任何新工具动作再次 Stop -> 放行
        s1 = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(s1.get("decision"), "continue")
        s2 = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(s2, {})

        # 2. 429 限流刹车
        tp_429 = self._write_transcript(
            "rl429",
            [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复代码"},
                {"step_index": 2, "source": "SYSTEM", "type": "ERROR_MESSAGE", "content": "RESOURCE_EXHAUSTED (code 429)"},
            ],
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/b.py"}}},
            data_dir=self.data_dir,
        )
        s_429 = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "transcriptPath": tp_429, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(s_429, {})

        # 3. 原生 /goal 活跃退让
        tp_goal = self._write_transcript(
            "goal_active",
            [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "/goal 跑通全部单测"}],
        )
        s_goal = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "transcriptPath": tp_goal, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(s_goal, {})

    def test_edit_file_and_write_file_plan_lock_and_privacy_guards(self) -> None:
        """验证 edit_file / write_file 命中 Plan 锁与隐私守卫，批准后源码放行但 .env 仍硬拦截。"""
        save_config({"routingMode": "plan_first", "planApprovalGuard": True}, data_dir=self.data_dir)
        conv = "c-plan-exit"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "重构鉴权模块"},
            data_dir=self.data_dir,
        )

        # 未批准时拦截 write_file 与 edit_file 写源码
        write_blocked = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "toolCall": {"name": "write_file", "args": {"Path": "/repo/auth_new.py", "Content": "x = 1\n"}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(write_blocked.get("decision"), "deny")
        self.assertIn("Plan 守卫", write_blocked.get("reason", ""))

        edit_blocked = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "toolCall": {"name": "edit_file", "args": {"Path": "/repo/auth.py", "Edits": []}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(edit_blocked.get("decision"), "deny")

        # 批准后放行源码写入；但修改 .env 仍硬拦截
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "同意，按计划执行"},
            data_dir=self.data_dir,
        )
        edit_ok = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "workspacePaths": ["/repo"],
                "toolCall": {"name": "edit_file", "args": {"Path": "/repo/auth.py", "Edits": []}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(edit_ok.get("decision"), "allow")

        env_edit = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "toolCall": {"name": "edit_file", "args": {"Path": "/repo/.env", "Edits": []}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(env_edit.get("decision"), "deny")

    def test_compact_carryover_delivery_gate_and_blind_review(self) -> None:
        """验证跨 /compact 延续交付测试门禁，以及开启 postPlanBlindReview 时 Stop 核验内置 research 调起。"""
        save_config(
            {
                "routingMode": "plan_first",
                "deliveryTestGate": True,
                "prePlanReview": True,
                "postPlanBlindReview": True,
            },
            data_dir=self.data_dir,
        )
        conv = "c-compact-review"
        # 1. 进入 Plan 锁：包含写前计划冷审提醒
        r_plan = process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "重构支付网关"},
            data_dir=self.data_dir,
        )
        sys_txt = "\n".join(
            s["systemMessage"]["systemMessage"]
            for s in r_plan.get("injectSteps", [])
            if s.get("systemMessage", {}).get("systemMessage")
        )
        self.assertIn("写前计划冷审", sys_txt)

        # 2. 批准计划并修改源码，不跑测试直接 /compact
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "同意，按计划执行"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/pay.py"}}},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "/compact 继续收尾"},
            data_dir=self.data_dir,
        )
        self.assertTrue(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])
        stop_carry = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_carry.get("decision"), "continue")
        self.assertIn("交付测试门禁", stop_carry.get("reason", ""))

        # 3. 改码并跑通测试，但尚未调用内置 research -> Stop 触发完工独立盲审拉回一次
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/pay.py"}}},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "exitCode": 0, "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -q"}}},
            data_dir=self.data_dir,
        )
        self.assertFalse(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])
        stop_review = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_review.get("decision"), "continue")
        self.assertIn("完工独立盲审", stop_review.get("reason", ""))

        # 4. 派发内置 research 完成盲审后放行
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "research"}}},
            data_dir=self.data_dir,
        )
        stop_final = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_final, {})

    def test_transcript_tail_bounded_parsing(self) -> None:
        """头/尾读指定 max_records 或 lookup_result 命中末尾时应提前停止 JSON 解析且保持时间序。"""
        from unittest import mock  # noqa: PLC0415
        from hooks import transcript_tail  # noqa: PLC0415

        tp = self.data_dir / "bounded.jsonl"
        rows = [
            {"step_index": i, "type": "GENERIC", "tool_call_id": f"c{i}", "content": f"Command exited with code {i % 2}"}
            for i in range(60)
        ]
        tp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

        with mock.patch.object(transcript_tail.json, "loads", wraps=json.loads) as loads_spy:
            head = transcript_tail.read_transcript_head(tp, max_records=3)
        self.assertEqual([r["step_index"] for r in head], [0, 1, 2])
        self.assertEqual(loads_spy.call_count, 3)

        with mock.patch.object(transcript_tail.json, "loads", wraps=json.loads) as loads_spy:
            tail = transcript_tail.read_transcript_tail(tp, max_records=3)
        self.assertEqual([r["step_index"] for r in tail], [57, 58, 59])
        self.assertEqual(loads_spy.call_count, 3)

        with mock.patch.object(transcript_tail.json, "loads", wraps=json.loads) as loads_spy:
            err, code = transcript_tail.lookup_result(tp, 59, "c59")
        self.assertEqual((err, code), ("Command exited with code 1", 1))
        self.assertEqual(loads_spy.call_count, 1)

    def test_redact_tool_output_precision_and_zero_false_positives(self) -> None:
        """redact_tool_output 应精准脱敏六类高置信凭据并保留多行日志，对常规日志/URL/占位符零误伤。"""
        from core.redaction import redact_tool_output  # noqa: PLC0415

        # 拼接构造合成测试凭据，避免静态凭据扫描误报测试源码
        fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestbody12345\n-----END RSA " + "PRIVATE KEY-----"
        fake_openai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"
        fake_gh = "ghp_" + "1234567890abcdefghijKL"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        fake_bearer = "tok_live_bearer_secret_987654321"
        fake_dsn_pw = "Sup3rS3cretPw"
        fake_env_val = "prod_val_9876543210"

        raw = "\n".join(
            [
                "Command exited with code 0.",
                "status=ok retries=3",
                "docs=https://antigravity.google/docs/hooks",
                fake_pem,
                f"openai={fake_openai}",
                f"github={fake_gh}",
                f"aws={fake_aws}",
                f"token={fake_jwt}",
                f"Authorization: Bearer {fake_bearer}",
                f"db=postgresql://app:{fake_dsn_pw}@db.internal:5432/prod",
                f'export SERVICE_API_KEY="{fake_env_val}"',
                "TEST_API_KEY=not_real_test_secret_12345",
                "APP_SECRET=<replace_me>",
                "AUTH_TOKEN=${RUNTIME_TOKEN}",
            ]
        )
        redacted, cats = redact_tool_output(raw)
        self.assertEqual(
            cats,
            ["private_key", "provider_token", "jwt", "auth_header", "dsn_password", "secret_env"],
        )
        # 所有合成明文均被清除
        for secret in (fake_pem, fake_openai, fake_gh, fake_aws, fake_jwt, fake_bearer, fake_dsn_pw, fake_env_val):
            self.assertNotIn(secret, redacted)
        # 多行结构、退出码首行、普通键值对、常规 URL 与测试/占位变量均完整保留
        self.assertTrue(redacted.startswith("Command exited with code 0.\n"))
        self.assertIn("status=ok retries=3", redacted)
        self.assertIn("docs=https://antigravity.google/docs/hooks", redacted)
        self.assertIn("[REDACTED:private_key]", redacted)
        self.assertIn("openai=[REDACTED:provider_token]", redacted)
        self.assertIn("Authorization: Bearer [REDACTED:auth_header]", redacted)
        self.assertIn("db=postgresql://app:[REDACTED:dsn_password]@db.internal:5432/prod", redacted)
        self.assertIn('export SERVICE_API_KEY="[REDACTED:secret_env]"', redacted)
        self.assertIn("TEST_API_KEY=not_real_test_secret_12345", redacted)
        self.assertIn("APP_SECRET=<replace_me>", redacted)
        self.assertIn("AUTH_TOKEN=${RUNTIME_TOKEN}", redacted)

        # 普通测试输出零误伤
        benign = "Command exited with code 0.\n\nRan 42 tests in 1.2s\nOK\nhttps://example.com/path?a=1\n"
        out_benign, cats_benign = redact_tool_output(benign)
        self.assertEqual(out_benign, benign)
        self.assertEqual(cats_benign, [])

    def test_post_tool_use_overwrite_result_and_workspace_lock(self) -> None:
        """PostToolUse 仅对 run_command 输出脱敏并写无明文审计；子 Agent 同样生效；工作区覆盖不可关闭该开关。"""
        from hooks.config import load_config  # noqa: PLC0415

        ws = self.root / "ws-redact"
        (ws / ".agents").mkdir(parents=True, exist_ok=True)
        # 工作区试图关闭 outputRedactionGuard 必须被忽略
        (ws / ".agents" / "agy-pilot.json").write_text(
            json.dumps({"outputRedactionGuard": False}), encoding="utf-8"
        )
        cfg = load_config(data_dir=self.data_dir, workspace_paths=[str(ws)])
        self.assertTrue(cfg["outputRedactionGuard"])

        fake_tok = "ghp_" + "ZxCvBnMaSdFgHjKlQwErTy"
        conv = "c-redact-main"
        # 先把会话标记为源码脏，验证脱敏不影响测试通过状态对账
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "app.py")}}},
            data_dir=self.data_dir,
        )
        raw_out = f"Command exited with code 0.\n\nCommand output:\nRan 1 test\nOK\nleaked={fake_tok}\n"
        resp = process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                "result": raw_out,
            },
            data_dir=self.data_dir,
        )
        self.assertIn("overwriteResult", resp)
        self.assertNotIn(fake_tok, resp["overwriteResult"])
        self.assertIn("[REDACTED:provider_token]", resp["overwriteResult"])
        # 对账应已正常记录测试通过并清除脏标记
        sess_after = load_session(conv, data_dir=self.data_dir)
        self.assertIs(sess_after.get("lastTestPassed"), True)
        self.assertIs(sess_after.get("dirtySinceLastTest"), False)
        # 审计文件必须存在 redact_output 且不包含明文凭据
        audit_text = (self.data_dir / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn('"action": "redact_output"', audit_text)
        self.assertIn("provider_token", audit_text)
        self.assertNotIn(fake_tok, audit_text)

        # 子 Agent 的 run_command 输出同样必须触发脱敏
        sub_resp = process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": "c-redact-sub",
                "rootConversationId": conv,
                "workspacePaths": [str(ws)],
                "toolCall": {"name": "run_command", "args": {"CommandLine": "printenv"}},
                "result": f"Command exited with code 0.\n\nPROD_SECRET_TOKEN={fake_tok}\n",
            },
            data_dir=self.data_dir,
        )
        self.assertIn("overwriteResult", sub_resp)
        self.assertNotIn(fake_tok, sub_resp["overwriteResult"])

        # 非 run_command 工具不走 overwriteResult
        edit_resp = process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "app.py")}},
                "result": f"edited line containing {fake_tok}",
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(edit_resp, {})

        # 全局显式关闭 outputRedactionGuard 后不覆写结果
        save_config({"outputRedactionGuard": False}, data_dir=self.data_dir)
        disabled_resp = process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}},
                "result": raw_out,
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(disabled_resp, {})

    def test_define_subagent_guard_in_pre_tool_use_and_hooks_matcher(self) -> None:
        """hooks.json 匹配 define_subagent；noAgents 下 deny，省额模式下 ask 且不虚增派发计数，普通模式放行。"""
        hooks_cfg = json.loads((Path(__file__).resolve().parent.parent / "hooks.json").read_text(encoding="utf-8"))
        pre_matchers = [
            entry.get("matcher", "")
            for group in hooks_cfg.values()
            if isinstance(group, dict)
            for entry in group.get("PreToolUse", [])
            if isinstance(entry, dict)
        ]
        self.assertTrue(any("define_subagent" in m for m in pre_matchers))

        def _define_payload(conv_id: str, **extra: object) -> dict:
            base = {
                "hookEventName": "PreToolUse",
                "conversationId": conv_id,
                "toolCall": {
                    "name": "define_subagent",
                    "args": {"Name": "custom-helper", "Description": "temp", "SystemPrompt": "help"},
                },
            }
            base.update(extra)
            return base

        # 1. 普通未开启省额模式 -> allow
        save_config({"quotaSaverMode": False, "routingMode": "auto"}, data_dir=self.data_dir)
        conv_ok = "c-define-ok"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_ok, "lastUserInput": "帮我看下脚本结构"},
            data_dir=self.data_dir,
        )
        res_allow = process_hook_event(_define_payload(conv_ok), data_dir=self.data_dir)
        self.assertEqual(res_allow.get("decision"), "allow")

        # 2. 用户明确禁多 Agent (noAgents) -> deny
        conv_no = "c-define-no-agents"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_no, "lastUserInput": "不要使用子 Agent，直接帮我处理"},
            data_dir=self.data_dir,
        )
        res_deny = process_hook_event(_define_payload(conv_no), data_dir=self.data_dir)
        self.assertEqual(res_deny.get("decision"), "deny")
        self.assertIn("禁用多 Agent", res_deny.get("reason", ""))

        # 3. 省额保缓存模式 -> ask，递增 quotaConfirmPrompts 且不增加 turnSubagentCount
        save_config({"quotaSaverMode": True, "routingMode": "auto", "metricsEnabled": True}, data_dir=self.data_dir)
        conv_quota = "c-define-quota"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_quota, "lastUserInput": "重构配置加载"},
            data_dir=self.data_dir,
        )
        res_ask = process_hook_event(_define_payload(conv_quota), data_dir=self.data_dir)
        self.assertEqual(res_ask.get("decision"), "ask")
        self.assertIn("省额保缓存", res_ask.get("reason", ""))
        sess_quota = load_session(conv_quota, data_dir=self.data_dir)
        self.assertEqual(sess_quota.get("turnSubagentCount", 0), 0)
        self.assertGreaterEqual((sess_quota.get("runtimeMetrics") or {}).get("quotaConfirmPrompts", 0), 1)

        # 4. 子 Agent 自身不触发主会话 define_subagent 路由确认（跳过主会话门禁）
        res_sub = process_hook_event(
            _define_payload("c-define-sub", rootConversationId=conv_quota),
            data_dir=self.data_dir,
        )
        self.assertEqual(res_sub.get("decision"), "allow")

    def test_truncated_private_key_redaction_and_zero_doc_false_positive(self) -> None:
        """截断私钥块（含多行/加密头/单行长 PEM 首行）必须脱敏并保留后续提示；单行文档或占位示例零误伤。"""
        from core.redaction import redact_tool_output  # noqa: PLC0415

        hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        b64_line1 = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M5J0s9f2k1L4m6N8"
        b64_line2 = "Q2w4E6r8T0y2U4i6O8p0A2s4D6f8G0h2J4k6L8z0X2c4V6b8N0m2Q4w6E8r0T2y4"
        b64_tail = "aBcDeFgHiJkLmN"

        # 1. 多行截断私钥（无 END 尾）+ 后续截断提示行
        trunc_multi = f"Command exited with code 0.\n\n{hdr}\n{b64_line1}\n{b64_line2}\n{b64_tail}\n... [truncated]\n"
        out_multi, cats_multi = redact_tool_output(trunc_multi)
        self.assertEqual(cats_multi, ["private_key"])
        for secret in (b64_line1, b64_line2, b64_tail):
            self.assertNotIn(secret, out_multi)
        self.assertIn("[REDACTED:private_key]", out_multi)
        self.assertIn("... [truncated]", out_multi)

        # 2. 带 PEM 加密头 + 空行 + 截断密文
        trunc_enc = (
            f"{hdr}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
            f"{b64_line1}\n{b64_tail}\n"
        )
        out_enc, cats_enc = redact_tool_output(trunc_enc)
        self.assertEqual(cats_enc, ["private_key"])
        self.assertNotIn("DEK-Info", out_enc)
        self.assertNotIn(b64_line1, out_enc)

        # 3. 极短截断（head -n 2 仅暴露 1 行标准 64 字符 PEM 首行）
        trunc_one = f"{hdr}\n{b64_line1}\n"
        out_one, cats_one = redact_tool_output(trunc_one)
        self.assertEqual(cats_one, ["private_key"])
        self.assertNotIn(b64_line1, out_one)

        # 4. 完整私钥与截断私钥共存时均脱敏且类别去重
        full_pem = f"{hdr}\nMIIEowIBAAKCAQEAfullbody12345\n-----END RSA " + "PRIVATE KEY-----"
        both_out, both_cats = redact_tool_output(f"{full_pem}\nmid=ok\n{trunc_one}")
        self.assertEqual(both_cats, ["private_key"])
        self.assertNotIn("fullbody12345", both_out)
        self.assertNotIn(b64_line1, both_out)
        self.assertIn("mid=ok", both_out)

        # 5. 文档说明/grep 仅含单行 header 或占位符时零误伤
        doc_sample = f"Expected PEM header:\n{hdr}\n<your-base64-key-here>\nSee docs for format.\n"
        out_doc, cats_doc = redact_tool_output(doc_sample)
        self.assertEqual(out_doc, doc_sample)
        self.assertEqual(cats_doc, [])

    def test_define_subagent_writable_vs_readonly_under_readonly_and_plan_lock(self) -> None:
        """只读模式禁止定义可写子 Agent（deny），Plan 锁下弹窗确认（ask）；只读子 Agent 均不误拦。"""
        save_config(
            {"quotaSaverMode": False, "routingMode": "plan_first", "planApprovalGuard": True},
            data_dir=self.data_dir,
        )

        def _call(conv_id: str, extra_args: dict | None = None, **top: object) -> dict:
            args = {"Name": "temp-worker", "Description": "d", "SystemPrompt": "p"}
            if extra_args:
                args.update(extra_args)
            payload = {
                "hookEventName": "PreToolUse",
                "conversationId": conv_id,
                "toolCall": {"name": "define_subagent", "args": args},
            }
            payload.update(top)
            return process_hook_event(payload, data_dir=self.data_dir)

        # 1. 只读模式（“只看别改”）：可写子 Agent 硬拦截（兼容 PascalCase 与 snake_case），只读子 Agent 放行
        conv_ro = "c-define-ro"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_ro, "lastUserInput": "只看别改，排查一下认证模块"},
            data_dir=self.data_dir,
        )
        res_ro_write = _call(conv_ro, {"EnableWriteTools": True})
        self.assertEqual(res_ro_write.get("decision"), "deny")
        self.assertIn("只读守卫", res_ro_write.get("reason", ""))
        res_ro_snake = _call(conv_ro, {"enable_write_tools": True})
        self.assertEqual(res_ro_snake.get("decision"), "deny")
        res_ro_read = _call(conv_ro, {"EnableWriteTools": False})
        self.assertEqual(res_ro_read.get("decision"), "allow")

        # 2. Plan 锁未批：可写子 Agent 返回 ask，只读子 Agent 放行；批准计划后可写子 Agent 放行
        conv_plan = "c-define-plan"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_plan, "lastUserInput": "重构整个认证模块"},
            data_dir=self.data_dir,
        )
        res_plan_write = _call(conv_plan, {"EnableWriteTools": True})
        self.assertEqual(res_plan_write.get("decision"), "ask")
        self.assertIn("Plan 守卫", res_plan_write.get("reason", ""))
        res_plan_read = _call(conv_plan)
        self.assertEqual(res_plan_read.get("decision"), "allow")

        # 子 Agent 自身不受主会话只读/Plan 锁误拦
        res_child = _call("c-define-child", {"EnableWriteTools": True}, rootConversationId=conv_ro)
        self.assertEqual(res_child.get("decision"), "allow")

        # 批准计划后可写子 Agent 放行
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_plan, "lastUserInput": "同意，按计划执行"},
            data_dir=self.data_dir,
        )
        res_plan_approved = _call(conv_plan, {"EnableWriteTools": True})
        self.assertEqual(res_plan_approved.get("decision"), "allow")


if __name__ == "__main__":
    unittest.main()
