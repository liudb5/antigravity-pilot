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
        """验证 Hunk 级反削弱断言：精准抓断言删减与 skip 净增（含 JS skip 翻转与 apply_edits），遮蔽注释防误报。"""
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

        # 3. JS/TS apply_edits 翻转 skip: false -> skip: true 必须检出
        bad_js = detect_test_assertion_weakening(
            "apply_edits",
            {
                "edits": [
                    {
                        "path": "src/auth.test.ts",
                        "hunks": [{"target": "skip: false,", "replacement": "skip: true,"}],
                    }
                ]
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
                    "name": "apply_edits",
                    "args": {
                        "edits": [
                            {
                                "path": "/repo/tests/test_auth.py",
                                "hunks": [
                                    {
                                        "target": "self.assertEqual(x, 1)\nself.assertEqual(y, 2)",
                                        "replacement": "self.assertEqual(x, 1)",
                                    }
                                ],
                            }
                        ]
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

    def test_apply_edits_guards_and_exit_plan_mode_blocking(self) -> None:
        """验证 apply_edits 命中隐私/边界/Plan 锁，且 Plan 未获批时硬拦截 exit_plan_mode。"""
        save_config({"routingMode": "plan_first", "planApprovalGuard": True}, data_dir=self.data_dir)
        conv = "c-plan-exit"
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "重构鉴权模块"},
            data_dir=self.data_dir,
        )

        # 未批准时拦截 exit_plan_mode 与 apply_edits 写源码
        exit_blocked = process_hook_event(
            {"hookEventName": "PreToolUse", "conversationId": conv, "toolCall": {"name": "exit_plan_mode", "args": {}}},
            data_dir=self.data_dir,
        )
        self.assertEqual(exit_blocked.get("decision"), "deny")
        self.assertIn("exit_plan_mode", exit_blocked.get("reason", ""))

        apply_blocked = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "toolCall": {"name": "apply_edits", "args": {"edits": [{"path": "/repo/auth.py", "hunks": []}]}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(apply_blocked.get("decision"), "deny")

        # 批准后放行 exit_plan_mode；但 apply_edits 修改 .env 仍硬拦截
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "同意，按计划执行"},
            data_dir=self.data_dir,
        )
        exit_ok = process_hook_event(
            {"hookEventName": "PreToolUse", "conversationId": conv, "toolCall": {"name": "exit_plan_mode", "args": {}}},
            data_dir=self.data_dir,
        )
        self.assertEqual(exit_ok.get("decision"), "allow")

        env_apply = process_hook_event(
            {
                "hookEventName": "PreToolUse",
                "conversationId": conv,
                "toolCall": {"name": "apply_edits", "args": {"edits": [{"path": "/repo/.env", "hunks": []}]}},
            },
            data_dir=self.data_dir,
        )
        self.assertEqual(env_apply.get("decision"), "deny")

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


if __name__ == "__main__":
    unittest.main()
