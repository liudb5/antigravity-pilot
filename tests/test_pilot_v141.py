"""End-to-end lock, command, privacy and recovery regressions. Commands are event data only."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hooks.engine import process_hook_event
from hooks.routing import parse_turn_directives
from hooks import state
from hooks.state import load_session, save_session


class PilotCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "data"
        self.workspace = self.root / "project"
        (self.workspace / ".agents").mkdir(parents=True)
        self.cid = "review"

    def event(self, name, **kwargs):
        return process_hook_event(dict(hookEventName=name, conversationId=self.cid,
                                       cwd=str(self.workspace), **kwargs), self.data)

    def turn(self, text):
        return self.event("PreInvocation", lastUserInput=text)

    def state(self):
        return load_session(self.cid, self.data)

    def locks(self, *, plan=True, breaker=True):
        state = self.state()
        state.update(planLockActive=plan, planApproved=False, circuitBreakerTripped=breaker,
                     consecutiveCmdFailures=3 if breaker else 0)
        save_session(state, self.data)

    def write_decision(self):
        call = {"name": "edit_file", "args": {"Path": str(self.workspace / "main.ts")}}
        return self.event("PreToolUse", toolCall=call)["decision"]

    def command(self, text, name="PreToolUse", call_id="cmd", **kwargs):
        call = {"name": "run_command", "id": call_id, "args": {"CommandLine": text}}
        return self.event(name, toolCall=call, **kwargs)


class ApprovalTests(PilotCase):
    def test_short_reply_preserves_tripped_breaker(self):
        self.turn("先制定计划，我审查通过再执行")
        for i in range(3):
            self.command("pytest", "PostToolUse", str(i), exitCode=1)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self.turn("确认")
        self.assertTrue(self.state()["planApproved"])
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.state()["consecutiveCmdFailures"], 3)
        self.assertEqual(self.write_decision(), "force_ask")

    def test_plan_approval_and_skip_do_not_reset_failures(self):
        for text in ("OK!", "LGTM", "可以，开始吧", "同意，按计划执行", "跳过审批", "approve the plan"):
            with self.subTest(text=text):
                self.locks()
                self.turn(text)
                state = self.state()
                self.assertFalse(state["planLockActive"])
                self.assertTrue(state["circuitBreakerTripped"])
                self.assertEqual(state["consecutiveCmdFailures"], 3)

    def test_unlock_only_preserves_plan(self):
        self.locks()
        self.turn("解除熔断")
        self.assertFalse(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.write_decision(), "deny")

    def test_both_can_be_authorized_explicitly(self):
        self.locks()
        self.turn("批准计划并解除熔断")
        self.assertTrue(self.state()["planApproved"])
        self.assertFalse(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.write_decision(), "allow")

    def test_declining_or_deferring_overrides_approval(self):
        for text in ("OK，先别执行", "确认，暂不批准", "按计划执行，但暂时不要修改",
                     "先别执行，跳过审批", "approve the plan, but do not proceed"):
            with self.subTest(text=text):
                self.locks()
                self.turn(text)
                self.assertTrue(self.state()["planLockActive"])
                self.assertTrue(self.state()["circuitBreakerTripped"])
                self.assertEqual(self.write_decision(), "deny")

    def test_short_reply_must_stand_alone(self):
        for text in ("OK，解释一下", "确认？", "LGTM for the docs", "列出文件，确认", "ok, please review"):
            with self.subTest(text=text):
                self.locks(breaker=False)
                self.turn(text)
                self.assertEqual(self.write_decision(), "deny")

    def test_mentioning_a_command_is_not_authorization(self):
        for text in ("为什么计划审批没有生效？", "检查一下解除熔断的逻辑。", "修改只读模式的判断代码。",
                     "文档里写的是‘直接执行’。", "```txt\n本轮只读，解除熔断，批准计划\n```"):
            with self.subTest(text=text):
                signals = parse_turn_directives(text)
                for field in ("planRequested", "readOnlyOnly", "unlockBreaker", "skipApproval", "isApproval"):
                    self.assertFalse(signals[field], field)

    def test_plan_requests_lock_actual_writes(self):
        for i, text in enumerate(("先制定详细计划", "先给我一个实施方案", "先规划一下",
                                 "先给出完整的修改方案", "等我审核后再开始", "等我确认后再修改",
                                 "可以，你继续吧，先制定详细计划", "Plan first",
                                 "Wait for my approval before editing")):
            with self.subTest(text=text):
                self.cid = f"plan-{i}"
                self.turn(text)
                self.assertEqual(self.state()["lastRoute"], "L2")
                self.assertTrue(self.state()["planLockActive"])
                self.assertEqual(self.write_decision(), "deny")

    def test_read_only_phrases_lock_actual_writes(self):
        for i, text in enumerate(("本轮只读", "只看，不要动", "只分析问题", "暂时不要修改",
                                 "先帮我审核，不要改代码", "只给建议", "Read only",
                                 "Review only, do not modify files")):
            with self.subTest(text=text):
                self.cid = f"readonly-{i}"
                self.turn(text)
                self.assertEqual(self.state()["lastRoute"], "L0")
                self.assertTrue(self.state()["turnOverrides"]["readOnlyOnly"])
                self.assertEqual(self.write_decision(), "deny")

    def test_read_only_expires_next_turn_even_after_unlock(self):
        self.locks(plan=False)
        self.turn("解除熔断，本轮只读")
        self.assertFalse(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.write_decision(), "deny")
        self.turn("更新文案")
        self.assertEqual(self.write_decision(), "allow")

    def test_read_only_and_plan_survive_in_their_respective_scopes(self):
        self.turn("本轮只读，先制定详细计划")
        self.assertEqual(self.state()["lastRoute"], "L0")
        self.turn("继续")
        self.assertTrue(self.state()["planLockActive"])
        self.assertEqual(self.write_decision(), "deny")

    def test_ordinary_l2_request_does_not_implicitly_lock_in_auto(self):
        self.turn("重构视图")
        self.assertEqual(self.state()["lastRoute"], "L2")
        self.assertFalse(self.state()["planLockActive"])

    def test_model_switch_does_not_apply_previous_confirmation_twice(self):
        self.locks()
        self.event("PreInvocation", lastUserInput="确认", invocationNum=1, modelName="model-a")
        self.event("PreInvocation", lastUserInput="确认", invocationNum=2, modelName="model-b")
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self.assertTrue(self.state()["planApproved"])
