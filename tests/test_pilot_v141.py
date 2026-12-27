"""End-to-end lock, command, privacy and recovery regressions. Commands are event data only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import verification
from core.redaction import command_label, fingerprint, public_config, redact, safe_path
from core.verification import verdict
from hooks.config import load_config, save_config
from hooks.engine import process_hook_event
from hooks.guards import is_lock_safe_command, is_readonly_shell_command, is_test_or_verify_command
from hooks.routing import parse_turn_directives
from hooks import state
from hooks.state import (append_audit, build_session_handoff_markdown, build_verification_report,
                         list_recent_sessions, load_session, read_audit, save_session)
from mcp.server import PilotMcpServer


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

    def test_english_plan_and_readonly_prompts_lock_writes_without_false_positives(self):
        for i, text in enumerate((
            "make a plan in steps. wait for my ok before you edit any file.",
            "Please create a detailed plan first.",
            "Wait for my confirmation before you change any code.",
            "Wait for my ok before making any changes.",
            "Outline a step-by-step plan.",
        )):
            with self.subTest(plan=text):
                self.cid = f"en-plan-{i}"
                self.turn(text)
                self.assertEqual(self.state()["lastRoute"], "L2")
                self.assertTrue(self.state()["planLockActive"])
                self.assertEqual(self.write_decision(), "deny")

        for i, text in enumerate((
            "list every file you'll change and why. no changes yet.",
            "Inspect the hook flow. No edits for now.",
            "Do not touch any files yet.",
            "List impacted modules. No code changes.",
        )):
            with self.subTest(readonly=text):
                self.cid = f"en-ro-{i}"
                self.turn(text)
                self.assertEqual(self.state()["lastRoute"], "L0")
                self.assertTrue(self.state()["turnOverrides"]["readOnlyOnly"])
                self.assertEqual(self.write_decision(), "deny")

        for i, text in enumerate((
            "don't make a plan, just fix the bug",
            "why did it make a plan?",
            "explain how to make a plan",
            "git status shows no changes yet, please implement foo",
            "there are no changes yet on main, fix the typo",
            "Refactor auth so external outputs don't change.",
            "Ensure the API outputs don't change, refactor auth.py",
            "Fix the bug when values do not change.",
            "Fix layout where borders do not touch.",
            "Checked config. No changes. Now implement foo.",
            "no changesyet",
        )):
            with self.subTest(negative=text):
                self.cid = f"en-neg-{i}"
                self.turn(text)
                self.assertFalse(self.state()["planLockActive"])
                self.assertFalse(self.state()["turnOverrides"].get("readOnlyOnly"))
                self.assertEqual(self.write_decision(), "allow")

    def test_markdown_blockquote_does_not_trigger_directives(self):
        quoted_report = (
            "# 评估报告\n\n"
            "> 先制定详细计划，列出预计改动的文件、原因和验证方式，等我确认后再修改。\n"
            "> 本轮只读。解除熔断。\n\n"
            "Codex 的分析结果是否准确？"
        )
        signals = parse_turn_directives(quoted_report)
        for field in ("planRequested", "readOnlyOnly", "unlockBreaker", "skipApproval", "isApproval"):
            self.assertFalse(signals[field], field)
        self.cid = "md-quote-report"
        self.turn(quoted_report)
        self.assertFalse(self.state()["planLockActive"])
        self.assertFalse(self.state()["turnOverrides"].get("readOnlyOnly"))
        self.assertEqual(self.write_decision(), "allow")

        # 整条输入全部为引用行且无正文时，剥离行首 > 后保留中英文指令对称性
        self.assertTrue(parse_turn_directives("> 先制定详细计划，等我确认后再修改。")["planRequested"])
        self.assertTrue(parse_turn_directives("> make a plan in steps.")["planRequested"])
        self.assertTrue(parse_turn_directives("> no changes yet.")["readOnlyOnly"])

        # 引号内的三反引号不得跨引号吞噬中间正文指令
        inline_ticks = '把 "```" 改成 "~~~"，然后先制定详细计划，等我确认后再把 "```" 删掉'
        self.assertTrue(parse_turn_directives(inline_ticks)["planRequested"])
        inline_ro = '解释 "```" 的转义，本轮只读，再看看 "```" 结束符'
        self.assertTrue(parse_turn_directives(inline_ro)["readOnlyOnly"])

        # Windows CRLF 围栏块内含引用行与三反引号时，须与 LF 一致剥离而不吞噬后续指令
        crlf_compound = "```md\r\n> ```\r\n```\r\n先制定详细计划\r\n```md\r\nx\r\n```"
        self.assertTrue(parse_turn_directives(crlf_compound)["planRequested"])
        crlf_fence_only = "```txt\r\n先制定详细计划\r\n```\r\n直接修复"
        self.assertFalse(parse_turn_directives(crlf_fence_only)["planRequested"])


class CommandTests(PilotCase):
    def configure(self, **config):
        (self.workspace / ".agents/agy-pilot.json").write_text(json.dumps(config), encoding="utf-8")
        return load_config([str(self.workspace)], self.data)

    def test_workspace_cannot_authorize_a_command(self):
        config = self.configure(deliveryTestCmd="make format")
        self.assertTrue(is_test_or_verify_command("make format", config))
        self.assertFalse(is_lock_safe_command("make format", config))
        self.turn("只看别改")
        self.assertEqual(self.command("make format")["decision"], "deny")
        self.assertIsNone(verdict(self.state()))
        self.assertFalse(any(key.startswith("_") for key in public_config(config)))

    def test_global_permission_preserved_across_workspace_override(self):
        save_config({"deliveryTestCmd": "make unit"}, self.data)
        config = self.configure(deliveryTestCmd="project-check")
        self.assertTrue(is_lock_safe_command("make unit VERBOSE=1", config))
        self.assertFalse(is_lock_safe_command("project-check", config))
        self.assertNotIn("make unit", json.dumps(public_config(config)))

    def test_workspace_checks_remain_trackable_when_unlocked(self):
        self.configure(requiredChecks=["project-unit", "project-ui"])
        self.turn("修改界面")
        self.command("project-unit", "PostToolUse", "a", exitCode=0)
        self.assertIsNone(verdict(self.state()))
        self.command("project-ui", "PostToolUse", "b", exitCode=0)
        self.assertTrue(verdict(self.state()))
        self.turn("只看别改")
        self.assertEqual(self.command("project-ui")["decision"], "deny")

    def test_multi_root_never_promotes_repository_commands(self):
        self.configure(deliveryTestCmd="project-check")
        second = self.root / "other"
        (second / ".agents").mkdir(parents=True)
        (second / ".agents/agy-pilot.json").write_text('{"deliveryTestCmd":"another-check"}')
        cfg = load_config([str(self.workspace), str(second)], self.data)
        self.assertEqual(cfg["deliveryTestCmd"], "another-check")
        self.assertFalse(is_lock_safe_command("another-check", cfg))

    def test_workspace_command_obeys_each_lock(self):
        self.configure(deliveryTestCmd="project-check")
        self.locks(breaker=False)
        self.assertEqual(self.command("project-check")["decision"], "ask")
        self.locks(plan=False)
        self.assertEqual(self.command("project-check")["decision"], "force_ask")
        save_config({"circuitBreakerMode": "deny"}, self.data)
        self.assertEqual(self.command("project-check")["decision"], "deny")

    def test_quoted_spaces_preserve_identity(self):
        cmd = "project-check --group 'a  b'"
        cfg = self.configure(deliveryTestCmd=cmd)
        self.assertTrue(is_test_or_verify_command(cmd, cfg))
        self.assertFalse(is_test_or_verify_command("project-check --group 'a b'", cfg))
        self.assertNotEqual(command_label(cmd), command_label("project-check --group 'a b'"))
        save_config({"deliveryTestCmd": cmd}, self.data)
        trusted = load_config(data_dir=self.data)
        self.assertTrue(is_lock_safe_command(cmd, trusted))
        self.assertFalse(is_lock_safe_command("project-check --group 'a b'", trusted))

    def test_cancelled_denied_skipped_without_success(self):
        self.configure(requiredChecks=["pytest"])
        for status in ("DENIED", "CANCELLED", "REJECTED", "SKIPPED", "BLOCKED"):
            with self.subTest(status=status):
                self.cid = status
                self.turn("验证变更")
                self.command("pytest")
                self.command("pytest", "PostToolUse", status=status, exitCode=0)
                self.assertIsNone(verdict(self.state()))
                self.assertFalse(self.state()["pendingChecks"])

    def test_builtin_verification_still_allowed(self):
        self.turn("本轮只读")
        for cmd in ("pytest -q", "git status && npm test", "ruff check src", "eslint app.js",
                    "python3 -m unittest discover -s tests > /dev/null", "npm run test:unit"):
            self.assertEqual(self.command(cmd)["decision"], "allow", cmd)

    def test_allow_only_branch_queries(self):
        for cmd in ("git branch", "git branch -a", "git branch --list 'feature/*'",
                    "git branch --show-current", "git branch -vv", "git branch --merged HEAD"):
            self.assertTrue(is_readonly_shell_command(cmd), cmd)
        for cmd in ("git branch review-topic", "git branch -f topic", "git branch -M new-name",
                    "git branch --delete feature", "git branch --list -D topic"):
            self.assertFalse(is_lock_safe_command(cmd, {}), cmd)

    def test_search_literals_remain_read_only(self):
        for cmd in ("rg -- --pre src", "rg -e '--pre' src", 'rg --regexp "--pre" src',
                    r'rg -e "--pre" "C:\work files\src"', "git diff -- --output", "rg --pcre2 term src"):
            self.assertTrue(is_readonly_shell_command(cmd), cmd)

    def test_search_option_after_literal_still_checked(self):
        for cmd in ("rg -e term --pre helper src", "rg --pre=helper term src",
                    "git diff --output=report", "git log --ext-diff", "git show --outp=report"):
            self.assertFalse(is_lock_safe_command(cmd, {}), cmd)

    def test_auto_fixes_never_get_read_only_clearance(self):
        self.turn("只看别改")
        for cmd in ("ruff check --fix", "ruff check --fix-only src", "eslint --fix main.js",
                    "npm run lint -- --fix", "pytest && eslint --fix src", "npm run lint:fix"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.command(cmd)["decision"], "deny")
                self.assertFalse(is_lock_safe_command(cmd, {"deliveryTestCmd": cmd}))

    def test_mutating_lint_is_not_an_automatic_pass(self):
        self.command("ruff check --fix", "PostToolUse", exitCode=0)
        self.assertIsNone(verdict(self.state()))

    def test_incomplete_quotes_fail_closed_under_lock(self):
        for cmd in ("rg -e 'partial", 'pytest "missing', "git diff 'unterminated"):
            self.assertFalse(is_lock_safe_command(cmd, {}), cmd)

    def test_read_only_beats_confirmation(self):
        self.locks(plan=False)
        self.turn("只看别改")
        save_config({"privacyGuardMode": "force_ask"}, self.data)
        self.assertEqual(self.command("printenv")["decision"], "deny")
        call = {"name": "edit_file", "args": {"Path": ".env"}}
        self.assertEqual(self.event("PreToolUse", toolCall=call)["decision"], "deny")
        self.assertFalse(self.state()["breakerAskTriggered"])

    def test_hard_breaker_beats_environment_prompt(self):
        self.locks(plan=False)
        save_config({"circuitBreakerMode": "deny"}, self.data)
        self.assertEqual(self.command("printenv")["decision"], "deny")


class EditPrivacyTests(PilotCase):
    def setUp(self):
        super().setUp()
        save_config({"deliveryTestGate": True}, self.data)
        self.turn("帮我看看这段代码")

    def edit(self, path, uid="edit"):
        self.event("PostToolUse", exitCode=0, toolCall={
            "name": "edit_file", "id": uid, "args": {"Path": path, "Target": "a", "Replacement": "b"}})

    def test_language_extensions_and_template_paths(self):
        for ext in ("ts", "mts", "cts", "dart", "lua", "sql", "gd", "sh", "ps1", "kt", "scala", "swift"):
            self.assertTrue(safe_path(f"src/tokenizer.{ext}"), ext)
        for path in (".env.example", ".env.sample", "config/.env.template", "ui/credentials_form.tsx"):
            self.assertTrue(safe_path(path), path)

    def test_backup_and_environment_names_stay_hidden(self):
        for path in ("settings/.npmrc.backup", "prod.env.local", "keys/server.pem.bak", "staging.env.production",
                     r"C:\repo\private.KEY.OLD", "certs/db.p12~", "config/.netrc.bak.1", ".ssh/.env.example"):
            self.assertFalse(safe_path(path), path)

    def test_hidden_edit_still_requires_verification_on_question_turn(self):
        self.edit("config/secrets.json")
        self.assertEqual(self.state()["editedSourceFiles"], [])
        self.assertEqual(self.state()["revision"], 1)
        self.assertIn("门禁", self.event("Stop")["reason"])
        self.command("pytest", "PostToolUse", exitCode=0)
        self.assertEqual(self.event("Stop"), {})
        self.assertTrue(verdict(self.state()))

    def test_public_source_triggers_gate_and_survives_handoff(self):
        self.edit("src/tokenizer.dart")
        self.assertEqual(self.event("Stop")["decision"], "continue")
        self.assertIn("src/tokenizer.dart", build_session_handoff_markdown(self.cid, self.data)["markdown"])

    def test_new_private_edit_invalidates_previous_success(self):
        self.edit("source.ts")
        self.command("pytest", "PostToolUse", exitCode=0)
        self.turn("帮我看看配置")
        self.edit("config/secrets.json", "private")
        report = build_verification_report(self.cid, self.data)
        self.assertEqual(report["checks"][0]["status"], "stale")
        self.assertEqual(self.event("Stop")["decision"], "continue")

    def test_private_edit_still_triggers_review_after_success(self):
        save_config({"postPlanBlindReview": True}, self.data)
        self.turn("按计划执行")
        self.edit("config/secrets.json")
        self.command("pytest", "PostToolUse", exitCode=0)
        self.assertIn("盲审", self.event("Stop")["reason"])

    def test_private_edit_survives_compact_without_recording_path(self):
        self.edit("config/secrets.json")
        self.turn("/compact")
        self.assertEqual(self.event("Stop")["decision"], "continue")
        handoff = build_session_handoff_markdown(self.cid, self.data)["markdown"]
        self.assertNotIn("secrets.json", handoff)
        self.assertIn("路径已隐藏", handoff)

    def test_doc_and_new_question_do_not_inherit_gate(self):
        self.edit("docs/note.md")
        self.assertEqual(self.event("Stop"), {})
        self.edit("config/secrets.json", "edit-2")
        self.turn("查看验收报告")
        self.assertEqual(self.event("Stop"), {})

    def test_history_is_filtered_across_outputs_without_rewriting(self):
        path = self.data / "sessions/review.json"
        old = self.state()
        private = "settings/.npmrc.backup"
        old.update(editedSourceFiles=[private], sessionEditedFiles=[private],
                   assertionFindings=[{"files": [private], "level": "review"}])
        path.write_text(json.dumps(old), encoding="utf-8")
        original = path.read_bytes()
        dashboard = PilotMcpServer(data_dir=self.data).build_dashboard()
        cli = subprocess.check_output([sys.executable, "-B", str(ROOT / "scripts/pilot_cli.py"),
                                       "--data-dir", str(self.data), "--status"])
        for result in (cli.decode(), json.dumps(self.state()), json.dumps(dashboard),
                       build_verification_report(self.cid, self.data)["markdown"],
                       build_session_handoff_markdown(self.cid, self.data)["markdown"]):
            self.assertNotIn(private, result)
        self.assertEqual(path.read_bytes(), original)

    def test_audit_and_state_hide_paths_before_writing(self):
        private = "keys/server.pem.bak"
        self.edit(private)
        append_audit("Stop", "continue", f"复核 ({private})", self.cid, data_dir=self.data)
        self.assertNotIn(private, (self.data / "audit.jsonl").read_text(encoding="utf-8"))
        self.assertNotIn(private, (self.data / "sessions/review.json").read_text(encoding="utf-8"))
        self.assertNotIn(private, read_audit(self.data)[0]["reason"])


class RecoveryTests(PilotCase):
    def setUp(self):
        super().setUp()
        self.sessions = self.data / "sessions"
        self.sessions.mkdir(parents=True)

    def record(self, conv, number, content=None):
        path = self.sessions / (conv + ".json")
        if content is None:
            content = json.dumps({"conversationId": conv, "updatedAt": number, "revision": number})
        path.write_text(content, encoding="utf-8")
        os.utime(path, (1000000 + number, 1000000 + number))
        return path

    def test_defaults_skip_broken_and_incomplete_records(self):
        self.record("good", 1)
        for i, content in enumerate(("{", "[]", "{}", '{"revision":"bad"}', '{"checks":{"x":1}}'), 2):
            self.record("broken" + str(i), i, content)
        for export in (build_verification_report, build_session_handoff_markdown):
            result = export(None, self.data)
            self.assertEqual(result["conversationId"], "good")
            self.assertTrue(result["found"])

    def test_default_never_claims_success_for_unavailable_history(self):
        self.record("broken", 2, "{")
        result = build_verification_report(None, self.data)
        self.assertIsNone(result["passed"])
        self.assertFalse(result["found"])
        self.assertIn("无可用", result["markdown"])
        self.assertIn("无可用", build_session_handoff_markdown(None, self.data)["markdown"])

    def test_explicit_broken_id_never_changes_target(self):
        self.record("other", 1)
        self.record("broken", 2, "{")
        for export in (build_verification_report, build_session_handoff_markdown):
            result = export("broken", self.data)
            self.assertEqual(result["conversationId"], "broken")
            self.assertIn("损坏", result["markdown"])
            self.assertTrue(result["recovered"])
        self.assertIsNone(build_verification_report("broken", self.data)["passed"])

    def test_explicit_missing_id_is_described(self):
        self.record("other", 1)
        for export in (build_verification_report, build_session_handoff_markdown):
            result = export("missing", self.data)
            self.assertFalse(result["found"])
            self.assertEqual(result["conversationId"], "missing")
            self.assertIn("未找到", result["markdown"])

    def test_top_k_backfills_without_decoding_the_entire_history(self):
        for i in range(60):
            self.record("c" + str(i), i)
        self.record("broken", 61, "{")
        with mock.patch.object(state, "_load", wraps=state._load) as loads:
            rows = list_recent_sessions(self.data, 3)
            self.assertEqual([row["conversationId"] for row in rows], ["c59", "c58", "c57"])
            self.assertEqual(loads.call_count, 4)
        with mock.patch.object(state, "_load", wraps=state._load) as loads:
            build_session_handoff_markdown(None, self.data)
            self.assertEqual(loads.call_count, 2)

    def test_new_sessions_never_share_mutable_fields(self):
        one = load_session("first", self.data)
        two = load_session("second", self.data)
        for key, value in one.items():
            if isinstance(value, (dict, list)):
                self.assertIsNot(value, two[key], key)
                self.assertIsNot(value, state.DEFAULT_SESSION[key], key)

    def test_partially_damaged_record_cannot_certify_a_check(self):
        self.command("pytest", "PostToolUse", exitCode=0)
        record = self.state()
        self.assertTrue(verdict(record))
        record["revision"] = "bad"
        self.record("review", 1, json.dumps(record))
        self.assertIsNone(build_verification_report("review", self.data)["passed"])
        self.assertFalse(build_verification_report(None, self.data)["found"])

    def test_repaired_session_with_valid_new_edits_remains_selectable(self):
        self.record("review", 1, "{")
        self.event("PostToolUse", exitCode=0, toolCall={"name": "edit_file", "args": {"Path": "a.ts"}})
        result = build_verification_report(None, self.data)
        self.assertEqual(result["conversationId"], "review")
        self.assertTrue(result["recovered"])
        self.assertEqual(result["revision"], 1)

    def test_mcp_explicit_target_overrides_active_session(self):
        self.record("valid", 1)
        self.record("broken", 2, "{")
        server = PilotMcpServer(data_dir=self.data)
        for args, target in (({}, "broken"), ({"conversationId": "valid"}, "valid")):
            resp = server.handle_message({"id": 1, "method": "tools/call", "params": {
                "name": "pilot_export_verification", "arguments": args,
                "_meta": {"antigravity.google/root_conversation_id": "broken"}}})
            result = resp["result"]["structuredContent"]
            self.assertEqual(result["conversationId"], target)
            self.assertEqual(result["recovered"], target == "broken")

    def test_cli_and_mcp_pick_same_recent_valid_session(self):
        self.record("good", 1)
        self.record("broken", 2, "{")
        cli = subprocess.check_output([sys.executable, "-B", str(ROOT / "scripts/pilot_cli.py"),
                                       "--data-dir", str(self.data), "--verification", "--json"])
        result = PilotMcpServer(data_dir=self.data)._call_tool("pilot_export_verification", {})
        self.assertEqual(json.loads(cli), result["structuredContent"])
        self.assertEqual(json.loads(cli)["conversationId"], "good")


class LockInteractionTests(PilotCase):
    def test_actual_approval_phrasing_after_detailed_plan(self):
        self.turn("定制详尽的修复计划，等我审核完毕后再开始")
        self.assertEqual(self.write_decision(), "deny")
        self.turn("这版计划不错，够详尽，逻辑清晰，按照计划来")
        self.assertTrue(self.state()["planApproved"])
        self.assertEqual(self.write_decision(), "allow")

    def test_questions_do_not_authorize_a_change(self):
        for prompt in ("现在可以按计划执行吗？", "可以解除熔断吗？", "Should I approve the plan?",
                       "Can we unlock the breaker?", "是否跳过审批"):
            with self.subTest(prompt=prompt):
                self.locks()
                self.turn(prompt)
                self.assertTrue(self.state()["planLockActive"])
                self.assertTrue(self.state()["circuitBreakerTripped"])

    def test_combined_locks_never_suggest_a_forbidden_write(self):
        self.locks()
        response = self.turn("继续")
        rendered = json.dumps(response, ensure_ascii=False)
        self.assertIn("计划", rendered)
        self.assertIn("解除熔断", rendered)
        self.assertNotIn("直接发起修改", rendered)
        self.assertNotIn("直接发起修改", self.event("Stop").get("reason", ""))
        self.turn("同意，按计划执行")
        self.assertEqual(self.write_decision(), "force_ask")

    def test_denied_call_cannot_certify_success_on_late_completion(self):
        (self.workspace / ".agents/agy-pilot.json").write_text(
            json.dumps({"deliveryTestCmd": "project-check"}), encoding="utf-8")
        self.turn("本轮只读")
        self.assertEqual(self.command("project-check")["decision"], "deny")
        self.command("project-check", "PostToolUse", exitCode=0)
        self.assertIsNone(verdict(self.state()))
        self.turn("验证项目")
        self.command("project-check", call_id="next")
        self.command("project-check", "PostToolUse", call_id="next", exitCode=0)
        self.assertTrue(verdict(self.state()))

    def test_confirmed_fix_does_not_release_plan_lock(self):
        self.locks()
        self.assertEqual(self.command("make format")["decision"], "force_ask")
        self.command("make format", "PostToolUse", exitCode=0)
        self.assertFalse(self.state()["circuitBreakerTripped"])
        self.assertTrue(self.state()["planLockActive"])
        self.assertEqual(self.write_decision(), "deny")


class SupplementV141Tests(PilotCase):
    """补充回归：快照/编译写入锁、自然语言路由误杀、损坏会话面板可见性、脱敏与查询参数。"""

    def test_snapshot_updates_and_emitting_tsc_are_not_lock_safe(self):
        self.turn("本轮只读")
        for cmd in ("npx jest -u", "jest --updateSnapshot", "npx vitest -u",
                    "vitest run --update", "npx tsc", "tsc -p tsconfig.json", "tsc --noEmit=false"):
            with self.subTest(cmd=cmd):
                self.assertTrue(is_test_or_verify_command(cmd, {}), f"仍应识别为测试/检查: {cmd}")
                self.assertFalse(is_lock_safe_command(cmd, {}), f"锁内不得放行: {cmd}")
                self.assertEqual(self.command(cmd)["decision"], "deny", cmd)
        # 锁内应放行只读类型检查、普通测试以及其他工具的 -u（如 git diff -u）
        for cmd in ("npx tsc --noEmit", "tsc --noEmit -p tsconfig.json", "npm run typecheck",
                    "git diff -u", "npx jest --watchAll=false", "npx vitest run", "pytest -q"):
            with self.subTest(allowed=cmd):
                self.assertTrue(is_lock_safe_command(cmd, {}), f"锁内应放行: {cmd}")
                self.assertEqual(self.command(cmd)["decision"], "allow", cmd)

    def test_specific_negative_constraints_do_not_trigger_read_only(self):
        for i, text in enumerate((
            "不要修改原有接口，帮我新增一个 v2 接口",
            "修复登录校验：当用户拒绝批准时返回 403",
            "先不要修改测试，只改实现",
            "不要修改原有测试文件，帮我修复 parser 的 bug",
            "do not modify the legacy API, add a v2 handler",
        )):
            with self.subTest(text=text):
                self.cid = f"spec-neg-{i}"
                self.turn(text)
                self.assertFalse(self.state()["turnOverrides"]["readOnlyOnly"], text)
                self.assertEqual(self.write_decision(), "allow", text)

    def test_follow_up_question_does_not_cancel_explicit_authorization(self):
        for text in (
            "同意，按计划执行。顺便问下这个版本要不要打 tag？",
            "approve the plan, can you also update README?",
            "按计划执行，改完后可以顺便测一下性能吗？",
        ):
            with self.subTest(text=text):
                self.locks(breaker=False)
                self.turn(text)
                self.assertTrue(self.state()["planApproved"], text)
                self.assertEqual(self.write_decision(), "allow", text)
        self.locks(plan=False)
        self.turn("解除熔断，你能顺便看一下为什么刚才挂了吗？")
        self.assertFalse(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.write_decision(), "allow")
        # 紧跟的确认式追问或直接质疑该子句仍不得授权
        for text in ("按计划执行，可以吗？", "解除熔断，行吗？", "同意，按计划执行？", "如果确认执行，会不会出问题？"):
            with self.subTest(question=text):
                self.locks()
                self.turn(text)
                self.assertTrue(self.state()["planLockActive"], text)
                self.assertTrue(self.state()["circuitBreakerTripped"], text)

    def test_multi_clause_short_confirmations_approve_pending_plan(self):
        for text in ("OK，可以执行", "确认，开始吧", "同意，可以执行", "ok, proceed"):
            with self.subTest(text=text):
                self.locks(breaker=False)
                self.turn(text)
                self.assertTrue(self.state()["planApproved"], text)
                self.assertEqual(self.write_decision(), "allow", text)
        # 混合非确认子句仍不得视为批准
        for text in ("OK，可以执行？", "确认，先别执行", "OK，帮我解释下"):
            with self.subTest(blocked=text):
                self.locks(breaker=False)
                self.turn(text)
                self.assertFalse(self.state()["planApproved"], text)
                self.assertEqual(self.write_decision(), "deny", text)

    def test_damaged_locked_session_stays_visible_in_dashboard_and_stats(self):
        sessions_dir = self.data / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)
        save_session(load_session("healthy", self.data), self.data)
        broken_path = sessions_dir / "broken-locked.json"
        broken_path.write_text(json.dumps({
            "conversationId": "broken-locked", "circuitBreakerTripped": True,
            "revision": "bad-type", "checks": {"k": {"name": "pytest", "revision": 0, "status": "passed", "exitCode": 0}},
        }), encoding="utf-8")
        # 默认导出仍跳过损坏记录，只选健康会话
        self.assertEqual(build_verification_report(None, self.data)["conversationId"], "healthy")
        # 面板、统计和 CLI 状态可见损坏会话，展示锁状态且不误报验收通过
        dashboard = PilotMcpServer(data_dir=self.data).build_dashboard()
        by_id = {s["conversationId"]: s for s in dashboard["sessions"]}
        self.assertIn("broken-locked", by_id)
        self.assertTrue(by_id["broken-locked"]["recovered"])
        self.assertTrue(by_id["broken-locked"]["circuitBreakerTripped"])
        self.assertNotEqual(by_id["broken-locked"]["lastTestPassed"], True)
        self.assertEqual(dashboard["stats"]["lockedSessions"], 1)
        self.assertEqual(dashboard["stats"], state.compute_stats(data_dir=self.data))

    def test_whitespace_command_is_never_a_test(self):
        self.assertFalse(is_test_or_verify_command("   ", {"deliveryTestCmd": ""}))
        self.assertFalse(is_test_or_verify_command("\t\n", {}))

    def test_redact_preserves_ordinary_code_tokens_while_hiding_credentials(self):
        self.assertEqual(redact("使用 token.strip() 清理输入"), "使用 token.strip() 清理输入")
        self.assertEqual(redact("调用 auth.secret.lower() 校验"), "调用 auth.secret.lower() 校验")
        self.assertEqual(redact("读取 user.credentials.id 失败"), "读取 user.credentials.id 失败")
        self.assertEqual(redact("参考 docs/secret_design.md"), "参考 docs/secret_design.md")
        self.assertEqual(redact("auth.secret=supersecret"), "[已隐藏]")
        for sensitive in ("keys/server.pem.bak", "settings/.npmrc.backup", "config/secrets.json",
                          ".env.bak", "prod.env.local", "server.pem.bak", "id_rsa.old"):
            with self.subTest(sensitive=sensitive):
                self.assertNotIn(sensitive, redact(f"拦截 {sensitive} 读取"))

    def test_command_label_collapses_unquoted_spaces_only(self):
        self.assertEqual(command_label("python3  -m  unittest"), "python3 -m unittest")
        self.assertEqual(command_label("npm  test"), "npm test")
        self.assertEqual(command_label("pytest   -q"), "pytest -q")
        # 含引号命令保留原样，继续区分参数值空白
        self.assertNotEqual(command_label("project-check --group 'a  b'"),
                            command_label("project-check --group 'a b'"))

    def test_branch_query_allows_separated_option_values(self):
        for cmd in ("git branch --format '%(refname:short)'", "git branch --sort -committerdate",
                    "git branch --points-at HEAD", "git branch --contains main"):
            with self.subTest(cmd=cmd):
                self.assertTrue(is_readonly_shell_command(cmd), cmd)
        for cmd in ("git branch --format '%(refname)' new-branch", "git branch --sort -committerdate new-branch",
                    "git branch --contains -D victim"):
            with self.subTest(blocked=cmd):
                self.assertFalse(is_lock_safe_command(cmd, {}), cmd)


class ReconcileCase(PilotCase):
    """延迟对账类用例的公共辅助方法（不含用例，避免子类重复执行）。"""

    def save(self, **patch):
        save_config(patch, data_dir=self.data)

    def rows(self) -> dict[str, str]:
        report = build_verification_report(self.cid, self.data)
        return {row["name"]: row["status"] for row in report["checks"]}

    def _append_jsonl(self, path: Path, rows: list[dict]) -> None:
        with path.open("a", encoding="utf-8") as fp:
            for row in rows:
                fp.write(json.dumps(row, ensure_ascii=False) + "\n")


class DelayedReconcileTests(ReconcileCase):

    def test_delayed_transcript_flush_reconciles_on_stop_without_exit_code(self):
        """模拟真实宿主 PostToolUse 无 exitCode 且日志延迟落盘：Stop 自动回填翻绿并放行。"""
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp = self.root / "real_host" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复接口"},
            {"step_index": 11, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"pytest -q"'}}]},
        ])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.py"}})
        # PostToolUse 触发时 step_index=12 尚未刷盘，且宿主不传 exitCode
        self.command("pytest -q", "PostToolUse", "c12", transcriptPath=str(tp), stepIdx=12)
        self.assertEqual(self.rows()["pytest -q"], "unknown")
        # 宿主随后落盘 GENERIC 结果行（不含 tool_call_id）
        self._append_jsonl(tp, [
            {"step_index": 12, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n\n1 passed\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop, {})
        self.assertEqual(self.rows()["pytest -q"], "passed")
        self.assertIs(self.state()["lastTestPassed"], True)

    def test_delayed_transcript_reconcile_catches_failure_and_blocks_stop(self):
        """延迟落盘的真实非零退出码应在 Stop 自动翻红并触发拉回修复。"""
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp = self.root / "real_fail" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复接口"},
        ])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.py"}})
        self.command("pytest -q", "PostToolUse", "c20", transcriptPath=str(tp), stepIdx=20)
        self._append_jsonl(tp, [
            {"step_index": 20, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 1.\n\nAssertionError\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows()["pytest -q"], "failed")
        self.assertIs(self.state()["lastTestPassed"], False)

    def test_delayed_reconcile_respects_revision_and_masked_commands(self):
        """旧版本延迟结果不得认证新版本，掩盖退出码的命令绝不得因回填翻绿。"""
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp = self.root / "rev_guard" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "迭代"},
        ])
        self.event("PreInvocation", lastUserInput="迭代", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.py"}})
        self.command("pytest -q", "PostToolUse", "c30", transcriptPath=str(tp), stepIdx=30)
        # 源码继续修改至 r2 后，r1 的测试日志才落盘
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e2", "args": {"Path": "app.py"}})
        self._append_jsonl(tp, [
            {"step_index": 30, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows()["pytest -q"], "stale")
        # 掩盖退出码的命令即便落盘 exit 0 也保持 unknown
        self.command("pytest -q || true", "PostToolUse", "c31", transcriptPath=str(tp), stepIdx=31)
        self._append_jsonl(tp, [
            {"step_index": 31, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        self.event("PreInvocation", lastUserInput="迭代", invocationNum=2, transcriptPath=str(tp))
        self.assertEqual(self.rows()["pytest -q"], "unknown")

    def test_delayed_reconcile_supports_background_task_completion(self):
        """超时转为后台任务的测试在 SYSTEM_MESSAGE 落盘完成后应自动回填翻绿。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm test"])
        tp = self.root / "bg_task" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "跑单测"},
            {"step_index": 34, "source": "MODEL", "type": "GENERIC", "status": "RUNNING",
             "content": "Tool is running as a background task with task id: demo/task-34\n"},
        ])
        self.event("PreInvocation", lastUserInput="跑单测", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})
        self.command("npm test", "PostToolUse", "c34", transcriptPath=str(tp), stepIdx=34)
        self.assertEqual(self.rows()["npm test"], "unknown")
        # 后台任务完成后宿主追加 SYSTEM_MESSAGE
        self._append_jsonl(tp, [
            {"step_index": 35, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "status": "DONE",
             "content": 'Task id "demo/task-34" finished with result:\nDuration: 12s\nCommand exited with code 0.\n'},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop, {})
        self.assertEqual(self.rows()["npm test"], "passed")

    def test_delayed_reconcile_handles_planner_step_offset_and_missing_step_idx(self):
        """stepIdx 指向 PLANNER_RESPONSE 时按唯一命令指纹偏移回填；省略 stepIdx 且无调用 ID 时保守保持 unknown。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm run lint", "npm test"])
        tp = self.root / "planner_offset" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "并行检查"},
        ])
        self.event("PreInvocation", lastUserInput="并行检查", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})
        # 修改源码后下达并行检查规划步 40，再分别回调（一条带规划步 40，另一条省略 stepIdx）
        self._append_jsonl(tp, [
            {"step_index": 40, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [
                 {"name": "run_command", "args": {"CommandLine": '"npm run lint"'}},
                 {"name": "run_command", "args": {"CommandLine": '"npm test"'}},
             ]},
        ])
        self.command("npm run lint", "PostToolUse", "c41", transcriptPath=str(tp), stepIdx=40)
        self.command("npm test", "PostToolUse", "c42", transcriptPath=str(tp))
        self._append_jsonl(tp, [
            {"step_index": 41, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
            {"step_index": 42, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 1.\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows()["npm run lint"], "passed")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_delayed_reconcile_resolves_prior_failure_and_and_chain(self):
        """先失败后重跑未落盘期间保留失败状态，落盘成功后再翻绿；AND 链回填后展开为各成员通过。"""
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd="npm run lint && npm test")
        tp = self.root / "chain_recover" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "复验"},
        ])
        self.event("PreInvocation", lastUserInput="复验", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})
        # 第一次整链失败
        self.command("npm run lint && npm test", "PostToolUse", "c50", error="exit status 1", transcriptPath=str(tp), stepIdx=50)
        self.assertEqual(self.state()["lastTestPassed"], False)
        # 重跑整链，PostToolUse 瞬间尚未落盘 -> 不得抹除既有失败
        self.command("npm run lint && npm test", "PostToolUse", "c51", transcriptPath=str(tp), stepIdx=51)
        self.assertEqual(self.state()["lastTestPassed"], False)
        # 落盘退出码 0 后，Stop 回填整链为成员各自通过
        self._append_jsonl(tp, [
            {"step_index": 51, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop, {})
        self.assertEqual(self.rows(), {"npm run lint": "passed", "npm test": "passed"})
        self.assertIs(self.state()["lastTestPassed"], True)

    def test_delayed_reconcile_missing_step_idx_with_faster_parallel_tool_and_retry_meta_reset(self):
        """连续两次重跑独立入队：带 stepIdx 的 c42a 正常结算并认领步号，省略 stepIdx 且无 ID 的 c44 保守滞留不放行。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm test"])
        tp = self.root / "parallel_min_step" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "并行验证"},
            {"step_index": 10, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"npm test"'}}]},
            {"step_index": 11, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        self.event("PreInvocation", lastUserInput="并行验证", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})
        # 新批次：step 40 并行调用 update_focus(step 41 已先落盘) 与 npm test(step 42 未落盘)
        self._append_jsonl(tp, [
            {"step_index": 40, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [
                 {"name": "update_focus", "args": {"focus": '"检查中"'}},
                 {"name": "run_command", "args": {"CommandLine": '"npm test"'}},
             ]},
            {"step_index": 41, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "OK"},
        ])
        # 先失败一次，再发起带 stepIdx=42 的未落盘重跑，随后由 step 43 再发起一次省略 stepIdx 的独立重跑
        self.command("npm test", "PostToolUse", "c39", error="exit status 1", transcriptPath=str(tp), stepIdx=39)
        self.command("npm test", "PostToolUse", "c42a", transcriptPath=str(tp), stepIdx=42)
        self.command("npm test", "PostToolUse", "c44", transcriptPath=str(tp))
        entry = next(iter(self.state()["checks"].values()))
        self.assertFalse(any(k.startswith("pending") for k in entry))
        queue = self.state()["pendingReconciles"]
        self.assertEqual([(it.get("callId"), it.get("step"), it.get("minStep")) for it in queue],
                         [("c42a", 42, None), ("c44", None, 41)])
        # 在两次重跑落盘前，绝不能借用历史 step 11 的通过结果
        self.assertEqual(self.rows()["npm test"], "failed")
        # 落盘后：c42a 凭借显式 stepIdx=42 正常结算并认领 42；c44 无步号无 ID 无法确认归属，阻断放行
        self._append_jsonl(tp, [
            {"step_index": 42, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
            {"step_index": 43, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"npm test"'}}]},
            {"step_index": 44, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertIsNot(self.state()["lastTestPassed"], True)
        self.assertIn(42, self.state()["claimedSteps"])
        self.assertEqual([it.get("callId") for it in self.state()["pendingReconciles"]], ["c44"])

    def test_readonly_report_reconciles_healthy_session_only(self):
        """面板/CLI 只读视图应对健康会话按需回填日志结果，但损坏会话降级后绝不翻绿。"""
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        fake_home = self.root / "fake_home"
        tp = fake_home / ".gemini" / "antigravity" / "brain" / self.cid / ".system_generated" / "logs" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "单测"},
        ])
        self.event("PreInvocation", lastUserInput="单测", transcriptPath=str(tp))
        self.event("PostToolUse", transcriptPath=str(tp),
                   toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.py"}})
        self.command("pytest -q", "PostToolUse", "c60", transcriptPath=str(tp), stepIdx=60)
        self._append_jsonl(tp, [
            {"step_index": 60, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "content": "Command exited with code 0.\n"},
        ])
        with mock.patch("pathlib.Path.home", return_value=fake_home):
            self.assertEqual(self.rows()["pytest -q"], "passed")
            # 模拟会话文件损坏（保持 revision 一致，破坏其他标量字段）：只读降级必须清掉待回填元数据，绝不能因日志翻绿
            sess_path = self.data / "sessions" / f"{self.cid}.json"
            raw = json.loads(sess_path.read_text(encoding="utf-8"))
            raw["retryCount"] = "corrupted"
            sess_path.write_text(json.dumps(raw), encoding="utf-8")
            report = build_verification_report(self.cid, self.data)
            self.assertTrue(report["recovered"])
            self.assertNotEqual(report["passed"], True)
            self.assertEqual(self.rows()["pytest -q"], "unknown")


class HealthCheckRegressionTests(ReconcileCase):
    """v1.4.1 体检复现场景：事件乱序、延迟回填与面板并发更新。"""

    def _stop(self, tp: Path) -> dict:
        return self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)

    def _edit(self, tp: Path, call_id: str, phase: str = "PostToolUse") -> dict:
        return self.event(phase, transcriptPath=str(tp),
                          toolCall={"name": "edit_file", "id": call_id, "args": {"Path": "app.ts"}})

    def test_stale_background_job_cannot_certify_newer_revision(self):
        """r1 启动的后台任务在源码改到 r2 后才完成，且 r2 重跑缺少 stepIdx：不得把 r1 结果记到 r2。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm test"])
        tp = self.root / "stale_bg" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "type": "USER_INPUT", "content": "修复接口"},
        ])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
        self._edit(tp, "e1")
        self._append_jsonl(tp, [
            {"step_index": 10, "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"npm test"'}}]},
            {"step_index": 11, "type": "GENERIC", "status": "RUNNING",
             "content": "Tool is running as a background task with task id: demo/task-11\n"},
        ])
        self.command("npm test", "PostToolUse", "c11", transcriptPath=str(tp), stepIdx=11)
        self._edit(tp, "e2")
        self.command("npm test", "PostToolUse", "c15", transcriptPath=str(tp))
        self.assertEqual(self.state()["revision"], 2)
        self._append_jsonl(tp, [
            {"step_index": 12, "type": "SYSTEM_MESSAGE",
             "content": 'Task id "demo/task-11" finished with result:\nCommand exited with code 0.\n'},
        ])
        stop = self._stop(tp)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")
        self.assertIsNot(self.state()["lastTestPassed"], True)

    def test_background_job_started_after_edit_stays_unknown_without_step_idx(self):
        """修改之后启动但宿主省略 stepIdx 且日志无调用 ID 的后台任务，无法确认归属须保持 unknown；带 stepIdx 时正常通过。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm test"])
        tp = self.root / "fresh_bg" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "type": "USER_INPUT", "content": "修复接口"},
        ])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
        self._edit(tp, "e1")
        self._append_jsonl(tp, [
            {"step_index": 20, "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"npm test"'}}]},
            {"step_index": 21, "type": "GENERIC", "status": "RUNNING",
             "content": "Tool is running as a background task with task id: demo/task-21\n"},
        ])
        self.command("npm test", "PostToolUse", "c21", transcriptPath=str(tp))
        self.assertEqual(self.rows()["npm test"], "unknown")
        self._append_jsonl(tp, [
            {"step_index": 22, "type": "SYSTEM_MESSAGE",
             "content": 'Task id "demo/task-21" finished with result:\nCommand exited with code 0.\n'},
        ])
        self.assertEqual(self._stop(tp).get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_background_job_started_after_edit_reconciles_with_step_idx(self):
        """对照用例：修改之后启动且带显式 stepIdx（结果步号或规划步号）的后台任务，完成后正常回填通过。"""
        for step_idx in (21, 20):
            with self.subTest(step_idx=step_idx):
                self.cid = f"fresh-bg-{step_idx}"
                self.save(deliveryTestGate=True, requiredChecks=["npm test"])
                tp = self.root / f"fresh_bg_{step_idx}" / "transcript.jsonl"
                tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(tp, [
                    {"step_index": 0, "type": "USER_INPUT", "content": "修复接口"},
                ])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
                self._edit(tp, "e1")
                self._append_jsonl(tp, [
                    {"step_index": 20, "type": "PLANNER_RESPONSE", "status": "DONE",
                     "tool_calls": [{"name": "run_command", "args": {"CommandLine": '"npm test"'}}]},
                    {"step_index": 21, "type": "GENERIC", "status": "RUNNING",
                     "content": "Tool is running as a background task with task id: demo/task-21\n"},
                ])
                self.command("npm test", "PostToolUse", "c21", transcriptPath=str(tp), stepIdx=step_idx)
                self.assertEqual(self.rows()["npm test"], "unknown")
                self._append_jsonl(tp, [
                    {"step_index": 22, "type": "SYSTEM_MESSAGE",
                     "content": 'Task id "demo/task-21" finished with result:\nCommand exited with code 0.\n'},
                ])
                self.assertEqual(self._stop(tp), {})
                self.assertEqual(self.rows()["npm test"], "passed")

    def test_late_chain_success_cannot_override_newer_single_failure(self):
        """组合检查结果延迟落盘，期间单项明确失败：旧组合结果不得覆盖较新的单项失败。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm run lint", "npm test"])
        tp = self.root / "late_chain" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "type": "USER_INPUT", "content": "修复接口"},
        ])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
        self._edit(tp, "e1")
        self.command("npm run lint && npm test", "PostToolUse", "c51", transcriptPath=str(tp), stepIdx=51)
        self.command("npm test", "PostToolUse", "c52", transcriptPath=str(tp), stepIdx=52, exitCode=1)
        self._append_jsonl(tp, [
            {"step_index": 51, "type": "GENERIC", "status": "DONE", "content": "Command exited with code 0.\n"},
            {"step_index": 52, "type": "GENERIC", "status": "DONE", "content": "Command exited with code 1.\n"},
        ])
        stop = self._stop(tp)
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows(), {"npm run lint": "passed", "npm test": "failed"})
        self.assertIs(self.state()["lastTestPassed"], False)
        self.assertEqual(self.state()["consecutiveCmdFailures"], 1)

    def test_delayed_third_failure_trips_breaker_like_immediate_result(self):
        """第三次失败由 Stop 延迟回填确认时，熔断状态与下一次写入决策须与即时退出码一致。"""
        for late in (False, True):
            with self.subTest(late=late):
                self.cid = f"breaker-{late}"
                self.save(deliveryTestGate=True, requiredChecks=["npm test"],
                          circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
                tp = self.root / f"breaker_{late}" / "transcript.jsonl"
                tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(tp, [
                    {"step_index": 0, "type": "USER_INPUT", "content": "修复接口"},
                ])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(tp))
                self._edit(tp, "e1")
                for i in (1, 2, 3):
                    extra = {} if (late and i == 3) else {"exitCode": 1}
                    self.command("npm test", "PostToolUse", f"c{i}", transcriptPath=str(tp), stepIdx=i, **extra)
                    self._append_jsonl(tp, [
                        {"step_index": i, "type": "GENERIC", "status": "DONE",
                         "content": "Command exited with code 1.\n"},
                    ])
                stop = self._stop(tp)
                state = self.state()
                self.assertEqual(state["consecutiveCmdFailures"], 3)
                self.assertTrue(state["circuitBreakerTripped"])
                self.assertIn("熔断", stop.get("reason", ""))
                self.assertEqual(self._edit(tp, "e2", "PreToolUse")["decision"], "force_ask")
                trip_event = "Stop" if late else "PostToolUse"
                self.assertTrue(any(row.get("action") == "circuit_breaker" and row.get("event") == trip_event
                                    and row.get("conversationId") == self.cid
                                    for row in read_audit(self.data)))


class PanelListOpTests(PilotCase):
    """面板列表规则由服务端持锁执行单条增删，避免并发整表提交互相覆盖。"""

    def call(self, server, args):
        return server.handle_message({"id": 1, "method": "tools/call", "params": {
            "name": "pilot_update_config", "arguments": args}})

    def test_list_ops_merge_against_latest_config(self):
        server = PilotMcpServer(data_dir=self.data)
        for value in ("docs/rule-a", "docs/rule-b", "docs/rule-a"):
            resp = self.call(server, {"listOp": {"key": "sensitivePathAllowlist", "op": "add", "value": value}})
            self.assertFalse(resp["result"].get("isError"), resp)
        self.assertEqual(load_config(data_dir=self.data)["sensitivePathAllowlist"], ["docs/rule-a", "docs/rule-b"])
        self.call(server, {"listOp": {"key": "sensitivePathAllowlist", "op": "remove", "value": "docs/rule-a"}})
        self.assertEqual(load_config(data_dir=self.data)["sensitivePathAllowlist"], ["docs/rule-b"])
        resp = self.call(server, {"listOp": {"key": "sensitivePathPatterns", "op": "add", "value": "*.custom"}})
        self.assertIn("*.custom", resp["result"]["structuredContent"]["config"]["sensitivePathPatterns"])

    def test_invalid_list_ops_are_rejected(self):
        server = PilotMcpServer(data_dir=self.data)
        for args in (
            {"listOp": {"key": "requiredChecks", "op": "add", "value": "npm test"}},
            {"listOp": {"key": "sensitivePathAllowlist", "op": "replace", "value": "docs/x"}},
            {"listOp": {"key": "sensitivePathAllowlist", "op": "add", "value": "  "}},
            {"listOp": "add"},
            {"listOp": {"key": "sensitivePathAllowlist", "op": "add", "value": "docs/x"}, "patch": {}},
        ):
            with self.subTest(args=args):
                self.assertTrue(self.call(server, args)["result"].get("isError"))
        self.assertEqual(load_config(data_dir=self.data)["sensitivePathAllowlist"], [])

    def test_concurrent_adds_keep_every_rule(self):
        import threading  # noqa: PLC0415

        from hooks.config import apply_list_op  # noqa: PLC0415

        values = [f"docs/rule-{i}" for i in range(16)]
        threads = [threading.Thread(target=apply_list_op, args=("sensitivePathAllowlist", "add", v, self.data))
                   for v in values]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(load_config(data_dir=self.data)["sensitivePathAllowlist"]), sorted(values))


class RedirectNormalizationTests(ReconcileCase):
    """`2>&1`、`>/dev/null` 等不影响退出码的重定向不得把检查项切成无法重跑的残缺命令。"""

    def setUp(self):
        super().setUp()
        self.turn("修复接口")
        self.event("PostToolUse", toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})

    def test_normalize_keeps_quoted_values_and_real_writes(self):
        from core.verification import normalize_check_command  # noqa: PLC0415

        cases = {
            "pytest -q 2>&1": "pytest -q",
            "pytest 2>&1 -q": "pytest -q",
            "npm test >/dev/null 2>&1": "npm test",
            "npm test &> /dev/null": "npm test",
            "npm test 1>&2 | tail -5": "npm test | tail -5",
            'pytest -k "a 2>&1"': 'pytest -k "a 2>&1"',
            "pytest > out.log": "pytest > out.log",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalize_check_command(raw), expected)

    def test_piped_run_stays_unknown_and_plain_rerun_resolves_it(self):
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        self.command("pytest -q 2>&1 | tail -5", "PostToolUse", "c1", exitCode=0)
        self.assertEqual(self.rows(), {"pytest -q": "unknown"})
        self.command("pytest -q", "PostToolUse", "c2", exitCode=0)
        self.assertEqual(self.rows(), {"pytest -q": "passed"})
        self.assertIs(self.state()["lastTestPassed"], True)

    def test_redirect_without_pipe_is_reliable_evidence(self):
        self.save(deliveryTestGate=True, requiredChecks=["npm test", "npm run lint"])
        self.command("npm test 2>&1", "PostToolUse", "c1", exitCode=1)
        self.assertEqual(self.rows()["npm test"], "failed")
        self.command("npm test >/dev/null 2>&1 && npm run lint", "PostToolUse", "c2", exitCode=0)
        self.assertEqual(self.rows(), {"npm test": "passed", "npm run lint": "passed"})
        self.assertIs(self.state()["lastTestPassed"], True)

    def test_masked_exit_code_with_redirect_never_passes(self):
        self.save(deliveryTestGate=True, requiredChecks=["pytest"])
        self.command("pytest 2>&1 || true", "PostToolUse", "c1", exitCode=0)
        self.assertEqual(self.rows(), {"pytest": "unknown"})
        self.assertIsNot(self.state()["lastTestPassed"], True)

    def test_legacy_delivery_command_with_redirect_matches_plain_check(self):
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd="npm test 2>&1")
        self.command("npm test", "PostToolUse", "c1", exitCode=0)
        self.assertEqual(self.rows(), {"npm test": "passed"})


class QueueCase(ReconcileCase):
    """待对账队列类用例的公共场景与辅助方法（不含用例）。"""

    def setUp(self):
        super().setUp()
        self.tp = self.root / "queue" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
        self.save(deliveryTestGate=True, requiredChecks=["npm test"],
                  circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")

    def _edit(self, call_id, phase="PostToolUse"):
        return self.event(phase, transcriptPath=str(self.tp),
                          toolCall={"name": "edit_file", "id": call_id, "args": {"Path": "app.ts"}})

    def _run(self, call_id, cmd="npm test", **kwargs):
        return self.command(cmd, "PostToolUse", call_id, transcriptPath=str(self.tp), **kwargs)

    def _row(self, step, code, call_id=None):
        row = {"step_index": step, "type": "GENERIC", "status": "DONE",
               "content": f"Command exited with code {code}.\n"}
        if call_id:
            row["tool_call_id"] = call_id
        self._append_jsonl(self.tp, [row])

    def _stop(self):
        return self.event("Stop", transcriptPath=str(self.tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)


class PendingQueueTests(QueueCase):
    """调用级待对账队列：每次调用独立入队，按执行顺序结算结果与失败计数。"""

    def test_late_chain_cannot_override_newer_pending_retry(self):
        """体检场景 A：历史失败后组合检查与单项重跑都待回填，组合先落盘通过、单项随后失败，最终不得放行。"""
        self.save(deliveryTestGate=True, requiredChecks=["npm run lint", "npm test"])
        self._run("c50", stepIdx=50, exitCode=1)
        self._row(50, 1)
        self._run("c51", "npm run lint && npm test", stepIdx=51)
        self._run("c52", stepIdx=52)
        self._row(51, 0)
        self.event("PostToolUse", transcriptPath=str(self.tp),
                   toolCall={"name": "view_file", "id": "v1", "args": {"Path": "app.ts"}})
        # 组合检查已落盘、单项重跑尚未落盘：npm test 不得提前显示通过
        self.assertNotEqual(self.rows()["npm test"], "passed")
        self.assertIsNot(self.state()["lastTestPassed"], True)
        self._row(52, 1)
        stop = self._stop()
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows(), {"npm run lint": "passed", "npm test": "failed"})
        self.assertIs(self.state()["lastTestPassed"], False)

    def test_batched_failures_of_same_command_count_each_call(self):
        """体检场景 B：同一命令三次失败集中回填，失败逐次计入并触发熔断。"""
        for i in (1, 2, 3):
            self._run(f"c{i}", stepIdx=i)
        self.assertEqual(len(self.state()["pendingReconciles"]), 3)
        for i in (1, 2, 3):
            self._row(i, 1, f"c{i}")
        stop = self._stop()
        state = self.state()
        self.assertEqual(state["consecutiveCmdFailures"], 3)
        self.assertTrue(state["circuitBreakerTripped"])
        self.assertIn("熔断", stop.get("reason", ""))
        self.assertEqual(self._edit("e2", "PreToolUse")["decision"], "force_ask")

    def test_batched_three_failures_then_pass_still_trips_like_immediate(self):
        """X3：集中回填顺序为失败×3、通过，与即时路径一致在第三次失败时熔断并保持到解锁。"""
        for i in (1, 2, 3, 4):
            self._run(f"c{i}", stepIdx=i)
        for i in (1, 2, 3):
            self._row(i, 1, f"c{i}")
        self._row(4, 0, "c4")
        self._stop()
        state = self.state()
        self.assertTrue(state["circuitBreakerTripped"])
        self.assertEqual(self.rows()["npm test"], "passed")
        self.assertEqual(self._edit("e2", "PreToolUse")["decision"], "force_ask")

    def test_late_old_pass_does_not_reset_newer_immediate_failure(self):
        """较早调用的通过结果延迟落盘时，不得清零其后即时确认的失败计数。"""
        self._run("c1", stepIdx=1)
        self._run("c2", stepIdx=2, exitCode=1)
        self._row(1, 0)
        self._row(2, 1)
        self._stop()
        self.assertEqual(self.state()["consecutiveCmdFailures"], 1)
        self.assertEqual(self.rows()["npm test"], "failed")

    def test_running_then_final_callback_counts_once(self):
        """同一调用先回调 RUNNING 再回调最终失败：队列记录被移除，失败只计一次。"""
        self._run("c7", status="RUNNING")
        self.assertEqual(len(self.state()["pendingReconciles"]), 1)
        self._run("c7", exitCode=1)
        self.assertEqual(self.state()["pendingReconciles"], [])
        self._row(7, 1, "c7")
        self._stop()
        self.assertEqual(self.state()["consecutiveCmdFailures"], 1)

    def test_legacy_pending_fields_migrate_to_queue(self):
        """旧版会话把待对账定位写在检查项上：加载后迁移为队列记录并能正常回填。"""
        from core.verification import identity  # noqa: PLC0415

        state = self.state()
        state["checks"][identity("npm test")] = {
            "name": "npm test", "revision": state["revision"], "exitCode": None, "status": "unknown",
            "pendingStep": 30, "pendingCallId": "c30", "pendingRevision": state["revision"],
        }
        state["pendingReconciles"] = []
        save_session(state, self.data)
        migrated = self.state()
        entry = migrated["checks"][identity("npm test")]
        self.assertFalse(any(k.startswith("pending") for k in entry))
        self.assertEqual([(it["callId"], it["step"]) for it in migrated["pendingReconciles"]], [("c30", 30)])
        self._row(30, 0)
        self.assertEqual(self._stop(), {})
        self.assertEqual(self.rows()["npm test"], "passed")


class StepClaimTests(QueueCase):
    """日志结果行由最先命中的调用独占认领，修改前启动（含回调晚到）的旧任务结果不得被新版本复用。"""

    def _planner(self, step):
        self._append_jsonl(self.tp, [{"step_index": step, "type": "PLANNER_RESPONSE", "status": "DONE",
                                      "tool_calls": [{"name": "run_command",
                                                      "args": {"CommandLine": '"npm test"'}}]}])

    def _running(self, step, task):
        self._append_jsonl(self.tp, [{"step_index": step, "type": "GENERIC", "status": "RUNNING",
                                      "content": f"Tool is running as a background task with task id: demo/{task}\n"}])

    def _done(self, step, task, code=0):
        self._append_jsonl(self.tp, [{"step_index": step, "type": "SYSTEM_MESSAGE",
                                      "content": f'Task id "demo/{task}" finished with result:\n'
                                                 f'Command exited with code {code}.\n'}])

    def test_known_step_of_old_job_is_claimed_when_running_record_lands_late(self):
        """体检场景 C：r1 带 stepIdx 启动后台任务，其 RUNNING 日志在修改源码后才落盘，r2 不得领用。"""
        self._planner(10)
        self._run("c11", stepIdx=11)
        self._edit("e2")
        self._running(11, "task-11")
        self._run("c15")
        self._done(12, "task-11")
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_old_job_without_step_idx_is_claimed_before_newer_rerun(self):
        """X1：r1 未带 stepIdx，其 RUNNING 日志在 r2 重跑之后才落盘：按执行顺序由 r1 认领。"""
        self._planner(10)
        self._run("c11")
        self._edit("e2")
        self._run("c15")
        self._running(11, "task-11")
        self._done(12, "task-11")
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_old_callback_arriving_after_edit_is_still_queued_for_claiming(self):
        """X2：r1 的 RUNNING 回调在修改源码后才到达：结果不认证 r2，但调用仍入队认领其日志。"""
        call = {"name": "run_command", "id": "c11", "args": {"CommandLine": "npm test"}}
        self.event("PreToolUse", toolCall=call, transcriptPath=str(self.tp))
        self._planner(10)
        self._edit("e2")
        self.event("PostToolUse", toolCall=call, transcriptPath=str(self.tp), status="RUNNING")
        queue = self.state()["pendingReconciles"]
        self.assertEqual([(it["callId"], it["revision"]) for it in queue], [("c11", 1)])
        self._run("c15")
        self._running(11, "task-11")
        self._done(12, "task-11")
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_newer_rerun_still_resolves_from_its_own_result_row(self):
        """方案 A：r1 与 r2 均缺少 stepIdx 且日志无调用 ID 时，不得凭指纹认证通过，保持 unknown。"""
        self._planner(10)
        self._run("c11")
        self._edit("e2")
        self._run("c15")
        self._running(11, "task-11")
        self._done(12, "task-11")
        self._planner(20)
        self._row(21, 0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")
        self.assertIsNot(self.state()["lastTestPassed"], True)

    def test_opposite_outcomes_without_ids_claim_in_chronological_order(self):
        """体检 A 方案 A：r1 通过、r2 失败，缺少调用 ID 与步号时保守保持 unknown 且绝不放行。"""
        self._planner(10)
        self._run("c11")
        self._edit("e2")
        self._run("c21")
        self._running(11, "task-11")
        self._done(12, "task-11", code=0)
        self._planner(20)
        self._row(21, 1)
        stop = self._stop()
        self.assertEqual(stop.get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")
        self.assertIsNot(self.state()["lastTestPassed"], True)

    def test_unflushed_earlier_candidate_reserves_slot_without_stealing_later_result(self):
        """方案 A：无步号且无调用 ID 时，无论结果落盘先后都不凭指纹认领，保持 unknown 阻断放行。"""
        self._planner(10)
        self._run("c11")
        self._planner(20)
        self._run("c21")
        # 较晚的 step 21 (通过) 先于较早的 step 11 (失败) 落盘
        self._row(21, 0)
        self.event("PostToolUse", transcriptPath=str(self.tp),
                   toolCall={"name": "view_file", "id": "v1", "args": {"Path": "app.ts"}})
        pending = self.state()["pendingReconciles"]
        self.assertEqual([(it["callId"], it.get("step")) for it in pending], [("c11", None), ("c21", None)])
        self.assertEqual(self.rows()["npm test"], "unknown")
        self._row(11, 1)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_planner_before_edit_stays_unknown_without_step_idx(self):
        """下界原则：规划步在修改源码之前落盘、回调省略 stepIdx 时无法确定归属，保持 unknown。"""
        self._planner(10)
        self._edit("e2")
        self._run("c15")
        self._row(11, 0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_old_revision_call_respects_upper_bound_and_leaves_new_result_for_r2(self):
        """方案 A：无步号且无调用 ID 时，r2 同样无法仅凭指纹认证通过，保持 unknown。"""
        self._append_jsonl(self.tp, [{"step_index": 10, "type": "GENERIC", "status": "DONE", "content": "ok"}])
        self._run("c11")
        self._edit("e2")
        self._planner(20)
        self._run("c21")
        self._row(21, 0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")


class RequiredCheckNormalizationTests(ReconcileCase):
    """必需检查与实际执行命令使用同一规范化逻辑。"""

    def setUp(self):
        super().setUp()
        self.turn("修复接口")
        self.event("PostToolUse", toolCall={"name": "edit_file", "id": "e1", "args": {"Path": "app.ts"}})

    def test_required_check_with_redirect_matches_exact_run(self):
        """体检场景 D：requiredChecks 配置 `npm test >/dev/null`，原样执行返回 0 即通过，且只产生一条记录。"""
        from hooks.config import validate_config_patch  # noqa: PLC0415

        patch, errors = validate_config_patch({"requiredChecks": ["npm test >/dev/null"]})
        self.assertFalse(errors)
        self.save(deliveryTestGate=True, **patch)
        self.command("npm test >/dev/null", "PostToolUse", "c1", exitCode=0)
        self.assertEqual(self.rows(), {"npm test": "passed"})
        self.assertIs(self.state()["lastTestPassed"], True)

    def test_equivalent_required_checks_are_deduplicated(self):
        self.save(deliveryTestGate=True, requiredChecks=["npm test", "npm test >/dev/null"])
        self.command("npm test", "PostToolUse", "c1", exitCode=0)
        self.assertEqual(self.rows(), {"npm test": "passed"})
        self.assertIs(self.state()["lastTestPassed"], True)


class CallLifecycleTests(QueueCase):
    """调用身份唯一与只结算一次：同一次调用共享首次序号，日志回填与最终回调互斥去重。"""

    def _final(self, call_id, step, code, cmd="npm test"):
        return self.event(
            "PostToolUse",
            transcriptPath=str(self.tp),
            toolCall={"name": "run_command", "id": call_id, "args": {"CommandLine": cmd}},
            stepIdx=step,
            status="DONE",
            exitCode=code,
        )

    def test_earlier_running_final_callback_cannot_override_newer_failure(self):
        """体检 E：c1 先报 RUNNING，c2 后执行明确失败，c1 的最终成功回调不得覆盖 c2 失败。"""
        for explicit_final in (False, True):
            with self.subTest(explicit_final=explicit_final):
                self.cid = f"late-final-{explicit_final}"
                self.tp = self.root / f"late_final_{explicit_final}" / "transcript.jsonl"
                self.tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
                self._edit("e1")
                tc1 = {"name": "run_command", "id": "c1", "args": {"CommandLine": "npm test"}}
                tc2 = {"name": "run_command", "id": "c2", "args": {"CommandLine": "npm test"}}
                self.event("PreToolUse", toolCall=tc1, transcriptPath=str(self.tp))
                self.event("PostToolUse", toolCall=tc1, transcriptPath=str(self.tp), stepIdx=1, status="RUNNING")
                self.event("PreToolUse", toolCall=tc2, transcriptPath=str(self.tp))
                self.event("PostToolUse", toolCall=tc2, transcriptPath=str(self.tp), stepIdx=2, exitCode=1)
                if explicit_final:
                    self._final("c1", 1, 0)
                self._row(1, 0, "c1")
                self._row(2, 1, "c2")
                stop = self._stop()
                self.assertEqual(stop.get("decision"), "continue")
                self.assertEqual(self.rows()["npm test"], "failed")
                self.assertIs(self.state()["lastTestPassed"], False)
                self.assertEqual(self.state()["consecutiveCmdFailures"], 1)

    def test_transcript_settlement_prevents_duplicate_failure_count(self):
        """体检 C：RUNNING 之后失败日志先于最终回调落盘时，同一失败只能计一次，不得提前触发熔断。"""
        for transcript_first in (False, True):
            with self.subTest(transcript_first=transcript_first):
                self.cid = f"dup-cb-{transcript_first}"
                self.tp = self.root / f"dup_cb_{transcript_first}" / "transcript.jsonl"
                self.tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
                self._edit("e1")
                self._run("c1", stepIdx=1, exitCode=1)
                tc2 = {"name": "run_command", "id": "c2", "args": {"CommandLine": "npm test"}}
                self.event("PreToolUse", toolCall=tc2, transcriptPath=str(self.tp))
                self.event("PostToolUse", toolCall=tc2, transcriptPath=str(self.tp), stepIdx=2, status="RUNNING")
                if transcript_first:
                    self._row(2, 1, "c2")
                self._final("c2", 2, 1)
                if not transcript_first:
                    self._row(2, 1, "c2")
                self._stop()
                st = self.state()
                self.assertEqual(st["consecutiveCmdFailures"], 2)
                self.assertFalse(st["circuitBreakerTripped"])
                self.assertEqual(self._edit("e2", "PreToolUse")["decision"], "allow")

    def test_non_test_command_failure_counts_after_test_pass(self):
        """测试通过后紧跟普通非测试命令失败，仍应递增序号并计入连续失败。"""
        self._run("c1", stepIdx=1, exitCode=0)
        self.assertIs(self.state()["lastTestPassed"], True)
        self._run("c2", cmd="python3 scripts/missing.py", stepIdx=2, exitCode=1)
        self.assertEqual(self.state()["consecutiveCmdFailures"], 1)


class AccountingAndRecoveryTests(QueueCase):
    """统计与展示独立、跨版本复验覆盖旧失败、失败指纹统一与局部队列损坏提示。"""

    def test_delayed_pass_after_edit_replaces_stale_failure(self):
        """体检 B：r1 失败后修改源码进入 r2，r2 延迟复验通过应覆盖旧版本 stale 失败并放行。"""
        for delay in (False, True):
            with self.subTest(delay=delay):
                self.cid = f"retry-after-edit-{delay}"
                self.tp = self.root / f"retry_after_edit_{delay}" / "transcript.jsonl"
                self.tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
                self._edit("e1")
                self._run("c1", stepIdx=1, exitCode=1)
                self._row(1, 1, "c1")
                self._edit("e2")
                extra = {} if delay else {"exitCode": 0}
                self._run("c2", stepIdx=2, **extra)
                if delay:
                    # 未落盘期间保留旧版本失败提示，不提前放行
                    self.assertEqual(self.rows()["npm test"], "stale")
                self._row(2, 0, "c2")
                stop = self._stop()
                self.assertEqual(stop, {})
                self.assertEqual(self.rows()["npm test"], "passed")
                self.assertIs(self.state()["lastTestPassed"], True)

    def test_batched_mixed_outcomes_reset_failure_history_on_middle_pass(self):
        """体检 D：退出码 [1, 0, 1, 1] 集中回填时，中间通过须完整重置失败历史，不得误触发熔断。"""
        for batched in (False, True):
            with self.subTest(batched=batched):
                self.cid = f"mixed-{batched}"
                self.tp = self.root / f"mixed_{batched}" / "transcript.jsonl"
                self.tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
                self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
                self._edit("e1")
                outcomes = [1, 0, 1, 1]
                for idx, code in enumerate(outcomes, 1):
                    self._run(f"c{idx}", stepIdx=idx)
                    if not batched:
                        self._row(idx, code, f"c{idx}")
                if batched:
                    for idx, code in enumerate(outcomes, 1):
                        self._row(idx, code, f"c{idx}")
                self._stop()
                st = self.state()
                self.assertEqual(st["consecutiveCmdFailures"], 2)
                self.assertEqual(st["editFailCycles"], 2)
                self.assertEqual(st["repeatedFailures"], 2)
                self.assertFalse(st["circuitBreakerTripped"])
                self.assertEqual(self._edit("e2", "PreToolUse")["decision"], "allow")

    def test_out_of_order_pass_between_failures_replays_exact_counts(self):
        """乱序到达：seq=3 先即时失败，seq=1(失败) 与 seq=2(通过) 随后落盘，重放后仅计 1 次失败。"""
        self._run("c1", stepIdx=1)
        self._run("c2", stepIdx=2)
        self._run("c3", stepIdx=3, exitCode=1)
        self._row(3, 1, "c3")
        self._row(1, 1, "c1")
        self._row(2, 0, "c2")
        self._stop()
        st = self.state()
        self.assertEqual(st["consecutiveCmdFailures"], 1)
        self.assertEqual(st["editFailCycles"], 1)
        self.assertEqual(st["repeatedFailures"], 1)
        self.assertFalse(st["circuitBreakerTripped"])

    def test_failure_signature_matches_across_immediate_and_delayed_paths(self):
        """H1：同一命令一次即时失败、一次日志回填失败，应算出相同失败指纹并累计 repeatedFailures。"""
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"],
                  circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
        self._run("c1", cmd="pytest -q", stepIdx=1, exitCode=1)
        self._row(1, 1, "c1")
        self._run("c2", cmd="pytest -q", stepIdx=2)
        self._row(2, 1, "c2")
        self._stop()
        st = self.state()
        self.assertEqual(st["consecutiveCmdFailures"], 2)
        self.assertEqual(st["repeatedFailures"], 2)

    def test_corrupted_pending_queue_item_sets_recovered_flag(self):
        """体检 P3：队列中单条记录字段损坏时必须标记 stateRecovered，并在报告中降级提示。"""
        fake_home = self.root / "fake_home"
        log = fake_home / ".gemini" / "antigravity" / "brain" / self.cid / ".system_generated" / "logs" / "transcript.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        self._run("c1", stepIdx=1)
        self._row(1, 0, "c1")
        log.write_text(self.tp.read_text(encoding="utf-8"), encoding="utf-8")
        sess_path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(sess_path.read_text(encoding="utf-8"))
        raw["pendingReconciles"][0]["seq"] = "invalid"
        sess_path.write_text(json.dumps(raw), encoding="utf-8")
        with mock.patch("pathlib.Path.home", return_value=fake_home):
            report = build_verification_report(self.cid, self.data)
            self.assertTrue(report["recovered"])
            self.assertEqual(report["checks"][0]["status"], "unknown")
            self.assertEqual(self.state()["pendingReconciles"], [])


class RandomizedDifferentialTests(unittest.TestCase):
    """固定随机种子的差分测试门禁：同步即时基准 vs 延迟/乱序/集中回填/双回调/后台任务。"""

    def _run_trial(self, seed: int, multi: bool) -> None:
        import random  # noqa: PLC0415

        rng = random.Random(seed)
        required = ["npm run lint", "npm test"] if multi else ["npm test"]
        cmds = (
            [
                "npm run lint",
                "npm test",
                "npm run lint && npm test",
                "cd . && npm run lint && npm test",
                "cd alpha && npm run lint && npm test",
                "cd beta && npm run lint && npm test",
                "npm run lint && npm test && git diff --check",
            ]
            if multi
            else [
                "npm test",
                "cd . && npm test",
                "cd alpha && npm test",
                "cd beta && npm test",
                "npm test && git diff --check",
            ]
        )
        # 相对目录栈命令仅放在尚未触发熔断阈值的早段（前 2 条非编辑命令），避免熔断锁内按安全策略拦截 pushd/popd
        stack_cmds = (
            [
                "pushd -n . && cd beta && popd && npm run lint && npm test",
                "cd beta && pushd -n .. && cd beta && popd && npm run lint && npm test",
                "pushd -n beta && popd && npm run lint && npm test",
            ]
            if multi
            else [
                "pushd -n . && cd beta && popd && npm test",
                "cd beta && pushd -n .. && cd beta && popd && npm test",
                "pushd -n beta && popd && npm test",
            ]
        )
        modes = (
            "immediate",
            "delayed_id",
            "delayed_step",
            "planner_step",
            "deferred_post",
            "running_then_final",
            "pass_then_cancel",
            "pass_then_override_fail",
            "missing_step",
            "bg_with_step",
            "bg_missing_step",
        )
        ops: list[tuple] = [("edit",)]
        run_count = 0
        for _ in range(rng.randint(4, 6)):
            if rng.random() < 0.22:
                ops.append(("edit",))
            else:
                mode = rng.choice(modes)
                if run_count < 2 and rng.random() < 0.25:
                    cmd = rng.choice(stack_cmds)
                    actual = cmd
                    sub_dir = ""
                else:
                    cmd = rng.choice(cmds)
                    actual = cmd + rng.choice(["", " >/dev/null", " 2>&1"]) if "&&" not in cmd else cmd
                    # 无 cd 前缀的命令有一定概率切换 cwd 到子目录 beta，验证 cwd 隔离同步/异步一致
                    sub_dir = "beta" if ("cd " not in cmd and rng.random() < 0.2) else ""
                code = 1 if mode == "pass_then_override_fail" else rng.choice([0, 1])
                ops.append(("run", actual, code, mode, sub_dir))
                run_count += 1

        def capture(data_dir: Path) -> dict:
            st = load_session("demo", data_dir)
            rep = build_verification_report("demo", data_dir)
            active = {
                r["name"]: (r["status"], r["exitCode"])
                for r in rep["checks"]
                if r["status"] in ("passed", "failed", "unknown")
            }
            return {
                "passed": rep["passed"],
                "active_checks": active,
                "consecutive": st["consecutiveCmdFailures"],
                "cycles": st["editFailCycles"],
                "repeated": st["repeatedFailures"],
                "tripped": st["circuitBreakerTripped"],
                "pending": len(st["pendingReconciles"]),
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = dict(deliveryTestGate=True, requiredChecks=required,
                       circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
            # 1. 同步即时基准
            ref_data = root / "ref_data"
            ref_tp = root / "ref" / "transcript.jsonl"
            ref_tp.parent.mkdir(parents=True, exist_ok=True)
            save_config(cfg, ref_data)
            ref_tp.write_text(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "fix"}) + "\n", encoding="utf-8")
            process_hook_event(dict(hookEventName="PreInvocation", conversationId="demo",
                                    cwd=str(root), transcriptPath=str(ref_tp), lastUserInput="fix"), ref_data)
            step = 0
            for idx, op in enumerate(ops, 1):
                step += 2
                if op[0] == "edit":
                    process_hook_event(dict(
                        hookEventName="PostToolUse", conversationId="demo", cwd=str(root),
                        transcriptPath=str(ref_tp), stepIdx=step,
                        toolCall={"name": "edit_file", "id": f"e{idx}", "args": {"Path": str(root / "app.ts")}},
                    ), ref_data)
                else:
                    _, actual, code, mode, sub_dir = op
                    run_cwd = str(root / sub_dir) if sub_dir else str(root)
                    ws_roots = [str(root), str(root / "beta")]
                    tc = {"name": "run_command", "id": f"c{idx}", "args": {"CommandLine": actual}}
                    pre = process_hook_event(dict(hookEventName="PreToolUse", conversationId="demo", cwd=run_cwd,
                                                  workspacePaths=ws_roots, transcriptPath=str(ref_tp), toolCall=tc), ref_data)
                    self.assertEqual(pre.get("decision"), "allow", f"ref PreToolUse 应放行验证命令: {actual}")
                    if mode == "pass_then_cancel":
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=run_cwd,
                                                workspacePaths=ws_roots, transcriptPath=str(ref_tp), toolCall=tc, stepIdx=step, status="CANCELLED"), ref_data)
                    else:
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=run_cwd,
                                                workspacePaths=ws_roots, transcriptPath=str(ref_tp), toolCall=tc, stepIdx=step, exitCode=code), ref_data)
            process_hook_event(dict(hookEventName="Stop", conversationId="demo", cwd=str(root),
                                    transcriptPath=str(ref_tp), terminationReason="NO_TOOL_CALL", fullyIdle=True), ref_data)
            ref = capture(ref_data)

            # 2. 异步、乱序、混合回调与后台任务扰动运行
            alt_data = root / "alt_data"
            alt_tp = root / "alt" / "transcript.jsonl"
            alt_tp.parent.mkdir(parents=True, exist_ok=True)
            save_config(cfg, alt_data)

            def append(rec: dict) -> None:
                with alt_tp.open("a", encoding="utf-8") as fp:
                    fp.write(json.dumps(rec) + "\n")

            append({"step_index": 0, "type": "USER_INPUT", "content": "fix"})
            process_hook_event(dict(hookEventName="PreInvocation", conversationId="demo",
                                    cwd=str(root), transcriptPath=str(alt_tp), lastUserInput="fix"), alt_data)
            deliveries: list[tuple[str, dict]] = []
            step = 0

            def flush(all_now: bool) -> None:
                nonlocal step
                if not deliveries:
                    return
                if all_now:
                    rng.shuffle(deliveries)
                    batch, deliveries[:] = list(deliveries), []
                else:
                    batch = [deliveries.pop(rng.randrange(len(deliveries)))
                             for _ in range(rng.randint(0, min(2, len(deliveries))))]
                for kind, item in batch:
                    if kind == "log":
                        if item.get("type") == "SYSTEM_MESSAGE":
                            step += 1
                            item = {**item, "step_index": step}
                        append(item)
                    else:
                        process_hook_event(item, alt_data)
                if batch and not all_now and rng.random() < 0.5:
                    process_hook_event(dict(
                        hookEventName="PostToolUse", conversationId="demo", cwd=str(root),
                        transcriptPath=str(alt_tp),
                        toolCall={"name": "view_file", "id": f"v{rng.randrange(10**9)}",
                                  "args": {"Path": str(root / "app.ts")}},
                    ), alt_data)

            for idx, op in enumerate(ops, 1):
                if op[0] == "edit":
                    step += 2
                    process_hook_event(dict(
                        hookEventName="PostToolUse", conversationId="demo", cwd=str(root),
                        transcriptPath=str(alt_tp), stepIdx=step,
                        toolCall={"name": "edit_file", "id": f"e{idx}", "args": {"Path": str(root / "app.ts")}},
                    ), alt_data)
                    append({"step_index": step, "type": "GENERIC", "status": "DONE", "content": "Edited."})
                else:
                    _, actual, code, mode, sub_dir = op
                    run_cwd = str(root / sub_dir) if sub_dir else str(root)
                    ws_roots = [str(root), str(root / "beta")]
                    # 异步回调随机交换 workspacePaths 顺序或切回 root cwd，验证启动身份与锚点稳定
                    post_ws = list(reversed(ws_roots)) if rng.random() < 0.35 else ws_roots
                    post_cwd = str(root) if (sub_dir and rng.random() < 0.35) else run_cwd
                    pidx, ridx = step + 1, step + 2
                    step = ridx
                    tc = {"name": "run_command", "id": f"c{idx}", "args": {"CommandLine": actual}}
                    pre = process_hook_event(dict(hookEventName="PreToolUse", conversationId="demo", cwd=run_cwd,
                                                  workspacePaths=ws_roots, transcriptPath=str(alt_tp), toolCall=tc), alt_data)
                    self.assertEqual(pre.get("decision"), "allow", f"alt PreToolUse 应放行验证命令: {actual}")
                    append({"step_index": pidx, "type": "PLANNER_RESPONSE", "status": "DONE",
                            "tool_calls": [{"name": "run_command", "args": {"CommandLine": json.dumps(actual)}}]})
                    if mode == "immediate":
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx, exitCode=code), alt_data)
                        append({"step_index": ridx, "type": "GENERIC", "status": "DONE",
                                "tool_call_id": f"c{idx}", "content": f"Command exited with code {code}.\n"})
                    elif mode in ("delayed_id", "delayed_step", "planner_step"):
                        cb_step = pidx if mode == "planner_step" else ridx
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=cb_step), alt_data)
                        rec = {"step_index": ridx, "type": "GENERIC", "status": "DONE",
                               "content": f"Command exited with code {code}.\n"}
                        if mode == "delayed_id":
                            rec["tool_call_id"] = f"c{idx}"
                        deliveries.append(("log", rec))
                    elif mode == "deferred_post":
                        # PostToolUse 回调本身延后且与日志、其他调用交错到达（模拟真实宿主无 exitCode/error 乱序）
                        deliveries.append(("log", {"step_index": ridx, "type": "GENERIC", "status": "DONE",
                                                   "tool_call_id": f"c{idx}",
                                                   "content": f"Command exited with code {code}.\n"}))
                        deliveries.append(("final", dict(hookEventName="PostToolUse", conversationId="demo",
                                                         cwd=post_cwd, workspacePaths=post_ws, transcriptPath=str(alt_tp),
                                                         toolCall=tc, stepIdx=ridx)))
                    elif mode == "running_then_final":
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx, status="RUNNING"), alt_data)
                        deliveries.append(("log", {"step_index": ridx, "type": "GENERIC", "status": "DONE",
                                                   "tool_call_id": f"c{idx}", "content": f"Command exited with code {code}.\n"}))
                        deliveries.append(("final", dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                         workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx,
                                                         status="DONE", exitCode=code)))
                    elif mode in ("pass_then_cancel", "pass_then_override_fail"):
                        # 模拟日志先误报通过 0，随后终态回调乱序到达（CANCELLED 或 FAILED）触发账本撤销/改判重算
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx, status="RUNNING"), alt_data)
                        deliveries.append(("log", {"step_index": ridx, "type": "GENERIC", "status": "DONE",
                                                   "tool_call_id": f"c{idx}", "content": "Command exited with code 0.\n"}))
                        term_extra = {"status": "CANCELLED"} if mode == "pass_then_cancel" else {"status": "FAILED", "exitCode": 1}
                        deliveries.append(("final", dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                         workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx,
                                                         **term_extra)))
                    elif mode in ("bg_with_step", "bg_missing_step"):
                        task_id = f"demo/task-{idx}"
                        run_row = {"step_index": ridx, "type": "GENERIC", "status": "RUNNING",
                                   "content": f"Tool is running as a background task with task id: {task_id}\n"}
                        if mode == "bg_with_step":
                            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                    workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc, stepIdx=ridx, status="RUNNING"), alt_data)
                        if rng.random() < 0.5:
                            append(run_row)
                        else:
                            deliveries.append(("log", run_row))
                        if mode == "bg_missing_step":
                            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                    workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc), alt_data)
                        deliveries.append(("log", {"type": "SYSTEM_MESSAGE",
                                                   "content": f'Task id "{task_id}" finished with result:\n'
                                                              f'Command exited with code {code}.\n'}))
                    else:  # missing_step
                        process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=post_cwd,
                                                workspacePaths=post_ws, transcriptPath=str(alt_tp), toolCall=tc), alt_data)
                        deliveries.append(("log", {"step_index": ridx, "type": "GENERIC", "status": "DONE",
                                                   "content": f"Command exited with code {code}.\n"}))
                flush(False)

            flush(True)
            process_hook_event(dict(hookEventName="Stop", conversationId="demo", cwd=str(root),
                                    transcriptPath=str(alt_tp), terminationReason="NO_TOOL_CALL", fullyIdle=True), alt_data)
            alt = capture(alt_data)
            # 独立业务不变式 I1 / I2 / I3（不依赖实现，直接从 ops 推算当前版本各必需检查与组合状态）
            last_edit = max((i for i, op in enumerate(ops) if op[0] == "edit"), default=-1)
            latest_for_req: dict[str, tuple[bool, int]] = {}
            open_chain_failures: set[str] = set()
            for op in ops[last_edit + 1:]:
                if op[0] != "run":
                    continue
                _, actual, code, mode, sub_dir = op
                if mode == "pass_then_cancel":
                    # 取消调用既不认证通过也不产生失败
                    continue
                # 独立于生产代码实现，直接剥离测试重定向后缀并切分 AND 链
                norm = actual
                for suffix in (" >/dev/null", " 2>&1"):
                    if norm.endswith(suffix):
                        norm = norm[: -len(suffix)]
                parts = [p.strip() for p in norm.split("&&")]
                identifiable = mode not in ("missing_step", "bg_missing_step")
                has_non_root_cd = bool(sub_dir) or any(
                    (p.startswith("cd ") and p.strip() not in ("cd .", "cd ./"))
                    or p.startswith("pushd ")
                    for p in parts
                )
                if len(parts) > 1 and identifiable:
                    combo = f"{sub_dir}::" + " && ".join(parts)
                    if code != 0:
                        open_chain_failures.add(combo)
                    else:
                        open_chain_failures.discard(combo)
                if not has_non_root_cd:
                    for req in required:
                        if req in parts:
                            latest_for_req[req] = (identifiable, code)
            all_latest_verified_pass = all(
                req in latest_for_req and latest_for_req[req][0] and latest_for_req[req][1] == 0
                for req in required
            )
            if alt["passed"] is True:
                # I1：判通过时，每个必需检查当前版本最新开始的调用都必须是可确认归属的成功，且无未消除组合失败
                self.assertTrue(
                    all_latest_verified_pass and not open_chain_failures,
                    f"I1 violated: seed={seed} multi={multi} ops={ops} alt={alt}",
                )
            if not all_latest_verified_pass:
                # I2：任一必需检查未运行、最新调用失败或无法确认归属时，结论不得为 True
                self.assertIsNot(alt["passed"], True, f"I2 violated: seed={seed} multi={multi} ops={ops} alt={alt}")
            if open_chain_failures:
                # I3：当前版本存在组合失败且没有同一组合更晚的完整通过时，结论绝不得为 True
                self.assertIsNot(
                    alt["passed"],
                    True,
                    f"I3 violated: open_chain_failures={open_chain_failures} seed={seed} multi={multi} ops={ops} alt={alt}",
                )

            has_unidentifiable = any(op[0] == "run" and op[3] in ("missing_step", "bg_missing_step") for op in ops)
            if not has_unidentifiable:
                self.assertEqual(alt, ref, f"seed={seed} multi={multi} ops={ops}")
            else:
                # 含无步号模式时，异步路径结论绝不能比即时基准更宽松
                if ref["passed"] is not True:
                    self.assertIsNot(alt["passed"], True, f"looser than ref: seed={seed} multi={multi} ops={ops} alt={alt} ref={ref}")

    def test_differential_async_and_out_of_order_matches_immediate_reference(self):
        """固定种子运行 120 组随机单/多检查序列，断言延迟与乱序结果和即时基准严格一致。"""
        for seed in range(60):
            for multi in (False, True):
                with self.subTest(seed=seed, multi=multi):
                    self._run_trial(seed, multi)

    def test_stale_chain_failure_does_not_revive_after_newer_chain_pass(self):
        """差分测试发现：较晚组合检查通过弹出占位后，较早组合失败迟到不得复活占位导致误判失败。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            tp = root / "t" / "transcript.jsonl"
            tp.parent.mkdir(parents=True, exist_ok=True)
            save_config(dict(deliveryTestGate=True, requiredChecks=["npm run lint", "npm test"],
                             circuitBreakerThreshold=3, circuitBreakerMode="force_ask"), data)
            tp.write_text(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "fix"}) + "\n", encoding="utf-8")
            process_hook_event(dict(hookEventName="PreInvocation", conversationId="demo",
                                    cwd=str(root), transcriptPath=str(tp), lastUserInput="fix"), data)
            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=str(root),
                                    transcriptPath=str(tp), stepIdx=2,
                                    toolCall={"name": "edit_file", "id": "e1", "args": {"Path": str(root / "app.ts")}}), data)
            tc1 = {"name": "run_command", "id": "c1", "args": {"CommandLine": "npm run lint && npm test"}}
            tc2 = {"name": "run_command", "id": "c2", "args": {"CommandLine": "npm run lint && npm test"}}
            process_hook_event(dict(hookEventName="PreToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc1), data)
            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc1, stepIdx=4), data)
            process_hook_event(dict(hookEventName="PreToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc2), data)
            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc2, stepIdx=6, exitCode=0), data)
            with tp.open("a", encoding="utf-8") as fp:
                fp.write(json.dumps({"step_index": 4, "type": "GENERIC", "status": "DONE",
                                     "tool_call_id": "c1", "content": "Command exited with code 1.\n"}) + "\n")
            stop = process_hook_event(dict(hookEventName="Stop", conversationId="demo", cwd=str(root),
                                           transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True), data)
            self.assertEqual(stop, {})
            self.assertIs(build_verification_report("demo", data)["passed"], True)

    def test_background_completion_flushed_before_running_row_still_reconciles(self):
        """差分测试发现：后台任务完成通知先于 RUNNING 行写入日志时，倒序扫描仍应完整匹配退出码。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            tp = root / "t" / "transcript.jsonl"
            tp.parent.mkdir(parents=True, exist_ok=True)
            save_config(dict(deliveryTestGate=True, requiredChecks=["npm test"],
                             circuitBreakerThreshold=3, circuitBreakerMode="force_ask"), data)
            tp.write_text(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "fix"}) + "\n", encoding="utf-8")
            process_hook_event(dict(hookEventName="PreInvocation", conversationId="demo",
                                    cwd=str(root), transcriptPath=str(tp), lastUserInput="fix"), data)
            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=str(root),
                                    transcriptPath=str(tp), stepIdx=2,
                                    toolCall={"name": "edit_file", "id": "e1", "args": {"Path": str(root / "app.ts")}}), data)
            tc = {"name": "run_command", "id": "c4", "args": {"CommandLine": "npm test"}}
            process_hook_event(dict(hookEventName="PreToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc), data)
            process_hook_event(dict(hookEventName="PostToolUse", conversationId="demo", cwd=str(root), transcriptPath=str(tp), toolCall=tc, stepIdx=4, status="RUNNING"), data)
            # 先写 SYSTEM_MESSAGE，后写 RUNNING 行
            with tp.open("a", encoding="utf-8") as fp:
                fp.write(json.dumps({"step_index": 5, "type": "SYSTEM_MESSAGE",
                                     "content": 'Task id "demo/task-4" finished with result:\nCommand exited with code 0.\n'}) + "\n")
                fp.write(json.dumps({"step_index": 4, "type": "GENERIC", "status": "RUNNING",
                                     "content": "Tool is running as a background task with task id: demo/task-4\n"}) + "\n")
            stop = process_hook_event(dict(hookEventName="Stop", conversationId="demo", cwd=str(root),
                                           transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True), data)
            self.assertEqual(stop, {})
            self.assertIs(build_verification_report("demo", data)["passed"], True)


class HostPayloadStatsTests(QueueCase):
    """宿主回调字段完整性诊断计数：仅脱敏计次，不保存原始内容，并兼容旧会话与损坏净化。"""

    def test_counts_run_command_payload_fields_across_callbacks(self):
        # 1. 带 stepIdx、callId、RUNNING 状态（无 error/exitCode）
        self.event(
            "PostToolUse",
            transcriptPath=str(self.tp),
            toolCall={"name": "run_command", "id": "c1", "args": {"CommandLine": "npm test"}},
            stepIdx=10,
            status="RUNNING",
        )
        # 2. 同一调用最终完成：带 stepIdx、callId、exitCode
        self.event(
            "PostToolUse",
            transcriptPath=str(self.tp),
            toolCall={"name": "run_command", "id": "c1", "args": {"CommandLine": "npm test"}},
            stepIdx=10,
            status="DONE",
            exitCode=0,
        )
        # 3. 无 stepIdx、无 callId、带 error
        self.event(
            "PostToolUse",
            transcriptPath=str(self.tp),
            toolCall={"name": "run_command", "id": "", "args": {"CommandLine": "npm test"}},
            error="exit status 1",
        )
        # 非 run_command 工具不得计入
        self._edit("e2")
        stats = self.state()["hostPayloadStats"]
        self.assertEqual(
            stats,
            {
                "runCommandTotal": 3,
                "withStepIdx": 2,
                "withoutStepIdx": 1,
                "withCallId": 2,
                "withError": 1,
                "withExitCode": 1,
            },
        )

    def test_legacy_session_without_host_payload_stats_loads_cleanly(self):
        st = self.state()
        st.pop("hostPayloadStats", None)
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual(loaded["hostPayloadStats"], state.DEFAULT_HOST_PAYLOAD_STATS)

    def test_corrupted_host_payload_stats_is_sanitized_and_marks_recovered(self):
        st = self.state()
        st["hostPayloadStats"] = {
            "runCommandTotal": -1,
            "withStepIdx": "bad",
            "withoutStepIdx": 2,
            "extraField": "should-be-dropped",
        }
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertTrue(loaded["stateRecovered"])
        self.assertEqual(
            loaded["hostPayloadStats"],
            {
                "runCommandTotal": 0,
                "withStepIdx": 0,
                "withoutStepIdx": 2,
                "withCallId": 0,
                "withError": 0,
                "withExitCode": 0,
            },
        )


class FourthRoundAuditRegressionTests(QueueCase):
    """第四轮体检定向回归：证据独占认领、系统通知隔离、未执行状态统一、组合防复活、溢出保护与修改计数保持。"""

    def _reset_case(self, tag: str, required: list[str] | None = None) -> None:
        self.cid = f"r4-{tag}"
        self.tp = self.root / f"r4_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            requiredChecks=required if required is not None else ["npm test"],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
        )
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")

    def _planner(self, step: int, cmd: str = "npm test") -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "PLANNER_RESPONSE", "status": "DONE",
              "tool_calls": [{"name": "run_command", "args": {"CommandLine": json.dumps(cmd)}}]}],
        )

    def _final(self, call_id: str, step: int, code: int, cmd: str = "npm test", status: str = "DONE") -> dict:
        return self.event(
            "PostToolUse",
            transcriptPath=str(self.tp),
            toolCall={"name": "run_command", "id": call_id, "args": {"CommandLine": cmd}},
            stepIdx=step,
            status=status,
            exitCode=code,
        )

    def test_A_immediate_pass_step_is_claimed_and_never_reused_by_retry(self):
        """场景 A：第一次已即时结算的日志步号必须登记，后续无步号重跑失败绝不能错认旧通过。"""
        for ids in (True, False):
            with self.subTest(ids=ids):
                self._reset_case(f"a-{ids}")
                self._planner(10)
                self._run("c11", stepIdx=11, exitCode=0)
                self._run("c21")
                self._row(11, 0, "c11" if ids else "")
                self._planner(20)
                self._row(21, 1, "c21" if ids else "")
                stop = self._stop()
                st = self.state()
                self.assertIn(11, st["claimedSteps"])
                self.assertEqual(stop.get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                if ids:
                    self.assertEqual(self.rows()["npm test"], "failed")
                else:
                    self.assertEqual(self.rows()["npm test"], "unknown")

    def test_B_system_message_never_acts_as_command_result(self):
        """场景 B：无关后台任务完成通知 SYSTEM_MESSAGE 不得充当普通命令结果行（无论是否传 stepIdx）。"""
        for interleaved in (False, True):
            with self.subTest(interleaved=interleaved):
                self._reset_case(f"b-{interleaved}")
                self._planner(10, "npm run lint")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 11, "type": "GENERIC", "status": "RUNNING",
                      "content": "Tool is running as a background task with task id: demo/lint\n"}],
                )
                self._run("c11", cmd="npm run lint", stepIdx=11, status="RUNNING")
                self._planner(20, "npm test")
                self._run("c21", cmd="npm test")
                notify = {"type": "SYSTEM_MESSAGE",
                          "content": 'Task id "demo/lint" finished with result:\nCommand exited with code 0.\n'}
                if interleaved:
                    self._append_jsonl(self.tp, [{"step_index": 21, **notify}])
                self._row(22 if interleaved else 21, 1)
                if not interleaved:
                    self._append_jsonl(self.tp, [{"step_index": 22, **notify}])
                stop = self._stop()
                self.assertEqual(stop.get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self.assertEqual(self.rows()["npm run lint"], "passed")
                self.assertEqual(self.rows()["npm test"], "unknown")
        # 纵深防御：即使显式传入指向 SYSTEM_MESSAGE 的 stepIdx，也不得认证通过
        self._reset_case("b-direct-sys")
        self._run("c30", stepIdx=30)
        self._append_jsonl(
            self.tp,
            [{"step_index": 30, "type": "SYSTEM_MESSAGE",
              "content": 'Task id "demo/other" finished with result:\nCommand exited with code 0.\n'}],
        )
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")

    def test_C_late_chain_failure_final_and_log_both_respect_newer_chain_pass(self):
        """场景 C：旧组合检查失败通过显式最终回调或延迟日志到达时，均不得复活已被更新组合通过弹出的占位。"""
        chain = "npm run lint && npm test"
        for final_cb in (False, True):
            with self.subTest(final_cb=final_cb):
                self._reset_case(f"c-{final_cb}", required=["npm run lint", "npm test"])
                self._run("c1", cmd=chain, stepIdx=1, status="RUNNING")
                self._run("c2", cmd=chain, stepIdx=2, exitCode=0)
                if final_cb:
                    self._final("c1", 1, 1, cmd=chain)
                self._row(1, 1, "c1")
                self._row(2, 0, "c2")
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(stop, {})
                self.assertIs(rep["passed"], True)
                self.assertEqual(self.rows(), {"npm run lint": "passed", "npm test": "passed"})
                self.assertEqual(self.state()["consecutiveCmdFailures"], 0)

    def test_D_not_executed_statuses_consistent_across_hook_immediate_and_delayed_log(self):
        """场景 D + 状态对照：全部 7 种未执行状态带 exitCode=0 时，三条路径一致不认证通过且置 pauseRetries。"""
        statuses = ("SKIPPED", "DENIED", "REJECTED", "BLOCKED", "ABORTED", "CANCELLED", "CANCELED")
        for status in statuses:
            for channel in ("hook", "immediate_log", "delayed_log"):
                with self.subTest(status=status, channel=channel):
                    self._reset_case(f"d-{status.lower()}-{channel}")
                    if channel == "hook":
                        self._run("c1", stepIdx=1, status=status, exitCode=0)
                    elif channel == "immediate_log":
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 1, "type": "GENERIC", "status": status, "exitCode": 0, "tool_call_id": "c1"}],
                        )
                        self._run("c1", stepIdx=1)
                    else:
                        self._run("c1", stepIdx=1)
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 1, "type": "GENERIC", "status": status, "exitCode": 0, "tool_call_id": "c1"}],
                        )
                    self._stop()
                    st = self.state()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertIsNot(rep["passed"], True)
                    self.assertTrue(st["pauseRetries"])
                    self.assertEqual(st["consecutiveCmdFailures"], 0)
                    self.assertEqual(st["pendingReconciles"], [])

    def test_E_cross_stop_and_new_revision_isolation(self):
        """场景 E：跨两次 Stop 与新源码版本，旧后台任务结果无论成败都不得污染新版本结论。"""
        for old_code, new_code in ((0, 1), (1, 0)):
            with self.subTest(old_code=old_code, new_code=new_code):
                self._reset_case(f"e-{old_code}-{new_code}")
                self._run("c1", stepIdx=1, status="RUNNING")
                self.assertEqual(self._stop().get("decision"), "continue")
                self._edit("e2")
                self._run("c2", stepIdx=2, exitCode=new_code)
                self._row(1, old_code, "c1")
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertIs(rep["passed"], new_code == 0)
                self.assertEqual(stop.get("decision"), "continue" if new_code else None)

    def test_F_queue_boundary_and_general_overflow_conservatism(self):
        """场景 F：无步号积压 64/65 条不发生错位认领；通用队列溢出时对当前版本被淘汰检查保守置 unknown 并计次。"""
        for n in (64, 65):
            with self.subTest(missing_step_n=n):
                self._reset_case(f"f-missing-{n}")
                for i in range(1, n + 1):
                    self._run(f"c{i}")
                for i in range(1, n + 1):
                    self._planner(i * 2 - 1)
                    self._row(i * 2, int(i == n))
                stop = self._stop()
                st = self.state()
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self.assertEqual(stop.get("decision"), "continue")
                self.assertEqual(st["pendingQueueOverflows"], 1 if n == 65 else 0)

        # 通用溢出 1：当前版本已有通过的 npm test 再次入队后被 64 条其他调用挤出，须保守保持 unknown 且不得放行
        self._reset_case("f-general-overflow", required=["npm test"])
        self._run("c0-pass", cmd="npm test", stepIdx=1, exitCode=0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
        self._run("c0-rerun", cmd="npm test", stepIdx=2)
        for i in range(1, 65):
            self._run(f"other-{i}", cmd="npm run lint", stepIdx=10 + i)
        st = self.state()
        self.assertEqual(st["pendingQueueOverflows"], 1)
        self.assertEqual(self.rows()["npm test"], "unknown")
        # 即使被淘汰的第 2 步日志稍后落盘，也因队列溢出保持保守，需显式重跑才能放行
        self._row(2, 0, "c0-rerun")
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertEqual(self.rows()["npm test"], "unknown")
        # 显式补跑当前版本检查通过后可正常放行
        self._run("c-lint-ok", cmd="npm run lint", stepIdx=80, exitCode=0)
        self._run("c-test-ok", cmd="npm test", stepIdx=81, exitCode=0)
        self.assertEqual(self._stop(), {})
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

        # 通用溢出 2：旧版本队列溢出不卡死新版本正常通过
        self._reset_case("f-old-rev-overflow", required=["npm test"])
        for i in range(1, 66):
            self._run(f"old-{i}", cmd="npm test", stepIdx=i)
        self.assertEqual(self.state()["pendingQueueOverflows"], 1)
        self._edit("e2")
        self._run("c-new", cmd="npm test", stepIdx=200, exitCode=0)
        self.assertEqual(self._stop(), {})
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_G_outcome_replay_preserves_repeated_patches_until_fresh_full_pass(self):
        """场景 G：历史通过记录在重放失败流水时不得清空 repeatedPatches，直至最新完整通过才清零。"""
        for history in (False, True):
            with self.subTest(history=history):
                self._reset_case(f"g-{history}")
                if history:
                    self._run("c0", stepIdx=1, exitCode=0)
                for i in (1, 2):
                    self.event(
                        "PostToolUse",
                        transcriptPath=str(self.tp),
                        toolCall={
                            "name": "edit_file",
                            "id": f"edit-{i}",
                            "args": {"Path": "app.ts", "Target": "x = 0", "Replacement": "x = 1"},
                        },
                    )
                    self._run(f"c{i + 1}", stepIdx=i + 1, exitCode=1)
                stop = self._stop()
                st = self.state()
                self.assertEqual(st["repeatedPatches"], 2)
                self.assertIn("已重复同一修改", stop.get("reason") or "")
                # 当前版本真正通过后应完整清零 repeatedPatches
                self._run("c-pass", stepIdx=99, exitCode=0)
                self.assertEqual(self.state()["repeatedPatches"], 0)

    def test_H_duplicate_post_event_after_failure_is_ignored(self):
        """场景 H：失败最终回调之后再收到重复 DONE/CANCELLED 回调，状态与失败计数保持不变。"""
        for second in ("DONE", "CANCELLED"):
            with self.subTest(second=second):
                self._reset_case(f"h-{second.lower()}")
                self._run("c1", stepIdx=1, status="RUNNING")
                self._final("c1", 1, 1, status="DONE")
                self._final("c1", 1, 0, status=second)
                stop = self._stop()
                st = self.state()
                self.assertEqual(stop.get("decision"), "continue")
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], False)
                self.assertEqual(st["consecutiveCmdFailures"], 1)


class FifthRoundAuditRegressionTests(QueueCase):
    """第五轮体检定向回归：同组合完整通过判定、无 ID 同批区分与版本核对、冲突终态撤销与后台唤醒保护。"""

    def _reset_case(self, tag: str, required: list[str] | None = None) -> None:
        self.cid = f"r5-{tag}"
        self.tp = self.root / f"r5_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            requiredChecks=required if required is not None else ["npm test"],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
        )
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")

    def _tc(self, cmd: str, token: str | None = None) -> dict:
        call: dict = {"name": "run_command", "args": {"CommandLine": cmd}}
        if token is not None:
            call["id"] = token
        return call

    def _pre(self, call: dict, **kw) -> None:
        res = self.event("PreToolUse", transcriptPath=str(self.tp), toolCall=call, **kw)
        self.assertEqual(res.get("decision"), "allow", res)

    def _post(self, call: dict, **kw) -> dict:
        return self.event("PostToolUse", transcriptPath=str(self.tp), toolCall=call, **kw)

    def _planner(self, step: int, *cmds: str) -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "PLANNER_RESPONSE", "status": "DONE",
              "tool_calls": [self._tc(c) for c in cmds]}],
        )

    def test_A_chain_failure_vs_separate_and_full_retry_all_orders(self):
        """A1 + A2：覆盖 fifth.py A 组 4 模式与 host_order.py 全部 8 种时序排列。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        # 1. fifth.py A 组 4 种模式
        for mode in ("sync", "running", "late", "late_then_full_retry"):
            with self.subTest(fifth_a_mode=mode):
                self._reset_case(f"a-{mode}", required=[lint, test])
                c1 = self._tc(chain, "c1")
                self._pre(c1)
                if mode == "sync":
                    self._post(c1, stepIdx=1, exitCode=1)
                elif mode == "running":
                    self._post(c1, stepIdx=1, status="RUNNING")
                self._run("c2", cmd=lint, stepIdx=2, exitCode=0)
                self._run("c3", cmd=test, stepIdx=3, exitCode=0)
                if mode != "sync":
                    self._post(c1, stepIdx=1, exitCode=1)
                if mode == "late_then_full_retry":
                    self._run("c4", cmd=chain, stepIdx=4, exitCode=0)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                expected = (True, None) if mode == "late_then_full_retry" else (False, "continue")
                self.assertEqual((rep["passed"], stop.get("decision")), expected)

        # 2. host_order.py 全部 8 种真实宿主风格（有 ID 与 stepIdx，无 payload exitCode/error）排列
        for full in (False, True):
            for timing in ("on_time", "log_in_order", "before_post", "after_post"):
                with self.subTest(full=full, timing=timing):
                    self._reset_case(f"ho-{full}-{timing}", required=[lint, test])
                    first = self._tc(chain, "c1")
                    self._pre(first)
                    if timing in ("on_time", "log_in_order"):
                        self._row(1, 1, "c1")
                    if timing == "on_time":
                        self._post(first, stepIdx=1)
                    for i, cmd in enumerate([chain] if full else [lint, test], start=2):
                        nxt = self._tc(cmd, f"c{i}")
                        self._pre(nxt)
                        self._row(i, 0, nxt["id"])
                        self._post(nxt, stepIdx=i)
                    if timing != "on_time":
                        if timing == "before_post":
                            self._row(1, 1, "c1")
                        self._post(first, stepIdx=1)
                        if timing == "after_post":
                            self._row(1, 1, "c1")
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    expected = (True, None) if full else (False, "continue")
                    self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_B_same_planner_step_different_commands_without_ids(self):
        """场景 B：无调用 ID 时，同一规划步规划的不同命令不得相互去重，失败必须被捕获。"""
        lint, test = "npm run lint", "npm test"
        for mode in ("ids", "noids", "noids-reverse", "noids-direct"):
            with self.subTest(mode=mode):
                self._reset_case(f"b-{mode}", required=[lint, test])
                self._run("c1", cmd=test, stepIdx=1, exitCode=0)
                self._planner(10, lint, test)
                calls = [self._tc(cmd, f"x{i}" if mode == "ids" else None) for i, cmd in enumerate((lint, test))]
                for call in calls:
                    self._pre(call, stepIdx=10)
                self._row(11, 0)
                self._row(12, 1)
                for i in ((1, 0) if mode == "noids-reverse" else (0, 1)):
                    extra = {"exitCode": i} if mode == "noids-direct" else {}
                    self._post(calls[i], stepIdx=10, **extra)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))

    def test_C_conflicting_terminal_callback_revokes_log_pass(self):
        """场景 C：日志成功先于明确失败或未执行终态回调结算时，必须撤销通过认证（含组合检查对照）。"""
        for term_state, code in (("FAILED", 1), ("CANCELLED", 0), ("SKIPPED", 0)):
            for log_first in (False, True):
                with self.subTest(term_state=term_state, log_first=log_first):
                    self._reset_case(f"c-{term_state.lower()}-{log_first}")
                    self._run("c1", stepIdx=1, status="RUNNING")
                    if log_first:
                        self._row(1, 0, "c1")
                    self._post(self._tc("npm test", "c1"), stepIdx=1, status=term_state, exitCode=code)
                    if not log_first:
                        self._row(1, 0, "c1")
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    st = self.state()
                    self.assertIsNot(rep["passed"], True)
                    if term_state == "FAILED":
                        self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
                        self.assertEqual(st["consecutiveCmdFailures"], 1)
                    else:
                        self.assertIsNone(rep["passed"])
                        self.assertTrue(st["pauseRetries"])
                        self.assertEqual(st["consecutiveCmdFailures"], 0)

        # 组合检查冲突撤销对照：日志先让组合通过写入 chainPasses 与成员 passed，随后终态回调报 FAILED/CANCELLED
        chain = "npm run lint && npm test"
        for term_state, code in (("FAILED", 1), ("CANCELLED", 0)):
            with self.subTest(chain_conflict=term_state):
                self._reset_case(f"c-chain-{term_state.lower()}", required=["npm run lint", "npm test"])
                self._run("c1", cmd=chain, stepIdx=1, status="RUNNING")
                self._row(1, 0, "c1")
                self._post(self._tc(chain, "c1"), stepIdx=1, status=term_state, exitCode=code)
                self._stop()
                st = self.state()
                rep = build_verification_report(self.cid, self.data)
                self.assertIsNot(rep["passed"], True)
                self.assertEqual(st["chainPasses"], {})
                for row in rep["checks"]:
                    self.assertNotEqual(row["status"], "passed")

    def test_D_edit_while_running_without_id_uses_step_watermark(self):
        """场景 D：无调用 ID 的旧测试跨源码修改后才回调，不得认证新版本；修改后新启动的测试正常通过。"""
        for mode in ("with_id", "no_id", "no_id_delayed", "no_id_no_pre", "no_id_after_edit"):
            with self.subTest(mode=mode):
                self._reset_case(f"d-{mode}")
                call = self._tc("npm test", "c1" if mode == "with_id" else None)
                after = mode == "no_id_after_edit"
                if not after:
                    self._planner(10, "npm test")
                    if mode != "no_id_no_pre":
                        self._pre(call, stepIdx=11)
                self._append_jsonl(self.tp, [{"step_index": 20, "type": "GENERIC", "status": "DONE", "content": "Edited app.ts"}])
                self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.root / "app.ts")}}, stepIdx=20)
                if after:
                    self._planner(21, "npm test")
                    self._pre(call, stepIdx=22)
                idx = 22 if after else 11
                if mode == "no_id_delayed":
                    self._post(call, stepIdx=idx)
                    self._row(idx, 0)
                else:
                    self._post(call, stepIdx=idx, exitCode=0)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if after:
                    self.assertEqual((rep["passed"], stop.get("decision")), (True, None))
                else:
                    self.assertIsNot(rep["passed"], True)
                    self.assertEqual(stop.get("decision"), "continue")

    def test_E_background_task_linking_variants(self):
        """场景 E：后台任务仅凭任务 ID 缺乏关联证据时保持 unknown，带调用 ID 或步号时两种日志顺序均通过。"""
        for mode in ("unlinked", "id", "step"):
            for early in (True, False):
                with self.subTest(mode=mode, early=early):
                    self._reset_case(f"e-{mode}-{early}")
                    self._run("c1", status="RUNNING", **({"stepIdx": 1} if mode == "step" else {}))
                    done_row = {"step_index": 2, "type": "SYSTEM_MESSAGE",
                                "content": 'Task id "t1" finished with result:\nCommand exited with code 0.'}
                    run_row = {"step_index": 1, "type": "GENERIC", "status": "RUNNING",
                               "content": "Tool is running as a background task with task id: t1\n"}
                    if mode == "id":
                        run_row["tool_call_id"] = "c1"
                    if early:
                        self._append_jsonl(self.tp, [done_row, run_row])
                    else:
                        self._append_jsonl(self.tp, [run_row, done_row])
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    expected = (None, "continue") if mode == "unlinked" else (True, None)
                    self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_F_system_wakeup_preserves_turn_state_while_explicit_repeat_starts_new_turn(self):
        """后台任务完成经 SYSTEM_MESSAGE 唤醒时不得重置本轮状态；用户真实重复发同文本时应开启新回合。"""
        self._reset_case("f-wakeup")
        # Turn 1：第 1 次失败 + 启动后台测试（步号 6），invocationNum 推进到 3
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
        self._run("c-fail", cmd="pytest -q", stepIdx=2, exitCode=1)
        self._run("c-bg", cmd="npm test", stepIdx=6, status="RUNNING")
        self._append_jsonl(
            self.tp,
            [
                {"step_index": 6, "type": "GENERIC", "status": "RUNNING",
                 "content": "Tool is running as a background task with task id: demo/task-6\n"},
                {"step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                 "content": 'Task id "demo/task-6" finished with result:\nCommand exited with code 0.\n'},
            ],
        )
        # 后台完成唤醒模型：lastUserInput 仍是原用户输入，invocationNum 归 0，initialNumSteps 变为 8
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=8, invocationNum=0, transcriptPath=str(self.tp))
        st = self.state()
        # 单轮源码编辑与历史流水不被洗白，同时后台测试已正常回填通过
        self.assertTrue(st["editedSourceFiles"])
        self.assertEqual(len(st["outcomeLog"]), 2)
        self.assertEqual(self.rows()["npm test"], "passed")

        # 对照：用户真实重复发送同一句话（尾部落盘 USER_EXPLICIT），必须识别为新一轮并重置单轮编辑列表
        self._append_jsonl(
            self.tp,
            [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}],
        )
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=10, invocationNum=0, transcriptPath=str(self.tp))
        self.assertEqual(self.state()["editedSourceFiles"], [])

    def test_G_chain_passes_and_settled_calls_sanitization(self):
        """新增持久化字段 chainPasses 与 settledCalls 兼容旧会话并在损坏时净化降级。"""
        self._reset_case("g-sanitize")
        st = self.state()
        st.pop("chainPasses", None)
        st.pop("settledCalls", None)
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual(loaded["chainPasses"], {})
        self.assertEqual(loaded["settledCalls"], {})

        # 注入非法字段触发净化与 stateRecovered
        loaded["chainPasses"] = {"k1": {"rev": "bad", "seq": 1}}
        loaded["settledCalls"] = {"e1": {"rev": 1, "seq": 1, "ok": "yes"}}
        path.write_text(json.dumps(loaded), encoding="utf-8")
        repaired = state.load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["chainPasses"], {})
        self.assertEqual(repaired["settledCalls"], {})


class _AuditRegressionBase(QueueCase):
    """第六、七轮体检回归测试共用夹具。"""

    def _reset_case(self, tag: str, required: list[str] | None = None) -> None:
        self.cid = f"r6-{tag}"
        self.tp = self.root / f"r6_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            requiredChecks=required if required is not None else ["npm test"],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
        )
        self._append_jsonl(
            self.tp,
            [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}],
        )
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")

    def _tc(self, cmd: str | None, token: str | None = None) -> dict:
        call: dict = {"name": "run_command"}
        if cmd is not None:
            call["args"] = {"CommandLine": cmd}
        if token is not None:
            call["id"] = token
        return call

    def _pre(self, call: dict, **kw) -> None:
        res = self.event("PreToolUse", transcriptPath=str(self.tp), toolCall=call, **kw)
        self.assertEqual(res.get("decision"), "allow", res)

    def _post(self, call: dict, **kw) -> dict:
        return self.event("PostToolUse", transcriptPath=str(self.tp), toolCall=call, **kw)


class SixthRoundAuditRegressionTests(_AuditRegressionBase):
    """第六轮体检定向回归：完整执行范围组合键、显式用户输入步号唤醒、开放未确认调用、无参冲突撤销、失败恢复与容量/同批边界。"""

    def test_A_missing_initial_status_stays_open_for_terminal_callback(self):
        """场景 A：首次 PostToolUse 缺少 status/exitCode/日志时保持调用开放，后续明确 FAILED/SKIPPED 必须生效。"""
        for first in ("RUNNING", "absent"):
            for term_state in ("FAILED", "SKIPPED"):
                for timing in ("log_first", "log_last", "no_log"):
                    with self.subTest(first=first, term_state=term_state, timing=timing):
                        self._reset_case(f"a-{first}-{term_state}-{timing}")
                        extra = {"status": first} if first != "absent" else {}
                        self._run("c1", stepIdx=1, **extra)
                        if timing == "log_first":
                            self._row(1, 0, "c1")
                        self._post(self._tc("npm test", "c1"), stepIdx=1, status=term_state)
                        if timing == "log_last":
                            self._row(1, 0, "c1")
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        st = self.state()
                        if term_state == "FAILED":
                            self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
                            self.assertEqual(st["consecutiveCmdFailures"], 1)
                        else:
                            self.assertEqual((rep["passed"], st["pauseRetries"], len(st["pendingReconciles"])), (None, True, 0))

    def test_B_cancelled_chain_retry_restores_prior_chain_failure(self):
        """场景 B：组合先失败，重跑的成功日志被撤销（CANCELLED/FAILED）后，必须恢复原组合失败阻止单项放行。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        for outcome in ("CANCELLED", "FAILED"):
            for log_first in (False, True):
                for full in (False, True):
                    with self.subTest(outcome=outcome, log_first=log_first, full=full):
                        self._reset_case(f"b-{outcome}-{log_first}-{full}", required=[lint, test])
                        self._run("c1", cmd=chain, stepIdx=1, exitCode=1)
                        self._run("c2", cmd=chain, stepIdx=2, status="RUNNING")
                        if log_first:
                            self._row(2, 0, "c2")
                        self._post(self._tc(chain, "c2"), stepIdx=2, status=outcome)
                        if not log_first:
                            self._row(2, 0, "c2")
                        if full:
                            self._run("c3", cmd=chain, stepIdx=3, exitCode=0)
                        else:
                            self._run("c3", cmd=lint, stepIdx=3, exitCode=0)
                            self._run("c4", cmd=test, stepIdx=4, exitCode=0)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertIs(rep["passed"], full)
                        self.assertEqual(stop.get("decision"), None if full else "continue")

    def test_C_wakeup_step_detection_all_schedules_and_permutations(self):
        """场景 C：按显式用户输入步号判断新回合，覆盖倒序落盘、显式重复后紧跟系统通知、延迟显式输入及多排列。"""
        for outcome in ("success", "failure"):
            for schedule in ("ordered", "inverted", "explicit", "explicit_then_notice", "delayed_explicit"):
                with self.subTest(outcome=outcome, schedule=schedule):
                    self._reset_case(f"c-{outcome}-{schedule}")
                    self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
                    self._run("c1", stepIdx=6, status="RUNNING")
                    run_row = {"step_index": 6, "type": "GENERIC", "status": "RUNNING",
                               "content": "Tool is running as a background task with task id: task6\n"}
                    done_row = {"step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                                "content": f'Task id "task6" finished with result:\nCommand exited with code {int(outcome == "failure")}.\n'}
                    explicit_row = {"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}
                    if schedule == "inverted":
                        self._append_jsonl(self.tp, [done_row, run_row])
                    else:
                        self._append_jsonl(self.tp, [run_row, done_row])
                    if schedule in ("explicit", "explicit_then_notice"):
                        self._append_jsonl(self.tp, [explicit_row])
                    if schedule == "explicit_then_notice":
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 11, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                              "content": 'Task id "other" finished with result:\nCommand exited with code 0.\n'}],
                        )
                    steps = {"explicit": 10, "explicit_then_notice": 11, "delayed_explicit": 10}.get(schedule, 8)
                    self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=steps, invocationNum=0, transcriptPath=str(self.tp))
                    if schedule == "delayed_explicit":
                        self._append_jsonl(self.tp, [explicit_row])
                        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=11, invocationNum=1, transcriptPath=str(self.tp))
                    st = self.state()
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    if schedule in ("ordered", "inverted"):
                        expected = (True, None) if outcome == "success" else (False, "continue")
                        self.assertEqual((bool(st["editedSourceFiles"]), len(st["outcomeLog"]), (rep["passed"], stop.get("decision"))),
                                         (True, 1, expected))
                    else:
                        self.assertFalse(st["editedSourceFiles"])

        # 额外排列：独立通知、RUNNING、完成通知与显式输入任意顺序写入，结果始终仅取决于是否出现更新的显式 USER_INPUT 步号
        from itertools import permutations  # noqa: PLC0415

        rows_base = [
            {"step_index": 6, "type": "GENERIC", "status": "RUNNING",
             "content": "Tool is running as a background task with task id: task6\n"},
            {"step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
             "content": 'Task id "task6" finished with result:\nCommand exited with code 1.\n'},
            {"step_index": 9, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
             "content": 'Task id "other" finished with result:\nCommand exited with code 0.\n'},
        ]
        for idx, perm in enumerate(permutations(rows_base)):
            for with_explicit in (False, True):
                with self.subTest(perm=idx, with_explicit=with_explicit):
                    self._reset_case(f"c-perm-{idx}-{with_explicit}")
                    self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=2, transcriptPath=str(self.tp))
                    self._run("c1", stepIdx=6, status="RUNNING")
                    batch = list(perm)
                    if with_explicit:
                        batch.insert(idx % (len(batch) + 1),
                                     {"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"})
                    self._append_jsonl(self.tp, batch)
                    self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=10, invocationNum=0, transcriptPath=str(self.tp))
                    st = self.state()
                    stop = self._stop()
                    if with_explicit:
                        self.assertFalse(st["editedSourceFiles"])
                    else:
                        self.assertTrue(st["editedSourceFiles"])
                        self.assertEqual(stop.get("decision"), "continue")

    def test_D_terminal_conflict_without_args_uses_settled_metadata(self):
        """场景 D：终态冲突回调省略 toolCall.args 时，按 settledCalls 已存脱敏检查键撤销并改判（含组合对照）。"""
        for outcome in ("FAILED", "SKIPPED"):
            for omit_args in (False, True):
                with self.subTest(outcome=outcome, omit_args=omit_args):
                    self._reset_case(f"d-{outcome}-{omit_args}")
                    self._run("c1", stepIdx=1, status="RUNNING")
                    self._row(1, 0, "c1")
                    self._post(self._tc(None if omit_args else "npm test", "c1"), stepIdx=1, status=outcome)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    st = self.state()
                    self.assertIsNot(rep["passed"], True)
                    if outcome == "FAILED":
                        self.assertEqual((rep["passed"], stop.get("decision"), st["consecutiveCmdFailures"]), (False, "continue", 1))
                    else:
                        self.assertEqual((rep["passed"], st["pauseRetries"], st["consecutiveCmdFailures"]), (None, True, 0))

        # 组合检查省略 args 冲突撤销对照
        chain = "npm run lint && npm test"
        self._reset_case("d-chain-no-args", required=["npm run lint", "npm test"])
        self._run("c1", cmd=chain, stepIdx=1, status="RUNNING")
        self._row(1, 0, "c1")
        self._post(self._tc(None, "c1"), stepIdx=1, status="FAILED")
        stop = self._stop()
        rep = build_verification_report(self.cid, self.data)
        self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
        self.assertEqual(self.state()["chainPasses"], {})

    def test_E_same_planner_step_as_edit_is_conservative_without_id(self):
        """场景 E：无调用 ID 且无预登记的测试回调与编辑共享同一规划步号时，保守归旧版本不认证新版本。"""
        for mode in ("id_pre", "no_id_pre", "no_step_pre", "no_pre", "post_later"):
            with self.subTest(mode=mode):
                self._reset_case(f"e-{mode}")
                call = self._tc("npm test", "c1" if mode == "id_pre" else None)
                edit = {"name": "edit_file", "id": "e2", "args": {"Path": str(self.root / "app.ts")}}
                start = 21 if mode == "post_later" else 10
                if mode != "post_later":
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 10, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [call, edit]}],
                    )
                    if mode != "no_pre":
                        self._pre(call, **({} if mode == "no_step_pre" else {"stepIdx": 10}))
                self._post(edit, stepIdx=10)
                if mode == "post_later":
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 21, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [call]}],
                    )
                self._row(start + 1, 0)
                self._post(call, stepIdx=start)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode == "post_later":
                    self.assertEqual((rep["passed"], stop.get("decision")), (True, None))
                else:
                    self.assertIsNot(rep["passed"], True)
                    self.assertEqual(stop.get("decision"), "continue")

    def test_F_complete_execution_scope_isolates_working_dirs_and_extra_subcommands(self):
        """场景 F：组合检查按完整规范化执行范围区分，cd 不同目录或删改非检查子命令不得覆盖原范围失败。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        # 1. 多目录项目隔离：alpha 失败，beta 成功仍阻塞；alpha 原范围重跑仅消除 alpha 失败，
        #    子目录通过不冒充根目录 requiredChecks，补跑根目录后才整体验收通过
        self._reset_case("f-alpha-beta", required=[lint, test])
        self._run("c1", cmd=f"cd alpha && {chain}", stepIdx=1, exitCode=1)
        self._run("c2", cmd=f"cd beta && {chain}", stepIdx=2, exitCode=0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], False)
        self._run("c3", cmd=f"cd alpha && {chain}", stepIdx=3, exitCode=0)
        rep_sub = build_verification_report(self.cid, self.data)
        self.assertIsNone(rep_sub["passed"])
        self.assertFalse(any(row["status"] == "failed" for row in rep_sub["checks"]))
        self.assertEqual(self._stop().get("decision"), "continue")
        self._run("c4", cmd=chain, stepIdx=4, exitCode=0)
        self.assertEqual(self._stop(), {})
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

        # 2. chains.py 全部 14 个混合子命令组合对照
        cases = [
            (f"{chain} && git diff --check", chain, False),
            (f"git diff --check && {chain}", chain, False),
            (f"{chain} && git diff --check", f"{chain} && git diff --check", True),
            (f"{chain} && git diff --check", f"{chain} && git diff --exit-code", False),
            (f"{chain} && pytest", chain, False),
            (f"{chain} 2>&1", chain, True),
            (f"{test} && git diff --check", test, False),
        ]
        for timing in ("sync", "deferred"):
            for idx, (orig, retry, expect_ok) in enumerate(cases):
                with self.subTest(timing=timing, orig=orig, retry=retry):
                    self._reset_case(f"f-{timing}-{idx}", required=[lint, test] if lint in orig else [test])
                    c1 = self._tc(orig, "c1")
                    self._pre(c1)
                    self._row(1, 1)
                    if timing == "sync":
                        self._post(c1, stepIdx=1)
                    c2 = self._tc(retry, "c2")
                    self._pre(c2)
                    self._row(2, 0)
                    self._post(c2, stepIdx=2)
                    if timing == "deferred":
                        self._post(c1, stepIdx=1)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    expected = (True, None) if expect_ok else (False, "continue")
                    self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_G_chain_passes_preserves_in_flight_combinations_past_capacity(self):
        """场景 G：超过 32 / 64 种不同成功组合后，仍在待对账队列中的旧组合通过记录不得被淘汰。"""
        from itertools import permutations  # noqa: PLC0415

        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        pairs = list(permutations([f"pytest case_{i}.py" for i in range(9)], 2))
        for count in (31, 32, 33, 66):
            with self.subTest(count=count):
                self._reset_case(f"g-{count}", required=[lint, test])
                self._run("c1", cmd=chain, stepIdx=1, status="RUNNING")
                self._run("c2", cmd=chain, stepIdx=2, exitCode=0)
                for i, pair in enumerate(pairs[: count - 1], 3):
                    self._run(f"c{i}", cmd=" && ".join(pair), stepIdx=i, exitCode=0)
                self._row(1, 1, "c1")
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual((rep["passed"], stop.get("decision")), (True, None))

    def test_H_new_fields_sanitization_last_user_input_step_and_revision_edit_steps(self):
        """新增字段 lastUserInputStep、revisionEditSteps 与扩展 settledCalls 兼容旧会话并在损坏时净化。"""
        self._reset_case("h-sanitize")
        st = self.state()
        st.pop("lastUserInputStep", None)
        st.pop("revisionEditSteps", None)
        st["settledCalls"] = {"old_ev": {"rev": 1, "seq": 1, "ok": True}}
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertIsNone(loaded["lastUserInputStep"])
        self.assertEqual(loaded["revisionEditSteps"], {})
        self.assertEqual(loaded["settledCalls"]["old_ev"], {"rev": 1, "seq": 1, "ok": True, "key": "", "label": "", "members": []})

        loaded["lastUserInputStep"] = "bad"
        loaded["revisionEditSteps"] = {"1": "bad", "not_int": 2}
        loaded["settledCalls"] = {"e1": {"rev": 1, "seq": 1, "ok": True, "key": 123, "members": [1], "label": None}}
        path.write_text(json.dumps(loaded), encoding="utf-8")
        repaired = state.load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertIsNone(repaired["lastUserInputStep"])
        self.assertEqual(repaired["revisionEditSteps"], {})
        self.assertEqual(repaired["settledCalls"]["e1"], {"rev": 1, "seq": 1, "ok": True, "key": "", "label": "", "members": []})

    def test_I_lock_safe_allows_safe_cd_prefix_and_preserves_breaker(self):
        """常规 cd 前置段在只读/熔断锁内放行验证命令且不误解熔断，异常参数、写操作与敏感目录仍拦截。"""
        for cmd in ("cd", "cd alpha", "cd -", "cd -P alpha", "cd -- -dir", "cd alpha && git status"):
            self.assertTrue(is_readonly_shell_command(cmd), cmd)
            self.assertTrue(is_lock_safe_command(cmd, {}), cmd)

        # cd + 测试验证命令：锁内放行，但不是纯只读命令（失败仍需计入连续失败/熔断）
        for cmd in ("cd alpha && npm test", "cd beta && npm run lint && npm test 2>&1"):
            self.assertTrue(is_lock_safe_command(cmd, {}), cmd)
            self.assertFalse(is_readonly_shell_command(cmd), cmd)

        # 异常选项、多余参数、写操作、命令替换与写重定向均拒绝
        for bad in (
            "cd -x alpha && npm test",
            "cd a b && npm test",
            "cd alpha -P && npm test",
            "cd alpha && rm -rf build",
            "cd alpha && ruff check --fix",
            "cd $(touch x) && npm test",
            "cd alpha > out.txt && npm test",
        ):
            self.assertFalse(is_lock_safe_command(bad, {}), bad)

        # 隐私敏感路径守卫仍优先拦截
        self._reset_case("i-cd-breaker")
        denied = process_hook_event(
            dict(
                hookEventName="PreToolUse",
                conversationId=self.cid,
                cwd=str(self.root),
                transcriptPath=str(self.tp),
                toolCall=self._tc("cd ~/.ssh && ls", "c-ssh"),
            ),
            self.data,
        )
        self.assertEqual(denied.get("decision"), "deny")

        # 连续失败触发熔断后，执行 cd beta && npm test 不得误弹写确认或意外解除熔断
        for i in range(1, 4):
            self._run(f"f{i}", cmd="cd alpha && npm test", stepIdx=i, exitCode=1)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.state()["consecutiveCmdFailures"], 3)

        retry = self._tc("cd beta && npm test", "f4")
        self._pre(retry)
        self.assertEqual(self.state()["pendingBreakerUnlockCallIds"], [])
        self._post(retry, stepIdx=4, exitCode=1)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self.assertEqual(self.state()["consecutiveCmdFailures"], 4)


class SeventhRoundAuditRegressionTests(_AuditRegressionBase):
    """第七轮体检回归：执行目录隔离、用户行迟落盘、普通命令不占表、无参终态、跨回合撤销快照与启动容量保护。"""

    def _logged(self, idx: int, cmd: str, code: int, *, late: bool = False, cwd: str | None = None, args_extra: dict | None = None) -> None:
        tc = self._tc(cmd, f"c{idx}")
        if args_extra:
            tc["args"].update(args_extra)
        run_cwd = cwd or str(self.workspace)
        pre = process_hook_event(
            dict(hookEventName="PreToolUse", conversationId=self.cid, cwd=run_cwd, transcriptPath=str(self.tp), toolCall=tc),
            self.data,
        )
        self.assertEqual(pre.get("decision"), "allow", pre)
        if not late:
            self._row(idx, code)
        process_hook_event(
            dict(hookEventName="PostToolUse", conversationId=self.cid, cwd=run_cwd, transcriptPath=str(self.tp), toolCall=tc, stepIdx=idx),
            self.data,
        )
        if late:
            self._row(idx, code)

    def test_A_root_child_and_cwd_scope_isolation(self):
        """场景 A：根目录与子目录（cd / cwd / toolCall.args.Cwd / 不透明目录）同名测试严格隔离，子目录不代替根目录必需检查。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        cases = (
            (test, f"cd beta && {test}", False),
            (test, f"cd beta && {chain}", False),
            (f"cd alpha && {test}", f"cd beta && {test}", False),
            (f"cd alpha && {test}", test, False),
            (test, f"cd ~ && {test}", False),
            (test, f"cd - && {test}", False),
            (test, f"cd . && {test}", True),
            (test, f"cd beta && cd .. && {test}", True),
            (test, f"pushd beta && popd && {test}", True),
            (test, chain, True),
            (test, test, True),
        )
        for case_idx, (first, second, expect_ok) in enumerate(cases):
            for late in (False, True):
                with self.subTest(first=first, second=second, late=late):
                    self._reset_case(f"r7-a-cd-{case_idx}-{late}")
                    self._logged(1, first, 1)
                    self._logged(2, second, 0, late=late)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    expected = (True, None) if expect_ok else (False, "continue")
                    self.assertEqual((rep["passed"], stop.get("decision")), expected)

        # 切换 Hook cwd 与 toolCall.args.Cwd 同样隔离根目录失败
        for switch_mode in ("hook_cwd", "args_cwd"):
            with self.subTest(switch_mode=switch_mode):
                self._reset_case(f"r7-a-{switch_mode}")
                self._logged(1, test, 1)
                if switch_mode == "hook_cwd":
                    self._logged(2, test, 0, cwd=str(self.workspace / "beta"))
                else:
                    self._logged(2, test, 0, args_extra={"Cwd": str(self.workspace / "beta")})
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
                # 验证会话中未明文落盘原始目录路径
                self.assertNotIn(str(self.workspace), json.dumps(self.state()))

        # 根目录必需检查从未执行时，仅子目录通过不能放行交付门禁
        self._reset_case("r7-a-req-root")
        self._logged(1, f"cd beta && {test}", 0)
        stop = self._stop()
        rep = build_verification_report(self.cid, self.data)
        self.assertEqual((rep["passed"], stop.get("decision")), (None, "continue"))

    def test_B_delayed_user_row_catchup_without_double_reset(self):
        """场景 B：新输入文本触发回合切换但 USER_INPUT 日志晚落盘时，后续同回合调用只补齐步号不二次清空状态。"""
        for late in (False, True):
            for result in ("missing", "failure", "success"):
                with self.subTest(late=late, result=result):
                    self._reset_case(f"r7-b-{late}-{result}")
                    process_hook_event(
                        dict(
                            hookEventName="PreInvocation",
                            conversationId=self.cid,
                            cwd=str(self.workspace),
                            transcriptPath=str(self.tp),
                            lastUserInput="修复接口",
                            invocationNum=3,
                            initialNumSteps=0,
                        ),
                        self.data,
                    )
                    text = "修正登录参数"
                    if not late:
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": text}],
                        )
                    process_hook_event(
                        dict(
                            hookEventName="PreInvocation",
                            conversationId=self.cid,
                            cwd=str(self.workspace),
                            transcriptPath=str(self.tp),
                            lastUserInput=text,
                            initialNumSteps=10,
                            invocationNum=0,
                        ),
                        self.data,
                    )
                    self.assertEqual(self.state()["userRowPending"], late)
                    if late:
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": text}],
                        )
                    self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}})
                    if result != "missing":
                        self._logged(11, "npm test", int(result == "failure"))
                    process_hook_event(
                        dict(
                            hookEventName="PreInvocation",
                            conversationId=self.cid,
                            cwd=str(self.workspace),
                            transcriptPath=str(self.tp),
                            lastUserInput=text,
                            initialNumSteps=12,
                            invocationNum=1,
                        ),
                        self.data,
                    )
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    st = self.state()
                    expected = {"missing": (None, "continue"), "failure": (False, "continue"), "success": (True, None)}[result]
                    self.assertEqual((rep["passed"], stop.get("decision")), expected)
                    self.assertTrue(st["turnSourceEdited"])
                    self.assertFalse(st["userRowPending"])
                    self.assertEqual(st["lastUserInputStep"], 10)
                    if result == "failure":
                        self.assertEqual(st["consecutiveCmdFailures"], 1)

        # 反向保护：即便 userRowPending 为 True，用户再次显式重发同文案（invocationNum=0 且无系统通知）仍开启新回合
        self._reset_case("r7-b-real-repeat")
        process_hook_event(
            dict(
                hookEventName="PreInvocation",
                conversationId=self.cid,
                cwd=str(self.workspace),
                transcriptPath=str(self.tp),
                lastUserInput="重新构建",
                initialNumSteps=5,
                invocationNum=0,
            ),
            self.data,
        )
        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}})
        self.assertTrue(self.state()["turnSourceEdited"])
        self._append_jsonl(
            self.tp,
            [{"step_index": 8, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "重新构建"}],
        )
        process_hook_event(
            dict(
                hookEventName="PreInvocation",
                conversationId=self.cid,
                cwd=str(self.workspace),
                transcriptPath=str(self.tp),
                lastUserInput="重新构建",
                initialNumSteps=8,
                invocationNum=0,
            ),
            self.data,
        )
        self.assertFalse(self.state()["turnSourceEdited"])
        self.assertFalse(self.state()["userRowPending"])

    def test_C_no_args_failure_settles_before_or_without_log(self):
        """场景 C：无参数明确失败终态按已登记目标结算并清队列，后到成功日志不得翻盘；无参数成功绝不直接认证。"""
        for first in ("absent", "RUNNING"):
            for mode in ("with_args", "no_args"):
                for log in ("before", "after", "never"):
                    with self.subTest(first=first, mode=mode, log=log):
                        self._reset_case(f"r7-c-{first}-{mode}-{log}")
                        kw = {"status": first} if first != "absent" else {}
                        self._run("c1", stepIdx=1, **kw)
                        if log == "before":
                            self._row(1, 0, "c1")
                        term = self._tc("npm test", "c1")
                        if mode == "no_args":
                            term.pop("args")
                        self._post(term, stepIdx=1, status="FAILED", exitCode=1)
                        if log == "after":
                            self._row(1, 0, "c1")
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
                        self.assertEqual(len(self.state()["pendingReconciles"]), 0)

        # 无参数成功终态不得绕过日志直接认证通过
        self._reset_case("r7-c-no-args-pass")
        self._run("c1", stepIdx=1, status="RUNNING")
        self._post({"id": "c1", "name": "run_command"}, stepIdx=1, status="DONE")
        rep = build_verification_report(self.cid, self.data)
        self.assertIsNot(rep["passed"], True)

    def test_D_cross_turn_cancelled_chain_restores_prior_failure(self):
        """场景 D：跨回合清空 outcomeLog 后取消组合重跑，仍按 settledCalls.prior 恢复原组合失败。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        cmd = f"cd alpha && {chain}"
        for cross in (False, True):
            for log_first in (False, True):
                for retry in ("alpha", "beta"):
                    with self.subTest(cross=cross, log_first=log_first, retry=retry):
                        self._reset_case(f"r7-d-{cross}-{log_first}-{retry}", required=[lint, test])
                        self._logged(1, cmd, 1)
                        if cross:
                            self._append_jsonl(
                                self.tp,
                                [{"step_index": 2, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "重新运行检查"}],
                            )
                            process_hook_event(
                                dict(
                                    hookEventName="PreInvocation",
                                    conversationId=self.cid,
                                    cwd=str(self.workspace),
                                    transcriptPath=str(self.tp),
                                    lastUserInput="重新运行检查",
                                    initialNumSteps=2,
                                    invocationNum=0,
                                ),
                                self.data,
                            )
                        self._run("c3", cmd=cmd, stepIdx=3, status="RUNNING")
                        if log_first:
                            self._row(3, 0, "c3")
                        self._post({"id": "c3", "name": "run_command"}, stepIdx=3, status="CANCELLED")
                        if not log_first:
                            self._row(3, 0, "c3")
                        self._logged(4, f"cd {retry} && {chain}", 0)
                        rep = build_verification_report(self.cid, self.data)
                        if retry == "beta":
                            self.assertIs(rep["passed"], False)
                        else:
                            # alpha 失败已消除，但根目录 required=[lint, test] 未执行故为 None；补跑根目录后通过
                            self.assertIsNone(rep["passed"])
                            self.assertFalse(any(r["status"] == "failed" for r in rep["checks"]))
                            self._logged(5, chain, 0)
                            self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_E_single_cancel_restores_prior_failure_and_keeps_newer_pass(self):
        """场景 E：单项取消后恢复先前失败而不被自身 unknown 挡住，且不覆盖真正更晚的通过记录。"""
        for terminal in ("CANCELLED", "SKIPPED"):
            for log_first in (False, True):
                with self.subTest(terminal=terminal, log_first=log_first):
                    self._reset_case(f"r7-e-{terminal}-{log_first}")
                    self._logged(1, "npm test", 1)
                    self._run("c2", stepIdx=2, status="RUNNING")
                    if log_first:
                        self._row(2, 0, "c2")
                    self._post(self._tc("npm test", "c2"), stepIdx=2, status=terminal)
                    if not log_first:
                        self._row(2, 0, "c2")
                    rep = build_verification_report(self.cid, self.data)
                    self.assertIs(rep["passed"], False)
                    self.assertEqual(rep["checks"][0]["status"], "failed")

        # 反向保护：更新的 c3 已通过，c2 迟到 CANCELLED 不得把 c3 降回旧失败
        self._reset_case("r7-e-keep-newer")
        self._logged(1, "npm test", 1)
        self._run("c2", stepIdx=2, status="RUNNING")
        self._row(2, 0, "c2")
        self._logged(3, "npm test", 0)
        self._post(self._tc("npm test", "c2"), stepIdx=2, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], True)

    def test_F_ordinary_reads_do_not_evict_open_tests_and_overflow_fails_closed(self):
        """场景 F：普通命令延迟日志不占用调用身份表；极端测试溢出被淘汰时保守不认证新源码版本。"""
        from core.redaction import fingerprint  # noqa: PLC0415

        for early in ("pre_only", "running"):
            for count, delay in ((127, True), (128, True), (128, False)):
                with self.subTest(early=early, count=count, delay=delay):
                    self._reset_case(f"r7-f-{early}-{count}-{delay}")
                    first = self._tc("npm test", "c1")
                    self._pre(first)
                    if early == "running":
                        self._post(first, stepIdx=1, status="RUNNING")
                    self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                    for i in range(3, 3 + count):
                        self._logged(i, "pwd", 0, late=delay)
                    self._post(first, stepIdx=1)
                    self._row(1, 0, "c1")
                    self._stop()
                    self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

        # 极端压力：135 个真实并发测试触发调用表 128 上限淘汰，旧测试被淘汰后返回也不得认证新版本
        self._reset_case("r7-f-real-overflow")
        first = self._tc("npm test", "c_old")
        self._pre(first)
        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
        for i in range(135):
            self._pre(self._tc(f"pytest case_{i}.py", f"c_fill_{i}"))
        st = self.state()
        self.assertGreater(st["callsOverflows"], 0)
        self.assertIn(fingerprint("c_old"), st["evictedCalls"])
        self._post(first, stepIdx=1, status="DONE", exitCode=0)
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_G_chain_passes_protects_pre_only_in_flight_combinations(self):
        """场景 G：仅完成 PreToolUse 登记的在途组合在第 65 种组合入表时同样受保护不被淘汰。"""
        from itertools import permutations  # noqa: PLC0415

        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        pairs = list(permutations([f"pytest case_{i}.py" for i in range(9)], 2))
        for count in (64, 65):
            for running in (True, False):
                with self.subTest(count=count, running=running):
                    self._reset_case(f"r7-g-{count}-{running}", required=[lint, test])
                    first = self._tc(chain, "c1")
                    self._pre(first)
                    if running:
                        self._post(first, stepIdx=1, status="RUNNING")
                    self._logged(2, chain, 0)
                    for i, pair in enumerate(pairs[: count - 1], 3):
                        self._logged(i, " && ".join(pair), 0)
                    self._row(1, 1, "c1")
                    self._post(first, stepIdx=1)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual((rep["passed"], stop.get("decision")), (True, None))

    def test_H_round7_new_fields_compatibility_and_sanitization(self):
        """第七轮新增字段向后兼容旧会话，损坏时净化并标记 stateRecovered。"""
        self._reset_case("r7-h-sanitize")
        st = self.state()
        for key in ("scopeAnchor", "userRowPending", "evictedCalls", "callsOverflows"):
            st.pop(key, None)
        st["calls"] = {"old_c": {"rev": 1, "seq": 1}}
        st["settledCalls"] = {"old_s": {"rev": 1, "seq": 1, "ok": True, "key": "k1", "label": "npm test", "members": []}}
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual(loaded["scopeAnchor"], "")
        self.assertFalse(loaded["userRowPending"])
        self.assertEqual(loaded["evictedCalls"], [])
        self.assertEqual(loaded["callsOverflows"], 0)
        self.assertEqual(loaded["calls"]["old_c"], {"rev": 1, "seq": 1})

        loaded["scopeAnchor"] = "bad anchor with spaces"
        loaded["userRowPending"] = "yes"
        loaded["evictedCalls"] = ["ok_id", 123]
        loaded["callsOverflows"] = -5
        loaded["calls"] = {"c1": {"rev": 1, "seq": 2, "ckey": 99, "mkeys": [1], "label": None}}
        loaded["settledCalls"] = {
            "s1": {
                "rev": 1, "seq": 2, "ok": True, "key": "k1", "label": "npm test", "members": [],
                "prior": {"p1": {"rev": "bad"}, "p2": {"rev": 1, "seq": 1, "status": "failed", "exitCode": 1, "name": "npm test"}},
                "priorChainPass": {"rev": "bad"},
            }
        }
        path.write_text(json.dumps(loaded), encoding="utf-8")
        repaired = state.load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["scopeAnchor"], "")
        self.assertFalse(repaired["userRowPending"])
        self.assertEqual(repaired["evictedCalls"], ["ok_id"])
        self.assertEqual(repaired["callsOverflows"], 0)
        self.assertEqual(repaired["calls"]["c1"], {"rev": 1, "seq": 2})
        self.assertEqual(list(repaired["settledCalls"]["s1"]["prior"].keys()), ["p2"])
        self.assertNotIn("priorChainPass", repaired["settledCalls"]["s1"])

    def test_I_late_prior_revision_failure_still_blocks_until_rerun(self):
        """随机压测 seed=487 回归：旧版本启动的组合失败若延迟到新版本才回调，仍须保留旧版本 stale 失败阻塞。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        self._reset_case("r7-i-late-old-fail", required=[lint, test])
        old_tc = self._tc(f"cd . && {chain}", "c_r1")
        self._pre(old_tc)
        # 源码修改切到 r2，在 r2 上仅跑通裸组合
        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
        self._logged(3, chain, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
        # 随后 r1 的旧组合失败晚到（回调+日志均晚于 r2）
        self._row(1, 1, "c_r1")
        self._post(old_tc, stepIdx=1)
        rep = build_verification_report(self.cid, self.data)
        self.assertIsNone(rep["passed"])
        self.assertTrue(any(r["status"] == "stale" and r["priorFailure"] and r["blocking"] for r in rep["checks"]))
        self.assertEqual(self._stop().get("decision"), "continue")
        # 在 r2 重跑原范围组合通过后解除阻塞
        self._logged(4, f"cd . && {chain}", 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
        self.assertEqual(self._stop(), {})


class EighthRoundAuditRegressionTests(_AuditRegressionBase):
    """第八轮体检回归：跨三版本延迟失败、跨版本倒序、双撤销级联同步、跨版本取消恢复、启动目录锁定、目录栈 -n、同文案晚落盘与极端溢出。"""

    def _logged(self, idx: int, cmd: str, code: int, *, late: bool = False, cwd: str | None = None) -> None:
        tc = self._tc(cmd, f"c{idx}")
        run_cwd = cwd or str(self.workspace)
        pre = process_hook_event(
            dict(hookEventName="PreToolUse", conversationId=self.cid, cwd=run_cwd, transcriptPath=str(self.tp), toolCall=tc),
            self.data,
        )
        self.assertEqual(pre.get("decision"), "allow", pre)
        if not late:
            self._row(idx, code, f"c{idx}")
        process_hook_event(
            dict(hookEventName="PostToolUse", conversationId=self.cid, cwd=run_cwd, transcriptPath=str(self.tp), toolCall=tc, stepIdx=idx),
            self.data,
        )
        if late:
            self._row(idx, code, f"c{idx}")

    def test_A_launch_scope_locked_and_anchor_stable_across_post_changes(self):
        """场景 A：启动锁定的子目录身份与工作区锚点不受 PostToolUse 省略 Cwd、切换 cwd 或交换 workspacePaths 影响。"""
        child = self.workspace / "beta"
        child.mkdir(exist_ok=True)
        for mode in ("retain_cwd_arg", "omit_cwd_arg", "post_cwd_changed", "root_order_stable", "root_order_swapped"):
            for late in (False, True):
                with self.subTest(mode=mode, late=late):
                    self._reset_case(f"r8-a-{mode}-{late}")
                    self._logged(1, "npm test", 1)
                    c = self._tc("npm test", "c2")
                    roots = [str(self.workspace), str(child)]
                    start = str(child)
                    if mode in ("retain_cwd_arg", "omit_cwd_arg"):
                        c["args"]["Cwd"] = str(child)
                        start = str(self.workspace)
                    pre = process_hook_event(
                        dict(hookEventName="PreToolUse", conversationId=self.cid, cwd=start,
                             workspacePaths=roots, transcriptPath=str(self.tp), toolCall=c),
                        self.data,
                    )
                    self.assertEqual(pre.get("decision"), "allow")
                    anchor_before = self.state()["scopeAnchor"]
                    if mode == "omit_cwd_arg":
                        del c["args"]["Cwd"]
                    if mode == "root_order_swapped":
                        roots = list(reversed(roots))
                    if mode == "post_cwd_changed":
                        start = str(self.workspace)
                    if not late:
                        self._row(2, 0, "c2")
                    process_hook_event(
                        dict(hookEventName="PostToolUse", conversationId=self.cid, cwd=start,
                             workspacePaths=roots, transcriptPath=str(self.tp), toolCall=c, stepIdx=2),
                        self.data,
                    )
                    if late:
                        self._row(2, 0, "c2")
                    self.assertEqual(self.state()["scopeAnchor"], anchor_before)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))

    def test_B_repeat_same_prompt_delayed_user_row_keeps_turn_edits_and_failures(self):
        """场景 B：连续两轮完全相同文案且第二轮 USER_INPUT 晚落盘时，不二次清空本轮编辑与失败。"""
        for text in ("修复接口", "修正登录参数"):
            for late in (False, True):
                for failure in (False, True):
                    with self.subTest(text=text, late=late, failure=failure):
                        self._reset_case(f"r8-b-{text == '修复接口'}-{late}-{failure}")
                        process_hook_event(
                            dict(hookEventName="PreInvocation", conversationId=self.cid, cwd=str(self.workspace),
                                 transcriptPath=str(self.tp), lastUserInput="修复接口", initialNumSteps=0, invocationNum=3),
                            self.data,
                        )
                        if not late:
                            self._append_jsonl(
                                self.tp,
                                [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": text}],
                            )
                        process_hook_event(
                            dict(hookEventName="PreInvocation", conversationId=self.cid, cwd=str(self.workspace),
                                 transcriptPath=str(self.tp), lastUserInput=text, initialNumSteps=10, invocationNum=0),
                            self.data,
                        )
                        if late:
                            self._append_jsonl(
                                self.tp,
                                [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": text}],
                            )
                        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=11)
                        if failure:
                            self._logged(12, "npm test", 1)
                        process_hook_event(
                            dict(hookEventName="PreInvocation", conversationId=self.cid, cwd=str(self.workspace),
                                 transcriptPath=str(self.tp), lastUserInput=text, initialNumSteps=13, invocationNum=1),
                            self.data,
                        )
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertEqual((rep["passed"], stop.get("decision")), (False if failure else None, "continue"))
                        self.assertTrue(self.state()["turnSourceEdited"])

    def test_C_three_revision_late_failure_overrides_r1_pass(self):
        """场景 C：r1 通过、r2 失败延迟到 r3 必需测试通过后才到，必须以 r2 stale(priorFailure) 阻塞。"""
        for prior in ("none", "old_pass"):
            for when in ("immediate", "post_late", "log_late", "running"):
                with self.subTest(prior=prior, when=when):
                    self._reset_case(f"r8-c-{prior}-{when}")
                    if prior == "old_pass":
                        self._logged(1, "npm run lint", 0)
                    self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                    c = self._tc("npm run lint", "c2")
                    self._pre(c)
                    if when == "immediate":
                        self._row(2, 1, "c2")
                        self._post(c, stepIdx=2)
                    elif when == "running":
                        self._post(c, stepIdx=2, status="RUNNING")
                    self._post({"name": "edit_file", "id": "e3", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=3)
                    self._logged(3, "npm test", 0)
                    if when in ("post_late", "log_late"):
                        if when == "post_late":
                            self._row(2, 1, "c2")
                        self._post(c, stepIdx=2)
                    if when in ("running", "log_late"):
                        self._row(2, 1, "c2")
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual((rep["passed"], stop.get("decision")), (None, "continue"))
                    self.assertTrue(any(r.get("priorFailure") and r.get("revision") == 2 for r in rep["checks"]))

    def test_D_cascading_revoke_commutative_and_never_revives_invalid_pass(self):
        """场景 D：连续两次通过后任意顺序撤销或改判失败，级联同步快照绝不复活失效通过，三连嵌套同样成立。"""
        for term_state in ("FAILED", "CANCELLED"):
            for schedule in ("before_second", "older_first", "newer_first"):
                with self.subTest(term_state=term_state, schedule=schedule):
                    self._reset_case(f"r8-d-{term_state}-{schedule}")
                    self._logged(1, "npm test", 0)

                    def finish_first() -> None:
                        kw = {"exitCode": 1} if term_state == "FAILED" else {}
                        self._post(self._tc("npm test", "c1"), stepIdx=1, status=term_state, **kw)

                    if schedule == "before_second":
                        finish_first()
                    self._logged(2, "npm test", 0)
                    if schedule == "older_first":
                        finish_first()
                    self._post(self._tc("npm test", "c2"), stepIdx=2, status="CANCELLED")
                    if schedule == "newer_first":
                        finish_first()
                    rep = build_verification_report(self.cid, self.data)
                    expected = False if term_state == "FAILED" else None
                    self.assertIs(rep["passed"], expected)

        # 三连链式指针缝合：c0 失败 -> c1 通过 -> c2 通过，先取消 c1 再取消 c2 仍精确恢复 c0 失败
        self._reset_case("r8-d-triple-stitch")
        self._logged(1, "npm test", 1)
        self._logged(2, "npm test", 0)
        self._logged(3, "npm test", 0)
        self._post(self._tc("npm test", "c2"), stepIdx=2, status="CANCELLED")
        self._post(self._tc("npm test", "c3"), stepIdx=3, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], False)

    def test_E_cross_revision_cancel_chain_retry_restores_r1_failure(self):
        """场景 E：r1 组合失败、r2 原组合重跑日志通过后取消，恢复 r1 stale 组合失败，仅分开跑通两项不得放行。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        for edit in (False, True):
            for log_first in (False, True):
                for full in (False, True):
                    with self.subTest(edit=edit, log_first=log_first, full=full):
                        self._reset_case(f"r8-e-{edit}-{log_first}-{full}", required=[lint, test])
                        self._logged(1, chain, 1)
                        if edit:
                            self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                        self._run("c2", cmd=chain, stepIdx=2, status="RUNNING")
                        if log_first:
                            self._row(2, 0, "c2")
                        self._post(self._tc(chain, "c2"), stepIdx=2, status="CANCELLED")
                        if not log_first:
                            self._row(2, 0, "c2")
                        if full:
                            self._logged(3, chain, 0)
                        else:
                            self._logged(3, lint, 0)
                            self._logged(4, test, 0)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        expected = (True, None) if full else (None if edit else False, "continue")
                        self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_F_extreme_pre_only_eviction_past_192_stays_conservative(self):
        """场景 F：超过 128+64=192 次未结算 PreToolUse 溢出后，旧测试返回保守不认证新版本，溢出后新测试仍正常。"""
        for count in (135, 191, 192, 220):
            with self.subTest(count=count):
                self._reset_case(f"r8-f-{count}")
                old = self._tc("npm test", "old")
                self._pre(old)
                self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                for i in range(count):
                    self._pre(self._tc(f"pytest case_{i}.py", f"q{i}"))
                self._row(1, 0, "old")
                self._post(old, stepIdx=1)
                self._stop()
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
        # 溢出后正常走 PreToolUse + PostToolUse 的新测试仍可正常通过
        self._logged(300, "npm test", 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_G_directory_stack_no_cd_flag_semantics(self):
        """场景 G：pushd -n 与 popd -n 仅改目录栈不切换工作目录，与真实 bash 语义一致。"""
        (self.workspace / "beta").mkdir(exist_ok=True)
        for idx, (cmd, expect_ok) in enumerate((
            ("cd beta && npm test", False),
            ("cd beta && pushd -n .. && npm test", False),
            ("pushd beta && popd -n && npm test", False),
            ("pushd beta && popd && npm test", True),
            ("cd beta && pushd -n .. && popd && npm test", True),
            ("pushd -n beta && popd && npm test", False),
        )):
            with self.subTest(cmd=cmd):
                self._reset_case(f"r8-g-{idx}")
                self._logged(1, "npm test", 1)
                self._logged(2, cmd, 0)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                expected = (True, None) if expect_ok else (False, "continue")
                self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_H_stale_out_of_order_callbacks_never_revive_fixed_failure(self):
        """场景 H：r1 先失败后成功但回调倒序到达 r2 时，旧版通过水位抵消更早失败，不误阻塞 r2。"""
        for codes in ((1, 0), (0, 1)):
            for when in ("before", "after"):
                for order in ((1, 2), (2, 1)):
                    with self.subTest(codes=codes, when=when, order=order):
                        self._reset_case(f"r8-h-{codes}-{when}-{order}")
                        cs = {i: self._tc("npm run lint", f"c{i}") for i in (1, 2)}
                        self._pre(cs[1])
                        self._pre(cs[2])
                        if when == "after":
                            self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                            self._logged(3, "npm test", 0)
                        for i, code in enumerate(codes, 1):
                            self._row(i, code, f"c{i}")
                        for i in order:
                            self._post(cs[i], stepIdx=i)
                        if when == "before":
                            self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                            self._logged(3, "npm test", 0)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        expected = (True, None) if codes[-1] == 0 else (None, "continue")
                        self.assertEqual((rep["passed"], stop.get("decision")), expected)

    def test_I_calls_mpairs_compatibility_and_sanitization(self):
        """新增 calls[*].mpairs 字段兼容旧会话，损坏时净化并标记 stateRecovered。"""
        self._reset_case("r8-i-mpairs")
        st = self.state()
        st["calls"] = {"c_ok": {"rev": 1, "seq": 1, "ckey": "k0", "mpairs": [["k1", "npm test"], ["k2", "npm run lint"]]}}
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual(loaded["calls"]["c_ok"]["mpairs"], [["k1", "npm test"], ["k2", "npm run lint"]])

        loaded["calls"] = {"c_bad": {"rev": 1, "seq": 2, "ckey": "k0", "mpairs": [["", 123]]}}
        path.write_text(json.dumps(loaded), encoding="utf-8")
        repaired = state.load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertNotIn("mpairs", repaired["calls"]["c_bad"])


class NinthRoundAuditRegressionTests(_AuditRegressionBase):
    """第九轮复检发现的 7 类边界回归测试（A–G 及新增字段兼容、账本满载与组合改判重算）。"""

    def _logged(self, step: int, cmd: str, code: int, *, cwd: Path | None = None) -> None:
        tc = self._tc(cmd, f"c{step}")
        extra = {"cwd": str(cwd)} if cwd is not None else {}
        self._pre(tc, **extra)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **extra)

    def test_A_old_group_member_after_cancel_all_orders(self):
        """场景 A：r1 单项失败与组合通过并存，r2 取消旧组合后成员通过水位清零并恢复 r1 失败（含重跑 TEST 对照）。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        for group in (lint, chain):
            for timing in ("before_pass", "between", "after_cancel"):
                for cancel in (False, True):
                    with self.subTest(group=group, timing=timing, cancel=cancel):
                        self._reset_case(f"r9-a-{group == chain}-{timing}-{cancel}")
                        c1, c2 = self._tc(lint, "c1"), self._tc(group, "c2")
                        self._pre(c1)
                        self._pre(c2)
                        self._row(1, 1, "c1")
                        self._row(2, 0, "c2")
                        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=4)
                        self._logged(5, test, 0)
                        if timing == "before_pass":
                            self._post(c1, stepIdx=1)
                        self._post(c2, stepIdx=2)
                        if timing == "between":
                            self._post(c1, stepIdx=1)
                        if cancel:
                            self._post(c2, stepIdx=2, status="CANCELLED")
                        if timing == "after_cancel":
                            self._post(c1, stepIdx=1)
                        if cancel:
                            # 再次跑通 r2 必需检查 test，r1 未消除的 lint 失败仍应继续阻塞 Stop（对照 R）
                            self._logged(6, test, 0)
                            stop = self._stop()
                            rep = build_verification_report(self.cid, self.data)
                            self.assertIsNone(rep["passed"])
                            self.assertEqual(stop.get("decision"), "continue")
                            self.assertTrue(any(r.get("priorFailure") and r.get("blocking") for r in rep["checks"]))
                            self.assertNotIn(fingerprint(lint), self.state().get("chainPasses") or {})
                        else:
                            stop = self._stop()
                            rep = build_verification_report(self.cid, self.data)
                            self.assertEqual((rep["passed"], stop.get("decision")), (True, None))

    def test_B_newer_cancellation_and_late_middle_all_timings(self):
        """场景 B：同版本连续三次测试撤销最后一次，按 (rev, seq) 始终精确选中中间调用 c2，不受到达顺序影响。"""
        for prior in ("none", "pass", "fail"):
            for middle in (0, 1):
                for timing in ("before_pass", "between", "after_cancel"):
                    with self.subTest(prior=prior, middle=middle, timing=timing):
                        self._reset_case(f"r9-b-{prior}-{middle}-{timing}")
                        if prior != "none":
                            self._logged(1, "npm test", int(prior == "fail"))
                        c2, c3 = self._tc("npm test", "c2"), self._tc("npm test", "c3")
                        self._pre(c2)
                        self._pre(c3)
                        self._row(2, middle, "c2")
                        self._row(3, 0, "c3")
                        if timing == "before_pass":
                            self._post(c2, stepIdx=2)
                        self._post(c3, stepIdx=3)
                        if timing == "between":
                            self._post(c2, stepIdx=2)
                        self._post(c3, stepIdx=3, status="CANCELLED")
                        if timing == "after_cancel":
                            self._post(c2, stepIdx=2)
                        self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertIs(rep["passed"], middle == 0)

    def test_C_wakeup_with_interleaved_activity_and_retroactive_reset(self):
        """场景 C：系统通知与同文案晚落盘 USER_INPUT 交错时，按步号回溯重置保留本回合编辑（含隐藏路径）与失败。"""
        for notice in (True, False):
            for text in ("修复接口", "修正登录参数"):
                for delayed in (False, True):
                    for fail in (False, True):
                        with self.subTest(notice=notice, text=text, delayed=delayed, fail=fail):
                            self._reset_case(f"r9-c-{notice}-{text == '修复接口'}-{delayed}-{fail}")
                            self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
                            if notice:
                                self._append_jsonl(self.tp, [{
                                    "step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                                    "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n',
                                }])
                            user_row = [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": text}]
                            if not delayed:
                                self._append_jsonl(self.tp, user_row)
                            self.event("PreInvocation", lastUserInput=text, initialNumSteps=10, invocationNum=0, transcriptPath=str(self.tp))
                            if delayed:
                                self._append_jsonl(self.tp, user_row)
                            self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=11)
                            if fail:
                                self._logged(12, "npm test", 1)
                            self.event("PreInvocation", lastUserInput=text, initialNumSteps=13, invocationNum=1, transcriptPath=str(self.tp))
                            stop = self._stop()
                            rep = build_verification_report(self.cid, self.data)
                            self.assertEqual((rep["passed"], stop.get("decision")), (False if fail else None, "continue"))
                            if fail:
                                self.assertEqual(self.state()["consecutiveCmdFailures"], 1)

        # 隐藏敏感路径编辑（如 .env.ts 含凭据名被 safe_path 拦截）通过 __hidden__ 记步号，回溯重置不丢编辑也不落盘原路径
        self._reset_case("r9-c-hidden-edit")
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
        self._append_jsonl(self.tp, [{
            "step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
            "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n',
        }])
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=10, invocationNum=0, transcriptPath=str(self.tp))
        self._append_jsonl(self.tp, [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}])
        secret_file = str(self.workspace / ".env.prod.py")
        self._post({"name": "edit_file", "id": "eh", "args": {"Path": secret_file}}, stepIdx=11)
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=13, invocationNum=1, transcriptPath=str(self.tp))
        st = self.state()
        self.assertTrue(st["turnSourceEdited"])
        self.assertEqual(st["turnEditSteps"], {"__hidden__": 11})
        raw_text = (self.data / "sessions" / f"{self.cid}.json").read_text(encoding="utf-8")
        self.assertNotIn(".env.prod.py", raw_text)

    def test_D_workspace_root_appears_late_upgrades_temp_anchor(self):
        """场景 D：首次仅带子目录 cwd 建立临时锚点，在无检查证据前收到明确 workspacePaths 升格为工作区根；有证据后锁定。"""
        child = self.workspace / "beta"
        child.mkdir(exist_ok=True)
        for initial in ("root", "child_with_ws", "child_without_ws"):
            for run in ("root", "child"):
                with self.subTest(initial=initial, run=run):
                    self._reset_case(f"r9-d-{initial}-{run}")

                    def send(name: str, wd: Path, with_ws: bool = True, **kw: Any) -> dict:
                        payload: dict[str, Any] = dict(
                            hookEventName=name, conversationId=self.cid,
                            transcriptPath=str(self.tp), cwd=str(wd), **kw,
                        )
                        if with_ws:
                            payload["workspacePaths"] = [str(self.workspace)]
                        return process_hook_event(payload, self.data)

                    # 清掉 _reset_case 默认建立的锚点与编辑，精确模拟首次事件
                    path = self.data / "sessions" / f"{self.cid}.json"
                    path.unlink(missing_ok=True)
                    send("PreInvocation", self.workspace if initial == "root" else child,
                         initial != "child_without_ws", lastUserInput="修复接口", initialNumSteps=0, invocationNum=0)
                    if initial == "child_without_ws":
                        self.assertEqual(self.state()["scopeAnchorSource"], "cwd")
                    send("PostToolUse", self.workspace, toolCall={"id": "e0", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=1)
                    self.assertEqual(self.state()["scopeAnchorSource"], "ws")
                    c = self._tc("npm test", "c2")
                    run_wd = self.workspace if run == "root" else child
                    send("PreToolUse", run_wd, toolCall=c)
                    self._row(2, 0, "c2")
                    send("PostToolUse", run_wd, toolCall=c, stepIdx=2)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual((rep["passed"], stop.get("decision")), (True, None) if run == "root" else (None, "continue"))

    def test_E_relative_dir_stack_matches_bash_semantics(self):
        """场景 E：pushd -n 原样保存相对路径并在 popd 时相对届时 cwd 求值，与真实 bash 目录栈完全一致。"""
        (self.workspace / "beta" / "beta").mkdir(parents=True, exist_ok=True)
        cases = (
            ("cd beta && npm test", False),
            ("pushd -n . && cd beta && popd && npm test", False),
            ("cd beta && pushd -n .. && cd beta && popd && npm test", False),
            ("pushd -n beta && popd && npm test", False),
            ("pushd -n . && cd beta && popd -n && npm test", False),
            ("cd beta && pushd -n . && cd .. && popd && npm test", True),
            ("pushd -n $UNSAFE && popd && npm test", False),
        )
        for idx, (cmd, expect_ok) in enumerate(cases):
            with self.subTest(cmd=cmd):
                self._reset_case(f"r9-e-{idx}")
                self._logged(1, "npm test", 1)
                self._logged(2, cmd, 0)
                stop = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual((rep["passed"], stop.get("decision")), (True, None) if expect_ok else (False, "continue"))

    def test_F_restore_earlier_failure_across_revisions_and_ledger_full(self):
        """场景 F：跨版本及同版本撤销单项/组合重跑均恢复原失败且无幽灵行；账本满 128 条溢出时保守退化 unknown。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        for cmd in (lint, chain):
            for newrev in (True, False):
                for log_time in ("first", "last", "immediate"):
                    with self.subTest(cmd=cmd, newrev=newrev, log_time=log_time):
                        self._reset_case(f"r9-f-{cmd == chain}-{newrev}-{log_time}")
                        self._logged(1, cmd, 1)
                        if newrev:
                            self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=2)
                        if log_time == "immediate":
                            self._logged(3, cmd, 0)
                        else:
                            self._run("c3", cmd=cmd, stepIdx=3, status="RUNNING")
                            if log_time == "first":
                                self._row(3, 0, "c3")
                        self._post(self._tc(cmd, "c3"), stepIdx=3, status="CANCELLED")
                        if log_time == "last":
                            self._row(3, 0, "c3")
                        self._logged(4, test, 0)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        has_prior = any(r.get("priorFailure") and r.get("blocking") for r in rep["checks"])
                        self.assertEqual((rep["passed"], has_prior, stop.get("decision")),
                                         (None if newrev else False, newrev, "continue"))
                        self.assertFalse(any(r["status"] == "unknown" for r in rep["checks"]))

        # 账本满 128 条发生淘汰后撤销最新通过：早期失败已转入账本外水位，撤销后恢复为失败，绝不误放行
        self._reset_case("r9-f-ledger-overflow")
        self._logged(1, lint, 1)
        for i in range(2, 132):
            self._logged(i, test, 0)
        self._logged(132, lint, 0)
        self._post(self._tc(lint, "c132"), stepIdx=132, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], False)
        self.assertTrue(any(r["name"] == lint and r["status"] == "failed" and r["blocking"] for r in rep["checks"]))

    def test_G_wake_notice_lands_late_preserves_turn_and_stop_rechecks(self):
        """场景 G：后台任务通知晚于唤醒落盘时不清空单轮编辑；若 Stop 前落盘的是新用户输入则按步号回溯清空旧轮。"""
        for when in ("before", "after", "after_2nd", "stop_only"):
            for inv in (0, 4):
                for code in (1, 0):
                    with self.subTest(when=when, inv=inv, code=code):
                        self._reset_case(f"r9-g-{when}-{inv}-{code}")
                        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
                        self._run("c1", stepIdx=6, status="RUNNING")
                        self._append_jsonl(self.tp, [{
                            "step_index": 6, "type": "GENERIC", "status": "RUNNING",
                            "content": "Tool is running as a background task with task id: task6\n",
                        }])
                        done_row = [{
                            "step_index": 8, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                            "content": f'Task id "task6" finished with result:\nCommand exited with code {code}.\n',
                        }]
                        if when == "before":
                            self._append_jsonl(self.tp, done_row)
                        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=9, invocationNum=inv, transcriptPath=str(self.tp))
                        if when in ("after", "stop_only"):
                            self._append_jsonl(self.tp, done_row)
                        if when != "stop_only":
                            self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=10, invocationNum=inv + 1, transcriptPath=str(self.tp))
                        if when == "after_2nd":
                            self._append_jsonl(self.tp, done_row)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue") if code else (True, None))

        # 反向对照：歧义重启后 Stop 前落盘的是新显式 USER_INPUT（无新编辑），Stop 确认后回溯清空旧轮编辑不误拦
        self._reset_case("r9-g-stop-late-user")
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=0, invocationNum=3, transcriptPath=str(self.tp))
        self.event("PreInvocation", lastUserInput="修复接口", initialNumSteps=10, invocationNum=0, transcriptPath=str(self.tp))
        self.assertTrue(self.state()["turnPendingConfirm"])
        self._append_jsonl(self.tp, [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}])
        stop = self._stop()
        st = self.state()
        self.assertEqual(stop, {})
        self.assertFalse(st["turnPendingConfirm"])
        self.assertFalse(st["turnSourceEdited"])

    def test_H_override_settled_failure_on_chain_recomputes_members(self):
        """组合检查先日志通过后收到冲突 FAILED 回调时，账本改写并重算组合键与全部成员键，不残留虚假成员通过。"""
        lint, test = "npm run lint", "npm test"
        chain = f"{lint} && {test}"
        self._reset_case("r9-h-override-chain", required=[lint, test])
        self._logged(1, lint, 1)
        self._run("c2", cmd=chain, stepIdx=2, status="RUNNING")
        self._row(2, 0, "c2")
        # 触发延迟回填先认证组合通过
        self._post({"name": "view_file", "id": "v1", "args": {"Path": str(self.workspace / "app.ts")}})
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
        # 终态回调冲突报 FAILED -> 组合改判失败，lint 恢复失败，test 撤销虚假通过
        self._post(self._tc(chain, "c2"), stepIdx=2, status="FAILED", exitCode=1)
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], False)
        by_name = {r["name"]: r["status"] for r in rep["checks"]}
        self.assertEqual(by_name.get(lint), "failed")
        self.assertEqual(by_name.get(test), "untested")
        self.assertEqual(self.state()["chainPasses"], {})

    def test_I_round9_new_fields_compatibility_and_sanitization(self):
        """第九轮新增字段（evidenceLog/scopeAnchorSource/turnPendingConfirm/turnEditSteps/outcomeLog.step）兼容旧会话并净化损坏项。"""
        self._reset_case("r9-i-compat")
        st = self.state()
        for key in ("evidenceLog", "scopeAnchorSource", "turnPendingConfirm", "turnEditSteps"):
            st.pop(key, None)
        path = self.data / "sessions" / f"{self.cid}.json"
        path.write_text(json.dumps(st), encoding="utf-8")
        loaded = state.load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual(loaded["evidenceLog"], [])
        self.assertEqual(loaded["scopeAnchorSource"], "")
        self.assertFalse(loaded["turnPendingConfirm"])
        self.assertEqual(loaded["turnEditSteps"], {})

        # 注入损坏项与敏感路径，加载时必须净化并标 stateRecovered，且降级后清空 evidenceLog
        loaded["scopeAnchorSource"] = "evil"
        loaded["turnPendingConfirm"] = "bad"
        loaded["turnEditSteps"] = {"ok.py": 5, ".env.local": 9, "bad_step.py": "x"}
        loaded["evidenceLog"] = [
            {"seq": 1, "rev": 1, "key": "k1", "status": "passed", "code": 0, "label": "npm test", "members": [], "cancelled": False},
            {"seq": -1, "rev": 1, "key": "bad", "status": "passed"},
            {"seq": 2, "rev": 1, "key": "k2", "status": "passed", "members": [["bad_member"]]},
        ]
        loaded["outcomeLog"] = [
            {"seq": 1, "rev": 1, "ok": False, "key": "k", "kind": "test", "test": True, "dirty": True, "ckey": "c", "mkeys": [], "step": "bad"},
        ]
        path.write_text(json.dumps(loaded), encoding="utf-8")
        repaired = state.load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["scopeAnchorSource"], "")
        self.assertFalse(repaired["turnPendingConfirm"])
        self.assertEqual(repaired["turnEditSteps"], {"ok.py": 5})
        self.assertEqual(len(repaired["evidenceLog"]), 1)
        self.assertNotIn("step", repaired["outcomeLog"][0])
        rep = build_verification_report(self.cid, self.data)
        self.assertTrue(rep["recovered"])
        self.assertIsNot(rep["passed"], True)

    def test_J_cancel_newer_call_preserves_older_pending_and_failed_fingerprint(self):
        """随机压测发现的三类边界：取消在途调用清幽灵 unknown、保留更早待对账项、FAILED+exitCode 统一失败指纹。"""
        # 1. 更早的同键待对账调用仍在队列（missing_step），较晚调用 RUNNING 后取消必须恢复更早待对账项的 unknown 阻塞
        self._reset_case("r9-j-keep-older-pending")
        self._logged(1, "npm test", 0)
        cmd_dot = "cd . && npm test"
        c_old = self._tc(cmd_dot, "c_old")
        self._pre(c_old)
        # 省略 stepIdx 且不写日志，留在 pendingReconciles
        self._post(c_old)
        c_new = self._tc(cmd_dot, "c_new")
        self._pre(c_new)
        self._post(c_new, stepIdx=3, status="RUNNING")
        self._post(c_new, stepIdx=3, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIsNone(rep["passed"])
        self.assertTrue(any(r["status"] == "unknown" and r["blocking"] for r in rep["checks"]))

        # 2. 无更早待对账项时，非必需命令 RUNNING 后直接 CANCELLED 不留幽灵 unknown 误阻塞
        self._reset_case("r9-j-no-ghost-unknown")
        self._logged(1, "npm test", 0)
        c_lint = self._tc("cd . && npm test", "c_ghost")
        self._pre(c_lint)
        self._post(c_lint, stepIdx=2, status="RUNNING")
        self._post(c_lint, stepIdx=2, status="CANCELLED")
        rep2 = build_verification_report(self.cid, self.data)
        self.assertIs(rep2["passed"], True)
        self.assertFalse(any(r["status"] == "unknown" for r in rep2["checks"]))

        # 3. 明确 FAILED 且携带非零 exitCode 与 DONE+exitCode 产出相同失败指纹，正常累加 repeatedFailures
        self._reset_case("r9-j-failed-fingerprint")
        c_f1 = self._tc("npm test", "cf1")
        self._pre(c_f1)
        self._post(c_f1, stepIdx=1, status="FAILED", exitCode=1)
        c_f2 = self._tc("npm test", "cf2")
        self._pre(c_f2)
        self._post(c_f2, stepIdx=2, status="DONE", exitCode=1)
        self.assertEqual(self.state()["repeatedFailures"], 2)


class TenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十轮复检发现的 7 类边界回归测试（A–G：账本满载/乱序/旧会话迁移、普通命令干扰目录升级、回合确认）。"""

    LINT, TEST = "npm run lint", "npm test"

    def _logged(self, step: int, cmd: str, code: int, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _done(self, step: int, cmd: str, code: int = 0) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._post(tc, stepIdx=step, status="DONE", exitCode=code)

    def test_A_chain_failure_evicted_from_full_ledger_restored_after_cancel(self):
        """场景 A：组合失败被账本挤出后，重跑通过再被取消，必须从账本外水位恢复组合失败（126/127/130 次填充）。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        for fill in (126, 127, 130):
            for cmd in (chain, lint):
                with self.subTest(fill=fill, cmd=cmd):
                    self._reset_case(f"r10-a-{fill}-{cmd == chain}", required=[lint, test])
                    self._done(1, cmd, 1)
                    for i in range(2, fill + 2):
                        self._done(i, test if i % 2 else (lint if cmd == chain else test))
                    j = fill + 2
                    self._logged(j, cmd, 0)
                    self._post(self._tc(cmd, f"c{j}"), stepIdx=j, status="CANCELLED")
                    if cmd == chain:
                        self._done(j + 1, lint)
                        self._done(j + 2, test)
                    else:
                        self._done(j + 1, test)
                    rep = build_verification_report(self.cid, self.data)
                    self.assertIs(rep["passed"], False)
                    self.assertEqual(self._stop().get("decision"), "continue")

    def test_B_delayed_older_success_cannot_override_evicted_newer_failure(self):
        """场景 B：同一测试 1 成功、2 失败，1 的回调延迟到其他检查之后；账本挤出 2 后撤销重跑不得恢复更旧的 1。"""
        test, lint = self.TEST, self.LINT
        for fill in (125, 126, 127):
            for reverse in (False, True):
                with self.subTest(fill=fill, reverse=reverse):
                    self._reset_case(f"r10-b-{fill}-{reverse}")
                    c1, c2 = self._tc(test, "c1"), self._tc(test, "c2")
                    self._pre(c1)
                    self._pre(c2)
                    if not reverse:
                        self._post(c1, stepIdx=1, status="DONE", exitCode=0)
                    self._post(c2, stepIdx=2, status="FAILED", exitCode=1)
                    for i in range(3, fill + 3):
                        self._done(i, lint)
                    if reverse:
                        self._post(c1, stepIdx=1, status="DONE", exitCode=0)
                    j = fill + 3
                    self._logged(j, test, 0)
                    self._post(self._tc(test, f"c{j}"), stepIdx=j, status="CANCELLED")
                    self._done(j + 1, lint)
                    self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_legacy_session_without_ledger_restores_failure_after_cancel(self):
        """场景 C：旧会话（无 evidenceLog/evidenceFloor）升级后先认证成功再收到取消，必须恢复原失败。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        for cmd in (lint, chain):
            with self.subTest(cmd=cmd):
                self._reset_case(f"r10-c-{cmd == chain}")
                self._logged(2, cmd, 1)
                self._logged(3, test, 0)
                # 模拟旧版本落盘：去掉本版新增的账本与水位字段
                path = self.data / "sessions" / f"{self.cid}.json"
                raw = json.loads(path.read_text(encoding="utf-8"))
                for key in ("evidenceLog", "evidenceFloor", "evidenceTruncated"):
                    raw.pop(key, None)
                path.write_text(json.dumps(raw), encoding="utf-8")
                loaded = load_session(self.cid, self.data)
                self.assertFalse(loaded["stateRecovered"])
                self.assertTrue(loaded["evidenceFloor"])
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], False)
                self._logged(4, cmd, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
                self._post(self._tc(cmd, "c4"), stepIdx=4, status="CANCELLED")
                if cmd == chain:
                    self._logged(5, lint, 0)
                self._logged(6, test, 0)
                rep = build_verification_report(self.cid, self.data)
                self.assertIs(rep["passed"], False)
                self.assertEqual(self._stop().get("decision"), "continue")

    def test_C2_truncated_history_stays_conservative(self):
        """账本外水位溢出（历史截断）后撤销通过：不恢复任何通过类候选，保持阻塞的 unknown。"""
        lint = self.LINT
        self._reset_case("r10-c2-truncated")
        self._logged(1, lint, 0)
        self._logged(2, lint, 0)
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["evidenceTruncated"] = True
        path.write_text(json.dumps(raw), encoding="utf-8")
        self._post(self._tc(lint, "c2"), stepIdx=2, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIsNone(rep["passed"])
        self.assertTrue(any(r["name"] == lint and r["status"] == "unknown" and r["blocking"] for r in rep["checks"]))

    def test_D_plain_command_does_not_block_workspace_anchor_upgrade(self):
        """场景 D：根路径明确前执行 pwd / git status 等普通命令，不得阻止临时 cwd 锚点升级为工作区根。"""
        test = self.TEST
        for wd in ("beta", "root"):
            for action in ("nothing", "pwd", "git status", "read_file"):
                with self.subTest(wd=wd, action=action):
                    self.cid = f"r10-d-{wd}-{action.replace(' ', '_')}"
                    tp = self.root / f"{self.cid}" / "transcript.jsonl"
                    tp.parent.mkdir(parents=True, exist_ok=True)
                    self._append_jsonl(tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
                    child = self.workspace / "beta"
                    child.mkdir(exist_ok=True)

                    def send(name, where, ws=True, **kw):
                        if ws:
                            kw["workspacePaths"] = [str(self.workspace)]
                        return process_hook_event(dict(hookEventName=name, conversationId=self.cid, cwd=str(where),
                                                       transcriptPath=str(tp), **kw), self.data)

                    send("PreInvocation", child, False, lastUserInput="修复接口", initialNumSteps=0, invocationNum=0)
                    if action != "nothing":
                        call = ({"name": "read_file", "id": "r1", "args": {"Path": str(child / "app.ts")}}
                                if action == "read_file" else self._tc(action, "r1"))
                        send("PreToolUse", child, False, toolCall=call)
                        send("PostToolUse", child, False, toolCall=call, stepIdx=1, exitCode=0)
                    st = self.state()
                    self.assertEqual(st["checks"], {})
                    send("PostToolUse", self.workspace, toolCall={"name": "edit_file", "id": "e2",
                                                                  "args": {"Path": str(self.workspace / "app.ts")}},
                         stepIdx=2)
                    self.assertEqual(self.state()["scopeAnchorSource"], "ws")
                    where = self.workspace if wd == "root" else child
                    call = self._tc(test, "c3")
                    send("PreToolUse", where, toolCall=call)
                    send("PostToolUse", where, toolCall=call, stepIdx=3, status="DONE", exitCode=0)
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual(rep["passed"], True if wd == "root" else None)

        # 对照：已登记检查（带检查键的结算记录）后，目录锚点仍保持锁定不升级
        self.cid = "r10-d-check-locks"
        tp = self.root / f"{self.cid}" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        child = self.workspace / "beta"
        process_hook_event(dict(hookEventName="PreInvocation", conversationId=self.cid, cwd=str(child),
                                transcriptPath=str(tp), lastUserInput="修复接口"), self.data)
        call = self._tc(test, "c1")
        for name, extra in (("PreToolUse", {}), ("PostToolUse", {"stepIdx": 1, "status": "DONE", "exitCode": 0})):
            process_hook_event(dict(hookEventName=name, conversationId=self.cid, cwd=str(child),
                                    transcriptPath=str(tp), toolCall=call, **extra), self.data)
        process_hook_event(dict(hookEventName="PreInvocation", conversationId=self.cid, cwd=str(child),
                                transcriptPath=str(tp), lastUserInput="修复接口",
                                workspacePaths=[str(self.workspace)]), self.data)
        self.assertEqual(self.state()["scopeAnchorSource"], "cwd")

    # ---- E/F/G：同文案连续两轮、第二轮调用序号重启、用户行晚落盘 ----

    def _turn_case(self, tag: str) -> None:
        self.cid = f"r10-{tag}"
        self.tp = self.root / f"r10_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(deliveryTestGate=True, requiredChecks=[self.TEST],
                  circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")

    def _call(self, inv: int, init: int | None) -> None:
        kw = {} if init is None else {"initialNumSteps": init}
        self.event("PreInvocation", lastUserInput="修复接口", invocationNum=inv, transcriptPath=str(self.tp), **kw)

    def _user_row(self) -> None:
        self._append_jsonl(self.tp, [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT",
                                      "status": "DONE", "content": "修复接口"}])

    def _edit_step11(self) -> None:
        self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=11)

    def test_E_pending_confirmation_survives_following_invocations(self):
        """场景 E：歧义重启后又经过一两次普通 PreInvocation，用户行才在 Stop 前落盘；新回合未编辑不得被旧失败拉回。"""
        for last in ("at_start", "before_second", "after_second", "after_third", "before_stop"):
            for failed in (False, True):
                with self.subTest(last=last, failed=failed):
                    self._turn_case(f"e-{last}-{failed}")
                    self._call(3, 0)
                    if failed:
                        self._logged(2, self.TEST, 1)
                    if last == "at_start":
                        self._user_row()
                    self._call(0, 10)
                    if last in ("before_second", "before_stop"):
                        self._user_row()
                    if last != "before_stop":
                        self._call(1, 11)
                    if last == "after_third":
                        self._call(2, 12)
                    if last in ("after_second", "after_third"):
                        self._user_row()
                    stop = self._stop()
                    self.assertEqual((stop.get("decision"), self.state()["turnSourceEdited"]), (None, False))

        # 对照：歧义重启后落盘的是系统唤醒通知，仍视为同一回合并保留编辑
        self._turn_case("e-wakeup")
        self._call(3, 0)
        self._call(0, 10)
        self._append_jsonl(self.tp, [{"step_index": 11, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "status": "DONE",
                                      "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n'}])
        self._call(1, 12)
        st = self.state()
        # 第十一轮：系统通知不再提前结束待确认（通知可能早于晚到用户行），但编辑保留；Stop 无新用户行时按同一回合清除
        self.assertTrue(st["turnPendingConfirm"])
        self.assertTrue(st["turnSourceEdited"])
        # Stop 无新用户行：按同一回合保留编辑并拉回补测（拉回时保留待确认，允许结束时才清除）
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertTrue(self.state()["turnSourceEdited"])

    def test_F_stepless_failure_in_pending_turn_is_counted(self):
        """场景 F：歧义待确认期间无步号的失败在确认新回合后仍计入，连续三次失败触发熔断。"""
        for early in (True, False):
            for final in ("pre", "stop"):
                for step in (True, False):
                    with self.subTest(early=early, final=final, step=step):
                        self._turn_case(f"f-{early}-{final}-{step}")
                        self._call(3, 0)
                        if early:
                            self._user_row()
                        self._call(0, 10)
                        self._edit_step11()
                        tc = self._tc(self.TEST, "c12")
                        self._pre(tc)
                        self._post(tc, status="FAILED", exitCode=1, **({"stepIdx": 12} if step else {}))
                        if not early:
                            self._user_row()
                        if final == "pre":
                            self._call(1, 13)
                        else:
                            self._stop()
                        st = self.state()
                        self.assertEqual(st["consecutiveCmdFailures"], 1)
                        self.assertTrue(st["turnSourceEdited"])
                        if final == "pre":
                            for i in (13, 14):
                                self._done(i, self.TEST, 1)
                            st = self.state()
                            self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))

    def test_G_late_user_row_keeps_newer_edits_regardless_of_initial_steps(self):
        """场景 G：用户行步号 10 晚到、编辑步号 11、测试步号 12；initialNumSteps 为 9/10/缺省时 PreInvocation 与 Stop 一致保留。"""
        for init in (9, 10, None):
            for final in ("pre", "stop"):
                for fail in (True, False):
                    with self.subTest(init=init, final=final, fail=fail):
                        self._turn_case(f"g-{init}-{final}-{fail}")
                        self._call(3, 0)
                        self._call(0, init)
                        self._user_row()
                        self._edit_step11()
                        if fail:
                            self._logged(12, self.TEST, 1)
                        if final == "pre":
                            self._call(1, 13)
                        stop = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        self.assertEqual((rep["passed"], stop.get("decision")), (False if fail else None, "continue"))

    def test_H_round10_fields_compatibility_and_sanitization(self):
        """第十轮新增字段（evidenceFloor/evidenceTruncated/turnPendingSeq）兼容旧会话并净化损坏项。"""
        self._reset_case("r10-h-compat")
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["evidenceFloor"] = {
            "k1": {"rev": 1, "seq": 3, "kind": "direct_fail", "code": 1, "label": "npm test"},
            "k2": {"rev": 1, "seq": 3, "kind": "bogus"},
            "k3": "bad",
        }
        raw["turnPendingSeq"] = "bad"
        path.write_text(json.dumps(raw), encoding="utf-8")
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(list(repaired["evidenceFloor"]), ["k1"])
        self.assertEqual(repaired["turnPendingSeq"], 0)

    def test_I_adversarial_upgrade_and_turn_edges(self):
        """对抗自检补强：第九轮升级不重复播种、在途 RUNNING 升级取消不留幽灵、满载旧账本标截断、新文案不继承歧义旧轮。"""
        lint, test = self.LINT, self.TEST

        # 1. 第九轮会话（已有未满 evidenceLog、无 evidenceFloor）升级后取消最新通过：必须恢复账本内原失败而非降为 unknown
        self._reset_case("r10-i-r9-upgrade-exact")
        self._logged(1, lint, 1)
        self._logged(2, test, 0)
        self._logged(3, lint, 0)
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        for key in ("evidenceFloor", "evidenceTruncated"):
            raw.pop(key, None)
        path.write_text(json.dumps(raw), encoding="utf-8")
        loaded = load_session(self.cid, self.data)
        self.assertEqual(loaded["evidenceFloor"], {})
        self.assertFalse(loaded["evidenceTruncated"])
        self._post(self._tc(lint, "c3"), stepIdx=3, status="CANCELLED")
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], False)
        self.assertTrue(any(r["name"] == lint and r["status"] == "failed" for r in rep["checks"]))

        # 2. 旧会话（无 evidenceFloor）中存在在途 RUNNING 调用（checks 为 unknown 且在 pendingReconciles），升级后取消不留幽灵 unknown
        self._reset_case("r10-i-legacy-running-cancel")
        self._logged(1, test, 0)
        c_run = self._tc(lint, "c_run")
        self._pre(c_run)
        self._post(c_run, stepIdx=2, status="RUNNING")
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        for key in ("evidenceLog", "evidenceFloor", "evidenceTruncated"):
            raw.pop(key, None)
        path.write_text(json.dumps(raw), encoding="utf-8")
        self._post(c_run, stepIdx=2, status="CANCELLED")
        rep2 = build_verification_report(self.cid, self.data)
        self.assertIs(rep2["passed"], True)
        self.assertFalse(any(r["status"] == "unknown" for r in rep2["checks"]))

        # 3. 第九轮满载账本（128 条）升级时标记 evidenceTruncated=True，取消后保守拦截不恢复通过
        self._reset_case("r10-i-r9-full-ledger-upgrade")
        for i in range(1, 131):
            self._done(i, test if i % 2 else lint, 0)
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.pop("evidenceFloor", None)
        raw.pop("evidenceTruncated", None)
        self.assertEqual(len(raw["evidenceLog"]), 128)
        path.write_text(json.dumps(raw), encoding="utf-8")
        self.assertTrue(load_session(self.cid, self.data)["evidenceTruncated"])

        # 4. 歧义回合编辑+失败且旧用户行晚落盘后，用户发不同新文案（新行尚未落盘）不得把旧轮编辑/失败带入新回合
        self._turn_case("i-input-changed-no-bleed")
        self._call(3, 0)
        self._call(0, 10)
        self._edit_step11()
        self._logged(12, self.TEST, 1)
        # 旧轮 step 10 的同文案 USER_INPUT 晚落盘
        self._user_row()
        # 第 3 轮发全新只读文案（新用户行尚未落盘，transcript 最新仍是 step 10）
        self.event("PreInvocation", lastUserInput="不要修改代码，仅总结现状", invocationNum=0, initialNumSteps=15,
                   transcriptPath=str(self.tp))
        st = self.state()
        self.assertFalse(st["turnSourceEdited"])
        self.assertEqual(st["editedSourceFiles"], [])
        self.assertEqual(st["consecutiveCmdFailures"], 0)
        self.assertEqual(self._stop(), {})

        # 5. turnPendingSeq 负数净化
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["turnPendingSeq"] = -3
        path.write_text(json.dumps(raw), encoding="utf-8")
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["turnPendingSeq"], 0)


class EleventhRoundAuditRegressionTests(_AuditRegressionBase):
    """第十一轮复检发现的边界回归：旧会话水位顺序与目录迁移、截断后组合撤销、结算摘要窗口与回合切换。"""

    LINT, TEST = "npm run lint", "npm test"

    def _logged(self, step: int, cmd: str, code: int, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _done(self, step: int, cmd: str, code: int = 0) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._post(tc, stepIdx=step, status="DONE", exitCode=code)

    def _strip(self, *keys: str, **patch) -> dict:
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        for key in keys:
            raw.pop(key, None)
        raw.update(patch)
        path.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def test_B_legacy_tainted_floor_blocks_older_late_success(self):
        """场景 B：旧会话升级后撤销最新通过，水位降为 unknown；更早调用的迟到成功不得覆盖中间失败。"""
        test, lint = self.TEST, self.LINT
        for late_first in (False, True):
            with self.subTest(late_first=late_first):
                self._reset_case(f"r11-b-{late_first}")
                c2 = self._tc(test, "c2")
                self._pre(c2)
                self._done(3, test, 1)
                self._done(4, test, 0)
                # 模拟旧版落盘：无证据账本与水位
                self._strip("evidenceLog", "evidenceFloor", "evidenceTruncated")
                if late_first:
                    self._post(c2, stepIdx=2, status="DONE", exitCode=0)
                self._post(self._tc(test, "c4"), stepIdx=4, status="CANCELLED")
                if not late_first:
                    self._post(c2, stepIdx=2, status="DONE", exitCode=0)
                self._done(5, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                # 更晚的同范围有效检查可解除阻塞
                self._done(6, test, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_legacy_anchor_without_source_migrates_to_unique_workspace_root(self):
        """场景 C：旧会话锚点无来源且尚无检查证据时，子目录锚点（含多根场景）迁移为工作区根；原本即多根之一则保持原根锁定。"""
        test = self.TEST
        child = self.workspace / "beta"
        other = self.root / "other"
        child.mkdir(exist_ok=True)
        other.mkdir(exist_ok=True)
        for init_dir, where, roots in (("child", "child", 1), ("child", "root", 1), ("child", "child", 2), ("child", "root", 2), ("other", "other", 2)):
            with self.subTest(init_dir=init_dir, where=where, roots=roots):
                self.cid = f"r11-c-{init_dir}-{where}-{roots}"
                tp = self.root / f"{self.cid}" / "transcript.jsonl"
                tp.parent.mkdir(parents=True, exist_ok=True)
                save_config(dict(deliveryTestGate=True, requiredChecks=[test]), data_dir=self.data)

                def send(name, cwd, ws=True, **kw):
                    if ws:
                        paths = [str(self.workspace)] + ([str(other)] if roots == 2 else [])
                        kw["workspacePaths"] = paths
                    return process_hook_event(dict(hookEventName=name, conversationId=self.cid, cwd=str(cwd),
                                                   transcriptPath=str(tp), **kw), self.data)

                start_cwd = other if init_dir == "other" else child
                send("PreInvocation", start_cwd, False, lastUserInput="修复接口", initialNumSteps=0, invocationNum=0)
                self._strip("scopeAnchorSource")
                send("PostToolUse", self.workspace, toolCall={"name": "edit_file", "id": "e1",
                                                              "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=1)
                cwd = other if where == "other" else (child if where == "child" else self.workspace)
                call = self._tc(test, "c2")
                send("PreToolUse", cwd, toolCall=call)
                send("PostToolUse", cwd, toolCall=call, stepIdx=2, status="DONE", exitCode=0)
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(self.state()["scopeAnchorSource"], "ws")
                self.assertEqual(rep["passed"], True if where in ("root", "other") else None)

    def test_AD_truncated_history_keeps_revoked_chain_blocking(self):
        """场景 A/D：历史截断后撤销整组通过，原组合失败已不可恢复时保留组合阻塞；分别补跑成员不能解除。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        self._reset_case("r11-ad-truncated", required=[test])
        self._done(1, chain, 1)
        self._logged(2, chain, 0)
        # 模拟历史截断：原组合失败已同时离开账本与水位
        raw = self._strip()
        raw["evidenceLog"] = [r for r in raw["evidenceLog"] if not (r["status"] == "failed")]
        raw["evidenceFloor"] = {}
        raw["evidenceTruncated"] = True
        (self.data / "sessions" / f"{self.cid}.json").write_text(json.dumps(raw), encoding="utf-8")
        self._post(self._tc(chain, "c2"), stepIdx=2, status="CANCELLED")
        self._done(3, lint, 0)
        self._done(4, test, 0)
        rep = build_verification_report(self.cid, self.data)
        self.assertIsNot(rep["passed"], True)
        self.assertTrue(any(r["status"] == "unknown" and r["blocking"] for r in rep["checks"]))
        # 同目录整组重跑通过后解除
        self._done(5, chain, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

        # 对照：完整历史下取消首次整组调用不产生多余阻塞
        self._reset_case("r11-ad-intact", required=[test])
        self._done(1, test, 0)
        self._logged(2, chain, 0)
        self._post(self._tc(chain, "c2"), stepIdx=2, status="CANCELLED")
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_E_settled_pass_survives_many_plain_or_check_calls(self):
        """场景 E：仍作为通过依据的结算摘要不被 128+ 次普通命令或其他检查挤掉，迟到取消仍能撤回。"""
        test, lint = self.TEST, self.LINT
        for filler in ("pwd", lint):
            with self.subTest(filler=filler):
                self._reset_case(f"r11-e-{filler.replace(' ', '_')}")
                self._logged(1, test, 1)
                self._logged(2, test, 0)
                for i in range(3, 3 + 130):
                    self._done(i, filler, 0)
                self._post(self._tc(test, "c2"), stepIdx=2, status="CANCELLED")
                self._done(200, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    # ---- F/G/H：回合切换 ----

    def _turn_case(self, tag: str) -> None:
        self.cid = f"r11-{tag}"
        self.tp = self.root / f"r11_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(deliveryTestGate=True, requiredChecks=[self.TEST],
                  circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "content": "修复接口"}])
        self.event("PreInvocation", lastUserInput="修复接口", transcriptPath=str(self.tp))
        self._edit("e1")
        self._call(3, 0)

    def _call(self, inv: int, init: int | None, text: str = "修复接口") -> None:
        kw = {} if init is None else {"initialNumSteps": init}
        self.event("PreInvocation", lastUserInput=text, invocationNum=inv, transcriptPath=str(self.tp), **kw)

    def _user_row(self, text: str = "修复接口") -> None:
        self._append_jsonl(self.tp, [{"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT",
                                      "status": "DONE", "content": text}])

    def test_F_new_text_stepless_failure_kept_after_row_catchup(self):
        """场景 F：新文案回合用户行晚落盘、再次收到序号 0 调用时，本轮无步号失败仍计入，三次失败触发熔断。"""
        for text in ("修正参数", "修复接口"):
            with self.subTest(text=text):
                self._turn_case(f"f-{text == '修复接口'}")
                self._call(0, 10, text)
                self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=11)
                tc = self._tc(self.TEST, "c12")
                self._pre(tc)
                self._post(tc, status="FAILED", exitCode=1)
                self._user_row(text)
                self._call(0, 13, text)
                self.assertEqual(self.state()["consecutiveCmdFailures"], 1)
                for i in (13, 14):
                    c = self._tc(self.TEST, f"c{i}")
                    self._pre(c)
                    self._post(c, stepIdx=i, status="FAILED", exitCode=1)
                st = self.state()
                self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))

    def test_G_system_notice_does_not_end_pending_confirmation(self):
        """场景 G：无关任务通知先于晚到用户行出现时，Stop 仍识别新用户行并清除旧轮编辑，不多余重试。"""
        for final in ("stop", "pre"):
            with self.subTest(final=final):
                self._turn_case(f"g-{final}")
                self._logged(2, self.TEST, 1)
                self._call(0, 10)
                self._append_jsonl(self.tp, [{"step_index": 11, "type": "SYSTEM_MESSAGE", "source": "SYSTEM",
                                              "status": "DONE",
                                              "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n'}])
                self._call(1, 12)
                self._user_row()
                if final == "pre":
                    self._call(2, 13)
                stop = self._stop()
                self.assertEqual((stop.get("decision"), self.state()["turnSourceEdited"]), (None, False))

    def test_H_stepless_edit_in_pending_turn_survives_retroactive_reset(self):
        """场景 H：歧义回合中无步号编辑（推算步号不晚于用户行）在用户行补到后按编辑次序保留，失败仍要求重试。"""
        for init in (9, None):
            for final in ("stop", "pre"):
                with self.subTest(init=init, final=final):
                    self._turn_case(f"h-{init}-{final}")
                    self._call(0, init)
                    self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}})
                    self._logged(12, self.TEST, 1)
                    self._user_row()
                    if final == "pre":
                        self._call(1, 13)
                    stop = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    self.assertEqual((rep["passed"], stop.get("decision")), (False, "continue"))
                    self.assertTrue(self.state()["turnSourceEdited"])

    def test_I_round11_fields_sanitization(self):
        """第十一轮新增字段（editSeq/turnPendingEditSeq/turnEditOrder）兼容旧会话并净化损坏项。"""
        self._reset_case("r11-i-compat")
        raw = self._strip("editSeq", "turnPendingEditSeq", "turnEditOrder")
        loaded = load_session(self.cid, self.data)
        self.assertFalse(loaded["stateRecovered"])
        self.assertEqual((loaded["editSeq"], loaded["turnPendingEditSeq"], loaded["turnEditOrder"]), (0, 0, {}))
        self._strip(editSeq=-1, turnEditOrder={"ok.py": 2, ".env.local": 3, "bad.py": "x"})
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["editSeq"], 0)
        self.assertEqual(repaired["turnEditOrder"], {"ok.py": 2})


class TwelfthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十二轮复检发现的边界回归：账本/水位绑定调用键、终态去重刷新、截断组合顺序下界、旧会话步号撤销、多根迁移与回合状态机。"""

    LINT, TEST = "npm run lint", "npm test"

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _cancel(self, step: int, cmd: str) -> None:
        self._post(self._tc(cmd, f"c{step}"), stepIdx=step, status="CANCELLED")

    def _patch_state(self, **patch) -> dict:
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.update(patch)
        path.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def test_A_post_conflict_duplicate_success_cannot_allocate_new_pass(self):
        """场景 A：超出 128 次普通调用后，冲突改判失败或撤销取消后再次收到同 ID 旧成功回调，绝不当作新执行通过。"""
        test, lint = self.TEST, self.LINT
        for mode in ("fail_done", "cancel_done", "cancel_log"):
            with self.subTest(mode=mode):
                self._reset_case(f"r12-a-{mode}")
                self._logged(2, test, 1)
                self._logged(3, test, 0)
                for i in range(4, 132):
                    self._logged(i, "pwd", 0)
                if mode == "fail_done":
                    self._post(self._tc(test, "c3"), stepIdx=3, status="FAILED", exitCode=1)
                else:
                    self._cancel(3, test)
                if mode.endswith("_done"):
                    self._post(self._tc(test, "c3"), stepIdx=3, status="DONE", exitCode=0)
                else:
                    self._post(self._tc(test, "c3"), stepIdx=3)
                self._logged(135, lint, 0)
                rep = build_verification_report(self.cid, self.data)
                self.assertIsNot(rep["passed"], True)
                self.assertEqual(self._stop().get("decision"), "continue")

    def test_IJBC_evicted_history_candidates_and_chains_remain_revocable(self):
        """场景 I/J/B/C：126/127/128 次其他检查后正反取消多次单项成功或组合通过，均能追溯原调用并阻断误通过。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        other = "pytest test_imports.py"
        # I：两次单项成功 + 126 次 lint，正反顺序均取消
        for rev_order in (False, True):
            with self.subTest(case="I", reverse=rev_order):
                self._reset_case(f"r12-i-{rev_order}")
                self._logged(2, other, 0)
                self._logged(3, test, 0)
                self._logged(4, test, 0)
                for i in range(5, 131):
                    self._logged(i, lint, 0)
                for s in ([4, 3] if rev_order else [3, 4]):
                    self._cancel(s, test)
                self._logged(140, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self._logged(141, test, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

        # C：失败后两次成功 + 127 次 lint，正反顺序均取消
        for rev_order in (False, True):
            with self.subTest(case="C", reverse=rev_order):
                self._reset_case(f"r12-c-{rev_order}")
                self._logged(2, test, 1)
                self._logged(3, test, 0)
                self._logged(4, test, 0)
                for i in range(5, 132):
                    self._logged(i, lint, 0)
                for s in ([4, 3] if rev_order else [3, 4]):
                    self._cancel(s, test)
                self._logged(140, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

        # J & B：组合失败后重跑组合成功 + 127/128 次交替成员，取消整组后分别补跑成员不得通过
        for fill, with_other in ((127, True), (128, False)):
            with self.subTest(case="JB", fill=fill, with_other=with_other):
                self._reset_case(f"r12-jb-{fill}-{with_other}")
                self._logged(2, chain, 1)
                if with_other:
                    self._logged(3, other, 0)
                    c_step = 4
                else:
                    c_step = 3
                self._logged(c_step, chain, 0)
                for i in range(c_step + 1, c_step + 1 + fill):
                    self._logged(i, lint if i % 2 else test, 0)
                self._cancel(c_step, chain)
                self._logged(200, lint, 0)
                self._logged(201, test, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self._logged(202, chain, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_D_truncated_chain_revocation_records_floor_blocking_older_pass(self):
        """场景 D：历史截断撤销整组后写入顺序下界，比被撤销序号更早的迟到整组成功不得解除阻塞。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        self._reset_case("r12-d-late-old-chain")
        c_old = self._tc(chain, "c2")
        self._pre(c_old)
        self._row(2, 0, "c2")
        self._logged(3, chain, 1)
        self._logged(4, chain, 0)
        # 模拟旧版账本满载截断：仅留本次成功在账本中，原失败已不可见
        raw = self.state()
        raw["evidenceLog"] = [r for r in raw["evidenceLog"] if r.get("seq") == raw["chainPasses"][next(iter(raw["chainPasses"]))]["seq"]]
        raw["evidenceFloor"] = {}
        raw["evidenceTruncated"] = True
        self._patch_state(evidenceLog=raw["evidenceLog"], evidenceFloor={}, evidenceTruncated=True)
        self._cancel(4, chain)
        # 更早的 c2 成功迟到：绝不能解除阻塞
        self._post(c_old, stepIdx=2)
        self._logged(5, lint, 0)
        self._logged(6, test, 0)
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
        # 更新的整组重跑通过后才解除阻塞
        self._logged(7, chain, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_E_legacy_evicted_call_without_ekey_revoked_by_step_not_affecting_newer_ekey(self):
        """场景 E：旧会话升级前已挤出 recentCalls/settledCalls 且账本无 ekey，按精确步号撤销原通过且不误伤新版同名检查。"""
        test, lint = self.TEST, self.LINT
        self._reset_case("r12-e-legacy-step")
        self._logged(2, test, 1)
        self._logged(3, test, 0)
        raw = self.state()
        for rec in raw["evidenceLog"]:
            rec.pop("ekey", None)
        self._patch_state(recentCalls=[], settledCalls={}, evidenceLog=raw["evidenceLog"])
        self._cancel(3, test)
        self._logged(4, lint, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], False)
        # 补跑新版带 ekey 的 test 通过后，再收到更早无记录调用的取消不得误撤新版通过
        self._logged(5, test, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
        self._post(self._tc(test, "c_unrelated_old"), stepIdx=2, status="CANCELLED")
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    # ---- G / H / K：系统通知、首次 Stop 与二次重启交错下的回合状态机 ----

    def _r12_turn_case(self, tag: str) -> None:
        self.cid = f"r12-{tag}"
        self.tp = self.root / f"r12_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(deliveryTestGate=True, requiredChecks=[self.TEST],
                  circuitBreakerThreshold=3, circuitBreakerMode="force_ask")
        self._append_jsonl(self.tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT",
                                      "status": "DONE", "content": "修复接口"}])
        self.event("PreInvocation", lastUserInput="修复接口", invocationNum=3, initialNumSteps=0,
                   transcriptPath=str(self.tp))
        self._post({"name": "edit_file", "id": "e1", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=1)

    def _inv(self, n: int, start: int, text: str = "修复接口") -> None:
        self.event("PreInvocation", lastUserInput=text, invocationNum=n, initialNumSteps=start,
                   transcriptPath=str(self.tp))

    def _notice(self, step: int) -> None:
        self._append_jsonl(self.tp, [{"step_index": step, "type": "SYSTEM_MESSAGE", "source": "SYSTEM",
                                      "status": "DONE",
                                      "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n'}])

    def _msg(self, step: int, text: str = "修复接口") -> None:
        self._append_jsonl(self.tp, [{"step_index": step, "type": "USER_INPUT", "source": "USER_EXPLICIT",
                                      "status": "DONE", "content": text}])

    def test_G_notice_before_same_text_restart_preserves_stepless_edit_and_failure(self):
        """场景 G：同文案重启前已有无关任务通知，仍建立待确认起点，保留随后无步号编辑与失败直至熔断。"""
        for equal in (False, True):
            with self.subTest(equal=equal):
                self._r12_turn_case(f"g-{equal}")
                self._notice(8)
                self._inv(0, 10 if equal else 9)
                self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}})
                tc = self._tc(self.TEST, "c12")
                self._pre(tc)
                self._post(tc, status="FAILED", exitCode=1)
                self._msg(10)
                self._inv(1, 13)
                st = self.state()
                self.assertTrue(st["turnSourceEdited"])
                self.assertEqual(st["consecutiveCmdFailures"], 1)
                for i in (13, 14):
                    c = self._tc(self.TEST, f"c{i}")
                    self._pre(c)
                    self._post(c, stepIdx=i, status="FAILED", exitCode=1)
                st = self.state()
                self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))

    def test_H_first_stop_with_notice_keeps_pending_confirm_for_late_user_row(self):
        """场景 H：首次 Stop 看到无关通知并拉回 continue 时保留待确认，晚到用户行到达后第二次 Stop 清空旧轮不多余重试。"""
        self._r12_turn_case("h-late")
        self._logged(2, self.TEST, 1)
        self._inv(0, 10)
        self._notice(11)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertTrue(self.state()["turnPendingConfirm"])
        self._inv(1, 12)
        self._msg(12)
        self._logged(14, "pwd", 0)
        stop2 = self._stop()
        st = self.state()
        self.assertIsNone(stop2.get("decision"))
        self.assertFalse(st["turnSourceEdited"])
        self.assertEqual(st.get("lastUserInputStep"), 12)

    def test_K_second_restart_before_new_text_user_row_keeps_original_floor(self):
        """场景 K：新文案回合在用户行落盘前发生二次 invocationNum=0 重启，保留原起点不丢本轮无步号编辑与失败。"""
        for more in (False, True):
            with self.subTest(more=more):
                self._r12_turn_case(f"k-{more}")
                text = "修正参数"
                self._inv(0, 9, text)
                self._post({"name": "edit_file", "id": "e2", "args": {"Path": str(self.workspace / "app.ts")}})
                tc = self._tc(self.TEST, "c12")
                self._pre(tc)
                self._post(tc, status="FAILED", exitCode=1)
                self._inv(0, 13, text)
                self._msg(10, text)
                if more:
                    for i in (15, 16):
                        c = self._tc(self.TEST, f"c{i}")
                        self._pre(c)
                        self._post(c, stepIdx=i, status="FAILED", exitCode=1)
                stop = self._stop()
                st = self.state()
                self.assertTrue(st["turnSourceEdited"])
                if more:
                    self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))
                else:
                    self.assertEqual((st["consecutiveCmdFailures"], stop.get("decision")), (1, "continue"))

    def test_L_round12_ekey_and_floor_members_sanitization(self):
        """第十二轮新增可选字段（evidenceLog.ekey、evidenceFloor.ekey/members）净化损坏项并保留合法项。"""
        self._reset_case("r12-l-sanitize")
        self._patch_state(
            evidenceLog=[
                {"seq": 1, "rev": 1, "key": "k1", "status": "passed", "code": 0, "label": "npm test", "members": [], "cancelled": False, "ekey": "ev1"},
                {"seq": 2, "rev": 1, "key": "k2", "status": "passed", "code": 0, "label": "npm test", "members": [], "cancelled": False, "ekey": 123},
            ],
            evidenceFloor={
                "k1": {"rev": 1, "seq": 1, "kind": "chain_pass", "code": 0, "label": "chain", "ekey": "ev1", "members": ["m1", "m2"]},
                "k2": {"rev": 1, "seq": 2, "kind": "direct_pass", "code": 0, "label": "t", "ekey": "", "members": [1]},
            },
        )
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["evidenceLog"][0].get("ekey"), "ev1")
        self.assertNotIn("ekey", repaired["evidenceLog"][1])
        self.assertEqual(repaired["evidenceFloor"]["k1"].get("ekey"), "ev1")
        self.assertEqual(repaired["evidenceFloor"]["k1"].get("members"), ["m1", "m2"])
        self.assertNotIn("ekey", repaired["evidenceFloor"]["k2"])
        self.assertNotIn("members", repaired["evidenceFloor"]["k2"])


class ThirteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十三轮复检发现的回归与边界场景：普通命令冲突熔断、旧会话升级取消、无 callId 精确步号、128 次后取消重放、双重启边界与多用户行交错。"""

    LINT, TEST = "npm run lint", "npm test"
    PLAIN = "python3 scripts/missing.py"

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _cancel(self, step: int, cmd: str) -> None:
        self._post(self._tc(cmd, f"c{step}"), stepIdx=step, status="CANCELLED")

    def _patch_state(self, **patch) -> dict:
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.update(patch)
        path.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def _r13_turn_case(self, tag: str) -> None:
        self.cid = f"r13-{tag}"
        self.tp = self.root / f"r13_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            requiredChecks=[self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
        )
        self._append_jsonl(
            self.tp,
            [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "修复接口"}],
        )
        self.event(
            "PreInvocation",
            lastUserInput="修复接口",
            invocationNum=3,
            initialNumSteps=0,
            transcriptPath=str(self.tp),
        )
        self._post({"name": "edit_file", "id": "e1", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=1)

    def _inv(self, n: int, start: int, text: str = "修复接口") -> None:
        self.event(
            "PreInvocation",
            lastUserInput=text,
            invocationNum=n,
            initialNumSteps=start,
            transcriptPath=str(self.tp),
        )

    def _notice(self, step: int) -> None:
        self._append_jsonl(
            self.tp,
            [{
                "step_index": step,
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM",
                "status": "DONE",
                "content": 'Task id "task6" finished with result:\nCommand exited with code 0.\n',
            }],
        )

    def _msg(self, step: int, text: str = "修复接口") -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": text}],
        )

    def test_A_plain_command_late_failure_error_and_cancel_account_breaker(self):
        """场景 A：非只读普通命令的迟到 FAILED/error 与 CANCELLED 正确回溯 outcomeLog 并触发熔断（含旧会话无 ekey 与省略 callId）。"""
        for mode in ("late", "late_error", "late_legacy_no_ekey", "late_no_id"):
            with self.subTest(mode=mode):
                self._reset_case(f"r13-a-{mode}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.PLAIN, 0)
                if mode == "late_legacy_no_ekey":
                    raw = self.state()
                    for rec in raw["outcomeLog"]:
                        rec.pop("ekey", None)
                    self._patch_state(outcomeLog=raw["outcomeLog"])
                tc3 = self._tc(self.PLAIN, None if mode == "late_no_id" else "c3")
                if mode == "late_error":
                    self._post(tc3, stepIdx=3, error="Command failed")
                else:
                    self._post(tc3, stepIdx=3, status="FAILED", exitCode=1)
                self._logged(4, self.PLAIN, 1)
                self._logged(5, self.PLAIN, 1)
                st = self.state()
                self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))
                self.assertEqual(self._stop().get("decision"), "continue")

        # 两次失败后普通命令成功但随后被取消：恢复为连续失败 2 次，第 3 次失败触发熔断；未取消则仅计 1 次
        for cancelled in (True, False):
            with self.subTest(cancelled=cancelled):
                self._reset_case(f"r13-a-cancel-{cancelled}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.PLAIN, 1)
                self._logged(4, self.PLAIN, 2)
                self._logged(5, self.PLAIN, 0)
                if cancelled:
                    self._cancel(5, self.PLAIN)
                self._logged(6, self.PLAIN, 1)
                st = self.state()
                if cancelled:
                    self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))
                else:
                    self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (1, False))

    def test_B_legacy_recent_call_with_evicted_settled_revokes_single_and_chain(self):
        """场景 B：旧会话升级后调用仍在 recentCalls 但已被挤出 settledCalls 且账本无 ekey，正反取消单项或组合通过均能正确撤销且不误伤更高步号全新调用。"""
        lint, test = self.LINT, self.TEST
        chain = f"{lint} && {test}"
        for rev_order in (False, True):
            with self.subTest(case="single", reverse=rev_order):
                self._reset_case(f"r13-b-single-{rev_order}")
                self._logged(3, "pytest test_imports.py", 0)
                self._logged(4, test, 0)
                self._logged(5, test, 0)
                raw = self.state()
                # 模拟 8168cf9 升级：c4/c5 仍在 recentCalls，账本无 ekey/step，且 c4 已从 settledCalls 挤出
                c4_key = fingerprint("c4")
                for rec in raw["evidenceLog"]:
                    rec.pop("ekey", None)
                    rec.pop("step", None)
                settled = {k: {fk: fv for fk, fv in v.items() if fk != "step"} for k, v in raw["settledCalls"].items() if k != c4_key}
                self._patch_state(evidenceLog=raw["evidenceLog"], settledCalls=settled, outcomeLog=[])
                # 红队防线：更高步号的全新未执行调用（跳过 PreToolUse）不得误撤旧版已通过检查
                self._post(self._tc(test, "c99"), stepIdx=99, status="CANCELLED")
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
                for step in ([5, 4] if rev_order else [4, 5]):
                    self._cancel(step, test)
                self._logged(6, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self.assertEqual(self._stop().get("decision"), "continue")

        # 组合失败后整组通过，升级时 c4 留在 recentCalls 但已滚出 settledCalls 且无 ekey
        self._reset_case("r13-b-chain")
        self._logged(2, chain, 1)
        self._logged(4, chain, 0)
        raw = self.state()
        for rec in raw["evidenceLog"]:
            rec.pop("ekey", None)
            rec.pop("step", None)
        self._patch_state(evidenceLog=raw["evidenceLog"], settledCalls={}, outcomeLog=[])
        self._cancel(4, chain)
        self._logged(5, lint, 0)
        self._logged(6, test, 0)
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
        self._logged(7, chain, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_legacy_evicted_from_all_windows_revokes_without_harming_newer_ekey(self):
        """场景 C：旧会话升级后 c3 已滚出 recentCalls/settledCalls/outcomeLog 且仅留无 ekey 账本/水位，取消 c3 正确撤销且不误伤后续带 ekey 的新版通过。"""
        test, lint = self.TEST, self.LINT
        for in_floor in (False, True):
            with self.subTest(in_floor=in_floor):
                self._reset_case(f"r13-c-{in_floor}")
                self._logged(2, test, 1)
                self._logged(3, test, 0)
                if in_floor:
                    for i in range(4, 132):
                        self._logged(i, lint, 0)
                raw = self.state()
                for rec in raw["evidenceLog"]:
                    rec.pop("ekey", None)
                    rec.pop("step", None)
                for fv in raw["evidenceFloor"].values():
                    fv.pop("ekey", None)
                    fv.pop("step", None)
                c3_key = fingerprint("c3")
                recent = [k for k in raw["recentCalls"] if k != c3_key]
                settled = {k: v for k, v in raw["settledCalls"].items() if k != c3_key}
                self._patch_state(
                    recentCalls=recent,
                    settledCalls=settled,
                    outcomeLog=[],
                    evidenceLog=raw["evidenceLog"],
                    evidenceFloor=raw["evidenceFloor"],
                )
                self._cancel(3, test)
                self._logged(140, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self._logged(141, test, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)
                # 新版带 ekey 的 test 通过后，收到其他无记录旧调用取消不得误撤新版通过
                self._post(self._tc(test, "c_legacy_other"), stepIdx=2, status="CANCELLED")
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_D_omit_call_id_cancels_exact_step_without_revoking_newer_pass(self):
        """场景 D：跨回合清空 outcomeLog 后省略 callId 取消：按精确步号撤销目标，绝不拿旧步号误撤最新通过（兼容旧会话无 step 且后跟其他检查）。"""
        test, lint = self.TEST, self.LINT
        for fresh in (True, False):
            for cancel_step, after_lint in ((2, False), (4, False), (2, True), (4, True)):
                with self.subTest(fresh=fresh, cancel_step=cancel_step, after_lint=after_lint):
                    self._reset_case(f"r13-d-{fresh}-{cancel_step}-{after_lint}")
                    self._logged(2, test, 0)
                    self._logged(3, test, 1)
                    self._logged(4, test, 0)
                    if after_lint:
                        self._logged(5, lint, 0)
                    self._msg(6, "检查修复")
                    self._inv(0, 7, "检查修复")
                    if not fresh:
                        raw = self.state()
                        for rec in raw["evidenceLog"]:
                            rec.pop("ekey", None)
                            rec.pop("step", None)
                        settled = {k: {fk: fv for fk, fv in v.items() if fk != "step"} for k, v in raw["settledCalls"].items()}
                        self._patch_state(evidenceLog=raw["evidenceLog"], settledCalls=settled)
                    self._post(self._tc(test, None), stepIdx=cancel_step, status="CANCELLED")
                    self._logged(8, lint, 0)
                    passed = build_verification_report(self.cid, self.data)["passed"]
                    if cancel_step == 4:
                        self.assertIsNot(passed, True)
                    else:
                        self.assertIs(passed, True)

    def test_E_background_wake_then_same_text_resend_clears_old_turn_and_untrips_mixed_breaker(self):
        """场景 E：后台唤醒期间发生无步号编辑与失败，随后同文案真重发并晚落盘 USER_INPUT 时精准清理旧轮，且解除混算误熔断但绝不自动解锁真实旧熔断。"""
        for via_pre in (False, True):
            with self.subTest(case="clear", via_pre=via_pre):
                self._r13_turn_case(f"e-clear-{via_pre}")
                self._notice(8)
                self._inv(0, 9)
                self._post({"name": "edit_file", "id": "e11", "args": {"Path": str(self.workspace / "app.ts")}})
                c12 = self._tc(self.TEST, "c12")
                self._pre(c12)
                self._post(c12, status="FAILED", exitCode=1)
                self._inv(0, 19)
                self._msg(20)
                if via_pre:
                    self._inv(1, 22)
                stop = self._stop()
                st = self.state()
                self.assertIsNone(stop.get("decision"))
                self.assertFalse(st["turnSourceEdited"])
                self.assertEqual(st["consecutiveCmdFailures"], 0)
                self.assertEqual(st.get("lastUserInputStep"), 20)

        # 混算误熔断：旧轮仅 1 次失败未熔断，重发后新轮 2 次失败先混算触发熔断，晚到 msg(20) 后清误熔断并保留 2 次真实失败
        self._r13_turn_case("e-late-more")
        self._notice(8)
        self._inv(0, 9)
        self._post({"name": "edit_file", "id": "e11", "args": {"Path": str(self.workspace / "app.ts")}})
        c12 = self._tc(self.TEST, "c12")
        self._pre(c12)
        self._post(c12, status="FAILED", exitCode=1)
        self._inv(0, 19)
        self._msg(20)
        for i in (21, 22):
            c = self._tc(self.TEST, f"c{i}")
            self._pre(c)
            self._post(c, stepIdx=i, status="FAILED", exitCode=1)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        stop = self._stop()
        st = self.state()
        self.assertIsNone(stop.get("decision"))
        self.assertFalse(st["turnSourceEdited"])
        self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (2, False))

        # 安全底线：若在重发前旧轮已真正触发熔断，晚到 msg(20) 绝不得自动解锁
        self._r13_turn_case("e-real-tripped")
        self._notice(8)
        self._inv(0, 9)
        for i in (10, 11, 12):
            c = self._tc(self.TEST, f"c{i}")
            self._pre(c)
            self._post(c, status="FAILED", exitCode=1)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        self._inv(0, 19)
        self._msg(20)
        self._stop()
        self.assertTrue(self.state()["circuitBreakerTripped"])

    def test_F_multiple_delayed_user_rows_with_notice_starts_new_turn(self):
        """场景 F：userRowPending 期间同时补落两条显式 USER_INPUT 并伴随系统通知时切入新回合，仅落单条时仍补齐步号保留本轮。"""
        text = "修正参数"
        for mode in ("notice", "quiet", "notice_stepless", "single"):
            with self.subTest(mode=mode):
                self._r13_turn_case(f"f-{mode}")
                self._inv(0, 5, text)
                if mode == "notice_stepless":
                    self._post({"name": "edit_file", "id": "e6", "args": {"Path": str(self.workspace / "app.ts")}})
                    c7 = self._tc(self.TEST, "c7")
                    self._pre(c7)
                    self._post(c7, status="FAILED", exitCode=1)
                else:
                    self._post({"name": "edit_file", "id": "e6", "args": {"Path": str(self.workspace / "app.ts")}}, stepIdx=6)
                    c7 = self._tc(self.TEST, "c7")
                    self._pre(c7)
                    self._post(c7, stepIdx=7, status="FAILED", exitCode=1)
                self._msg(5, text)
                if mode != "single":
                    self._msg(8, text)
                if mode != "quiet":
                    self._notice(9)
                self._inv(0, 10, text)
                stop = self._stop()
                st = self.state()
                if mode == "single":
                    self.assertTrue(st["turnSourceEdited"])
                    self.assertEqual(st["consecutiveCmdFailures"], 1)
                    self.assertEqual(stop.get("decision"), "continue")
                else:
                    self.assertFalse(st["turnSourceEdited"])
                    self.assertEqual(st["consecutiveCmdFailures"], 0)
                    self.assertEqual(st.get("lastUserInputStep"), 8)
                    self.assertIsNone(stop.get("decision"))

    def test_H_cancelled_call_stays_blocked_after_128_calls_and_legacy_upgrade(self):
        """场景 H：取消或改判失败的调用历经 128 次 lint/pwd（或从旧版仅含已取消账本记录升级后淘汰）后，迟到重复 DONE/0 绝不得复活通过。"""
        test, lint = self.TEST, self.LINT
        for mode in ("cancel_lint", "cancel_pwd", "fail_lint", "legacy_upgrade_cancel"):
            with self.subTest(mode=mode):
                self._reset_case(f"r13-h-{mode}")
                self._logged(2, test, 1)
                self._logged(3, test, 0)
                if mode == "fail_lint":
                    self._post(self._tc(test, "c3"), stepIdx=3, status="FAILED", exitCode=1)
                else:
                    self._cancel(3, test)
                if mode == "legacy_upgrade_cancel":
                    # 模拟从 2bf9eaf 升级：无 cancelledCalls 字段，仅 evidenceLog 中保留 cancelled=True 与 ekey
                    self._patch_state(cancelledCalls=[])
                filler = "pwd" if mode == "cancel_pwd" else lint
                for i in range(4, 132):
                    self._logged(i, filler, 0)
                self._post(self._tc(test, "c3"), stepIdx=3, status="DONE", exitCode=0)
                self._logged(135, lint, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self.assertEqual(self._stop().get("decision"), "continue")
                # 全新调用通过后正常放行
                self._logged(136, test, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_I_round13_state_fields_sanitization(self):
        """第十三轮新增字段（cancelledCalls、turnPendingMarks、outcomeLog.ekey、settledCalls/evidenceLog/evidenceFloor.step）净化损坏项并保留合法项。"""
        self._reset_case("r13-i-sanitize")
        self._patch_state(
            cancelledCalls=["ek1", 123, "", "ek2"],
            turnPendingMarks=[
                {"init": 9, "seq": 1, "editSeq": 2, "tripped": False},
                {"init": "bad", "seq": 1, "editSeq": 1, "tripped": False},
                {"init": None, "seq": 3, "editSeq": 4, "tripped": True},
            ],
            settledCalls={
                "ev1": {"rev": 1, "seq": 1, "ok": True, "key": "k1", "members": [], "label": "npm test", "step": 4},
                "ev2": {"rev": 1, "seq": 2, "ok": True, "key": "k2", "members": [], "label": "npm test", "step": "bad"},
            },
            outcomeLog=[
                {"rev": 1, "seq": 1, "ok": True, "key": "", "kind": "", "test": False, "dirty": False, "ckey": "", "mkeys": [], "step": 4, "ekey": "ev1"},
                {"rev": 1, "seq": 2, "ok": True, "key": "", "kind": "", "test": False, "dirty": False, "ckey": "", "mkeys": [], "step": 5, "ekey": 99},
            ],
            evidenceLog=[
                {"seq": 1, "rev": 1, "key": "k1", "status": "passed", "code": 0, "label": "npm test", "members": [], "cancelled": True, "ekey": "ev_cancelled", "step": 4},
                {"seq": 2, "rev": 1, "key": "k2", "status": "passed", "code": 0, "label": "npm test", "members": [], "cancelled": False, "step": "bad"},
            ],
            evidenceFloor={
                "k1": {"rev": 1, "seq": 1, "kind": "direct_pass", "code": 0, "label": "npm test", "step": 4},
                "k2": {"rev": 1, "seq": 2, "kind": "direct_pass", "code": 0, "label": "npm test", "step": "bad"},
            },
        )
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(repaired["cancelledCalls"], ["ek1", "ek2", "ev_cancelled"])
        self.assertEqual(
            repaired["turnPendingMarks"],
            [
                {"init": 9, "seq": 1, "editSeq": 2, "tripped": False},
                {"init": None, "seq": 3, "editSeq": 4, "tripped": True},
            ],
        )
        self.assertEqual(repaired["settledCalls"]["ev1"].get("step"), 4)
        self.assertNotIn("step", repaired["settledCalls"]["ev2"])
        self.assertEqual(repaired["outcomeLog"][0].get("ekey"), "ev1")
        self.assertNotIn("ekey", repaired["outcomeLog"][1])
        self.assertEqual(repaired["evidenceLog"][0].get("step"), 4)
        self.assertNotIn("step", repaired["evidenceLog"][1])
        self.assertEqual(repaired["evidenceFloor"]["k1"].get("step"), 4)
        self.assertNotIn("step", repaired["evidenceFloor"]["k2"])


class PlainCommandDelayedReconcileTests(_AuditRegressionBase):
    """非只读普通命令独立延迟回填队列 pendingPlainOutcomes 的端到端与防污染回归测试。"""

    PLAIN = 'python3 -c "import sys; sys.exit(1)"'

    def test_delayed_plain_failures_reconcile_and_trip_breaker_without_polluting_checks(self):
        """真实宿主省略 exitCode 且日志晚于 PostToolUse 落盘：3 次普通命令失败经独立队列回填触发熔断，且绝不污染检查队列与调用表。"""
        self._reset_case("plain-delayed-3fail")
        for idx, step in enumerate((2, 4, 6), 1):
            tc = self._tc(self.PLAIN, f"p{step}")
            self._pre(tc)
            # 模拟真实 Antigravity 宿主：PostToolUse 省略 exitCode/error 且 transcript 尚未落盘
            self._post(tc, stepIdx=step)
            st_mid = self.state()
            self.assertEqual(st_mid["pendingReconciles"], [])
            self.assertEqual(st_mid["calls"], {})
            self.assertEqual(st_mid["callsOverflows"], 0)
            self.assertEqual(st_mid["pendingQueueOverflows"], 0)
            self.assertEqual(len(st_mid["pendingPlainOutcomes"]), 1)
            # 日志随后落盘退出码 1；下一次事件（第 3 次由 Stop）回填结算
            self._row(step, 1, f"p{step}")
            if idx < 3:
                self.event("PreInvocation", lastUserInput="修复接口", invocationNum=idx, initialNumSteps=step + 1,
                           transcriptPath=str(self.tp))
                st_after = self.state()
                self.assertEqual(st_after["consecutiveCmdFailures"], idx)
                self.assertFalse(st_after["circuitBreakerTripped"])
                self.assertEqual(st_after["pendingPlainOutcomes"], [])
        stop = self._stop()
        st = self.state()
        self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))
        self.assertEqual(st["pendingPlainOutcomes"], [])
        self.assertEqual(len(st["outcomeLog"]), 3)
        self.assertTrue(all(rec.get("ekey") and type(rec.get("step")) is int for rec in st["outcomeLog"]))
        self.assertEqual(stop.get("decision"), "continue")

    def test_readonly_and_masked_commands_excluded_and_overflow_never_blocks_checks(self):
        """只读命令与掩盖退出码命令绝不入队；超过 16 条普通命令静默 FIFO 淘汰且不触发任何检查溢出阻塞。"""
        self._reset_case("plain-exclusions")
        # 只读命令与掩盖退出码命令都不入队
        for step, cmd in ((2, "pwd"), (3, "git status"), (4, "python3 scripts/missing.py || true")):
            tc = self._tc(cmd, f"r{step}")
            self._pre(tc)
            self._post(tc, stepIdx=step)
        self.assertEqual(self.state()["pendingPlainOutcomes"], [])
        # 连续 20 次未落盘普通命令：队列上限 16，检查队列与溢出计数保持 0
        for step in range(10, 30):
            tc = self._tc(self.PLAIN, f"ov{step}")
            self._pre(tc)
            self._post(tc, stepIdx=step)
        st = self.state()
        self.assertEqual(len(st["pendingPlainOutcomes"]), 16)
        self.assertEqual(st["pendingQueueOverflows"], 0)
        self.assertEqual(st["callsOverflows"], 0)
        self.assertFalse(st["evidenceTruncated"])
        # 随后正常跑通必需检查仍顺利通过
        tc_ok = self._tc("npm test", "t_ok")
        self._pre(tc_ok)
        self._row(35, 0, "t_ok")
        self._post(tc_ok, stepIdx=35)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_explicit_second_callback_and_post_reconcile_conflict_deduplicate_cleanly(self):
        """等待回填期间收到显式 FAILED/CANCELLED 二次回调时复用原序号不重复计次；延迟回填通过后再遭冲突改判或取消仍完整生效。"""
        # 1. 显式二次 FAILED 回调弹出 pendingPlainOutcomes 仅计 1 次
        self._reset_case("plain-second-cb")
        tc = self._tc(self.PLAIN, "p2")
        self._pre(tc)
        self._post(tc, stepIdx=2)
        self.assertEqual(len(self.state()["pendingPlainOutcomes"]), 1)
        self._post(tc, stepIdx=2, status="FAILED", exitCode=1)
        self._row(2, 1, "p2")
        self.event("PreInvocation", lastUserInput="修复接口", invocationNum=1, initialNumSteps=3,
                   transcriptPath=str(self.tp))
        st = self.state()
        self.assertEqual(st["pendingPlainOutcomes"], [])
        self.assertEqual(st["consecutiveCmdFailures"], 1)

        # 2. 延迟回填通过后收到冲突 CANCELLED，恢复前序 2 次失败，第 3 次失败触发熔断
        self._reset_case("plain-delayed-pass-then-cancel")
        for step in (2, 3):
            c = self._tc(self.PLAIN, f"f{step}")
            self._pre(c)
            self._row(step, 1, f"f{step}")
            self._post(c, stepIdx=step)
        c4 = self._tc(self.PLAIN, "p4")
        self._pre(c4)
        self._post(c4, stepIdx=4)
        self._row(4, 0, "p4")
        self.event("PreInvocation", lastUserInput="修复接口", invocationNum=1, initialNumSteps=5,
                   transcriptPath=str(self.tp))
        self.assertEqual(self.state()["consecutiveCmdFailures"], 0)
        self._post(c4, stepIdx=4, status="CANCELLED")
        c5 = self._tc(self.PLAIN, "f5")
        self._pre(c5)
        self._row(5, 1, "f5")
        self._post(c5, stepIdx=5)
        st = self.state()
        self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (3, True))

    def test_turn_reset_and_sanitization_of_pending_plain_outcomes(self):
        """普通切轮跨轮保留 pendingPlainOutcomes 供延迟回填（明确解除熔断时清空），且损坏项在 load_session 时净化并标记 stateRecovered。"""
        self._reset_case("plain-turn-sanitize")
        tc = self._tc(self.PLAIN, "p2")
        self._pre(tc)
        self._post(tc, stepIdx=2)
        self.assertEqual(len(self.state()["pendingPlainOutcomes"]), 1)
        # 正常切新回合保留待回填普通命令，落盘后归属原历史回合桶；显式解除熔断时统一清空
        self._append_jsonl(
            self.tp,
            [{"step_index": 5, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "新任务"}],
        )
        self.event("PreInvocation", lastUserInput="新任务", invocationNum=0, initialNumSteps=6,
                   transcriptPath=str(self.tp))
        self.assertEqual(len(self.state()["pendingPlainOutcomes"]), 1)
        clear_breaker_state_sess = self.state()
        from hooks.state import clear_breaker_state  # noqa: PLC0415
        clear_breaker_state(clear_breaker_state_sess)
        self.assertEqual(clear_breaker_state_sess["pendingPlainOutcomes"], [])
        # 状态清洗验证
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["pendingPlainOutcomes"] = [
            {"seq": 2, "rev": 1, "label": "python3", "dirty": True, "step": 8, "callId": "p8", "eventKey": "ek8"},
            {"seq": 0, "rev": 1, "label": "bad", "dirty": False, "step": 9},
            {"seq": 3, "rev": 1, "label": "no-anchor", "dirty": False},
        ]
        path.write_text(json.dumps(raw), encoding="utf-8")
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertEqual(len(repaired["pendingPlainOutcomes"]), 1)
        self.assertEqual(repaired["pendingPlainOutcomes"][0]["step"], 8)


class FourteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十四轮复检发现的 8 类结构性回归与边界：真假旧轮熔断、跨回合分账、未知起点保护、批处理顺序 seq、省 ID 幂等与旧会话多候选消歧。"""

    LINT, TEST = "npm run lint", "npm test"
    PLAIN = "python3 scripts/prepare.py"

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _patch_state(self, **patch) -> dict:
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.update(patch)
        path.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def _inv(self, n: int, start: int | None, text: str = "修复接口") -> None:
        ev = dict(
            hookEventName="PreInvocation",
            conversationId=self.cid,
            cwd=str(self.workspace),
            transcriptPath=str(self.tp),
            lastUserInput=text,
            invocationNum=n,
        )
        if start is not None:
            ev["initialNumSteps"] = start
        process_hook_event(ev, self.data)

    def _msg(self, step: int, text: str = "修复接口") -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": text}],
        )

    def test_A_plain_repeat_omitting_id_is_idempotent(self):
        """场景 A：普通非检查命令（延迟回填或即时失败）收到省略 callId 的重复 FAILED/DONE 回调时不重计、不清零。"""
        for mode in ("delayed_fail", "instant_fail", "delayed_ok"):
            with self.subTest(mode=mode):
                self._reset_case(f"r14-a-{mode}")
                self._logged(2, self.TEST, 0)
                if mode == "instant_fail":
                    self._logged(3, self.PLAIN, 1)
                else:
                    tc3 = self._tc(self.PLAIN, "c3")
                    self._pre(tc3)
                    self._post(tc3, stepIdx=3)
                    self._row(3, 1, "c3")
                    self._inv(4, 4)
                if mode == "delayed_ok":
                    self._post(self._tc(self.PLAIN, None), stepIdx=3, status="DONE", exitCode=0)
                else:
                    self._post(self._tc(self.PLAIN, None), stepIdx=3, status="FAILED", exitCode=1)
                self._logged(4, self.PLAIN, 2)
                st = self.state()
                self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (2, False))

    def test_B_cancelled_or_failed_check_cannot_revive_on_omitted_id_repeat(self):
        """场景 B：带 ID 取消或明确失败的检查，收到省略 ID 的 DONE/0 或仅读旧日志的重复 PostToolUse 绝不复活为通过，新步号真重跑仍可通过。"""
        for mode in ("cancel_done", "cancel_log", "failed_done"):
            with self.subTest(mode=mode):
                self._reset_case(f"r14-b-{mode}")
                self._logged(2, self.TEST, 1)
                if mode != "failed_done":
                    self._logged(3, self.TEST, 0)
                    self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="CANCELLED")
                    step = 3
                else:
                    step = 2
                if mode == "cancel_log":
                    self._post(self._tc(self.TEST, None), stepIdx=step)
                else:
                    self._post(self._tc(self.TEST, None), stepIdx=step, status="DONE", exitCode=0)
                self._logged(5, self.LINT, 0)
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
                self.assertEqual(self._stop().get("decision"), "continue")
                # 新步号真实重跑正常通过
                self._logged(6, self.TEST, 0)
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_batched_pre_preserves_launch_order_across_plain_and_test(self):
        """场景 C：同批 PreToolUse 先发齐后再按任意顺序回调（即时或集中回填），按启动顺序重放成功与失败，绝不误触发熔断。"""
        for use_test in (False, True):
            for order_name, order in (("ordered", [3, 4, 5, 6]), ("early", [5, 3, 4, 6]), ("last", [3, 4, 6, 5])):
                for instant in (False, True):
                    with self.subTest(use_test=use_test, order=order_name, instant=instant):
                        self._reset_case(f"r14-c-{use_test}-{order_name}-{instant}")
                        self._logged(2, self.TEST, 0)
                        specs = {
                            3: (self.PLAIN, 1),
                            4: ("python3 collect.py", 2),
                            5: (self.TEST if use_test else "python3 setup.py", 0),
                            6: ("python3 verify.py", 3),
                        }
                        for step in specs:
                            self._pre(self._tc(specs[step][0], f"c{step}"))
                        for step in order:
                            cmd, code = specs[step]
                            if instant:
                                self._post(
                                    self._tc(cmd, f"c{step}"),
                                    stepIdx=step,
                                    status="FAILED" if code else "DONE",
                                    exitCode=code,
                                )
                            else:
                                self._post(self._tc(cmd, f"c{step}"), stepIdx=step)
                        if not instant:
                            for step, (_, code) in specs.items():
                                self._row(step, code, f"c{step}")
                            self._inv(12, 7)
                        st = self.state()
                        self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (1, False))
                        edit_dec = self.event(
                            "PreToolUse",
                            transcriptPath=str(self.tp),
                            toolCall={"name": "edit_file", "id": "next_e", "args": {"Path": str(self.workspace / "app.ts")}},
                        ).get("decision")
                        self.assertEqual(edit_dec, "allow")

    def test_DJ_prior_turn_late_failure_does_not_pollute_new_turn_breaker(self):
        """场景 D/J：切入新回合后才到达的旧轮失败保留历史验收状态，但不混入新回合失败计数，新轮两次失败不得触发三次熔断。"""
        for kind in ("plain_late", "plain_explicit", "test_only", "test_late", "j_plain", "j_test"):
            with self.subTest(kind=kind):
                self._reset_case(f"r14-dj-{kind}")
                cmd = self.TEST if ("test" in kind) else self.PLAIN
                tc2 = self._tc(cmd, "c2")
                self._pre(tc2)
                if not kind.startswith("j_"):
                    self._post(tc2, stepIdx=2)
                else:
                    self._row(2, 1, "c2")
                self._msg(5, "新任务")
                self._inv(0, 6, "新任务")
                if kind == "plain_explicit":
                    self._post(tc2, stepIdx=2, status="FAILED", exitCode=1)
                elif kind == "test_only":
                    self._row(2, 1, "c2")
                    self._inv(1, 6, "新任务")
                elif kind.startswith("j_"):
                    self._post(tc2, stepIdx=2)
                else:
                    self._row(2, 1, "c2")
                    self._post(tc2, stepIdx=2)
                    self._inv(1, 6, "新任务")
                # 红队防线：省略 ID 重复旧轮普通失败也不得刷爆 priorTurnOutcomes 假熔断
                if kind == "plain_explicit":
                    for _ in range(3):
                        self._post(self._tc(cmd, None), stepIdx=2, status="FAILED", exitCode=1)
                self._logged(6, self.PLAIN, 2)
                self._logged(7, self.PLAIN, 3)
                stop = self._stop()
                st = self.state()
                self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (2, False))
                self.assertFalse(st["turnSourceEdited"])
                self.assertEqual(st.get("lastUserInputStep"), 5)
                self.assertIsNone(stop.get("decision"))
                if "test" in kind:
                    self.assertIs(build_verification_report(self.cid, self.data)["passed"], False)

    def test_E_restart_missing_initial_steps_does_not_override_known_mark(self):
        """场景 E：userRowPending 起点为已知步号 9，后续同文案重启缺少 initialNumSteps 时绝不覆盖已知起点，保留本轮无步号编辑与失败。"""
        self._reset_case("r14-e-missing")
        text = "修正参数"
        self._inv(0, 9, text)
        self._post({"name": "edit_file", "id": "e11", "args": {"Path": str(self.workspace / "app.ts")}})
        tc12 = self._tc(self.TEST, "c12")
        self._pre(tc12)
        self._post(tc12, status="FAILED", exitCode=1)
        self._inv(1, 12, text)
        # 省略 initialNumSteps 的同文案重启
        self._inv(0, None, text)
        self._msg(10, text)
        stop = self._stop()
        st = self.state()
        self.assertTrue(st["turnSourceEdited"])
        self.assertEqual(st["consecutiveCmdFailures"], 1)
        self.assertEqual(st.get("lastUserInputStep"), 10)
        self.assertEqual(stop.get("decision"), "continue")

    def test_F_late_third_prior_turn_failure_preserves_real_breaker_while_mixed_untrips(self):
        """场景 F：旧轮第 3 次失败在同文案重启后才结算触发的真实旧轮熔断，在晚到用户行确认后必须保留（后续编辑 force_ask）；仅 2 旧 + 1 新混算仍解除误熔断。"""
        for mode in ("after", "after_premsg", "pending", "pending_only", "mixed"):
            with self.subTest(mode=mode):
                self._reset_case(f"r14-f-{mode}")
                self._inv(3, 0)
                self._logged(2, self.TEST, 1)
                self._logged(3, self.TEST, 1)
                if mode != "mixed":
                    tc4 = self._tc(self.TEST, "c4")
                    self._pre(tc4)
                    if mode.startswith("pending"):
                        self._post(tc4, stepIdx=4)
                self._inv(0, 19)
                if mode == "mixed":
                    tc21 = self._tc(self.TEST, "c21")
                    self._pre(tc21)
                    self._post(tc21, stepIdx=21, status="FAILED", exitCode=1)
                else:
                    self._row(4, 1, "c4")
                    if mode == "pending_only":
                        self._inv(1, 19)
                    else:
                        self._post(self._tc(self.TEST, "c4"), stepIdx=4, status="FAILED", exitCode=1)
                self._msg(20)
                if mode == "after_premsg":
                    self._inv(2, 23)
                stop = self._stop()
                st = self.state()
                edit_dec = self.event(
                    "PreToolUse",
                    transcriptPath=str(self.tp),
                    toolCall={"name": "edit_file", "id": "next_edit", "args": {"Path": str(self.workspace / "app.ts")}},
                ).get("decision")
                self.assertEqual(st.get("lastUserInputStep"), 20)
                if mode == "mixed":
                    self.assertEqual((st["consecutiveCmdFailures"], st["circuitBreakerTripped"]), (1, False))
                    self.assertIsNone(stop.get("decision"))
                    self.assertEqual(edit_dec, "allow")
                else:
                    self.assertTrue(st["circuitBreakerTripped"])
                    self.assertEqual(stop.get("decision"), "continue")
                    self.assertEqual(edit_dec, "force_ask")

    def test_GIK_legacy_upgrade_disambiguates_multiple_passes_and_omitted_id_with_pwd_or_ekey(self):
        """场景 G/I/K：旧会话带 ekey 但无 step 或追加 pwd 后跨轮省略 ID 取消准确撤销目标；多条无 ekey 旧通过结合日志失败时序精准消歧，真正不可区分时保守降为待复验。"""
        # 1. G/I：模拟 2bf9eaf（有 ekey 无 step）+ 追加 pwd，跨轮省略 ID 取消 step=4 撤销最新、取消 step=2 保留最新
        for cancel_step in (4, 2):
            with self.subTest(case="G_r13_pwd", step=cancel_step):
                self._reset_case(f"r14-g-{cancel_step}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.TEST, 1)
                self._logged(4, self.TEST, 0)
                self._logged(5, "pwd", 0)
                self._msg(6, "检查修复")
                self._inv(0, 7, "检查修复")
                raw = self.state()
                for rec in raw["evidenceLog"]:
                    rec.pop("step", None)
                settled = {k: {fk: fv for fk, fv in v.items() if fk != "step"} for k, v in raw["settledCalls"].items()}
                # 模拟旧版 pwd 也写了 claimedSteps 与递增 checkSeq
                claimed = sorted(set(raw["claimedSteps"]) | {2, 3, 4, 5})
                self._patch_state(
                    evidenceLog=raw["evidenceLog"],
                    settledCalls=settled,
                    claimedSteps=claimed,
                    checkSeq=max(raw["checkSeq"], 4),
                )
                self._post(self._tc(self.TEST, None), stepIdx=cancel_step, status="CANCELLED")
                self._logged(7, self.LINT, 0)
                passed = build_verification_report(self.cid, self.data)["passed"]
                if cancel_step == 4:
                    self.assertIsNot(passed, True)
                else:
                    self.assertIs(passed, True)

        # 2. K：旧会话 1fc7878 无 ekey/无 step 多条通过夹着失败，取消 step=4 撤销后者恢复失败，取消 step=2 撤销前者保留后者
        for cancel_step in (4, 2):
            with self.subTest(case="K_legacy_multi", step=cancel_step):
                self._reset_case(f"r14-k-{cancel_step}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.TEST, 1)
                self._logged(4, self.TEST, 0)
                raw = self.state()
                for rec in raw["evidenceLog"]:
                    rec.pop("ekey", None)
                    rec.pop("step", None)
                self._patch_state(
                    recentCalls=[],
                    settledCalls={},
                    outcomeLog=[],
                    evidenceLog=raw["evidenceLog"],
                    claimedSteps=list(range(5, 133)),
                )
                self._post(self._tc(self.TEST, f"c{cancel_step}"), stepIdx=cancel_step, status="CANCELLED")
                self._logged(140, self.LINT, 0)
                passed = build_verification_report(self.cid, self.data)["passed"]
                if cancel_step == 4:
                    self.assertIs(passed, False)
                else:
                    self.assertIs(passed, True)

        # 3. 真正不可区分的两条无 ekey 旧通过（无失败夹心、日志无差异）：取消时保守降为待复验绝不误绿
        self._reset_case("r14-k-ambiguous")
        self._logged(2, self.TEST, 0)
        self._logged(4, self.TEST, 0)
        raw = self.state()
        for rec in raw["evidenceLog"]:
            rec.pop("ekey", None)
            rec.pop("step", None)
        self._patch_state(recentCalls=[], settledCalls={}, outcomeLog=[], evidenceLog=raw["evidenceLog"])
        self._post(self._tc(self.TEST, "c4"), stepIdx=4, status="CANCELLED")
        self._logged(6, self.LINT, 0)
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_L_round14_state_fields_sanitization(self):
        """第十四轮新增字段（plainCallOrder、turnStartStep、turnStartSeq、priorTurnOutcomes、outcomeLog/pendingPlainOutcomes.cmdHash）兼容旧会话并净化损坏项。"""
        self._reset_case("r14-l-sanitize")
        self._patch_state(
            turnStartStep="bad",
            turnStartSeq=-3,
            plainCallOrder={
                "p1": {"rev": 1, "seq": 2, "step": 4, "cmdHash": "abcd1234"},
                "p2": {"rev": -1, "seq": 0},
                "p3": {"rev": 1, "seq": 3, "step": "bad", "cmdHash": 99},
            },
            priorTurnOutcomes=[
                {"rev": 1, "seq": 1, "ok": False, "key": "k", "kind": "command", "test": False, "dirty": False, "ckey": "", "mkeys": [], "step": 2, "cmdHash": "h1"},
                {"bad": True},
            ],
        )
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertIsNone(repaired["turnStartStep"])
        self.assertEqual(repaired["turnStartSeq"], 0)
        self.assertIn("p1", repaired["plainCallOrder"])
        self.assertNotIn("p2", repaired["plainCallOrder"])
        self.assertNotIn("step", repaired["plainCallOrder"]["p3"])
        self.assertNotIn("cmdHash", repaired["plainCallOrder"]["p3"])
        self.assertEqual(len(repaired["priorTurnOutcomes"]), 1)
        self.assertEqual(repaired["priorTurnOutcomes"][0].get("cmdHash"), "h1")


class FifteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十五轮复检发现的 9 组回归与边界：同批调用身份隔离、多回合分桶熔断重算、旧会话升级无关失败排除与取消容量保护。"""

    LINT, TEST = "npm run lint", "npm test"
    PLAIN = "python3 scripts/prepare.py"

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _inv(self, n: int, start: int | None, text: str = "修复接口") -> None:
        ev = dict(
            hookEventName="PreInvocation",
            conversationId=self.cid,
            cwd=str(self.workspace),
            transcriptPath=str(self.tp),
            lastUserInput=text,
            invocationNum=n,
        )
        if start is not None:
            ev["initialNumSteps"] = start
        process_hook_event(ev, self.data)

    def _turn(self, step: int, text: str) -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": text}],
        )
        self._inv(0, step + 1, text)

    def _next_edit_decision(self) -> str:
        return self.event(
            "PreToolUse",
            toolCall={"name": "edit_file", "id": "next-edit", "args": {"Path": str(self.workspace / "app.ts")}},
        ).get("decision", "")

    def _patch_state(self, **patch) -> dict:
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.update(patch)
        path.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def test_A_same_batch_same_name_cancel_never_blocks_distinct_id(self):
        """A 组：同规划步并发两条同名测试，取消一条绝不误杀另一独立 ID（覆盖失败、通过、子目录、延迟与先通过再撤销）。"""
        for mode in ("cancel", "cancel_child", "cancel_delayed", "cancel_revoked", "cancel_good", "cancel_good_child"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-a-{mode}")
                good = "good" in mode
                self._logged(2, self.TEST, 1 if good else 0)
                one = self._tc(self.TEST, "c4")
                two = self._tc(self.TEST, "c5")
                if "child" in mode:
                    beta = self.workspace / "beta"
                    beta.mkdir(exist_ok=True)
                    one["args"]["Cwd"] = str(beta)
                    two["args"]["Cwd"] = str(self.workspace)
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [one, two]}],
                )
                self.assertEqual(self.event("PreToolUse", toolCall=one, stepIdx=3)["decision"], "allow")
                self.assertEqual(self.event("PreToolUse", toolCall=two, stepIdx=3)["decision"], "allow")
                if mode == "cancel_revoked":
                    self._row(4, 0, "c4")
                    self._post(one, stepIdx=3)
                self._post(one, stepIdx=3, status="CANCELLED")
                if mode == "cancel_delayed":
                    self._post(two, stepIdx=3)
                    self._row(5, 1, "c5")
                    self._inv(4, 6)
                else:
                    self._row(5, 0 if good else 1, "c5")
                    self._post(two, stepIdx=3)
                self._logged(6, self.LINT, 0)
                stop_dec = self._stop().get("decision")
                passed = build_verification_report(self.cid, self.data)["passed"]
                if good:
                    self.assertIs(passed, True)
                    self.assertIsNone(stop_dec)
                else:
                    self.assertIsNot(passed, True)
                    self.assertEqual(stop_dec, "continue")

    def test_B_out_of_order_current_turn_preserves_prior_turn_real_breaker(self):
        """B 组：新轮乱序成功重放绝不解除旧轮真实三次失败熔断，旧轮仅两次失败时放行编辑。"""
        for mode in ("reverse", "explicit_reverse", "reverse_plain", "two"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-b-{mode}")
                later = self.PLAIN if "plain" in mode else self.TEST
                explicit = "explicit" in mode
                self._logged(2, self.TEST, 1)
                self._logged(3, self.TEST, 1)
                self._pre(self._tc(self.TEST, "c4"))
                self._turn(5, "新任务")
                self._pre(self._tc(later, "c6"))
                self._pre(self._tc(later, "c7"))

                def settle(step: int, cmd: str, code: int) -> None:
                    tc = self._tc(cmd, f"c{step}")
                    if explicit:
                        self._post(tc, stepIdx=step, status="DONE" if code == 0 else "FAILED", exitCode=code)
                    else:
                        self._row(step, code, f"c{step}")
                        self._post(tc, stepIdx=step)

                settle(7, later, 0)
                settle(4, self.TEST, 0 if mode == "two" else 1)
                settle(6, later, 0)
                self._stop()
                if mode == "two":
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")
                else:
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")

    def test_C_late_prior_turn_pass_untrips_false_breaker_and_clears_stale_count(self):
        """C 组：旧轮中间成功迟到应纠正乱序假熔断（含切轮前已误锁再切轮后补齐时清空展示用残余计数）；全败保持锁定。"""
        for mode in ("late", "late_explicit", "allfail_late", "pre_turn_trip_then_late_pass"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-c-{mode}")
                explicit = "explicit" in mode
                for i in range(2, 6):
                    self._pre(self._tc(self.TEST, f"c{i}"))

                def settle(step: int, code: int) -> None:
                    tc = self._tc(self.TEST, f"c{step}")
                    if explicit:
                        self._post(tc, stepIdx=step, status="DONE" if code == 0 else "FAILED", exitCode=code)
                    else:
                        self._row(step, code, f"c{step}")
                        self._post(tc, stepIdx=step)

                if mode == "pre_turn_trip_then_late_pass":
                    for i in (2, 4, 5):
                        settle(i, 1)
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self._turn(6, "新任务")
                    settle(3, 0)
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self.state()["consecutiveCmdFailures"], 0)
                    self.assertEqual(self._next_edit_decision(), "allow")
                    continue

                self._turn(6, "新任务")
                for i in (2, 4, 5, 3):
                    settle(i, 0 if (i == 3 and mode != "allfail_late") else 1)
                self._stop()
                if mode == "allfail_late":
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")
                else:
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")

    def test_D_three_turns_isolate_failures_and_preserve_earliest_turn(self):
        """D 组：跨三回合迟到失败按边界精准回落所属旧回合桶，不跨轮合并误熔断，也不丢弃最早回合历史而漏熔断。"""
        for mode in ("mixed", "mixed_plain", "mixed_explicit", "real", "real_empty", "real_plain", "real_explicit"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-d-{mode}")
                is_real = mode.startswith("real")
                cmd = self.PLAIN if "plain" in mode else self.TEST
                if is_real:
                    self._logged(2, cmd, 1)
                    self._logged(3, cmd, 2)
                self._pre(self._tc(cmd, "c4"))
                self._turn(5, "第二轮任务")
                if is_real:
                    if mode != "real_empty":
                        self._logged(6, cmd, 0)
                else:
                    self._logged(6, cmd, 1)
                    self._logged(7, cmd, 2)
                self._turn(8, "第三轮任务")
                tc4 = self._tc(cmd, "c4")
                if "explicit" in mode:
                    self._post(tc4, stepIdx=4, status="FAILED", exitCode=3)
                else:
                    self._row(4, 3, "c4")
                    self._post(tc4, stepIdx=4)
                self._stop()
                if is_real:
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")
                else:
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")

    def test_E_cross_turn_revoke_pass_recomputes_prior_turn_breaker(self):
        """E 组：切轮后撤销旧轮中间通过（测试或普通命令、已结或后到失败）同步移除旧桶记录并重算触发熔断。"""
        for mode in ("late", "pending", "plain", "plain_pending", "keep", "plain_keep"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-e-{mode}")
                cmd = self.PLAIN if "plain" in mode else self.TEST
                self._logged(2, cmd, 1)
                self._logged(3, cmd, 2)
                self._logged(4, cmd, 0)
                if "pending" in mode:
                    self._pre(self._tc(cmd, "c5"))
                else:
                    self._logged(5, cmd, 3)
                self._turn(6, "新任务")
                if "keep" not in mode:
                    self._post(self._tc(cmd, "c4"), stepIdx=4, status="CANCELLED")
                if "pending" in mode:
                    self._row(5, 3, "c5")
                    self._post(self._tc(cmd, "c5"), stepIdx=5)
                self._stop()
                if "keep" in mode:
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")
                else:
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")

    def test_F_legacy_omit_id_cancel_ignores_unrelated_failure(self):
        """F 组：旧会话升级后省略 ID 取消 step 4/2，即使 step 5 存在无关普通命令或 lint 失败仍精准撤销目标记录。"""
        for extra_tag, extra_cmd, cancel_step in (("plain", self.PLAIN, 4), ("lint", self.LINT, 4), ("plain", self.PLAIN, 2)):
            with self.subTest(extra=extra_tag, step=cancel_step):
                self._reset_case(f"r15-f-{extra_tag}-{cancel_step}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.TEST, 1)
                self._logged(4, self.TEST, 0)
                self._logged(5, extra_cmd, 2)
                self._turn(6, "下一项工作")
                raw = self.state()
                for rec in raw["evidenceLog"]:
                    rec.pop("step", None)
                settled = {k: {fk: fv for fk, fv in v.items() if fk != "step"} for k, v in raw["settledCalls"].items()}
                self._patch_state(
                    evidenceLog=raw["evidenceLog"],
                    settledCalls=settled,
                    claimedSteps=sorted(set(raw["claimedSteps"]) | {2, 3, 4, 5}),
                )
                self._post(self._tc(self.TEST, None), stepIdx=cancel_step, status="CANCELLED")
                self._logged(7, self.LINT, 0)
                passed = build_verification_report(self.cid, self.data)["passed"]
                if cancel_step == 4:
                    self.assertIsNot(passed, True)
                else:
                    self.assertIs(passed, True)

    def test_G_legacy_evicted_settled_excludes_unrelated_failure_and_guards_true_ambiguity(self):
        """G 组：旧会话滚动挤出原摘要后，排除已知无关失败精准区分 step 4 与 step 2；信息物理不可区分时保守降级。"""
        from core import verification as _ver  # noqa: PLC0415

        for mode in ("bad_plain", "bad_lint", "bad_old", "true_ambiguity"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-g-{mode}")
                self._logged(2, self.TEST, 0)
                self._logged(3, self.TEST, 1)
                self._logged(4, self.TEST, 0)
                if mode == "bad_lint":
                    self._logged(5, self.LINT, 2)
                elif mode == "true_ambiguity":
                    # 无 settledCalls 归属且退出码同为 1：信息物理不可区分，必须保守降级绝不放行
                    self._row(5, 1, "c5")
                else:
                    self._logged(5, self.PLAIN, 2)
                raw = self.state()
                for rec in raw["evidenceLog"]:
                    rec.pop("ekey", None)
                    rec.pop("step", None)
                kept_settled = {}
                if mode != "true_ambiguity":
                    # 模拟 1fc7878 挤出 c2..c4 但保留 c5（非 npm test）
                    c5_key = fingerprint("c5")
                    kept_settled[c5_key] = {
                        "rev": 1, "seq": 4, "ok": False,
                        "key": _ver.identity(self.LINT) if mode == "bad_lint" else "",
                        "members": [], "label": "",
                    }
                self._patch_state(
                    recentCalls=[],
                    settledCalls=kept_settled,
                    outcomeLog=[],
                    priorTurns=[],
                    evidenceLog=raw["evidenceLog"],
                    claimedSteps=list(range(5, 133)),
                )
                cancel_step = 2 if mode == "bad_old" else 4
                self._post(self._tc(self.TEST, f"c{cancel_step}"), stepIdx=cancel_step, status="CANCELLED")
                self._logged(133, self.LINT, 0)
                stop_dec = self._stop().get("decision")
                passed = build_verification_report(self.cid, self.data)["passed"]
                if mode == "bad_old":
                    self.assertIs(passed, True)
                    self.assertIsNone(stop_dec)
                else:
                    self.assertIsNot(passed, True)
                    self.assertEqual(stop_dec, "continue")

    def test_H_anon_fail_then_id_success_and_omit_cancel_blocked(self):
        """H 组：无 ID 失败后同一步补发 ID 成功必须拦截；有 ID Pre 后省略 ID 取消同步封锁原 ID；新步重跑正常通过。"""
        for mode in ("anonpre", "preless", "omit_cancel", "rerun"):
            with self.subTest(mode=mode):
                self._reset_case(f"r15-h-{mode}")
                if mode == "anonpre":
                    self.assertEqual(self.event("PreToolUse", toolCall=self._tc(self.TEST, None), stepIdx=2)["decision"], "allow")
                elif mode in ("omit_cancel", "rerun"):
                    self.assertEqual(self.event("PreToolUse", toolCall=self._tc(self.TEST, "c2"), stepIdx=2)["decision"], "allow")
                self._row(2, 1, "c2")
                if mode == "omit_cancel":
                    self._post(self._tc(self.TEST, None), stepIdx=2, status="CANCELLED")
                    self._post(self._tc(self.TEST, "c2"), stepIdx=2, status="DONE", exitCode=0)
                else:
                    self._post(self._tc(self.TEST, None), stepIdx=2, status="FAILED", exitCode=1)
                    if mode == "rerun":
                        self._logged(3, self.TEST, 0)
                    else:
                        self._post(self._tc(self.TEST, "c2"), stepIdx=2, status="DONE", exitCode=0)
                self._logged(4, self.LINT, 0)
                stop_dec = self._stop().get("decision")
                passed = build_verification_report(self.cid, self.data)["passed"]
                if mode == "rerun":
                    self.assertIs(passed, True)
                    self.assertIsNone(stop_dec)
                else:
                    self.assertIsNot(passed, True)
                    self.assertEqual(stop_dec, "continue")

    def test_I_cancelled_check_capacity_protection_overflow_guard_and_state_sanitization(self):
        """I 组：128+ 次普通命令取消永不挤出检查取消；260 次检查取消溢出时保守阻断无 Pre 旧步成功并放行真重跑；新状态字段净化与迁移。"""
        for anon_replay in (False, True):
            with self.subTest(case="plain_cancels_never_evict_check", anon=anon_replay):
                self._reset_case(f"r15-i-plain-{int(anon_replay)}")
                self._logged(2, self.TEST, 1)
                self._pre(self._tc(self.TEST, "c3"))
                self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="CANCELLED")
                for i in range(4, 132):
                    self._pre(self._tc(self.PLAIN, f"c{i}"))
                    self._post(self._tc(self.PLAIN, f"c{i}"), stepIdx=i, status="CANCELLED")
                self._post(self._tc(self.TEST, None if anon_replay else "c3"), stepIdx=3, status="DONE", exitCode=0)
                self._logged(134, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

        # 检查取消池 260 次真正溢出：无 PreToolUse 的旧步迟到成功被保守拦截，带 PreToolUse 的真实重跑放行
        self._reset_case("r15-i-check-overflow")
        self._logged(2, self.TEST, 1)
        self._pre(self._tc(self.TEST, "c3"))
        self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="CANCELLED")
        for i in range(4, 265):
            self._pre(self._tc(self.LINT, f"c{i}"))
            self._post(self._tc(self.LINT, f"c{i}"), stepIdx=i, status="CANCELLED")
        self.assertTrue(self.state()["cancelledCheckOverflow"])
        self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="DONE", exitCode=0)
        self._logged(266, self.LINT, 0)
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
        self._logged(267, self.TEST, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

        # 新状态字段净化与第十四轮平滑迁移（仅 priorTurnOutcomes 无 priorTurns 时自动建桶且不触发 stateRecovered）
        self._reset_case("r15-i-migrate")
        sample_rec = {
            "rev": 1, "seq": 2, "ok": False, "key": "k", "kind": "command",
            "test": False, "dirty": False, "ckey": "", "mkeys": [], "step": 2,
        }
        path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw.pop("priorTurns", None)
        raw.pop("cancelledEntries", None)
        raw.pop("cancelledCheckOverflow", None)
        raw.pop("cancelledEvictedMaxStep", None)
        raw.pop("outcomeTrimmed", None)
        raw.pop("breakerSticky", None)
        raw["priorTurnOutcomes"] = [sample_rec]
        raw["turnStartStep"] = 5
        raw["turnStartSeq"] = 2
        path.write_text(json.dumps(raw), encoding="utf-8")
        migrated = load_session(self.cid, self.data)
        self.assertFalse(migrated["stateRecovered"])
        self.assertEqual(len(migrated["priorTurns"]), 1)
        self.assertEqual(len(migrated["priorTurns"][0]["outcomes"]), 1)

        self._patch_state(
            cancelledEvictedMaxStep="bad",
            cancelledEntries=[
                {"ekey": "ek-good", "hasId": True, "isCheck": True, "step": 3, "cmdHash": "h1", "dirFp": "d1"},
                {"ekey": "", "hasId": "bad"},
            ],
            priorTurns=[
                {"startStep": 0, "endStep": 5, "startSeq": 0, "endSeq": 2, "outcomes": [sample_rec], "trimmed": False, "tripped": False},
                {"startStep": "bad", "endStep": 5},
            ],
        )
        repaired = load_session(self.cid, self.data)
        self.assertTrue(repaired["stateRecovered"])
        self.assertIsNone(repaired["cancelledEvictedMaxStep"])
        self.assertEqual(len(repaired["cancelledEntries"]), 1)
        self.assertEqual(repaired["cancelledEntries"][0]["ekey"], "ek-good")
        self.assertEqual(len(repaired["priorTurns"]), 1)


class SixteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十六轮复检发现的 7 类边界与回归：待确认期间更早回合分流、跨目录匿名重复去重、旧版取消迁移保护、匿名早到取消、规划/结果步关联、长历史在途桶保护与溢出延迟对账。"""

    LINT, TEST = "npm run lint", "npm test"
    PLAIN = "python3 scripts/prepare.py"

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _inv(self, n: int, start: int | None, text: str = "修复接口") -> None:
        ev = dict(
            hookEventName="PreInvocation",
            conversationId=self.cid,
            cwd=str(self.workspace),
            transcriptPath=str(self.tp),
            lastUserInput=text,
            invocationNum=n,
        )
        if start is not None:
            ev["initialNumSteps"] = start
        process_hook_event(ev, self.data)

    def _turn(self, step: int, text: str) -> None:
        self._append_jsonl(
            self.tp,
            [{"step_index": step, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": text}],
        )
        self._inv(0, step + 1, text)

    def _next_edit_decision(self) -> str:
        return self.event(
            "PreToolUse",
            toolCall={"name": "edit_file", "id": "next-edit", "args": {"Path": str(self.workspace / "app.ts")}},
        ).get("decision", "")

    def test_A_upgraded_cancelled_calls_survive_new_cancellations_and_260_plain_cancels(self):
        """A 组 + 红队：旧版 cancelledCalls 在升级后取消其他命令或历经 260 次普通取消后仍持续拦截省略 ID 重放。"""
        from hooks.results import step_event_key  # noqa: PLC0415

        for mode in ("plain", "check", "plain_log", "plain_260"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-a-{mode}")
                self._logged(2, self.TEST, 1)
                # 模拟 11cc511 留下的旧版会话：仅 cancelledCalls 含 c3 与步号伴生键，无 cancelledEntries
                path = self.data / "sessions" / f"{self.cid}.json"
                raw = json.loads(path.read_text(encoding="utf-8"))
                raw.pop("cancelledEntries", None)
                raw["cancelledCalls"] = [fingerprint("c3"), step_event_key(3, cmd=self.TEST)]
                path.write_text(json.dumps(raw), encoding="utf-8")

                if mode == "plain_260":
                    for i in range(4, 265):
                        self._pre(self._tc(self.PLAIN, f"c{i}"))
                        self._post(self._tc(self.PLAIN, f"c{i}"), stepIdx=i, status="CANCELLED")
                else:
                    other = self.LINT if mode == "check" else self.PLAIN
                    self._pre(self._tc(other, "c4"))
                    self._post(self._tc(other, "c4"), stepIdx=4, status="CANCELLED")

                if mode == "plain_log":
                    self._row(3, 0, "c3")
                    self._post(self._tc(self.TEST, None), stepIdx=3)
                else:
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
                self._logged(300, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_B_anonymous_cancel_before_log_blocks_pending_reconcile_and_late_id_repeat(self):
        """B 组：匿名取消早于结果行落盘时唯一关联关闭在途调用，阻止后续延迟对账与带 ID 回调复活（支持检查与普通命令）。"""
        for mode in ("pending", "pending_repeat", "repeat", "repeat_stepless_pre"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-b-{mode}")
                self._logged(2, self.TEST, 1)
                tc3 = self._tc(self.TEST, "c3")
                pre_kw = {} if mode == "repeat_stepless_pre" else {"stepIdx": 3}
                self.assertEqual(self.event("PreToolUse", toolCall=tc3, **pre_kw)["decision"], "allow")
                if "pending" in mode:
                    self._post(tc3, stepIdx=3)
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                self._row(3, 0, "c3")
                if "repeat" in mode:
                    self._post(tc3, stepIdx=3)
                self._inv(4, 4)
                self._logged(5, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_planner_step_cancel_links_result_step_anonymous_replays(self):
        """C 组：规划步 3 按 ID 取消 c4，后续结果步 4 或规划步 3 匿名回调均通过结果行/规划行精准识别并拦截。"""
        for mode in ("result", "explicit_result", "plan", "rerun"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-c-{mode}")
                self._logged(2, self.TEST, 1)
                c4 = self._tc(self.TEST, "c4")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [c4]}],
                )
                self.assertEqual(self.event("PreToolUse", toolCall=c4, stepIdx=3)["decision"], "allow")
                self._post(c4, stepIdx=3, status="CANCELLED")
                self._row(4, 0, "c4")
                dup = self._tc(self.TEST, None)
                post_step = 3 if mode == "plan" else 4
                extra = {"status": "DONE", "exitCode": 0} if mode == "explicit_result" else {}
                self._post(dup, stepIdx=post_step, **extra)
                if mode == "rerun":
                    self._logged(5, self.TEST, 0)
                self._logged(6, self.LINT, 0)
                stop_dec = self._stop().get("decision")
                passed = build_verification_report(self.cid, self.data)["passed"]
                if mode == "rerun":
                    self.assertIs(passed, True)
                    self.assertIsNone(stop_dec)
                else:
                    self.assertIsNot(passed, True)
                    self.assertEqual(stop_dec, "continue")

    def test_D_first_turn_late_outcome_during_third_turn_pending_confirm(self):
        """D 组：第三轮歧义待确认期间，严格早于已确认边界的第一轮迟到结果仍精准归属第一轮桶，不跨轮混算也不漏熔断。"""
        for mode in ("mixed", "mixed_explicit", "mixed_plain", "mixed_defer", "mixed_preconfirm",
                     "real", "real_explicit", "real_plain", "real_defer", "real_preconfirm"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-d-{mode}")
                is_real = mode.startswith("real")
                cmd = self.PLAIN if "plain" in mode else self.TEST
                if is_real:
                    self._logged(2, cmd, 1)
                    self._logged(3, cmd, 2)
                self._pre(self._tc(cmd, "c4"))
                if "defer" in mode:
                    self._post(self._tc(cmd, "c4"), stepIdx=4)
                self._turn(5, "第二轮")
                self._inv(1, 6, "第二轮")
                if not is_real:
                    self._logged(6, cmd, 1)
                    self._logged(7, cmd, 2)
                self._inv(0, 10, "第二轮")
                if "defer" in mode:
                    self._row(4, 3, "c4")
                    self._inv(1, 10, "第二轮")
                elif "explicit" in mode:
                    self._post(self._tc(cmd, "c4"), stepIdx=4, status="FAILED", exitCode=3)
                else:
                    self._row(4, 3, "c4")
                    self._post(self._tc(cmd, "c4"), stepIdx=4)
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 11, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "第二轮"}],
                )
                if "preconfirm" in mode:
                    self._inv(2, 12, "第二轮")
                self._stop()
                if is_real:
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")
                else:
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")

    def test_E_nine_busy_prior_turns_preserve_earliest_failures_until_settled(self):
        """E 组：连续 9 个含在途调用的历史回合不淘汰带历史失败的最早回合；迟到失败触发熔断、迟到通过放行。"""
        for mode in ("9_busy", "9_plain", "9_pass"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-e-{mode}")
                cmd = self.PLAIN if "plain" in mode else self.TEST
                self._logged(2, cmd, 1)
                self._logged(3, cmd, 2)
                self._pre(self._tc(cmd, "c4"))
                for i in range(1, 10):
                    t = 5 * i
                    self._turn(t, f"任务{t}")
                    if i < 9:
                        self._pre(self._tc(cmd, f"c{t + 1}"))
                self._row(4, 0 if mode == "9_pass" else 3, "c4")
                self._post(self._tc(cmd, "c4"), stepIdx=4)
                self._stop()
                if mode == "9_pass":
                    self.assertFalse(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "allow")
                else:
                    self.assertTrue(self.state()["circuitBreakerTripped"])
                    self.assertEqual(self._next_edit_decision(), "force_ask")

    def test_G_overflowed_check_cancellations_block_late_unknown_reconcile(self):
        """G 组：检查取消记录溢出后，无 PreToolUse 启动证据的旧步回调既不可直接通过，也不可先入队 unknown 再延迟转通过。"""
        self._reset_case("r16-g-256-late")
        self._logged(2, self.TEST, 1)
        self._pre(self._tc(self.TEST, "c3"))
        self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="CANCELLED")
        for i in range(4, 260):
            self._pre(self._tc(self.LINT, f"c{i}"))
            self._post(self._tc(self.LINT, f"c{i}"), stepIdx=i, status="CANCELLED")
        self.assertTrue(self.state()["cancelledCheckOverflow"])
        self._post(self._tc(self.TEST, "c3"), stepIdx=3)
        self._row(3, 0, "c3")
        self._inv(4, 260)
        self._logged(261, self.LINT, 0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)
        # 真正重跑仍可通过
        self._logged(262, self.TEST, 0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_H_subdir_duplicate_omitting_id_and_cwd_cannot_overwrite_root_failure(self):
        """H 组 + 红队：子目录测试取消或通过后，切回根目录省略 ID/Cwd 重复回调绝不覆盖根目录失败；同规划步不同命令不互杀。"""
        sub = self.workspace / "beta"
        sub.mkdir(exist_ok=True)

        def _ev(name: str, cur_cwd: Path, **kw) -> dict:
            return process_hook_event(
                dict(
                    hookEventName=name,
                    conversationId=self.cid,
                    cwd=str(cur_cwd),
                    workspacePaths=[str(self.workspace)],
                    transcriptPath=str(self.tp),
                    **kw,
                ),
                self.data,
            )

        for mode in ("cancel_omit", "passed_omit", "passed_omit_nologid"):
            with self.subTest(mode=mode):
                self._reset_case(f"r16-h-{mode}")
                self._logged(2, self.TEST, 1)
                first = self._tc(self.TEST, "c3")
                first["args"]["Cwd"] = str(sub)
                self.assertEqual(_ev("PreToolUse", sub, toolCall=first, stepIdx=3)["decision"], "allow")
                if mode == "cancel_omit":
                    _ev("PostToolUse", sub, toolCall=first, stepIdx=3, status="CANCELLED")
                    self._row(3, 0, "c3")
                else:
                    self._row(3, 0, "c3" if mode == "passed_omit" else None)
                    _ev("PostToolUse", sub, toolCall=first, stepIdx=3)
                dup = self._tc(self.TEST, None)
                extra = {"status": "DONE", "exitCode": 0} if mode == "passed_omit_nologid" else {}
                _ev("PostToolUse", self.workspace, toolCall=dup, stepIdx=3, **extra)
                self._logged(4, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

        # 红队对照：同规划步不同命令（step=3 先 lint 通过、再无 ID 无 Cwd 的 npm test 通过）不得被跨目录防线误杀
        self._reset_case("r16-h-diff-cmd-same-step")
        self._logged(2, self.TEST, 1)
        self._logged(3, self.LINT, 0)
        self._post(self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)


class SeventeenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十七轮复检 8 类场景与跨模块自审回归：同批兄弟取消隔离、前置身份还原、普通命令跨轮对账、多用户步切分、软上限保护、规划步取消溢出、跨中间版本迁移，以及脱敏/隐私守卫/断言丢失级别保真。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 build_step.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": f"{self.LINT} && {self.TEST}",
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_A_same_batch_anonymous_cancel_never_masks_sibling_failure_or_allows_both_cancelled(self):
        """A 类 + both_norow：同规划步并行的两个同名检查中 call_a4 匿名取消、call_a5 明确失败（或延迟日志失败）不得误放行；call_a5 明确通过（含 call_a4 重复匿名取消）不被误杀；两者均落盘取消不得复活放行。"""
        for mode in (
            "immediate_fail",
            "reconcile_fail",
            "both_norow_fail",
            "sibling_pass",
            "twice_anon_cancel_sibling_pass",
            "both_logged_cancelled",
        ):
            with self.subTest(mode=mode):
                self._reset_case(f"r17-a-{mode}")
                self._logged(1, self.LINT, 0)
                init_code = 1 if mode in ("twice_anon_cancel_sibling_pass", "both_logged_cancelled") else 0
                self._logged(2, self.TEST, init_code)
                tc4 = self._tc(self.TEST, "call_a4")
                tc5 = self._tc(self.TEST, "call_a5")
                self._pre(tc4, stepIdx=3)
                self._pre(tc5, stepIdx=3)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 3,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [
                                {"id": "call_a4", "name": "run_command", "args": {"CommandLine": self.TEST}},
                                {"id": "call_a5", "name": "run_command", "args": {"CommandLine": self.TEST}},
                            ],
                        }
                    ],
                )
                if mode not in ("both_norow_fail", "twice_anon_cancel_sibling_pass"):
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 4, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "call_a4"}],
                    )
                # call_a4 取消回调省略 ID
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                if mode in ("immediate_fail", "both_norow_fail"):
                    self._row(5, 1, "call_a5")
                    self._post(tc5, stepIdx=3, status="ERROR", exitCode=1, error="exit status 1")
                elif mode == "reconcile_fail":
                    self._post(tc5, stepIdx=3, status="RUNNING")
                    self._row(5, 1, "call_a5")
                elif mode == "sibling_pass":
                    self._row(5, 0, "call_a5")
                    self._post(tc5, stepIdx=3, status="DONE", exitCode=0)
                elif mode == "twice_anon_cancel_sibling_pass":
                    # call_a4 重复送达两次匿名取消，不得提前抹销仍在运行的兄弟调用 call_a5
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                    self._row(5, 0, "call_a5")
                    self._post(self._tc(self.TEST, None), stepIdx=5, status="DONE", exitCode=0)
                else:
                    # 两个兄弟调用都落盘 CANCELED 后，迟到 DONE 不得复活
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 5, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "call_a5"}],
                    )
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                    self._row(5, 0, "call_a5")
                    self._post(self._tc(self.TEST, None), stepIdx=5, status="DONE", exitCode=0)

                self._logged(7, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode in ("sibling_pass", "twice_anon_cancel_sibling_pass"):
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_B_subdir_first_pass_omitting_id_and_cwd_preserves_locked_subdir_scope(self):
        """B 类：子目录 PreToolUse 锁定目录后，首次 PostToolUse 省略 ID 与 Cwd（cwd 回退到根）不得覆盖根目录失败。"""
        sub = self.workspace / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        for with_log_row in (True, False):
            with self.subTest(with_log_row=with_log_row):
                self._reset_case(f"r17-b-{int(with_log_row)}")
                self._logged(1, self.LINT, 0)
                self._logged(2, self.TEST, 1)
                sub_tc = self._tc(self.TEST, "c_sub")
                sub_tc["args"]["Cwd"] = str(sub)
                self.assertEqual(self._ev("PreToolUse", sub, toolCall=sub_tc, stepIdx=3)["decision"], "allow")
                if with_log_row:
                    self._append_jsonl(
                        self.tp,
                        [
                            {
                                "step_index": 3,
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "tool_calls": [
                                    {"id": "c_sub", "name": "run_command", "args": {"CommandLine": self.TEST, "Cwd": str(sub)}}
                                ],
                            },
                            {"step_index": 4, "type": "GENERIC", "status": "DONE", "tool_call_id": "c_sub", "content": "Command exited with code 0.\n"},
                        ],
                    )
                    self._ev("PostToolUse", self.workspace, toolCall=self._tc(self.TEST, None), stepIdx=4, status="DONE", exitCode=0)
                else:
                    self._ev("PostToolUse", self.workspace, toolCall=self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_earlier_started_pass_omitting_id_keeps_original_seq_under_later_failure(self):
        """C 类：call_t1 先启动成功、call_t2 后启动失败，即使 call_t1 的 PostToolUse 省略 ID（无论先到或后到），仍沿用原 seq 不得覆盖 call_t2 失败。"""
        for order in ("in_order", "late_t1"):
            with self.subTest(order=order):
                self._reset_case(f"r17-c-{order}")
                self._logged(1, self.LINT, 0)
                tc1 = self._tc(self.TEST, "call_t1")
                tc2 = self._tc(self.TEST, "call_t2")
                self._pre(tc1, stepIdx=2)
                self._pre(tc2, stepIdx=4)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"id": "call_t1", "name": "run_command", "args": {"CommandLine": self.TEST}}],
                        },
                        {"step_index": 3, "type": "GENERIC", "status": "DONE", "tool_call_id": "call_t1", "content": "Command exited with code 0.\n"},
                        {
                            "step_index": 4,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"id": "call_t2", "name": "run_command", "args": {"CommandLine": self.TEST}}],
                        },
                        {"step_index": 5, "type": "GENERIC", "status": "ERROR", "tool_call_id": "call_t2", "content": "Command exited with code 1.\n"},
                    ],
                )
                if order == "in_order":
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
                    self._post(self._tc(self.TEST, None), stepIdx=5, status="ERROR", exitCode=1, error="exit status 1")
                else:
                    self._post(tc2, stepIdx=5, status="ERROR", exitCode=1, error="exit status 1")
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_D_plain_command_pending_survives_turn_switch_and_trips_old_turn_breaker(self):
        """D 类：同一轮第 3 次普通命令先返回 RUNNING、切新用户回合后再写入失败日志，须归入旧回合桶触发熔断。"""
        self._reset_case("r17-d-plain-cross-turn")
        for idx, step in ((1, 2), (2, 3)):
            tc = self._tc(self.PLAIN, f"p{idx}")
            self._pre(tc, stepIdx=step)
            self._row(step, 1, f"p{idx}")
            self._post(tc, stepIdx=step, status="ERROR", exitCode=1, error="exit status 1")
        tc3 = self._tc(self.PLAIN, "p3")
        self._pre(tc3, stepIdx=4)
        self._post(tc3, stepIdx=4, status="RUNNING")
        self._append_jsonl(
            self.tp,
            [{"step_index": 6, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "继续排查"}],
        )
        self._ev("PreInvocation", lastUserInput="继续排查", invocationNum=0, initialNumSteps=7)
        # 切轮后 p3 失败日志落盘并在后续事件触发对账
        self._row(4, 1, "p3")
        self._ev("PreInvocation", lastUserInput="继续排查", invocationNum=1, initialNumSteps=7)
        self.assertTrue(self.state()["circuitBreakerTripped"])
        ask_edit = self._ev(
            "PreToolUse",
            toolCall={"id": "w1", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
        )
        self.assertEqual(ask_edit["decision"], "force_ask")

    def test_E_multiple_late_user_inputs_split_into_separate_buckets_without_false_trip(self):
        """E 类：多条显式 USER_INPUT 同时晚到时逐条切分独立历史桶（每轮各 1-2 次失败自动纠偏不误熔断，单轮真满 3 次仍熔断）。"""
        for should_trip in (False, True):
            with self.subTest(should_trip=should_trip):
                self._reset_case(f"r17-e-{int(should_trip)}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "重试"}],
                )
                self._ev("PreInvocation", lastUserInput="重试", invocationNum=0, initialNumSteps=2)
                t1_steps = () if should_trip else (2, 3)
                for s in t1_steps:
                    tc = self._tc(self.PLAIN, f"t1_{s}")
                    self._pre(tc, stepIdx=s)
                    self._row(s, 1, f"t1_{s}")
                    self._post(tc, stepIdx=s, status="ERROR", exitCode=1, error="exit status 1")
                # Turn 2 ambiguous restart (USER_INPUT step=5 暂未落盘)
                self._ev("PreInvocation", lastUserInput="重试", invocationNum=0, initialNumSteps=5)
                t2_steps = (6, 7, 8) if should_trip else (6,)
                for s in t2_steps:
                    tc = self._tc(self.PLAIN, f"t2_{s}")
                    self._ev("PreToolUse", toolCall=tc, stepIdx=s)
                    self._row(s, 1, f"t2_{s}")
                    self._post(tc, stepIdx=s, status="ERROR", exitCode=1, error="exit status 1")
                # Turn 3 arrives while USER_INPUT 5 & 10 flush together
                self._append_jsonl(
                    self.tp,
                    [
                        {"step_index": 5, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "重试"},
                        {"step_index": 10, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "重试"},
                    ],
                )
                self._ev("PreInvocation", lastUserInput="重试", invocationNum=0, initialNumSteps=11)
                self.assertEqual(bool(self.state()["circuitBreakerTripped"]), should_trip)

    def test_F_revocable_prior_turn_survives_soft_turn_cap_and_trips_on_late_revoke(self):
        """F 类：旧回合含 [fail, pass, fail, fail] 经 10+ 轮空回合后，中间 pass 被晚到取消撤销时仍须触发熔断。"""
        self._reset_case("r17-f-soft-cap-revoke")
        self._append_jsonl(
            self.tp,
            [{"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": "开始"}],
        )
        self._ev("PreInvocation", lastUserInput="开始", invocationNum=0, initialNumSteps=2)
        self._logged(2, self.LINT, 0)
        seq_plan = [(3, 1, "f1"), (4, 0, "mid_pass"), (5, 1, "f2"), (6, 1, "f3")]
        for s, code, cid in seq_plan:
            tc = self._tc(self.TEST, cid)
            self._pre(tc, stepIdx=s)
            self._row(s, code, cid)
            if code == 0:
                self._post(tc, stepIdx=s, status="DONE", exitCode=0)
            else:
                self._post(tc, stepIdx=s, status="ERROR", exitCode=1, error="exit status 1")
        self.assertFalse(self.state()["circuitBreakerTripped"])
        # 推进 12 轮普通空回合（超过 SOFT_PRIOR_TURNS=8）
        for turn_i in range(12):
            u_step = 10 + turn_i * 2
            self._append_jsonl(
                self.tp,
                [{"step_index": u_step, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE", "content": f"问答{turn_i}"}],
            )
            self._ev("PreInvocation", lastUserInput=f"问答{turn_i}", invocationNum=0, initialNumSteps=u_step + 1)
        # 晚到取消撤销原 mid_pass -> 该历史回合桶剩 3 次连续失败，立即触发熔断
        self._post(self._tc(self.TEST, "mid_pass"), stepIdx=4, status="CANCELLED")
        self.assertTrue(self.state()["circuitBreakerTripped"])

    def test_G_check_cancel_overflow_blocks_unverified_planner_step_and_reconcile(self):
        """G 类：260+ 次检查取消溢出后，被淘汰的旧取消调用（即使规划步 10 != 结果步 305 或走 RUNNING 入队回填）绝不得复活通过。"""
        for via_reconcile in (False, True):
            with self.subTest(via_reconcile=via_reconcile):
                self._reset_case(f"r17-g-{int(via_reconcile)}")
                self._logged(1, self.LINT, 0)
                self._logged(2, self.TEST, 1)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 10,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"id": "old_c", "name": "run_command", "args": {"CommandLine": self.TEST}}],
                        }
                    ],
                )
                self._post(self._tc(self.TEST, "old_c"), stepIdx=10, status="CANCELLED")
                for i in range(260):
                    s = 20 + i
                    self._post(self._tc(self.TEST, f"fill_{i}"), stepIdx=s, status="CANCELLED")
                self.assertTrue(self.state()["cancelledCheckOverflow"])
                # 结果行步号 305 远大于被淘汰的最大步号，但关联规划步为 10 <= evicted_max
                self._row(305, 0, "old_c")
                if via_reconcile:
                    self._post(self._tc(self.TEST, "old_c"), stepIdx=305, status="RUNNING")
                else:
                    self._post(self._tc(self.TEST, "old_c"), stepIdx=305, status="DONE", exitCode=0)
                self._logged(306, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_L_multihop_upgrade_migrates_legacy_cancelled_calls_without_eviction(self):
        """L 类：11cc511 -> 045161b（已建部分 cancelledEntries 但无 cancelledCallsMigrated）-> 当前版，再经 260 次普通取消后旧检查取消仍生效。"""
        self._reset_case("r17-l-multihop")
        self._logged(1, self.LINT, 0)
        self._logged(2, self.TEST, 1)
        legacy_cid = "legacy_chk_c3"
        legacy_ek = fingerprint(legacy_cid)
        mid_ek = fingerprint("mid_chk_c4")
        sess_path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(sess_path.read_text(encoding="utf-8"))
        raw["cancelledCalls"] = [legacy_ek, mid_ek]
        raw["cancelledEntries"] = [{"ekey": mid_ek, "hasId": True, "isCheck": True, "step": 4}]
        raw.pop("cancelledCallsMigrated", None)
        sess_path.write_text(json.dumps(raw), encoding="utf-8")

        for i in range(260):
            self._post(self._tc(self.PLAIN, f"p_cancel_{i}"), stepIdx=20 + i, status="CANCELLED")
        self._row(3, 0, legacy_cid)
        self._post(self._tc(self.TEST, legacy_cid), stepIdx=3, status="DONE", exitCode=0)
        self._logged(300, self.LINT, 0)
        self.assertEqual(self._stop().get("decision"), "continue")
        self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_cross_module_audit_redaction_privacy_and_assertion_loss_level(self):
        """跨模块自审回归：public_config 保留合法 CLI --flag=val 并脱敏密钥参数；敏感路径识别凭据备份后缀；state 保留 assertionFindings 的 loss 级别。"""
        from core.redaction import public_config  # noqa: PLC0415
        from hooks.guards import is_sensitive_path  # noqa: PLC0415

        cfg = {
            "deliveryTestCmd": "CI=true pytest -q --maxfail=1 --color=no && go test -count=1 ./...",
        }
        pub = public_config(cfg)
        self.assertIn("--maxfail=1", pub["deliveryTestCmd"])
        self.assertIn("--color=no", pub["deliveryTestCmd"])
        self.assertIn("-count=1", pub["deliveryTestCmd"])
        self.assertIn("CI=true", pub["deliveryTestCmd"])

        secret_cfg = {
            "deliveryTestCmd": "pytest --api-key=sk-secret-value-12345 && TOKEN=my_secret_999 npm test",
        }
        pub_secret = public_config(secret_cfg)
        self.assertNotIn("sk-secret-value-12345", pub_secret["deliveryTestCmd"])
        self.assertNotIn("my_secret_999", pub_secret["deliveryTestCmd"])
        self.assertIn("[已隐藏]", pub_secret["deliveryTestCmd"])

        for sens_p in (
            ".env.bak",
            "config/.env.production.old",
            "secrets/server.pem.backup",
            "~/.ssh/id_ed25519.orig",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            "certs/client.pfx",
        ):
            self.assertTrue(is_sensitive_path(sens_p, {}), f"expected sensitive: {sens_p}")
        for safe_p in (".env.example", ".env.template", "src/app.py.bak", "README.md"):
            self.assertFalse(is_sensitive_path(safe_p, {}), f"expected safe: {safe_p}")

        # PreToolUse 读写备份敏感文件亦须拦截
        self._reset_case("r17-privacy-backup")
        deny_res = self._ev(
            "PreToolUse",
            toolCall={"id": "r_env_bak", "name": "view_file", "args": {"AbsolutePath": str(self.workspace / ".env.bak")}},
        )
        self.assertEqual(deny_res["decision"], "deny")

        # 测试断言削弱产生 level="loss" 时，经 save/load_session 持久化后仍保留 "loss"（不降级为 "review"）
        test_file = self.workspace / "tests" / "test_demo.py"
        test_file.parent.mkdir(parents=True, exist_ok=True)
        old_code = "def test_x():\n    assert 1 == 1\n    assert 2 == 2\n"
        new_code = "def test_x():\n    pass\n"
        test_file.write_text(new_code, encoding="utf-8")
        self._ev(
            "PostToolUse",
            toolCall={
                "id": "w_weak",
                "name": "replace_file_content",
                "args": {
                    "TargetFile": "tests/test_demo.py",
                    "TargetContent": old_code,
                    "ReplacementContent": new_code,
                },
            },
        )
        reloaded = load_session(self.cid, self.data)
        self.assertTrue(reloaded["assertionFindings"])
        self.assertEqual(reloaded["assertionFindings"][-1]["level"], "loss")
        self.assertEqual(reloaded["testWeakeningEvents"][-1]["level"], "loss")


class EighteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十八轮复检 7 类问题回归：匿名启动升级身份继承（跨版本 r1->r2、同名先后序号、子目录作用域）、同批重复匿名取消隔离、跨轮迟到取消不误停当前轮重试、延迟分批 USER_INPUT 同轮失败归并、软上限对可反转通过回合的保护。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 build_step.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": f"{self.LINT} && {self.TEST}",
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str) -> None:
        self.cid = f"r18-{tag}"
        self.tp = self.root / f"r18_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=f"{self.LINT} && {self.TEST}",
            requiredChecks=[self.LINT, self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _edit_at(self, step: int, call_id: str):
        return self._ev(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id, "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_G_old_revision_anonymous_or_nopre_pass_never_clears_new_revision(self):
        """G 类：r1 匿名启动（或缺失 PreToolUse）通过的测试在源码修改到 r2 后送达回调，恢复或携带 callId 后仍须归属 r1，不得放行 r2。"""
        for mode in ("anon", "anon_direct", "plan", "plan_late", "postid", "nopre"):
            with self.subTest(mode=mode):
                self._fresh_case(f"g-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._logged(2, self.LINT, 0)
                if mode != "nopre":
                    self._pre(self._tc(self.TEST, None), stepIdx=3)
                if mode in ("plan", "plan_late"):
                    self._append_jsonl(
                        self.tp,
                        [
                            {
                                "step_index": 3,
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "tool_calls": [{"id": "c3", "name": "run_command", "args": {"CommandLine": self.TEST}}],
                            }
                        ],
                    )
                row_step = 4 if mode in ("plan", "plan_late") else 3
                if mode != "plan_late":
                    self._row(row_step, 0, "c3")
                # 修改源码进入 r2
                self._edit_at(5, "e5")
                post_tc = self._tc(self.TEST, "c3" if mode == "postid" else None)
                post_kw = {"status": "DONE", "exitCode": 0} if mode == "anon_direct" else {}
                if mode == "plan_late":
                    self._post(post_tc, stepIdx=3, status="RUNNING")
                    self._row(row_step, 0, "c3")
                else:
                    self._post(post_tc, stepIdx=3, **post_kw)
                self._logged(6, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(rep["revision"], 2)
                self.assertIsNot(rep["passed"], True)

    def test_A_same_name_anonymous_pre_preserves_launch_seq_over_later_failure(self):
        """A 类：较早匿名 PreToolUse 启动的成功检查在恢复或携带 callId 后保留原始启动 seq，不论回调先后均不得覆盖后启动的失败检查。"""
        for mode in ("ordered", "reverse", "explicit", "reverse_explicit", "reverse_postid"):
            with self.subTest(mode=mode):
                self._fresh_case(f"a-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._pre(self._tc(self.TEST, None), stepIdx=2)
                self._row(2, 0, "c2")
                self._pre(self._tc(self.TEST, "c3"), stepIdx=3)
                self._row(3, 1, "c3")
                c2_tc = self._tc(self.TEST, "c2" if mode == "reverse_postid" else None)
                c2_kw = {"status": "DONE", "exitCode": 0} if "explicit" in mode else {}
                c3_tc = self._tc(self.TEST, "c3")
                c3_kw = {"status": "ERROR", "exitCode": 1, "error": "exit status 1"} if "explicit" in mode else {}
                if "reverse" in mode:
                    self._post(c3_tc, stepIdx=3, **c3_kw)
                    self._post(c2_tc, stepIdx=2, **c2_kw)
                else:
                    self._post(c2_tc, stepIdx=2, **c2_kw)
                    self._post(c3_tc, stepIdx=3, **c3_kw)
                self._logged(4, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_B_subdir_anonymous_pre_never_overwrites_root_failure(self):
        """B 类：根目录测试失败后，子目录匿名 PreToolUse 启动的测试成功（PostToolUse 省略 Cwd，恢复或携带 callId）不得覆盖根目录失败。"""
        sub = self.workspace / "packages" / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        for mode in ("omit", "explicit", "plan", "plan_late", "postid", "plan_postid"):
            with self.subTest(mode=mode):
                self._fresh_case(f"b-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._logged(2, self.TEST, 1)
                sub_pre = self._tc(self.TEST, None)
                sub_pre["args"]["Cwd"] = str(sub)
                self.assertEqual(self._ev("PreToolUse", sub, toolCall=sub_pre, stepIdx=3)["decision"], "allow")
                has_plan = mode.startswith("plan")
                if has_plan:
                    self._append_jsonl(
                        self.tp,
                        [
                            {
                                "step_index": 3,
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "tool_calls": [
                                    {"id": "c_sub", "name": "run_command", "args": {"CommandLine": self.TEST, "Cwd": str(sub)}}
                                ],
                            }
                        ],
                    )
                r_step = 4 if has_plan else 3
                if mode != "plan_late":
                    self._row(r_step, 0, "c_sub")
                post_tc = self._tc(self.TEST, "c_sub" if "postid" in mode else None)
                if mode == "plan_late":
                    self._ev("PostToolUse", self.workspace, toolCall=post_tc, stepIdx=3, status="RUNNING")
                    self._row(r_step, 0, "c_sub")
                elif mode == "explicit":
                    self._ev("PostToolUse", self.workspace, toolCall=post_tc, stepIdx=3, status="DONE", exitCode=0)
                else:
                    self._ev("PostToolUse", self.workspace, toolCall=post_tc, stepIdx=3)
                self._logged(5, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_duplicate_anonymous_cancel_never_consumes_sibling_fail_or_pass(self):
        """C 类：同规划步两个并行测试中 c4 连续两次送达匿名取消回调，c5 无论失败或成功均不得丢失真实结果。"""
        for mode in ("twice_fail", "twice_direct_fail", "twice_result_step_fail", "twice_late_fail", "twice_good"):
            with self.subTest(mode=mode):
                self._fresh_case(f"c-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._logged(2, self.TEST, 1 if mode == "twice_good" else 0)
                tc4 = self._tc(self.TEST, "c4")
                tc5 = self._tc(self.TEST, "c5")
                self._pre(tc4, stepIdx=3)
                self._pre(tc5, stepIdx=3)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 3,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [
                                {"id": "c4", "name": "run_command", "args": {"CommandLine": self.TEST}},
                                {"id": "c5", "name": "run_command", "args": {"CommandLine": self.TEST}},
                            ],
                        },
                        {
                            "step_index": 4,
                            "type": "CORTEX_STEP_TYPE_RUN_COMMAND",
                            "status": "CANCELED",
                            "tool_call_id": "c4",
                        },
                    ],
                )
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                if mode == "twice_good":
                    self._row(5, 0, "c5")
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="DONE", exitCode=0)
                elif mode == "twice_late_fail":
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="RUNNING")
                    self._row(5, 1, "c5")
                else:
                    self._row(5, 1, "c5")
                    st_step = 5 if mode == "twice_result_step_fail" else 3
                    kw = {"status": "ERROR", "exitCode": 1, "error": "exit status 1"} if mode == "twice_direct_fail" else {}
                    self._post(self._tc(self.TEST, None), stepIdx=st_step, **kw)
                self._logged(6, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode == "twice_good":
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_D_prior_turn_late_cancel_never_pauses_current_turn_retries(self):
        """D 类：上一轮 RUNNING 命令的 CANCELED 日志在当前轮编辑后才落盘，对账不得将当前轮 pauseRetries 置 True；当前轮自身取消仍正常暂停重试。"""
        for cmd, is_current_cancel in ((self.PLAIN, False), (self.TEST, False), (self.PLAIN, True), (self.TEST, True)):
            with self.subTest(cmd=cmd, is_current_cancel=is_current_cancel):
                self._fresh_case(f"d-{int(cmd == self.TEST)}-{int(is_current_cancel)}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一轮", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="第一轮")
                if not is_current_cancel:
                    tc_prev = self._tc(cmd, "c2")
                    self._pre(tc_prev, stepIdx=2)
                    self._post(tc_prev, stepIdx=2, status="RUNNING")
                self._stop()

                self._append_jsonl(
                    self.tp,
                    [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二轮修复", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=2, initialNumSteps=10, lastUserInput="第二轮修复")
                self._edit_at(11, "e11")
                if is_current_cancel:
                    tc_cur = self._tc(cmd, "c12")
                    self._pre(tc_cur, stepIdx=12)
                    self._post(tc_cur, stepIdx=12, status="RUNNING")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 12, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c12"}],
                    )
                else:
                    # 上一轮 step=2 的取消日志晚到
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 2, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c2"}],
                    )

                stop_res = self._stop()
                if is_current_cancel:
                    self.assertEqual(stop_res, {})
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")

    def test_E_staggered_user_input_rows_keep_same_turn_failures_together(self):
        """E 类：第二轮唤醒时 USER_INPUT 尚未落盘，第三轮开始前第二轮与第三轮 USER_INPUT 分批落盘，第三轮连续三次失败不得被延迟补账拆散。"""
        for cmd, codes, expect_decision in (
            (self.TEST, (1, 1, 1), "force_ask"),
            (self.PLAIN, (1, 1, 1), "force_ask"),
            (self.TEST, (1, 0, 1), "allow"),
            (self.PLAIN, (1, 0, 1), "allow"),
        ):
            with self.subTest(cmd=cmd, codes=codes):
                self._fresh_case(f"e-{int(cmd == self.TEST)}-{'-'.join(map(str, codes))}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一轮", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="第一轮")
                self._edit_at(1, "e1")
                self._logged(2, cmd, 1)
                # 第二轮唤醒时 step=10 的 USER_INPUT 尚未写入 transcript
                self._ev("PreInvocation", invocationNum=2, initialNumSteps=10, lastUserInput="第二轮")
                self._logged(11, cmd, 0)
                # 第二轮 USER_INPUT (step=10) 与第三轮 USER_INPUT (step=20) 先后落盘
                self._append_jsonl(
                    self.tp,
                    [
                        {"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二轮", "source": "USER_EXPLICIT"},
                        {"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": "第三轮", "source": "USER_EXPLICIT"},
                    ],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=20, lastUserInput="第三轮")
                self._logged(21, cmd, codes[0])
                self._logged(22, cmd, codes[1])
                self._logged(23, cmd, codes[2])
                res = self._ev(
                    "PreToolUse",
                    toolCall={"id": "edit_after", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                    stepIdx=24,
                )
                self.assertEqual(res["decision"], expect_decision)

    def test_F_soft_cap_preserves_fail_fail_pass_bucket_for_conflict_override(self):
        """F 类：已有 8-9 个历史回合占满 SOFT_PRIOR_TURNS 后，目标轮 [fail, fail, pass] 归档后若第 3 次通过被终态 FAILED 更正覆盖，仍须保留该回合并触发熔断（CANCELLED 仅撤销不熔断）。"""
        for cmd in (self.TEST, self.PLAIN):
            for hist_turns, terminal, expect_decision in ((8, "FAILED", "force_ask"), (9, "FAILED", "force_ask"), (8, "CANCELLED", "allow")):
                with self.subTest(cmd=cmd, hist_turns=hist_turns, terminal=terminal):
                    self._fresh_case(f"f-{int(cmd == self.TEST)}-{hist_turns}-{terminal}")
                    for i in range(hist_turns):
                        s = 10 * i
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": s, "type": "USER_INPUT", "status": "DONE", "content": f"历史-{i}", "source": "USER_EXPLICIT"}],
                        )
                        self._ev("PreInvocation", invocationNum=0, initialNumSteps=s, lastUserInput=f"历史-{i}")
                        self._pre(self._tc(cmd, f"ch{i}"), stepIdx=s + 1)
                    t = 10 * hist_turns
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": t, "type": "USER_INPUT", "status": "DONE", "content": "目标轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=t, lastUserInput="目标轮")
                    self._edit_at(t + 1, "e_target")
                    self._logged(t + 2, cmd, 1)
                    self._logged(t + 3, cmd, 2)
                    self._logged(t + 4, cmd, 0)
                    # 切换到后续轮触发 archive_turn_outcomes 与 _prune_prior_turns
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": t + 10, "type": "USER_INPUT", "status": "DONE", "content": "后续轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=t + 10, lastUserInput="后续轮")
                    self._edit_at(t + 11, "e_next")
                    if terminal == "CANCELLED":
                        self._post(self._tc(cmd, f"c{t + 4}"), stepIdx=t + 4, status="CANCELLED")
                    else:
                        self._post(self._tc(cmd, f"c{t + 4}"), stepIdx=t + 4, status="FAILED", exitCode=3)
                    res = self._ev(
                        "PreToolUse",
                        toolCall={"id": "edit_f", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                        stepIdx=t + 15,
                    )
                    self.assertEqual(res["decision"], expect_decision)


class NineteenthRoundAuditRegressionTests(_AuditRegressionBase):
    """第十九轮复检 7 类问题回归：同批双取消迟到成功防复活、同规划步双匿名启动顺序与目录隔离、缺步号带 ID 直给退出码防跨版放行、跨用户边界结果步旧取消不误停重试、Stop 边界补齐持久化、全通过历史回合软上限保护。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 build_step.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": f"{self.LINT} && {self.TEST}",
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str, *, threshold: int = 3) -> None:
        self.cid = f"r19-{tag}"
        self.tp = self.root / f"r19_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=f"{self.LINT} && {self.TEST}",
            requiredChecks=[self.LINT, self.TEST],
            circuitBreakerThreshold=threshold,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _edit_at(self, step: int, call_id: str):
        return self._ev(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id, "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_CH_both_cancelled_before_log_blocks_late_direct_logged_and_planpost_pass(self):
        """C/H 类：同规划步两个同名测试先收到匿名取消、再落盘双 CANCELED 行后，无论是直给 exitCode=0、日志追加矛盾 0、省略 ID、规划步回传还是单次取消通知，均不得覆盖红灯；真重跑或仅单项取消仍按预期放行。"""
        modes = (
            "c_late",
            "c_late_first",
            "c_late_repeat",
            "c_late_anonpost",
            "c_late_planpost",
            "c_once",
            "h_late",
            "h_late_anonpost",
            "c_late_rerun",
            "sibling_real_pass",
        )
        for mode in modes:
            with self.subTest(mode=mode):
                self._fresh_case(f"ch-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._logged(2, self.TEST, 1)
                tc4 = self._tc(self.TEST, "c4")
                tc5 = self._tc(self.TEST, "c5")
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 3,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [tc4, tc5],
                        }
                    ],
                )
                self._pre(tc4, stepIdx=3)
                self._pre(tc5, stepIdx=3)
                # 取消日志尚未落盘时先到达匿名取消通知
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                if mode != "c_once":
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")

                if mode == "sibling_real_pass":
                    # 仅 c4 真正取消，c5 真实通过（反例：不得误伤）
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 4, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c4"}],
                    )
                    self._row(5, 0, "c5")
                    self._post(tc5, stepIdx=5)
                else:
                    # 两个调用均在日志明确落盘为 CANCELED
                    self._append_jsonl(
                        self.tp,
                        [
                            {"step_index": 4, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c4"},
                            {"step_index": 5, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c5"},
                        ],
                    )
                    target_step = 4 if mode == "c_late_first" else 5
                    target_cid = f"c{target_step}"
                    if mode in ("c_late_repeat", "h_late", "h_late_anonpost"):
                        self._row(target_step, 0, target_cid)
                    if mode.startswith("h_"):
                        cb_cid = None if "anonpost" in mode else target_cid
                        self._post(self._tc(self.TEST, cb_cid), stepIdx=target_step)
                    elif mode == "c_late_planpost":
                        self._post(self._tc(self.TEST, "c3"), stepIdx=3, status="DONE", exitCode=0)
                    else:
                        cb_cid = None if "anonpost" in mode else target_cid
                        self._post(self._tc(self.TEST, cb_cid), stepIdx=target_step, status="DONE", exitCode=0)
                    if mode == "c_late_rerun":
                        self._logged(6, self.TEST, 0)

                self._logged(7, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode in ("c_late_rerun", "sibling_real_pass"):
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_AB_same_planner_step_two_anonymous_launches_keep_order_and_dirs(self):
        """A/B 类：同一规划步两次匿名启动分别保留启动顺序与目录归属（同目录逆序不得用旧成功覆盖新失败，跨目录双成功逆序省略 Cwd 不得漏记根目录）。"""
        sub = self.workspace / "beta"
        sub.mkdir(parents=True, exist_ok=True)
        for mode in (
            "a_reverse",
            "a_reverse_direct",
            "a_reverse_planpost",
            "a_reverse_anonpost",
            "a_reverse_late_planner",
            "b_green_reverse",
            "b_green_reverse_direct",
            "b_green_reverse_anonpost",
            "b_green_reverse_late_planner",
            "b_reverse_fallback",
        ):
            with self.subTest(mode=mode):
                self._fresh_case(f"ab-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                is_b = mode.startswith("b_")
                paths = {4: sub if is_b else self.workspace, 5: self.workspace}
                codes = {4: 0, 5: 0} if "green" in mode else {4: 0, 5: 1}
                planned = []
                for j in (4, 5):
                    tc = self._tc(self.TEST, f"c{j}")
                    if is_b:
                        tc["args"]["Cwd"] = str(paths[j])
                    planned.append(tc)
                if "late_planner" not in mode:
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": planned}],
                    )
                for j in (4, 5):
                    pre_tc = dict(planned[j - 4])
                    pre_tc.pop("id", None)
                    self.assertEqual(self._ev("PreToolUse", paths[j], toolCall=pre_tc, stepIdx=3)["decision"], "allow")
                if "late_planner" in mode:
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": planned}],
                    )
                for j in (4, 5):
                    self._row(j, codes[j], f"c{j}")
                # 逆序回传 c5 再回传 c4，且 PostToolUse 省略 args.Cwd
                for j in (5, 4):
                    cb_cid = None if "anonpost" in mode else f"c{j}"
                    cb_tc = self._tc(self.TEST, cb_cid)
                    cb_cwd = self.workspace if "fallback" in mode else paths[j]
                    cb_step = 3 if "planpost" in mode else j
                    cb_kw = (
                        {"status": "FAILED" if codes[j] else "DONE", "exitCode": codes[j]}
                        if "direct" in mode
                        else {}
                    )
                    self._ev("PostToolUse", cb_cwd, toolCall=cb_tc, stepIdx=cb_step, **cb_kw)
                self._logged(7, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if "green" in mode:
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_G_old_revision_id_callback_without_step_direct_exit_never_certifies_new_revision(self):
        """G 类：旧版本 r1 的调用在源码修改进入 r2 后以带 ID、省略 stepIdx 且直给 exitCode=0（或晚落盘日志）的方式回传，必须按精确 ID 还原步号归属 r1，绝不认证 r2。"""
        for mode in ("direct", "direct_late", "late", "nopre_direct", "nostartstep_direct", "planner_direct", "direct_repair"):
            with self.subTest(mode=mode):
                self._fresh_case(f"g-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                tc3 = self._tc(self.TEST, "c3")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc3]}],
                )
                if mode != "nopre_direct":
                    pre_tc = self._tc(self.TEST, None)
                    pre_kw = {} if mode == "nostartstep_direct" else {"stepIdx": 2 if mode == "planner_direct" else 3}
                    self.assertEqual(self._ev("PreToolUse", toolCall=pre_tc, **pre_kw)["decision"], "allow")
                if "late" not in mode:
                    self._row(3, 0, "c3")
                # 修改源码进入 r2
                self._edit_at(4, "e4")
                post_kw = {"status": "DONE", "exitCode": 0} if "direct" in mode else {}
                self._ev("PostToolUse", toolCall=tc3, **post_kw)
                if "late" in mode:
                    self._row(3, 0, "c3")
                    self._ev("PreInvocation", invocationNum=2, initialNumSteps=5, lastUserInput="修复接口")
                if mode == "direct_repair":
                    self._edit_at(6, "e6")
                    self._logged(7, self.TEST, 0)
                self._logged(8, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode == "direct_repair":
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertEqual(rep["revision"], 2)
                    self.assertIsNot(rep["passed"], True)

    def test_D_prior_turn_cancel_with_result_step_past_user_boundary_never_pauses_retries(self):
        """D 类：上一轮步 2 启动并进入 RUNNING 的命令，其 CANCELED 日志落盘在跨过新一轮用户输入边界（步 10）的步 12 时，对账或直接回调均不得暂停当前轮自动重试。"""
        for cmd in (self.TEST, self.PLAIN):
            for mode in ("stop", "direct", "inv"):
                with self.subTest(cmd=cmd, mode=mode):
                    self._fresh_case(f"d-{int(cmd == self.TEST)}-{mode}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="第一轮")
                    tc2 = self._tc(cmd, "c2")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc2]}],
                    )
                    self._pre(tc2, stepIdx=2)
                    self._post(tc2, stepIdx=2, status="RUNNING")
                    # 切入第二轮并编辑源码
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=11, lastUserInput="第二轮")
                    self._edit_at(11, "e11")
                    # 旧调用的取消结果步为 12（> turnStartStep=10）
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 12, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED", "tool_call_id": "c2"}],
                    )
                    if mode == "direct":
                        self._post(tc2, stepIdx=2, status="CANCELLED")
                    elif mode == "inv":
                        self._ev("PreInvocation", invocationNum=1, initialNumSteps=14, lastUserInput="第二轮")
                    stop_res = self._stop()
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertFalse(self.state()["pauseRetries"])

    def test_E_stop_persists_late_user_row_boundary_catchup(self):
        """E 类：新轮 USER_INPUT 晚落盘后，首次 Stop 即使没有待对账项也必须持久化补齐后的 turnStartStep，防止后续编辑收到旧轮无预登记取消时误停重试。"""
        for cmd in (self.TEST, self.PLAIN):
            with self.subTest(cmd=cmd):
                self._fresh_case(f"e-{int(cmd == self.TEST)}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一轮", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="第一轮")
                tc2 = self._tc(cmd, "c2")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc2]}],
                )
                # 第二轮唤醒时 USER_INPUT 步 10 尚未落盘，随后落盘并触发一次无待对账变更的 Stop
                self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput="第二轮")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二轮", "source": "USER_EXPLICIT"}],
                )
                self.assertEqual(self._stop(), {})
                mid_state = self.state()
                self.assertEqual(mid_state["turnStartStep"], 10)
                self.assertFalse(mid_state["userRowPending"])
                # 后续编辑并收到旧轮步 2 无预登记取消，不应暂停本轮自动重试
                self._edit_at(12, "e12")
                self._post(tc2, stepIdx=2, status="CANCELLED")
                self.assertEqual(self._stop().get("decision"), "continue")

    def test_F_soft_cap_preserves_all_pass_turn_for_late_failure_overrides(self):
        """F 类：8 个在途旧回合占满 SOFT_PRIOR_TURNS 后，目标轮全通过（含阈值 3 下三连通过与阈值 1 下单条普通命令通过）归档后仍须保留，后续全部更正为失败时准确触发熔断，部分更正不误锁。"""
        for cmd in (self.TEST, self.PLAIN):
            for threshold, partial in ((3, False), (3, True), (1, False), (1, True)):
                with self.subTest(cmd=cmd, threshold=threshold, partial=partial):
                    self._fresh_case(f"f-{int(cmd == self.TEST)}-{threshold}-{int(partial)}", threshold=threshold)
                    for i in range(8):
                        s = 10 * i
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": s, "type": "USER_INPUT", "status": "DONE", "content": f"历史-{i}", "source": "USER_EXPLICIT"}],
                        )
                        self._ev("PreInvocation", invocationNum=0, initialNumSteps=s + 1, lastUserInput=f"历史-{i}")
                        self._pre(self._tc(cmd, f"ch{i}"), stepIdx=s + 1)
                    t = 80
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": t, "type": "USER_INPUT", "status": "DONE", "content": "目标轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=t + 1, lastUserInput="目标轮")
                    for j in range(1, threshold + 1):
                        self._logged(t + j, cmd, 0)
                    # 切入新轮触发软上限清理
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": t + 10, "type": "USER_INPUT", "status": "DONE", "content": "新一轮", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=t + 11, lastUserInput="新一轮")
                    override_count = threshold - 1 if partial else threshold
                    for j in range(1, override_count + 1):
                        self._post(
                            self._tc(cmd, f"c{t + j}"),
                            stepIdx=t + j,
                            status="FAILED",
                            exitCode=j + 6,
                            error=f"exit status {j + 6}",
                        )
                    nxt = self._ev(
                        "PreToolUse",
                        toolCall={"id": "edit_next", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                        stepIdx=t + 15,
                    )
                    self.assertEqual(nxt["decision"], "allow" if partial else "force_ask")
                    self.assertEqual(bool(self.state()["circuitBreakerTripped"]), not partial)


class TwentiethRoundAuditRegressionTests(_AuditRegressionBase):
    """第二十轮复检 5 组问题回归：同规划步中间写入规划行与三次匿名启动次序保持、规划与结果均晚到时无步号跨版本防误放行、省略 tool_call_id 的取消行按规划结果步核验、待确认用户边界下结果步跨界正确分账、第三回合更正跨界结果步原地更新原回合桶。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 build_step.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": f"{self.LINT} && {self.TEST}",
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str) -> None:
        self.cid = f"r20-{tag}"
        self.tp = self.root / f"r20_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=f"{self.LINT} && {self.TEST}",
            requiredChecks=[self.LINT, self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _edit_at(self, step: int, call_id: str):
        return self._ev(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id, "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_A_planner_row_between_or_after_anonymous_launches_preserves_seq_order(self):
        """A 组：同规划步两次匿名启动之间写入规划行（正/逆序、日志/直给退出码）以及三次匿名启动（after/middle），较早成功绝不得覆盖较晚失败；重跑通过仍正常放行。"""
        for mode in (
            "middle_ordered",
            "middle_ordered_direct",
            "middle",
            "three_after",
            "three_middle",
            "three_after_rerun",
        ):
            with self.subTest(mode=mode):
                self._fresh_case(f"a-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                jobs = [4, 5, 6] if "three" in mode else [4, 5]
                planned = [self._tc(self.TEST, f"c{i}") for i in jobs]

                def emit_plan():
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": planned}],
                    )

                for i in jobs:
                    self._pre(self._tc(self.TEST, None), stepIdx=3)
                    if i == 4 and "middle" in mode:
                        emit_plan()
                if "middle" not in mode:
                    emit_plan()

                codes = {i: int(i == jobs[-1]) for i in jobs}
                for i in jobs:
                    self._row(i, codes[i], f"c{i}")
                order = jobs if "ordered" in mode else jobs[::-1]
                for i in order:
                    kw = (
                        {"status": "FAILED" if codes[i] else "DONE", "exitCode": codes[i]}
                        if "direct" in mode
                        else {}
                    )
                    self._post(self._tc(self.TEST, f"c{i}"), stepIdx=i, **kw)
                if "rerun" in mode:
                    self._logged(7, self.TEST, 0)
                self._logged(8, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if "rerun" in mode:
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_G_unverified_stepless_old_pass_and_running_rebind_never_certify_new_revision(self):
        """G 组：规划行与结果行同时晚于跨版本回调到达时，存在旧版未认领匿名启动的无步号直给成功或先无步号 RUNNING 再终态回调，绝不认证 r2；修复重跑 r3 正常放行。"""
        for mode in ("direct", "direct_nostopinv", "pending_direct", "pending_direct_withstep", "direct_repair"):
            with self.subTest(mode=mode):
                self._fresh_case(f"g-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                # r1 匿名启动（规划行与结果行均尚未落盘）
                self._pre(self._tc(self.TEST, None), stepIdx=3)
                # 修改源码进入 r2
                self._edit_at(4, "e4")
                tc3 = self._tc(self.TEST, "c3")
                if "pending" in mode:
                    self._ev("PostToolUse", toolCall=tc3, status="RUNNING")
                reply_kw = {"status": "DONE", "exitCode": 0}
                if "withstep" in mode:
                    reply_kw["stepIdx"] = 3
                self._ev("PostToolUse", toolCall=tc3, **reply_kw)
                # 规划行与结果行在回调之后才落盘
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc3]}],
                )
                self._row(3, 0, "c3")
                if "nostopinv" not in mode:
                    self._ev("PreInvocation", invocationNum=2, initialNumSteps=5, lastUserInput="修复接口")
                if mode == "direct_repair":
                    self._edit_at(6, "e6")
                    self._logged(7, self.TEST, 0)
                self._logged(8, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode == "direct_repair":
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertEqual(rep["revision"], 2)
                    self.assertIsNot(rep["passed"], True)

    def test_C_idless_cancelled_result_rows_block_late_pass_without_harming_sibling(self):
        """C 组：取消日志行省略 tool_call_id 时，仍按规划结果步核验拦截 c5 的迟到直给成功（含 SKIPPED/匿名/缺步号/规划步/混合行），且不误伤仅取消 c4 时 c5 的真实成功。"""
        for mode in (
            "steps",
            "steps_anonpost",
            "steps_skip",
            "steps_nostep",
            "steps_planner",
            "steps_mixed",
            "steps_sibling",
        ):
            with self.subTest(mode=mode):
                self._fresh_case(f"c-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._logged(2, self.TEST, 1)
                tc4 = self._tc(self.TEST, "c4")
                tc5 = self._tc(self.TEST, "c5")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc4, tc5]}],
                )
                self._pre(tc4, stepIdx=3)
                self._pre(tc5, stepIdx=3)
                self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                if mode != "steps_sibling":
                    self._post(self._tc(self.TEST, None), stepIdx=3, status="CANCELLED")
                cancel_status = "SKIPPED" if mode == "steps_skip" else "CANCELED"
                row4 = {"step_index": 4, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": cancel_status}
                if mode == "steps_mixed":
                    row4["tool_call_id"] = "c4"
                self._append_jsonl(self.tp, [row4])
                if mode == "steps_sibling":
                    self._row(5, 0, "c5")
                else:
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 5, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": cancel_status}],
                    )
                cb_tc = self._tc(self.TEST, None if "anonpost" in mode else "c5")
                cb_kw = {"status": "DONE", "exitCode": 0}
                if "nostep" not in mode:
                    cb_kw["stepIdx"] = 3 if "planner" in mode else 5
                self._ev("PostToolUse", toolCall=cb_tc, **cb_kw)
                self._logged(7, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if mode == "steps_sibling":
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_D_unconfirmed_turn_boundary_keeps_crossing_result_in_origin_turn(self):
        """D 组：同文新轮 USER_INPUT 尚未落盘前，旧轮步 4 启动但结果步 15 跨界的失败先结算；随后补齐步 10 用户边界时，必须按 startStep 归回旧轮（旧轮满 3 败锁写，新轮仅 2 败放行）。"""
        for cmd in (self.TEST, self.PLAIN):
            for is_prior in (True, False):
                for mode in ("direct", "wait", "stop"):
                    with self.subTest(cmd=cmd, is_prior=is_prior, mode=mode):
                        self._fresh_case(f"d-{int(cmd == self.TEST)}-{int(is_prior)}-{mode}")
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "继续修复", "source": "USER_EXPLICIT"}],
                        )
                        self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="继续修复")
                        if is_prior:
                            self._logged(2, cmd, 1)
                            self._logged(3, cmd, 2)
                        tc4 = self._tc(cmd, "c4")
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc4]}],
                        )
                        self._pre(tc4, stepIdx=4)
                        if mode == "wait":
                            self._post(tc4, stepIdx=4, status="RUNNING")
                        # 同文歧义重启，USER_INPUT 步 10 尚未落盘
                        self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput="继续修复")
                        if not is_prior:
                            self._logged(11, cmd, 1)
                            self._logged(12, cmd, 2)
                        self._row(15, 3, "c4")
                        if mode == "wait":
                            self._ev("PreInvocation", invocationNum=1, initialNumSteps=16, lastUserInput="继续修复")
                        else:
                            self._post(tc4, stepIdx=4)
                        # 补齐步 10 用户输入边界
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "继续修复", "source": "USER_EXPLICIT"}],
                        )
                        if mode != "stop":
                            self._ev("PreInvocation", invocationNum=2, initialNumSteps=18, lastUserInput="继续修复")
                        self._stop()
                        nxt = self._ev(
                            "PreToolUse",
                            toolCall={"id": "next_d", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                        )
                        self.assertEqual(nxt["decision"], "force_ask" if is_prior else "allow")
                        self.assertEqual(bool(self.state()["circuitBreakerTripped"]), is_prior)

    def test_E_third_turn_correction_with_crossing_result_step_updates_original_bucket(self):
        """E 组：第一轮步 4 启动的调用在步 15（跨过第二轮边界步 10）首次通过并归入第一轮；进入第三轮后按结果步 15 更正为失败，必须原地更新第一轮桶而不串入第二轮。"""
        for cmd in (self.TEST, self.PLAIN):
            for is_prior in (True, False):
                with self.subTest(cmd=cmd, is_prior=is_prior):
                    self._fresh_case(f"e-{int(cmd == self.TEST)}-{int(is_prior)}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一项", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="第一项")
                    if is_prior:
                        self._logged(2, cmd, 1)
                        self._logged(3, cmd, 2)
                    tc4 = self._tc(cmd, "c4")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc4]}],
                    )
                    self._pre(tc4, stepIdx=4)
                    # 第二轮
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二项", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=11, lastUserInput="第二项")
                    if not is_prior:
                        self._logged(11, cmd, 1)
                        self._logged(12, cmd, 2)
                    self._row(15, 0, "c4")
                    self._post(tc4, stepIdx=4)
                    # 第三轮再按结果步 15 更正为失败
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": "第三项", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=21, lastUserInput="第三项")
                    self._post(tc4, stepIdx=15, status="FAILED", exitCode=3, error="exit status 3")
                    self._stop()
                    nxt = self._ev(
                        "PreToolUse",
                        toolCall={"id": "next_e", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                    )
                    self.assertEqual(nxt["decision"], "force_ask" if is_prior else "allow")
                    self.assertEqual(bool(self.state()["circuitBreakerTripped"]), is_prior)


class TwentyFirstRoundAuditRegressionTests(_AuditRegressionBase):
    """第二十一轮复检 6 组问题回归：同批匿名多槽位与跨批次全序、未启动规划项零残留、精确结果行防异位匿名取消误伤、双匿名跨版本拦截与新版通过恢复、连续异文案延迟边界链补全、升级后历史错桶冲突迁移重算。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 scripts/prepare.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": f"{self.LINT} && {self.TEST}",
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str) -> None:
        self.cid = f"r21-{tag}"
        self.tp = self.root / f"r21_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=f"{self.LINT} && {self.TEST}",
            requiredChecks=[self.LINT, self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _edit_at(self, step: int, call_id: str):
        return self._ev(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id, "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_A_older_batch_late_callbacks_never_override_newer_rerun_including_legacy_upgrade(self):
        """A 组：规划步 3 多次匿名启动（含原生多槽位与旧版升级单匿名记录）后，独立步 7 重跑失败/通过；旧批次回调以任意顺序迟到均不得覆盖步 7。"""
        for mode in ("after", "after_reverse", "three", "green", "upgrade_single_anon", "upgrade_green"):
            with self.subTest(mode=mode):
                self._fresh_case(f"a-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                ids = [4, 5, 6] if mode == "three" else [4, 5]
                if "upgrade" in mode:
                    # 模拟旧版只留下 1 条匿名启动记录（丢弃了第 2 次匿名 PreToolUse）
                    self._pre(self._tc(self.TEST, None), stepIdx=3)
                else:
                    for _ in ids:
                        self._pre(self._tc(self.TEST, None), stepIdx=3)
                self._append_jsonl(
                    self.tp,
                    [{
                        "step_index": 3,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "tool_calls": [self._tc(self.TEST, f"c{i}") for i in ids],
                    }],
                )
                is_green = "green" in mode
                for i in ids:
                    self._row(i, 1 if (is_green and i == ids[-1]) else 0, f"c{i}")
                # 步 7 独立重跑（非 green 时失败，green 时成功）
                newer_code = 0 if is_green else 1
                self._logged(7, self.TEST, newer_code)
                order = list(reversed(ids)) if "reverse" in mode else list(ids)
                for i in order:
                    self._post(self._tc(self.TEST, f"c{i}"), stepIdx=i)
                self._logged(9, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                if is_green:
                    self.assertEqual(stop_res, {})
                    self.assertIs(rep["passed"], True)
                else:
                    self.assertEqual(stop_res.get("decision"), "continue")
                    self.assertIsNot(rep["passed"], True)

    def test_B_partial_planner_batch_leaves_zero_unlaunched_calls(self):
        """B 组：规划步 3 规划了 3 个调用但实际仅启动并回调第 1 个调用时，绝不为未启动的 c5/c6 留下僵尸 calls/pendingChecks 条目。"""
        self._fresh_case("b-zero-residue")
        self._append_jsonl(
            self.tp,
            [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
        )
        self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
        self._edit_at(1, "e1")
        self._pre(self._tc(self.TEST, None), stepIdx=3)
        self._append_jsonl(
            self.tp,
            [{
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "tool_calls": [self._tc(self.TEST, f"c{i}") for i in (4, 5, 6)],
            }],
        )
        self._row(4, 0, "c4")
        self._post(self._tc(self.TEST, "c4"), stepIdx=4)
        st = self.state()
        self.assertEqual(len(st["calls"]), 0)
        self.assertEqual(len(st["pendingChecks"]), 0)
        self._logged(9, self.LINT, 0)
        self.assertEqual(self._stop(), {})
        self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_C_swapped_exact_id_result_not_masked_by_idless_cancel_at_other_slot(self):
        """C 组：规划顺序为 c4/c5 但步 4 为匿名 CANCELED、步 5 为精确 ID c4 的真实失败或成功时，绝不因规划偏移互换把 c4 误判取消。"""
        for fail in (True, False):
            for direct in (False, True):
                with self.subTest(fail=fail, direct=direct):
                    self._fresh_case(f"c-{int(fail)}-{int(direct)}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=1, initialNumSteps=0, lastUserInput="修复接口")
                    self._edit_at(1, "e1")
                    self._logged(2, self.TEST, 0 if fail else 1)
                    self._append_jsonl(
                        self.tp,
                        [{
                            "step_index": 3,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [self._tc(self.TEST, "c4"), self._tc(self.TEST, "c5")],
                        }],
                    )
                    self._pre(self._tc(self.TEST, "c4"), stepIdx=3)
                    self._pre(self._tc(self.TEST, "c5"), stepIdx=3)
                    self._append_jsonl(
                        self.tp,
                        [
                            {"step_index": 4, "type": "CORTEX_STEP_TYPE_RUN_COMMAND", "status": "CANCELED"},
                            {"step_index": 5, "type": "GENERIC", "status": "DONE", "tool_call_id": "c4",
                             "content": f"Command exited with code {1 if fail else 0}.\n"},
                        ],
                    )
                    kw = {"status": "FAILED" if fail else "DONE", "exitCode": 1 if fail else 0} if direct else {}
                    self._post(self._tc(self.TEST, "c4"), stepIdx=5, **kw)
                    self._post(self._tc(self.TEST, "c5"), stepIdx=4, status="CANCELED")
                    self._logged(9, self.LINT, 0)
                    stop_res = self._stop()
                    rep = build_verification_report(self.cid, self.data)
                    if fail:
                        self.assertEqual(stop_res.get("decision"), "continue")
                        self.assertIsNot(rep["passed"], True)
                    else:
                        self.assertEqual(stop_res, {})
                        self.assertIs(rep["passed"], True)

    def test_G_pair_partial_blocked_and_valid_new_rev_pass_restored_after_rebind(self):
        """G 组：(1) r1 同批双匿名启动在 r2 收到 c3(带步) 与 c4(无步直给 0)（含旧版单匿名记录升级）绝不认证 r2；(2) r2 已有真实通过时，迟到旧版暂估 unknown 改绑回 r1 后必须恢复 r2 通过。"""
        for upgrade_single in (False, True):
            with self.subTest(case="pair_partial", upgrade_single=upgrade_single):
                self._fresh_case(f"g-pair-{int(upgrade_single)}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._pre(self._tc(self.TEST, None), stepIdx=2)
                if not upgrade_single:
                    self._pre(self._tc(self.TEST, None), stepIdx=2)
                self._edit_at(5, "e5")
                # c3 带规划步 2 消耗 1 条 r1 匿名记录，c4 无步号直给退出码 0（规划行和结果行尚未落盘）
                self._post(self._tc(self.TEST, "c3"), stepIdx=2, status="DONE", exitCode=0)
                self._ev("PostToolUse", toolCall=self._tc(self.TEST, "c4"), status="DONE", exitCode=0)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [self._tc(self.TEST, "c3"), self._tc(self.TEST, "c4")],
                        },
                        {"step_index": 3, "type": "GENERIC", "status": "DONE", "tool_call_id": "c3", "content": "Command exited with code 0.\n"},
                        {"step_index": 4, "type": "GENERIC", "status": "DONE", "tool_call_id": "c4", "content": "Command exited with code 0.\n"},
                    ],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=7, lastUserInput="修复接口")
                self._logged(9, self.LINT, 0)
                self.assertEqual(self._stop().get("decision"), "continue")
                self.assertIsNot(build_verification_report(self.cid, self.data)["passed"], True)

        for mode in ("valid", "valid_running", "valid_running_withstep"):
            with self.subTest(case=mode):
                self._fresh_case(f"g-{mode}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1, "e1")
                self._pre(self._tc(self.TEST, None), stepIdx=3)
                self._edit_at(5, "e5")
                # r2 真实重跑通过（seq=2）
                self._logged(6, self.TEST, 0)
                if "running" in mode:
                    self._ev("PostToolUse", toolCall=self._tc(self.TEST, "c3"), status="RUNNING")
                cb_kw = {"status": "DONE", "exitCode": 0}
                if "withstep" in mode:
                    cb_kw["stepIdx"] = 3
                self._ev("PostToolUse", toolCall=self._tc(self.TEST, "c3"), **cb_kw)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [self._tc(self.TEST, "c3")],
                        },
                        {"step_index": 3, "type": "GENERIC", "status": "DONE", "tool_call_id": "c3", "content": "Command exited with code 0.\n"},
                    ],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=7, lastUserInput="修复接口")
                self._logged(9, self.LINT, 0)
                self.assertEqual(self._stop(), {})
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_D_multi_delayed_distinct_user_rows_fill_chain_and_rebucket_origin_turn(self):
        """D 组：连续两轮异文案 USER_INPUT（步 10、20）延迟同时落盘，第一轮缺启动回调但有规划步 4 的失败在步 24 到达后，补齐边界链须精准归回第一轮触发熔断（且不误伤第二轮）。"""
        for cmd in (self.TEST, self.PLAIN):
            for is_prior in (True, False):
                with self.subTest(cmd=cmd, is_prior=is_prior):
                    self._fresh_case(f"d-{int(cmd == self.TEST)}-{int(is_prior)}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "第一项", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="第一项")
                    if is_prior:
                        self._logged(2, cmd, 1)
                        self._logged(3, cmd, 2)
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [self._tc(cmd, "old-no-hook")]}],
                    )
                    # 第二、三轮异文案均未落盘 USER_INPUT
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput="第二项")
                    if not is_prior:
                        self._logged(11, cmd, 1)
                        self._logged(12, cmd, 2)
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=20, lastUserInput="第三项")
                    self._row(24, 3, "old-no-hook")
                    self._ev("PostToolUse", toolCall=self._tc(cmd, "old-no-hook"))
                    # 同时补齐步 10 与步 20 的 USER_INPUT
                    self._append_jsonl(
                        self.tp,
                        [
                            {"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "第二项", "source": "USER_EXPLICIT"},
                            {"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": "第三项", "source": "USER_EXPLICIT"},
                        ],
                    )
                    self._ev("PreInvocation", invocationNum=1, initialNumSteps=25, lastUserInput="第三项")
                    self._stop()
                    nxt = self._ev(
                        "PreToolUse",
                        toolCall={"id": "next_d21", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                    )
                    self.assertEqual(nxt["decision"], "force_ask" if is_prior else "allow")
                    self.assertEqual(bool(self.state()["circuitBreakerTripped"]), is_prior)

    def test_E_upgraded_misbucketed_pass_migrates_to_origin_turn_on_late_failure_correction(self):
        """E 组：升级前旧版错将步 4 启动、步 15 通过的调用归入第二轮桶；升级后在第四轮更正为失败（无论有无规划行），须按精确启动步或启动序号迁回第一轮桶并双桶重算熔断。"""
        for with_planner in (False, True):
            for is_prior in (True, False):
                with self.subTest(with_planner=with_planner, is_prior=is_prior):
                    self._fresh_case(f"e-{int(with_planner)}-{int(is_prior)}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "继续修复接口", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="继续修复接口")
                    if is_prior:
                        self._logged(2, self.TEST, 1)
                        self._logged(3, self.TEST, 2)
                    tc_old = self._tc(self.TEST, "old-pass")
                    if with_planner:
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [tc_old]}],
                        )
                    self._pre(tc_old, stepIdx=4)
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput="继续修复接口")
                    if not is_prior:
                        self._logged(11, self.TEST, 1)
                        self._logged(12, self.TEST, 2)
                    self._row(15, 0, "old-pass")
                    self._post(tc_old, stepIdx=4)
                    # 模拟旧版升级前将 old-pass（无 startStep）错留在第二轮桶
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "继续修复接口", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=1, initialNumSteps=17, lastUserInput="继续修复接口")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": "处理文档", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=21, lastUserInput="处理文档")
                    sess_path = self.data / "sessions" / f"{self.cid}.json"
                    raw = json.loads(sess_path.read_text(encoding="utf-8"))
                    old_ek = fingerprint("old-pass")
                    # 把 old-pass 从第 0 桶人工迁到第 1 桶并去掉 startStep，精确复现旧版 r20 留下的状态
                    moved = None
                    for rec in list(raw["priorTurns"][0]["outcomes"]):
                        if rec.get("ekey") == old_ek:
                            moved = dict(rec)
                            moved.pop("startStep", None)
                            raw["priorTurns"][0]["outcomes"].remove(rec)
                    self.assertIsNotNone(moved)
                    raw["priorTurns"][1]["outcomes"].insert(0, moved)
                    if old_ek in raw["settledCalls"]:
                        raw["settledCalls"][old_ek].pop("startStep", None)
                    sess_path.write_text(json.dumps(raw), encoding="utf-8")

                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 30, "type": "USER_INPUT", "status": "DONE", "content": "继续修复接口", "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=31, lastUserInput="继续修复接口")
                    self._post(tc_old, stepIdx=15, status="FAILED", exitCode=3)
                    self._stop()
                    nxt = self._ev(
                        "PreToolUse",
                        toolCall={"id": "next_e21", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                    )
                    self.assertEqual(nxt["decision"], "force_ask" if is_prior else "allow")
                    self.assertEqual(bool(self.state()["circuitBreakerTripped"]), is_prior)


class TwentySecondRoundAuditRegressionTests(_AuditRegressionBase):
    """第二十二轮定向收口验收回归测试：覆盖 M 混合命令原偏移、U 旧版缺 fromAnon 跨版本防误认、D/E 分批用户行叠加调用号重启与三态持久化。"""

    LINT, TEST, PLAIN = "npm run lint", "npm test", "python3 scripts/prepare.py"

    def setUp(self):
        super().setUp()
        save_config(
            {
                "deliveryTestCmd": self.TEST,
                "requiredChecks": [self.TEST],
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str) -> None:
        self.cid = f"r22-{tag}"
        self.tp = self.root / f"r22_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=self.TEST,
            requiredChecks=[self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _edit_at(self, step: int, call_id: str | None = None):
        return self._ev(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id or f"e{step}", "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def _logged(self, step: int, cmd: str, code: int = 0, **kw) -> None:
        tc = self._tc(cmd, f"c{step}")
        self._pre(tc, stepIdx=step)
        self._row(step, code, f"c{step}")
        self._post(tc, stepIdx=step, **kw)

    def _ev(self, name: str, cur_cwd: Path | None = None, **kw):
        return process_hook_event(
            dict(
                hookEventName=name,
                conversationId=self.cid,
                cwd=str(cur_cwd or self.workspace),
                workspacePaths=[str(self.workspace)],
                transcriptPath=str(self.tp),
                **kw,
            ),
            self.data,
        )

    def test_M_mixed_planner_commands_preserve_original_offsets_and_zero_open_leak(self):
        """M 组：同一规划步穿插 lint 与两次匿名结果步 test（lead/between/tail），正反序与成功/失败互换均须严格保序且 calls 零残留。"""
        for lint_pos in (4, 5, 6):
            for reverse in (False, True):
                for green in (False, True):
                    with self.subTest(lint_pos=lint_pos, reverse=reverse, green=green):
                        self._fresh_case(f"m22-{lint_pos}-{int(reverse)}-{int(green)}")
                        self._append_jsonl(
                            self.tp,
                            [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                        )
                        self._ev("PreInvocation", invocationNum=3, initialNumSteps=0, lastUserInput="修复接口")
                        self._edit_at(1)
                        group = {i: (self.LINT if i == lint_pos else self.TEST) for i in (4, 5, 6)}
                        for i, cmd in group.items():
                            call = self._tc(cmd, f"c{i}" if cmd == self.LINT else None)
                            self._pre(call, stepIdx=i)
                        self._append_jsonl(
                            self.tp,
                            [
                                {
                                    "step_index": 3,
                                    "type": "PLANNER_RESPONSE",
                                    "status": "DONE",
                                    "tool_calls": [self._tc(c, f"c{i}") for i, c in group.items()],
                                }
                            ],
                        )
                        test_steps = [i for i, c in group.items() if c == self.TEST]
                        fail_step = test_steps[0] if green else test_steps[-1]
                        for i in group:
                            self._row(i, 1 if i == fail_step else 0, f"c{i}")
                        order = list(reversed(list(group))) if reverse else list(group)
                        for i in order:
                            self._post(self._tc(group[i], f"c{i}"), stepIdx=i)
                        stop_res = self._stop()
                        rep = build_verification_report(self.cid, self.data)
                        st = self.state()
                        self.assertEqual(st.get("calls"), {})
                        if green:
                            self.assertIs(rep["passed"], True)
                            self.assertEqual(stop_res, {})
                        else:
                            self.assertIs(rep["passed"], False)
                            self.assertEqual(stop_res.get("decision"), "continue")

    def test_U_legacy_settled_without_from_anon_blocks_stepless_cross_revision_pass(self):
        """U 组：旧版在 r1 消耗唯一匿名启动并结算 c3（settledCalls 缺少 fromAnon）后升级，r2 无步号迟到旧成功 c4 不得认证 r2 或覆写 r2 失败。"""
        for r2_failed in (False, True):
            with self.subTest(r2_failed=r2_failed):
                self._fresh_case(f"u22-{int(r2_failed)}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1)
                self._pre(self._tc(self.TEST, None), stepIdx=2)
                self._post(self._tc(self.TEST, "c3"), stepIdx=2, status="DONE", exitCode=0)
                # 精确模拟旧版 r20/r21 升级后状态：calls 已空且 settledCalls[c3] 缺少 fromAnon 字段
                sess_path = self.data / "sessions" / f"{self.cid}.json"
                raw = json.loads(sess_path.read_text(encoding="utf-8"))
                c3_ek = fingerprint("c3")
                self.assertIn(c3_ek, raw["settledCalls"])
                raw["settledCalls"][c3_ek].pop("fromAnon", None)
                raw["calls"] = {}
                sess_path.write_text(json.dumps(raw), encoding="utf-8")

                # 修改源码进入 r2（可选先执行一次真实失败的 r2 测试）
                self._edit_at(5)
                if r2_failed:
                    self._logged(6, self.TEST, 1)
                # 旧批第二条无 PreToolUse、无 stepIdx、无日志的迟到成功到达
                self._ev("PostToolUse", toolCall=self._tc(self.TEST, "c4"), status="DONE", exitCode=0)
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [self._tc(self.TEST, "c3"), self._tc(self.TEST, "c4")],
                        },
                        {"step_index": 3, "type": "GENERIC", "status": "DONE", "tool_call_id": "c3", "content": "Command exited with code 0.\n"},
                        {"step_index": 4, "type": "GENERIC", "status": "DONE", "tool_call_id": "c4", "content": "Command exited with code 0.\n"},
                    ],
                )
                self._ev("PreInvocation", invocationNum=3, initialNumSteps=7, lastUserInput="修复接口")
                self._logged(9, self.LINT, 0)
                stop_res = self._stop()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(stop_res.get("decision"), "continue")
                self.assertIs(rep["passed"], False if r2_failed else None)

                # 修复源码进入 r3 并完成真实测试，应正常放行
                self._edit_at(10)
                self._logged(11, self.TEST, 0)
                self.assertEqual(self._stop(), {})
                self.assertIs(build_verification_report(self.cid, self.data)["passed"], True)

    def test_DE_staged_user_rows_with_invocation_restart_keep_pending_boundary_and_turn_isolation(self):
        """D/E 组：连续多轮异文案用户行分批到达且叠加调用序号重启时，仅补齐已落盘的前序边界并保持当前轮待补，历史失败与当前轮严格隔离。"""
        A, B, C = "先处理接口响应", "再整理缓存配置", "最后更新服务日志"
        for hit in (False, True):
            for first_reader in ("stop", "advance", "restart"):
                with self.subTest(hit=hit, first_reader=first_reader):
                    self._fresh_case(f"de22-{int(hit)}-{first_reader}")
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": A, "source": "USER_EXPLICIT"}],
                    )
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput=A)
                    tc_old = self._tc(self.TEST, "old-pass")
                    self._pre(tc_old, stepIdx=4)
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput=B)
                    if hit:
                        self._logged(11, self.PLAIN, 1)
                        self._logged(12, self.PLAIN, 2)
                    tc_mid = self._tc(self.TEST, "middle-pending")
                    self._pre(tc_mid, stepIdx=13)
                    self._row(16, 0, "old-pass")
                    self._post(tc_old, stepIdx=4)
                    self._ev("PreInvocation", invocationNum=0, initialNumSteps=20, lastUserInput=C)
                    self._ev("PreInvocation", invocationNum=1, initialNumSteps=21, lastUserInput=C)
                    if not hit:
                        self._logged(21, self.PLAIN, 1)
                        self._logged(22, self.PLAIN, 2)
                    # 第一批仅落盘 B 轮 USER_INPUT（步 10），C 轮（步 20）尚未落盘
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": B, "source": "USER_EXPLICIT"}],
                    )
                    if first_reader == "stop":
                        self._stop()
                    else:
                        self._ev(
                            "PreInvocation",
                            invocationNum=(0 if first_reader == "restart" else 2),
                            initialNumSteps=23,
                            lastUserInput=C,
                        )
                    mid_state = self.state()
                    mid_bounds = [(b.get("startStep"), b.get("endStep")) for b in mid_state["priorTurns"]]
                    self.assertEqual(mid_bounds, [(0, 10), (10, None)])
                    self.assertIsNone(mid_state["turnStartStep"])
                    self.assertTrue(mid_state["userRowPending"])

                    # 期间更正 old-pass 为失败，应归属 A 轮 (0, 10)
                    self._post(tc_old, stepIdx=16, status="FAILED", exitCode=3)
                    # 第二批落盘 C 轮 USER_INPUT（步 20）
                    self._append_jsonl(
                        self.tp,
                        [{"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": C, "source": "USER_EXPLICIT"}],
                    )
                    if first_reader == "advance":
                        self._ev("PreInvocation", invocationNum=3, initialNumSteps=24, lastUserInput=C)
                    else:
                        self._stop()
                    # B 轮步 13 启动的 middle-pending 在步 25 失败：hit=True 时与步 11/12 合成 3 败锁写；hit=False 时与 C 轮 21/22 隔离放行
                    self._row(25, 3, "middle-pending")
                    self._post(tc_mid, stepIdx=13)
                    self._stop()
                    nxt = self._ev(
                        "PreToolUse",
                        toolCall={"id": "next_de22", "name": "edit_file", "args": {"Path": str(self.workspace / "app.ts")}},
                    )
                    final_state = self.state()
                    final_bounds = [(b.get("startStep"), b.get("endStep")) for b in final_state["priorTurns"]]
                    self.assertEqual(final_bounds, [(0, 10), (10, 20)])
                    self.assertEqual(final_state["turnStartStep"], 20)
                    self.assertFalse(final_state["userRowPending"])
                    self.assertEqual(nxt["decision"], "force_ask" if hit else "allow")

    def test_DE_staged_restart_followed_by_real_same_text_turn_splits_both_on_stop(self):
        """D/E 进阶边界：重启局部补齐前序 B 轮后，若 Stop 前同时落盘 C（步 20）与真正新发的同文案 C2（步 23），须先封口 C 再切出 C2。"""
        A, B, C = "先处理接口响应", "再整理缓存配置", "最后更新服务日志"
        self._fresh_case("de22-real-split")
        self._append_jsonl(
            self.tp,
            [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": A, "source": "USER_EXPLICIT"}],
        )
        self._ev("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput=A)
        self._ev("PreInvocation", invocationNum=0, initialNumSteps=10, lastUserInput=B)
        self._ev("PreInvocation", invocationNum=0, initialNumSteps=20, lastUserInput=C)
        self._ev("PreInvocation", invocationNum=1, initialNumSteps=21, lastUserInput=C)
        self._logged(21, self.PLAIN, 1)
        self._logged(22, self.PLAIN, 2)
        # 仅补到 B，随后 C 发生真实重启（调用号归 0，且后续步 23 确实产生同文案新用户行）
        self._append_jsonl(
            self.tp,
            [{"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": B, "source": "USER_EXPLICIT"}],
        )
        self._ev("PreInvocation", invocationNum=0, initialNumSteps=23, lastUserInput=C)
        self._logged(24, self.PLAIN, 3)
        self._append_jsonl(
            self.tp,
            [
                {"step_index": 20, "type": "USER_INPUT", "status": "DONE", "content": C, "source": "USER_EXPLICIT"},
                {"step_index": 23, "type": "USER_INPUT", "status": "DONE", "content": C, "source": "USER_EXPLICIT"},
            ],
        )
        self._stop()
        st = self.state()
        bounds = [(b.get("startStep"), b.get("endStep")) for b in st["priorTurns"]]
        self.assertEqual(bounds, [(0, 10), (10, 20), (20, 23)])
        self.assertEqual(st["turnStartStep"], 23)
        self.assertEqual(st["turnStartSeq"], 2)
        self.assertFalse(st["userRowPending"])
        self.assertFalse(st["turnPendingConfirm"])
        # C 轮 2 败与 C2 轮 1 败独立隔离，不误触发熔断
        self.assertFalse(st["circuitBreakerTripped"])

    def test_state_settled_calls_from_anon_tristate_persistence(self):
        """state.py 持久化 settledCalls.fromAnon 须区分 True / False / 旧版缺失 None，并在类型非法时净化修复。"""
        self._fresh_case("from-anon-tristate")
        st = load_session(self.cid, self.data)
        st["settledCalls"] = {
            "anon_rec": {"rev": 1, "seq": 1, "ok": True, "key": "k1", "label": "npm test", "members": [], "fromAnon": True},
            "known_rec": {"rev": 1, "seq": 2, "ok": True, "key": "k1", "label": "npm test", "members": [], "fromAnon": False},
            "legacy_rec": {"rev": 1, "seq": 3, "ok": True, "key": "k1", "label": "npm test", "members": []},
            "bad_rec": {"rev": 1, "seq": 4, "ok": True, "key": "k1", "label": "npm test", "members": [], "fromAnon": "yes"},
        }
        save_session(st, self.data)
        loaded = load_session(self.cid, self.data)
        self.assertIs(loaded["settledCalls"]["anon_rec"].get("fromAnon"), True)
        self.assertIs(loaded["settledCalls"]["known_rec"].get("fromAnon"), False)
        self.assertNotIn("fromAnon", loaded["settledCalls"]["legacy_rec"])
        self.assertNotIn("fromAnon", loaded["settledCalls"]["bad_rec"])
        self.assertTrue(loaded.get("stateRecovered"))


class TwentyThirdRoundAuditRegressionTests(_AuditRegressionBase):
    """第二十三轮定向收口验收回归测试：覆盖 M 混合命令隐式目录与跨目录缺 Cwd 双端认领、U 缺日志路径跨版本防误认（含 F 正向对照）与 turnPendingMarks.init 序号保留。"""

    LINT, TEST, PREP = "npm run lint", "npm test", "npm run preparecheck"

    def setUp(self):
        super().setUp()
        self.beta = self.workspace / "beta"
        self.beta.mkdir(exist_ok=True)
        save_config(
            {
                "deliveryTestCmd": self.TEST,
                "requiredChecks": [self.TEST],
                "circuitBreakerMode": "force_ask",
                "circuitBreakerThreshold": 3,
                "maxRetries": 3,
            },
            self.data,
        )

    def _fresh_case(self, tag: str) -> None:
        self.cid = f"r23-{tag}"
        self.tp = self.root / f"r23_{tag}" / "transcript.jsonl"
        self.tp.parent.mkdir(parents=True, exist_ok=True)
        self.save(
            deliveryTestGate=True,
            deliveryTestCmd=self.TEST,
            requiredChecks=[self.TEST],
            circuitBreakerThreshold=3,
            circuitBreakerMode="force_ask",
            maxRetries=3,
        )

    def _ev_tx(self, name: str, *, tx_mode: str = "yes", **kw):
        payload: dict[str, Any] = dict(
            hookEventName=name,
            conversationId=self.cid,
            cwd=str(self.workspace),
            workspacePaths=[str(self.workspace)],
            **kw,
        )
        if tx_mode == "yes":
            payload["transcriptPath"] = str(self.tp)
        elif tx_mode == "blank":
            payload["transcriptPath"] = ""
        elif tx_mode == "none":
            pass
        else:
            raise AssertionError(tx_mode)
        return process_hook_event(payload, self.data)

    def _tc_dir(self, cmd: str, call_id: str | None = None, folder: Path | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {"CommandLine": cmd}
        if folder is not None:
            args["Cwd"] = str(folder)
        tc: dict[str, Any] = {"name": "run_command", "args": args}
        if call_id is not None:
            tc["id"] = call_id
        return tc

    def _edit_at(self, step: int) -> None:
        self._ev_tx(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": f"e{step}", "args": {"Path": str(self.workspace / "app.ts")}},
            stepIdx=step,
        )

    def test_M_implicit_planner_cwd_and_cross_dir_no_plan_dirs_preserve_order_and_zero_leak(self):
        """M 组：覆盖规划行部分省略根目录 Cwd（implicitOne/implicitSecond）及跨目录全省略规划 Cwd（noDirsShared/noDirsLatest），逆序回调严守启动序、不覆写后续重跑且零残留。"""
        cases = (
            ("implicitOne", (5,), (5, 8), False, False, False),
            ("implicitSecond", (8,), (5, 8), True, False, True),
            ("noDirsShared", (5, 6, 8), (5, 6, 8), False, False, False),
            ("noDirsLatest", (5, 6, 8), (5, 6, 8), False, True, False),
        )
        cmds = {4: self.LINT, 5: self.TEST, 6: self.TEST, 7: self.PREP, 8: self.TEST}
        for name, missing, same, green, rerun, expect_pass in cases:
            with self.subTest(case=name):
                self._fresh_case(f"m23-{name}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev_tx("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1)
                for i, c in cmds.items():
                    folder = self.beta if i == 6 else self.workspace
                    call = self._tc_dir(c, None if c == self.TEST else f"c{i}", folder)
                    self._ev_tx("PreToolUse", toolCall=call, stepIdx=(3 if i in same else i))
                self._append_jsonl(
                    self.tp,
                    [
                        {
                            "step_index": 3,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [
                                self._tc_dir(c, f"c{i}", None if i in missing else (self.beta if i == 6 else self.workspace))
                                for i, c in cmds.items()
                            ],
                        }
                    ],
                )
                for i in cmds:
                    code = int(i == (5 if green else 8) and not rerun)
                    self._row(i, code, f"c{i}")
                if rerun:
                    tc9 = self._tc_dir(self.TEST, "c9", self.workspace)
                    self._ev_tx("PreToolUse", toolCall=tc9, stepIdx=9)
                    self._row(9, 1, "c9")
                    self._ev_tx("PostToolUse", toolCall=tc9, stepIdx=9)
                for i in reversed(list(cmds)):
                    folder = self.beta if i == 6 else self.workspace
                    self._ev_tx("PostToolUse", toolCall=self._tc_dir(cmds[i], f"c{i}", folder), stepIdx=i)
                stop_res = self._ev_tx("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
                st = self.state()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(st.get("calls"), {})
                self.assertEqual(st.get("pendingReconciles"), [])
                if expect_pass:
                    self.assertIs(rep["passed"], True)
                    self.assertEqual(stop_res, {})
                else:
                    self.assertIs(rep["passed"], False)
                    self.assertEqual(stop_res.get("decision"), "continue")

    def test_U_legacy_settled_missing_from_anon_with_omitted_or_blank_transcript_path_blocks_cross_rev_and_allows_fresh(self):
        """U/F 组：旧版缺 fromAnon 升级后，单条回调省略或置空 transcriptPath（含 RUNNING 混合）仍须暂缓待对账，阻断跨版本误认证且保留新版真实通过。"""
        cases = (
            ("lost", False, "none", False, "none", False),
            ("failed", True, "none", False, "none", False),
            ("blank", True, "blank", False, "blank", False),
            ("runningLost", True, "none", True, "none", False),
            ("runningMixed", True, "none", True, "yes", False),
            ("freshLegacyMissing", False, "none", False, "none", True),
        )
        for name, r2_failed, tx_mode, with_running, first_tx, is_fresh in cases:
            with self.subTest(case=name):
                self._fresh_case(f"u23-{name}")
                self._append_jsonl(
                    self.tp,
                    [{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "修复接口", "source": "USER_EXPLICIT"}],
                )
                self._ev_tx("PreInvocation", invocationNum=1, initialNumSteps=1, lastUserInput="修复接口")
                self._edit_at(1)
                if is_fresh:
                    tc3 = self._tc_dir(self.TEST, "c3")
                    self._ev_tx("PreToolUse", toolCall=tc3, stepIdx=3)
                    self._row(3, 0, "c3")
                    self._ev_tx("PostToolUse", toolCall=tc3, stepIdx=3, status="DONE", exitCode=0)
                else:
                    self._ev_tx("PreToolUse", toolCall=self._tc_dir(self.TEST, None), stepIdx=2)
                    self._ev_tx("PostToolUse", toolCall=self._tc_dir(self.TEST, "c3"), stepIdx=2, status="DONE", exitCode=0)
                # 精确模拟旧版 r20/r21 状态：settledCalls[c3] 缺少 fromAnon 且 calls 为空
                sess_path = self.data / "sessions" / f"{self.cid}.json"
                raw = json.loads(sess_path.read_text(encoding="utf-8"))
                c3_ek = fingerprint("c3")
                self.assertIn(c3_ek, raw["settledCalls"])
                raw["settledCalls"][c3_ek].pop("fromAnon", None)
                raw["calls"] = {}
                sess_path.write_text(json.dumps(raw), encoding="utf-8")

                self._edit_at(5)
                if r2_failed:
                    tc6 = self._tc_dir(self.TEST, "c6")
                    self._ev_tx("PreToolUse", toolCall=tc6, stepIdx=6)
                    self._ev_tx("PostToolUse", toolCall=tc6, stepIdx=6, status="FAILED", exitCode=1)

                reply_id = "c6" if is_fresh else "c4"
                if with_running:
                    self._ev_tx("PostToolUse", tx_mode=first_tx, toolCall=self._tc_dir(self.TEST, reply_id), status="RUNNING")
                self._ev_tx("PostToolUse", tx_mode=tx_mode, toolCall=self._tc_dir(self.TEST, reply_id), status="DONE", exitCode=0)

                if is_fresh:
                    self._row(6, 0, "c6")
                else:
                    self._append_jsonl(
                        self.tp,
                        [
                            {
                                "step_index": 2,
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "tool_calls": [self._tc_dir(self.TEST, "c3"), self._tc_dir(self.TEST, "c4")],
                            }
                        ],
                    )
                    self._row(3, 0, "c3")
                    self._row(4, 0, "c4")
                    if r2_failed:
                        self._row(6, 1, "c6")
                self._ev_tx("PreInvocation", invocationNum=3, initialNumSteps=7, lastUserInput="修复接口")
                tc8 = self._tc_dir(self.LINT, "c8")
                self._ev_tx("PreToolUse", toolCall=tc8, stepIdx=8)
                self._row(8, 0, "c8")
                self._ev_tx("PostToolUse", toolCall=tc8, stepIdx=8)
                stop_res = self._ev_tx("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
                st = self.state()
                rep = build_verification_report(self.cid, self.data)
                self.assertEqual(st.get("calls"), {})
                self.assertEqual(st.get("pendingReconciles"), [])
                if is_fresh:
                    self.assertIs(rep["passed"], True)
                    self.assertEqual(stop_res, {})
                else:
                    self.assertIs(rep["passed"], False if r2_failed else None)
                    self.assertEqual(stop_res.get("decision"), "continue")


class OptionalUnknownGateConvergenceTests(ReconcileCase):
    """回归验证：非必需不可靠/陈旧 unknown 不再永久死锁交付测试门禁，同时严守全部安全红线。"""

    def _edit(self, call_id: str, path: str = "app.go", *, tp: Path | None = None, step: int | None = None) -> None:
        kw = {"transcriptPath": str(tp)} if tp else {}
        if step is not None:
            kw["stepIdx"] = step
        self.event(
            "PostToolUse",
            toolCall={"name": "edit_file", "id": call_id, "args": {"Path": str(self.workspace / path)}},
            **kw,
        )

    def test_unreliable_optional_checks_do_not_leave_permanent_blockers(self):
        """非必需管道/分号/掩盖命令未报错时不欠永久阻塞债，但仅跑它们绝不放行、明确失败仍阻断，必需项仍严格拦截。"""
        # 1a. 未配置 requiredChecks：仅跑不可靠非必需命令不放行，随后跑通可靠测试即可一次放行
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复逻辑")
        self._edit("e1")
        for idx, cmd in enumerate((
            "go test -v ./pvp/... | tail -n 30",
            "go test -run TestMail ./mail/... | head -n 20",
            "go test ./utils/... ; echo ok",
            "go test ./db/... || true",
        ), 1):
            self.command(cmd, "PostToolUse", f"u{idx}", exitCode=0)
        st = self.state()
        self.assertEqual(st["checks"], {})
        self.assertTrue(st["dirtySinceLastTest"])
        self.assertIsNone(verdict(st))
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

        # 补跑可靠验证命令后立即放行，不残留幽灵指纹
        self.command("go test -mod=vendor -race -count=2 ./utils/...", "PostToolUse", "ok1", exitCode=0)
        st_ok = self.state()
        self.assertIs(verdict(st_ok), True)
        self.assertFalse(st_ok["dirtySinceLastTest"])
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True), {})
        # [L2] 已通过后再运行不可靠非必需管道命令，不得覆写先前可靠通过的 lastTestCmd
        prev_cmd_label = st_ok["lastTestCmd"]
        self.command("go test -v ./pvp/... | tail -n 10", "PostToolUse", "u_after", exitCode=0)
        st_after = self.state()
        self.assertIs(verdict(st_after), True)
        self.assertEqual(st_after["lastTestCmd"], prev_cmd_label)

        # 1b. 带管道的非必需命令若明确失败（exitCode != 0），必须记为 failed 并阻断交付
        self.cid = "opt-piped-fail"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复逻辑")
        self._edit("e2")
        self.command("go test -v ./pvp/... | tail -n 30", "PostToolUse", "pf1", exitCode=1)
        self.command("go test ./utils/...", "PostToolUse", "ok2", exitCode=0)
        self.assertIs(verdict(self.state()), False)
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

        # 1c. 命中 requiredChecks 的管道命令依然保持 unknown 阻塞，必须原样重跑通过
        self.cid = "req-piped-still-blocks"
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        self.event("PreInvocation", lastUserInput="修复逻辑")
        self._edit("e3")
        self.command("pytest -q | tail -5", "PostToolUse", "rp1", exitCode=0)
        self.assertEqual(self.rows()["pytest -q"], "unknown")
        self.assertIsNone(verdict(self.state()))
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

    def test_stale_optional_unknown_from_temp_worktree_unblocks_after_final_pass(self):
        """旧源码版本在临时 worktree 中遗留的非必需普通 unknown，在最终版本跑通正式测试后不再死锁 Stop。"""
        self.cid = "stale-worktree-unknown"
        self.save(deliveryTestGate=True, requiredChecks=[])
        tp = self.root / "wt" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复并验收"}])
        self.event("PreInvocation", lastUserInput="修复并验收", transcriptPath=str(tp))
        self._edit("e1", tp=tp, step=1)
        # 在 3 个不同临时 worktree 目录下发起非必需测试且宿主未落盘退出码 -> 滞留为 r1 的 unknown
        for idx in range(1, 4):
            wt_dir = self.root / f"tmp-wt-{idx}"
            wt_dir.mkdir(exist_ok=True)
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": self.cid,
                    "cwd": str(wt_dir),
                    "workspacePaths": [str(self.workspace)],
                    "transcriptPath": str(tp),
                    "toolCall": {
                        "name": "run_command",
                        "id": f"wt{idx}",
                        "args": {"CommandLine": f"go test ./pkg{idx}/..."},
                    },
                },
                self.data,
            )
        # 源码继续修改至 r2（清理临时 worktree 后，若尚未跑任何 r2 测试仍必须拦截）
        self._edit("e2", tp=tp, step=5)
        self.assertIsNone(verdict(self.state()))
        self.assertEqual(
            self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"),
            "continue",
        )
        # 在 r2 跑通最终测试 -> 旧版非必需普通 unknown 显示为 stale 且 blocking=False，Stop 一次放行
        self.command("go test -mod=vendor -race -count=2 ./utils/...", "PostToolUse", "final1", exitCode=0)
        rep = build_verification_report(self.cid, self.data)
        self.assertIs(rep["passed"], True)
        stale_rows = [r for r in rep["checks"] if r["status"] == "stale"]
        self.assertEqual(len(stale_rows), 3)
        self.assertTrue(all(r["blocking"] is False for r in stale_rows))
        self.assertEqual(
            self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True),
            {},
        )

    def test_hard_block_unknown_safety_redlines_remain_blocking_across_revisions(self):
        """安全红线校验：priorFailure、当前版本在途 unknown、历史截断/溢出/损坏降级 hardBlock 跨版本仍强阻塞，重跑通过后清零。"""
        # (a) 明确失败跨版本（priorFailure）仍强阻塞
        self.cid = "redline-prior-fail"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        self.command("go test ./a/...", "PostToolUse", "f1", exitCode=1)
        self._edit("e2")
        self.command("go test ./b/...", "PostToolUse", "p1", exitCode=0)
        self.assertIsNone(verdict(self.state()))
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

        # (b) 当前版本 rev 仍在途的非必需 unknown 依然阻塞
        self.cid = "redline-current-rev-unknown"
        self.save(deliveryTestGate=True, requiredChecks=[])
        tp = self.root / "cur_rev" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复"}])
        self.event("PreInvocation", lastUserInput="修复", transcriptPath=str(tp))
        self._edit("e1", tp=tp, step=1)
        self.command("go test ./slow/...", "PostToolUse", "bg1", transcriptPath=str(tp), stepIdx=2, status="RUNNING")
        self.command("go test ./fast/...", "PostToolUse", "ok1", exitCode=0)
        self.assertIsNone(verdict(self.state()))
        self.assertEqual(
            self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"),
            "continue",
        )

        # (c) 损坏会话降级（_downgrade_damaged）带 hardBlock 且跨版本仍强阻塞；同键重跑通过后清除 hardBlock
        self.cid = "redline-damaged-hardblock"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        self.command("go test ./core/...", "PostToolUse", "ok1", exitCode=0)
        sess_path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(sess_path.read_text(encoding="utf-8"))
        # 人为置入合法损坏降级标记（hardBlock=True）以验证跨版本保持阻塞且不靠 evidenceTruncated 单点支撑
        for chk in raw["checks"].values():
            chk["status"] = "unknown"
            chk["exitCode"] = None
            chk["hardBlock"] = True
        sess_path.write_text(json.dumps(raw), encoding="utf-8")
        self._edit("e2")
        self.command("go test ./other/...", "PostToolUse", "ok2", exitCode=0)
        rep_blocked = build_verification_report(self.cid, self.data)
        self.assertIsNone(rep_blocked["passed"])
        self.assertTrue(any(r["status"] == "stale" and r["blocking"] for r in rep_blocked["checks"]))
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")
        # 原键重跑通过后应清零 hardBlock：随后再次修改到 r3 并跑通其他测试时不再残留假阻塞
        self.command("go test ./core/...", "PostToolUse", "ok3", exitCode=0)
        self.assertIs(verdict(self.state()), True)
        for chk in self.state()["checks"].values():
            self.assertNotIn("hardBlock", chk)
        self._edit("e3")
        self.command("go test ./other/...", "PostToolUse", "ok4", exitCode=0)
        self.assertIs(verdict(self.state()), True)

        # (d) [H2] checks[*].hardBlock 类型非法时：unknown 项必须 fail-closed 保持 hardBlock=True 并阻断 Stop；passed 项剔除并标恢复
        self.cid = "redline-h2-tamper-hardblock"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        tp_h2 = self.root / "h2" / "transcript.jsonl"
        tp_h2.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp_h2, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复"}])
        self.command("go test ./core/...", "PostToolUse", "h2_1", transcriptPath=str(tp_h2), stepIdx=2)
        self._edit("e2")
        self.command("go test ./other/...", "PostToolUse", "h2_2", exitCode=0)
        h2_path = self.data / "sessions" / f"{self.cid}.json"
        raw_h2 = json.loads(h2_path.read_text(encoding="utf-8"))
        unk_key = next(k for k, v in raw_h2["checks"].items() if v["status"] == "unknown")
        pass_key = next(k for k, v in raw_h2["checks"].items() if v["status"] == "passed")
        raw_h2["checks"][unk_key]["hardBlock"] = "bad-type"
        raw_h2["checks"][pass_key]["hardBlock"] = True
        h2_path.write_text(json.dumps(raw_h2), encoding="utf-8")
        # 即使走 update_session / Stop（不调用 _downgrade_damaged），仍须 fail-closed 保留阻塞
        stop_h2 = self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_h2.get("decision"), "continue")
        st_h2 = self.state()
        self.assertTrue(st_h2["stateRecovered"])
        self.assertIs(st_h2["checks"][unk_key].get("hardBlock"), True)
        self.assertNotIn("hardBlock", st_h2["checks"][pass_key])
        self.assertIsNone(verdict(st_h2))

    def test_queue_overflow_and_cancel_preserve_hardblock_end_to_end(self):
        """[H1][H3][M1] 端到端验证：待对账队列溢出（含当前版与旧版）、溢出/歧义撤销后再发起 pending 并取消、损坏恢复对原 unknown 项均保持 hardBlock。"""
        # 1. [H1] 当前版本与旧版本待对账队列溢出：主路径原为 unknown 的检查项必须被打上 hardBlock=True 并跨版本保持阻塞
        for old_rev_evict in (False, True):
            with self.subTest(old_rev_evict=old_rev_evict):
                self.cid = f"h1-overflow-{old_rev_evict}"
                self.save(deliveryTestGate=True, requiredChecks=[])
                tp = self.root / f"h1_{old_rev_evict}" / "transcript.jsonl"
                tp.parent.mkdir(parents=True, exist_ok=True)
                self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复"}])
                self.event("PreInvocation", lastUserInput="修复", transcriptPath=str(tp))
                self._edit("e1", tp=tp, step=1)
                self.command("go test ./target/...", "PostToolUse", "t0", transcriptPath=str(tp), stepIdx=2)
                if old_rev_evict:
                    self._edit("e2", tp=tp, step=3)
                # 再入队 64 次同一填充检查触发 MAX_PENDING_RECONCILES=64 淘汰 t0（便于后续一键复验排查）
                for idx in range(1, 65):
                    self.command("go test ./fill/...", "PostToolUse", f"f{idx}", transcriptPath=str(tp), stepIdx=10 + idx)
                if not old_rev_evict:
                    self._edit("e2", tp=tp, step=90)
                # 在最终版本跑通 fill 与 final -> 被淘汰的 t0 仍应以 hardBlock 跨版本阻塞
                self.command("go test ./fill/...", "PostToolUse", "ok_fill", exitCode=0)
                self.command("go test ./final/...", "PostToolUse", "ok_final", exitCode=0)
                st = self.state()
                self.assertGreaterEqual(st["pendingQueueOverflows"], 1)
                t0_key = verification.identity("go test ./target/...")
                self.assertIs(st["checks"][t0_key].get("hardBlock"), True)
                self.assertIsNone(verdict(st))
                self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

                # [H3] 对带 hardBlock 的检查发起一次新重跑随后被取消，绝不得删除或抹除 hardBlock
                tc_retry = {"name": "run_command", "id": "retry_cancel", "args": {"CommandLine": "go test ./target/..."}}
                self.event("PreToolUse", transcriptPath=str(tp), toolCall=tc_retry)
                self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc_retry, stepIdx=95, status="RUNNING")
                self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc_retry, stepIdx=95, status="CANCELLED")
                st_after_cancel = self.state()
                self.assertIn(t0_key, st_after_cancel["checks"])
                self.assertEqual(st_after_cancel["checks"][t0_key]["status"], "unknown")
                self.assertIs(st_after_cancel["checks"][t0_key].get("hardBlock"), True)
                self.assertIsNone(verdict(st_after_cancel))

                # 仅当同键可靠重跑通过后，hardBlock 才清零并放行（同时重跑一次 fill 清掉队列二次淘汰占位）
                self.command("go test ./fill/...", "PostToolUse", "ok_fill2", exitCode=0)
                self.command("go test ./target/...", "PostToolUse", "t0_ok", exitCode=0)
                st_resolved = self.state()
                self.assertNotIn("hardBlock", st_resolved["checks"][t0_key])
                self.assertIs(verdict(st_resolved), True)

        # 2. [H3] 歧义撤销（revoke_pass(ambiguous=True)）后再发起 pending 并取消，不得倒退恢复旧通过
        self.cid = "h3-ambiguous-cancel"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        self.command("go test ./amb/...", "PostToolUse", "a1", exitCode=0)
        self.command("go test ./amb/...", "PostToolUse", "a2", exitCode=0)
        amb_key = verification.identity("go test ./amb/...")
        st_amb = self.state()
        seq_a2 = st_amb["checks"][amb_key]["seq"]
        rev_a2 = st_amb["checks"][amb_key]["revision"]
        verification.revoke_pass(
            st_amb,
            check_key=amb_key,
            revision=rev_a2,
            seq=seq_a2,
            label="go test ./amb/...",
            ambiguous=True,
        )
        self.assertIs(st_amb["checks"][amb_key].get("hardBlock"), True)
        # 模拟发起重跑后取消：绝不得恢复 a1 的通过状态
        seq_p = verification.next_seq(st_amb)
        verification.record(
            st_amb, "go test ./amb/...", "unknown", None, rev_a2,
            load_config(data_dir=self.data), ["go test ./amb/..."],
            step=30, call_id="a3", seq=seq_p, event_key=fingerprint("a3"),
        )
        verification.drop_pending_call(st_amb, "a3", fingerprint("a3"))
        verification.cancel_pending_call(
            st_amb, check_key=amb_key, revision=rev_a2, seq=seq_p, config=load_config(data_dir=self.data),
        )
        self.assertEqual(st_amb["checks"][amb_key]["status"], "unknown")
        self.assertIs(st_amb["checks"][amb_key].get("hardBlock"), True)
        self.assertIsNone(verdict(st_amb))

        # 3. [M1] _downgrade_damaged 必须同时把原本已是 unknown 的检查项打上 hardBlock=True
        self.cid = "m1-damaged-unknown"
        self.save(deliveryTestGate=True, requiredChecks=[])
        tp_m1 = self.root / "m1" / "transcript.jsonl"
        tp_m1.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp_m1, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复"}])
        self.event("PreInvocation", lastUserInput="修复", transcriptPath=str(tp_m1))
        self._edit("e1", tp=tp_m1, step=1)
        self.command("go test ./m1/...", "PostToolUse", "m1_1", transcriptPath=str(tp_m1), stepIdx=2)
        m1_path = self.data / "sessions" / f"{self.cid}.json"
        raw_m1 = json.loads(m1_path.read_text(encoding="utf-8"))
        # 构造一个触发 damaged 降级的非法标量字段
        raw_m1["revision"] = "corrupt"
        raw_m1["checks"][verification.identity("go test ./m1/...")]["revision"] = 0
        m1_path.write_text(json.dumps(raw_m1), encoding="utf-8")
        listed = list_recent_sessions(self.data, limit=5, include_damaged=True)
        hit = next(s for s in listed if s["conversationId"] == self.cid)
        m1_chk = hit["checks"][verification.identity("go test ./m1/...")]
        self.assertEqual(m1_chk["status"], "unknown")
        self.assertIs(m1_chk.get("hardBlock"), True)

    def test_reconcile_fallback_tail_window_enforces_cancel_and_unverified_rebind_beyond_256kb(self):
        """[H4] 超过 256KB 的兜底尾读必须同时覆盖规划步回查：既拦截匿名取消，又准确向下改绑 unverifiedLaunch 版本。"""
        filler = "x" * 4096

        # 1. 256KB~1MB 区间内的已匿名取消调用，在 pending 结算时必须靠 1MB 兜底找回规划步并拦截，绝不误结算为 passed
        self.cid = "h4-cancel-beyond-256kb"
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp1 = self.root / "h4_cancel" / "transcript.jsonl"
        tp1.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp1, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "验收"},
        ])
        self.event("PreInvocation", lastUserInput="验收", transcriptPath=str(tp1))
        self._edit("e1", tp=tp1, step=1)
        tc = {"name": "run_command", "id": "c_cancel", "args": {"CommandLine": "pytest -q"}}
        self.event("PreToolUse", transcriptPath=str(tp1), toolCall=tc)
        # 此时 PLANNER_RESPONSE 尚未落盘，c_cancel 入队待对账
        self.event("PostToolUse", transcriptPath=str(tp1), toolCall=tc, stepIdx=10)
        # 匿名取消登记在规划步 9（无 tool_call_id，且因 step=9 未落盘不会提前关掉 step=10 的 c_cancel）
        self.event(
            "PostToolUse",
            transcriptPath=str(tp1),
            stepIdx=9,
            status="CANCELLED",
            toolCall={"name": "run_command", "args": {"CommandLine": "pytest -q"}},
        )
        st_pre_reconcile = self.state()
        self.assertEqual(len(st_pre_reconcile["pendingReconciles"]), 1)
        # 稍后写入 step=9 规划行、step=10 矛盾退出码 0，并追加 >340KB 无关日志将二者全部挤出 256KB 默认窗
        self._append_jsonl(tp1, [
            {"step_index": 9, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"id": "c_cancel", "name": "run_command", "args": {"CommandLine": '"pytest -q"'}}]},
            {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "tool_call_id": "c_cancel", "content": "Command exited with code 0.\n"},
            *[{"step_index": 20 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": filler}
              for i in range(85)],
        ])
        self.assertGreater(tp1.stat().st_size, 300 * 1024)
        # 触发 reconcile_pending（PreInvocation 推进），验证 1MB 兜底拦截已匿名取消调用而非误判 passed
        self.event("PreInvocation", lastUserInput="验收", invocationNum=2, transcriptPath=str(tp1))
        st_h4 = self.state()
        self.assertEqual(st_h4["pendingReconciles"], [])
        self.assertIsNot(verdict(st_h4), True)
        self.assertFalse(any(r["status"] == "passed" for r in build_verification_report(self.cid, self.data)["checks"]))

        # 2. 规划步在 r1（>256KB 外）、结果步在 r2（末尾 256KB 内）的 unverifiedLaunch：必须找回规划步并改绑回 r1，绝不认证 r2
        self.cid = "h4-rebind-cross-256kb"
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp2 = self.root / "h4_rebind" / "transcript.jsonl"
        tp2.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp2, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "验收"},
        ])
        self.event("PreInvocation", lastUserInput="验收", transcriptPath=str(tp2))
        self._edit("e1", tp=tp2, step=1)
        # r1 发起规划（无 PreToolUse），随后大量日志将规划步挤出 256KB
        self._append_jsonl(tp2, [
            {"step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
             "tool_calls": [{"id": "c_old_plan", "name": "run_command", "args": {"CommandLine": '"pytest -q"'}}]},
            *[{"step_index": 10 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": filler}
              for i in range(85)],
        ])
        # r2 修改源码（位于 >256KB 后的步号 120）
        self._edit("e2", tp=tp2, step=120)
        # r2 收到缺少 PreToolUse 启动登记且无 stepIdx 的 RUNNING，紧接着结果行落盘在步号 125（末尾 256KB 内）
        tc_old = {"name": "run_command", "id": "c_old_plan", "args": {"CommandLine": "pytest -q"}}
        self.event("PostToolUse", transcriptPath=str(tp2), toolCall=tc_old, status="RUNNING")
        self._append_jsonl(tp2, [
            {"step_index": 125, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "tool_call_id": "c_old_plan", "content": "Command exited with code 0.\n"},
        ])
        stop2 = self.event("Stop", transcriptPath=str(tp2), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop2.get("decision"), "continue")
        self.assertIsNot(verdict(self.state()), True)

    def test_reconcile_fallback_tail_window_resolves_pending_beyond_256kb(self):
        """超过 256KB 尾读窗但在 1MB 兜底窗内的待对账结果，Stop 应通过兜底尾读成功结算放行。"""
        self.cid = "large-tail-reconcile"
        self.save(deliveryTestGate=True, requiredChecks=["pytest -q"])
        tp = self.root / "large_tail" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "长会话验收"},
        ])
        self.event("PreInvocation", lastUserInput="长会话验收", transcriptPath=str(tp))
        self._edit("e1", tp=tp, step=1)
        # 发起可靠测试，PostToolUse 时尚未落盘退出码
        self.command("pytest -q", "PostToolUse", "c_big", transcriptPath=str(tp), stepIdx=10)
        self.assertEqual(self.rows()["pytest -q"], "unknown")
        # 写入 step=10 的完成结果，再在其后追加约 320KB 无关只读日志把它挤出 256KB 默认尾读窗
        self._append_jsonl(tp, [
            {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE",
             "tool_call_id": "c_big", "content": "Command exited with code 0.\n"},
        ])
        filler = "x" * 4096
        self._append_jsonl(
            tp,
            [{"step_index": 20 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": filler}
             for i in range(85)],
        )
        self.assertGreater(tp.stat().st_size, 300 * 1024)
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop, {})
        self.assertEqual(self.rows()["pytest -q"], "passed")

    def test_stop_delivery_gate_prompt_distinguishes_checks_and_avoids_duplicate_summary(self):
        """交付测试门禁拉回文案应区分必需检查与待确认项，并提示无需重复输出完整交付总结。"""
        self.cid = "gate-prompt-clarity"
        self.save(deliveryTestGate=True, requiredChecks=["npm test"])
        tp = self.root / "prompt" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修改接口"}])
        self.event("PreInvocation", lastUserInput="修改接口", transcriptPath=str(tp))
        self._edit("e1", tp=tp, step=1)
        # 额外发起一条当前版本在途非必需检查，同时覆盖「必需检查」与「待确认项」双段拼接
        self.command("go test ./extra/...", "PostToolUse", "ext1", transcriptPath=str(tp), stepIdx=2, status="RUNNING")
        stop = self.event("Stop", transcriptPath=str(tp), terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop.get("decision"), "continue")
        reason = stop.get("reason", "")
        self.assertIn("交付测试门禁", reason)
        self.assertIn("必需检查：npm test", reason)
        self.assertIn("待确认项：", reason)
        self.assertIn("无需重复输出", reason)

    def test_required_checks_readable_prompt_in_session_start_and_stop_with_strict_disk_redaction(self):
        """SessionStart 与 Stop 应向模型展示 redact 脱敏后的可读必需检查与配置指引，同时 sessions/audit 落盘仍严格只存短哈希。"""
        self.cid = "req-readable-prompt"
        secret_val = "sk-secret-value-98765432109876"
        req_custom = "./scripts/verify-commit.sh --full"
        req_unit = 'python3 -m unittest discover -s tests -p "test_*.py" -v'
        req_secret = f"pytest --api-key={secret_val}"
        self.save(deliveryTestGate=True, requiredChecks=[req_custom, req_unit, req_secret])

        # 1. SessionStart 注入脱敏可读的必需检查提示，且不泄露敏感凭据
        start_res = self.event("SessionStart")
        sys_msgs = [
            s["systemMessage"]["systemMessage"]
            for s in start_res.get("injectSteps", [])
            if s.get("systemMessage", {}).get("systemMessage")
        ]
        joined_start = "\n".join(sys_msgs)
        self.assertIn("交付测试门禁", joined_start)
        self.assertIn(req_custom, joined_start)
        self.assertIn(req_unit, joined_start)
        self.assertIn(".agents/agy-pilot.json", joined_start)
        self.assertIn("[已隐藏]", joined_start)
        self.assertNotIn(secret_val, joined_start)

        # 同配置下 PreInvocation 不重复注入必需检查清单（保 Prompt Cache）
        pre_res = self.event("PreInvocation", lastUserInput="修复接口")
        pre_sys = "\n".join(
            s["systemMessage"]["systemMessage"]
            for s in pre_res.get("injectSteps", [])
            if s.get("systemMessage", {}).get("systemMessage")
        )
        self.assertNotIn(req_custom, pre_sys)

        # 2. 改源码后 Stop（交付测试门禁分支 4）展示可读必需检查与配置指引，不含密钥
        self._edit("e1")
        stop_gate = self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_gate.get("decision"), "continue")
        gate_reason = stop_gate.get("reason", "")
        self.assertIn(req_custom, gate_reason)
        self.assertIn(req_unit, gate_reason)
        self.assertIn(".agents/agy-pilot.json", gate_reason)
        self.assertNotIn(secret_val, gate_reason)

        # 3. 必需检查失败后 Stop（自动重试分支 3）同样展示可读命令且不泄露密钥
        self.command(req_custom, "PostToolUse", "f_custom", exitCode=1)
        stop_retry = self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_retry.get("decision"), "continue")
        retry_reason = stop_retry.get("reason", "")
        self.assertIn("自动重试", retry_reason)
        self.assertIn(req_custom, retry_reason)
        self.assertNotIn(secret_val, retry_reason)

        # 4. 严格持久化红线：sessions/*.json 与 audit.jsonl 中绝不出现原始自定义命令参数或密钥
        for fname in (self.data / "sessions" / f"{self.cid}.json", self.data / "audit.jsonl"):
            text = fname.read_text(encoding="utf-8")
            self.assertNotIn(secret_val, text)
            self.assertNotIn("verify-commit.sh", text)
            self.assertNotIn("discover -s tests", text)

        # 5. 关闭门禁或清空必需检查时，PreInvocation 必须注入状态解除提示，不再残留旧约束
        self.save(deliveryTestGate=False, requiredChecks=[req_custom])
        pre_off = self.event("PreInvocation", lastUserInput="继续排查", invocationNum=2, initialNumSteps=5)
        pre_off_sys = "\n".join(
            s["systemMessage"]["systemMessage"]
            for s in pre_off.get("injectSteps", [])
            if s.get("systemMessage", {}).get("systemMessage")
        )
        self.assertIn("已关闭", pre_off_sys)

    def test_blind_review_round2_redaction_hardblock_and_eviction_closures(self):
        """二轮盲审闭环回归：带后缀敏感 CLI 开关脱敏、seq=0 硬阻塞防洗绿、旧版延迟入队溢出淘汰与分支 3 失败优先排序。"""
        # 1. [高危 1] 常见带后缀敏感 CLI 开关与空格分隔凭据参数均须被 redact 脱敏，普通开关与代码词仍保留
        leaks = (
            ("pytest --secret-key=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --secret_key=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --password-val=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --token-value=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --api-key-v2=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --client-secret-key my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --auth=my-plain-secret-val", "my-plain-secret-val"),
            ("pytest --dsn=root:superpass@tcp(127.0.0.1:3306)/prod", "superpass"),
        )
        for cmd, secret in leaks:
            with self.subTest(cmd=cmd):
                cleaned = redact(cmd)
                self.assertNotIn(secret, cleaned)
                self.assertIn("[已隐藏]", cleaned)
        # 常规 CLI 选项与代码词不得误杀
        self.assertEqual(redact("pytest -q --maxfail=1 --color=no"), "pytest -q --maxfail=1 --color=no")
        self.assertEqual(redact("使用 token.strip() 与 auth.secret.lower()"), "使用 token.strip() 与 auth.secret.lower()")

        # 2. [高危 2] seq=0 硬阻塞占位防洗绿：绕过 A（同版组合取消重算）与绕过 B（旧版延迟通过覆写）均须拦截
        self.cid = "r2-h2-seq0-hardblock"
        self.save(deliveryTestGate=True, requiredChecks=[])
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        self.command("go test ./k/...", "PostToolUse", "k1", exitCode=0)
        tp = self.root / "r2_h2" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修复"}])
        self.command("go test ./k/...", "PostToolUse", "k2", transcriptPath=str(tp), stepIdx=5)
        # 模拟篡改 hardBlock 后经 fail-closed 恢复为 hardBlock=True，随后取消 k2 降级为 seq=0
        sess_path = self.data / "sessions" / f"{self.cid}.json"
        raw = json.loads(sess_path.read_text(encoding="utf-8"))
        k_key = verification.identity("go test ./k/...")
        raw["checks"][k_key]["hardBlock"] = "corrupted"
        sess_path.write_text(json.dumps(raw), encoding="utf-8")
        st = load_session(self.cid, self.data)
        self.assertIs(st["checks"][k_key].get("hardBlock"), True)
        seq_k2 = st["checks"][k_key]["seq"]
        verification.drop_pending_call(st, "k2", fingerprint("k2"))
        verification.cancel_pending_call(st, check_key=k_key, revision=1, seq=seq_k2, config=load_config(data_dir=self.data))
        self.assertEqual(st["checks"][k_key]["status"], "unknown")
        self.assertIs(st["checks"][k_key].get("hardBlock"), True)
        # 绕过 A：再次触发 _recompute_keys 不得洗绿回 k1 passed
        verification._recompute_keys(st, [k_key], ledger_complete=True)
        self.assertEqual(st["checks"][k_key]["status"], "unknown")
        self.assertIs(st["checks"][k_key].get("hardBlock"), True)
        # 绕过 B：推进到 r2，若 r2 上存在 seq=0 hardBlock 且无水位，旧版 r1 延迟通过绝不得覆盖清除 hardBlock
        verification.edited(st, load_config(data_dir=self.data))
        st["checks"][k_key] = {"name": "go test … #k", "revision": 2, "exitCode": None, "status": "unknown", "seq": 0, "hardBlock": True}
        st["evidenceFloor"].pop(k_key, None)
        verification._apply_result(
            st, key=k_key, label="go test ./k/...", revision=1, seq=99, status="passed", code=0
        )
        self.assertEqual(st["checks"][k_key]["status"], "unknown")
        self.assertIs(st["checks"][k_key].get("hardBlock"), True)

        # 3. [中危 2] 旧版调用在进入 r2 后延迟入队（checks[k] 为 None）再遭队列溢出淘汰，仍须落盘 hardBlock 与水位
        self.cid = "r2-m2-old-rev-delayed-evict"
        self.save(deliveryTestGate=True, requiredChecks=[])
        st_m2 = load_session(self.cid, self.data)
        cfg_m2 = load_config(data_dir=self.data)
        verification.edited(st_m2, cfg_m2)  # r1
        verification.edited(st_m2, cfg_m2)  # r2
        old_key = verification.identity("go test ./delayed_old/...")
        verification.record(
            st_m2, "go test ./delayed_old/...", "unknown", None, 1, cfg_m2,
            ["go test ./delayed_old/..."], step=10, call_id="d_old",
        )
        self.assertNotIn(old_key, st_m2["checks"])
        for idx in range(1, 65):
            verification.record(
                st_m2, "go test ./fill_m2/...", "unknown", None, 2, cfg_m2,
                ["go test ./fill_m2/..."], step=20 + idx, call_id=f"fm{idx}",
            )
        self.assertIn(old_key, st_m2["checks"])
        self.assertEqual(st_m2["checks"][old_key]["status"], "unknown")
        self.assertIs(st_m2["checks"][old_key].get("hardBlock"), True)
        self.assertIn(old_key, st_m2["evidenceFloor"])

        # 4. [低危 1] Stop 分支 3（自动重试）中明确失败项应排在未执行必需检查之前，且超长命令截断带省略号
        self.cid = "r2-l1-retry-order"
        long_reqs = [f"./scripts/check_{i}.sh --suite={'a' * 130}" for i in range(6)]
        self.save(deliveryTestGate=True, requiredChecks=long_reqs)
        self.event("PreInvocation", lastUserInput="修复")
        self._edit("e1")
        self.command("go test ./broken_pkg/...", "PostToolUse", "fail1", exitCode=1)
        stop_r = self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
        reason_r = stop_r.get("reason", "")
        self.assertIn("go test … #", reason_r)
        self.assertIn("…", reason_r)
        self.assertIn(".agents/agy-pilot.json", reason_r)

    def test_context_chain_delivery_test_cmd_resolves_without_self_lock(self):
        """回归验证：含 export/cd 上下文切换的链式 deliveryTestCmd 不被拆成伪检查，原样执行一次放行且保持全部安全边界。"""
        # 1. 复现 luobo4_server 同款 export + 多级 cd + go test 链：仅生成 1 条必需检查，原样跑通即一次放行
        luobo_cmd = (
            "export GOCACHE=/tmp/luobo-go-cache"
            " && cd src/luobo.cn/luobo && CGO_ENABLED=1 go test -mod=vendor -run='^$' ."
            " && cd ../realname && go test -mod=vendor -run='^$' ."
            " && cd ../api && go test -mod=vendor -run='^$' ."
            " && cd ../push && go test -mod=vendor -run='^$' ."
        )
        self.cid = "ctx-chain-luobo"
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd=luobo_cmd)
        self.assertEqual(verification.required_commands(load_config(data_dir=self.data)), [luobo_cmd])
        self.event("PreInvocation", lastUserInput="修改逻辑")
        self._edit("e1")
        # 在子目录运行同名命令不得冒充根目录必需检查
        sub_dir = self.workspace / "sub"
        sub_dir.mkdir(exist_ok=True)
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": self.cid,
                "cwd": str(sub_dir),
                "workspacePaths": [str(self.workspace)],
                "toolCall": {"name": "run_command", "id": "sub_run", "args": {"CommandLine": luobo_cmd}},
                "exitCode": 0,
            },
            self.data,
        )
        self.assertIsNone(verdict(self.state()))
        # 在工作区根目录原样执行通过 -> 一次放行，零自锁
        self.command(luobo_cmd, "PostToolUse", "root_ok", exitCode=0)
        self.assertIs(verdict(self.state()), True)
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True), {})

        # 2. 全自定义脚本的目录切换链（不含任何内置测试命令）：原样执行通过即放行，但子目录与管道/掩盖码均不放行
        self.cid = "ctx-chain-custom-script"
        custom_chain = "cd scripts && ./verify-all.sh --quick"
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd=custom_chain)
        self.event("PreInvocation", lastUserInput="修改脚本")
        self._edit("e1")
        # 子目录与不可靠形式（管道/掩盖码）绝不得放行
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": self.cid,
                "cwd": str(sub_dir),
                "workspacePaths": [str(self.workspace)],
                "toolCall": {"name": "run_command", "id": "cs_sub", "args": {"CommandLine": custom_chain}},
                "exitCode": 0,
            },
            self.data,
        )
        self.command(f"{custom_chain} | tail -n 10", "PostToolUse", "cs_pipe", exitCode=0)
        self.command(f"{custom_chain} || true", "PostToolUse", "cs_mask", exitCode=0)
        self.assertIsNone(verdict(self.state()))
        self.command(custom_chain, "PostToolUse", "cs1", exitCode=1)
        self.assertIs(verdict(self.state()), False)
        self.command(custom_chain, "PostToolUse", "cs2", exitCode=0)
        self.assertIs(verdict(self.state()), True)
        self.assertEqual(self.event("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True), {})

        # 3. 含上下文切换的整链必需检查：2 次失败 -> 通过清零 repeatedFailures/editFailCycles -> 取消恢复失败计数
        self.cid = "ctx-chain-revoke-fail"
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd=luobo_cmd, circuitBreakerThreshold=3)
        tp = self.root / "ctx_revoke" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "修 bug"}])
        self.event("PreInvocation", lastUserInput="修 bug", transcriptPath=str(tp))
        self._edit("e1", tp=tp, step=1)
        tc1 = {"name": "run_command", "id": "rf1", "args": {"CommandLine": luobo_cmd}}
        self.event("PreToolUse", transcriptPath=str(tp), toolCall=tc1)
        self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc1, stepIdx=2, status="FAILED", exitCode=1)
        self._edit("e2", tp=tp, step=3)
        tc1b = {"name": "run_command", "id": "rf1b", "args": {"CommandLine": luobo_cmd}}
        self.event("PreToolUse", transcriptPath=str(tp), toolCall=tc1b)
        self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc1b, stepIdx=4, status="FAILED", exitCode=1)
        st_fail2 = self.state()
        self.assertEqual(st_fail2["repeatedFailures"], 2)
        self.assertEqual(st_fail2["editFailCycles"], 2)
        tc2 = {"name": "run_command", "id": "rf2", "args": {"CommandLine": luobo_cmd}}
        self.event("PreToolUse", transcriptPath=str(tp), toolCall=tc2)
        self._append_jsonl(tp, [{"step_index": 5, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                                 "tool_call_id": "rf2", "content": "Command exited with code 0.\n"}])
        self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc2, stepIdx=5)
        st_pass = self.state()
        self.assertIs(verdict(st_pass), True)
        self.assertEqual(st_pass["consecutiveCmdFailures"], 0)
        self.assertEqual(st_pass["repeatedFailures"], 0)
        self.assertEqual(st_pass["editFailCycles"], 0)
        # 取消 rf2 后必须恢复 rf1b 的失败状态与失败计数，绝不得假绿
        self.event("PostToolUse", transcriptPath=str(tp), toolCall=tc2, stepIdx=5, status="CANCELLED")
        st_revoked = self.state()
        self.assertIs(verdict(st_revoked), False)
        self.assertEqual(st_revoked["repeatedFailures"], 2)
        self.assertEqual(st_revoked["editFailCycles"], 2)

        # 4. 覆盖 _recompute_keys 的必需 chain_pass 回退分支：r1 通过 -> r2 两次通过 -> 依次取消
        self.cid = "ctx-chain-recompute-pass"
        self.save(deliveryTestGate=True, requiredChecks=[], deliveryTestCmd=luobo_cmd)
        tp2 = self.root / "ctx_pass" / "transcript.jsonl"
        tp2.parent.mkdir(parents=True, exist_ok=True)
        self._append_jsonl(tp2, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "迭代"}])
        self.event("PreInvocation", lastUserInput="迭代", transcriptPath=str(tp2))
        self._edit("e1", tp=tp2, step=1)
        p1 = {"name": "run_command", "id": "p1", "args": {"CommandLine": luobo_cmd}}
        self.event("PreToolUse", transcriptPath=str(tp2), toolCall=p1)
        self._append_jsonl(tp2, [{"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                                  "tool_call_id": "p1", "content": "Command exited with code 0.\n"}])
        self.event("PostToolUse", transcriptPath=str(tp2), toolCall=p1, stepIdx=2)
        self._edit("e2", tp=tp2, step=3)
        for pid, step_i in (("p2a", 4), ("p2b", 5)):
            pc = {"name": "run_command", "id": pid, "args": {"CommandLine": luobo_cmd}}
            self.event("PreToolUse", transcriptPath=str(tp2), toolCall=pc)
            self._append_jsonl(tp2, [{"step_index": step_i, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                                      "tool_call_id": pid, "content": "Command exited with code 0.\n"}])
            self.event("PostToolUse", transcriptPath=str(tp2), toolCall=pc, stepIdx=step_i)
        self.assertIs(verdict(self.state()), True)
        # 取消同版本后一次通过 p2b -> 回退至 p2a（r2 chain_pass），仍保留必需 checks[key] 通过
        self.event("PostToolUse", transcriptPath=str(tp2),
                   toolCall={"name": "run_command", "id": "p2b", "args": {"CommandLine": luobo_cmd}},
                   stepIdx=5, status="CANCELLED")
        self.assertIs(verdict(self.state()), True)
        # 再取消 p2a -> 回退至 r1 chain_pass，显示为 stale 并重新阻塞 r2
        self.event("PostToolUse", transcriptPath=str(tp2),
                   toolCall={"name": "run_command", "id": "p2a", "args": {"CommandLine": luobo_cmd}},
                   stepIdx=4, status="CANCELLED")
        self.assertIsNone(verdict(self.state()))
        req_key = verification.identity(luobo_cmd)
        self.assertEqual(self.state()["checks"][req_key]["revision"], 1)

        # 5. 纯独立检查链（无 cd/export 等上下文命令）仍保持原有拆分语义；含修饰符/追加赋值上下文段不拆分
        plain_cfg = {"deliveryTestCmd": "npm run typecheck && npm test"}
        self.assertEqual(verification.required_commands(plain_cfg), ["npm run typecheck", "npm test"])
        self.assertEqual(
            verification.required_commands({"deliveryTestCmd": "command -p cd sub && PATH+=/opt/bin && go test ."}),
            ["command -p cd sub && PATH+=/opt/bin && go test ."],
        )




