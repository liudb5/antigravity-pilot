"""Replay compact host events against isolated real Pilot state. No client or model required."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.redaction import command_label, redact
from core.verification import snapshot, verdict
from hooks.config import load_config, save_config, validate_config_patch
from hooks.engine import process_hook_event
from hooks.privacy_scanner import scan_panel_html
from hooks.routing import parse_turn_directives
from hooks.state import (append_audit, build_session_handoff_markdown, build_verification_report,
                         clear_session_history, list_recent_sessions, load_session, read_audit)
from hooks.test_audit import detect_test_assertion_weakening
from hooks.transcript_audit import _extract_cmd_prefix
from mcp.server import PilotMcpServer
from scripts.eval_behavior import score_runs


class PilotEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / "data"
        self.save(deliveryTestGate=True, requiredChecks=["npm test", "npm run lint"])
        self.event("PreInvocation", lastUserInput="修改计算精度")

    def save(self, **config):
        save_config(config, data_dir=self.data)

    def event(self, name, **fields):
        return process_hook_event(dict(hookEventName=name, conversationId="demo",
                                      workspacePaths=[str(self.root)], **fields), data_dir=self.data)

    def command(self, cmd, uid="", phase="PostToolUse", **fields):
        return self.event(phase, toolCall={"name": "run_command", "id": uid,
                                         "args": {"CommandLine": cmd}}, **fields)

    def edit(self, uid=""):
        self.event("PostToolUse", toolCall={"name": "edit_file", "id": uid,
                   "args": {"Path": str(self.root / "total.py"), "Target": "x", "Replacement": "y"}})

    def state(self):
        return load_session("demo", self.data)

    def rows(self):
        return {row["name"]: row["status"] for row in snapshot(self.state())}

    def test_partial_then_final(self):
        self.edit()
        self.command("npm test", exitCode=1)
        self.command("npm run lint", exitCode=0)
        self.command("npm test -- tests/one.test.ts", exitCode=0)
        self.assertEqual(self.rows()["npm test"], "failed")
        self.assertFalse(verdict(self.state()))
        self.command("npm test", exitCode=0)
        self.assertTrue(verdict(self.state()))
        self.edit()
        self.assertEqual(set(self.rows().values()), {"stale"})
        self.assertIsNone(verdict(self.state()))
        self.command("npm test", exitCode=0)
        self.assertEqual(self.event("Stop").get("decision"), "continue")
        self.command("npm run lint", exitCode=0)
        self.assertEqual(self.event("Stop"), {})

    def test_masked_run_does_not_resolve_failure(self):
        self.edit()
        self.command("npm test", exitCode=1)
        self.command("npm test || true", exitCode=0)
        self.assertEqual(self.rows()["npm test"], "failed")
        self.command("npm run lint | tail -10", exitCode=0)
        self.assertEqual(self.rows()["npm run lint"], "unknown")

    def test_legacy_chain_and_quoted_operators(self):
        self.save(requiredChecks=[], deliveryTestCmd="npm run typecheck && npm test")
        self.edit()
        self.command("npm run typecheck && npm test", exitCode=1)
        self.assertFalse(verdict(self.state()))
        self.command("npm run typecheck && npm test", exitCode=0)
        self.assertTrue(verdict(self.state()))
        self.assertEqual(self.rows(), {"npm run typecheck": "passed", "npm test": "passed"})
        self.command('echo "x && npm test"', exitCode=1)
        self.assertTrue(verdict(self.state()))

    def test_no_cross_call_credits(self):
        self.edit()
        self.command("npm test", "old", "PreToolUse")
        self.edit()
        self.command("npm test", "old", exitCode=0)
        self.assertEqual(self.rows()["npm test"], "untested")
        self.command("npm test", "new", exitCode=1)
        self.command("npm test", "new", exitCode=0)
        self.assertEqual(self.rows()["npm test"], "failed")

    def test_duplicate_events_and_parallel_updates(self):
        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(self.edit, ["same"] * 8 + ["other", "more"]))
        self.assertEqual(self.state()["revision"], 3)
        self.command("npm test", "retry", exitCode=1)
        self.command("npm test", "retry", exitCode=1)
        self.assertEqual(self.state()["consecutiveCmdFailures"], 1)

    def test_ambiguous_or_missing_result(self):
        tp = self.root / "log.jsonl"
        tp.write_text(json.dumps({"step_index": 5, "status": "ERROR", "tool_call_id": "other"}))
        self.command("npm test", "our", transcriptPath=str(tp), stepIdx=5)
        self.assertEqual(self.rows()["npm test"], "unknown")
        self.command("npm test", status="FAILED")
        self.assertEqual(self.rows()["npm test"], "failed")
        self.command("npm run lint", exitCode=None)
        self.assertEqual(self.rows()["npm run lint"], "unknown")

    def test_progress_does_not_consume_final_event(self):
        self.edit()
        self.command("npm test", "task", status="running")
        self.assertEqual(self.rows()["npm test"], "unknown")
        self.command("npm test", "task", status="failed")
        self.assertEqual(self.rows()["npm test"], "failed")
        self.command("npm run lint", "another", status="PENDING")
        self.edit()
        self.command("npm run lint", "another", exitCode=0)
        self.assertEqual(self.rows()["npm run lint"], "stale")
        self.command("npm run lint", "unknown", status="unavailable")
        self.assertEqual(self.rows()["npm run lint"], "unknown")

    def test_seven_handoff_sections_with_and_without_state(self):
        self.edit()
        self.command("npm test", exitCode=1)
        for conv in ("missing", "demo"):
            handoff = build_session_handoff_markdown(conv, self.data)
            self.assertEqual(handoff["found"], conv == "demo")
            headings = [line[3:5] for line in handoff["markdown"].splitlines() if line.startswith("## ")]
            self.assertEqual(headings, [str(i) + "." for i in range(1, 8)])
        self.assertIn("npm test", handoff["markdown"].split("## 7.")[1])

    def test_recover_incomplete_findings(self):
        path = self.data / "sessions/demo.json"
        session = self.state()
        session["assertionFindings"] = [{"files": ["test.py", ".env"], "addedSkip": "bad"}]
        path.write_text(json.dumps(session), encoding="utf-8")
        self.assertTrue(self.state()["stateRecovered"])
        report = build_verification_report("demo", self.data)["markdown"]
        self.assertNotIn(".env", report)
        self.assertIn("test.py", report)

    def test_cancellation_and_limits_do_not_trip(self):
        self.save(circuitBreakerThreshold=1)
        self.edit()
        for reason in ("User cancelled", "用户拒绝执行", "HTTP 429", "RESOURCE_EXHAUSTED"):
            self.command("npm test", error=reason)
            self.assertFalse(self.state()["circuitBreakerTripped"])
            self.assertEqual(self.event("Stop"), {})
        self.command("npm test", error="No module named x")
        self.assertEqual(self.state()["failureKind"], "environment")
        self.assertTrue(self.state()["circuitBreakerTripped"])

    def test_repeated_failure_and_changed_error(self):
        self.save(circuitBreakerThreshold=5)
        self.edit()
        for i in range(2):
            self.command("npm test", error="order invalid")
        self.assertIn("重复失败", self.event("Stop")["reason"])
        self.command("npm test", error="tax invalid")
        self.assertEqual(self.state()["repeatedFailures"], 1)
        self.assertEqual(self.state()["consecutiveCmdFailures"], 3)

    def test_repeated_patch_guidance(self):
        for i in range(2):
            self.edit()
            self.command("npm test", error="total invalid")
        self.assertIn("重复同一修改", self.event("Stop")["reason"])

    def test_temporary_solo_avoids_delegation_and_review(self):
        self.save(postPlanBlindReview=True)
        self.event("PreInvocation", lastUserInput="按计划执行，不要使用子 Agent")
        for tool in ["invoke_subagent", "run_workflow"]:
            self.assertEqual(self.event("PreToolUse", toolCall={"name": tool})["decision"], "deny")
        self.edit()
        self.command("npm test && npm run lint", exitCode=0)
        self.assertEqual(self.event("Stop"), {})
        self.event("PreInvocation", lastUserInput="下一项独立工作")
        self.assertEqual(self.event("PreToolUse", toolCall={"name": "invoke_subagent"})["decision"], "allow")

    def test_plan_first_in_auto_and_approval(self):
        self.event("PreInvocation", lastUserInput="先制定计划后，我审查通过再执行")
        self.assertTrue(self.state()["planLockActive"])
        call = {"name": "edit_file", "args": {"Path": str(self.root / "app.py")}}
        self.assertEqual(self.event("PreToolUse", toolCall=call)["decision"], "deny")
        self.event("PreInvocation", lastUserInput="可以，开始吧")
        self.assertEqual(self.event("PreToolUse", toolCall=call)["decision"], "allow")

    def test_quoted_examples_do_not_change_locks(self):
        for example in ("请解释“先制定计划，等我确认后再执行”", "举例「方案，批准，开始吧」"):
            directive = parse_turn_directives(example)
            self.assertFalse(directive["planRequested"])
            self.assertFalse(directive["isApproval"])
        self.event("PreInvocation", lastUserInput="等我确认后再动手")
        self.event("PreInvocation", lastUserInput="例子是“继续，批准，开始吧”")
        self.assertTrue(self.state()["planLockActive"])
        self.event("PreInvocation", lastUserInput="可以，开始吧")
        self.assertFalse(self.state()["planLockActive"])

    def test_transcript_failure_matches_call(self):
        tp = self.root / "events" / "transcript.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        tp.write_text(json.dumps({"toolCallId": "test-call", "status": "failed"}), encoding="utf-8")
        self.command("npm test", "test-call", transcriptPath=str(tp))
        self.assertEqual(self.rows()["npm test"], "failed")

    def test_panel_audit_checks_policy(self):
        panel = self.root / "mcp/panel/panel.html"
        panel.parent.mkdir(parents=True)
        for content in ("<html/>", """<meta http-equiv="Content-Security-Policy"
            content="default-src 'none'; connect-src *">"""):
            panel.write_text(content, encoding="utf-8")
            self.assertIn("missing_csp", [v["rule"] for v in scan_panel_html(self.root)[2]])

    def test_same_prompt_replay_and_compact(self):
        self.edit()
        self.command("npm test", exitCode=1)
        self.event("PreInvocation", lastUserInput="/compact")
        self.assertEqual(self.rows()["npm test"], "failed")
        self.assertEqual(self.event("Stop")["decision"], "continue")
        self.assertEqual(self.event("Stop"), {})
        self.event("PreInvocation", lastUserInput="交接")
        self.assertEqual(self.event("Stop"), {})
        self.assertIn("npm test", build_session_handoff_markdown("demo", self.data)["markdown"])

    def test_recovery_retention_clear(self):
        path = self.data / "sessions/demo.json"
        path.write_text("{", encoding="utf-8")
        self.edit()
        self.assertTrue(self.state()["stateRecovered"])
        self.assertEqual(self.state()["revision"], 1)
        self.assertEqual(len(list_recent_sessions(self.data)), 1)
        append_audit("PreToolUse", "deny", "one", "demo", data_dir=self.data)
        append_audit("PreToolUse", "deny", "two", "other", data_dir=self.data)
        with (self.data / "audit.jsonl").open("a", encoding="utf-8") as fp:
            fp.write('malformed\n{"ts":"2000-01-01T00:00:00Z","reason":"expired"}\n')
        self.assertEqual(len(read_audit(self.data)), 2)
        self.assertTrue(clear_session_history("demo", self.data))
        self.assertEqual([x["conversationId"] for x in read_audit(self.data)], ["other"])
        self.assertFalse(path.exists())

    def test_hidden_arguments_never_reach_reports(self):
        argument = "fake-local-argument-478"
        special = "npm test --api-key " + argument
        self.command(special, exitCode=1)
        append_audit("Stop", "ask", "password=" + argument, "demo", data_dir=self.data)
        for path in self.data.rglob("*.json*"):
            self.assertNotIn(argument, path.read_text(encoding="utf-8"))
        self.assertNotIn(argument, _extract_cmd_prefix({"CommandLine": special}))
        self.assertNotIn(argument, build_session_handoff_markdown("demo", self.data)["markdown"])
        self.assertNotIn(argument, redact("Authorization: Bearer " + argument))
        self.assertIn("skip=0", redact("新增 skip=0"))
        self.assertEqual(command_label("npm run test:e2e"), "npm run test:e2e")

    def test_shared_report_across_interfaces(self):
        self.edit()
        self.command("npm test", exitCode=1)
        result = build_verification_report("demo", self.data)
        server = PilotMcpServer(data_dir=self.data)
        self.assertEqual(server.build_dashboard()["sessions"][0]["verification"], result["checks"])
        cli = subprocess.check_output([sys.executable, str(ROOT / "scripts/pilot_cli.py"),
            "--data-dir", str(self.data), "--verification", "demo", "--json"])
        self.assertEqual(json.loads(cli), result)
        self.assertEqual(server._call_tool("pilot_export_verification", {"conversationId": "demo"})["structuredContent"], result)
        self.assertTrue(server._call_tool("pilot_reset_session", {"action":"clear_session"})["isError"])

    def test_team_checks_and_validation(self):
        (self.root / ".agents").mkdir()
        (self.root / ".agents/agy-pilot.json").write_text(json.dumps({"requiredChecks": ["make unit", "make ui"]}))
        self.edit()
        self.command("make unit", exitCode=0)
        self.assertEqual(sorted(self.rows().values()), ["passed", "untested"])
        self.command("make ui", exitCode=0)
        self.assertTrue(verdict(self.state()))
        self.assertTrue(validate_config_patch({"requiredChecks":["npm test && npm run lint"]})[1])
        self.assertTrue(validate_config_patch({"auditRetentionDays":0})[1])
        self.assertEqual(load_config(data_dir=self.data)["routingBadgeMode"], "non_trivial")


class Integrity(unittest.TestCase):
    def test_observation_scoring_handles_unpaired_metrics(self):
        cases = [{"id": "yes", "targetSkill": "target", "expectedTrigger": True},
                 {"id": "no", "targetSkill": None, "expectedTrigger": False}]
        observed = [{"id": "yes", "skills": ["target"], "on": {"success": True, "tokens": 55},
                    "off": {"success": False, "tokens": 90}},
                    {"id": "no", "skills": ["extra"], "on": {"retries": 1}}]
        score = score_runs(observed, cases)
        self.assertEqual(score["caseCoverage"], 2)
        self.assertEqual(score["triggerRecall"], 1)
        self.assertEqual(score["falsePositiveRate"], 1)
        self.assertEqual(score["meanOnMinusOff"]["tokens"], {"pairs": 1, "delta": -35})
        self.assertIsNone(score["meanOnMinusOff"]["retries"]["delta"])
        for invalid in ([], {"tokens": True}, {"success": 1}, {"retries": -1}):
            with self.assertRaises(ValueError):
                score_runs([{"id": "yes", "skills": [], "on": invalid}], cases)

    def test_python_expectations(self):
        for new in ("assert price > 0", "assert price == 0", "assert True"):
            check = detect_test_assertion_weakening("edit_file", {
                "path":"tests/test_price.py", "target":"assert price == 5", "replacement":new})
            self.assertEqual(check["level"], "review")

    def test_removed_function_and_edited_copy(self):
        old = "def test_x():\n    assert x\n\ndef test_y():\n    assert y\n"
        new = "def test_y():\n    assert y\n    assert z\n"
        check = detect_test_assertion_weakening("write_file", {
            "path":"test_demo.py", "oldContent":old, "content":new})
        self.assertEqual(check["droppedAssert"], 1)
        self.assertEqual(check["removedTests"], 1)
        unknown = detect_test_assertion_weakening("write_file", {"path":"test_demo.py", "content":new})
        self.assertEqual(unknown["level"], "unknown")

    def test_ts_scope_and_comments(self):
        old = "it('a', () => expect(a).toBe(1));\nit('b', () => expect(b).toBe(2));"
        new = "it('a', () => {});\nit('b', () => {expect(b).toBe(2);expect(c).toBe(3)});"
        check = detect_test_assertion_weakening("edit_file", {
            "Path": "a.spec.ts", "Edits": [{"Target": old, "Replacement": new}]})
        self.assertEqual(check["droppedAssert"], 1)
        self.assertIsNone(detect_test_assertion_weakening("edit_file", {
            "path":"a.spec.ts", "target":old, "replacement":old + "\n// test.skip(x)"}))


if __name__ == "__main__":
    unittest.main()
