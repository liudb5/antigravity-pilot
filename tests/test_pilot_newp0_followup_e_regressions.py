"""AGY Pilot 新 P0 恢复 E 永久回归测试：真实宿主形态下回执提升、校验、冲突、漂移与四端一致。

复现真实 r46 原生验收 step 383/387/389/391 的 P0 缺陷：
1. 宿主 PostToolUse 带非空输出但无 exitCode（status="unknown", exitCode=None, logDigest 非空），
   随后同步或异步 transcript 对账拿到真实终态 passed/exitCode=0（或 failed/exitCode=1）：
   - 不得误判 conflict=True，不得钉死为 unknown / exitCode=None
   - 必须保留原 commandArgsDigest、planId、project、parentSession 及更完整证据（如 39 项 PILOT_CASES_V1）
   - 缺用例/跳过数的检查（eval_skills/eval_behavior/privacy-audit）提升为 passed 后仍诚实保持 queryOnly=True, reusable=False
2. validate_execution_receipt / sanitize_execution_receipts 硬不变量：
   - 复现真实 step 383 磁盘样本：conflict=True / status="unknown" / exitCode=None 即使 testCasesComplete=True 且 evidenceGaps=[]，
     也必须为 queryOnly=True, reusable=False（cancelled / midRunInputChanged / waitExhausted 同理）
3. 真冲突 / 漂移 / 取消绝不掩盖：
   - 相反终态（passed <-> failed）：标 conflict=True, queryOnly=True, reusable=False，失败优先保留 status="failed"
   - revision / planId / worktree.digest / command 漂移：标 conflict=True, queryOnly=True, reusable=False
   - cancelled=True 后迟到 passed：标 conflict=True, queryOnly=True, reusable=False，保留 cancelled=True
4. 持久化、重启后新进程读取与 Stop / CLI / 面板 / 交接卡四端逐字段一致，skipEnforced=False
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core import execution_receipt
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import (
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
    save_session,
)
from mcp.server import PilotMcpServer

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "pilot_cli.py"

PANEL_39_CASES = [f"case:{i}" for i in range(39)]
PANEL_39_OUTPUT = (
    "> agy-pilot-ui@1.4.1 test\n> node test-panel.mjs\n"
    + "PILOT_CASES_V1 "
    + json.dumps({"passed": True, "skipped": 0, "cases": PANEL_39_CASES}, separators=(",", ":"))
    + "\nPanel passed: 7 tabs, 3 widths.\n"
)


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Tester"], check=True)
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo_dir / "pyproject.toml").write_text("[project]\nname = 'demo'\nversion = '0.1.0'\n", encoding="utf-8")
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests" / "test_app.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\n", encoding="utf-8")
    (repo_dir / "evals").mkdir(parents=True, exist_ok=True)
    (repo_dir / "evals" / "cases.json").write_text('{"cases": [1]}\n', encoding="utf-8")
    (repo_dir / ".agents").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".agents" / "pilot-checks.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "files": ["app.py", "pyproject.toml", "tests/test_app.py", "evals/cases.json"],
                "checks": {
                    "panel": ["npm", "--prefix", "ui-src", "test"],
                    "skills": ["python3", "scripts/eval_skills.py"],
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _write_main_transcript(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "step_index": 0,
        "type": "USER_INPUT",
        "source": "USER_EXPLICIT",
        "content": "<USER_REQUEST>开始任务</USER_REQUEST>",
    }
    path.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")


def _approve_and_edit(data_dir: Path, conv_id: str, repo: Path, tp: Path) -> None:
    process_hook_event(
        {
            "hookEventName": "PreInvocation",
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "transcriptPath": str(tp),
            "lastUserInput": "同意，按计划执行",
        },
        data_dir=data_dir,
    )
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    process_hook_event(
        {
            "hookEventName": "PostToolUse",
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "transcriptPath": str(tp),
            "stepIdx": 2,
            "toolCall": {
                "id": "edit-e1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


def _make_complete_receipt(**overrides):
    base = execution_receipt.build_execution_receipt(
        execution_id="ek-e1:1:1",
        event_key="ek-e1",
        project="agy-pilot",
        parent_session="conv-e-parent-8412",
        plan_id="plan-1-abcdef12",
        revision=1,
        worktree={"status": "ok", "kind": "git", "scopeId": "sc-e", "digest": "a" * 32},
        build_identity={"version": "1.4.1", "buildDigest": "b" * 64},
        runtime_identity={
            "version": "1.4.1",
            "buildDigest": "b" * 64,
            "python": "3.14.7",
            "pythonExecDigest": "c" * 16,
            "platform": "darwin",
            "machine": "arm64",
            "pluginRootDigest": "d" * 16,
        },
        command="npm --prefix ui-src test",
        command_args="--prefix ui-src test",
        inputs_digest="a" * 32,
        dependencies_digest="1" * 64,
        tests_digest="2" * 64,
        fixtures_digest="3" * 64,
        env_version={"python": "3.14.7", "platform": "darwin", "machine": "arm64"},
        policy_digest="4" * 32,
        test_cases=PANEL_39_CASES,
        test_cases_complete=True,
        skipped_count=0,
        result_status="unknown",
        exit_code=None,
        log_digest=hashlib.sha256(PANEL_39_OUTPUT.encode("utf-8")).hexdigest(),
        log_truncated=False,
        evidence_gaps=[],
        step=383,
        seq=50,
        source="hook",
    )
    base.update(overrides)
    return base


class FollowupEReceiptPromotionTests(unittest.TestCase):
    def test_validate_and_sanitize_force_query_only_for_unknown_conflict_cancelled_mid_or_wait(self) -> None:
        # 复现真实 r46 step 383 磁盘样本：有完整 39 用例、无 gaps，但 status=unknown/exitCode=None/conflict=True
        cases = [
            ("unknown_and_conflict", {"result": {"status": "unknown", "exitCode": None}, "conflict": True}),
            ("unknown_only", {"result": {"status": "unknown", "exitCode": None}, "conflict": False}),
            ("passed_but_missing_exit", {"result": {"status": "passed", "exitCode": None}, "conflict": False}),
            ("passed_but_conflict", {"result": {"status": "passed", "exitCode": 0}, "conflict": True}),
            ("passed_but_cancelled", {"result": {"status": "passed", "exitCode": 0}, "cancelled": True}),
            ("passed_but_mid_change", {"result": {"status": "passed", "exitCode": 0}, "midRunInputChanged": True}),
            ("passed_but_wait_exhausted", {"result": {"status": "passed", "exitCode": 0}, "waitExhausted": True}),
        ]
        for label, patch in cases:
            rec = _make_complete_receipt(**patch)
            val = execution_receipt.validate_execution_receipt(rec)
            self.assertTrue(val["queryOnly"], f"{label} 必须为 queryOnly=True: {val}")
            self.assertFalse(val["reusable"], f"{label} 绝不得 reusable=True: {val}")
            san = execution_receipt.sanitize_execution_receipts([rec])[0]
            self.assertTrue(san["queryOnly"], f"{label} sanitize 后仍必须为 queryOnly=True")
            self.assertFalse(san["reusable"], f"{label} sanitize 后仍不得 reusable=True")

    def test_sync_promotion_opposite_terminal_drift_and_cancelled_conflict(self) -> None:
        # 1. unknown（非空日志）-> 同身份匹配真实 passed(exit=0)：正常提升，保留原 argsDigest 与更完整 39 用例
        old_rec = _make_complete_receipt()
        orig_args_digest = old_rec["commandArgsDigest"]
        orig_log_digest = old_rec["logDigest"]
        late_pass = _make_complete_receipt(
            command_args="",
            commandArgsDigest=hashlib.sha256(b"").hexdigest()[:32],
            result={"status": "passed", "exitCode": 0},
            logDigest=hashlib.sha256(b"Command exited with code 0").hexdigest(),
            testCases=[],
            testCasesComplete=False,
            skippedCount=None,
            evidenceGaps=["missing_test_cases", "missing_skipped_count"],
            source="transcript_async",
        )
        sess = {"executionReceipts": [dict(old_rec)]}
        changed, conflict = execution_receipt.record_execution_receipt_idempotent(sess, late_pass)
        self.assertTrue(changed)
        self.assertFalse(conflict, "unknown(非空日志) 提升到同身份 passed(exit=0) 不得误判冲突")
        promoted = sess["executionReceipts"][0]
        self.assertEqual(promoted["result"], {"status": "passed", "exitCode": 0})
        self.assertFalse(promoted["conflict"])
        self.assertFalse(promoted["queryOnly"])
        self.assertTrue(promoted["reusable"])
        self.assertEqual(promoted["commandArgsDigest"], orig_args_digest, "延迟补证必须保留原 commandArgsDigest")
        self.assertEqual(len(promoted["testCases"]), 39, "延迟补证不得丢掉原 39 个用例")
        self.assertEqual(promoted["logDigest"], orig_log_digest, "延迟补证不得拿更贫乏的日志覆盖原完整日志")
        self.assertEqual(promoted["skippedCount"], 0)

        # 2. 相反终态：passed -> failed 必须标 conflict=True, queryOnly=True, reusable=False，失败优先
        opp_fail = _make_complete_receipt(result={"status": "failed", "exitCode": 1}, source="transcript_async")
        changed_f, conflict_f = execution_receipt.record_execution_receipt_idempotent(sess, opp_fail)
        self.assertTrue(changed_f)
        self.assertTrue(conflict_f)
        conf_rec = sess["executionReceipts"][0]
        self.assertEqual(conf_rec["result"]["status"], "failed")
        self.assertTrue(conf_rec["conflict"])
        self.assertTrue(conf_rec["queryOnly"])
        self.assertFalse(conf_rec["reusable"])

        # 3. 漂移真冲突：revision / planId / worktree.digest / command 任一不符，不得静默合并提升
        for drift_name, drift_patch in (
            ("revision", {"revision": 2}),
            ("planId", {"planId": "plan-other-999999"}),
            ("worktree", {"worktree": {"status": "ok", "kind": "git", "scopeId": "sc-e", "digest": "f" * 32}}),
            ("command", {"command": "pytest -q"}),
        ):
            s_drift = {"executionReceipts": [dict(old_rec)]}
            drifted_pass = _make_complete_receipt(result={"status": "passed", "exitCode": 0}, **drift_patch)
            _, is_conf = execution_receipt.record_execution_receipt_idempotent(s_drift, drifted_pass)
            self.assertTrue(is_conf, f"{drift_name} 漂移必须触发 conflict=True")
            r_out = s_drift["executionReceipts"][0]
            self.assertTrue(r_out["conflict"])
            self.assertTrue(r_out["queryOnly"])
            self.assertFalse(r_out["reusable"])

        # 4. 已取消后迟到 passed：必须标 conflict=True 并保留 cancelled=True
        s_can = {"executionReceipts": [_make_complete_receipt(cancelled=True)]}
        _, is_can_conf = execution_receipt.record_execution_receipt_idempotent(
            s_can, _make_complete_receipt(result={"status": "passed", "exitCode": 0})
        )
        self.assertTrue(is_can_conf)
        self.assertTrue(s_can["executionReceipts"][0]["cancelled"])
        self.assertTrue(s_can["executionReceipts"][0]["conflict"])
        self.assertTrue(s_can["executionReceipts"][0]["queryOnly"])
        self.assertFalse(s_can["executionReceipts"][0]["reusable"])

    def test_async_host_shape_nonempty_output_without_exit_code_then_transcript_and_surface_agreement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-e-real-shape-8412"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            # 模拟真实宿主形态 1：npm --prefix ui-src test（非空 39 项 PILOT_CASES_V1 输出，但省略 exitCode）
            panel_cmd = "npm --prefix ui-src test"
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 10,
                    "toolCall": {"id": "call-panel-383", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 10,
                    "output": PANEL_39_OUTPUT,
                    "toolCall": {"id": "call-panel-383", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_mid = load_session(conv_id, data_dir=data_dir)
            r_mid = [r for r in s_mid["executionReceipts"] if r.get("step") == 10][-1]
            expected_args_digest = hashlib.sha256(b"--prefix ui-src test").hexdigest()[:32]
            self.assertEqual(r_mid["result"], {"status": "unknown", "exitCode": None})
            self.assertTrue(r_mid["logDigest"])
            self.assertTrue(r_mid["queryOnly"], "unknown 状态必须 queryOnly=True")
            self.assertFalse(r_mid["reusable"])
            self.assertEqual(r_mid["commandArgsDigest"], expected_args_digest)

            # 模拟真实宿主形态 2：非用例输出检查（eval_skills 形态），同样无 exitCode 先落盘非空日志
            eval_cmd = "python3 scripts/eval_skills.py"
            eval_out = json.dumps({"passed": True, "skillCount": 7, "caseCount": 30, "violations": []})
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 11,
                    "toolCall": {"id": "call-eval-387", "name": "run_command", "args": {"CommandLine": eval_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 11,
                    "output": eval_out,
                    "toolCall": {"id": "call-eval-387", "name": "run_command", "args": {"CommandLine": eval_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )

            # 追加真实 transcript 终态回执（故意仅带 Command exited with code 0，模拟日志截断或简化行）
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 10,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-panel-383",
                            "content": "Command exited with code 0",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "step_index": 11,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-eval-387",
                            "content": eval_out + "\nCommand exited with code 0",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            # 即使 Stop 前又出现新计划（模拟 Followup E 触发新 planId），延迟对账仍须保留原记录的 planId 与 commandArgsDigest
            s_before_stop = load_session(conv_id, data_dir=data_dir)
            orig_plan_id = s_before_stop["planId"]
            s_before_stop["planId"] = "plan-2-deadbeef"
            save_session(s_before_stop, data_dir=data_dir)
            process_hook_event(
                {
                    "hookEventName": "Stop",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "fullyIdle": True,
                },
                data_dir=data_dir,
            )
            # 持久化重启后新进程读取验证
            s_final = load_session(conv_id, data_dir=data_dir)
            r_panel = [r for r in s_final["executionReceipts"] if r.get("step") == 10][-1]
            r_eval = [r for r in s_final["executionReceipts"] if r.get("step") == 11][-1]

            self.assertEqual(r_panel["result"], {"status": "passed", "exitCode": 0}, f"panel 回执应提升为 passed/0: {r_panel}")
            self.assertFalse(r_panel["conflict"], f"panel 回执不得误判 conflict: {r_panel}")
            self.assertEqual(r_panel["planId"], orig_plan_id, "延迟补证必须保留原 planId")
            self.assertEqual(r_panel["commandArgsDigest"], expected_args_digest, "延迟补证必须保留原 commandArgsDigest")
            self.assertEqual(len(r_panel["testCases"]), 39)
            self.assertEqual(r_panel["skippedCount"], 0)
            self.assertFalse(r_panel["queryOnly"])
            self.assertTrue(r_panel["reusable"])

            self.assertEqual(r_eval["result"], {"status": "passed", "exitCode": 0}, f"eval 回执应提升为 passed/0: {r_eval}")
            self.assertFalse(r_eval["conflict"], f"eval 回执不得误判 conflict: {r_eval}")
            self.assertTrue(r_eval["queryOnly"], "无用例/跳过数的检查仍须诚实保持 queryOnly=True")
            self.assertFalse(r_eval["reusable"])
            self.assertIsNone(r_eval["skippedCount"])

            # 四端新进程读取一致性（Stop / CLI / Panel / Handoff），skipEnforced 恒为 False
            rep = build_verification_report(conv_id, data_dir=data_dir)
            ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
            dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
            dash_sess = next(s for s in dash["sessions"] if s["conversationId"] == conv_id)
            cli_proc = subprocess.run(
                [sys.executable, "-B", str(CLI_PATH), "--data-dir", str(data_dir), "--verification", conv_id, "--json"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            cli_rep = json.loads(cli_proc.stdout)
            stop_rs = s_final["stopSummary"]["receiptSummary"]
            self.assertEqual(stop_rs["conflictCount"], 0)
            self.assertEqual(rep["receiptSummary"], stop_rs)
            self.assertEqual(ho["receiptSummary"], stop_rs)
            self.assertEqual(dash_sess["receiptSummary"], stop_rs)
            self.assertEqual(cli_rep["receiptSummary"], stop_rs)
            self.assertFalse(stop_rs["reuseAdvice"]["skipEnforced"])
            self.assertEqual(stop_rs["queryOnlyCount"], 1)


if __name__ == "__main__":
    unittest.main()
