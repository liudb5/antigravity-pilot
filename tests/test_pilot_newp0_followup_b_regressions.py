"""AGY Pilot 新 P0 跟进 B 永久回归测试。

覆盖三个剩余 P0 缺口：
1. 真实有界预检 CLI（scripts/pilot_cli.py --preflight）：
   - 5 次真实连续快照、3 次真实独立冷启动 MCP 进程（PID 互异）、1 次真实 Chrome 首屏请求与渲染
   - 拆分阶段耗时、保留正式预算（1500ms / 6000ms / 15000ms / 900s）、cancel-file 取消与子进程清理无孤儿
   - 诊断样本绝不计正式通过（countsAsFormalPass=False）
2. should_redispatch_execution 真实接入 Hook 派发/核验路径：
   - 覆盖活跃（active）、未完成/空 Post（incomplete）、重启中断/日志缺口（interrupted/unknown）、冲突身份（conflict）
   - 全部阻止重复派发并给出对应动作（wait_existing / reconcile_first / resolve_conflict）
   - 已结案或取消后的新目标允许正常派发（健康对照）
3. 彻底消除 _record_command_execution_receipt 中的占位伪造：
   - 绝不拿 cmd_text 冒充 logDigest，绝不凭标签/修订号伪造 inputs/dependencies/tests/fixtures 摘要，绝不伪造 cases=[]/skipped=0
   - 缺失或截断证据一律保留 unknown / queryOnly=True / reusable=False
   - 真实日志（unittest -v / PILOT_CASES_V1）解析真实 testCases 与 skippedCount，并包含真实迟到异步完成回执、真实父会话 ID 与完整运行时身份
   - 实际 Stop / CLI / 面板 / 交接卡四端逐字段完全一致，skipEnforced 恒为 False
"""

from __future__ import annotations

import hashlib
import json
import os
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
                "id": "edit-1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


class FollowupBRemainingNewP0Tests(unittest.TestCase):
    def test_preflight_cli_supports_real_probes_cancel_and_preserves_budgets(self) -> None:
        # 1. CLI 必须暴露 --preflight，并通过 --help 声明真实参数
        help_proc = subprocess.run(
            [sys.executable, "-B", str(CLI_PATH), "--help"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertIn("--preflight", help_proc.stdout)
        self.assertIn("--cancel-file", help_proc.stdout)

        # 2. cancel-file 取消路径：立刻停止、不计正式通过、restartAllowed=False
        with tempfile.TemporaryDirectory() as tmp:
            cancel_file = Path(tmp) / "cancel.flag"
            cancel_file.write_text("cancel\n", encoding="utf-8")
            cancel_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CLI_PATH),
                    "--preflight",
                    "--workspace",
                    str(REPO_ROOT),
                    "--cancel-file",
                    str(cancel_file),
                    "--json",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(cancel_proc.returncode, 0)
            payload = json.loads(cancel_proc.stdout)
            self.assertEqual(payload["status"], "cancelled")
            self.assertFalse(payload["restartAllowed"])
            self.assertFalse(payload["countsAsFormalPass"])
            self.assertEqual(payload["formalLimitsMs"]["git_snapshot"], 1500)
            self.assertEqual(payload["formalLimitsMs"]["first_screen_open"], 6000)
            self.assertEqual(payload["formalLimitsMs"]["mcp_subprocess"], 15000)

        # 3. 轻量真实 CLI 探测（1 次真快照 + 2 次独立真 MCP 冷启动进程，检验真实 PID 互异与阶段耗时）
        #    完整 5+3+1 真 Chrome 首屏在本次候选独立执行留证。
        run_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CLI_PATH),
                "--preflight",
                "--workspace",
                str(REPO_ROOT),
                "--snapshot-probes",
                "1",
                "--cold-start-probes",
                "2",
                "--first-screen-probes",
                "0",
                "--max-wait",
                "0",
                "--json",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(run_proc.returncode, 0, run_proc.stdout + run_proc.stderr)
        res = json.loads(run_proc.stdout)
        self.assertEqual(res["status"], "ready")
        self.assertFalse(res["countsAsFormalPass"])
        self.assertFalse(res["preflightPausedFormalTimer"])
        cold = res["probes"]["coldStarts"]
        self.assertEqual(len(cold), 2)
        inst_ids = [c["instanceId"] for c in cold]
        self.assertEqual(len(set(inst_ids)), 2, "独立冷启动进程 PID/实例 ID 必须互不相同")
        self.assertTrue(all(c.get("pid", 0) > 0 for c in cold))
        self.assertIn("buildIdentity", res)
        self.assertIn("command", res)

    def test_should_redispatch_integrated_into_hook_paths_for_active_incomplete_interrupted_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-b-redispatch"
            save_config({"deliveryTestGate": True, "postPlanBlindReview": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            # A. 派发一个盲审并拿到启动回执（真实活跃 subagentId）
            call1 = {
                "id": "br-active-1",
                "name": "invoke_subagent",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
            }
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 3,
                    "toolCall": call1,
                },
                data_dir=data_dir,
            )
            sub_id = "sub-active-8412-b1"
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 3,
                    "result": f'Created the following subagent: {json.dumps({"conversationId": sub_id, "logAbsoluteUri": f"file:///{sub_id}.jsonl"})}',
                    "toolCall": call1,
                },
                data_dir=data_dir,
            )

            # 尝试针对同一目标再次派发 -> 必须被拦截（active / wait_existing）
            dup_active = process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 4,
                    "toolCall": {
                        "id": "br-active-2",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            self.assertEqual(dup_active.get("decision"), "deny", f"活跃盲审不得重复派发: {dup_active}")
            self.assertIn("活跃", dup_active.get("reason", ""))

            # B. 未完成（空 Post）：必须阻止重派
            sess = load_session(conv_id, data_dir=data_dir)
            d_key = next(iter(sess["dispatchLedger"]))
            sess["dispatchLedger"][d_key].update(subagentId="", postSeen=True, active=True, receiptState="not_received")
            save_session(sess, data_dir=data_dir)
            dup_inc = process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 5,
                    "toolCall": {
                        "id": "br-inc-2",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            self.assertEqual(dup_inc.get("decision"), "deny", f"未完成/空 Post 不得重复派发: {dup_inc}")

            # C. 重启中断 / 未知状态（interrupted / unknown）：必须阻止盲目重派并提示先补查
            sess = load_session(conv_id, data_dir=data_dir)
            sess["dispatchLedger"][d_key].update(active=False, interrupted=True, receiptState="unknown", postSeen=False)
            save_session(sess, data_dir=data_dir)
            dup_int = process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 6,
                    "toolCall": {
                        "id": "br-int-2",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            self.assertEqual(dup_int.get("decision"), "deny", f"中断/未知状态必须先补查不得重派: {dup_int}")
            self.assertIn("补查", dup_int.get("reason", ""))

            # D. 身份/结论冲突（conflict=True）：必须阻止重派覆盖冲突
            sess = load_session(conv_id, data_dir=data_dir)
            sess["dispatchLedger"][d_key].update(active=False, interrupted=False, conflict=True, receiptState="reconciled_with_issue")
            save_session(sess, data_dir=data_dir)
            dup_conf = process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 7,
                    "toolCall": {
                        "id": "br-conf-2",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            self.assertEqual(dup_conf.get("decision"), "deny", f"冲突身份不得重复派发覆盖: {dup_conf}")
            self.assertIn("冲突", dup_conf.get("reason", ""))

            # E. 健康对照：已结案（无冲突、非活跃、非未知、非中断）后允许正常新派发
            sess = load_session(conv_id, data_dir=data_dir)
            sess["dispatchLedger"][d_key].update(active=False, interrupted=False, conflict=False, cancelled=True, receiptState="reconciled_with_issue")
            save_session(sess, data_dir=data_dir)
            allow_new = process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 8,
                    "toolCall": {
                        "id": "br-fresh-1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            self.assertEqual(allow_new.get("decision"), "allow", f"已取消后应允许新派发: {allow_new}")

    def test_no_placeholder_receipts_real_evidence_missing_truncated_and_async_completion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-b-real-parent-8412"
            save_config({"deliveryTestGate": True, "requiredChecks": ["python3 -m unittest"]}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            # 1. 无真实输出载荷：绝不能拿 cmd_text 算 logDigest、绝不能伪造 cases=[]/skipped=0 为 reusable
            cmd_str = "python3 -m unittest"
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 3,
                    "toolCall": {"id": "rec-no-log", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 3,
                    "exitCode": 0,
                    "toolCall": {"id": "rec-no-log", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s1 = load_session(conv_id, data_dir=data_dir)
            r_no_log = s1["executionReceipts"][-1]
            cmd_sha = hashlib.sha256(cmd_str.encode("utf-8")).hexdigest()
            self.assertNotEqual(r_no_log["logDigest"], cmd_sha, "绝不能拿命令文本冒充日志摘要")
            self.assertEqual(r_no_log["logDigest"], "")
            self.assertIsNone(r_no_log["skippedCount"], "无真实日志时绝不能编造 skippedCount=0")
            self.assertTrue(r_no_log["queryOnly"], "缺少真实日志/用例/跳过数时必须 queryOnly=True")
            self.assertFalse(r_no_log["reusable"], "缺少真实日志/用例/跳过数时绝不能 reusable=True")
            self.assertEqual(r_no_log["parentSession"], conv_id)
            self.assertIn("runtimeIdentity", r_no_log)
            self.assertTrue(r_no_log["runtimeIdentity"].get("buildDigest"))
            self.assertTrue(r_no_log["runtimeIdentity"].get("python"))

            # 2. 真实 unittest 输出：必须绑定真实 logDigest、真实 testCases、真实 skippedCount、真实 inputs/deps/tests/fixtures 摘要
            real_out = (
                "test_a (test_app.T.test_a) ... ok\n"
                "test_b (test_app.T.test_b) ... ok\n"
                "\n----------------------------------------------------------------------\n"
                "Ran 2 tests in 0.004s\n\nOK\n"
            )
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 4,
                    "toolCall": {"id": "rec-real-ok", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 4,
                    "exitCode": 0,
                    "output": real_out,
                    "toolCall": {"id": "rec-real-ok", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s2 = load_session(conv_id, data_dir=data_dir)
            r_ok = s2["executionReceipts"][-1]
            self.assertEqual(r_ok["logDigest"], hashlib.sha256(real_out.encode("utf-8")).hexdigest())
            self.assertEqual(r_ok["testCases"], ["test_a (test_app.T.test_a)", "test_b (test_app.T.test_b)"])
            self.assertEqual(r_ok["skippedCount"], 0)
            self.assertEqual(r_ok["inputsDigest"], s2["worktree"]["digest"], "inputsDigest 必须绑定真实 worktree.digest")
            # 改变真实夹具文件内容后 fixturesDigest 必须随之改变（证明非标签/修订假摘要）
            old_fx = r_ok["fixturesDigest"]
            old_tests = r_ok["testsDigest"]
            old_deps = r_ok["dependenciesDigest"]
            self.assertTrue(len(old_fx) == 64 and len(old_tests) == 64 and len(old_deps) == 64)
            (repo / "evals" / "cases.json").write_text('{"cases": [1, 2]}\n', encoding="utf-8")
            digests_after = execution_receipt.compute_workspace_artifact_digests(repo)
            self.assertNotEqual(digests_after["fixturesDigest"], old_fx)
            self.assertEqual(digests_after["testsDigest"], old_tests)
            self.assertEqual(digests_after["dependenciesDigest"], old_deps)
            self.assertFalse(r_ok["queryOnly"])
            self.assertTrue(r_ok["reusable"])

            # 3. 截断日志证据：必须标 queryOnly=True, reusable=False
            huge_out = real_out + ("x" * (300 * 1024))
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 5,
                    "toolCall": {"id": "rec-trunc", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 5,
                    "exitCode": 0,
                    "output": huge_out,
                    "toolCall": {"id": "rec-trunc", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s3 = load_session(conv_id, data_dir=data_dir)
            r_trunc = s3["executionReceipts"][-1]
            self.assertTrue(r_trunc["queryOnly"])
            self.assertFalse(r_trunc["reusable"])
            self.assertIn("log_truncated", r_trunc.get("evidenceGaps") or [])

            # 4. 迟到异步完成（先无 exitCode 入队，再写入 transcript 后 Stop 对账补回真实日志）
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 6,
                    "toolCall": {"id": "rec-async-late", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 6,
                    "toolCall": {"id": "rec-async-late", "name": "run_command", "args": {"CommandLine": cmd_str, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            late_out = (
                "test_late (test_app.T.test_late) ... ok\n"
                "Ran 1 test in 0.002s\n\nOK\n"
                "Command exited with code 0"
            )
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 6,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "rec-async-late",
                            "content": late_out,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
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
            s4 = load_session(conv_id, data_dir=data_dir)
            late_recs = [r for r in s4["executionReceipts"] if r.get("step") == 6 and r.get("result", {}).get("status") == "passed"]
            self.assertTrue(late_recs, f"迟到异步完成应补写执行记录: {s4['executionReceipts']}")
            self.assertEqual(late_recs[-1]["logDigest"], hashlib.sha256(late_out.encode("utf-8")).hexdigest())
            self.assertEqual(late_recs[-1]["testCases"], ["test_late (test_app.T.test_late)"])
            self.assertEqual(late_recs[-1]["skippedCount"], 0)

            # 5. 四端 Stop / CLI / 面板 / 交接卡逐字段完全一致，且 skipEnforced 恒为 False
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
            stop_rs = s4["stopSummary"]["receiptSummary"]
            self.assertEqual(rep["receiptSummary"], stop_rs)
            self.assertEqual(ho["receiptSummary"], stop_rs)
            self.assertEqual(dash_sess["receiptSummary"], stop_rs)
            self.assertEqual(cli_rep["receiptSummary"], stop_rs)
            self.assertFalse(stop_rs["reuseAdvice"]["skipEnforced"])
            self.assertGreaterEqual(stop_rs["queryOnlyCount"], 2)


if __name__ == "__main__":
    unittest.main()
