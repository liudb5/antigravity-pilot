"""AGY Pilot 新 P0 阶段 2 修正 I 永久回归测试：后台异步与延迟回调严格绑定启动 planId/buildIdentity。

复现真实 G step 588 缺陷：
- 命令在 plan-5-4afa3372 (r55) 上启动（如后台 run_command in_progress），
- 运行期间用户新请求切换 session["planId"] 到 plan-6-b0980dbd（同 revision），
- 命令在完成后（Stop 异步 transcript 对账 或 迟到 PostToolUse）结算时：
  1. executionReceipt 必须继续绑定启动时的 planId（绝不得被写成新 planId）与启动 executionId/seq，
  2. 不得对新 planId 给出复用建议（compute_reuse_advice 必须返回 rerun + plan_changed，skipEnforced=False），
  3. 若启动与完成之间发生同版本升级（buildDigest A -> B），必须保留原 buildIdentity/packageDigest/planId 并标 conflict=True, queryOnly=True, reusable=False，
  4. 缺终态 unknown 仍严格保持 queryOnly=True, reusable=False，
  5. 保留同计划同构建的健康对照。
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import execution_receipt
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import load_session, save_session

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
    (repo_dir / "tests" / "test_app.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\n",
        encoding="utf-8",
    )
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
                "id": "edit-i1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


class FollowupILaunchIdentityBindingTests(unittest.TestCase):
    def test_async_background_start_keeps_launch_plan_after_same_revision_plan_change_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-i-async-588"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            s_launch = load_session(conv_id, data_dir=data_dir)
            launch_plan = s_launch["planId"]
            launch_rev = s_launch["revision"]
            self.assertTrue(launch_plan)

            panel_cmd = "npm --prefix ui-src test"
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 20,
                    "toolCall": {"id": "call-async-588", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            # 模拟后台异步启动 PostToolUse（宿主 status="RUNNING" -> in_progress=True，不提前落 executionReceipt）
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 20,
                    "status": "RUNNING",
                    "output": "Tool is running as a background task with task id: followup-i-async-588/task-20",
                    "toolCall": {"id": "call-async-588", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )

            # 磁盘重载：确认启动阶段尚未写 executionReceipt，且已进入 pendingReconciles；再切换同 revision planId
            s_mid = load_session(conv_id, data_dir=data_dir)
            self.assertFalse([r for r in s_mid["executionReceipts"] if r.get("step") == 20])
            self.assertTrue([it for it in (s_mid.get("pendingReconciles") or []) if it.get("step") == 20])
            later_plan = "plan-later-b0980dbd"
            self.assertNotEqual(later_plan, launch_plan)
            s_mid["planId"] = later_plan
            save_session(s_mid, data_dir=data_dir)

            # 追加完整终态 transcript 行，再触发 Stop 异步对账
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 20,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-async-588",
                            "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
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

            s_final = load_session(conv_id, data_dir=data_dir)
            recs = [r for r in s_final["executionReceipts"] if r.get("step") == 20]
            self.assertTrue(recs, f"异步完成应落盘 executionReceipt: {s_final['executionReceipts']}")
            rec = recs[-1]
            self.assertEqual(rec["planId"], launch_plan, f"回执必须绑定启动 planId 而非新计划: {rec}")
            self.assertNotEqual(rec["planId"], later_plan)
            self.assertEqual(rec["revision"], launch_rev)
            self.assertEqual(rec["result"], {"status": "passed", "exitCode": 0})
            self.assertFalse(rec["conflict"])
            self.assertFalse(rec["queryOnly"])
            self.assertTrue(rec["reusable"])

            # 绝不得将旧计划的运行复用给新计划 later_plan
            advice = execution_receipt.compute_reuse_advice(
                {
                    "build_identity": rec["buildIdentity"],
                    "plan_id": later_plan,
                    "revision": launch_rev,
                    "worktree": rec["worktree"],
                    "command": rec["command"],
                    "command_args": "--prefix ui-src test",
                    "inputs_digest": rec["inputsDigest"],
                    "dependencies_digest": rec["dependenciesDigest"],
                    "tests_digest": rec["testsDigest"],
                    "fixtures_digest": rec["fixturesDigest"],
                    "env_version": rec["envVersion"],
                    "policy_digest": rec["policyDigest"],
                },
                s_final["executionReceipts"],
            )
            self.assertFalse(advice["skipEnforced"])
            self.assertEqual(advice["advice"], "rerun")
            self.assertIn("plan_changed", advice["reasons"])

    def test_delayed_post_tool_use_and_missing_post_keep_launch_plan_and_unknown_stays_query_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-i-delayed-post"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            s_launch = load_session(conv_id, data_dir=data_dir)
            launch_plan = s_launch["planId"]
            panel_cmd = "npm --prefix ui-src test"

            # 1. PreToolUse 在 launch_plan 启动，随后同 revision 切到 plan-new-1111，再迟到 PostToolUse
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 30,
                    "toolCall": {"id": "call-late-post", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_chg = load_session(conv_id, data_dir=data_dir)
            s_chg["planId"] = "plan-new-11112222"
            save_session(s_chg, data_dir=data_dir)

            # 迟到 PostToolUse 无 exitCode（unknown）先落盘：仍必须绑定 launch_plan 且 queryOnly=True
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 30,
                    "output": PANEL_39_OUTPUT,
                    "toolCall": {"id": "call-late-post", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_unk = load_session(conv_id, data_dir=data_dir)
            r_unk = [r for r in s_unk["executionReceipts"] if r.get("step") == 30][-1]
            self.assertEqual(r_unk["planId"], launch_plan, f"迟到 PostToolUse 必须保留启动 planId: {r_unk}")
            self.assertEqual(r_unk["result"], {"status": "unknown", "exitCode": None})
            self.assertTrue(r_unk["queryOnly"])
            self.assertFalse(r_unk["reusable"])

            # 2. 同构建 healthy 对照：在当前 plan-new-11112222 下启动并完成，应绑定当前 plan-new-11112222
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 31,
                    "toolCall": {"id": "call-healthy", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 31,
                    "exitCode": 0,
                    "output": PANEL_39_OUTPUT,
                    "toolCall": {"id": "call-healthy", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_ok = load_session(conv_id, data_dir=data_dir)
            r_ok = [r for r in s_ok["executionReceipts"] if r.get("step") == 31][-1]
            self.assertEqual(r_ok["planId"], "plan-new-11112222")
            self.assertEqual(r_ok["result"], {"status": "passed", "exitCode": 0})
            self.assertFalse(r_ok["conflict"])
            self.assertFalse(r_ok["queryOnly"])
            self.assertTrue(r_ok["reusable"])

    def test_async_completion_across_same_version_upgrade_and_plan_change_conflicts_and_keeps_launch_identity(self) -> None:
        build_a = {"version": "1.4.1", "buildDigest": "1" * 64, "fileCount": 28}
        build_b = {"version": "1.4.1", "buildDigest": "2" * 64, "fileCount": 28}
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-i-upgrade-async"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            panel_cmd = "npm --prefix ui-src test"

            with mock.patch("core.execution_receipt.compute_build_identity", return_value=build_a):
                _approve_and_edit(data_dir, conv_id, repo, tp)
                launch_plan = load_session(conv_id, data_dir=data_dir)["planId"]
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 40,
                        "toolCall": {"id": "call-up-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 40,
                        "status": "RUNNING",
                        "output": "Tool is running as a background task with task id: followup-i-upgrade-async/task-40",
                        "toolCall": {"id": "call-up-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )

            s_mid = load_session(conv_id, data_dir=data_dir)
            self.assertFalse([r for r in s_mid["executionReceipts"] if r.get("step") == 40])
            self.assertTrue([it for it in (s_mid.get("pendingReconciles") or []) if it.get("step") == 40])
            s_mid["planId"] = "plan-after-upgrade"
            save_session(s_mid, data_dir=data_dir)

            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 40,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-up-async",
                            "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            with mock.patch("core.execution_receipt.compute_build_identity", return_value=build_b):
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

            s_final = load_session(conv_id, data_dir=data_dir)
            r_up = [r for r in s_final["executionReceipts"] if r.get("step") == 40][-1]
            self.assertEqual(r_up["planId"], launch_plan, f"跨升级异步回执仍须绑定启动 planId: {r_up}")
            self.assertEqual(r_up["buildIdentity"]["buildDigest"], build_a["buildDigest"])
            self.assertEqual(r_up["packageDigest"], f"1.4.1:{build_a['buildDigest']}")
            self.assertTrue(r_up["conflict"], f"跨同版本升级异步完成必须标 conflict=True: {r_up}")
            self.assertTrue(r_up["queryOnly"])
            self.assertFalse(r_up["reusable"])


if __name__ == "__main__":
    unittest.main()
