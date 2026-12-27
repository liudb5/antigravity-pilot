"""AGY Pilot 新 P0 补完 R 永久回归测试：闭环 Q2 盲审（fe1afbc3，step 1328）全部 4 项未决阻塞及相邻路径。

覆盖 4 项真实缺陷、相邻路径与健康对照：
1. untrusted-tx-resets-failure-counters（hooks/results.py）：
   - _tx_untrusted=True（unofficial_name / replaced_inode / symlink_rejected）时，
     diagnostics、classify_failure、clear_pause_retries、reconciledPass 与 account_outcome 均必须使用有效可信结果（unknown / None），
     不得重置 consecutiveCmdFailures、repeatedFailures、lastPassSeq、pauseRetries，也不得增加 reconciledPass；
   - 相邻路径 _reconcile_plain_queue 与 _reconcile_settled_conflicts 同样拒绝不可信 transcript；
   - 健康对照：官方 transcript.jsonl 正常 exitCode=0 可正常清除失败计数并计 reconciledPass=1。
2. stage4-blind-review-skips-tx-integrity（hooks/engine.py、hooks/transcript_tail.py）：
   - _reconcile_pending_blind_reviews 第 4 阶段与 lookup_subagent_messages 必须核验 transcript 完整性
     （双官方名、symlink、替换/缩小、missing offset 与未覆盖窗口缺口）；
   - 伪造 fake_review.jsonl 绝不得把 needs_human_review/unofficial_name 改写为 conflicting_review_conclusions，
     也绝不得撤销官方已通过的 blindReview；
   - 健康对照：双官方名（transcript.jsonl / transcript_full.jsonl）及带有效 prev_offset 的 >256KB 大日志上，
     真实迟到 BLOCKED 冲突仍必须正常撤销认证并保留未决。
3. conflict-receipt-drops-log-truncated（core/execution_receipt.py）：
   - _mark_conflict_receipt 在身份漂移、同状态新增 conflict/cancelled/waitExhausted、相反终态等全部合并分支（正反顺序）
     都必须粘性保留 logTruncated=True、testCasesComplete=False、log_truncated 与新回执其他非空 evidenceGaps，
     重算 queryOnly=True、reusable=False。
4. missing-offset-window-gap-bypass（hooks/results.py、hooks/engine.py、hooks/transcript_tail.py）：
   - 日志 > 256KiB 且 prev_offset is None（窗口缺口）时，raw lookup_result_text、异步命令结算与盲审结算
     均必须保持 unknown / 截断（不得因 prev_off is None 放行）；
   - 健康对照：同样 > 256KiB 官方日志但具备有效 prev_offset（window_start <= prev_offset，gap=False）时正常通过。
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from core import execution_receipt
from hooks import transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import blind_review_status, load_session, save_session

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
                "checks": {"panel": ["npm", "--prefix", "ui-src", "test"]},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _write_main_transcript(path: Path, *, extra_padding_bytes: int = 0) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        json.dumps(
            {
                "step_index": 0,
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": "<USER_REQUEST>开始任务</USER_REQUEST>",
            },
            ensure_ascii=False,
        )
    ]
    if extra_padding_bytes > 0:
        chunk = "p" * 1024
        count = max(1, extra_padding_bytes // len(chunk))
        for _ in range(count):
            rows.append(
                json.dumps(
                    {
                        "step_index": 1,
                        "type": "GENERIC",
                        "source": "MODEL",
                        "status": "DONE",
                        "content": chunk,
                    }
                )
            )
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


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
                "id": "edit-r1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


def _sys_msg(step_index: int, sender: str, payload_obj: dict) -> dict:
    body = json.dumps(payload_obj, separators=(",", ":"))
    return {
        "step_index": step_index,
        "type": "SYSTEM_MESSAGE",
        "source": "SYSTEM",
        "status": "DONE",
        "content": (
            "<SYSTEM_MESSAGE>\n"
            f"[Message] timestamp=2026-12-22T06:00:00Z sender={sender} priority=MESSAGE_PRIORITY_HIGH "
            f"content={body}\n"
            "</SYSTEM_MESSAGE>"
        ),
    }


def _make_receipt(**overrides):
    build_kwargs = {
        "execution_id": "ek-r3:2:1",
        "event_key": "ek-r3",
        "project": "agy-pilot",
        "parent_session": "conv-r-parent-8412",
        "plan_id": "plan-r-3333",
        "revision": 2,
        "worktree": {"status": "ok", "kind": "git", "scopeId": "sc-r", "digest": "a" * 32},
        "build_identity": {"version": "1.4.1", "buildDigest": "b" * 64},
        "runtime_identity": {
            "version": "1.4.1",
            "buildDigest": "b" * 64,
            "python": "3.14.7",
            "pythonExecDigest": "c" * 16,
            "platform": "darwin",
            "machine": "arm64",
            "pluginRootDigest": "d" * 16,
        },
        "command": "npm --prefix ui-src test",
        "command_args": "--prefix ui-src test",
        "inputs_digest": "a" * 32,
        "dependencies_digest": "1" * 64,
        "tests_digest": "2" * 64,
        "fixtures_digest": "3" * 64,
        "env_version": {"python": "3.14.7", "platform": "darwin", "machine": "arm64"},
        "policy_digest": "4" * 32,
        "test_cases": PANEL_39_CASES,
        "test_cases_complete": True,
        "skipped_count": 0,
        "result_status": "passed",
        "exit_code": 0,
        "log_digest": hashlib.sha256(PANEL_39_OUTPUT.encode("utf-8")).hexdigest(),
        "log_truncated": False,
        "evidence_gaps": [],
        "step": 10,
        "seq": 1,
        "source": "hook",
    }
    build_kwargs.update(overrides)
    return execution_receipt.build_execution_receipt(**build_kwargs)


class FollowupRQ2BlindFindingRegressionTests(unittest.TestCase):
    def test_issue1_untrusted_tx_never_resets_failure_counters_pause_or_reconciled_pass(self) -> None:
        panel_cmd = "npm --prefix ui-src test"
        done_row = json.dumps(
            {
                "step_index": 20,
                "type": "GENERIC",
                "source": "MODEL",
                "status": "DONE",
                "tool_call_id": "call-r1-async",
                "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
            },
            ensure_ascii=False,
        ) + "\n"

        for mode in ("unofficial_name", "replaced_inode", "symlink_rejected", "healthy_official"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-r-i1-{mode}"
                save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_main_transcript(tp, extra_padding_bytes=2048)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                # 先记录一次真实失败（建立 consecutiveCmdFailures=1, repeatedFailures=1）
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 10,
                        "toolCall": {"id": "call-r1-fail", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "exitCode": 1,
                        "error": "AssertionError: prior real failure",
                        "toolCall": {"id": "call-r1-fail", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                s_before = load_session(conv_id, data_dir=data_dir)
                self.assertEqual(s_before["consecutiveCmdFailures"], 1)
                self.assertGreaterEqual(int(s_before.get("repeatedFailures") or 0), 1)
                prev_pass_seq = int(s_before.get("lastPassSeq") or 0)
                prev_rec_pass = int((s_before.get("evidenceStats") or {}).get("reconciledPass") or 0)

                # 发起在途异步命令
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "toolCall": {"id": "call-r1-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "status": "RUNNING",
                        "output": f"Tool is running as a background task with task id: {conv_id}/task-20",
                        "toolCall": {"id": "call-r1-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                if mode != "healthy_official":
                    # 在异步命令挂起后、Stop 结算前模拟此前用户取消引发的 pauseRetries，不可信结果绝不得将其清掉
                    s_paused = load_session(conv_id, data_dir=data_dir)
                    s_paused["pauseRetries"] = True
                    s_paused["pausedByCancelSeq"] = 0
                    save_session(s_paused, data_dir=data_dir)

                stop_tp = tp
                if mode == "unofficial_name":
                    stop_tp = tp.with_name("fake_log.jsonl")
                    stop_tp.write_text(tp.read_text(encoding="utf-8") + done_row, encoding="utf-8")
                elif mode == "replaced_inode":
                    old_bytes = tp.read_bytes()
                    tmp_rep = tp.with_name("tmp_rep.jsonl")
                    tmp_rep.write_bytes(old_bytes + done_row.encode("utf-8"))
                    os.replace(tmp_rep, tp)
                elif mode == "symlink_rejected":
                    evil = tp.with_name("evil_target.jsonl")
                    evil.write_text(tp.read_text(encoding="utf-8") + done_row, encoding="utf-8")
                    tp.unlink()
                    os.symlink(evil, tp)
                else:
                    with tp.open("a", encoding="utf-8") as fh:
                        fh.write(done_row)

                process_hook_event(
                    {
                        "hookEventName": "Stop",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(stop_tp),
                        "fullyIdle": True,
                    },
                    data_dir=data_dir,
                )
                s_after = load_session(conv_id, data_dir=data_dir)
                rec_pass_after = int((s_after.get("evidenceStats") or {}).get("reconciledPass") or 0)
                if mode == "healthy_official":
                    self.assertEqual(s_after["consecutiveCmdFailures"], 0)
                    self.assertEqual(rec_pass_after, prev_rec_pass + 1)
                    self.assertGreater(int(s_after.get("lastPassSeq") or 0), prev_pass_seq)
                    self.assertEqual(next(iter(s_after["checks"].values()))["status"], "passed")
                else:
                    self.assertEqual(
                        s_after["consecutiveCmdFailures"],
                        1,
                        f"{mode} 不可信日志绝不得清零 consecutiveCmdFailures: {s_after}",
                    )
                    self.assertGreaterEqual(int(s_after.get("repeatedFailures") or 0), 1)
                    self.assertEqual(int(s_after.get("lastPassSeq") or 0), prev_pass_seq)
                    self.assertEqual(rec_pass_after, prev_rec_pass)
                    self.assertTrue(s_after.get("pauseRetries"), f"{mode} 不得清除 pauseRetries")
                    diag = s_after.get("diagnostics") or {}
                    self.assertIsNone((diag.get("fact") or {}).get("exitCode"))
                    self.assertEqual((diag.get("fact") or {}).get("rawStatus"), "unknown")
                    self.assertNotEqual(diag.get("factKind"), "assertion_mismatch")
                    self.assertNotEqual(next(iter(s_after["checks"].values()))["status"], "passed")

        # 相邻路径：_reconcile_plain_queue 遇到非官方 fake_plain.jsonl exitCode=0 不得重置失败计数器
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-r-i1-plain"
            save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
            tp_ok = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp_ok)
            _approve_and_edit(data_dir, conv_id, repo, tp_ok)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_ok),
                    "stepIdx": 10,
                    "toolCall": {"id": "p-fail", "name": "run_command", "args": {"CommandLine": "python3 -c \"raise SystemExit(1)\"", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_ok),
                    "stepIdx": 10,
                    "exitCode": 1,
                    "error": "boom",
                    "toolCall": {"id": "p-fail", "name": "run_command", "args": {"CommandLine": "python3 -c \"raise SystemExit(1)\"", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            self.assertEqual(load_session(conv_id, data_dir=data_dir)["consecutiveCmdFailures"], 1)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_ok),
                    "stepIdx": 11,
                    "toolCall": {"id": "p-async", "name": "run_command", "args": {"CommandLine": "python3 -c \"print('ok')\"", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_ok),
                    "stepIdx": 11,
                    "status": "RUNNING",
                    "toolCall": {"id": "p-async", "name": "run_command", "args": {"CommandLine": "python3 -c \"print('ok')\"", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            fake_plain = tp_ok.with_name("fake_plain.jsonl")
            fake_plain.write_text(
                tp_ok.read_text(encoding="utf-8")
                + json.dumps(
                    {
                        "step_index": 11,
                        "type": "GENERIC",
                        "source": "MODEL",
                        "status": "DONE",
                        "tool_call_id": "p-async",
                        "content": "ok\nCommand exited with code 0",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            process_hook_event(
                {
                    "hookEventName": "Stop",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(fake_plain),
                    "fullyIdle": True,
                },
                data_dir=data_dir,
            )
            sp = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(sp["consecutiveCmdFailures"], 1, "普通命令对账遇到非官方日志不得清零失败计数器")

    def test_issue2_stage4_blind_review_rejects_untrusted_recheck_and_preserves_official_conflict_revocation(self) -> None:
        panel_cmd = "npm --prefix ui-src test"
        sub_id = "sub-r-br-001"
        pass_obj = {"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]}
        blk_obj = {"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["real_bug#12345678"], "checkedFiles": ["app.py"]}

        # 2A. fake_review.jsonl 二次 Stop 绝不得将 needs_human_review/unofficial_name 改写为 conflicting_review_conclusions
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-r-i2-overwrite"
            save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
            ok_tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            fake_tp = ok_tp.with_name("fake_review.jsonl")
            _write_main_transcript(ok_tp)
            _write_main_transcript(fake_tp)
            _approve_and_edit(data_dir, conv_id, repo, ok_tp)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(ok_tp),
                    "stepIdx": 10,
                    "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(ok_tp),
                    "stepIdx": 10,
                    "exitCode": 0,
                    "output": PANEL_39_OUTPUT,
                    "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            br_call = {
                "id": "br-r2a",
                "name": "invoke_subagent",
                "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"},
            }
            process_hook_event(
                {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(fake_tp), "stepIdx": 20, "toolCall": br_call},
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(fake_tp),
                    "stepIdx": 20,
                    "output": f"Created the following subagent:\n{{\"conversationId\": \"{sub_id}\"}}",
                    "toolCall": br_call,
                },
                data_dir=data_dir,
            )
            with fake_tp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(_sys_msg(21, sub_id, pass_obj)) + "\n")
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(fake_tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s1 = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s1["blindReview"]["reason"], "unofficial_name")
            # 二次 Stop 仍传 fake_review.jsonl（且追加 blocked）
            with fake_tp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n")
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(fake_tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s2 = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s2["blindReview"]["reason"], "unofficial_name", f"fake_review 二次 Stop 绝不得改写 reason: {s2['blindReview']}")
            self.assertEqual(s2["blindReview"]["status"], "needs_human_review")

        # 2B. 不可信日志（fake_review / symlink / replaced_inode / oversized_gap）绝不得撤销官方已通过的 blindReview
        for bad_mode in ("unofficial_name", "symlink_rejected", "replaced_inode", "oversized_no_offset"):
            with self.subTest(bad_mode=bad_mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-r-i2-revoke-{bad_mode}"
                save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_main_transcript(tp)
                _approve_and_edit(data_dir, conv_id, repo, tp)
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 10,
                        "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "exitCode": 0,
                        "output": PANEL_39_OUTPUT,
                        "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                br_call = {"id": "br-r2b", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                process_hook_event(
                    {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "output": f"Created the following subagent:\n{{\"conversationId\": \"{sub_id}\"}}",
                        "toolCall": br_call,
                    },
                    data_dir=data_dir,
                )
                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(_sys_msg(21, sub_id, pass_obj)) + "\n")
                process_hook_event(
                    {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                    data_dir=data_dir,
                )
                self.assertTrue(load_session(conv_id, data_dir=data_dir)["postPlanReviewDone"])

                recheck_tp = tp
                if bad_mode == "unofficial_name":
                    recheck_tp = tp.with_name("fake_review.jsonl")
                    recheck_tp.write_text(tp.read_text(encoding="utf-8") + json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n", encoding="utf-8")
                elif bad_mode == "symlink_rejected":
                    evil = tp.with_name("evil_rev.jsonl")
                    evil.write_text(tp.read_text(encoding="utf-8") + json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n", encoding="utf-8")
                    tp.unlink()
                    os.symlink(evil, tp)
                elif bad_mode == "replaced_inode":
                    old_b = tp.read_bytes()
                    tmp_f = tp.with_name("tmp_rev.jsonl")
                    tmp_f.write_bytes(old_b + (json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n").encode("utf-8"))
                    os.replace(tmp_f, tp)
                else:
                    s_clr = load_session(conv_id, data_dir=data_dir)
                    for led in (s_clr.get("dispatchLedger") or {}).values():
                        if isinstance(led.get("lastCheckedPosition"), dict):
                            led["lastCheckedPosition"]["offset"] = None
                            led["lastCheckedPosition"]["fileDev"] = None
                            led["lastCheckedPosition"]["fileIno"] = None
                            led["lastCheckedPosition"]["fileSize"] = None
                    save_session(s_clr, data_dir=data_dir)
                    filler = json.dumps({"step_index": 21, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "z" * 2048}) + "\n"
                    with tp.open("a", encoding="utf-8") as fh:
                        for _ in range((transcript_tail.FALLBACK_TAIL_READ_BYTES // 2048) + 20):
                            fh.write(filler)
                        fh.write(json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n")

                process_hook_event(
                    {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(recheck_tp), "fullyIdle": True},
                    data_dir=data_dir,
                )
                s_end = load_session(conv_id, data_dir=data_dir)
                br = blind_review_status(s_end)
                self.assertEqual(br["status"], "passed", f"{bad_mode} 不可信日志绝不得撤销官方已通过盲审: {br}")
                self.assertTrue(s_end["postPlanReviewDone"])

                # 直接调用 lookup_subagent_messages 亦必须返回 []
                if bad_mode in ("unofficial_name", "symlink_rejected", "oversized_no_offset"):
                    self.assertEqual(transcript_tail.lookup_subagent_messages(recheck_tp, sub_id, min_step=20), [])

        # 2C. 健康对照：双官方名 + 大日志（>256KB 且 <=1MB，有效 prev_offset）上真实迟到 BLOCKED 仍必须撤销认证
        for fname, pad in (
            ("transcript.jsonl", 0),
            ("transcript_full.jsonl", transcript_tail.TAIL_READ_BYTES + 32 * 1024),
        ):
            with self.subTest(healthy_revoke=fname, pad=pad), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-r-i2-ok-{fname}-{pad}"
                save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _write_main_transcript(tp, extra_padding_bytes=pad)
                _approve_and_edit(data_dir, conv_id, repo, tp)
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 10,
                        "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "exitCode": 0,
                        "output": PANEL_39_OUTPUT,
                        "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                br_call = {"id": "br-r2c", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                process_hook_event(
                    {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "output": f"Created the following subagent:\n{{\"conversationId\": \"{sub_id}\"}}",
                        "toolCall": br_call,
                    },
                    data_dir=data_dir,
                )
                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(_sys_msg(21, sub_id, pass_obj)) + "\n")
                process_hook_event(
                    {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                    data_dir=data_dir,
                )
                self.assertEqual(blind_review_status(load_session(conv_id, data_dir=data_dir))["status"], "passed")
                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(_sys_msg(22, sub_id, blk_obj)) + "\n")
                process_hook_event(
                    {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                    data_dir=data_dir,
                )
                s_rev = load_session(conv_id, data_dir=data_dir)
                br_rev = blind_review_status(s_rev)
                self.assertEqual(br_rev["reason"], "conflicting_review_conclusions", br_rev)
                self.assertFalse(br_rev["verified"])
                self.assertFalse(s_rev["postPlanReviewDone"])

    def test_issue3_conflict_and_impairment_merge_branches_preserve_sticky_log_truncated_and_gaps(self) -> None:
        scenarios = (
            ("same_status_new_conflict", {}, {"conflict": True, "log_truncated": True, "evidence_gaps": ["log_truncated", "new_gap"]}),
            ("same_status_new_cancelled", {}, {"cancelled": True, "log_truncated": True, "evidence_gaps": ["log_truncated"]}),
            ("same_status_new_wait_exhausted", {}, {"wait_exhausted": True, "log_truncated": True, "evidence_gaps": ["log_truncated"]}),
            (
                "identity_drift",
                {},
                {"build_identity": {"version": "1.4.1", "buildDigest": "f" * 64}, "log_truncated": True, "evidence_gaps": ["log_truncated", "drift_gap"]},
            ),
            ("opposite_status", {"result_status": "passed", "exit_code": 0}, {"result_status": "failed", "exit_code": 1, "log_truncated": True, "evidence_gaps": ["log_truncated"]}),
        )
        for label, old_patch, new_patch in scenarios:
            for order in ("clean_then_trunc", "trunc_then_clean"):
                with self.subTest(case=label, order=order):
                    if order == "clean_then_trunc":
                        r_first = _make_receipt(**old_patch)
                        r_second = _make_receipt(**new_patch)
                    else:
                        r_first = _make_receipt(**new_patch)
                        r_second = _make_receipt(**old_patch)
                    sess = {"executionReceipts": [dict(r_first)]}
                    chg, is_conf = execution_receipt.record_execution_receipt_idempotent(sess, r_second)
                    out = sess["executionReceipts"][0]
                    expect_conflict = (order == "clean_then_trunc") or label in ("identity_drift", "opposite_status")
                    if expect_conflict:
                        self.assertTrue(chg, f"{label}/{order} 必须更新记录")
                        self.assertTrue(is_conf, f"{label}/{order} 必须标 conflict=True")
                        self.assertTrue(out["conflict"])
                    else:
                        # 遵循 Followup F 幂等契约：已受损（conflict/cancelled/waitExhausted）旧记录收到干净同状态回执不得洗白，保持既有受损标志
                        self.assertTrue(
                            out["conflict"] or out["cancelled"] or out["waitExhausted"],
                            f"{label}/{order} 不得洗白既有受损标志: {out}",
                        )
                    self.assertTrue(out["logTruncated"], f"{label}/{order} 必须粘性保留 logTruncated=True: {out}")
                    self.assertFalse(out["testCasesComplete"])
                    self.assertIn("log_truncated", out["evidenceGaps"])
                    for g in new_patch.get("evidence_gaps") or []:
                        self.assertIn(g, out["evidenceGaps"])
                    self.assertTrue(out["queryOnly"])
                    self.assertFalse(out["reusable"])

    def test_issue4_missing_offset_with_window_gap_stays_unknown_across_cmd_blind_and_raw_lookup(self) -> None:
        panel_cmd = "npm --prefix ui-src test"
        sub_id = "sub-r-i4-gap"
        pass_obj = {"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]}
        done_row = json.dumps(
            {
                "step_index": 20,
                "type": "GENERIC",
                "source": "MODEL",
                "status": "DONE",
                "tool_call_id": "call-r4-cmd",
                "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
            },
            ensure_ascii=False,
        ) + "\n"

        # 4A. raw lookup_result_text：>256KiB 且 prev_offset=None -> ("", True)
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "transcript.jsonl"
            _write_main_transcript(tp, extra_padding_bytes=transcript_tail.TAIL_READ_BYTES + 48 * 1024)
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(done_row)
            self.assertGreater(tp.stat().st_size, transcript_tail.TAIL_READ_BYTES)
            raw_txt, raw_trunc = transcript_tail.lookup_result_text(tp, step=20, call_id="call-r4-cmd")
            self.assertEqual(raw_txt, "", "无 prev_offset 且超出 256KiB 窗不得返回正文")
            self.assertTrue(raw_trunc)
            # 健康对照：提供有效 prev_offset（落在尾窗内）应正常返回
            ok_off = tp.stat().st_size - len(done_row.encode("utf-8")) - 100
            st = os.stat(tp)
            ok_txt, ok_trunc = transcript_tail.lookup_result_text(
                tp, step=20, call_id="call-r4-cmd", prev_dev=st.st_dev, prev_ino=st.st_ino, prev_size=ok_off, prev_offset=ok_off
            )
            self.assertIn("Command exited with code 0", ok_txt)
            self.assertFalse(ok_trunc)

        # 4B. 异步命令结算：txPos 缺失（prev_off=None）且 >256KiB -> 必须 unknown + transcript_window_gap
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-r-i4-cmd-gap"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp, extra_padding_bytes=transcript_tail.TAIL_READ_BYTES + 48 * 1024)
            _approve_and_edit(data_dir, conv_id, repo, tp)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 20,
                    "toolCall": {"id": "call-r4-cmd", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 20,
                    "status": "RUNNING",
                    "output": f"Tool is running as a background task with task id: {conv_id}/task-20",
                    "toolCall": {"id": "call-r4-cmd", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_mid = load_session(conv_id, data_dir=data_dir)
            for it in s_mid.get("pendingReconciles") or []:
                it.pop("txPos", None)
            save_session(s_mid, data_dir=data_dir)
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(done_row)
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s_end = load_session(conv_id, data_dir=data_dir)
            chk = next(iter(s_end["checks"].values()))
            self.assertNotEqual(chk["status"], "passed", f"无 prev_offset 大日志窗口缺口不得结算 passed: {chk}")
            rec = [r for r in s_end["executionReceipts"] if r.get("step") == 20][-1]
            self.assertIn("transcript_window_gap", rec["evidenceGaps"])
            self.assertTrue(rec["queryOnly"])
            self.assertFalse(rec["reusable"])

        # 4C. 盲审结算：lastCheckedPosition.offset=None 且 >256KiB -> 不得接受 PASS（transcript_window_gap）
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-r-i4-br-gap"
            save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp, extra_padding_bytes=transcript_tail.TAIL_READ_BYTES + 48 * 1024)
            _approve_and_edit(data_dir, conv_id, repo, tp)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 10,
                    "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                    "exitCode": 0,
                    "output": PANEL_39_OUTPUT,
                    "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            br_call = {"id": "br-r4", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
            process_hook_event(
                {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 20,
                    "output": f"Created the following subagent:\n{{\"conversationId\": \"{sub_id}\"}}",
                    "toolCall": br_call,
                },
                data_dir=data_dir,
            )
            s_mid = load_session(conv_id, data_dir=data_dir)
            for led in (s_mid.get("dispatchLedger") or {}).values():
                if isinstance(led.get("lastCheckedPosition"), dict):
                    led["lastCheckedPosition"]["offset"] = None
                    led["lastCheckedPosition"]["fileDev"] = None
                    led["lastCheckedPosition"]["fileIno"] = None
                    led["lastCheckedPosition"]["fileSize"] = None
            save_session(s_mid, data_dir=data_dir)
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(_sys_msg(21, sub_id, pass_obj)) + "\n")
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s_end = load_session(conv_id, data_dir=data_dir)
            br = blind_review_status(s_end)
            self.assertNotEqual(br["status"], "passed", f"无 prev_offset 大日志窗口缺口不得通过盲审: {br}")
            self.assertEqual(br["reason"], "transcript_window_gap")
            self.assertFalse(br["verified"])
            self.assertFalse(s_end["postPlanReviewDone"])


if __name__ == "__main__":
    unittest.main()
