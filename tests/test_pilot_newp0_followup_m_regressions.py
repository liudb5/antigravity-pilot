"""AGY Pilot 新 P0 补完 M 永久回归测试：生产路径在授信结果前强制校验启动 transcript 位置与完整性。

覆盖 L #1 生产路径缺口与健康对照：
1. 异步命令（PreToolUse -> PostToolUse RUNNING -> pendingReconciles -> Stop _reconcile_check_queue）：
   - 启动后 transcript 被轮转替换（inode 变更）、缩小重写、或新增内容超出 256KB 尾窗造成未覆盖缺口时，
     必须在 verification.settle 之前拒绝授信，checks、executionReceipt 与四端（Stop/CLI/Panel/Handoff）均不得为 passed/certified/reusable。
2. 盲审派发（invoke_subagent -> dispatchLedger.lastCheckedPosition -> _reconcile_pending_blind_reviews）：
   - 启动后 transcript 被替换/缩小或发生未覆盖读窗缺口时，必须在接受 PASS 前拦下，
     blindReview 不得为 passed，verified=False，postPlanReviewDone=False，四端不得误判 certified。
3. 健康对照：
   - transcript.jsonl 与 transcript_full.jsonl 两种官方文件名均正常通过；
   - 长已有 transcript（> 256KB）在启动位置 prev_offset 之后仅追加落在既有尾窗内的完整新记录（window_start <= prev_offset, gap=False）时，
     异步命令与盲审均正常通过，不被历史长度误杀。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hooks import transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import (
    blind_review_status,
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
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
        # 使用真实 JSONL 历史注释/输出行填充至超过 TAIL_READ_BYTES
        chunk = "h" * 1024
        count = max(1, extra_padding_bytes // len(chunk))
        for i in range(count):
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
                "id": "edit-m1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


def _assert_four_surfaces_not_certified(data_dir: Path, conv_id: str) -> None:
    s = load_session(conv_id, data_dir=data_dir)
    rep = build_verification_report(conv_id, data_dir=data_dir)
    ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
    dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
    dash_sess = next(x for x in dash["sessions"] if x["conversationId"] == conv_id)
    cli_rep = json.loads(
        subprocess.run(
            [sys.executable, "-B", str(CLI_PATH), "--data-dir", str(data_dir), "--verification", conv_id, "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout
    )
    rs = rep["receiptSummary"]
    assert_targets = [rs, ho["receiptSummary"], dash_sess["receiptSummary"], cli_rep["receiptSummary"]]
    if (s.get("stopSummary") or {}).get("receiptSummary"):
        assert_targets.append(s["stopSummary"]["receiptSummary"])
    for item in assert_targets:
        if item["receiptState"] == "certified" or item["deliveryPassed"] is True:
            raise AssertionError(f"不可核验日志绝不得在四端认证通过: {item}")
        if item["reuseAdvice"]["skipEnforced"] is not False:
            raise AssertionError("skipEnforced 必须恒为 False")


class FollowupMProductionTranscriptIntegrityTests(unittest.TestCase):
    def test_async_command_replaced_or_shrunk_or_gap_never_credited_on_four_surfaces(self) -> None:
        panel_cmd = "npm --prefix ui-src test"
        done_row = json.dumps(
            {
                "step_index": 20,
                "type": "GENERIC",
                "source": "MODEL",
                "status": "DONE",
                "tool_call_id": "call-m-async",
                "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
            },
            ensure_ascii=False,
        ) + "\n"

        for mode in ("replaced_inode", "shrunk_file", "uncovered_gap"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-m-cmd-{mode}"
                save_config({"deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_main_transcript(tp, extra_padding_bytes=4096)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "toolCall": {"id": "call-m-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "toolCall": {"id": "call-m-async", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                s_mid = load_session(conv_id, data_dir=data_dir)
                pend = [it for it in (s_mid.get("pendingReconciles") or []) if it.get("step") == 20]
                self.assertTrue(pend)
                self.assertIsInstance(pend[0].get("txPos"), dict, f"pendingReconciles 必须持久化启动 txPos: {pend[0]}")

                if mode == "replaced_inode":
                    # 轮转替换（新 inode，并保持大于原 size 防止仅靠 size 碰巧命中）
                    old_bytes = tp.read_bytes()
                    new_tmp = tp.with_name("tmp_replace.jsonl")
                    new_tmp.write_bytes(old_bytes + done_row.encode("utf-8"))
                    os.replace(new_tmp, tp)
                elif mode == "shrunk_file":
                    # 原地截断缩小文件尺寸（保留首行 USER_INPUT 以穿透主会话头校验，真正检验 txPos.fileSize/offset 缩小拦截）
                    head_user = tp.read_text(encoding="utf-8").splitlines()[0] + "\n"
                    tp.write_text(head_user + done_row, encoding="utf-8")
                else:
                    # 追加超过 TAIL_READ_BYTES (256KB) 的数据使 window_start > prev_offset 形成未覆盖缺口
                    filler = json.dumps(
                        {"step_index": 15, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "x" * 2048}
                    ) + "\n"
                    with tp.open("a", encoding="utf-8") as fh:
                        for _ in range((transcript_tail.TAIL_READ_BYTES // 2048) + 20):
                            fh.write(filler)
                        fh.write(done_row)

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

                s_end = load_session(conv_id, data_dir=data_dir)
                chk_vals = list((s_end.get("checks") or {}).values())
                self.assertTrue(chk_vals)
                self.assertNotEqual(chk_vals[0]["status"], "passed", f"{mode} 下 checks 绝不得翻绿: {chk_vals}")
                recs = [r for r in (s_end.get("executionReceipts") or []) if r.get("step") == 20]
                self.assertTrue(recs)
                rec = recs[-1]
                self.assertNotEqual(rec["result"]["status"], "passed", f"{mode} 下回执绝不得授信 passed: {rec}")
                self.assertTrue(rec["queryOnly"])
                self.assertFalse(rec["reusable"])
                _assert_four_surfaces_not_certified(data_dir, conv_id)

    def test_reviewer_dispatch_replaced_or_shrunk_or_gap_never_accepted_as_pass(self) -> None:
        sub_id = "sub-m-rev-0001"
        pass_msg = (
            "<SYSTEM_MESSAGE>\n"
            f"[Message] timestamp=2026-12-22T02:00:00Z sender={sub_id} priority=MESSAGE_PRIORITY_HIGH "
            'content={"verdict":"passed","unresolvedCount":0,"issues":[],"checkedFiles":["app.py"]}\n'
            "</SYSTEM_MESSAGE>"
        )
        for mode in ("replaced_inode", "shrunk_file", "uncovered_gap"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-m-rev-{mode}"
                save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_main_transcript(tp, extra_padding_bytes=4096)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 10,
                        "toolCall": {
                            "id": "call-m-rev",
                            "name": "invoke_subagent",
                            "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读核审"},
                        },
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
                        "output": f"Created the following subagent:\n{{\n  \"conversationId\": \"{sub_id}\"\n}}",
                        "toolCall": {
                            "id": "call-m-rev",
                            "name": "invoke_subagent",
                            "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读核审"},
                        },
                    },
                    data_dir=data_dir,
                )

                done_line = json.dumps(
                    {
                        "step_index": 12,
                        "type": "SYSTEM_MESSAGE",
                        "source": "SYSTEM",
                        "status": "DONE",
                        "content": pass_msg,
                    },
                    ensure_ascii=False,
                ) + "\n"
                if mode == "replaced_inode":
                    old_bytes = tp.read_bytes()
                    new_tmp = tp.with_name("tmp_rev.jsonl")
                    new_tmp.write_bytes(old_bytes + done_line.encode("utf-8"))
                    os.replace(new_tmp, tp)
                elif mode == "shrunk_file":
                    head_user = tp.read_text(encoding="utf-8").splitlines()[0] + "\n"
                    tp.write_text(head_user + done_line, encoding="utf-8")
                else:
                    filler = json.dumps(
                        {"step_index": 11, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "y" * 2048}
                    ) + "\n"
                    with tp.open("a", encoding="utf-8") as fh:
                        for _ in range((transcript_tail.TAIL_READ_BYTES // 2048) + 20):
                            fh.write(filler)
                        fh.write(done_line)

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

                s_end = load_session(conv_id, data_dir=data_dir)
                br = blind_review_status(s_end)
                self.assertNotEqual(br.get("status"), "passed", f"{mode} 下盲审绝不得接受 PASS: {br}")
                self.assertFalse(br.get("verified"))
                self.assertFalse(s_end.get("postPlanReviewDone"))
                _assert_four_surfaces_not_certified(data_dir, conv_id)

    def test_intact_controls_both_official_names_and_long_existing_transcript_within_bounds(self) -> None:
        panel_cmd = "npm --prefix ui-src test"
        sub_id = "sub-m-ok-0001"
        pass_msg = (
            "<SYSTEM_MESSAGE>\n"
            f"[Message] timestamp=2026-12-22T02:00:00Z sender={sub_id} priority=MESSAGE_PRIORITY_HIGH "
            'content={"verdict":"passed","unresolvedCount":0,"issues":[],"checkedFiles":["app.py"]}\n'
            "</SYSTEM_MESSAGE>"
        )
        for fname, pad in (
            ("transcript.jsonl", 0),
            ("transcript_full.jsonl", 0),
            ("transcript_full.jsonl", transcript_tail.TAIL_READ_BYTES + 32 * 1024),
        ):
            with self.subTest(fname=fname, pad=pad), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"followup-m-ok-{fname}-{pad}"
                save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _write_main_transcript(tp, extra_padding_bytes=pad)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                # 启动异步命令
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 20,
                        "toolCall": {"id": "call-m-ok-cmd", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "toolCall": {"id": "call-m-ok-cmd", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                # 启动盲审
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 21,
                        "toolCall": {
                            "id": "call-m-ok-rev",
                            "name": "invoke_subagent",
                            "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读核审"},
                        },
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 21,
                        "output": f"Created the following subagent:\n{{\n  \"conversationId\": \"{sub_id}\"\n}}",
                        "toolCall": {
                            "id": "call-m-ok-rev",
                            "name": "invoke_subagent",
                            "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读核审"},
                        },
                    },
                    data_dir=data_dir,
                )

                # 追加完整新记录（落在既有尾窗内，gap=False）
                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            {
                                "step_index": 20,
                                "type": "GENERIC",
                                "source": "MODEL",
                                "status": "DONE",
                                "tool_call_id": "call-m-ok-cmd",
                                "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                    fh.write(
                        json.dumps(
                            {
                                "step_index": 22,
                                "type": "SYSTEM_MESSAGE",
                                "source": "SYSTEM",
                                "status": "DONE",
                                "content": pass_msg,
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
                s_ok = load_session(conv_id, data_dir=data_dir)
                rec_ok = [r for r in s_ok["executionReceipts"] if r.get("step") == 20][-1]
                self.assertEqual(rec_ok["result"], {"status": "passed", "exitCode": 0}, f"健康对照({fname},{pad}) 必须通过: {rec_ok}")
                self.assertFalse(rec_ok["queryOnly"])
                self.assertTrue(rec_ok["reusable"])
                br_ok = blind_review_status(s_ok)
                self.assertEqual(br_ok["status"], "passed", f"健康对照({fname},{pad}) 盲审必须通过: {br_ok}")
                self.assertTrue(br_ok["verified"])
                self.assertTrue(s_ok["postPlanReviewDone"])


if __name__ == "__main__":
    unittest.main()
