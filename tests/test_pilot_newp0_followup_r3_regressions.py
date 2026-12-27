"""AGY Pilot 新 P0 补完 R3 永久回归测试：真实 used_fallback / 实际读取字节数边界、无消息保护与阶段 3/4 严格位置校验。"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from core import verification
from hooks import engine, transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import blind_review_status, load_session, save_session

ONE_MIB = 1024 * 1024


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
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _append_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


class FollowupR3ActualFallbackAndPositionTests(unittest.TestCase):
    def test_r3_actual_used_fallback_full_cover_resolves_check_but_keeps_receipt_query_only(self) -> None:
        """结果被挤出 256KiB 主窗而真正触发 1MiB 兜底且完整覆盖（<=1MiB）时，检查可结算通过但回执正文仍截断 queryOnly。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "r3-fallback-cover"
            save_config({"deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _append_rows(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "R3"}])
            process_hook_event(
                {"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "R3"},
                data_dir=data_dir,
            )
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            process_hook_event(
                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 1, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}},
                data_dir=data_dir,
            )
            process_hook_event(
                {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "c_r3", "name": "run_command", "args": {"CommandLine": "pytest -q", "Cwd": str(repo)}}},
                data_dir=data_dir,
            )
            process_hook_event(
                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "status": "RUNNING", "toolCall": {"id": "c_r3", "name": "run_command", "args": {"CommandLine": "pytest -q", "Cwd": str(repo)}}},
                data_dir=data_dir,
            )
            # 先写结果再追加约 340KiB 日志把它挤出 256KiB 主窗，触发真实 used_fallback=True
            _append_rows(
                tp,
                [
                    {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": "c_r3", "content": "Command exited with code 0.\n"},
                    *[{"step_index": 20 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "x" * 4096} for i in range(85)],
                ],
            )
            self.assertGreater(tp.stat().st_size, transcript_tail.TAIL_READ_BYTES)
            self.assertLess(tp.stat().st_size, ONE_MIB)
            stop = process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
                data_dir=data_dir,
            )
            s_end = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(stop, {})
            self.assertEqual(next(iter(s_end["checks"].values()))["status"], "passed")
            recs = [r for r in (s_end.get("executionReceipts") or []) if r.get("step") == 10]
            self.assertTrue(recs)
            self.assertTrue(recs[-1]["queryOnly"], "256KiB 回执证据正文未全覆盖时必须保持 queryOnly=True")
            self.assertFalse(recs[-1]["reusable"])

    def test_r3_primary_window_hit_without_fallback_rejects_uncovered_gap_even_with_txpos(self) -> None:
        """结果落在末尾 256KiB（used_fallback=False）且存在未读前序字节时，即使带启动 txPos 且总文件 <=1MiB 仍须拦截。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "r3-no-fallback-gap"
            save_config({"deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _append_rows(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "R3"}])
            process_hook_event(
                {"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "R3"},
                data_dir=data_dir,
            )
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            process_hook_event(
                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 1, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}},
                data_dir=data_dir,
            )
            process_hook_event(
                {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "c_gap", "name": "run_command", "args": {"CommandLine": "pytest -q", "Cwd": str(repo)}}},
                data_dir=data_dir,
            )
            process_hook_event(
                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "status": "RUNNING", "toolCall": {"id": "c_gap", "name": "run_command", "args": {"CommandLine": "pytest -q", "Cwd": str(repo)}}},
                data_dir=data_dir,
            )
            # 先写填充再写结果（结果命中 256KiB 主窗 -> used_fallback=False）
            _append_rows(
                tp,
                [
                    *[{"step_index": 15, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "p" * 4096} for i in range(75)],
                    {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": "c_gap", "content": "Command exited with code 0.\n"},
                ],
            )
            self.assertGreater(tp.stat().st_size, transcript_tail.TAIL_READ_BYTES)
            self.assertLess(tp.stat().st_size, ONE_MIB)
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
                data_dir=data_dir,
            )
            s_end = load_session(conv_id, data_dir=data_dir)
            self.assertNotEqual(next(iter(s_end["checks"].values()))["status"], "passed")

    def test_r3_stage3_blind_review_270kb_accepts_only_with_real_recorded_position(self) -> None:
        """270KiB 官方日志中阶段 3 盲审：带真实启动位置（<=1MiB 完整覆盖）可通过；缺失位置必须保持 transcript_window_gap。"""
        child_id = "sub-r3-br-270k"
        base_tree = {"status": "ok", "kind": "git", "scopeId": "s-r3", "digest": "d-r3", "checkedAt": 100}
        pass_body = json.dumps({"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]}, separators=(",", ":"))
        msg_row = {
            "step_index": 200,
            "source": "SYSTEM",
            "type": "SYSTEM_MESSAGE",
            "status": "DONE",
            "content": f"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-22T07:00:00Z sender={child_id} priority=MESSAGE_PRIORITY_HIGH content={pass_body}\n</SYSTEM_MESSAGE>",
        }
        filler_rows = [
            {"step_index": 100 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "p" * 27000}
            for i in range(10)
        ]

        def _make_sess() -> dict:
            s = {
                "conversationId": "conv-r3-br",
                "planId": "plan-1-r3",
                "planSeq": 1,
                "planApproved": True,
                "revision": 2,
                "reviewSeq": 1,
                "postPlanReviewDone": False,
                "sessionEditedFiles": ["/repo/app.py"],
                "editedSourceFiles": [],
                "hasHiddenEdits": False,
                "worktree": dict(base_tree),
                "pendingDelegationScopes": {},
                "authorizedDelegationScopes": [],
                "pendingBlindReviews": {
                    "k1": {
                        "seq": 1,
                        "planId": "plan-1-r3",
                        "revision": 2,
                        "targetDigest": "",
                        "purpose": "blind_review",
                        "agentType": "research",
                        "hasId": True,
                        "taskFp": "0702cc7b92301d8f",
                        "startTree": dict(base_tree),
                        "launched": True,
                        "subagentId": child_id,
                        "launchStep": 10,
                    }
                },
            }
            s["pendingBlindReviews"]["k1"]["targetDigest"] = verification.current_review_target_digest(s)
            return s

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            _append_rows(tp, filler_rows)
            st = os.lstat(tp)
            _append_rows(tp, [msg_row])

            # 有真实记录位置 -> 可通过
            s_ok = _make_sess()
            s_ok["dispatchLedger"] = {
                "k1": {
                    "dispatchId": "k1",
                    "seq": 1,
                    "revision": 2,
                    "planId": "plan-1-r3",
                    "targetDigest": s_ok["pendingBlindReviews"]["k1"]["targetDigest"],
                    "subagentId": child_id,
                    "active": True,
                    "lastCheckedPosition": {"step": 10, "seq": 1, "fileDev": st.st_dev, "fileIno": st.st_ino, "fileSize": st.st_size, "offset": st.st_size},
                }
            }
            engine._reconcile_pending_blind_reviews(s_ok, {}, tp, current_tree=s_ok["worktree"])
            self.assertEqual(s_ok["blindReview"]["status"], "passed")
            self.assertTrue(s_ok["postPlanReviewDone"])

            # 缺失记录位置 -> 必须保持 transcript_window_gap
            s_gap = _make_sess()
            engine._reconcile_pending_blind_reviews(s_gap, {}, tp, current_tree=s_gap["worktree"])
            self.assertEqual(blind_review_status(s_gap)["reason"], "transcript_window_gap")
            self.assertFalse(s_gap["postPlanReviewDone"])

    def test_r3_stage4_missing_offset_over_256kb_stays_rejected_and_active_without_msg_preserved(self) -> None:
        """阶段 4 缺失 offset 且 >256KiB 严守拒绝撤销；阶段 1 无消息官方大日志不得清除活跃盲审。"""
        child_id = "sub-r3-s4"
        base_tree = {"status": "ok", "kind": "git", "scopeId": "s-r3-4", "digest": "d-r3-4", "checkedAt": 100}
        blk_body = json.dumps({"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["x"]}, separators=(",", ":"))
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            _append_rows(
                tp,
                [
                    *[{"step_index": i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "q" * 4096} for i in range(75)],
                    {
                        "step_index": 200,
                        "source": "SYSTEM",
                        "type": "SYSTEM_MESSAGE",
                        "status": "DONE",
                        "content": f"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-22T07:00:00Z sender={child_id} priority=MESSAGE_PRIORITY_HIGH content={blk_body}\n</SYSTEM_MESSAGE>",
                    },
                ],
            )
            sess = {
                "conversationId": "conv-r3-s4",
                "planId": "plan-1-r3",
                "planSeq": 1,
                "planApproved": True,
                "revision": 2,
                "reviewSeq": 1,
                "postPlanReviewDone": True,
                "worktree": dict(base_tree),
                "pendingBlindReviews": {},
                "blindReview": {
                    "planId": "plan-1-r3",
                    "revision": 2,
                    "targetDigest": "tg-r3",
                    "purpose": "blind_review",
                    "agentType": "research",
                    "status": "passed",
                    "conclusion": "passed",
                    "unresolvedCount": 0,
                    "unresolvedSummary": [],
                    "checkedAt": 100,
                    "seq": 1,
                    "callKey": "k-s4",
                    "taskFp": "0702cc7b92301d8f",
                    "reason": "",
                    "subagentId": child_id,
                    "launchStep": 10,
                },
                "dispatchLedger": {
                    "k-s4": {
                        "dispatchId": "k-s4",
                        "seq": 1,
                        "revision": 2,
                        "planId": "plan-1-r3",
                        "targetDigest": "tg-r3",
                        "subagentId": child_id,
                        "active": False,
                        "lastCheckedPosition": {"step": 10, "seq": 1},
                    }
                },
            }
            # 缺失 offset 且 >256KiB 时，阶段 4 不得放宽到 1MiB 去读出 BLOCKED 改判既有官方 passed
            engine._reconcile_pending_blind_reviews(sess, {}, tp, current_tree=base_tree)
            self.assertEqual(sess["blindReview"]["status"], "passed")
            self.assertTrue(sess["postPlanReviewDone"])

            # 阶段 1 无消息活跃等待项（官方 >256KiB 大日志，无任何回执）必须保持活跃不得清除
            s_wait = {
                "conversationId": "conv-r3-wait",
                "planId": "plan-1-r3",
                "planSeq": 1,
                "planApproved": True,
                "revision": 2,
                "reviewSeq": 2,
                "postPlanReviewDone": False,
                "worktree": dict(base_tree),
                "blindReview": {"planId": "plan-0", "revision": 1, "status": "blocked", "unresolvedCount": 1},
                "pendingBlindReviews": {
                    "k-wait": {
                        "seq": 2,
                        "planId": "plan-1-r3",
                        "revision": 2,
                        "targetDigest": "tg-wait",
                        "purpose": "blind_review",
                        "agentType": "research",
                        "hasId": True,
                        "taskFp": "0702cc7b92301d8f",
                        "startTree": dict(base_tree),
                        "launched": True,
                        "subagentId": "sub-r3-never-replied",
                        "launchStep": 10,
                    }
                },
            }
            engine._reconcile_pending_blind_reviews(s_wait, {}, tp, current_tree=base_tree)
            self.assertIn("k-wait", s_wait["pendingBlindReviews"])
            self.assertEqual(s_wait["blindReview"]["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
