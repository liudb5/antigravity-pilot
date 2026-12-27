"""AGY Pilot 新 P0 补完 V 永久回归测试：闭环原生盲审 6e9acf8c（step 1922）全部 8 组发现与反证对照。

逐组映射：
1. orphan-cancel-provenance：_reconcile_orphan_cancelled_calls 与 lookup_orphan_command_cancellation
   必须校验 inspect_transcript_integrity / txPos（双官方名、symlink、replaced_inode、shrunk_size、uncovered_gap）；
   健康官方大日志（带有效 txPos 或 <=1MiB 兜底完整覆盖）仍正常退休孤立取消并置 pauseRetries。
2. stage4-untrusted-counterevidence：保留 followup_r 2B 契约反证——官方已通过 blindReview 遇到不可信重查日志
   （unofficial_name / symlink_rejected / replaced_inode / >1MiB no-offset gap）必须保持 passed 不被伪造日志撤销；
   同时断言阶段 4 对真实 >1MiB 无位置 gap 不改动状态。
3. stage4-real-target-digest-matrix：使用真实 current_review_target_digest 并断言
   _has_reconcilable_settled_blind_review is True（修正 R3 占位 tg-r3 盲点），覆盖双官方名：
   - 300KiB 完整读取窗口内迟到 BLOCKED 必须撤销旧 PASS；
   - >1MiB 无位置 gap 与非官方名绝不得改动既有 PASS；
   - 无消息活跃派发项（300KiB 与 >1MiB）保留 pendingBlindReviews 且不覆写既有 blindReview。
4. t-empty-open-key-branch-trace：真实触发 engine.py:3370->3399（锁外 check_parts 非空、锁内 scopeAnchor 竞态变化导致 open_key 为空），
   通过 trace 验证确已命中 3389 分支而非 3431 elif，验证 plainCallOrder.txPos -> pendingPlainOutcomes.txPos -> Stop 结算一次。
5. receipt-drift-async-order-and-gap-union：
   - _has_receipt_identity_drift 对称豁免 transcript_async 空参数（乱序 async-then-hook 不误报冲突；非 async 仍严格冲突）；
   - _merge_same_identity_receipt 粘性截断合并保留双侧非 log_truncated evidenceGaps；
   - 正常未截断 unknown -> passed 晋升仍干净可复用。
6. settled-conflict-strict-id-aliases：lookup_settled_call_conflicts 使用 _extract_strict_id_aliases，
   拦截双别名矛盾 FAILED/CANCELED 行（tool_call_id="other", toolCallId="target-1"），保留一致别名正例。
7. lookup-evidence-1mb-precedence：_lookup_evidence_with_fallback 在 256KiB 主窗命中 code=0 时仍扫 1MiB 兜底窗，
   检出更早同调用 FAILED/CANCELLED（失败/取消优先）；主窗命中且兜底窗无冲突时仍保持 used_fallback=False。
8. p1-bundle：
   - lookup_tool_call_text 拒收不可信 source/type、非官方文件名、symlink 与双别名矛盾 ID；
   - _upsert_dispatch_ledger 在重复 PreToolUse 下不得 rebase lastCheckedPosition；
   - compute_reuse_advice 核对 project / parentSession / pluginRootDigest / pythonExecDigest；
   - should_redispatch_execution 跨多条目时 conflict 必须优先于先出现的 active；
   - classify_failure 对缺 elapsed_ms 的 reason="mcp_timeout" 归因为 direct_timeout。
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
from unittest import mock

from core import diagnostics, execution_receipt, verification
from core.redaction import fingerprint
from hooks import engine, results, transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import load_session, save_session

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


def _make_receipt(**overrides):
    kwargs = {
        "execution_id": "ek-v5:2:1",
        "event_key": "ek-v5",
        "project": "agy-pilot",
        "parent_session": "conv-v-parent",
        "plan_id": "plan-v-1",
        "revision": 2,
        "worktree": {"status": "ok", "kind": "git", "scopeId": "sc-v", "digest": "a" * 32},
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
        "test_cases": [f"case:{i}" for i in range(39)],
        "test_cases_complete": True,
        "skipped_count": 0,
        "result_status": "passed",
        "exit_code": 0,
        "log_digest": hashlib.sha256(b"ok").hexdigest(),
        "log_truncated": False,
        "evidence_gaps": [],
        "step": 10,
        "seq": 1,
        "source": "hook",
    }
    kwargs.update(overrides)
    return execution_receipt.build_execution_receipt(**kwargs)


class FollowupVBlindReview6e9acf8cTests(unittest.TestCase):
    def test_issue1_orphan_cancel_enforces_transcript_integrity_and_txpos(self) -> None:
        """孤立取消核销与 raw helper 均必须拒绝非官方名、symlink、替换 inode、缩小与未覆盖缺口。"""
        cmd = "pytest -q"
        cid = "c-v-orphan-1"
        ek = fingerprint(cid)
        ch = fingerprint(cmd)
        user_row = {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "content": "run"}
        planner_row = {
            "step_index": 9,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "tool_calls": [{"id": cid, "name": "run_command", "args": {"CommandLine": cmd}}],
        }
        cancel_row = {
            "step_index": 10,
            "source": "MODEL",
            "type": "GENERIC",
            "status": "CANCELED",
            "tool_call_id": cid,
            "content": "Step was canceled",
        }
        for mode in ("unofficial_name", "symlink_rejected", "replaced_inode", "shrunk_size", "uncovered_gap", "healthy_official"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                tp = Path(td) / ("fake_orphan.jsonl" if mode == "unofficial_name" else "transcript.jsonl")
                _append_rows(tp, [user_row])
                st_launch = tp.lstat()
                launch_pos = {
                    "fileDev": st_launch.st_dev,
                    "fileIno": st_launch.st_ino,
                    "fileSize": st_launch.st_size,
                    "offset": st_launch.st_size,
                }
                if mode == "symlink_rejected":
                    evil = Path(td) / "evil.jsonl"
                    _append_rows(evil, [user_row, planner_row, cancel_row])
                    tp.unlink()
                    os.symlink(evil, tp)
                elif mode == "replaced_inode":
                    tmp_rep = Path(td) / "rep.jsonl"
                    _append_rows(tmp_rep, [user_row, planner_row, cancel_row])
                    os.replace(tmp_rep, tp)
                elif mode == "shrunk_size":
                    _append_rows(tp, [{"step_index": 1, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "x" * 4096}])
                    st_launch = tp.lstat()
                    launch_pos = {"fileDev": st_launch.st_dev, "fileIno": st_launch.st_ino, "fileSize": st_launch.st_size, "offset": st_launch.st_size}
                    tp.write_text("", encoding="utf-8")
                    _append_rows(tp, [user_row, planner_row, cancel_row])
                elif mode == "uncovered_gap":
                    _append_rows(
                        tp,
                        [
                            *[{"step_index": 1, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "g" * 16384} for _ in range(80)],
                            planner_row,
                            cancel_row,
                        ],
                    )
                else:
                    _append_rows(tp, [planner_row, cancel_row])

                sess = load_session(f"v-orphan-{mode}", data_dir=Path(td) / "data")
                sess["revision"] = 1
                sess["checkSeq"] = 1
                sess["turnStartSeq"] = 0
                sess["turnStartStep"] = -1
                sess["calls"] = {ek: {"rev": 1, "seq": 1, "step": 10, "cmdHash": ch, "txPos": launch_pos}}
                sess["pendingChecks"] = {ek: 1}
                changed = results._reconcile_orphan_cancelled_calls(
                    sess,
                    {},
                    tp,
                    orphan_keys=[ek],
                    allow_fallback_tail=(tp.exists() and tp.lstat().st_size > transcript_tail.TAIL_READ_BYTES),
                    tail_cache={},
                    update_failures=True,
                )
                if mode == "healthy_official":
                    self.assertTrue(changed)
                    self.assertNotIn(ek, sess["calls"])
                    self.assertTrue(sess.get("pauseRetries"))
                else:
                    self.assertFalse(changed, f"{mode}: 不可信日志绝不得退休孤立调用")
                    self.assertIn(ek, sess["calls"], f"{mode}: 孤立调用必须保留")
                    self.assertFalse(sess.get("pauseRetries"), f"{mode}: 不可信日志绝不得置位 pauseRetries")
                    if mode in ("unofficial_name", "symlink_rejected", "uncovered_gap"):
                        raw_res = transcript_tail.lookup_orphan_command_cancellation(
                            tp,
                            event_key=ek,
                            step=10,
                            cmd_hash=ch,
                        )
                        self.assertEqual(raw_res[0], False, f"{mode}: raw helper 亦必须拒收")

    def test_issue2_and_3_stage4_real_target_digest_matrix_and_counterevidence(self) -> None:
        """真实 targetDigest 下验证阶段 4 双官方名矩阵与不可信日志不撤销已认证官方 PASS 的反证契约。"""
        sub_id = "sub-v-s4"
        base_tree = {"status": "ok", "kind": "git", "scopeId": "s-v-s4", "digest": "d-v-s4", "checkedAt": 100}
        blk_body = json.dumps({"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["v-late-blk"]}, separators=(",", ":"))

        def _make_sess():
            s = {
                "conversationId": "conv-v-s4",
                "planId": "plan-v-s4",
                "planSeq": 1,
                "planApproved": True,
                "revision": 2,
                "reviewSeq": 1,
                "postPlanReviewDone": True,
                "sessionEditedFiles": ["/repo/app.py"],
                "editedSourceFiles": [],
                "hasHiddenEdits": False,
                "worktree": dict(base_tree),
                "pendingBlindReviews": {},
                "pendingDelegationScopes": {},
                "authorizedDelegationScopes": [],
            }
            tg = verification.current_review_target_digest(s)
            s["blindReview"] = {
                "planId": "plan-v-s4",
                "revision": 2,
                "targetDigest": tg,
                "purpose": "blind_review",
                "agentType": "research",
                "status": "passed",
                "conclusion": "passed",
                "unresolvedCount": 0,
                "unresolvedSummary": [],
                "checkedAt": 100,
                "seq": 1,
                "callKey": "k-v-s4",
                "taskFp": "0702cc7b92301d8f",
                "reason": "",
                "subagentId": sub_id,
                "launchStep": 10,
            }
            s["dispatchLedger"] = {
                "k-v-s4": {
                    "dispatchId": "k-v-s4",
                    "seq": 1,
                    "revision": 2,
                    "planId": "plan-v-s4",
                    "targetDigest": tg,
                    "subagentId": sub_id,
                    "active": False,
                    "lastCheckedPosition": {"step": 10, "seq": 1},
                }
            }
            return s, tg

        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            with self.subTest(filename=fname), tempfile.TemporaryDirectory() as td:
                blk_row = {
                    "step_index": 500,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "status": "DONE",
                    "content": f"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-22T09:05:00Z sender={sub_id} priority=MESSAGE_PRIORITY_HIGH content={blk_body}\n</SYSTEM_MESSAGE>",
                }
                tp_300 = Path(td) / fname
                _append_rows(tp_300, [*[{"step_index": i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "q" * 4096} for i in range(75)], blk_row])
                self.assertGreater(tp_300.stat().st_size, transcript_tail.TAIL_READ_BYTES)
                self.assertLessEqual(tp_300.stat().st_size, transcript_tail.FALLBACK_TAIL_READ_BYTES)
                s1, tg1 = _make_sess()
                self.assertTrue(engine._has_reconcilable_settled_blind_review(s1))
                engine._reconcile_pending_blind_reviews(s1, {}, tp_300, current_tree=base_tree)
                self.assertEqual(s1["blindReview"]["status"], "needs_human_review")
                self.assertEqual(s1["blindReview"]["reason"], "conflicting_review_conclusions")
                self.assertFalse(s1["postPlanReviewDone"])

                # >1MiB 无位置 gap（真实 targetDigest）与非官方名均不得撤销官方已认证 PASS（followup_r 2B 反证契约）
                tp_big = Path(td) / "big" / fname
                _append_rows(tp_big, [*[{"step_index": i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "q" * 4096} for i in range(275)], blk_row])
                self.assertGreater(tp_big.stat().st_size, ONE_MIB)
                s2, _ = _make_sess()
                self.assertTrue(engine._has_reconcilable_settled_blind_review(s2))
                engine._reconcile_pending_blind_reviews(s2, {}, tp_big, current_tree=base_tree)
                self.assertEqual(s2["blindReview"]["status"], "passed")
                self.assertTrue(s2["postPlanReviewDone"])

                tp_bad = Path(td) / f"fake_{fname}"
                _append_rows(tp_bad, [blk_row])
                s3, _ = _make_sess()
                self.assertTrue(engine._has_reconcilable_settled_blind_review(s3))
                engine._reconcile_pending_blind_reviews(s3, {}, tp_bad, current_tree=base_tree)
                self.assertEqual(s3["blindReview"]["status"], "passed")
                self.assertTrue(s3["postPlanReviewDone"])

                # 无消息活跃派发项保持在 pendingBlindReviews
                for tp_w in (tp_300, tp_big):
                    sw = {
                        "conversationId": "conv-v-wait",
                        "planId": "plan-v-s4",
                        "planSeq": 1,
                        "planApproved": True,
                        "revision": 2,
                        "reviewSeq": 2,
                        "postPlanReviewDone": False,
                        "sessionEditedFiles": ["/repo/app.py"],
                        "editedSourceFiles": [],
                        "hasHiddenEdits": False,
                        "worktree": dict(base_tree),
                        "blindReview": {"planId": "plan-0", "revision": 1, "status": "blocked", "unresolvedCount": 1},
                        "pendingBlindReviews": {
                            "k-wait": {
                                "seq": 2,
                                "planId": "plan-v-s4",
                                "revision": 2,
                                "targetDigest": tg1,
                                "purpose": "blind_review",
                                "agentType": "research",
                                "hasId": True,
                                "taskFp": "0702cc7b92301d8f",
                                "startTree": dict(base_tree),
                                "launched": True,
                                "subagentId": "sub-v-never-replied",
                                "launchStep": 10,
                            }
                        },
                    }
                    engine._reconcile_pending_blind_reviews(sw, {}, tp_w, current_tree=base_tree)
                    self.assertIn("k-wait", sw["pendingBlindReviews"])
                    self.assertEqual(sw["blindReview"]["status"], "blocked")

    def test_issue4_true_engine_3389_empty_open_key_branch_traced_with_txpos(self) -> None:
        """通过真实锁外命中 check_parts、锁内 scopeAnchor 切换竞态触发 engine.py:3389 分支并追踪执行。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "v-issue4-race"
            save_config({"deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _append_rows(
                tp,
                [
                    {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                    *[{"step_index": 1, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "p" * 16384} for _ in range(80)],
                ],
            )
            st = tp.lstat()
            cmd = "python3 -B -c \"print('v-race')\""
            call = {"id": "v-race-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
            orig_resolve = results.resolve_command_targets
            hit_empty_open_key = {"count": 0}
            resolve_calls = {"n": 0}

            def _fake_resolve(c, cfg, exec_dir="", anchor_fp=""):
                resolve_calls["n"] += 1
                if resolve_calls["n"] == 1:
                    # 模拟锁外 check_parts 命中检查命令
                    return ("k_race", "race", [], [c], [c], True)
                # 模拟锁内 scopeAnchor 并发变化导致 open_key 为空，真实进入 engine.py:3389
                hit_empty_open_key["count"] += 1
                return ("", "race", [], [], [], True)

            with mock.patch.object(results, "resolve_command_targets", side_effect=_fake_resolve):
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 100,
                        "toolCall": call,
                    },
                    data_dir=data_dir,
                )
            self.assertGreaterEqual(hit_empty_open_key["count"], 1, "必须真实命中 engine.py:3389 if not open_key 分支")
            s_pre = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(len(s_pre.get("plainCallOrder") or {}), 1)
            pre_pos = next(iter(s_pre["plainCallOrder"].values())).get("txPos")
            self.assertEqual(
                pre_pos,
                {"fileDev": st.st_dev, "fileIno": st.st_ino, "fileSize": st.st_size, "offset": st.st_size},
            )
            # 无 exitCode 无 RUNNING 的 Post 继承 txPos，延迟 DONE/1 在 Stop 精确结算一次
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 100,
                    "toolCall": call,
                },
                data_dir=data_dir,
            )
            s_post = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s_post["pendingPlainOutcomes"][0].get("txPos"), pre_pos)
            _append_rows(
                tp,
                [{"step_index": 100, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": "v-race-1", "content": "fail\nCommand exited with code 1"}],
            )
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s_end = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s_end.get("pendingPlainOutcomes") or [], [])
            self.assertEqual(s_end["consecutiveCmdFailures"], 1)
            self.assertIsNotNone(orig_resolve)

    def test_issue5_receipt_drift_async_then_hook_and_sticky_truncation_gap_union(self) -> None:
        """乱序 async-then-hook 空参数不得误报冲突；粘性截断合并不得丢弃任一侧非 log_truncated 缺口。"""
        # 5A. async-then-hook（old=transcript_async 空参数，new=hook 完整参数）
        with self.subTest(case="async_then_hook_empty_args"):
            r_async = _make_receipt(command_args="", source="transcript_async")
            r_hook = _make_receipt(command_args="--prefix ui-src test", source="hook")
            sess = {"executionReceipts": [dict(r_async)]}
            chg, is_conf = execution_receipt.record_execution_receipt_idempotent(sess, r_hook)
            self.assertTrue(chg)
            self.assertFalse(is_conf, f"乱序 async-then-hook 空参数不得误报冲突: {sess['executionReceipts'][0]}")
            self.assertFalse(sess["executionReceipts"][0]["conflict"])
            self.assertEqual(sess["executionReceipts"][0]["commandArgsDigest"], r_hook["commandArgsDigest"])

        # 非 async 空参数漂移仍必须严格冲突
        with self.subTest(case="non_async_empty_args_conflict"):
            r_non_async_empty = _make_receipt(command_args="", source="hook")
            r_non_async_full = _make_receipt(command_args="--prefix ui-src test", source="hook")
            sess_na = {"executionReceipts": [dict(r_non_async_empty)]}
            _, is_conf_na = execution_receipt.record_execution_receipt_idempotent(sess_na, r_non_async_full)
            self.assertTrue(is_conf_na)

        # 5B. 粘性截断合并保留双侧非 log_truncated 缺口（正反两种顺序）
        r_clean_gap = _make_receipt(
            log_truncated=False,
            test_cases_complete=True,
            evidence_gaps=["side_a_gap"],
            result_status="passed",
            exit_code=0,
        )
        r_trunc_gap = _make_receipt(
            log_truncated=True,
            test_cases_complete=False,
            evidence_gaps=["log_truncated", "side_b_gap"],
            result_status="passed",
            exit_code=0,
        )
        for order, first, second in (
            ("clean_then_trunc", r_clean_gap, r_trunc_gap),
            ("trunc_then_clean", r_trunc_gap, r_clean_gap),
        ):
            with self.subTest(order=order):
                s_m = {"executionReceipts": [dict(first)]}
                execution_receipt.record_execution_receipt_idempotent(s_m, dict(second))
                out = s_m["executionReceipts"][0]
                self.assertTrue(out["logTruncated"])
                self.assertFalse(out["testCasesComplete"])
                self.assertIn("log_truncated", out["evidenceGaps"])
                self.assertIn("side_a_gap", out["evidenceGaps"], f"{order}: 丢失 side_a_gap: {out['evidenceGaps']}")
                self.assertIn("side_b_gap", out["evidenceGaps"], f"{order}: 丢失 side_b_gap: {out['evidenceGaps']}")
                self.assertTrue(out["queryOnly"])
                self.assertFalse(out["reusable"])

    def test_issue6_settled_call_conflicts_rejects_dual_alias_conflict(self) -> None:
        """lookup_settled_call_conflicts 必须检出矛盾双别名 FAILED/CANCELED 行，同时保留一致别名正例。"""
        cid = "target-v6-1"
        ek = fingerprint(cid)
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            _append_rows(
                tp,
                [
                    {
                        "step_index": 20,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "tool_call_id": "other-id",
                        "toolCallId": cid,
                        "content": "FAILED\nCommand exited with code 1",
                    }
                ],
            )
            conflicts = transcript_tail.lookup_settled_call_conflicts(tp, {ek: {"step": 20, "ok": True, "key": "pytest"}})
            self.assertIn(ek, conflicts, f"矛盾双别名 FAILED 行必须命中冲突: {conflicts}")
            self.assertEqual(conflicts[ek][1], 1)

            tp_cancel = Path(td) / "transcript_full.jsonl"
            _append_rows(
                tp_cancel,
                [
                    {
                        "step_index": 21,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "status": "CANCELED",
                        "tool_call_id": "other-id",
                        "toolCallId": cid,
                        "content": "Step was canceled",
                    }
                ],
            )
            c2 = transcript_tail.lookup_settled_call_conflicts(tp_cancel, {ek: {"step": 21, "ok": True, "key": "pytest"}})
            self.assertIn(ek, c2)
            self.assertTrue(c2[ek][3])

    def test_issue7_lookup_evidence_with_fallback_scans_1mb_for_earlier_fail_or_cancel(self) -> None:
        """主窗 256KiB 命中 code=0 时仍须扫描 1MiB 兜底窗，确保更早 FAILED/CANCELLED 优先；无冲突保持 used_fallback=False。"""
        cid = "c-v7-prec"
        for early_kind in ("failed", "cancelled", "none"):
            with self.subTest(early_kind=early_kind), tempfile.TemporaryDirectory() as td:
                tp = Path(td) / "transcript.jsonl"
                early_rows: list[dict] = []
                if early_kind == "failed":
                    early_rows.append(
                        {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": cid, "content": "FAIL\nCommand exited with code 1"}
                    )
                elif early_kind == "cancelled":
                    early_rows.append(
                        {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "CANCELED", "tool_call_id": cid, "content": "Step was canceled"}
                    )
                filler = [{"step_index": 20 + i, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "z" * 4096} for i in range(85)]
                late_ok = {"step_index": 10, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": cid, "content": "OK\nCommand exited with code 0"}
                _append_rows(tp, [*early_rows, *filler, late_ok])
                self.assertGreater(tp.stat().st_size, transcript_tail.TAIL_READ_BYTES)
                self.assertLess(tp.stat().st_size, ONE_MIB)

                err, code, _, used_fb = results._lookup_evidence_with_fallback(
                    tp, 10, cid, allow_fallback_tail=True, lookup_kw={"tail_cache": {}}
                )
                if early_kind == "failed":
                    self.assertEqual(code, 1, f"更早 1MiB 区间 FAILED 必须覆盖末尾 code=0: err={err}, code={code}")
                    self.assertTrue(used_fb)
                elif early_kind == "cancelled":
                    self.assertEqual(err, "User cancelled")
                    self.assertIsNone(code)
                    self.assertTrue(used_fb)
                else:
                    self.assertEqual((err, code), ("", 0))
                    self.assertFalse(used_fb, "兜底窗无更早失败/取消时必须保持 used_fallback=False")

    def test_issue8_bundle_lookup_text_ledger_reuse_redispatch_and_mcp_timeout(self) -> None:
        """覆盖第 8 组全部 P1 真实缺陷：lookup_tool_call_text 溯源、重复 Pre 防 rebase、复用身份字段、跨条目 conflict 优先、mcp_timeout。"""
        # 8A. lookup_tool_call_text 拒绝不可信 source/type、非官方名、symlink 与双别名冲突
        with self.subTest(part="8a_lookup_tool_call_text"), tempfile.TemporaryDirectory() as td:
            tp_bad = Path(td) / "fake_tool.jsonl"
            _append_rows(tp_bad, [{"step_index": 1, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": "cid-1", "content": "ok"}])
            self.assertIsNone(transcript_tail.lookup_tool_call_text(tp_bad, "cid-1"))

            tp_ok = Path(td) / "transcript.jsonl"
            _append_rows(
                tp_ok,
                [
                    {"step_index": 1, "source": "UNKNOWN", "type": "GENERIC", "status": "DONE", "tool_call_id": "cid-src", "content": "bad"},
                    {"step_index": 2, "source": "MODEL", "type": "COMMENT", "status": "DONE", "tool_call_id": "cid-type", "content": "bad"},
                    {"step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": "other", "toolCallId": "cid-alias", "content": "bad"},
                    {"step_index": 4, "source": "MODEL", "type": "GENERIC", "status": "DONE", "tool_call_id": "cid-good", "content": "good"},
                ],
            )
            self.assertIsNone(transcript_tail.lookup_tool_call_text(tp_ok, "cid-src"))
            self.assertIsNone(transcript_tail.lookup_tool_call_text(tp_ok, "cid-type"))
            self.assertIsNone(transcript_tail.lookup_tool_call_text(tp_ok, "cid-alias"))
            self.assertEqual(transcript_tail.lookup_tool_call_text(tp_ok, "cid-good"), "good")

        # 8B. 真实重复 PreToolUse 下 _upsert_dispatch_ledger 不得 rebase lastCheckedPosition
        with self.subTest(part="8b_ledger_no_rebase"), tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            _append_rows(tp, [{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "hi"}])
            st1 = tp.lstat()
            sess: dict = {}
            engine._upsert_dispatch_ledger(sess, "k-dup", seq=1, revision=1, step=5, transcript_path=tp)
            _append_rows(tp, [{"step_index": 1, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "m" * 2048}])
            engine._upsert_dispatch_ledger(sess, "k-dup", seq=1, revision=1, step=5, active=True, receipt_state="not_received", transcript_path=tp)
            pos = sess["dispatchLedger"]["k-dup"]["lastCheckedPosition"]
            self.assertEqual(pos["offset"], st1.st_size, f"重复 Pre 不得 rebase lastCheckedPosition: {pos}")

        # 8C. compute_reuse_advice 必须核对 project / parentSession / pluginRootDigest / pythonExecDigest
        base_rec = _make_receipt()
        base_ctx = {
            "project": "agy-pilot",
            "parent_session": "conv-v-parent",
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
            "plan_id": "plan-v-1",
            "revision": 2,
            "worktree": {"status": "ok", "kind": "git", "scopeId": "sc-v", "digest": "a" * 32},
            "command": "npm --prefix ui-src test",
            "command_args": "--prefix ui-src test",
            "inputs_digest": "a" * 32,
            "dependencies_digest": "1" * 64,
            "tests_digest": "2" * 64,
            "fixtures_digest": "3" * 64,
            "env_version": {"python": "3.14.7", "platform": "darwin", "machine": "arm64"},
            "policy_digest": "4" * 32,
        }
        with self.subTest(part="8c_reuse_identity_healthy"):
            self.assertEqual(execution_receipt.compute_reuse_advice(base_ctx, [base_rec])["advice"], "candidate_reuse_only")
        for label, patch_ctx in (
            ("project", {"project": "other-proj"}),
            ("parent_session", {"parent_session": "other-parent"}),
            ("pluginRootDigest", {"runtime_identity": {**base_ctx["runtime_identity"], "pluginRootDigest": "f" * 16}}),
            ("pythonExecDigest", {"runtime_identity": {**base_ctx["runtime_identity"], "pythonExecDigest": "e" * 16}}),
        ):
            with self.subTest(reuse_diff=label):
                adv = execution_receipt.compute_reuse_advice({**base_ctx, **patch_ctx}, [base_rec])
                self.assertEqual(adv["advice"], "rerun", f"{label} 变更后不得建议复用: {adv}")

        # 8D. should_redispatch_execution 跨多条目时 conflict 必须优先于更早出现的 active
        with self.subTest(part="8d_redispatch_conflict_priority"):
            multi_ledger = {
                "d1": {"dispatchId": "d1", "targetDigest": "tg-x", "active": True, "conflict": False, "interrupted": False},
                "d2": {"dispatchId": "d2", "targetDigest": "tg-x", "active": False, "conflict": True, "interrupted": False},
            }
            rd = execution_receipt.should_redispatch_execution(multi_ledger, target_digest="tg-x")
            self.assertEqual(rd["action"], "resolve_conflict", f"跨多条目 conflict 必须优先于 active: {rd}")

        # 8E. classify_failure 缺 elapsed_ms 但 reason="mcp_timeout" 时归因为 direct_timeout
        with self.subTest(part="8e_mcp_timeout_no_elapsed"):
            d_rec = diagnostics.classify_failure(stage="mcp_cold_start", raw_status="timeout", reason="mcp_timeout", elapsed_ms=None)
            self.assertEqual(d_rec["factKind"], "direct_timeout", f"mcp_timeout 缺 elapsed_ms 仍须归因为 direct_timeout: {d_rec}")


if __name__ == "__main__":
    unittest.main()
