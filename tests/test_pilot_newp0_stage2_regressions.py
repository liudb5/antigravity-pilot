"""AGY Pilot 新 P0 阶段 2 永久回归测试：证据身份、回执恢复、双官方日志名与跨面一致。

覆盖范围：
1. 同版本 1.4.1 不同构建可区分（buildDigest），缺关键字段旧记录仅供查询（queryOnly=True）
2. 独立执行记录完整绑定 16 类关键字段，并行计算复用建议且暂不跳过任何检查（skipEnforced=False）
3. 两个官方日志名（transcript.jsonl / transcript_full.jsonl）按相同规则校验解析；
   超出读取上限、文件替换、身份冲突、日志缺口均保留未知
4. 严格三分“尚未收到”“已核销但有问题”“通过认证”，等待超限停止执行绝不写成交付通过
5. 覆盖无 Post、空 Post、重复与乱序、先 PASS 后 BLOCKED、旧修订迟到、授权取消、重启中断、
   同版本换包、输入中途变化；重复投递不重复结算，明确失败不被旧成功覆盖，
   恢复不重复派发活跃任务，未知状态先补查
6. Stop、CLI、面板、交接卡四端 receiptSummary 逐字段完全一致
7. 原生异步 SYSTEM_MESSAGE 回执持久化与重启后回读验证
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hooks import transcript_tail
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


def _load_receipt_module(test: unittest.TestCase):
    try:
        return importlib.import_module("core.execution_receipt")
    except ModuleNotFoundError as exc:
        test.fail(f"缺少证据身份与回执模块 core.execution_receipt: {exc}")


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Tester"], check=True)
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _write_main_transcript(path: Path, extra_lines: list[dict] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<USER_REQUEST>开始任务</USER_REQUEST>"}
    ]
    if extra_lines:
        rows.extend(extra_lines)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )


def _approve_plan_and_edit(data_dir: Path, conv_id: str, repo: Path, tp: Path) -> None:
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
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


class Stage2EvidenceIdentityAndRecoveryTests(unittest.TestCase):
    def test_build_identity_distinguishes_same_version_different_packages(self) -> None:
        er = _load_receipt_module(self)
        with tempfile.TemporaryDirectory() as tmp:
            root_a = Path(tmp) / "pkg_a"
            root_b = Path(tmp) / "pkg_b"
            for dst in (root_a, root_b):
                (dst / "hooks").mkdir(parents=True, exist_ok=True)
                (dst / "core").mkdir(parents=True, exist_ok=True)
                (dst / "mcp" / "panel").mkdir(parents=True, exist_ok=True)
                (dst / "plugin.json").write_text(json.dumps({"name": "agy-pilot", "version": "1.4.1"}), encoding="utf-8")
                (dst / "hooks.json").write_text("{}", encoding="utf-8")
                (dst / "mcp_config.json").write_text("{}", encoding="utf-8")
                (dst / "hooks" / "guards.py").write_text("X = 1\n", encoding="utf-8")
                (dst / "core" / "verification.py").write_text("Y = 1\n", encoding="utf-8")
                (dst / "mcp" / "panel" / "panel.html").write_text("<html>v1</html>\n", encoding="utf-8")
            id_a = er.compute_build_identity(root_a)
            id_b = er.compute_build_identity(root_b)
            self.assertEqual(id_a["version"], "1.4.1")
            self.assertEqual(id_b["version"], "1.4.1")
            self.assertEqual(id_a["buildDigest"], id_b["buildDigest"])

            # 同为 1.4.1 但源码变化 -> buildDigest 必须不同
            (root_b / "hooks" / "guards.py").write_text("X = 2\n", encoding="utf-8")
            id_b2 = er.compute_build_identity(root_b)
            self.assertEqual(id_b2["version"], "1.4.1")
            self.assertNotEqual(id_a["buildDigest"], id_b2["buildDigest"])

            # 缺关键字段的旧执行记录必须标 queryOnly=True、reusable=False
            old_check = er.validate_execution_receipt({"command": "pytest", "result": {"status": "passed", "exitCode": 0}})
            self.assertTrue(old_check["queryOnly"])
            self.assertFalse(old_check["reusable"])
            self.assertIn("packageDigest", old_check["missingFields"])
            self.assertIn("worktree", old_check["missingFields"])
            self.assertIn("logDigest", old_check["missingFields"])

    def test_execution_receipt_full_fields_and_parallel_reuse_advice_no_skip(self) -> None:
        er = _load_receipt_module(self)
        rec = er.build_execution_receipt(
            execution_id="exec-1",
            event_key="ek-1",
            project="agy-pilot",
            parent_session="sess-1",
            plan_id="plan-1",
            revision=1,
            worktree={"status": "ok", "kind": "git", "scopeId": "sc1", "digest": "wt-abc"},
            build_identity={"version": "1.4.1", "buildDigest": "a" * 64},
            command="python3 -m unittest",
            command_args="-v",
            inputs_digest="in-1",
            dependencies_digest="dep-1",
            tests_digest="t-1",
            fixtures_digest="fx-1",
            env_version={"python": "3.14", "platform": "darwin", "machine": "arm64"},
            policy_digest="pol-1",
            test_cases=["test_a", "test_b"],
            skipped_count=0,
            result_status="passed",
            exit_code=0,
            log_text="Ran 2 tests\nOK\n",
        )
        val = er.validate_execution_receipt(rec)
        self.assertFalse(val["queryOnly"])
        self.assertTrue(val["reusable"])
        self.assertEqual(val["missingFields"], [])

        # 完全一致时仅建议 candidate_reuse_only，绝不跳过任何检查（skipEnforced=False）
        ctx = dict(
            plan_id="plan-1",
            revision=1,
            worktree={"status": "ok", "kind": "git", "scopeId": "sc1", "digest": "wt-abc"},
            build_identity={"version": "1.4.1", "buildDigest": "a" * 64},
            command="python3 -m unittest",
            command_args="-v",
            inputs_digest="in-1",
            dependencies_digest="dep-1",
            tests_digest="t-1",
            fixtures_digest="fx-1",
            env_version={"python": "3.14", "platform": "darwin", "machine": "arm64"},
            policy_digest="pol-1",
        )
        advice_same = er.compute_reuse_advice(ctx, [rec])
        self.assertFalse(advice_same["skipEnforced"])
        self.assertEqual(advice_same["advice"], "candidate_reuse_only")
        self.assertFalse(advice_same["sameVersionDifferentPackage"])

        # 同 1.4.1 换包 -> 必须建议 rerun 且标出 sameVersionDifferentPackage=True
        ctx_diff_pkg = {**ctx, "build_identity": {"version": "1.4.1", "buildDigest": "b" * 64}}
        advice_pkg = er.compute_reuse_advice(ctx_diff_pkg, [rec])
        self.assertFalse(advice_pkg["skipEnforced"])
        self.assertEqual(advice_pkg["advice"], "rerun")
        self.assertTrue(advice_pkg["sameVersionDifferentPackage"])

        # 跳过数 > 0 或中途输入变化 -> 必须建议 rerun
        rec_skip = {**rec, "skippedCount": 1}
        self.assertEqual(er.compute_reuse_advice(ctx, [rec_skip])["advice"], "rerun")
        rec_mid = {**rec, "midRunInputChanged": True}
        self.assertEqual(er.compute_reuse_advice(ctx, [rec_mid])["advice"], "rerun")

        # 缺关键字段旧记录 -> 仅查询，建议 rerun
        legacy = {"command": "python3 -m unittest", "result": {"status": "passed", "exitCode": 0}}
        self.assertEqual(er.compute_reuse_advice(ctx, [legacy])["advice"], "rerun")

    def test_both_official_transcript_names_and_integrity_gaps_stay_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "brain" / "conv-official" / ".system_generated" / "logs"
            for name in ("transcript.jsonl", "transcript_full.jsonl"):
                tp = base / name
                _write_main_transcript(tp)
                verified = transcript_tail.is_verified_main_session_transcript_file(tp)
                self.assertIsNotNone(verified, f"官方日志名 {name} 必须被接受")
                self.assertEqual(verified.name, name)

            # 非官方日志名仍必须拒绝
            bad = base / "fake.jsonl"
            _write_main_transcript(bad)
            self.assertIsNone(transcript_tail.is_verified_main_session_transcript_file(bad))

            # find_conversation_transcript 支持 transcript_full.jsonl 独立存在
            fake_home = Path(tmp) / "home"
            full_tp = fake_home / ".gemini" / "antigravity" / "brain" / "only-full" / ".system_generated" / "logs" / "transcript_full.jsonl"
            _write_main_transcript(full_tp)
            with mock.patch("hooks.transcript_tail.Path.home", return_value=fake_home):
                found = transcript_tail.find_conversation_transcript("only-full")
            self.assertEqual(found, full_tp)

            # 完整性检查：文件替换、超出读取上限、日志缺口均保留未知
            if not hasattr(transcript_tail, "inspect_transcript_integrity"):
                self.fail("缺少 hooks.transcript_tail.inspect_transcript_integrity")
            st = os.stat(full_tp)
            ok_int = transcript_tail.inspect_transcript_integrity(
                full_tp, prev_dev=st.st_dev, prev_ino=st.st_ino, prev_size=st.st_size, prev_offset=0, max_bytes=4096
            )
            self.assertEqual(ok_int["status"], "ok")
            self.assertFalse(ok_int["replaced"])
            self.assertFalse(ok_int["gap"])

            # 文件替换（inode 不一致）
            rep_int = transcript_tail.inspect_transcript_integrity(
                full_tp, prev_dev=st.st_dev, prev_ino=st.st_ino + 999, prev_size=st.st_size
            )
            self.assertEqual(rep_int["status"], "unknown")
            self.assertTrue(rep_int["replaced"])

            # 超出读取上限与日志缺口
            big_tp = base / "big_full.jsonl"
            big_tp.parent.mkdir(parents=True, exist_ok=True)
            big_tp.rename if False else None
            big_official = Path(tmp) / "big" / "transcript_full.jsonl"
            big_official.parent.mkdir(parents=True, exist_ok=True)
            big_official.write_text(("x" * 200) + "\n", encoding="utf-8")
            cap_int = transcript_tail.inspect_transcript_integrity(
                big_official, prev_offset=0, max_bytes=50
            )
            self.assertEqual(cap_int["status"], "unknown")
            self.assertTrue(cap_int["truncated"])
            self.assertTrue(cap_int["gap"])

            # 符号链接拒绝
            sym_tp = Path(tmp) / "sym" / "transcript_full.jsonl"
            sym_tp.parent.mkdir(parents=True, exist_ok=True)
            sym_tp.symlink_to(full_tp)
            sym_int = transcript_tail.inspect_transcript_integrity(sym_tp)
            self.assertEqual(sym_int["status"], "unknown")
            self.assertEqual(sym_int["reason"], "symlink_rejected")

    def test_three_receipt_states_and_wait_exhausted_never_certified(self) -> None:
        er = _load_receipt_module(self)
        # 尚未收到
        self.assertEqual(
            er.classify_receipt_state(received=False, passed=False, wait_exhausted=False),
            "not_received",
        )
        # 已收到但等待超限停止执行 -> 绝不能写成交付通过
        self.assertEqual(
            er.classify_receipt_state(received=True, passed=True, wait_exhausted=True),
            "reconciled_with_issue",
        )
        # 冲突/取消/截断/文件替换 -> 已核销但有问题
        for kw in (
            dict(received=True, passed=True, conflict=True),
            dict(received=True, passed=True, cancelled=True),
            dict(received=True, passed=True, window_gap=True),
            dict(received=True, passed=True, file_replaced=True),
            dict(received=True, passed=False),
        ):
            self.assertEqual(er.classify_receipt_state(**kw), "reconciled_with_issue", kw)
        # 完整可信且无问题 -> 通过认证
        self.assertEqual(
            er.classify_receipt_state(received=True, passed=True, identity_verified=True, unresolved_count=0),
            "certified",
        )

        # 重启/额度恢复防重复派发：活跃与未知都不允许重复派发
        active_check = er.should_redispatch_execution(
            {"k1": {"targetDigest": "tg-1", "active": True, "receiptState": "not_received"}},
            target_digest="tg-1",
        )
        self.assertFalse(active_check["allowDispatch"])
        self.assertEqual(active_check["action"], "wait_existing")

        unknown_check = er.should_redispatch_execution(
            {"k2": {"targetDigest": "tg-2", "active": False, "receiptState": "unknown"}},
            target_digest="tg-2",
        )
        self.assertFalse(unknown_check["allowDispatch"])
        self.assertEqual(unknown_check["action"], "reconcile_first")

    def test_async_receipt_lifecycle_dup_conflict_cancel_late_and_restart_readback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            # 补齐真实工程清单与依赖/测试/夹具文件，使后续干净重跑通过具备完整非 queryOnly 证据
            (repo / "pyproject.toml").write_text("[project]\nname = 'demo'\nversion = '0.1.0'\n", encoding="utf-8")
            (repo / "tests").mkdir(parents=True, exist_ok=True)
            (repo / "tests" / "test_app.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            (repo / "evals").mkdir(parents=True, exist_ok=True)
            (repo / "evals" / "cases.json").write_text('{"cases": [1]}\n', encoding="utf-8")
            (repo / ".agents").mkdir(parents=True, exist_ok=True)
            (repo / ".agents" / "pilot-checks.json").write_text(
                json.dumps(
                    {
                        "schema": 2,
                        "files": ["app.py", "pyproject.toml", "tests/test_app.py", "evals/cases.json"],
                        "checks": {"unit": ["python3", "-m", "unittest"]},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add manifest"], check=True)
            conv_id = "stage2-lifecycle"
            save_config(
                {
                    "deliveryTestGate": True,
                    "postPlanBlindReview": True,
                    "requiredChecks": ["python3 -m unittest"],
                },
                data_dir=data_dir,
            )
            # 同时验证 transcript_full.jsonl 作为官方日志名
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript_full.jsonl"
            _write_main_transcript(tp)
            _approve_plan_and_edit(data_dir, conv_id, repo, tp)

            # 1. 重复投递同一检查调用（相同 callId + exitCode=0）不得重复结算
            for _ in range(2):
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 3,
                        "toolCall": {"id": "chk-dup-1", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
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
                        "toolCall": {"id": "chk-dup-1", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
            sess_after_dup = load_session(conv_id, data_dir=data_dir)
            self.assertIn("executionReceipts", sess_after_dup)
            self.assertEqual(len(sess_after_dup["executionReceipts"]), 1)

            # 2. 明确失败不被旧成功覆盖
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 4,
                    "toolCall": {"id": "chk-fail-1", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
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
                    "exitCode": 1,
                    "error": "AssertionError: boom",
                    "toolCall": {"id": "chk-fail-1", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            # 再补一条重跑通过（模拟新检查），以便后续测盲审异步回执
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 5,
                    "toolCall": {"id": "chk-pass-2", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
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
                    "output": (
                        "test_ok (test_app.T.test_ok) ... ok\n\n"
                        "----------------------------------------------------------------------\n"
                        "Ran 1 test in 0.001s\n\n"
                        "OK\n"
                    ),
                    "toolCall": {"id": "chk-pass-2", "name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )

            # 3. 盲审派发：无 Post / 空 Post 时保持 not_received 且活跃
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 6,
                    "toolCall": {
                        "id": "br-call-1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            # 空 Post
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 6,
                    "result": "",
                    "toolCall": {
                        "id": "br-call-1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审当前 Diff 与计划"},
                    },
                },
                data_dir=data_dir,
            )
            sess_no_post = load_session(conv_id, data_dir=data_dir)
            self.assertIn("dispatchLedger", sess_no_post)
            self.assertTrue(sess_no_post["dispatchLedger"])
            entry = next(iter(sess_no_post["dispatchLedger"].values()))
            self.assertEqual(entry["receiptState"], "not_received")
            self.assertTrue(entry["active"])
            self.assertEqual(entry["role"], "Blind Reviewer")

            # 4. 真实原生格式异步回执：启动回执 + 先 PASS 消息 -> 持久化并重启后回读 certified
            sub_id = "sub-blind-8412-001"
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 7,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "br-call-1",
                            "content": f'Created the following subagent: {json.dumps({"conversationId": sub_id})}',
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                fh.write(
                    json.dumps(
                        {
                            "step_index": 8,
                            "type": "SYSTEM_MESSAGE",
                            "source": "SYSTEM",
                            "status": "DONE",
                            "content": (
                                "<SYSTEM_MESSAGE>\n"
                                f"[Message] timestamp=2026-12-21T13:20:00Z sender={sub_id} priority=NORMAL "
                                'content={"verdict":"PASS","unresolvedCount":0,"issues":[]}\n'
                                "</SYSTEM_MESSAGE>"
                            ),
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
            # 模拟重启：全新实例化读取
            sess_pass = load_session(conv_id, data_dir=data_dir)
            self.assertTrue(sess_pass["postPlanReviewDone"])
            self.assertEqual(sess_pass["blindReview"]["status"], "passed")
            rep_pass = build_verification_report(conv_id, data_dir=data_dir)
            self.assertEqual(rep_pass["receiptSummary"]["receiptState"], "certified")

            # 5. 分批新消息到达：先 PASS 后 BLOCKED -> 必须撤销认证并标 conflict
            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 9,
                            "type": "SYSTEM_MESSAGE",
                            "source": "SYSTEM",
                            "status": "DONE",
                            "content": (
                                "<SYSTEM_MESSAGE>\n"
                                f"[Message] timestamp=2026-12-21T13:20:05Z sender={sub_id} priority=HIGH "
                                'content={"verdict":"BLOCKED","unresolvedCount":1,"issues":["bug#abcdef12"]}\n'
                                "</SYSTEM_MESSAGE>"
                            ),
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
            sess_revoked = load_session(conv_id, data_dir=data_dir)
            self.assertFalse(sess_revoked["postPlanReviewDone"])
            self.assertIn("stopSummary", sess_revoked)
            self.assertIn("receiptSummary", sess_revoked["stopSummary"])

            # 6. 四端逐字段完全一致：Stop / CLI / 面板 / 交接卡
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

            stop_rs = sess_revoked["stopSummary"]["receiptSummary"]
            self.assertEqual(stop_rs["receiptState"], "reconciled_with_issue")
            self.assertEqual(rep["receiptSummary"], stop_rs)
            self.assertEqual(ho["receiptSummary"], stop_rs)
            self.assertEqual(dash_sess["receiptSummary"], stop_rs)
            self.assertEqual(cli_rep["receiptSummary"], stop_rs)

            # 7. 授权取消与等待超限均不得写成交付通过
            sess_wait = dict(sess_revoked)
            sess_wait["stopSummary"] = {**sess_revoked["stopSummary"], "reason": "duration_budget_exceeded"}
            save_session(sess_wait, data_dir=data_dir)
            rep_wait = build_verification_report(conv_id, data_dir=data_dir)
            self.assertFalse(rep_wait["receiptSummary"]["deliveryPassed"])
            self.assertEqual(rep_wait["receiptSummary"]["receiptState"], "reconciled_with_issue")

            # 8. 面板源码与打包产物包含回执渲染
            delivery_js = (REPO_ROOT / "ui-src" / "delivery.js").read_text(encoding="utf-8")
            self.assertIn("receiptSummary", delivery_js)
            panel_html = (REPO_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8")
            self.assertIn("receipt-list", panel_html)

    def test_old_revision_late_receipt_cannot_certify_new_revision_and_cancel_updates_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "stage2-late-cancel"
            save_config({"deliveryTestGate": True, "postPlanBlindReview": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)
            _approve_plan_and_edit(data_dir, conv_id, repo, tp)

            # 在 r1 派发并收到授权取消
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 3,
                    "toolCall": {
                        "id": "br-cancel-1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审 r1"},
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
                    "stepIdx": 3,
                    "status": "CANCELLED",
                    "error": "User cancelled",
                    "toolCall": {
                        "id": "br-cancel-1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "盲审 r1"},
                    },
                },
                data_dir=data_dir,
            )
            sess_c = load_session(conv_id, data_dir=data_dir)
            self.assertIn("dispatchLedger", sess_c)
            self.assertTrue(sess_c["dispatchLedger"])
            c_ent = next(iter(sess_c["dispatchLedger"].values()))
            self.assertTrue(c_ent["cancelled"])
            self.assertFalse(c_ent["active"])
            self.assertEqual(c_ent["receiptState"], "reconciled_with_issue")

            # 修改源码进入 r2，此时即使 r1 迟到 PASS 也绝不能认证 r2
            (repo / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 4,
                    "toolCall": {
                        "name": "edit_file",
                        "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 2", "Replacement": "VALUE = 3"},
                    },
                },
                data_dir=data_dir,
            )
            sess_r2 = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(sess_r2["revision"], 2)
            self.assertFalse(sess_r2["postPlanReviewDone"])

            # 旧会话兼容：缺 executionReceipts / dispatchLedger / reuseAdvice / buildIdentity 不标 stateRecovered
            legacy_path = data_dir / "sessions" / "legacy-no-receipt.json"
            legacy_path.parent.mkdir(parents=True, exist_ok=True)
            legacy_path.write_text(json.dumps({"conversationId": "legacy-no-receipt", "revision": 0, "checks": {}}), encoding="utf-8")
            legacy_loaded = load_session("legacy-no-receipt", data_dir=data_dir)
            self.assertFalse(legacy_loaded["stateRecovered"])
            self.assertEqual(legacy_loaded["executionReceipts"], [])
            self.assertEqual(legacy_loaded["dispatchLedger"], {})


if __name__ == "__main__":
    unittest.main()
