"""回归测试：Stop Hook 误拦、幽灵 priorFailure、git commit 误失效与下一条建议重复输出修复。"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import failure_tracker, verification, worktree  # noqa: E402
from hooks.config import save_config  # noqa: E402
from hooks.engine import process_hook_event  # noqa: E402
from hooks.state import load_session, read_audit  # noqa: E402
from hooks.transcript_tail import inspect_stop_brakes  # noqa: E402


def _run_git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _run_git(repo, "init", "-q")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_app.py").write_text("import unittest\n", encoding="utf-8")
    _run_git(repo, "add", ".")
    _run_git(repo, "commit", "-q", "-m", "init")


def _append_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


class TestStopPullbackAndDedup(unittest.TestCase):
    """覆盖 4 项联动修复的正反例与安全红线。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data_dir = self.root / "plugin_data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.workspace = self.root / "repo"
        _init_git_repo(self.workspace)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _transcript_path(self, conv_id: str) -> Path:
        return (
            self.root
            / ".gemini"
            / "antigravity"
            / "brain"
            / conv_id
            / ".system_generated"
            / "logs"
            / "transcript.jsonl"
        )

    # ---------- 1. compactDetected 防误判与 CHECKPOINT 步号去重 ----------

    def test_compact_detected_ignores_generic_and_task_notice_and_dedups_checkpoint(self) -> None:
        """GENERIC/后台通知中的 /compact 字面文本绝不误判；真实 CHECKPOINT 仅在其后首轮触发一次。"""
        conv = "conv-compact-dedup"
        tp = self._transcript_path(conv)
        _append_jsonl(
            tp,
            [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\n实现登录模块\n</USER_REQUEST>"},
                {"step_index": 1, "source": "MODEL", "type": "GENERIC", "content": "读取文档：可使用 /compact 压缩上下文，验证跨 /compact 延续交付测试门禁"},
                {
                    "step_index": 2,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "content": (
                        "[Message] timestamp=2026-12-31T08:00:00Z sender=conv-compact-dedup/task-1 "
                        "priority=MESSAGE_PRIORITY_HIGH content=Task id \"conv-compact-dedup/task-1\" finished:\n"
                        "验证跨 /compact 延续交付测试门禁 ... ok\nconversation compacted example in test log"
                    ),
                },
                {
                    "step_index": 3,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST>\n我不知道什么时候用 /compact 或 /swarm，帮我解释一下\n</USER_REQUEST>",
                },
            ],
        )
        brakes_false = inspect_stop_brakes(tp)
        self.assertFalse(brakes_false["compactDetected"], "普通代码输出、后台单测通知与讨论 /compact 的问句绝不得误判为发生压缩")

        # 端到端验证：上轮改码未测，新回合仅读到含 /compact 的单测日志，绝不得误置 compactCarryoverDirty
        save_config({"deliveryTestGate": True, "deliveryTestCmd": "pytest -q"}, data_dir=self.data_dir)
        process_hook_event(
            {
                "hookEventName": "PreInvocation",
                "conversationId": conv,
                "lastUserInput": "实现登录模块",
                "workspacePaths": [str(self.workspace)],
                "transcriptPath": str(tp),
            },
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "workspacePaths": [str(self.workspace)],
                "transcriptPath": str(tp),
                "toolCall": {"name": "edit_file", "args": {"Path": str(self.workspace / "app.py")}},
            },
            data_dir=self.data_dir,
        )
        # 新一轮只是普通询问（含 /compact 讨论但非 /compact 命令）
        process_hook_event(
            {
                "hookEventName": "PreInvocation",
                "conversationId": conv,
                "lastUserInput": "我不知道什么时候用 /compact 或 /swarm，帮我解释一下",
                "workspacePaths": [str(self.workspace)],
                "transcriptPath": str(tp),
            },
            data_dir=self.data_dir,
        )
        self.assertFalse(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])

        # 模拟宿主在步 4 写入真实 CHECKPOINT，然后用户在步 5 发起新回合
        _append_jsonl(
            tp,
            [
                {
                    "step_index": 4,
                    "source": "SYSTEM",
                    "type": "CHECKPOINT",
                    "status": "DONE",
                    "content": "# Resuming from a compaction\n\n<summary>progress</summary>",
                },
                {
                    "step_index": 5,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST>\n继续推进\n</USER_REQUEST>",
                },
            ],
        )
        # 步 4 > 上一次用户输入步 3 -> 精确命中
        self.assertTrue(inspect_stop_brakes(tp, compact_since_step=3)["compactDetected"])
        # 步 4 <= 新用户输入步 5 -> 后续回合绝不重复触发同一条 CHECKPOINT
        self.assertFalse(inspect_stop_brakes(tp, compact_since_step=5)["compactDetected"])

        process_hook_event(
            {
                "hookEventName": "PreInvocation",
                "conversationId": conv,
                "lastUserInput": "继续推进",
                "workspacePaths": [str(self.workspace)],
                "transcriptPath": str(tp),
            },
            data_dir=self.data_dir,
        )
        self.assertTrue(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])

    # ---------- 2. 宿主取消文案与严格超集全量单测消解非必需局部 priorFailure ----------

    def test_host_american_canceled_wording_recognized_as_cancelled(self) -> None:
        """Antigravity 取消后台任务的标准美式文案必须识别为 cancelled，而非误记为失败。"""
        self.assertTrue(failure_tracker.cancelled("Tool execution was canceled"))
        self.assertTrue(failure_tracker.cancelled("Tool execution was cancelled"))
        self.assertTrue(
            failure_tracker.cancelled(
                'Task id "3331ab48-8f1a-4f8e-8ba6-0257054176c0/task-380" was canceled with result:\nTool execution was canceled'
            )
        )
        # 反例：普通业务单测名含 cancel 绝不得误判为取消
        self.assertFalse(failure_tracker.cancelled("FAIL: test_cancel_order (tests.test_order.OrderTest)"))

    def test_full_suite_supersedes_prior_optional_subset_failure_and_preserves_redlines(self) -> None:
        """全量单测严格超集消解更早版本非必需局部 priorFailure 并清零 compactCarryoverDirty；红线反例全部仍阻塞。"""
        full_unittest = 'python3 -m unittest discover -s tests -p "test_*.py" -v'

        # 正例 1：unittest 局部失败（含后来删掉的测试文件）-> 改码到 r2 跑通全量 unittest discover -> 消解并放行
        conv = "conv-superset-unittest"
        save_config(
            {"deliveryTestGate": True, "requiredChecks": [full_unittest]},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "重构并验证"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}}},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "exitCode": 1,
                "toolCall": {
                    "id": "u-sub-fail",
                    "name": "run_command",
                    "args": {"CommandLine": "python3 -m unittest tests/test_advisor.py tests/test_v13_guards.py"},
                },
            },
            data_dir=self.data_dir,
        )
        # 模拟跨 /compact 置脏
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "/compact 继续"},
            data_dir=self.data_dir,
        )
        self.assertTrue(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])

        # 修改源码到下一 revision 并跑通全量 unittest discover
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}}},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {
                "hookEventName": "PostToolUse",
                "conversationId": conv,
                "exitCode": 0,
                "toolCall": {"id": "u-full-pass", "name": "run_command", "args": {"CommandLine": full_unittest}},
            },
            data_dir=self.data_dir,
        )
        sess = load_session(conv, data_dir=self.data_dir)
        rows = verification.snapshot(sess)
        self.assertIs(verification.verdict(sess), True)
        self.assertFalse(sess["compactCarryoverDirty"], "全量超集消解历史局部失败后必须清零 compactCarryoverDirty")
        self.assertTrue(any(r.get("superseded") and not r.get("priorFailure") and not r.get("blocking") for r in rows))
        stop_ok = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_ok, {}, "全量超集已消解旧局部失败，Stop 应直接放行")

        # 正例 2：pytest 与 go test 全量超集覆盖更早版本局部失败
        for label, sub_cmd, full_cmd in (
            ("pytest_all", "pytest tests/test_a.py::test_x -q", "pytest -q"),
            ("go_test_all_race", "go test -race ./pkg/a/...", "go test -race ./..."),
            ("go_test_same_tags", "go test -tags integration ./pkg/a/...", "go test -tags integration ./..."),
        ):
            with self.subTest(case=label):
                cid = f"conv-superset-{label}"
                save_config({"deliveryTestGate": True, "requiredChecks": [full_cmd]}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PreInvocation", "conversationId": cid, "lastUserInput": "修复"}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/a.py"}}}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "exitCode": 1, "toolCall": {"id": "f1", "name": "run_command", "args": {"CommandLine": sub_cmd}}}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/a.py"}}}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "exitCode": 0, "toolCall": {"id": "p1", "name": "run_command", "args": {"CommandLine": full_cmd}}}, data_dir=self.data_dir)
                self.assertIs(verification.verdict(load_session(cid, data_dir=self.data_dir)), True)

        # 红线反例：以下 5 类场景绝不得触发超集消解，必须继续阻塞
        redlines = [
            # 1) 必需检查失败绝不跳过
            ("required_fail_never_superseded", [full_unittest, "python3 -m unittest tests/test_v13_guards.py"], "python3 -m unittest tests/test_v13_guards.py", full_unittest, True),
            # 2) 跨工具类型（lint 失败 vs 全量 unittest 通过）绝不消解
            ("cross_runner_lint_vs_unittest", [full_unittest], "npm run lint", full_unittest, True),
            # 3) 局部子集之间（go test ./a/... vs go test ./b/...）绝不消解
            ("disjoint_go_packages", [], "go test ./a/...", "go test ./b/...", True),
            # 4) 标志降级（-race 失败 vs 无 -race 全量通过）绝不消解
            ("go_race_flag_downgrade", ["go test ./..."], "go test -race ./a/...", "go test ./...", True),
            # 5) 同版本内未改码先局部失败再全量通过（防 flaky 蒙混）绝不消解
            ("same_revision_flaky_guard", [full_unittest], "python3 -m unittest tests/test_v13_guards.py", full_unittest, False),
            # 6) 文件名不匹配 discover pattern（spec_helper.py vs test_*.py）绝不消解
            ("unittest_pattern_mismatch", [full_unittest], "python3 -m unittest tests/spec_helper.py", full_unittest, True),
            # 7) pytest -o 覆盖采集配置绝不得冒充全量超集
            ("pytest_override_ini_bypass", ["pytest -q"], "pytest tests/test_a.py -q", 'pytest -o addopts="-k foo" -q', True),
            ("pytest_override_files_bypass", ["pytest -q"], "pytest tests/test_a.py -q", "pytest -o python_files=empty_*.py -q", True),
            # 8) Go -tags 非单调超集（支持 !tag），加 tag 绝不得消解无 tag 旧失败
            ("go_tags_non_monotonic", ["go test ./..."], "go test ./pkg/a/...", "go test -tags integration ./...", True),
        ]
        for label, reqs, fail_cmd, pass_cmd, bump_rev in redlines:
            with self.subTest(redline=label):
                cid = f"conv-redline-{label}"
                save_config({"deliveryTestGate": True, "requiredChecks": reqs}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PreInvocation", "conversationId": cid, "lastUserInput": "修复"}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/a.py"}}}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "exitCode": 1, "toolCall": {"id": "rf1", "name": "run_command", "args": {"CommandLine": fail_cmd}}}, data_dir=self.data_dir)
                if bump_rev:
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/a.py"}}}, data_dir=self.data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": cid, "exitCode": 0, "toolCall": {"id": "rp1", "name": "run_command", "args": {"CommandLine": pass_cmd}}}, data_dir=self.data_dir)
                s_rl = load_session(cid, data_dir=self.data_dir)
                self.assertIsNot(verification.verdict(s_rl), True, f"安全红线 {label} 绝不得被误消解为通过")
                stop_rl = process_hook_event(
                    {"hookEventName": "Stop", "conversationId": cid, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
                    data_dir=self.data_dir,
                )
                self.assertEqual(stop_rl.get("decision"), "continue", f"安全红线 {label} 必须继续拦截 Stop")

    # ---------- 3. Git 工作树统一生效内容摘要：git add/commit 不误标 stale ----------

    def test_worktree_digest_stable_across_git_add_commit_amend_and_detects_real_mutations(self) -> None:
        """修改并测通后执行 git add / git commit / commit --amend 摘要严格不变；真实内容变动立刻失效。"""
        app = self.workspace / "app.py"
        new_file = self.workspace / "extra.py"
        app.write_text("VALUE = 2\n", encoding="utf-8")
        new_file.write_text("EXTRA = True\n", encoding="utf-8")

        snap_dirty = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_dirty["status"], "ok")

        # git add（仅改变暂存区，工作区内容一字未改）
        _run_git(self.workspace, "add", "app.py", "extra.py")
        snap_staged = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_staged["digest"], snap_dirty["digest"], "git add 不改变磁盘有效源码内容，摘要必须保持一致")

        # git commit（仅改变 HEAD，文件内容一字未改）
        _run_git(self.workspace, "commit", "-q", "-m", "feat: update value")
        snap_committed = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_committed["digest"], snap_dirty["digest"], "git commit 不改变文件内容，摘要必须保持一致")

        # git commit --amend 仅改提交说明
        _run_git(self.workspace, "commit", "-q", "--amend", "-m", "feat: update value (amended)")
        snap_amended = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_amended["digest"], snap_dirty["digest"], "仅修改 commit message 摘要必须保持一致")

        # 端到端 Hook 验证：测通后新回合执行 git commit 不触发 revision 推进和 Stop 误拦
        conv = "conv-git-commit-no-stale"
        save_config({"deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=self.data_dir)
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "修改并测通", "workspacePaths": [str(self.workspace)]},
            data_dir=self.data_dir,
        )
        app.write_text("VALUE = 3\n", encoding="utf-8")
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "workspacePaths": [str(self.workspace)], "toolCall": {"id": "ed1", "name": "edit_file", "args": {"Path": str(app)}}},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "workspacePaths": [str(self.workspace)], "exitCode": 0, "toolCall": {"id": "tst1", "name": "run_command", "args": {"CommandLine": "pytest -q"}}},
            data_dir=self.data_dir,
        )
        rev_after_pass = load_session(conv, data_dir=self.data_dir)["revision"]
        # 新回合仅执行 git add && git commit
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv, "lastUserInput": "提交本次改动", "workspacePaths": [str(self.workspace)]},
            data_dir=self.data_dir,
        )
        _run_git(self.workspace, "add", "app.py")
        _run_git(self.workspace, "commit", "-q", "-m", "feat: value 3")
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv, "workspacePaths": [str(self.workspace)], "exitCode": 0, "toolCall": {"id": "cm1", "name": "run_command", "args": {"CommandLine": "git add app.py && git commit -m 'feat: value 3'"}}},
            data_dir=self.data_dir,
        )
        stop_after_commit = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv, "workspacePaths": [str(self.workspace)], "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_after_commit, {}, "纯 git commit 提交已测通代码绝不得误触发交付门禁拦截")
        self.assertEqual(load_session(conv, data_dir=self.data_dir)["revision"], rev_after_pass)

        # 反例：任何真实内容变更（修改、权限变更、删除、切回旧提交）必须立即改变摘要
        base_digest = worktree.snapshot_worktree(self.workspace)["digest"]
        app.write_text("VALUE = 4\n", encoding="utf-8")
        self.assertNotEqual(worktree.snapshot_worktree(self.workspace)["digest"], base_digest, "修改文件内容必须改变摘要")
        app.write_text("VALUE = 3\n", encoding="utf-8")
        self.assertEqual(worktree.snapshot_worktree(self.workspace)["digest"], base_digest)

        if os.name != "nt":
            orig_mode = os.stat(app).st_mode
            os.chmod(app, orig_mode | stat.S_IXUSR)
            self.assertNotEqual(worktree.snapshot_worktree(self.workspace)["digest"], base_digest, "变更可执行权限位必须改变摘要")
            os.chmod(app, orig_mode)

        new_file.unlink()
        self.assertNotEqual(worktree.snapshot_worktree(self.workspace)["digest"], base_digest, "删除文件必须改变摘要")
        _run_git(self.workspace, "checkout", "--", "extra.py")

        _run_git(self.workspace, "checkout", "-q", "HEAD~1")
        self.assertNotEqual(worktree.snapshot_worktree(self.workspace)["digest"], base_digest, "切换至内容不同的提交必须改变摘要")

    def test_worktree_digest_stable_under_autocrlf_and_gitattributes(self) -> None:
        """在 Windows 默认 core.autocrlf=true 与 .gitattributes 行尾规范化下，git add/commit 摘要保持一致且真实变更/并发写仍被检出。"""
        # 场景 A：core.autocrlf=true + CRLF 磁盘文件（精准复现 Windows 默认行为）
        repo_crlf = self.root / "repo_autocrlf"
        repo_crlf.mkdir(parents=True, exist_ok=True)
        _run_git(repo_crlf, "init", "-q")
        _run_git(repo_crlf, "config", "core.autocrlf", "true")
        (repo_crlf / "app.py").write_bytes(b"VALUE = 1\r\n")
        _run_git(repo_crlf, "add", ".")
        _run_git(repo_crlf, "commit", "-q", "-m", "init")

        (repo_crlf / "app.py").write_bytes(b"VALUE = 2\r\n")
        (repo_crlf / "sub").mkdir(exist_ok=True)
        (repo_crlf / "sub" / "mod.py").write_bytes(b"MOD = 1\r\n")
        (repo_crlf / "extra file.py").write_bytes(b"EXTRA = True\r\n")
        snap_dirty = worktree.snapshot_worktree(repo_crlf)
        self.assertEqual(snap_dirty["status"], "ok")

        _run_git(repo_crlf, "add", "app.py", "sub/mod.py", "extra file.py")
        snap_staged = worktree.snapshot_worktree(repo_crlf)
        self.assertEqual(snap_staged["digest"], snap_dirty["digest"], "autocrlf=true 下 git add 不得误改摘要")

        _run_git(repo_crlf, "commit", "-q", "-m", "feat: crlf update")
        snap_committed = worktree.snapshot_worktree(repo_crlf)
        self.assertEqual(snap_committed["digest"], snap_dirty["digest"], "autocrlf=true 下 git commit 不得误改摘要")

        # 反例 1：修改真实源码内容必须立即改变摘要
        (repo_crlf / "app.py").write_bytes(b"VALUE = 3\r\n")
        snap_changed = worktree.snapshot_worktree(repo_crlf)
        self.assertEqual(snap_changed["status"], "ok")
        self.assertNotEqual(snap_changed["digest"], snap_committed["digest"], "修改 CRLF 文件内容必须改变摘要")

        # 反例 2：git hash-object 规范化期间发生并发改盘必须 fail-closed 返回 unstable
        orig_run_git = worktree._run_git

        def _mutate_during_hash_object(cwd: Path, args: list[str], timeout_s: float):
            if args and args[0] == "hash-object":
                (repo_crlf / "app.py").write_bytes(b"VALUE = 999\r\n")
            return orig_run_git(cwd, args, timeout_s)

        with mock.patch.object(worktree, "_run_git", side_effect=_mutate_during_hash_object):
            snap_race = worktree.snapshot_worktree(repo_crlf)
        self.assertEqual(snap_race["status"], "unstable")
        self.assertEqual(snap_race["reason"], "concurrent_change")

        # 场景 B：core.autocrlf=false 但仓库内 .gitattributes 开启 text=auto + eol=lf
        repo_attr = self.root / "repo_gitattributes"
        repo_attr.mkdir(parents=True, exist_ok=True)
        _run_git(repo_attr, "init", "-q")
        _run_git(repo_attr, "config", "core.autocrlf", "false")
        (repo_attr / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8")
        (repo_attr / "main.py").write_bytes(b"X = 1\r\n")
        _run_git(repo_attr, "add", ".")
        _run_git(repo_attr, "commit", "-q", "-m", "init")

        (repo_attr / "main.py").write_bytes(b"X = 2\r\n")
        attr_dirty = worktree.snapshot_worktree(repo_attr)
        self.assertEqual(attr_dirty["status"], "ok")
        _run_git(repo_attr, "add", "main.py")
        attr_staged = worktree.snapshot_worktree(repo_attr)
        self.assertEqual(attr_staged["digest"], attr_dirty["digest"], ".gitattributes 规范化下 git add 不得误改摘要")

        # 场景 C：纯 LF 且无 .gitattributes 的仓库不得触发多余的 git hash-object 调用
        repo_lf = self.root / "repo_pure_lf"
        repo_lf.mkdir(parents=True, exist_ok=True)
        _run_git(repo_lf, "init", "-q")
        (repo_lf / "pure.py").write_bytes(b"PURE = 1\n")
        _run_git(repo_lf, "add", ".")
        _run_git(repo_lf, "commit", "-q", "-m", "init")
        (repo_lf / "pure.py").write_bytes(b"PURE = 2\n")
        git_cmds: list[str] = []

        def _spy_run_git(cwd: Path, args: list[str], timeout_s: float):
            if args:
                git_cmds.append(args[0])
            return orig_run_git(cwd, args, timeout_s)

        with mock.patch.object(worktree, "_run_git", side_effect=_spy_run_git):
            lf_snap = worktree.snapshot_worktree(repo_lf)
        self.assertEqual(lf_snap["status"], "ok")
        self.assertNotIn("hash-object", git_cmds, "纯 LF 且无 .gitattributes 时不应触发额外 git hash-object 子进程")

    # ---------- 4. Stop 拉回提示词防重复下一条建议 ----------

    def test_stop_pullback_appends_dedup_hint_only_when_predictions_enabled_without_polluting_audit(self) -> None:
        """开启下一条预测时 PreInvocation 与 Stop 拉回均含防重复建议提示，且不污染脱敏审计日志。"""
        conv_on = "conv-pred-dedup-on"
        save_config(
            {"deliveryTestGate": True, "deliveryTestCmd": "pytest -q", "nextPromptPredictions": True},
            data_dir=self.data_dir,
        )
        pre = process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_on, "lastUserInput": "修改代码"},
            data_dir=self.data_dir,
        )
        sys_txt = "\n".join(
            s["systemMessage"]["systemMessage"]
            for s in pre.get("injectSteps", [])
            if s.get("systemMessage", {}).get("systemMessage")
        )
        self.assertIn("[AGY Pilot 下一条消息预测] 已开启", sys_txt)
        self.assertIn("请勿重复附带", sys_txt)

        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv_on, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}}},
            data_dir=self.data_dir,
        )
        stop_on = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv_on, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_on.get("decision"), "continue")
        self.assertIn("请勿重复总结或再次附带建议", stop_on.get("reason", ""))

        logs = [row for row in read_audit(data_dir=self.data_dir) if row.get("conversationId") == conv_on and row.get("event") == "Stop"]
        self.assertTrue(logs)
        self.assertNotIn("再次附带建议", logs[-1].get("reason", ""), "脱敏审计日志应保持原有精简摘要不被模型提示词污染")

        # 关闭预测时不附加该提示
        conv_off = "conv-pred-dedup-off"
        save_config(
            {"deliveryTestGate": True, "deliveryTestCmd": "pytest -q", "nextPromptPredictions": False},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PreInvocation", "conversationId": conv_off, "lastUserInput": "修改代码"},
            data_dir=self.data_dir,
        )
        process_hook_event(
            {"hookEventName": "PostToolUse", "conversationId": conv_off, "toolCall": {"name": "edit_file", "args": {"Path": "/repo/app.py"}}},
            data_dir=self.data_dir,
        )
        stop_off = process_hook_event(
            {"hookEventName": "Stop", "conversationId": conv_off, "terminationReason": "NO_TOOL_CALL", "fullyIdle": True},
            data_dir=self.data_dir,
        )
        self.assertEqual(stop_off.get("decision"), "continue")
        self.assertNotIn("再次附带建议", stop_off.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
