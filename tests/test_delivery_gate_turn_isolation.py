"""交付测试门禁回合隔离、只读子代理隔离、Artifact 目录豁免与大仓快照优化回归测试。"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import verification, worktree  # noqa: E402
from hooks.config import save_config  # noqa: E402
from hooks.engine import process_hook_event  # noqa: E402
from hooks.guards import is_artifact_only_path  # noqa: E402
from hooks.state import load_session, save_session  # noqa: E402

CALC_TEST_CMD = "python3 -m unittest test_calc.py"


def _run_git(cwd: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def _create_git_project(root: Path, *, value: int = 1) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "calc.py").write_text(f"def amount() -> int:\n    return {value}\n", encoding="utf-8")
    (root / "test_calc.py").write_text(
        "import unittest\n"
        "from calc import amount\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_amount(self):\n"
        "        self.assertEqual(amount(), 1)\n",
        encoding="utf-8",
    )
    _run_git(root, "init", "-q")
    _run_git(root, "add", ".")
    _run_git(root, "commit", "-q", "-m", "init")


class TestDeliveryGateTurnIsolation(unittest.TestCase):
    """验证交付测试门禁不因跨回合外部变更、只读子代理或 Artifact 产物误拦，同时严守安全红线。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.data_dir = self.base / "plugin_data"
        self.workspace = self.base / "repo"
        self.artifact_dir = self.base / "brain" / "conv-artifact"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        _create_git_project(self.workspace, value=1)
        save_config(
            {
                "deliveryTestGate": True,
                "requiredChecks": [CALC_TEST_CMD],
                "maxRetries": 3,
                "circuitBreakerThreshold": 3,
            },
            data_dir=self.data_dir,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _send(self, event: str, *, conv: str, **extra) -> dict:
        payload = {
            "hookEventName": event,
            "conversationId": conv,
            "cwd": str(self.workspace),
            "workspacePaths": [str(self.workspace)],
            "artifactDirectoryPath": str(self.artifact_dir),
            **extra,
        }
        return process_hook_event(payload, data_dir=self.data_dir)

    def _edit_and_pass_turn1(self, conv: str) -> int:
        """在回合 1 修改 calc.py 并跑通必需测试，返回通过时的 revision。"""
        self._send("PreInvocation", conv=conv, lastUserInput="修改 calc.py 并跑通测试", invocationNum=0)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 1  # r1\n", encoding="utf-8")
        self._send(
            "PostToolUse",
            conv=conv,
            toolCall={"id": "edit-1", "name": "edit_file", "args": {"Path": str(self.workspace / "calc.py")}},
        )
        self._send(
            "PreToolUse",
            conv=conv,
            toolCall={"id": "cmd-1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        self._send(
            "PostToolUse",
            conv=conv,
            exitCode=0,
            toolCall={"id": "cmd-1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        stop1 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop1.get("decision"), "continue", "回合 1 跑通测试后应放行")
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertIs(verification.verdict(sess), True)
        return int(sess["revision"])

    def test_cross_turn_external_worktree_change_does_not_block_readonly_turn(self) -> None:
        """复现真实故障：前序回合通过测试后外部改动工作树，新回合纯只读调研/给方案不得触发门禁。"""
        conv = "turn-iso-ext-before"
        rev1 = self._edit_and_pass_turn1(conv)

        # 回合间：外部编辑器/其他会话修改了仓库源码
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # external\n", encoding="utf-8")

        # 回合 2：纯调研/对齐方案请求，本轮无任何源码写入
        self._send(
            "PreInvocation",
            conv=conv,
            lastUserInput="读取外部文档并核对当前代码还需要调整什么内容",
            invocationNum=0,
        )
        self._send(
            "PostToolUse",
            conv=conv,
            toolCall={"id": "read-1", "name": "read_file", "args": {"Path": str(self.workspace / "calc.py")}},
        )
        stop2 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop2.get("decision"), "continue", "新回合未修改源码，不得因跨回合外部工作树变化触发交付测试门禁")

        sess = load_session(conv, data_dir=self.data_dir)
        self.assertGreater(int(sess["revision"]), rev1, "外部工作树变化仍应推进 revision 失效旧证据")
        self.assertFalse(sess["turnSourceEdited"], "跨回合外部变更不得污染当前回合 turnSourceEdited")
        self.assertFalse(sess["dirtySinceLastTest"], "跨回合外部变更不得污染当前回合 dirtySinceLastTest")
        rows = verification.snapshot(sess)
        self.assertEqual(rows[0]["status"], "stale", "旧回合测试记录应诚实标为 stale")

    def test_mid_readonly_turn_external_worktree_change_does_not_block_stop(self) -> None:
        """新回合启动后调研期间外部修改工作树，本轮无任何写操作时 Stop 不得误拦且旧测试标 stale。"""
        conv = "turn-iso-ext-during"
        rev1 = self._edit_and_pass_turn1(conv)

        # 回合 2 开始时工作树尚未变化
        self._send(
            "PreInvocation",
            conv=conv,
            lastUserInput="帮我看下当前实现有哪些差异，先给方案",
            invocationNum=0,
        )
        # 调研期间外部手动修改了磁盘文件
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # mid-external\n", encoding="utf-8")

        stop2 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop2.get("decision"), "continue", "本轮无任何写操作，调研期间外部改盘不应触发门禁")

        sess = load_session(conv, data_dir=self.data_dir)
        self.assertGreater(int(sess["revision"]), rev1)
        self.assertFalse(sess["turnSourceEdited"])
        self.assertFalse(sess["dirtySinceLastTest"])
        self.assertEqual(verification.snapshot(sess)[0]["status"], "stale")

    def test_same_turn_external_worktree_change_still_blocks_stop(self) -> None:
        """安全反例：同一回合修改源码并通过测试后，Stop 前外部改盘仍必须严格拦截。"""
        conv = "turn-iso-same-turn-block"
        self._send("PreInvocation", conv=conv, lastUserInput="修改 calc.py 并验证", invocationNum=0)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 1  # r1\n", encoding="utf-8")
        self._send(
            "PostToolUse",
            conv=conv,
            toolCall={"id": "edit-1", "name": "edit_file", "args": {"Path": str(self.workspace / "calc.py")}},
        )
        self._send(
            "PreToolUse",
            conv=conv,
            toolCall={"id": "cmd-1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        self._send(
            "PostToolUse",
            conv=conv,
            exitCode=0,
            toolCall={"id": "cmd-1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        # 同一回合 Stop 前外部篡改源码
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 99\n", encoding="utf-8")
        stop_dec = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_dec.get("decision"), "continue", "同一回合源码变动后外部篡改必须拦截")
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertTrue(sess["dirtySinceLastTest"])
        self.assertEqual(verification.snapshot(sess)[0]["status"], "stale")

    def test_cross_turn_readonly_subagent_does_not_block_after_external_edit(self) -> None:
        """新回合仅调用只读/沙箱子代理（browser / research / cua-desktop-operator）时，不因外部变更误拦。"""
        for agent_type in ("browser", "research", "cua-desktop-operator"):
            with self.subTest(agent_type=agent_type):
                conv = f"turn-iso-ro-sub-{agent_type}"
                rev1 = self._edit_and_pass_turn1(conv)
                self._send(
                    "PreInvocation",
                    conv=conv,
                    lastUserInput="读取外部页面并对比代码",
                    invocationNum=0,
                )
                # 期间外部改动磁盘，本轮只调用只读/沙箱子代理
                (self.workspace / "calc.py").write_text(
                    f"def amount() -> int:\n    return 2  # {agent_type}\n", encoding="utf-8"
                )
                self._send(
                    "PostToolUse",
                    conv=conv,
                    status="SUCCESS",
                    toolCall={
                        "id": f"sub-{agent_type}",
                        "name": "invoke_subagent",
                        "args": {"TypeName": agent_type, "Role": "文档调研员", "Prompt": "读取外部文档"},
                    },
                )
                stop_dec = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
                self.assertNotEqual(
                    stop_dec.get("decision"),
                    "continue",
                    f"只读/沙箱子代理 {agent_type} 返回不应把外部变更误判为本轮改源码",
                )
                sess = load_session(conv, data_dir=self.data_dir)
                self.assertGreater(int(sess["revision"]), rev1)
                self.assertFalse(sess["turnSourceEdited"])
                self.assertFalse(sess["dirtySinceLastTest"])

    def test_cross_turn_mutating_command_and_writer_subagent_still_block(self) -> None:
        """安全反例：新回合通过非只读命令或可写子代理修改源码，必须触发交付测试门禁拦截。"""
        # 1. 非只读终端命令改盘
        conv_cmd = "turn-iso-mut-cmd"
        self._edit_and_pass_turn1(conv_cmd)
        self._send("PreInvocation", conv=conv_cmd, lastUserInput="用脚本调整 calc.py", invocationNum=0)
        mutate_cmd = (
            f"{sys.executable} -c \"from pathlib import Path; "
            "Path('calc.py').write_text('def amount() -> int:\\n    return 2\\n')\""
        )
        self._send(
            "PreToolUse",
            conv=conv_cmd,
            toolCall={"id": "mut-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}},
        )
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        self._send(
            "PostToolUse",
            conv=conv_cmd,
            exitCode=0,
            toolCall={"id": "mut-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}},
        )
        stop_cmd = self._send("Stop", conv=conv_cmd, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_cmd.get("decision"), "continue", "跨回合非只读命令改盘必须触发交付测试门禁")

        # 2. 可写子代理改盘
        conv_sub = "turn-iso-mut-sub"
        self.workspace = self.base / "repo_sub"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_sub)
        self._send("PreInvocation", conv=conv_sub, lastUserInput="派实现子代理改 calc.py", invocationNum=0)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self._send(
            "PostToolUse",
            conv=conv_sub,
            status="SUCCESS",
            toolCall={
                "id": "sub-write-1",
                "name": "invoke_subagent",
                "args": {"TypeName": "pilot-implementer", "Role": "模块实现", "Prompt": "修改 calc.py"},
            },
        )
        stop_sub = self._send("Stop", conv=conv_sub, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_sub.get("decision"), "continue", "跨回合可写子代理改盘必须触发交付测试门禁")

    def test_artifact_dir_non_markdown_write_exempt_from_delivery_gate(self) -> None:
        """仅写入会话 Artifact 目录（且不在工作区内）的临时脚本/HTML 不触发项目交付门禁；工作区内或穿透则照常触发。"""
        conv = "turn-iso-artifact-exempt"
        self._send("PreInvocation", conv=conv, lastUserInput="帮我分析日志并生成报告", invocationNum=0)
        scratch_py = self.artifact_dir / "scratch" / "probe.py"
        report_html = self.artifact_dir / "report.html"
        temp_plugin_json = self.artifact_dir / "scratch" / "plugin.json"
        for target in (scratch_py, report_html, temp_plugin_json):
            self._send(
                "PostToolUse",
                conv=conv,
                toolCall={"id": f"w-{target.name}", "name": "write_file", "args": {"Path": str(target)}},
            )
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertEqual(int(sess["revision"]), 0, "仅写 Artifact 目录不应推进源码 revision")
        self.assertFalse(sess["turnSourceEdited"])
        self.assertFalse(sess["dirtySinceLastTest"])
        self.assertEqual(sess.get("editedSourceFiles"), [])
        self.assertEqual(sess.get("releaseInputsChanged"), [])
        stop_ok = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop_ok.get("decision"), "continue", "仅写会话 Artifact 目录不应触发交付测试门禁")

        # 反例：若 artifactDirectoryPath 位于工作区内（或通过 symlink 指向工作区），绝不可豁免
        conv_inside = "turn-iso-artifact-inside-ws"
        ws_link_art = self.base / "brain" / "symlink-to-ws"
        ws_link_art.symlink_to(self.workspace)
        self._send(
            "PreInvocation",
            conv=conv_inside,
            lastUserInput="测试符号链接穿透防护",
            invocationNum=0,
            artifactDirectoryPath=str(ws_link_art),
        )
        self._send(
            "PostToolUse",
            conv=conv_inside,
            artifactDirectoryPath=str(ws_link_art),
            toolCall={"id": "w-link", "name": "write_file", "args": {"Path": str(ws_link_art / "calc.py")}},
        )
        sess_in = load_session(conv_inside, data_dir=self.data_dir)
        self.assertTrue(sess_in["turnSourceEdited"], "符号链接指向工作区内的写入绝不可被 Artifact 规则豁免")
        stop_in = self._send(
            "Stop",
            conv=conv_inside,
            terminationReason="NO_TOOL_CALL",
            fullyIdle=True,
            artifactDirectoryPath=str(ws_link_art),
        )
        self.assertEqual(stop_in.get("decision"), "continue")

    def test_worktree_git_snapshot_skips_resolve_when_excluded_outside_repo_and_keeps_inside_exclude(self) -> None:
        """大仓性能优化：外部 exclude_dirs 不逐文件调用 Path.resolve；仓库内 exclude_dirs 仍精确排除，且严守 1500ms 硬限。"""
        self.assertEqual(worktree.DEFAULT_MAX_MS, 1500)

        # 构造多个已跟踪源码文件及仓库内待排除目录
        sub_keep = self.workspace / "pkg"
        sub_excl = self.workspace / "vendor_excl"
        sub_keep.mkdir(exist_ok=True)
        sub_excl.mkdir(exist_ok=True)
        for i in range(10):
            (sub_keep / f"mod_{i}.py").write_text(f"V = {i}\n", encoding="utf-8")
        (sub_excl / "skip_me.py").write_text("SKIP = 1\n", encoding="utf-8")
        _run_git(self.workspace, "add", ".")
        _run_git(self.workspace, "commit", "-q", "-m", "add files")

        # 1. 排除目录位于仓库外（如 plugin_data）：结果与无排除一致，且 ls-files 循环不对每个已跟踪文件调用 Path.resolve
        snap_no_excl = worktree.snapshot_worktree(self.workspace)
        orig_resolve = Path.resolve
        tracked_resolves: list[str] = []

        def counting_resolve(path_obj: Path, strict: bool = False) -> Path:
            if "mod_" in path_obj.name:
                tracked_resolves.append(path_obj.name)
            return orig_resolve(path_obj, strict=strict)

        with mock.patch.object(Path, "resolve", autospec=True, side_effect=counting_resolve):
            snap_ext_excl = worktree.snapshot_worktree(self.workspace, exclude_dirs=[self.data_dir])

        self.assertEqual(snap_ext_excl["status"], "ok")
        self.assertEqual(snap_ext_excl["digest"], snap_no_excl["digest"])
        self.assertEqual(snap_ext_excl["fileCount"], snap_no_excl["fileCount"])
        self.assertEqual(tracked_resolves, [], "外部 exclude_dirs 不应对仓库内每个已跟踪文件逐一调用 Path.resolve")

        # 2. 排除目录位于仓库内：修改被排除目录内的源码不得改变摘要
        snap_in_1 = worktree.snapshot_worktree(self.workspace, exclude_dirs=[sub_excl])
        (sub_excl / "skip_me.py").write_text("SKIP = 2\n", encoding="utf-8")
        snap_in_2 = worktree.snapshot_worktree(self.workspace, exclude_dirs=[sub_excl])
        self.assertEqual(snap_in_1["status"], "ok")
        self.assertEqual(snap_in_2["status"], "ok")
        self.assertEqual(snap_in_1["digest"], snap_in_2["digest"], "仓库内排除子目录变更应继续被精确排除")
        self.assertLess(snap_in_1["fileCount"], snap_no_excl["fileCount"])

        # 3. 排除目录为仓库祖先目录：应精确命中并排除仓库内全部条目
        snap_anc = worktree.snapshot_worktree(self.workspace, exclude_dirs=[self.workspace.parent])
        self.assertEqual(snap_anc["status"], "ok")
        self.assertEqual(snap_anc["fileCount"], 0)

    def test_cross_turn_external_edit_then_turn_mutating_command_or_subagent_still_blocks(self) -> None:
        """阻塞项 #1：跨回合外部改盘后，新回合通过非只读命令或可写子代理再改源码必须拦截；无改盘非只读命令不误拦。"""
        # 1a. 外部改盘(D2) -> 新回合 PreInvocation 推进 rev -> 非只读命令改盘(D3) -> 必须拦截
        conv_cmd = "turn-iso-ext-then-cmd"
        self.workspace = self.base / "repo_ext_cmd"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_cmd)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_cmd, lastUserInput="用脚本调整 calc.py", invocationNum=0)
        mutate_cmd = (
            f"{sys.executable} -c \"from pathlib import Path; "
            "Path('calc.py').write_text('def amount() -> int:\\n    return 3  # D3 cmd\\n')\""
        )
        self._send("PreToolUse", conv=conv_cmd, toolCall={"id": "m-ext-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        self._send("PostToolUse", conv=conv_cmd, exitCode=0, toolCall={"id": "m-ext-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        stop_cmd = self._send("Stop", conv=conv_cmd, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_cmd.get("decision"), "continue", "跨回合外部改盘后，新回合非只读命令再改源码绝不得绕过门禁")
        sess_cmd = load_session(conv_cmd, data_dir=self.data_dir)
        self.assertTrue(sess_cmd["turnSourceEdited"])
        self.assertTrue(sess_cmd["dirtySinceLastTest"])

        # 1b. 外部改盘(D2) -> 新回合 PreInvocation 推进 rev -> 可写子代理改盘(D3) -> 必须拦截
        conv_sub = "turn-iso-ext-then-sub"
        self.workspace = self.base / "repo_ext_sub"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_sub)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_sub, lastUserInput="派实现子代理改 calc.py", invocationNum=0)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # D3 subagent\n", encoding="utf-8")
        self._send(
            "PostToolUse",
            conv=conv_sub,
            status="SUCCESS",
            toolCall={"id": "sub-w2", "name": "invoke_subagent", "args": {"TypeName": "pilot-implementer", "Role": "模块实现", "Prompt": "改 calc.py"}},
        )
        stop_sub = self._send("Stop", conv=conv_sub, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_sub.get("decision"), "continue", "跨回合外部改盘后，新回合可写子代理再改源码绝不得绕过门禁")

        # 1c. 对照：外部改盘(D2) -> 新回合运行未改源码的非只读命令 -> 磁盘仍为 D2 -> Stop 应放行
        conv_noop = "turn-iso-ext-then-noop"
        self.workspace = self.base / "repo_ext_noop"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_noop)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_noop, lastUserInput="打印一下环境信息", invocationNum=0)
        noop_cmd = f"{sys.executable} -c \"print('ok')\""
        self._send("PreToolUse", conv=conv_noop, toolCall={"id": "noop-1", "name": "run_command", "args": {"CommandLine": noop_cmd}})
        self._send("PostToolUse", conv=conv_noop, exitCode=0, toolCall={"id": "noop-1", "name": "run_command", "args": {"CommandLine": noop_cmd}})
        stop_noop = self._send("Stop", conv=conv_noop, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop_noop.get("decision"), "continue", "未修改工作树源码的非只读命令不应误触发交付测试门禁")

    def test_blind_review_only_without_passed_check_invalidated_by_external_change(self) -> None:
        """阻塞项 #2：无当前 passed 检查但存在 passed 盲审时，外部改盘必须失效盲审并推进 revision，不得静默覆写基线。"""
        conv = "turn-iso-review-only-stale"
        self.workspace = self.base / "repo_rev_only"
        _create_git_project(self.workspace, value=1)
        self._send("PreInvocation", conv=conv, lastUserInput="审查计划实现", invocationNum=0)
        d1 = worktree.snapshot_worktree(self.workspace)
        sess = load_session(conv, data_dir=self.data_dir)
        sess["revision"] = 2
        sess["worktree"] = worktree.compact_snapshot(d1)
        sess["checks"] = {}
        sess["postPlanReviewDone"] = True
        sess["blindReview"] = {
            "planId": "p-1",
            "revision": 2,
            "targetDigest": "abcd1234abcd1234",
            "purpose": "blind_review",
            "agentType": "research",
            "status": "passed",
            "conclusion": "passed",
            "unresolvedCount": 0,
            "unresolvedSummary": [],
        }
        save_session(sess, data_dir=self.data_dir)

        # 外部改盘后进入新回合
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv, lastUserInput="继续查看文档", invocationNum=0)
        after = load_session(conv, data_dir=self.data_dir)
        self.assertGreater(int(after["revision"]), 2, "仅有 passed 盲审时外部改盘仍应推进 revision")
        self.assertEqual((after.get("blindReview") or {}).get("status"), "stale")
        self.assertEqual((after.get("blindReview") or {}).get("reason"), "worktree_changed")
        self.assertFalse(after["postPlanReviewDone"])
        self.assertFalse(after["turnSourceEdited"])
        self.assertFalse(after["dirtySinceLastTest"])

    def test_async_in_progress_mutating_command_and_subagent_still_block_stop(self) -> None:
        """阻塞项 #3：后台异步(in_progress)非只读命令与可写子代理提前返回后改盘，Stop 必须拦截。"""
        # 3a. 异步非只读命令
        conv_cmd = "turn-iso-async-cmd"
        self.workspace = self.base / "repo_async_cmd"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_cmd)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_cmd, lastUserInput="后台脚本更新 calc.py", invocationNum=0)
        bg_cmd = f"{sys.executable} -c \"from pathlib import Path; Path('calc.py').write_text('def amount() -> int:\\n    return 3\\n')\""
        self._send("PreToolUse", conv=conv_cmd, toolCall={"id": "bg-1", "name": "run_command", "args": {"CommandLine": bg_cmd}})
        self._send("PostToolUse", conv=conv_cmd, status="RUNNING", toolCall={"id": "bg-1", "name": "run_command", "args": {"CommandLine": bg_cmd}})
        self.assertTrue(load_session(conv_cmd, data_dir=self.data_dir)["turnMutatingAction"])
        # 后台脚本稍后落盘修改源码
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # D3 async\n", encoding="utf-8")
        stop_cmd = self._send("Stop", conv=conv_cmd, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_cmd.get("decision"), "continue", "异步后台非只读命令改盘后 Stop 必须拦截")

        # 3b. 异步可写子代理
        conv_sub = "turn-iso-async-sub"
        self.workspace = self.base / "repo_async_sub"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_sub)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_sub, lastUserInput="后台派可写子代理改 calc.py", invocationNum=0)
        self._send(
            "PostToolUse",
            conv=conv_sub,
            status="RUNNING",
            toolCall={"id": "bg-sub-1", "name": "invoke_subagent", "args": {"TypeName": "pilot-implementer", "Role": "模块实现", "Prompt": "修改 calc.py"}},
        )
        self.assertTrue(load_session(conv_sub, data_dir=self.data_dir)["turnMutatingAction"])
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # D3 async sub\n", encoding="utf-8")
        stop_sub = self._send("Stop", conv=conv_sub, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_sub.get("decision"), "continue", "异步可写子代理改盘后 Stop 必须拦截")

    def test_compact_after_clean_turn_and_external_edit_does_not_set_carryover_dirty(self) -> None:
        """阻塞项 #4B：上轮已测通且回合间外部改盘，新回合 /compact 不得误置 compactCarryoverDirty；上轮未测则仍须延续。"""
        conv_clean = "turn-iso-compact-clean"
        self.workspace = self.base / "repo_compact_clean"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_clean)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_clean, lastUserInput="/compact 继续梳理方案", invocationNum=0)
        sess_clean = load_session(conv_clean, data_dir=self.data_dir)
        self.assertFalse(sess_clean["compactCarryoverDirty"], "上轮已测通时跨回合外部变更不得误置 compactCarryoverDirty")
        stop_clean = self._send("Stop", conv=conv_clean, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop_clean.get("decision"), "continue")

        # 对照：上轮改码未验证 -> /compact 仍须延续门禁
        conv_dirty = "turn-iso-compact-dirty"
        self._send("PreInvocation", conv=conv_dirty, lastUserInput="改 calc.py", invocationNum=0)
        self._send("PostToolUse", conv=conv_dirty, toolCall={"id": "ed-dirty", "name": "edit_file", "args": {"Path": str(self.workspace / "calc.py")}})
        self._send("PreInvocation", conv=conv_dirty, lastUserInput="/compact 继续收尾", invocationNum=0)
        self.assertTrue(load_session(conv_dirty, data_dir=self.data_dir)["compactCarryoverDirty"])
        stop_dirty = self._send("Stop", conv=conv_dirty, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_dirty.get("decision"), "continue")

    def test_readonly_blind_review_async_launch_receipt_does_not_dirty_readonly_turn(self) -> None:
        """阻塞项 #4A：纯只读回合收到盲审子代理异步启动回执且期间外部改盘时，不得把本轮标脏为改源码。"""
        conv = "turn-iso-ro-review-receipt"
        self.workspace = self.base / "repo_ro_review"
        _create_git_project(self.workspace, value=1)
        rev1 = self._edit_and_pass_turn1(conv)
        self._send("PreInvocation", conv=conv, lastUserInput="请帮我复核一下当前差异", invocationNum=0)
        # 发起只读盲审子代理，并在其返回启动回执前发生外部改盘
        review_call = {
            "id": "sub-ro-rev-1",
            "name": "invoke_subagent",
            "args": {"TypeName": "research", "Role": "对照计划与 Git Diff 执行完工独立盲审", "Prompt": "只读盲审"},
        }
        self._send("PreToolUse", conv=conv, toolCall=review_call)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # external mid review\n", encoding="utf-8")
        launch_receipt = 'Created the following subagent:\n{"conversationId": "sub-ro-conv-99"}'
        self._send("PostToolUse", conv=conv, toolCall=review_call, result=launch_receipt)
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertGreater(int(sess["revision"]), rev1)
        self.assertFalse(sess["turnSourceEdited"], "只读盲审启动回执遇外部改盘不得污染本轮 turnSourceEdited")
        self.assertFalse(sess["dirtySinceLastTest"], "只读盲审启动回执遇外部改盘不得污染本轮 dirtySinceLastTest")

    def test_artifact_only_fail_closed_without_workspace_and_exempt_from_weakening_audit(self) -> None:
        """阻塞项 #5A & #5B：缺失工作区基准时 is_artifact_only_path 必须 fail-closed；写 Artifact 临时测试脚本不触发反削弱断言拦截且不自增 editSeq。"""
        # 5A. 缺失 workspace_paths 与 cwd -> 必须 fail-closed 返回 False
        art_py = self.artifact_dir / "scratch" / "test_probe.py"
        self.assertFalse(is_artifact_only_path(str(art_py), [], str(self.artifact_dir), cwd=None))
        self.assertFalse(is_artifact_only_path(str(art_py), None, str(self.artifact_dir), cwd=""))
        self.assertTrue(is_artifact_only_path(str(art_py), [str(self.workspace)], str(self.artifact_dir), cwd=str(self.workspace)))

        # 5B. 在 Artifact 目录修改临时 test_probe.py 删减断言 / 加 skip -> 不触发反削弱审计，不自增 editSeq，Stop 放行
        conv = "turn-iso-artifact-weakening"
        self._send("PreInvocation", conv=conv, lastUserInput="写个临时排查脚本", invocationNum=0)
        self._send(
            "PostToolUse",
            conv=conv,
            toolCall={
                "id": "edit-art-test",
                "name": "edit_file",
                "args": {
                    "Path": str(art_py),
                    "Target": "def test_x(self):\n    self.assertEqual(1, 1)\n",
                    "Replacement": "@unittest.skip('temp')\ndef test_x(self):\n    pass\n",
                },
            },
        )
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertEqual(int(sess.get("editSeq") or 0), 0, "仅写 Artifact 不应递增 editSeq")
        self.assertEqual(sess.get("assertionFindings") or [], [])
        self.assertEqual(sess.get("testWeakeningEvents") or [], [])
        stop_art = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop_art.get("decision"), "continue", "仅修改 Artifact 临时测试脚本不应触发反削弱断言拦截")

    def test_detect_baseline_mutation_handles_unverified_snapshots_and_scope_change_fail_closed(self) -> None:
        """复审阻塞 #1（1A/1B/1C）：瞬时 unstable 不擦除基线，持续 truncated 与 scope_changed 均按 fail-closed 拦截。"""
        import hooks.engine as engine_mod  # noqa: PLC0415

        # 1A. PostToolUse 瞬时 unstable 不得擦除原可信基线 D2，Stop 恢复 ok/D3 时必须拦截
        conv_1a = "turn-iso-r2-bug1a"
        self.workspace = self.base / "repo_r2_1a"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_1a)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_1a, lastUserInput="脚本改 calc.py", invocationNum=0)
        d2_digest = load_session(conv_1a, data_dir=self.data_dir)["worktree"]["digest"]

        mutate_cmd = f"{sys.executable} -c \"from pathlib import Path; Path('calc.py').write_text('def amount() -> int:\\n    return 3\\n')\""
        self._send("PreToolUse", conv=conv_1a, toolCall={"id": "m-1a", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        orig_sample = engine_mod._sample_worktree_unlocked
        with mock.patch.object(
            engine_mod,
            "_sample_worktree_unlocked",
            return_value={"status": "unstable", "kind": "git", "scopeId": load_session(conv_1a, data_dir=self.data_dir)["worktree"]["scopeId"], "reason": "concurrent_change"},
        ):
            self._send("PostToolUse", conv=conv_1a, exitCode=0, toolCall={"id": "m-1a", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        mid_sess = load_session(conv_1a, data_dir=self.data_dir)
        self.assertEqual(mid_sess["worktree"].get("digest"), d2_digest, "瞬时 unstable 不得擦除既有可信基线 digest")
        stop_1a = self._send("Stop", conv=conv_1a, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_1a.get("decision"), "continue", "Stop 恢复 ok/D3 后应比对原基线 D2 并拦截")

        # 1B. 持续 truncated/file_limit 时 Stop 按 fail-closed 拦截
        conv_1b = "turn-iso-r2-bug1b"
        self.workspace = self.base / "repo_r2_1b"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_1b)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_1b, lastUserInput="批量改盘", invocationNum=0)
        scope_1b = load_session(conv_1b, data_dir=self.data_dir)["worktree"]["scopeId"]
        trunc_snap = {"status": "truncated", "kind": "git", "scopeId": scope_1b, "reason": "file_limit"}
        self._send("PreToolUse", conv=conv_1b, toolCall={"id": "m-1b", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=trunc_snap):
            self._send("PostToolUse", conv=conv_1b, exitCode=0, toolCall={"id": "m-1b", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_1b = self._send("Stop", conv=conv_1b, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_1b.get("decision"), "continue", "写操作回合持续 truncated 无法核实工作树时 Stop 必须 fail-closed 拦截")

        # 1C. 作用域变更（prev_scope != scope_id）不覆写原基线并按 fail-closed 拦截
        conv_1c = "turn-iso-r2-bug1c"
        self.workspace = self.base / "repo_r2_1c"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_1c)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_1c, lastUserInput="切仓改盘", invocationNum=0)
        orig_scope_1c = load_session(conv_1c, data_dir=self.data_dir)["worktree"]["scopeId"]
        diff_scope_snap = {"status": "ok", "kind": "git", "scopeId": "different_scope_99", "digest": "a" * 32}
        self._send("PreToolUse", conv=conv_1c, toolCall={"id": "m-1c", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=diff_scope_snap):
            self._send("PostToolUse", conv=conv_1c, exitCode=0, toolCall={"id": "m-1c", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_1c = self._send("Stop", conv=conv_1c, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_1c.get("decision"), "continue", "写操作回合发生作用域变更必须拦截")
        self.assertEqual(load_session(conv_1c, data_dir=self.data_dir)["worktree"]["scopeId"], orig_scope_1c, "作用域变更不得覆写原有基线 scopeId")
        _ = orig_sample

    def test_async_mutation_not_swallowed_by_blind_review_receipt_or_same_turn_preinvocation(self) -> None:
        """复审阻塞 #2：异步可写子代理改盘后遇盲审启动回执或同回合 PreInvocation，不得静默覆写基线吞掉变更。"""
        # 2A. 遇盲审异步启动回执
        conv = "turn-iso-r2-bug2"
        self.workspace = self.base / "repo_r2_2"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv, lastUserInput="后台改盘并启动盲审", invocationNum=0)
        self._send(
            "PostToolUse",
            conv=conv,
            status="RUNNING",
            toolCall={"id": "sub-w-async", "name": "invoke_subagent", "args": {"TypeName": "pilot-implementer", "Role": "模块实现", "Prompt": "改 calc.py"}},
        )
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # D3 async write\n", encoding="utf-8")
        review_call = {"id": "sub-rev-r2", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "对照计划与 Git Diff 执行完工独立盲审", "Prompt": "盲审"}}
        self._send("PreToolUse", conv=conv, toolCall=review_call)
        self._send("PostToolUse", conv=conv, toolCall=review_call, result='Created the following subagent:\n{"conversationId": "sub-rev-async-2"}')
        sess = load_session(conv, data_dir=self.data_dir)
        self.assertTrue(sess["turnSourceEdited"], "异步写操作改盘遇盲审启动回执必须立即标为 turnSourceEdited")
        self.assertTrue(sess["dirtySinceLastTest"])
        sess["pendingBlindReviews"] = {}
        save_session(sess, data_dir=self.data_dir)
        stop_dec = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_dec.get("decision"), "continue")

        # 2B. 遇同回合 PreInvocation 唤醒（带 transcriptPath 与待对账盲审，命中 hooks/engine.py:3051）
        conv_pre = "turn-iso-r2-bug2-pre"
        self.workspace = self.base / "repo_r2_2_pre"
        _create_git_project(self.workspace, value=1)
        tx = self.base / "brain" / conv_pre / ".system_generated" / "logs" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self._edit_and_pass_turn1(conv_pre)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_pre, lastUserInput="后台改盘并等盲审唤醒", invocationNum=0, transcriptPath=str(tx))
        self._send(
            "PostToolUse",
            conv=conv_pre,
            status="RUNNING",
            transcriptPath=str(tx),
            toolCall={"id": "sub-w-pre", "name": "invoke_subagent", "args": {"TypeName": "pilot-implementer", "Role": "模块实现", "Prompt": "改 calc.py"}},
        )
        # 通过真实盲审启动回执挂入 pendingBlindReviews（此时磁盘仍为 D2），随后异步子代理改盘为 D3，再触发同回合 PreInvocation(invocationNum=1)
        rev_pre_call = {"id": "sub-rev-pre-call", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "对照计划与 Git Diff 执行完工独立盲审", "Prompt": "盲审"}}
        self._send("PreToolUse", conv=conv_pre, transcriptPath=str(tx), toolCall=rev_pre_call)
        self._send(
            "PostToolUse",
            conv=conv_pre,
            transcriptPath=str(tx),
            toolCall=rev_pre_call,
            result='Created the following subagent:\n{"conversationId": "sub-rev-pre-1"}',
        )
        self.assertFalse(load_session(conv_pre, data_dir=self.data_dir)["turnSourceEdited"])
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 3  # D3 async write\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_pre, lastUserInput="后台改盘并等盲审唤醒", invocationNum=1, transcriptPath=str(tx))
        s_after_pre = load_session(conv_pre, data_dir=self.data_dir)
        self.assertTrue(s_after_pre["turnSourceEdited"], "同回合 PreInvocation 唤醒不得静默覆写基线吞掉异步改盘")
        self.assertTrue(s_after_pre["dirtySinceLastTest"])
        s_after_pre["pendingBlindReviews"] = {}
        save_session(s_after_pre, data_dir=self.data_dir)
        stop_pre = self._send("Stop", conv=conv_pre, terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self.assertEqual(stop_pre.get("decision"), "continue")

    def test_three_turn_external_edit_then_readonly_then_compact_does_not_carryover_dirty(self) -> None:
        """复审阻塞 #3：回合 1 测通 → 外部改盘 → 回合 2 纯只读（或回合中外部改盘）→ 回合 3 /compact 不得误置 compactCarryoverDirty。"""
        conv = "turn-iso-r2-bug3"
        self.workspace = self.base / "repo_r2_3"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv)

        # 回合间外部改盘 -> 回合 2 纯只读放行
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv, lastUserInput="帮我看下这份文档差异", invocationNum=0)
        stop2 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop2.get("decision"), "continue")

        # 回合 3 执行 /compact：因本会话并无未验源码修改，不得误置 compactCarryoverDirty
        self._send("PreInvocation", conv=conv, lastUserInput="/compact 梳理下上下文", invocationNum=0)
        sess3 = load_session(conv, data_dir=self.data_dir)
        self.assertFalse(sess3["compactCarryoverDirty"], "跨 3 回合纯外部改盘失效不得误置 compactCarryoverDirty")
        stop3 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertNotEqual(stop3.get("decision"), "continue")

        # 若本会话后续真实修改源码且未验证再 /compact，仍须延续门禁
        self._send("PostToolUse", conv=conv, toolCall={"id": "ed-r3", "name": "edit_file", "args": {"Path": str(self.workspace / "calc.py")}})
        self._send("PreInvocation", conv=conv, lastUserInput="/compact 继续收尾", invocationNum=0)
        self.assertTrue(load_session(conv, data_dir=self.data_dir)["compactCarryoverDirty"])
        stop4 = self._send("Stop", conv=conv, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop4.get("decision"), "continue")

    def test_blind_review_only_scope_changed_invalidates_review_without_overwriting_baseline(self) -> None:
        """观察项补齐：仅存在 passed 盲审且发生 scope_changed 时，必须失效盲审且不覆写原有基线。"""
        conv = "turn-iso-r2-rev-scope"
        self.workspace = self.base / "repo_r2_rev_scope"
        _create_git_project(self.workspace, value=1)
        self._send("PreInvocation", conv=conv, lastUserInput="初始化", invocationNum=0)
        d1 = worktree.snapshot_worktree(self.workspace)
        orig_scope = d1["scopeId"]
        sess = load_session(conv, data_dir=self.data_dir)
        sess["revision"] = 3
        sess["worktree"] = worktree.compact_snapshot(d1)
        sess["checks"] = {}
        sess["postPlanReviewDone"] = True
        sess["blindReview"] = {
            "planId": "p-scope",
            "revision": 3,
            "targetDigest": "1234abcd1234abcd",
            "purpose": "blind_review",
            "agentType": "research",
            "status": "passed",
            "conclusion": "passed",
            "unresolvedCount": 0,
            "unresolvedSummary": [],
        }
        changed = verification.apply_worktree_check(
            sess,
            {"deliveryTestGate": True},
            {"status": "ok", "kind": "git", "scopeId": "other_scope_777", "digest": "b" * 32},
            mark_turn_edited=False,
        )
        self.assertTrue(changed)
        self.assertEqual((sess.get("blindReview") or {}).get("status"), "stale")
        self.assertEqual((sess.get("blindReview") or {}).get("reason"), "scope_changed")
        self.assertFalse(sess["postPlanReviewDone"])
        self.assertEqual(sess["worktree"]["scopeId"], orig_scope)

    def test_cross_turn_without_external_edit_unverified_and_scope_changed_fail_closed(self) -> None:
        """终审阻塞 #1：跨回合无外部改盘（has_cur_pass=True）时，本轮写操作遇 truncated/scope_changed 或瞬时 unstable 均不得放行。"""
        import hooks.engine as engine_mod  # noqa: PLC0415

        mutate_cmd = f"{sys.executable} -c \"from pathlib import Path; Path('calc.py').write_text('def amount() -> int:\\n    return 3\\n')\""

        # A. 跨回合无外部改盘 + 持续 truncated -> Stop 必须 fail-closed 拦截且保持 unknown 投影
        conv_tr = "turn-iso-r3-curpass-trunc"
        self.workspace = self.base / "repo_r3_tr"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_tr)
        self._send("PreInvocation", conv=conv_tr, lastUserInput="用脚本批量改动", invocationNum=0)
        scope_tr = load_session(conv_tr, data_dir=self.data_dir)["worktree"]["scopeId"]
        trunc_snap = {"status": "truncated", "kind": "git", "scopeId": scope_tr, "reason": "file_limit"}
        self._send("PreToolUse", conv=conv_tr, toolCall={"id": "m-r3-tr", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=trunc_snap):
            self._send("PostToolUse", conv=conv_tr, exitCode=0, toolCall={"id": "m-r3-tr", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_tr = self._send("Stop", conv=conv_tr, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_tr.get("decision"), "continue", "无前置外部改盘下写操作遇 truncated 必须拦截")
        s_tr = load_session(conv_tr, data_dir=self.data_dir)
        self.assertTrue(s_tr["turnSourceEdited"])
        self.assertTrue(s_tr["dirtySinceLastTest"])
        self.assertEqual(verification.snapshot(s_tr)[0]["status"], "unknown")

        # B. 跨回合无外部改盘 + scope_changed -> 保留原基线 scopeId 且 Stop 必须拦截
        conv_sc = "turn-iso-r3-curpass-scope"
        self.workspace = self.base / "repo_r3_sc"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_sc)
        self._send("PreInvocation", conv=conv_sc, lastUserInput="脚本切仓改盘", invocationNum=0)
        orig_sc = load_session(conv_sc, data_dir=self.data_dir)["worktree"]["scopeId"]
        diff_sc_snap = {"status": "ok", "kind": "git", "scopeId": "other_scope_r3", "digest": "c" * 32}
        self._send("PreToolUse", conv=conv_sc, toolCall={"id": "m-r3-sc", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=diff_sc_snap):
            self._send("PostToolUse", conv=conv_sc, exitCode=0, toolCall={"id": "m-r3-sc", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_sc = self._send("Stop", conv=conv_sc, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_sc.get("decision"), "continue", "无前置外部改盘下写操作遇 scope_changed 必须拦截")
        s_sc = load_session(conv_sc, data_dir=self.data_dir)
        self.assertTrue(s_sc["turnSourceEdited"])
        self.assertEqual(s_sc["worktree"]["scopeId"], orig_sc)

        # C. has_unbound_cur_pass=True 时 PostToolUse 瞬时 unstable 不得擦除 session["worktree"]["digest"]
        conv_ub = "turn-iso-r3-unbound-unstable"
        self.workspace = self.base / "repo_r3_ub"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_ub)
        s_ub = load_session(conv_ub, data_dir=self.data_dir)
        d1_ub = s_ub["worktree"]["digest"]
        # 模拟历史 passed 项缺失 treeDigest（仅依赖 session["worktree"]["digest"] 基线）
        for entry in (s_ub.get("checks") or {}).values():
            entry.pop("treeDigest", None)
        save_session(s_ub, data_dir=self.data_dir)
        self._send("PreInvocation", conv=conv_ub, lastUserInput="脚本改 calc.py", invocationNum=0)
        self._send("PreToolUse", conv=conv_ub, toolCall={"id": "m-r3-ub", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        with mock.patch.object(
            engine_mod,
            "_sample_worktree_unlocked",
            return_value={"status": "unstable", "kind": "git", "scopeId": s_ub["worktree"]["scopeId"], "reason": "concurrent_change"},
        ):
            self._send("PostToolUse", conv=conv_ub, exitCode=0, toolCall={"id": "m-r3-ub", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        self.assertEqual(load_session(conv_ub, data_dir=self.data_dir)["worktree"].get("digest"), d1_ub, "非终态瞬时 unstable 不得擦除既有可信 worktree digest")
        stop_ub = self._send("Stop", conv=conv_ub, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_ub.get("decision"), "continue", "Stop 恢复 ok/D3 后应凭原基线 D1 检出变异并拦截")

    def test_r4_fail_closed_idempotency_brake3_unknown_gap_and_scope_edges(self) -> None:
        """第 4 轮盲审 3 项状态机边角回归：刹车 3 幂等不虚增 rev、清空残留 lastUnknownGapKey、scope_changed 边缘分支。"""
        import hooks.engine as engine_mod  # noqa: PLC0415

        mutate_cmd = f"{sys.executable} -c \"from pathlib import Path; Path('calc.py').write_text('def amount() -> int:\\n    return 3\\n')\""

        # 1. 阻塞项 1（not has_cur_pass 与 has_cur_pass 两条路径）：第 1 次 Stop 拦截后，无新动作第 2 次 Stop 须由刹车 3 放行且不虚增 revision
        conv_b1 = "turn-iso-r4-brake3-nocp"
        self.workspace = self.base / "repo_r4_b1"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_b1)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2  # D2 external\n", encoding="utf-8")
        self._send("PreInvocation", conv=conv_b1, lastUserInput="批量改盘", invocationNum=0)
        scope_b1 = load_session(conv_b1, data_dir=self.data_dir)["worktree"]["scopeId"]
        trunc_b1 = {"status": "truncated", "kind": "git", "scopeId": scope_b1, "reason": "file_limit"}
        self._send("PreToolUse", conv=conv_b1, toolCall={"id": "m-r4-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=trunc_b1):
            self._send("PostToolUse", conv=conv_b1, exitCode=0, toolCall={"id": "m-r4-1", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_1 = self._send("Stop", conv=conv_b1, terminationReason="NO_TOOL_CALL", fullyIdle=True)
            rev_after_1 = int(load_session(conv_b1, data_dir=self.data_dir)["revision"])
            # 无新动作再次 Stop：不得再次递增 revision，且刹车 3 必须放行
            stop_2 = self._send("Stop", conv=conv_b1, terminationReason="NO_TOOL_CALL", fullyIdle=True)
            rev_after_2 = int(load_session(conv_b1, data_dir=self.data_dir)["revision"])
        self.assertEqual(stop_1.get("decision"), "continue")
        self.assertEqual(rev_after_2, rev_after_1, "连续无进展 Stop 不得重复调用 edited() 虚增 revision")
        self.assertNotEqual(stop_2.get("decision"), "continue", "连续无进展第 2 次 Stop 应命中刹车 3 放行")

        # 2. 阻塞项 2：回合 1 曾残留 lastUnknownGapKey 后跑通测试，回合 2 无外部改盘写盘遇 truncated 首次 Stop 绝不得跳过绕过
        conv_b2 = "turn-iso-r4-gapkey"
        self.workspace = self.base / "repo_r4_b2"
        _create_git_project(self.workspace, value=1)
        self._send("PreInvocation", conv=conv_b2, lastUserInput="回合 1 改码", invocationNum=0)
        self._send("PostToolUse", conv=conv_b2, toolCall={"id": "e-r4-2", "name": "edit_file", "args": {"Path": str(self.workspace / "calc.py")}})
        # 首次跑测试缺退出码 -> unknown -> Stop 拉回写入 lastUnknownGapKey
        self._send("PreToolUse", conv=conv_b2, toolCall={"id": "c-unk", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self._send("PostToolUse", conv=conv_b2, toolCall={"id": "c-unk", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self.assertEqual(self._send("Stop", conv=conv_b2, terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")
        self.assertTrue(load_session(conv_b2, data_dir=self.data_dir).get("lastUnknownGapKey"))
        # 同版本补跑测试通过 -> 必须清空 lastUnknownGapKey
        self._send("PreToolUse", conv=conv_b2, toolCall={"id": "c-ok", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self._send("PostToolUse", conv=conv_b2, exitCode=0, toolCall={"id": "c-ok", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self.assertEqual(load_session(conv_b2, data_dir=self.data_dir).get("lastUnknownGapKey"), "")
        self.assertNotEqual(self._send("Stop", conv=conv_b2, terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")
        # 回合 2 无外部改盘 + 写命令遇 truncated -> 首次 Stop 必须拦截（即使人为回填旧 gapKey 也会因首次变脏清空）
        self._send("PreInvocation", conv=conv_b2, lastUserInput="回合 2 脚本改盘", invocationNum=0)
        scope_b2 = load_session(conv_b2, data_dir=self.data_dir)["worktree"]["scopeId"]
        trunc_b2 = {"status": "truncated", "kind": "git", "scopeId": scope_b2, "reason": "file_limit"}
        self._send("PreToolUse", conv=conv_b2, toolCall={"id": "m-r4-2", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=trunc_b2):
            self._send("PostToolUse", conv=conv_b2, exitCode=0, toolCall={"id": "m-r4-2", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_b2_first = self._send("Stop", conv=conv_b2, terminationReason="NO_TOOL_CALL", fullyIdle=True)
            stop_b2_second = self._send("Stop", conv=conv_b2, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_b2_first.get("decision"), "continue", "回合 2 写操作遇 truncated 首次 Stop 绝不得因旧 lastUnknownGapKey 放行")
        self.assertNotEqual(stop_b2_second.get("decision"), "continue", "无新动作第 2 次 Stop 应由刹车 3 放行")

        # 3A. prev_wt 缺 scopeId 仅 entry 含 treeScope 时遇异 scope_id -> 仍须 fail-closed 置脏
        conv_3a = "turn-iso-r4-scope-entry-only"
        self.workspace = self.base / "repo_r4_3a"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_3a)
        s_3a = load_session(conv_3a, data_dir=self.data_dir)
        s_3a["worktree"] = {}  # 清空 session.worktree，仅保留 checks entry 中的 treeScope
        save_session(s_3a, data_dir=self.data_dir)
        self._send("PreInvocation", conv=conv_3a, lastUserInput="脚本切仓", invocationNum=0)
        diff_sc_3a = {"status": "ok", "kind": "git", "scopeId": "different_scope_3a", "digest": "d" * 32}
        self._send("PreToolUse", conv=conv_3a, toolCall={"id": "m-r4-3a", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", return_value=diff_sc_3a):
            self._send("PostToolUse", conv=conv_3a, exitCode=0, toolCall={"id": "m-r4-3a", "name": "run_command", "args": {"CommandLine": mutate_cmd}})
            stop_3a = self._send("Stop", conv=conv_3a, terminationReason="NO_TOOL_CALL", fullyIdle=True)
        self.assertEqual(stop_3a.get("decision"), "continue", "仅 entry 含 treeScope 时遇 scope_changed 亦须 fail-closed 拦截")

        # 3B. 非 ok 未核实快照携带不同 scopeId -> 不得覆写原基线 worktree.scopeId
        conv_3b = "turn-iso-r4-unverified-diff-scope"
        self.workspace = self.base / "repo_r4_3b"
        _create_git_project(self.workspace, value=1)
        self._edit_and_pass_turn1(conv_3b)
        s_3b = load_session(conv_3b, data_dir=self.data_dir)
        orig_scope_3b = s_3b["worktree"]["scopeId"]
        verification.apply_worktree_check(
            s_3b,
            {"deliveryTestGate": True},
            {"status": "truncated", "kind": "git", "scopeId": "evil_other_scope_3b", "reason": "time_limit"},
            mark_turn_edited=True,
            detect_baseline_mutation=True,
            fail_closed_on_unverified=True,
        )
        self.assertEqual(s_3b["worktree"].get("scopeId"), orig_scope_3b, "非 ok 快照携带异 scopeId 不得覆写原基线 scopeId")
        self.assertEqual(s_3b["worktree"].get("reason"), "scope_changed")


if __name__ == "__main__":
    unittest.main()
