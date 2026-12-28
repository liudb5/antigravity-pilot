"""AGY Pilot P0 (A1-A3) 回归测试：回调可信度 (AGY-02) 与工作树内容版本校验 (AGY-01)。

所有用例均在临时目录中运行，通过真实子进程执行测试并采集原始退出码；
不依赖个人会话或写死的绝对路径。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import verification  # noqa: E402
from hooks.config import save_config  # noqa: E402
from hooks.engine import process_hook_event  # noqa: E402
from hooks.state import (  # noqa: E402
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
    save_session,
)

CALC_TEST_CMD = f"{sys.executable} -m unittest test_calc.py"
ENGINE_SCRIPT = ROOT / "hooks" / "engine.py"
CLI_SCRIPT = ROOT / "scripts" / "pilot_cli.py"


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Pilot Test")
    env.setdefault("GIT_AUTHOR_EMAIL", "pilot@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Pilot Test")
    env.setdefault("GIT_COMMITTER_EMAIL", "pilot@example.com")
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )


def _run_real_calc_test(cwd: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "test_calc.py"],
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _create_calc_project(root: Path, *, init_git: bool = False, value: int = 1) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "calc.py").write_text(
        f"def amount() -> int:\n    return {value}\n",
        encoding="utf-8",
    )
    (root / "test_calc.py").write_text(
        "import unittest\n"
        "from calc import amount\n\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_amount(self):\n"
        "        self.assertEqual(amount(), 1)\n",
        encoding="utf-8",
    )
    (root / ".gitignore").write_text("__pycache__/\n*.pyc\n.cache/\n", encoding="utf-8")
    (root / "README.md").write_text("# calc demo\n", encoding="utf-8")
    if init_git:
        _run_git(root, "init", "-q")
        _run_git(root, "add", ".")
        _run_git(root, "commit", "-q", "-m", "init")


def _write_project_config(workspace: Path, cmd: str = CALC_TEST_CMD) -> None:
    cfg_dir = workspace / ".agents"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "agy-pilot.json").write_text(
        json.dumps(
            {
                "deliveryTestGate": True,
                "deliveryTestCmd": cmd,
                "planApprovalGuard": False,
                "postPlanBlindReview": False,
                "maxRetries": 3,
                "circuitBreakerThreshold": 5,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _invoke_engine_cli(
    payload: dict[str, Any],
    data_dir: Path,
    *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    env = os.environ.copy()
    env["PLUGIN_DATA"] = str(data_dir)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, str(ENGINE_SCRIPT)],
        input=json.dumps(payload, ensure_ascii=False),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=True,
    )
    raw = proc.stdout.strip()
    return json.loads(raw) if raw else {}


class _P0BaseTest(unittest.TestCase):
    def _make_env(self, *, init_git: bool = False, value: int = 1, conv: str = "p0-conv") -> tuple[Path, Path]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        workspace = base / "repo"
        data_dir = base / "plugin-data"
        _create_calc_project(workspace, init_git=init_git, value=value)
        save_config(
            {
                "deliveryTestGate": True,
                "deliveryTestCmd": CALC_TEST_CMD,
                "planApprovalGuard": False,
                "postPlanBlindReview": False,
                "maxRetries": 3,
                "circuitBreakerThreshold": 5,
            },
            data_dir=data_dir,
        )
        self.conv = conv
        self.workspace = workspace
        self.data_dir = data_dir
        return workspace, data_dir

    def send(self, event: str, **fields: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "conversationId": self.conv,
            "workspacePaths": [str(self.workspace)],
            "cwd": str(self.workspace),
            "hookEventName": event,
            **fields,
        }
        return process_hook_event(payload, data_dir=self.data_dir)

    def send_cli(self, event: str, *, extra_env: dict[str, str] | None = None, **fields: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "conversationId": self.conv,
            "workspacePaths": [str(self.workspace)],
            "cwd": str(self.workspace),
            "hookEventName": event,
            **fields,
        }
        return _invoke_engine_cli(payload, self.data_dir, extra_env=extra_env)

    def edit_calc_via_hook(self, value: int = 1, *, call_id: str = "edit-1", step: int | None = None) -> None:
        (self.workspace / "calc.py").write_text(
            f"def amount() -> int:\n    return {value}\n",
            encoding="utf-8",
        )
        extra: dict[str, Any] = {}
        if step is not None:
            extra["stepIdx"] = step
        self.send(
            "PostToolUse",
            toolCall={"id": call_id, "name": "edit_file", "args": {"Path": "calc.py"}},
            **extra,
        )

    def pre_cmd(self, cmd: str = CALC_TEST_CMD, *, call_id: str = "cmd-1", cwd: str | None = None, step: int | None = None) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if step is not None:
            extra["stepIdx"] = step
        args: dict[str, Any] = {"CommandLine": cmd}
        if cwd is not None:
            args["Cwd"] = cwd
        return self.send("PreToolUse", toolCall={"id": call_id, "name": "run_command", "args": args}, **extra)

    def post_cmd(self, cmd: str = CALC_TEST_CMD, *, call_id: str = "cmd-1", cwd: str | None = None, **fields: Any) -> dict[str, Any]:
        args: dict[str, Any] = {"CommandLine": cmd}
        if cwd is not None:
            args["Cwd"] = cwd
        return self.send("PostToolUse", toolCall={"id": call_id, "name": "run_command", "args": args}, **fields)

    def stop(self) -> dict[str, Any]:
        return self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)

    def check_status(self) -> str:
        session = load_session(self.conv, data_dir=self.data_dir)
        rows = verification.snapshot(session)
        self.assertTrue(rows, "期望至少存在一条检查记录")
        return rows[0]["status"]


class TestA2CallbackCredibility(_P0BaseTest):
    """AGY-02：缺少退出码或仅工具成功态时绝不记为 passed。"""

    def test_agy02_missing_fields_callback_must_not_pass(self) -> None:
        self._make_env(init_git=False, value=2, conv="agy02-missing")
        self.send("PreInvocation", lastUserInput="Fix calc")
        self.edit_calc_via_hook(value=2)
        proc = _run_real_calc_test(self.workspace)
        self.assertEqual(proc.returncode, 1, f"前置失败测试应退出 1: {proc.stdout}")

        self.pre_cmd(call_id="c-miss")
        # 宿主回调同时省略 exitCode、error、status、transcriptPath
        self.post_cmd(call_id="c-miss")

        session = load_session(self.conv, data_dir=self.data_dir)
        rows = verification.snapshot(session)
        self.assertEqual(rows[0]["status"], "unknown", f"缺字段回调不得记为 {rows[0]['status']}")
        self.assertIsNone(verification.verdict(session))
        decision = self.stop()
        self.assertEqual(decision.get("decision"), "continue")

    def test_agy02_cli_replay_success_status_without_exit_code_must_not_pass(self) -> None:
        self._make_env(init_git=False, value=2, conv="agy02-cli-success")
        self.send_cli("PreInvocation", lastUserInput="Fix calc")
        self.send_cli(
            "PostToolUse",
            toolCall={"id": "e1", "name": "edit_file", "args": {"Path": "calc.py"}},
        )
        proc = _run_real_calc_test(self.workspace)
        self.assertEqual(proc.returncode, 1)

        self.send_cli(
            "PreToolUse",
            toolCall={"id": "c-ok", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        self.send_cli(
            "PostToolUse",
            status="SUCCESS",
            toolCall={"id": "c-ok", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )

        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

    def test_agy02_cli_replay_explicit_exit_zero_passes(self) -> None:
        self._make_env(init_git=False, value=1, conv="agy02-cli-zero")
        self.send_cli("PreInvocation", lastUserInput="Fix calc")
        self.send_cli(
            "PostToolUse",
            toolCall={"id": "e1", "name": "edit_file", "args": {"Path": "calc.py"}},
        )
        proc = _run_real_calc_test(self.workspace)
        self.assertEqual(proc.returncode, 0)

        self.send_cli(
            "PreToolUse",
            toolCall={"id": "c-0", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        self.send_cli(
            "PostToolUse",
            status="SUCCESS",
            exitCode=0,
            toolCall={"id": "c-0", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )

        self.assertEqual(self.check_status(), "passed")
        self.assertNotEqual(self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

    def test_agy02_controls_explicit_exit_codes_and_states(self) -> None:
        # 明确 0
        self._make_env(value=1, conv="ctrl-0")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="c0")
        self.post_cmd(call_id="c0", exitCode=0)
        self.assertEqual(self.check_status(), "passed")
        self.assertNotEqual(self.stop().get("decision"), "continue")

        # 明确 1
        self._make_env(value=2, conv="ctrl-1")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(2)
        self.pre_cmd(call_id="c1")
        self.post_cmd(call_id="c1", exitCode=1)
        self.assertEqual(self.check_status(), "failed")
        self.assertEqual(self.stop().get("decision"), "continue")

        # 明确 null
        self._make_env(value=1, conv="ctrl-null")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="cn")
        self.post_cmd(call_id="cn", exitCode=None)
        self.assertEqual(self.check_status(), "unknown")

        # 运行中 RUNNING
        self._make_env(value=1, conv="ctrl-run")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="cr")
        self.post_cmd(call_id="cr", status="RUNNING")
        self.assertEqual(self.check_status(), "unknown")

        # 取消 CANCELLED 不构成通过
        self._make_env(value=1, conv="ctrl-cancel")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="cc")
        self.post_cmd(call_id="cc", status="CANCELLED")
        self.assertNotEqual(self.check_status(), "passed")
        self.assertIsNot(verification.verdict(load_session(self.conv, data_dir=self.data_dir)), True)

        # 无匹配日志
        self._make_env(value=1, conv="ctrl-empty-log")
        tx = self.data_dir / "empty.jsonl"
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="check", transcriptPath=str(tx))
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="cl")
        self.post_cmd(call_id="cl", transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")

        # 明确失败与成功冲突（status=ERROR + exitCode=0）
        self._make_env(value=1, conv="ctrl-conflict")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="cf")
        self.post_cmd(call_id="cf", status="ERROR", exitCode=0)
        self.assertEqual(self.check_status(), "failed")

    def test_agy02_late_transcript_reconciles_once(self) -> None:
        self._make_env(value=1, conv="agy02-late")
        tx = self.data_dir / "transcript.jsonl"
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="check", transcriptPath=str(tx))
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="late-1", step=10)
        # 首次回调缺 exitCode -> unknown 并入队
        self.post_cmd(call_id="late-1", stepIdx=10, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")

        # 迟到日志落盘，退出 0
        rec = {
            "type": "TOOL_RESULT",
            "tool_call_id": "late-1",
            "step_index": 10,
            "status": "SUCCESS",
            "content": "Command exited with code 0\nOK\n",
        }
        tx.write_text(json.dumps(rec) + "\n", encoding="utf-8")
        decision = self.send(
            "Stop",
            terminationReason="NO_TOOL_CALL",
            fullyIdle=True,
            transcriptPath=str(tx),
        )
        self.assertNotEqual(decision.get("decision"), "continue")
        self.assertEqual(self.check_status(), "passed")
        session = load_session(self.conv, data_dir=self.data_dir)
        stats = session.get("evidenceStats") or {}
        self.assertGreaterEqual(int(stats.get("reconciledPass") or 0), 1)
        self.assertEqual(session.get("pendingReconciles"), [])

        # 再次 Stop 不应重复补证计次
        before = int(stats.get("reconciledPass") or 0)
        self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        after = int((load_session(self.conv, data_dir=self.data_dir).get("evidenceStats") or {}).get("reconciledPass") or 0)
        self.assertEqual(after, before)

    def test_agy02_cancelled_and_stale_success_cannot_override_failure(self) -> None:
        self._make_env(value=2, conv="agy02-order")
        tx = self.data_dir / "tx-order.jsonl"
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="check", transcriptPath=str(tx))
        self.edit_calc_via_hook(2)

        # 调用 1：取消后迟到成功
        self.pre_cmd(call_id="c-cancel", step=5)
        self.post_cmd(call_id="c-cancel", status="CANCELLED", stepIdx=5, transcriptPath=str(tx))
        self.post_cmd(call_id="c-cancel", status="SUCCESS", exitCode=0, stepIdx=5, transcriptPath=str(tx))
        self.assertNotEqual(self.check_status(), "passed")

        # 调用 2（较旧）先启动；调用 3（较新）启动并明确失败；调用 2 迟到成功不得覆盖调用 3 的失败
        self.pre_cmd(call_id="c-old", step=6)
        self.pre_cmd(call_id="c-new", step=7)
        self.post_cmd(call_id="c-new", exitCode=1, stepIdx=7, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "failed")
        self.post_cmd(call_id="c-old", exitCode=0, stepIdx=6, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "failed")
        # 未知回调也不得清除失败
        self.pre_cmd(call_id="c-unk", step=8)
        self.post_cmd(call_id="c-unk", stepIdx=8, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "failed")

    def test_agy02_non_command_edit_keeps_existing_semantics(self) -> None:
        self._make_env(value=1, conv="agy02-edit")
        self.send("PreInvocation", lastUserInput="edit")
        # edit_file 没有 exitCode / status，仍应推进 revision 且不记失败
        self.edit_calc_via_hook(1)
        session = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(session["revision"], 1)
        self.assertTrue(session["dirtySinceLastTest"])
        self.assertEqual(session["consecutiveCmdFailures"], 0)

    def test_agy02_legacy_passed_without_exit_code_requires_reverification(self) -> None:
        self._make_env(value=1, conv="agy02-legacy")
        session = load_session(self.conv, data_dir=self.data_dir)
        key = verification.identity(CALC_TEST_CMD)
        session["revision"] = 1
        session["turnSourceEdited"] = True
        session["requiredChecks"] = {key: CALC_TEST_CMD}
        session["checks"] = {
            key: {"name": CALC_TEST_CMD, "revision": 1, "status": "passed", "exitCode": None, "seq": 1}
        }
        save_session(session, data_dir=self.data_dir)

        reloaded = load_session(self.conv, data_dir=self.data_dir)
        self.assertFalse(reloaded["stateRecovered"], "旧记录应可读，不应被判为损坏")
        rows = verification.snapshot(reloaded)
        self.assertEqual(rows[0]["status"], "unknown", "缺乏可信退出码的旧 passed 记录再用于交付时须补证")
        self.assertIsNone(verification.verdict(reloaded))
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy02_report_handoff_cli_stop_consistent(self) -> None:
        self._make_env(value=2, conv="agy02-consistent")
        self.send("PreInvocation", lastUserInput="check")
        self.edit_calc_via_hook(2)
        self.pre_cmd(call_id="c-1")
        self.post_cmd(call_id="c-1")

        report = build_verification_report(self.conv, data_dir=self.data_dir)
        handoff = build_session_handoff_markdown(self.conv, data_dir=self.data_dir)
        cli_proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT), "--data-dir", str(self.data_dir), "--verification", self.conv],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        cli_out = cli_proc.stdout
        stop_dec = self.stop()

        self.assertEqual(report["checks"][0]["status"], "unknown")
        self.assertIsNone(report["passed"])
        self.assertIn("结果不明", handoff["markdown"])
        self.assertIn("结果不明", cli_out)
        self.assertEqual(stop_dec.get("decision"), "continue")


class TestA3WorktreeBinding(_P0BaseTest):
    """AGY-01：测试结果必须绑定实际工作树内容摘要。"""

    def _pass_initial_test(self, *, conv: str, init_git: bool = True, call_id: str = "pass-1") -> None:
        self._make_env(init_git=init_git, value=1, conv=conv)
        self.send("PreInvocation", lastUserInput="Update calc and verify")
        self.edit_calc_via_hook(1, call_id="edit-init")
        proc = _run_real_calc_test(self.workspace)
        self.assertEqual(proc.returncode, 0, f"初始测试应通过: {proc.stdout}")
        self.pre_cmd(call_id=call_id)
        self.post_cmd(call_id=call_id, exitCode=0)
        self.assertEqual(self.check_status(), "passed")

    def test_agy01_external_write_invalidates_pass(self) -> None:
        self._pass_initial_test(conv="agy01-external", init_git=True)
        # 外部直接写入磁盘，绕过主会话 edit_file Hook
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        decision = self.stop()
        self.assertEqual(decision.get("decision"), "continue", "外部修改后首次 Stop 不得放行")
        self.assertEqual(self.check_status(), "stale")
        self.assertIsNot(verification.verdict(load_session(self.conv, data_dir=self.data_dir)), True)

    def test_agy01_terminal_script_write_invalidates_pass(self) -> None:
        self._pass_initial_test(conv="agy01-terminal", init_git=True)
        mutate_cmd = (
            f"{sys.executable} -c \"from pathlib import Path; "
            "Path('calc.py').write_text('def amount() -> int:\\n    return 2\\n')\""
        )
        self.pre_cmd(cmd=mutate_cmd, call_id="mut-1")
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        self.post_cmd(cmd=mutate_cmd, call_id="mut-1", exitCode=0)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        decision = self.stop()
        self.assertEqual(decision.get("decision"), "continue", "终端脚本修改后首次 Stop 不得放行")
        self.assertEqual(self.check_status(), "stale")

    def test_agy01_subagent_write_invalidates_pass(self) -> None:
        self._pass_initial_test(conv="agy01-subagent", init_git=True)
        # 子任务在磁盘写入，子任务自身 PostToolUse 会被跳过；随后主会话 invoke_subagent 返回
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.send(
            "PostToolUse",
            isSubagent=True,
            toolCall={"id": "sub-edit", "name": "edit_file", "args": {"Path": "calc.py"}},
        )
        self.send(
            "PostToolUse",
            toolCall={"id": "sub-call", "name": "invoke_subagent", "args": {"TypeName": "pilot-implementer"}},
            status="SUCCESS",
        )
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        decision = self.stop()
        self.assertEqual(decision.get("decision"), "continue", "子任务修改后首次 Stop 不得放行")
        self.assertEqual(self.check_status(), "stale")

    def test_agy01_main_session_edit_and_unmodified_controls(self) -> None:
        # 未修改对照：通过并放行
        self._pass_initial_test(conv="agy01-clean", init_git=True)
        self.assertNotEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "passed")

        # 主会话 edit_file 对照：推进 rN 并标 stale
        self._pass_initial_test(conv="agy01-main-edit", init_git=True)
        before_rev = load_session(self.conv, data_dir=self.data_dir)["revision"]
        self.edit_calc_via_hook(2, call_id="edit-2")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        after_rev = load_session(self.conv, data_dir=self.data_dir)["revision"]
        self.assertGreater(after_rev, before_rev)
        self.assertEqual(self.check_status(), "stale")
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_cli_replay_external_write_vs_unmodified(self) -> None:
        # CLI 正例
        self._make_env(init_git=True, value=1, conv="agy01-cli-ok")
        self.send_cli("PreInvocation", lastUserInput="verify")
        self.send_cli("PostToolUse", toolCall={"id": "e1", "name": "edit_file", "args": {"Path": "calc.py"}})
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 0)
        self.send_cli("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self.send_cli(
            "PostToolUse",
            exitCode=0,
            toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        self.assertNotEqual(self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

        # CLI 反例：外部修改
        self._make_env(init_git=True, value=1, conv="agy01-cli-bad")
        self.send_cli("PreInvocation", lastUserInput="verify")
        self.send_cli("PostToolUse", toolCall={"id": "e1", "name": "edit_file", "args": {"Path": "calc.py"}})
        self.send_cli("PreToolUse", toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}})
        self.send_cli(
            "PostToolUse",
            exitCode=0,
            toolCall={"id": "c1", "name": "run_command", "args": {"CommandLine": CALC_TEST_CMD}},
        )
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        self.assertEqual(self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"), "continue")

    def test_agy01_mid_test_modification_blocks_pass(self) -> None:
        self._make_env(init_git=True, value=1, conv="agy01-mid")
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="c-mid")
        # 测试运行期间源码被修改
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        # 旧测试回调 exitCode=0 到达
        self.post_cmd(call_id="c-mid", exitCode=0)

        self.assertNotEqual(self.check_status(), "passed", "执行中修改源码不得认证通过")
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_git_staged_untracked_and_deleted_files(self) -> None:
        # 仅暂存差异
        self._pass_initial_test(conv="agy01-staged", init_git=True)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        _run_git(self.workspace, "add", "calc.py")
        self.assertEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "stale")

        # 新增未跟踪源码文件
        self._pass_initial_test(conv="agy01-untracked", init_git=True)
        (self.workspace / "extra.py").write_text("X = 1\n", encoding="utf-8")
        self.assertEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "stale")

        # 删除已跟踪源码文件
        self._pass_initial_test(conv="agy01-deleted", init_git=True)
        (self.workspace / "calc.py").unlink()
        self.assertEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "stale")

    def test_agy01_ignored_artifacts_and_docs_do_not_invalidate(self) -> None:
        self._pass_initial_test(conv="agy01-ignored", init_git=True)
        cache_dir = self.workspace / "__pycache__"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "calc.pyc").write_bytes(b"bytecode")
        (self.workspace / "README.md").write_text("# updated doc\n", encoding="utf-8")

        self.assertNotEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "passed")

    def test_agy01_restart_recovery_preserves_and_checks_tree(self) -> None:
        self._pass_initial_test(conv="agy01-restart", init_git=True)
        # 模拟重启：用独立 CLI 子进程重新加载磁盘 session
        self.assertNotEqual(
            self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"),
            "continue",
        )
        # 修改后再由新进程 Stop
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(
            self.send_cli("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True).get("decision"),
            "continue",
        )

    def test_agy01_different_dirs_same_command_isolated(self) -> None:
        self._make_env(init_git=True, value=1, conv="agy01-dirs")
        sub_dir = self.workspace / "sub"
        _create_calc_project(sub_dir, init_git=False, value=1)
        _run_git(self.workspace, "add", "sub")
        _run_git(self.workspace, "commit", "-q", "-m", "add sub")

        self.send("PreInvocation", lastUserInput="verify root")
        self.edit_calc_via_hook(1)
        # 在 sub 目录跑同名命令
        self.pre_cmd(call_id="c-sub", cwd=str(sub_dir))
        self.post_cmd(call_id="c-sub", cwd=str(sub_dir), exitCode=0)

        # 根目录必需检查仍未通过
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_non_git_declared_file_tracked(self) -> None:
        self._pass_initial_test(conv="agy01-nongit", init_git=False)
        # 非 Git 目录下，外部修改已声明的 calc.py 必须失效
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        self.assertEqual(self.stop().get("decision"), "continue")
        self.assertEqual(self.check_status(), "stale")

    def test_agy01_snapshot_limit_marks_unknown_and_counts(self) -> None:
        self._pass_initial_test(conv="agy01-limit", init_git=True)
        # 通过环境变量把字节上限设为 1 字节，模拟超限无法取得完整快照
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 1\n# padding\n", encoding="utf-8")
        dec = self.send_cli(
            "Stop",
            terminationReason="NO_TOOL_CALL",
            fullyIdle=True,
            extra_env={"AGY_PILOT_WORKTREE_MAX_BYTES": "1"},
        )
        self.assertEqual(dec.get("decision"), "continue")
        self.assertEqual(self.check_status(), "unknown")
        stats = load_session(self.conv, data_dir=self.data_dir).get("evidenceStats") or {}
        self.assertGreaterEqual(int(stats.get("worktreeOverflows") or 0), 1)

    def test_agy01_missing_start_snapshot_in_git_marks_unknown(self) -> None:
        self._make_env(init_git=True, value=1, conv="agy01-nostart")
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        # 跳过 PreToolUse 直接发 PostToolUse，缺少起点工作树快照
        self.post_cmd(call_id="c-nostart", exitCode=0)
        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_non_git_real_declared_file_missing_start_blocks_delayed_pass(self) -> None:
        """非 Git 工作区存在真实声明的 calc.py、缺 PreToolUse 起点时，延迟退出 0 不得放行已改动实现。"""
        self._make_env(init_git=False, value=1, conv="agy01-nongit-nostart")
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        orig = _run_real_calc_test(self.workspace).returncode
        self.assertEqual(orig, 0)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        # 跳过 PreToolUse，直接发送延迟的 exitCode=0
        self.post_cmd(call_id="delayed", exitCode=orig)
        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_non_git_real_declared_file_missing_start_late_reconcile_blocks(self) -> None:
        """非 Git 工作区存在真实声明文件、缺起点且首次回调缺回执，后续 transcript 补证退出 0 也不得放行。"""
        self._make_env(init_git=False, value=1, conv="agy01-nongit-nostart-late")
        tx = self.data_dir / "tx-nongit-nostart.jsonl"
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(1)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.post_cmd(call_id="delayed-late", stepIdx=12, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")

        tx.write_text(
            json.dumps({
                "type": "TOOL_RESULT",
                "tool_call_id": "delayed-late",
                "step_index": 12,
                "status": "SUCCESS",
                "content": "Command exited with code 0\nOK\n",
            }) + "\n",
            encoding="utf-8",
        )
        dec = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(dec.get("decision"), "continue")

    def test_agy01_synthetic_non_git_without_files_still_passes_without_pre(self) -> None:
        """纯合成无真实文件的非 Git 测试，缺 PreToolUse 起点但带明确 exitCode=0 时仍保持兼容通过。"""
        self._make_env(init_git=False, value=1, conv="agy01-synthetic-ok")
        self.send("PreInvocation", lastUserInput="verify")
        # 声明一个磁盘上不存在的源文件
        self.send(
            "PostToolUse",
            toolCall={"id": "edit-ghost", "name": "edit_file", "args": {"Path": "ghost.py"}},
        )
        self.post_cmd(call_id="c-synth", exitCode=0)
        self.assertEqual(self.check_status(), "passed")
        self.assertNotEqual(self.stop().get("decision"), "continue")

    def test_agy01_git_stop_missing_root_cannot_keep_passed(self) -> None:
        """Git 工作区通过后，Stop 缺少目录（cwd/workspacePaths 均为空）不得沿用旧 passed。"""
        self._pass_initial_test(conv="agy01-missing-root", init_git=True)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        dec = self.send(
            "Stop",
            terminationReason="NO_TOOL_CALL",
            fullyIdle=True,
            cwd="",
            workspacePaths=[],
        )
        self.assertEqual(dec.get("decision"), "continue")
        self.assertEqual(self.check_status(), "unknown")

    def test_agy01_git_stop_scope_change_or_git_removed_cannot_keep_passed(self) -> None:
        """Git 工作区通过后，Stop 切换到另一仓库或删除 .git 不得沿用旧 passed。"""
        # 切换到另一 Git 仓库
        self._pass_initial_test(conv="agy01-stop-scope", init_git=True)
        other = self.workspace.parent / "other-repo"
        _create_calc_project(other, init_git=True, value=1)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        dec = self.send(
            "Stop",
            terminationReason="NO_TOOL_CALL",
            fullyIdle=True,
            cwd=str(other),
            workspacePaths=[str(other)],
        )
        self.assertEqual(dec.get("decision"), "continue")
        self.assertEqual(self.check_status(), "unknown")

        # 移出工作区使采样降级为 files，交给 TemporaryDirectory 清理 Windows 上只读的 Git 对象。
        self._pass_initial_test(conv="agy01-stop-nogit", init_git=True)
        git_dir = self.workspace / ".git"
        git_dir.rename(self.workspace.parent / "detached-git")
        self.assertFalse(git_dir.exists())
        dec2 = self.stop()
        self.assertEqual(dec2.get("decision"), "continue")
        self.assertEqual(self.check_status(), "unknown")

    def test_agy01_git_post_missing_root_or_scope_change_marks_unknown(self) -> None:
        """Git 工作区 PreToolUse 采样正常，但 PostToolUse 缺目录或作用域变化时不得判 passed。"""
        # PostToolUse 缺目录
        self._make_env(init_git=True, value=1, conv="agy01-post-noroot")
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="c-nr")
        self.post_cmd(call_id="c-nr", exitCode=0, cwd="", workspacePaths=[])
        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(self.stop().get("decision"), "continue")

        # PostToolUse 作用域切到另一仓库
        self._make_env(init_git=True, value=1, conv="agy01-post-scope")
        other = self.workspace.parent / "other-repo-post"
        _create_calc_project(other, init_git=True, value=1)
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="c-sc")
        self.post_cmd(call_id="c-sc", exitCode=0, cwd=str(other), workspacePaths=[str(other)])
        self.assertEqual(self.check_status(), "unknown")
        self.assertEqual(self.stop().get("decision"), "continue")

    def test_agy01_stop_late_reconcile_after_sample_blocks_modified_tree(self) -> None:
        """Stop 锁外采样拿到旧 D1 后，磁盘被改为坏代码且同序延迟补证完成，不得沿用旧 D1 放行。"""
        import hooks.engine as engine_mod
        from unittest import mock

        self._make_env(init_git=True, value=1, conv="agy01-stop-late-race")
        tx = self.data_dir / "tx-race" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(1)
        self.pre_cmd(call_id="late-race", step=20)
        self.post_cmd(call_id="late-race", stepIdx=20, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")

        orig_sample = engine_mod._sample_worktree_unlocked
        calls = {"n": 0}

        def hooked_sample(
            payload,
            session_hint,
            data_dir,
            *,
            exec_dir="",
            skip_transcript_verify=False,
        ):
            res = orig_sample(
                payload,
                session_hint,
                data_dir,
                exec_dir=exec_dir,
                skip_transcript_verify=skip_transcript_verify,
            )
            calls["n"] += 1
            if calls["n"] == 1:
                # 在第 1 次 Stop 采样完成后、拿写锁补证前：磁盘改为坏代码且补证日志落盘
                (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
                tx.write_text(
                    json.dumps({
                        "type": "TOOL_RESULT",
                        "tool_call_id": "late-race",
                        "step_index": 20,
                        "status": "SUCCESS",
                        "content": "Command exited with code 0\nOK\n",
                    }) + "\n",
                    encoding="utf-8",
                )
            return res

        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", side_effect=hooked_sample):
            dec = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))

        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        self.assertEqual(dec.get("decision"), "continue", "延迟补证后工作树已变，不得用采样前旧快照放行")
        self.assertEqual(self.check_status(), "stale")
        self.assertGreaterEqual(calls["n"], 2)

    def test_agy01_stop_concurrent_newer_checkseq_not_overwritten_by_stale_sample(self) -> None:
        """Stop 锁外采样期间并发推进 checkSeq 并通过新版本 D2，旧采样 D1 不得误标 stale。"""
        import hooks.engine as engine_mod
        from unittest import mock

        self._pass_initial_test(conv="agy01-stop-seq-race", init_git=True, call_id="c1")
        before_rev = load_session(self.conv, data_dir=self.data_dir)["revision"]
        orig_sample = engine_mod._sample_worktree_unlocked
        injected = {"done": False}

        def hooked_sample(
            payload,
            session_hint,
            data_dir,
            *,
            exec_dir="",
            skip_transcript_verify=False,
        ):
            res = orig_sample(
                payload,
                session_hint,
                data_dir,
                exec_dir=exec_dir,
                skip_transcript_verify=skip_transcript_verify,
            )
            if payload.get("hookEventName") == "Stop" and not injected["done"]:
                injected["done"] = True
                # 模拟并发：修改为仍通过的 D2 并完成 seq=2 的测试通过
                (self.workspace / "calc.py").write_text(
                    "def amount() -> int:\n    return 1  # updated\n", encoding="utf-8"
                )
                self.pre_cmd(call_id="c2")
                self.post_cmd(call_id="c2", exitCode=0)
            return res

        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", side_effect=hooked_sample):
            dec = self.stop()

        self.assertNotEqual(dec.get("decision"), "continue", "旧采样 D1 不得误将更新的 seq=2 通过标为 stale")
        self.assertEqual(self.check_status(), "passed")
        self.assertEqual(load_session(self.conv, data_dir=self.data_dir)["revision"], before_rev)

    def test_agy01_stop_same_seq_concurrent_pass_not_overwritten_by_stale_sample(self) -> None:
        """Stop 锁外采样期间同 seq（checkSeq 未递增）并发写入新 passed(D2)，旧采样 D1 不得误覆盖。"""
        import hooks.engine as engine_mod
        from unittest import mock

        self._make_env(init_git=True, value=1, conv="agy01-stop-sameseq-race")
        self.send("PreInvocation", lastUserInput="verify")
        self.edit_calc_via_hook(1)
        # 先把磁盘改为 D2 并预分配 seq=1（startTree=D2），随后模拟 Stop 采到旧 D1 时同 seq 写回 D2
        (self.workspace / "calc.py").write_text(
            "def amount() -> int:\n    return 1  # v2\n", encoding="utf-8"
        )
        self.pre_cmd(call_id="c-same")
        orig_sample = engine_mod._sample_worktree_unlocked
        d2_snap = orig_sample(
            {"workspacePaths": [str(self.workspace)], "cwd": str(self.workspace)},
            load_session(self.conv, data_dir=self.data_dir),
            self.data_dir,
        )
        # 构造一份同作用域的旧摘要 D1
        d1_snap = dict(d2_snap, digest="0" * 32)
        injected = {"done": False}
        seq_before = load_session(self.conv, data_dir=self.data_dir)["checkSeq"]

        def hooked_sample(
            payload,
            session_hint,
            data_dir,
            *,
            exec_dir="",
            skip_transcript_verify=False,
        ):
            if payload.get("hookEventName") == "Stop" and not injected["done"]:
                injected["done"] = True
                # 同 seq=1 完成 PostToolUse（checkSeq 不变）
                self.post_cmd(call_id="c-same", exitCode=0)
                return d1_snap
            return orig_sample(
                payload,
                session_hint,
                data_dir,
                exec_dir=exec_dir,
                skip_transcript_verify=skip_transcript_verify,
            )

        with mock.patch.object(engine_mod, "_sample_worktree_unlocked", side_effect=hooked_sample):
            dec = self.stop()

        after_sess = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(after_sess["checkSeq"], seq_before, "checkSeq 应保持不变以验证同序竞态")
        self.assertNotEqual(dec.get("decision"), "continue", "同序并发通过 D2 不得被旧采样 D1 误覆盖")
        self.assertEqual(self.check_status(), "passed")

    def _run_delayed_check_pass(
        self,
        cmd: str,
        *,
        test_file: str,
        call_id: str,
        step: int,
        tx: Path,
    ) -> None:
        """执行一次真实测试并模拟无 exitCode 的宿主回调，随后把退出 0 写入 transcript 供延迟补证。"""
        self.pre_cmd(cmd=cmd, call_id=call_id, step=step)
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", test_file],
            cwd=str(self.workspace),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"{test_file} 期望退出 0: {proc.stdout}")
        self.post_cmd(cmd=cmd, call_id=call_id, stepIdx=step, transcriptPath=str(tx))
        rec = {
            "type": "TOOL_RESULT",
            "tool_call_id": call_id,
            "step_index": step,
            "status": "SUCCESS",
            "content": "Command exited with code 0\nOK\n",
        }
        with tx.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def _setup_two_check_repaired_r3_env(self, conv: str) -> tuple[str, str, Path, str, str]:
        """构造 r1 通过 -> r2 终端外部改写失效 -> r3 原生编辑修复回好代码的 Git 会话。"""
        self._make_env(init_git=True, value=1, conv=conv)
        (self.workspace / "test_extra.py").write_text(
            "import unittest\n"
            "from calc import amount\n\n\n"
            "class TestExtra(unittest.TestCase):\n"
            "    def test_positive(self):\n"
            "        self.assertGreater(amount(), 0)\n",
            encoding="utf-8",
        )
        _run_git(self.workspace, "add", "test_extra.py")
        _run_git(self.workspace, "commit", "-q", "-m", "add extra test")
        cmd1 = CALC_TEST_CMD
        cmd2 = f"{sys.executable} -m unittest test_extra.py"
        save_config(
            {
                "deliveryTestGate": True,
                "requiredChecks": [cmd1, cmd2],
                "planApprovalGuard": False,
                "postPlanBlindReview": False,
                "maxRetries": 3,
                "circuitBreakerThreshold": 5,
            },
            data_dir=self.data_dir,
        )
        tx = self.data_dir / conv / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        # r1：原生编辑并经延迟 transcript 补证通过两项必需检查
        self.edit_calc_via_hook(1, call_id="edit-r1", step=1)
        self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r1-c1", step=2, tx=tx)
        self._run_delayed_check_pass(cmd2, test_file="test_extra.py", call_id="r1-c2", step=3, tx=tx)
        stop_r1 = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self.assertNotEqual(stop_r1.get("decision"), "continue", "r1 两项延迟补证通过后 Stop 应放行")
        s_r1 = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(s_r1["revision"], 1)
        d_good = s_r1["worktree"]["digest"]
        self.assertTrue(d_good)

        # r2：终端外部改写破坏 calc.py，推进至 r2 并使 r1 两项过期
        mutate_cmd = (
            f"{sys.executable} -c \"from pathlib import Path; "
            "Path('calc.py').write_text('def amount() -> int:\\n    return 2\\n')\""
        )
        self.pre_cmd(cmd=mutate_cmd, call_id="mut-r2", step=4)
        subprocess.run(mutate_cmd, cwd=str(self.workspace), shell=True, check=True)
        self.post_cmd(cmd=mutate_cmd, call_id="mut-r2", stepIdx=4, transcriptPath=str(tx))
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        s_r2 = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(s_r2["revision"], 2)
        d_bad = s_r2["worktree"]["digest"]
        self.assertNotEqual(d_bad, d_good)
        self.assertEqual([r["status"] for r in verification.snapshot(s_r2)], ["stale", "stale"])

        # r3：原生编辑修复回好代码（此时 session.worktree 仍停留在上一版 d_bad）
        self.edit_calc_via_hook(1, call_id="edit-r3", step=5)
        s_r3 = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(s_r3["revision"], 3)
        self.assertEqual(s_r3["worktree"]["digest"], d_bad)
        return cmd1, cmd2, tx, d_good, d_bad

    def test_agy01_repaired_delayed_pass_survives_stop(self) -> None:
        """r3 修复后重跑两项无 exitCode 必需检查并延迟补证通过，旧 session.worktree 不得在 Stop 误升 r4。"""
        cmd1, cmd2, tx, d_good, d_bad = self._setup_two_check_repaired_r3_env("agy01-repaired-delayed")
        self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r3-c1", step=6, tx=tx)
        self._run_delayed_check_pass(cmd2, test_file="test_extra.py", call_id="r3-c2", step=7, tx=tx)
        before_stop = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(before_stop["worktree"]["digest"], d_bad, "延迟补证前 session.worktree 仍应为上一版基线")

        dec = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        after_stop = load_session(self.conv, data_dir=self.data_dir)
        rows = verification.snapshot(after_stop)
        self.assertNotEqual(dec.get("decision"), "continue", "两项均已绑定当前内容并通过，Stop 不得误拦")
        self.assertEqual(after_stop["revision"], 3, "Stop 不得因旧 session.worktree 误升 r4")
        self.assertEqual(after_stop["worktree"]["digest"], d_good, "Stop 通过后应刷新 session.worktree 为当前摘要")
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["status"], "passed")
            self.assertEqual(row["revision"], 3)
            self.assertEqual(row["exitCode"], 0)
            self.assertEqual(row.get("source"), "transcript")
        self.assertIs(verification.verdict(after_stop), True)
        self.assertEqual(after_stop.get("pendingReconciles"), [])

    def test_agy01_repaired_delayed_pass_negative_controls(self) -> None:
        """反例：未复跑、Stop 前磁盘又变、缺失工作树证明或作用域变化时，均不得错误跳过兜底放行。"""
        # 1. r3 修复后未复跑或仅复跑 1 项，Stop 仍须拦截
        cmd1, cmd2, tx, d_good, d_bad = self._setup_two_check_repaired_r3_env("agy01-neg-unrerun")
        self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r3-only-1", step=6, tx=tx)
        dec_partial = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self.assertEqual(dec_partial.get("decision"), "continue")
        statuses = {r["name"]: r["status"] for r in verification.snapshot(load_session(self.conv, data_dir=self.data_dir))}
        self.assertIn("stale", statuses.values())

        # 2. r3 两项通过后，Stop 前磁盘又被外部改坏，必须推进 r4 并标 stale 拦截
        cmd1, cmd2, tx, d_good, d_bad = self._setup_two_check_repaired_r3_env("agy01-neg-modified-again")
        self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r3-m1", step=6, tx=tx)
        self._run_delayed_check_pass(cmd2, test_file="test_extra.py", call_id="r3-m2", step=7, tx=tx)
        (self.workspace / "calc.py").write_text("def amount() -> int:\n    return 2\n", encoding="utf-8")
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)
        dec_mod = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        s_mod = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(dec_mod.get("decision"), "continue")
        self.assertEqual(s_mod["revision"], 4)
        self.assertEqual([r["status"] for r in verification.snapshot(s_mod)], ["stale", "stale"])

        # 3. r3 某项 passed 缺失工作树证明（无 treeDigest / 无 treeScope / treeStatus 非 ok / exitCode 为 None）时仍触发 prev_wt 兜底
        from hooks import results as hook_results
        from hooks.config import load_config

        for label, mutate_entry in (
            ("missing_digest", lambda e: e.pop("treeDigest", None)),
            ("missing_scope", lambda e: e.pop("treeScope", None)),
            ("non_ok_tree_status", lambda e: e.__setitem__("treeStatus", "unreadable")),
            ("missing_exit_code", lambda e: e.__setitem__("exitCode", None)),
        ):
            with self.subTest(case=label):
                cmd1, cmd2, tx, d_good, d_bad = self._setup_two_check_repaired_r3_env(f"agy01-neg-{label}")
                self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r3-p1", step=6, tx=tx)
                self._run_delayed_check_pass(cmd2, test_file="test_extra.py", call_id="r3-p2", step=7, tx=tx)
                # 先完成延迟补证落盘（保持 session.worktree=d_bad），再人为移除第 2 项的证明字段
                sess = load_session(self.conv, data_dir=self.data_dir)
                hook_results.reconcile_pending(sess, load_config(data_dir=self.data_dir), tx)
                k2 = verification.identity(cmd2)
                self.assertEqual(sess.get("pendingReconciles"), [])
                self.assertEqual(sess["checks"][k2]["status"], "passed")
                self.assertEqual(sess["checks"][k2].get("treeDigest"), d_good)
                self.assertEqual(sess["worktree"]["digest"], d_bad)
                mutate_entry(sess["checks"][k2])
                save_session(sess, data_dir=self.data_dir)

                dec_miss = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
                s_miss = load_session(self.conv, data_dir=self.data_dir)
                self.assertEqual(dec_miss.get("decision"), "continue", f"{label} 场景不得放行")
                self.assertEqual(s_miss["revision"], 4, f"{label} 场景应由 prev_wt 兜底推进 r4")

        # 4. r3 某项 passed 作用域与当前仓库不同，即使另一项绑定当前内容也不得放行
        cmd1, cmd2, tx, d_good, d_bad = self._setup_two_check_repaired_r3_env("agy01-neg-scope")
        self._run_delayed_check_pass(cmd1, test_file="test_calc.py", call_id="r3-s1", step=6, tx=tx)
        self._run_delayed_check_pass(cmd2, test_file="test_extra.py", call_id="r3-s2", step=7, tx=tx)
        sess = load_session(self.conv, data_dir=self.data_dir)
        hook_results.reconcile_pending(sess, load_config(data_dir=self.data_dir), tx)
        k2 = verification.identity(cmd2)
        self.assertEqual(sess.get("pendingReconciles"), [])
        self.assertEqual(sess["checks"][k2]["status"], "passed")
        self.assertEqual(sess["worktree"]["digest"], d_bad)
        sess["checks"][k2]["treeScope"] = "deadbeefcafebabe"
        save_session(sess, data_dir=self.data_dir)
        dec_scope = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        s_scope = load_session(self.conv, data_dir=self.data_dir)
        self.assertEqual(dec_scope.get("decision"), "continue")
        self.assertIsNot(verification.verdict(s_scope), True)


class TestAR1CrossSourceTerminalConflict(_P0BaseTest):
    """P0 A-R1：同一调用跨来源与多终态矛盾时明确失败优先，迟到成功不覆盖失败，新调用可恢复，且四端状态一致。"""

    def _assert_all_views_consistent(
        self,
        *,
        expected_status: str,
        expected_passed: bool | None,
        stop_decision: dict[str, Any],
    ) -> None:
        from mcp.server import PilotMcpServer  # noqa: PLC0415

        session = load_session(self.conv, data_dir=self.data_dir)
        rows = verification.snapshot(session)
        self.assertTrue(rows, "期望至少存在一条检查记录")
        self.assertEqual(rows[0]["status"], expected_status)
        self.assertIs(verification.verdict(session), expected_passed)
        if expected_passed is True:
            self.assertNotEqual(stop_decision.get("decision"), "continue")
        else:
            self.assertEqual(stop_decision.get("decision"), "continue")

        report = build_verification_report(self.conv, data_dir=self.data_dir)
        self.assertEqual(report["checks"][0]["status"], expected_status)
        self.assertIs(report["passed"], expected_passed)

        cli_json_proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT), "--data-dir", str(self.data_dir), "--verification", self.conv, "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        cli_data = json.loads(cli_json_proc.stdout)
        self.assertEqual(cli_data["checks"][0]["status"], expected_status)
        self.assertIs(cli_data["passed"], expected_passed)

        cli_md_proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT), "--data-dir", str(self.data_dir), "--verification", self.conv],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        handoff = build_session_handoff_markdown(self.conv, data_dir=self.data_dir)
        if expected_status == "failed":
            self.assertIn("失败", cli_md_proc.stdout)
            self.assertIn("失败", handoff["markdown"])
        elif expected_status == "unknown":
            self.assertIn("结果不明", cli_md_proc.stdout)
            self.assertIn("结果不明", handoff["markdown"])
        elif expected_status == "passed":
            self.assertIn("通过", cli_md_proc.stdout)
            self.assertIn("通过", handoff["markdown"])

        server = PilotMcpServer(data_dir=self.data_dir, brain_sources=())
        dashboard = server.build_dashboard(refresh_privacy=False)
        sess_views = [s for s in dashboard["sessions"] if s.get("conversationId") == self.conv]
        self.assertEqual(len(sess_views), 1, "面板应包含当前会话")
        self.assertEqual(sess_views[0]["verification"][0]["status"], expected_status)
        self.assertIs(sess_views[0]["lastTestPassed"], expected_passed)

    def test_ar1_log_fail_before_direct_success_fails_and_recovers_on_new_call(self) -> None:
        """同调用（同 Pre/callId/命令/工作树）可信日志 DONE/1 先落盘，直接回调 SUCCESS/0 必须失败优先；独立新调用可恢复。"""
        self._make_env(init_git=True, value=2, conv="ar1-log-then-cb")
        tx = self.data_dir / "tx-ar1-1" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        self.pre_cmd(call_id="ar1-c1", step=10)
        tx.write_text(
            json.dumps({
                "type": "TOOL_RESULT",
                "tool_call_id": "ar1-c1",
                "step_index": 10,
                "status": "DONE",
                "content": "Command exited with code 1\nAssertionError: 2 != 1\n",
            }) + "\n",
            encoding="utf-8",
        )
        self.post_cmd(
            call_id="ar1-c1",
            stepIdx=10,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        stop_fail = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="failed", expected_passed=False, stop_decision=stop_fail
        )

        # 同 ID 迟到 SUCCESS/0 重投不得覆盖失败
        self.post_cmd(
            call_id="ar1-c1",
            stepIdx=10,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        self.assertEqual(self.check_status(), "failed")

        # 独立新调用修复后合法复跑可恢复通过
        self.edit_calc_via_hook(value=1, call_id="edit-fix", step=11)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 0)
        self.pre_cmd(call_id="ar1-c2", step=12)
        with tx.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "type": "TOOL_RESULT",
                    "tool_call_id": "ar1-c2",
                    "step_index": 12,
                    "status": "DONE",
                    "content": "Command exited with code 0\nOK\n",
                }) + "\n"
            )
        self.post_cmd(
            call_id="ar1-c2",
            stepIdx=12,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        stop_pass = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="passed", expected_passed=True, stop_decision=stop_pass
        )

    def test_ar1_direct_success_before_late_log_fail_revokes_and_blocks_all_views(self) -> None:
        """逆序到达：同调用直接回调 SUCCESS/0 先到（日志未落盘），随后可信日志落盘 DONE/1，Stop 必须撤销通过并判失败。"""
        self._make_env(init_git=True, value=2, conv="ar1-cb-then-log")
        tx = self.data_dir / "tx-ar1-2" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        self.pre_cmd(call_id="ar1-rev-1", step=20)
        # 直接回调 SUCCESS/0 先到，此时日志尚未落盘
        self.post_cmd(
            call_id="ar1-rev-1",
            stepIdx=20,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        # 随后同调用可信日志落盘 DONE/1
        tx.write_text(
            json.dumps({
                "type": "TOOL_RESULT",
                "tool_call_id": "ar1-rev-1",
                "step_index": 20,
                "status": "DONE",
                "content": "Command exited with code 1\nFAIL\n",
            }) + "\n",
            encoding="utf-8",
        )
        stop_fail = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="failed", expected_passed=False, stop_decision=stop_fail
        )

        # 同 ID 迟到 SUCCESS/0 再次到达不得覆盖失败
        self.post_cmd(
            call_id="ar1-rev-1",
            stepIdx=20,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        self.assertEqual(self.check_status(), "failed")

        # 独立新调用合法复跑可恢复
        self.edit_calc_via_hook(value=1, call_id="edit-fix", step=21)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 0)
        self.pre_cmd(call_id="ar1-rev-2", step=22)
        with tx.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "type": "TOOL_RESULT",
                    "tool_call_id": "ar1-rev-2",
                    "step_index": 22,
                    "status": "DONE",
                    "content": "Command exited with code 0\nOK\n",
                }) + "\n"
            )
        self.post_cmd(
            call_id="ar1-rev-2",
            stepIdx=22,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        stop_pass = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="passed", expected_passed=True, stop_decision=stop_pass
        )

    def test_ar1_same_id_conflicting_terminals_in_log_fail_wins_and_new_id_recovers(self) -> None:
        """同 ID 在日志中存在两条矛盾终态（DONE/1 与 DONE/0，无论先后顺序）必须失败优先，新 ID 合法复跑可恢复。"""
        for label, records in (
            (
                "fail_then_pass",
                [
                    {"type": "TOOL_RESULT", "tool_call_id": "ar1-dup", "step_index": 30, "status": "DONE", "content": "Command exited with code 1\nFAIL\n"},
                    {"type": "TOOL_RESULT", "tool_call_id": "ar1-dup", "step_index": 30, "status": "DONE", "content": "Command exited with code 0\nOK\n"},
                ],
            ),
            (
                "pass_then_fail",
                [
                    {"type": "TOOL_RESULT", "tool_call_id": "ar1-dup", "step_index": 30, "status": "DONE", "content": "Command exited with code 0\nOK\n"},
                    {"type": "TOOL_RESULT", "tool_call_id": "ar1-dup", "step_index": 30, "status": "DONE", "content": "Command exited with code 1\nFAIL\n"},
                ],
            ),
        ):
            with self.subTest(order=label):
                self._make_env(init_git=True, value=2, conv=f"ar1-dup-{label}")
                tx = self.data_dir / f"tx-{label}" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
                self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
                self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
                self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

                self.pre_cmd(call_id="ar1-dup", step=30)
                # 缺码回调触发日志查证，必须以明确失败优先
                self.post_cmd(call_id="ar1-dup", stepIdx=30, transcriptPath=str(tx))
                stop_fail = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
                self._assert_all_views_consistent(
                    expected_status="failed", expected_passed=False, stop_decision=stop_fail
                )

                # 新 ID 合法复跑可恢复
                self.edit_calc_via_hook(value=1, call_id="edit-fix", step=31)
                self.assertEqual(_run_real_calc_test(self.workspace).returncode, 0)
                self.pre_cmd(call_id="ar1-fresh", step=32)
                with tx.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps({
                            "type": "TOOL_RESULT",
                            "tool_call_id": "ar1-fresh",
                            "step_index": 32,
                            "status": "DONE",
                            "content": "Command exited with code 0\nOK\n",
                        }) + "\n"
                    )
                self.post_cmd(
                    call_id="ar1-fresh",
                    stepIdx=32,
                    status="SUCCESS",
                    exitCode=0,
                    transcriptPath=str(tx),
                )
                stop_pass = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
                self._assert_all_views_consistent(
                    expected_status="passed", expected_passed=True, stop_decision=stop_pass
                )

    def test_ar1_untrusted_source_cannot_pass_and_late_success_cannot_override_reconciled_fail(self) -> None:
        """来源不明/状态不明日志不得放行；日志对账确认失败后，迟到同 ID SUCCESS/0 不得覆盖失败。"""
        # 1. 不可信来源（source=USER_EXPLICIT）与不明状态（status=UNKNOWN）即使带 code 0 也不得判绿
        for label, bad_rec in (
            (
                "untrusted_user_source",
                {
                    "type": "TOOL_RESULT",
                    "source": "USER_EXPLICIT",
                    "tool_call_id": "ar1-untrust",
                    "step_index": 40,
                    "status": "DONE",
                    "content": "Command exited with code 0\nOK\n",
                },
            ),
            (
                "unknown_status_with_zero",
                {
                    "type": "TOOL_RESULT",
                    "tool_call_id": "ar1-untrust",
                    "step_index": 40,
                    "status": "UNKNOWN",
                    "exitCode": 0,
                    "content": "Command exited with code 0\n",
                },
            ),
        ):
            with self.subTest(case=label):
                self._make_env(init_git=True, value=2, conv=f"ar1-untrust-{label}")
                tx = self.data_dir / f"tx-{label}" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text(json.dumps(bad_rec) + "\n", encoding="utf-8")
                self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
                self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
                self.pre_cmd(call_id="ar1-untrust", step=40)
                self.post_cmd(call_id="ar1-untrust", stepIdx=40, transcriptPath=str(tx))
                stop_unk = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
                self._assert_all_views_consistent(
                    expected_status="unknown", expected_passed=None, stop_decision=stop_unk
                )

        # 2. 日志对账已确认失败后，同 ID 迟到直接回调 SUCCESS/0 不得覆盖失败
        self._make_env(init_git=True, value=2, conv="ar1-late-after-reconcile")
        tx = self.data_dir / "tx-ar1-late" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
        self.pre_cmd(call_id="ar1-late-1", step=50)
        self.post_cmd(call_id="ar1-late-1", stepIdx=50, transcriptPath=str(tx))
        self.assertEqual(self.check_status(), "unknown")

        tx.write_text(
            json.dumps({
                "type": "TOOL_RESULT",
                "tool_call_id": "ar1-late-1",
                "step_index": 50,
                "status": "DONE",
                "content": "Command exited with code 1\nFAIL\n",
            }) + "\n",
            encoding="utf-8",
        )
        # 通过常规只读工具 PostToolUse 触发对账，将 ar1-late-1 结算为 failed（尚未触发 Stop 无进展刹车）
        self.send(
            "PostToolUse",
            toolCall={"id": "read-after-log", "name": "read_file", "args": {"Path": "calc.py"}},
            transcriptPath=str(tx),
        )
        self.assertEqual(self.check_status(), "failed")
        # 迟到 SUCCESS/0 回调到达，绝不可覆盖已确认失败
        self.post_cmd(
            call_id="ar1-late-1",
            stepIdx=50,
            status="SUCCESS",
            exitCode=0,
            transcriptPath=str(tx),
        )
        stop_still_fail = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="failed", expected_passed=False, stop_decision=stop_still_fail
        )

    def test_ar1_unknown_source_tool_result_cannot_pass(self) -> None:
        """真实失败且直接回调缺码时，source=UNKNOWN 的 TOOL_RESULT DONE/0 绝不可让任意视图变 passed；合法 GENERIC/MODEL 仍可通过。"""
        from hooks.transcript_tail import inspect_step_results_window, lookup_evidence  # noqa: PLC0415

        self._make_env(init_git=True, value=2, conv="ar1-unknown-source")
        tx = self.data_dir / "tx-ar1-unknown-source" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        user_head = json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "content": "Fix calc and verify",
        }) + "\n"
        tx.write_text(user_head, encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        self.pre_cmd(call_id="ar1-unk-src", step=41)
        tx.write_text(
            user_head
            + json.dumps({
                "type": "TOOL_RESULT",
                "source": "UNKNOWN",
                "tool_call_id": "ar1-unk-src",
                "step_index": 41,
                "status": "DONE",
                "content": "Command exited with code 0\nOK\n",
            }) + "\n",
            encoding="utf-8",
        )
        # 核验底层 lookup_evidence 与 inspect_step_results_window 均绝不判为 0/passed
        ev_err, ev_code, _ = lookup_evidence(tx, 41, "ar1-unk-src")
        self.assertEqual((ev_err, ev_code), ("", None), "source=UNKNOWN 的 TOOL_RESULT 不得产出可信退出码 0")
        _, _, win_rows = inspect_step_results_window(tx, 40)
        self.assertEqual(win_rows, [], "inspect_step_results_window 不得采信 source=UNKNOWN 的记录")

        self.post_cmd(call_id="ar1-unk-src", stepIdx=41, transcriptPath=str(tx))
        stop_unk = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="unknown", expected_passed=None, stop_decision=stop_unk
        )

        # 对照：修复后独立新调用收到合法宿主 GENERIC + MODEL DONE/0 应正常放行通过
        self.edit_calc_via_hook(value=1, call_id="edit-fix", step=42)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 0)
        self.pre_cmd(call_id="ar1-valid-model", step=43)
        with tx.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "type": "GENERIC",
                    "source": "MODEL",
                    "tool_call_id": "ar1-valid-model",
                    "step_index": 43,
                    "status": "DONE",
                    "content": "Command exited with code 0\nOK\n",
                }) + "\n"
            )
        self.post_cmd(call_id="ar1-valid-model", stepIdx=43, transcriptPath=str(tx))
        stop_ok = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="passed", expected_passed=True, stop_decision=stop_ok
        )

    def test_ar1_non_result_type_comment_from_model_cannot_pass(self) -> None:
        """真实失败且直接回调缺码时，source=MODEL 但 type=COMMENT 的 DONE/0 绝不可让任意视图变 passed。"""
        from hooks.transcript_tail import inspect_step_results_window, lookup_evidence  # noqa: PLC0415

        self._make_env(init_git=True, value=2, conv="ar1-model-comment")
        tx = self.data_dir / "tx-ar1-model-comment" / "transcript.jsonl"
        tx.parent.mkdir(parents=True, exist_ok=True)
        tx.write_text("", encoding="utf-8")
        self.send("PreInvocation", lastUserInput="Fix calc and verify", transcriptPath=str(tx))
        self.edit_calc_via_hook(value=2, call_id="edit-bad", step=1)
        self.assertEqual(_run_real_calc_test(self.workspace).returncode, 1)

        self.pre_cmd(call_id="ar1-comment", step=42)
        tx.write_text(
            json.dumps({
                "type": "COMMENT",
                "source": "MODEL",
                "tool_call_id": "ar1-comment",
                "step_index": 42,
                "status": "DONE",
                "content": "Command exited with code 0\nOK\n",
            }) + "\n",
            encoding="utf-8",
        )
        # 核验底层 lookup_evidence 与 inspect_step_results_window 均绝不判为 0/passed
        ev_err, ev_code, _ = lookup_evidence(tx, 42, "ar1-comment")
        self.assertEqual((ev_err, ev_code), ("", None), "type=COMMENT 的记录不得产出可信退出码 0")
        _, _, win_rows = inspect_step_results_window(tx, 40)
        self.assertEqual(win_rows, [], "inspect_step_results_window 不得采信 type=COMMENT 的记录")

        self.post_cmd(call_id="ar1-comment", stepIdx=42, transcriptPath=str(tx))
        stop_unk = self.send("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True, transcriptPath=str(tx))
        self._assert_all_views_consistent(
            expected_status="unknown", expected_passed=None, stop_decision=stop_unk
        )


class TestAR2DeclaredInputsGitSnapshot(_P0BaseTest):
    """P0 A-R2：Git 快照覆盖授权且明确声明的实际输入（文本夹具/依赖约束/图片基准），无关文档图片不失效。"""

    _INPUTS_TEST_CMD = f"{sys.executable} -m unittest test_inputs.py"
    _PNG_GOOD = b"\x89PNG\r\n\x1a\nGOOD_BASELINE_V1"
    _PNG_BAD = b"\x89PNG\r\n\x1a\nBAD_BASELINE_V2"

    def _run_real_inputs_test(self) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "test_inputs.py"],
            cwd=str(self.workspace),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def _make_declared_inputs_repo(self, conv: str) -> None:
        self._make_env(init_git=False, value=1, conv=conv)
        (self.workspace / "fixtures").mkdir(parents=True, exist_ok=True)
        (self.workspace / "baselines").mkdir(parents=True, exist_ok=True)
        (self.workspace / "docs").mkdir(parents=True, exist_ok=True)
        (self.workspace / "assets").mkdir(parents=True, exist_ok=True)
        (self.workspace / ".agents").mkdir(parents=True, exist_ok=True)

        (self.workspace / "fixtures" / "expected.txt").write_text("42\n", encoding="utf-8")
        (self.workspace / "requirements.txt").write_text("alpha==1.0.0\n", encoding="utf-8")
        (self.workspace / "baselines" / "ref.png").write_bytes(self._PNG_GOOD)
        # 未声明的普通文档与无关图片（阴性对照）
        (self.workspace / "docs" / "notes.txt").write_text("general notes\n", encoding="utf-8")
        (self.workspace / "assets" / "banner.png").write_bytes(b"\x89PNG\r\n\x1a\nBANNER_V1")

        (self.workspace / "test_inputs.py").write_text(
            "import unittest\n"
            "from pathlib import Path\n\n\n"
            "class TestDeclaredInputs(unittest.TestCase):\n"
            "    def test_fixtures_and_constraints_and_image(self):\n"
            "        self.assertEqual(Path('fixtures/expected.txt').read_text(encoding='utf-8').strip(), '42')\n"
            "        self.assertEqual(Path('requirements.txt').read_text(encoding='utf-8').strip(), 'alpha==1.0.0')\n"
            "        self.assertEqual(Path('baselines/ref.png').read_bytes(), b'\\x89PNG\\r\\n\\x1a\\nGOOD_BASELINE_V1')\n",
            encoding="utf-8",
        )
        (self.workspace / ".agents" / "pilot-checks.json").write_text(
            json.dumps(
                {
                    "files": [
                        "fixtures/expected.txt",
                        "requirements.txt",
                        "baselines/ref.png",
                    ],
                    "checks": {
                        "inputs": [sys.executable, "-m", "unittest", "test_inputs.py"],
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        save_config(
            {
                "deliveryTestGate": True,
                "deliveryTestCmd": self._INPUTS_TEST_CMD,
                "planApprovalGuard": False,
                "postPlanBlindReview": False,
                "maxRetries": 3,
                "circuitBreakerThreshold": 5,
            },
            data_dir=self.data_dir,
        )
        _run_git(self.workspace, "init", "-q")
        _run_git(self.workspace, "add", ".")
        _run_git(self.workspace, "commit", "-q", "-m", "init declared inputs repo")

    def _pass_inputs_test(self, conv: str, call_id: str = "inputs-pass-1") -> None:
        self._make_declared_inputs_repo(conv)
        self.send("PreInvocation", lastUserInput="Verify declared inputs")
        self.edit_calc_via_hook(value=1, call_id="edit-init")
        proc = self._run_real_inputs_test()
        self.assertEqual(proc.returncode, 0, f"初始夹具测试应通过: {proc.stdout}")
        self.pre_cmd(cmd=self._INPUTS_TEST_CMD, call_id=call_id)
        self.post_cmd(cmd=self._INPUTS_TEST_CMD, call_id=call_id, exitCode=0)
        self.assertEqual(self.check_status(), "passed")

    def test_ar2_declared_inputs_unstaged_staged_deleted_invalidate_pass(self) -> None:
        """通过后改写已声明的文本夹具、依赖约束与图片基准（未暂存、仅暂存、删除），均必须标 stale 并拦截 Stop。"""
        # 1. 文本夹具未暂存修改
        with self.subTest(case="unstaged_txt_fixture"):
            self._pass_inputs_test("ar2-unstaged-txt")
            (self.workspace / "fixtures" / "expected.txt").write_text("99\n", encoding="utf-8")
            self.assertEqual(self._run_real_inputs_test().returncode, 1)
            dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue", "修改已声明文本夹具后不得复用旧通过")
            self.assertEqual(self.check_status(), "stale")

        # 2. 依赖约束仅暂存变化（HEAD 不变，工作区与索引一致）
        with self.subTest(case="staged_only_requirements"):
            self._pass_inputs_test("ar2-staged-req")
            (self.workspace / "requirements.txt").write_text("alpha==2.0.0\n", encoding="utf-8")
            _run_git(self.workspace, "add", "requirements.txt")
            self.assertEqual(self._run_real_inputs_test().returncode, 1)
            dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue", "仅暂存已声明依赖约束变化后不得复用旧通过")
            self.assertEqual(self.check_status(), "stale")

        # 3. 图片基准通过后改写（未暂存与仅暂存）
        for staged in (False, True):
            with self.subTest(case=f"image_baseline_staged_{staged}"):
                self._pass_inputs_test(f"ar2-img-{staged}")
                (self.workspace / "baselines" / "ref.png").write_bytes(self._PNG_BAD)
                if staged:
                    _run_git(self.workspace, "add", "baselines/ref.png")
                self.assertEqual(self._run_real_inputs_test().returncode, 1)
                dec = self.stop()
                self.assertEqual(dec.get("decision"), "continue", "改写已声明图片基准后不得复用旧通过")
                self.assertEqual(self.check_status(), "stale")

        # 4. 已声明夹具删除（未暂存删除与已暂存删除）
        with self.subTest(case="deleted_unstaged_txt"):
            self._pass_inputs_test("ar2-del-unstaged")
            (self.workspace / "fixtures" / "expected.txt").unlink()
            self.assertEqual(self._run_real_inputs_test().returncode, 1)
            dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue", "删除已声明夹具后不得复用旧通过")
            self.assertEqual(self.check_status(), "stale")

        with self.subTest(case="deleted_staged_image"):
            self._pass_inputs_test("ar2-del-staged")
            _run_git(self.workspace, "rm", "-q", "-f", "baselines/ref.png")
            self.assertEqual(self._run_real_inputs_test().returncode, 1)
            dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue", "已暂存删除已声明图片基准后不得复用旧通过")
            self.assertEqual(self.check_status(), "stale")

    def test_ar2_mid_test_declared_input_mutation_blocks_pass(self) -> None:
        """测试执行中改写已声明文本夹具或图片基准，旧 exitCode=0 回调必须判 stale 且拦截 Stop。"""
        for label, mutate in (
            (
                "mid_txt_fixture",
                lambda ws: (ws / "fixtures" / "expected.txt").write_text("99\n", encoding="utf-8"),
            ),
            (
                "mid_image_baseline",
                lambda ws: (ws / "baselines" / "ref.png").write_bytes(self._PNG_BAD),
            ),
        ):
            with self.subTest(case=label):
                self._make_declared_inputs_repo(f"ar2-{label}")
                self.send("PreInvocation", lastUserInput="Verify declared inputs")
                self.edit_calc_via_hook(value=1, call_id="edit-init")
                self.assertEqual(self._run_real_inputs_test().returncode, 0)
                self.pre_cmd(cmd=self._INPUTS_TEST_CMD, call_id=f"c-{label}")
                # 执行中改写已声明实际输入
                mutate(self.workspace)
                self.assertEqual(self._run_real_inputs_test().returncode, 1)
                self.post_cmd(cmd=self._INPUTS_TEST_CMD, call_id=f"c-{label}", exitCode=0)
                self.assertEqual(self.check_status(), "stale", f"{label} 执行中改写不得判 passed")
                self.assertEqual(self.stop().get("decision"), "continue")

    def test_ar2_unverifiable_declared_input_marks_unknown(self) -> None:
        """已声明输入不可稳定读取（超字节上限、并发写、越界/符号链接逃逸）时必须标 unknown 并拦截，且绝不读仓库外文件。"""
        from unittest import mock  # noqa: PLC0415
        from core import worktree  # noqa: PLC0415

        # 1. 已声明文本夹具修改且超字节上限 -> unknown
        with self.subTest(case="byte_limit_on_declared_input"):
            self._pass_inputs_test("ar2-unk-bytes")
            (self.workspace / "fixtures" / "expected.txt").write_text("42\n" + ("#" * 64) + "\n", encoding="utf-8")
            dec = self.send_cli(
                "Stop",
                terminationReason="NO_TOOL_CALL",
                fullyIdle=True,
                extra_env={"AGY_PILOT_WORKTREE_MAX_BYTES": "1"},
            )
            self.assertEqual(dec.get("decision"), "continue")
            self.assertEqual(self.check_status(), "unknown")

        # 2. 已声明夹具读时并发变化 -> unstable -> unknown
        with self.subTest(case="concurrent_change_on_declared_input"):
            self._pass_inputs_test("ar2-unk-concurrent")
            (self.workspace / "fixtures" / "expected.txt").write_text("43\n", encoding="utf-8")
            orig_hash = worktree._hash_file_stable

            def _sim_concurrent(hasher, abs_path, remaining_bytes, deadline):
                if abs_path.name == "expected.txt":
                    return False, 0, "concurrent_change"
                return orig_hash(hasher, abs_path, remaining_bytes, deadline)

            with mock.patch.object(worktree, "_hash_file_stable", side_effect=_sim_concurrent):
                dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue")
            self.assertEqual(self.check_status(), "unknown")

        # 3. 声明指向仓库外路径或符号链接逃逸 -> 绝不读取仓库外内容，返回 unreadable -> unknown
        with self.subTest(case="outside_repo_and_symlink_escape_rejected"):
            self._pass_inputs_test("ar2-unk-escape")
            outside = self.workspace.parent / "outside_secret_probe.txt"
            outside.write_text("DO_NOT_READ\n", encoding="utf-8")
            (self.workspace / "fixtures" / "expected.txt").unlink()
            (self.workspace / "fixtures" / "expected.txt").symlink_to(outside)

            opened_paths: list[str] = []
            orig_open = open

            def _spy_open(file, *args, **kwargs):
                try:
                    opened_paths.append(str(Path(file).resolve(strict=False)))
                except (OSError, TypeError, ValueError):
                    pass
                return orig_open(file, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=_spy_open):
                snap = worktree.snapshot_worktree(self.workspace)
            self.assertEqual(snap["status"], "unreadable")
            self.assertNotIn(str(outside.resolve()), opened_paths, "绝不得读取符号链接指向的仓库外文件")
            dec = self.stop()
            self.assertEqual(dec.get("decision"), "continue")
            self.assertEqual(self.check_status(), "unknown")

        # 4. 清单 files 显式包含越界相对路径 ../outside -> 绝不读取仓库外文件，返回 unreadable -> unknown
        with self.subTest(case="manifest_outside_relative_path_rejected"):
            self._pass_inputs_test("ar2-unk-outside-manifest")
            outside2 = self.workspace.parent / "outside_manifest_probe.txt"
            outside2.write_text("OUTSIDE_DATA\n", encoding="utf-8")
            (self.workspace / ".agents" / "pilot-checks.json").write_text(
                json.dumps({"files": ["fixtures/expected.txt", "../outside_manifest_probe.txt"]}, ensure_ascii=False),
                encoding="utf-8",
            )
            opened_paths2: list[str] = []
            orig_open2 = open

            def _spy_open2(file, *args, **kwargs):
                try:
                    opened_paths2.append(str(Path(file).resolve(strict=False)))
                except (OSError, TypeError, ValueError):
                    pass
                return orig_open2(file, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=_spy_open2):
                snap2 = worktree.snapshot_worktree(self.workspace)
            self.assertEqual(snap2["status"], "unreadable")
            self.assertNotIn(str(outside2.resolve()), opened_paths2, "绝不得读取清单越界指向的仓库外文件")
            dec2 = self.stop()
            self.assertEqual(dec2.get("decision"), "continue")
            self.assertEqual(self.check_status(), "unknown")

    def test_ar2_undeclared_docs_and_images_do_not_invalidate_and_not_read(self) -> None:
        """阴性对照：未声明的普通 README、无关 .txt 与无关图片变更不导致失效，且快照绝不扩大读取未声明输入。"""
        from unittest import mock  # noqa: PLC0415
        from core import worktree  # noqa: PLC0415

        self._pass_inputs_test("ar2-neg-undeclared")
        # 修改未声明文档与无关图片（未暂存、已暂存、新增未跟踪）
        (self.workspace / "README.md").write_text("# changed readme\n", encoding="utf-8")
        (self.workspace / "docs" / "notes.txt").write_text("changed notes\n", encoding="utf-8")
        (self.workspace / "assets" / "banner.png").write_bytes(b"\x89PNG\r\n\x1a\nBANNER_V2")
        _run_git(self.workspace, "add", "assets/banner.png")
        (self.workspace / "docs" / "extra_note.txt").write_text("untracked doc\n", encoding="utf-8")
        (self.workspace / "assets" / "extra_icon.png").write_bytes(b"\x89PNG\r\n\x1a\nICON")
        self.assertEqual(self._run_real_inputs_test().returncode, 0)

        hashed_paths: list[str] = []
        orig_hash = worktree._hash_file_stable
        ws_resolved = self.workspace.resolve()

        def _spy_hash(hasher, abs_path, remaining_bytes, deadline):
            hashed_paths.append(abs_path.resolve().relative_to(ws_resolved).as_posix())
            return orig_hash(hasher, abs_path, remaining_bytes, deadline)

        with mock.patch.object(worktree, "_hash_file_stable", side_effect=_spy_hash):
            dec = self.stop()

        self.assertNotEqual(dec.get("decision"), "continue", "修改无关文档与未声明图片不应拦截 Stop")
        self.assertEqual(self.check_status(), "passed")
        for undeclared in ("README.md", "docs/notes.txt", "assets/banner.png", "docs/extra_note.txt", "assets/extra_icon.png"):
            self.assertNotIn(undeclared, hashed_paths, f"快照不得扩大读取未声明文件: {undeclared}")

    def test_ar2_declared_input_assume_unchanged_invalidates_pass(self) -> None:
        """Git 已跟踪且清单明确声明的输入经 --assume-unchanged 后被改写，快照摘要必须变化并标 stale，且索引与权限不变。"""
        import stat  # noqa: PLC0415
        from core import worktree  # noqa: PLC0415

        self._make_declared_inputs_repo("ar2-assume-unchanged")
        target = self.workspace / "fixtures" / "expected.txt"
        _run_git(self.workspace, "update-index", "--assume-unchanged", "fixtures/expected.txt")
        mode_before = stat.S_IMODE(os.lstat(target).st_mode)
        ls_before = _run_git(self.workspace, "ls-files", "-v", "--", "fixtures/expected.txt").stdout.strip()
        self.assertTrue(ls_before.startswith("h "), f"前置应已设置 assume-unchanged 位: {ls_before!r}")

        self.send("PreInvocation", lastUserInput="Verify declared inputs under assume-unchanged")
        self.edit_calc_via_hook(value=1, call_id="edit-init")
        self.assertEqual(self._run_real_inputs_test().returncode, 0)
        self.pre_cmd(cmd=self._INPUTS_TEST_CMD, call_id="inputs-au-1")
        self.post_cmd(cmd=self._INPUTS_TEST_CMD, call_id="inputs-au-1", exitCode=0)
        self.assertEqual(self.check_status(), "passed")

        snap_before = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_before["status"], "ok")

        # 改写已声明输入：git status 忽略它，但真实测试由 0 变 1
        target.write_text("99\n", encoding="utf-8")
        st_out = _run_git(self.workspace, "status", "--porcelain=v1", "--", "fixtures/expected.txt").stdout.strip()
        self.assertEqual(st_out, "", "assume-unchanged 下 git status 应跳过该文件")
        self.assertEqual(self._run_real_inputs_test().returncode, 1)

        snap_after = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_after["status"], "ok")
        self.assertNotEqual(
            snap_after["digest"],
            snap_before["digest"],
            "assume-unchanged 改写已声明输入后，snapshot_worktree 不得返回相同 ok digest",
        )
        dec = self.stop()
        self.assertEqual(dec.get("decision"), "continue", "assume-unchanged 改写已声明输入后不得复用旧通过")
        self.assertEqual(self.check_status(), "stale")

        # 必须完全只读：绝不改动用户仓库的 Git 索引标志或文件权限
        ls_after = _run_git(self.workspace, "ls-files", "-v", "--", "fixtures/expected.txt").stdout.strip()
        self.assertEqual(ls_after, ls_before, "快照与门禁不得修改 Git assume-unchanged 索引位")
        self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), mode_before, "快照与门禁不得修改文件权限")

    def test_ar2_declared_input_skip_worktree_invalidates_pass(self) -> None:
        """Git 已跟踪且清单明确声明的输入经 --skip-worktree 后被改写，快照摘要必须变化并标 stale，且索引与权限不变。"""
        import stat  # noqa: PLC0415
        from core import worktree  # noqa: PLC0415

        self._make_declared_inputs_repo("ar2-skip-worktree")
        target = self.workspace / "fixtures" / "expected.txt"
        _run_git(self.workspace, "update-index", "--skip-worktree", "fixtures/expected.txt")
        mode_before = stat.S_IMODE(os.lstat(target).st_mode)
        ls_before = _run_git(self.workspace, "ls-files", "-v", "--", "fixtures/expected.txt").stdout.strip()
        self.assertTrue(ls_before.startswith("S "), f"前置应已设置 skip-worktree 位: {ls_before!r}")

        self.send("PreInvocation", lastUserInput="Verify declared inputs under skip-worktree")
        self.edit_calc_via_hook(value=1, call_id="edit-init")
        self.assertEqual(self._run_real_inputs_test().returncode, 0)
        self.pre_cmd(cmd=self._INPUTS_TEST_CMD, call_id="inputs-sw-1")
        self.post_cmd(cmd=self._INPUTS_TEST_CMD, call_id="inputs-sw-1", exitCode=0)
        self.assertEqual(self.check_status(), "passed")

        snap_before = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_before["status"], "ok")

        # 改写已声明输入：git status 忽略它，但真实测试由 0 变 1
        target.write_text("99\n", encoding="utf-8")
        st_out = _run_git(self.workspace, "status", "--porcelain=v1", "--", "fixtures/expected.txt").stdout.strip()
        self.assertEqual(st_out, "", "skip-worktree 下 git status 应跳过该文件")
        self.assertEqual(self._run_real_inputs_test().returncode, 1)

        snap_after = worktree.snapshot_worktree(self.workspace)
        self.assertEqual(snap_after["status"], "ok")
        self.assertNotEqual(
            snap_after["digest"],
            snap_before["digest"],
            "skip-worktree 改写已声明输入后，snapshot_worktree 不得返回相同 ok digest",
        )
        dec = self.stop()
        self.assertEqual(dec.get("decision"), "continue", "skip-worktree 改写已声明输入后不得复用旧通过")
        self.assertEqual(self.check_status(), "stale")

        # 必须完全只读：绝不改动用户仓库的 Git 索引标志或文件权限
        ls_after = _run_git(self.workspace, "ls-files", "-v", "--", "fixtures/expected.txt").stdout.strip()
        self.assertEqual(ls_after, ls_before, "快照与门禁不得修改 Git skip-worktree 索引位")
        self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), mode_before, "快照与门禁不得修改文件权限")


if __name__ == "__main__":
    unittest.main(verbosity=2)
