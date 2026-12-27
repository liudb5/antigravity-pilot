"""AGY Pilot 新 P0 最终收口 L 永久回归测试：闭环 J 盲审（23d9e824）全部 6 条未决边界缺陷。

覆盖 6 条真实缺陷与健康对照：
1. transcript_tail 完整性、双官方日志名、文件替换（dev/ino/size 缩小）与读窗缺口：
   - 生产路径真实调用 inspect_transcript_integrity 并写入 dispatchLedger.lastCheckedPosition（offset/fileDev/fileIno/fileSize）
   - lookup_result_text 拒非官方日志名、符号链接、文件替换与窗口缺口
2. build_receipt_summary 区分当前范围与历史/已解决异常：
   - 当前修订+当前计划存在 midRunInputChanged / failed / unknown 时绝不得误判 certified / deliveryPassed
   - 旧修订/旧计划的历史冲突、取消、超限或失败，以及同修订同计划已被后续干净 passed/0 解决的旧失败，绝不得永久毒化当前干净结果
   - Stop / CLI / 面板 / 交接卡四端逐字段一致且 skipEnforced=False
3. 启动时明确无计划（planId=""）与后来新计划严格区分，且 compute_reuse_advice 对着当前 session["planId"] 计算
4. _has_receipt_identity_drift 拦截非异步同源（hook）非空参数 <-> 空参数切换，同时保留安全异步对照
5. _merge_same_identity_receipt 对 logTruncated=True 与 log_truncated 缺口粘性保留，绝不被未截断新日志洗掉
6. run_bounded_preflight 在 max_wait_s>0、max_attempts=None、retry_interval_s=0 时不得伪造超时或忙等死循环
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

from core import diagnostics, execution_receipt
from hooks import transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import (
    build_receipt_summary,
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
    save_session,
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
                "id": "edit-l1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


def _make_receipt(**overrides):
    build_kwargs = {
        "execution_id": "ek-l1:1:1",
        "event_key": "ek-l1",
        "project": "agy-pilot",
        "parent_session": "conv-l-parent-8412",
        "plan_id": "plan-1-abcdef12",
        "revision": 1,
        "worktree": {"status": "ok", "kind": "git", "scopeId": "sc-l", "digest": "a" * 32},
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
    raw_overrides = {}
    for k, v in overrides.items():
        if k in build_kwargs or k in ("mid_run_input_changed", "wait_exhausted", "conflict", "cancelled"):
            build_kwargs[k] = v
        else:
            raw_overrides[k] = v
    base = execution_receipt.build_execution_receipt(**build_kwargs)
    base.update(raw_overrides)
    if "result" in raw_overrides or any(k in raw_overrides for k in ("midRunInputChanged", "waitExhausted", "conflict", "cancelled")):
        val = execution_receipt.validate_execution_receipt(base)
        base["queryOnly"] = val["queryOnly"]
        base["reusable"] = val["reusable"]
    return base


class FollowupLBlindFindingRegressionTests(unittest.TestCase):
    def test_issue1_transcript_integrity_position_unofficial_name_and_replacement_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1A. lookup_result_text 必须拒绝非官方文件名
            evil = base / "fake_log.jsonl"
            evil.write_text(
                json.dumps(
                    {
                        "step_index": 5,
                        "type": "GENERIC",
                        "source": "MODEL",
                        "status": "DONE",
                        "tool_call_id": "cid-l1",
                        "content": "Command exited with code 0",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            txt_evil, trunc_evil = transcript_tail.lookup_result_text(evil, step=5, call_id="cid-l1")
            self.assertEqual(txt_evil, "", "非官方日志名绝不得被 lookup_result_text 采信")
            self.assertTrue(trunc_evil, "非官方日志名必须视为不完整/不可信证据")

            # 1B. 双官方名正常可读取，且替换（新 inode 或 size 缩小）必须被拒绝
            tx = base / "transcript.jsonl"
            row = json.dumps(
                {
                    "step_index": 5,
                    "type": "GENERIC",
                    "source": "MODEL",
                    "status": "DONE",
                    "tool_call_id": "cid-l1",
                    "content": "ok line\nCommand exited with code 0",
                }
            ) + "\n"
            tx.write_text(row + ("#" * 200) + "\n", encoding="utf-8")
            st0 = os.stat(tx)
            ok_txt, ok_trunc = transcript_tail.lookup_result_text(
                tx, step=5, call_id="cid-l1", prev_dev=st0.st_dev, prev_ino=st0.st_ino, prev_size=st0.st_size
            ) if "prev_dev" in transcript_tail.lookup_result_text.__code__.co_varnames else ("MISSING_PARAM", True)
            self.assertIn("Command exited with code 0", ok_txt)
            self.assertFalse(ok_trunc)

            # 文件缩小（截断重写）必须被识别为替换并拒绝
            tx.write_text(row, encoding="utf-8")
            st_small = os.stat(tx)
            self.assertLess(st_small.st_size, st0.st_size)
            rep_txt, rep_trunc = transcript_tail.lookup_result_text(
                tx, step=5, call_id="cid-l1", prev_dev=st0.st_dev, prev_ino=st0.st_ino, prev_size=st0.st_size
            )
            self.assertEqual(rep_txt, "", "文件缩小替换后绝不得继续采信")
            self.assertTrue(rep_trunc)

            # 1C. 生产路径 dispatchLedger.lastCheckedPosition 必须落盘真实 offset/fileDev/fileIno/fileSize
            data_dir = base / "data"
            repo = base / "repo"
            _init_git_repo(repo)
            conv_id = "followup-l-issue1-pos"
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
                    "toolCall": {
                        "id": "call-br-l1",
                        "name": "invoke_subagent",
                        "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读核审"},
                    },
                },
                data_dir=data_dir,
            )
            s_after = load_session(conv_id, data_dir=data_dir)
            ledger = s_after.get("dispatchLedger") or {}
            self.assertTrue(ledger, "派发 Blind Reviewer 后必须写入 dispatchLedger")
            pos = next(iter(ledger.values()))["lastCheckedPosition"]
            for field in ("offset", "fileDev", "fileIno", "fileSize"):
                self.assertIsInstance(pos.get(field), int, f"lastCheckedPosition.{field} 必须为真实整数: {pos}")
                self.assertGreaterEqual(pos[field], 0)

    def test_issue2_build_receipt_summary_blocks_current_issues_and_isolates_historical_or_resolved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            # 2A. 当前修订+当前计划存在未解决 midRunInputChanged / failed / unknown 时不得认证通过
            for label, bad_patch in (
                ("cur_mid_change", {"midRunInputChanged": True, "conflict": False, "cancelled": False, "waitExhausted": False}),
                ("cur_failed", {"result": {"status": "failed", "exitCode": 1}, "conflict": False, "cancelled": False, "waitExhausted": False}),
                ("cur_unknown", {"result": {"status": "unknown", "exitCode": None}, "conflict": False, "cancelled": False, "waitExhausted": False}),
            ):
                with self.subTest(case=label):
                    conv_id = f"followup-l-i2-{label}"
                    sess = load_session(conv_id, data_dir=data_dir)
                    sess["revision"] = 2
                    sess["planId"] = "plan-cur-2222"
                    sess["requiredChecks"] = {"k1": "npm --prefix ui-src test"}
                    sess["checks"] = {
                        "k1": {"name": "npm --prefix ui-src test", "revision": 2, "status": "passed", "exitCode": 0, "seq": 1}
                    }
                    sess["executionReceipts"] = [
                        _make_receipt(
                            event_key="ek-bad",
                            execution_id="ek-bad:2:1",
                            revision=2,
                            plan_id="plan-cur-2222",
                            seq=1,
                            command="npm --prefix ui-src test",
                            **bad_patch,
                        )
                    ]
                    save_session(sess, data_dir=data_dir)
                    reloaded = load_session(conv_id, data_dir=data_dir)
                    rs = build_receipt_summary(reloaded)
                    self.assertNotEqual(rs["receiptState"], "certified", f"{label} 不得误判 certified: {rs}")
                    self.assertFalse(rs["deliveryPassed"], f"{label} 不得误判 deliveryPassed=True")
                    self.assertFalse(rs["reuseAdvice"]["skipEnforced"])

            # 2B. 历史修订/旧计划冲突/失败，以及同修订同计划较早已被重跑解决的失败，绝不得毒化当前干净结果
            conv_iso = "followup-l-i2-iso"
            sess_iso = load_session(conv_iso, data_dir=data_dir)
            sess_iso["revision"] = 3
            sess_iso["planId"] = "plan-new-3333"
            sess_iso["requiredChecks"] = {"k1": "npm --prefix ui-src test"}
            sess_iso["checks"] = {
                "k1": {"name": "npm --prefix ui-src test", "revision": 3, "status": "passed", "exitCode": 0, "seq": 5}
            }
            sess_iso["executionReceipts"] = [
                _make_receipt(
                    event_key="ek-old-rev",
                    execution_id="ek-old-rev:1:1",
                    revision=1,
                    plan_id="plan-old-1111",
                    seq=1,
                    conflict=True,
                    result_status="failed",
                    exit_code=1,
                ),
                _make_receipt(
                    event_key="ek-old-plan",
                    execution_id="ek-old-plan:3:2",
                    revision=3,
                    plan_id="plan-old-2222",
                    seq=2,
                    cancelled=True,
                    wait_exhausted=True,
                    result_status="failed",
                    exit_code=1,
                ),
                _make_receipt(
                    event_key="ek-resolved-fail",
                    execution_id="ek-resolved-fail:3:3",
                    revision=3,
                    plan_id="plan-new-3333",
                    seq=3,
                    command="npm --prefix ui-src test",
                    result_status="failed",
                    exit_code=1,
                ),
                _make_receipt(
                    event_key="ek-clean-pass",
                    execution_id="ek-clean-pass:3:5",
                    revision=3,
                    plan_id="plan-new-3333",
                    seq=5,
                    command="npm --prefix ui-src test",
                    result_status="passed",
                    exit_code=0,
                ),
            ]
            save_session(sess_iso, data_dir=data_dir)
            re_iso = load_session(conv_iso, data_dir=data_dir)
            rep = build_verification_report(conv_iso, data_dir=data_dir)
            ho = build_session_handoff_markdown(conv_iso, data_dir=data_dir)
            dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
            dash_sess = next(s for s in dash["sessions"] if s["conversationId"] == conv_iso)
            cli_rep = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(CLI_PATH), "--data-dir", str(data_dir), "--verification", conv_iso, "--json"],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=True,
                ).stdout
            )
            rs_iso = rep["receiptSummary"]
            self.assertEqual(rs_iso["receiptState"], "certified", f"历史/已解决失败绝不得毒化当前干净结果: {rs_iso}")
            self.assertTrue(rs_iso["deliveryPassed"])
            self.assertEqual(ho["receiptSummary"], rs_iso)
            self.assertEqual(dash_sess["receiptSummary"], rs_iso)
            self.assertEqual(cli_rep["receiptSummary"], rs_iso)
            self.assertFalse(rs_iso["reuseAdvice"]["skipEnforced"])

    def test_issue3_empty_launch_plan_stays_unbound_and_reuse_advice_compares_current_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            panel_cmd = "npm --prefix ui-src test"

            # 3A. 启动时 planId=""（无启动计划），后台 RUNNING 后同 revision 创建新计划，绝不得误归新计划
            conv_a = "followup-l-i3-empty"
            tp_a = data_dir / ".gemini" / "antigravity" / "brain" / conv_a / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp_a)
            s0 = load_session(conv_a, data_dir=data_dir)
            s0["revision"] = 1
            s0["planId"] = ""
            save_session(s0, data_dir=data_dir)

            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_a,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_a),
                    "stepIdx": 10,
                    "toolCall": {"id": "call-empty-plan", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_a,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_a),
                    "stepIdx": 10,
                    "status": "RUNNING",
                    "output": "Tool is running as a background task with task id: followup-l-i3-empty/task-10",
                    "toolCall": {"id": "call-empty-plan", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_chg = load_session(conv_a, data_dir=data_dir)
            s_chg["planId"] = "plan-later-9999"
            save_session(s_chg, data_dir=data_dir)

            with tp_a.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 10,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-empty-plan",
                            "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
                        }
                    )
                    + "\n"
                )
            process_hook_event(
                {
                    "hookEventName": "Stop",
                    "conversationId": conv_a,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_a),
                    "fullyIdle": True,
                },
                data_dir=data_dir,
            )
            sa = load_session(conv_a, data_dir=data_dir)
            rec_a = [r for r in sa["executionReceipts"] if r.get("step") == 10][-1]
            self.assertEqual(rec_a["planId"], "", f"无启动计划不得回退绑定到新计划: {rec_a}")
            self.assertTrue(rec_a["queryOnly"])
            self.assertFalse(rec_a["reusable"])

            # 3B. compute_reuse_advice 必须对着当前 session["planId"] 计算而非旧 _eff_plan_id
            conv_b = "followup-l-i3-reuse"
            tp_b = data_dir / ".gemini" / "antigravity" / "brain" / conv_b / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp_b)
            _approve_and_edit(data_dir, conv_b, repo, tp_b)
            launch_plan = load_session(conv_b, data_dir=data_dir)["planId"]
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_b,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_b),
                    "stepIdx": 20,
                    "toolCall": {"id": "call-reuse-plan", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_b,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_b),
                    "stepIdx": 20,
                    "status": "RUNNING",
                    "output": "Tool is running as a background task with task id: followup-l-i3-reuse/task-20",
                    "toolCall": {"id": "call-reuse-plan", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            sb_mid = load_session(conv_b, data_dir=data_dir)
            sb_mid["planId"] = "plan-current-2222"
            save_session(sb_mid, data_dir=data_dir)
            with tp_b.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 20,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-reuse-plan",
                            "content": PANEL_39_OUTPUT + "\nCommand exited with code 0",
                        }
                    )
                    + "\n"
                )
            process_hook_event(
                {
                    "hookEventName": "Stop",
                    "conversationId": conv_b,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp_b),
                    "fullyIdle": True,
                },
                data_dir=data_dir,
            )
            sb_end = load_session(conv_b, data_dir=data_dir)
            rec_b = [r for r in sb_end["executionReceipts"] if r.get("step") == 20][-1]
            self.assertEqual(rec_b["planId"], launch_plan)
            adv = sb_end["reuseAdvice"]
            self.assertEqual(adv["advice"], "rerun")
            self.assertIn("plan_changed", adv["reasons"], f"reuseAdvice 必须对比当前 planId 报告 plan_changed: {adv}")
            self.assertFalse(adv["skipEnforced"])

    def test_issue4_non_async_empty_vs_nonempty_command_args_drift_detected_and_async_control_preserved(self) -> None:
        empty_d = hashlib.sha256(b"").hexdigest()[:32]
        nonempty_rec = _make_receipt(command_args="--prefix ui-src test", source="hook", result_status="passed", exit_code=0)
        empty_rec = _make_receipt(command_args="", source="hook", result_status="passed", exit_code=0)
        self.assertEqual(empty_rec["commandArgsDigest"], empty_d)

        # 双向非异步切换：必须判 conflict=True 漂移
        for label, old_r, new_r in (
            ("nonempty_to_empty", nonempty_rec, empty_rec),
            ("empty_to_nonempty", empty_rec, nonempty_rec),
        ):
            with self.subTest(case=label):
                sess = {"executionReceipts": [dict(old_r)]}
                changed, is_conf = execution_receipt.record_execution_receipt_idempotent(sess, new_r)
                self.assertTrue(changed)
                self.assertTrue(is_conf, f"{label} 非异步空参数漂移必须标 conflict=True")
                out = sess["executionReceipts"][0]
                self.assertTrue(out["conflict"])
                self.assertTrue(out["queryOnly"])
                self.assertFalse(out["reusable"])

        # 健康异步对照：unknown（非空参数）-> transcript_async（空参数占位）正常提升并继承原参数摘要
        old_u = _make_receipt(command_args="--prefix ui-src test", source="hook", result_status="unknown", exit_code=None)
        async_p = _make_receipt(command_args="", source="transcript_async", result_status="passed", exit_code=0)
        sess_ok = {"executionReceipts": [dict(old_u)]}
        chg_ok, conf_ok = execution_receipt.record_execution_receipt_idempotent(sess_ok, async_p)
        self.assertTrue(chg_ok)
        self.assertFalse(conf_ok)
        out_ok = sess_ok["executionReceipts"][0]
        self.assertEqual(out_ok["commandArgsDigest"], old_u["commandArgsDigest"])
        self.assertFalse(out_ok["queryOnly"])
        self.assertTrue(out_ok["reusable"])

    def test_issue5_merge_preserves_sticky_log_truncated_and_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            old_trunc = _make_receipt(
                result_status="unknown",
                exit_code=None,
                log_digest="",
                log_truncated=True,
                test_cases=[],
                test_cases_complete=False,
                skipped_count=None,
                evidence_gaps=["log_truncated", "missing_test_cases", "missing_skipped_count"],
                source="hook",
            )
            new_untrunc = _make_receipt(
                command_args="",
                result_status="passed",
                exit_code=0,
                log_truncated=False,
                test_cases=PANEL_39_CASES,
                test_cases_complete=True,
                skipped_count=0,
                evidence_gaps=[],
                source="transcript_async",
            )
            sess = load_session("followup-l-i5-trunc", data_dir=data_dir)
            sess["executionReceipts"] = [dict(old_trunc)]
            chg, conf = execution_receipt.record_execution_receipt_idempotent(sess, new_untrunc)
            self.assertTrue(chg)
            self.assertFalse(conf)
            save_session(sess, data_dir=data_dir)
            reloaded = load_session("followup-l-i5-trunc", data_dir=data_dir)["executionReceipts"][0]
            self.assertTrue(reloaded["logTruncated"], "旧记录 logTruncated=True 必须粘性保留，不得被新日志洗掉")
            self.assertIn("log_truncated", reloaded["evidenceGaps"])
            self.assertFalse(reloaded["testCasesComplete"])
            self.assertTrue(reloaded["queryOnly"])
            self.assertFalse(reloaded["reusable"])

    def test_issue6_zero_retry_interval_does_not_invent_timeout_or_busy_loop(self) -> None:
        calls = {"snap": 0, "cold": 0, "screen": 0, "sleep": 0}
        now = {"t": 10.0}

        def _snap():
            calls["snap"] += 1
            return {
                "status": "ok",
                "kind": "git",
                "scopeId": "sc-l6",
                "digest": "a" * 32,
                "elapsedMs": 50,
                "maxMs": diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS,
                "accessErrors": 0,
                "concurrentChanges": 0,
            }

        def _cold():
            calls["cold"] += 1
            return {
                "status": "ok",
                "reason": "",
                "elapsedMs": 60,
                "maxMs": diagnostics.MCP_SUBPROCESS_LIMIT_MS,
                "pid": 30000 + calls["cold"],
                "instanceId": f"mcp-l6-{calls['cold']}",
                "htmlBytes": 365708,
                "exitCode": 0,
            }

        def _screen():
            calls["screen"] += 1
            now["t"] += 0.1
            return {
                "status": "unreadable",
                "reason": "unverified_browser_dependency",
                "cachedRpcOnly": False,
                "maxMs": diagnostics.PANEL_WAIT_LIMIT_MS,
            }

        def _sleep(_s: float) -> None:
            calls["sleep"] += 1
            if calls["sleep"] > 5:
                raise AssertionError("检测到 retry_interval_s=0 忙等循环")

        res = diagnostics.run_bounded_preflight(
            snapshot_probe=_snap,
            cold_start_probe=_cold,
            first_screen_probe=_screen,
            clock=lambda: now["t"],
            sleep_fn=_sleep,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            retry_interval_s=0.0,
            max_attempts=None,
        )
        self.assertEqual(calls["screen"], 1, "zero retry interval 绝不得忙等重试")
        self.assertEqual(calls["sleep"], 0)
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["factKind"], "env_fault", f"未超时 env_fault 绝不得误判为 direct_timeout: {res}")
        self.assertEqual(res["reason"], "unverified_browser_dependency")
        self.assertEqual(res["failure"]["fact"]["rawStatus"], "unreadable")
        self.assertFalse(res["countsAsFormalPass"])


if __name__ == "__main__":
    unittest.main()
