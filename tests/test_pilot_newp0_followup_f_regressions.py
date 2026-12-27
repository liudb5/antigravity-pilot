"""AGY Pilot 新 P0 最终身份核验 F 永久回归测试：跨构建/执行/输入漂移与同状态迟到故障标志。

覆盖阶段 2 两个剩余缺陷：
1. _has_receipt_identity_drift 必须完整检查构建/运行时身份（packageDigest、buildIdentity、
   runtimeIdentity）、执行身份（executionId、step、seq）、输入与依赖身份（inputsDigest、
   dependenciesDigest、testsDigest、fixturesDigest、policyDigest、envVersion）以及
   transcript_async 携带的不同非空 commandArgsDigest；跨同版本升级或不同执行的迟到回执
   绝不得把旧运行归因到新构建。
2. 同状态（passed <-> passed）下延迟到达的 cancelled、conflict、waitExhausted、
   midRunInputChanged 或不同整型 exitCode 必须触发并保持 conflict/故障标志，经持久化重载后
   仍为 queryOnly=True、reusable=False，且不得被后续干净同状态回执洗白。
3. 保留正常未变异步完成的健康对照（含直接调用与真实 hook 链路）。
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import execution_receipt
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

PANEL_39_CASES = [f"case:{i}" for i in range(39)]
PANEL_39_OUTPUT = (
    "> agy-pilot-ui@1.4.1 test\n> node test-panel.mjs\n"
    + "PILOT_CASES_V1 "
    + json.dumps({"passed": True, "skipped": 0, "cases": PANEL_39_CASES}, separators=(",", ":"))
    + "\nPanel passed: 7 tabs, 3 widths.\n"
)


def _init_git_repo(repo_dir: Path) -> None:
    import subprocess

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
                "id": "edit-f1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


def _make_receipt(**overrides):
    base = execution_receipt.build_execution_receipt(
        execution_id="ek-f1:1:1",
        event_key="ek-f1",
        project="agy-pilot",
        parent_session="conv-f-parent-8412",
        plan_id="plan-1-abcdef12",
        revision=1,
        worktree={"status": "ok", "kind": "git", "scopeId": "sc-f", "digest": "a" * 32},
        build_identity={"version": "1.4.1", "buildDigest": "b" * 64},
        runtime_identity={
            "version": "1.4.1",
            "buildDigest": "b" * 64,
            "python": "3.14.7",
            "pythonExecDigest": "c" * 16,
            "platform": "darwin",
            "machine": "arm64",
            "pluginRootDigest": "d" * 16,
        },
        command="npm --prefix ui-src test",
        command_args="--prefix ui-src test",
        inputs_digest="a" * 32,
        dependencies_digest="1" * 64,
        tests_digest="2" * 64,
        fixtures_digest="3" * 64,
        env_version={"python": "3.14.7", "platform": "darwin", "machine": "arm64"},
        policy_digest="4" * 32,
        test_cases=PANEL_39_CASES,
        test_cases_complete=True,
        skipped_count=0,
        result_status="unknown",
        exit_code=None,
        log_digest=hashlib.sha256(PANEL_39_OUTPUT.encode("utf-8")).hexdigest(),
        log_truncated=False,
        evidence_gaps=[],
        step=10,
        seq=1,
        source="hook",
    )
    base.update(overrides)
    return base


class FollowupFIdentityAndLateFlagsTests(unittest.TestCase):
    def test_normal_unchanged_async_completion_still_promotes_cleanly(self) -> None:
        old_rec = _make_receipt()
        orig_args = old_rec["commandArgsDigest"]
        orig_log = old_rec["logDigest"]
        late_ok = _make_receipt(
            commandArgsDigest=hashlib.sha256(b"").hexdigest()[:32],
            result={"status": "passed", "exitCode": 0},
            logDigest=hashlib.sha256(b"Command exited with code 0").hexdigest(),
            testCases=[],
            testCasesComplete=False,
            skippedCount=None,
            evidenceGaps=["missing_test_cases", "missing_skipped_count"],
            source="transcript_async",
        )
        sess = {"executionReceipts": [dict(old_rec)]}
        changed, conflict = execution_receipt.record_execution_receipt_idempotent(sess, late_ok)
        self.assertTrue(changed)
        self.assertFalse(conflict)
        out = sess["executionReceipts"][0]
        self.assertEqual(out["result"], {"status": "passed", "exitCode": 0})
        self.assertFalse(out["conflict"])
        self.assertFalse(out["queryOnly"])
        self.assertTrue(out["reusable"])
        self.assertEqual(out["commandArgsDigest"], orig_args)
        self.assertEqual(out["logDigest"], orig_log)
        self.assertEqual(out["packageDigest"], old_rec["packageDigest"])
        self.assertEqual(len(out["testCases"]), 39)

    def test_identity_drift_matrix_blocks_cross_build_execution_and_input_attribution(self) -> None:
        old_unknown = _make_receipt()
        old_passed = _make_receipt(result={"status": "passed", "exitCode": 0})
        orig_pkg = old_unknown["packageDigest"]
        orig_build = dict(old_unknown["buildIdentity"])
        orig_exec = old_unknown["executionId"]

        drifts = [
            ("same_version_diff_package_digest", {"packageDigest": f"1.4.1:{'e' * 64}"}),
            ("same_version_diff_build_identity", {"buildIdentity": {"version": "1.4.1", "buildDigest": "e" * 64}}),
            (
                "diff_runtime_build_digest",
                {
                    "runtimeIdentity": {
                        "version": "1.4.1",
                        "buildDigest": "e" * 64,
                        "python": "3.14.7",
                        "pythonExecDigest": "c" * 16,
                        "platform": "darwin",
                        "machine": "arm64",
                        "pluginRootDigest": "d" * 16,
                    }
                },
            ),
            (
                "diff_runtime_plugin_root_digest",
                {
                    "runtimeIdentity": {
                        "version": "1.4.1",
                        "buildDigest": "b" * 64,
                        "python": "3.14.7",
                        "pythonExecDigest": "c" * 16,
                        "platform": "darwin",
                        "machine": "arm64",
                        "pluginRootDigest": "f" * 16,
                    }
                },
            ),
            (
                "diff_runtime_python_exec_digest",
                {
                    "runtimeIdentity": {
                        "version": "1.4.1",
                        "buildDigest": "b" * 64,
                        "python": "3.14.7",
                        "pythonExecDigest": "f" * 16,
                        "platform": "darwin",
                        "machine": "arm64",
                        "pluginRootDigest": "d" * 16,
                    }
                },
            ),
            ("diff_execution_id", {"executionId": "ek-f1:1:2"}),
            ("diff_seq", {"seq": 2}),
            ("diff_step", {"step": 11}),
            ("diff_inputs_digest", {"inputsDigest": "9" * 32}),
            ("diff_dependencies_digest", {"dependenciesDigest": "9" * 64}),
            ("diff_tests_digest", {"testsDigest": "9" * 64}),
            ("diff_fixtures_digest", {"fixturesDigest": "9" * 64}),
            ("diff_policy_digest", {"policyDigest": "9" * 32}),
            ("diff_env_version", {"envVersion": {"python": "3.15.0", "platform": "darwin", "machine": "arm64"}}),
            (
                "async_nonempty_diff_args_digest",
                {"commandArgsDigest": hashlib.sha256(b"-q other").hexdigest()[:32], "source": "transcript_async"},
            ),
        ]

        for label, patch in drifts:
            for stage_name, base_old in (("from_unknown", old_unknown), ("from_passed", old_passed)):
                with self.subTest(drift=label, stage=stage_name):
                    sess = {"executionReceipts": [dict(base_old)]}
                    late_kw = {"result": {"status": "passed", "exitCode": 0}, "source": "transcript_async"}
                    late_kw.update(patch)
                    late = _make_receipt(**late_kw)
                    changed, is_conf = execution_receipt.record_execution_receipt_idempotent(sess, late)
                    self.assertTrue(changed, f"{label}/{stage_name} 必须记录冲突状态变更")
                    self.assertTrue(is_conf, f"{label}/{stage_name} 必须判为身份漂移冲突")
                    out = sess["executionReceipts"][0]
                    self.assertTrue(out["conflict"])
                    self.assertTrue(out["queryOnly"])
                    self.assertFalse(out["reusable"])
                    self.assertEqual(out["packageDigest"], orig_pkg, f"{label}/{stage_name} 不得篡改原 packageDigest")
                    self.assertEqual(out["buildIdentity"], orig_build, f"{label}/{stage_name} 不得篡改原 buildIdentity")
                    self.assertEqual(out["executionId"], orig_exec, f"{label}/{stage_name} 不得篡改原 executionId")

    def test_same_status_late_cancel_conflict_wait_exhausted_and_exit_code_persist_non_reusable(self) -> None:
        cases = [
            ("late_cancelled", {"cancelled": True}, "cancelled"),
            ("late_conflict", {"conflict": True}, "conflict"),
            ("late_wait_exhausted", {"waitExhausted": True}, "waitExhausted"),
            ("late_mid_run_changed", {"midRunInputChanged": True}, "midRunInputChanged"),
            ("late_diff_exit_code", {"result": {"status": "passed", "exitCode": 2}}, "conflict"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            for idx, (label, late_patch, required_flag) in enumerate(cases):
                with self.subTest(case=label):
                    conv_id = f"followup-f-flag-{idx}"
                    sess = load_session(conv_id, data_dir=data_dir)
                    sess["revision"] = 1
                    sess["executionReceipts"] = [_make_receipt(result={"status": "passed", "exitCode": 0})]
                    save_session(sess, data_dir=data_dir)

                    loaded = load_session(conv_id, data_dir=data_dir)
                    late_kw = {"result": {"status": "passed", "exitCode": 0}, "source": "transcript_async"}
                    late_kw.update(late_patch)
                    late = _make_receipt(**late_kw)
                    changed, is_conf = execution_receipt.record_execution_receipt_idempotent(loaded, late)
                    self.assertTrue(changed, f"{label} 必须更新记录")
                    self.assertTrue(is_conf, f"{label} 必须触发冲突拦截")
                    save_session(loaded, data_dir=data_dir)

                    # 持久化后新读取核验，且后续干净同状态 passed/0 不得洗白
                    reloaded = load_session(conv_id, data_dir=data_dir)
                    rec = reloaded["executionReceipts"][0]
                    self.assertTrue(rec[required_flag], f"{label} 持久化后必须保留 {required_flag}=True")
                    self.assertTrue(rec["conflict"], f"{label} 持久化后必须保留 conflict=True")
                    self.assertTrue(rec["queryOnly"], f"{label} 持久化后必须 queryOnly=True")
                    self.assertFalse(rec["reusable"], f"{label} 持久化后绝不得 reusable=True")
                    rs = build_receipt_summary(reloaded)
                    self.assertFalse(rs["reuseAdvice"]["skipEnforced"])
                    self.assertGreaterEqual(rs["conflictCount"], 1)
                    self.assertEqual(rs["queryOnlyCount"], 1)

                    clean_again = _make_receipt(result={"status": "passed", "exitCode": 0}, source="transcript_async")
                    c2, _ = execution_receipt.record_execution_receipt_idempotent(reloaded, clean_again)
                    if required_flag == "midRunInputChanged":
                        # 已有 midRunInputChanged=True 后再收到干净 passed/0 仍须保持非复用且绝不洗白
                        self.assertTrue(reloaded["executionReceipts"][0]["conflict"])
                    else:
                        self.assertFalse(c2)
                    rec2 = reloaded["executionReceipts"][0]
                    self.assertTrue(rec2[required_flag])
                    self.assertTrue(rec2["queryOnly"])
                    self.assertFalse(rec2["reusable"])

            # 已处 waitExhausted 的旧记录收到迟到 cancelled 时，两项标志须同时保留且不可洗白
            conv_mix = "followup-f-flag-mix"
            sess_mix = load_session(conv_mix, data_dir=data_dir)
            sess_mix["revision"] = 1
            sess_mix["executionReceipts"] = [_make_receipt(result={"status": "passed", "exitCode": 0}, waitExhausted=True)]
            save_session(sess_mix, data_dir=data_dir)
            re_mix = load_session(conv_mix, data_dir=data_dir)
            chg, conf = execution_receipt.record_execution_receipt_idempotent(
                re_mix,
                _make_receipt(result={"status": "passed", "exitCode": 0}, cancelled=True, source="transcript_async"),
            )
            self.assertTrue(chg)
            self.assertTrue(conf)
            save_session(re_mix, data_dir=data_dir)
            final_mix = load_session(conv_mix, data_dir=data_dir)["executionReceipts"][0]
            self.assertTrue(final_mix["waitExhausted"])
            self.assertTrue(final_mix["cancelled"])
            self.assertTrue(final_mix["conflict"])
            self.assertTrue(final_mix["queryOnly"])
            self.assertFalse(final_mix["reusable"])

    def test_hook_late_completion_across_same_version_upgrade_conflicts_and_keeps_old_build(self) -> None:
        build_a = {"version": "1.4.1", "buildDigest": "1" * 64, "fileCount": 28}
        build_b = {"version": "1.4.1", "buildDigest": "2" * 64, "fileCount": 28}
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "followup-f-upgrade-8412"
            save_config({"deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_main_transcript(tp)

            with mock.patch("core.execution_receipt.compute_build_identity", return_value=build_a):
                _approve_and_edit(data_dir, conv_id, repo, tp)
                panel_cmd = "npm --prefix ui-src test"
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 10,
                        "toolCall": {"id": "call-panel-up", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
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
                        "output": PANEL_39_OUTPUT,
                        "toolCall": {"id": "call-panel-up", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )

            with tp.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": 10,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "call-panel-up",
                            "content": "Command exited with code 0",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            # 模拟同版本 1.4.1 升级到 build_b 后 Stop 触发迟到 transcript 对账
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
            r_panel = [r for r in s_final["executionReceipts"] if r.get("step") == 10][-1]
            self.assertTrue(r_panel["conflict"], f"跨同版本升级迟到回执必须标 conflict=True: {r_panel}")
            self.assertTrue(r_panel["queryOnly"])
            self.assertFalse(r_panel["reusable"])
            self.assertEqual(r_panel["buildIdentity"]["buildDigest"], build_a["buildDigest"])
            self.assertEqual(r_panel["packageDigest"], f"1.4.1:{build_a['buildDigest']}")
            stop_rs = s_final["stopSummary"]["receiptSummary"]
            rep = build_verification_report(conv_id, data_dir=data_dir)
            ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
            dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
            dash_sess = next(s for s in dash["sessions"] if s["conversationId"] == conv_id)
            self.assertEqual(rep["receiptSummary"], stop_rs)
            self.assertEqual(ho["receiptSummary"], stop_rs)
            self.assertEqual(dash_sess["receiptSummary"], stop_rs)
            self.assertFalse(stop_rs["reuseAdvice"]["skipEnforced"])
            self.assertGreaterEqual(stop_rs["conflictCount"], 1)


if __name__ == "__main__":
    unittest.main()
