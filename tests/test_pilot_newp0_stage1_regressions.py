"""AGY Pilot 新 P0 阶段 1 永久回归测试：环境预检、诊断耗时、失败归因与修订分列。

覆盖范围：
1. worktree 快照诊断字段（文件数、字节、时限 1500ms、访问失败、并发修改、截断原因）
2. 真实首屏诊断日志 native-diagnostic-2440/output.log 回放与健康对照（诊断样本永不计正式通过）
3. 阶段耗时拆分（排队、Git 快照、MCP 冷启动、浏览器启动、首屏接口、渲染、断言）与脱敏日志引用
4. 失败事实与推测原因分离（7 类事实枚举、高负载真实错误仍阻塞、仅负载相关保持待定）
5. 有界预检（5 次快照、3 次独立冷启动、1 次真实首屏，禁止热缓存 RPC 冒充、15 分钟等待上限、
   恢复重确认候选、不暂停正式计时、到期/取消/暂停清理无孤儿进程、取消后禁止重启）
6. engine/state/report/handoff/CLI/MCP 诊断接入与当前/历史修订分列（不删历史、不改通过规则、兼容旧会话）
7. 正式硬限制不变（快照 1500ms、面板等待 6000ms、MCP 子进程 15000ms）
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import worktree
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import (
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
)
from mcp.server import PilotMcpServer

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "pilot_cli.py"
HIST_DIAG_LOG = Path(
    "/Users/liudb/.codex/visualizations/2026/12/18/01a28819-a3da-7c52-9613-5dd8bb301229"
    "/pilot-review-p1/agy/native-diagnostic-2440/output.log"
)
# 内联历史真实 8 行样本，确保离线移殖到任意环境仍可精确回放
NATIVE_DIAG_2440_LINES = "\n".join(
    [
        '{"k":"mcp_init","t":199}',
        '{"k":"read_html","t":210,"bytes":358768}',
        '{"k":"chrome_launch","t":2054}',
        '{"k":"new_page","t":3519}',
        '{"k":"iframe_ui_init","t":4409}',
        '{"k":"rpc_start","t":4561,"name":"pilot_get_dashboard"}',
        '{"k":"rpc_end","t":9695,"name":"pilot_get_dashboard","ms":5134}',
        '{"k":"wait_done","t":10323,"open_ms":6614}',
    ]
)
HEALTHY_DIAG_LINES = "\n".join(
    [
        '{"k":"mcp_init","t":120}',
        '{"k":"read_html","t":132,"bytes":358768}',
        '{"k":"chrome_launch","t":620}',
        '{"k":"new_page","t":910}',
        '{"k":"iframe_ui_init","t":1180}',
        '{"k":"rpc_start","t":1210,"name":"pilot_get_dashboard"}',
        '{"k":"rpc_end","t":1510,"name":"pilot_get_dashboard","ms":300}',
        '{"k":"wait_done","t":1760,"open_ms":850}',
    ]
)


def _load_diagnostics_module(test: unittest.TestCase):
    try:
        return importlib.import_module("core.diagnostics")
    except ModuleNotFoundError as exc:
        test.fail(f"缺少诊断与预检模块 core.diagnostics: {exc}")


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Tester"], check=True)
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


class Stage1PreflightAndAttributionTests(unittest.TestCase):
    def test_official_formal_limits_remain_unchanged(self) -> None:
        self.assertEqual(worktree.DEFAULT_MAX_MS, 1500)
        panel_test_text = (REPO_ROOT / "ui-src" / "test-panel.mjs").read_text(encoding="utf-8")
        self.assertIn("setDefaultTimeout(6000)", panel_test_text)
        diag = _load_diagnostics_module(self)
        self.assertEqual(diag.WORKTREE_SNAPSHOT_LIMIT_MS, 1500)
        self.assertEqual(diag.PANEL_WAIT_LIMIT_MS, 6000)
        self.assertEqual(diag.MCP_SUBPROCESS_LIMIT_MS, 15000)
        self.assertEqual(diag.PREFLIGHT_WAIT_LIMIT_S, 900)
        self.assertEqual(diag.DEFAULT_SNAPSHOT_PROBES, 5)
        self.assertEqual(diag.DEFAULT_COLD_START_PROBES, 3)
        self.assertEqual(diag.DEFAULT_FIRST_SCREEN_PROBES, 1)

    def test_worktree_snapshot_exposes_diagnostic_counters_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            ok_snap = worktree.snapshot_worktree(repo)
            self.assertEqual(ok_snap["status"], "ok")
            self.assertIn("maxMs", ok_snap)
            self.assertEqual(ok_snap["maxMs"], 1500)
            self.assertEqual(ok_snap["accessErrors"], 0)
            self.assertEqual(ok_snap["concurrentChanges"], 0)
            self.assertEqual(ok_snap["truncatedReason"], "")
            self.assertGreaterEqual(ok_snap["fileCount"], 1)

            # 字节截断
            (repo / "app.py").write_text("X = '" + ("a" * 2048) + "'\n", encoding="utf-8")
            trunc_snap = worktree.snapshot_worktree(repo, max_bytes=128)
            self.assertEqual(trunc_snap["status"], "truncated")
            self.assertEqual(trunc_snap["truncatedReason"], "byte_limit")
            self.assertEqual(trunc_snap["maxMs"], 1500)
            self.assertEqual(trunc_snap["accessErrors"], 0)

            # 访问失败（慢盘/权限错误）
            orig_open = open

            def fail_open(path, mode="r", *args, **kwargs):
                if str(path).endswith("app.py") and "b" in str(mode):
                    raise PermissionError("模拟访问失败")
                return orig_open(path, mode, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=fail_open):
                err_snap = worktree.snapshot_worktree(repo)
            self.assertEqual(err_snap["status"], "unreadable")
            self.assertEqual(err_snap["reason"], "io_error")
            self.assertGreaterEqual(err_snap["accessErrors"], 1)

            # 并发修改：在打开读取正文后改变 st_size，确保准确模拟读前 st1 != 读后 st2
            orig_lstat = os.lstat
            opened = {"yes": False}

            def open_then_mark(path, mode="r", *args, **kwargs):
                fh = orig_open(path, mode, *args, **kwargs)
                if str(path).endswith("app.py") and "b" in str(mode):
                    opened["yes"] = True
                return fh

            def racing_lstat(path, *args, **kwargs):
                st = orig_lstat(path, *args, **kwargs)
                if str(path).endswith("app.py") and opened["yes"]:
                    return os.stat_result(
                        (
                            st.st_mode,
                            st.st_ino,
                            st.st_dev,
                            st.st_nlink,
                            st.st_uid,
                            st.st_gid,
                            st.st_size + 7,
                            st.st_atime,
                            st.st_mtime,
                            st.st_ctime,
                        )
                    )
                return st

            with (
                mock.patch("builtins.open", side_effect=open_then_mark),
                mock.patch("core.worktree.os.lstat", side_effect=racing_lstat),
            ):
                race_snap = worktree.snapshot_worktree(repo)
            self.assertEqual(race_snap["status"], "unstable")
            self.assertGreaterEqual(race_snap["concurrentChanges"], 1)

            # compact_snapshot 保留诊断计数但不泄露正文
            compact = worktree.compact_snapshot(race_snap)
            self.assertEqual(compact["maxMs"], 1500)
            self.assertEqual(compact["concurrentChanges"], 1)
            self.assertEqual(compact["accessErrors"], 0)

    def test_replay_native_diagnostic_2440_and_healthy_control(self) -> None:
        diag = _load_diagnostics_module(self)
        raw_2440 = HIST_DIAG_LOG.read_text(encoding="utf-8") if HIST_DIAG_LOG.is_file() else NATIVE_DIAG_2440_LINES
        replayed = diag.parse_first_screen_diagnostic_log(raw_2440, source_label="native-diagnostic-2440")
        self.assertEqual(replayed["sampleKind"], "diagnostic")
        self.assertFalse(replayed["countsAsFormalPass"])
        self.assertTrue(replayed["overLimit"])
        self.assertEqual(replayed["limitMs"], 6000)
        self.assertEqual(replayed["openMs"], 6614)
        self.assertEqual(replayed["limitExceededByMs"], 614)
        self.assertEqual(replayed["stages"]["mcp_cold_start"], 210)
        self.assertEqual(replayed["stages"]["browser_launch"], 3309)
        self.assertEqual(replayed["stages"]["first_screen_rpc"], 5134)
        self.assertEqual(replayed["stages"]["render"], 1518)
        self.assertEqual(replayed["iframeInitMs"], 890)
        self.assertEqual(replayed["waitTailMs"], 628)
        self.assertEqual(replayed["htmlBytes"], 358768)
        self.assertEqual(replayed["factKind"], "direct_timeout")
        self.assertTrue(replayed["logRef"]["sha256"])

        # 健康对照：不误拦，且诊断样本仍不计正式通过
        healthy = diag.parse_first_screen_diagnostic_log(HEALTHY_DIAG_LINES, source_label="healthy-control")
        self.assertFalse(healthy["overLimit"])
        self.assertTrue(healthy["ready"])
        self.assertEqual(healthy["openMs"], 850)
        self.assertEqual(healthy["stages"]["first_screen_rpc"], 300)
        self.assertFalse(healthy["countsAsFormalPass"])

        # CLI 离线回放入口验证
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "diag.log"
            log_file.write_text(raw_2440, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(CLI_PATH), "--replay-diagnostic", str(log_file), "--json"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["openMs"], 6614)
            self.assertTrue(payload["overLimit"])
            self.assertFalse(payload["countsAsFormalPass"])

    def test_failure_attribution_matrix_and_cpu_load_discipline(self) -> None:
        diag = _load_diagnostics_module(self)

        # 7 类事实分类完整覆盖
        cases = [
            (
                dict(
                    stage="assertion",
                    raw_status="failed",
                    exit_code=1,
                    command="python3 -m unittest",
                    assertion_mismatch=True,
                    cpu_load=32.0,
                ),
                "assertion_mismatch",
                True,
            ),
            (
                dict(
                    stage="mcp_cold_start",
                    raw_status="timeout",
                    exit_code=124,
                    command="mcp/server.py",
                    elapsed_ms=15200,
                    limit_ms=15000,
                    timed_out=True,
                ),
                "direct_timeout",
                True,
            ),
            (
                dict(
                    stage="git_snapshot",
                    raw_status="unreadable",
                    exit_code=None,
                    command="git status",
                    snapshot_status="unreadable",
                    access_errors=2,
                    slow_disk=True,
                ),
                "env_fault",
                True,
            ),
            (
                dict(
                    stage="git_snapshot",
                    raw_status="truncated",
                    exit_code=None,
                    command="git status",
                    snapshot_status="truncated",
                    reason="time_limit",
                    elapsed_ms=1600,
                    limit_ms=1500,
                ),
                "direct_timeout",
                True,
            ),
            (
                dict(
                    stage="git_snapshot",
                    raw_status="unstable",
                    exit_code=None,
                    command="git status",
                    input_changed=True,
                ),
                "input_changed",
                True,
            ),
            (
                dict(
                    stage="assertion",
                    raw_status="unknown",
                    exit_code=None,
                    command="npm test",
                    missing_evidence=True,
                ),
                "missing_evidence",
                True,
            ),
            (
                dict(
                    stage="assertion",
                    raw_status="flaky",
                    exit_code=1,
                    command="npm test",
                    flaky_observed=True,
                ),
                "suspected_flaky",
                True,
            ),
            (
                dict(
                    stage="assertion",
                    raw_status="failed",
                    exit_code=1,
                    command="npm test",
                    cpu_load=25.0,
                ),
                "unknown",
                True,
            ),
            # 取消、用户暂停、预算耗尽
            (
                dict(stage="first_screen_rpc", raw_status="cancelled", cancelled=True),
                "unknown",
                True,
            ),
            (
                dict(stage="queue", raw_status="paused", paused=True),
                "unknown",
                True,
            ),
            (
                dict(
                    stage="mcp_cold_start",
                    raw_status="blocked",
                    budget_exhausted=True,
                    elapsed_ms=900000,
                    limit_ms=900000,
                ),
                "direct_timeout",
                True,
            ),
        ]
        for kwargs, expected_fact, expected_blocking in cases:
            rec = diag.classify_failure(**kwargs, log_text="sk-secret-token-should-not-leak-123456")
            self.assertEqual(rec["factKind"], expected_fact, kwargs)
            self.assertEqual(rec["blocking"], expected_blocking, kwargs)
            self.assertIn("fact", rec)
            self.assertIn("suspected", rec)
            self.assertEqual(rec["fact"]["rawStatus"], kwargs["raw_status"])
            self.assertEqual(rec["fact"]["stage"], kwargs["stage"])
            self.assertNotIn("sk-secret-token", json.dumps(rec, ensure_ascii=False))

        # 高负载下的真实断言错误：仍阻塞且事实是 assertion_mismatch，不能被负载洗白
        high_load_assert = diag.classify_failure(
            stage="assertion",
            raw_status="failed",
            exit_code=1,
            command="pytest",
            assertion_mismatch=True,
            cpu_load=40.0,
        )
        self.assertEqual(high_load_assert["factKind"], "assertion_mismatch")
        self.assertTrue(high_load_assert["blocking"])
        self.assertNotEqual(high_load_assert["suspected"]["status"], "confirmed_env")

        # 仅有负载相关性时原因必须保持待定
        corr_only = diag.classify_failure(
            stage="assertion",
            raw_status="failed",
            exit_code=1,
            command="npm test",
            cpu_load=30.0,
        )
        self.assertEqual(corr_only["factKind"], "unknown")
        self.assertEqual(corr_only["suspected"]["status"], "pending_correlation_only")

    def test_bounded_preflight_probes_wait_candidate_cancel_pause_budget_cleanup(self) -> None:
        diag = _load_diagnostics_module(self)

        # 1. 健康环境：5 次快照 + 3 次独立冷启动 + 1 次真实首屏 -> ready 且不计正式通过
        counts = {"snap": 0, "cold": 0, "screen": 0}
        cold_tokens: set[int] = set()

        def ok_snap():
            counts["snap"] += 1
            return {"status": "ok", "elapsedMs": 120, "maxMs": 1500, "fileCount": 10, "totalBytes": 1000}

        def ok_cold():
            counts["cold"] += 1
            cold_tokens.add(counts["cold"])
            return {"status": "ok", "elapsedMs": 260, "maxMs": 15000, "instanceId": f"cold-{counts['cold']}"}

        def ok_screen():
            counts["screen"] += 1
            return {"status": "ok", "openMs": 900, "maxMs": 6000, "cachedRpcOnly": False, "stages": {"first_screen_rpc": 320}}

        res_ok = diag.run_bounded_preflight(
            snapshot_probe=ok_snap,
            cold_start_probe=ok_cold,
            first_screen_probe=ok_screen,
            candidate_fingerprint_fn=lambda: "cand-v1",
        )
        self.assertEqual(res_ok["status"], "ready")
        self.assertFalse(res_ok["blocking"])
        self.assertFalse(res_ok["countsAsFormalPass"])
        self.assertEqual(counts, {"snap": 5, "cold": 3, "screen": 1})
        self.assertEqual(len(cold_tokens), 3)
        self.assertFalse(res_ok["preflightPausedFormalTimer"])

        # 2. 拒绝热缓存 RPC 冒充浏览器首屏探测
        cached_res = diag.run_bounded_preflight(
            snapshot_probe=ok_snap,
            cold_start_probe=ok_cold,
            first_screen_probe=lambda: {"status": "ok", "openMs": 50, "maxMs": 6000, "cachedRpcOnly": True},
            max_wait_s=0,
        )
        self.assertEqual(cached_res["status"], "blocked")
        self.assertTrue(cached_res["blocking"])
        self.assertEqual(cached_res["reason"], "cached_rpc_probe_rejected")

        # 3. 拒绝复用重复冷启动实例（非独立冷启动）
        dup_cold = diag.run_bounded_preflight(
            snapshot_probe=ok_snap,
            cold_start_probe=lambda: {"status": "ok", "elapsedMs": 120, "maxMs": 15000, "instanceId": "same-proc"},
            first_screen_probe=ok_screen,
            max_wait_s=0,
        )
        self.assertEqual(dup_cold["status"], "blocked")
        self.assertEqual(dup_cold["reason"], "cold_start_not_independent")

        # 4. 未就绪等待后恢复，且不暂停正式计时；候选变更需重新确认
        now = {"t": 100.0}
        attempt = {"n": 0}
        cand_state = {"id": "cand-a"}

        def clock():
            return now["t"]

        def sleep_fn(sec: float):
            now["t"] += sec

        def flaky_snap():
            attempt["n"] += 1
            if attempt["n"] <= 1:
                return {"status": "truncated", "elapsedMs": 1600, "maxMs": 1500, "reason": "time_limit"}
            return {"status": "ok", "elapsedMs": 110, "maxMs": 1500}

        recovered_same = diag.run_bounded_preflight(
            snapshot_probe=flaky_snap,
            cold_start_probe=ok_cold,
            first_screen_probe=ok_screen,
            candidate_fingerprint_fn=lambda: cand_state["id"],
            clock=clock,
            sleep_fn=sleep_fn,
            retry_interval_s=30.0,
            max_wait_s=900.0,
            formal_started_at=90.0,
        )
        self.assertEqual(recovered_same["status"], "ready")
        self.assertTrue(recovered_same["candidateReconfirmed"])
        self.assertGreaterEqual(recovered_same["preflightWaitMs"], 30000)
        self.assertGreaterEqual(recovered_same["formalElapsedMs"], 40000)
        self.assertFalse(recovered_same["preflightPausedFormalTimer"])

        attempt["n"] = 0
        seq_cands = iter(["cand-a", "cand-b", "cand-b"])
        recovered_changed = diag.run_bounded_preflight(
            snapshot_probe=flaky_snap,
            cold_start_probe=ok_cold,
            first_screen_probe=ok_screen,
            candidate_fingerprint_fn=lambda: next(seq_cands, "cand-b"),
            clock=clock,
            sleep_fn=sleep_fn,
            retry_interval_s=30.0,
            max_wait_s=900.0,
        )
        self.assertEqual(recovered_changed["status"], "blocked")
        self.assertEqual(recovered_changed["reason"], "candidate_changed")
        self.assertEqual(recovered_changed["factKind"], "input_changed")

        # 5. 15 分钟预算耗尽 + 真实子进程清理无孤儿
        orphan = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            now["t"] = 0.0
            budget_res = diag.run_bounded_preflight(
                snapshot_probe=lambda: {"status": "truncated", "elapsedMs": 1700, "maxMs": 1500, "reason": "time_limit"},
                cold_start_probe=ok_cold,
                first_screen_probe=ok_screen,
                clock=clock,
                sleep_fn=sleep_fn,
                retry_interval_s=300.0,
                max_wait_s=900.0,
                cleanup_fn=lambda: diag.terminate_process_cleanly(orphan),
            )
            self.assertEqual(budget_res["status"], "blocked")
            self.assertEqual(budget_res["reason"], "preflight_budget_exhausted")
            self.assertEqual(budget_res["factKind"], "direct_timeout")
            self.assertFalse(budget_res["countsAsFormalPass"])
            self.assertIsNotNone(orphan.poll())
        finally:
            if orphan.poll() is None:
                orphan.kill()
                orphan.wait(timeout=5)

        # 6. 用户取消：清理无孤儿且 restartAllowed=False
        orphan2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        cancel_calls = {"n": 0}
        try:
            def cancel_after_first():
                cancel_calls["n"] += 1
                return cancel_calls["n"] >= 2

            cancel_res = diag.run_bounded_preflight(
                snapshot_probe=lambda: {"status": "truncated", "elapsedMs": 1600, "maxMs": 1500, "reason": "time_limit"},
                cold_start_probe=ok_cold,
                first_screen_probe=ok_screen,
                clock=clock,
                sleep_fn=sleep_fn,
                cancel_check=cancel_after_first,
                cleanup_fn=lambda: diag.terminate_process_cleanly(orphan2),
            )
            self.assertEqual(cancel_res["status"], "cancelled")
            self.assertFalse(cancel_res["restartAllowed"])
            self.assertTrue(cancel_res["blocking"])
            self.assertIsNotNone(orphan2.poll())
        finally:
            if orphan2.poll() is None:
                orphan2.kill()
                orphan2.wait(timeout=5)

        # 7. 用户暂停：停止且 restartAllowed=False
        pause_res = diag.run_bounded_preflight(
            snapshot_probe=ok_snap,
            cold_start_probe=ok_cold,
            first_screen_probe=ok_screen,
            pause_check=lambda: True,
        )
        self.assertEqual(pause_res["status"], "paused")
        self.assertFalse(pause_res["restartAllowed"])
        self.assertTrue(pause_res["blocking"])

        # 8. 校准健康样本余量但绝不放宽正式上限
        cal = diag.calibrate_margins([
            {"git_snapshot": 100, "mcp_cold_start": 200, "first_screen_rpc": 300, "open_ms": 800},
            {"git_snapshot": 140, "mcp_cold_start": 240, "first_screen_rpc": 360, "open_ms": 950},
            {"git_snapshot": 180, "mcp_cold_start": 280, "first_screen_rpc": 420, "open_ms": 1100},
        ])
        self.assertLessEqual(cal["recommendedWarnMs"]["git_snapshot"], 1500)
        self.assertEqual(cal["formalLimitsMs"]["git_snapshot"], 1500)
        self.assertEqual(cal["formalLimitsMs"]["first_screen_open"], 6000)
        self.assertEqual(cal["formalLimitsMs"]["mcp_subprocess"], 15000)

    def test_engine_state_report_handoff_panel_and_legacy_compat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "stage1-diag-conv"
            save_config({"deliveryTestGate": True, "requiredChecks": ["python3 -m unittest"]}, data_dir=data_dir)

            # 旧会话兼容性：不含 diagnostics / diagnosticHistory 不得标 stateRecovered
            old_sess_path = data_dir / "sessions" / "legacy-no-diag.json"
            old_sess_path.parent.mkdir(parents=True, exist_ok=True)
            old_sess_path.write_text(
                json.dumps({"conversationId": "legacy-no-diag", "revision": 0, "checks": {}}),
                encoding="utf-8",
            )
            loaded_old = load_session("legacy-no-diag", data_dir=data_dir)
            self.assertFalse(loaded_old["stateRecovered"])
            self.assertIn("diagnostics", loaded_old)
            self.assertIn("diagnosticHistory", loaded_old)

            # r0: 一次断言失败（含敏感 token 确保被脱敏）
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "stepIdx": 1,
                    "toolCallId": "cid-r0-fail",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "stepIdx": 1,
                    "toolCallId": "cid-r0-fail",
                    "exitCode": 1,
                    "error": "AssertionError: token=sk-supersecret1234567890",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            # 修改源码进入 r1，并在 r1 模拟一次缺少退出码/快照截断
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "stepIdx": 2,
                    "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"}},
                },
                data_dir=data_dir,
            )
            with mock.patch("core.worktree.snapshot_worktree", return_value={
                "status": "truncated", "kind": "git", "scopeId": "sc1", "digest": "",
                "reason": "time_limit", "truncatedReason": "time_limit",
                "checkedAt": 1700000000, "fileCount": 5, "totalBytes": 200,
                "elapsedMs": 1520, "maxMs": 1500, "accessErrors": 0, "concurrentChanges": 0,
            }):
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "stepIdx": 3,
                        "toolCallId": "cid-r1-trunc",
                        "exitCode": 0,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest", "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )

            sess = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(sess["revision"], 1)
            self.assertTrue(sess["diagnosticHistory"])
            self.assertNotIn("sk-supersecret", json.dumps(sess["diagnosticHistory"], ensure_ascii=False))
            self.assertIn("diagnostics", sess)

            # report / handoff / MCP dashboard / CLI 四端一致暴露按当前/历史修订分列的诊断
            rep = build_verification_report(conv_id, data_dir=data_dir)
            ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
            dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
            dash_sess = next(s for s in dash["sessions"] if s["conversationId"] == conv_id)

            for surface in (rep, ho, dash_sess):
                self.assertIn("diagnostics", surface)
                diag_view = surface["diagnostics"]
                self.assertIn("current", diag_view)
                self.assertIn("historical", diag_view)
                self.assertEqual(diag_view["current"]["revision"], 1)
                self.assertIn("todos", diag_view["current"])
                self.assertIn("lastCheckedPosition", diag_view["current"])
                self.assertIn("windowGaps", diag_view["current"])
                # 历史 r0 失败必须保留，不可删除
                hist_revs = {item["revision"] for item in diag_view["historical"]}
                self.assertIn(0, hist_revs)

            self.assertEqual(rep["diagnostics"], ho["diagnostics"])
            self.assertEqual(rep["diagnostics"], dash_sess["diagnostics"])

            # CLI --verification --json 亦与 report/handoff/MCP 一致
            cli_proc = subprocess.run(
                [sys.executable, "-B", str(CLI_PATH), "--data-dir", str(data_dir), "--verification", conv_id, "--json"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            cli_rep = json.loads(cli_proc.stdout)
            self.assertEqual(cli_rep["diagnostics"], rep["diagnostics"])

            # 报告 Markdown 展示事实与推测分开与诊断区块
            self.assertIn("诊断", rep["markdown"])
            # 面板前端 JS 与打包 HTML 支持诊断区块渲染
            delivery_js = (REPO_ROOT / "ui-src" / "delivery.js").read_text(encoding="utf-8")
            self.assertIn("diagnostics", delivery_js)
            panel_html = (REPO_ROOT / "mcp" / "panel" / "panel.html").read_text(encoding="utf-8")
            self.assertIn("diag-list", panel_html)


if __name__ == "__main__":
    unittest.main()
