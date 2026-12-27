"""首屏预检拒绝缺失与失败证据，保留真实失败阶段。"""

from __future__ import annotations

from contextlib import ExitStack
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from core import diagnostics, execution_receipt
from scripts import pilot_cli


def _ndjson(*events: dict) -> str:
    return "\n".join(json.dumps(event) for event in events) + "\n"


_PAGE_OPENED = (
    {"k": "mcp_init", "t": 120},
    {"k": "read_html", "t": 132, "bytes": 358768},
    {"k": "chrome_launch", "t": 620},
    {"k": "new_page", "t": 910},
)
_RPC_STARTED = (
    {"k": "iframe_ui_init", "t": 1180},
    {"k": "rpc_start", "t": 1210, "name": "pilot_get_dashboard"},
)
_RPC_ENDED = {"k": "rpc_end", "t": 1510, "name": "pilot_get_dashboard", "ms": 300}
_WAIT_DONE = {"k": "wait_done", "t": 1760, "open_ms": 850}


class FirstScreenPreflightRecoveryTests(unittest.TestCase):
    def _run_first_screen_probe(self, stdout: str, exit_code: int) -> dict:
        proc = mock.Mock(pid=321, returncode=exit_code)
        proc.communicate.return_value = (stdout, "")
        proc.poll.return_value = exit_code
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(diagnostics, "_verify_local_browser_dependency", return_value=(True, "")))
            stack.enter_context(mock.patch.object(diagnostics.shutil, "which", return_value="node"))
            stack.enter_context(mock.patch.object(diagnostics.subprocess, "Popen", return_value=proc))
            return diagnostics.run_real_first_screen_probe(Path("."))

    def _run_bounded(self, first_screen_probe, **kwargs) -> dict:
        return diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: {"status": "ok", "elapsedMs": 100},
            cold_start_probe=lambda: {"status": "ok", "elapsedMs": 200, "instanceId": "fresh"},
            first_screen_probe=first_screen_probe,
            snapshot_probes=1,
            cold_start_probes=1,
            max_attempts=1,
            **kwargs,
        )

    def test_failed_dashboard_rpc_cannot_be_overridden_by_completed_dom_wait(self) -> None:
        log = _ndjson(*_PAGE_OPENED, *_RPC_STARTED, {**_RPC_ENDED, "ok": False}, _WAIT_DONE)
        replay = diagnostics.parse_first_screen_diagnostic_log(log)
        self.assertFalse(replay["ready"])
        self.assertEqual(replay["openMs"], 850)
        self.assertFalse(replay["overLimit"])
        self.assertEqual(replay["fact"]["stage"], "first_screen_rpc")
        self.assertEqual(replay["fact"]["reason"], "first_screen_rpc_failed")
        self.assertFalse(replay["countsAsFormalPass"])

        probe = self._run_first_screen_probe(log, 0)
        self.assertEqual(probe["status"], "error")
        self.assertEqual(probe["exitCode"], 0)
        self.assertEqual(probe["reason"], replay["fact"]["reason"])
        result = self._run_bounded(lambda: probe)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["factKind"], replay["factKind"])
        self.assertEqual(result["failure"]["fact"]["stage"], "first_screen_rpc")
        self.assertEqual(result["failure"]["fact"]["exitCode"], 0)

    def test_wait_done_without_dashboard_rpc_is_missing_evidence(self) -> None:
        log = _ndjson(_WAIT_DONE)
        replay = diagnostics.parse_first_screen_diagnostic_log(log)
        self.assertFalse(replay["ready"])
        self.assertEqual(replay["factKind"], "missing_evidence")
        self.assertEqual(replay["fact"]["stage"], "first_screen_rpc")

        probe = self._run_first_screen_probe(log, 0)
        self.assertEqual(probe["status"], "error")
        self.assertEqual(probe["exitCode"], 0)
        self.assertEqual(probe["reason"], replay["fact"]["reason"])
        result = self._run_bounded(lambda: probe)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["factKind"], "missing_evidence")
        self.assertEqual(result["failure"]["fact"]["exitCode"], 0)

    def test_playwright_dom_wait_timeout_keeps_render_fact_and_real_exit_code(self) -> None:
        # Playwright 的消息前缀来自 native-failed-2392；预检脚本会按此形状写入 NDJSON。
        # 隐私标记在 RPC 前等待，首页凭据在 RPC 后等待。
        for preceding_events, selector, error_t in (
            ((), "#privacy-status-text", 6915),
            ((*_RPC_STARTED, {**_RPC_ENDED, "ok": True}), "#home-proof", 7520),
        ):
            with self.subTest(selector=selector):
                log = _ndjson(
                    *_PAGE_OPENED,
                    *preceding_events,
                    {
                        "k": "preflight_error",
                        "t": error_t,
                        "message": f"locator.waitFor: Timeout 6000ms exceeded.\nCall log:\n  - waiting for locator('{selector}')",
                    },
                )
                replay = diagnostics.parse_first_screen_diagnostic_log(log)
                self.assertFalse(replay["ready"])
                self.assertEqual(replay["factKind"], "direct_timeout")
                self.assertEqual(replay["fact"]["stage"], "render")
                self.assertEqual(replay["fact"]["reason"], "first_screen_timeout")

                probe = self._run_first_screen_probe(log, 2)
                self.assertEqual(probe["status"], "timeout")
                self.assertEqual(probe["reason"], replay["fact"]["reason"])
                self.assertEqual(probe["exitCode"], 2)
                result = self._run_bounded(lambda: probe)
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["factKind"], "direct_timeout")
                self.assertEqual(result["failure"]["fact"]["stage"], "render")
                self.assertEqual(result["failure"]["fact"]["exitCode"], 2)

    def test_historical_dashboard_rpc_without_ok_field_remains_healthy(self) -> None:
        log = _ndjson(*_PAGE_OPENED, *_RPC_STARTED, _RPC_ENDED, _WAIT_DONE)
        replay = diagnostics.parse_first_screen_diagnostic_log(log)
        self.assertTrue(replay["ready"])
        self.assertEqual(replay["factKind"], "none")
        self.assertEqual(replay["stages"]["first_screen_rpc"], 300)
        self.assertFalse(replay["countsAsFormalPass"])

    def test_nonpositive_browser_probe_count_cannot_report_ready(self) -> None:
        for count in (0, -1):
            with self.subTest(count=count):
                first_screen_probe = mock.Mock()
                result = self._run_bounded(first_screen_probe, first_screen_probes=count)
                self.assertEqual(result["status"], "blocked")
                self.assertTrue(result["blocking"])
                self.assertEqual(result["factKind"], "missing_evidence")
                self.assertEqual(result["failure"]["fact"]["stage"], "first_screen_rpc")
                self.assertEqual(result["probes"]["firstScreens"], [])
                first_screen_probe.assert_not_called()

    def test_cli_remaining_wait_limits_live_subprocesses(self) -> None:
        for stage in ("mcp_cold_start", "browser_launch"):
            with self.subTest(stage=stage):
                now = 0.0

                def monotonic() -> float:
                    return now

                def sleep(seconds: float) -> None:
                    nonlocal now
                    now += seconds

                proc = mock.Mock(pid=321, returncode=None)
                proc.poll.side_effect = lambda: proc.returncode

                def terminate() -> None:
                    proc.returncode = -15

                proc.terminate.side_effect = terminate

                def communicate(*, input: str, timeout: float) -> tuple[str, str]:
                    sleep(timeout)
                    raise subprocess.TimeoutExpired("mcp", timeout)

                proc.communicate.side_effect = communicate

                def popen(*args, **kwargs):
                    # 真探针在准备子进程前已消耗了部分全局预算。
                    sleep(0.10)
                    return proc

                cold_start = diagnostics.run_real_mcp_cold_start_probe
                if stage == "browser_launch":
                    cold_start = mock.Mock(return_value={"status": "ok", "instanceId": "fresh"})

                argv = [
                    "pilot_cli.py", "--preflight", "--snapshot-probes", "1", "--cold-start-probes", "1",
                    "--max-wait", "0.25", "--max-attempts", "1", "--json",
                ]
                stdout = io.StringIO()
                with ExitStack() as stack:
                    stack.enter_context(mock.patch.object(sys, "argv", argv))
                    stack.enter_context(mock.patch.object(sys, "stdout", stdout))
                    stack.enter_context(mock.patch("signal.signal"))
                    stack.enter_context(mock.patch.object(execution_receipt, "compute_build_identity", return_value={}))
                    stack.enter_context(mock.patch.object(diagnostics, "compute_candidate_fingerprint", return_value="stable"))
                    stack.enter_context(mock.patch.object(diagnostics, "run_real_snapshot_probe", return_value={"status": "ok"}))
                    stack.enter_context(mock.patch.object(diagnostics, "run_real_mcp_cold_start_probe", cold_start))
                    stack.enter_context(mock.patch.object(diagnostics, "_verify_local_browser_dependency", return_value=(True, "")))
                    stack.enter_context(mock.patch.object(diagnostics.shutil, "which", return_value="node"))
                    stack.enter_context(mock.patch.object(diagnostics.subprocess, "Popen", side_effect=popen))
                    stack.enter_context(mock.patch.object(diagnostics.time, "monotonic", side_effect=monotonic))
                    stack.enter_context(mock.patch.object(diagnostics.time, "sleep", side_effect=sleep))
                    exit_code = pilot_cli.main()

                payload = json.loads(stdout.getvalue())
                self.assertEqual(exit_code, 1)
                self.assertEqual(payload["reason"], "preflight_budget_exhausted")
                self.assertEqual(payload["factKind"], "direct_timeout")
                self.assertEqual(payload["preflightWaitMs"], 250)
                self.assertAlmostEqual(now, 0.25)
                self.assertEqual(proc.returncode, -15)
                proc.terminate.assert_called_once_with()
                self.assertEqual(payload["formalLimitsMs"]["mcp_subprocess"], 15000)
                self.assertEqual(payload["formalLimitsMs"]["first_screen_open"], 6000)
                self.assertEqual(payload["formalLimitsMs"]["git_snapshot"], 1500)

    def test_cli_explicit_light_diagnostic_labels_unprobed_first_screen(self) -> None:
        argv = [
            "pilot_cli.py", "--preflight", "--snapshot-probes", "1", "--cold-start-probes", "1",
            "--first-screen-probes", "0", "--max-wait", "0", "--json",
        ]
        stdout = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch("signal.signal"))
            stack.enter_context(mock.patch.object(execution_receipt, "compute_build_identity", return_value={}))
            stack.enter_context(mock.patch.object(diagnostics, "compute_candidate_fingerprint", return_value="stable"))
            stack.enter_context(mock.patch.object(diagnostics, "run_real_snapshot_probe", return_value={"status": "ok"}))
            stack.enter_context(mock.patch.object(
                diagnostics, "run_real_mcp_cold_start_probe", return_value={"status": "ok", "instanceId": "fresh"}
            ))
            first_screen_probe = stack.enter_context(mock.patch.object(diagnostics, "run_real_first_screen_probe"))
            exit_code = pilot_cli.main()

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["status"], "ready")
        self.assertIs(payload["firstScreenProbed"], False)
        self.assertFalse(payload["countsAsFormalPass"])
        first_screen_probe.assert_not_called()

    def test_candidate_sampling_uses_remaining_cli_budget(self):
        # 初始构建摘要耗时也应计入截止，首尾采样都要限制实际 git 快照。
        now = [0.0]
        samples = []

        def build(_):
            now[0] += 0.02
            return {"version": "1.4.1", "buildDigest": "a" * 64}

        def snapshot(_, *, max_ms):
            samples.append((now[0], max_ms))
            now[0] += 0.01
            return {"status": "ok", "kind": "git", "scopeId": "scope", "digest": "b" * 32}

        argv = ["pilot_cli.py", "--preflight", "--snapshot-probes", "1", "--cold-start-probes", "1",
                "--first-screen-probes", "0", "--max-wait", "0.25", "--json"]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(sys, "stdout", io.StringIO()))
            stack.enter_context(mock.patch("signal.signal"))
            stack.enter_context(mock.patch.object(execution_receipt, "compute_build_identity", side_effect=build))
            stack.enter_context(mock.patch("core.worktree.snapshot_worktree", side_effect=snapshot))
            stack.enter_context(mock.patch.object(diagnostics.time, "monotonic", side_effect=lambda: now[0]))
            stack.enter_context(mock.patch.object(diagnostics, "run_real_mcp_cold_start_probe",
                                                  return_value={"status": "ok", "instanceId": "fresh"}))
            self.assertEqual(pilot_cli.main(), 0)
        self.assertEqual(len(samples), 3)
        for when, timeout in samples:
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, int((0.25 - when) * 1000))
