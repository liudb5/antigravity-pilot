"""AGY Pilot 新 P0 阶段 1 修正 H 永久回归测试：预检环境拒绝与真实超时严格分离。

复现 G step 570 观测到的归因缺陷：
- 安装态拒绝未验证工作区浏览器依赖（stage=first_screen_rpc, rawStatus=unreadable,
  reason=unverified_browser_dependency, 耗时 739ms << 900000ms）配合 --max-attempts 1 时，
  core/diagnostics.py run_bounded_preflight 不得误归因为 direct_timeout /
  preflight_budget_exhausted / rawStatus=blocked。
- 必须保留原 stage、rawStatus、reason 与真实 factKind=env_fault，并单独暴露
  attempts、maxAttempts 与 attemptsExhausted。
- 同时保留真实探针超时、真实 900s 截止耗尽、取消、依赖守卫、零正式计分与健康对照。
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core import diagnostics


def _ok_snap(i_box: dict[str, int]):
    i_box["n"] += 1
    return {
        "status": "ok",
        "kind": "git",
        "scopeId": "sc-h",
        "digest": "a" * 32,
        "elapsedMs": 76,
        "maxMs": diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS,
        "accessErrors": 0,
        "concurrentChanges": 0,
        "fileCount": 120,
        "totalBytes": 3803678,
    }


def _ok_cold(i_box: dict[str, int]):
    i_box["c"] += 1
    return {
        "status": "ok",
        "reason": "",
        "elapsedMs": 86,
        "maxMs": diagnostics.MCP_SUBPROCESS_LIMIT_MS,
        "pid": 28000 + i_box["c"],
        "instanceId": f"mcp-h-{i_box['c']}",
        "htmlBytes": 365708,
        "exitCode": 0,
    }


def _ok_screen():
    return {
        "status": "ok",
        "reason": "",
        "cachedRpcOnly": False,
        "pid": 29001,
        "openMs": 1240,
        "maxMs": diagnostics.PANEL_WAIT_LIMIT_MS,
        "htmlBytes": 365708,
        "exitCode": 0,
        "countsAsFormalPass": False,
    }


class FollowupHPreflightAttributionTests(unittest.TestCase):
    def test_step_570_unverified_browser_dependency_max_attempts_is_env_fault_not_timeout(self) -> None:
        now = {"t": 100.0}
        cleaned = {"n": 0}
        cnt = {"n": 0, "c": 0}

        def _fake_screen():
            now["t"] += 0.739
            return {
                "status": "unreadable",
                "reason": "unverified_browser_dependency",
                "cachedRpcOnly": False,
                "maxMs": diagnostics.PANEL_WAIT_LIMIT_MS,
            }

        res = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap(cnt),
            cold_start_probe=lambda: _ok_cold(cnt),
            first_screen_probe=_fake_screen,
            candidate_fingerprint_fn=lambda: "cand-h-570",
            cleanup_fn=lambda: cleaned.__setitem__("n", cleaned["n"] + 1),
            clock=lambda: now["t"],
            sleep_fn=lambda _s: None,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res["status"], "blocked")
        self.assertTrue(res["blocking"])
        self.assertTrue(res["restartAllowed"])
        self.assertFalse(res["countsAsFormalPass"])
        self.assertFalse(res["candidateReconfirmed"])
        self.assertEqual(cleaned["n"], 1)
        self.assertNotEqual(res["factKind"], "direct_timeout", f"739ms 依赖拒绝绝不得归为 direct_timeout: {res}")
        self.assertEqual(res["factKind"], "env_fault")
        self.assertEqual(res["reason"], "unverified_browser_dependency")
        self.assertEqual(res["attempts"], 1)
        self.assertEqual(res.get("maxAttempts"), 1)
        self.assertTrue(res.get("attemptsExhausted"))
        fail = res["failure"]
        self.assertEqual(fail["factKind"], "env_fault")
        self.assertEqual(fail["fact"]["stage"], "first_screen_rpc")
        self.assertEqual(fail["fact"]["rawStatus"], "unreadable")
        self.assertEqual(fail["fact"]["reason"], "unverified_browser_dependency")
        self.assertFalse(fail["countsAsFormalPass"])

    def test_snapshot_and_cold_start_env_fault_preserve_stage_raw_status_and_reason_on_max_attempts(self) -> None:
        # 1. 快照阶段 io_error / unreadable
        now_s = {"t": 10.0}
        res_snap = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: (
                now_s.__setitem__("t", now_s["t"] + 0.12),
                {
                    "status": "unreadable",
                    "reason": "io_error",
                    "elapsedMs": 120,
                    "maxMs": diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS,
                    "accessErrors": 1,
                },
            )[1],
            cold_start_probe=lambda: _ok_cold({"c": 0}),
            first_screen_probe=_ok_screen,
            clock=lambda: now_s["t"],
            sleep_fn=lambda _s: None,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res_snap["status"], "blocked")
        self.assertEqual(res_snap["factKind"], "env_fault")
        self.assertEqual(res_snap["reason"], "io_error")
        self.assertEqual(res_snap["failure"]["fact"]["stage"], "git_snapshot")
        self.assertEqual(res_snap["failure"]["fact"]["rawStatus"], "unreadable")
        self.assertEqual(res_snap["failure"]["fact"]["reason"], "io_error")
        self.assertEqual(res_snap["attempts"], 1)
        self.assertEqual(res_snap.get("maxAttempts"), 1)
        self.assertTrue(res_snap.get("attemptsExhausted"))

        # 2. 冷启动阶段 error / mcp_launch_failed
        now_c = {"t": 20.0}
        cnt_c = {"n": 0, "c": 0}
        res_cold = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap(cnt_c),
            cold_start_probe=lambda: (
                now_c.__setitem__("t", now_c["t"] + 0.25),
                {
                    "status": "error",
                    "reason": "mcp_launch_failed",
                    "elapsedMs": 250,
                    "maxMs": diagnostics.MCP_SUBPROCESS_LIMIT_MS,
                },
            )[1],
            first_screen_probe=_ok_screen,
            clock=lambda: now_c["t"],
            sleep_fn=lambda _s: None,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res_cold["status"], "blocked")
        self.assertEqual(res_cold["factKind"], "env_fault")
        self.assertEqual(res_cold["reason"], "mcp_launch_failed")
        self.assertEqual(res_cold["failure"]["fact"]["stage"], "mcp_cold_start")
        self.assertEqual(res_cold["failure"]["fact"]["rawStatus"], "error")
        self.assertEqual(res_cold["failure"]["fact"]["reason"], "mcp_launch_failed")
        self.assertEqual(res_cold["attempts"], 1)
        self.assertEqual(res_cold.get("maxAttempts"), 1)
        self.assertTrue(res_cold.get("attemptsExhausted"))

    def test_actual_timeouts_cancel_dependency_guard_and_healthy_control_preserved(self) -> None:
        # A. 真实探针超时（openMs=6500 > 6000），即使 max_attempts=1 且总耗时未到 900s，仍为 direct_timeout
        now_t = {"t": 0.0}
        cnt_t = {"n": 0, "c": 0}
        res_probe_to = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap(cnt_t),
            cold_start_probe=lambda: _ok_cold(cnt_t),
            first_screen_probe=lambda: (
                now_t.__setitem__("t", now_t["t"] + 6.5),
                {
                    "status": "timeout",
                    "reason": "first_screen_timeout",
                    "cachedRpcOnly": False,
                    "openMs": 6500,
                    "maxMs": diagnostics.PANEL_WAIT_LIMIT_MS,
                },
            )[1],
            clock=lambda: now_t["t"],
            sleep_fn=lambda _s: None,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res_probe_to["status"], "blocked")
        self.assertEqual(res_probe_to["factKind"], "direct_timeout")
        self.assertEqual(res_probe_to["reason"], "first_screen_timeout")
        self.assertEqual(res_probe_to["failure"]["fact"]["stage"], "first_screen_rpc")
        self.assertEqual(res_probe_to["failure"]["fact"]["rawStatus"], "timeout")
        self.assertEqual(res_probe_to["attempts"], 1)
        self.assertEqual(res_probe_to.get("maxAttempts"), 1)
        self.assertTrue(res_probe_to.get("attemptsExhausted"))
        self.assertFalse(res_probe_to["countsAsFormalPass"])

        # B. 真实 900s 等待上限耗尽，仍为 preflight_budget_exhausted / direct_timeout / rawStatus=blocked
        now_b = {"t": 0.0}
        cnt_b = {"n": 0, "c": 0}
        res_budget = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap(cnt_b),
            cold_start_probe=lambda: _ok_cold(cnt_b),
            first_screen_probe=lambda: (
                now_b.__setitem__("t", 900.1),
                {
                    "status": "unreadable",
                    "reason": "unverified_browser_dependency",
                    "cachedRpcOnly": False,
                    "maxMs": diagnostics.PANEL_WAIT_LIMIT_MS,
                },
            )[1],
            clock=lambda: now_b["t"],
            sleep_fn=lambda _s: None,
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=None,
        )
        self.assertEqual(res_budget["status"], "blocked")
        self.assertEqual(res_budget["reason"], "preflight_budget_exhausted")
        self.assertEqual(res_budget["factKind"], "direct_timeout")
        self.assertEqual(res_budget["failure"]["fact"]["rawStatus"], "blocked")
        self.assertFalse(res_budget["countsAsFormalPass"])

        # C. 取消优先与清理
        cleaned_c = {"n": 0}
        res_cancel = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap({"n": 0}),
            cold_start_probe=lambda: _ok_cold({"c": 0}),
            first_screen_probe=_ok_screen,
            cancel_check=lambda: True,
            cleanup_fn=lambda: cleaned_c.__setitem__("n", cleaned_c["n"] + 1),
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res_cancel["status"], "cancelled")
        self.assertEqual(res_cancel["reason"], "user_cancelled")
        self.assertFalse(res_cancel["countsAsFormalPass"])
        self.assertEqual(cleaned_c["n"], 1)

        # D. 安装副本路径继续拒绝未验证工作区浏览器依赖
        with tempfile.TemporaryDirectory() as tmp:
            fake_inst = Path(tmp) / ".gemini" / "config" / "plugins" / "agy-pilot"
            (fake_inst / "mcp").mkdir(parents=True, exist_ok=True)
            res_guard = diagnostics.run_real_first_screen_probe(plugin_root=fake_inst)
            self.assertEqual(res_guard["status"], "unreadable")
            self.assertEqual(res_guard["reason"], "unverified_browser_dependency")

        # E. 健康对照（5+3+1 全 ok，max_attempts=1）
        cnt_ok = {"n": 0, "c": 0}
        res_ok = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: _ok_snap(cnt_ok),
            cold_start_probe=lambda: _ok_cold(cnt_ok),
            first_screen_probe=_ok_screen,
            candidate_fingerprint_fn=lambda: "cand-h-ok",
            max_wait_s=diagnostics.PREFLIGHT_WAIT_LIMIT_S,
            max_attempts=1,
        )
        self.assertEqual(res_ok["status"], "ready")
        self.assertEqual(res_ok["factKind"], "none")
        self.assertEqual(res_ok["reason"], "")
        self.assertFalse(res_ok["blocking"])
        self.assertTrue(res_ok["candidateReconfirmed"])
        self.assertEqual(res_ok["attempts"], 1)
        self.assertEqual(res_ok.get("maxAttempts"), 1)
        self.assertFalse(res_ok.get("attemptsExhausted"))
        self.assertFalse(res_ok["countsAsFormalPass"])


if __name__ == "__main__":
    unittest.main()
