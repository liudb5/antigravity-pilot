"""AGY Pilot 新 P0 跟进 C 永久边界回归测试。

覆盖范围：
1. run_bounded_preflight 截止与取消边界：
   - 探针之间到期立即阻塞，绝不继续启动下一探针（无额外冷启动/首屏）
   - 探针全部成功后但已超过 deadline，准备返回 ready 前仍必须阻塞（绝不放行 ready）
   - 探针之间发生取消立即中止、清理子进程、restartAllowed=False，绝不继续启动后续探针
   - 探针抛出异常时确定性调用 cleanup_fn 并终止真实子进程（无孤儿进程）
   - 候选重确认覆盖真实工作区摘要漂移（workspace digest drift）与 buildDigest 漂移
   - 保持正式上限（1500ms / 6000ms / 15000ms / 900s）和健康用例不误拦
2. 真实 CLI 与工作区输入边界：
   - 存在 .agents/pilot-checks.json 时，compute_workspace_artifact_digests 严禁盲目 os.walk 或读取声明外文件
   - 不可核验/损坏/越界 manifest 保持 query-only（空摘要 + evidenceGaps），零越界读取
3. 安装态插件严禁信任未验证工作区依赖：
   - 缺锁文件、锁版本不符、符号链接 node_modules 或安装副本路径下 run_real_first_screen_probe 必须拒绝加载并报 unverified_browser_dependency
   - 不得读取 workspace 的 node_modules
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import diagnostics, execution_receipt

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "pilot_cli.py"


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Tester"], check=True)
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


class FollowupCPreflightAndBoundaryTests(unittest.TestCase):
    def test_preflight_enforces_deadline_between_probes_and_before_ready_no_extra_launch(self) -> None:
        # 1. 快照阶段推进时钟超过 deadline -> 不得启动冷启动或首屏
        now = {"t": 0.0}
        counts = {"snap": 0, "cold": 0, "screen": 0, "cleanup": 0}

        def clock():
            return now["t"]

        def snap_slow_pass():
            counts["snap"] += 1
            now["t"] += 3.0
            return {"status": "ok", "elapsedMs": 100, "maxMs": 1500}

        def cold_probe():
            counts["cold"] += 1
            return {"status": "ok", "elapsedMs": 100, "maxMs": 15000, "instanceId": f"c-{counts['cold']}"}

        def screen_probe():
            counts["screen"] += 1
            return {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False}

        def cleanup():
            counts["cleanup"] += 1

        res_mid = diagnostics.run_bounded_preflight(
            snapshot_probe=snap_slow_pass,
            cold_start_probe=cold_probe,
            first_screen_probe=screen_probe,
            snapshot_probes=5,
            cold_start_probes=3,
            first_screen_probes=1,
            clock=clock,
            max_wait_s=5.0,
            cleanup_fn=cleanup,
        )
        self.assertEqual(res_mid["status"], "blocked", f"到期后不得继续并放行: {res_mid}")
        self.assertEqual(res_mid["reason"], "preflight_budget_exhausted")
        self.assertEqual(res_mid["factKind"], "direct_timeout")
        self.assertEqual(counts["cold"], 0, "快照超时后不得启动冷启动进程")
        self.assertEqual(counts["screen"], 0, "快照超时后不得启动浏览器首屏")
        self.assertGreaterEqual(counts["cleanup"], 1)

        # 2. 最后一次首屏探针成功但正好越过 deadline -> 准备返回 ready 前必须阻塞
        now["t"] = 0.0
        counts.update(snap=0, cold=0, screen=0, cleanup=0)

        def snap_fast():
            counts["snap"] += 1
            return {"status": "ok", "elapsedMs": 50, "maxMs": 1500}

        def screen_cross_deadline():
            counts["screen"] += 1
            now["t"] = 10.5
            return {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False}

        res_late_ready = diagnostics.run_bounded_preflight(
            snapshot_probe=snap_fast,
            cold_start_probe=cold_probe,
            first_screen_probe=screen_cross_deadline,
            clock=clock,
            max_wait_s=10.0,
            cleanup_fn=cleanup,
        )
        self.assertEqual(res_late_ready["status"], "blocked", f"超过 deadline 绝不得返回 ready: {res_late_ready}")
        self.assertEqual(res_late_ready["reason"], "preflight_budget_exhausted")
        self.assertGreaterEqual(counts["cleanup"], 1)

    def test_preflight_enforces_cancel_between_probes_and_cleans_up_on_exception(self) -> None:
        # 1. 取消发生在第 1 次冷启动探针后 -> 立刻停止，不得继续冷启动第 2/3 次或首屏
        cancelled = {"flag": False}
        counts = {"snap": 0, "cold": 0, "screen": 0, "cleanup": 0}

        def snap_ok():
            counts["snap"] += 1
            return {"status": "ok", "elapsedMs": 50, "maxMs": 1500}

        def cold_then_cancel():
            counts["cold"] += 1
            cancelled["flag"] = True
            return {"status": "ok", "elapsedMs": 50, "maxMs": 15000, "instanceId": f"c-{counts['cold']}"}

        def screen_ok():
            counts["screen"] += 1
            return {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False}

        def cleanup():
            counts["cleanup"] += 1

        res_cancel = diagnostics.run_bounded_preflight(
            snapshot_probe=snap_ok,
            cold_start_probe=cold_then_cancel,
            first_screen_probe=screen_ok,
            cancel_check=lambda: cancelled["flag"],
            cleanup_fn=cleanup,
        )
        self.assertEqual(res_cancel["status"], "cancelled", f"探针间取消不得返回 ready: {res_cancel}")
        self.assertFalse(res_cancel["restartAllowed"])
        self.assertEqual(counts["cold"], 1, "取消后不得继续启动第 2/3 个冷启动进程")
        self.assertEqual(counts["screen"], 0, "取消后不得启动浏览器首屏")
        self.assertGreaterEqual(counts["cleanup"], 1)

        # 2. 探针抛异常 -> 确定性清理真实子进程（无孤儿）
        orphan = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            with self.assertRaises(RuntimeError):
                diagnostics.run_bounded_preflight(
                    snapshot_probe=snap_ok,
                    cold_start_probe=lambda: (_ for _ in ()).throw(RuntimeError("probe boom")),
                    first_screen_probe=screen_ok,
                    cleanup_fn=lambda: diagnostics.terminate_process_cleanly(orphan),
                )
            self.assertIsNotNone(orphan.poll(), "探针异常退出前必须确定性终止并回收子进程")
        finally:
            if orphan.poll() is None:
                orphan.kill()
                orphan.wait(timeout=5)

    def test_preflight_cli_reconfirms_workspace_digest_drift_and_manifest_bounds(self) -> None:
        # 1. 候选指纹同时包含 buildDigest 与实际 workspace digest 漂移
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            if not hasattr(diagnostics, "compute_candidate_fingerprint"):
                self.fail("缺少 core.diagnostics.compute_candidate_fingerprint")
            fp1 = diagnostics.compute_candidate_fingerprint(REPO_ROOT, repo)
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            fp2 = diagnostics.compute_candidate_fingerprint(REPO_ROOT, repo)
            self.assertNotEqual(fp1, fp2, "工作区内容漂移必须使候选指纹变化")

            # 2. 存在 .agents/pilot-checks.json 时，compute_workspace_artifact_digests 严禁盲目 os.walk 或读取声明外文件
            agents_dir = repo / ".agents"
            agents_dir.mkdir(parents=True, exist_ok=True)
            (repo / "tests").mkdir(parents=True, exist_ok=True)
            declared_test = repo / "tests" / "test_declared.py"
            declared_test.write_text("def test_ok(): assert True\n", encoding="utf-8")
            undeclared_secret = repo / "evals" / "undeclared_cases.json"
            undeclared_secret.parent.mkdir(parents=True, exist_ok=True)
            undeclared_secret.write_text('{"secret": "DO_NOT_READ"}\n', encoding="utf-8")
            undeclared_dep = repo / "package.json"
            undeclared_dep.write_text('{"name": "undeclared"}\n', encoding="utf-8")
            (agents_dir / "pilot-checks.json").write_text(
                json.dumps({"files": ["tests/test_declared.py"]}),
                encoding="utf-8",
            )

            orig_read_bytes = Path.read_bytes
            touched: list[str] = []

            def tracking_read(self_path: Path):
                touched.append(str(self_path))
                return orig_read_bytes(self_path)

            with (
                mock.patch("core.execution_receipt.os.walk", side_effect=AssertionError("存在 checks manifest 时严禁盲目 os.walk")),
                mock.patch.object(Path, "read_bytes", tracking_read),
            ):
                dig = execution_receipt.compute_workspace_artifact_digests(repo)

            self.assertTrue(dig["testsDigest"])
            self.assertEqual(dig["fixturesDigest"], "", "未声明的夹具文件不得被读取或伪造摘要")
            self.assertEqual(dig["dependenciesDigest"], "", "未声明的依赖清单不得被读取或伪造摘要")
            self.assertFalse(any("undeclared_cases.json" in p or "package.json" in p for p in touched), touched)
            self.assertIn("missing_fixtures_digest", dig["evidenceGaps"])
            self.assertIn("missing_dependencies_digest", dig["evidenceGaps"])

            # 3. 损坏 manifest 时保持 query-only，零盲扫
            (agents_dir / "pilot-checks.json").write_text("{broken json", encoding="utf-8")
            with mock.patch("core.execution_receipt.os.walk", side_effect=AssertionError("损坏 manifest 时亦严禁盲扫")):
                dig_bad = execution_receipt.compute_workspace_artifact_digests(repo)
            self.assertEqual(dig_bad["testsDigest"], "")
            self.assertIn("manifest_unverifiable", dig_bad["evidenceGaps"])

        # 4. --help 必须声明 --max-attempts（保留正式 --max-wait 900）
        help_proc = subprocess.run(
            [sys.executable, "-B", str(CLI_PATH), "--help"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertIn("--max-attempts", help_proc.stdout)

    def test_installed_plugin_never_trusts_unverified_workspace_browser_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. 安装副本路径（位于 .gemini/config/plugins/ 下）即使含 node_modules 也拒绝加载
            inst_root = Path(tmp) / ".gemini" / "config" / "plugins" / "agy-pilot"
            pw_dir = inst_root / "ui-src" / "node_modules" / "playwright-core"
            pw_dir.mkdir(parents=True, exist_ok=True)
            (pw_dir / "package.json").write_text(json.dumps({"name": "playwright-core", "version": "1.50.0"}), encoding="utf-8")
            (inst_root / "ui-src" / "package-lock.json").write_text(
                json.dumps({"packages": {"node_modules/playwright-core": {"version": "1.50.0"}}}),
                encoding="utf-8",
            )
            res_inst = diagnostics.run_real_first_screen_probe(inst_root)
            self.assertEqual(res_inst["status"], "unreadable")
            self.assertEqual(res_inst["reason"], "unverified_browser_dependency")
            self.assertFalse(res_inst["cachedRpcOnly"])

            # 2. 非安装路径但缺少 package-lock.json -> 拒绝
            dev_nolock = Path(tmp) / "dev-nolock"
            pw2 = dev_nolock / "ui-src" / "node_modules" / "playwright-core"
            pw2.mkdir(parents=True, exist_ok=True)
            (pw2 / "package.json").write_text(json.dumps({"name": "playwright-core", "version": "1.50.0"}), encoding="utf-8")
            res_nolock = diagnostics.run_real_first_screen_probe(dev_nolock)
            self.assertEqual(res_nolock["reason"], "unverified_browser_dependency")

            # 3. 锁文件版本与已安装版本不匹配 -> 拒绝
            dev_mismatch = Path(tmp) / "dev-mismatch"
            pw3 = dev_mismatch / "ui-src" / "node_modules" / "playwright-core"
            pw3.mkdir(parents=True, exist_ok=True)
            (pw3 / "package.json").write_text(json.dumps({"name": "playwright-core", "version": "1.99.9"}), encoding="utf-8")
            (dev_mismatch / "ui-src" / "package-lock.json").write_text(
                json.dumps({"packages": {"node_modules/playwright-core": {"version": "1.50.0"}}}),
                encoding="utf-8",
            )
            res_mm = diagnostics.run_real_first_screen_probe(dev_mismatch)
            self.assertEqual(res_mm["reason"], "unverified_browser_dependency")

            # 4. 符号链接 node_modules -> 拒绝
            dev_sym = Path(tmp) / "dev-sym"
            (dev_sym / "ui-src").mkdir(parents=True, exist_ok=True)
            (dev_sym / "ui-src" / "node_modules").symlink_to(dev_nolock / "ui-src" / "node_modules")
            (dev_sym / "ui-src" / "package-lock.json").write_text(
                json.dumps({"packages": {"node_modules/playwright-core": {"version": "1.50.0"}}}),
                encoding="utf-8",
            )
            res_sym = diagnostics.run_real_first_screen_probe(dev_sym)
            self.assertEqual(res_sym["reason"], "unverified_browser_dependency")


if __name__ == "__main__":
    unittest.main()
