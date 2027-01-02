"""回归测试：纯标准库并行测试调度器与 Layer2 并发度控制。"""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import eval_behavior as eb  # noqa: E402
from scripts import run_tests_parallel as rtp  # noqa: E402


class TestParallelTestRunnerAndLayer2Concurrency(unittest.TestCase):
    """覆盖并行测试发现/拆片/守恒校验/失败透传及 Layer2 并发开关。"""

    def test_parallel_runner_splits_heavy_module_and_verifies_exact_count(self) -> None:
        """大模块按 TestCase 类拆片并发执行，小模块整文件执行，且严格校验 Ran N tests 总数守恒。"""
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # 构造 2 个类的“大”模块（传低 split_test_count=2 触发拆类）与 1 个小模块
            (tdir / "test_pr_heavy_ok.py").write_text(
                "import unittest\n"
                "class HeavyA(unittest.TestCase):\n"
                "    def test_a1(self): self.assertEqual(1 + 1, 2)\n"
                "    def test_a2(self): self.assertTrue(True)\n"
                "class HeavyB(unittest.TestCase):\n"
                "    def test_b1(self): self.assertEqual(2 * 3, 6)\n",
                encoding="utf-8",
            )
            (tdir / "test_pr_small_ok.py").write_text(
                "import unittest\n"
                "class SmallC(unittest.TestCase):\n"
                "    def test_c1(self): self.assertIn('x', 'xyz')\n",
                encoding="utf-8",
            )
            summary = rtp.run_parallel_suite(
                start_dir=tdir,
                pattern="test_pr_*.py",
                workers=2,
                repo_root=ROOT,
                split_test_count=2,
                split_file_bytes=1024 * 1024,
            )
            self.assertTrue(summary["passed"], summary)
            self.assertEqual(summary["expectedTests"], 4)
            self.assertEqual(summary["ranTests"], 4)
            self.assertEqual(summary["unitCount"], 3)
            targets = {r["target"] for r in summary["results"]}
            self.assertEqual(
                targets,
                {"test_pr_heavy_ok.HeavyA", "test_pr_heavy_ok.HeavyB", "test_pr_small_ok"},
            )

    def test_parallel_runner_fails_closed_on_test_failure_import_error_and_count_mismatch(self) -> None:
        """任一用例失败、模块导入损坏或子进程实跑用例数不守恒均必须 fail-closed 返回失败。"""
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "test_pr_fail_case.py").write_text(
                "import unittest\n"
                "class FailCase(unittest.TestCase):\n"
                "    def test_boom(self): self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            res_fail = rtp.run_parallel_suite(start_dir=tdir, pattern="test_pr_fail_*.py", workers=2, repo_root=ROOT)
            self.assertFalse(res_fail["passed"])
            self.assertEqual(res_fail["reason"], "unit_failures")
            self.assertEqual(len(res_fail["failures"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "test_pr_broken_mod.py").write_text("import nonexistent_pkg_xyz_999\n", encoding="utf-8")
            res_err = rtp.run_parallel_suite(start_dir=tdir, pattern="test_pr_broken_*.py", workers=2, repo_root=ROOT)
            self.assertFalse(res_err["passed"])
            self.assertEqual(res_err["reason"], "discovery_failed")
            self.assertTrue(res_err["discoveryErrors"])

        # 模拟子进程返回码 0 但漏跑用例（ranTests != expectedTests）必须 fail-closed 拦截
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "test_pr_mismatch_ok.py").write_text(
                "import unittest\n"
                "class MismatchCls(unittest.TestCase):\n"
                "    def test_1(self): pass\n"
                "    def test_2(self): pass\n",
                encoding="utf-8",
            )
            fake_unit = {
                "target": "test_pr_mismatch_ok",
                "expectedTests": 2,
                "ranTests": 1,
                "returncode": 0,
                "cancelled": False,
                "durationSec": 0.01,
                "stdout": "",
                "stderr": "Ran 1 test in 0.001s\n\nOK\n",
            }
            with mock.patch.object(rtp, "_run_unit", return_value=fake_unit):
                res_mis = rtp.run_parallel_suite(start_dir=tdir, pattern="test_pr_mismatch_*.py", workers=1, repo_root=ROOT)
            self.assertFalse(res_mis["passed"])
            self.assertEqual(res_mis["reason"], "unit_failures")

    def test_layer2_workers_env_control_and_parallel_vs_serial_parity(self) -> None:
        """AGY_PILOT_LAYER2_WORKERS 严格夹紧边界，且并发与串行执行结果在判定和键序上完全一致。"""
        with mock.patch.dict(os.environ, {"AGY_PILOT_LAYER2_WORKERS": "1"}):
            self.assertEqual(eb._resolve_layer2_workers(5), 1)
        with mock.patch.dict(os.environ, {"AGY_PILOT_LAYER2_WORKERS": "99"}):
            self.assertEqual(eb._resolve_layer2_workers(5), 5)
        with mock.patch.dict(os.environ, {"AGY_PILOT_LAYER2_WORKERS": "bad"}):
            self.assertGreaterEqual(eb._resolve_layer2_workers(5), 1)

        sample_tasks = [
            {
                "id": "t-parity-1",
                "difficulty": "easy",
                "taskType": "bugfix",
                "scenario": "git_valid_fix",
            }
        ]
        with mock.patch.dict(os.environ, {"AGY_PILOT_LAYER2_WORKERS": "1"}):
            serial = eb._run_layer2_tasks(sample_tasks, layer_name="parity")
        with mock.patch.dict(os.environ, {"AGY_PILOT_LAYER2_WORKERS": "3"}):
            parallel = eb._run_layer2_tasks(sample_tasks, layer_name="parity")
        self.assertEqual(list(serial["arms"].keys()), list(parallel["arms"].keys()))
        for arm_name in serial["arms"]:
            self.assertEqual(serial["arms"][arm_name]["falsePassCount"], parallel["arms"][arm_name]["falsePassCount"])
            self.assertEqual(serial["arms"][arm_name]["falseBlockCount"], parallel["arms"][arm_name]["falseBlockCount"])
            self.assertEqual(serial["arms"][arm_name]["totalCases"], parallel["arms"][arm_name]["totalCases"])
            self.assertEqual(
                serial["arms"][arm_name]["deliveryStatusCounts"],
                parallel["arms"][arm_name]["deliveryStatusCounts"],
            )


if __name__ == "__main__":
    unittest.main()
