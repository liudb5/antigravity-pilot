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

    def test_parallel_runner_buckets_huge_class_and_splits_holdout_class(self) -> None:
        """超大类应按方法分桶执行，Holdout 重型类拆至单方法粒度，且总用例数严格守恒。"""
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            methods_code = "\n".join(f"    def test_m{i}(self): self.assertEqual({i}, {i})" for i in range(6))
            (tdir / "test_pr_bucket_mix.py").write_text(
                "import unittest\n"
                "class HugeClass(unittest.TestCase):\n"
                f"{methods_code}\n"
                "class DemoHoldoutEval(unittest.TestCase):\n"
                "    def test_h1(self): self.assertTrue(True)\n"
                "    def test_h2(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            summary = rtp.run_parallel_suite(
                start_dir=tdir,
                pattern="test_pr_bucket_*.py",
                workers=2,
                repo_root=ROOT,
                split_test_count=2,
                split_file_bytes=1024 * 1024,
                class_bucket_threshold=4,
            )
            self.assertTrue(summary["passed"], summary)
            self.assertEqual(summary["expectedTests"], 8)
            self.assertEqual(summary["ranTests"], 8)
            targets = {r["target"] for r in summary["results"]}
            self.assertIn("test_pr_bucket_mix.DemoHoldoutEval.test_h1", targets)
            self.assertIn("test_pr_bucket_mix.DemoHoldoutEval.test_h2", targets)
            bucket_targets = [t for t in targets if t.startswith("test_pr_bucket_mix.HugeClass#")]
            self.assertGreaterEqual(len(bucket_targets), 2)

    def test_multi_anchor_trust_probes_once_and_rejects_any_invalid_anchor(self) -> None:
        """is_trusted_transcript_against_anchors 面对多锚点仅执行 1 次 resolve，且任一失配锚点必拒收。"""
        from hooks import transcript_tail as tt

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "transcript.jsonl"
            tp.write_text('{"step_index":0,"type":"USER_INPUT","content":"hi"}\n', encoding="utf-8")
            st = tp.stat()
            anchors = [
                {"fileDev": st.st_dev, "fileIno": st.st_ino, "fileSize": st.st_size, "offset": 0}
                for _ in range(64)
            ]
            with mock.patch.object(Path, "resolve", autospec=True, side_effect=Path.resolve) as spy_res:
                self.assertTrue(tt.is_trusted_transcript_against_anchors(tp, anchors, require_window_coverage=True))
            self.assertEqual(spy_res.call_count, 1)

            bad_anchors = [*anchors[:-1], {**anchors[-1], "fileIno": st.st_ino + 999}]
            self.assertFalse(tt.is_trusted_transcript_against_anchors(tp, bad_anchors, require_window_coverage=True))

    def test_settled_conflict_tail_cache_parity_across_fail_cancel_alias_and_anon(self) -> None:
        """lookup_settled_call_conflicts 复用 tail_cache 时仅建 1 次索引，且与无缓存结果逐位一致。"""
        import json

        from core.redaction import fingerprint
        from hooks import transcript_tail as tt

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "transcript.jsonl"
            rows = [
                {"step_index": 10, "type": "GENERIC", "status": "DONE", "tool_call_id": "c-ok", "content": "Command exited with code 0.\n"},
                {"step_index": 11, "type": "GENERIC", "status": "DONE", "tool_call_id": "c-fail", "content": "Command exited with code 1.\n"},
                {"step_index": 12, "type": "GENERIC", "status": "CANCELLED", "tool_call_id": "c-cancel", "content": "User cancelled"},
                {"step_index": 13, "type": "GENERIC", "status": "DONE", "tool_call_id": "c-alias-a", "toolCallId": "c-alias-b", "content": "Command exited with code 2.\n"},
                {"step_index": 14, "type": "GENERIC", "status": "DONE", "content": "Command exited with code 1.\n"},
            ]
            tp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            targets = {
                fingerprint("c-ok"): {"step": 10, "ok": True},
                fingerprint("c-fail"): {"step": 11, "ok": True},
                fingerprint("c-cancel"): {"step": 12, "ok": True},
                fingerprint("c-alias-a"): {"step": 13, "ok": True},
                fingerprint("c-alias-b"): {"step": 13, "ok": True},
                "anon-step-14": {"step": 14, "ok": True, "anon": True},
            }
            shared_cache: dict = {}
            with mock.patch.object(tt, "_build_settled_conflict_index", wraps=tt._build_settled_conflict_index) as spy_idx:
                for ek, meta in targets.items():
                    got_cached = tt.lookup_settled_call_conflicts(tp, {ek: meta}, tail_cache=shared_cache)
                    got_uncached = tt.lookup_settled_call_conflicts(tp, {ek: meta}, tail_cache=None)
                    self.assertEqual(got_cached, got_uncached, f"缓存索引结果与无缓存不一致: {ek}")
            # 6 次带缓存查询共仅构建 1 次索引（无缓存对照组各建 1 次共 6 次）
            self.assertEqual(spy_idx.call_count, 1 + len(targets))
            self.assertEqual(tt.lookup_settled_call_conflicts(tp, {fingerprint("c-ok"): targets[fingerprint("c-ok")]}, tail_cache=shared_cache), {})
            self.assertEqual(tt.lookup_settled_call_conflicts(tp, {fingerprint("c-cancel"): targets[fingerprint("c-cancel")]}, tail_cache=shared_cache)[fingerprint("c-cancel")][3], True)
            self.assertEqual(tt.lookup_settled_call_conflicts(tp, {fingerprint("c-fail"): targets[fingerprint("c-fail")]}, tail_cache=shared_cache)[fingerprint("c-fail")][1], 1)
            self.assertIn("anon-step-14", tt.lookup_settled_call_conflicts(tp, {"anon-step-14": targets["anon-step-14"]}, tail_cache=shared_cache))


if __name__ == "__main__":
    unittest.main()
