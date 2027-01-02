#!/usr/bin/env python3
"""AGY Pilot 纯标准库多核并行单元测试调度器（零外联、跨平台、兼容 Python 3.8+）。

设计要点：
1. 使用 unittest.TestLoader().discover() 预先发现全量测试模块与 TestCase 类，记录精确总用例数；
   任何模块导入失败立即 fail-closed 返回非零退出码。
2. 对重型模块按 TestCase 类拆片、小模块整文件执行，并按预估规模降序（LPT）动态调度，消除尾部木桶效应。
3. 每个单元运行在独立 Python 子进程中，避免 Windows spawn/pickling 问题与跨类全局状态污染；
   外层并发时自动设置 AGY_PILOT_LAYER2_WORKERS=1，防止与 Layer2 内层并发叠加造成抖动。
4. 全部子进程完成后严格校验解析到的 Ran N tests 总数与发现总数一致，绝不静默漏测。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any
import unittest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_RAN_TESTS_RE = re.compile(r"^Ran (\d+) tests? in [0-9]+(?:\.[0-9]+)?s[ \t]*$", re.MULTILINE)
_SPLIT_TEST_COUNT = 25
_SPLIT_FILE_BYTES = 40 * 1024
_CLASS_BUCKET_THRESHOLD = 20
_CLASS_BUCKET_MAX = 6


def _collect_discovered_units(
    start_dir: Path,
    pattern: str,
    *,
    split_test_count: int = _SPLIT_TEST_COUNT,
    split_file_bytes: int = _SPLIT_FILE_BYTES,
    class_bucket_threshold: int = _CLASS_BUCKET_THRESHOLD,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """发现全部测试模块与 TestCase 类，返回 (调度单元列表, 精确总用例数, 发现错误列表)。"""
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(start_dir), pattern=pattern)
    by_mod: dict[str, dict[str, list[str]]] = {}
    discovery_errors: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, unittest.TestSuite):
            for child in node:
                _walk(child)
            return
        cls = node.__class__
        mod_name = str(getattr(cls, "__module__", "") or "")
        cls_name = str(getattr(cls, "__name__", "") or "")
        method_name = str(getattr(node, "_testMethodName", "") or "")
        if mod_name == "unittest.loader" or cls_name == "_FailedTest":
            err_id = method_name or cls_name
            exc = getattr(node, "_exception", None)
            discovery_errors.append(f"{err_id}: {exc}" if exc else err_id)
            return
        by_mod.setdefault(mod_name, {}).setdefault(cls_name, []).append(method_name)

    _walk(suite)
    if discovery_errors:
        return [], 0, discovery_errors

    units: list[dict[str, Any]] = []
    expected_total = 0
    for mod_name in sorted(by_mod):
        class_methods = by_mod[mod_name]
        mod_total = sum(len(ms) for ms in class_methods.values())
        expected_total += mod_total
        mod_file = start_dir / f"{mod_name}.py"
        try:
            file_bytes = mod_file.stat().st_size if mod_file.is_file() else 0
        except OSError:
            file_bytes = 0

        should_split_module = len(class_methods) >= 2 and (
            mod_total >= split_test_count or file_bytes >= split_file_bytes
        )
        if should_split_module:
            per_test_weight = (file_bytes / float(max(mod_total, 1))) if file_bytes else 1024.0
            for cls_name in sorted(class_methods):
                methods = sorted(class_methods[cls_name])
                cnt = len(methods)
                cls_low = cls_name.lower()
                # 为含随机差分/Layer2/留出评估与多轮审计的重型类增加调度权重，使其最先发车避免尾部拖长
                heavy_boost = 3.0 if any(
                    kw in cls_low for kw in ("holdout", "differential", "ar3", "layer2", "a6", "audit")
                ) else 1.0
                if "holdout" in cls_low and 2 <= cnt < class_bucket_threshold and all(methods):
                    # 重型留出类拆到单方法粒度并行发车，消除单类 290s 长尾
                    for m_name in methods:
                        full_target = f"{mod_name}.{cls_name}.{m_name}"
                        units.append(
                            {
                                "target": full_target,
                                "targets": [full_target],
                                "expectedTests": 1,
                                "weight": per_test_weight * heavy_boost * 2.0,
                            }
                        )
                elif cnt >= class_bucket_threshold and all(methods):
                    # 超大类按轮询分桶为 2–6 批，在单子进程内批量执行多方法，消灭 49 方法单类木桶
                    buckets = min(_CLASS_BUCKET_MAX, max(2, (cnt + 9) // 10))
                    for b_idx in range(buckets):
                        chunk = methods[b_idx::buckets]
                        if not chunk:
                            continue
                        targets = [f"{mod_name}.{cls_name}.{m_name}" for m_name in chunk]
                        units.append(
                            {
                                "target": f"{mod_name}.{cls_name}#{b_idx + 1}/{buckets}",
                                "targets": targets,
                                "expectedTests": len(chunk),
                                "weight": len(chunk) * per_test_weight * heavy_boost,
                            }
                        )
                else:
                    cls_target = f"{mod_name}.{cls_name}"
                    units.append(
                        {
                            "target": cls_target,
                            "targets": [cls_target],
                            "expectedTests": cnt,
                            "weight": cnt * per_test_weight * heavy_boost,
                        }
                    )
        else:
            units.append(
                {
                    "target": mod_name,
                    "targets": [mod_name],
                    "expectedTests": mod_total,
                    "weight": float(max(file_bytes, mod_total * 1024)),
                }
            )

    units.sort(key=lambda u: (-float(u["weight"]), -int(u["expectedTests"]), str(u["target"])))
    return units, expected_total, []


def _parse_ran_tests(stderr_text: str, stdout_text: str) -> int | None:
    """优先从 unittest 默认 stderr 末尾提取最终 Ran N tests 汇总，避免被用例内部输出干扰。"""
    for stream in (stderr_text, stdout_text):
        matches = list(_RAN_TESTS_RE.finditer(stream or ""))
        if matches:
            try:
                return int(matches[-1].group(1))
            except ValueError:
                return None
    return None


def _run_unit(
    unit: dict[str, Any],
    *,
    repo_root: Path,
    start_dir: Path,
    workers: int,
    verbose: bool,
    cancel_event: threading.Event,
) -> dict[str, Any]:
    target = str(unit["target"])
    expected = int(unit["expectedTests"])
    if cancel_event.is_set():
        return {
            "target": target,
            "expectedTests": expected,
            "ranTests": 0,
            "returncode": -1,
            "cancelled": True,
            "durationSec": 0.0,
            "stdout": "",
            "stderr": "",
        }

    env = dict(os.environ)
    extra = [str(repo_root), str(start_dir)]
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(extra + ([existing_pp] if existing_pp else []))
    # 外层已多进程并发时自动将 Layer2 内层并发降为 1，防止跨层并发风暴与 Windows 工作树超时
    if workers > 1 and "AGY_PILOT_LAYER2_WORKERS" not in env:
        env["AGY_PILOT_LAYER2_WORKERS"] = "1"

    cmd_targets = [str(t) for t in (unit.get("targets") or [target])]
    cmd = [sys.executable, "-m", "unittest", "-v" if verbose else "-q", *cmd_targets]
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    dt = time.monotonic() - t0
    ran = _parse_ran_tests(proc.stderr, proc.stdout)
    return {
        "target": target,
        "expectedTests": expected,
        "ranTests": ran,
        "returncode": proc.returncode,
        "cancelled": False,
        "durationSec": round(dt, 3),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def run_parallel_suite(
    *,
    start_dir: Path,
    pattern: str = "test_*.py",
    workers: int | None = None,
    fail_fast: bool = False,
    verbose: bool = False,
    repo_root: Path | None = None,
    split_test_count: int = _SPLIT_TEST_COUNT,
    split_file_bytes: int = _SPLIT_FILE_BYTES,
    class_bucket_threshold: int = _CLASS_BUCKET_THRESHOLD,
) -> dict[str, Any]:
    """并行执行指定目录下的全部 unittest 用例并强制校验用例总数守恒。"""
    root = (repo_root or _REPO_ROOT).resolve()
    sdir = start_dir.resolve()
    eff_workers = max(1, int(workers)) if workers is not None else max(1, min(os.cpu_count() or 2, 8))

    t_start = time.monotonic()
    units, expected_total, discovery_errors = _collect_discovered_units(
        sdir,
        pattern,
        split_test_count=split_test_count,
        split_file_bytes=split_file_bytes,
        class_bucket_threshold=class_bucket_threshold,
    )
    if discovery_errors:
        return {
            "passed": False,
            "reason": "discovery_failed",
            "discoveryErrors": discovery_errors,
            "expectedTests": 0,
            "ranTests": 0,
            "unitCount": 0,
            "workers": eff_workers,
            "wallSec": round(time.monotonic() - t_start, 3),
            "failures": [],
            "results": [],
        }

    if expected_total == 0:
        return {
            "passed": False,
            "reason": "no_tests_discovered",
            "discoveryErrors": [],
            "expectedTests": 0,
            "ranTests": 0,
            "unitCount": 0,
            "workers": eff_workers,
            "wallSec": round(time.monotonic() - t_start, 3),
            "failures": [],
            "results": [],
        }

    cancel_event = threading.Event()
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    actual_workers = min(eff_workers, len(units))

    with ThreadPoolExecutor(max_workers=actual_workers) as pool:
        future_map = {
            pool.submit(
                _run_unit,
                u,
                repo_root=root,
                start_dir=sdir,
                workers=actual_workers,
                verbose=verbose,
                cancel_event=cancel_event,
            ): u
            for u in units
        }
        for fut in as_completed(future_map):
            res = fut.result()
            results.append(res)
            if res["cancelled"]:
                continue
            unit_ok = (res["returncode"] == 0) and (res["ranTests"] == res["expectedTests"])
            if not unit_ok:
                failures.append(res)
                if fail_fast:
                    cancel_event.set()

    wall = round(time.monotonic() - t_start, 3)
    ran_total = sum(int(r["ranTests"]) for r in results if isinstance(r.get("ranTests"), int) and not r["cancelled"])
    count_mismatch = (not failures) and (ran_total != expected_total)
    passed = (not failures) and (not count_mismatch) and (ran_total == expected_total)
    reason = ""
    if failures:
        reason = "unit_failures"
    elif count_mismatch:
        reason = f"test_count_mismatch:{ran_total}!={expected_total}"

    return {
        "passed": passed,
        "reason": reason,
        "discoveryErrors": [],
        "expectedTests": expected_total,
        "ranTests": ran_total,
        "unitCount": len(units),
        "workers": actual_workers,
        "wallSec": wall,
        "failures": failures,
        "results": sorted(results, key=lambda r: -float(r["durationSec"])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AGY Pilot 纯标准库多核并行单元测试调度器")
    parser.add_argument("-s", "--start-dir", default="tests", help="测试目录（默认 tests）")
    parser.add_argument("-p", "--pattern", default="test_*.py", help="测试文件通配符（默认 test_*.py）")
    parser.add_argument("-w", "--workers", type=int, default=None, help="并发 worker 数（默认 min(CPU数, 8)）")
    parser.add_argument("-f", "--fail-fast", action="store_true", help="遇首个失败单元时停止调度剩余单元")
    parser.add_argument("-v", "--verbose", action="store_true", help="向子进程透传 unittest -v")
    parser.add_argument("--json-summary", action="store_true", help="仅输出脱敏 JSON 摘要")
    args = parser.parse_args(argv)

    start_path = Path(args.start_dir)
    if not start_path.is_absolute():
        start_path = (_REPO_ROOT / start_path).resolve()

    summary = run_parallel_suite(
        start_dir=start_path,
        pattern=args.pattern,
        workers=args.workers,
        fail_fast=args.fail_fast,
        verbose=args.verbose,
        repo_root=_REPO_ROOT,
    )

    if args.json_summary:
        slim = {
            k: v for k, v in summary.items() if k not in ("failures", "results")
        }
        slim["failureTargets"] = [f["target"] for f in summary["failures"]]
        slim["slowestUnits"] = [
            {"target": r["target"], "durationSec": r["durationSec"], "ranTests": r["ranTests"]}
            for r in summary["results"][:8]
        ]
        sys.stdout.write(json.dumps(slim, ensure_ascii=False, indent=2) + "\n")
        return 0 if summary["passed"] else 1

    if summary["discoveryErrors"]:
        sys.stderr.write("ERROR: unittest discovery failed:\n")
        for err in summary["discoveryErrors"]:
            sys.stderr.write(f"  - {err}\n")
        return 1

    for fail in summary["failures"]:
        sys.stderr.write(
            f"\n==================== FAIL: {fail['target']} "
            f"(rc={fail['returncode']}, ran={fail['ranTests']}/{fail['expectedTests']}, {fail['durationSec']}s) ====================\n"
        )
        if fail["stdout"]:
            sys.stderr.write(fail["stdout"])
            if not fail["stdout"].endswith("\n"):
                sys.stderr.write("\n")
        if fail["stderr"]:
            sys.stderr.write(fail["stderr"])
            if not fail["stderr"].endswith("\n"):
                sys.stderr.write("\n")

    slow_top = summary["results"][:5]
    if slow_top:
        sys.stdout.write("Slowest test units:\n")
        for item in slow_top:
            sys.stdout.write(
                f"  {item['durationSec']:6.2f}s ({item['ranTests']}/{item['expectedTests']} tests) | {item['target']}\n"
            )

    status = "OK" if summary["passed"] else f"FAILED ({summary['reason']})"
    sys.stdout.write(
        f"Ran {summary['ranTests']}/{summary['expectedTests']} tests across "
        f"{summary['unitCount']} units ({summary['workers']} workers) in {summary['wallSec']:.2f}s — {status}\n"
    )
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
