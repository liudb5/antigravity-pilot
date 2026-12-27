"""AGY Pilot 新 P0 补完 X 永久回归测试：预检候选指纹（buildDigest + worktree.snapshot）无效采样不得误报 input_changed 或认证通过。

复现事实（AGY-NEWP0-8412 W1）：
- fw-guard 在 truncated:time_limit:83:0 时计算出的候选指纹为 c0d7857fe6fabdee3865f9841746a97c057ebff1c11884b8008ff9bbf64dbb18；
- 恢复为 ok 快照（37459e1db3bd024d7c11e7cd3d99c2cc）后指纹为 1fd6557e57a93b3626f6429046cd345b1f847cb56d777235a615b812d6e8dbdd；
- 旧实现将非 ok 初始快照拼进同一字符串哈希，导致“初始截断超时 → 末次恢复 ok”被误归因为 candidate_changed / input_changed，
  且“初始/末次均为同一无效快照”时甚至会通过 equality 误放行 ready。

覆盖范围：
1. 真实 compute_candidate_fingerprint 复现 c0d7857f... → 1fd6557e...（不得误判 input_changed，保持 blocked、正确归因 direct_timeout、可重启、不静默采用新基线）；
2. 末次无效（ok → truncated / unreadable / unstable / missing）必须 blocked 且按真实原因归因（绝不报 input_changed，unstable 除外）；
3. 两次同无效快照（truncated→truncated、unreadable→unreadable、missing→missing）绝不得放行 ready；
4. 真实构建/工作树变化（ok→ok 不同 digest 或不同 buildDigest）仍必须 blocked + candidate_changed + input_changed；
5. 稳定健康对照（ok→ok 相同 digest）正常 ready + candidateReconfirmed=True；
6. 缺失/不可读 vs 超时区分；pause/cancel/deadline 边界优先级保持；公共接口（compute_candidate_fingerprint 返回 str、run_bounded_preflight 接受返回 str 或 dict 的回调）向后兼容。
"""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import diagnostics, execution_receipt, worktree

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ok_snap(digest: str = "37459e1db3bd024d7c11e7cd3d99c2cc", scope: str = "a9b97ba01c700ac8") -> dict:
    return {
        "status": "ok",
        "kind": "git",
        "scopeId": scope,
        "digest": digest,
        "reason": "",
        "truncatedReason": "",
        "fileCount": 133,
        "totalBytes": 4190787,
        "elapsedMs": 320,
        "maxMs": diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS,
        "accessErrors": 0,
        "concurrentChanges": 0,
    }


def _bad_snap(
    status: str,
    *,
    reason: str = "",
    truncated_reason: str = "",
    file_count: int = 83,
    total_bytes: int = 0,
    access_errors: int = 0,
    concurrent_changes: int = 0,
    elapsed_ms: int | None = None,
) -> dict:
    return {
        "status": status,
        "kind": "git",
        "scopeId": "a9b97ba01c700ac8",
        "digest": "",
        "reason": reason,
        "truncatedReason": truncated_reason,
        "fileCount": file_count,
        "totalBytes": total_bytes,
        "elapsedMs": elapsed_ms,
        "maxMs": diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS,
        "accessErrors": access_errors,
        "concurrentChanges": concurrent_changes,
    }


def _healthy_probes():
    cold_seq = iter(range(1, 50))
    return (
        lambda: _ok_snap(),
        lambda: {"status": "ok", "elapsedMs": 100, "maxMs": 15000, "instanceId": f"mcp-{next(cold_seq)}"},
        lambda: {"status": "ok", "openMs": 900, "maxMs": 6000, "cachedRpcOnly": False},
    )


def _cand_fn_from_real_compute(snaps: list[dict], builds: list[dict] | None = None):
    snap_it = iter(snaps)
    build_it = iter(builds) if builds is not None else None
    fixed_bi = {"version": "1.4.1", "buildDigest": "8ca36654d3cf13aa4f30dfb25bcf9e68ffd98b14b6bdf32211d31547195bfb8c", "fileCount": 28}

    def _fn() -> str:
        cur_snap = next(snap_it)
        cur_bi = next(build_it) if build_it is not None else fixed_bi
        with (
            mock.patch.object(execution_receipt, "compute_build_identity", return_value=cur_bi),
            mock.patch.object(worktree, "snapshot_worktree", return_value=cur_snap),
        ):
            return diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)

    return _fn


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Tester"], check=True)
    (repo_dir / "app.py").write_text("V = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


class FollowupXCandidateBaselineTests(unittest.TestCase):
    def test_w1_exact_pair_truncated_then_ok_must_not_misclassify_input_changed(self) -> None:
        """真实 compute_candidate_fingerprint 复现 fw-guard(c0d7857f...) → ok(1fd6557e...)。"""
        bi = {"version": "1.4.1", "buildDigest": "8ca36654d3cf13aa4f30dfb25bcf9e68ffd98b14b6bdf32211d31547195bfb8c", "fileCount": 28}
        trunc_snap = _bad_snap("truncated", reason="time_limit", truncated_reason="time_limit", file_count=83, total_bytes=0, elapsed_ms=1597)
        ok_snap = _ok_snap("37459e1db3bd024d7c11e7cd3d99c2cc")

        with mock.patch.object(execution_receipt, "compute_build_identity", return_value=bi):
            with mock.patch.object(worktree, "snapshot_worktree", return_value=trunc_snap):
                fp_trunc = diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)
            with mock.patch.object(worktree, "snapshot_worktree", return_value=ok_snap):
                fp_ok = diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)

        # 精确核对两类样本：
        # 1) 有效 ok 哈希保持纯 64 位 sha256 与历史 W1/X 对账值字节完全一致；
        # 2) 无效截断样本采用 48 字符无损可逆信封 "invt:<base64url(32B)>"（<=64 chars，完整保留全部 256 bit），
        #    无损解码后精确等于历史原哈希 c0d7857f...dbb18；且即使外层包裹 {"valid": True} 仍必须阻断。
        import base64

        expected_trunc_raw = "c0d7857fe6fabdee3865f9841746a97c057ebff1c11884b8008ff9bbf64dbb18"
        expected_trunc_enc = "invt:" + base64.urlsafe_b64encode(bytes.fromhex(expected_trunc_raw)).decode("ascii").rstrip("=")
        self.assertEqual(fp_ok, "1fd6557e57a93b3626f6429046cd345b1f847cb56d777235a615b812d6e8dbdd")
        self.assertEqual(fp_trunc, expected_trunc_enc)
        self.assertLessEqual(len(fp_trunc), 64)
        self.assertTrue(fp_trunc.startswith("invt:"))
        raw_b64 = fp_trunc[len("invt:"):]
        decoded_raw = base64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4)).hex()
        self.assertEqual(decoded_raw, expected_trunc_raw, "无效指纹信封必须无损保留全部 256 bit")
        if hasattr(diagnostics, "decode_candidate_fingerprint"):
            kind_dec, raw_dec = diagnostics.decode_candidate_fingerprint(fp_trunc)
            self.assertEqual(kind_dec, "invt")
            self.assertEqual(raw_dec, expected_trunc_raw)

        # 即便外部回调将带自描述无效前缀的指纹强行包进 {"valid": True, "fingerprint": fp_trunc}，仍必须阻断
        sp_w, cp_w, fp_w = _healthy_probes()
        res_wrapped = diagnostics.run_bounded_preflight(
            snapshot_probe=sp_w,
            cold_start_probe=cp_w,
            first_screen_probe=fp_w,
            candidate_fingerprint_fn=lambda: {"fingerprint": fp_trunc, "valid": True},
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(res_wrapped["status"], "blocked", f"带无效信封的 dict(valid=True) 绝不得放行 ready: {res_wrapped}")
        self.assertFalse(res_wrapped["candidateReconfirmed"])
        self.assertEqual(res_wrapped["factKind"], "direct_timeout")
        self.assertEqual(res_wrapped["reason"], "time_limit")
        self.assertEqual(res_wrapped["initialCandidate"], expected_trunc_enc)

        sp, cp, fp = _healthy_probes()
        res = diagnostics.run_bounded_preflight(
            snapshot_probe=sp,
            cold_start_probe=cp,
            first_screen_probe=fp,
            candidate_fingerprint_fn=_cand_fn_from_real_compute([trunc_snap, ok_snap]),
            snapshot_probes=5,
            cold_start_probes=3,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(res["status"], "blocked")
        self.assertTrue(res["blocking"])
        self.assertFalse(res["candidateReconfirmed"])
        self.assertTrue(res["restartAllowed"])
        self.assertFalse(res["countsAsFormalPass"])
        self.assertEqual(res["initialCandidate"], fp_trunc)
        # 绝不得把“初始快照超时截断 → 末次恢复 ok”误报为 candidate_changed / input_changed，且不得静默采用 ok 基线放行
        self.assertNotEqual(res["factKind"], "input_changed", f"截断基线恢复不得误判 input_changed: {res}")
        self.assertNotEqual(res["reason"], "candidate_changed", f"截断基线恢复不得误判 candidate_changed: {res}")
        self.assertEqual(res["factKind"], "direct_timeout")
        self.assertEqual(res["reason"], "time_limit")
        self.assertEqual(((res.get("failure") or {}).get("fact") or {}).get("snapshotStatus"), "truncated")
        self.assertEqual(((res.get("failure") or {}).get("fact") or {}).get("truncatedReason"), "time_limit")

    def test_same_invalid_twice_must_never_certify_ready(self) -> None:
        """初始与末次返回同一无效快照（截断/不可读/缺失/不稳定）绝不得靠字符串相等误放行 ready。"""
        cases = (
            ("same_truncated_timeout", _bad_snap("truncated", reason="time_limit", truncated_reason="time_limit", elapsed_ms=1600), "direct_timeout", "time_limit"),
            ("same_unreadable_io", _bad_snap("unreadable", reason="io_error", access_errors=2), "env_fault", "io_error"),
            ("same_unreadable_no_git", _bad_snap("unreadable", reason="no_git"), "env_fault", "no_git"),
            ("same_unstable", _bad_snap("unstable", reason="concurrent_change", concurrent_changes=1), "input_changed", "concurrent_change"),
            ("same_empty_fp", None, "missing_evidence", "candidate_unavailable"),
        )
        for label, bad_snap, exp_fk, exp_reason in cases:
            with self.subTest(case=label):
                sp, cp, fp = _healthy_probes()
                cand_fn = (lambda: "") if bad_snap is None else _cand_fn_from_real_compute([bad_snap, bad_snap])
                res = diagnostics.run_bounded_preflight(
                    snapshot_probe=sp,
                    cold_start_probe=cp,
                    first_screen_probe=fp,
                    candidate_fingerprint_fn=cand_fn,
                    snapshot_probes=1,
                    cold_start_probes=1,
                    first_screen_probes=1,
                    max_wait_s=900,
                    max_attempts=1,
                )
                self.assertEqual(res["status"], "blocked", f"{label} 同一无效样本绝不得 ready: {res}")
                self.assertTrue(res["blocking"])
                self.assertFalse(res["candidateReconfirmed"])
                self.assertTrue(res["restartAllowed"])
                self.assertEqual(res["factKind"], exp_fk)
                self.assertEqual(res["reason"], exp_reason)

    def test_invalid_terminal_and_both_invalid_distinct_classified(self) -> None:
        """初始 ok → 末次无效、以及两次不同无效样本：区分 timeout / unreadable / missing / unstable，不误判 candidate_changed。"""
        cases = (
            ("ok_to_trunc_timeout", _ok_snap(), _bad_snap("truncated", reason="time_limit", truncated_reason="time_limit", elapsed_ms=1550), "direct_timeout", "time_limit"),
            ("ok_to_unreadable", _ok_snap(), _bad_snap("unreadable", reason="git_error", access_errors=1), "env_fault", "git_error"),
            ("ok_to_missing_digest", _ok_snap(), {"status": "ok", "kind": "git", "scopeId": "a", "digest": "", "reason": "", "fileCount": 1, "totalBytes": 1}, "missing_evidence", "candidate_unavailable"),
            ("ok_to_unstable", _ok_snap(), _bad_snap("unstable", reason="concurrent_change", concurrent_changes=2), "input_changed", "concurrent_change"),
            ("trunc_to_unreadable", _bad_snap("truncated", reason="time_limit", truncated_reason="time_limit", elapsed_ms=1520), _bad_snap("unreadable", reason="io_error", access_errors=1), "direct_timeout", "time_limit"),
            ("unreadable_to_ok", _bad_snap("unreadable", reason="io_error", access_errors=1), _ok_snap(), "env_fault", "io_error"),
        )
        for label, snap1, snap2, exp_fk, exp_reason in cases:
            with self.subTest(case=label):
                sp, cp, fp = _healthy_probes()
                res = diagnostics.run_bounded_preflight(
                    snapshot_probe=sp,
                    cold_start_probe=cp,
                    first_screen_probe=fp,
                    candidate_fingerprint_fn=_cand_fn_from_real_compute([snap1, snap2]),
                    snapshot_probes=1,
                    cold_start_probes=1,
                    first_screen_probes=1,
                    max_wait_s=900,
                    max_attempts=1,
                )
                self.assertEqual(res["status"], "blocked", f"{label}: {res}")
                self.assertFalse(res["candidateReconfirmed"])
                self.assertTrue(res["restartAllowed"])
                self.assertEqual(res["factKind"], exp_fk, f"{label}: {res}")
                self.assertEqual(res["reason"], exp_reason, f"{label}: {res}")
                if exp_fk != "input_changed":
                    self.assertNotEqual(res["reason"], "candidate_changed", f"{label}: {res}")

    def test_genuine_changes_stable_ok_and_real_git_repo_compat(self) -> None:
        """真实工作树 digest 变更 / 同版本不同 buildDigest 仍判 input_changed；稳定 ok 放行；真 git 仓库兼容公共 str 返回值。"""
        # 1. 工作树 digest 真实变化
        sp, cp, fp = _healthy_probes()
        r_wt = diagnostics.run_bounded_preflight(
            snapshot_probe=sp,
            cold_start_probe=cp,
            first_screen_probe=fp,
            candidate_fingerprint_fn=_cand_fn_from_real_compute([_ok_snap("a" * 32), _ok_snap("b" * 32)]),
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(r_wt["status"], "blocked")
        self.assertEqual(r_wt["reason"], "candidate_changed")
        self.assertEqual(r_wt["factKind"], "input_changed")
        self.assertFalse(r_wt["candidateReconfirmed"])

        # 2. 同版本不同 buildDigest
        sp, cp, fp = _healthy_probes()
        bi_a = {"version": "1.4.1", "buildDigest": "1" * 64, "fileCount": 28}
        bi_b = {"version": "1.4.1", "buildDigest": "2" * 64, "fileCount": 28}
        r_bi = diagnostics.run_bounded_preflight(
            snapshot_probe=sp,
            cold_start_probe=cp,
            first_screen_probe=fp,
            candidate_fingerprint_fn=_cand_fn_from_real_compute([_ok_snap(), _ok_snap()], [bi_a, bi_b]),
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(r_bi["status"], "blocked")
        self.assertEqual(r_bi["reason"], "candidate_changed")
        self.assertEqual(r_bi["factKind"], "input_changed")

        # 3. 稳定 ok 对照 + 公共 str 返回兼容（旧调用方 lambda: "cand-v1"）
        sp, cp, fp = _healthy_probes()
        r_ok = diagnostics.run_bounded_preflight(
            snapshot_probe=sp,
            cold_start_probe=cp,
            first_screen_probe=fp,
            candidate_fingerprint_fn=_cand_fn_from_real_compute([_ok_snap(), _ok_snap()]),
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(r_ok["status"], "ready")
        self.assertTrue(r_ok["candidateReconfirmed"])
        self.assertFalse(r_ok["blocking"])

        # 4. 真实 git 仓库计算结果与预期 sha256 一致且为 str
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_git_repo(repo)
            out_fp = diagnostics.compute_candidate_fingerprint(REPO_ROOT, repo)
            self.assertIsInstance(out_fp, str)
            self.assertEqual(len(out_fp), 64)
            bi_real = execution_receipt.compute_build_identity(REPO_ROOT)
            wt_real = worktree.snapshot_worktree(repo, max_ms=diagnostics.WORKTREE_SNAPSHOT_LIMIT_MS)
            self.assertEqual(wt_real["status"], "ok")
            expected = hashlib.sha256(
                f"AGY_CAND_V1\0{bi_real['version']}\0{bi_real['buildDigest']}\0ok:{wt_real['kind']}:{wt_real['scopeId']}:{wt_real['digest']}".encode("utf-8")
            ).hexdigest()
            self.assertEqual(out_fp, expected)

        # 5. 缺失/空 buildDigest 也必须阻断
        sp, cp, fp = _healthy_probes()
        r_nobi = diagnostics.run_bounded_preflight(
            snapshot_probe=sp,
            cold_start_probe=cp,
            first_screen_probe=fp,
            candidate_fingerprint_fn=_cand_fn_from_real_compute(
                [_ok_snap(), _ok_snap()],
                [{"version": "1.4.1", "buildDigest": "", "fileCount": 0}, {"version": "1.4.1", "buildDigest": "", "fileCount": 0}],
            ),
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(r_nobi["status"], "blocked")
        self.assertEqual(r_nobi["factKind"], "missing_evidence")
        self.assertFalse(r_nobi["candidateReconfirmed"])

    def test_pause_cancel_deadline_precedence_preserved_with_invalid_baseline(self) -> None:
        """在无效候选基线下，pause / cancel / deadline 仍须严格优先且调用 cleanup_fn。"""
        trunc_snap = _bad_snap("truncated", reason="time_limit", truncated_reason="time_limit", elapsed_ms=1600)
        for mode in ("cancel", "pause", "deadline"):
            with self.subTest(mode=mode):
                cleaned = {"count": 0}
                ticks = {"t": 0.0}

                def _clock() -> float:
                    val = ticks["t"]
                    if mode == "deadline":
                        ticks["t"] += 100.0
                    return val

                sp, cp, fp = _healthy_probes()
                res = diagnostics.run_bounded_preflight(
                    snapshot_probe=sp,
                    cold_start_probe=cp,
                    first_screen_probe=fp,
                    candidate_fingerprint_fn=_cand_fn_from_real_compute([trunc_snap, _ok_snap()]),
                    clock=_clock,
                    cancel_check=(lambda: True) if mode == "cancel" else None,
                    pause_check=(lambda: True) if mode == "pause" else None,
                    cleanup_fn=lambda: cleaned.__setitem__("count", cleaned["count"] + 1),
                    snapshot_probes=1,
                    cold_start_probes=1,
                    first_screen_probes=1,
                    max_wait_s=50.0 if mode == "deadline" else 900.0,
                    max_attempts=1,
                )
                self.assertGreaterEqual(cleaned["count"], 1)
                self.assertFalse(res["candidateReconfirmed"])
                if mode == "cancel":
                    self.assertEqual(res["status"], "cancelled")
                    self.assertFalse(res["restartAllowed"])
                elif mode == "pause":
                    self.assertEqual(res["status"], "paused")
                    self.assertFalse(res["restartAllowed"])
                else:
                    self.assertEqual(res["status"], "blocked")
                    self.assertEqual(res["reason"], "preflight_budget_exhausted")
                    self.assertEqual(res["factKind"], "direct_timeout")


if __name__ == "__main__":
    unittest.main()
