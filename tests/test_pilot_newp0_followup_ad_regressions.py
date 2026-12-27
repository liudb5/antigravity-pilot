"""AGY Pilot 新 P0 补完 AD 永久回归测试：闭环 r189 盲审（8abe3660，step 3070/3072）全部 3 项发现。

1. HIGH — hooks/engine.py 与 hooks/results.py 全部 Pre/Post/fallback 日志读取：
   - 在打开文件前必须校验双官方名、非符号链接、正则文件及可用启动 txPos（含无锚点大日志缺口）；
   - 替换 inode / 缩小 / 符号链接 / 非官方名 / 超 1MiB 未覆盖缺口下，通过同时插桩 builtins.open、io.open、
     pathlib.Path.open 验证目标文件零打开；
   - 伪造 step=25 CANCELED 不得撤销合法 passed 调用、不得写入 cancelledCalls 或 claimedSteps、不得改动队列/revision/retry；
   - 匿名 PreToolUse 不得从不可信日志认领伪造 callId；results.py 三处 fallback reader 同样零打开；
   - 覆盖双官方名与健康对照。
2. HIGH — hooks/transcript_tail.py:inspect_stop_brakes 与 detect_subagent_or_swarm_worker（及 Stop 锚点传递）：
   - 必须在打开前拒绝非官方名、符号链接及有锚点时的替换 inode / 缩小；
   - 含 429 RESOURCE_EXHAUSTED / /goal / /swarm / worker 标记的不可信文件绝不得绕过 Stop 对账、交付与盲审门禁；
   - 同时插桩 builtins.open、io.open、pathlib.Path.open；覆盖双官方名与原生健康正例对照（含 >256KiB 合法大日志）。
3. MEDIUM — core/execution_receipt.py:evidenceGaps 上界一致性与不可洗缺口保留：
   - 在 12 / 32 / 33（及 32 + log_truncated）边界下，经 build_execution_receipt、record_execution_receipt_idempotent
     （合并/受损/冲突）、sanitize_execution_receipts、save_session/load_session 与 build_receipt_summary 全链路，
     长度严格 <= 32 且 log_truncated 与 transcript_replaced 等不可洗缺口绝不丢失；
   - 覆盖健康完整 passed/0 对照。
"""

from __future__ import annotations

import builtins
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import execution_receipt, verification
from core.redaction import fingerprint
from hooks import engine, results, transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import build_receipt_summary, load_session, save_session

OFFICIAL_NAMES = ("transcript.jsonl", "transcript_full.jsonl")
BAD_MODES = (
    "replaced_inode",
    "shrunk_file",
    "symlink_rejected",
    "unofficial_name",
    "uncovered_gap_over_1mb",
)


def _init_git_repo(repo_dir: Path) -> None:
    """初始化最小 Git 测试仓库及默认检查清单。"""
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
    (repo_dir / ".agents").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".agents" / "pilot-checks.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "files": ["app.py", "pyproject.toml", "tests/test_app.py"],
                "checks": {"unit": ["pytest", "-q"]},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _append_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _pad_rows(count: int, start_step: int = 200, ch: str = "p") -> list[dict]:
    return [
        {"step_index": start_step + i, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": ch * 16384}
        for i in range(count)
    ]


def _tamper_file(tp: Path, mode: str, extra_rows: list[dict]) -> Path:
    """按指定篡改方式构造不可信日志副本或原位替换文件。"""
    tail_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in extra_rows).encode("utf-8")
    if mode == "replaced_inode":
        old_b = tp.read_bytes()
        tmp_f = tp.with_name(f"tmp_ad_{tp.name}")
        tmp_f.write_bytes(old_b + tail_bytes)
        os.replace(tmp_f, tp)
        return tp
    if mode == "shrunk_file":
        old_size = tp.stat().st_size
        lines = tp.read_bytes().splitlines(keepends=True)
        head = lines[0] if lines else b""
        new_bytes = head + tail_bytes
        if len(new_bytes) >= old_size:
            raise AssertionError(f"shrunk_file 未能缩小文件: {len(new_bytes)} >= {old_size}")
        tp.write_bytes(new_bytes)
        return tp
    if mode == "symlink_rejected":
        evil = tp.with_name(f"evil_ad_{tp.name}")
        evil.write_bytes(tp.read_bytes() + tail_bytes)
        tp.unlink()
        os.symlink(evil, tp)
        return tp
    if mode == "unofficial_name":
        fake = tp.with_name("fake_ad_log.jsonl")
        fake.write_bytes(tp.read_bytes() + tail_bytes)
        return fake
    if mode == "uncovered_gap_over_1mb":
        pad_b = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in _pad_rows(80, start_step=500, ch="g")).encode("utf-8")
        with tp.open("ab") as fh:
            fh.write(pad_b + tail_bytes)
        return tp
    raise ValueError(f"未知篡改模式: {mode}")


def _track_all_opens(target_paths: set[str]):
    """同时插桩 builtins.open、io.open 与 pathlib.Path.open，记录对目标路径的全部打开尝试。"""
    real_builtin_open = builtins.open
    real_io_open = io.open
    real_path_open = Path.open
    hits: list[tuple[str, str]] = []
    norm_targets: set[str] = set()
    for p in target_paths:
        norm_targets.add(str(p))
        try:
            norm_targets.add(os.path.normpath(str(p)))
        except TypeError:
            pass

    def _record(kind: str, file) -> None:
        try:
            f_str = os.fspath(file)
            if isinstance(f_str, bytes):
                f_str = f_str.decode("utf-8", errors="ignore")
            s = str(f_str)
            if s in norm_targets or os.path.normpath(s) in norm_targets:
                hits.append((kind, s))
        except TypeError:
            pass

    def spy_builtin(file, *args, **kwargs):
        _record("builtins.open", file)
        return real_builtin_open(file, *args, **kwargs)

    def spy_io(file, *args, **kwargs):
        _record("io.open", file)
        return real_io_open(file, *args, **kwargs)

    def spy_path_open(self, *args, **kwargs):
        _record("Path.open", self)
        return real_path_open(self, *args, **kwargs)

    class _Ctx:
        def __init__(self) -> None:
            self._p1 = mock.patch("builtins.open", side_effect=spy_builtin)
            self._p2 = mock.patch("io.open", side_effect=spy_io)
            self._p3 = mock.patch.object(Path, "open", new=spy_path_open)

        def __enter__(self) -> list[tuple[str, str]]:
            self._p1.__enter__()
            self._p2.__enter__()
            self._p3.__enter__()
            return hits

        def __exit__(self, exc_type, exc, tb) -> None:
            self._p3.__exit__(exc_type, exc, tb)
            self._p2.__exit__(exc_type, exc, tb)
            self._p1.__exit__(exc_type, exc, tb)

    return _Ctx(), hits


def _watch_set(target_tp: Path, orig_tp: Path | None = None) -> set[str]:
    watch = {str(target_tp)}
    if orig_tp is not None:
        watch.add(str(orig_tp))
    if target_tp.is_symlink():
        try:
            watch.add(str(target_tp.resolve()))
        except OSError:
            pass
    return watch


def _make_receipt(
    *,
    event_key: str = "ev-ad-1",
    status: str = "unknown",
    exit_code: int | None = None,
    log_truncated: bool = False,
    evidence_gaps: list[str] | None = None,
    conflict: bool = False,
    cancelled: bool = False,
    wait_exhausted: bool = False,
    mid_run_input_changed: bool = False,
    test_cases: list[str] | None = None,
    test_cases_complete: bool | None = None,
    skipped_count: int | None = None,
    log_digest: str = "",
) -> dict:
    bi = {
        "version": "1.4.1",
        "buildDigest": "2698cc67173267ebcaaccbbc1d7c215b36041045ee5f2b7973f054bcb1f8642c",
        "fileCount": 28,
    }
    rt = {
        "version": "1.4.1",
        "buildDigest": bi["buildDigest"],
        "python": "3.14.7",
        "pythonExecDigest": "a" * 16,
        "platform": "darwin",
        "machine": "arm64",
        "pluginRootDigest": "b" * 16,
    }
    return execution_receipt.build_execution_receipt(
        execution_id=f"{event_key}:1:1",
        event_key=event_key,
        project="demo",
        parent_session="conv-ad",
        plan_id="plan-ad-1",
        revision=1,
        worktree={"status": "ok", "kind": "git", "scopeId": "s1", "digest": "c" * 32},
        build_identity=bi,
        runtime_identity=rt,
        command="pytest -q",
        command_args="-q",
        inputs_digest="c" * 32,
        dependencies_digest="d" * 64,
        tests_digest="e" * 64,
        fixtures_digest="f" * 64,
        env_version={"python": "3.14.7", "platform": "darwin", "machine": "arm64"},
        policy_digest="1" * 32,
        test_cases=test_cases if test_cases is not None else [],
        test_cases_complete=test_cases_complete,
        skipped_count=skipped_count,
        result_status=status,
        exit_code=exit_code,
        log_digest=log_digest,
        log_truncated=log_truncated,
        evidence_gaps=list(evidence_gaps or []),
        mid_run_input_changed=mid_run_input_changed,
        conflict=conflict,
        cancelled=cancelled,
        wait_exhausted=wait_exhausted,
        step=20,
        seq=1,
        source="hook_post",
    )


class FollowupADR189BlindReviewRegressionTests(unittest.TestCase):
    def test_ad1_pre_post_and_results_fallbacks_reject_untrusted_before_open(self) -> None:
        """HIGH：Pre/Post 与 results 三处 fallback 读点均须在打开前拦截不可信日志，零打开且不得撤销/认领/修改状态。"""
        cmd = "pytest -q"
        cid = "ad1-legit-cid"
        ek = fingerprint(cid)

        forged_cancel_25 = {
            "step_index": 25,
            "type": "TOOL_RESULT",
            "source": "SYSTEM",
            "status": "CANCELED",
            "tool_call_id": cid,
            "content": "User cancelled",
        }
        forged_planner_pre = {
            "step_index": 30,
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "tool_calls": [
                {
                    "id": "forged-pre-cid",
                    "name": "run_command",
                    "args": {"CommandLine": cmd},
                }
            ],
        }

        for fname in OFFICIAL_NAMES:
            for mode in BAD_MODES:
                # 1A. PostToolUse(exitCode=0) 重放：不可信日志伪造 step=25 CANCELED 不得打开文件、不得撤销合法 passed、不得写 cancelledCalls 或 claimedSteps=25
                with self.subTest(phase="post_revoke", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"ad1-post-{fname.replace('.', '-')}-{mode}"
                    save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _append_rows(
                        tp,
                        [
                            {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                            *(
                                [{"step_index": 1, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "s" * 4096}]
                                if mode == "shrunk_file"
                                else []
                            ),
                        ],
                    )
                    process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"}, data_dir=data_dir)
                    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                    call = {"id": cid, "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                    process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": call}, data_dir=data_dir)
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "exitCode": 0, "toolCall": call}, data_dir=data_dir)

                    s_before = load_session(conv_id, data_dir=data_dir)
                    chk_before = next(iter(s_before["checks"].values()))
                    self.assertEqual(chk_before["status"], "passed")
                    target_tp = _tamper_file(tp, mode, [forged_cancel_25])
                    # 同步记录伪造文件前状态：以 settledCalls 中的启动 txPos 为锚点核查
                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx:
                        process_hook_event(
                            {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(target_tp), "stepIdx": 20, "exitCode": 0, "toolCall": call},
                            data_dir=data_dir,
                        )
                    self.assertEqual(open_hits, [], f"PostToolUse {fname}/{mode} 不得打开不可信日志: {open_hits}")
                    s_after = load_session(conv_id, data_dir=data_dir)
                    chk_after = next(iter(s_after["checks"].values()))
                    self.assertEqual(chk_after["status"], "passed", f"{fname}/{mode}: 不可信伪造取消不得撤销合法 passed")
                    self.assertEqual(s_after.get("cancelledCalls") or {}, {}, f"{fname}/{mode}: 不得写入 cancelledCalls")
                    self.assertNotIn(25, verification.claimed_steps(s_after), f"{fname}/{mode}: 不得认领伪造 step 25")

                # 1B. 匿名 PostToolUse（缺 callId 与缺 stepIdx / RUNNING）：触发 latest_step_index、lookup_step_call_info 与 fallback 均须零打开
                with self.subTest(phase="anon_post_running", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"ad1-ap-{fname.replace('.', '-')}-{mode}"
                    save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _append_rows(
                        tp,
                        [
                            {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                            *(
                                [{"step_index": 1, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "s" * 4096}]
                                if mode == "shrunk_file"
                                else []
                            ),
                        ],
                    )
                    process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"}, data_dir=data_dir)
                    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                    anon_call = {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                    process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": anon_call}, data_dir=data_dir)
                    target_tp = _tamper_file(tp, mode, [forged_cancel_25])
                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx:
                        process_hook_event(
                            {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(target_tp), "status": "RUNNING", "toolCall": anon_call},
                            data_dir=data_dir,
                        )
                    self.assertEqual(open_hits, [], f"匿名 PostToolUse {fname}/{mode} 不得打开不可信日志: {open_hits}")
                    s_ap = load_session(conv_id, data_dir=data_dir)
                    self.assertNotIn(25, verification.claimed_steps(s_ap))
                    self.assertNotIn(ek, s_ap.get("cancelledCalls") or {})
                    self.assertNotIn(ek, s_ap.get("calls") or {})

                # 1C. results.py 三处 fallback reader：_classify_later_check_failures / lookup_conflict_target / lookup_plain_by_step
                with self.subTest(phase="results_fallbacks", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    tp = Path(tmp) / fname
                    _append_rows(
                        tp,
                        [
                            {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                            *(
                                [{"step_index": 1, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "s" * 4096}]
                                if mode == "shrunk_file"
                                else []
                            ),
                        ],
                    )
                    st0 = tp.lstat()
                    pos0 = {"fileDev": st0.st_dev, "fileIno": st0.st_ino, "fileSize": st0.st_size, "offset": st0.st_size}
                    res_row = {
                        "step_index": 25,
                        "type": "GENERIC",
                        "source": "MODEL",
                        "status": "DONE",
                        "tool_call_id": cid,
                        "content": "Command exited with code 1\nFAIL\n",
                    }
                    bad_tp = _tamper_file(tp, mode, [res_row])
                    sess_fb = {
                        "conversationId": "ad1-fb",
                        "revision": 1,
                        "claimedSteps": [20],
                        "settledCalls": {ek: {"rev": 1, "seq": 1, "ok": True, "key": "unit", "step": 25, "txPos": pos0}},
                        "outcomeLog": [{"rev": 1, "seq": 1, "ok": True, "ckey": "", "step": 20, "ekey": ek}],
                    }
                    ctx, open_hits = _track_all_opens(_watch_set(bad_tp, tp))
                    with ctx:
                        cls_res = results._classify_later_check_failures(
                            sess_fb, {"deliveryTestGate": True, "requiredChecks": [cmd]}, transcript_path=bad_tp, step=20, check_key="unit"
                        )
                        conf_res = results.lookup_conflict_target(
                            sess_fb,
                            step=25,
                            check_key="unit",
                            member_keys=[],
                            label=cmd,
                            event_key=fingerprint("other-cid"),
                            has_call_id=False,
                            transcript_path=bad_tp,
                            allow_legacy_fallback=True,
                        )
                        plain_res = results.lookup_plain_by_step(
                            sess_fb,
                            step=25,
                            event_key=fingerprint("other-cid"),
                            has_call_id=False,
                            transcript_path=bad_tp,
                        )
                    self.assertEqual(open_hits, [], f"results fallback {fname}/{mode} 不得打开不可信日志: {open_hits}")
                    self.assertIsNone(cls_res)
                    self.assertIsNone(plain_res)
                    # lookup_conflict_target 在 step=25 命中了内存中已有 settledCalls，但不应读盘；
                    # 对不存在内存 step 命中的 step=26，返回 None 且零打开
                    sess_fb_miss = {"conversationId": "ad1-fb2", "revision": 1, "claimedSteps": [], "settledCalls": {ek: {"rev": 1, "seq": 1, "ok": True, "key": "unit", "step": 20, "txPos": pos0}}}
                    ctx2, open_hits2 = _track_all_opens(_watch_set(bad_tp, tp))
                    with ctx2:
                        conf_miss = results.lookup_conflict_target(
                            sess_fb_miss,
                            step=25,
                            check_key="unit",
                            member_keys=[],
                            label=cmd,
                            event_key=fingerprint("other-cid"),
                            has_call_id=False,
                            transcript_path=bad_tp,
                            allow_legacy_fallback=True,
                        )
                    self.assertEqual(open_hits2, [], f"lookup_conflict_target {fname}/{mode} 不得打开不可信日志: {open_hits2}")
                    self.assertIsNone(conf_miss)
                    self.assertIsNotNone(conf_res)

            # 1D. 匿名 PreToolUse：非官方名与 symlink 绝不得打开、不得认领伪造 callId
            for mode in ("symlink_rejected", "unofficial_name"):
                with self.subTest(phase="anon_pre", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"ad1-pre-{fname.replace('.', '-')}-{mode}"
                    save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                    target_tp = _tamper_file(tp, mode, [forged_planner_pre])
                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx:
                        process_hook_event(
                            {
                                "hookEventName": "PreToolUse",
                                "conversationId": conv_id,
                                "workspacePaths": [str(repo)],
                                "transcriptPath": str(target_tp),
                                "stepIdx": 30,
                                "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                            },
                            data_dir=data_dir,
                        )
                    self.assertEqual(open_hits, [], f"匿名 PreToolUse {fname}/{mode} 不得打开不可信日志: {open_hits}")
                    s_pre = load_session(conv_id, data_dir=data_dir)
                    self.assertNotIn(fingerprint("forged-pre-cid"), s_pre.get("calls") or {})

            # 1E. 健康对照：合法官方日志中匿名 PreToolUse 正常还原规划 callId；合法 PostToolUse 正常通过
            with self.subTest(phase="healthy_control", fname=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"ad1-ok-{fname.replace('.', '-')}"
                save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(
                    tp,
                    [
                        {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                        {
                            "step_index": 30,
                            "type": "PLANNER_RESPONSE",
                            "source": "MODEL",
                            "tool_calls": [{"id": "real-pre-cid", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}],
                        },
                    ],
                )
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 30,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                s_ok = load_session(conv_id, data_dir=data_dir)
                self.assertIn(fingerprint("real-pre-cid"), s_ok.get("calls") or {})

    def test_ad2_stop_brakes_and_worker_detection_reject_untrusted_before_open(self) -> None:
        """HIGH：Stop brakes 与 worker detection 须在打开前拒绝非官方名、symlink 及锚定后的替换/缩小，绝不绕过门禁。"""
        cmd = "pytest -q"
        fake_429 = {
            "step_index": 40,
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "content": "Error: 429 RESOURCE_EXHAUSTED quota exceeded",
        }
        fake_goal = {
            "step_index": 41,
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": "/goal keep going",
        }
        fake_worker_head = {
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "content": "worker step",
        }

        for fname in OFFICIAL_NAMES:
            # 2A. 直调 inspect_stop_brakes / detect_subagent_or_swarm_worker：symlink 与非官方名零打开
            for mode in ("symlink_rejected", "unofficial_name"):
                with self.subTest(phase="direct_untrusted", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    tp = base / fname
                    _append_rows(tp, [fake_worker_head])
                    target_tp = _tamper_file(tp, mode, [fake_429, fake_goal])
                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx:
                        brakes = transcript_tail.inspect_stop_brakes(target_tp)
                        is_worker = transcript_tail.detect_subagent_or_swarm_worker({"transcriptPath": str(target_tp)})
                    self.assertEqual(open_hits, [], f"直调 {fname}/{mode} 不得打开不可信文件: {open_hits}")
                    self.assertEqual(
                        brakes,
                        {"rateLimited": False, "nativeGoalActive": False, "nativeSwarmActive": False, "compactDetected": False},
                    )
                    self.assertFalse(is_worker)

            # 2B. 端到端 Stop：symlink / unofficial_name / anchored replaced_inode / anchored shrunk_file 绝不得绕过交付门禁
            for mode in ("symlink_rejected", "unofficial_name", "replaced_inode", "shrunk_file"):
                with self.subTest(phase="stop_gate", fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"ad2-stp-{fname.replace('.', '-')}-{mode}"
                    save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _append_rows(
                        tp,
                        [
                            {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                            *(
                                [{"step_index": 1, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "s" * 4096}]
                                if mode == "shrunk_file"
                                else []
                            ),
                        ],
                    )
                    process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"}, data_dir=data_dir)
                    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                    # 建立真实启动 txPos 锚点（PENDING/RUNNING 待对账项）
                    call = {"id": "ad2-chk", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                    process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": call}, data_dir=data_dir)
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "status": "RUNNING", "toolCall": call}, data_dir=data_dir)

                    target_tp = _tamper_file(tp, mode, [fake_429, fake_goal])
                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx:
                        stop_res = process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(target_tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                    self.assertEqual(open_hits, [], f"Stop {fname}/{mode} 不得打开不可信文件: {open_hits}")
                    self.assertEqual(
                        stop_res.get("decision"),
                        "continue",
                        f"Stop {fname}/{mode} 绝不得因不可信 429/goal/worker 绕过门禁: {stop_res}",
                    )

            # 2C. 原生健康正例对照（含 >256KiB 合法大日志）：真实 429 与真实 worker 标记仍正常识别
            with self.subTest(phase="healthy_controls", fname=fname), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                # 合法大日志（>256KiB）中的真实 429 仍触发限流刹车
                tp_big = base / fname
                _append_rows(tp_big, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                _append_rows(tp_big, _pad_rows(20, start_step=1, ch="h"))
                _append_rows(tp_big, [fake_429])
                self.assertGreater(tp_big.stat().st_size, transcript_tail.TAIL_READ_BYTES)
                self.assertTrue(transcript_tail.inspect_stop_brakes(tp_big)["rateLimited"])
                self.assertFalse(transcript_tail.detect_subagent_or_swarm_worker({"transcriptPath": str(tp_big)}))

                # 合法官方名子代理日志（无 USER_INPUT）正常识别为 worker=True
                sub_dir = base / "sub"
                tp_sub = sub_dir / fname
                _append_rows(tp_sub, [fake_worker_head])
                self.assertTrue(transcript_tail.detect_subagent_or_swarm_worker({"transcriptPath": str(tp_sub)}))

    def test_ad3_evidence_gaps_consistent_bounds_and_non_washable_preserved(self) -> None:
        """MEDIUM：12/32/33（含 log_truncated）边界下，merge/sanitize/save/load/summary 全链路有界 <=32 且保留不可洗缺口。"""
        # 3A. 12 条普通缺口 + transcript_replaced（共 13 条）：经 sanitize / save / load / summary 绝不得切片 [:12] 丢弃
        with self.subTest(case="boundary_12_plus_replaced"), tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            gaps_13 = [f"gap_{i}" for i in range(12)] + ["transcript_replaced"]
            rec = _make_receipt(
                event_key="ev-ad3-13",
                status="unknown",
                log_truncated=False,
                evidence_gaps=gaps_13,
            )
            self.assertEqual(len(rec["evidenceGaps"]), 13)
            self.assertIn("transcript_replaced", rec["evidenceGaps"])

            san = execution_receipt.sanitize_execution_receipts([rec])[0]
            self.assertEqual(len(san["evidenceGaps"]), 13, f"sanitize 不得硬编码 [:12] 截断: {san['evidenceGaps']}")
            self.assertIn("transcript_replaced", san["evidenceGaps"])
            self.assertTrue(san["queryOnly"])
            self.assertFalse(san["reusable"])

            sess = {
                "conversationId": "conv-ad3-13",
                "revision": 1,
                "planId": "plan-ad-1",
                "executionReceipts": [rec],
            }
            save_session(sess, data_dir=data_dir)
            loaded = load_session("conv-ad3-13", data_dir=data_dir)
            l_rec = loaded["executionReceipts"][0]
            self.assertEqual(len(l_rec["evidenceGaps"]), 13)
            self.assertIn("transcript_replaced", l_rec["evidenceGaps"])
            self.assertTrue(l_rec["queryOnly"])
            summary = build_receipt_summary(loaded)
            self.assertEqual(summary["queryOnlyCount"], 1)
            self.assertFalse(summary["deliveryPassed"])

        # 3B. 32 条普通缺口 + log_truncated=True：build 不得越界至 33，且须保留 log_truncated
        with self.subTest(case="boundary_32_plus_log_truncated"):
            gaps_32 = [f"gap_{i}" for i in range(32)]
            rec = _make_receipt(
                event_key="ev-ad3-32",
                status="unknown",
                log_truncated=True,
                evidence_gaps=gaps_32,
            )
            self.assertLessEqual(
                len(rec["evidenceGaps"]),
                32,
                f"build_execution_receipt 不得越界至 {len(rec['evidenceGaps'])} 条: {rec['evidenceGaps']}",
            )
            self.assertIn("log_truncated", rec["evidenceGaps"])
            self.assertTrue(rec["logTruncated"])
            self.assertFalse(rec["testCasesComplete"])
            self.assertTrue(rec["queryOnly"])
            self.assertFalse(rec["reusable"])

        # 3C. 33 条普通缺口 + transcript_replaced + log_truncated=True：全链路（merge/conflict/sanitize/save/load/summary）严格 <=32 且不可洗缺口存活
        with self.subTest(case="boundary_33_full_pipeline"), tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            gaps_33 = [f"old_{i}" for i in range(33)] + ["transcript_replaced"]
            r_old = _make_receipt(
                event_key="ev-ad3-33",
                status="unknown",
                log_truncated=True,
                evidence_gaps=gaps_33,
            )
            r_new = _make_receipt(
                event_key="ev-ad3-33",
                status="unknown",
                conflict=True,
                log_truncated=True,
                evidence_gaps=[f"new_{i}" for i in range(15)] + ["symlink_rejected"],
            )
            sess_m: dict = {"conversationId": "conv-ad3-33", "revision": 1, "planId": "plan-ad-1"}
            execution_receipt.record_execution_receipt_idempotent(sess_m, r_old)
            execution_receipt.record_execution_receipt_idempotent(sess_m, r_new)
            merged_gaps = sess_m["executionReceipts"][0]["evidenceGaps"]
            self.assertLessEqual(len(merged_gaps), 32)
            for must_have in ("log_truncated", "transcript_replaced", "symlink_rejected"):
                self.assertIn(must_have, merged_gaps)

            save_session(sess_m, data_dir=data_dir)
            loaded = load_session("conv-ad3-33", data_dir=data_dir)
            l_gaps = loaded["executionReceipts"][0]["evidenceGaps"]
            self.assertLessEqual(len(l_gaps), 32)
            for must_have in ("log_truncated", "transcript_replaced", "symlink_rejected"):
                self.assertIn(must_have, l_gaps)
            self.assertTrue(loaded["executionReceipts"][0]["queryOnly"])
            self.assertFalse(loaded["executionReceipts"][0]["reusable"])
            summary = build_receipt_summary(loaded)
            self.assertEqual(summary["queryOnlyCount"], 1)
            self.assertFalse(summary["deliveryPassed"])

        # 3D. 绕过 build 直接喂入 >32 且含不可洗缺口及 logTruncated=True 的旧/外部样本给 sanitize
        with self.subTest(case="sanitize_raw_over_limit"):
            raw = _make_receipt(event_key="ev-ad3-raw", status="unknown", log_truncated=True, evidence_gaps=[])
            raw["evidenceGaps"] = [f"raw_{i}" for i in range(33)] + ["transcript_replaced"]
            raw["logTruncated"] = True
            raw["testCasesComplete"] = True
            san = execution_receipt.sanitize_execution_receipts([raw])[0]
            self.assertLessEqual(len(san["evidenceGaps"]), 32)
            self.assertIn("log_truncated", san["evidenceGaps"])
            self.assertIn("transcript_replaced", san["evidenceGaps"])
            self.assertFalse(san["testCasesComplete"])
            self.assertTrue(san["queryOnly"])

        # 3E. 健康对照：干净完整 passed/0 全链路保持 evidenceGaps=[]、queryOnly=False、reusable=True
        with self.subTest(case="healthy_clean_pass"), tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            clean = _make_receipt(
                event_key="ev-ad3-ok",
                status="passed",
                exit_code=0,
                test_cases=["test_a (T)"],
                test_cases_complete=True,
                skipped_count=0,
                log_digest="2" * 64,
                log_truncated=False,
                evidence_gaps=[],
            )
            sess_ok = {"conversationId": "conv-ad3-ok", "revision": 1, "planId": "plan-ad-1"}
            execution_receipt.record_execution_receipt_idempotent(sess_ok, clean)
            save_session(sess_ok, data_dir=data_dir)
            loaded = load_session("conv-ad3-ok", data_dir=data_dir)
            l_rec = loaded["executionReceipts"][0]
            self.assertEqual(l_rec["evidenceGaps"], [])
            self.assertFalse(l_rec["logTruncated"])
            self.assertTrue(l_rec["testCasesComplete"])
            self.assertFalse(l_rec["queryOnly"])
            self.assertTrue(l_rec["reusable"])
            summary = build_receipt_summary(loaded)
            self.assertEqual(summary["queryOnlyCount"], 0)


if __name__ == "__main__":
    unittest.main()
