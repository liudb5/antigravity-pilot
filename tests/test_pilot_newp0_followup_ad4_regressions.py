"""AGY Pilot 新 P0 补完 AD4 永久回归测试：非 run_command 工具（edit_file）PostToolUse 日志溯源与零打开守卫。

覆盖 AD3 探针暴露的 hooks/engine.py:4406 窄条件回归：
1. 可信双官方名主会话日志（含 USER_INPUT/USER_EXPLICIT 首行）：
   - 宿主省略 PostToolUse.error 但日志落盘 step_index=7 ERROR / "User rejected permission for edit_file" 时，
     不得被 detect_subagent_or_swarm_worker 误判为子代理跳过；
   - results.outcome_with_step 必须真实消费该拒绝错误（返回 ('User rejected permission for edit_file', None, 'failed', 7)）；
   - 熔断器保持锁定（circuitBreakerTripped=True）且不记脏源码（editedSourceFiles=[]）；
   - 健康正例对照：无拒绝错误的正常 edit_file 可正常解锁/记录编辑。
2. 不可信来源（unofficial_name / symlink_rejected / replaced_inode / shrunk_file / uncovered_gap_over_1mb）：
   - 同时插桩 builtins.open、io.open、pathlib.Path.open 验证对目标不可信文件零打开；
   - 有可用会话锚点（如前期 run_command 启动记录的 txPos）与无锚点超窗缺口场景均严格拦截，绝不采信伪造拒绝或伪造 worker 标记。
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

from hooks import engine, results
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import load_session, save_session

OFFICIAL_NAMES = ("transcript.jsonl", "transcript_full.jsonl")
BAD_MODES = (
    "replaced_inode",
    "shrunk_file",
    "symlink_rejected",
    "unofficial_name",
    "uncovered_gap_over_1mb",
)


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
    tail_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in extra_rows).encode("utf-8")
    if mode == "replaced_inode":
        old_b = tp.read_bytes()
        tmp_f = tp.with_name(f"tmp_ad4_{tp.name}")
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
        evil = tp.with_name(f"evil_ad4_{tp.name}")
        evil.write_bytes(tp.read_bytes() + tail_bytes)
        tp.unlink()
        os.symlink(evil, tp)
        return tp
    if mode == "unofficial_name":
        fake = tp.with_name("fake_ad4_log.jsonl")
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


class FollowupAD4NonCommandOutcomeRegressionTests(unittest.TestCase):
    def test_ad4_non_command_edit_file_refusal_trusted_and_healthy_control(self) -> None:
        """双官方名可信主会话日志下，无 payload.error 的 edit_file 拒绝须被真实消费且不解锁熔断、不记脏源码。"""
        refusal_row = {
            "step_index": 7,
            "type": "GENERIC",
            "status": "ERROR",
            "content": "User rejected permission for edit_file",
        }
        for fname in OFFICIAL_NAMES:
            with self.subTest(case="trusted_refusal", fname=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                save_config({"circuitBreakerMode": "force_ask"}, data_dir=data_dir)
                conv_id = f"ad4-ref-{fname.replace('.', '-')}"
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(
                    tp,
                    [
                        {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                        refusal_row,
                    ],
                )
                sess = load_session(conv_id, data_dir=data_dir)
                sess["circuitBreakerTripped"] = True
                sess["breakerAskTriggered"] = True
                sess["breakerPrompted"] = True
                save_session(sess, data_dir=data_dir)

                seen_worker: list[bool] = []
                seen_outcome: list[tuple] = []
                orig_worker = engine.detect_subagent_or_swarm_worker
                orig_outcome = results.outcome_with_step

                def spy_worker(*a, **kw):
                    r = orig_worker(*a, **kw)
                    seen_worker.append(r)
                    return r

                def spy_outcome(*a, **kw):
                    r = orig_outcome(*a, **kw)
                    seen_outcome.append(r)
                    return r

                call = {"id": "call-ad4-rej", "name": "edit_file", "args": {"Path": "/repo/x.py"}}
                process_hook_event(
                    {"hookEventName": "PreToolUse", "conversationId": conv_id, "toolCall": call},
                    data_dir=data_dir,
                )
                with mock.patch.object(engine, "detect_subagent_or_swarm_worker", side_effect=spy_worker), mock.patch.object(
                    results, "outcome_with_step", side_effect=spy_outcome
                ):
                    process_hook_event(
                        {
                            "hookEventName": "PostToolUse",
                            "conversationId": conv_id,
                            "transcriptPath": str(tp),
                            "stepIdx": 7,
                            "toolCall": call,
                        },
                        data_dir=data_dir,
                    )
                self.assertEqual(seen_worker, [False], f"{fname}: 主会话绝不得被误判为子代理")
                self.assertEqual(
                    seen_outcome,
                    [("User rejected permission for edit_file", None, "failed", 7)],
                    f"{fname}: 必须真实消费 transcript 中的 edit_file 拒绝错误",
                )
                still = load_session(conv_id, data_dir=data_dir)
                self.assertTrue(still["circuitBreakerTripped"], f"{fname}: 被拒绝的 edit_file 不得解锁熔断器")
                self.assertEqual(still["editedSourceFiles"], [], f"{fname}: 被拒绝的 edit_file 不得记脏源码")

            # 健康正例对照：可信官方日志下无拒绝错误的合法 edit_file 正常记录脏源码并解除熔断
            with self.subTest(case="healthy_edit", fname=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                save_config({"circuitBreakerMode": "force_ask"}, data_dir=data_dir)
                conv_id = f"ad4-ok-{fname.replace('.', '-')}"
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(
                    tp,
                    [
                        {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"},
                        {"step_index": 8, "type": "GENERIC", "status": "DONE", "content": "applied edit"},
                    ],
                )
                sess = load_session(conv_id, data_dir=data_dir)
                sess["circuitBreakerTripped"] = True
                save_session(sess, data_dir=data_dir)
                call_ok = {"id": "call-ad4-ok", "name": "edit_file", "args": {"Path": "/repo/x.py"}}
                process_hook_event(
                    {"hookEventName": "PreToolUse", "conversationId": conv_id, "toolCall": call_ok},
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "transcriptPath": str(tp),
                        "stepIdx": 8,
                        "exitCode": 0,
                        "toolCall": call_ok,
                    },
                    data_dir=data_dir,
                )
                after = load_session(conv_id, data_dir=data_dir)
                self.assertFalse(after["circuitBreakerTripped"], f"{fname}: 正常完成的 edit_file 应正常解除熔断")
                self.assertIn("/repo/x.py", after["editedSourceFiles"])

    def test_ad4_non_command_edit_file_untrusted_logs_never_open(self) -> None:
        """双官方名 x 5 类不可信来源（有锚点及无锚点）下，edit_file PostToolUse 均须零打开（三路检测）。"""
        forged_refusal = {
            "step_index": 7,
            "type": "GENERIC",
            "status": "ERROR",
            "content": "User rejected permission for edit_file",
        }
        for fname in OFFICIAL_NAMES:
            for mode in BAD_MODES:
                with self.subTest(fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    repo.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["git", "init", "-q", str(repo)], check=True)
                    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
                    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
                    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
                    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

                    conv_id = f"ad4-bad-{fname.replace('.', '-')}-{mode}"
                    save_config({"circuitBreakerMode": "force_ask", "deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=data_dir)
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
                    # 先经真实 run_command PreToolUse 建立本地 txPos 锚点，供 replaced_inode / shrunk_file / uncovered_gap_over_1mb 核验
                    process_hook_event(
                        {"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"},
                        data_dir=data_dir,
                    )
                    process_hook_event(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 5,
                            "toolCall": {"id": "anchor-cmd", "name": "run_command", "args": {"CommandLine": "pytest -q", "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    target_tp = _tamper_file(tp, mode, [forged_refusal])
                    seen_outcome: list[tuple] = []
                    orig_outcome = results.outcome_with_step

                    def spy_outcome(*a, **kw):
                        r = orig_outcome(*a, **kw)
                        seen_outcome.append(r)
                        return r

                    ctx, open_hits = _track_all_opens(_watch_set(target_tp, tp))
                    with ctx, mock.patch.object(results, "outcome_with_step", side_effect=spy_outcome):
                        process_hook_event(
                            {
                                "hookEventName": "PostToolUse",
                                "conversationId": conv_id,
                                "workspacePaths": [str(repo)],
                                "transcriptPath": str(target_tp),
                                "stepIdx": 7,
                                "toolCall": {"id": "call-ad4-bad", "name": "edit_file", "args": {"Path": str(repo / "app.py")}},
                            },
                            data_dir=data_dir,
                        )
                    self.assertEqual(open_hits, [], f"edit_file {fname}/{mode} 不得打开不可信日志: {open_hits}")
                    self.assertEqual(
                        seen_outcome,
                        [("", None, "unknown", 7)],
                        f"edit_file {fname}/{mode} 不得采信不可信日志中的伪造拒绝: {seen_outcome}",
                    )


if __name__ == "__main__":
    unittest.main()
