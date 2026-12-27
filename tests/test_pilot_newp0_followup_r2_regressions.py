"""AGY Pilot 新 P0 补完 R2 永久回归测试：>1MiB 大日志逐项 txPos 完整性核验与反例对照。

覆盖风险与边界：
1. _reconcile_plain_queue：>1.2MiB 官方大日志（transcript.jsonl / transcript_full.jsonl）携带有效启动 txPos
   且延迟失败终态落在末尾 1MiB 被覆盖尾窗内（window_start <= prev_offset）时，必须正常结算失败并更新计数器。
2. _reconcile_settled_conflicts：>1.2MiB 官方大日志携带有效启动 txPos 且延迟矛盾终态（exitCode=1 改判 /
   CANCELED 撤销）落在末尾 1MiB 被覆盖尾窗内时，必须正常撤销/改判旧 passed 结论。
3. 严守 fail-closed 反例对照：替换 inode、文件缩小、真实未覆盖窗口缺口（window_start > prev_offset）、
   缺失启动 offset（prev_offset is None 且 >1MiB）、非官方文件名与 symlink，均必须拒收。
4. 相邻边界与持久化：>256KiB 且 <=1MiB 的检查队列兜底尾读（FALLBACK_TAIL_READ_BYTES），以及
   pendingPlainOutcomes / settledCalls 的 txPos 跨磁盘 save_session/load_session 往返保真。
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import load_session, save_session

ONE_MIB = 1024 * 1024


def _init_git_repo(repo_dir: Path) -> None:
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
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _write_large_transcript(path: Path, *, target_bytes: int = 1200 * 1024) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[str] = [
        json.dumps(
            {
                "step_index": 0,
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": "<USER_REQUEST>开始 R2 大日志测试</USER_REQUEST>",
            },
            ensure_ascii=False,
        )
    ]
    chunk = "x" * 16384
    written = len(rows[0].encode("utf-8")) + 1
    step = 1
    while written < target_bytes:
        line = json.dumps(
            {
                "step_index": step,
                "type": "GENERIC",
                "source": "MODEL",
                "status": "DONE",
                "content": chunk,
            }
        )
        rows.append(line)
        written += len(line.encode("utf-8")) + 1
        step += 1
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def _append_padding(path: Path, extra_bytes: int, start_step: int = 500) -> None:
    chunk = "y" * 16384
    written = 0
    step = start_step
    with path.open("a", encoding="utf-8") as fh:
        while written < extra_bytes:
            line = json.dumps(
                {
                    "step_index": step,
                    "type": "GENERIC",
                    "source": "MODEL",
                    "status": "DONE",
                    "content": chunk,
                }
            ) + "\n"
            fh.write(line)
            written += len(line.encode("utf-8"))
            step += 1


def _approve_and_edit(data_dir: Path, conv_id: str, repo: Path, tp: Path) -> None:
    process_hook_event(
        {
            "hookEventName": "PreInvocation",
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "transcriptPath": str(tp),
            "lastUserInput": "同意，按计划执行",
        },
        data_dir=data_dir,
    )
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    process_hook_event(
        {
            "hookEventName": "PostToolUse",
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "transcriptPath": str(tp),
            "stepIdx": 900,
            "toolCall": {
                "id": "edit-r2-1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


class FollowupR2LargeLogTxPosTests(unittest.TestCase):
    def test_r2_large_log_plain_queue_delayed_failure_reconciles_with_launch_txpos(self) -> None:
        """双官方大日志（>1.2MiB）带可信启动 txPos 且延迟失败在尾窗内时，普通队列必须结算失败。"""
        cmd = "python3 -c \"print('plain-r2')\""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            with self.subTest(filename=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"r2-plain-{fname.replace('.', '-')}"
                save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _write_large_transcript(tp, target_bytes=1200 * 1024)
                self.assertGreater(tp.stat().st_size, ONE_MIB)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 910,
                        "toolCall": {"id": "p-r2-async", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 910,
                        "status": "RUNNING",
                        "toolCall": {"id": "p-r2-async", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )

                s_pend = load_session(conv_id, data_dir=data_dir)
                p_queue = s_pend.get("pendingPlainOutcomes") or []
                self.assertEqual(len(p_queue), 1)
                self.assertIsInstance(p_queue[0].get("txPos"), dict, "pendingPlainOutcomes 必须持久化启动 txPos")
                self.assertGreater(int(p_queue[0]["txPos"].get("offset") or 0), ONE_MIB)

                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            {
                                "step_index": 910,
                                "type": "GENERIC",
                                "source": "MODEL",
                                "status": "DONE",
                                "tool_call_id": "p-r2-async",
                                "content": "boom\nCommand exited with code 1",
                            }
                        )
                        + "\n"
                    )

                process_hook_event(
                    {
                        "hookEventName": "Stop",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "fullyIdle": True,
                    },
                    data_dir=data_dir,
                )
                s_after = load_session(conv_id, data_dir=data_dir)
                self.assertEqual(s_after.get("pendingPlainOutcomes") or [], [], f"{fname}: 尾窗内延迟失败应完成对账出队")
                self.assertEqual(s_after["consecutiveCmdFailures"], 1, f"{fname}: 延迟失败必须计入 consecutiveCmdFailures")

    def test_r2_large_log_settled_conflict_revokes_or_overrides_with_launch_txpos(self) -> None:
        """双官方大日志（>1.2MiB）带可信启动 txPos 且延迟失败/取消在尾窗内时，必须撤销/改判旧 passed。"""
        check_cmd = "pytest -q"
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for conflict_kind in ("late_fail", "late_cancel"):
                with self.subTest(filename=fname, conflict_kind=conflict_kind), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"r2-sc-{fname.replace('.', '-')}-{conflict_kind}"
                    save_config(
                        {"deliveryTestGate": True, "requiredChecks": [check_cmd], "maxRetries": 5, "circuitBreakerThreshold": 5},
                        data_dir=data_dir,
                    )
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _write_large_transcript(tp, target_bytes=1200 * 1024)
                    self.assertGreater(tp.stat().st_size, ONE_MIB)
                    _approve_and_edit(data_dir, conv_id, repo, tp)

                    process_hook_event(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 920,
                            "toolCall": {"id": "sc-r2-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    process_hook_event(
                        {
                            "hookEventName": "PostToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 920,
                            "exitCode": 0,
                            "output": "1 passed in 0.01s\n",
                            "toolCall": {"id": "sc-r2-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )

                    s_settled = load_session(conv_id, data_dir=data_dir)
                    self.assertEqual(next(iter(s_settled["checks"].values()))["status"], "passed")
                    sc_map = s_settled.get("settledCalls") or {}
                    self.assertEqual(len(sc_map), 1)
                    sc_entry = next(iter(sc_map.values()))
                    self.assertIsInstance(sc_entry.get("txPos"), dict, "settledCalls 必须持久化启动 txPos")

                    row = (
                        {
                            "step_index": 920,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "sc-r2-1",
                            "content": "FAILED\nCommand exited with code 1",
                        }
                        if conflict_kind == "late_fail"
                        else {
                            "step_index": 920,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "CANCELED",
                            "tool_call_id": "sc-r2-1",
                            "content": "Step was canceled",
                        }
                    )
                    with tp.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(row) + "\n")

                    process_hook_event(
                        {
                            "hookEventName": "Stop",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "fullyIdle": True,
                        },
                        data_dir=data_dir,
                    )
                    s_after = load_session(conv_id, data_dir=data_dir)
                    checks_after = s_after.get("checks") or {}
                    chk_status = next(iter(checks_after.values()))["status"] if checks_after else "revoked"
                    if conflict_kind == "late_fail":
                        self.assertEqual(chk_status, "failed", f"{fname}: 尾窗内延迟失败必须改判 passed -> failed")
                        self.assertGreaterEqual(s_after["consecutiveCmdFailures"], 1)
                    else:
                        self.assertNotEqual(chk_status, "passed", f"{fname}: 尾窗内延迟取消必须撤销 passed")

    def test_r2_large_log_rejects_replaced_shrunk_gap_missing_offset_unofficial_and_symlink(self) -> None:
        """反例对照：替换 inode、文件缩小、真实未覆盖缺口、缺失 offset、非官方名与 symlink 均必须拒收。"""
        check_cmd = "pytest -q"
        plain_cmd = "python3 -c \"print('plain-adv')\""
        for mode in ("replaced_inode", "shrunk_size", "uncovered_gap", "missing_offset", "unofficial_name", "symlink_rejected"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"r2-adv-{mode}"
                save_config(
                    {"deliveryTestGate": True, "requiredChecks": [check_cmd], "maxRetries": 5, "circuitBreakerThreshold": 5},
                    data_dir=data_dir,
                )
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_large_transcript(tp, target_bytes=1200 * 1024)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                # 已结算 passed 检查项
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 930,
                        "toolCall": {"id": "sc-adv-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 930,
                        "exitCode": 0,
                        "output": "1 passed\n",
                        "toolCall": {"id": "sc-adv-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                # 在途普通命令
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 931,
                        "toolCall": {"id": "pl-adv-1", "name": "run_command", "args": {"CommandLine": plain_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 931,
                        "status": "RUNNING",
                        "toolCall": {"id": "pl-adv-1", "name": "run_command", "args": {"CommandLine": plain_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )

                tail_rows = (
                    json.dumps(
                        {
                            "step_index": 930,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "sc-adv-1",
                            "content": "FAILED\nCommand exited with code 1",
                        }
                    )
                    + "\n"
                    + json.dumps(
                        {
                            "step_index": 931,
                            "type": "GENERIC",
                            "source": "MODEL",
                            "status": "DONE",
                            "tool_call_id": "pl-adv-1",
                            "content": "FAIL\nCommand exited with code 1",
                        }
                    )
                    + "\n"
                )
                stop_tp = tp
                if mode == "replaced_inode":
                    old = tp.read_bytes()
                    rep = tp.with_name("tmp_rep.jsonl")
                    rep.write_bytes(old + tail_rows.encode("utf-8"))
                    os.replace(rep, tp)
                elif mode == "shrunk_size":
                    _write_large_transcript(tp, target_bytes=1050 * 1024)
                    with tp.open("a", encoding="utf-8") as fh:
                        fh.write(tail_rows)
                elif mode == "uncovered_gap":
                    _append_padding(tp, extra_bytes=1200 * 1024, start_step=940)
                    with tp.open("a", encoding="utf-8") as fh:
                        fh.write(tail_rows)
                elif mode == "missing_offset":
                    sess = load_session(conv_id, data_dir=data_dir)
                    for item in sess.get("pendingPlainOutcomes") or []:
                        item.pop("txPos", None)
                    for item in (sess.get("settledCalls") or {}).values():
                        item.pop("txPos", None)
                    save_session(sess, data_dir=data_dir)
                    with tp.open("a", encoding="utf-8") as fh:
                        fh.write(tail_rows)
                elif mode == "unofficial_name":
                    stop_tp = tp.with_name("fake_r2.jsonl")
                    stop_tp.write_text(tp.read_text(encoding="utf-8") + tail_rows, encoding="utf-8")
                elif mode == "symlink_rejected":
                    evil = tp.with_name("evil_r2.jsonl")
                    evil.write_text(tp.read_text(encoding="utf-8") + tail_rows, encoding="utf-8")
                    tp.unlink()
                    os.symlink(evil, tp)

                process_hook_event(
                    {
                        "hookEventName": "Stop",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(stop_tp),
                        "fullyIdle": True,
                    },
                    data_dir=data_dir,
                )
                s_after = load_session(conv_id, data_dir=data_dir)
                self.assertEqual(
                    len(s_after.get("pendingPlainOutcomes") or []),
                    1,
                    f"{mode}: 不可信大日志不得结算普通命令待对账队列",
                )
                self.assertEqual(
                    s_after["consecutiveCmdFailures"],
                    0,
                    f"{mode}: 不可信大日志不得增加失败计数",
                )
                self.assertEqual(
                    next(iter(s_after["checks"].values()))["status"],
                    "passed",
                    f"{mode}: 不可信大日志不得改判既有 passed 结论",
                )

    def test_r2_txpos_persists_across_reload_and_sanitizes_invalid_fields(self) -> None:
        """pendingPlainOutcomes 与 settledCalls 的 txPos 须在磁盘重载后完整保留并净化非法值。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            conv_id = "r2-txpos-persist"
            sess = load_session(conv_id, data_dir=data_dir)
            sess["pendingPlainOutcomes"] = [
                {
                    "seq": 1,
                    "rev": 1,
                    "label": "echo hi",
                    "dirty": False,
                    "step": 12,
                    "callId": "pl-persist",
                    "txPos": {"fileDev": 100, "fileIno": 200, "fileSize": 1300000, "offset": 1299000, "bogus": "x"},
                }
            ]
            sess["settledCalls"] = {
                "ek-persist": {
                    "rev": 1,
                    "seq": 2,
                    "ok": True,
                    "key": "pytest",
                    "label": "pytest -q",
                    "members": [],
                    "step": 15,
                    "txPos": {"fileDev": 100, "fileIno": 201, "fileSize": 1400000, "offset": 1399000, "bad": -1},
                }
            }
            save_session(sess, data_dir=data_dir)
            reloaded = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(
                reloaded["pendingPlainOutcomes"][0].get("txPos"),
                {"fileDev": 100, "fileIno": 200, "fileSize": 1300000, "offset": 1299000},
            )
            self.assertEqual(
                reloaded["settledCalls"]["ek-persist"].get("txPos"),
                {"fileDev": 100, "fileIno": 201, "fileSize": 1400000, "offset": 1399000},
            )

    def test_r2_large_log_with_explicit_txpos_must_not_bail_out_at_entry(self) -> None:
        """即便会话已携带合法启动 txPos，冻结 7fcea50ce197 仍不得在入口无 prev_offset 处一刀切拒收 >1.2MiB 官方大日志。"""
        check_cmd = "pytest -q"
        plain_cmd = "python3 -c \"print('plain-explicit')\""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            with self.subTest(filename=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"r2-exp-{fname.replace('.', '-')}"
                save_config(
                    {"deliveryTestGate": True, "requiredChecks": [check_cmd], "maxRetries": 5, "circuitBreakerThreshold": 5},
                    data_dir=data_dir,
                )
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _write_large_transcript(tp, target_bytes=1200 * 1024)
                _approve_and_edit(data_dir, conv_id, repo, tp)
                st = os.lstat(tp)
                launch_pos = {"fileDev": st.st_dev, "fileIno": st.st_ino, "fileSize": st.st_size, "offset": st.st_size}

                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 950,
                        "toolCall": {"id": "sc-exp-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 950,
                        "exitCode": 0,
                        "output": "1 passed\n",
                        "toolCall": {"id": "sc-exp-1", "name": "run_command", "args": {"CommandLine": check_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 951,
                        "toolCall": {"id": "pl-exp-1", "name": "run_command", "args": {"CommandLine": plain_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 951,
                        "status": "RUNNING",
                        "toolCall": {"id": "pl-exp-1", "name": "run_command", "args": {"CommandLine": plain_cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                # 通过内部 direct 函数模拟“旧代码已存 txPos 但 _reconcile_* 入口仍无 prev_offset”
                sess = load_session(conv_id, data_dir=data_dir)
                for item in sess.get("pendingPlainOutcomes") or []:
                    item["txPos"] = dict(launch_pos)
                for item in (sess.get("settledCalls") or {}).values():
                    item["txPos"] = dict(launch_pos)
                with tp.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            {
                                "step_index": 950,
                                "type": "GENERIC",
                                "source": "MODEL",
                                "status": "DONE",
                                "tool_call_id": "sc-exp-1",
                                "content": "FAILED\nCommand exited with code 1",
                            }
                        )
                        + "\n"
                        + json.dumps(
                            {
                                "step_index": 951,
                                "type": "GENERIC",
                                "source": "MODEL",
                                "status": "DONE",
                                "tool_call_id": "pl-exp-1",
                                "content": "FAIL\nCommand exited with code 1",
                            }
                        )
                        + "\n"
                    )
                from hooks import results as _hr  # noqa: PLC0415

                changed = _hr.reconcile_pending(sess, {"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, tp)
                self.assertTrue(changed, f"{fname}: 携带合法 txPos 的 >1.2MiB 大日志必须完成延迟对账")
                self.assertEqual(sess.get("pendingPlainOutcomes") or [], [], f"{fname}: 普通队列应完成失败出队")
                self.assertEqual(next(iter(sess["checks"].values()))["status"], "failed", f"{fname}: 已结算 passed 应改判 failed")
                self.assertGreaterEqual(sess["consecutiveCmdFailures"], 1)


if __name__ == "__main__":
    unittest.main()
