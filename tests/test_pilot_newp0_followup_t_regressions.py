"""AGY Pilot 新 P0 补完 T 永久回归测试：普通命令 PreToolUse 启动 txPos 持久化与 >1.2MiB 延迟结算。

覆盖真实线上缺陷与全部边界：
1. 双官方大日志（transcript.jsonl / transcript_full.jsonl，>1.2MiB）+ 真实 PreToolUse + PostToolUse（缺失 exitCode 且无 status=RUNNING）：
   - 覆盖两条普通命令预登记路径（路径 1：check_parts 命中但 open_key 为空；路径 2：普通命令直走 elif 分支）；
   - 磁盘重载验证 plainCallOrder 与 pendingPlainOutcomes 均持久化真实启动 offset/fileDev/fileIno/fileSize；
   - 延迟 DONE（exitCode=1 失败与 exitCode=0 通过）在 Stop 结算后队列清空，且失败/通过各精确计次一次。
2. 缺失 PreToolUse（且 Post 无 RUNNING/exitCode）：严禁伪造启动 txPos，>1.2MiB 大日志保持未结算。
3. 重复 PreToolUse（同 callId）：严禁覆盖/rebase 既有 plainCallOrder.txPos。
4. 替换 inode 与真实未覆盖缺口（追加 >1.2MiB 填充使 window_start > prev_offset）：均保持未结算且不改失败计数。
5. plainCallOrder.txPos 跨磁盘 save_session/load_session 往返保真并净化非法字段。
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


def _write_large_transcript(path: Path, *, target_bytes: int = 1250 * 1024) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[str] = [
        json.dumps(
            {
                "step_index": 0,
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": "<USER_REQUEST>开始 T 轮普通命令回归</USER_REQUEST>",
            },
            ensure_ascii=False,
        )
    ]
    chunk = "t" * 16384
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


def _append_padding(path: Path, extra_bytes: int, start_step: int = 1200) -> None:
    chunk = "g" * 16384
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


def _append_done(path: Path, *, step: int, call_id: str, exit_code: int) -> None:
    content = (f"ok\nCommand exited with code {exit_code}" if exit_code == 0 else f"fail\nCommand exited with code {exit_code}")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "step_index": step,
                    "type": "GENERIC",
                    "source": "MODEL",
                    "status": "DONE",
                    "tool_call_id": call_id,
                    "content": content,
                }
            )
            + "\n"
        )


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
                "id": "edit-t1",
                "name": "edit_file",
                "args": {"Path": str(repo / "app.py"), "Target": "VALUE = 1", "Replacement": "VALUE = 2"},
            },
        },
        data_dir=data_dir,
    )


class FollowupTPlainTxPosRegressionTests(unittest.TestCase):
    def test_t_both_official_large_logs_and_both_prereg_paths_reconcile_fail_and_pass_once(self) -> None:
        """双官方 >1.2MiB 日志覆盖两条普通命令预登记路径：Pre 存 txPos、无 RUNNING 的 unknown Post 继承并在 Stop 精确结算一次。"""
        # 路径 2（elif 分支）：普通非只读命令（不命中 check_parts）
        # 路径 1（check_parts 分支内 open_key 为空）：例如不匹配检查目标的 python3 -B -c 写/脚本命令
        cmds = (
            ("path_plain", "python3 -B -c \"print('t-plain-ok')\""),
            ("path_check_branch_empty_key", "python3 -B -m py_compile app.py"),
        )
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for path_tag, cmd in cmds:
                with self.subTest(filename=fname, path=path_tag), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"t-ok-{fname.replace('.', '-')}-{path_tag}"
                    save_config(
                        {"deliveryTestGate": True, "requiredChecks": ["pytest -q"], "maxRetries": 5, "circuitBreakerThreshold": 5},
                        data_dir=data_dir,
                    )
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _write_large_transcript(tp, target_bytes=1250 * 1024)
                    self.assertGreater(tp.stat().st_size, ONE_MIB)
                    _approve_and_edit(data_dir, conv_id, repo, tp)

                    # 1) 失败命令：真实 Pre -> 无 exitCode 无 RUNNING 的 unknown Post -> 重载核查 txPos -> 延迟 DONE/1 -> Stop
                    st_fail = tp.lstat()
                    process_hook_event(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 1001,
                            "toolCall": {"id": "t-fail-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    s_pre = load_session(conv_id, data_dir=data_dir)
                    p_order = s_pre.get("plainCallOrder") or {}
                    self.assertEqual(len(p_order), 1, f"{fname}/{path_tag}: PreToolUse 应登记 plainCallOrder")
                    pre_pos = next(iter(p_order.values())).get("txPos")
                    self.assertEqual(
                        pre_pos,
                        {"fileDev": st_fail.st_dev, "fileIno": st_fail.st_ino, "fileSize": st_fail.st_size, "offset": st_fail.st_size},
                        f"{fname}/{path_tag}: plainCallOrder 必须记录真实启动 txPos",
                    )

                    # 模拟宿主既无 exitCode 也无 status=RUNNING 的 unknown PostToolUse
                    process_hook_event(
                        {
                            "hookEventName": "PostToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 1001,
                            "toolCall": {"id": "t-fail-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    s_post_fail = load_session(conv_id, data_dir=data_dir)
                    pq_fail = s_post_fail.get("pendingPlainOutcomes") or []
                    self.assertEqual(len(pq_fail), 1)
                    fail_seq = pq_fail[0]["seq"]
                    self.assertEqual(pq_fail[0].get("txPos"), pre_pos, f"{fname}/{path_tag}: pendingPlainOutcomes 必须保留 Pre 启动 txPos")

                    _append_done(tp, step=1001, call_id="t-fail-1", exit_code=1)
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
                    s_after_fail = load_session(conv_id, data_dir=data_dir)
                    self.assertEqual(s_after_fail.get("pendingPlainOutcomes") or [], [])
                    self.assertEqual(s_after_fail["consecutiveCmdFailures"], 1)
                    fail_recs = [r for r in (s_after_fail.get("outcomeLog") or []) if r.get("seq") == fail_seq]
                    self.assertEqual(len(fail_recs), 1)
                    self.assertIs(fail_recs[0]["ok"], False)

                    # 二次 Stop 幂等：不得重复计次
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
                    s_fail_idem = load_session(conv_id, data_dir=data_dir)
                    self.assertEqual(s_fail_idem["consecutiveCmdFailures"], 1)
                    self.assertEqual(len([r for r in (s_fail_idem.get("outcomeLog") or []) if r.get("seq") == fail_seq]), 1)

                    # 2) 成功命令：同样走无 RUNNING 的 unknown Post -> 延迟 DONE/0 -> Stop 精确计一次并清零连续失败
                    st_pass = tp.lstat()
                    process_hook_event(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 1002,
                            "toolCall": {"id": "t-pass-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    process_hook_event(
                        {
                            "hookEventName": "PostToolUse",
                            "conversationId": conv_id,
                            "workspacePaths": [str(repo)],
                            "transcriptPath": str(tp),
                            "stepIdx": 1002,
                            "toolCall": {"id": "t-pass-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                        },
                        data_dir=data_dir,
                    )
                    s_post_pass = load_session(conv_id, data_dir=data_dir)
                    pq_pass = s_post_pass.get("pendingPlainOutcomes") or []
                    self.assertEqual(len(pq_pass), 1)
                    pass_seq = pq_pass[0]["seq"]
                    self.assertEqual(
                        pq_pass[0].get("txPos"),
                        {"fileDev": st_pass.st_dev, "fileIno": st_pass.st_ino, "fileSize": st_pass.st_size, "offset": st_pass.st_size},
                    )

                    _append_done(tp, step=1002, call_id="t-pass-1", exit_code=0)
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
                    s_after_pass = load_session(conv_id, data_dir=data_dir)
                    self.assertEqual(s_after_pass.get("pendingPlainOutcomes") or [], [])
                    self.assertEqual(s_after_pass["consecutiveCmdFailures"], 0)
                    pass_recs = [r for r in (s_after_pass.get("outcomeLog") or []) if r.get("seq") == pass_seq]
                    self.assertEqual(len(pass_recs), 1)
                    self.assertIs(pass_recs[0]["ok"], True)

    def test_t_missing_pre_never_manufactures_txpos_and_stays_unsettled_on_large_log(self) -> None:
        """缺失 PreToolUse 且 Post 无 RUNNING/exitCode 时，严禁伪造 txPos，>1.2MiB 大日志必须保持未结算。"""
        cmd = "python3 -B -c \"print('t-no-pre')\""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "t-no-pre"
            save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_large_transcript(tp, target_bytes=1250 * 1024)
            _approve_and_edit(data_dir, conv_id, repo, tp)

            process_hook_event(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 1010,
                    "toolCall": {"id": "t-nopre-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_mid = load_session(conv_id, data_dir=data_dir)
            pq = s_mid.get("pendingPlainOutcomes") or []
            self.assertEqual(len(pq), 1)
            self.assertIsNone(pq[0].get("txPos"), "无 Pre 且无 RUNNING 绝不得伪造 txPos")

            _append_done(tp, step=1010, call_id="t-nopre-1", exit_code=1)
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
            s_end = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(len(s_end.get("pendingPlainOutcomes") or []), 1)
            self.assertEqual(s_end["consecutiveCmdFailures"], 0)

    def test_t_duplicate_pre_cannot_rebase_txpos_and_replacement_or_gap_stays_unsettled(self) -> None:
        """重复 PreToolUse 不得覆盖既有 txPos；替换 inode 与真实未覆盖缺口均须拒收。"""
        cmd = "python3 -B -c \"print('t-dup-adv')\""
        # A. 重复 PreToolUse 不得 rebase txPos
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "t-dup-pre"
            save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_large_transcript(tp, target_bytes=1250 * 1024)
            _approve_and_edit(data_dir, conv_id, repo, tp)
            st1 = tp.lstat()
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 1020,
                    "toolCall": {"id": "t-dup-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            _append_padding(tp, extra_bytes=32 * 1024, start_step=1021)
            self.assertGreater(tp.lstat().st_size, st1.st_size)
            process_hook_event(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": conv_id,
                    "workspacePaths": [str(repo)],
                    "transcriptPath": str(tp),
                    "stepIdx": 1020,
                    "toolCall": {"id": "t-dup-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                },
                data_dir=data_dir,
            )
            s_dup = load_session(conv_id, data_dir=data_dir)
            pos_after_dup = next(iter((s_dup.get("plainCallOrder") or {}).values())).get("txPos")
            self.assertEqual(
                pos_after_dup,
                {"fileDev": st1.st_dev, "fileIno": st1.st_ino, "fileSize": st1.st_size, "offset": st1.st_size},
                "重复 PreToolUse 绝不得将 txPos rebase 到更大的文件偏移",
            )

        # B. 替换 inode 与未覆盖缺口反例
        for mode in ("replaced_inode", "uncovered_gap"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"t-adv-{mode}"
                save_config({"deliveryTestGate": True, "maxRetries": 5, "circuitBreakerThreshold": 5}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
                _write_large_transcript(tp, target_bytes=1250 * 1024)
                _approve_and_edit(data_dir, conv_id, repo, tp)

                process_hook_event(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 1030,
                        "toolCall": {"id": "t-adv-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                process_hook_event(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": conv_id,
                        "workspacePaths": [str(repo)],
                        "transcriptPath": str(tp),
                        "stepIdx": 1030,
                        "toolCall": {"id": "t-adv-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}},
                    },
                    data_dir=data_dir,
                )
                self.assertIsInstance((load_session(conv_id, data_dir=data_dir)["pendingPlainOutcomes"][0]).get("txPos"), dict)

                if mode == "replaced_inode":
                    old_bytes = tp.read_bytes()
                    rep = tp.with_name("tmp_t_rep.jsonl")
                    rep.write_bytes(old_bytes)
                    os.replace(rep, tp)
                else:
                    _append_padding(tp, extra_bytes=1250 * 1024, start_step=1031)
                _append_done(tp, step=1030, call_id="t-adv-1", exit_code=1)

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
                s_end = load_session(conv_id, data_dir=data_dir)
                self.assertEqual(len(s_end.get("pendingPlainOutcomes") or []), 1, f"{mode}: 不得结算不可信日志")
                self.assertEqual(s_end["consecutiveCmdFailures"], 0, f"{mode}: 不得递增失败计数")

    def test_t_plain_call_order_txpos_persists_and_sanitizes(self) -> None:
        """plainCallOrder.txPos 跨磁盘重载须完整保留并净化非法字段。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            conv_id = "t-pco-persist"
            sess = load_session(conv_id, data_dir=data_dir)
            sess["plainCallOrder"] = {
                "ek-t-pco": {
                    "rev": 2,
                    "seq": 5,
                    "step": 1040,
                    "cmdHash": "a" * 20,
                    "txPos": {"fileDev": 11, "fileIno": 22, "fileSize": 1300000, "offset": 1299000, "bad": -1, "extra": "x"},
                }
            }
            save_session(sess, data_dir=data_dir)
            reloaded = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(
                reloaded["plainCallOrder"]["ek-t-pco"].get("txPos"),
                {"fileDev": 11, "fileIno": 22, "fileSize": 1300000, "offset": 1299000},
            )


if __name__ == "__main__":
    unittest.main()
