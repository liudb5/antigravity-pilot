"""AGY Pilot 新 P0 补完 Z 永久回归测试：闭环 r150 盲审（a9076e71）全部 4 项发现。

1. HIGH — hooks/results.py:_reconcile_check_queue 与 outcome_with_step：
   - _reconcile_check_queue 必须在调用 _lookup_evidence_with_fallback、rebind_pending_revision、取消退休或 pauseRetries 之前
     完成 _check_tx_pos_integrity 校验；替换 inode / symlink / 非官方名 / >1MiB 未覆盖缺口上即使出现 CANCELED 或可回绑步号，
     也不得退休 pendingReconciles/calls、不得置 pauseRetries=True、不得执行 rebind_pending_revision；
   - outcome_with_step（:545 / :570）必须经 inspect_transcript_integrity 核验双官方日志名、symlink、替换 inode（带追踪位置时）与缺口，
     非官方名/symlink/替换/缺口日志绝不得返回退出码 0 或伪造失败/取消；
   - 双官方大日志（>1.2MiB 且合法追踪 txPos 覆盖新增记录）健康正例对照全通过。
2. MEDIUM — hooks/engine.py:3898-3954 & core/verification.py:885：
   - 同步 blind_review 非空 PASS 在发生 inode 替换（或 symlink/缺口等不可信日志）后，必须传 preserve_existing_pos=True
     保留原启动 lastCheckedPosition（fileIno/fileDev/fileSize/offset 不被覆盖），且绝不得将 blindReview.status 置 passed
     或置 postPlanReviewDone=True；
   - core/verification.py:blind_review_status 必须交叉核查 dispatchLedger：若对应派发记录处于 unknown / conflict / cancelled /
     reconciled_with_issue（如 transcript_replaced / transcript_window_gap），即使磁盘仍留历史 passed，verified 必须为 False，
     四端（report / cli / panel / handoff）与 reload 后保持一致；健康官方通过与无 dispatchLedger 旧版合法记录不回归。
3. LOW — core/diagnostics.py:_CANDIDATE_SAMPLE_CACHE：
   - 严禁把无锁可变 FIFO 全局缓存作为唯一有效性权威；在 >64 项淘汰、并发线程或跨进程传递字符串指纹后，
     无效候选样本（truncated/unreadable/missing）绝不得丢失无效标记并默认 valid=True 误放行 ready；
   - 保持 compute_candidate_fingerprint 返回 str、兼容自定义回调（如 lambda: "cand-v1"）及稳定 ok 与真变更判定。
4. LOW — hooks/transcript_tail.py:lookup_settled_call_conflicts：
   - 函数自身必须内置 inspect_transcript_integrity（双官方名、symlink、替换 inode、缺口），
     即使绕过调用方直接传入非官方/symlink/替换/>1MiB 无偏移日志也不得返回任何伪造冲突；
     合法双官方日志与大日志（带合法 prev_dev/ino/size/offset）上真实迟到失败/取消仍须检出。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from core import diagnostics, execution_receipt, verification
from core.redaction import fingerprint
from hooks import engine, results, transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import (
    build_session_handoff_markdown,
    build_verification_report,
    load_session,
    save_session,
)
from mcp.server import PilotMcpServer

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "pilot_cli.py"
PANEL_39_CASES = [f"case:{i}" for i in range(39)]
PANEL_39_OUTPUT = (
    "> agy-pilot-ui@1.4.1 test\n> node test-panel.mjs\n"
    + "PILOT_CASES_V1 "
    + json.dumps({"passed": True, "skipped": 0, "cases": PANEL_39_CASES}, separators=(",", ":"))
    + "\nPanel passed: 7 tabs, 3 widths.\n"
)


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
    (repo_dir / ".agents").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".agents" / "pilot-checks.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "files": ["app.py", "pyproject.toml", "tests/test_app.py"],
                "checks": {"panel": ["npm", "--prefix", "ui-src", "test"]},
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
    if mode == "replaced_inode":
        old_b = tp.read_bytes()
        tmp_f = tp.with_name(f"tmp_z_{tp.name}")
        tmp_f.write_bytes(old_b + "".join(json.dumps(r) + "\n" for r in extra_rows).encode("utf-8"))
        os.replace(tmp_f, tp)
        return tp
    if mode == "symlink_rejected":
        evil = tp.with_name(f"evil_z_{tp.name}")
        evil.write_bytes(tp.read_bytes() + "".join(json.dumps(r) + "\n" for r in extra_rows).encode("utf-8"))
        tp.unlink()
        os.symlink(evil, tp)
        return tp
    if mode == "unofficial_name":
        fake = tp.with_name("fake_z_log.jsonl")
        fake.write_bytes(tp.read_bytes() + "".join(json.dumps(r) + "\n" for r in extra_rows).encode("utf-8"))
        return fake
    # uncovered_gap_over_1mb
    _append_rows(tp, _pad_rows(80, start_step=500, ch="g") + extra_rows)
    assert tp.stat().st_size > transcript_tail.FALLBACK_TAIL_READ_BYTES
    return tp


def _four_surface_snapshot(data_dir: Path, conv_id: str) -> dict[str, dict]:
    rep = build_verification_report(conv_id, data_dir=data_dir)
    ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
    dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
    dash_s = next(x for x in dash["sessions"] if x["conversationId"] == conv_id)
    cli_rep = json.loads(
        subprocess.run(
            [sys.executable, "-B", str(CLI_PATH), "--data-dir", str(data_dir), "--verification", conv_id, "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout
    )
    out = {}
    for name, src in (("report", rep), ("cli", cli_rep), ("panel", dash_s), ("handoff", ho)):
        br = src.get("blindReview") or {}
        rs = src.get("receiptSummary") or {}
        out[name] = {
            "brStatus": br.get("status"),
            "brVerified": br.get("verified"),
            "rsState": rs.get("receiptState"),
            "deliveryPassed": rs.get("deliveryPassed"),
        }
    return out


class FollowupZR150BlindReviewRegressionTests(unittest.TestCase):
    def test_z1_reconcile_check_queue_guards_before_cancel_retire_pause_and_rebind(self) -> None:
        """HIGH：不可信日志（替换 inode / symlink / 非官方名 / >1MiB 缺口）上的 CANCELED 不得退休 pendingReconciles/calls、不得置 pauseRetries、不得触发 rebind_pending_revision；健康大日志对照仍正常结算。"""
        cmd = "pytest -q"
        cid = "z1-check-cid-1"
        ek = fingerprint(cid)
        cancel_row = {"step_index": 20, "type": "TOOL_RESULT", "source": "SYSTEM", "status": "CANCELED", "tool_call_id": cid, "content": "User cancelled"}
        pass_row = {"step_index": 20, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": cid, "content": "Command exited with code 0\nOK\n"}

        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("replaced_inode", "symlink_rejected", "unofficial_name", "uncovered_gap_over_1mb"):
                with self.subTest(fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"z1-q-{fname.replace('.', '-')}-{mode}"
                    save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "修复并测试"}])
                    process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "修复并测试"}, data_dir=data_dir)
                    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                    call = {"id": cid, "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                    process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": call}, data_dir=data_dir)
                    process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "status": "RUNNING", "toolCall": call}, data_dir=data_dir)

                    s_before = load_session(conv_id, data_dir=data_dir)
                    self.assertEqual(len(s_before["pendingReconciles"]), 1)
                    self.assertIn(ek, s_before["calls"])

                    target_tp = _tamper_file(tp, mode, [cancel_row])
                    changed = results._reconcile_check_queue(
                        s_before,
                        {"deliveryTestGate": True, "requiredChecks": [cmd]},
                        target_tp,
                        allow_fallback_tail=True,
                        tail_cache={},
                        update_failures=True,
                        workspace_dir=repo,
                        plugin_root=REPO_ROOT,
                    )
                    self.assertFalse(changed, f"{mode}: 不可信日志上的 CANCELED 不得修改检查队列")
                    self.assertEqual(len(s_before["pendingReconciles"]), 1, f"{mode}: 不可信日志绝不得退休 pendingReconciles")
                    self.assertIn(ek, s_before["calls"], f"{mode}: 不可信日志绝不得删除 calls")
                    self.assertFalse(bool(s_before.get("pauseRetries")), f"{mode}: 不可信日志绝不得置 pauseRetries=True")

            # 无起点 unverifiedLaunch 在不可信日志上绝不得在校验前调用 rebind_pending_revision
            with self.subTest(fname=fname, mode="rebind_blocked_on_untrusted"), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"z1-rebind-{fname.replace('.', '-')}"
                save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"}, data_dir=data_dir)
                (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 5, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                (repo / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "e2", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                # 仅发无 PreToolUse 且无 stepIdx 的 RUNNING PostToolUse（unverifiedLaunch=True, own_step=None）
                call_rb = {"id": "z1-rb-cid", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "status": "RUNNING", "toolCall": call_rb}, data_dir=data_dir)
                s_rb = load_session(conv_id, data_dir=data_dir)
                self.assertEqual(len(s_rb["pendingReconciles"]), 1)
                self.assertTrue(s_rb["pendingReconciles"][0].get("unverifiedLaunch"))
                orig_rev = s_rb["pendingReconciles"][0]["revision"]
                # 替换 inode 后写入更早步号的结果行
                _tamper_file(tp, "replaced_inode", [{"step_index": 3, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": "z1-rb-cid", "content": "Command exited with code 0\nOK\n"}])
                with mock.patch.object(verification, "rebind_pending_revision", wraps=verification.rebind_pending_revision) as spy_rebind:
                    results._reconcile_check_queue(
                        s_rb,
                        {"deliveryTestGate": True, "requiredChecks": [cmd]},
                        tp,
                        allow_fallback_tail=True,
                        tail_cache={},
                        update_failures=True,
                        workspace_dir=repo,
                        plugin_root=REPO_ROOT,
                    )
                    self.assertEqual(spy_rebind.call_count, 0, "不可信日志绝不得在完整性校验前触发 rebind_pending_revision")
                self.assertEqual(s_rb["pendingReconciles"][0]["revision"], orig_rev)

            # 健康双官方大日志（>1.2MiB 且合法 txPos 覆盖新增行）正例对照
            with self.subTest(fname=fname, healthy="large_log_pass"), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"z1-ok-{fname.replace('.', '-')}"
                save_config({"deliveryTestGate": True, "requiredChecks": [cmd]}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}, *_pad_rows(80, start_step=1, ch="h")])
                self.assertGreater(tp.stat().st_size, transcript_tail.FALLBACK_TAIL_READ_BYTES)
                process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "start"}, data_dir=data_dir)
                (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                call = {"id": cid, "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo)}}
                process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": call}, data_dir=data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "status": "RUNNING", "toolCall": call}, data_dir=data_dir)
                _append_rows(tp, [pass_row])
                s_ok = load_session(conv_id, data_dir=data_dir)
                changed_ok = results._reconcile_check_queue(
                    s_ok,
                    {"deliveryTestGate": True, "requiredChecks": [cmd]},
                    tp,
                    allow_fallback_tail=True,
                    tail_cache={},
                    update_failures=True,
                    workspace_dir=repo,
                    plugin_root=REPO_ROOT,
                )
                self.assertTrue(changed_ok)
                self.assertEqual(s_ok["pendingReconciles"], [])
                self.assertTrue(s_ok["lastTestPassed"])

    def test_z1_outcome_with_step_guards_unofficial_symlink_replaced_and_gap(self) -> None:
        """HIGH：outcome_with_step（:545 / :570）必须拒绝非官方名、symlink、替换 inode 与 >1MiB 未覆盖缺口。"""
        cid = "z1-out-cid"
        pass_row = {"step_index": 12, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": cid, "content": "Command exited with code 0\nOK\n"}
        fail_row = {"step_index": 12, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": cid, "content": "Command exited with code 1\nFAIL\n"}
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("unofficial_name", "symlink_rejected", "replaced_inode", "uncovered_gap_over_1mb"):
                with self.subTest(fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    tp = Path(tmp) / "logs" / fname
                    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                    st0 = tp.lstat()
                    tx_pos = {"fileDev": st0.st_dev, "fileIno": st0.st_ino, "fileSize": st0.st_size, "offset": st0.st_size}
                    # :545 缺码从日志补读 PASS 必须被拒绝 -> unknown（仅对需要 prev_* 的 replaced_inode 传 tx_pos；其余三类无需新参数即可复现真实放行缺陷）
                    bad_pass_tp = _tamper_file(tp, mode, [pass_row])
                    err, code, status, _ = results.outcome_with_step(
                        {"stepIdx": 12, "toolCall": {"id": cid, "name": "run_command", "args": {"CommandLine": "pytest -q"}}},
                        bad_pass_tp,
                        cid,
                        "pytest -q",
                        **({"tx_pos": tx_pos} if mode == "replaced_inode" else {}),
                    )
                    self.assertEqual((err, code, status), ("", None, "unknown"), f":545 {mode} 不得采信不可信日志通过")

                with self.subTest(fname=fname, mode=f"{mode}_contradict"), tempfile.TemporaryDirectory() as tmp:
                    tp = Path(tmp) / "logs" / fname
                    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                    st0 = tp.lstat()
                    tx_pos = {"fileDev": st0.st_dev, "fileIno": st0.st_ino, "fileSize": st0.st_size, "offset": st0.st_size}
                    # :570 exitCode=0 核查日志时，不可信日志里的伪造 FAIL 不得推翻宿主真实 exitCode=0
                    bad_fail_tp = _tamper_file(tp, mode, [fail_row])
                    err2, code2, status2, _ = results.outcome_with_step(
                        {"stepIdx": 12, "exitCode": 0, "toolCall": {"id": cid, "name": "run_command", "args": {"CommandLine": "pytest -q"}}},
                        bad_fail_tp,
                        cid,
                        "pytest -q",
                        **({"tx_pos": tx_pos} if mode == "replaced_inode" else {}),
                    )
                    self.assertEqual((err2, code2, status2), ("", 0, "passed"), f":570 {mode} 不可信日志不得伪造失败推翻宿主 exitCode=0")

            # 健康大日志对照（带合法 tx_pos）
            with self.subTest(fname=fname, healthy="large_log_ok"), tempfile.TemporaryDirectory() as tmp:
                tp = Path(tmp) / "logs" / fname
                _append_rows(tp, _pad_rows(80, start_step=1, ch="o"))
                st0 = tp.lstat()
                tx_pos = {"fileDev": st0.st_dev, "fileIno": st0.st_ino, "fileSize": st0.st_size, "offset": st0.st_size}
                _append_rows(tp, [pass_row])
                self.assertEqual(
                    results.outcome_with_step({"stepIdx": 12}, tp, cid, "pytest -q", tx_pos=tx_pos)[1:3],
                    (0, "passed"),
                )

    def test_z2_sync_blind_review_pass_on_replaced_inode_preserves_pos_and_blocks_all_views(self) -> None:
        """MEDIUM：同步盲审非空 PASS 在 inode 替换后须保留原启动 lastCheckedPosition，绝不置 passed/postPlanReviewDone=True，且 blind_review_status 须与 dispatchLedger 一致（四端+重载）。"""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            with self.subTest(fname=fname), tempfile.TemporaryDirectory() as tmp:
                data_dir = Path(tmp) / "data"
                repo = Path(tmp) / "repo"
                _init_git_repo(repo)
                conv_id = f"z2-sync-{fname.replace('.', '-')}"
                save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
                tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
                _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<USER_REQUEST>开始</USER_REQUEST>"}])
                process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "同意，按计划执行"}, data_dir=data_dir)
                (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
                process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": "npm --prefix ui-src test", "Cwd": str(repo)}}}, data_dir=data_dir)
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "exitCode": 0, "output": PANEL_39_OUTPUT, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": "npm --prefix ui-src test", "Cwd": str(repo)}}}, data_dir=data_dir)

                br_cid = "z2-br-sync-1"
                br_key = fingerprint(br_cid)
                br_call = {"id": br_cid, "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call}, data_dir=data_dir)
                s_pre = load_session(conv_id, data_dir=data_dir)
                orig_pos = dict(s_pre["dispatchLedger"][br_key]["lastCheckedPosition"])
                self.assertIsNotNone(orig_pos.get("fileIno"))

                # 替换 inode 后同步返回非空 PASS JSON
                _tamper_file(tp, "replaced_inode", [])
                pass_json = json.dumps({"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]})
                process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "output": pass_json, "toolCall": br_call}, data_dir=data_dir)

                s_after = load_session(conv_id, data_dir=data_dir)
                led = s_after["dispatchLedger"][br_key]
                self.assertEqual(led["receiptState"], "unknown")
                self.assertEqual(led["reason"], "transcript_replaced")
                self.assertEqual(
                    led["lastCheckedPosition"]["fileIno"],
                    orig_pos["fileIno"],
                    f"替换 inode 后绝不得覆盖原启动 fileIno: {orig_pos} -> {led['lastCheckedPosition']}",
                )
                self.assertEqual(led["lastCheckedPosition"]["offset"], orig_pos["offset"])
                self.assertNotEqual(s_after["blindReview"]["status"], "passed")
                self.assertFalse(bool(s_after["postPlanReviewDone"]))

                surfaces = _four_surface_snapshot(data_dir, conv_id)
                for s_name, snap in surfaces.items():
                    self.assertFalse(snap["brVerified"], f"{s_name}: br.verified 必须为 False: {snap}")
                    self.assertNotEqual(snap["rsState"], "certified", f"{s_name}: receiptState 不得为 certified: {snap}")
                    self.assertFalse(snap["deliveryPassed"], f"{s_name}: deliveryPassed 必须为 False: {snap}")

        # 单独验证 blind_review_status 交叉核对 dispatchLedger（历史仍存 passed 但台账 unknown/conflict/cancelled）
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "z2-br-ledger-cross"
            save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
            process_hook_event({"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "同意，按计划执行"}, data_dir=data_dir)
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}}, data_dir=data_dir)
            process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": "npm --prefix ui-src test", "Cwd": str(repo)}}}, data_dir=data_dir)
            process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "exitCode": 0, "output": PANEL_39_OUTPUT, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": "npm --prefix ui-src test", "Cwd": str(repo)}}}, data_dir=data_dir)
            br_call = {"id": "z2-br-leg", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
            br_key = fingerprint("z2-br-leg")
            pass_json = json.dumps({"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]})
            process_hook_event({"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call}, data_dir=data_dir)
            process_hook_event({"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "output": pass_json, "toolCall": br_call}, data_dir=data_dir)

            # 健康对照：无受损台账 -> verified=True；无 dispatchLedger 旧版记录 -> 仍保持 verified=True
            s_ok = load_session(conv_id, data_dir=data_dir)
            self.assertTrue(verification.blind_review_status(s_ok, {"postPlanBlindReview": True})["verified"])
            s_legacy = dict(s_ok)
            s_legacy["dispatchLedger"] = {}
            self.assertTrue(verification.blind_review_status(s_legacy, {"postPlanBlindReview": True})["verified"])

            # 注入台账受损态（模拟历史 passed 保留但台账降级 unknown/transcript_replaced）
            s_bad = load_session(conv_id, data_dir=data_dir)
            s_bad["dispatchLedger"][br_key]["receiptState"] = "unknown"
            s_bad["dispatchLedger"][br_key]["reason"] = "transcript_replaced"
            save_session(s_bad, data_dir=data_dir)
            s_reload = load_session(conv_id, data_dir=data_dir)
            self.assertFalse(
                verification.blind_review_status(s_reload, {"postPlanBlindReview": True})["verified"],
                "dispatchLedger=unknown 时 blind_review_status().verified 必须为 False",
            )
            surfaces = _four_surface_snapshot(data_dir, conv_id)
            for s_name, snap in surfaces.items():
                self.assertFalse(snap["brVerified"], f"{s_name}: 台账受损后 br.verified 必须为 False")
                self.assertNotEqual(snap["rsState"], "certified")
                self.assertFalse(snap["deliveryPassed"])

    def test_z3_candidate_fingerprint_invalid_survives_eviction_concurrency_and_cross_process(self) -> None:
        """LOW：无效候选样本在 >64 次淘汰、多线程并发与跨进程传递后仍必须保持 blocked（不依赖易失缓存）。"""
        bi = {"version": "1.4.1", "buildDigest": "8ca36654d3cf13aa4f30dfb25bcf9e68ffd98b14b6bdf32211d31547195bfb8c", "fileCount": 28}
        trunc_snap = {"status": "truncated", "kind": "git", "scopeId": "a9b97ba01c700ac8", "digest": "", "reason": "time_limit", "truncatedReason": "time_limit", "fileCount": 83, "totalBytes": 0, "elapsedMs": 1597, "maxMs": 1500, "accessErrors": 0, "concurrentChanges": 0}
        ok_snap = {"status": "ok", "kind": "git", "scopeId": "a9b97ba01c700ac8", "digest": "37459e1db3bd024d7c11e7cd3d99c2cc", "reason": "", "truncatedReason": "", "fileCount": 133, "totalBytes": 4190787, "elapsedMs": 200, "maxMs": 1500, "accessErrors": 0, "concurrentChanges": 0}

        with (
            mock.patch.object(execution_receipt, "compute_build_identity", return_value=bi),
            mock.patch.object(diagnostics.worktree, "snapshot_worktree", return_value=trunc_snap)
            if hasattr(diagnostics, "worktree")
            else mock.patch("core.worktree.snapshot_worktree", return_value=trunc_snap),
        ):
            fp_trunc = diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)
        with (
            mock.patch.object(execution_receipt, "compute_build_identity", return_value=bi),
            mock.patch("core.worktree.snapshot_worktree", return_value=ok_snap),
        ):
            fp_ok = diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)

        # 1. >64 项淘汰（甚至清空进程内缓存，模拟跨进程只持有 str 指纹）
        evict_snaps = [dict(ok_snap, digest=f"{i:032x}") for i in range(80)]
        for es in evict_snaps:
            with (
                mock.patch.object(execution_receipt, "compute_build_identity", return_value=bi),
                mock.patch("core.worktree.snapshot_worktree", return_value=es),
            ):
                diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT)

        # 模拟跨进程：仅传入字符串指纹 fp_trunc（两次同一无效字符串指纹），绝不得误放行 ready
        cold_seq = iter(range(1, 20))
        res_evict = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: dict(ok_snap),
            cold_start_probe=lambda: {"status": "ok", "elapsedMs": 100, "maxMs": 15000, "instanceId": f"z3-c-{next(cold_seq)}"},
            first_screen_probe=lambda: {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False},
            candidate_fingerprint_fn=lambda: fp_trunc,
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(res_evict["status"], "blocked", f"淘汰后同一无效 str 指纹绝不得误放行 ready: {res_evict}")
        self.assertFalse(res_evict["candidateReconfirmed"])

        # 跨进程真实子进程：在子进程里只持有 fp_trunc 字符串并直接喂给 run_bounded_preflight
        code = (
            "import json; from core import diagnostics; "
            f"fp={fp_trunc!r}; "
            "r=diagnostics.run_bounded_preflight("
            "snapshot_probe=lambda:{'status':'ok','digest':'a'*32,'elapsedMs':50,'maxMs':1500},"
            "cold_start_probe=lambda:{'status':'ok','elapsedMs':50,'maxMs':15000,'instanceId':'x1'},"
            "first_screen_probe=lambda:{'status':'ok','openMs':100,'maxMs':6000,'cachedRpcOnly':False},"
            "candidate_fingerprint_fn=lambda:fp,snapshot_probes=1,cold_start_probes=1,first_screen_probes=1,max_wait_s=900,max_attempts=1); "
            "print(json.dumps({'status':r['status'],'reconfirmed':r['candidateReconfirmed']}))"
        )
        sub_out = json.loads(subprocess.check_output([sys.executable, "-B", "-c", code], cwd=REPO_ROOT, text=True))
        self.assertEqual(sub_out["status"], "blocked", f"跨进程无效 str 指纹绝不得误放行 ready: {sub_out}")
        self.assertFalse(sub_out["reconfirmed"])

        # 淘汰后 truncated->ok 也绝不得误判 input_changed
        seq_pair = iter([fp_trunc, fp_ok])
        res_pair = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: dict(ok_snap),
            cold_start_probe=lambda: {"status": "ok", "elapsedMs": 100, "maxMs": 15000, "instanceId": "z3-pair-1"},
            first_screen_probe=lambda: {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False},
            candidate_fingerprint_fn=lambda: next(seq_pair),
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(res_pair["status"], "blocked")
        self.assertNotEqual(res_pair["factKind"], "input_changed")

        # 并发调用稳定性 + 自定义纯字符串回调兼容
        errs: list[Exception] = []
        results_thr: list[str] = []

        def _worker(idx: int) -> None:
            try:
                snap = trunc_snap if idx % 2 == 0 else ok_snap
                with (
                    mock.patch.object(execution_receipt, "compute_build_identity", return_value=bi),
                    mock.patch("core.worktree.snapshot_worktree", return_value=snap),
                ):
                    results_thr.append(diagnostics.compute_candidate_fingerprint(REPO_ROOT, REPO_ROOT))
            except Exception as exc:  # pragma: no cover
                errs.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        self.assertEqual(errs, [])
        self.assertEqual(len(results_thr), 16)

        res_custom = diagnostics.run_bounded_preflight(
            snapshot_probe=lambda: dict(ok_snap),
            cold_start_probe=lambda: {"status": "ok", "elapsedMs": 100, "maxMs": 15000, "instanceId": "z3-cust-1"},
            first_screen_probe=lambda: {"status": "ok", "openMs": 500, "maxMs": 6000, "cachedRpcOnly": False},
            candidate_fingerprint_fn=lambda: "cand-custom-ok",
            snapshot_probes=1,
            cold_start_probes=1,
            first_screen_probes=1,
            max_wait_s=900,
            max_attempts=1,
        )
        self.assertEqual(res_custom["status"], "ready")
        self.assertTrue(res_custom["candidateReconfirmed"])

    def test_z4_lookup_settled_call_conflicts_guards_internally(self) -> None:
        """LOW：直接调用 lookup_settled_call_conflicts 时，非官方名、symlink、替换 inode 与 >1MiB 无偏移必拒收；健康双官方大日志仍检出真实迟到失败/取消。"""
        cid = "z4-conf-cid-1"
        ek = fingerprint(cid)
        targets = {ek: {"step": 20, "seq": 1, "ok": True}}
        fail_row = {"step_index": 20, "type": "GENERIC", "source": "MODEL", "status": "DONE", "tool_call_id": cid, "content": "Command exited with code 1\nFAIL\n"}
        cancel_row = {"step_index": 20, "type": "GENERIC", "source": "SYSTEM", "status": "CANCELED", "tool_call_id": cid, "content": "User cancelled"}

        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("unofficial_name", "symlink_rejected", "replaced_inode", "uncovered_gap_over_1mb"):
                with self.subTest(fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    tp = Path(tmp) / "logs" / fname
                    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])
                    st0 = tp.lstat()
                    bad_tp = _tamper_file(tp, mode, [fail_row])
                    got = transcript_tail.lookup_settled_call_conflicts(
                        bad_tp,
                        targets,
                        **(
                            {
                                "prev_dev": st0.st_dev,
                                "prev_ino": st0.st_ino,
                                "prev_size": st0.st_size,
                                "prev_offset": st0.st_size,
                            }
                            if mode == "replaced_inode"
                            else {}
                        ),
                    )
                    self.assertEqual(got, {}, f"{mode}: lookup_settled_call_conflicts 内部必须拒收不可信日志")

            # 健康大日志对照（带合法 prev_dev/ino/size/offset）仍须检出真实迟到失败与取消
            for kind, row, expect_cancel in (("fail", fail_row, False), ("cancel", cancel_row, True)):
                with self.subTest(fname=fname, healthy=kind), tempfile.TemporaryDirectory() as tmp:
                    tp = Path(tmp) / "logs" / fname
                    _append_rows(tp, _pad_rows(80, start_step=1, ch="s"))
                    st0 = tp.lstat()
                    _append_rows(tp, [row])
                    got = transcript_tail.lookup_settled_call_conflicts(
                        tp,
                        targets,
                        prev_dev=st0.st_dev,
                        prev_ino=st0.st_ino,
                        prev_size=st0.st_size,
                        prev_offset=st0.st_size,
                    )
                    self.assertIn(ek, got)
                    self.assertIs(got[ek][3], expect_cancel)


if __name__ == "__main__":
    unittest.main()
