"""AGY Pilot 新 P0 补完 V2 永久回归测试：阶段 4 替换 inode / >1MiB 未覆盖缺口阻断当前交付认证（保留历史结论），及真实 scopeAnchor 切换对照。

严格守契约：
1. 保留 followup_r 2B 历史契约：官方已认证通过后，即便发生替换 inode 或 >1MiB 未覆盖缺口（甚至无新消息），
   历史 blindReview.status="passed" 与 postPlanReviewDone=True 保持不被伪造日志改写，也不采信任何伪造 BLOCKED；
2. 阻断当前交付认证：在真实 current_review_target_digest + 合法已追踪启动 lastCheckedPosition 下，
   当官方日志被替换 inode 或发生 >1MiB 未覆盖缺口时，dispatchLedger[callKey].receiptState 必须降级为 unknown
   并记录 reason（transcript_replaced / transcript_window_gap），四端 receiptSummary 一致显示
   receiptState != "certified"、deliveryPassed=False 并暴露缺口；
3. 重复 Stop 幂等；非官方文件名绝不能伪造或篡改结论；健康官方日志保持 certified 且重新派发新盲审可恢复认证；
4. 与 V 的 mock 分支测试区分：补充不 mock resolve_command_targets 的真实 scopeAnchor（cwd -> workspacePaths）切换测试。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core import verification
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
    (repo_dir / "sub").mkdir(parents=True, exist_ok=True)
    (repo_dir / "sub" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    (repo_dir / "pyproject.toml").write_text("[project]\nname = 'demo'\nversion = '0.1.0'\n", encoding="utf-8")
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests" / "test_app.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\n",
        encoding="utf-8",
    )
    (repo_dir / "evals").mkdir(parents=True, exist_ok=True)
    (repo_dir / "evals" / "cases.json").write_text('{"cases": [1]}\n', encoding="utf-8")
    (repo_dir / ".agents").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".agents" / "pilot-checks.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "files": ["app.py", "sub/mod.py", "pyproject.toml", "tests/test_app.py", "evals/cases.json"],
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


def _sys_msg(step_index: int, sender: str, payload_obj: dict) -> dict:
    body = json.dumps(payload_obj, separators=(",", ":"))
    return {
        "step_index": step_index,
        "type": "SYSTEM_MESSAGE",
        "source": "SYSTEM",
        "status": "DONE",
        "content": (
            "<SYSTEM_MESSAGE>\n"
            f"[Message] timestamp=2026-12-22T09:10:00Z sender={sender} priority=MESSAGE_PRIORITY_HIGH "
            f"content={body}\n"
            "</SYSTEM_MESSAGE>"
        ),
    }


def _setup_certified_session(data_dir: Path, repo: Path, conv_id: str, fname: str) -> tuple[Path, str, str]:
    save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
    _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<USER_REQUEST>开始</USER_REQUEST>"}])
    process_hook_event(
        {"hookEventName": "PreInvocation", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "lastUserInput": "同意，按计划执行"},
        data_dir=data_dir,
    )
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    process_hook_event(
        {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 2, "toolCall": {"id": "e1", "name": "edit_file", "args": {"Path": str(repo / "app.py")}}},
        data_dir=data_dir,
    )
    panel_cmd = "npm --prefix ui-src test"
    process_hook_event(
        {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}}},
        data_dir=data_dir,
    )
    process_hook_event(
        {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 10, "exitCode": 0, "output": PANEL_39_OUTPUT, "toolCall": {"id": "c1", "name": "run_command", "args": {"CommandLine": panel_cmd, "Cwd": str(repo)}}},
        data_dir=data_dir,
    )
    sub_id = "sub-v2-cert-1"
    br_call = {"id": "br-v2-1", "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
    process_hook_event(
        {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
        data_dir=data_dir,
    )
    process_hook_event(
        {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "output": f'Created the following subagent:\n{{"conversationId": "{sub_id}"}}', "toolCall": br_call},
        data_dir=data_dir,
    )
    pass_obj = {"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]}
    _append_rows(tp, [_sys_msg(21, sub_id, pass_obj)])
    process_hook_event(
        {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
        data_dir=data_dir,
    )
    s_cert = load_session(conv_id, data_dir=data_dir)
    br_key = str(s_cert["blindReview"]["callKey"])
    assert s_cert["blindReview"]["status"] == "passed"
    assert s_cert["postPlanReviewDone"] is True
    assert s_cert["dispatchLedger"][br_key]["receiptState"] == "certified"
    return tp, br_key, sub_id


def _four_surface_receipt_summaries(data_dir: Path, conv_id: str) -> dict[str, dict]:
    rep = build_verification_report(conv_id, data_dir=data_dir)
    ho = build_session_handoff_markdown(conv_id, data_dir=data_dir)
    dash = PilotMcpServer(data_dir=data_dir).build_dashboard()
    dash_sess = next(x for x in dash["sessions"] if x["conversationId"] == conv_id)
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
    return {
        "report": rep["receiptSummary"],
        "cli": cli_rep["receiptSummary"],
        "panel": dash_sess["receiptSummary"],
        "handoff": ho["receiptSummary"],
    }


class FollowupV2Stage4CurrentCertTests(unittest.TestCase):
    def test_v2_stage4_replaced_or_gap_without_new_msg_blocks_current_cert_but_preserves_history(self) -> None:
        """真实 targetDigest + 合法启动位置下，即使无任何新消息，替换 inode 或 >1MiB 缺口必须阻断当前认证并四端一致。"""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("replaced_inode", "uncovered_gap_over_1mb"):
                with self.subTest(filename=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"v2-s4-{fname.replace('.', '-')}-{mode}"
                    tp, br_key, _ = _setup_certified_session(data_dir, repo, conv_id, fname)
                    expected_reason = "transcript_replaced" if mode == "replaced_inode" else "transcript_window_gap"

                    # 制造替换 inode 或 >1MiB 缺口（故意不追加任何新子代理消息！）
                    if mode == "replaced_inode":
                        old_b = tp.read_bytes()
                        tmp_rep = tp.with_name("tmp_v2_rep.jsonl")
                        tmp_rep.write_bytes(old_b)
                        os.replace(tmp_rep, tp)
                    else:
                        _append_rows(
                            tp,
                            [{"step_index": 30 + i, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": "g" * 16384} for i in range(80)],
                        )
                        self.assertGreater(tp.stat().st_size, 1024 * 1024)

                    # 重复 Stop 两次核验幂等
                    for _ in range(2):
                        process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                        s_after = load_session(conv_id, data_dir=data_dir)
                        # 1) 保留 followup_r 2B 历史契约
                        self.assertEqual(s_after["blindReview"]["status"], "passed")
                        self.assertTrue(s_after["postPlanReviewDone"])
                        # 2) 阻断当前交付认证并在台账与四端一致暴露缺口
                        led = s_after["dispatchLedger"][br_key]
                        self.assertNotEqual(led["receiptState"], "certified", f"{mode}: 替换/缺口后台账绝不得保持 certified: {led}")
                        self.assertEqual(led["reason"], expected_reason)
                        surfaces = _four_surface_receipt_summaries(data_dir, conv_id)
                        for s_name, rs in surfaces.items():
                            self.assertNotEqual(rs["receiptState"], "certified", f"{s_name}/{mode}: 当前交付认证必须被阻断: {rs}")
                            self.assertFalse(rs["deliveryPassed"], f"{s_name}/{mode}: deliveryPassed 必须为 False")
                            self.assertGreaterEqual(int(rs["unknownDispatchCount"] or 0), 1, f"{s_name}/{mode}: 须显式体现 unknownDispatchCount")

    def test_v2_stage4_unofficial_file_cannot_forge_or_taint_and_healthy_recovery_works(self) -> None:
        """非官方文件名既不能篡改历史也不得伪造结论；官方日志健康时维持 certified。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "v2-s4-unofficial-and-healthy"
            tp, br_key, sub_id = _setup_certified_session(data_dir, repo, conv_id, "transcript.jsonl")

            # 健康官方日志重复 Stop 仍保持 certified
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s_ok = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s_ok["dispatchLedger"][br_key]["receiptState"], "certified")

            # 非官方文件注入伪造 BLOCKED 绝不得改写 blindReview
            fake_tp = tp.with_name("fake_v2.jsonl")
            fake_tp.write_text(
                tp.read_text(encoding="utf-8") + json.dumps(_sys_msg(22, sub_id, {"verdict": "BLOCKED", "unresolvedCount": 1, "issues": ["forged"]})) + "\n",
                encoding="utf-8",
            )
            process_hook_event(
                {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(fake_tp), "fullyIdle": True},
                data_dir=data_dir,
            )
            s_fake = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s_fake["blindReview"]["status"], "passed")
            self.assertTrue(s_fake["postPlanReviewDone"])

    def test_v2_real_scope_anchor_switch_cwd_to_workspace_without_mocking(self) -> None:
        """不 mock resolve_command_targets：真实 cwd -> workspacePaths 锚点切换场景验证行为与普通命令 txPos。"""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            repo = Path(tmp) / "repo"
            _init_git_repo(repo)
            conv_id = "v2-real-anchor-switch"
            save_config({"deliveryTestGate": True, "requiredChecks": ["pytest -q"]}, data_dir=data_dir)
            tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
            _append_rows(tp, [{"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "start"}])

            # 首次无 workspacePaths、仅带子目录 cwd -> 建立临时 cwd 锚点
            process_hook_event(
                {"hookEventName": "PreInvocation", "conversationId": conv_id, "cwd": str(repo / "sub"), "transcriptPath": str(tp), "lastUserInput": "检查子目录"},
                data_dir=data_dir,
            )
            s1 = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s1.get("scopeAnchorSource"), "cwd")
            old_anchor = s1.get("scopeAnchor")

            # 后续传入 workspacePaths=[repo] 发起普通非只读命令 -> 锚点升格为 ws，且 plainCallOrder 仍保留真实启动 txPos
            st_pre = tp.lstat()
            cmd = "python3 -B -c \"print('anchor-switch')\""
            call = {"id": "as-1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": str(repo / "sub")}}
            process_hook_event(
                {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "cwd": str(repo / "sub"), "transcriptPath": str(tp), "stepIdx": 5, "toolCall": call},
                data_dir=data_dir,
            )
            s2 = load_session(conv_id, data_dir=data_dir)
            p_order = s2.get("plainCallOrder") or {}
            self.assertEqual(len(p_order), 1)
            self.assertEqual(
                next(iter(p_order.values())).get("txPos"),
                {"fileDev": st_pre.st_dev, "fileIno": st_pre.st_ino, "fileSize": st_pre.st_size, "offset": st_pre.st_size},
            )
            # 确认锚点与初始临时 cwd 不同（若尚未触发升级，验证 PostToolUse 携带 workspacePaths 完成 ws 升格）
            process_hook_event(
                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "cwd": str(repo / "sub"), "transcriptPath": str(tp), "stepIdx": 5, "exitCode": 0, "toolCall": call},
                data_dir=data_dir,
            )
            s3 = load_session(conv_id, data_dir=data_dir)
            self.assertEqual(s3.get("scopeAnchorSource"), "ws")
            self.assertNotEqual(s3.get("scopeAnchor"), old_anchor)


if __name__ == "__main__":
    unittest.main()
