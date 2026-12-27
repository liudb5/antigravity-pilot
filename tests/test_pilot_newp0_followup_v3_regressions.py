"""AGY Pilot 新 P0 补完 V3 永久回归测试（finding 8a）：
封堵 lookup_tool_call_text / lookup_subagent_launch_receipt / lookup_subagent_launch_cancellation
以及 engine.py (:690, :930, :971, :990, :3620, :3778) 的 transcript 完整性与追踪位置绕过。

覆盖范围：
1. 直接 helper 边界（双官方名）：replaced_inode、symlink_rejected、>1MiB 未覆盖缺口（带/不带 prev_offset）必须拒收；
   健康大日志（>1.2MiB 且新增记录在合法 prev_offset 覆盖窗内）必须正常命中；
2. 真实 hook 生命周期（Pre + 缺失或空 Post + 延迟 Stop）：
   - 延迟直返 PASS（:990 lateDirectText）
   - 延迟启动回执（:971 lookup_subagent_launch_receipt）
   - 延迟启动前 CANCELED（:930 lookup_subagent_launch_cancellation）
   - 缺失 result 的 PostToolUse（:690 _extract_subagent_conclusion、:3620、:3778 保留启动位置）
   在 replaced_inode / symlink_rejected / >1MiB 未覆盖缺口下均不得采信、认证或退休预登记，必须保留 pending 与原 lastCheckedPosition；
3. 双官方大日志（>1.2MiB，合法追踪 prev_offset 覆盖新增记录）健康正例对照全通过；
4. 保护独立 inbox 兜底（lookup_verified_subagent_launch_via_inbox）在合法场景下继续正常恢复，非官方/symlink 仍拒收。
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hooks import transcript_tail
from hooks.config import save_config
from hooks.engine import process_hook_event
from hooks.state import load_session
from core.redaction import fingerprint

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


def _pad_rows(count: int, start_step: int = 100, ch: str = "x") -> list[dict]:
    return [
        {"step_index": start_step + i, "type": "GENERIC", "source": "MODEL", "status": "DONE", "content": ch * 16384}
        for i in range(count)
    ]


def _setup_ready_for_blind_review(
    data_dir: Path,
    repo: Path,
    conv_id: str,
    fname: str,
    *,
    initial_pad_rows: int = 0,
) -> Path:
    save_config({"postPlanBlindReview": True, "deliveryTestGate": True}, data_dir=data_dir)
    tp = data_dir / ".gemini" / "antigravity" / "brain" / conv_id / ".system_generated" / "logs" / fname
    rows: list[dict] = [
        {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<USER_REQUEST>开始</USER_REQUEST>"}
    ]
    if initial_pad_rows > 0:
        rows.extend(_pad_rows(initial_pad_rows, start_step=1, ch="p"))
    _append_rows(tp, rows)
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
    return tp


def _planner_row(step_idx: int, cid: str, role: str = "Blind Reviewer", prompt: str = "只读盲审") -> dict:
    return {
        "step_index": step_idx,
        "type": "PLANNER_RESPONSE",
        "source": "MODEL",
        "status": "DONE",
        "tool_calls": [
            {
                "id": cid,
                "name": "invoke_subagent",
                "args": {"TypeName": "research", "Role": role, "Prompt": prompt},
            }
        ],
    }


def _direct_pass_row(step_idx: int, cid: str) -> dict:
    return {
        "step_index": step_idx,
        "type": "GENERIC",
        "source": "SYSTEM",
        "status": "DONE",
        "tool_call_id": cid,
        "content": json.dumps({"verdict": "PASS", "unresolvedCount": 0, "issues": [], "checkedFiles": ["app.py"]}),
    }


def _launch_receipt_row(step_idx: int, cid: str, sub_id: str) -> dict:
    return {
        "step_index": step_idx,
        "type": "GENERIC",
        "source": "SYSTEM",
        "status": "DONE",
        "tool_call_id": cid,
        "content": f'Created the following subagent:\n{{"conversationId": "{sub_id}"}}',
    }


def _cancel_row(step_idx: int, cid: str) -> dict:
    return {
        "step_index": step_idx,
        "type": "GENERIC",
        "source": "SYSTEM",
        "status": "CANCELED",
        "tool_call_id": cid,
        "content": "User cancelled",
    }


def _apply_tamper(tp: Path, mode: str, extra_rows: list[dict]) -> Path:
    if mode == "replaced_inode":
        old_b = tp.read_bytes()
        tmp_f = tp.with_name(f"tmp_rep_{tp.name}")
        tmp_f.write_bytes(old_b + "".join(json.dumps(r) + "\n" for r in extra_rows).encode("utf-8"))
        os.replace(tmp_f, tp)
        return tp
    if mode == "symlink_rejected":
        evil = tp.with_name(f"evil_{tp.name}")
        evil.write_bytes(tp.read_bytes() + "".join(json.dumps(r) + "\n" for r in extra_rows).encode("utf-8"))
        tp.unlink()
        os.symlink(evil, tp)
        return tp
    # uncovered_gap_over_1mb：先写 >1.2MiB 填充行再追加伪造结果，确保超过 1MiB 兜底窗产生真实 gap
    _append_rows(tp, _pad_rows(80, start_step=500, ch="g") + extra_rows)
    assert tp.stat().st_size > transcript_tail.FALLBACK_TAIL_READ_BYTES
    return tp


class FollowupV3Finding8aIntegrityTests(unittest.TestCase):
    def test_v3_direct_helpers_reject_replaced_symlink_and_gap_and_allow_healthy_large_log(self) -> None:
        """直接调用三项 helper：双官方名在替换/symlink/>1MiB 缺口下必拒收；合法大日志追踪位置可命中。"""
        cid = "v3-helper-cid-1"
        sub_id = "sub-v3-helper-1"
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp) / "logs"
                tp = base / fname
                _append_rows(tp, _pad_rows(4, start_step=1, ch="a"))
                p_row = _planner_row(200, cid)
                res_pass = _direct_pass_row(201, cid)
                res_launch = _launch_receipt_row(201, cid, sub_id)
                res_cancel = _cancel_row(201, cid)

                # 健康大日志（无 gap，新增记录紧接 prev_offset 之后且总增幅 <256KiB）
                tp_ok = base / "ok_dir" / fname
                _append_rows(tp_ok, _pad_rows(80, start_step=1, ch="h"))
                st_ok = tp_ok.lstat()
                self.assertGreater(st_ok.st_size, transcript_tail.FALLBACK_TAIL_READ_BYTES)
                _append_rows(tp_ok, [p_row, res_pass])
                with self.subTest(fname=fname, healthy="tool_call_text"):
                    got_txt = transcript_tail.lookup_tool_call_text(
                        tp_ok, cid,
                        prev_dev=st_ok.st_dev, prev_ino=st_ok.st_ino, prev_size=st_ok.st_size, prev_offset=st_ok.st_size,
                    )
                    self.assertIsNotNone(got_txt)
                    self.assertIn("PASS", got_txt or "")

                tp_ok_l = base / "ok_l" / fname
                _append_rows(tp_ok_l, _pad_rows(80, start_step=1, ch="h"))
                st_ok_l = tp_ok_l.lstat()
                _append_rows(tp_ok_l, [p_row, res_launch])
                with self.subTest(fname=fname, healthy="launch_receipt"):
                    got_sub, _ = transcript_tail.lookup_subagent_launch_receipt(
                        tp_ok_l, tool_call_id=cid, launch_step=200, sub_type="research",
                        prev_dev=st_ok_l.st_dev, prev_ino=st_ok_l.st_ino, prev_size=st_ok_l.st_size, prev_offset=st_ok_l.st_size,
                    )
                    self.assertEqual(got_sub, sub_id)

                tp_ok_c = base / "ok_c" / fname
                _append_rows(tp_ok_c, _pad_rows(80, start_step=1, ch="h"))
                st_ok_c = tp_ok_c.lstat()
                _append_rows(tp_ok_c, [p_row, res_cancel])
                with self.subTest(fname=fname, healthy="launch_cancel"):
                    got_cancel, _ = transcript_tail.lookup_subagent_launch_cancellation(
                        tp_ok_c, tool_call_id=cid, launch_step=200, sub_type="research",
                        prev_dev=st_ok_c.st_dev, prev_ino=st_ok_c.st_ino, prev_size=st_ok_c.st_size, prev_offset=st_ok_c.st_size,
                    )
                    self.assertTrue(got_cancel)

                # 无 offset 且 >1MiB 必须一律拒收
                for kind, extra in (("pass", [p_row, res_pass]), ("launch", [p_row, res_launch]), ("cancel", [p_row, res_cancel])):
                    tp_nooff = base / f"nooff_{kind}" / fname
                    _append_rows(tp_nooff, _pad_rows(80, start_step=1, ch="n") + extra)
                    with self.subTest(fname=fname, mode="oversized_no_offset", kind=kind):
                        if kind == "pass":
                            self.assertIsNone(transcript_tail.lookup_tool_call_text(tp_nooff, cid))
                        elif kind == "launch":
                            self.assertEqual(
                                transcript_tail.lookup_subagent_launch_receipt(tp_nooff, tool_call_id=cid, launch_step=200, sub_type="research"),
                                ("", None),
                            )
                        else:
                            self.assertEqual(
                                transcript_tail.lookup_subagent_launch_cancellation(tp_nooff, tool_call_id=cid, launch_step=200, sub_type="research"),
                                (False, None),
                            )

                # 三类篡改/缺口（带真实 prev_dev/ino/size/offset）必须一律拒收
                for mode in ("replaced_inode", "symlink_rejected", "uncovered_gap_over_1mb"):
                    for kind, extra in (("pass", [p_row, res_pass]), ("launch", [p_row, res_launch]), ("cancel", [p_row, res_cancel])):
                        tp_bad = base / f"bad_{mode}_{kind}" / fname
                        _append_rows(tp_bad, _pad_rows(4, start_step=1, ch="a"))
                        st_b = tp_bad.lstat()
                        _apply_tamper(tp_bad, mode, extra)
                        with self.subTest(fname=fname, mode=mode, kind=kind):
                            if kind == "pass":
                                self.assertIsNone(
                                    transcript_tail.lookup_tool_call_text(
                                        tp_bad, cid,
                                        prev_dev=st_b.st_dev, prev_ino=st_b.st_ino, prev_size=st_b.st_size, prev_offset=st_b.st_size,
                                    )
                                )
                            elif kind == "launch":
                                self.assertEqual(
                                    transcript_tail.lookup_subagent_launch_receipt(
                                        tp_bad, tool_call_id=cid, launch_step=200, sub_type="research",
                                        prev_dev=st_b.st_dev, prev_ino=st_b.st_ino, prev_size=st_b.st_size, prev_offset=st_b.st_size,
                                    ),
                                    ("", None),
                                )
                            else:
                                self.assertEqual(
                                    transcript_tail.lookup_subagent_launch_cancellation(
                                        tp_bad, tool_call_id=cid, launch_step=200, sub_type="research",
                                        prev_dev=st_b.st_dev, prev_ino=st_b.st_ino, prev_size=st_b.st_size, prev_offset=st_b.st_size,
                                    ),
                                    (False, None),
                                )

    def test_v3_engine_reconcile_rejects_untrusted_late_direct_launch_and_cancel(self) -> None:
        """真实 Pre + 空 Post + 延迟 Stop：不可信日志上的直返 PASS、启动回执与 CANCELED 必须保留 pending 不认证不退休。"""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("replaced_inode", "symlink_rejected", "uncovered_gap_over_1mb"):
                for scenario in ("late_direct_pass", "late_launch_receipt", "pre_launch_cancel"):
                    with self.subTest(fname=fname, mode=mode, scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                        data_dir = Path(tmp) / "data"
                        repo = Path(tmp) / "repo"
                        _init_git_repo(repo)
                        conv_id = f"v3-{fname.replace('.', '-')}-{mode}-{scenario}"
                        tp = _setup_ready_for_blind_review(data_dir, repo, conv_id, fname)
                        cid = f"br-{scenario[:4]}-1"
                        sub_id = "sub-v3-untrusted-1"
                        br_call = {"id": cid, "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                        c_key = fingerprint(cid)
                        process_hook_event(
                            {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                            data_dir=data_dir,
                        )
                        s_pre = load_session(conv_id, data_dir=data_dir)
                        orig_pos = dict((s_pre["dispatchLedger"][c_key]).get("lastCheckedPosition") or {})
                        self.assertIsNotNone(orig_pos.get("offset"))

                        if scenario in ("late_direct_pass", "late_launch_receipt"):
                            # 空 PostToolUse 保留 pendingBlindReviews[c_key].postSeen=True（触发 engine.py:971 与 :990）
                            process_hook_event(
                                {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                                data_dir=data_dir,
                            )
                            s_post = load_session(conv_id, data_dir=data_dir)
                            self.assertIn(c_key, s_post["pendingBlindReviews"])
                            self.assertTrue(s_post["pendingBlindReviews"][c_key].get("postSeen"))
                            extra = (
                                [_planner_row(20, cid), _direct_pass_row(21, cid)]
                                if scenario == "late_direct_pass"
                                else [_planner_row(20, cid), _launch_receipt_row(21, cid, sub_id)]
                            )
                        else:
                            # 仅 PreToolUse，无 PostToolUse（触发 engine.py:930 阶段 0 启动前取消检查）
                            extra = [_planner_row(20, cid), _cancel_row(21, cid)]

                        _apply_tamper(tp, mode, extra)
                        process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                        s_end = load_session(conv_id, data_dir=data_dir)
                        self.assertIn(c_key, s_end.get("pendingBlindReviews") or {}, f"{scenario}/{mode}: 不可信日志绝不得退休 pendingBlindReviews")
                        self.assertFalse(bool(s_end.get("postPlanReviewDone")), f"{scenario}/{mode}: 绝不得认证通过")
                        self.assertNotEqual((s_end.get("blindReview") or {}).get("status"), "passed")
                        p_ent = s_end["pendingBlindReviews"][c_key]
                        self.assertFalse(bool(p_ent.get("launched")), f"{scenario}/{mode}: 不可信日志绝不得标记 launched=True")
                        self.assertFalse(str(p_ent.get("subagentId") or ""), f"{scenario}/{mode}: 不可信日志绝不得写入 subagentId")
                        led = s_end["dispatchLedger"][c_key]
                        self.assertTrue(led.get("active"), f"{scenario}/{mode}: 台账必须保持 active=True")
                        self.assertFalse(bool(led.get("cancelled")), f"{scenario}/{mode}: 不可信日志绝不得标记 cancelled=True")
                        self.assertEqual(led.get("lastCheckedPosition"), orig_pos, f"{scenario}/{mode}: 不得推进原启动位置")

    def test_v3_post_tool_use_missing_result_rejects_untrusted_and_keeps_start_position(self) -> None:
        """真实 PostToolUse 缺失 result（engine.py:690 / :3620 / :3778）：不可信日志绝不采信直返 PASS 或启动回执且保留原启动位置。"""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for mode in ("replaced_inode", "symlink_rejected", "uncovered_gap_over_1mb"):
                with self.subTest(fname=fname, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"v3-post-{fname.replace('.', '-')}-{mode}"
                    tp = _setup_ready_for_blind_review(data_dir, repo, conv_id, fname)
                    cid = "br-post-miss-1"
                    br_call = {"id": cid, "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                    c_key = fingerprint(cid)
                    process_hook_event(
                        {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                        data_dir=data_dir,
                    )
                    orig_pos = dict(load_session(conv_id, data_dir=data_dir)["dispatchLedger"][c_key]["lastCheckedPosition"])
                    _apply_tamper(tp, mode, [_planner_row(20, cid), _direct_pass_row(21, cid)])

                    process_hook_event(
                        {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 20, "toolCall": br_call},
                        data_dir=data_dir,
                    )
                    s_end = load_session(conv_id, data_dir=data_dir)
                    self.assertFalse(bool(s_end.get("postPlanReviewDone")))
                    self.assertNotEqual((s_end.get("blindReview") or {}).get("status"), "passed")
                    self.assertIn(c_key, s_end.get("pendingBlindReviews") or {})
                    led = s_end["dispatchLedger"][c_key]
                    self.assertTrue(led.get("active"))
                    self.assertEqual(led.get("lastCheckedPosition"), orig_pos)

    def test_v3_healthy_large_log_controls_both_official_names_and_inbox_fallback(self) -> None:
        """健康大日志（>1.2MiB 且新增记录在合法追踪 prev_offset 后 <256KiB）正例对照 + 独立 inbox 兜底保留验证。"""
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            for scenario in ("late_direct_pass", "late_launch_receipt", "pre_launch_cancel", "post_missing_result_pass"):
                with self.subTest(fname=fname, scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                    data_dir = Path(tmp) / "data"
                    repo = Path(tmp) / "repo"
                    _init_git_repo(repo)
                    conv_id = f"v3-ok-{fname.replace('.', '-')}-{scenario}"
                    tp = _setup_ready_for_blind_review(data_dir, repo, conv_id, fname, initial_pad_rows=80)
                    self.assertGreater(tp.stat().st_size, transcript_tail.FALLBACK_TAIL_READ_BYTES)
                    cid = f"br-ok-{scenario[:4]}-1"
                    sub_id = "sub-v3-ok-1"
                    br_call = {"id": cid, "name": "invoke_subagent", "args": {"TypeName": "research", "Role": "Blind Reviewer", "Prompt": "只读盲审"}}
                    c_key = fingerprint(cid)
                    process_hook_event(
                        {"hookEventName": "PreToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 200, "toolCall": br_call},
                        data_dir=data_dir,
                    )
                    if scenario == "late_direct_pass":
                        process_hook_event(
                            {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 200, "toolCall": br_call},
                            data_dir=data_dir,
                        )
                        _append_rows(tp, [_planner_row(200, cid), _direct_pass_row(201, cid)])
                        process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                        s_end = load_session(conv_id, data_dir=data_dir)
                        self.assertEqual(s_end["blindReview"]["status"], "passed")
                        self.assertTrue(s_end["postPlanReviewDone"])
                        self.assertNotIn(c_key, s_end.get("pendingBlindReviews") or {})
                    elif scenario == "late_launch_receipt":
                        process_hook_event(
                            {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 200, "toolCall": br_call},
                            data_dir=data_dir,
                        )
                        _append_rows(tp, [_planner_row(200, cid), _launch_receipt_row(201, cid, sub_id)])
                        process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                        s_end = load_session(conv_id, data_dir=data_dir)
                        self.assertTrue(s_end["pendingBlindReviews"][c_key].get("launched"))
                        self.assertEqual(s_end["pendingBlindReviews"][c_key].get("subagentId"), sub_id)
                    elif scenario == "pre_launch_cancel":
                        _append_rows(tp, [_planner_row(200, cid), _cancel_row(201, cid)])
                        process_hook_event(
                            {"hookEventName": "Stop", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "fullyIdle": True},
                            data_dir=data_dir,
                        )
                        s_end = load_session(conv_id, data_dir=data_dir)
                        self.assertNotIn(c_key, s_end.get("pendingBlindReviews") or {})
                        self.assertTrue(s_end["dispatchLedger"][c_key].get("cancelled"))
                    else:
                        _append_rows(tp, [_planner_row(200, cid), _direct_pass_row(201, cid)])
                        process_hook_event(
                            {"hookEventName": "PostToolUse", "conversationId": conv_id, "workspacePaths": [str(repo)], "transcriptPath": str(tp), "stepIdx": 200, "toolCall": br_call},
                            data_dir=data_dir,
                        )
                        s_end = load_session(conv_id, data_dir=data_dir)
                        self.assertEqual(s_end["blindReview"]["status"], "passed")
                        self.assertTrue(s_end["postPlanReviewDone"])

        # 独立 inbox 兜底保留对照：规划行缺失/无 callId 回执但 inbox sourceMetadata.tool 联合校验合法时仍可恢复
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            parent_id = "parent-v3-inbox"
            sub_id = "sub-v3-inbox-1"
            cid = "br-inbox-cid-1"
            tp = brain / parent_id / ".system_generated" / "logs" / "transcript.jsonl"
            from hooks.engine import _parse_subagent_dispatch_meta
            role = "Blind Reviewer"
            prompt = "只读盲审"
            _, _, _, _, task_fp = _parse_subagent_dispatch_meta(
                "invoke_subagent", {"TypeName": "research", "Role": role, "Prompt": prompt}
            )
            _append_rows(
                tp,
                [
                    {
                        "step_index": 19,
                        "type": "PLANNER_RESPONSE",
                        "source": "MODEL",
                        "status": "DONE",
                        "truncated_fields": ["tool_calls"],
                        "tool_calls": [{"id": cid, "name": "invoke_subagent", "args": {"TypeName": "research", "Role": role, "Prompt": "<truncated 120 bytes>"}}],
                    },
                    {
                        "step_index": 20,
                        "type": "GENERIC",
                        "source": "SYSTEM",
                        "status": "DONE",
                        "content": f'Created the following subagent:\n{{"conversationId": "{sub_id}"}}',
                    },
                ],
            )
            inbox_file = brain / sub_id / ".system_generated" / "messages" / "m1.json"
            inbox_file.parent.mkdir(parents=True, exist_ok=True)
            inbox_file.write_text(
                json.dumps(
                    {
                        "sender": parent_id,
                        "recipient": sub_id,
                        "content": prompt,
                        "sourceMetadata": {
                            "tool": {
                                "conversationId": parent_id,
                                "stepIndex": 20,
                                "toolCall": {
                                    "id": cid,
                                    "name": "invoke_subagent",
                                    "argumentsJson": json.dumps(
                                        {"TypeName": "research", "Role": role, "Prompt": prompt},
                                        ensure_ascii=False,
                                    ),
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            # 先确认 symlink 父路径/非官方名仍拒收
            fake_tp = tp.with_name("fake_inbox.jsonl")
            fake_tp.write_bytes(tp.read_bytes())
            self.assertEqual(
                transcript_tail.lookup_verified_subagent_launch_via_inbox(
                    fake_tp, parent_conversation_id=parent_id, tool_call_id=cid, launch_step=20, sub_type="research", task_fp=task_fp,
                ),
                ("", None),
            )
            # 官方路径合法恢复（验证未被 V3 破坏）
            got_sub_ok, got_step_ok = transcript_tail.lookup_verified_subagent_launch_via_inbox(
                tp, parent_conversation_id=parent_id, tool_call_id=cid, launch_step=20, sub_type="research", task_fp=task_fp,
            )
            self.assertEqual(got_sub_ok, sub_id)
            self.assertEqual(got_step_ok, 20)


if __name__ == "__main__":
    unittest.main()
