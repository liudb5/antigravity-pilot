"""真实宿主输出形状、异步回执恢复、同版本构建与交接正文的回归。"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from core import execution_receipt as er
from hooks import state, transcript_tail


def _output(count=750):
    lines = []
    for i in range(count):
        name = f"test_item_{i} (test_app.Worker.test_item_{i})"
        if i < 457:
            lines.append(name + "\n用例说明，含括号 (a, b) ... ok")
        elif i == 638:
            lines.append(name + " ... Verified local archive / SHA-256, contents and assertions\nok")
        else:
            lines.append(name + " ... ok")
    return ("\n".join(lines) + "\n\n" + "-" * 70 + f"\nRan {count} tests in 10.117s\n\nOK\n").replace("\n", "\r\n")


def _receipt(cases):
    return er.build_execution_receipt(
        execution_id="event:204:713", event_key="event", project="agy-pilot",
        parent_session="conv-accept", revision=204, plan_id="plan-27-affffe64",
        worktree={"status": "ok", "kind": "git", "scopeId": "src", "digest": "a" * 32},
        build_identity={"version": "1.4.1", "buildDigest": "b" * 64},
        runtime_identity=er.compute_runtime_identity(),
        command="python3 -m unittest", command_args="-m unittest",
        inputs_digest="a" * 32, dependencies_digest="b" * 64, tests_digest="c" * 64,
        fixtures_digest="d" * 64, policy_digest="e" * 32,
        result_status="passed", exit_code=0, test_cases=cases, test_cases_complete=True,
        skipped_count=0, log_digest="f" * 64, seq=713, step=3443, source="transcript_async",
    )


class FullEvidenceTests(unittest.TestCase):
    def test_multiline_large_unittest_evidence(self):
        out = _output()
        data = er.extract_real_execution_evidence(out)
        self.assertTrue(data["testCasesComplete"], data["evidenceGaps"])
        self.assertEqual(data["logDigest"], hashlib.sha256(out.encode()).hexdigest())
        self.assertEqual(data["skippedCount"], 0)
        self.assertEqual(data["testCases"], [f"test_item_{i} (test_app.Worker.test_item_{i})" for i in range(750)])

    def test_failures_and_skips_are_not_silently_lost(self):
        raw = ("test_a (mod.C.test_a)\n说明 ... skipped 'offline'\n"
               "test_b (mod.C.test_b) ... FAIL\nRan 2 tests in 0.3s\n\nFAILED (failures=1, skipped=1)\n")
        info = er.extract_real_execution_evidence(raw)
        self.assertEqual(info["skippedCount"], 1)
        self.assertTrue(info["testCasesComplete"])
        self.assertEqual(len(info["testCases"]), 2)
        for damaged in (raw.replace("skipped=1", "skipped=0"), raw.replace(" ... FAIL", " ... "),
                        raw.replace("FAILED (failures=1, skipped=1)", "OK (skipped=1)")):
            with self.subTest(damaged=damaged):
                self.assertFalse(er.extract_real_execution_evidence(damaged)["testCasesComplete"])

    def test_untrusted_summaries_and_missing_ids_do_not_count(self):
        raw = _output(3)
        for invalid in (raw.replace("Ran 3", "Ran 4"), raw.replace("test_item_2", "test_item_1"),
                        raw.replace("说明", "<truncated 2 bytes>"), raw + raw, raw.replace("OK", ""),
                        raw.replace(" ... ok", " ... FAIL", 1)):
            with self.subTest(fragment=invalid[:55]):
                self.assertFalse(er.extract_real_execution_evidence(invalid)["testCasesComplete"])
        ev = er.extract_real_execution_evidence(raw, max_bytes=len(raw.encode()) - 1)
        self.assertTrue(ev["logTruncated"])
        self.assertFalse(ev["testCasesComplete"])

    def test_inventory_survives_storage_without_prefix_aliases_or_silent_loss(self):
        names = ["test_" + "x" * 123 + str(i) for i in range(750)]
        rec = _receipt(names)
        stored, = er.sanitize_execution_receipts([rec])
        self.assertEqual(len(stored["testCases"]), 750)
        self.assertEqual(len(set(stored["testCases"])), 750)
        self.assertEqual(stored["testCases"], rec["testCases"])
        self.assertTrue(stored["testCasesComplete"])
        self.assertFalse(stored["queryOnly"])
        self.assertTrue(all(len(x) <= 120 for x in stored["testCases"]))
        for cases in (["a", "a"], ["a", ""], ["a", None], [str(i) for i in range(10000)]):
            with self.subTest(count=len(cases)):
                for bad in (_receipt(cases), dict(rec, testCases=cases)):
                    reload, = er.sanitize_execution_receipts([bad])
                    self.assertFalse(reload["testCasesComplete"])
                    self.assertTrue(reload["queryOnly"])
                    self.assertFalse(reload["reusable"])

    def test_same_version_different_runtime_instructions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "plugin.json").write_text('{"version":"1.4.1"}')
            for rel in ("agents/reviewer.md", "skills/review/SKILL.md"):
                with self.subTest(path=rel):
                    f = root / rel
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text("v1")
                    before = er.compute_build_identity(root)
                    f.write_text("v2")
                    self.assertNotEqual(before["buildDigest"], er.compute_build_identity(root)["buildDigest"])

    def test_build_identity_racy_safe_cache_hit_invalidation_and_error_isolation(self):
        """超过 2 秒保护窗的老文件应命中缓存零重读；增删/改写/符号链接/竞态窗内等长覆写/读取异常均须失效。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pj = root / "plugin.json"
            eng = root / "hooks" / "engine.py"
            sk = root / "skills" / "demo" / "SKILL.md"
            for p, content in (
                (pj, '{"version":"1.5.2"}'),
                (eng, "X = 1\n"),
                (sk, "# skill\n"),
            ):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            # 将文件 mtime 回拨 10 秒，使其处于 Racy-Git 安全窗之外
            old_ts = time.time() - 10.0
            for p in (pj, eng, sk):
                os.utime(p, (old_ts, old_ts))

            first = er.compute_build_identity(root)
            self.assertEqual(first["version"], "1.5.2")
            self.assertEqual(first["fileCount"], 3)
            self.assertTrue(first["buildDigest"])

            # 二次调用必须命中缓存，严禁再次 read_bytes 读盘；且修改返回 dict 不污染缓存
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("应命中 stat 缓存，不得重读磁盘")):
                second = er.compute_build_identity(root)
            self.assertEqual(second, first)
            second["buildDigest"] = "tampered"
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("缓存副本不得被外部改写")):
                third = er.compute_build_identity(root)
            self.assertEqual(third["buildDigest"], first["buildDigest"])

            # 新增文件立即失效重算
            extra = root / "core" / "extra.py"
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_text("A = 1\n", encoding="utf-8")
            after_add = er.compute_build_identity(root)
            self.assertEqual(after_add["fileCount"], 4)
            self.assertNotEqual(after_add["buildDigest"], first["buildDigest"])

            # 2 秒保护窗内同长度连续覆写绝不命中陈旧缓存
            extra.write_text("A = 2\n", encoding="utf-8")
            after_racy = er.compute_build_identity(root)
            self.assertNotEqual(after_racy["buildDigest"], after_add["buildDigest"])

            # 删除文件立即失效重算并恢复原摘要
            extra.unlink()
            after_del = er.compute_build_identity(root)
            self.assertEqual(after_del["buildDigest"], first["buildDigest"])

            # 替换为符号链接时排除符号链接并立即失效
            if os.name != "nt":
                real_copy = root / "outside_skill.md"
                sk.rename(real_copy)
                try:
                    sk.symlink_to(real_copy)
                except OSError:
                    real_copy.rename(sk)
                else:
                    after_symlink = er.compute_build_identity(root)
                    self.assertEqual(after_symlink["fileCount"], 2)
                    self.assertNotEqual(after_symlink["buildDigest"], first["buildDigest"])
                    sk.unlink()
                    real_copy.rename(sk)
                    os.utime(sk, (old_ts, old_ts))

            # 读取抛 OSError 时返回空摘要并清理旧缓存，后续恢复后正常重算
            cache_key = str(root.resolve())
            with mock.patch.object(Path, "read_bytes", side_effect=OSError("io fail")):
                eng.write_text("X = 2\n", encoding="utf-8")
                failed = er.compute_build_identity(root)
            self.assertEqual(failed["buildDigest"], "")
            self.assertEqual(failed["fileCount"], 0)
            self.assertNotIn(cache_key, er._BUILD_IDENTITY_CACHE)
            recovered = er.compute_build_identity(root)
            self.assertTrue(recovered["buildDigest"])
            self.assertNotEqual(recovered["buildDigest"], first["buildDigest"])

            # 删除 plugin.json 变为不可缓存时必须清理旧槽位；resolve 抛 RuntimeError 时安全降级
            pj.unlink()
            no_pj = er.compute_build_identity(root)
            self.assertEqual(no_pj["version"], "0.0.0")
            self.assertNotIn(cache_key, er._BUILD_IDENTITY_CACHE)
            pj.write_text('{"version":"1.5.2"}', encoding="utf-8")
            with mock.patch.object(Path, "resolve", side_effect=RuntimeError("symlink loop")):
                loop_res = er.compute_build_identity(root)
            self.assertEqual(loop_res["version"], "1.5.2")
            self.assertTrue(loop_res["buildDigest"])

    def test_build_identity_cache_bounded_fifo_eviction(self):
        """构建身份缓存条目数不得超过 _BUILD_IDENTITY_CACHE_MAX 上限。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            limit = er._BUILD_IDENTITY_CACHE_MAX
            for idx in range(limit + 3):
                r = base / f"plug_{idx}"
                r.mkdir(parents=True, exist_ok=True)
                (r / "plugin.json").write_text(f'{{"version":"1.5.{idx}"}}', encoding="utf-8")
                er.compute_build_identity(r)
            self.assertLessEqual(len(er._BUILD_IDENTITY_CACHE), limit)

    def test_handoff_body_includes_actual_receipt_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = state.load_session("conv-accept", data_dir=tmp)
            s.update(revision=204, planId="plan-27-affffe64",
                     executionReceipts=[dict(_receipt(["one"]), conflict=True)])
            state.save_session(s, data_dir=tmp)
            out = state.build_session_handoff_markdown("conv-accept", data_dir=tmp)
            v = out["receiptSummary"]
            self.assertEqual(v["conflictCount"], 1)
            self.assertEqual(v["receiptState"], "reconciled_with_issue")
            self.assertIn(v["receiptState"], out["markdown"])
            self.assertIn(v["recoveryAction"], out["markdown"])
            self.assertIn("冲突 1", out["markdown"])
            self.assertNotIn("event:204:713", out["markdown"])


class NativeOutputTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        home = mock.patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        self.parent = "11111111-1111-4111-8111-111111111111"
        root = self.home / ".gemini/antigravity/brain" / self.parent / ".system_generated"
        self.tp = root / "logs/transcript.jsonl"
        self.log = root / "tasks/task-10.log"
        self.step_file = root / "steps/10/output.txt"
        for f in (self.tp, self.log, self.step_file):
            f.parent.mkdir(parents=True, exist_ok=True)
        self.raw = _output()
        self.log.write_bytes(self.raw.encode())
        self.full = "Duration: 10s\nCommand exited with code 0.\n\nCommand output:\n" + self.raw
        self.step_file.write_bytes(self.full.encode())
        self.task = self.parent + "/task-10"
        self.run = dict(step_index=10, type="GENERIC", status="RUNNING", source="MODEL",
                        content=("Created At: 2026-12-23T15:22:13+08:00\n"
                                 f"Tool is running as a background task with task id: {self.task}\n"
                                 "Task Description: python3 -m unittest\n"
                                 f"Task logs are available at: {self.log.as_uri()}\nLog output:\n" + self.raw[:320]))
        preview = self.full[:256] + "\n<truncated 512 bytes>\n" + self.full[-150:]
        self.done = dict(step_index=19, source="SYSTEM", type="SYSTEM_MESSAGE", status="DONE",
                         content=("<SYSTEM_MESSAGE>\n"
                                  f'[Message] timestamp=2026-12-23T07:54:52Z sender={self.task} priority=MESSAGE_PRIORITY_HIGH content=Task id "{self.task}" finished with result:\n'
                                  "The tool's output was truncated due to being too long. "
                                  f"You can find the full output in a file at {self.step_file.as_uri()}.\n\n"
                                  f"Here is a preview with the middle of the output truncated:\n{preview}\n"
                                  f"Log: {self.log.as_uri()}\n</SYSTEM_MESSAGE>"))

    def lookup(self, *rows):
        self.tp.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
        return transcript_tail.lookup_result_text(self.tp, step=10)

    def test_bound_terminal_files_not_running_preview_both_names(self):
        for name in ("transcript.jsonl", "transcript_full.jsonl"):
            with self.subTest(name=name):
                self.tp = self.tp.with_name(name)
                raw, gap = self.lookup(self.run, self.done)
                self.assertFalse(gap)
                self.assertEqual(hashlib.sha256(raw.encode()).digest(), hashlib.sha256(self.raw.encode()).digest())
                self.assertTrue(er.extract_real_execution_evidence(raw)["testCasesComplete"])

    def test_mismatched_receipt_never_uses_running_output(self):
        for changed in (dict(self.done, source="MODEL"), dict(self.done, step_index=8),
                        dict(self.done, content=self.done["content"].replace("sender=", "sender=other")),
                        dict(self.done, content=self.done["content"].replace("/steps/10/", "/steps/11/")),
                        dict(self.done, content=self.done["content"].replace("code 0.", "code 1.")),
                        dict(self.done, content=self.done["content"].replace("test_item_0", "test_item_9"))):
            with self.subTest(field=str(changed)[:64]):
                self.assertEqual(self.lookup(self.run, changed), ("", True))
        self.assertEqual(self.lookup(self.run, self.done, dict(self.done, step_index=21,
                         content=self.done["content"].replace("code 0.", "code 1."))), ("", True))
        self.assertEqual(self.lookup(self.run, self.done, dict(self.done, step_index=22,
                         content=self.done["content"].replace("finished with", "was canceled with"))), ("", True))

    def test_rejects_mismatch_symlink_and_oversize(self):
        self.log.write_bytes(self.raw.replace("test_item_320", "test_item_321").encode())
        self.assertEqual(self.lookup(self.run, self.done), ("", True))
        self.log.write_bytes(self.raw.encode())
        self.step_file.write_bytes(self.full.encode() + b" " * er.MAX_LOG_EVIDENCE_BYTES)
        self.assertEqual(self.lookup(self.run, self.done), ("", True))
        self.step_file.write_bytes(self.full.encode())
        copy = self.home / "outside.log"
        self.log.rename(copy)
        try:
            self.log.symlink_to(copy)
        except OSError:
            return
        self.assertEqual(self.lookup(self.run, self.done), ("", True))


    def test_repeated_terminal_is_idempotent_and_full_marker_counts_bytes(self):
        total = len(self.full.encode())
        gap = total - len(self.full[:256].encode()) - len(self.full[-150:].encode())
        marker = f"<truncated {gap} of {total} bytes from the middle of the output>"
        done = dict(self.done, content=self.done["content"].replace("<truncated 512 bytes>", marker))
        self.assertEqual(self.lookup(self.run, done, done), (self.raw, False))
        for bad in (marker.replace(str(total), str(total - 1)), marker.replace(str(gap), str(gap + 1))):
            changed = dict(done, content=done["content"].replace(marker, bad))
            self.assertEqual(self.lookup(self.run, changed), ("", True))

    def test_mixed_protocol_does_not_erase_skips_or_failures(self):
        raw = "test_a (mod.C.test_a) ... skipped 'offline'\nRan 1 test in 0.1s\n\nOK (skipped=1)\n"
        panel = 'PILOT_CASES_V1 {"cases":["one"],"skipped":0}\n'
        for data in (raw + panel, panel + raw, panel + panel):
            self.assertFalse(er.extract_real_execution_evidence(data)["testCasesComplete"])

    def test_subtest_failure_counts_are_bound_to_parent(self):
        name = "test_a (mod.C.test_a)"
        text = (f"{name} ... \n  {name} (i=0) ... FAIL\n  {name} (i=1) ... ERROR\n"
                "Ran 1 test in 0.01s\n\nFAILED (failures=1, errors=1)\n")
        info = er.extract_real_execution_evidence(text)
        self.assertTrue(info["testCasesComplete"])
        self.assertEqual(info["testCases"], [name])
        for broken in (text.replace("errors=1", "errors=0"), text.replace("  " + name, "  test_a (mod.D.test_a)")):
            self.assertFalse(er.extract_real_execution_evidence(broken)["testCasesComplete"])

    def test_long_history_requires_original_launch_anchor(self):
        self.tp.write_text(json.dumps({"step_index": 1, "content": "x" * er.MAX_LOG_EVIDENCE_BYTES}) + "\n")
        before = self.tp.stat()
        with self.tp.open("a", encoding="utf-8") as f:
            for row in (self.run, self.done):
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        anchor = dict(prev_dev=before.st_dev, prev_ino=before.st_ino, prev_size=before.st_size, prev_offset=before.st_size)
        self.assertEqual(transcript_tail.lookup_result_text(self.tp, step=10), ("", True))
        self.assertEqual(transcript_tail.lookup_result_text(self.tp, step=10, **anchor), (self.raw, False))
        for changed in ({"prev_ino": 0}, {"prev_offset": 0}, {"parent_session": "other"}, {"expected_exit": 1}):
            self.assertEqual(transcript_tail.lookup_result_text(self.tp, step=10, **dict(anchor, **changed)), ("", True))
