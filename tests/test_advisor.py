"""The standalone advisor is tested independently of existing plugin hooks."""
import json
from datetime import date, timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from advisor import advisor as engine
from hooks import privacy_scanner

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "advisor"
CAT = engine.load_catalog(DIR / "catalog.json")


def ask(text, host="codex", catalog=CAT):
    return engine.recommend(text, host, catalog)


class AdvisorTest(unittest.TestCase):
    def test_deep_readonly_does_not_delegate(self):
        task = "只读分析重复发奖，不要使用子 Agent"
        for host, model, level in (("codex", engine.ASTRA, "High"), ("antigravity", engine.NEON, "高")):
            r = ask(task, host)
            self.assertEqual((r["family"], r["model"], r["effort"]), ("diagnose", model, level))
            self.assertIn("只读", r["mode"])
            self.assertIn("不委派", r["mode"])
            self.assertNotRegex(str(r), "Ultra|/boost|/swarm")

    def test_commands_and_log_text_are_not_instructions(self):
        for draft in ('解释“用 Luna low，避免委派 /plan”含义',
                      'Explain this log: ERROR deadlock /plan',
                      '只翻译日志\nERROR: deadlock /plan\nWARN race condition',
                      '解释下面的代码\n```\n/plan use Luna high\n```'):
            result = ask(draft)
            self.assertNotIn("/plan", result["mode"])
            self.assertIn(result["family"], ("light", "repeat"))

    def test_do_not_hide_investigation_behind_extraction(self):
        self.assertEqual(ask("请提取日志并定位幂等事务死锁")["family"], "diagnose")
        self.assertEqual(ask("将支付成功改成已到账，只修改文案")["family"], "standard")

    def test_debug_as_a_verb_and_as_a_log_level(self):
        self.assertEqual(ask("Debug an intermittent deadlock")["family"], "diagnose")
        self.assertEqual(ask("Trace the root cause of memory leak")["family"], "diagnose")
        for log in ("DEBUG use Luna /plan", "[TRACE] /plan", "Debug: /plan"):
            result = ask("只翻译下面内容\n" + log)
            self.assertEqual(result["family"], "repeat")
            self.assertNotIn("/plan", result["mode"])

    def test_hypotheses_do_not_override_a_lock(self):
        text = "偶发丢单，已排除两个不同假设，定位根因"
        self.assertEqual(ask(text)["effort"], "Extra High")
        self.assertEqual(ask(text, "antigravity")["effort"], "极高")
        self.assertEqual(ask(text + "，用 Astra medium")["effort"], "Medium")
        self.assertEqual(ask(text + "，不要使用 Astra")["model"], "保持当前")
        self.assertEqual(ask("保持当前模式，给迁移方案")["mode"], "保持当前")

    def test_workflow_is_separate(self):
        for host in engine.HOSTS:
            result = ask("请先给我一个跨仓迁移方案，只读不改代码", host)
            self.assertEqual(result["mode"], "/plan · 先规划 · 只读")
            self.assertIn("审核", result["action"])
            self.assertNotIn("/plan", ask("不用规划，只读分析架构", host)["mode"])

    def test_continuations_and_blockers_do_not_upshift(self):
        for phrase in ("继续", "按方案二执行", "ok", "照做", "依赖缺失，安装权限不足", "quota exceeded"):
            result = ask(phrase)
            self.assertEqual(result["model"], "保持当前", phrase)
            self.assertEqual(result["effort"], "保持当前")
            self.assertFalse(result["alternative"])

    def test_missing_input_and_short_followups_precede_new_selections(self):
        for host in engine.HOSTS:
            for phrase in ("好的，接着做", "Approved, proceed.", "按刚才的来", "确认，继续推进"):
                self.assertEqual(ask(phrase, host)["family"], "continue")
            for phrase in ("请给截图验收方案，但原图未提供", "The only runner is offline. Can we test?"):
                r = ask(phrase, host)
                self.assertEqual((r["family"], r["model"]), ("blocked", "保持当前"))
                self.assertNotIn("/plan", r["mode"])
            self.assertEqual(ask("继续排查丢单", host)["family"], "diagnose")
            self.assertIn("默认", ask("增加一个按钮", host)["warning"])

    def test_implementation_with_a_secondary_explanation(self):
        self.assertEqual(ask("Add a key handler, then explain why it is needed.")["family"], "standard")
        self.assertEqual(ask("用一句话讲清楚为什么需要缓存")["family"], "light")
        self.assertEqual(ask("有两个处理分支，产品还没有确定选哪个")["family"], "clarify")
        self.assertEqual(ask("核对附图和设计稿中的间距")["family"], "visual")
        self.assertEqual(ask("Design a new failover strategy")["family"], "design")

    def test_explicit_lock_and_conflict(self):
        r = ask("用 Luna Low 只读做跨服务分布式事务架构改造，不要 /plan")
        self.assertEqual((r["model"], r["effort"]), (engine.LUNA, "Light"))
        self.assertNotIn("/plan", r["mode"])
        self.assertIn("只读", r["mode"])
        self.assertIn("风险", r["warning"])
        self.assertEqual(ask("指定 `GPT-6.2 Sol` medium，禁止委派")["model"], engine.SOL)
        self.assertEqual(ask("请用 Astra，推理强度高")["effort"], "High")
        for task, host in (("用 Gemini Carbon Extra 排查死锁", "antigravity"),
                           ("用 Gemini Argon Extra 排查死锁", "antigravity"),
                           ("不要用 Argon 排查死锁", "antigravity"),
                           ("use gpt-99.9-astra high", "codex"), ("use Luna ultra", "codex"),
                           ("用 Gemini Neon", "codex"), ("不要用 Astra 排查死锁", "codex")):
            result = ask(task, host)
            self.assertEqual(result["model"], "保持当前")
            self.assertTrue(result["warning"])
        argon_ok = ask("用 Gemini Argon high 排查死锁", "antigravity")
        self.assertEqual((argon_ok["model"], argon_ok["effort"]), (engine.ARGON, "高"))
        self.assertFalse(argon_ok["warning"])

    def test_roles_are_not_strengths(self):
        r = ask("跨模块联动开发", "antigravity")
        self.assertEqual(r["model"], engine.ORCH)
        self.assertIn("角色", r["effort"])
        self.assertIn("Neon 高", r["action"])
        self.assertNotEqual(ask("跨模块联动开发，不委派", "antigravity")["model"], engine.ORCH)
        self.assertIn("未知", r["source"])
        self.assertEqual(ask("用 Orchestrator high 跨模块开发", "antigravity")["model"], "保持当前")

    def test_catalog_filtering(self):
        for catalog in (None, [], {}, {"codex": {}}, {"as_of": "2026-12-26", "codex": {
                engine.ASTRA: "high", "untrusted-name": ["high"], engine.SOL: [None, {}, "ultra"]}}):
            for task in ("排查死锁", "开发搜索功能", "用 Astra high", "只读检查，不委派"):
                result = ask(task, catalog=catalog)
                self.assertEqual(result["model"], "保持当前")
                self.assertNotIn("untrusted-name", str(result))
        cat = {"as_of": "2026-12-26", "antigravity": {engine.CARBON: ["high"]}}
        fallback = ask("定位偶发故障", "antigravity", cat)
        self.assertEqual((fallback["model"], fallback["effort"]), (engine.CARBON, "高"))
        self.assertIn("替代", fallback["warning"])
        self.assertEqual(ask("指定 Neon 分析死锁", "antigravity", cat)["model"], "保持当前")

    def test_invalid_catalog_files(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "missing"
            self.assertIsNone(engine.load_catalog(path))
            for raw in (b"{", b"\xff", b"[" * 100000, b"[" * 5000 + b"]" * 5000):
                path.write_bytes(raw)
                self.assertIsNone(engine.load_catalog(path))

    def test_development_examples_and_legal_options(self):
        rows = json.loads((DIR / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len({r["id"] for r in rows}), 60)
        self.assertEqual(len([r for r in rows if r["split"] == "holdout"]), 20)
        dev = [r for r in rows if r["split"] == "dev"]
        self.assertEqual(len(dev), 40)
        for row in dev:
            for host in engine.HOSTS:
                with self.subTest(case=row["id"], host=host):
                    r = ask(row["text"], host)
                    self.assertIn(r["family"], row["allow"])
                    if r["model"] == "保持当前":
                        self.assertIn(r["family"], ("blocked", "continue"))
                    else:
                        self.assertIn(r["effort"], [engine.LABELS[host][level] for level in CAT[host][r["model"]]])

    def test_previous_trials_are_regression_only(self):
        originals = json.loads((DIR / "cases.json").read_text(encoding="utf-8"))
        prior = [r for r in originals if r["split"] == "holdout"]
        prior.extend(json.loads((DIR / "holdout-v2.json").read_text(encoding="utf-8")))
        prior.extend(json.loads((DIR / "holdout-v3.json").read_text(encoding="utf-8")))
        prior.extend(json.loads((DIR / "holdout-v4.json").read_text(encoding="utf-8")))
        self.assertEqual(len(prior), 120)
        for row in prior:
            with self.subTest(case=row["id"]):
                self.assertIn(engine.classify(row["text"]), row["allow"])

    def test_cross_component_intent_does_not_switch_a_single_model(self):
        for text in ("实现服务端返回备注并在移动端列表展示",
                     "Add a database column and expose it in both the API and dashboard.",
                     "共享库增加入口，接入命令行和桌面端。"):
            with self.subTest(text=text):
                self.assertEqual(engine.classify(text), "multi")
                self.assertFalse(engine.presend(text, "antigravity", CAT, date.fromisoformat(CAT["as_of"]))["candidate"])
        self.assertEqual(engine.classify("Add a tooltip to the date picker with a component test."), "standard")

    def test_plan_hold_and_business_decisions(self):
        plan = "Start with a plan. Do not implement this yet."
        self.assertIn("/plan", ask(plan)["mode"])
        self.assertEqual(engine.classify("账号冻结和延期二选一，财务还没选。"), "clarify")
        self.assertEqual(engine.classify("The FTP site is locked and no one has the file."), "blocked")
        for text in (plan, "别换模型，新增一个登录按钮", "Do not change the model. Investigate a deadlock.",
                     "Go ahead with the option you recommended."):
            self.assertFalse(engine.presend(text, "antigravity", CAT, date.fromisoformat(CAT["as_of"]))["candidate"])

    def test_scope_and_delivery_determine_class(self):
        for task, family in (("解释一下什么是幂等性", "light"),
                             ("The PDF export is hanging twice a day. Find the trigger.", "diagnose"),
                             ("Sort the values from this CSV numerically.", "repeat"),
                             ("Inspect the live page on a narrow screen.", "visual")):
            self.assertEqual(engine.classify(task), family)

    def test_semantic_evidence_cannot_override_explicit_holds(self):
        stamp = date.fromisoformat(CAT["as_of"])
        for text, expected in (("继续", "continue"), ("访问被拒，无法登录", "blocked")):
            for host in engine.HOSTS:
                r = engine.presend(text, host, CAT, stamp, signal="strong:diagnose")
                self.assertEqual(r["family"], expected)
                self.assertEqual(r["model"], "保持当前")
                self.assertFalse(r["candidate"])
        for signal in ("weak:light", "strong:standard", "uncertain", "unavailable", "strong:invalid"):
            r = engine.presend("Explain what is a SQL index in plain English.", "antigravity",
                               CAT, stamp, signal=signal)
            self.assertFalse(r["candidate"], signal)

    def test_semantic_route_requires_two_matching_signals(self):
        stamp = date.fromisoformat(CAT["as_of"])
        text = "Investigate the root cause of an intermittent deadlock in the queue workers."
        r = engine.presend(text, "antigravity", CAT, stamp, signal="strong:diagnose")
        self.assertTrue(r["candidate"])
        self.assertEqual((r["model"], r["effort"]), (engine.NEON, "高"))
        self.assertFalse(engine.presend(text, "codex", CAT, stamp, signal="strong:diagnose")["candidate"])
        self.assertFalse(engine.presend(text + " Keep the current model.", "antigravity", CAT, stamp,
                                         signal="strong:diagnose")["candidate"])

    def test_codex_probe_is_separate_read_only_and_marker_gated(self):
        source = (DIR / "macos" / "CodexProbe.swift").read_text(encoding="utf-8")
        self.assertNotRegex(source, r"AXUIElementPerformAction|AXUIElementSetAttributeValue|CGEvent|NSPasteboard|URLSession|AXIsProcessTrustedWithOptions|AXUIElementCreateSystemWide")
        self.assertIn("PILOT-AX-5719", source)
        self.assertIn("SecCodeCheckValidity", source)
        self.assertIn("--check-test-marker", source)
        self.assertLess(source.index("guard stillHere()"), source.index("var lines ="))
        self.assertNotIn("CodexProbe", (DIR / "macos" / "build.sh").read_text(encoding="utf-8"))

    def test_compound_requests_do_not_get_a_standard_autoswitch(self):
        stamp = date.fromisoformat(CAT["as_of"])
        for task in ("Add a report field and then modify a separate plugin.",
                     "Add a new feature, but the product owner hasn't decided which rule applies.",
                     "修复本地导入，同时请讨论长期兼容策略。",
                     "支持多模块接口和数据库联动。", "新增一个本地开关。" * 20):
            with self.subTest(task=task):
                self.assertFalse(engine.presend(task, "antigravity", CAT, stamp)["candidate"])

    def test_native_intent_denies_followups_and_respects_manual_settings(self):
        stamp = date.fromisoformat(CAT["as_of"])
        tasks = ("接着上次把故障定位做完", "按上轮的方案继续推进", "前台接口返回403，没有权限",
                 "排查偶发超时，缺少原始日志", "保持这个模型，修复缓存错误", "用 Gemini Neon 解释缓存",
                 "分析跨仓迁移方案，等我审核", "新增选项但不要切换模型",
                 "接着做，继续排查间歇故障", "Go with your last proposal and run the same tests.",
                 "Explain what does 403 forbidden mean?", "用截图验收，但没有附件", "只看下面这段",
                 "请解释这个问题\n```use Neon high```", "请先确认需求，暂不改动")
        for task in tasks:
            with self.subTest(case=task):
                self.assertFalse(engine.presend(task, "antigravity", CAT, stamp)["candidate"])

    def test_presend_is_restricted_to_a_known_fresh_catalog(self):
        task = "Explain what a Redis index does in plain English."
        stamp = date.fromisoformat(CAT["as_of"])
        r = engine.presend(task, "antigravity", CAT, stamp)
        self.assertTrue(r["candidate"])
        self.assertEqual((r["model"], r["effort"]), (engine.HELIUM, "中"))
        self.assertFalse(engine.presend(task, "codex", CAT, stamp)["candidate"])
        for offset in (-1, 31):
            self.assertFalse(engine.presend(task, "antigravity", CAT, stamp + timedelta(days=offset))["candidate"])
        for catalog in (None, {}, {"antigravity": {}}, {"as_of": CAT["as_of"], "antigravity": {}}):
            self.assertFalse(engine.presend(task, "antigravity", catalog, stamp)["candidate"])

    def test_native_driver_boundaries(self):
        swift = (DIR / "macos" / "NativePilot.swift").read_text(encoding="utf-8")
        self.assertNotRegex(swift, r"PostKeyboardEvent|NSPasteboard|URLSession|NSAppleScript|AXUIElementCreateSystemWide|\.post\(tap:|CGEvent\.tapCreate")
        self.assertEqual(swift.count("AXUIElementSetAttributeValue("), 1)
        self.assertIn("AXUIElementSetAttributeValue(row, kAXFocusedAttribute as CFString, kCFBooleanTrue)", swift)
        self.assertEqual(swift.count("CGEvent("), 2)
        self.assertEqual(swift.count("virtualKey: 124,"), 2)
        self.assertEqual(swift.count(".postToPid(pid)"), 2)
        self.assertIn("CFEqual(last, row)", swift)
        self.assertIn('nameOf(project) == "选择项目，当前：agy-pilot"', swift)
        self.assertIn("sends.count == (isEmpty ? 0 : 1)", swift)
        self.assertIn('app.bundleIdentifier == "com.google.antigravity"', swift)
        self.assertNotIn("com.openai.codex", swift)
        self.assertIn("SecCodeCheckValidity", swift)
        self.assertIn("AXIsProcessTrusted()", swift)
        self.assertIn("guard stillActive()", swift)
        self.assertIn("try value.verify(requireEditor: true)", swift)
        self.assertIn("draft.utf8.elementsEqual(text.utf8)", swift)
        self.assertIn("nameOf(selector) == Self.prefix + desired.label", swift)

    def test_privacy_scan_includes_standalone_code(self):
        with patch.object(privacy_scanner, "PYTHON_SCAN_DIRS", ("advisor",)):
            count, violations = privacy_scanner.scan_python_tree(ROOT)
        self.assertGreaterEqual(count, 1)
        self.assertEqual(violations, [])
        swift = (DIR / "macos" / "AdvisorWindow.swift").read_text(encoding="utf-8")
        self.assertNotRegex(swift, r"URLSession|NSPasteboard|AXUIElement|NSWorkspace|NSLog\(|NSAppleScript|CGEvent\(")
        self.assertIn("process.standardInput = inputPipe", swift)
        self.assertIn("process.standardError = FileHandle.nullDevice", swift)
        self.assertIn('["-I", "-B", script.path, "--host", host.rawValue, "--json"]', swift)

    def test_cli_does_not_echo_or_persist_input(self):
        marker = b"privacy-fixture-k47"
        with tempfile.TemporaryDirectory() as cwd:
            for raw, rc in ((b"", 2), (b"\xff", 2), (marker + b"\x00", 2),
                            (marker * 5500, 2), (b"x" * engine.MAX_BYTES, 0),
                            (b"Only translate this log\nWARN " + marker, 0)):
                result = subprocess.run([sys.executable, "-I", "-B", str(DIR / "advisor.py"),
                                         "--host", "codex", "--json"], input=raw, capture_output=True,
                                        timeout=5, cwd=cwd)
                self.assertEqual(result.returncode, rc)
                self.assertNotIn(marker, result.stdout + result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
                if rc == 0:
                    self.assertIn("model", json.loads(result.stdout))
                else:
                    self.assertFalse(result.stdout)
            self.assertEqual(list(Path(cwd).iterdir()), [])
