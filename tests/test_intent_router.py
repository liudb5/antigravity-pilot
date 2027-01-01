"""阶段 1 核心回归测试：统一模型目录、全量官方命令导航、modelRoutingMode 兼容、数字安全解锁 Plan 锁与 /learn 提醒。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.intent_router import OFFICIAL_COMMANDS, advise_task, pre_invocation_command_hint
from core.model_catalog import (
    ANTIGRAVITY_MODELS,
    desktop_models_for_tier,
    parse_picker_model,
    task_models_for_tier,
)
from hooks.config import load_config, normalize_config, save_config, validate_config_patch
from hooks.engine import process_hook_event
from hooks.routing import (
    parse_numbered_reply_option,
    resolve_numbered_prediction_directives,
)
from hooks.state import load_session, update_session


class TestModelCatalog(unittest.TestCase):
    """验证统一模型能力表与方案 A1 档位映射。"""

    def test_scheme_a1_free_vs_pro_ultra(self):
        free_task = task_models_for_tier("free")
        self.assertEqual(free_task["medium"][0], "Gemini Helium (Medium)")
        self.assertEqual(free_task["high"][0], "Gemini Helium (High)")
        self.assertEqual(free_task["xhigh"][0], "Gemini Helium (XHigh)")

        pro_task = task_models_for_tier("pro_ultra")
        self.assertEqual(pro_task["medium"][0], "Gemini Helium (Medium)")
        self.assertEqual(pro_task["high"][0], "Gemini Helium (High)")
        self.assertEqual(pro_task["xhigh"][0], "Gemini Neon (XHigh)")

        free_desk = desktop_models_for_tier("free")
        self.assertTrue(all(fam == "Gemini Helium" for fam, _ in free_desk.values()))

        pro_desk = desktop_models_for_tier("pro_ultra")
        self.assertEqual(pro_desk["low"], ("Gemini Helium", "低"))
        self.assertEqual(pro_desk["medium"], ("Gemini Helium", "中"))
        self.assertEqual(pro_desk["high"], ("Gemini Helium", "高"))
        self.assertEqual(pro_desk["xhigh"], ("Gemini Neon", "极高"))

    def test_parse_picker_model_respects_supported_tiers(self):
        self.assertEqual(parse_picker_model("Gemini Helium 极高"), ("Gemini Helium", "xhigh"))
        self.assertEqual(parse_picker_model("Gemini Neon 高"), ("Gemini Neon", "high"))
        self.assertEqual(parse_picker_model("Gemini Carbon 高"), ("Gemini Carbon", "high"))
        # Carbon / Argon 官方不支持极高档，必须拒绝
        self.assertIsNone(parse_picker_model("Gemini Carbon 极高"))
        self.assertIsNone(parse_picker_model("Gemini Argon 极高"))
        self.assertIn("Orchestrator", ANTIGRAVITY_MODELS)


class TestIntentRouterCommands(unittest.TestCase):
    """验证全量 Antigravity 官方命令与模型/力度统一决策矩阵。"""

    def test_all_official_commands_matrix(self):
        # 简单轻量任务 -> 无命令 + Helium 低
        r_light = advise_task("帮我把这段英文翻译成中文")
        self.assertEqual((r_light["command"], r_light["model"], r_light["effort"]), ("", "Gemini Helium", "低"))

        # 常规单点编码 -> 无命令 + Helium 中
        r_std = advise_task("给工具栏按钮新增快捷键支持并补充单测")
        self.assertEqual((r_std["command"], r_std["model"], r_std["effort"]), ("", "Gemini Helium", "中"))

        # 模糊选型 -> /grill-me；叠加规划 -> /plan /grill-me
        r_grill = advise_task("不确定选 Redis 还是 SQLite 缓存，帮我决定")
        self.assertEqual(r_grill["command"], "/grill-me")
        r_plan_grill = advise_task("需求还不明确，先帮我决定架构重构方案")
        self.assertEqual(r_plan_grill["command"], "/plan /grill-me")

        # 架构重构/回滚方案 -> /plan + Helium 高（不得被故障诊断截胡）
        r_plan = advise_task("重构支付模块架构并给出回滚方案")
        self.assertEqual((r_plan["command"], r_plan["model"], r_plan["effort"]), ("/plan", "Gemini Helium", "高"))

        # 强耦合跨层联动：Pro/Ultra 优先推 Orchestrator，Free 推 /plan + Helium 高
        r_coupled_pro = advise_task("前后端联动改造用户资料接口和设置页面", account_tier="pro_ultra")
        self.assertEqual(r_coupled_pro["command"], "/plan")
        self.assertEqual(r_coupled_pro["model"], "Orchestrator")
        r_coupled_free = advise_task("前后端联动改造用户资料接口和设置页面", account_tier="free")
        self.assertEqual((r_coupled_free["command"], r_coupled_free["model"]), ("/plan", "Gemini Helium"))

        # 独立可并行模块 -> /swarm；跨仓大型迁移 Pro/Ultra -> /teamwork
        r_swarm = advise_task("把三个互不依赖的独立模块并行开发出来")
        self.assertEqual(r_swarm["command"], "/swarm")
        r_team_pro = advise_task("对整个仓库做多里程碑大型迁移改造", account_tier="pro_ultra")
        self.assertEqual(r_team_pro["command"], "/teamwork")
        r_team_free = advise_task("对整个仓库做多里程碑大型迁移改造", account_tier="free")
        self.assertEqual(r_team_free["command"], "/swarm")

        # 多文件同清单批处理 -> /run-workflow + Helium 低（含带语言/类型修饰词写法与单文件反例）
        for batch_prompt in (
            "把 docs 下所有文件逐个检查死链并输出汇总表",
            "把 docs 目录下所有 markdown 文件逐个检查死链",
            "对每个 Python 测试文件批量扫描超时问题",
            "audit every python file in hooks for missing docstrings",
        ):
            r_wf = advise_task(batch_prompt)
            self.assertEqual((r_wf["command"], r_wf["effort"]), ("/run-workflow", "低"), batch_prompt)
        self.assertNotEqual(advise_task("帮我修改这个 markdown 文件的错别字")["command"], "/run-workflow")

        # 页面布局/浏览器验收 -> /browser
        r_ui = advise_task("检查 localhost:3000 登录页面的响应式布局和 Console 报错")
        self.assertEqual(r_ui["command"], "/browser")

        # 死锁/竞态疑难故障：Pro/Ultra 推 /boost，Free 推高档直查
        r_diag_pro = advise_task("定位支付回调并发死锁根因并给出最小复现", account_tier="pro_ultra")
        self.assertEqual((r_diag_pro["command"], r_diag_pro["model"], r_diag_pro["effort"]), ("/boost", "Gemini Helium", "高"))
        r_diag_free = advise_task("定位支付回调并发死锁根因并给出最小复现", account_tier="free")
        self.assertEqual((r_diag_free["command"], r_diag_free["model"], r_diag_free["effort"]), ("", "Gemini Helium", "高"))

        # 跨机房分布式线性一致性证明：Pro/Ultra 升 Neon 极高，Free 保 Helium 极高
        r_xhigh_pro = advise_task("请严谨证明多机房异步复制在网络分区下能否同时满足线性一致性和高可用", account_tier="pro_ultra")
        self.assertEqual((r_xhigh_pro["command"], r_xhigh_pro["model"], r_xhigh_pro["effort"]), ("/boost", "Gemini Neon", "极高"))
        r_xhigh_free = advise_task("请严谨证明多机房异步复制在网络分区下能否同时满足线性一致性和高可用", account_tier="free")
        self.assertEqual((r_xhigh_free["model"], r_xhigh_free["effort"]), ("Gemini Helium", "极高"))

        # 长耗时自治 -> /goal；平行试错 -> /fork
        self.assertEqual(advise_task("不要中途停，一直修到所有集成测试全部通过")["command"], "/goal")
        self.assertEqual(advise_task("别弄脏当前分支，分叉出来平行对比两种实现")["command"], "/fork")

        # 定时唤醒 -> /schedule；跨会话后台周期巡检 -> /automation；交互式图解 -> /generative_ui
        r_sched = advise_task("10 分钟后提醒我复跑构建并检查结果")
        self.assertEqual((r_sched["command"], r_sched["model"]), ("/schedule", "保持当前"))
        r_auto = advise_task("每天早上 9 点自动检查 PR 失败项并汇总")
        self.assertEqual((r_auto["command"], r_auto["effort"]), ("/automation", "中"))
        r_genui = advise_task("帮我画一个可交互的系统架构图展示模块调用关系")
        self.assertEqual((r_genui["command"], r_genui["effort"]), ("/generative_ui", "中"))
        # 防误判：页面/localhost 实测仍走 /browser，普通架构重构仍走 /plan
        self.assertEqual(advise_task("检查 localhost:3000 仪表盘图表渲染和 Console 报错")["command"], "/browser")
        self.assertEqual(advise_task("重构支付模块架构并给出回滚方案")["command"], "/plan")
        # 显式新斜杠命令尊重用户选择
        self.assertEqual(advise_task("/schedule 15m 复查日志")["model"], "保持当前")
        self.assertEqual(advise_task("/automation 每周一巡检依赖")["command"], "/automation")
        self.assertEqual(advise_task("/generative_ui 对比三种缓存策略")["command"], "/generative_ui")

        # 中途旁路问 -> 仅在已有会话历史时推 /btw
        self.assertEqual(advise_task("顺便问一句，Python 的 GIL 是什么？", has_history=True)["command"], "/btw")
        self.assertNotEqual(advise_task("顺便问一句，Python 的 GIL 是什么？", has_history=False)["command"], "/btw")

        # 会话提示：turns >= 12 提示 /compact，learn_suggested 提示 /learn
        r_tips = advise_task("继续修复按钮样式", turns=12, learn_suggested=True)
        joined = " ".join(r_tips["sessionTips"])
        self.assertIn("/compact", joined)
        self.assertIn("/learn", joined)

        # 续接语与缺权限阻塞保持当前，不切换命令
        r_cont = advise_task("好的，继续")
        self.assertEqual((r_cont["command"], r_cont["model"]), ("", "保持当前"))
        r_blk = advise_task("缺少生产库访问权限，查一下线上慢 SQL")
        self.assertEqual((r_blk["command"], r_blk["model"]), ("", "保持当前"))

        # 官方命令注册表覆盖全量 16 个命令/组合
        for cmd in ("/plan", "/grill-me", "/plan /grill-me", "/swarm", "/teamwork",
                    "/run-workflow", "/boost", "/browser", "/goal", "/automation",
                    "/schedule", "/generative_ui", "/btw", "/fork", "/compact", "/learn"):
            self.assertIn(cmd, OFFICIAL_COMMANDS)

    def test_pre_invocation_command_hint_dedup(self):
        # L2 已有 /plan 不重复提示；已有前导 / 命令不提示
        self.assertEqual(pre_invocation_command_hint("重构支付模块架构", "L2"), "")
        self.assertEqual(pre_invocation_command_hint("/swarm 拆三个模块", "L3"), "")
        # L0 / L3 命中特定命令时输出精炼建议
        self.assertIn("/run-workflow", pre_invocation_command_hint("把所有文件逐个检查死链", "L0"))
        self.assertIn("/swarm", pre_invocation_command_hint("把三个独立模块并行开发", "L3"))


class TestModelRoutingModeConfig(unittest.TestCase):
    """验证单一 modelRoutingMode 与旧 5 布尔开关的 100% 双向兼容及工作区不可覆写红线。"""

    def test_roundtrip_and_legacy_derivation(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            for mode, expected_flags in (
                ("off", (False, False, False, False, False)),
                ("subagent_only", (False, True, False, False, False)),
                ("pilot_deep", (True, False, False, False, False)),
                ("desktop_draft", (True, False, True, False, False)),
                ("desktop_auto", (True, False, True, True, True)),
            ):
                save_config({"modelRoutingMode": mode}, data_dir=data)
                cfg = load_config(data_dir=data)
                self.assertEqual(cfg["modelRoutingMode"], mode)
                actual = (
                    cfg["autoModelRouting"],
                    cfg["subagentModelRouting"],
                    cfg["desktopMainRouting"],
                    cfg["desktopSubmitRouting"],
                    cfg["desktopPreselectRouting"],
                )
                self.assertEqual(actual, expected_flags)

            # 旧布尔写法自动推导 modelRoutingMode
            norm_deep = normalize_config({"autoModelRouting": True})
            self.assertEqual(norm_deep["modelRoutingMode"], "pilot_deep")
            norm_sub = normalize_config({"subagentModelRouting": True})
            self.assertEqual(norm_sub["modelRoutingMode"], "subagent_only")
            norm_auto = normalize_config({
                "autoModelRouting": True,
                "desktopMainRouting": True,
                "desktopSubmitRouting": True,
            })
            self.assertEqual(norm_auto["modelRoutingMode"], "desktop_auto")

            # 非法值被拦截
            _, errs = validate_config_patch({"modelRoutingMode": "invalid_mode"})
            self.assertTrue(errs)

    def test_workspace_cannot_override_model_routing_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            ws = Path(tmp) / "repo"
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents" / "agy-pilot.json").write_text(
                json.dumps({"modelRoutingMode": "desktop_auto", "autoModelRouting": True}),
                encoding="utf-8",
            )
            cfg = load_config(workspace_paths=[str(ws)], data_dir=data)
            self.assertEqual(cfg["modelRoutingMode"], "off")
            self.assertFalse(cfg["autoModelRouting"])
            self.assertFalse(cfg["desktopMainRouting"])


class TestNumberedPlanUnlockAndLearnLoop(unittest.TestCase):
    """验证 Fail-Closed 数字回复解锁 Plan 锁、熔断隔离、排坑 /learn 提醒与静默模式兼容。"""

    def test_numbered_option_parsers(self):
        self.assertEqual(parse_numbered_reply_option("1"), 1)
        self.assertEqual(parse_numbered_reply_option(" 选 2 "), 2)
        self.assertEqual(parse_numbered_reply_option("执行第1条。"), 1)
        self.assertEqual(parse_numbered_reply_option("option 3"), 3)
        self.assertIsNone(parse_numbered_reply_option("1. 批准计划并修改其他地方"))
        self.assertIsNone(parse_numbered_reply_option("帮我看看第 1 个文件"))

        reply_with_approval = (
            "计划已整理如下：\n\n**下一条建议：**\n"
            "1. **批准计划**，按上述设计实施阶段 1。\n"
            "2. 只看别改，继续只读审查风险点。\n"
            "3. 批准计划前先补充调整某条命令的触发规则。\n"
        )
        ok1 = resolve_numbered_prediction_directives(1, reply_with_approval)
        self.assertEqual(ok1, {"isApproval": True, "approvedByOptionNum": 1, "unlockBreaker": False})
        self.assertIsNone(resolve_numbered_prediction_directives(2, reply_with_approval))
        self.assertIsNone(resolve_numbered_prediction_directives(3, reply_with_approval))

        # 方案二选一严禁误解锁
        reply_choices = "请选择偏好：\n1. 方案 A（推荐）：保留 4 档\n2. 方案 B：折叠到高级设置\n"
        self.assertIsNone(resolve_numbered_prediction_directives(1, reply_choices))
        self.assertIsNone(resolve_numbered_prediction_directives(2, reply_choices))

    def _write_transcript(self, path: Path, records: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
            encoding="utf-8",
        )

    def test_numbered_plan_unlock_fail_closed_and_breaker_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            ws = Path(tmp) / "repo"
            ws.mkdir()
            tx = Path(tmp) / "logs" / "transcript.jsonl"
            cid = "num-plan-1"

            # 1. 先进入 Plan 锁
            self._write_transcript(tx, [
                {"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "先制定计划，我批准后再执行"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "content": (
                        "请审阅设计方案：\n\n"
                        "1. 方案 A（仅对比不实施）\n"
                        "2. 批准计划，立即实施阶段 1\n"
                        "3. 批准计划前先调整模型表\n"
                    ),
                },
            ])
            process_hook_event(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": cid,
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx),
                    "lastUserInput": "先制定计划，我批准后再执行",
                    "invocationNum": 0,
                    "initialNumSteps": 0,
                },
                data_dir=data,
            )
            self.assertTrue(load_session(cid, data)["planLockActive"])

            # 同时人为模拟熔断激活，验证数字批准不会误解熔断
            update_session(cid, lambda s: (s.__setitem__("circuitBreakerTripped", True) or True), data_dir=data)

            # 2. 回复 `1`（指向方案 A 非批准项）和 `3`（指向批准前先调整）均必须拒绝解锁
            for bad_reply in ("1", "3"):
                process_hook_event(
                    {
                        "hookEventName": "PreInvocation",
                        "conversationId": cid,
                        "workspacePaths": [str(ws)],
                        "transcriptPath": str(tx),
                        "lastUserInput": bad_reply,
                        "invocationNum": 0,
                        "initialNumSteps": 2,
                    },
                    data_dir=data,
                )
                sess = load_session(cid, data)
                self.assertTrue(sess["planLockActive"], f"选项 {bad_reply} 不得解锁 Plan 锁")
                self.assertFalse(sess["planApproved"])
                self.assertTrue(sess["circuitBreakerTripped"])

            # 3. 回复 `2`（指向明确批准计划条目）-> 解锁 Plan 锁，但仍保持熔断激活！
            resp = process_hook_event(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": cid,
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx),
                    "lastUserInput": "2",
                    "invocationNum": 0,
                    "initialNumSteps": 3,
                },
                data_dir=data,
            )
            sess = load_session(cid, data)
            self.assertFalse(sess["planLockActive"])
            self.assertTrue(sess["planApproved"])
            self.assertTrue(sess["circuitBreakerTripped"], "数字批准 Plan 不得顺带解除熔断")
            self.assertIn("已按选项 2 批准执行", json.dumps(resp, ensure_ascii=False))

    def test_learn_suggested_after_failure_recovery_and_cleared_by_slash_learn(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            ws = Path(tmp) / "repo"
            ws.mkdir()
            save_config({"nextPromptPredictions": True, "deliveryTestGate": True}, data_dir=data)
            cid = "learn-loop-1"

            def ev(name: str, **kw):
                return process_hook_event(
                    {"hookEventName": name, "conversationId": cid, "workspacePaths": [str(ws)], **kw},
                    data_dir=data,
                )

            # 第 1 轮：改源码 -> 测试先失败 -> 再修改 -> 测试通过 -> Stop 放行
            ev("PreInvocation", lastUserInput="修复订单计算 Bug", invocationNum=0, initialNumSteps=0)
            ev("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(ws / "order.py")}})
            ev("PostToolUse", toolCall={"name": "run_command", "args": {"CommandLine": "pytest tests/test_order.py"}}, exitCode=1)
            ev("PostToolUse", toolCall={"name": "edit_file", "args": {"Path": str(ws / "order.py")}})
            ev("PostToolUse", toolCall={"name": "run_command", "args": {"CommandLine": "pytest tests/test_order.py"}}, exitCode=0)
            stop_res = ev("Stop", terminationReason="NO_TOOL_CALL", fullyIdle=True)
            self.assertEqual(stop_res, {})

            sess = load_session(cid, data)
            self.assertTrue(sess["learnSuggested"])
            self.assertFalse(sess["hadTurnFailureRecovery"])

            # 下一轮策略消息携带 /learn 预测提示
            next_pre = ev("PreInvocation", lastUserInput="顺便检查文档", invocationNum=0, initialNumSteps=5)
            self.assertIn("/learn", json.dumps(next_pre, ensure_ascii=False))

            # 用户显式执行 /learn 后清除提醒标记
            ev("PreInvocation", lastUserInput="/learn 沉淀订单边界规则", invocationNum=0, initialNumSteps=6)
            self.assertFalse(load_session(cid, data)["learnSuggested"])

    def test_events_only_stays_silent_with_command_hint_and_pro_ultra_allows_boost(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            ws = Path(tmp) / "repo"
            ws.mkdir()
            save_config({"hookNoticeMode": "events_only", "accountTier": "pro_ultra"}, data_dir=data)

            res = process_hook_event(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": "quiet-cmd-1",
                    "workspacePaths": [str(ws)],
                    "lastUserInput": "把所有文件逐个检查死链",
                    "invocationNum": 0,
                    "initialNumSteps": 0,
                },
                data_dir=data,
            )
            # events_only 模式下不输出常规 markdown 提示条，仅含系统策略消息且允许死锁/受阻时提示 /boost
            steps = res.get("injectSteps") or []
            user_md = [s for s in steps if "userMessage" in s]
            self.assertEqual(user_md, [])
            sys_txt = " ".join(s["systemMessage"]["systemMessage"] for s in steps if "systemMessage" in s)
            self.assertIn("/boost", sys_txt)
            self.assertNotIn("不要主动要求用户切换 /boost", sys_txt)


if __name__ == "__main__":
    unittest.main()
