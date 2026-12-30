"""Offline checks for opt-in desktop preselection, independent of the model and GUI."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from hooks import desktop_router as dr
from hooks.config import load_config


class TestDraftPreselection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.picker = dr.DraftPicker(self.data)
        self.target = dict(pid=17, window_id=23)
        self.text = "把 18 分钟换算为秒"
        self.options = dict(autoModelRouting=True, desktopMainRouting=True,
                            desktopSubmitRouting=True, desktopPreselectRouting=True)
        (self.data/"config.json").write_text(json.dumps(self.options))
        self.now = 1.0
        timer = patch.object(dr.time, "monotonic", side_effect=lambda: self.now)
        timer.start()
        self.addCleanup(timer.stop)

    @staticmethod
    def element(role, label, token, **more):
        return dict(in_web_content=True, role=role, label=label, element_token=token, **more)

    def form(self, model="Gemini Helium 极高", project="agy-pilot", text=None, followup=False):
        return [self.element("AXTextArea", "消息输入框", "input", value=self.text if text is None else text),
                self.element("AXPopUpButton", dr.PICKER + model, "picker"),
                self.element("AXButton", "发送消息", "send"),
                self.element("AXButton" if followup else "AXPopUpButton",
                             ("对话：" if followup else dr.NEW_PROJECT) + project, "context")]

    def observe(self, **kwargs):
        self.picker.observe(self.target, self.form(**kwargs))

    def test_personal_only_and_disabled_by_default(self):
        (self.data/"config.json").write_text("{}")
        cfg = self.data/"other/.agents/agy-pilot.json"
        cfg.parent.mkdir(parents=True)
        cfg.write_text(json.dumps(self.options))
        self.assertFalse(load_config([str(self.data/"other")], data_dir=self.data)["desktopPreselectRouting"])
        with patch.object(dr, "window") as window:
            self.picker.poll()
            window.assert_not_called()

    def test_access_request_is_personal_single_use_and_rechecked(self):
        if not hasattr(dr.os, "getuid"):
            self.skipTest("POSIX owner required")
        home = self.data.resolve()
        local = home/".gemini/antigravity/plugin_data/agy-pilot"
        local.mkdir(parents=True)
        picker = dr.DraftPicker(local)
        request = local/".request-accessibility"
        request.write_bytes(b"prompt")
        request.chmod(0o600)
        (self.data/request.name).write_bytes(b"prompt")
        with patch.object(Path, "home", return_value=home), patch.object(
                dr.desktop_ax, "trusted", side_effect=[False, False, True]) as check:
            self.picker.access()
            check.assert_called_once_with(prompt=False)
            picker.access()
            check.assert_called_with(prompt=True)
            self.assertFalse(request.exists())
            self.assertFalse(picker.authorized)
            self.now += 4
            picker.access()
            check.assert_called_with(prompt=False)
            self.assertTrue(picker.authorized)
            self.assertEqual(json.loads((local/".picker-access").read_text()), {"trusted": True})

    def test_native_checks_same_url_text_and_effort_before_selection(self):
        cid = "http://127.0.0.1:1111/?project=" + "1"*36
        model = "Gemini Hydrogen 中"
        task = "两座机房异步复制，网络分区下超时重试。证明能否兼顾立即确认和绝不超售，给出反例并说明幂等键边界。限240字。"
        key = [cid, task, model]
        decisions = []
        def select(pid, *args, draft):
            choice = draft(*key)
            if not choice:
                return "observed"
            decisions.append(choice[:2])
            self.assertTrue(choice[2]())
            return "selected"
        with patch.object(dr.desktop_ax, "trusted", return_value=True), patch.object(
                dr, "window", return_value=self.target), patch.object(dr, "is_desktop", return_value=True), patch.object(
                dr.desktop_ax, "select", side_effect=select), patch.object(dr, "driver") as driver:
            self.picker.poll()
            self.now += .08
            self.picker.poll()
            key[0] = cid.replace("1"*36, "2"*36)
            self.now += .2
            self.picker.poll()
            key[1] += " "
            self.now += .2
            self.picker.poll()
            self.assertEqual(decisions, [])
            self.now += .13
            self.picker.poll()
            self.picker.poll()
            self.assertEqual(decisions, [("Gemini Helium", "极高")])
            self.assertNotIn(task, (self.data/".preselect-last").read_text())
            driver.assert_not_called()

    def test_native_never_reopens_uncertain_menu_or_downgrades_warm_chat(self):
        url = "http://127.0.0.1:1111/c/" + "a"*36 + "?project=" + "b"*36
        with patch.object(dr.desktop_ax, "trusted", return_value=True), patch.object(
                dr, "window", return_value=self.target), patch.object(dr, "is_desktop", return_value=True), patch.object(
                dr.desktop_ax, "select", return_value="selection"), patch.object(dr, "driver") as driver:
            self.picker.poll()
            driver.assert_not_called()
            self.assertEqual(json.loads((self.data/".preselect-last").read_text())["status"], "unconfirmed")
        for _ in range(2):
            self.assertIsNone(self.picker.candidate(self.target, "把上面的时间换算为秒", "Gemini Hydrogen 高",
                                                    ("existing", url), .12))
            self.now += 1

    def test_verified_driver_observations_survive_native_unavailability(self):
        # AX cannot bind this draft before acting. Two independent, matching
        # driver reads are still required, including after switching projects.
        frames = iter([self.form(project="first"), self.form(), self.form(), self.form()])
        with patch.object(dr.desktop_ax, "trusted", return_value=True), patch.object(
                dr, "window", return_value=self.target), patch.object(dr, "is_desktop", return_value=True), patch.object(
                dr.desktop_ax, "select", return_value="fallback"), patch.object(
                dr, "driver", side_effect=lambda *a, **k: dict(self.target, app_name="Antigravity",
                                                               elements=next(frames))), patch.object(
                dr, "switch", return_value=True) as switch:
            for count in (0, 0, 1, 1):
                self.picker.poll()
                self.assertEqual(switch.call_count, count)
                self.now += .6
            self.assertEqual(switch.call_args.args[2], "low")
            self.assertTrue(switch.call_args.kwargs["preselect"])

    def test_stable_time_and_identity_are_required(self):
        with patch.object(dr, "switch", return_value=True) as switch:
            self.observe()
            self.now += .2
            self.observe()
            self.now += .6
            self.observe(text=self.text+"。")
            self.now += .6
            self.observe(project="different")
            self.now += .6
            self.observe()
            switch.assert_not_called()
            self.now += .6
            self.observe()
            self.now += 1
            self.observe()
            switch.assert_called_once()
            self.assertEqual(switch.call_args.args[2], "low")
            self.assertTrue(switch.call_args.kwargs["preselect"])
        saved = json.loads((self.data/".preselect-last").read_text())
        self.assertEqual(saved, {"status":"selected","elapsedMs":0})
        self.assertNotIn(self.text, str(self.picker.seen))

    def test_submitted_or_manual_or_paused_draft_cannot_start_selection(self):
        with patch.object(dr, "switch") as switch:
            for name in ("manual", "menu", "sent", "ongoing", "paused", "hidden"):
                self.picker.reset()
                self.observe()
                self.now += 1
                if name == "manual":
                    self.observe(model="Gemini Hydrogen 高")
                elif name == "menu":
                    self.picker.observe(self.target,self.form()+[self.element("AXGroup",dr.PICKER+"Gemini Helium 极高","menu")])
                elif name == "sent":
                    self.observe(text="")
                elif name == "hidden":
                    with patch.object(dr, "window", return_value=None):
                        self.picker.poll()
                else:
                    flag = self.data/(".submit-turn" if name=="ongoing" else ".pause-main-picker")
                    flag.touch()
                    self.picker.poll()
                    flag.unlink()
                self.now += 1
                self.observe()
                switch.assert_not_called()

    def test_cache_and_control_messages_are_untouched(self):
        with patch.object(dr,"switch") as switch:
            for draft in (dict(followup=True, text="解释一下刚才的内容"), dict(text="【AGY 自动选档 · abcd】续接"),
                          dict(model="Gemini Hydrogen 低"), dict(text="/help")):
                self.observe(**draft)
                self.now += 1
                self.observe(**draft)
                switch.assert_not_called()

    def test_no_retry_after_uncertain_result(self):
        with patch.object(dr,"switch",side_effect=subprocess.TimeoutExpired("picker",2)) as switch:
            for _ in range(4):
                self.observe()
                self.now += 1
            switch.assert_called_once()
        self.assertEqual(json.loads((self.data/".preselect-last").read_text())["status"],"unconfirmed")

    def test_background_menu_never_sends_or_writes_the_draft(self):
        family = self.element("AXMenuItem","Gemini Helium 中","family")
        submenu = [self.element("AXMenu","Gemini Helium 中","menu",element_index=8),
                   self.element("AXStaticText","思考力度","heading"),
                   self.element("AXMenuItem","低","choice",parent_index=8)]
        actions = []
        frames = iter([self.form()+[family], self.form()+submenu, self.form(model="Gemini Helium 低")])

        def driver(tool, **kwargs):
            self.assertEqual(tool,"run_steps")
            step, = kwargs["steps"]
            self.assertEqual(step["tool"],"press_key")
            self.assertEqual(step["args"]["delivery_mode"],"background")
            actions.append((step["args"]["element_token"],step["args"]["key"]))
            state = dict(self.target,app_name="Antigravity",elements=next(frames))
            return {"observation":{"state":state}}

        with patch.object(dr,"driver",side_effect=driver):
            self.observe()
            self.now += 1
            self.observe()
        self.assertEqual(actions,[("picker","space"),("family","right"),("choice","space")])
        self.assertEqual(json.loads((self.data/".preselect-last").read_text())["status"],"selected")
