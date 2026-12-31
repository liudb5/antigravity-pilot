"""Desktop queue routing. No accessibility permission or live model is used here."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from hooks import desktop_submit as ds


class TestDesktopQueue(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.data = Path(work.name)
        self.cid = "c41e17c4-be3c-467c-916f-98d092649b61"
        self.prompt = "This unique private task must not enter the driver script."
        self.job = dict(at=time.time(), cid=self.cid, step=0, token="abc123456789abcd",
                        model="gemini-4-hydrogen-medium", level="medium",
                        digest=ds._digest(self.prompt), phase="preparing")
        self.config = dict(autoModelRouting=True, desktopMainRouting=True, desktopSubmitRouting=True)
        self.ready = {"instance": "test"}
        ds.atomic_write_json(self.data/ds.READY, self.ready)
        for obj, key, value in [(ds.dr, "window", dict(pid=7, window_id=9)), (ds.dr, "is_desktop", True),
                                (ds.dr, "enabled", True), (ds, "load_config", self.config),
                                (ds, "_visible_request", True)]:
            context = patch.object(obj, key, return_value=value)
            context.start()
            self.addCleanup(context.stop)

    def queue(self):
        return ds._queue_original(self.data, self.ready, self.job, self.prompt, "gemini-helium-xhigh")

    def test_complex_proof_cannot_reuse_medium(self):
        task = ("两座机房异步复制，网络分区下跨机房超时重试。证明立即确认和绝不超售"
                "能否同时满足，给出反例，比较方案并说明幂等键边界。限240字。")
        self.assertEqual(self.submitted_model(task, "gemini-4-hydrogen-medium", 24440),
                         "gemini-helium-xhigh")

    def submitted_model(self, text, current, cached):
        path = self.data/"transcript_full.jsonl"
        path.touch()
        payload = dict(lastUserInput=text, modelName=current, invocationNum=0,
                       initialNumSteps=9, conversationId=self.cid)
        rows = [dict(step_index=7, type="PLANNER_RESPONSE", source="MODEL", status="DONE",
                     model=current, cache_read_tokens=cached),
                dict(step_index=8, type="USER_INPUT", source="USER_EXPLICIT", status="DONE",
                     content="<USER_REQUEST>\n"+text+"\n</USER_REQUEST>")]
        with patch.object(ds.sys, "platform", "darwin"), patch.object(ds, "_log", return_value=path), \
                patch.object(ds, "_records", return_value=rows), \
                patch.object(ds, "_queue_original", return_value=True) as queue:
            result = ds.before(payload, self.config, self.data, path, [(8, "")], {})
        if result is None:
            queue.assert_not_called()
            return current
        self.assertEqual(result["terminationBehavior"], "terminate")
        queue.assert_called_once()
        return queue.call_args.args[2]["model"]

    def test_independent_turns_jump_to_the_target_without_intermediate_calls(self):
        low = "gemini-helium-low"
        deep = "gemini-helium-xhigh"
        proof = "证明网络分区下双写无法同时保证库存一致性和订单恰好一次，给出反例。"
        for cached in (0, 24000):
            self.assertEqual(self.submitted_model(proof, low, cached), deep)
            self.assertEqual(self.submitted_model("13 分 49 秒等于多少秒？只回复数字和单位。", deep, cached), low)
            self.assertEqual(self.submitted_model("写一个 Python 去重函数，保留输入顺序，给边界样例。",
                                                  deep, cached), "gemini-helium-medium")
            for text in ("把刚才的时间换算为秒", "继续", "解释一下上面的实现", "用一句话总结上面证明"):
                self.assertEqual(self.submitted_model(text, deep, cached), deep)
            self.assertEqual(self.submitted_model("总结一下，再" + proof, low, cached), deep)

    def test_failed_verified_upgrade_does_not_run_the_locked_lower_model(self):
        task = "证明网络分区下双写无法同时保证库存一致性和订单恰好一次，给出反例。"
        path = self.data/"transcript_full.jsonl"
        path.touch()
        rows = [dict(step_index=0, type="USER_INPUT", source="USER_EXPLICIT", status="DONE",
                     content="<USER_REQUEST>\n"+task+"\n</USER_REQUEST>")]
        payload = dict(lastUserInput=task, modelName="gemini-4-hydrogen-low", invocationNum=0,
                       initialNumSteps=1, conversationId=self.cid)
        with patch.object(ds.sys, "platform", "darwin"), patch.object(ds, "_log", return_value=path), \
                patch.object(ds, "_records", return_value=rows), \
                patch.object(ds.dr.desktop_ax, "select", return_value="fallback"), \
                patch.object(ds.dr, "driver", return_value={"ok":True, "value":"deadline"}) as driver:
            result = ds.before(payload, self.config, self.data, path, [(0,"")], {})
        self.assertEqual([x.args[0] for x in driver.call_args_list].count("run_script"), 1)
        self.assertFalse((self.data/ds.SLOT).exists())
        self.assertIsInstance(result, dict)
        self.assertEqual(result["terminationBehavior"], "terminate")
        self.assertIn("errorMessage", result["injectSteps"][0])

    def test_cache_never_lowers_effort_or_requests_a_second_upgrade(self):
        medium = "gemini-4-hydrogen-medium"
        high = "gemini-4-hydrogen-high"
        proof = "网络分区时能否同时保证一致性和可用性？给出最小反例，比较方案。限200字"
        diagnosis = "定位并发转账死锁根因，给出交错时序、最小修复和异常退出处理。限220字。"
        for cached in (0, 16383, 16384, 40000):
            with self.subTest(cached=cached):
                self.assertEqual(self.submitted_model(diagnosis, medium, cached), "gemini-helium-high")
                self.assertEqual(self.submitted_model(diagnosis, high, cached), high)
                self.assertEqual(self.submitted_model("7分钟换算为秒", medium, cached), "gemini-helium-low")
                self.assertEqual(self.submitted_model("继续解释一下上题", medium, cached), medium)
                for current in (medium, high):
                    self.assertTrue(self.submitted_model(proof, current, cached).endswith("-xhigh"))
        self.assertEqual(self.submitted_model(proof, medium, 24000), "gemini-4-hydrogen-xhigh")
        self.assertEqual(self.submitted_model(proof, medium, 0), "gemini-helium-xhigh")
        self.assertEqual(self.submitted_model("保持当前模型。"+proof, medium, 24000), medium)

    def test_pro_ultra_and_carbon_argon_recognition(self):
        proof = "网络分区时能否同时保证一致性和可用性？给出最小反例，比较方案。限200字"
        # Carbon / Argon 仅支持低/中/高三档，严格拒绝非法 xhigh，且高难度可正常升档
        self.assertEqual(ds.target_level("定位并发转账死锁根因并给最小修复", "gemini-4-carbon-medium", 0), "high")
        self.assertEqual(ds.target_level("7 分 12 秒等于多少秒？", "gemini-4-argon-high", 0), "low")
        self.assertIsNone(ds.target_level(proof, "gemini-4-carbon-xhigh", 0))
        self.assertIsNone(ds.target_level(proof, "gemini-4-argon-xhigh", 0))
        with self.assertRaises(ValueError):
            ds._job_selection({"level": "xhigh", "model": "gemini-4-carbon-xhigh"})
        with self.assertRaises(ValueError):
            ds._job_selection({"level": "xhigh", "model": "gemini-4-argon-xhigh"})
        # Carbon 高面对极高证明任务不会非法复用 Carbon 极高，而是升至目标极高模型
        self.assertEqual(self.submitted_model(proof, "gemini-4-carbon-high", 24000), "gemini-helium-xhigh")
        # pro_ultra 方案 A1：低/中/高用 Helium，极高升 Neon；已有 Helium 高缓存简短论证可同族保缓存
        self.config["accountTier"] = "pro_ultra"
        self.assertEqual(self.submitted_model("定位并发转账死锁根因并给最小修复", "gemini-helium-low", 0),
                         "gemini-helium-high")
        self.assertEqual(self.submitted_model(proof, "gemini-helium-medium", 0), "gemini-4-neon-xhigh")
        self.assertEqual(self.submitted_model(proof, "gemini-helium-medium", 24000), "gemini-helium-xhigh")
        self.assertEqual(self.submitted_model(proof, "gemini-4-carbon-high", 24000), "gemini-4-neon-xhigh")

    def test_followup_effort_and_receipt_use_the_same_hydrogen_family(self):
        proof = "论证网络分区时为什么不能保证跨区库存一致性，给最小反例。"
        current = "gemini-4-hydrogen-medium"
        for suffix, step, expected in [
                ("限240字", 8, "gemini-4-hydrogen-xhigh"),
                ("限300字", 1, "gemini-4-hydrogen-xhigh"),
                ("限240字", 0, "gemini-helium-xhigh"),
                ("", 8, "gemini-helium-xhigh"),
                ("限301字", 8, "gemini-helium-xhigh"),
                ("限200字节", 8, "gemini-helium-xhigh"),
                ("限240字并修改代码运行测试", 8, "gemini-helium-xhigh"),
                ("限240字，附录限80字", 8, "gemini-helium-xhigh")]:
            with self.subTest(suffix=suffix, step=step):
                text = proof + suffix
                level = ds.target_level(text, current, step)
                self.assertEqual(level, "xhigh")
                self.assertEqual(ds._target_model(text, current, step, level), expected)
        self.assertEqual(ds._target_model(proof+"限200字", "gemini-helium-medium", 9, "xhigh"),
                         "gemini-helium-xhigh")
        self.assertEqual(ds.target_level("把 12 分钟换算为秒", "gemini-4-hydrogen-xhigh", 12), "low")
        self.assertIsNone(ds.target_level("把上题的结果换算为秒", "gemini-4-hydrogen-xhigh", 12))
        self.job.update(model="gemini-4-hydrogen-xhigh", level="xhigh", step=8)
        with patch.object(ds.dr, "driver", return_value={"ok": True, "value": ["queued", 230]}) as driver:
            self.assertTrue(ds._queue_original(self.data, self.ready, self.job, self.prompt, current))
        script = driver.call_args_list[0].kwargs["script"]
        header = script.partition("\n")[0]
        self.assertTrue(header.startswith("const job=") and header.endswith(";"))
        params = json.loads(header[len("const job="):-1])
        self.assertEqual((params["family"], params["effort"]), ("Gemini Hydrogen", "极高"))
        self.assertEqual(ds._read(self.data/ds.SLOT)["model"], "gemini-4-hydrogen-xhigh")

    def test_reuse_only_the_empty_original_picker(self):
        def element(role, label, **more):
            return dict(role=role, label=label, in_web_content=True, **more)
        name = "Gemini Helium 极高"
        picker = element("AXPopUpButton", ds.dr.PICKER + name + ". 适用于 /btw 和此轮次之后发送的消息",
                         element_token="s00000abc:8")
        box = element("AXTextArea", "消息输入框")
        self.assertEqual(ds._opening_token([picker, box], name), "s00000abc:8")
        self.assertIsNone(ds._opening_token([picker, box], "Gemini Hydrogen 中"))
        for rows in ([picker], [picker, picker, box], [picker, dict(box, value="typing")],
                     [picker, box, element("AXButton", "发送消息")],
                     [picker, box, element("AXGroup", ds.dr.PICKER + name)],
                     [dict(picker, element_token="unexpected"), box]):
            self.assertIsNone(ds._opening_token(rows, name))

    def test_cache_hit_on_the_immediately_previous_answer_required(self):
        current = "gemini-4-hydrogen-medium"
        warm = dict(step_index=7, type="PLANNER_RESPONSE", source="MODEL", status="DONE",
                    model=current, cache_read_tokens=16384)
        task = "网络分区时能否同时保证一致性和可用性？给出最小反例，比较方案。限200字"

        def keep(text=task, response=warm, model=current):
            level = ds.target_level(text, model, 8)
            self.assertEqual(level, "xhigh")
            job = dict(step=8, model=ds._target_model(text, model, 8, level))
            return ds._reuse_for_brief_answer(job, model, text, [response])

        self.assertTrue(keep())
        high = "gemini-4-hydrogen-high"
        self.assertTrue(keep(response=dict(warm, model=high), model=high))
        for key, value in [("step_index", 6), ("source", "USER_EXPLICIT"), ("status", "FAILED"),
                           ("type", "SYSTEM_MESSAGE"), ("tool_calls", [{}]), ("model", high),
                           ("cache_read_tokens", 16383), ("cache_read_tokens", True),
                           ("cache_read_tokens", "24576")]:
            with self.subTest(key=key, value=value):
                self.assertFalse(keep(response=dict(warm, **{key: value})))
        for other in (task.split("限")[0], task+"，严格证明", task+"，并修改代码",
                      task+"，检查安全事故", task+"，给出形式化推导"):
            self.assertFalse(keep(other))
        self.assertFalse(keep(response=dict(warm, model="gemini-4-hydrogen-low"),
                              model="gemini-4-hydrogen-low"))

    def test_historical_effort_without_model_and_inconsistent_new_job(self):
        self.assertEqual(ds._job_selection({"level":"medium"}), ("Gemini Helium", "中"))
        self.assertEqual(ds._job_selection({"level":"xhigh", "tier":"pro_ultra"}), ("Gemini Neon", "极高"))
        with self.assertRaises(ValueError):
            ds._job_selection({"level":"xhigh", "model":"gemini-4-hydrogen-low"})

    @unittest.skipUnless(shutil.which("node"), "Node.js required to simulate Cua Driver")
    def test_reused_token_aborts_on_navigation_before_selecting(self):
        job = dict(target=dict(pid=7, window_id=9), cid=self.cid, budget=6000, query="AXStaticText",
                   original="Gemini Helium 极高", family="Gemini Hydrogen", effort="中",
                   openingToken="s00000abc:8", command=ds._command(self.job))
        program = "const job=" + json.dumps(job) + ";\nasync function route(cua){\n" + ds._QUEUE_SCRIPT + r"""
}
const calls=[];
route({call:async (action,args)=>{
  calls.push([action,args.key,args.element_token]);
  if(action==="get_window_state")return {...job.target,app_name:"Antigravity",elements:[]};
}}).then(result=>console.log(JSON.stringify({result,calls})));
"""
        r = subprocess.run(["node", "-"], input=program, timeout=8, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"result":"menu","calls":[
            ["press_key","space","s00000abc:8"], ["get_window_state", None, None]]})

    @unittest.skipUnless(shutil.which("node"), "Node.js required to simulate Cua Driver")
    def test_menu_transition_can_recover_without_replaying_input(self):
        job = dict(target=dict(pid=7, window_id=9), cid=self.cid, budget=6000, query="AXStaticText",
                   original="Gemini Helium 极高", family="Gemini Hydrogen", effort="中", command=ds._command(self.job))
        program = ("const job=" + json.dumps(job) + ";\nasync function route(cua){\n" + ds._QUEUE_SCRIPT
                   + "\n}\n" + SIMULATOR.split("(async()=>")[0] + r"""
(async()=>{
  const result={};
  for(const mode of ['repaint','stale','other','busy'])result[mode]=await simulate(mode);
  console.log(JSON.stringify(result));
})().catch(e=>{console.error(e);process.exitCode=1});
""")
        r = subprocess.run(["node", "-"], input=program, timeout=8, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {
            "repaint": ["queued", 1, 1], "stale": ["menu", 0, 0],
            "other": ["menu", 0, 0], "busy": ["menu", 0, 0]})

    def test_inaccessible_or_switched_chat_never_holds(self):
        for window in (None, dict(pid=7, window_id=9)):
            with patch.object(ds.dr, "window", return_value=window), patch.object(
                    ds, "_visible_request", return_value=False), patch.object(ds.dr, "driver") as driver:
                self.assertFalse(self.queue())
                self.assertFalse((self.data/ds.SLOT).exists())
                self.assertEqual([x.args[0] for x in driver.call_args_list], ["end_session"])

    def test_receipt_required_and_no_retries(self):
        for result in ("changed", "deadline", "receipt", "driver", "selection", "input"):
            with self.subTest(result=result), patch.object(ds.dr, "driver", return_value={"ok": True, "value": result}) as driver:
                self.assertFalse(self.queue())
                self.assertFalse((self.data/ds.SLOT).exists())
                self.assertEqual([x.args[0] for x in driver.call_args_list], ["run_script", "end_session"])
                self.assertNotIn(self.prompt, driver.call_args_list[0].kwargs["script"])

    def test_queue_succeeds_with_only_control_data(self):
        with patch.object(ds.dr, "driver", return_value={"ok": True, "value": ["queued", 234]}):
            self.assertTrue(self.queue())
        slot = ds._read(self.data/ds.SLOT)
        self.assertEqual(slot["phase"], "dispatch")
        self.assertTrue(slot["queued"])
        status = ds._read(self.data/".submit-last")
        self.assertEqual(set(status), {"status", "selectedMs", "elapsedMs"})
        self.assertGreaterEqual(status["selectedMs"], 234)
        self.assertNotIn(self.prompt, str(slot))

    def test_preselected_during_submit_reuses_verified_picker_without_reopening(self):
        def frame(*args, **kwargs):
            kwargs["frame"].extend([
                dict(role="AXPopUpButton", label=ds.dr.PICKER+"Gemini Hydrogen 中",
                     in_web_content=True, element_token="s00000aaa:21"),
                dict(role="AXTextArea", label="消息输入框", value="", in_web_content=True)])
            return True
        with patch.object(ds, "_visible_request", side_effect=frame), patch.object(
                ds.dr, "driver", return_value={"ok": True, "value": ["queued", 50]}) as driver:
            self.assertTrue(self.queue())
        script = driver.call_args_list[0].kwargs["script"]
        params = json.loads(script.splitlines()[0][len("const job="):-1])
        self.assertTrue(params["selected"])
        self.assertNotIn("openingToken", params)
        self.assertNotIn("selectedMs", ds._read(self.data/".submit-last"))
        self.assertEqual([x.args[0] for x in driver.call_args_list], ["run_script", "end_session"])

    def test_early_queued_hook_consumes_own_marker_only(self):
        slot = dict(self.job, queued=True, phase="dispatch")
        rows = [dict(step_index=0, type="USER_INPUT", status="DONE", source="USER_EXPLICIT",
                     content=f"<USER_REQUEST>\n{self.prompt}\n</USER_REQUEST>"),
                dict(step_index=1, type="SYSTEM_MESSAGE", status="DONE", source="SYSTEM_SDK",
                     content=ds._marker(slot))]
        payload = dict(initialNumSteps=2, invocationNum=0, lastUserInput=self.prompt,
                       conversationId=self.cid, modelName=slot["model"])
        def call(**updates):
            return ds.before(dict(payload, **updates), self.config, self.data, ds._log(self.cid), [(0, "")], {})
        with patch.object(ds.sys, "platform", "darwin"), patch.object(ds, "_records", return_value=rows):
            ds.atomic_write_json(self.data/ds.SLOT, slot)
            self.assertIsNone(call(initialNumSteps=1))
            self.assertEqual(ds._read(self.data/ds.SLOT), slot)
            self.assertIsNone(call())
            self.assertFalse((self.data/ds.SLOT).exists())
            self.assertEqual(call(lastUserInput=ds._command(slot))["terminationBehavior"], "terminate")
            ds.atomic_write_json(self.data/ds.SLOT, slot)
            self.assertEqual(call(modelName="gemini-helium-xhigh")["terminationBehavior"], "terminate")

    @unittest.skipUnless(shutil.which("node"), "Node.js required to simulate Cua Driver")
    def test_slow_snapshot_must_not_leave_a_control_draft(self):
        job = dict(target=dict(pid=7, window_id=9), cid=self.cid, budget=6000, query="AXStaticText",
                   original="Gemini Helium 极高", family="Gemini Hydrogen", effort="中", command=ds._command(self.job))
        clock = "let elapsed=0;Date.now=()=>elapsed;\n"
        slow = SIMULATOR.replace("const chosen=presses===3;", "const chosen=presses===3;if(chosen)elapsed=4700;")
        program = ("const job=" + json.dumps(job) + ";\n" + clock + "async function route(cua){\n"
                   + ds._QUEUE_SCRIPT + "\n}\n" + slow)
        result = subprocess.run(["node", "-"], input=program, timeout=8, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["ok"], ["deadline", 0, 0])

    @unittest.skipUnless(shutil.which("node"), "Node.js required to simulate Cua Driver")
    def test_script_stops_on_draft_navigation_model_and_receipt_changes(self):
        job = dict(target=dict(pid=7, window_id=9), cid=self.cid, budget=6000, query="AXStaticText",
                   original="Gemini Helium 极高", family="Gemini Hydrogen", effort="中", command=ds._command(self.job))
        program = "const job=" + json.dumps(job) + ";\nasync function route(cua){\n" + ds._QUEUE_SCRIPT + "\n}\n" + SIMULATOR
        result = subprocess.run(["node", "-"], input=program, timeout=8, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "ok": ["queued", 1, 1], "draft": ["selection", 0, 0], "menu": ["effort", 0, 0],
            "switch": ["selection", 0, 0], "model": ["selection", 0, 0],
            "after": ["changed", 1, 0], "receipt": ["receipt", 1, 1]})


SIMULATOR = r"""
const assert=require('node:assert/strict');
async function simulate(mode) {
  let presses=0, types=0, sends=0, repaints=0;
  function view(){
    let elements=[];
    const add=(role,label,attrs={})=>elements.push({role,label,...attrs,in_web_content:true,element_token:'t'});
    const chosen=presses===3;
    add('AXLink','项目：Test',{url:'project/test'});
    add('AXLink','Test '+job.cid,{url:'test/c/'+job.cid});
    add('AXButton','对话：'+((mode==='switch'&&chosen)||(mode==='after'&&types)?'Other':'Test '+job.cid));
    add('AXPopUpButton','选择模型，当前：'+(chosen&&mode!=='model'?'Gemini Hydrogen 中':job.original)+'. 适用于 /btw 和此轮次之后发送的消息');
    add('AXTextArea','消息输入框',{frame:{x:2,y:5,w:20,h:4},value:
      mode==='draft'&&chosen?'own draft':types&&!sends?job.command:''});
    if(presses===1||presses===2)add('AXMenuItem','Gemini Hydrogen 详情');
    if(presses===1 && ['repaint','stale','other','busy'].includes(mode)){
      add('AXGroup','选择模型，当前：'+job.original);
      if(mode==='stale'||repaints++===0){
        elements=elements.filter(e=>e.role!=='AXPopUpButton');
        if(mode==='other')elements.find(e=>e.role==='AXButton').label='对话：Other';
        if(mode==='busy')elements.find(e=>e.role==='AXTextArea').value='user draft';
      }
    }
    if(presses===2){
      add('AXMenu','Gemini Hydrogen 详情',{element_index:12});
      add('AXMenuItem','中',{parent_index:mode==='menu'?13:12});
      add('AXStaticText','思考力度');
    }
    if(types&&!sends)add('AXButton','发送消息');
    if(sends&&mode!=='receipt')add('AXStaticText','',{value:job.command});
    return {...job.target,app_name:'Antigravity',elements,screenshot_width:510,screenshot_height:340,
            screenshot_frame_valid:true,window_bounds:{x:0,y:0,width:100,height:60}};
  }
  const result=await route({call:async (action,args)=>{
    assert.equal(args.window_id,9);
    if(action==='get_window_state')return view();
    assert.equal(args.delivery_mode,'background');
    if(action==='press_key'){assert.equal(args.key,['space','right','space'][presses++]);return;}
    if(action==='type_text'){assert.equal(args.text,job.command);++types;return;}
    assert.equal(action,'click');++sends;
  }});
  return [Array.isArray(result)?result[0]:result,types,sends];
}
(async()=>{
  const out={};
  for(const mode of ['ok','draft','menu','switch','model','after','receipt'])out[mode]=await simulate(mode);
  console.log(JSON.stringify(out));
})().catch(e=>{console.error(e);process.exitCode=1});
"""
